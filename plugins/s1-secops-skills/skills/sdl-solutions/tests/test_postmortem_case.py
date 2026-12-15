"""Offline contract and regression tests for the multi-host storyline workflow."""

import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

SKILL = Path(__file__).resolve().parents[1]
SCRIPT = SKILL / "scripts/postmortem/storyline_case.py"
sys.path.insert(0, str(SCRIPT.parent))
import edr_fields as edr
import storyline_case as engine

START = "2026-12-09T00:00:00Z"
MID = "2026-12-09T12:00:00Z"
END = "2026-12-10T00:00:00Z"


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class FieldTests(unittest.TestCase):
    def test_read_only_guard(self):
        for word in ("saveLookup", "deletelookup", "PUTFILE", "addConfigFile", "deleteconfigfile", "mutation", "nolimit"):
            with self.subTest(word=word), self.assertRaises(PermissionError):
                edr.check_query("event.type = 'Login' | \n" + word + " x")
        edr.check_query("event.type = 'Login' | group n=count() by endpoint.name | sort -n | limit 25")

    def test_families_pivots_and_literal_escaping(self):
        for family in ("PROC", "FILE", "NET", "LOGIN", "DNS", "SCRIPT", "REG", "IND", "TASK", "HTTP", "XPROC"):
            self.assertEqual(edr.cols(family), getattr(edr, family))
            self.assertTrue(set(edr.COMMON) <= set(edr.cols(family)))
        projection = edr.cols("NET", "PROC", "NET")
        self.assertEqual(len(projection), len(set(projection)))
        self.assertEqual(edr.quote_list(["O'Brien", r"a\b"]), r"'O\'Brien', 'a\\b'")
        with self.assertRaises(ValueError):
            edr.scoping_queries([], ["w3wp.exe"])
        groups = {g: (f, cols) for g, f, cols in edr.groups(["java.exe"])}
        self.assertEqual(set(groups), {"core", "files_f", "network_f", "registry_f"})
        self.assertIn("java.exe", groups["network_f"][0])
        self.assertIn(r"CurrentVersion\\Run", groups["registry_f"][0])
        storyline = edr.storyline_query("agent-1", "sid'1", 20)
        self.assertIn(r"src.process.storyline.id = 'sid\'1' OR tgt.process.storyline.id = 'sid\'1'", storyline)
        self.assertIn("agent.uuid = 'agent-1'", storyline)
        self.assertTrue(storyline.endswith("limit 20"))
        self.assertIn("event.network.direction = 'INCOMING'", edr.inbound_query("agent-1"))
        with self.assertRaises(ValueError):
            edr.storyline_query("agent-1", "x", 0)

    def test_generated_and_bundled_queries(self):
        q = edr.scoping_queries(["A", "B"], ["w3wp.exe"])
        self.assertEqual(set(q), {"app_children", "indicators", "app_files", "app_net_out", "logins"})
        self.assertTrue(all("agent.uuid in ('A', 'B')" in query for query in q.values()))
        builtins = list((SKILL / "assets/postmortem/hunts").glob("*.pq"))
        self.assertEqual({p.stem for p in builtins}, {"web_worker_children", "cryptominer", "ip_contacts"})
        for query in [*q.values(), *(p.read_text() for p in builtins),
                      edr.storyline_query("a", "s"), edr.inbound_query("a")]:
            edr.check_query(query)
            self.assertRegex(query, r"\|\s*sort -[\w.]+\s*\|\s*limit [1-9]\d*\s*$")
            self.assertNotRegex(query, r"(?i)(?:^\s*\*|\|\s*head\b|\bcontains\s*\()")

    def test_redaction_preserves_observables_and_masks_nested_values(self):
        for template in (
            'password="{}"', "PWD={{{}}};", "--password '{}'", "-p '{}'", "dbPassword='{}'",  # trufflehog:ignore
            'curl -u "alice:{}"', "Authorization: Basic {}", "Authorization: Bearer {}",
            "X-API-Key: {}", "access_token={}", "secretAccessKey={}", "AccountKey={};",
            'SITE_TOKEN="{}"', "clientSecret={}", "https://alice:{}@host.example/a",  # trufflehog:ignore
            "postgresql://alice:{}@db.example/work", "Server=db;User ID=alice;Password={};Encrypt=yes",  # trufflehog:ignore
        ):
            with self.subTest(template=template):
                masked = edr.redact(template.format("private-value"))
                self.assertNotIn("private-value", masked)
                self.assertIn(edr.MASK, masked)
        row = {"event.type": "Login", "n": 0, "ok": False, "event.id": "123", "nested": [
            {"dbPassword": "private-value", "Authorization": "Basic private-value",
             "connectionString": "Server=db;Pwd=private-value", "x-api-key": 42, "ApiToken": "one"},
            "SITE_TOKEN='private-value with spaces'", None]}
        masked = edr.redact_row(row)
        self.assertEqual(masked["event.id"], "123")
        self.assertEqual(masked["n"], 0)
        self.assertIs(masked["ok"], False)
        self.assertIsNone(masked["nested"][-1])
        self.assertEqual(set(masked["nested"][0].values()), {edr.MASK})
        self.assertNotIn("private-value", json.dumps(masked))
        self.assertIn("private-value", json.dumps(row))
        for text in (
            "Server=db;Pwd=sensitive suffix with spaces;Database=prod",
            'Authorization: Bearer "sensitive suffix"',
            'tool --user=analyst:"sensitive suffix" end',
            r'set password=\"sensitive suffix\"',
            "os.environ['API_KEY'] = 'sensitive suffix'",
            'Driver=db;Password="sensitive""suffix";Database=prod',
            "https://me:sensitive@secret-suffix@host.example/a?sig=more-sensitive",  # trufflehog:ignore
        ):
            masked = edr.redact(text)
            self.assertNotIn("sensitive", masked)
            self.assertNotIn("suffix", masked)
        nested = edr.redact(json.dumps({"headers": {"Authorization": "Bearer nested"}, "count": 10}))
        self.assertEqual(json.loads(nested), {"headers": {"Authorization": edr.MASK}, "count": 10})


class CaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.parent = Path(self.tmp.name).resolve()
        self.root = self.parent / "case"
        self.init_args = ["--org", "Acme Corp", "--hosts", "web01,web02", "--start", START, "--end", END, "--unscoped"]
        self.cli("init", self.root, *self.init_args)

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        argv = [str(SCRIPT), "--case-dir", str(self.root), *map(str, args)]
        with patch.object(sys, "argv", argv), redirect_stdout(out), redirect_stderr(err):
            engine.main()
        return out.getvalue(), err.getvalue()

    def read(self, path):
        return engine.read_json(self.root / path)

    def plan(self, mode, *args):
        return json.loads(self.cli("plan-queries", "--mode", mode, *args)[0])

    def console(self, *args):
        jobs = json.loads(self.cli("plan-console", *args)[0])
        return {job["label"]: job for job in jobs}

    def agent(self, host="web01", uuid="uuid1", agent_id="11"):
        return {"computerName": host, "uuid": uuid, "id": agent_id, "accountId": "101", "siteId": "202",
                "groupId": "303", "osName": "Windows", "lastLoggedInUserName": "personal", "siteToken": "private"}

    def resolve(self):
        source = self.parent / "agents.json"
        save(source, {"data": [self.agent(), self.agent("web02", "uuid2", "12")]})
        self.cli("resolve-agents", "--input", source)

    def ingest_args(self, job, start=None, end=None, extra=()):
        a = job["arguments"]
        cmd = ["ingest-pq", "--label", job["label"], "--query", a["query"], "--start", start or a["startTime"],
               "--end", end or a["endTime"], "--purpose", job["purpose"]]
        if a.get("scope"):
            cmd.extend(("--scope", a["scope"]))
        return [*cmd, *extra]

    def ingest(self, job, start=None, end=None, *extra):
        return self.cli(*self.ingest_args(job, start, end, extra))

    def test_init_case_and_report_contract(self):
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        for folder in ("console", "raw/scoping", "raw/hunts", "raw/inbound", "events", "analysis/report",
                       "report/src", "report/build", "deliverables"):
            self.assertTrue((self.root / folder).is_dir(), folder)
        self.assertEqual((self.root / ".gitignore").read_text().strip(), "*")
        self.assertEqual((self.root / "analysis/CONTEXT.md").read_bytes(), (SKILL / "assets/postmortem/context_template.md").read_bytes())
        case = self.read("case.json")
        example = engine.read_json(SKILL / "assets/postmortem/case.example.json")
        self.assertNotIn("encrypt", case["report"])
        self.assertEqual(set(case), set(example))
        self.assertEqual(set(case["report"]), set(example["report"]))
        self.assertEqual(case["hosts"], {})
        self.assertEqual(case["collection"], {"slice_hours": 24, "slices": 1, "row_limit": 10000, "edr_strict": True})
        self.assertEqual(case["scope_days"], 14)
        self.assertEqual(case["report"]["accent_color"], "#1D4ED8")
        # None means every case host, so a build cannot silently publish no host chapters.
        self.assertIsNone(case["report"]["annex_a_hosts"])
        self.assertEqual(case["report"]["keywords"], ["incident report", "post-mortem", "DFIR"])
        self.assertNotIn("sentinelone", json.dumps(case).lower())
        with self.assertRaises(ValueError):
            self.cli("init", self.root, *self.init_args)
        assets = self.parent / "asset-fixture"
        for filename in ("body_skeleton.md", "context_template.md"):
            save(assets / filename, filename)
        (assets / "neutral_report.html").write_text("<!doctype html><title>Incident report</title>", encoding="utf-8")
        target = self.parent / "prepared"
        with patch.object(engine, "ASSETS", assets):
            self.cli("init", target, *[a for a in self.init_args if a != "--unscoped"], "--team", "Blue Team", "--author", "A. Analyst",
                     "--prepared-for", "Leadership", "--accent-color", "#475569", "--author-title", "IR lead",
                     "--case-id", "IR-99", "--console", "acme.example", "--scope", "101:202")
        for filename, rel in (("neutral_report.html", "report/src/neutral_report.html"),
                              ("body_skeleton.md", "report/src/body.md"), ("context_template.md", "analysis/CONTEXT.md")):
            self.assertEqual((assets / filename).read_bytes(), (target / rel).read_bytes())
        report = engine.read_json(target / "case.json")["report"]
        self.assertEqual((report["author"], report["prepared_for"], report["accent_color"]),
                         ("A. Analyst", "Leadership", "#475569"))
        prepared = self.parent / "with-intake"
        save(prepared / "intake.json", {"role": "responding analyst"})
        (prepared / ".gitignore").write_text("scratch.log\n", encoding="utf-8")
        self.cli("init", prepared, *self.init_args)
        self.assertEqual(engine.read_json(prepared / "intake.json"), {"role": "responding analyst"})
        self.assertEqual((prepared / ".gitignore").read_text(), "scratch.log\n*\n")

    def test_refuse_synced_and_vendor_authorship(self):
        cloud = self.parent / "OneDrive - Acme" / "case"
        with self.assertRaisesRegex(ValueError, "synced"):
            self.cli("init", cloud, *self.init_args)
        self.assertFalse(cloud.exists())
        self.cli("init", cloud, *self.init_args, "--allow-synced")
        for flag, value in (("--org", " SentinelOne "), ("--author", "SentinelOne Solutions Engineering"),
                            ("--team", "SentinelOne Solutions Engineering")):
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                self.cli("init", self.parent / "bad", *self.init_args, flag, value)
            self.assertFalse((self.parent / "bad").exists())
        with self.assertRaises(ValueError):
            self.cli("init", self.parent / "unsafe", *self.init_args, "--hosts", "../escape")

    def test_init_requires_a_scope_or_an_explicit_unscoped_flag(self):
        base = [a for a in self.init_args if a != "--unscoped"]
        with self.assertRaisesRegex(ValueError, "--scope"):
            self.cli("init", self.parent / "no-scope", *base)
        self.assertFalse((self.parent / "no-scope").exists())
        with self.assertRaisesRegex(ValueError, "either"):
            self.cli("init", self.parent / "both", *base, "--scope", "101", "--unscoped")
        self.cli("init", self.parent / "scoped", *base, "--scope", "101:202")
        self.assertEqual(engine.read_json(self.parent / "scoped" / "case.json")["scope"], "101:202")
        self.assertIsNone(self.read("case.json")["scope"])

    def test_resolve_shapes_unique_ambiguous_and_missing(self):
        first, second = self.agent("WEB01"), self.agent("web02", "uuid2", "12")
        for data in ([first, second], {"data": [first, second]}, {"web01": [first, first], "web02": [second]}):
            path = self.parent / "input.json"
            save(path, data)
            self.cli("resolve-agents", "--input", path)
            self.assertEqual(self.read("case.json")["hosts"], {"web01": "uuid1", "web02": "uuid2"})
        save(path, [first, self.agent("WEB01", "old-install", "10"), self.agent("web02-backup", "uuid2")])
        _, err = self.cli("resolve-agents", "--input", path)
        self.assertRegex(err, r"web01.*ambiguous")
        self.assertRegex(err, r"web02.*missing")
        self.assertEqual(self.read("case.json")["hosts"], {})
        summary = self.read("console/agents.json")
        self.assertEqual(len(summary["web01"]), 2)
        self.assertEqual(summary["web02"], [])
        self.assertNotIn("siteToken", json.dumps(summary))
        self.assertNotIn("lastLoggedInUserName", json.dumps(summary))
        self.resolve()
        save(path, {"web01": []})
        self.cli("resolve-agents", "--input", path)
        self.assertEqual(self.read("case.json")["hosts"], {"web02": "uuid2"})

    def test_paginated_resolution_waits_for_all_candidates(self):
        lookup = Path(self.console()["agent_lookup"]["outputFile"])
        save(lookup, {"data": [self.agent()], "pagination": {"nextCursor": "next"}})
        with self.assertRaisesRegex(ValueError, "next page"):
            self.cli("resolve-agents", "--input", lookup)
        next_job = self.console()["agent_lookup"]
        self.assertEqual(next_job["arguments"]["params"]["cursor"], "next")
        save(Path(next_job["outputFile"]), {"data": [self.agent("web01", "another", "19"), self.agent("web02", "two")]})
        self.cli("resolve-agents", "--input", lookup)
        self.assertEqual(self.read("case.json")["hosts"], {"web02": "two"})

    def test_console_contract_and_evidence_driven_pivots(self):
        case = self.read("case.json")
        case["scope"] = "101:202"
        save(self.root / "case.json", case)
        initial = self.console()
        self.assertNotIn("agent_activities", initial)
        self.assertEqual(initial["agent_lookup"]["arguments"]["params"]["siteIds"], "202")
        self.resolve()
        jobs = self.console("--mcp-case-dir", "/output/case")
        for job in jobs.values():
            self.assertTrue(Path(job["outputFile"]).is_relative_to(self.root / "console"))
            if job["tool"] == "s1_api_get":
                self.assertTrue(job["arguments"]["outputFile"].startswith("/output/case/console/"))
            else:
                self.assertNotIn("outputFile", job["arguments"])
        self.assertEqual(jobs["custom_rules"]["arguments"]["params"]["isLegacy"], False)
        paths = {j["arguments"].get("path") for j in jobs.values()}
        for level, identity in (("accounts", "101"), ("sites", "202"), ("groups", "303")):
            self.assertIn(f"/web/api/v2.1/{level}/{identity}/policy", paths)
        self.assertIn("/web/api/v2.1/detection-library/platform-rules", paths)
        self.assertIn("/web/api/v2.1/detection-library/platform-rules/settings", paths)
        exclusions = [j["arguments"]["params"] for j in jobs.values() if j["arguments"].get("path", "").endswith("/exclusions")]
        self.assertEqual({p["type"] for p in exclusions}, {"white_hash", "path", "certificate", "browser", "file_type"})
        self.assertTrue(all(p["includeParents"] and p["groupIds"] == "303" for p in exclusions))
        self.assertEqual(jobs["agent_activities"]["arguments"]["params"]["agentIds"], "11,12")
        self.assertEqual(jobs["account_activities"]["arguments"]["params"]["accountIds"], "101")
        self.assertIn("origAgentUuid__contains", jobs["star_web01"]["arguments"]["params"])
        self.assertNotIn("agentIds", jobs["tenant_threats"]["arguments"]["params"])
        self.assertEqual(jobs["asset_web01"]["arguments"], {"agentUuid": "uuid1", "scope": {"scopeType": "SITE", "scopeIds": ["202"]}})
        self.assertTrue(jobs["cases"]["arguments"]["includeClosed"])
        normal = jobs["uam_alerts"]
        self.assertEqual(normal["tool"], "uam_list_alerts")
        self.assertEqual(normal["arguments"], {"startTime": START, "endTime": END, "first": 100, "scopeType": "SITE", "scopeIds": ["202"]})
        info = jobs["uam_informational"]
        self.assertEqual(info["tool"], "s1_api_post")
        body = info["arguments"]["body"]
        self.assertTrue(body["query"].startswith("query "))
        self.assertIn({"fieldId": "confidenceLevel", "stringEqual": {"value": "INFORMATIONAL"}}, body["variables"]["filters"])
        self.assertEqual(body["variables"]["scope"], {"scopeType": "SITE", "scopeIds": ["202"]})
        clock = body["variables"]["filters"][1]["dateTimeRange"]
        self.assertEqual(clock["end"] - clock["start"], 86_400_000)
        save(Path(info["outputFile"]), {"data": {"alerts": {"pageInfo": {"hasNextPage": True, "endCursor": "u2"}}}})
        save(Path(jobs["cases"]["outputFile"]), {"hasNextPage": True, "endCursor": "c2", "cases": []})
        save(Path(jobs["threats"]["outputFile"]), {"data": [{"id": "867"}], "pagination": {"nextCursor": "t2"}})
        next_jobs = self.console()
        self.assertEqual(next_jobs["uam_informational"]["arguments"]["body"]["variables"]["after"], "u2")
        self.assertEqual(next_jobs["cases"]["arguments"]["after"], "c2")
        self.assertEqual(next_jobs["threats"]["arguments"]["params"]["cursor"], "t2")
        for kind in ("timeline", "notes"):
            self.assertEqual(next_jobs[f"threat_867_{kind}"]["arguments"]["path"], f"/web/api/v2.1/threats/867/{kind}")
        self.assertEqual(self.console("--since", MID)["uam_alerts"]["arguments"]["startTime"], MID)

    def test_query_plans_cover_hosts_storylines_inbound_and_daily_scope(self):
        self.resolve()
        case = self.read("case.json")
        case["scope"] = "101:202"
        case["host_windows"]["web02"] = {"start": MID, "end": END}
        save(self.root / "case.json", case)
        hosts = self.plan("hosts", "--slice-hours", "12", "--slices", "2", "--row-limit", "50")
        self.assertEqual(len(hosts), 12)
        for job in hosts:
            a = job["arguments"]
            self.assertEqual(job["tool"], "powerquery_run")
            self.assertTrue(job["purpose"])
            self.assertEqual((a["edrStrict"], a["scope"], a["slices"], a["previewRows"], a["maxRows"]),
                             (True, "101:202", 2, 0, 50))
            self.assertTrue(Path(a["outputFile"]).is_absolute())
            self.assertTrue(a["query"].endswith("limit 50"))
        scope = self.plan("scope", "--days", "2", "--slices", "4")
        self.assertEqual(len(scope), 10)
        self.assertEqual({j["arguments"]["startTime"] for j in scope}, {"2026-12-08T00:00:00Z", START})
        self.assertTrue(all(j["arguments"]["slices"] == 1 for j in scope))
        self.assertTrue(all("'uuid1', 'uuid2'" in j["arguments"]["query"] for j in scope))
        partial_day = self.plan("scope", "--start", MID, "--end", END, "--signals", "logins")
        self.assertEqual(partial_day[0]["arguments"]["startTime"], MID)
        stories = self.plan("storyline", "--host", "web02", "--sids", "abc,def")
        self.assertEqual(len(stories), 2)
        self.assertIn("src.process.storyline.id = 'abc'", stories[0]["arguments"]["query"])
        self.assertIn("tgt.process.storyline.id = 'abc'", stories[0]["arguments"]["query"])
        inbound, = self.plan("inbound", "--host", "web02", "--mcp-case-dir", "/output/case")
        self.assertTrue(inbound["arguments"]["outputFile"].startswith("/output/case/raw/incoming"))
        self.assertTrue(Path(inbound["inputFile"]).is_relative_to(self.root))
        self.assertEqual(inbound["arguments"]["startTime"], MID)
        self.assertEqual(inbound["arguments"]["maxRows"], 5000)
        self.ingest(inbound, None, None, "--match-count", "0")
        self.assertTrue(list((self.root / "raw/inbound").glob("*.jsonl")))
        for name in ("cryptominer", "web_worker_children"):
            hunt, = self.plan("hunt", "--name", name)
            self.assertTrue(hunt["arguments"]["edrStrict"])
        with self.assertRaisesRegex(ValueError, "example addresses"):
            self.plan("hunt", "--name", "ip_contacts")
        with self.assertRaises(ValueError):
            self.plan("hosts", "--slices", "16")
        with self.assertRaises(PermissionError):
            self.plan("hunt", "--query", "event.type = 'Login' | savelookup x")

    def test_report_types_pick_their_skeleton_and_non_endpoint_cases_need_no_hosts(self):
        self.assertEqual(self.read("case.json")["report_type"], "intrusion")
        self.assertEqual((self.root / "report/src/body.md").read_bytes(),
                         (SKILL / "assets/postmortem/body_skeleton.md").read_bytes())
        base = ["--org", "Acme Corp", "--start", START, "--end", END, "--unscoped"]
        for kind, filename in engine.REPORT_TYPES.items():
            target = self.parent / ("type-" + kind)
            hosts = [] if kind in engine.HOSTLESS else ["--hosts", "web01"]
            self.cli("init", target, *base, *hosts, "--report-type", kind)
            self.assertEqual((target / "report/src/body.md").read_bytes(),
                             (SKILL / "assets/postmortem" / filename).read_bytes())
            self.assertEqual(engine.read_json(target / "case.json")["report_type"], kind)
        case = engine.read_json(self.parent / "type-non-endpoint/case.json")
        self.assertEqual(case["host_names"], [])
        self.assertIn("Data Lake sources", case["report"]["scope_line"])
        with self.assertRaisesRegex(ValueError, "--hosts"):
            self.cli("init", self.parent / "no-hosts", *base, "--report-type", "single-alert")
        hunt = engine.read_json(self.parent / "type-hunt/case.json")
        self.assertEqual(hunt["host_names"], [])
        self.assertTrue(hunt["report"]["title"].startswith("Threat hunt at "))
        self.assertIn("threat hunt", hunt["report"]["keywords"])
        files = [a["file"] for a in hunt["report"]["annexes"]]
        self.assertEqual(files, ["annex_hunt_coverage.md", "annex_hunt_findings.md", "annex_hunt_cves.md", "annex_queries.md"])
        self.assertEqual([a["file"] for a in case["report"]["annexes"]], ["annex_queries.md"])

    def test_data_lake_modes_plan_bound_and_log_non_edr_queries(self):
        inventory, = self.plan("sources")
        args = inventory["arguments"]
        self.assertEqual(inventory["label"], f"datalake|source_inventory|{START}")
        self.assertNotIn("edrStrict", args)
        self.assertEqual((args["startTime"], args["endTime"], args["previewRows"]), (START, END, 0))
        self.assertIn("group events=count() by dataSource.vendor, dataSource.name", args["query"])
        self.assertIn("/raw/incoming/raw/datalake/source_inventory/", Path(inventory["inputFile"]).as_posix())
        query = "event.type = 'Login' | group n=count() by actor.user.name | sort -n"
        with self.assertRaisesRegex(ValueError, "dataSource.name"):
            self.plan("datalake", "--name", "logins", "--query", query)
        with self.assertRaisesRegex(ValueError, "--query"):
            self.plan("datalake", "--name", "logins", "--source", "Okta")
        with self.assertRaisesRegex(ValueError, "not hosts"):
            self.plan("datalake", "--source", "Okta", "--query", query, "--hosts", "web01")
        with self.assertRaisesRegex(ValueError, "--source applies"):
            self.plan("hunt", "--source", "Okta", "--query", query)
        with self.assertRaises(PermissionError):
            self.plan("datalake", "--source", "Okta", "--query", query + " | savelookup 'x'")
        jobs = self.plan("datalake", "--name", "okta_logins", "--source", "Okta", "--query", query,
                         "--slice-hours", "12")
        self.assertEqual([j["label"] for j in jobs], [f"datalake|okta_logins|{START}", f"datalake|okta_logins|{MID}"])
        bound = jobs[0]["arguments"]["query"]
        self.assertTrue(bound.startswith("dataSource.name = 'Okta' AND (event.type = 'Login'"))
        self.assertTrue(bound.endswith("| limit 10000"))
        self.assertNotIn("edrStrict", jobs[0]["arguments"])
        named, = self.plan("datalake", "--name", "fw", "--query",
                           "dataSource.name in ('FortiGate', 'Palo Alto') dst.port.number = 3389 | limit 50")
        self.assertTrue(named["arguments"]["query"].endswith("| limit 50"))
        stage = Path(jobs[0]["inputFile"])
        stage.parent.mkdir(parents=True, exist_ok=True)
        stage.write_text(json.dumps({"actor.user.name": "jdoe", "n": 3, "note": "password=hunter2"}), encoding="utf-8")
        self.ingest(jobs[0], None, None, "--match-count", "1")
        self.ingest(named, None, None, "--match-count", "0")
        okta, fw = lines(self.root / "raw/pq_log.jsonl")
        self.assertEqual(okta["data_source"], "Singularity Data Lake: Okta")
        self.assertEqual(fw["data_source"], "Singularity Data Lake: FortiGate, Palo Alto")
        self.assertTrue(okta["evidence_file"].startswith("raw/datalake/okta_logins/"))
        row, = lines(self.root / okta["evidence_file"])
        self.assertEqual(row["actor.user.name"], "jdoe")
        self.assertNotIn("hunter2", json.dumps(row))
        self.assertEqual([j["label"] for j in self.plan("datalake", "--name", "okta_logins", "--source", "Okta",
                                                         "--query", query, "--slice-hours", "12")],
                         [f"datalake|okta_logins|{MID}"])
        status, _ = self.cli("status")
        self.assertIn("  okta_logins  INCOMPLETE (1 uncovered interval(s))  0 problem part(s)\n  fw  COMPLETE", status)
        annex = SKILL / "scripts/postmortem/gen_query_annex.py"
        output = self.parent / "annex.md"
        run = subprocess.run([sys.executable, str(annex), "--case-dir", str(self.root), "--output", str(output)],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        text = output.read_text(encoding="utf-8")
        self.assertIn("Singularity Data Lake: Okta", text)
        self.assertIn("Singularity Data Lake: FortiGate, Palo Alto", text)
        self.assertIn("Query Okta events for okta\\_logins", text)

    def test_ingest_jsonl_preview_and_private_staging(self):
        self.resolve()
        job, = self.plan("hosts", "--host", "web01", "--groups", "core")
        stage = Path(job["inputFile"])
        stage.parent.mkdir(parents=True, exist_ok=True)
        rows = [{}, {"note": "routine"}, {"event.id": "17", "src.process.cmdline": 'tool SITE_TOKEN="sensitive 123"'},
                {"event.id": "18", "indicator.name": "example", "nested": [{"password": "sensitive 123"}]},
                {"event.id": "19", "dst.ip.address": "192.0.2.5", "note": "Authorization: Basic sensitive"}]
        stage.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
        self.assertTrue(self.plan("hosts", "--host", "web01", "--groups", "core")[0]["inputReady"])
        wrong_host, = self.plan("hosts", "--host", "web02", "--groups", "core")
        with self.assertRaisesRegex(ValueError, "different plan item"):
            self.ingest(wrong_host, None, None, "--input", stage)
        self.ingest(job, None, None, "--input", stage, "--match-count", "5")
        self.assertFalse(stage.exists())
        self.assertEqual(self.plan("hosts", "--host", "web01", "--groups", "core"), [])
        log, = lines(self.root / "raw/pq_log.jsonl")
        for field in ("ts", "label", "purpose", "query", "start", "end", "scope", "status", "n_rows", "matchCount",
                      "truncated", "partial", "error", "evidence_preview"):
            self.assertIn(field, log)
        self.assertEqual(log["query"], job["arguments"]["query"])
        self.assertEqual(log["matchCount"], 5)
        self.assertEqual(log["status"], "OK")
        self.assertEqual({row["event.id"] for row in log["evidence_preview"]}, {"17", "18", "19"})
        self.assertEqual(len(lines(self.root / log["evidence_file"])), 5)
        for path in self.root.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"sensitive", path.read_bytes(), str(path))
        status, _ = self.cli("status")
        self.assertIn("core  COMPLETE", status)
        self.assertIn("files_f  INCOMPLETE", status)
        self.assertIn("Total logged queries: 1", status)

    def test_ingest_split_intervals_problem_history_and_late_error(self):
        self.resolve()
        options = ("--host", "web01", "--sid", "sid")
        job, = self.plan("storyline", *options)
        source = self.parent / "input.json"
        save(source, {"rows": [{"event.id": "1"}], "matchCount": 1, "partialResultsDueToTimeLimit": True})
        self.ingest(job, None, None, "--input", source, "--status", "OK")
        save(source, {"matches": [{"event.id": "1"}], "truncatedByServerCap": True})
        self.ingest(job, None, None, "--input", source)
        self.ingest(job, None, None, "--status", "ERROR", "--error", "request failed SITE_TOKEN=hidden-error")
        man = self.read("events/manifest.json")
        entry = man[job["label"]]
        self.assertFalse(entry["complete"])
        self.assertEqual([p["status"] for p in entry["problems"]], ["PARTIAL", "TRUNCATED", "ERROR"])
        save(source, [{"event.id": "2"}])
        self.ingest(job, MID, END, "--input", source)
        hole = "2026-12-09T11:59:59.999000Z"
        save(source, {"matches": [{"event.id": "1"}]})
        self.ingest(job, "2026-12-08T19:00:00-05:00", hole, "--input", source)
        remaining, = self.plan("storyline", *options)
        self.assertEqual((remaining["arguments"]["startTime"], remaining["arguments"]["endTime"]), (hole, MID))
        self.assertFalse(self.read("events/manifest.json")[job["label"]]["complete"])
        self.ingest(job, hole, MID, "--match-count", "0")
        self.assertEqual(self.plan("storyline", *options), [])
        self.ingest(job, hole, MID, "--status", "ERROR", "--error", "late retry")
        entry = self.read("events/manifest.json")[job["label"]]
        self.assertTrue(entry["complete"])
        self.assertEqual(entry["rows"], 2)
        self.assertEqual(len(entry["problems"]), 4)
        self.assertNotIn("hidden-error", (self.root / "raw/pq_log.jsonl").read_text())
        self.assertNotIn("hidden-error", (self.root / "events/manifest.json").read_text())
        status, _ = self.cli("status")
        self.assertIn("storyline_sid  COMPLETE  4 problem part(s)", status)
        self.assertIn("Total logged queries: 7", status)
        self.assertTrue(self.plan("storyline", *options, "--scope", "101:303"))

    def test_changed_slice_width_reuses_parts_and_counts_each_file_once(self):
        self.resolve()
        opts = ("--host", "web01", "--groups", "core")
        full, = self.plan("hosts", *opts)
        self.ingest(full, None, None, "--status", "TRUNCATED")
        halves = self.plan("hosts", *opts, "--slice-hours", "12")
        row = self.parent / "one.json"
        save(row, [{"event.id": "1"}])
        self.ingest(halves[1], None, None, "--input", row)
        self.assertEqual(len(self.plan("hosts", *opts, "--slice-hours", "12")), 1)
        self.ingest(halves[0], None, None, "--input", row)
        self.ingest(halves[0], None, None, "--input", row)
        self.assertEqual(self.plan("hosts", *opts), [])
        manifest = self.read("events/manifest.json")
        self.assertTrue(manifest[full["label"]]["complete"])
        self.assertEqual(sum(e["rows"] for e in manifest.values()), 2)
        self.assertEqual(len(lines(self.root / "raw/pq_log.jsonl")), 4)
        # A copied or damaged case may retain the manifest but lose an evidence file.
        (self.root / manifest[halves[1]["label"]]["parts"][0]["file"]).unlink()
        missing, = self.plan("hosts", *opts)
        self.assertEqual((missing["arguments"]["startTime"], missing["arguments"]["endTime"]), (MID, END))

    def test_storyline_status_includes_planned_slices_without_an_ingest_yet(self):
        self.resolve()
        options = ("--host", "web01", "--sid", "aa", "--slice-hours", "12")
        jobs = self.plan("storyline", *options)
        self.assertEqual(len(jobs), 2)
        self.ingest(jobs[0], None, None, "--match-count", "0")
        self.assertIn("storyline_aa  INCOMPLETE", self.cli("status")[0])
        remaining, = self.plan("storyline", *options)
        self.assertEqual(remaining["arguments"]["startTime"], MID)
        self.ingest(remaining, None, None, "--match-count", "0")
        self.assertIn("storyline_aa  COMPLETE", self.cli("status")[0])

    def test_resumes_only_ingested_success_for_same_hunt_or_scope(self):
        self.resolve()
        jobs = self.plan("scope", "--days", "1")
        self.assertEqual(len(jobs), 5)
        self.ingest(jobs[0], None, None, "--match-count", "0")
        self.assertEqual(len(self.plan("scope", "--days", "1")), 4)
        self.assertEqual(len(self.plan("scope", "--days", "1", "--scope", "101")), 5)
        qfile = self.parent / "hunt.pq"
        qfile.write_text("// An analyst's purpose\n" + "event.type = 'Login'\n| limit 9\n", encoding="utf-8")
        opts = ("--name", "review", "--query-file", qfile)
        hunt, = self.plan("hunt", *opts, "--row-limit", "8")
        self.assertTrue(hunt["arguments"]["query"].endswith("limit 8"))
        self.assertNotIn("//", hunt["arguments"]["query"])
        self.ingest(hunt, None, None, "--status", "PARTIAL")
        self.assertEqual(len(self.plan("hunt", *opts, "--row-limit", "8")), 1)
        self.ingest(hunt, None, None, "--match-count", "0")
        self.assertEqual(self.plan("hunt", *opts, "--row-limit", "8"), [])
        # Reusing a hunt name for a different predicate must collect new evidence.
        qfile.write_text("event.type = 'Logout'", encoding="utf-8")
        fresh, = self.plan("hunt", *opts)
        self.assertIn("'Logout'", fresh["arguments"]["query"])
        self.assertTrue(fresh["arguments"]["query"].endswith("limit 10000"))

    def test_formats_diagnostics_caps_and_zero_row_receipts(self):
        self.resolve()
        job, = self.plan("hosts", "--host", "web01", "--groups", "core", "--row-limit", "2")
        src = self.parent / "rows"
        # A cap on either LRQ slice makes the window suspect. Combined uncapped slices can exceed maxRows.
        rows = [{"event.id": "1"}, {"event.id": "2"}]
        for data, expected in (
            (rows, "TRUNCATED"),
            ({"rows": rows, "sliceSummary": [{"rows": 1}, {"rows": 1}]}, "OK"),
            ({"rows": rows, "sliceSummary": [{"rows": 2}, {"rows": 0}]}, "TRUNCATED"),
            ({"matches": [], "anySlicePartial": True}, "PARTIAL"),
            ({"rows": [], "totalOmittedEvents": 4}, "PARTIAL"),
            ({"rows": [], "rowCount": 0, "totalRows": 1}, "TRUNCATED"),
            ({"rows": [], "error": "denied"}, "ERROR"),
            ({"rows": [], "matchCount": 0}, "OK"),
        ):
            with self.subTest(data=data):
                save(src, data)
                self.ingest(job, None, None, "--input", src)
                self.assertEqual(lines(self.root / "raw/pq_log.jsonl")[-1]["status"], expected)
        src.write_text("\n", encoding="utf-8")
        self.ingest(job, None, None, "--input", src)
        self.ingest(job, None, None, "--input", self.parent / "absent", "--status", "ERROR",
                    "--error", "Backend unavailable")
        self.ingest(job, None, None, "--match-count", "0")
        records = lines(self.root / "raw/pq_log.jsonl")
        self.assertEqual([r["n_rows"] for r in records[-3:]], [0, 0, 0])
        self.assertEqual([r["status"] for r in records[-3:]], ["OK", "ERROR", "OK"])
        self.assertEqual(records[-1]["evidence_preview"], [])
        save(src, {"isError": True, "content": [{"type": "text", "text": "denied with token=private-value"}]})
        self.ingest(job, None, None, "--input", src)
        failure = lines(self.root / "raw/pq_log.jsonl")[-1]
        self.assertEqual((failure["status"], failure["n_rows"], failure["error"]), ("ERROR", 0, "denied with token=" + edr.MASK))
        # For an aggregate, matchCount can be the number of input events represented by a single row.
        aggregate, = self.plan("scope", "--days", "1", "--signals", "logins")
        save(src, {"rows": [{"endpoint.name": "web01", "n": 100}], "matchCount": 100})
        self.ingest(aggregate, None, None, "--input", src)
        self.assertEqual(lines(self.root / "raw/pq_log.jsonl")[-1]["status"], "OK")

    def test_refuses_preview_receipts_bad_input_and_path_escape(self):
        self.resolve()
        job, = self.plan("hosts", "--host", "web01", "--groups", "core")
        src = self.parent / "malformed"
        for data in ({"outputFile": "some.jsonl", "rowsWritten": 25, "preview": [{"id": "1"}]}, {"rows": [1]}):
            save(src, data)
            with self.assertRaises(ValueError):
                self.ingest(job, None, None, "--input", src)
        with self.assertRaises(ValueError):
            self.ingest(job, "2026-12-08T00:00:00Z", END)
        with self.assertRaises(ValueError):
            self.cli("ingest-pq", "--label", "hunt|../escape|day", "--query", "event.type='Login'",
                     "--start", START, "--end", END)
        with self.assertRaises(PermissionError):
            self.cli("ingest-pq", "--label", job["label"], "--query", "| deleteConfigFile x",
                     "--start", START, "--end", END)
        with self.assertRaises(FileNotFoundError):
            self.ingest(job, None, None, "--input", self.parent / "wrong-file")
        self.assertFalse((self.root / "events/manifest.json").exists())
        self.assertFalse((self.root / "raw/pq_log.jsonl").exists())

    def test_full_export_scope_clock_and_immutable_evidence(self):
        self.resolve()
        options = ("--host", "web01", "--groups", "core")
        planner, = self.plan("hosts", *options)
        stage = Path(planner["inputFile"])
        save(stage, {"rows": [{"event.id": "scoped"}], "scopeApplied": {"scope": "101:202"},
                     "startTime": MID, "endTime": END})
        with self.assertRaisesRegex(ValueError, "startTime"):
            self.ingest(planner, None, None, "--input", stage)
        first = {"rows": [{"event.id": "scoped"}], "scopeApplied": {"scope": "101:202"},
                 "effectiveQuery": "site.id = '202'", "startTime": START, "endTime": END}
        save(stage, first)
        wrong, = self.plan("hosts", *options, "--scope", "101:203")
        with self.assertRaisesRegex(ValueError, "scope"):
            self.ingest(wrong, None, None, "--input", stage)
        _, err = self.ingest(planner)
        self.assertIn("101:202", err)
        self.assertFalse(stage.exists())
        self.assertEqual(self.plan("hosts", *options, "--scope", "101:202"), [])
        self.assertTrue(self.plan("hosts", *options))
        src = self.parent / "other.json"
        save(src, {"rows": [{"event.id": "other-scope"}], "scopeApplied": {"scope": "101:203"}})
        self.ingest(wrong, None, None, "--input", src)
        history = lines(self.root / "raw/pq_log.jsonl")
        self.assertEqual([r["scope"] for r in history], ["101:202", "101:203"])
        self.assertEqual(history[0]["effectiveQuery"], first["effectiveQuery"])
        self.assertNotEqual(history[0]["evidence_file"], history[1]["evidence_file"])
        self.assertEqual(lines(self.root / history[0]["evidence_file"]), first["rows"])
        self.assertEqual(self.plan("hosts", *options, "--scope", "101:202"), [])
        self.assertEqual(self.plan("hosts", *options, "--scope", "101:203"), [])

    def test_query_files_staging_caps_and_audit_redaction(self):
        self.resolve()
        opts = ("--groups", "core", "--host", "web01")
        small, = self.plan("hosts", *opts, "--row-limit", "10")
        large, = self.plan("hosts", *opts, "--row-limit", "100")
        self.assertNotEqual(small["inputFile"], large["inputFile"])
        qfile = self.parent / "q.pq"
        qfile.write_text("event.type = 'Process Creation' src.process.cmdline contains:anycase('token=secret-example') "
                         "| columns event.id | limit 10", encoding="utf-8")
        self.cli("ingest-pq", "--label", "hunt|auth-check", "--query-file", qfile, "--start", START,
                 "--end", END, "--match-count", "0", "--scope", "imported incident evidence")
        record, = lines(self.root / "raw/pq_log.jsonl")
        self.assertTrue(record["query_redacted"])
        self.assertNotIn("secret-example", record["query"])
        self.assertEqual(record["scope"], "imported incident evidence")
        qfile.write_bytes(b"// saved by analyst\r\nevent.type = 'Login' | limit 7\r\n")
        self.cli("ingest-pq", "--label", "hunt|manual", "--query-file", qfile, "--start", START,
                 "--end", END, "--match-count", "0")
        self.assertEqual(lines(self.root / "raw/pq_log.jsonl")[-1]["query"], qfile.read_bytes().decode())
        with self.assertRaises(ValueError):
            self.plan("hunt", "--query", "* | head 5")
        bound = self.parent / "ip_contacts_bound.pq"
        bundled = (SKILL / "assets/postmortem/hunts/ip_contacts.pq").read_text(encoding="utf-8")
        bound.write_text(engine.EXAMPLE_ADDRESS.sub("100.64.0.9", bundled), encoding="utf-8")
        targeted, = self.plan("hunt", "--name", "ip_contacts", "--host", "web01", "--query-file", str(bound))
        self.assertIn("agent.uuid in ('uuid1') AND (", targeted["arguments"]["query"])
        probe = "event.type='Login' OR src.process.cmdline contains:anycase('| head 5') | columns event.id"
        targeted, = self.plan("hunt", "--host", "web02", "--query", probe)
        self.assertIn("agent.uuid in ('uuid2') AND (" + probe.split(" | columns")[0] + "\n)", targeted["arguments"]["query"])

    def test_concurrent_cli_ingests_and_nested_case_discovery(self):
        self.resolve()
        job, = self.plan("hosts", "--host", "web01", "--groups", "core")
        nested = self.root / "analysis/report"
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        procs = [subprocess.Popen([sys.executable, str(SCRIPT), *self.ingest_args(job, a, b, ["--match-count", "0"])],
                                  cwd=nested, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for a, b in ((START, MID), (MID, END))]
        results = [p.communicate(timeout=20) for p in procs]
        for proc, (_, err) in zip(procs, results):
            self.assertEqual(proc.returncode, 0, err)
        self.assertEqual(len(lines(self.root / "raw/pq_log.jsonl")), 2)
        self.assertTrue(self.read("events/manifest.json")[job["label"]]["complete"])
        result = subprocess.run([sys.executable, str(SCRIPT), "status", "--case-dir", str(nested)],
                                cwd=self.parent, env=env, capture_output=True, text=True, check=True)
        self.assertIn("core  COMPLETE", result.stdout)

    def test_site_scoped_case_binds_data_lake_queries_at_account_level(self):
        sited = self.parent / "sited"
        self.cli("init", sited, *[a for a in self.init_args if a != "--unscoped"], "--scope", "101:202")
        self.root = sited
        self.resolve()
        inventory, = self.plan("sources")
        self.assertEqual(inventory["arguments"]["scope"], "101")
        self.assertIn("site.id", inventory["scopeNote"])
        host, = self.plan("hosts", "--host", "web01", "--groups", "core")
        self.assertEqual(host["arguments"]["scope"], "101:202")
        self.assertNotIn("scopeNote", host)
        save(Path(inventory["inputFile"]), {"rows": [{"dataSource.name": "Okta", "events": 3}], "matchCount": 3,
                                            "scopeApplied": {"scope": "101"}})
        self.ingest(inventory)
        record = lines(sited / "raw/pq_log.jsonl")[-1]
        self.assertEqual((record["status"], record["scope"]), ("OK", "101"))
        self.assertEqual(self.plan("sources"), [])

    def test_ingest_without_a_result_needs_an_explicit_outcome(self):
        self.resolve()
        job, = self.plan("hosts", "--host", "web01", "--groups", "core")
        with self.assertRaisesRegex(ValueError, "No result to ingest"):
            self.ingest(job)
        self.assertFalse((self.root / "raw/pq_log.jsonl").exists())
        self.ingest(job, None, None, "--match-count", "0")
        self.assertEqual(lines(self.root / "raw/pq_log.jsonl")[-1]["status"], "OK")

    def test_match_count_above_rows_marks_row_preserving_pipelines_truncated(self):
        self.resolve()
        src = self.parent / "rows"
        save(src, {"rows": [{"event.id": "1"}], "matchCount": 5})
        for query, expected in (
            ("agent.uuid = 'uuid1' | let x = 1 | columns event.id | sort -event.time | limit 100", "TRUNCATED"),
            ("agent.uuid = 'uuid1' | parse 'a=$a$' from message | columns event.id | limit 100", "TRUNCATED"),
            ("agent.uuid = 'uuid1' | filter event.id = '1' | columns event.id | limit 100", "OK"),
            ("agent.uuid = 'uuid1' | group n=count() by event.id | limit 100", "OK"),
        ):
            with self.subTest(query=query):
                self.cli("ingest-pq", "--label", "hunt|probe|" + START, "--query", query, "--start", START,
                         "--end", END, "--input", src)
                self.assertEqual(lines(self.root / "raw/pq_log.jsonl")[-1]["status"], expected)

    def test_file_collection_covers_linux_and_macos_persistence(self):
        files = dict((name, predicate) for name, predicate, _ in edr.groups([]))["files_f"]
        for marker in ("'/etc/cron'", "'/authorized_keys'", "'/etc/systemd/'", "'/LaunchAgents/'", "'bash'", "'so'"):
            self.assertIn(marker, files)
        edr.check_query(edr.host_query("uuid1", files, edr.cols("FILE"), 10))


if __name__ == "__main__":
    unittest.main()
