"""Regression tests for the QA defect fixes (intake, coverage, lint, classify, seed, payload, plan, preflight, score,
packet). Every host, principal and IP here is synthetic: dl- hosts, example.com principals, documentation-range IPs.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import copy
import glob
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import dl_classify  # noqa: E402
import dl_intake  # noqa: E402
import dl_lint  # noqa: E402
import dl_packet  # noqa: E402
import dl_payload  # noqa: E402
import dl_prove_plan  # noqa: E402
import dl_seed  # noqa: E402


def _load(p):
    with open(p) as fh:
        return json.load(fh)


GOLDEN = {os.path.basename(p): _load(p) for p in sorted(glob.glob(os.path.join(SKILL, "assets", "golden", "*.json")))}
G1 = GOLDEN["g1_events_defender_disabled.json"]
G2 = GOLDEN["g2_scheduled_password_spray.json"]
G3 = GOLDEN["g3_correlation_disable_then_clear.json"]
G4 = GOLDEN["g4_firstseen_new_admin_tool.json"]


def rules(findings):
    return {f["rule"] for f in findings}


def events_spec(query, rtype="events"):
    s = copy.deepcopy(G1)
    s["query"], s["type"] = query, rtype
    return s


SPL_RECORD = {
    "id": "rec-spl-1", "title": "Schtasks run as system", "language": "spl", "author": "",
    "tags": ["spl", "attack.t1053.005", "S0111"],
    "content": ("name: Schtasks run as system\n"
                "search: '| tstats count from datamodel=Endpoint.Processes where Processes.process_name=schtasks.exe'\n"
                "how_to_implement: Ingest EDR process events.\n"
                "known_false_positives: Admin task creation.\n"
                "references:\n"
                "- https://example.com/ref\n"
                "tests:\n"
                "- name: True Positive Test\n"
                "  attack_\n"),
}

SIGMA_AND = {
    "title": "Failed then success", "id": "11111111-2222-3333-4444-555555555555", "status": "test",
    "tags": ["attack.credential_access", "attack.t1110"],
    "logsource": {"product": "windows", "service": "security"},
    "detection": {"selection_failed": {"EventID": 4625}, "selection_success": {"EventID": 4624},
                  "condition": "selection_failed and selection_success"},
    "level": "medium",
}

SIGMA_FILTER = {
    "title": "Suspicious child", "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "status": "test",
    "tags": ["attack.execution", "attack.t1059"], "logsource": {"category": "process_creation", "product": "windows"},
    "detection": {"selection": {"Image|endswith": "\\cmd.exe"},
                  "filter_admin": {"ParentImage|endswith": "\\explorer.exe"},
                  "filter_tool": {"CommandLine|contains": "dl-safe-tool"},
                  "condition": "selection and not 1 of filter_*"},
    "level": "medium",
}


class Intake(unittest.TestCase):
    # 1: a broken tests: block no longer loses the SPL search and metadata
    def test_spl_record_with_broken_yaml_keeps_search(self):
        d, f = dl_intake.from_record(copy.deepcopy(SPL_RECORD), "dai")
        self.assertIn("tstats", d["source"]["logic"])
        self.assertIn("https://example.com/ref", d["source"]["references"])
        self.assertTrue(d["falsePositives"])

    # 5 and 20b: software ids kept, language tags dropped
    def test_software_kept_language_tag_dropped(self):
        d, _ = dl_intake.from_record(copy.deepcopy(SPL_RECORD), "dai")
        self.assertIn("S0111", d["source"]["software"])
        self.assertNotIn("spl", [x.lower() for x in d["source"]["attackContext"]])

    # 2: ANDed selections pinning one field to two values
    def test_sigma_unsatisfiable_and(self):
        d, f = dl_intake.from_sigma(copy.deepcopy(SIGMA_AND))
        self.assertIn("W_SIGMA_UNSATISFIABLE", rules(f))
        self.assertEqual(d["typeHint"]["type"], "correlation")
        self.assertTrue(any("never matches one event" in u for u in d["unresolved"]))

    # 20c and 20d: sigma drafts carry logic and tags, and filter blocks become draft negatives
    def test_sigma_logic_tags_and_filter_negatives(self):
        d, _ = dl_intake.from_sigma(copy.deepcopy(SIGMA_FILTER))
        self.assertTrue(d["source"]["logic"])
        self.assertIn("attack.t1059", d["source"]["tags"])
        negs = d["test"]["negatives"]
        self.assertEqual(sorted(n["fromFilter"] for n in negs), ["filter_admin", "filter_tool"])
        self.assertTrue(all(n["draft"] for n in negs))

    # 20e: a backslash in a sigma value adds the escaping note
    def test_sigma_backslash_note(self):
        d, _ = dl_intake.from_sigma(copy.deepcopy(SIGMA_FILTER))
        self.assertTrue(any("backslash" in u.lower() for u in d["unresolved"]))

    # 37: drafts start with an empty limitations list
    def test_draft_has_limitations(self):
        d, _ = dl_intake.from_sigma(copy.deepcopy(SIGMA_FILTER))
        self.assertEqual(d["limitations"], [])

    # 4: header comments give author and references; change requests become unresolved entries
    def test_header_comments(self):
        rec = {"id": "rec-kql-1", "title": "KQL rule", "language": "kql",
               "content": ("// Author : Dl Example\n// Reference : https://example.com/blog\n"
                           "SigninLogs\n| where AppId == 'x' // replace this field with your tenant's app id\n")}
        d, _ = dl_intake.from_record(rec, "dai")
        self.assertEqual(d["source"]["author"], "Dl Example")
        self.assertIn("https://example.com/blog", d["source"]["references"])
        self.assertTrue(any("asks for a change" in u and "untrusted" in u for u in d["unresolved"]))

    # 20a: the usage names the coverage subcommand
    def test_usage_names_coverage(self):
        with self.assertRaises(SystemExit):
            from contextlib import redirect_stdout
            import io
            buf = io.StringIO()
            with redirect_stdout(buf):
                dl_intake.main(["--help"])
        self.assertIn("coverage", buf.getvalue())


class Coverage(unittest.TestCase):
    SCHEMA = {"schemas": {"SentinelOne": ["tgt.process.cmdline", "tgt.process.name", "src.process.tgtFileCreationCount",
                                          "src.process.cmdline", "endpoint.name", "event.type"]}}

    def spec(self, q, **extra):
        s = {"query": q, "entities": [], **extra}
        return s

    # 6a: a cache past its TTL is reported, and coverage still runs
    def test_stale_cache_warns(self):
        schema = dict(self.SCHEMA, schema_cache_version="2026-01-01T00:00:00Z", ttl_days=30)
        out = dl_intake.coverage(self.spec("dataSource.name='SentinelOne' tgt.process.cmdline contains 'x'"), schema,
                                 now=datetime(2026, 12, 9, tzinfo=timezone.utc))
        self.assertIn("W_SCHEMA_STALE", rules(out.get("findings") or []))
        self.assertTrue(out["ok"])

    # 6b and 20h: the same entity prefix ranks first; a counter is never offered for a string field
    def test_candidate_ranking(self):
        c = dl_intake.candidates("tgt.process.commandLine", self.SCHEMA["schemas"]["SentinelOne"])
        self.assertEqual(c[0], "tgt.process.cmdline")
        self.assertNotIn("src.process.tgtFileCreationCount", c)

    # 20f: a single backslash in a literal does not create phantom fields
    def test_backslash_literal_tokenizes(self):
        out = dl_intake.coverage(self.spec("dataSource.name='SentinelOne' tgt.process.cmdline contains '\\appdata\\' "
                                           "AND tgt.process.name = 'x.exe'"), self.SCHEMA)
        self.assertEqual(out["missing"], [])

    # 33: context columns are counted
    def test_context_columns_counted(self):
        out = dl_intake.coverage(self.spec("dataSource.name='SentinelOne' tgt.process.name = 'x'", context=["dl.missing.field"]),
                                 self.SCHEMA)
        self.assertIn("dl.missing.field", [m["field"] for m in out["missing"]])

    # 20g: each correlation leg is checked against its own source
    def test_per_leg_sources(self):
        schema = {"schemas": {"SentinelOne": ["tgt.process.name", "endpoint.name"],
                              "Windows Event Logs": ["winEventLog.id", "endpoint.name"]}}
        spec = {"entities": [], "correlation": {"subQueries": [
            {"label": "a", "query": "dataSource.name='SentinelOne' tgt.process.name = 'x'"},
            {"label": "b", "query": "dataSource.name='Windows Event Logs' winEventLog.id = 1102"}]}}
        out = dl_intake.coverage(spec, schema)
        self.assertEqual(out["source"], "per sub-query")
        self.assertNotIn("E_SOURCE_UNKNOWN", rules(out.get("findings") or []))
        self.assertTrue(out["ok"], out["missing"])


class Lint(unittest.TestCase):
    # 3: one field pinned to two values with no OR
    def test_contradiction(self):
        f = dl_lint.lint_query("dataSource.name='Windows Event Logs' winEventLog.id = 4625 AND winEventLog.id = 4624", "events")
        self.assertIn("E_CONTRADICTION", rules(f))
        f = dl_lint.lint_query("dataSource.name='Windows Event Logs' (winEventLog.id = 4625 OR winEventLog.id = 4624)", "events")
        self.assertNotIn("E_CONTRADICTION", rules(f))

    # 23: a single backslash before a quote, and single literal backslashes in a real-time body
    def test_backslash_rules_realtime(self):
        f = dl_lint.lint_query("dataSource.name='SentinelOne' tgt.file.path contains '\\appdata\\'", "events")
        self.assertIn("E_BACKSLASH_QUOTE", rules(f))
        f = dl_lint.lint_query("dataSource.name='SentinelOne' tgt.file.path contains '\\appdata\\x'", "events")
        self.assertIn("W_LITERAL_BACKSLASH", rules(f))
        f = dl_lint.lint_query("dataSource.name='SentinelOne' tgt.file.path contains '\\\\desktop\\\\x'", "events")
        self.assertFalse(rules(f) & {"W_LITERAL_BACKSLASH", "E_REGEX_BACKSLASH", "E_BACKSLASH_QUOTE"})

    # 40: a single-backslash regex class in a real-time body
    def test_regex_class_realtime(self):
        f = dl_lint.lint_query("dataSource.name='SentinelOne' tgt.process.cmdline matches '\\d+\\s'", "events")
        self.assertIn("E_REGEX_BACKSLASH", rules(f))
        f = dl_lint.lint_query("dataSource.name='SentinelOne' tgt.process.cmdline matches '\\\\d+\\\\s'", "events")
        self.assertNotIn("E_REGEX_BACKSLASH", rules(f))


class Classify(unittest.TestCase):
    # 19a: --help exits cleanly
    def test_help(self):
        with self.assertRaises(SystemExit) as cm:
            import io
            from contextlib import redirect_stdout
            with redirect_stdout(io.StringIO()):
                dl_classify.main(["--help"])
        self.assertEqual(cm.exception.code, 0)

    # 19b: narrative prose with "then" does not make a single-event rule a correlation
    def test_prose_then_ignored(self):
        s = copy.deepcopy(G1)
        s.pop("type", None)
        s["behaviour"] += " The attacker then drops tooling and then moves laterally."
        self.assertEqual(dl_classify.classify(s)["type"], "events")

    # 19c: an ordered two-step sequence joined across two sources on one entity is a correlation
    def test_multi_source_sequence(self):
        q = ("| join a = (dataSource.name='SentinelOne' event.type='Process Creation' | columns endpoint.name, t1=timestamp), "
             "b = (dataSource.name='Windows Event Logs' winEventLog.id=1102 | columns endpoint.name, t2=timestamp) "
             "on endpoint.name | filter t2 > t1")
        s = {"query": q, "entities": [{"column": "endpoint.name", "kind": "host"}]}
        self.assertEqual(dl_classify.classify(s)["type"], "correlation")

    # 34: a firstSeen block without entitiesAndFields does not confirm First Seen
    def test_firstseen_needs_entities(self):
        s = {"title": "Admin tool starts", "behaviour": "A process starts.", "entities": [],
             "firstSeen": {"query": "dataSource.name = 'DetectionLab Golden' AND event.type = 'Process Creation'"}}
        self.assertNotEqual(dl_classify.classify(s)["type"], "uebafirstseen")
        s["firstSeen"]["entitiesAndFields"] = [["endpoint.name"], ["tgt.process.name"]]
        self.assertEqual(dl_classify.classify(s)["type"], "uebafirstseen")

    # 46: an override keeps the classifier's own choice and reason apart
    def test_override_separate(self):
        s = copy.deepcopy(G1)
        s["type"] = "scheduled"
        s["typeReason"] = "operator wants a count over a window"
        r = dl_classify.classify(s)
        self.assertEqual(r["type"], "scheduled")
        self.assertEqual(r["classified"]["type"], "events")
        self.assertEqual(r["override"]["reason"], "operator wants a count over a window")


class Seed(unittest.TestCase):
    # 10 and 22a: file names with these extensions are not domains
    def test_file_extensions_not_domains(self):
        evs = [{"x": f"stage2.{ext}"} for ext in ("bin", "cab", "dmp", "cpl", "ocx", "p7b", "scr", "jar")]
        self.assertEqual(dl_seed.guard(evs), [])

    # 22b and 47: .NET class names and event types are not domains; an allowed token is exempt
    def test_class_names_and_event_types(self):
        evs = [{"x": "System.Net.WebClient"}, {"x": "Net.WebClient"}, {"x": "user.authentication.sso"},
               {"x": "system.push.send_factor_verify_push"}, {"x": "user.mfa.factor.activate"}]
        self.assertEqual(dl_seed.guard(evs), [])
        self.assertTrue(dl_seed.guard([{"x": "dl-c2.badhost.io"}]))
        self.assertEqual(dl_seed.guard([{"x": "dl-c2.badhost.io"}], allow=["dl-c2.badhost.io"]), [])

    # 22c: starts_with, ends_with and matches in the offline evaluator
    def test_affix_operators(self):
        ev = {"tgt.file.path": "C:\\Users\\dl\\AppData\\x.exe"}
        self.assertTrue(dl_seed.matches("tgt.file.path ends_with:anycase '.EXE'", ev)[0])
        self.assertTrue(dl_seed.matches("tgt.file.path starts_with 'C:'", ev)[0])
        self.assertTrue(dl_seed.matches("tgt.file.path matches '(?i)appdata'", ev)[0])
        self.assertFalse(dl_seed.matches("tgt.file.path ends_with:matchcase '.EXE'", ev)[0])

    # 11 and 22d: rotation by offset and agents not in the account skipped
    def test_select_endpoints(self):
        eps = [{"device_agentid": str(i), "device_host": f"dl-h{i}"} for i in range(4)]
        out, rep, prob = dl_seed.select_endpoints(eps, {"data": [{"id": "1"}, {"id": "2"}, {"id": "3"}]}, 1)
        self.assertEqual([e["device_host"] for e in out], ["dl-h2", "dl-h3", "dl-h1"])
        self.assertEqual(rep["skippedNotInAgents"], 1)
        self.assertEqual(prob, [])

    # 48: with --account, endpoint rows whose agent belongs to another account are skipped
    def test_agents_other_account(self):
        eps = [{"device_agentid": str(i), "device_host": f"dl-h{i}"} for i in range(4)]
        agents = [{"id": "0", "accountId": "100"}, {"id": "1", "accountId": "100"}, {"id": "2", "accountId": "200"},
                  {"id": "3", "accountId": "200"}]
        out, rep, prob = dl_seed.select_endpoints(eps, agents, 0, account="100")
        self.assertEqual([e["device_host"] for e in out], ["dl-h0", "dl-h1"])
        self.assertEqual(rep["skippedOtherAccount"], 2)
        out, rep, _ = dl_seed.select_endpoints(eps, None, 0)
        self.assertIn("not checked against the account", rep["warning"])

    # 41: seeded events carry time = base + offset in epoch seconds
    def test_time_field(self):
        now_ns = 1_800_000_000 * 10**9
        s = dl_seed.seed(G3, "T0041", now_ns=now_ns)
        offs = {}
        for case in G3["test"]["positives"] + G3["test"]["negatives"]:
            for e in case["events"]:
                offs.setdefault(e.get("_offsetSeconds", 0), 0)
        for ev in s["events"]:
            self.assertIn("time", ev)
            self.assertIn(round(ev["time"] - 1_800_000_000), offs)
        self.assertTrue(any(ev["time"] != 1_800_000_000 for ev in s["events"]) or set(offs) == {0})

    # 41: the parser route line keeps its own time handling
    def test_parser_line_drops_time(self):
        line = json.loads(dl_seed._line({"a": 1, "time": 5.0, "timestamp": "5", "_route": "parser"}, parser=True))
        self.assertEqual(line, {"a": 1})


class Payload(unittest.TestCase):
    # 32: source credit in the description
    def test_source_credit(self):
        s = copy.deepcopy(G1)
        s["source"] = {"provider": "dai", "title": "T", "author": "Dl Example", "url": "https://example.com/r/1", "license": ""}
        out = dl_payload.build(s, "1", None)
        self.assertIn("Source: T, Dl Example, https://example.com/r/1, licence not stated", out["request"]["body"]["data"]["description"])

    # 21: a pipe inside a quoted regex is not a pipe
    def test_events_pipe_in_string(self):
        out = dl_payload.build(events_spec("dataSource.name='SentinelOne' tgt.process.cmdline matches 'a|b'"), "1", None)
        self.assertTrue(out["ok"], out["errors"])

    # 21: the enable body carries the account scope
    def test_enable_body_scope(self):
        out = dl_payload.build(copy.deepcopy(G1), "1", None)
        self.assertEqual(out["enable"]["body"]["filter"].get("accountIds"), ["1"])


class Plan(unittest.TestCase):
    def steps(self, spec, **kw):
        p = dl_prove_plan.plan(copy.deepcopy(spec), "T0009", "1", **kw)
        return p, {s["step"]: s for s in p["steps"]}

    # 9: alert listing passes the account scope
    def test_alert_scope(self):
        _, st = self.steps(G1)
        for k in ("quiet", "await_alert"):
            self.assertEqual(st[k]["args"]["scopeIds"], ["1"])
            self.assertEqual(st[k]["args"]["scopeType"], "ACCOUNT")

    # 8 and 30: activation caps and a budget computed from the steps
    def test_wait_active_and_budget(self):
        for spec, cap in ((G1, 20), (G3, 20), (G4, 30), (G2, 60)):
            p, st = self.steps(spec)
            self.assertEqual(st["wait_active"]["poll"]["maxMinutes"], cap)
            self.assertEqual(p["budgetMinutes"], dl_prove_plan.budget_minutes(p["steps"]))

    # 7: the preflight step fetches platform rules
    def test_preflight_fetches_platform_rules(self):
        _, st = self.steps(G1)
        self.assertIn("platform-rules", st["preflight_rules"]["also"]["args"]["path"])
        self.assertIn("severities", st["preflight_rules"]["also"]["args"]["params"])

    # 11 and 29: one seed command, reused by every resend
    def test_seed_command_reused(self):
        p, st = self.steps(G1, asset_offset=3)
        self.assertIn("--asset-offset 3", p["seedCommand"])
        self.assertEqual(st["seed"]["local"], p["seedCommand"])
        self.assertIn(p["seedCommand"], st["await_alert"]["resend"]["how"])

    # 48 and 49: the seed command names the account; --allow-unknown only when asked for, and on every resend
    def test_seed_command_account_and_allow_unknown(self):
        p, st = self.steps(G1)
        self.assertIn("--account 1", p["seedCommand"])
        self.assertNotIn("--allow-unknown", p["seedCommand"])
        self.assertIn("allow-unknown", st["seed"]["unknownChecks"])
        p, st = self.steps(G1, allow_unknown=True)
        self.assertIn("--allow-unknown", p["seedCommand"])
        self.assertIn(p["seedCommand"], st["await_alert"]["resend"]["how"])

    # 31: First Seen waits for the baseline to index
    def test_baseline_wait(self):
        _, st = self.steps(G4)
        self.assertIn("wait_baseline_indexed", st)

    # 24c: the query proof step says how the body runs with doubled backslashes
    def test_query_proof_note(self):
        _, st = self.steps(G1)
        self.assertIn("backslash", st["query_proof"]["note"])

    # 42: alert polls start at the enable time
    def test_poll_from_enable(self):
        _, st = self.steps(G2)
        self.assertEqual(st["quiet"]["args"]["startTime"], "<enabledAt>")
        self.assertEqual(st["await_alert"]["args"]["startTime"], "<enabledAt>")
        self.assertIn("enabledAt", st["enable"]["pass"])

    # 43: the count and proof windows cover the oldest seeded event plus the lookback
    def test_window_hours(self):
        s = copy.deepcopy(G1)
        s["test"]["negatives"][0]["events"][0]["_offsetSeconds"] = -5 * 3600
        _, st = self.steps(s)
        self.assertGreaterEqual(st["query_proof"]["args"]["hours"], 6)
        self.assertEqual(st["wait_indexed"]["args"]["hours"], st["query_proof"]["args"]["hours"])
        _, st = self.steps(G2)
        lookback = dl_prove_plan.proof_schedule(G2)["lookbackWindowMinutes"]
        self.assertGreaterEqual(st["query_proof"]["args"]["hours"] * 60, lookback + 60)  # the proof lookback plus an hour
        self.assertIn("lookback", st["query_proof"]["window"])


def alert(uid, title, typ="Windows desktop", t="2026-12-09T10:30:00Z", extra=""):
    return {"id": f"al-{uid}-{extra}", "title": title + extra, "detectedAt": t,
            "streamRecords": [{"finding_info.analytic.uid": "r1",
                               "resources": json.dumps([{"uid": uid, "name": "dl-host", "type": typ, "internal_uid": "as-" + uid}])}]}


def two_case_evidence(alerts):
    return {"tag": "T0039", "ruleId": "r1", "ruleActiveAt": "2026-12-09T10:00:00Z", "expectDevice": True,
            "expect": {"ruleType": "events", "positiveCases": 2,
                       "positivePrincipals": ["dl-T0039-p1@example.com", "dl-T0039-p2@example.com"],
                       "negativePrincipals": ["dl-T0039-n1@example.com"],
                       "caseIds": {"positive:one": ["dl-T0039-p1@example.com", "dl-a"],
                                   "positive:two": ["dl-T0039-p2@example.com", "dl-b"]}},
            "caseAssets": {"positive:one": {"name": "dl-a", "agentId": "901", "assetId": "as-901",
                                            "principal": "dl-T0039-p1@example.com"},
                           "positive:two": {"name": "dl-b", "agentId": "902", "assetId": "as-902",
                                            "principal": "dl-T0039-p2@example.com"}},
            "alerts": alerts, "cleanup": {"remaining": 0}}


class Score(unittest.TestCase):
    def check(self, sc, cid):
        return next(c for c in sc["checks"] if c["id"] == cid)

    # 39: two positive cases and one alert is not PROVEN
    def test_a3_every_positive_case(self):
        ev = two_case_evidence([alert("901", "DLTEST-T0039 rule ", extra="dl-T0039-p1@example.com")])
        sc = dl_prove_plan.score(ev)
        self.assertFalse(self.check(sc, "A3_positive_bound")["ok"])
        self.assertEqual(sc["verdict"], "FAILED")
        ev = two_case_evidence([alert("901", "DLTEST-T0039 rule ", extra="dl-T0039-p1@example.com"),
                                alert("902", "DLTEST-T0039 rule ", extra="dl-T0039-p2@example.com")])
        self.assertTrue(self.check(dl_prove_plan.score(ev), "A3_positive_bound")["ok"])

    # 24b: each alert must bind its own case's endpoint
    def test_e1_per_case(self):
        ev = two_case_evidence([alert("902", "DLTEST-T0039 rule ", extra="dl-T0039-p1@example.com"),
                                alert("901", "DLTEST-T0039 rule ", extra="dl-T0039-p2@example.com")])
        self.assertFalse(self.check(dl_prove_plan.score(ev), "E1_entity_bound")["ok"])

    # 28b: an id match passes E1 whatever the type string; the generic type is a note in the detail
    def test_e1_generic_type_on_id_match(self):
        ev = two_case_evidence([alert("901", "DLTEST-T0039 rule ", typ="device::other_device::unknown_device",
                                      extra="dl-T0039-p1@example.com"),
                                alert("902", "DLTEST-T0039 rule ", extra="dl-T0039-p2@example.com")])
        c = self.check(dl_prove_plan.score(ev), "E1_entity_bound")
        self.assertTrue(c["ok"])
        self.assertIn("generic type label", c["detail"])

    # a generic-typed resource whose uid is the case's agent id is the real asset, never unbound-identity
    def test_e1_agent_generic_type_not_identity(self):
        ev = two_case_evidence([alert("901", "DLTEST-T0039 rule ", typ="device::other_device::unknown_device",
                                      extra="dl-T0039-p1@example.com")])
        for v in ev["caseAssets"].values():
            v["principal"] = v.get("agentId")
        c = self.check(dl_prove_plan.score(ev), "E1_entity_bound")
        self.assertTrue(c["ok"])
        self.assertNotEqual(c.get("status"), "unbound-identity")

    # 44: a UPN bound to an Unknown Device placeholder is unbound-identity
    def test_e1_unbound_identity(self):
        ev = two_case_evidence([alert("dl-T0039-p1@example.com", "DLTEST-T0039 rule ", typ="Unknown Device",
                                      extra="dl-T0039-p1@example.com")])
        ev["expectDevice"] = False
        c = self.check(dl_prove_plan.score(ev), "E1_entity_bound")
        self.assertIsNone(c["ok"])
        self.assertEqual(c["status"], "unbound-identity")

    # 42: a scheduled alert before observed Active but after enable passes A2
    def test_a2_scheduled_from_enable(self):
        ev = two_case_evidence([alert("901", "DLTEST-T0039 rule ", t="2026-12-09T09:55:00Z", extra="dl-T0039-p1@example.com")])
        ev["expect"]["ruleType"] = "scheduled"
        ev["enabledAt"] = "2026-12-09T09:50:00Z"
        self.assertTrue(self.check(dl_prove_plan.score(ev), "A2_after_active")["ok"])
        ev["expect"]["ruleType"] = "events"
        self.assertFalse(self.check(dl_prove_plan.score(ev), "A2_after_active")["ok"])

    # 28a: an other-rule alert naming only a case endpoint is endpointAlertsInWindow, not collateral
    def test_collateral_split(self):
        ev = two_case_evidence([])
        ev["otherAlerts"] = [{"finding_info.uid": "o1", "finding_info.title": "Real alert", "finding_info.analytic.uid": "r9",
                              "resources": json.dumps([{"uid": "901", "name": "dl-a"}])},
                             {"finding_info.uid": "o2", "finding_info.title": "Other rule DLTEST-T0039",
                              "finding_info.analytic.uid": "r8", "resources": json.dumps([{"uid": "901", "name": "dl-a"}])}]
        out = dl_prove_plan.collateral(ev)
        self.assertEqual([a["uid"] for a in out["collateralAlerts"]], ["o2"])
        self.assertEqual([a["uid"] for a in out["endpointAlertsInWindow"]], ["o1"])


class Preflight(unittest.TestCase):
    PLATFORM = [{"id": "p1", "name": "Library rule on WEL", "status": "Active", "sources": ["Windows Event Logs"],
                 "queryType": "events", "severity": "High"},
                {"id": "p2", "name": "Disabled library rule", "status": "Disabled", "sources": ["Windows Event Logs"]},
                {"id": "p3", "name": "Library rule on another source", "status": "Active", "sources": ["AWS CloudTrail"]}]

    # 7 and 24a: platform rules on every source of a correlation, each with its basis
    def test_platform_overlap_every_source(self):
        r = dl_prove_plan.preflight(copy.deepcopy(G3), [], platform_rules=self.PLATFORM)
        ids = [x["id"] for x in r["overlappingPlatformRules"]]
        if "Windows Event Logs" in r["sources"]:
            self.assertEqual(ids, ["p1"])
            self.assertTrue(r["overlappingPlatformRules"][0]["matchedBy"])
        self.assertGreaterEqual(len(r["sources"]), 1)

    def test_custom_overlap_second_source(self):
        spec = {"type": "correlation", "entities": [], "correlation": {"subQueries": [
            {"query": "dataSource.name='SentinelOne' tgt.process.name='x'"},
            {"query": "dataSource.name='Windows Event Logs' winEventLog.id=1102"}]}}
        rules_ = [{"id": "c1", "name": "WEL rule", "status": "Active", "s1ql": "dataSource.name='Windows Event Logs' winEventLog.id=4625"}]
        r = dl_prove_plan.preflight(spec, rules_, platform_rules=[])
        self.assertEqual([x["id"] for x in r["overlappingRules"]], ["c1"])

    # 35: with no source literal, event types are the basis
    def test_event_type_basis(self):
        spec = {"type": "uebafirstseen", "entities": [], "firstSeen": {"query": "event.type = 'Process Creation'"}}
        rules_ = [{"id": "c2", "name": "Proc rule", "status": "Active", "s1ql": "event.type = 'Process Creation' AND x = 1"}]
        r = dl_prove_plan.preflight(spec, rules_, platform_rules=[])
        self.assertEqual([x["id"] for x in r["overlappingRules"]], ["c2"])
        self.assertIn("event.type", r["overlappingRules"][0]["matchedBy"])

    # 44: a UPN with no identity asset is warned about, against the identity inventory
    def test_upn_identity_check(self):
        spec = {"type": "scheduled", "query": "dataSource.name='DetectionLab Golden' | group n=count() by UserPrincipalName",
                "entities": [{"column": "UserPrincipalName", "kind": "user", "identifierType": "user_principal_name"}]}
        seed = {"caseAssets": {"positive:one": {"name": "dl-a", "principal": "dl-T0044-p1@example.com"}}}
        r = dl_prove_plan.preflight(spec, [], seed=seed, platform_rules=[], identities=[{"id": "i1", "name": "dl-other@example.com"}])
        self.assertTrue(any("no identity asset" in w and "unbound-identity" in w for w in r["warnings"]))
        r = dl_prove_plan.preflight(spec, [], seed=seed, platform_rules=[], identities=[{"id": "i1", "name": "dl-T0044-p1@example.com"}],
                                    allow_unverified_fields=True)  # an inline spec with no field check
        self.assertFalse(any("no identity asset" in w for w in r["warnings"]))
        self.assertTrue(r["ok"])


class Packet(unittest.TestCase):
    def spec(self):
        s = copy.deepcopy(G1)
        s["source"] = {"provider": "dai", "recordId": "rec-1", "title": "Source title", "author": "Dl Example",
                       "url": "https://example.com/r/1", "license": "", "language": "kql", "revisionId": "rev-9"}
        s["limitations"] = ["leg one fields are not on this tenant"]
        s["unresolved"] = ["translate the query"]
        return s

    # 12: L0 cites the source; attribution, limitations and unresolved are rendered; the query is UNTESTED without ids
    def test_attribution_and_untested(self):
        p = dl_packet.packet(self.spec())
        l0 = next(r for r in p["ledger"] if r["stage"] == "L0")
        self.assertIn("rec-1", l0["citation"])
        self.assertIn("https://example.com/r/1", l0["citation"])
        self.assertEqual(p["attribution"]["licence"], "not stated")
        self.assertEqual(p["attribution"]["revision"], "rev-9")
        self.assertTrue(p["queryStatus"].startswith("UNTESTED"))
        md = dl_packet.to_md(p)
        for part in ("## Attribution", "## Limitations", "## Unresolved", "UNTESTED"):
            self.assertIn(part, md)

    # 27 and 37: a certified packet marks L10 EXECUTED and lists caveats
    def test_certified_l10_and_caveats(self):
        score = {"tag": "T0012", "verdict": "PROVEN", "alertIds": ["al-1"], "unknown": [], "failed": [], "checks": [],
                 "evidenceKind": "simulated"}
        p = dl_packet.packet(self.spec(), score, {"queryProof": {"positiveRows": 1, "negativeRows": 0, "queryId": "q-1"}},
                             backtest={"days": 7, "historicalMatches": 0, "sourceEvents": 12, "citation": "q-2"})
        self.assertEqual(p["certification"], "CERTIFIED")
        l10 = next(r for r in p["ledger"] if r["stage"] == "L10")
        self.assertEqual(l10["status"], "EXECUTED")
        self.assertIn("al-1", l10["citation"])
        joined = " ".join(p["caveats"])
        for part in ("licence not stated", "under 100", "limitation:", "simulated"):
            self.assertIn(part, joined)
        self.assertTrue(p["queryStatus"].startswith("TESTED"))

    def test_not_certified_l10_pending(self):
        p = dl_packet.packet(self.spec())
        self.assertEqual(next(r for r in p["ledger"] if r["stage"] == "L10")["status"], "PENDING")

    # 45: a spec marked untested on real data says so
    def test_untested_on_real_data(self):
        s = self.spec()
        s["untestedOnRealData"] = True
        p = dl_packet.packet(s)
        self.assertEqual(p["realData"], "UNTESTED-ON-REAL-DATA")
        self.assertTrue(any("UNTESTED-ON-REAL-DATA" in c for c in p["caveats"]))


if __name__ == "__main__":
    unittest.main()
