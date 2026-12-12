"""Offline tests for the threat-hunter scripts. No network, no tenant.

The full pipeline runs on a synthetic registry and synthetic query results:
registry plan, compile, ingest through the post-mortem case, evaluate, DFIR
selection, Tier 2 compile and the report annexes. The CVE ranking runs on
synthetic findings shaped like the XSPM GraphQL nodes. Tenant tuning
(case.json hunt.overrides) and private packs (S1_HUNT_PACKS_DIR) are checked
end to end, because both change what a run hunts.

Needs the sdl-solutions skill beside this one (or S1_POSTMORTEM_DIR); the
pipeline tests skip without it.

Run:
    python3 -m unittest discover -s threat-hunter/tests
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
SCRIPTS = SKILL / "scripts"
sys.path.insert(0, str(SCRIPTS))
import cve_rank  # noqa: E402
import hunt_compile as hc  # noqa: E402

START, END = "2026-12-09T00:00:00Z", "2026-12-10T00:00:00Z"
HAVE_POSTMORTEM = (hc.POSTMORTEM / "storyline_case.py").is_file()


def run(script, *args, env=None):
    proc = subprocess.run([sys.executable, str(SCRIPTS / script), *map(str, args)], capture_output=True, text=True,
                          env={**os.environ, **(env or {})})
    return proc


def registry():
    common = {f: 1000 for f in [
        "endpoint.name", "src.process.name", "tgt.process.name", "src.process.parent.name", "src.process.cmdline",
        "tgt.process.cmdline", "src.process.user", "agent.uuid", "dst.ip.address", "dst.port.number", "src.ip.address",
        "event.dns.request", "tgt.file.path", "tgt.file.name", "registry.keyPath", "indicator.name",
        "src.process.storyline.id", "event.login.userName", "src.process.integrityLevel"]}
    types = {t: {"n": 1000, "fields": dict(common)} for t in [
        "Process Creation", "IP Connect", "DNS Resolved", "File Creation", "Registry Value Modified",
        "Behavioral Indicators", "Login", "Open Remote Process Handle", "Scheduled Task Register", "File Rename"]}
    return {"registry_version": "2026-12-09T00:00:00Z", "ttl_days": 30, "sources": {
        "SentinelOne": {"family": "endpoint", "discriminator": "event.type", "events": 10000, "types": types},
        "alert": {"family": None, "discriminator": "class_uid", "events": 10, "types": {}}}}


class LibraryTests(unittest.TestCase):
    def test_library_validates(self):
        lib = hc.load_library(pack_paths=[])
        self.assertEqual(hc.validate(lib), [])
        self.assertGreaterEqual(len(lib["hunts"]), 100)

    def test_literal_escaping_refuses_control_and_bidi_characters(self):
        self.assertIsNotNone(hc.value_problem("a\nb"))
        self.assertIsNotNone(hc.value_problem("a‮b"))
        self.assertIsNotNone(hc.value_problem("x" * 600))
        self.assertIsNone(hc.value_problem("powershell.exe"))
        self.assertNotIn("'", hc.literal("o'brien").strip("'").replace("\\'", ""))

    def test_override_problems_name_each_mistake(self):
        lib = hc.load_library(pack_paths=[])
        problems = hc.override_problems(lib, {
            "no_such_hunt": {},
            "ep_encoded_powershell": {"shape": {"kind": "match", "minCount": -1}, "disabled": True},
            "net_beaconing": {"bucketMinutes": 0, "severity": "urgent"},
            "ep_service_install": {"shape": [1]},
            "lat_remote_service_unc": {"shape": {"minBuckets": 1}}})
        text = "\n".join(problems)
        for needle in ("no such hunt", "shape.kind is not tunable", "shape.minCount must be a number >= 1",
                       "needs a reason", "bucketMinutes", "severity", "shape must be an object",
                       "shape.minBuckets must be a number >= 2"):
            self.assertIn(needle, text)

    def test_overrides_tune_disable_and_record(self):
        lib = hc.apply_overrides(hc.load_library(pack_paths=[]), {
            "net_beaconing": {"shape": {"maxCv": 0.3}, "bucketMinutes": 30, "reason": "updater cadence"},
            "ep_first_seen_process": {"disabled": True, "reason": "golden image churn"}})
        ids = {h["id"] for h in lib["hunts"]}
        self.assertNotIn("ep_first_seen_process", ids)
        beacon = next(h for h in lib["hunts"] if h["id"] == "net_beaconing")
        self.assertEqual(beacon["shape"]["maxCv"], 0.3)
        self.assertEqual(lib["tuned"]["net_beaconing"]["reason"], "updater cadence")
        self.assertEqual(lib["disabled"], [{"hunt": "ep_first_seen_process", "reason": "golden image churn"}])
        public = next(h for h in hc.load_library(pack_paths=[])["hunts"] if h["id"] == "net_beaconing")
        self.assertNotEqual(public["shape"].get("maxCv"), 0.3, "overrides must not leak into the shared library")

    def test_private_pack_adds_and_replaces_and_is_fingerprinted(self):
        with tempfile.TemporaryDirectory() as tmp:
            pack = Path(tmp) / "private"
            (pack / "hunts").mkdir(parents=True)
            base = next(h for h in hc.load_library(pack_paths=[])["hunts"] if h["id"] == "ep_encoded_powershell")
            added = {**base, "id": "priv_canary_tool", "title": "Canary tool execution"}
            hardened = {**base, "title": "Encoded PowerShell, hardened"}
            (pack / "hunts" / "p.json").write_text(json.dumps({"hunts": [added, hardened]}))
            lib = hc.load_library(pack_paths=[pack])
            self.assertEqual(hc.validate(lib), [])
            titles = {h["id"]: h["title"] for h in lib["hunts"]}
            self.assertEqual(titles["ep_encoded_powershell"], "Encoded PowerShell, hardened")
            self.assertIn("priv_canary_tool", titles)
            info = lib["privatePacks"][0]
            self.assertEqual(info["replaced"], ["ep_encoded_powershell"])
            self.assertEqual(len(info["sha256"]), 64)
            proc = run("hunt_compile.py", "validate", env={hc.PACKS_ENV: str(pack)})
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("private pack private", proc.stdout)
        proc = run("hunt_compile.py", "validate", env={hc.PACKS_ENV: "/definitely/not/here"})
        self.assertNotEqual(proc.returncode, 0)


class ScoringTests(unittest.TestCase):
    def test_prevalence_penalty_and_intel_points(self):
        import hunt_eval
        def hit(hunt, entity, **extra):
            return {"hunt": hunt, "entityType": "host", "entity": entity, "severity": "high", "family": "endpoint",
                    **extra}
        hits = [hit("wide", f"h{i}") for i in range(25)] + [hit("narrow", "h0"), hit("cve_hunt", "srv1", intel=15)]
        hunt_eval.score_hits(hits, set())
        wide = hits[1]
        self.assertEqual(wide["scoreParts"]["prevalence"], -30)
        self.assertEqual(wide["score"], 45 - 30)
        self.assertNotIn("prevalence", hits[-2]["scoreParts"])
        self.assertEqual(hits[-1]["scoreParts"]["intel"], 15)
        self.assertEqual(hits[-1]["score"], 60)
        self.assertEqual(hunt_eval.intel_points({"intel": {"srv1": 15}}, "SRV1.corp.example"), 15)
        self.assertEqual(hunt_eval.intel_points({"intel": {"srv1": 15}}, "other"), 0)


class CveRankTests(unittest.TestCase):
    @staticmethod
    def node(cve, asset, software="Windows 11 Pro", title="Windows Kernel Elevation of Privilege Vulnerability",
             epss=0.1, exploited=False, maturity=None, risk=5.0):
        return {"id": f"f-{cve}-{asset}", "name": title, "severity": "HIGH", "status": "NEW",
                "detectedAt": "2026-12-09T01:00:00Z", "product": "Vulnerability Management", "vendor": "Scanner",
                "asset": {"id": f"a-{asset}", "name": asset, "type": "Windows desktop"},
                "cve": {"id": cve, "epssScore": epss, "exploitedInTheWild": exploited, "exploitMaturity": maturity,
                        "riskScore": risk, "nvdBaseScore": 7.0},
                "software": {"name": software, "version": "1", "fixVersion": "kb1", "vendor": "Microsoft"}}

    def test_open_filter_keeps_risk_accepted_findings(self):
        bodies = cve_rank.requests()
        first = bodies[0]["body"]["variables"]["filters"][0]
        self.assertEqual(first, {"fieldId": "status", "stringIn": {"values": ["RESOLVED", "SUPPRESSED"]}, "isNegated": True})
        self.assertEqual([b["name"] for b in bodies][:2], ["kev", "exploited"])
        self.assertNotIn("kevAvailable", bodies[0]["body"]["query"])

    def test_priorities_and_playbooks(self):
        books = hc.load_library(pack_paths=[])["playbooks"]
        kev = [self.node("CVE-2024-11111", "ws-1")]
        findings = [*kev, self.node("CVE-2024-22222", "ws-2", software="Google Chrome", title="Type confusion in V8", epss=0.9),
                    self.node("CVE-2024-33333", "ws-3", software="Notepad++", title="Buffer overflow", maturity="PROOF_OF_CONCEPT")]
        result = cve_rank.rank(findings, kev, None, None, books)
        by = {r["cve"]: r for r in result["ranked"]}
        self.assertEqual(by["CVE-2024-11111"]["priority"], "P1")
        self.assertIn("windows_privilege_escalation", by["CVE-2024-11111"]["playbooks"])
        self.assertFalse(by["CVE-2024-11111"]["newlyKev"], "nothing is new on the first run")
        self.assertEqual(by["CVE-2024-22222"]["priority"], "P2")
        self.assertIn("browser", by["CVE-2024-22222"]["playbooks"])
        self.assertIn("CVE-2024-33333", [r["cve"] for r in result["watch"]])
        self.assertNotIn("Scanner", json.dumps(by["CVE-2024-11111"]["softwareVendors"]))

        lib = hc.load_library(pack_paths=[])
        targets, _ = cve_rank.targets(result, registry(), lib, {"P1", "P2"})
        self.assertTrue(targets)
        intel = {}
        for t in targets:
            for host, points in t["intel"].items():
                intel[host] = max(intel.get(host, 0), points)
        self.assertEqual(intel.get("ws-1"), cve_rank.INTEL_KEV)
        self.assertEqual(intel.get("ws-2"), cve_rank.INTEL_CRITICAL)


@unittest.skipUnless(HAVE_POSTMORTEM, "sdl-solutions post-mortem scripts not installed beside threat-hunter")
class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.case = Path(self.tmp.name) / "case"
        proc = subprocess.run([sys.executable, str(hc.POSTMORTEM / "storyline_case.py"), "init", str(self.case),
                               "--org", "Example Org", "--start", START, "--end", END, "--unscoped",
                               "--report-type", "hunt"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.reg = Path(self.tmp.name) / "registry.json"
        self.reg.write_text(json.dumps(registry()))

    def tearDown(self):
        self.tmp.cleanup()

    def ok(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        return proc

    def test_full_pipeline_with_tenant_tuning(self):
        case_json = self.case / "case.json"
        case = json.loads(case_json.read_text())
        case["hunt"] = {"overrides": {"ep_first_seen_process": {"disabled": True, "reason": "golden image churn"}}}
        case_json.write_text(json.dumps(case))
        hunt_dir = self.case / "analysis" / "hunt"

        self.ok(run("hunt_compile.py", "registry-plan", "--case-dir", self.case, "--sources", "SentinelOne,alert"))
        probe = json.loads((hunt_dir / "plan_registry.json").read_text())
        self.assertIn("tag != 'logVolume'", probe["items"][0]["arguments"]["query"])
        self.assertEqual(probe["skipped"][0]["source"], "alert")

        self.ok(run("hunt_compile.py", "compile", "--case-dir", self.case, "--registry", self.reg, "--tier", "full"))
        plan = json.loads((hunt_dir / "plan_tierfull.json").read_text())
        self.assertTrue(plan["items"])
        for item in plan["items"]:
            query = item["arguments"]["query"]
            self.assertTrue(query.startswith("dataSource.name = 'SentinelOne' and tag != 'logVolume'"), query[:120])
            self.assertIn("| limit", query)
            self.assertNotIn("savelookup", query)
        reasons = [s["reason"] for s in plan["skipped"] if s["hunt"] == "ep_first_seen_process"]
        self.assertEqual(reasons, ["disabled for this tenant: golden image churn"])

        for item in plan["items"]:
            if item["shape"]["kind"] == "first_seen":
                self.assertIn("| sort -first |", item["arguments"]["query"])
        # A multi-leg hunt (not fail_then_success) that matches only on its LAST leg must still hit.
        legs_of = {}
        for item in plan["items"]:
            if item["shape"]["kind"] != "fail_then_success":
                legs_of.setdefault(item["hunt"], []).append(item)
        multi = next(items for items in legs_of.values() if len({i["leg"] for i in items}) > 1)
        last_leg = multi[-1]
        hit_items = plan["items"][:3] + [last_leg]
        for item in plan["items"]:
            rows = []
            if item in hit_items:
                row = {field: f"val-{role}" for role, field in item["keys"].items()}
                row.update({"n": 25, "first": 1765238400000000000, "last": 1765242000000000000})
                if "tb" in item["arguments"]["query"]:
                    row["tb"] = 1
                rows = [row]
            path = Path(item["inputFile"])
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"rows": rows, "matchCount": len(rows),
                                        "startTime": item["arguments"]["startTime"], "endTime": item["arguments"]["endTime"]}))
        self.ok(run("hunt_eval.py", "ingest", "--case-dir", self.case, "--plan", hunt_dir / "plan_tierfull.json"))
        log = (self.case / "raw" / "pq_log.jsonl").read_text().splitlines()
        self.assertEqual(len(log), len(plan["items"]))
        self.ok(run("hunt_eval.py", "evaluate", "--case-dir", self.case, "--plan", hunt_dir / "plan_tierfull.json",
                    "--registry", self.reg))
        hits = json.loads((hunt_dir / "hits_tierfull.json").read_text())
        self.assertTrue(hits["hits"])
        self.assertTrue(all(h["fingerprint"].startswith("hf_") for h in hits["hits"]))
        self.assertIn(last_leg["label"], {h["label"] for h in hits["hits"]})

        # Suppressing an entity group (hg_) suppresses its hits; an expired suppression does not.
        group = hits["groups"][0]
        state = self.case / "state.json"
        state.write_text(json.dumps({"suppressions": [
            {"fingerprint": group["group"], "reason": "test"},
            {"fingerprint": hits["groups"][-1]["group"], "reason": "expired", "until": "2020-01-01T00:00:00Z"}]}))
        self.ok(run("hunt_eval.py", "evaluate", "--case-dir", self.case, "--plan", hunt_dir / "plan_tierfull.json",
                    "--registry", self.reg, "--state", state))
        again = json.loads((hunt_dir / "hits_tierfull.json").read_text())
        status = {h["fingerprint"]: h["status"] for h in again["hits"]}
        self.assertTrue(all(status[fp] == "suppressed" for fp in group["hits"]))
        if len(hits["groups"]) > 1:
            self.assertTrue(all(status[fp] != "suppressed" for fp in hits["groups"][-1]["hits"]))
        state.unlink()
        self.ok(run("hunt_eval.py", "evaluate", "--case-dir", self.case, "--plan", hunt_dir / "plan_tierfull.json",
                    "--registry", self.reg))

        # A named Tier 1 plan sits beside the unnamed one.
        targets = hunt_dir / "t1.json"
        targets.write_text(json.dumps([{"hunt": hit_items[0]["hunt"], "source": "SentinelOne", "role": "host",
                                        "values": ["val-host"], "cves": ["CVE-2024-11111"],
                                        "intel": {"val-host": 15}}]))
        self.ok(run("hunt_compile.py", "compile", "--case-dir", self.case, "--registry", self.reg, "--tier", "1",
                    "--targets", targets, "--name", "cve"))
        self.assertTrue((hunt_dir / "plan_tier1_cve.json").is_file())
        cve_plan = json.loads((hunt_dir / "plan_tier1_cve.json").read_text())
        self.assertEqual(cve_plan["name"], "cve")
        self.assertTrue(cve_plan["items"])
        self.assertTrue(all(i["intel"] == {"val-host": 15} for i in cve_plan["items"]))

        self.ok(run("dfir_select.py", "--case-dir", self.case, "--trigger", "val-host"))
        self.ok(run("hunt_compile.py", "compile", "--case-dir", self.case, "--registry", self.reg, "--tier", "2",
                    "--targets", hunt_dir / "tier2_targets.json"))
        self.ok(run("hunt_report.py", "annexes", "--case-dir", self.case, "--registry", self.reg))
        coverage = (self.case / "report" / "src" / "annex_hunt_coverage.md").read_text()
        self.assertIn("## Tenant tuning", coverage)
        self.assertIn("golden image churn", coverage)
        self.assertIn("## Blind spots", coverage)


if __name__ == "__main__":
    unittest.main()
