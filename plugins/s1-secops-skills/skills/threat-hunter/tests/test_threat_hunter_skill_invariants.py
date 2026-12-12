"""Structural tests for the `threat-hunter` skill. No network, no tenant.

What this skill must never lose:

1. Coverage. Every ATT&CK tactic a tenant's logs can show has at least one
   hunt, every technique id is live in the pinned catalogue, and the CVE
   playbooks name only hunts and DFIR queries that exist, with a fallback.
2. The verdict gate and evidence discipline. A hunt hit is a hypothesis: the
   SKILL.md keeps the confirmation rule and the hand-off to soc-investigator.
3. Read-only safety. Compiled hunts never carry a write command, the SKILL.md
   keeps the refusal handling, and the CVE requests are GraphQL `query`
   documents, never mutations.
4. The exploitable-CVE request keeps risk-accepted findings (the open filter
   negates RESOLVED and SUPPRESSED) and never asks for fields the API refuses.
5. Tenant tuning and private packs are documented where an operator reads.
6. Nothing tenant-specific ships: no lab or customer source names in roles.json.
7. The eval suite is gradable and keeps its refusal and no-fabrication cases.

Run:
    python3 -m unittest discover -s threat-hunter/tests
"""
from __future__ import annotations

import json
import pathlib
import re
import sys
import unittest

SKILL_DIR = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SKILL_DIR / "scripts"))
import cve_rank  # noqa: E402
import hunt_compile as hc  # noqa: E402

SKILL_MD = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
FLAT = " ".join(SKILL_MD.split())
LOGGED_TACTICS = {"TA0001", "TA0002", "TA0003", "TA0004", "TA0005", "TA0006", "TA0007", "TA0008", "TA0009",
                  "TA0010", "TA0011", "TA0040", "TA0043", "TA0112"}


class LibraryCoverage(unittest.TestCase):
    lib = hc.load_library(pack_paths=[])

    def test_library_is_valid(self):
        self.assertEqual(hc.validate(self.lib), [])

    def test_every_logged_tactic_has_hunts(self):
        tactics = {h["tactic"] for h in self.lib["hunts"]}
        self.assertEqual(LOGGED_TACTICS - tactics, set())

    def test_attack_catalogue_is_current(self):
        version = self.lib["catalogue"]["attack"]["version"]
        self.assertTrue(re.fullmatch(r"\d+\.\d+", version))
        names = {t["id"]: t["name"] for t in self.lib["catalogue"]["tactics"]}
        self.assertEqual(names.get("TA0005"), "Stealth")
        self.assertIn("TA0112", names)

    def test_playbooks_have_a_fallback_and_cover_the_big_classes(self):
        ids = {b["id"] for b in self.lib["playbooks"]}
        for needed in ("generic_exploitation", "edge_appliance", "public_web_app", "windows_privilege_escalation"):
            self.assertIn(needed, ids)

    def test_no_lab_or_tenant_source_names(self):
        overrides = set(self.lib["roles"].get("sourceOverrides", {}))
        self.assertNotIn("NimbusDeploy", overrides)
        text = (SKILL_DIR / "assets" / "roles.json").read_text(encoding="utf-8")
        self.assertNotIn("built_from", text)


class SafetyContracts(unittest.TestCase):
    def test_cve_requests_are_read_only_queries(self):
        for body in cve_rank.requests(since="2026-12-01T00:00:00Z"):
            query = body["body"]["query"]
            self.assertTrue(query.lstrip().startswith("query "), body["name"])
            self.assertNotIn("mutation", query)
            self.assertNotIn("kevAvailable", query)
            self.assertNotIn("epssPercentile", query)
            self.assertEqual(body["tool"], "s1_api_post")
            self.assertTrue(body["path"].endswith("/xspm/findings/vulnerabilities/graphql"))

    def test_open_filter_negates_closed_states(self):
        self.assertEqual(cve_rank.OPEN, {"fieldId": "status", "stringIn": {"values": ["RESOLVED", "SUPPRESSED"]},
                                         "isNegated": True})

    def test_skill_keeps_refusal_and_verdict_rules(self):
        for phrase in ("s1-secops-mcp is in read-only mode (S1_READ_ONLY).", "Do not retry",
                       "do not route around it", "Never enable write on the user's behalf", "--read-write",
                       "-ReadWrite", "credentials-status"):
            self.assertTrue(phrase in FLAT, f"SKILL.md lost: {phrase}")
        self.assertRegex(SKILL_MD, r"(?i)suspicious")
        self.assertIn("soc-investigator", SKILL_MD)

    def test_skill_documents_tuning_and_private_packs(self):
        self.assertIn("hunt.overrides", SKILL_MD)
        self.assertIn("S1_HUNT_PACKS_DIR", SKILL_MD)
        ops = (SKILL_DIR / "references" / "continuous-operation.md").read_text(encoding="utf-8")
        for key in sorted(hc.TUNABLE):
            self.assertIn(f"`{key}`", ops, f"tunable key {key} is undocumented")

    def test_references_named_in_skill_exist(self):
        for ref in re.findall(r"`(references/[\w.-]+\.md)`", SKILL_MD):
            self.assertTrue((SKILL_DIR / ref).is_file(), ref)

    def test_no_em_or_en_dashes(self):
        for path in [SKILL_DIR / "SKILL.md", *SKILL_DIR.glob("references/*.md"), *SKILL_DIR.glob("assets/**/*.json")]:
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, "[\u2013\u2014]", str(path.relative_to(SKILL_DIR)))


class EvalSuite(unittest.TestCase):
    def test_suite_is_gradable_and_keeps_its_guard_cases(self):
        suite = json.loads((SKILL_DIR / "evals" / "evals.json").read_text(encoding="utf-8"))
        self.assertEqual(suite["skill_name"], "threat-hunter")
        names = {c["name"] for c in suite["evals"]}
        for needed in ("read-only-refusal-is-not-routed-around", "no-findings-is-a-result-not-a-clean-bill",
                       "hunt-hit-is-a-hypothesis"):
            self.assertIn(needed, names)
        for case in suite["evals"]:
            self.assertTrue(case["assertions"], case["name"])


class TimeSlicing(unittest.TestCase):
    """Long windows are sliced only where the merge is exact."""

    def window(self, days):
        from datetime import datetime, timedelta, timezone
        end = datetime(2026, 12, 1, tzinfo=timezone.utc)
        return end - timedelta(days=days), end

    def test_mergeable_group_is_sliced_with_a_merge_spec(self):
        q = "dataSource.name='X' | group n=count(), first=min(timestamp), last=max(timestamp) by host, user | sort -n | limit 50"
        slices, merge = hc.slice_plan(q, *self.window(7))
        self.assertEqual(slices, 7)
        self.assertEqual(merge, {"keys": ["host", "user"], "sum": ["n"], "min": ["first"], "max": ["last"]})
        self.assertEqual(hc.slice_plan(q, *self.window(30))[0], hc.MAX_SLICES)

    def test_short_window_runs_whole(self):
        for days in (1, 2):
            self.assertEqual(hc.slice_plan("dataSource.name='X' | group n=count() by host", *self.window(days)), (1, None))

    def test_unmergeable_shapes_run_whole(self):
        for q in ("dataSource.name='X' | group n=estimate_distinct(user) by host",
                  "dataSource.name='X' | group n=count() by host | group hosts=count()",
                  "dataSource.name='X' | group n=count() by t=timebucket('1h')",
                  "dataSource.name='X' | group n=count() by host | filter n > 5",
                  "dataSource.name='X' | columns host, user | limit 100",
                  "dataSource.name='X' | group n=count() by host | top 5 n"):
            self.assertEqual(hc.slice_plan(q, *self.window(7)), (1, None), q)

    def test_pipes_inside_quotes_do_not_split(self):
        q = "dataSource.name='X' cmd contains 'a | group' | group n=count() by host"
        self.assertEqual(hc.slice_plan(q, *self.window(3))[0], 3)


if __name__ == "__main__":
    unittest.main()
