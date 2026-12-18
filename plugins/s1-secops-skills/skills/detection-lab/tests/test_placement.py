"""Placement advice (dl_placement.py) and its packet wiring. Offline; synthetic figures only.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))
sys.path.insert(0, HERE)

import dl_packet  # noqa: E402
import dl_placement as P  # noqa: E402
import dl_prove_plan  # noqa: E402
import test_detection_lab as TDL  # noqa: E402

GOLDEN = TDL.GOLDEN
G1 = GOLDEN["g1_events_defender_disabled.json"]
G2 = GOLDEN["g2_scheduled_password_spray.json"]
G3 = GOLDEN["g3_correlation_disable_then_clear.json"]
G4 = GOLDEN["g4_firstseen_new_admin_tool.json"]


def bt(rate, **kw):
    b = {"days": 7, "sourceEvents": 50000, "historicalMatches": 700, "projectedNotificationsPerDay": rate, "citation": "q-1"}
    b.update(kw)
    return b


def _run(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = P.main(argv)
    out = buf.getvalue()
    return rc, json.loads(out) if out.strip() else None


class Tiers(unittest.TestCase):
    def test_unmeasured(self):
        self.assertEqual(P.advise(G1, None)["tier"], "UNMEASURED")
        self.assertEqual(P.advise(G1, bt(1, sourceEvents=99))["tier"], "UNMEASURED")
        self.assertEqual(P.advise(G1, bt(1, sourceEvents=None))["tier"], "UNMEASURED")
        self.assertEqual(P.advise(G1, bt(None))["tier"], "UNMEASURED")
        self.assertEqual(P.advise(G1, bt("lots"))["tier"], "UNMEASURED")

    def test_alert_within_budget(self):
        r = P.advise(G1, bt(2, historicalMatches=14))
        self.assertEqual(r["tier"], "ALERT")
        self.assertIn("fit the budget of 2", r["reason"])
        self.assertEqual(P.advise(G1, bt(0, historicalMatches=0))["tier"], "ALERT")

    def test_concentrated_noise_is_tuning(self):
        r = P.advise(G1, bt(20, entityMatches=[400, 200, 60, 10, 5], entityTotal=700))
        self.assertEqual(r["tier"], "ALERT_AFTER_TUNING")
        self.assertAlmostEqual(r["measured"]["topEntityShare"], 0.943, places=3)
        self.assertIn("estimate", r["reason"])

    def test_concentrated_but_residual_over_budget(self):
        # 80% share, but 20% of 50 per day is still 10 > 2: not a tuning fix
        r = P.advise(G1, bt(50, entityMatches=[300, 200, 60], entityTotal=700))
        self.assertEqual(r["tier"], "INVESTIGATION_AID")

    def test_spread_noise_moderate_is_correlation_signal(self):
        r = P.advise(G1, bt(8, entityMatches=[50, 40, 30], entityTotal=700))
        self.assertEqual(r["tier"], "CORRELATION_SIGNAL")
        homes = [h["home"] for h in r["homes"]]
        self.assertEqual(homes, ["correlation sub-query", "investigation pivot"])

    def test_correlation_already_goes_to_investigation_aid(self):
        r = P.advise(G3, bt(8))
        self.assertEqual(r["tier"], "INVESTIGATION_AID")
        self.assertIn("already a correlation", r["reason"])

    def test_very_noisy_is_investigation_aid_with_lookup(self):
        r = P.advise(G1, bt(100, distinctEntities=12, activeDays=7, entityMatches=[100, 90, 80], entityTotal=700))
        self.assertEqual(r["tier"], "INVESTIGATION_AID")
        homes = {h["home"]: h for h in r["homes"]}
        self.assertIn("context lookup", homes)
        self.assertIn("savelookup is refused in a scheduled body", homes["context lookup"]["next"])
        self.assertEqual(homes["investigation pivot"]["skill"], "sdl-dashboard")

    def test_no_lookup_when_population_not_stable(self):
        r = P.advise(G1, bt(100, distinctEntities=400, activeDays=7))
        self.assertNotIn("context lookup", [h["home"] for h in r["homes"]])
        r = P.advise(G1, bt(100, distinctEntities=5, activeDays=2))
        self.assertNotIn("context lookup", [h["home"] for h in r["homes"]])
        r = P.advise(G1, bt(100))
        self.assertTrue(any("activeDays not recorded" in n for n in r["notes"]))

    def test_missing_distribution_is_noted_not_assumed(self):
        r = P.advise(G1, bt(8))
        self.assertTrue(any("entityMatches not recorded" in n for n in r["notes"]))
        r = P.advise(G1, bt(20, entityMatches=[600, 50, 40]))
        self.assertTrue(any("entityTotal not recorded" in n for n in r["notes"]))

    def test_first_seen_note(self):
        self.assertTrue(any("First Seen" in n for n in P.advise(G4, bt(1))["notes"]))


class Units(unittest.TestCase):
    def test_no_entity_total_no_tuning(self):
        r = P.advise(G1, bt(20, entityMatches=[600, 50, 40]))
        self.assertNotEqual(r["tier"], "ALERT_AFTER_TUNING")
        self.assertTrue(any("entityTotal not recorded" in n for n in r["notes"]))

    def test_inconsistent_share_no_tuning(self):
        r = P.advise(G1, bt(20, entityMatches=[900, 500, 300], entityTotal=700))
        self.assertNotEqual(r["tier"], "ALERT_AFTER_TUNING")
        self.assertTrue(any("exceed entityTotal" in n for n in r["notes"]))
        self.assertNotIn("topEntityShare", r["measured"])

    def test_piped_needs_entity_as_group_key(self):
        conc = dict(entityMatches=[600, 50, 30], entityTotal=700)
        r = P.advise(G2, bt(20, **conc))  # src.ip.address is a group-by key of G2
        self.assertEqual(r["tier"], "ALERT_AFTER_TUNING")
        self.assertIn("proxy", r["reason"])
        other = copy.deepcopy(G2)
        other["entities"] = [{"column": "endpoint.name", "kind": "host", "role": "target"}]
        r = P.advise(other, bt(20, **conc))
        self.assertNotEqual(r["tier"], "ALERT_AFTER_TUNING")
        self.assertTrue(any("not a group-by key" in n for n in r["notes"]))

    def test_num(self):
        for v in (True, False, -1, float("nan"), float("inf"), "abc", None, [1]):
            self.assertIsNone(P._num(v), v)
        self.assertEqual(P._num("5"), 5.0)
        self.assertEqual(P.advise(G1, bt(True))["tier"], "UNMEASURED")
        self.assertEqual(P.advise(G1, bt(float("inf")))["tier"], "UNMEASURED")

    def test_lookup_notes_name_the_missing_field(self):
        r = P.advise(G1, bt(100, days=None, distinctEntities=5, activeDays=7))
        self.assertTrue(any(n.startswith("days not recorded") for n in r["notes"]))
        r = P.advise(G1, bt(100, distinctEntities=5, activeDays=30))
        self.assertTrue(any(n.startswith("inconsistent figures") for n in r["notes"]))
        self.assertNotIn("context lookup", [h["home"] for h in r["homes"]])
        self.assertIn("unrecorded number of days", P.advise(G1, bt(1, days=None))["reason"])
        self.assertIn("over 7 days", P.advise(G1, bt(1))["reason"])


class Budget(unittest.TestCase):
    def test_sources(self):
        self.assertEqual(P.advise(G1, bt(1))["budgetSource"].split(" ")[0], "default")
        s = dict(G1, alertBudgetPerDay=10)
        r = P.advise(s, bt(8))
        self.assertEqual((r["tier"], r["budgetSource"]), ("ALERT", "spec.alertBudgetPerDay"))
        r = P.advise(s, bt(8), budget=1)
        self.assertEqual((r["budgetPerDay"], r["budgetSource"]), (1.0, "--budget"))
        for bad in (0, -3, "5/day", True):
            r = P.advise(dict(G1, alertBudgetPerDay=bad), bt(1))
            self.assertTrue(r["budgetSource"].startswith("default"))
            self.assertTrue(any("alertBudgetPerDay" in n for n in r["notes"]), bad)
        for bad in (0, -1, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                P.advise(G1, bt(1), budget=bad)

    def test_cli_rejects_bad_budget_and_spec(self):
        with tempfile.TemporaryDirectory() as d:
            sp = os.path.join(d, "s.json")
            with open(sp, "w") as fh:
                json.dump(G1, fh)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(_run(["advise", sp, "--budget", "0"])[0], 2)
                self.assertEqual(_run(["advise", sp, "--budget", "inf"])[0], 2)
            bad = os.path.join(d, "bad.json")
            with open(bad, "w") as fh:
                json.dump([1], fh)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(_run(["advise", bad])[0], 1)
            rc, out = _run(["advise", sp])
            self.assertEqual((rc, out["tier"]), (0, "UNMEASURED"))


class Queries(unittest.TestCase):
    def test_pivot_filter_only(self):
        q = P.pivot("a = 'x' b = 'y'", "endpoint.name")
        self.assertEqual(q, "endpoint.name = '<entity value>' (a = 'x' b = 'y')")

    def test_pivot_piped_source_field_goes_first(self):
        q = P.pivot("a = 'x|y' | group n=count() by h", "h")
        self.assertEqual(q, "h = '<entity value>' (a = 'x|y') | group n=count() by h")
        # a trailing sort and limit then see only the entity's rows
        q = P.pivot("a='x' | group n=count() by src.process.user | sort -n | limit 20", "endpoint.name")
        self.assertTrue(q.startswith("endpoint.name = '<entity value>' (a='x') | group"))

    def test_pivot_defined_column_filtered_after_its_stage(self):
        q = P.pivot("a='x' | let host = lower(endpoint.name) | group n=count() by host | sort -n | limit 20", "host")
        self.assertEqual(q, "a='x' | let host = lower(endpoint.name) | filter host = '<entity value>' | group n=count() by host "
                            "| sort -n | limit 20")
        q = P.pivot("a='x' | group host = any(endpoint.name), n=count() by agent.uuid | limit 5", "host")
        self.assertEqual(q, "a='x' | group host = any(endpoint.name), n=count() by agent.uuid | filter host = '<entity value>' | limit 5")

    def test_pivot_without_initial_filter(self):
        self.assertIsNone(P.pivot("| union (a='x'), (b='y') | group n=count() by h", "h"))
        r = P.advise({"type": "scheduled", "query": "| union (a='x'), (b='y') | group n=count() by h",
                      "entities": [{"column": "h"}]}, bt(100))
        self.assertTrue(any("no initial filter" in n for n in r["notes"]))

    def test_distribution_events(self):
        r = P.distribution_queries(G1)
        self.assertTrue(r["ok"])
        self.assertEqual(r["unit"], "events")
        self.assertEqual([q["name"] for q in r["queries"]], ["entityMatches", "distinctEntities", "activeDays"])
        for q in r["queries"]:
            self.assertTrue(q["query"].startswith("!(dtest_run = *) ("))
        self.assertIn("entityTotal=sum(dl_n)", r["queries"][1]["query"])

    def test_distribution_scheduled_reads_input_filter(self):
        r = P.distribution_queries(G2)
        self.assertTrue(r["ok"])
        self.assertIn("proxy", r["unit"])
        head = G2["query"].split("|")[0].strip()
        for q in r["queries"]:
            self.assertEqual(q["query"].split(" | ")[0], f"!(dtest_run = *) ({head})")

    def test_distribution_refusals(self):
        self.assertFalse(P.distribution_queries(G3)["ok"])  # one spec per sub-query
        self.assertFalse(P.distribution_queries({"query": "a = 'b'"})["ok"])  # no entity
        self.assertFalse(P.distribution_queries({"entities": [{"column": "h"}]})["ok"])  # no query
        self.assertFalse(P.distribution_queries({"query": "| union (a='x'), (b='y') | group n=count() by h",
                                                 "entities": [{"column": "h"}]})["ok"])  # whole-tenant scan
        self.assertFalse(P.distribution_queries({"query": "a='x' | let h = lower(e) | group n=count() by h",
                                                 "entities": [{"column": "h"}]})["ok"])  # not a source field
        no_ent = copy.deepcopy(G1)
        no_ent["entities"] = []
        with tempfile.TemporaryDirectory() as d:
            sp = os.path.join(d, "s.json")
            with open(sp, "w") as fh:
                json.dump(no_ent, fh)
            self.assertEqual(_run(["queries", sp])[0], 1)


class PacketWiring(unittest.TestCase):
    def certified(self, backtest):
        ev = TDL.ProveAndPacket.evidence(TDL.ProveAndPacket())
        return dl_packet.packet(G1, dl_prove_plan.score(ev), ev, backtest=backtest)

    def test_noisy_rule_not_auto(self):
        p = self.certified(bt(100))
        self.assertEqual(p["certification"], "CERTIFIED")
        self.assertEqual(p["placement"]["tier"], "INVESTIGATION_AID")
        self.assertEqual(p["readiness"], "ASSISTED")
        self.assertTrue(any(c.startswith("placement INVESTIGATION_AID") for c in p["caveats"]))
        md = dl_packet.to_md(p)
        self.assertIn("## Placement", md)
        self.assertIn("<entity value>", md)

    def test_unmeasured_rule_not_auto(self):
        for b in (None, bt(None), bt(1, sourceEvents=10)):
            p = self.certified(b)
            self.assertEqual((p["certification"], p["placement"]["tier"], p["readiness"]), ("CERTIFIED", "UNMEASURED", "ASSISTED"))

    def test_quiet_rule_stays_auto(self):
        p = self.certified(bt(1, historicalMatches=7))
        self.assertEqual((p["placement"]["tier"], p["readiness"]), ("ALERT", "AUTO"))
        self.assertFalse(any(c.startswith("placement") for c in p["caveats"]))


if __name__ == "__main__":
    unittest.main()
