"""The discovery gate: a rule's field names must be read off the tenant (schema cache, powerquery_schema_discover, or
the source's parser) and shown to hold data before a payload is built or a proof is planned. Offline; no tenant.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import contextlib
import copy
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import dl_intake  # noqa: E402
import dl_lint  # noqa: E402
import dl_packet  # noqa: E402
import dl_payload  # noqa: E402
import dl_prove_plan  # noqa: E402
import dl_seed  # noqa: E402
from dl_common import FIELD_GATE_OVERRIDE, field_basis_hash, field_gate  # noqa: E402

FIX = os.path.join(HERE, "fixtures")
CACHE = os.path.join(FIX, "golden_schema_cache.json")
PROBE = os.path.join(FIX, "golden_probe.json")
G1_PATH = os.path.join(SKILL, "assets", "golden", "g1_events_defender_disabled.json")
G2_PATH = os.path.join(SKILL, "assets", "golden", "g2_scheduled_password_spray.json")


def _load(p):
    with open(p) as fh:
        return json.load(fh)


def _run(fn, argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(argv)
    return rc, json.loads(buf.getvalue())


def codes(gate):
    return {f["rule"] for f in gate["findings"]}


class Gate(unittest.TestCase):
    def setUp(self):
        self.g1 = _load(G1_PATH)

    def test_goldens_pass(self):
        for p in (G1_PATH, G2_PATH):
            self.assertEqual(field_gate(_load(p))["status"], "ok", p)

    def test_no_field_check(self):
        s = copy.deepcopy(self.g1)
        del s["fieldCheck"]
        g = field_gate(s)
        self.assertFalse(g["ok"])
        self.assertEqual(g["status"], "E_FIELDS_UNDISCOVERED")

    def test_query_edit_makes_it_stale(self):
        s = copy.deepcopy(self.g1)
        s["query"] = s["query"] + " endpoint.name = *"
        self.assertIn("E_FIELDCHECK_STALE", codes(field_gate(s)))

    def test_entity_edit_makes_it_stale(self):
        s = copy.deepcopy(self.g1)
        s["entities"] = [{"column": "made.up.column", "kind": "host"}]
        self.assertIn("E_FIELDCHECK_STALE", codes(field_gate(s)))

    def test_hand_typed_list_is_assumed(self):
        s = copy.deepcopy(self.g1)
        s["fieldCheck"]["provenance"]["origin"] = "list"
        self.assertIn("E_FIELDS_ASSUMED", codes(field_gate(s)))

    def test_missing_field(self):
        s = copy.deepcopy(self.g1)
        s["fieldCheck"]["missing"] = ["src.process.user"]
        self.assertIn("E_FIELDS_MISSING", codes(field_gate(s)))

    def test_unprobed_and_empty(self):
        s = copy.deepcopy(self.g1)
        del s["fieldCheck"]["population"]
        self.assertIn("E_FIELDS_UNPROBED", codes(field_gate(s)))
        s["fieldCheck"]["population"] = {"DetectionLab Golden": {"__total__": 50, "src.process.user": 5}}
        g = field_gate(s)  # the other fields the rule reads have no count
        self.assertIn("E_FIELDS_UNPROBED", codes(g))
        self.assertIn("tgt.process.cmdline", g["findings"][0]["message"])
        pop = copy.deepcopy(self.g1["fieldCheck"]["population"])
        pop["DetectionLab Golden"]["src.process.user"] = 0
        s["fieldCheck"]["population"] = pop
        g = field_gate(s)
        self.assertEqual(codes(g), {"E_FIELDS_NO_DATA"})
        self.assertIn("src.process.user", g["findings"][0]["message"])

    def test_probe_of_another_source_does_not_count(self):
        s = copy.deepcopy(self.g1)
        s["fieldCheck"]["population"] = {"Other": {"__total__": 5}}
        self.assertIn("E_FIELDS_UNPROBED", codes(field_gate(s)))

    def test_empty_source_has_no_data(self):
        s = copy.deepcopy(self.g1)
        s["fieldCheck"]["population"]["DetectionLab Golden"]["__total__"] = 0
        self.assertIn("E_FIELDS_NO_DATA", codes(field_gate(s)))

    def test_non_numeric_count_is_unprobed(self):
        s = copy.deepcopy(self.g1)
        s["fieldCheck"]["population"]["DetectionLab Golden"]["event.type"] = "abc"
        self.assertIn("E_FIELDS_UNPROBED", codes(field_gate(s)))

    def test_hand_written_check_does_not_pass(self):
        s = copy.deepcopy(self.g1)
        s["fieldCheck"].update({"ok": False, "fieldsUsed": [], "missing": []})
        self.assertTrue({"E_FIELDCHECK_INVALID", "E_FIELDCHECK_STALE"} <= codes(field_gate(s)))
        s = copy.deepcopy(self.g1)
        del s["fieldCheck"]["schemaFields"]
        self.assertIn("E_FIELDCHECK_INVALID", codes(field_gate(s)))
        s = copy.deepcopy(self.g1)
        s["fieldCheck"]["schemaFields"] = {"DetectionLab Golden": ["event.type"]}
        self.assertIn("E_FIELDS_MISSING", codes(field_gate(s)))

    def test_untested_source_warns_instead(self):
        s = copy.deepcopy(self.g1)
        del s["fieldCheck"]["population"]
        s["untestedOnRealData"] = True
        self.assertIn("E_FIELDCHECK_STALE", codes(field_gate(s)))  # the flag is part of the checked basis
        s["fieldCheck"]["queryHash"] = field_basis_hash(s)
        g = field_gate(s)
        self.assertTrue(g["ok"])
        self.assertIn("W_UNTESTED_ON_REAL_DATA", codes(g))
        s["fieldCheck"]["provenance"]["origin"] = "list"  # untested does not excuse an assumed field list
        self.assertFalse(field_gate(s)["ok"])


class Intake(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.spec = os.path.join(self.tmp, "spec.json")
        s = _load(G2_PATH)
        del s["fieldCheck"]
        with open(self.spec, "w") as fh:
            json.dump(s, fh)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_probe_excludes_metering_and_proof_events(self):
        rc, out = _run(dl_intake.main, ["probe", self.spec])
        self.assertEqual(rc, 0)
        self.assertEqual(out["sources"], ["DetectionLab Golden"])
        for p in out["probes"]:
            self.assertIn("tag != 'logVolume'", p["query"])
            self.assertIn("!(dtest_run = *)", p["query"])
            self.assertTrue(p["query"].endswith("| group n=count()"))
        fields = {p["field"] for p in out["probes"]}
        self.assertTrue({"__total__", "actor.user.name", "src.ip.address"} <= fields)

    def test_write_stamps_and_gates(self):
        rc, out = _run(dl_intake.main, ["coverage", self.spec, "--schema", CACHE, "--probe", PROBE, "--write"])
        self.assertEqual(rc, 0)
        self.assertTrue(out["gate"]["ok"])
        fc = _load(self.spec)["fieldCheck"]
        self.assertEqual(fc["provenance"]["origin"], "cache")
        self.assertEqual(fc["queryHash"], field_basis_hash(_load(self.spec)))
        self.assertIn("DetectionLab Golden", fc["schemaFields"])

    def test_write_without_probe_fails_the_gate(self):
        rc, out = _run(dl_intake.main, ["coverage", self.spec, "--schema", CACHE, "--write"])
        self.assertEqual(rc, 1)
        self.assertEqual(out["gate"]["status"], "E_FIELDS_UNPROBED")

    def test_plain_list_is_not_discovery(self):
        lst = os.path.join(self.tmp, "fields.json")
        with open(lst, "w") as fh:
            json.dump(_load(CACHE)["schemas"]["DetectionLab Golden"], fh)
        rc, out = _run(dl_intake.main, ["coverage", self.spec, "--schema", lst, "--source", "DetectionLab Golden",
                                        "--probe", PROBE, "--write"])
        self.assertEqual(rc, 1)
        self.assertEqual(out["gate"]["status"], "E_FIELDS_ASSUMED")
        rc, out = _run(dl_intake.main, ["coverage", self.spec, "--schema", lst, "--source", "DetectionLab Golden",
                                        "--origin", "parser", "--probe", PROBE, "--write"])
        self.assertEqual(rc, 0)  # a list read from the source's own parser file is discovery


class Consumers(unittest.TestCase):
    def setUp(self):
        self.g1 = _load(G1_PATH)
        self.bare = copy.deepcopy(self.g1)
        del self.bare["fieldCheck"]

    def test_payload_refuses_then_override_is_recorded(self):
        tmp = tempfile.mkdtemp()
        try:
            p = os.path.join(tmp, "s.json")
            with open(p, "w") as fh:
                json.dump(self.bare, fh)
            rc, out = _run(dl_payload.main, [p, "--proof-tag", "T0001"])
            self.assertNotEqual(rc, 0)
            self.assertFalse(out["ok"])
            self.assertNotIn("request", out)
            self.assertEqual(out["fieldGate"]["status"], "E_FIELDS_UNDISCOVERED")
            rc, out = _run(dl_payload.main, [p, "--proof-tag", "T0001", FIELD_GATE_OVERRIDE])
            self.assertTrue(out["fieldGate"]["overridden"])
            self.assertIn("request", out)
        finally:
            shutil.rmtree(tmp)

    def test_plan_blocks_and_records(self):
        p = dl_prove_plan.plan(self.bare, "T0001", "1")
        self.assertFalse(p["ok"])
        self.assertTrue(any("E_FIELDS_UNDISCOVERED" in b for b in p["blockers"]))
        p = dl_prove_plan.plan(self.g1, "T0001", "1")
        self.assertEqual(p["evidence"]["fieldGate"]["status"], "ok")
        self.assertFalse(p["evidence"]["fieldGate"]["overridden"])

    def test_score_check(self):
        f1 = lambda ev: next(c for c in dl_prove_plan.score(ev)["checks"] if c["id"] == "F1_fields_discovered")["ok"]
        base = {"tag": "T0001", "alerts": [], "cleanup": {"remaining": 0}}
        self.assertIsNone(f1(base))
        self.assertTrue(f1(dict(base, fieldGate={"status": "ok", "overridden": False})))
        self.assertIsNone(f1(dict(base, fieldGate={"status": "E_FIELDS_UNDISCOVERED", "overridden": True})))

    def test_packet_ledger_and_certification(self):
        p = dl_packet.packet(self.g1)
        self.assertEqual(next(r for r in p["ledger"] if r["stage"] == "L2")["status"], "EXECUTED")
        score = {"tag": "T0001", "verdict": "PROVEN", "alertIds": ["a1"], "unknown": [], "failed": [], "checks": [],
                 "evidenceKind": "simulated"}
        ev = {"queryProof": {"positiveRows": 1, "negativeRows": 0, "queryId": "q-1"}}
        self.assertNotEqual(dl_packet.packet(self.bare, score, ev)["certification"], "CERTIFIED")

    def test_lint_warns(self):
        self.assertIn("W_FIELDS_UNVERIFIED", {f["rule"] for f in dl_lint.lint_spec(self.bare, None)})
        self.assertNotIn("W_FIELDS_UNVERIFIED", {f["rule"] for f in dl_lint.lint_spec(self.g1, None)})

    def test_seed_flags_fields_the_source_lacks(self):
        self.assertEqual(dl_seed.seed(self.g1, "T0001", now_ns=1)["fieldsOffSchema"], [])
        s = copy.deepcopy(self.g1)
        s["test"]["positives"][0]["events"][0]["invented.field"] = "x"
        self.assertEqual(dl_seed.seed(s, "T0001", now_ns=1)["fieldsOffSchema"], ["invented.field"])
        self.assertIsNone(dl_seed.seed(self.bare, "T0001", now_ns=1)["fieldsOffSchema"])


if __name__ == "__main__":
    unittest.main()
