"""SDL monitor migration (dl_intake.py monitors) and the co-occurrence probe. Offline; synthetic fixtures only.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import contextlib
import copy
import io
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import dl_intake  # noqa: E402
import dl_monitors  # noqa: E402
import dl_payload  # noqa: E402
from dl_common import TOGETHER_PREFIX, field_gate  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "monitors_sample.hjson")
G3 = os.path.join(SKILL, "assets", "golden", "g3_correlation_disable_then_clear.json")


def _run(fn, argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(argv)
    return rc, json.loads(buf.getvalue())


class Relaxed(unittest.TestCase):
    def test_hjson_subset(self):
        v = dl_monitors.parse_relaxed("// c\n{ a: 1, 'b': 'x\\'y', /* c */ c: [1, 2,], d: true, # c\n }")
        self.assertEqual(v, {"a": 1, "b": "x'y", "c": [1, 2], "d": True})

    def test_quoteless_value_is_refused(self):
        with self.assertRaises(ValueError):
            dl_monitors.parse_relaxed("{ a: hello }")

    def test_minutes(self):
        self.assertEqual(dl_monitors.minutes("20 minutes"), 20)
        self.assertEqual(dl_monitors.minutes("1h"), 60)
        self.assertEqual(dl_monitors.minutes("2 days"), 2880)
        self.assertEqual(dl_monitors.minutes(15), 15)
        self.assertIsNone(dl_monitors.minutes("soon"))
        self.assertIsNone(dl_monitors.minutes(None))


class Convert(unittest.TestCase):
    def setUp(self):
        rc, self.out = _run(dl_intake.main, ["monitors", FIX])
        self.rc = rc
        self.rules = {f["rule"] for f in self.out["findings"]}
        self.by = {d["title"]: d for d in self.out["drafts"]}

    def test_counts_and_skips(self):
        self.assertEqual(self.rc, 0)
        self.assertEqual(sorted(self.by), ["auth_spray", "noisy"])
        self.assertTrue({"I_SKIPPED_LOOKUP", "I_SKIPPED_COLLECTOR"} <= self.rules)

    def test_scheduled_keeps_query_and_config(self):
        d = self.by["auth_spray"]
        self.assertEqual(d["type"], "scheduled")
        self.assertEqual(d["query"], d["source"]["originalQuery"])
        self.assertEqual(d["scheduled"]["lookbackWindowMinutes"], 20)
        self.assertEqual(d["scheduled"]["runIntervalMinutes"], 5)  # from the file's top-level interval
        self.assertEqual(d["severity"], "High")
        m = d["source"]["monitor"]
        self.assertEqual((m["outputClass"], m["windowMinutes"]), ("pqAlert", 15))
        self.assertEqual(m["postAggregationFilters"], ["filter n > 20"])
        self.assertEqual(len(d["source"]["originalQuerySha256"]), 64)

    def test_window_shift_and_gap_are_reported(self):
        self.assertIn("W_WINDOW_SHIFT", self.rules)
        self.assertIn("W_COVERAGE_GAP", self.rules)  # 30-minute window, 60-minute interval
        self.assertTrue(any("window shift" in u for u in self.by["auth_spray"]["unresolved"]))

    def test_no_pipes_is_not_typed(self):
        d = self.by["noisy"]
        self.assertEqual(d["type"], "")
        self.assertNotIn("scheduled", d)
        self.assertEqual(d["severity"], "Medium")
        self.assertTrue(any("single-event" in u for u in d["unresolved"]))

    def test_no_interval_is_never_defaulted(self):
        obj = {"monitors": [{"type": "powerquery", "logAttributes": {"pqAlert": "x"},
                             "queries": [{"query": "a=1 | group n=count() by b", "startTime": "10m"}]}]}
        d = dl_monitors.monitors(obj)["drafts"][0]
        self.assertNotIn("runIntervalMinutes", d["scheduled"])
        self.assertTrue(any("executionIntervalMinutes" in u for u in d["unresolved"]))

    def test_draft_is_gated_until_fields_are_discovered(self):
        d = self.by["auth_spray"]
        self.assertEqual(field_gate(d)["status"], "E_FIELDS_UNDISCOVERED")
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(d, fh)
        try:
            rc, out = _run(dl_payload.main, [fh.name])
            self.assertFalse(out["ok"])
            self.assertNotIn("request", out)
        finally:
            os.unlink(fh.name)

    def test_sdl_get_file_envelope(self):
        import tempfile
        with open(FIX) as fh:
            content = fh.read()
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"path": "/monitors", "content": content}, fh)
        try:
            rc, out = _run(dl_intake.main, ["monitors", fh.name])
            self.assertEqual(out["count"], 2)
        finally:
            os.unlink(fh.name)

    def test_not_found_envelope_names_the_scope(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"status": "notFound", "scope": "123"}, fh)
        try:
            rc, out = _run(dl_intake.main, ["monitors", fh.name])
            self.assertEqual(rc, 1)
            self.assertEqual([f["rule"] for f in out["findings"]], ["E_MONITORS_NOT_FOUND"])
            self.assertIn("scope 123", out["findings"][0]["message"])
        finally:
            os.unlink(fh.name)

    def test_source_credit_is_the_tenant_monitor(self):
        d = self.by["auth_spray"]
        self.assertEqual(d["source"]["title"], "SDL monitor auth_spray")
        credit = dl_payload.source_credit(d)
        self.assertIn("SDL monitor auth_spray", credit)
        self.assertNotIn("not stated", credit)

    def test_one_minute_shift_is_singular(self):
        obj = {"executionIntervalMinutes": 5, "monitors": [{"type": "powerquery", "logAttributes": {"pqAlert": "x"},
               "queries": [{"query": "a=1 | group n=count() by b", "startTime": "15m", "endTime": "1m"}]}]}
        u = dl_monitors.monitors(obj)["drafts"][0]["unresolved"]
        self.assertTrue(any("ends 1 minute before" in x for x in u))


class Together(unittest.TestCase):
    def test_probe_and_warning(self):
        rc, out = _run(dl_intake.main, ["probe", G3])
        tog = [p for p in out["probes"] if p["field"].startswith(TOGETHER_PREFIX)]
        self.assertEqual(len(tog), 2)  # one per correlation sub-query
        self.assertIn("tgt.process.cmdline = * tgt.process.name = *", tog[1]["query"])
        with open(G3) as fh:
            spec = json.load(fh)
        s = copy.deepcopy(spec)
        src = next(iter(s["fieldCheck"]["population"]))
        s["fieldCheck"]["population"][src][tog[1]["field"]] = 0
        g = field_gate(s)
        self.assertTrue(g["ok"])  # advisory
        self.assertIn("W_FIELDS_NOT_TOGETHER", {f["rule"] for f in g["findings"]})


if __name__ == "__main__":
    unittest.main()
