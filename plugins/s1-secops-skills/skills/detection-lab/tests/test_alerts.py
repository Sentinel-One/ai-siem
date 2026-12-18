"""Native-alert noise analysis (dl_alerts.py). Offline; synthetic alerts only.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import contextlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import dl_alerts as A  # noqa: E402

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
PCT = re.compile(r"\d+(\.\d+)?%")


def alert(i, minutes, title="Rule A", entity="host-1", verdict="FALSE_POSITIVE", status="RESOLVED", **kw):
    r = {"timestamp": (T0 + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "uid": f"u{i}",
         "title": title, "entity": entity, "verdict": verdict, "status": status}
    r.update(kw)
    return r


def texts(obj):
    """Every string in a nested object."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from texts(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from texts(v)


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def put(self, name, obj):
        p = os.path.join(self.dir, name)
        with open(p, "w") as fh:
            json.dump(obj, fh)
        return p

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = A.main(argv)
        o = out.getvalue()
        return rc, json.loads(o) if o.strip() else None, err.getvalue()

    def assert_denominators(self, r):
        for s in texts(r):
            if PCT.search(s):
                self.assertRegex(s, r"\d+(\.\d+)? of \d+(\.\d+)? ", f"percentage without a denominator: {s!r}")


class Queries(Base):
    NAMES = ("population", "perRule", "perEntity", "perDay", "perStatus", "perVerdict", "dedupKeyCount",
             "dailyRate", "alertRows")

    def check_common(self, r):
        self.assertEqual(r["schema"], "dl-alerts-queries/1")
        names = {q["name"] for q in r["queries"]}
        for n in self.NAMES:
            self.assertIn(n, names)
        for q in r["queries"]:
            self.assertEqual(q["status"], "UNTESTED")
            for bad in ("| head", "round(", "== null", "count_distinct", " desc", " asc", "[*]", "[0]"):
                self.assertNotIn(bad, q["query"])

    def test_inventory_default(self):
        rc, r, _ = self.run_cli(["queries", "--rule-title", "Synthetic rule", "--days", "14"])
        self.assertEqual(rc, 0)
        self.check_common(r)
        self.assertEqual(r["source"], "| datasource alerts")
        self.assertEqual(r["window"]["hours"], 336)
        self.assertEqual(r["fields"], {"title": "alertName", "uid": "id", "status": "status",
                                       "entity": "assetName", "verdict": "analystVerdict"})
        for q in r["queries"]:
            s = q["query"]
            self.assertTrue(s.startswith("| datasource alerts | filter detectedAt >= querystart() / 1000000 "
                                         "| filter !(alertName contains 'DLTEST-')"), s)
            self.assertIn("| filter alertName = 'Synthetic rule'", s)
            self.assertNotIn("dtest_run", s)
            self.assertNotIn("logVolume", s)
        q = {x["name"]: x["query"] for x in r["queries"]}
        self.assertIn("timebucket(detectedAt * 1000000, '1d')", q["perDay"])
        self.assertIn("columns time = detectedAt, title = alertName, uid = id, entity = assetName, "
                      "verdict = analystVerdict, status | sort -time", q["alertRows"])

    def test_stream_needs_fields(self):
        rc, r, _ = self.run_cli(["queries", "--source", "stream", "--entity-field", "endpoint.name",
                                 "--verdict-field", "analyst_verdict", "--rule-title", "Synthetic rule"])
        self.assertEqual(rc, 0)
        self.check_common(r)
        for q in r["queries"]:
            s = q["query"]
            self.assertTrue(s.startswith("dataSource.name='alert' tag != 'logVolume' !(dtest_run = *)"), s)
            self.assertIn("finding_info.title = 'Synthetic rule'", s)
        self.assertTrue(any("powerquery_schema_discover" in n for n in r["notes"]))
        rc, _, err = self.run_cli(["queries", "--source", "stream", "--verdict-field", "v"])
        self.assertEqual(rc, 2)
        self.assertIn("--entity-field", err)

    def test_arrays_and_bad_names_refused(self):
        rc, _, err = self.run_cli(["queries", "--entity-field", "resources[*].name"])
        self.assertEqual(rc, 2)
        self.assertIn("array", err)
        rc, _, _ = self.run_cli(["queries", "--entity-field", "e", "--verdict-field", "v; drop"])
        self.assertEqual(rc, 2)

    def test_title_literal_escaped(self):
        r = A.queries(rule_title="it's")
        self.assertIn("'it\\'s'", r["queries"][0]["query"])
        with self.assertRaises(ValueError):
            A.queries(rule_title="a\nb")


class Analyze(Base):
    def rows(self):
        rows = []
        # host-1 fires Rule A every 10 minutes for 2 hours on day 1: 12 alerts, 1 unique per 60-minute window pair
        for i in range(12):
            rows.append(alert(i, i * 10))
        rows.append(alert(20, 60 * 24 + 5, entity="host-2", verdict="TRUE_POSITIVE"))
        rows.append(alert(21, 60 * 24 * 2, title="Rule B", entity="host-3", verdict=None, status="NEW"))
        return rows

    def test_population_dedupe_and_denominators(self):
        rc, r, _ = self.run_cli(["analyze", self.put("a.json", {"rows": self.rows()}), "--dedupe-keys", "title,entity"])
        self.assertEqual(rc, 0)
        self.assertEqual(r["schema"], "dl-alerts-analysis/1")
        self.assertEqual(r["totalAlerts"], 14)
        self.assertEqual(r["uniqueAlerts"], 3)
        self.assertEqual(r["duplicates"]["text"], "11 of 14 alerts (78.6%)")
        self.assertEqual(r["duplicationRatio"]["ratio"], 4.67)
        self.assertEqual(r["topRules"][0]["value"], "Rule A")
        self.assertEqual(r["topRules"][0]["text"], "13 of 14 alerts (92.9%)")
        self.assertEqual(r["verdictClasses"]["true_positive"]["count"], 1)
        self.assertEqual(r["verdictClasses"]["unreviewed"]["count"], 1)
        self.assertEqual(r["rate"]["days"], 3)
        self.assertIn("14 alerts over 3 days", r["rate"]["text"])
        self.assert_denominators(r)

    def test_window_dedupe(self):
        r = A.analyze(self.rows(), ["title", "entity"], window_minutes=60, fields=A.Fields())
        # 12 alerts 10 minutes apart: anchors at 0 and 60 -> 2 unique, plus 2 other keys
        self.assertEqual(r["uniqueAlerts"], 4)
        r = A.analyze(self.rows(), ["title", "entity"], window_minutes=5)
        self.assertEqual(r["uniqueAlerts"], 14)

    def test_days_option_sets_denominator(self):
        r = A.analyze(self.rows(), ["title"], days=7)
        self.assertEqual(r["rate"]["alertsPerDay"], 2.0)
        self.assertIn("--days", r["rate"]["basis"])

    def test_columns_values_shape_and_epoch_times(self):
        rows = self.rows()
        names = ["time", "title", "entity", "verdict", "status", "uid"]
        vals = [[int((T0 + timedelta(minutes=i)).timestamp() * 1000), r["title"], r["entity"], r["verdict"],
                 r["status"], r["uid"]] for i, r in enumerate(rows)]
        rc, r, _ = self.run_cli(["analyze", self.put("a.json", {"columns": [{"name": n} for n in names], "values": vals}),
                                 "--dedupe-keys", "title,entity"])
        self.assertEqual(rc, 0)
        self.assertEqual(r["rate"]["datedAlerts"], 14)
        self.assertEqual(r["rate"]["perDay"][0]["day"], "2026-01-01")

    def test_bad_input(self):
        rc, _, err = self.run_cli(["analyze", self.put("a.json", {"rows": self.rows()}), "--dedupe-keys", "rule,host"])
        self.assertEqual(rc, 2)
        self.assertIn("absent from every row", err)
        rc, _, _ = self.run_cli(["analyze", self.put("e.json", {"rows": []}), "--dedupe-keys", "title"])
        self.assertEqual(rc, 2)
        rc, _, _ = self.run_cli(["analyze", self.put("a.json", {"rows": self.rows()}), "--dedupe-keys", "title",
                                 "--window-minutes", "0"])
        self.assertEqual(rc, 2)


class Exclusion(Base):
    def pop(self, k8s_verdicts):
        rows = [alert(i, i, title="Behavioral AI", entity=f"k8s-node-{i % 3}", verdict=v, app="kubelet")
                for i, v in enumerate(k8s_verdicts)]
        rows += [alert(100 + i, i, title="Rule B", entity="ws-1", verdict="TRUE_POSITIVE", app="other")
                 for i in range(4)]
        return rows

    def excl(self, rows, *extra):
        return self.run_cli(["exclusion", self.put("a.json", {"rows": rows}), "--field", "app",
                             "--values", "kubelet"] + list(extra))

    def test_allow_with_evidence(self):
        rc, r, _ = self.excl(self.pop(["FALSE_POSITIVE"] * 4 + ["TRUE_POSITIVE_BENIGN"] * 2 + ["benign"]))
        self.assertEqual(rc, 0)
        self.assertEqual(r["schema"], "dl-alerts-exclusion/1")
        self.assertEqual(r["verdict"], "ALLOW_WITH_EVIDENCE")
        self.assertEqual(r["removed"]["text"], "7 of 11 alerts (63.6%)")
        self.assertIn("Behavioral AI", [x["value"] for x in r["byDimension"]["title"]])
        self.assert_denominators(r)

    def test_true_positive_benign_does_not_block(self):
        rc, r, _ = self.excl(self.pop(["TRUE_POSITIVE_BENIGN"] * 3))
        self.assertEqual(rc, 0)
        self.assertEqual(r["verdictClasses"]["true_positive"]["count"], 0)

    def test_true_positive_blocks(self):
        for tp in ("TRUE_POSITIVE", "true positive", "TRUE_POSITIVE_MALICIOUS", "malicious"):
            rc, r, _ = self.excl(self.pop(["FALSE_POSITIVE", tp, None]))
            self.assertEqual(rc, 3, tp)
            self.assertEqual(r["verdict"], "BLOCK")
            self.assertEqual(len(r["truePositiveAlerts"]), 1)
            self.assert_denominators(r)

    def test_unreviewed_withheld(self):
        for v in (None, "", "UNDEFINED", "UNDER_INVESTIGATION", "SUSPICIOUS"):
            rc, r, _ = self.excl(self.pop(["FALSE_POSITIVE", v]))
            self.assertEqual(rc, 4, v)
            self.assertEqual(r["verdict"], "WITHHELD")
            self.assertEqual(len(r["needsReview"]), 1)

    def test_matches_nothing_withheld(self):
        rc, r, _ = self.run_cli(["exclusion", self.put("a.json", {"rows": self.pop(["FALSE_POSITIVE"])}),
                                 "--field", "app", "--values", "nothing-here"])
        self.assertEqual(rc, 4)
        self.assertIn("removes 0 of 5 alerts", r["reasons"][0])

    def test_broad_exclusion_warns(self):
        _, r, _ = self.excl(self.pop(["FALSE_POSITIVE"] * 3))
        self.assertTrue(any("broad exclusion" in w and "3 distinct entity" in w for w in r["warnings"]))
        rows = [alert(i, i, entity="k8s-node-1", app="kubelet") for i in range(3)]
        _, r, _ = self.excl(rows)
        self.assertEqual(r["warnings"], [])

    def test_contains_match(self):
        rc, r, _ = self.run_cli(["exclusion", self.put("a.json", {"rows": self.pop(["FALSE_POSITIVE"] * 2)}),
                                 "--field", "app", "--values", "KUBE", "--match", "contains"])
        self.assertEqual(rc, 0)
        self.assertEqual(r["removed"]["count"], 2)

    def test_bad_input(self):
        rc, _, _ = self.run_cli(["exclusion", self.put("a.json", {"rows": self.pop(["FALSE_POSITIVE"])}),
                                 "--field", "nope", "--values", "x"])
        self.assertEqual(rc, 2)
        rows = [{k: v for k, v in r.items() if k != "verdict"} for r in self.pop(["FALSE_POSITIVE"])]
        rc, _, err = self.excl(rows)
        self.assertEqual(rc, 2)
        self.assertIn("verdict", err)


class PrePost(Base):
    CHANGE = "2026-01-15T00:00:00Z"

    def side(self, start_day, days, per_day, title="Behavioral AI"):
        rows, i = [], 0
        for d in range(days):
            for k in range(per_day):
                rows.append(alert(i, (start_day + d) * 1440 + k * 30 + 1, title=title))
                i += 1
        return rows

    def pp(self, before, after, *extra):
        return self.run_cli(["prepost", self.put("b.json", {"rows": before}), self.put("a.json", {"rows": after}),
                             "--change-date", self.CHANGE] + list(extra))

    def test_measured_reduction(self):
        before = self.side(0, 14, 10)   # 140 alerts, days 0-13
        after = self.side(14, 14, 3)    # 42 alerts, days 14-27
        rc, r, _ = self.pp(before, after, "--before-start", "2026-01-01T00:00:00Z", "--after-end", "2026-01-29T00:00:00Z")
        self.assertEqual(rc, 0)
        self.assertEqual(r["schema"], "dl-alerts-prepost/1")
        self.assertEqual(r["status"], "MEASURED")
        self.assertEqual(r["before"]["alertsPerDay"], 10.0)
        self.assertEqual(r["after"]["alertsPerDay"], 3.0)
        self.assertEqual(r["reductionPct"], 70.0)
        self.assertIn("140 alerts over 14.0 days", r["claim"])
        self.assertIn("42 alerts over 14.0 days", r["claim"])
        self.assertEqual(r["perRule"][0]["changePct"], 70.0)

    def test_inferred_window_withholds_percentage(self):
        rc, r, _ = self.pp(self.side(0, 14, 10), self.side(14, 14, 3))
        self.assertEqual(rc, 4)
        self.assertEqual(r["status"], "INSUFFICIENT_DATA")
        self.assertIsNone(r["reductionPct"])
        self.assertIn("--before-start", r["claim"])

    def test_insufficient_days_refused(self):
        rc, r, _ = self.pp(self.side(0, 14, 10), self.side(14, 3, 20), "--before-start", "2026-01-01T00:00:00Z",
                           "--after-end", "2026-01-18T00:00:00Z")
        self.assertEqual(rc, 4)
        self.assertEqual(r["status"], "INSUFFICIENT_DATA")
        self.assertIsNone(r["reductionPct"])
        self.assertIn("insufficient denominator", r["claim"])
        self.assertIn("after side has 3 full days", r["claim"])

    def test_insufficient_alerts_refused(self):
        rc, r, _ = self.pp(self.side(0, 14, 10), self.side(14, 14, 1), "--before-start", "2026-01-01T00:00:00Z",
                           "--after-end", "2026-01-29T00:00:00Z")
        self.assertEqual(rc, 4)
        self.assertIn("after side has 14 alerts (needs at least 30)", r["claim"])
        self.assertIsNone(r["perRule"][0]["changePct"])

    def test_inferred_window_and_wrong_side_rows(self):
        before = self.side(0, 14, 10) + self.side(20, 1, 2)
        rc, r, _ = self.pp(before, self.side(14, 14, 3))
        self.assertIn("inferred", r["before"]["windowBasis"])
        self.assertTrue(any("other side of the change date" in n for n in r["notes"]))
        self.assertEqual(r["before"]["alerts"], 140)

    def test_bad_change_date(self):
        rc, _, _ = self.pp(self.side(0, 1, 1), self.side(14, 1, 1))
        self.assertIn(rc, (0, 4))
        rc, _, _ = self.run_cli(["prepost", self.put("b.json", []), self.put("a.json", []), "--change-date", "soon"])
        self.assertEqual(rc, 2)
        rc, _, _ = self.pp([], [], "--before-start", "2026-02-01T00:00:00Z")
        self.assertEqual(rc, 2)


class Units(unittest.TestCase):
    def test_verdict_class(self):
        self.assertEqual(A.verdict_class("TRUE_POSITIVE_BENIGN"), "benign")
        self.assertEqual(A.verdict_class("true-positive-benign"), "benign")
        self.assertEqual(A.verdict_class("TRUE_POSITIVE"), "true_positive")
        self.assertEqual(A.verdict_class("Malicious"), "true_positive")
        self.assertEqual(A.verdict_class("FALSE_POSITIVE"), "benign")
        self.assertEqual(A.verdict_class("UNDEFINED"), "unreviewed")
        self.assertEqual(A.verdict_class("TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS"), "unreviewed")
        self.assertEqual(A.verdict_class("FALSE_POSITIVE_UNDEFINED"), "benign")
        self.assertEqual(A.verdict_class("FALSE_POSITIVE_BENIGN"), "benign")
        self.assertEqual(A.verdict_class(None), "unreviewed")

    def test_parse_time(self):
        want = datetime(2026, 1, 1, 0, 0, 1, tzinfo=timezone.utc)
        for v in ("2026-01-01T00:00:01Z", "2026-01-01T00:00:01.000000000Z", "2026-01-01T00:00:01.5+00:00",
                  1767225601, "1767225601000", 1767225601000000000):
            d, _ = A.parse_time(v)
            self.assertEqual(d.replace(microsecond=0), want, v)
        self.assertEqual(A.parse_time("2026-01-01T00:00:01")[1], True)
        self.assertIsNone(A.parse_time("yesterday")[0])
        self.assertIsNone(A.parse_time(True)[0])

    def test_share_text(self):
        self.assertEqual(A.share(62, 400)["text"], "62 of 400 alerts (15.5%)")
        self.assertEqual(A.share(0, 0)["text"], "0 of 0 alerts (no denominator)")


if __name__ == "__main__":
    unittest.main()
