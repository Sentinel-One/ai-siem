"""Aggregate comparison (dl_compare.py). Offline; synthetic figures only.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import contextlib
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

import dl_compare as C  # noqa: E402

BASE = {"rows": [{"app": "alpha", "n": 100}, {"app": "beta", "n": 50}, {"app": "gamma", "n": 10}]}
CAND = {"rows": [{"app": "alpha", "n": 20}, {"app": "beta", "n": 50}, {"app": "gamma", "n": 10}]}


def cols(rows, names):
    return {"columns": [{"name": n} for n in names], "values": [[r.get(n) for n in names] for r in rows]}


class Files(unittest.TestCase):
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
            rc = C.main(argv)
        o = out.getvalue()
        return rc, json.loads(o) if o.strip() else None, err.getvalue()

    def cmp(self, base, cand, protect=None, key="app", count="n", extra=()):
        argv = ["aggregate", "--baseline", self.put("b.json", base), "--candidate", self.put("c.json", cand),
                "--key", key, "--count", count] + list(extra)
        if protect is not None:
            argv += ["--protect", self.put("p.json", protect)]
        return self.run_cli(argv)


class Verdicts(Files):
    def test_aggregate_only_never_pass(self):
        rc, r, _ = self.cmp(BASE, CAND, {"keys": ["beta"], "why": "beta carries the required positives"})
        self.assertEqual(rc, 0)
        self.assertEqual(r["verdict"], "AGGREGATE_ONLY")
        self.assertEqual(r["schema"], "dl-aggregate-compare/1")
        self.assertEqual(r["level"], "aggregate")
        self.assertIs(r["eventLevel"], False)
        self.assertIn("not event-level", r["banner"])
        self.assertNotIn("PASS", json.dumps(r["verdict"]))
        t = r["totals"]
        self.assertEqual((t["baseline"], t["candidate"], t["removed"], t["removedPct"]), (160, 80, 80, 50.0))
        self.assertIn("80 of 160", t["text"])
        self.assertEqual(r["rows"][0]["key"], {"app": "alpha"})
        self.assertEqual(r["rows"][0]["delta"], -80)
        self.assertEqual(r["rows"][0]["sharePct"], 62.5)
        self.assertEqual(len(r["unchanged"]), 2)
        self.assertEqual(r["protected"][0]["status"], "KEPT_COUNT")
        self.assertTrue(any("not proof the same events" in n for n in r["notes"]))

    def test_no_protected_keys_withheld(self):
        rc, r, _ = self.cmp(BASE, CAND)
        self.assertEqual(rc, 4)
        self.assertEqual(r["verdict"], "WITHHELD")
        self.assertTrue(any("coverage of required positives not shown: aggregate only" in x for x in r["reasons"]))
        rc, r, _ = self.cmp(BASE, CAND, {"keys": []})
        self.assertEqual(rc, 4)

    def test_protected_drop_to_zero_blocks(self):
        cand = {"rows": [{"app": "alpha", "n": 100}, {"app": "beta", "n": 50}]}
        rc, r, _ = self.cmp(BASE, cand, {"keys": ["gamma"], "why": "true-positive alerts"})
        self.assertEqual(rc, 3)
        self.assertEqual(r["verdict"], "BLOCK")
        self.assertEqual(r["removedKeys"], [{"app": "gamma"}])
        self.assertEqual(r["protected"][0]["status"], "DROPPED_TO_ZERO")

    def test_protected_decrease_withheld(self):
        rc, r, _ = self.cmp(BASE, CAND, {"keys": ["alpha"], "why": "x"})
        self.assertEqual(rc, 4)
        self.assertEqual(r["protected"][0]["status"], "DECREASED")

    def test_protected_not_in_baseline_withheld(self):
        rc, r, _ = self.cmp(BASE, CAND, {"keys": ["delta"], "why": "x"})
        self.assertEqual(rc, 4)
        self.assertEqual(r["protected"][0]["status"], "NOT_IN_BASELINE")

    def test_block_outranks_withheld(self):
        cand = {"rows": [{"app": "alpha", "n": 1}, {"app": "beta", "n": 50}]}
        rc, r, _ = self.cmp(BASE, cand, {"keys": ["alpha", "gamma"], "why": "x"})
        self.assertEqual(rc, 3)

    def test_new_and_removed_keys(self):
        cand = {"rows": [{"app": "alpha", "n": 100}, {"app": "beta", "n": 0}, {"app": "gamma", "n": 10},
                         {"app": "omega", "n": 4}]}
        _, r, _ = self.cmp(BASE, cand)
        self.assertEqual(r["removedKeys"], [{"app": "beta"}])
        self.assertEqual(r["newKeys"], [{"app": "omega"}])

    def test_increase_is_reported(self):
        cand = {"rows": [{"app": "alpha", "n": 200}, {"app": "beta", "n": 50}, {"app": "gamma", "n": 10}]}
        _, r, _ = self.cmp(BASE, cand, {"keys": ["beta"], "why": "x"})
        self.assertEqual(r["totals"]["removed"], -100)
        self.assertIn("more than the baseline", r["totals"]["text"])


class Inputs(Files):
    def test_columns_values_shape(self):
        b = cols(BASE["rows"], ["app", "n"])
        c = cols(CAND["rows"], ["app", "n"])
        rc, r, _ = self.cmp(b, c, {"keys": ["beta"], "why": "x"})
        self.assertEqual(rc, 0)
        self.assertEqual(r["totals"]["removed"], 80)

    def test_columns_as_strings_and_data_wrapper_and_bare_list(self):
        b = {"data": {"columns": ["app", "n"], "values": [["alpha", 3]]}}
        self.assertEqual(C.rows_of(b), [{"app": "alpha", "n": 3}])
        self.assertEqual(C.rows_of([{"app": "a", "n": 1}]), [{"app": "a", "n": 1}])

    def test_ids_list_refused(self):
        with self.assertRaises(ValueError):
            C.rows_of(["id-1", "id-2"])

    def test_duplicate_keys_summed(self):
        b = {"rows": BASE["rows"] + [{"app": "alpha", "n": 5}]}
        _, r, _ = self.cmp(b, CAND)
        self.assertEqual(r["totals"]["baseline"], 165)
        self.assertTrue(any("appears in 2 rows" in n and "summed" in n for n in r["notes"]))

    def test_multi_key_and_protect_forms(self):
        b = {"rows": [{"app": "a", "host": "h1", "n": 5}, {"app": "a", "host": "h2", "n": 5}]}
        c = {"rows": [{"app": "a", "host": "h1", "n": 5}]}
        for keys in ([["a", "h2"]], [{"app": "a", "host": "h2"}]):
            rc, r, _ = self.cmp(b, c, {"keys": keys, "why": "x"}, key="app,host")
            self.assertEqual(rc, 3, keys)
        rc, _, err = self.cmp(b, c, {"keys": ["a"], "why": "x"}, key="app,host")
        self.assertEqual(rc, 2)
        self.assertIn("give a list or an object", err)

    def test_numeric_key_matches_string(self):
        b = {"rows": [{"port": 445, "n": 3}, {"port": 80, "n": 9}]}
        c = {"rows": [{"port": "445", "n": 3}, {"port": "80", "n": 1}]}
        rc, r, _ = self.cmp(b, c, {"keys": ["445"], "why": "x"}, key="port")
        self.assertEqual(rc, 0)
        self.assertEqual(len(r["rows"]), 2)

    def test_missing_columns_exit_2(self):
        ids_only = {"rows": [{"event_id": "e1"}, {"event_id": "e2"}]}
        rc, r, err = self.cmp(BASE, ids_only)
        self.assertEqual(rc, 2)
        self.assertIsNone(r)
        self.assertIn("absent from every row", err)
        rc, _, err = self.cmp(BASE, CAND, count="hits")
        self.assertEqual(rc, 2)
        self.assertIn("hits", err)

    def test_some_rows_lack_columns_withheld(self):
        c = {"rows": CAND["rows"] + [{"app": "delta"}]}
        rc, r, _ = self.cmp(BASE, c, {"keys": ["beta"], "why": "x"})
        self.assertEqual(rc, 4)
        self.assertTrue(any("rejected" in x for x in r["reasons"]))

    def test_bad_counts_rejected_with_note(self):
        c = {"rows": [{"app": "alpha", "n": "lots"}, {"app": "beta", "n": -3}, {"app": "gamma", "n": True},
                      {"app": "beta", "n": "50"}]}
        rc, r, _ = self.cmp(BASE, c, {"keys": ["beta"], "why": "x"})
        self.assertEqual(rc, 4)
        note = next(n for n in r["notes"] if "rejected" in n)
        self.assertIn("is negative", note)
        self.assertIn("not a number", note)
        self.assertEqual(r["totals"]["candidate"], 50)

    def test_empty_baseline_exit_2_and_empty_candidate_noted(self):
        rc, _, _ = self.cmp({"rows": []}, CAND)
        self.assertEqual(rc, 2)
        rc, r, _ = self.cmp(BASE, {"rows": []}, {"keys": ["gamma"], "why": "x"})
        self.assertEqual(rc, 3)
        self.assertTrue(any("candidate: no rows" in n for n in r["notes"]))

    def test_window_days(self):
        _, r, _ = self.cmp(BASE, CAND, extra=["--window-days", "8"])
        self.assertEqual(r["totals"]["perDay"]["baseline"], 20.0)
        self.assertEqual(r["totals"]["perDay"]["candidate"], 10.0)
        for bad in ("0", "-1", "nan", "inf"):
            rc, _, _ = self.cmp(BASE, CAND, extra=["--window-days", bad])
            self.assertEqual(rc, 2, bad)

    def test_bad_protect_file_and_key_args(self):
        rc, _, _ = self.cmp(BASE, CAND, {"nope": 1})
        self.assertEqual(rc, 2)
        rc, _, _ = self.cmp(BASE, CAND, key="n", count="n")
        self.assertEqual(rc, 2)
        rc, _, _ = self.run_cli(["aggregate", "--baseline", os.path.join(self.dir, "missing.json"),
                                 "--candidate", self.put("c.json", CAND), "--key", "app", "--count", "n"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
