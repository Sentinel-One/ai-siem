"""The local evidence store (dl_evidence.py). Offline; synthetic records only, in temporary directories.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import contextlib
import datetime as dt
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import dl_evidence as E  # noqa: E402

T0 = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)


def days(n):
    return T0 + dt.timedelta(days=n)


def _run(argv):
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        rc = E.main(argv)
    out = buf.getvalue()
    return rc, (json.loads(out) if out.strip() else None), err.getvalue()


class Store(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.join(self.tmp.name, "detection-evidence")

    def tearDown(self):
        self.tmp.cleanup()

    def add(self, **kw):
        args = dict(kind="disposition", subject="rule=rule-1", title="benign: backup agent",
                    citation="alert a-1 verdict FALSE_POSITIVE", now=T0)
        args.update(kw)
        return E.add(self.dir, **args)

    def test_add_layout_and_stable_id(self):
        rec, created = self.add(data={"value": "backup.exe"})
        self.assertTrue(created)
        self.assertRegex(rec["id"], r"^disposition-rule-1-[0-9a-f]{12}$")
        self.assertEqual((rec["validDays"], rec["status"], rec["stale"], rec["ageDays"]), (90, "current", False, 0.0))
        self.assertTrue(os.path.isfile(os.path.join(self.dir, "records", rec["id"] + ".json")))
        again, created = self.add(data={"value": "backup.exe"}, now=days(3))
        self.assertFalse(created)
        self.assertEqual(again["id"], rec["id"])
        self.assertEqual(again["createdAt"], "2026-12-01T00:00:00Z")
        other, _ = self.add(data={"value": "other.exe"})
        self.assertNotEqual(other["id"], rec["id"])

    def test_readding_stale_content_refreshes_it(self):
        rec, _ = self.add(data={"value": "backup.exe"})
        again, created = self.add(data={"value": "backup.exe"}, now=days(100))
        self.assertTrue(created)
        self.assertEqual((again["id"], again["status"]), (rec["id"], "current"))
        self.assertEqual(again["refreshedFrom"], "2026-12-01T00:00:00Z")
        r = E.find(self.dir, subject="rule=rule-1", now=days(100))
        self.assertEqual([x["status"] for x in r["results"]], ["current"])

    def test_default_validity_per_kind(self):
        for kind, vd in (("profile", 30), ("backtest", 30), ("proof", 180), ("monitor", 90), ("change", 90)):
            rec, _ = self.add(kind=kind, title=f"t {kind}")
            self.assertEqual(rec["validDays"], vd, kind)
        rec, _ = self.add(title="custom", valid_days="7")
        self.assertEqual(rec["validDays"], 7)
        for bad in ("0", "-1", "x", 2.5, True):
            with self.assertRaises(ValueError):
                self.add(title=f"bad {bad}", valid_days=bad)

    def test_find_freshness_and_counts(self):
        cur, _ = self.add(title="fresh", now=days(80))
        old, _ = self.add(title="old", valid_days=30)
        r = E.find(self.dir, kind="disposition", subject="rule=rule-1", now=days(90))
        self.assertEqual([x["id"] for x in r["results"]], [cur["id"]])
        self.assertEqual(r["excluded"], {"stale": 1, "superseded": 0})
        self.assertTrue(any("1 stale" in n for n in r["notes"]))
        r = E.find(self.dir, include_stale=True, now=days(90))
        stale = next(x for x in r["results"] if x["id"] == old["id"])
        self.assertEqual((stale["status"], stale["stale"], stale["ageDays"]), ("stale", True, 90.0))
        self.assertIn("not a current decision", stale["warning"])
        self.assertTrue(any("history, not current" in n for n in r["notes"]))
        self.assertEqual(E.find(self.dir, text="FRESH", now=days(90))["count"], 1)
        self.assertEqual(E.find(self.dir, subject="rule=other", now=days(90))["count"], 0)
        self.assertEqual(E.find(self.dir, kind="profile", now=days(90))["count"], 0)

    def test_supersede(self):
        a, _ = self.add(title="first")
        b, _ = self.add(title="second", supersedes=a["id"], now=days(1))
        r = E.find(self.dir, now=days(2))
        self.assertEqual([x["id"] for x in r["results"]], [b["id"]])
        self.assertEqual(r["excluded"]["superseded"], 1)
        s = E.show(self.dir, a["id"], now=days(2))
        self.assertEqual((s["status"], s["supersededBy"]), ("superseded", [b["id"]]))
        with self.assertRaises(ValueError):
            self.add(title="third", supersedes="disposition-rule-1-000000000000")

    def test_stale_command(self):
        self.add(title="short", valid_days=5)
        self.add(title="long")
        r = E.stale(self.dir, now=days(10))
        self.assertEqual([x["title"] for x in r["results"]], ["short"])

    def test_show(self):
        rec, _ = self.add(data={"k": 1})
        s = E.show(self.dir, rec["id"], now=days(1))
        self.assertEqual((s["data"], s["ageDays"]), ({"k": 1}, 1.0))
        self.assertIsNone(E.show(self.dir, "disposition-x-000000000000"))
        with self.assertRaises(ValueError):
            E.show(self.dir, "../../etc/passwd")

    def test_secret_refusal(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"  # gitleaks:allow (synthetic JWT the test must refuse)
        for kw in (dict(data={"token": jwt}), dict(citation="ghp_" + "a" * 36),
                   dict(title="xoxb-" + "1" * 20), dict(data={"k": "-----BEGIN RSA PRIVATE KEY-----"}),
                   dict(data={"k": "AKIA" + "A" * 16})):
            with self.assertRaises(ValueError, msg=str(kw)):
                self.add(**kw)
        with tempfile.NamedTemporaryFile("w", suffix=".txt", dir=self.tmp.name, delete=False) as fh:
            fh.write("auth: " + jwt)
        with self.assertRaises(ValueError):
            self.add(file=fh.name)
        self.assertFalse(os.path.isdir(os.path.join(self.dir, "records")))

    def test_size_limit(self):
        big = os.path.join(self.tmp.name, "big.bin")
        with open(big, "wb") as fh:
            fh.write(b"0" * (E.MAX_BYTES + 1))
        with self.assertRaises(ValueError):
            self.add(file=big)
        with self.assertRaises(ValueError):
            self.add(data={"x": "0" * (E.MAX_BYTES + 1)})
        rc, _, err = _run(["--dir", self.dir, "add", "--kind", "finding", "--subject", "rule=r", "--title", "t",
                           "--citation", "c", "--data", big])
        self.assertEqual(rc, 2)
        self.assertIn("limit", err)

    def test_atomic_index(self):
        a, _ = self.add(title="one")
        idx_path = os.path.join(self.dir, "index.json")
        with open(idx_path) as fh:
            idx = json.load(fh)
        self.assertEqual((idx["schema"], idx["count"]), ("dl-evidence-index/1", 1))
        self.add(title="two")
        with open(idx_path) as fh:
            self.assertEqual(json.load(fh)["count"], 2)
        real = os.replace

        def failing(src, dst):
            if dst.endswith("index.json"):
                raise OSError("disk full")
            return real(src, dst)

        with mock.patch.object(E.os, "replace", side_effect=failing):
            with self.assertRaises(OSError):
                self.add(title="three")
        with open(idx_path) as fh:
            self.assertEqual(json.load(fh)["count"], 2)  # the old index survives intact
        leftovers = [n for root, _, files in os.walk(self.dir) for n in files if n.startswith(".tmp-")]
        self.assertEqual(leftovers, [])

    def test_validation(self):
        for kw in (dict(kind="note"), dict(subject="team=x"), dict(subject="rule"), dict(title=" "), dict(citation="")):
            with self.assertRaises(ValueError, msg=str(kw)):
                self.add(**kw)
        with self.assertRaises(ValueError):
            self.add(data={"a": 1}, file=__file__)

    def test_refuses_store_in_repository(self):
        inside = os.path.join(os.path.dirname(HERE), "detection-evidence")
        if E._repo_root() is None:
            self.skipTest("not in a git checkout")
        with self.assertRaises(ValueError):
            E.add(inside, "finding", "rule=r", "t", "c", now=T0)
        self.assertFalse(os.path.exists(inside))

    def test_missing_store(self):
        r = E.find(os.path.join(self.tmp.name, "nope"))
        self.assertEqual(r["count"], 0)
        self.assertTrue(any("no evidence store" in n for n in r["notes"]))


class MonitorSnapshot(unittest.TestCase):
    def test_snapshot_and_find_with_age(self):
        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "ev")
            mon = os.path.join(d, "monitors.hjson")
            with open(mon, "w") as fh:
                fh.write("{ monitors: [ { type: 'powerquery', queries: [] } ] }\n")
            rec, created = E.monitor_snapshot(store, mon, "monitor=example-export", now=T0)
            self.assertTrue(created)
            self.assertEqual((rec["kind"], rec["file"]["name"]), ("monitor", "monitors.hjson"))
            with open(rec["filePath"]) as fh:
                self.assertIn("powerquery", fh.read())
            r = E.find(store, kind="monitor", now=days(12))
            self.assertEqual(r["count"], 1)
            self.assertEqual((r["results"][0]["ageDays"], r["results"][0]["status"]), (12.0, "current"))
            self.assertEqual(E.find(store, kind="monitor", now=days(100))["excluded"]["stale"], 1)
            empty = os.path.join(d, "empty.json")
            open(empty, "w").close()
            with self.assertRaises(ValueError):
                E.monitor_snapshot(store, empty, "monitor=x")

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "ev")
            mon = os.path.join(d, "monitors.json")
            with open(mon, "w") as fh:
                json.dump([{"type": "powerquery"}], fh)
            rc, out, _ = _run(["--dir", store, "--now", "2026-12-01T00:00:00Z", "monitor-snapshot", mon,
                               "--subject", "monitor=example-export"])
            self.assertEqual((rc, out["created"]), (0, True))
            rid = out["record"]["id"]
            rc, out, _ = _run(["--dir", store, "--now", "2026-12-05T00:00:00Z", "find", "--kind", "monitor"])
            self.assertEqual((rc, out["results"][0]["ageDays"]), (0, 4.0))
            rc, out, _ = _run(["--dir", store, "show", rid])
            self.assertEqual((rc, out["id"]), (0, rid))
            self.assertEqual(_run(["--dir", store, "show", "monitor-x-000000000000"])[0], 1)
            self.assertEqual(_run(["--dir", store, "stale"])[0], 0)
            self.assertEqual(_run(["--dir", store, "find", "--kind", "bogus"])[0], 2)


class ImportValidation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.join(self.tmp.name, "detection-evidence")
        self.file = os.path.join(self.tmp.name, "validation.jsonl")
        recs = [{"candidate": "DL-X-001", "test": "positive_shape_30d", "kind": "read_only_powerquery",
                 "window": "2026-11-01..2026-11-30 (720h)", "label": "OBSERVED", "rows": 4, "query_id": "<redacted>"},
                {"candidate": "DL-X-001", "test": "alert_fires", "kind": "alert_proof", "window": "7d",
                 "query_id": "q-123"},
                {"test": "orphan"}]
        with open(self.file, "w") as fh:
            fh.write("\n".join(json.dumps(r) for r in recs) + "\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_import_kinds_dates_and_citations(self):
        res = E.import_validation(self.dir, self.file, now=days(10), measured_at="2026-12-05T00:00:00Z")
        self.assertEqual((res["imported"], res["skipped"]), (2, [{"line": 3, "reason": "no candidate or test"}]))
        found = E.find(self.dir, subject="rule=DL-X-001", now=days(10))["results"]
        by = {r["kind"]: r for r in found}
        self.assertEqual(by["backtest"]["createdAt"], "2026-11-30T23:59:59Z")
        self.assertIn("query id redacted", by["backtest"]["citation"])
        self.assertEqual((by["proof"]["createdAt"], by["proof"]["citation"]), ("2026-12-05T00:00:00Z", "query id q-123"))

    def test_reimport_is_idempotent_and_old_windows_go_stale(self):
        E.import_validation(self.dir, self.file, now=days(10))
        res = E.import_validation(self.dir, self.file, now=days(10))
        self.assertEqual((res["imported"], res["existing"]), (0, 2))
        later = E.find(self.dir, kind="backtest", now=days(40))
        self.assertEqual((later["count"], later["excluded"]["stale"]), (0, 1))


if __name__ == "__main__":
    unittest.main()
