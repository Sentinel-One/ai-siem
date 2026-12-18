"""The tuning gate (dl_tune_gate.py). Offline; synthetic figures and names only.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import contextlib
import copy
import datetime as dt
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import dl_evidence as E  # noqa: E402
import dl_tune_gate as G  # noqa: E402

NOW = dt.datetime(2026, 12, 10, tzinfo=dt.timezone.utc)


def profile(**over):
    p = {"schema": "dl-source-profile/1", "anchor": {"field": "serverHost", "value": "example-audit-bucket"},
         "measuredAt": "2026-12-09T00:00:00Z", "window": {"days": 7}, "events": 4644, "fields": {},
         "attribution": {"fields": ["actor.user.name", "src.ip.address"], "populated": 4400, "of": 4644,
                         "sharePct": 94.7, "display": "94.7% (4,400 of 4,644)", "minPct": 80, "ok": True},
         "variants": [{"value": "ReportExport", "events": 4644}],
         "latency": {"p50Minutes": 159, "p95Minutes": 300, "maxMinutes": 900, "samples": 4644, "basis": "p95"},
         "notes": []}
    p.update(over)
    return p


def exclusion(**over):
    c = {"schema": "dl-change/1", "kind": "exclusion", "rule": "rule-1", "field": "app.name",
         "values": ["backup-agent", "sync-tool"], "rationale": "two integrations carry 90% of matches",
         "benignEvidence": {"backup-agent": ["alert a-1 FALSE_POSITIVE"], "sync-tool": ["query q-7"]}}
    c.update(over)
    return c


def window(kind="lookback", lb=(60, 45), iv=(5, 5), **over):
    c = {"schema": "dl-change/1", "kind": kind, "monitor": "mon-1", "rationale": "reduce duplicates",
         "lookbackMinutes": {"before": lb[0], "after": lb[1]}, "intervalMinutes": {"before": iv[0], "after": iv[1]}}
    c.update(over)
    return c


def promotion(**over):
    c = {"schema": "dl-change/1", "kind": "promotion", "monitor": "mon-1", "rationale": "monitor to native rule",
         "after": {"lookbackMinutes": 320, "intervalMinutes": 10},
         "backtest": {"events": 4644, "emissions": 12, "days": 7}}
    c.update(over)
    return c


def by_name(r, name):
    return next(c for c in r["checks"] if c["name"] == name)


DIFF_PASS = {"gate": {"verdict": "PASS", "reasons": ["ok"]},
             "diff": {"status": "complete", "coverage": {"requiredMissed": []}, "noise": {"benignRemoved": ["e1", "e2"]}}}


class Exclusion(unittest.TestCase):
    def test_allowed(self):
        r = G.gate(exclusion(), diff=DIFF_PASS, now=NOW)
        self.assertEqual(r["verdict"], "ALLOWED")
        self.assertIn("2 labeled benign", by_name(r, "coverage")["reason"])

    def test_unverified_value_withheld(self):
        r = G.gate(exclusion(benignEvidence={"backup-agent": ["alert a-1"], "sync-tool": []}), diff=DIFF_PASS, now=NOW)
        self.assertEqual(r["verdict"], "WITHHELD")
        self.assertIn("not verified benign: sync-tool", by_name(r, "benignEvidence")["reason"])

    def test_broad_exclusion_withheld(self):
        bd = {"client.type": {"desktop": 812, "ios": 240, "web": 95}, "app.name": {"backup-agent": 900, "sync-tool": 247}}
        r = G.gate(exclusion(removedBreakdown=bd), diff=DIFF_PASS, now=NOW)
        self.assertEqual(r["verdict"], "WITHHELD")
        reason = by_name(r, "scope")["reason"]
        self.assertIn("broad exclusion: removes client.type values desktop (812), ios (240), web (95)", reason)
        self.assertIn("scope it to the benign variant", reason)
        self.assertNotIn("app.name values", reason)  # the excluded field itself is expected to vary
        r = G.gate(exclusion(removedBreakdown={"client.type": {"web": 95, "ios": 0}}), diff=DIFF_PASS, now=NOW)
        self.assertEqual(by_name(r, "scope")["status"], "ok")

    def test_required_missed_blocked(self):
        d = copy.deepcopy(DIFF_PASS)
        d["diff"]["coverage"]["requiredMissed"] = ["e9"]
        d["gate"]["verdict"] = "BLOCK"
        r = G.gate(exclusion(benignEvidence={}), diff=d, now=NOW)
        self.assertEqual(r["verdict"], "BLOCKED")  # BLOCKED outranks the WITHHELD evidence check
        self.assertIn("loses 1 required positive", by_name(r, "coverage")["reason"])
        bare = {"coverage": {"requiredMissed": ["e1", "e2"]}}
        self.assertEqual(G.gate(exclusion(), diff=bare, now=NOW)["verdict"], "BLOCKED")
        withheld = {"gate": {"verdict": "WITHHELD", "reasons": ["labels incomplete"]}, "diff": {"status": "incomplete"}}
        self.assertEqual(G.gate(exclusion(), diff=withheld, now=NOW)["verdict"], "WITHHELD")

    def test_aggregate_only_and_unmeasured(self):
        r = G.gate(exclusion(), aggregate={"verdict": "AGGREGATE_ONLY", "totals": {}, "removedKeys": ["a", "b"]},
                   now=NOW)
        self.assertEqual(r["verdict"], "ALLOWED")
        self.assertTrue(any("aggregate-only" in n for n in r["notes"]))
        self.assertIn("aggregate-only", by_name(r, "coverage")["reason"])
        r = G.gate(exclusion(), now=NOW)
        self.assertEqual(r["verdict"], "WITHHELD")
        self.assertIn("coverage not measured", by_name(r, "coverage")["reason"])

    def test_aggregate_verdict_honoured(self):
        blk = {"verdict": "BLOCK", "reasons": ["protected key dropped"], "removedKeys": [{"k": 1}]}
        self.assertEqual(G.gate(exclusion(), aggregate=blk, now=NOW)["verdict"], "BLOCKED")
        for v in ("WITHHELD", "fewer", None):
            self.assertEqual(G.gate(exclusion(), aggregate={"verdict": v}, now=NOW)["verdict"], "WITHHELD", v)

    def test_unrecognised_diff_withheld(self):
        for d in ({}, {"diff": {}}, {"gate": {"verdict": "PASS"}}, {"diff": {"status": "complete"}}, [1]):
            r = G.gate(exclusion(), diff=d, now=NOW)
            self.assertEqual(r["verdict"], "WITHHELD", d)

    def test_bad_input(self):
        for bad in (exclusion(values=[]), exclusion(field=""), exclusion(kind="tune"), exclusion(rule=None),
                    exclusion(schema="dl-change/9"), [1]):
            with self.assertRaises(ValueError):
                G.gate(bad, diff=DIFF_PASS)


class Window(unittest.TestCase):
    def test_shrink_below_latency_blocked(self):
        r = G.gate(window(lb=(60, 45), iv=(5, 5)), profile(), now=NOW)
        self.assertEqual(r["verdict"], "BLOCKED")
        c = by_name(r, "latency")
        self.assertIn("lookback 45 min is under ingestion latency p95 300 min + interval 5 min = 305 min", c["reason"])
        self.assertIn("p50 159 min", c["reason"])
        self.assertEqual(c["figures"]["requiredMinutes"], 305)

    def test_latency_not_measured_withheld(self):
        r = G.gate(window(lb=(60, 400)), profile(latency=None), now=NOW)
        self.assertEqual(r["verdict"], "WITHHELD")
        self.assertIn("ingestion latency not measured", by_name(r, "latency")["reason"])
        self.assertEqual(G.gate(window(lb=(60, 400)), None, now=NOW)["verdict"], "WITHHELD")

    def test_max_fallback(self):
        lat = {"p95Minutes": None, "maxMinutes": 50, "samples": 10}
        r = G.gate(window(lb=(60, 54), iv=(5, 5)), profile(latency=lat), now=NOW)
        self.assertEqual(r["verdict"], "BLOCKED")
        self.assertIn("latency max 50 min", by_name(r, "latency")["reason"])
        self.assertTrue(any("maximum was used" in n for n in r["notes"]))
        self.assertEqual(G.gate(window(lb=(60, 55)), profile(latency=lat), now=NOW)["verdict"], "ALLOWED")

    def test_overlap_duplication(self):
        lat = {"p95Minutes": 60, "maxMinutes": 90, "samples": 100}
        r = G.gate(window(kind="schedule", lb=(120, 120), iv=(5, 10)), profile(latency=lat), now=NOW)
        self.assertEqual(r["verdict"], "ALLOWED")
        o = by_name(r, "overlap")
        self.assertEqual(o["figures"]["expectedMaxEmissionsPerEvent"], 12)
        self.assertIn("up to 12 emissions per event", o["reason"])
        self.assertIn("suppression or a unique key", o["reason"])
        self.assertEqual(r["expectedMaxEmissionsPerEvent"], 12)
        r = G.gate(window(kind="schedule", lb=(120, 120), iv=(5, 10), dedupe="unique key event.id"),
                   profile(latency=lat), now=NOW)
        self.assertIn("dedupe declared", by_name(r, "overlap")["reason"])
        r = G.gate(window(lb=(60, 125), iv=(10, 10)), profile(latency=lat), now=NOW)
        self.assertEqual(r["expectedMaxEmissionsPerEvent"], 13)

    def test_shape_variants_and_bad_numbers(self):
        c = {"schema": "dl-change/1", "kind": "lookback", "rule": "r", "before": {"lookbackMinutes": 60, "intervalMinutes": 5},
             "after": {"lookbackMinutes": 400}}
        self.assertEqual(G.gate(c, profile(), now=NOW)["verdict"], "ALLOWED")
        for bad in (window(lb=(60, None)), window(lb=(60, -5)), window(lb=(60, "x")), window(iv=(None, 0)),
                    window(kind="schedule", iv=(5, None))):
            with self.assertRaises(ValueError):
                G.gate(bad, profile())

    def test_stale_profile_noted(self):
        r = G.gate(window(lb=(60, 400)), profile(measuredAt="2026-09-01T00:00:00Z"), now=NOW)
        self.assertTrue(any("days old" in n for n in r["notes"]))


class Promotion(unittest.TestCase):
    def test_allowed(self):
        r = G.gate(promotion(), profile(), now=NOW)
        self.assertEqual(r["verdict"], "ALLOWED", r["checks"])

    def test_low_attribution_withheld(self):
        at = {"fields": ["a"], "populated": 227, "of": 4644, "sharePct": 4.9, "display": "4.9% (227 of 4,644)",
              "minPct": 80, "ok": False}
        r = G.gate(promotion(), profile(attribution=at), now=NOW)
        self.assertEqual(r["verdict"], "WITHHELD")
        self.assertIn("attribution 4.9% (227 of 4,644)", by_name(r, "attribution")["reason"])
        r = G.gate(promotion(), None, now=NOW)
        self.assertIn("not profiled", by_name(r, "attribution")["reason"])

    def test_window_below_latency_blocked(self):
        r = G.gate(promotion(after={"lookbackMinutes": 45, "intervalMinutes": 5}), profile(), now=NOW)
        self.assertEqual(r["verdict"], "BLOCKED")
        r = G.gate(promotion(after={}), profile(), now=NOW)
        self.assertIn("window not stated", by_name(r, "latency")["reason"])

    def test_variants(self):
        vs = [{"value": "ReportExport", "events": 4000}, {"value": "ReportExported", "events": 644}]
        r = G.gate(promotion(), profile(variants=vs), now=NOW)
        self.assertEqual(r["verdict"], "WITHHELD")
        self.assertIn("not proven equivalent", by_name(r, "variants")["reason"])
        self.assertEqual(G.gate(promotion(variantScope="ReportExport"), profile(variants=vs), now=NOW)["verdict"], "ALLOWED")
        self.assertEqual(G.gate(promotion(variantScope="Other"), profile(variants=vs), now=NOW)["verdict"], "WITHHELD")
        eq = {"equivalent": True, "provenBy": "controlled event q-5"}
        self.assertEqual(G.gate(promotion(variantEquivalence=eq), profile(variants=vs), now=NOW)["verdict"], "ALLOWED")
        no = {"equivalent": False, "provenBy": None}
        self.assertEqual(G.gate(promotion(variantEquivalence=no), profile(variants=vs), now=NOW)["verdict"], "WITHHELD")

    def test_backtest(self):
        r = G.gate(promotion(backtest={"events": 12000, "emissions": 0, "days": 7}), profile(), now=NOW)
        self.assertEqual(r["verdict"], "WITHHELD")
        self.assertEqual(by_name(r, "backtest")["reason"], "zero emissions: check variant and latency before "
                         "promotion (0 over 12,000 source events in 7 days)")
        r = G.gate(promotion(backtest=None), profile(), now=NOW)
        self.assertIn("no backtest", by_name(r, "backtest")["reason"])
        r = G.gate(promotion(backtest={"events": 50, "emissions": 0, "days": 7}), profile(), now=NOW)
        self.assertEqual(r["verdict"], "ALLOWED")
        self.assertTrue(any("prove-it-fires" in n for n in r["notes"]))


class Threshold(unittest.TestCase):
    def base(self, **over):
        c = {"schema": "dl-change/1", "kind": "threshold", "rule": "r", "field": "bytes_out", "before": 1000,
             "after": 5000, "rationale": "peak volume"}
        c.update(over)
        return c

    def test_unit(self):
        self.assertEqual(G.gate(self.base(), now=NOW)["verdict"], "WITHHELD")
        self.assertEqual(G.gate(self.base(unitVerified=True), now=NOW)["verdict"], "ALLOWED")
        self.assertEqual(G.gate(self.base(unitCitation="vendor field reference"), now=NOW)["verdict"], "ALLOWED")
        self.assertEqual(G.gate(self.base(unitVerified="yes"), now=NOW)["verdict"], "WITHHELD")
        r = G.gate(self.base(unitVerified=True, rationale=""), now=NOW)
        self.assertTrue(any("no rationale" in n for n in r["notes"]))


class EvidenceLink(unittest.TestCase):
    def test_prior_and_stale_citations(self):
        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "ev")
            old, _ = E.add(store, "disposition", "rule=rule-1", "sync-tool benign", "alert a-2", valid_days=30,
                           now=NOW - dt.timedelta(days=60))
            cur, _ = E.add(store, "disposition", "rule=rule-1", "backup-agent benign", "alert a-1",
                           now=NOW - dt.timedelta(days=5))
            E.add(store, "finding", "rule=other", "unrelated", "q-1", now=NOW)
            ch = exclusion(benignEvidence={"backup-agent": [cur["id"]], "sync-tool": [old["id"]]})
            r = G.gate(ch, diff=DIFF_PASS, evidence_dir=store, now=NOW)
            self.assertEqual(r["verdict"], "WITHHELD")
            reason = by_name(r, "benignEvidence")["reason"]
            self.assertIn("not verified benign: sync-tool", reason)
            self.assertIn("stale", reason)
            ids = {p["id"]: p for p in r["priorEvidence"]}
            self.assertEqual(set(ids), {old["id"], cur["id"]})
            self.assertEqual((ids[old["id"]]["status"], ids[cur["id"]]["status"]), ("stale", "current"))
            self.assertTrue(any(n.startswith("stale disposition") for n in r["notes"]))
            self.assertTrue(any("review it before redoing" in n for n in r["notes"]))

    def test_citation_must_be_benign_record_for_subject(self):
        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "ev")
            prof, _ = E.add(store, "profile", "rule=rule-1", "a profile", "q-1", now=NOW)
            other, _ = E.add(store, "disposition", "rule=other", "benign elsewhere", "alert a-9", now=NOW)
            good, _ = E.add(store, "disposition", "rule=rule-1", "benign here", "alert a-1", now=NOW)
            for cite, want in ((prof["id"], "WITHHELD"), (other["id"], "WITHHELD"), (good["id"], "ALLOWED")):
                ch = exclusion(values=["backup-agent"], benignEvidence={"backup-agent": [cite]})
                r = G.gate(ch, diff=DIFF_PASS, evidence_dir=store, now=NOW)
                self.assertEqual(r["verdict"], want, cite)

    def test_missing_store(self):
        r = G.gate(exclusion(), diff=DIFF_PASS, evidence_dir="/nonexistent/ev", now=NOW)
        self.assertEqual(r["priorEvidence"], [])
        self.assertTrue(any("no evidence store" in n for n in r["notes"]))


class Cli(unittest.TestCase):
    def run_cli(self, argv):
        buf, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            rc = G.main(argv)
        return rc, json.loads(buf.getvalue()) if buf.getvalue().strip() else None

    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            def w(name, obj):
                p = os.path.join(d, name)
                with open(p, "w") as fh:
                    json.dump(obj, fh)
                return p
            prof = w("p.json", profile())
            rc, out = self.run_cli(["check", w("a.json", window(lb=(60, 400))), "--profile", prof])
            self.assertEqual((rc, out["verdict"], out["schema"]), (0, "ALLOWED", "dl-tune-gate/1"))
            self.assertEqual(self.run_cli(["check", w("b.json", window(lb=(60, 45))), "--profile", prof])[0], 3)
            self.assertEqual(self.run_cli(["check", w("c.json", window(lb=(60, 400)))])[0], 4)
            self.assertEqual(self.run_cli(["check", w("d.json", {"kind": "nope", "rule": "r"})])[0], 2)
            self.assertEqual(self.run_cli(["check", os.path.join(d, "missing.json")])[0], 2)
            self.assertEqual(self.run_cli(["check", w("e.json", exclusion()), "--diff", w("f.json", DIFF_PASS),
                                           "--evidence-dir", os.path.join(d, "ev"), "--now", "2026-12-10T00:00:00Z"])[0], 0)


if __name__ == "__main__":
    unittest.main()
