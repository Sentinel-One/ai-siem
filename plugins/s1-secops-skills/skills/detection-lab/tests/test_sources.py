"""Source discovery and profiling (dl_sources.py). Offline; synthetic figures and names only.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import dl_sources as S  # noqa: E402

PQ_BANNED = (" | head", "== null", "count_distinct", "round(", "sort desc", "sort asc", " not ")


def _run(argv):
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        rc = S.main(argv)
    out = buf.getvalue()
    return rc, json.loads(out) if out.strip() else None


def _write(d, name, obj):
    p = os.path.join(d, name)
    with open(p, "w") as fh:
        json.dump(obj, fh)
    return p


class Discover(unittest.TestCase):
    def test_both_anchors_and_exclusions(self):
        r = S.discover_queries(7)
        names = [q["name"] for q in r["queries"]]
        self.assertEqual(names, ["byDataSourceName", "byServerHostOnly", "nameHostPairs"])
        for q in r["queries"]:
            self.assertEqual(q["status"], "UNTESTED")
            self.assertEqual(q["startTime"], "7d")
            self.assertIn("tag != 'logVolume'", q["query"])
            self.assertIn("!(dtest_run = *)", q["query"])
            self.assertIn("| sort -events | limit 1000", q["query"])
            for bad in PQ_BANNED:
                self.assertNotIn(bad, q["query"])
        self.assertTrue(r["queries"][1]["query"].startswith("!(dataSource.name = *) serverHost = *"))
        self.assertIn("by dataSource.name, serverHost", r["queries"][2]["query"])

    def test_bad_days(self):
        for bad in (0, -1, 1.5, True, "x"):
            with self.assertRaises(ValueError):
                S.discover_queries(bad)


class Reconcile(unittest.TestCase):
    NAMES = {"data": {"columns": [{"name": "dataSource.name"}, {"name": "events"}],
                      "values": [["Example Identity", 5000], ["Example Firewall", 90000]]}}
    HOSTS = [{"serverHost": "example-audit-bucket", "events": 84000}, {"serverHost": "", "events": 3}]

    def test_flags_host_only(self):
        r = S.reconcile(self.NAMES, self.HOSTS)
        self.assertEqual(r["schema"], "dl-source-list/1")
        self.assertEqual([s["anchor"] for s in r["sources"]], ["Example Firewall", "Example Identity", "example-audit-bucket"])
        host = r["sources"][-1]
        self.assertEqual((host["anchorField"], host["hostOnly"]), ("serverHost", True))
        self.assertEqual(host["anchorQuery"], "serverHost = 'example-audit-bucket'")
        self.assertEqual(r["hostOnly"], ["example-audit-bucket"])
        self.assertFalse(r["sources"][0]["hostOnly"])
        self.assertTrue(any("found only by serverHost" in n for n in r["notes"]))

    def test_cross_reference(self):
        cross = [{"dataSource.name": "Example Identity", "serverHost": "idp-collector", "events": 5000},
                 {"dataSource.name": "Example Audit", "serverHost": "example-audit-bucket", "events": 10}]
        r = S.reconcile(self.NAMES, self.HOSTS, cross)
        ident = next(s for s in r["sources"] if s["anchor"] == "Example Identity")
        self.assertEqual(ident["serverHosts"], ["idp-collector"])
        host = next(s for s in r["sources"] if s["hostOnly"])
        self.assertEqual(host["alsoNamedAs"], ["Example Audit"])
        self.assertTrue(any("also carries dataSource.name" in n for n in r["notes"]))

    def test_capped_and_bad_rows(self):
        many = [{"dataSource.name": f"s{i}", "events": 1} for i in range(1000)]
        self.assertTrue(any("capped" in n for n in S.reconcile(many, [])["notes"]))
        with self.assertRaises(ValueError):
            S.reconcile([{"dataSource.name": "x"}], [])

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = _run(["reconcile", _write(d, "n.json", self.NAMES), _write(d, "h.json", self.HOSTS)])
            self.assertEqual(rc, 0)
            self.assertEqual(len(out["sources"]), 3)
            bad = os.path.join(d, "bad.json")
            with open(bad, "w") as fh:
                fh.write("{not json")
            self.assertEqual(_run(["reconcile", bad, bad])[0], 2)


class ProfileQueries(unittest.TestCase):
    def q(self, **kw):
        args = dict(anchor_field="serverHost", anchor="example-audit-bucket", fields=["action"],
                    attribution=["actor.user.name", "src.ip.address"], discriminator="event.type")
        args.update(kw)
        r = S.profile_queries(**args)
        return r, {q["name"]: q for q in r["queries"]}

    def test_counts_per_field_attribution_variants(self):
        r, qs = self.q()
        for name in ("events", "eventsPerDay", "field:action", "field:actor.user.name", "field:src.ip.address",
                     "field:event.type", "attribution", "variants", "variantMissing"):
            self.assertIn(name, qs)
        base = "serverHost = 'example-audit-bucket' tag != 'logVolume' !(dtest_run = *)"
        for q in r["queries"]:
            self.assertTrue(q["query"].startswith(base), q["query"])
            self.assertEqual(q["status"], "UNTESTED")
            for bad in PQ_BANNED:
                self.assertNotIn(bad, q["query"])
        self.assertEqual(qs["field:action"]["query"], base + " action = * | group populated=count()")
        self.assertIn("actor.user.name = * src.ip.address = * | group populated=count()", qs["attribution"]["query"])
        self.assertIn("timebucket('1d')", qs["eventsPerDay"]["query"])
        self.assertIn("!(event.type = *)", qs["variantMissing"]["query"])
        self.assertEqual(set(r["resultsTemplate"]["results"]), set(qs))
        self.assertNotIn("latency", qs)

    def test_latency_defaults_to_timestamp_and_strptime(self):
        r, qs = self.q(event_time="event.created")
        lat = qs["latency"]["query"]
        self.assertIn("event.created = * | let dl_evt = strptime(event.created, '%Y-%m-%dT%H:%M:%SZ') "
                      "| let dl_lag_min = (timestamp - dl_evt) / 60000000000 | group samples=count()", lat)
        for agg in ("p50(dl_lag_min)", "p95(dl_lag_min)", "max(dl_lag_min)", "min(dl_lag_min)", "avg(dl_lag_min)"):
            self.assertIn(agg, lat)
        self.assertEqual(qs["latency"]["status"], "UNTESTED")
        self.assertTrue(any("reads about 0" in n for n in r["notes"]))
        r, qs = self.q(event_time="event.created", time_format="%Y-%m-%d %H:%M:%S")
        self.assertIn("strptime(event.created, '%Y-%m-%d %H:%M:%S')", qs["latency"]["query"])

    def test_latency_overrides(self):
        r, qs = self.q(event_time="event_ts", event_unit="ms", ingest_time="recv_ts", ingest_unit="s")
        self.assertIn("event_ts = * recv_ts = * | let dl_evt = number(event_ts) * 1000000 "
                      "| let dl_lag_min = (number(recv_ts) * 1000000000 - dl_evt) / 60000000000", qs["latency"]["query"])
        with self.assertRaises(ValueError):
            self.q(event_time="event_ts", ingest_time="recv_ts")  # no unit for the receive field
        with self.assertRaises(ValueError):
            self.q(ingest_time="recv_ts", ingest_unit="ms")  # no event time
        with self.assertRaises(ValueError):
            self.q(event_time="event_ts", time_format="%Y'")

    def test_anchor_validation(self):
        with self.assertRaises(ValueError):
            S.anchor_term("source", "x")
        with self.assertRaises(ValueError):
            S.anchor_term("serverHost", "it's")
        self.assertEqual(S.anchor_term("dataSource.name", "Example Audit"), "dataSource.name = 'Example Audit'")
        self.assertEqual(_run(["profile-queries", "--anchor-field", "serverHost", "--anchor", "h",
                               "--fields", "bad field"])[0], 2)
        rc, out = _run(["profile-queries", "--anchor-field", "dataSource.name", "--anchor", "Example Audit",
                        "--event-time", "a", "--ingest-time", "b", "--ingest-time-unit", "ms"])
        self.assertEqual(rc, 0)
        self.assertIn("latency", [q["name"] for q in out["queries"]])


def results(**over):
    r = {"anchor": {"field": "serverHost", "value": "example-audit-bucket"}, "window": {"days": 7},
         "measuredAt": "2026-12-01T00:00:00Z", "attributionFields": ["actor.user.name", "src.ip.address"],
         "discriminator": "event.type",
         "results": {"events": 4644, "field:actor.user.name": [{"populated": 300}], "field:action": {"populated": 4644},
                     "attribution": {"data": {"columns": [{"name": "populated"}], "values": [[227]]}},
                     "variants": [{"event.type": "ReportExport", "events": 4000}, {"event.type": "ReportExported", "events": 644}],
                     "latency": [{"samples": 4644, "p50Minutes": 159, "p95Minutes": 300, "maxMinutes": 900}]}}
    r["results"].update(over)
    return r


class Profile(unittest.TestCase):
    def test_shape_and_shares(self):
        p = S.profile(results())
        self.assertEqual(p["schema"], "dl-source-profile/1")
        self.assertEqual(p["anchor"]["query"], "serverHost = 'example-audit-bucket'")
        self.assertEqual(p["events"], 4644)
        f = p["fields"]["actor.user.name"]
        self.assertEqual((f["populated"], f["of"], f["sharePct"]), (300, 4644, 6.5))
        self.assertEqual(f["display"], "6.5% (300 of 4,644)")
        a = p["attribution"]
        self.assertEqual((a["sharePct"], a["ok"], a["display"]), (4.9, False, "4.9% (227 of 4,644)"))
        self.assertEqual([v["value"] for v in p["variants"]], ["ReportExport", "ReportExported"])
        self.assertTrue(any("not proven equivalent" in n for n in p["notes"]))
        self.assertEqual((p["latency"]["p50Minutes"], p["latency"]["p95Minutes"], p["latency"]["basis"]), (159, 300, "p95"))

    def test_attribution_ok(self):
        p = S.profile(results(attribution=4000), min_attribution=80)
        self.assertTrue(p["attribution"]["ok"])
        self.assertFalse(S.profile(results(attribution=3000))["attribution"]["ok"])

    def test_latency_negative_near_zero_and_absent(self):
        p = S.profile(results(latency=[{"samples": 10, "p50Minutes": 3, "p95Minutes": 40, "maxMinutes": 200,
                                        "minMinutes": -2, "avgMinutes": 9}]))
        self.assertEqual((p["latency"]["minMinutes"], p["latency"]["basis"]), (-2, "p95"))
        self.assertTrue(any("negative lag (min -2" in n and "not clamped" in n for n in p["notes"]))
        p = S.profile(results(latency=[{"samples": 10, "maxMinutes": 200}]))
        self.assertEqual((p["latency"]["basis"], p["latency"]["p95Minutes"]), ("max", None))
        p = S.profile(results(latency=[{"samples": 500, "p50Minutes": 0, "p95Minutes": 0.1, "maxMinutes": 0.2,
                                        "minMinutes": 0}]))
        self.assertIsNone(p["latency"])
        self.assertTrue(any("reads about 0" in n for n in p["notes"]))
        r = results()
        del r["results"]["latency"]
        p = S.profile(r)
        self.assertIsNone(p["latency"])
        self.assertTrue(any("ingestion latency not measured" in n for n in p["notes"]))
        p = S.profile(results(latency=[{"samples": 0}]))
        self.assertIsNone(p["latency"])

    def test_inconsistent_and_bad(self):
        p = S.profile(results(**{"field:action": 9999}))
        self.assertNotIn("action", p["fields"])
        self.assertTrue(any("different windows" in n for n in p["notes"]))
        with self.assertRaises(ValueError):
            S.profile(results(events=None))
        with self.assertRaises(ValueError):
            S.profile([1])
        with self.assertRaises(ValueError):
            S.profile(results(), min_attribution=120)

    def test_unparsed_values_noted(self):
        p = S.profile(results(**{"topValues:action": [{"action": '{"op": "clone", "repo": "x"}', "events": 5}]}))
        self.assertTrue(any("unparsed" in n for n in p["notes"]))

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            rc, out = _run(["profile", _write(d, "r.json", results()), "--min-attribution", "4"])
            self.assertEqual(rc, 0)
            self.assertTrue(out["attribution"]["ok"])


class Variants(unittest.TestCase):
    A = {"confirmedFields": ["timestamp", "user", "report.id", "rows"]}
    B = ["timestamp", "user", "report.id", "row_count"]

    def test_different_fields_not_equivalent(self):
        r = S.variants(self.A, self.B, "ReportExport", "ReportExported", proven_by="doc 1")
        self.assertEqual((r["onlyInA"], r["onlyInB"]), (["rows"], ["row_count"]))
        self.assertEqual(r["shared"], ["report.id", "timestamp", "user"])
        self.assertFalse(r["equivalent"])
        self.assertIn("not proven equivalent", r["statement"])
        self.assertIn("does not override", r["statement"])

    def test_same_fields_need_proof(self):
        r = S.variants(self.B, list(self.B))
        self.assertTrue(r["sameFieldSet"])
        self.assertFalse(r["equivalent"])
        self.assertIn("not proven equivalent", r["statement"])
        r = S.variants(self.B, list(self.B), proven_by="controlled event q-123")
        self.assertTrue(r["equivalent"])
        self.assertEqual(r["provenBy"], "controlled event q-123")

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            S.variants({"x": 1}, self.B)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(_run(["variants", _write(d, "a.json", 5), _write(d, "b.json", self.B)])[0], 2)
            rc, out = _run(["variants", _write(d, "a.json", self.A), _write(d, "b.json", self.B)])
            self.assertEqual((rc, out["equivalent"]), (0, False))



class PlatformHostsAndLabels(unittest.TestCase):
    def test_platform_hosts_flagged(self):
        r = S.reconcile({"rows": [{"dataSource.name": "Okta", "events": 5}]},
                        {"rows": [{"serverHost": "scalyr-alert-logs", "events": 9},
                                  {"serverHost": "github_s3", "events": 4}]})
        by = {x["anchor"]: x for x in r["sources"]}
        self.assertTrue(by["scalyr-alert-logs"].get("platform"))
        self.assertNotIn("platform", by["github_s3"])
        self.assertTrue(by["github_s3"]["hostOnly"])
        self.assertTrue(any("platform-internal" in n for n in r["notes"]))

    def test_library_call_validates_field_names(self):
        for kw in ({"fields": ["a b"]}, {"attribution": ["x|y"]}, {"discriminator": "d) or (1"},
                   {"event_time": "t'"}, {"ingest_time": "i;"}):
            with self.assertRaises(ValueError, msg=str(kw)):
                S.profile_queries("dataSource.name", "Okta", **kw)


class Overlap(unittest.TestCase):
    PLAN = S.overlap_queries("serverHost", "idp-raw", "uid", "dataSource.name", "IdP", "metadata.uid", 5,
                             "2027-01-15T10:00:00Z")

    @staticmethod
    def keys(*ks, **meta):
        out = {"columns": [{"name": "k"}, {"name": "n"}], "values": [[k, 1] for k in ks]}
        out.update(meta)
        return out

    def test_queries_exclude_proof_and_metering_and_share_one_window(self):
        qs = self.PLAN["queries"]
        self.assertEqual({q["startTime"] for q in qs}, {"2027-01-15T09:55:00Z"})
        for q in qs:
            self.assertIn("tag != 'logVolume'", q["query"])
            self.assertIn("!(dtest_run = *)", q["query"])
            for bad in PQ_BANNED:
                self.assertNotIn(bad, q["query"])

    def test_verdicts(self):
        self.assertEqual(S.overlap(self.keys("1", "2"), self.keys("2", "1"))["verdict"], "EXACT_DUPLICATE")
        r = S.overlap(self.keys(*map(str, range(20))), self.keys(*map(str, range(1, 20))))
        self.assertEqual((r["verdict"], r["completeFeed"]), ("SUPERSET", "a"))
        r = S.overlap(self.keys("1", "2"), self.keys("1", "2", "3", "4", "5"))
        self.assertEqual((r["verdict"], r["completeFeed"]), ("SUPERSET", "b"))
        self.assertIn("select B alone", r["recommendation"])
        r = S.overlap(self.keys(*map(str, range(20))), self.keys(*map(str, range(1, 21))))
        self.assertEqual(r["verdict"], "MOSTLY_SHARED")
        self.assertEqual(S.overlap(self.keys("1", "2", "3"), self.keys("3", "4"))["verdict"], "PARTIAL_OVERLAP")
        self.assertEqual(S.overlap(self.keys("1"), self.keys("2"))["verdict"], "DISJOINT")

    def test_truncated_or_empty_is_inconclusive(self):
        self.assertEqual(S.overlap(self.keys("1", omittedEvents=40), self.keys("1"))["verdict"], "INCONCLUSIVE")
        self.assertEqual(S.overlap(self.keys("1", partialResultsDueToTimeLimit=True), self.keys("1"))["verdict"],
                         "INCONCLUSIVE")
        self.assertEqual(S.overlap(self.keys(), self.keys("1"))["verdict"], "INCONCLUSIVE")
        self.assertEqual(S.overlap(self.keys("1", rowCount=1, totalRows=78), self.keys("1"))["verdict"], "INCONCLUSIVE")

    def test_audit_flags_double_count_and_incomplete(self):
        dup = S.overlap(self.keys("1"), self.keys("1"), plan=self.PLAN)
        part = S.overlap(self.keys("1", "2"), self.keys("2", "3"), plan=dict(self.PLAN, queries=[
            dict(self.PLAN["queries"][0], anchor={"field": "serverHost", "value": "audit-a"}),
            dict(self.PLAN["queries"][1], anchor={"field": "serverHost", "value": "audit_b"})]))
        items = [{"id": "both", "query": "dataSource.name='IdP' OR serverHost='idp-raw' | group n=count() by user"},
                 {"id": "one", "query": "dataSource.name='IdP' | filter outcome='FAILURE'"},
                 {"id": "half", "query": "serverHost in ('audit-a') | columns Action"},
                 {"id": "neither", "query": "dataSource.name='Other' x=1"}]
        res = S.audit_selectors([dup, part], items)
        got = {r["id"]: [f["rule"] for f in r["flags"]] for r in res["rows"]}
        self.assertEqual(got, {"both": ["E_DOUBLE_COUNT"], "half": ["W_INCOMPLETE_FEED"]})

    def test_audit_superset_flags_only_the_smaller_feed(self):
        sup = S.overlap(self.keys("1", "2", "3"), self.keys("1", "2"), plan=self.PLAN)
        a_anchor = self.PLAN["queries"][0]["anchor"]
        b_anchor = self.PLAN["queries"][1]["anchor"]
        items = [{"id": "big", "query": f"{a_anchor['field']}='{a_anchor['value']}' | group n=count()"},
                 {"id": "small", "query": f"{b_anchor['field']}='{b_anchor['value']}' | group n=count()"},
                 {"id": "both", "query": f"{a_anchor['field']}='{a_anchor['value']}' OR "
                                         f"{b_anchor['field']}='{b_anchor['value']}' | group n=count()"}]
        got = {r["id"]: [f["rule"] for f in r["flags"]] for r in S.audit_selectors([sup], items)["rows"]}
        self.assertEqual(got, {"small": ["W_INCOMPLETE_FEED"], "both": ["W_OVERLAP_COUNTED_TWICE"]})

    def test_audit_needs_anchors(self):
        with self.assertRaises(ValueError):
            S.audit_selectors([S.overlap(self.keys("1"), self.keys("1"))], [{"query": "x=1"}])


if __name__ == "__main__":
    unittest.main()
