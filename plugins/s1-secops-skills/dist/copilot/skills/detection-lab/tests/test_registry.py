"""Offline registry, lag-interpretation and advisor regressions; no tenant or network access."""
import json
import sys
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL / "scripts"))
import dl_profile  # noqa: E402
import dl_registry as R  # noqa: E402

TODAY = date(2026, 12, 17)
WIN = {"windowStart": "2026-12-17T10:00:00Z", "windowEnd": "2026-12-17T10:20:00Z"}


def evidence(**over):
    feed = {
        "key": "feed-a", "selector": "serverHost='feed-a'", "role": "APPLICATION_AUDIT", "owningApplication": "App A",
        "contentKind": "event_stream", "parser": {"name": None, "version": None, "schemaShape": "OCSF", "status": "OBSERVED"},
        "eventTypes": {"field": "event.type", "top": [["Download", 10]], "distinctCount": 1},
        "fields": {"actor": [{"name": "actor.user.email_addr", "populationPct": 99.5}], "file": [{"name": "file.name", "populationPct": 80}],
                   "time": [{"name": "time"}]},
        "semantics": "one row per user action", "limitations": ["no device id"], "sensitivity": "MODERATE",
        "crossSourceKeys": [{"key": "actor.user.email_addr", "with": "feed-b", "strength": "plausible"}],
        "observations": [{"claim": "field population", "status": "OBSERVED", "queryId": "q-1", **WIN}],
    }
    feed.update(over)
    return {"schema": R.EVIDENCE_SCHEMA, "familyId": "fam", "family": "Family", "generatedAt": "2026-12-17T12:00:00Z",
            "feeds": [feed], "overlaps": [], "findings": [], "openQuestions": ["who owns it?"]}


class Lag(unittest.TestCase):
    def test_classes(self):
        c = lambda *a: R.interpret_lag(*a)["class"]
        self.assertEqual(c(28800, 29053, 29053, 0, 100), "TZ_OFFSET_SUSPECT")
        self.assertEqual(c(3572, 3840, 3840, 0, 100), "TZ_OFFSET_SUSPECT")
        self.assertEqual(c(6053, 7341, 7341, 0, 100), "BATCH_DELAYED")  # not near a whole hour
        self.assertEqual(c(774, 4040, 21587, 0, 100), "DELAYED")
        self.assertEqual(c(-0.5, -0.04, 2.4, 0, 100), "RECEIVE_STAMPED_LIKELY")
        self.assertEqual(c(3, 9, 12, 0, 100), "NEAR_REALTIME")
        self.assertEqual(c(None, None), "UNMEASURED")

    def test_offset_gets_no_lookback_and_delay_gets_tail_plus_margin(self):
        self.assertIsNone(R.interpret_lag(28800, 29053, 29053)["lookbackSeconds"])
        self.assertEqual(R.interpret_lag(205, 296, 648)["lookbackSeconds"], 600)  # 296 + 300 -> next minute

    def test_volume_trend_and_liveness(self):
        self.assertEqual(R.volume_trend(300, 700)["flag"], "SURGE")  # 3x the 7d daily mean (100)
        self.assertEqual(R.volume_trend(100, 700)["flag"], "STABLE")
        self.assertEqual(R.volume_trend(10, 700)["flag"], "DROP")
        self.assertEqual(R.volume_trend(10, 0)["flag"], "NO_7D_BASELINE")
        self.assertEqual(R.liveness(5), "LIVE")
        self.assertEqual(R.liveness(600), "STALE_UNVERIFIED")
        self.assertEqual(R.liveness(600, expected_daily=True), "STALE_OR_DAILY_BATCH")


class Evidence(unittest.TestCase):
    def test_valid_document(self):
        self.assertEqual(R.validate_evidence(evidence()), [])

    def test_privacy_screen_rejects_values_but_not_field_names(self):
        bad = evidence(semantics="contact jane.doe@example.com from 10.1.2.3")
        codes = [x["code"] for x in R.validate_evidence(bad)]
        self.assertEqual(codes.count("E_PRIVACY"), 2)
        self.assertEqual(R.validate_evidence(evidence(fields={"actor": [{"name": "actor.user.email_addr"}]})), [])

    def test_observed_requires_query_id_and_window(self):
        bad = evidence(observations=[{"claim": "x", "status": "OBSERVED"}])
        self.assertTrue(any(x["code"] == "E_OBSERVED" for x in R.validate_evidence(bad)))

    def test_sliced_observation_needs_query_text_and_gets_stable_id(self):
        sl = {"claim": "field population", "status": "OBSERVED", "queryId": None, "query": "x | group n=count()", **WIN}
        d = evidence(observations=[sl])
        self.assertEqual(R.validate_evidence(d), [])
        p = R.profile_from_feed(d, d["feeds"][0], tenant="lab", observed=TODAY)
        sel = next(c for c in p["claims"] if c["kind"] == "selector")
        self.assertTrue(sel["evidence"]["queryId"].startswith("sliced:"))
        self.assertEqual(dl_profile.validate(p, today=TODAY), [])
        d = evidence(observations=[{**sl, "query": ""}])
        self.assertTrue(any(x["code"] == "E_OBSERVED" for x in R.validate_evidence(d)))

    def test_privacy_screen_exempts_query_ids_and_loopback_only(self):
        d = evidence()
        d["overlaps"] = [{"id": "O", "feeds": ["a"], "verdict": "DISTINCT", "queryIds": ["v2.eyJ0eXBlIjoiUFEiLCJ0b2tlbiI6ImJiMzczNmY5LWI5MmItNDBjZC05ZjZmLTNlZmU3NzJkNzc3YSIs"]}]  # gitleaks:allow (synthetic LRQ query id)
        d["queryIndex"] = {"Q01": "v2.eyJ0eXBlIjoiUFEiLCJ0b2tlbiI6ImJiMzczNmY5LWI5MmItNDBjZC05ZjZmLTNlZmU3NzJkNzc3YSIs"}  # gitleaks:allow (synthetic LRQ query id)
        self.assertEqual(R.validate_evidence(d), [])
        self.assertEqual(R.validate_evidence(evidence(semantics="remote_addr is loopback 127.0.0.1")), [])
        self.assertTrue(R.validate_evidence(evidence(semantics="seen from 10.20.30.40")))
        qid = "v2.eyJ0eXBlIjoiUFEiLCJ0b2tlbiI6ImM4OWY3ZmM3LTE4NGQtNDQ2NS05OWVh"  # gitleaks:allow (synthetic LRQ query id)
        self.assertEqual(R.validate_evidence(evidence(semantics="see queryId " + qid)), [])
        self.assertTrue(R.validate_evidence(evidence(semantics="token " + qid[3:] + "AAAA")))  # a bare JWT-shaped value is still rejected

    def test_overlap_verdict_vocabulary_and_proof(self):
        d = evidence()
        d["overlaps"] = [{"id": "O1", "feeds": ["a", "b"], "verdict": "SAME"}]
        self.assertTrue(any(x["code"] == "E_OVERLAP" for x in R.validate_evidence(d)))
        d["overlaps"] = [{"id": "O1", "feeds": ["a", "b"], "verdict": "EXACT_DUPLICATE", "status": "OBSERVED"}]
        self.assertTrue(any(x["code"] == "E_OVERLAP" for x in R.validate_evidence(d)))
        d["overlaps"][0]["queryIds"] = ["q"]
        self.assertEqual(R.validate_evidence(d), [])

    def test_population_range_and_group_names(self):
        bad = evidence(fields={"actor": [{"name": "a", "populationPct": 140}], "bogus": []})
        self.assertGreaterEqual(len([x for x in R.validate_evidence(bad) if x["code"] == "E_FIELDS"]), 1)


class Advisor(unittest.TestCase):
    def profile(self, doc=None, **kw):
        doc = doc or evidence()
        lag = {"n": 1000, "p50": 205.0, "p95": 296.0, "max": 648.0, "neg": 0, "queryId": "q-lag", **WIN}
        return R.profile_from_feed(doc, doc["feeds"][0], tenant="lab", observed=TODAY, lag=lag, **kw)

    def test_profile_validates_with_dl_profile_and_keeps_labels_honest(self):
        p = self.profile()
        self.assertEqual(dl_profile.validate(p, today=TODAY), [])
        by = {(c["kind"], c["name"]): c for c in p["claims"]}
        self.assertEqual(by[("selector", "selector")]["status"], "OBSERVED")
        self.assertEqual(by[("field", "actor.user.email_addr")]["status"], "OBSERVED")
        self.assertEqual(by[("event_semantics", "event_semantics")]["status"], "REPORTED")  # INFERRED never exported as OBSERVED
        self.assertEqual(by[("latency", "latency")]["value"]["class"], "DELAYED")
        self.assertEqual(by[("latency", "latency")]["evidence"]["queryId"], "q-lag")
        self.assertEqual(by[("parser_name", "parser_name")]["status"], "UNKNOWN")
        self.assertEqual(by[("parser_version", "parser_version")]["value"], "unversioned")
        self.assertFalse(p["template"])

    def test_no_observation_means_no_observed_claims(self):
        d = evidence(observations=[{"claim": "guess", "status": "INFERRED"}])
        p = R.profile_from_feed(d, d["feeds"][0], tenant="lab", observed=TODAY)
        self.assertFalse(any(c["status"] == "OBSERVED" for c in p["claims"]))
        self.assertEqual(dl_profile.validate(p, today=TODAY), [])
        self.assertTrue(any("field discovery" in q for q in p["verificationQuestions"]))

    def test_observed_profile_exports_schema_only_with_parser_version(self):
        p = self.profile()
        r = dl_profile.observed_schema(p, tenant="lab", parser_version="unversioned", today=TODAY)
        self.assertTrue(r["ok"], r)
        self.assertIn("actor.user.email_addr", r["schemas"]["serverHost='feed-a'"])

    def test_markdown_mentions_selector_overlap_and_unknowns(self):
        d = evidence()
        d["overlaps"] = [{"id": "O1", "feeds": ["feed-a", "feed-b"], "verdict": "PARTIAL_OVERLAP", "status": "OBSERVED", "queryIds": ["q"], "dedupKey": "Id"}]
        md = R.advisor_markdown(d, [])
        for text in ("Source advisor: Family", "serverHost='feed-a'", "PARTIAL_OVERLAP", "Dedup key: Id", "Open questions"):
            self.assertIn(text, md)


class Rows(unittest.TestCase):
    CENSUS = [
        {"dataSource.name": "", "serverHost": "feed-a", "events_24h": "100", "last_epoch_s": "1000"},
        {"dataSource.name": "Named", "serverHost": "feed-a", "events_24h": "50", "last_epoch_s": "990"},
        {"dataSource.name": "Solo", "serverHost": "", "events_24h": "10", "last_epoch_s": "100"},
    ]

    def rows(self, **kw):
        classify = lambda key, ds, host: {"family": "Fam", "owning_application": "App", "role": "APP_AUDIT", "alert_suitability": "Y", "tier": 1}
        return {r["source_key"]: r for r in R.build_rows(self.CENSUS, classify=classify, census_end=1060, today=TODAY, **kw)}

    def test_merges_dataSource_variants_by_host_and_flags_unstable_selector(self):
        r = self.rows()
        self.assertEqual(set(r), {"feed-a", "Solo"})
        self.assertEqual(r["feed-a"]["events_24h"], 150)
        self.assertTrue(r["feed-a"]["selector_stability"].startswith("UNSTABLE"))
        self.assertEqual(r["feed-a"]["selector"], "serverHost='feed-a'")
        self.assertEqual(r["Solo"]["selector"], "dataSource.name='Solo'")

    def test_lag_volume_liveness_and_console_membership(self):
        lag = [{"dataSource.name": "", "serverHost": "feed-a", "n": "100", "p50_s": "3572", "p95_s": "3840", "max_s": "3840", "neg_lt_minus5s": "0", "window": "20min x"}]
        r = self.rows(lag=lag, console=["feed-a"], seven_day=[{"dataSource.name": "", "serverHost": "feed-a", "events_7d": "1050"}])
        self.assertEqual(r["feed-a"]["lag_class"], "TZ_OFFSET_SUSPECT")
        self.assertIn("short window", r["feed-a"]["lag_note"])
        self.assertEqual(r["feed-a"]["in_console_list"], "Y")
        self.assertEqual(r["feed-a"]["volume_trend"].split()[0], "STABLE")
        self.assertEqual(r["feed-a"]["liveness"], "LIVE")
        self.assertEqual(r["Solo"]["liveness"], "DELAYED_OR_BATCH")  # 16 min behind census end

    def test_history_gap_suppresses_trend_flag(self):
        r = self.rows(seven_day=[{"dataSource.name": "", "serverHost": "feed-a", "events_7d": "150"}], gaps={"feed-a": "no events 12-10..12-13"})
        self.assertTrue(r["feed-a"]["volume_trend"].startswith("BASELINE_GAP"))
        self.assertEqual(r["feed-a"]["history_gap"], "no events 12-10..12-13")
        self.assertEqual(r["Solo"]["history_gap"], "")

    def test_group_feed_selector_covers_member_hosts_but_explicit_feed_wins(self):
        g = evidence(key="group-x", selector="serverHost in ('feed-a','Solo')", semantics="group semantics")
        g["_file"] = "g.json"
        e = evidence(key="Solo", selector="serverHost='Solo'", semantics="explicit semantics")
        e["_file"] = "e.json"
        r = self.rows(evidence_docs=[g, e])
        self.assertEqual(r["feed-a"]["event_semantics"], "group semantics")
        self.assertEqual(r["Solo"]["event_semantics"], "explicit semantics")

    def test_evidence_fills_fields_and_unclassified_is_explicit(self):
        d = evidence(key="feed-a")
        d["_file"] = "fam.json"
        r = self.rows(evidence_docs=[d])
        self.assertIn("actor.user.email_addr 99.5%", r["feed-a"]["actor_fields"])
        self.assertEqual(r["feed-a"]["schema_status"], "OBSERVED")
        self.assertEqual(r["Solo"]["schema_status"], "UNVERIFIED")
        row = R.build_rows(self.CENSUS[:1], classify=lambda *a: None, census_end=1060)[0]
        self.assertEqual(row["family"], "UNCLASSIFIED")


class Cli(unittest.TestCase):
    def test_validate_and_advisor_commands(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            (t / "e.json").write_text(json.dumps(evidence()))
            self.assertEqual(R.main(["validate-evidence", str(t / "e.json")]), 0)
            lag = t / "lag.tsv"
            lag.write_text("dataSource.name\tserverHost\tn\tp50_s\tp95_s\tmax_s\tneg_lt_minus5s\n-\tfeed-a\t10\t205\t296\t648\t0\n")
            day = datetime.now(timezone.utc).date()  # claims expire, so the evidence is dated today
            rc = R.main(["advisor", str(t / "e.json"), "--tenant", "lab", "--observed", str(day), "--lag", str(lag),
                         "--lag-query-id", "q", "--lag-start", f"{day - timedelta(days=1)}T00:00:00Z", "--lag-end", f"{day}T00:00:00Z", "--out", str(t / "out")])
            self.assertEqual(rc, 0)
            self.assertTrue((t / "out" / "fam.feed-a.json").exists())
            self.assertTrue((t / "out" / "fam.advisor.md").exists())


if __name__ == "__main__":
    unittest.main()
