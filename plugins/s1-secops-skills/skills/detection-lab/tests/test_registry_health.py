"""Automated hazard discovery, source health and enrichment links; synthetic data only."""
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
import dl_registry as R  # noqa: E402
from test_registry import Rows, evidence  # noqa: E402
from test_registry_integration import RegistryFixture  # noqa: E402

EV = {"queryId": "q-1", "windowStart": "2026-12-17T08:00:00Z", "windowEnd": "2026-12-17T09:00:00Z"}


def probes(*items):
    return {"schema": R.PROBES_SCHEMA, "probes": list(items)}


def found(*items):
    return R.discover_hazards(probes(*items))


class Discovery(unittest.TestCase):
    def test_duplicate_ratio_reproduces_the_hand_found_salesforce_and_confluence_numbers(self):
        r = found({"key": "sf", "kind": "duplicate_ratio", "rows": 29178, "distinct": 4765, "dedupeKey": ["REQUEST_ID"], **EV},
                  {"key": "conf", "kind": "duplicate_ratio", "rows": 197703, "distinct": 38539, "dedupeKey": ["creationDate"], "staleShare": 0.99, **EV})
        self.assertEqual(r["hazards"]["sf"][0]["code"], "DUPLICATE_RECORDS")
        self.assertEqual(r["hazards"]["conf"][0]["code"], "REPLAYED_EVENTS")
        self.assertEqual(r["hazards"]["sf"][0]["status"], "OBSERVED")
        self.assertEqual(r["hazards"]["sf"][0]["dedupeKey"], ["REQUEST_ID"])
        self.assertEqual(r["hazards"]["sf"][0]["measured"]["ratio"], 6.12)
        self.assertEqual(r["rejected"], [])

    def test_below_threshold_is_no_hazard_and_a_probe_without_evidence_is_rejected(self):
        self.assertEqual(found({"key": "k", "kind": "duplicate_ratio", "rows": 100, "distinct": 99, "dedupeKey": ["id"], **EV})["hazards"], {})
        r = found({"key": "k", "kind": "duplicate_ratio", "rows": 100, "distinct": 10, "dedupeKey": ["id"]})
        self.assertEqual((r["hazards"], r["rejected"][0]["code"]), ({}, "E_NO_EVIDENCE"))
        r = found({"key": "k", "kind": "duplicate_ratio", "rows": 100, "distinct": 10, "dedupeKey": ["id"], "queryId": "q", "windowStart": "a"})
        self.assertEqual(r["rejected"][0]["code"], "E_NO_EVIDENCE")  # window incomplete
        sliced = {"key": "k", "kind": "duplicate_ratio", "rows": 100, "distinct": 10, "dedupeKey": ["id"], "query": "x | group n=count()",
                  "windowStart": "a", "windowEnd": "b"}
        self.assertIn("query", found(sliced)["hazards"]["k"][0]["evidence"])

    def test_bad_measurements_are_rejected_not_coerced(self):
        for pr in ({"kind": "duplicate_ratio", "rows": 5, "distinct": 9, "dedupeKey": ["id"]}, {"kind": "duplicate_ratio", "rows": 5, "distinct": 5, "dedupeKey": []},
                   {"kind": "daily_counts", "counts": {"2026-12-01": "many"}}, {"kind": "producer_mix", "shares": {"a": 2}}, {"kind": "nope"}):
            r = found({"key": "k", **pr, **EV})
            self.assertEqual((r["hazards"], len(r["rejected"])), ({}, 1), pr)
        self.assertEqual(R.discover_hazards({"schema": "x"})["rejected"][0]["code"], "E_SCHEMA")

    def test_daily_counts_find_gaps_and_row_caps(self):
        days = [f"2026-12-{d:02d}" for d in range(1, 15)]
        counts = {d: 1000 + 7 * i for i, d in enumerate(days)}  # varied, so no cap pattern
        counts.update({"2026-12-10": 0, "2026-12-11": 40})
        r = found({"key": "gappy", "kind": "daily_counts", "counts": counts, **EV})["hazards"]["gappy"]
        self.assertEqual([h["code"] for h in r], ["INGESTION_GAP"])  # varied counts: a gap, not a cap
        gap = next(h for h in r if h["code"] == "INGESTION_GAP")
        self.assertEqual(gap["measured"]["days"], ["2026-12-10", "2026-12-11"])
        capped = {d: 10000 for d in days}
        cap = found({"key": "cap", "kind": "daily_counts", "counts": capped, **EV})["hazards"]["cap"]
        self.assertEqual([h["code"] for h in cap], ["ROW_CAP"])
        self.assertEqual(cap[0]["status"], "INFERRED")  # a cap is a reading of the pattern, not an observation
        self.assertEqual(found({"key": "x", "kind": "daily_counts", "counts": {d: 100 + i for i, d in enumerate(days)}, **EV})["hazards"], {})
        self.assertEqual(found({"key": "x", "kind": "daily_counts", "counts": {d: 7 for d in days}, **EV})["hazards"], {})  # constant but small
        self.assertEqual(found({"key": "x", "kind": "daily_counts", "counts": {"2026-12-01": 5, "2026-12-02": 0}, **EV})["hazards"], {})  # too few days

    def test_days_missing_from_the_window_count_as_zero(self):
        win = {"queryId": "q-2", "windowStart": "2026-12-01T00:00:00Z", "windowEnd": "2026-12-15T00:00:00Z"}
        counts = {f"2026-12-{d:02d}": 500 + d for d in range(1, 15) if d not in (6, 7, 8)}
        gap = found({"key": "holey", "kind": "daily_counts", "counts": counts, **win})["hazards"]["holey"][0]
        self.assertEqual(gap["measured"]["days"], ["2026-12-06", "2026-12-07", "2026-12-08"])
        bad = {**win, "windowStart": "not a date"}
        self.assertEqual(found({"key": "k", "kind": "daily_counts", "counts": counts, **bad})["rejected"][0]["code"], "E_WINDOW")

    def test_trailing_grace_days_keep_a_late_batch_from_reading_as_a_gap(self):
        win = {"queryId": "q-3", "windowStart": "2026-12-01T00:00:00Z", "windowEnd": "2026-12-11T00:00:00Z"}
        counts = {f"2026-12-{d:02d}": 800 + d for d in range(1, 10)}  # 12-10 has not landed yet
        self.assertEqual(found({"key": "b", "kind": "daily_counts", "counts": counts, **win})["hazards"]["b"][0]["measured"]["days"], ["2026-12-10"])
        self.assertEqual(found({"key": "b", "kind": "daily_counts", "counts": counts, "trailingGraceDays": 1, **win})["hazards"], {})
        self.assertEqual(found({"key": "b", "kind": "daily_counts", "counts": counts, "trailingGraceDays": -1, **win})["rejected"][0]["code"], "E_MEASURE")

    def test_a_measured_hazard_enriches_the_derived_warning_of_the_same_code(self):
        h = {"feed-a": [{"code": "INGESTION_GAP", "status": "OBSERVED", "detail": "days 10-13", "evidence": EV, "measured": {"days": ["d"]}}]}
        row = Rows.rows.__get__(Rows())(hazards=h, gaps={"feed-a": "hand note"})["feed-a"]
        ws = [x for x in json.loads(row["warnings"]) if x["code"] == "INGESTION_GAP"]
        self.assertEqual(len(ws), 1)
        self.assertEqual(ws[0]["evidence"], EV)
        self.assertIn("hand note", ws[0]["detail"])

    def test_shape_drift_and_contamination(self):
        series = [{"bucket": f"h{i}", "presentPct": v} for i, v in enumerate([99, 98, 99, 2, 1, 2])]
        d = found({"key": "s", "kind": "field_presence", "field": "api.operation", "series": series, **EV})["hazards"]["s"][0]
        self.assertEqual((d["code"], d["measured"]["from"], d["measured"]["to"]), ("SHAPE_DRIFT", 99, 2))
        flat = [{"bucket": f"h{i}", "presentPct": 97 + (i % 2)} for i in range(6)]
        self.assertEqual(found({"key": "s", "kind": "field_presence", "field": "f", "series": flat, **EV})["hazards"], {})
        c = found({"key": "z", "kind": "producer_mix", "shares": {"zcc": 0.6, "powerquery": 0.4}, **EV})["hazards"]["z"][0]
        self.assertEqual((c["code"], c["status"]), ("HOST_CONTAMINATION", "INFERRED"))
        self.assertEqual(found({"key": "z", "kind": "producer_mix", "shares": {"zcc": 0.97, "other": 0.03}, **EV})["hazards"], {})

    def test_discovered_hazards_validate_and_flow_into_row_warnings_with_their_evidence(self):
        h = found({"key": "feed-a", "kind": "duplicate_ratio", "rows": 40, "distinct": 10, "dedupeKey": ["id"], **EV})["hazards"]
        self.assertEqual(R.validate_hazard(h["feed-a"][0]), [])
        row = Rows.rows.__get__(Rows())(hazards=h)["feed-a"]
        w = next(x for x in json.loads(row["warnings"]) if x["code"] == "DUPLICATE_RECORDS")
        self.assertEqual((w["evidence"]["queryId"], w["measured"]["ratio"], w["dedupeKey"]), ("q-1", 4.0, ["id"]))


class Health(unittest.TestCase):
    def row(self, codes=(), **kw):
        r = {"warnings": json.dumps([{"code": c, "status": "OBSERVED", "detail": "d"} for c in codes]), "lag_class": "NEAR_REALTIME",
             "schema_status": "OBSERVED", "liveness": "LIVE", "alert_suitability": "Y"}
        r.update(kw)
        return R.source_health(r)

    def test_clean_source_is_healthy_and_realtime_ok(self):
        h = self.row()
        self.assertEqual((h["health_score"], h["health_status"], h["alert_fit"]), (100, "HEALTHY", "REALTIME_OK"))

    def test_alert_fit_follows_the_blocking_warnings(self):
        self.assertEqual(self.row(["SILENT"])["alert_fit"], "NOT_FIT")
        self.assertEqual(self.row(["TIMESTAMP_OFFSET"])["alert_fit"], "RETROSPECTIVE_ONLY")
        self.assertEqual(self.row(["BATCH_DELAY"])["alert_fit"], "SCHEDULED_ONLY")
        self.assertEqual(self.row(["DUPLICATE_RECORDS"])["alert_fit"], "REALTIME_OK")  # a caveat, handled by dedupe, not a block
        self.assertEqual(self.row(liveness="STALE_UNVERIFIED")["alert_fit"], "SCHEDULED_ONLY")
        self.assertEqual(self.row(alert_suitability="N")["alert_fit"], "NOT_FIT")

    def test_score_status_and_unknowns_cost_points(self):
        self.assertEqual(self.row(["BATCH_DELAY", "DUPLICATE_RECORDS"])["health_score"], 75)
        self.assertEqual(self.row(["BATCH_DELAY", "DUPLICATE_RECORDS"])["health_status"], "DEGRADED")
        self.assertEqual(self.row(["SILENT", "TIMESTAMP_OFFSET"])["health_status"], "UNRELIABLE")
        self.assertEqual(self.row(lag_class="UNMEASURED", schema_status="UNVERIFIED")["health_score"], 80)
        self.assertEqual(self.row(["DUPLICATE_RECORDS", "DUPLICATE_RECORDS"])["health_score"], 90)  # a code counts once
        self.assertEqual(self.row(["SILENT"] * 3, lag_class="UNMEASURED", schema_status="UNVERIFIED", liveness="STALE_UNVERIFIED")["health_score"], 0)

    def test_build_rows_computes_health(self):
        r = Rows.rows.__get__(Rows())(gaps={"feed-a": "gap"})["feed-a"]
        self.assertIn("INGESTION_GAP", r["health_reasons"])
        self.assertIn(r["alert_fit"], {"REALTIME_OK", "SCHEDULED_ONLY"})


class Links(unittest.TestCase):
    SPECS = {"ENR-IDENTITY": {"id": "ENR-IDENTITY", "title": "Identity", "joinKeys": [{"key": "canonical_id"}]},
             "ENR-DEVICE": {"id": "ENR-DEVICE", "title": "Device", "joinKeys": [{"key": "device_id"}]},
             "ENR-IDENTITY-HR": {"id": "ENR-IDENTITY-HR", "title": "HR", "joinKeys": []}}

    def test_links_follow_the_registered_field_groups_and_never_suggest_restricted_specs(self):
        row = {"actor_fields": "actor.user.email_addr 99%", "device_fields": "", "file_fields": "file.name"}
        ids = [x["spec"] for x in R.enrichment_links(row, self.SPECS)]
        self.assertEqual(ids, ["ENR-IDENTITY"])  # no device fields; file spec absent from SPECS; HR never offered
        self.assertIn("dl_enrich.py decides readiness", R.enrichment_links(row, self.SPECS)[0]["authority"])
        self.assertEqual(R.enrichment_links(row, {}), [])  # no spec file: no links, nothing guessed

    def test_the_real_spec_file_loads_read_only(self):
        specs = R.load_enrichment_specs()
        self.assertIn("ENR-IDENTITY", specs)
        self.assertEqual(R.load_enrichment_specs(HERE / "nope.json"), {})


class RealtimeFit(RegistryFixture):
    LAG = [{"serverHost": "feed-a", "p50_s": "6053", "p95_s": "7341", "max_s": "7400", "n": "100", "window": "24h"}]

    def test_events_rule_on_a_batch_source_warns_but_scheduled_does_not(self):
        reg = self.registry([evidence()], lag=self.LAG)
        q = "serverHost='feed-a' x = *"
        ev = R.consult({"query": q, "ruleType": {"type": "events"}}, reg, enrichment_specs={})
        self.assertIn("W_NOT_FIT_FOR_REALTIME", [f["code"] for f in ev["findings"]])
        self.assertEqual(ev["sources"][0]["health"]["alert_fit"], "SCHEDULED_ONLY")
        sc = R.consult({"query": q, "ruleType": {"type": "scheduled"}}, reg, enrichment_specs={})
        self.assertNotIn("W_NOT_FIT_FOR_REALTIME", [f["code"] for f in sc["findings"]])

    def test_consult_returns_enrichment_pointers_from_the_spec_file_without_copying_it(self):
        reg = self.registry([evidence()])
        out = R.consult({"query": "serverHost='feed-a' x = *"}, reg, enrichment_specs=Links.SPECS)
        links = out["sources"][0]["enrichmentLinks"]
        self.assertEqual([x["spec"] for x in links], ["ENR-IDENTITY"])
        self.assertNotIn("fields", links[0])  # field definitions stay in the spec file


if __name__ == "__main__":
    unittest.main()
