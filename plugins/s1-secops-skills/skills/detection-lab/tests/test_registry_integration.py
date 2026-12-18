"""Registry warnings, consult and `dl_intake coverage --registry`; offline, synthetic data only."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
sys.path.insert(0, str(HERE))
import dl_intake  # noqa: E402
import dl_registry as R  # noqa: E402
from test_registry import TODAY, Rows, evidence  # noqa: E402

CACHE = str(HERE / "fixtures" / "golden_schema_cache.json")
DEDUPE = ["EVENT_TYPE", "REQUEST_ID"]


def hazard(code="DUPLICATE_RECORDS", status="OBSERVED", **kw):
    h = {"code": code, "status": status, "detail": "synthetic", "mitigation": "dedupe"}
    h.update(kw)
    return h


class Warnings(unittest.TestCase):
    rows = Rows.rows

    CENSUS = Rows.CENSUS

    def test_gap_offset_batch_drift_and_silence_are_derived_from_measurements(self):
        lag = [{"serverHost": "Solo", "p50_s": "28800", "p95_s": "29000", "max_s": "29100", "n": "100", "window": "24h"},
               {"serverHost": "feed-a", "p50_s": "6053", "p95_s": "7341", "max_s": "7400", "n": "100", "window": "24h"}]
        r = self.rows(lag=lag, gaps={"feed-a": "no events 12-10..12-13"})
        codes = lambda k: set(r[k]["warning_codes"].split("|"))
        self.assertEqual(codes("Solo"), {"TIMESTAMP_OFFSET"})
        self.assertEqual(codes("feed-a"), {"INGESTION_GAP", "BATCH_DELAY", "SELECTOR_DRIFT"})
        offset = json.loads(r["Solo"]["warnings"])[0]
        self.assertEqual(offset["status"], "INFERRED")  # a lag class is a reading, never an observation of the cause
        self.assertTrue(R.row_warnings({"liveness": "SILENT_24H (x)"})[0]["code"] == "SILENT")

    def test_declared_hazards_merge_with_a_feeds_own_and_keep_their_labels(self):
        doc = evidence(hazards=[hazard("REPLAYED_EVENTS", "OBSERVED", dedupeKey=["creationDate"])])
        r = self.rows(evidence_docs=[doc], hazards={"feed-a": [hazard("DUPLICATE_RECORDS", "INFERRED", dedupeKey=DEDUPE)]})
        w = {x["code"]: x for x in json.loads(r["feed-a"]["warnings"])}
        self.assertEqual(w["REPLAYED_EVENTS"]["status"], "OBSERVED")
        self.assertEqual(w["DUPLICATE_RECORDS"]["status"], "INFERRED")
        self.assertEqual(w["DUPLICATE_RECORDS"]["dedupeKey"], DEDUPE)

    def test_hazard_validation(self):
        self.assertEqual(R.validate_hazard(hazard()), [])
        for bad in (hazard(code="NOPE"), hazard(status="CERTAIN"), hazard(detail=""), hazard(dedupeKey=[]), hazard(dedupeKey=[3])):
            self.assertEqual(R.validate_hazard(bad)[0]["code"], "E_HAZARD")
        self.assertTrue(any(x["code"] == "E_HAZARD" for x in R.validate_evidence(evidence(hazards=[hazard(code="NOPE")]))))
        self.assertEqual(R.validate_evidence(evidence(hazards=[hazard()])), [])


class ProfileIds(unittest.TestCase):
    def test_keys_that_differ_only_in_case_get_distinct_case_insensitive_ids(self):
        a, b = R.profile_slug("google_workspace"), R.profile_slug("Google Workspace")
        self.assertEqual(a, "google_workspace")  # an already-safe lowercase key keeps its name
        self.assertNotEqual(a.lower(), b.lower())
        self.assertEqual(R.profile_slug("Google Workspace"), b)  # stable across runs
        R.assert_unique_profile_ids(["f." + a, "f." + b])
        with self.assertRaises(ValueError):
            R.assert_unique_profile_ids(["f.google_workspace", "f.Google_Workspace"])


class RegistryFixture(unittest.TestCase):
    """Builds a synthetic registry directory (rows, profiles, overlaps) from evidence docs; no tenant data."""
    rows = Rows.rows
    CENSUS = Rows.CENSUS

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def registry(self, docs, hazards=None, **build):
        rows = self.rows(evidence_docs=docs, hazards=hazards or {}, **build)
        (self.root / "telemetry_registry_v2.jsonl").write_text("\n".join(json.dumps(r) for r in rows.values()) + "\n", encoding="utf-8")
        pdir = self.root / "source_advisors" / "profiles"
        pdir.mkdir(parents=True, exist_ok=True)
        for d in docs:
            for feed in d["feeds"]:
                (pdir / f"{feed['key']}.json").write_text(json.dumps(R.profile_from_feed(d, feed, tenant="lab", observed=TODAY)), encoding="utf-8")
        (self.root / "overlap_matrix_v2.csv").write_text(
            "overlap_id,family,feeds,verdict,evidence_label,basis,next_probe\nX-1,Fam,serverHost=feed-a vs serverHost=feed-b,PARTIAL_OVERLAP,OBSERVED,b,p\n", encoding="utf-8")
        return R.load_registry(self.root)


class Consult(RegistryFixture):
    def consult(self, query, docs=None, hazards=None):
        return R.consult({"query": query}, self.registry(docs if docs is not None else [evidence()], hazards))

    def codes(self, out):
        return [f["code"] for f in out["findings"]]

    def test_known_source_returns_schema_lag_overlap_and_enrichment(self):
        out = self.consult("serverHost='feed-a' file.name = * | group n=count()")
        s = out["sources"][0]
        self.assertEqual((s["key"], s["selector"]), ("feed-a", "serverHost='feed-a'"))
        self.assertEqual(s["fieldCheck"]["file.name"], "OBSERVED")
        self.assertEqual(s["overlaps"][0]["overlapId"], "X-1")
        self.assertIn("lag", s)
        self.assertTrue(out["advisoryOnly"])
        self.assertTrue(set(s["fieldCheck"].values()) <= {"OBSERVED", "REPORTED", "UNKNOWN"})

    def test_group_selector_evidence_reaches_member_hosts(self):
        g = evidence(key="grp", selector="serverHost in ('feed-a','Solo')")
        out = self.consult("serverHost in ('feed-a','Solo') actor.user.email_addr = *", docs=[g])
        by = {s["key"]: s for s in out["sources"]}
        self.assertEqual(set(by), {"feed-a", "Solo"})
        self.assertTrue(all(s["profile"] and s["fieldCheck"]["actor.user.email_addr"] != "UNKNOWN" for s in by.values()))
        self.assertNotIn("W_NO_PROFILE", self.codes(out))

    def test_explicit_per_host_profile_beats_the_group_profile(self):
        g = evidence(key="grp", selector="serverHost in ('feed-a','Solo')", fields={"actor": [{"name": "from.group"}]})
        e = evidence(key="Solo", selector="serverHost='Solo'", fields={"actor": [{"name": "from.explicit"}]})
        out = self.consult("serverHost='Solo' from.explicit = * from.group = *", docs=[g, e])
        fc = out["sources"][0]["fieldCheck"]
        self.assertNotEqual(fc["from.explicit"], "UNKNOWN")
        self.assertEqual(fc["from.group"], "UNKNOWN")

    def test_missing_evidence_is_reported_as_unknown_never_guessed(self):
        out = self.consult("serverHost='Solo' foo = *", docs=[])
        self.assertEqual(out["sources"][0]["schemaStatus"], "UNVERIFIED")
        self.assertIsNone(out["sources"][0]["fieldCheck"])
        self.assertIn("W_NO_PROFILE", self.codes(out))
        out = self.consult("serverHost='not-a-host' foo = *")
        self.assertEqual(out["sources"], [])
        self.assertIn("W_SOURCE_NOT_IN_REGISTRY", self.codes(out))
        self.assertIn("W_NO_SOURCE_SELECTOR", self.codes(self.consult("foo = *")))

    def test_unprofiled_field_is_unknown_not_missing_from_the_source(self):
        out = self.consult("serverHost='feed-a' made.up = *")
        self.assertEqual(out["sources"][0]["fieldCheck"]["made.up"], "UNKNOWN")
        self.assertIn("W_FIELD_UNVERIFIED", self.codes(out))

    def test_duplicate_events_warn_until_the_query_dedupes_on_the_key(self):
        hz = {"feed-a": [hazard(dedupeKey=DEDUPE)]}
        bare = self.consult("serverHost='feed-a' file.name = * | group n=count()", hazards=hz)
        self.assertIn("W_DUPLICATE_RECORDS", self.codes(bare))
        self.assertIn("W_DEDUPE_MISSING", self.codes(bare))
        partial = self.consult("serverHost='feed-a' | group n=estimate_distinct(REQUEST_ID)", hazards=hz)
        self.assertIn("W_DEDUPE_MISSING", self.codes(partial))  # only part of the key
        handled = self.consult("serverHost='feed-a' | group n=estimate_distinct(EVENT_TYPE + REQUEST_ID)", hazards=hz)
        self.assertIn("W_DUPLICATE_RECORDS", self.codes(handled))  # still warns: the risk is a fact about the source
        self.assertNotIn("W_DEDUPE_MISSING", self.codes(handled))

    def test_a_cross_feed_duplicate_warns_only_when_both_feeds_are_read(self):
        hz = {"feed-a": [hazard(dedupeKey=DEDUPE, withFeeds=["Solo"])], "Solo": [hazard(dedupeKey=DEDUPE, withFeeds=["feed-a"])]}
        one = self.consult("serverHost='feed-a' file.name = * | group n=count()", hazards=hz)
        self.assertNotIn("W_DUPLICATE_RECORDS", self.codes(one))
        self.assertNotIn("W_DEDUPE_MISSING", self.codes(one))
        both = self.consult("serverHost in ('feed-a','Solo') file.name = * | group n=count()", hazards=hz)
        self.assertIn("W_DEDUPE_MISSING", self.codes(both))
        self.assertEqual(R.validate_hazard(hazard(withFeeds=[])) [0]["code"], "E_HAZARD")

    def test_replayed_events_use_the_same_dedupe_check(self):
        out = self.consult("serverHost='feed-a' | group n=count()", hazards={"feed-a": [hazard("REPLAYED_EVENTS", dedupeKey=["creationDate"])]})
        self.assertIn("W_DEDUPE_MISSING", self.codes(out))

    def test_field_findings_are_per_field_and_metering_rows_are_not_sources(self):
        out = R.consult({"query": "serverHost='feed-a' made.up = * file.name = *"}, self.registry([evidence()]))
        fields = {f["field"]: f["code"] for f in out["findings"] if "field" in f}
        self.assertEqual(fields, {"made.up": "W_FIELD_UNVERIFIED"})
        two = self.registry([evidence(), {**evidence(key="Solo", selector="serverHost='Solo'", fields={"actor": [{"name": "other.field"}]}), "familyId": "fam2"}])
        out = R.consult({"query": "serverHost in ('feed-a','Solo') file.name = *"}, two)
        self.assertEqual([f["code"] for f in out["findings"] if f.get("field") == "file.name"], ["W_FIELD_PARTIAL"])

    def test_dataSource_name_matching_two_feeds_is_ambiguous_and_advises_serverHost(self):
        out = self.consult("dataSource.name='AWS' x = *", docs=[evidence()])
        self.assertEqual(out["sources"], [])  # synthetic census has no such name
        out = self.consult("dataSource.name='feed-a-ds' x = *")
        self.assertTrue(self.codes(out))


class IntakeIntegration(RegistryFixture):
    def setUp(self):
        RegistryFixture.setUp(self)
        RegistryFixture.registry(self, [evidence()], {"feed-a": [hazard(dedupeKey=DEDUPE)]})
        self.spec = self.root / "spec.json"
        self.spec.write_text(json.dumps({"query": "serverHost='feed-a' file.name = * | group n=count()", "entities": []}), encoding="utf-8")

    def run_cov(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = dl_intake.coverage_main(argv)
        return rc, json.loads(buf.getvalue())

    def test_registry_alone_is_advisory_and_cannot_write_a_field_check(self):
        rc, out = self.run_cov([str(self.spec), "--registry", str(self.root)])
        self.assertEqual(rc, 0)
        self.assertTrue(out["advisory"])
        self.assertFalse(out["gate"]["ok"])
        self.assertEqual(out["present"], ["file.name"])
        rules = {f["rule"] for f in out["findings"]}
        self.assertTrue({"W_REGISTRY_DUPLICATE_RECORDS", "W_REGISTRY_DEDUPE_MISSING"} <= rules)
        before = self.spec.read_text(encoding="utf-8")
        rc, out = self.run_cov([str(self.spec), "--registry", str(self.root), "--write"])
        self.assertEqual((rc, out["findings"][0]["rule"]), (2, "E_REGISTRY_ADVISORY"))
        self.assertEqual(self.spec.read_text(encoding="utf-8"), before)

    def test_registry_with_schema_keeps_the_existing_result_and_adds_warnings(self):
        spec = self.root / "golden.json"
        spec.write_text(json.dumps({"query": "dataSource.name='DetectionLab Golden' event.type = 'x'", "entities": []}), encoding="utf-8")
        _, plain = self.run_cov([str(spec), "--schema", CACHE])
        rc, out = self.run_cov([str(spec), "--schema", CACHE, "--registry", str(self.root)])
        self.assertEqual((out["ok"], out["present"], out["missing"]), (plain["ok"], plain["present"], plain["missing"]))
        self.assertIn("W_REGISTRY_SOURCE_NOT_IN_REGISTRY", {f["rule"] for f in out["findings"]})  # missing evidence is a warning, not a pass
        self.assertEqual(rc, 0 if plain["ok"] else 1)

    def test_write_with_registry_records_the_field_check_but_not_the_registry(self):
        spec = self.root / "golden.json"
        spec.write_text(json.dumps({"query": "dataSource.name='DetectionLab Golden' event.type = 'x'", "entities": []}), encoding="utf-8")
        rc, out = self.run_cov([str(spec), "--schema", CACHE, "--registry", str(self.root), "--write"])
        self.assertIn("registry", out)
        written = json.loads(spec.read_text(encoding="utf-8"))
        self.assertIn("fieldCheck", written)
        self.assertNotIn("registry", json.dumps(written["fieldCheck"]))

    def test_bad_registry_directory_is_an_error_not_a_pass(self):
        rc, out = self.run_cov([str(self.spec), "--registry", str(self.root / "nope")])
        self.assertEqual(rc, 1)  # empty registry: every source unknown, nothing resolved
        self.assertFalse(out["ok"])

    def test_one_input_is_required(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            dl_intake.coverage_main([str(self.spec)])
        self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
