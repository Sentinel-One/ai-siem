"""Operationalization planner and capability map (dl_plan.py, dl_capmap.py). Offline; synthetic monitors, queries and lag histograms only.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import dl_capmap as C  # noqa: E402
import dl_plan as P  # noqa: E402

# 100 events: 1 at 600-900 s, 98 at 1800-2100 s, 1 at 5400-5700 s (bucket width 300 s)
HIST = {"key": "gws_drive", "bucketWidthSec": 300, "histogram": [[600, 1], [1800, 98], [5400, 1]]}
HIST["summary"] = P.summarize_latency(HIST)

MON_TEXT = """
{ type: "pqEvent", pqEvent: "example_unquoted", startTime: "20 minutes", endTime: "5 minutes", executionIntervalMinutes: 10,
  query: "serverHost='google_workspace' event.name='download' | group n=count() by actor.email | filter n >= 10" }
{ "type": "pqAlert", "pqAlert": "example_quoted_v2", "startTime": "2 hours", "endTime": "5 minutes", "executionIntervalMinutes": 60,
  "query": "serverHost='slack' event.name='file_download' | group n=count() by user | filter n >= 25" }
// { type: "pqEvent", pqEvent: "example_commented", query: "serverHost='x'" }
"""


class MonitorFile(unittest.TestCase):
    def test_both_key_spellings_and_comments(self):
        mons = P.parse_monitor_file(MON_TEXT)
        self.assertEqual([m["name"] for m in mons], ["example_unquoted", "example_quoted_v2"])
        self.assertEqual(mons[0]["start"], "20 minutes")
        self.assertEqual(mons[1]["intervalMin"], "60")
        self.assertTrue(mons[1]["queryHash"])


class IngestTime(unittest.TestCase):
    def test_bare_mention_is_not_a_slice(self):
        self.assertFalse(P.slices_on_ingest_time("serverHost='a' | let ts=(timestamp || sca:ingestTime) | group n=count() by ts"))

    def test_filter_against_now_is_a_slice(self):
        self.assertTrue(P.slices_on_ingest_time("serverHost='a' | let ing=sca:ingestTime | filter ing < now()-60"))

    def test_time_basis_keeps_four_clocks_apart(self):
        tb = P.time_basis("serverHost='a' timestamp > 0 | let ing=sca:ingestTime | filter ing < now()-60")
        self.assertTrue(tb["ingestTime"] and tb["ingestTimeSlice"])
        self.assertIsNone(tb["monitorExecutionTime"])


class Windows(unittest.TestCase):
    def test_window_below_min_lag(self):
        self.assertEqual(P.window_assessment(HIST, 500, 300)["class"], "WINDOW_BELOW_MIN_LAG")

    def test_window_below_median(self):
        self.assertEqual(P.window_assessment(HIST, 1500, 300)["class"], "WINDOW_BELOW_MEDIAN_LAG")

    def test_borderline_when_window_reaches_p99_but_not_every_run_phase(self):
        a = P.window_assessment(HIST, 2100, 600)
        self.assertEqual(a["class"], "BORDERLINE")
        self.assertEqual(a["possibleFractionUpper"], 0.99)
        self.assertEqual(a["guaranteedFractionLower"], 0.01)

    def test_compatible_when_window_minus_interval_clears_the_p99_bucket(self):
        self.assertEqual(P.window_assessment(HIST, 7200, 600)["class"], "COMPATIBLE_AT_P99")

    def test_expected_emissions_is_a_labelled_model(self):
        e = P.expected_emissions_per_event(HIST, 7200, 300, 600)
        self.assertEqual(e["label"], "INFERRED")
        self.assertEqual(e["maxRowsPerEvent"], 12)
        self.assertTrue(0 < e["expectedRowsPerEvent"] <= 12)
        self.assertEqual(e["shareNeverSeen"], 0.0)

    def test_no_model_without_histogram_or_interval(self):
        self.assertIsNone(P.expected_emissions_per_event({"points": {"p99": 5}}, 600, 0, 60))
        self.assertIsNone(P.expected_emissions_per_event(HIST, 600, 0, 0))


class Comparison(unittest.TestCase):
    MON = {"name": "m", "query": "serverHost='google_workspace' event.name='download' app='a' app='b' | group n=count() by actor.email | filter n >= 10",
           "start": "2 hours", "end": "5 minutes", "intervalMin": "10"}

    def test_same_predicates_and_threshold(self):
        q = "serverHost='google_workspace' event.name='download' app='a' app='b' | group n=count() by actor.email | filter n >= 10"
        self.assertEqual(P.compare_query_to_monitor(q, self.MON)["verdict"], "SAME_PREDICATES_AND_THRESHOLD")

    def test_monitor_stricter_than_query(self):
        q = "serverHost='google_workspace' event.name='download' app='a' | group n=count() by actor.email | filter n >= 3"
        v = P.compare_query_to_monitor(q, self.MON)
        self.assertEqual(v["verdict"], "MONITOR_PREDICATES_COVER_QUERY")
        self.assertEqual(v["label"], "INFERRED")

    def test_different_source_is_different_logic(self):
        q = "serverHost='okta' event.name='login' | group n=count() by actor.email"
        self.assertEqual(P.compare_query_to_monitor(q, self.MON)["verdict"], "DIFFERENT_LOGIC")


class Drafts(unittest.TestCase):
    def test_or_to_in_needs_three_values_on_one_field(self):
        self.assertIsNotNone(P.or_to_in("serverHost='a' (app='x' OR app='y' OR app='z') | group n=count() by app"))
        self.assertIsNone(P.or_to_in("serverHost='a' (app='x' OR app='y') | group n=count() by app"))

    def test_pushdown_only_for_plain_group_keys(self):
        self.assertIsNotNone(P.pushdown_candidate("serverHost='a' | group n=count() by user | filter user = 'bob'"))
        self.assertIsNone(P.pushdown_candidate("serverHost='a' | group n=count() by user | filter n > 5"))


def _plans():
    mk = lambda cid, prim, fam: {"capabilityId": "google-workspace.file_download", "primary": prim, "families": [fam], "kind": "FULL_PQ",
                                 "validation": {"validationStatus": "DETERMINISTIC_CLASSIFICATION"}, "evidenceLevel": "INFERRED", "merge": None}
    return {"Q-1": mk("Q-1", "THREAT_HUNT", "Google Workspace"), "Q-2": mk("Q-2", "EXISTING_DETECTION_REUSE", "Google Workspace")}


class CapabilityMap(unittest.TestCase):
    def setUp(self):
        self.mods = [{"id": "google_drive_mobile_download", "source": "google_drive", "semantic_event": "mobile_download", "stage": "collection", "status": "REUSE"}]
        self.bind = {"registry_sha256": "x", "bindings": [{"module_id": "google_drive_mobile_download", "monitor_tag": "example_gw_mobile_sensitive_retrieval",
                                                          "reuse_class": "REUSE", "reuse_decision": "reuse", "validation_status": "OBSERVED"}]}
        self.mons = [{"name": "example_gw_mobile_sensitive_retrieval", "kind": "pqEvent", "intervalMin": "10", "start": "2 hours", "end": "5 minutes"},
                     {"name": "example_unrelated", "kind": "pqEvent"}]
        self.catalog = {"capabilities": []}

    def test_stable_ids_and_unbound_monitors(self):
        m = C.build_map(self.mods, self.bind, self.mons, _plans(), self.catalog, {})
        self.assertEqual(m["capabilities"][0]["capabilityId"], "CAP-google_drive_mobile_download")
        self.assertEqual([x["name"] for x in m["capabilities"][0]["monitors"]], ["example_gw_mobile_sensitive_retrieval"])
        self.assertEqual([u["name"] for u in m["unboundMonitors"]], ["example_unrelated"])
        self.assertEqual(m["capabilities"][0]["existingCoverage"], "MONITOR_REUSE_WITH_CAVEATS")

    def test_alias_prefix_is_inferred_exact_is_observed(self):
        self.assertEqual(C._monitor_matches("example_abc", ["example_abc"])[0]["label"], "OBSERVED")
        self.assertEqual(C._monitor_matches("example_gw_mobile_high", ["example_gw_mobile_high_retrieval"])[0]["label"], C.INFERRED)

    def test_reviewer_naming_a_monitor_makes_the_link_observed(self):
        texts = {"Q-1": "serverHost='google_workspace' download on iOS", "Q-2": "serverHost='google_workspace' download on iOS"}
        rev = {"Q-1": {"existingCoverage": {"comparedRule": "example_gw_mobile_sensitive_retrieval"}}}
        m = C.build_map(self.mods, self.bind, self.mons, _plans(), self.catalog, rev, texts=texts)
        links = {q["canonicalId"]: q["link"] for q in m["capabilities"][0]["canonicalQueries"]}
        self.assertEqual(links["Q-1"], "OBSERVED")
        self.assertEqual(links["Q-2"], "INFERRED")

    def test_trace_finds_by_monitor_and_module(self):
        m = C.build_map(self.mods, self.bind, self.mons, _plans(), self.catalog, {})
        self.assertTrue(C.trace(m, "example_gw_mobile_sensitive_retrieval")["found"])
        self.assertTrue(C.trace(m, "CAP-google_drive_mobile_download")["found"])
        self.assertTrue(C.trace(m, "example_unrelated")["unboundMonitor"])
        self.assertFalse(C.trace(m, "nothing")["found"])


class Episodes(unittest.TestCase):
    def row(self, actor, first, last, **kw):
        return {"actor": actor, "firstTs": first, "lastTs": last, **kw}

    def test_rows_inside_the_gap_collapse_to_one_episode(self):
        rows = [self.row("a@x", 1000, 1100), self.row("a@x", 1500, 1700), self.row("a@x", 1800, 1900), self.row("b@x", 1000, 1100)]
        r = C.build_episodes(rows, gap_sec=900)
        self.assertEqual((r["rows"], r["actors"], r["episodes"], r["avoidableNotificationsIfRouted"]), (4, 2, 2, 2))

    def test_gap_splits_episodes_and_actor_case_is_ignored(self):
        r = C.build_episodes([self.row("A@x", 0, 10), self.row("a@x", 5000, 5010)], gap_sec=900)
        self.assertEqual((r["actors"], r["episodes"]), (1, 2))

    def test_app_mediated_rows_are_counted_apart_and_not_called_human(self):
        rows = [self.row("a@x", 0, 10, impersonation=True), self.row("b@x", 0, 10, apps=["Bot"]), self.row("c@x", 0, 10)]
        r = C.build_episodes(rows, 900, {"bot"})
        self.assertEqual(r["appMediatedRows"], 2)
        self.assertIn("NOT_HUMAN_VERIFIED", r["attribution"])

    def test_rows_without_actor_or_time_are_skipped_not_guessed(self):
        r = C.build_episodes([{"firstTs": 1}, {"actor": "a@x"}, self.row("a@x", 1, 2)], 900)
        self.assertEqual((r["rows"], r["rowsSkippedNoActorOrTime"]), (1, 2))


class MobileOverlap(unittest.TestCase):
    def test_probes_come_from_the_input_only(self):
        r = C.mobile_probes(C.parse_monitor_args(["example_gw_mobile_sensitive_retrieval=actor.email"]))
        self.assertEqual(r["status"], "PENDING_APPROVAL")
        self.assertEqual([p["monitor"] for p in r["probes"]], ["example_gw_mobile_sensitive_retrieval"])
        self.assertIn("estimate_distinct(actor.email)", r["probes"][0]["rowsAndActors"])
        self.assertEqual(r["missingInputs"], [])

    def test_hyphenated_actor_field_is_refused(self):
        r = C.mobile_probes(C.parse_monitor_args(["mob=actor-email"]))
        self.assertEqual(r["probes"], [])
        self.assertIn("hyphen", r["missingInputs"][0]["reason"])

    def test_no_input_is_reported_not_guessed(self):
        r = C.mobile_probes([])
        self.assertEqual((r["status"], r["probes"]), ("NO_PROBES", []))
        self.assertIn("no monitors supplied", r["missingInputs"][0]["reason"])

    def test_missing_actor_field_is_reported(self):
        r = C.mobile_probes(C.parse_monitor_args(["example_tag"]))
        self.assertEqual(r["probes"], [])
        self.assertEqual(r["missingInputs"][0]["monitor"], "example_tag")
        self.assertIn("actor field", r["missingInputs"][0]["reason"])

    def test_unsafe_names_are_refused(self):
        r = C.mobile_probes([{"monitor": "x' | delete", "actorField": "user"}, {"monitor": "ok_tag", "actorField": "user) | x"}])
        self.assertEqual(r["probes"], [])
        self.assertEqual(len(r["missingInputs"]), 2)

    def test_monitors_from_capability_map(self):
        cmap = {"capabilities": [
            {"module": {"event": "mobile_download"}, "sourceShape": {"actorField": "actor.email"}, "monitors": [{"name": "example_mobile_a"}]},
            {"module": {"event": "mobile_download"}, "sourceShape": None, "monitors": [{"name": "example_mobile_b"}]},
            {"module": {"event": "download"}, "monitors": [{"name": "example_desktop"}]}]}
        mons = C.monitors_from_capmap(cmap)
        self.assertEqual(mons, [{"monitor": "example_mobile_a", "actorField": "actor.email"}, {"monitor": "example_mobile_b", "actorField": None}])
        r = C.mobile_probes(mons)
        self.assertEqual([p["monitor"] for p in r["probes"]], ["example_mobile_a"])
        self.assertEqual(r["missingInputs"][0]["monitor"], "example_mobile_b")

    def test_candidates_come_from_the_pilot_record(self):
        pilot = {"monitors": [{"monitor": "example_gw_mobile_sensitive_retrieval", "actorField": "actor.email", "decision": "DEDUP", "rows": 10, "actors": 2},
                              {"monitor": "example_chat_mobile_collection", "decision": "REUSE"}]}
        c = C.candidate_improvements(pilot)
        self.assertEqual([(x["status"], x["target"]) for x in c],
                         [("CANDIDATE_NOT_DEPLOYED", "example_gw_mobile_sensitive_retrieval"), ("DECISION_RECORDED", "example_chat_mobile_collection")])
        self.assertEqual(c[0]["evidence"]["counts"], {"rows": 10, "actors": 2})
        self.assertTrue(any("actor field" in u for u in c[1]["unresolved"]))
        self.assertTrue(all(x["production"] == "UNCHANGED" for x in c))

    def test_pilot_without_monitors_names_no_target(self):
        c = C.candidate_improvements({"x": 1})
        self.assertIsNone(c[0]["target"])
        self.assertTrue(any("lists no monitors" in u for u in c[0]["unresolved"]))


if __name__ == "__main__":
    unittest.main()
