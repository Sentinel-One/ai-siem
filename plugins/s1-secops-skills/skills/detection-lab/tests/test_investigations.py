"""Investigation-aware selector (dl_select.select2), evidence ledger and expansion rules (dl_expand) and the SOC console contract
(dl_console). Offline; every identity, host, query and registry here is synthetic.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import copy
import glob
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))
sys.path.insert(0, HERE)

import dl_console as K  # noqa: E402
import dl_expand as X  # noqa: E402
import dl_plan as P  # noqa: E402
import dl_select as S  # noqa: E402
import inv_registry as R  # noqa: E402

POLICY = P.load_policy()
SPEC = X.load_types()
REG = R.registry()
FIXDIR = os.path.join(HERE, "fixtures", "investigations")


def fixture(name):
    with open(os.path.join(FIXDIR, name + ".json"), encoding="utf-8") as fh:
        return json.load(fh)


def run(name, reg=None):
    return S.run_rounds2(reg or REG, fixture(name), POLICY, SPEC)


def status(plan, b):
    return next(x for x in plan["behaviors"] if x["behavior"] == b)["status"]


def items(plan):
    return {i["variantId"]: i for i in plan["selected"]}


def beh_items(plan, b):
    return [i for i in plan["selected"] if b in i["behaviors"]]


def rule(plan, rid):
    return next(r for r in plan["ruleTrace"] if r["rule"] == rid)


ALL_FIXTURES = sorted(os.path.basename(f)[:-5] for f in glob.glob(os.path.join(FIXDIR, "*.json")))


class TypesAsset(unittest.TestCase):
    def test_every_reference_resolves(self):
        self.assertEqual(X.validate_types(SPEC), [])

    def test_the_eleven_required_types_exist_and_each_defines_the_required_parts(self):
        want = {"departing_employee", "monitored_user", "suspicious_data_download", "external_sharing", "suspected_data_exfiltration", "salesforce_export",
                "github_repository_collection", "slack_file_collection", "endpoint_archive_staging", "identity_compromise", "dlp_alert_investigation"}
        self.assertEqual(want, set(SPEC["types"]))
        for t, d in SPEC["types"].items():
            for k in ("requiredContext", "initial", "pivots", "requiredSources", "authorization", "freshness", "expansion"):
                self.assertIn(k, d, f"{t} lacks {k}")
            self.assertTrue(d["initial"], t)
            self.assertTrue(d["expansion"], t)

    def test_every_rule_says_what_it_does_not_show_and_marks_policy_thresholds(self):
        for rid, r in SPEC["rules"].items():
            self.assertTrue(r["claim"], rid)
        plan = run("02_sensitive_drive_download")["plans"][-1]
        self.assertEqual(rule(plan, "EXP-DRIVE-BULK-DOWNLOAD")["thresholds"]["kind"], "POLICY_PARAMETER_NOT_VALIDATED_AGAINST_A_BASELINE")

    def test_a_dangling_reference_is_reported(self):
        bad = copy.deepcopy(SPEC)
        bad["types"]["departing_employee"]["expansion"].append("EXP-NOPE")
        bad["rules"]["EXP-SALESFORCE-EXPORT"]["select"].append("no_such_behavior")
        self.assertEqual(len(X.validate_types(bad)), 2)


class Matching(unittest.TestCase):
    def plan(self, itype="suspicious_data_download", **kw):
        fx = fixture("02_sensitive_drive_download")
        ctx = copy.deepcopy(fx["context"])
        ctx["investigation"]["type"] = itype
        ctx["authorization"]["scope"] = [itype]
        ctx.update(kw)
        return S.select2(REG, ctx, POLICY, SPEC)

    def test_a_person_investigation_never_selects_an_org_wide_listing(self):
        for name in ALL_FIXTURES:
            for p in run(name)["plans"]:
                for it in p["selected"]:
                    self.assertNotEqual(it["runForm"], "NONE")
                    self.assertIn(it["runForm"], ("PARAMETERIZE_SUBJECT", "ADAPT_SUBJECT_FILTER_REVIEW_REQUIRED"), name)
        p = self.plan()
        self.assertNotIn("google-workspace.file_download#a0000004", items(p))

    def test_narrowing_reasons_are_recorded_and_the_funnel_only_shrinks(self):
        p = self.plan()
        f = p["poolFunnel"]
        self.assertGreaterEqual(f["registered"], f["intentRelevant"])
        self.assertGreaterEqual(f["intentRelevant"], f["sourceMatched"])
        self.assertGreaterEqual(f["sourceMatched"], f["behaviourMatched"])
        self.assertGreaterEqual(f["behaviourMatched"], f["subjectScopedEligible"])
        d = p["accounting"]["byDisposition"]
        for k in ("NARROWED_OUT:NOT_SUBJECT_SCOPED", "NARROWED_OUT:BROAD_MULTI_SOURCE", "NARROWED_OUT:NEEDS_SPLIT", "NARROWED_OUT:UNREVIEWED_HETEROGENEOUS", "NARROWED_OUT:SOURCE_UNRESOLVED"):
            self.assertIn(k, d, k)

    def test_accounting_adds_up_in_every_round_of_every_scenario(self):
        for name in ALL_FIXTURES:
            for p in run(name)["plans"]:
                if p["status"] == "OK":
                    self.assertTrue(p["accounting"]["adds_up"], name)
                    self.assertEqual(p["accounting"]["total"], p["accounting"]["registered"])

    def test_a_sensitive_label_variant_never_stands_for_the_general_download(self):
        p = self.plan()
        general = beh_items(p, "drive_download")[0]
        sens = beh_items(p, "drive_sensitive_download")[0]
        self.assertNotEqual(general["variantId"], sens["variantId"])
        self.assertEqual(sens["variantId"], "google-workspace.file_download#a0000001")  # Highly Confidential and Confidential stay separate variants
        self.assertEqual(general["variantId"], "google-workspace.file_download#a0000003")

    def test_a_variant_that_names_a_different_action_or_is_not_split_or_is_operational_is_not_chosen(self):
        p = self.plan()
        ids = {i["variantId"] for i in p["selected"]}
        for vid in ("google-workspace.file_download#a0000006", "google-workspace.file_download#a0000008", "google-workspace.file_download#a0000009", "google-workspace.file_download#a000000a",
                    "google-workspace.file_download#a0000007", "other.unclassified#50000001"):
            self.assertNotIn(vid, ids)

    def test_a_filterable_variant_is_used_only_when_nothing_is_bound_and_it_asks_for_review(self):
        reg = copy.deepcopy(REG)
        c = reg["capabilities"][0]
        c["variants"] = [x for x in c["variants"] if x["variantId"] not in ("google-workspace.file_download#a0000003",)]
        fx = fixture("02_sensitive_drive_download")
        ctx = copy.deepcopy(fx["context"])
        p = S.select2(reg, ctx, POLICY, SPEC)
        it = beh_items(p, "drive_download")[0]
        self.assertEqual(it["variantId"], "google-workspace.file_download#a0000005")
        self.assertEqual(it["runForm"], "ADAPT_SUBJECT_FILTER_REVIEW_REQUIRED")
        self.assertIn("QUERY_ADAPTATION_REVIEW", it["authorization"]["requiresApproval"])
        self.assertTrue(any("no subject filter" in w for w in it["warnings"]))

    def test_one_query_serves_two_behaviours_and_is_planned_once(self):
        p = run("14_endpoint_archive_staging")["plans"][0]
        self.assertEqual(status(p, "edr_process"), "COVERED_BY_PLANNED")
        self.assertEqual(len([i for i in p["selected"] if "edr_process" in i["behaviors"]]), 1)

    def test_a_behaviour_with_no_eligible_variant_is_a_named_gap_not_silence(self):
        p = run("01_departing_employee")["plans"][1]
        self.assertEqual(status(p, "email_forward"), "GAP:NO_ELIGIBLE_VARIANT")
        gap = next(x for x in p["behaviors"] if x["behavior"] == "email_forward")
        self.assertTrue(gap["reason"])

    def test_every_planned_item_carries_the_evidence_handling_fields(self):
        for name in ALL_FIXTURES:
            for p in run(name)["plans"]:
                for it in p["selected"]:
                    for k in ("selectedBy", "requiredParameters", "sourceVerification", "authorization", "expectedEvidence", "execution", "canonicalId", "capabilityId", "variantId"):
                        self.assertIn(k, it, f"{name} {k}")
                    self.assertEqual(it["execution"], {"status": "PLANNED", "completeness": None, "checked": False})
                    self.assertTrue(it["expectedEvidence"]["doesNotShow"])
                    self.assertIn("TENANT_QUERY_APPROVAL", it["authorization"]["requiresApproval"])
                self.assertEqual(p["tenantQueriesExecuted"], 0)

    def test_deterministic(self):
        a = json.dumps(run("01_departing_employee")["plans"], sort_keys=True)
        b = json.dumps(run("01_departing_employee")["plans"], sort_keys=True)
        self.assertEqual(a, b)


class Acceptance(unittest.TestCase):
    """The twelve required offline scenarios."""

    def test_01_departing_employee(self):
        out = run("01_departing_employee")
        p0, p1, p2 = out["plans"]
        self.assertEqual([i["behaviors"][0] for i in p0["selected"] if i["stage"] == "INITIAL"][:2], ["drive_sensitive_download", "drive_download"])
        self.assertEqual(status(p0, "hr_context"), "PLANNED")
        self.assertEqual(status(p0, "github_collection"), "BLOCKED:IDENTITY_UNMAPPED")
        self.assertEqual(status(p0, "slack_file_download") if any(b["behavior"] == "slack_file_download" for b in p0["behaviors"]) else "NOT_IN_SCOPE", "NOT_IN_SCOPE")
        self.assertEqual(p0["summary"]["rulesTriggered"], [])
        self.assertIn("EXP-SENSITIVE-DRIVE-DOWNLOAD", p1["summary"]["rulesTriggered"])
        self.assertIn("EXP-WEB-UPLOAD-SEEN", p2["summary"]["rulesTriggered"])
        self.assertEqual(status(p2, "web_upload"), "COLLECTED")
        self.assertTrue(beh_items(p2, "edr_file_staging"))

    def test_02_sensitive_drive_download_opens_sharing_and_transfer_and_names_the_evidence(self):
        p = run("02_sensitive_drive_download")["plans"][1]
        r = rule(p, "EXP-SENSITIVE-DRIVE-DOWNLOAD")
        self.assertEqual((r["status"], r["basis"]), ("TRIGGERED", "EVIDENCE_COMPLETE"))
        self.assertTrue(r["evidence"][0]["canonicalId"].startswith("Q-"))
        for b in ("drive_external_share", "web_upload", "edr_removable_media"):
            it = beh_items(p, b)[0]
            sb = next(h for h in it["selectedBy"] if h.get("rule") == "EXP-SENSITIVE-DRIVE-DOWNLOAD")
            self.assertEqual(sb["kind"], "EVIDENCE_EXPANSION")
            self.assertEqual(sb["triggeredBy"][0]["rows"], 9)
            self.assertEqual(it["stage"], "EXPANSION")
        self.assertTrue(r["claim"])

    def test_03_salesforce_export_opens_network_and_storage_and_is_marked_delayed(self):
        out = run("03_salesforce_export")
        p0, p1 = out["plans"]
        self.assertTrue(any("DELAYED" in w for w in p0["selected"][0]["warnings"]))
        self.assertEqual(p0["telemetry"]["salesforce"]["status"], "DELAYED")
        self.assertEqual(rule(p1, "EXP-SALESFORCE-EXPORT")["status"], "TRIGGERED")
        self.assertTrue(beh_items(p1, "web_activity") and beh_items(p1, "web_upload"))

    def test_04_github_collection_with_unresolved_identity(self):
        p = run("04_github_collection_unmapped")["plans"][0]
        self.assertEqual(p["status"], "NEEDS_CONTEXT")
        self.assertEqual(p["selected"], [])
        self.assertIn("identity.github", p["needs"][0])
        ok = run("04b_github_collection_unverified")["plans"]
        self.assertTrue(any("UNVERIFIED" in w for w in beh_items(ok[0], "github_collection")[0]["warnings"]))
        self.assertEqual(rule(ok[1], "EXP-GITHUB-COLLECTION")["status"], "TRIGGERED")
        self.assertTrue(beh_items(ok[1], "edr_file_staging") and beh_items(ok[1], "web_upload"))
        dep = run("01_departing_employee")["plans"][0]
        self.assertEqual(status(dep, "github_collection"), "BLOCKED:IDENTITY_UNMAPPED")

    def test_05_slack_file_collection_threshold(self):
        p = run("05_slack_file_collection")["plans"][1]
        self.assertEqual(rule(p, "EXP-SLACK-BULK-DOWNLOAD")["status"], "TRIGGERED")
        self.assertTrue(beh_items(p, "drive_download") and beh_items(p, "edr_file_staging"))
        fx = fixture("05_slack_file_collection")
        fx["rounds"][0]["evidence"][0]["rows"] = 5
        q = S.run_rounds2(REG, fx, POLICY, SPEC)["plans"][1]
        r = rule(q, "EXP-SLACK-BULK-DOWNLOAD")
        self.assertEqual(r["status"], "NOT_TRIGGERED")
        self.assertIn("ROWS_BELOW_THRESHOLD", r["why"])
        self.assertFalse(beh_items(q, "edr_file_staging"))

    def test_06_missing_telemetry_blocks_only_what_needs_it_and_lists_the_gap(self):
        out = run("06_missing_telemetry")
        p0 = out["plans"][0]
        self.assertEqual(status(p0, "web_upload"), "BLOCKED:FEED_DARK")
        self.assertEqual(status(p0, "web_activity"), "BLOCKED:FEED_DARK")
        self.assertEqual(status(p0, "drive_download"), "PLANNED")
        gaps = [g["gap"] for g in out["record"]["gaps"]]
        self.assertIn("BLOCKED:FEED_DARK", gaps)
        self.assertEqual(p0["telemetry"]["zia"]["status"], "DARK")
        # a dark source is never reported as checked
        self.assertNotIn("web_upload", out["record"]["sourcesChecked"])

    def test_07_delayed_telemetry_is_planned_with_a_warning_and_the_window_lag_is_flagged(self):
        p = run("07_delayed_telemetry")["plans"][0]
        w = " ".join(" ".join(i["warnings"]) for i in p["selected"])
        self.assertIn("DELAYED", w)
        self.assertIn("ingestion lag", w)
        self.assertEqual(p["telemetry"]["gws"]["status"], "DELAYED")

    def test_08_capped_result_is_a_lower_bound_that_re_runs_narrowed_and_does_not_pick_another_variant(self):
        out = run("08_capped_result")
        p0, p1, p2 = out["plans"]
        r = rule(p1, "EXP-DRIVE-BULK-DOWNLOAD")
        self.assertEqual((r["status"], r["basis"]), ("TRIGGERED", "EVIDENCE_INCOMPLETE_LOWER_BOUND"))
        first = beh_items(p0, "drive_download")[0]
        again = beh_items(p1, "drive_download")[0]
        self.assertEqual(again["variantId"], first["variantId"])
        self.assertEqual(again["reRun"], "RERUN_NARROWED")
        self.assertTrue(again["requiredParameters"]["time_range"]["slices7d"])
        self.assertEqual(status(p2, "drive_download"), "COLLECTED")
        self.assertIn("INCOMPLETE_RESULT", [g["gap"] for g in S.build_record2(out["plans"][:2], {"evidence": out["evidence"][:1]}, SPEC)["gaps"]])

    def test_08b_slice_coverage_is_checked_when_windows_are_given(self):
        recs = [{"queryRef": {"variantId": "v"}, "behaviors": ["drive_download"], "execution": {"status": "EXECUTED"}, "completeness": "COMPLETE", "rows": 10, "window": {"start": "2026-11-01", "end": "2026-11-20"}}]
        st = X.variant_state(recs, {"start": "2026-11-01", "end": "2026-12-10"})
        self.assertFalse(st["complete"])
        self.assertEqual(st["remainingSlices"], [{"start": "2026-11-21", "end": "2026-12-10"}])
        recs.append({**recs[0], "window": {"start": "2026-11-21", "end": "2026-12-10"}})
        self.assertTrue(X.variant_state(recs, {"start": "2026-11-01", "end": "2026-12-10"})["complete"])

    def test_09_duplicate_queries_are_avoided(self):
        out = run("09_duplicate_avoidance")
        p0, p1, p2 = out["plans"]
        collected = {i["variantId"] for i in p0["selected"] if "drive_external_share" in i["behaviors"]}
        self.assertTrue(collected)
        for p in (p1, p2):
            self.assertFalse(collected & set(items(p)))
            self.assertEqual(status(p, "drive_external_share"), "COLLECTED")
        self.assertEqual([i["variantId"] for i in p1["selected"]], [i["variantId"] for i in p2["selected"]])
        # two behaviours that one variant answers are planned once (see Matching)

    def test_10_unauthorized_monitored_user_context(self):
        p = run("10_monitored_user_unauthorized")["plans"][0]
        self.assertEqual(p["status"], "BLOCKED")
        self.assertEqual(p["selected"], [])
        self.assertIn("explicit case authorization", p["blocked"][0])
        ctx = copy.deepcopy(fixture("02_sensitive_drive_download")["context"])
        ctx["subject"]["monitoredUser"] = True
        self.assertEqual(S.select2(REG, ctx, POLICY, SPEC)["status"], "BLOCKED")
        ctx["authorization"]["monitoredUserAuthorized"] = True
        q = S.select2(REG, ctx, POLICY, SPEC)
        self.assertEqual((q["status"], q["monitoredUser"]), ("OK", "AUTHORIZED"))
        ctx["subject"]["monitoredUser"] = "UNKNOWN"
        ctx["authorization"]["monitoredUserAuthorized"] = False
        u = S.select2(REG, ctx, POLICY, SPEC)
        self.assertEqual(u["monitoredUser"], "STATUS_UNKNOWN")
        self.assertIn("MONITORED_USER_STATUS_CHECK", [a["approval"] for a in u["approvals"]])

    def test_10b_expired_or_out_of_scope_authorization_blocks(self):
        ctx = copy.deepcopy(fixture("02_sensitive_drive_download")["context"])
        ctx["authorization"]["expires"] = "2026-12-01"
        self.assertIn("expired", S.select2(REG, ctx, POLICY, SPEC)["blocked"][0])
        ctx["authorization"]["expires"] = "2027-01-01"
        ctx["authorization"]["scope"] = ["external_sharing"]
        self.assertIn("scope", S.select2(REG, ctx, POLICY, SPEC)["blocked"][0])

    def test_11_evidence_triggered_expansion_names_rule_and_evidence_and_nothing_else_expands(self):
        p = run("13_security_control_change")["plans"][1]
        self.assertEqual(sorted(p["summary"]["rulesTriggered"]), ["EXP-PRIVILEGE-CHANGE", "EXP-SECURITY-CONTROL-CHANGE"])
        for it in p["selected"]:
            if it["stage"] == "EXPANSION":
                sb = [h for h in it["selectedBy"] if h["kind"] == "EVIDENCE_EXPANSION"]
                self.assertTrue(sb and all(h["triggeredBy"] and h["rule"] for h in sb))
        self.assertEqual({i["behaviors"][0] for i in p["selected"] if i["stage"] == "EXPANSION"}, {"drive_sensitive_download", "sfdc_export", "drive_external_share", "web_upload"})
        c = rule(p, "EXP-SECURITY-CONTROL-CHANGE")
        self.assertIn("routine administration", c["claim"])

    def test_12_no_expansion_when_evidence_is_insufficient(self):
        out = run("11_alert_only_no_expansion")
        self.assertEqual(out["plans"][0]["summary"]["rulesTriggered"], [])
        self.assertIn("alert exists: a lead is not evidence", rule(out["plans"][0], "EXP-SENSITIVE-DRIVE-DOWNLOAD")["why"])
        self.assertEqual({i["stage"] for i in out["plans"][0]["selected"]}, {"INITIAL"})
        small = run("11b_insufficient_evidence")["plans"][1]
        self.assertEqual(small["summary"]["rulesTriggered"], [])
        self.assertEqual({i["stage"] for i in small["selected"]}, {"INITIAL"})  # no corroborating timeline until a rule justifies it
        self.assertIn("NO_SENSITIVITY_LABEL_IN_RESULT", rule(small, "EXP-SENSITIVE-DRIVE-DOWNLOAD")["why"])

    def test_12b_an_alert_corroborates_evidence_but_never_replaces_it(self):
        p = run("12_alert_corroborated")["plans"][1]
        r = rule(p, "EXP-SENSITIVE-DRIVE-DOWNLOAD")
        self.assertEqual((r["status"], r["basis"]), ("TRIGGERED", "ALERT_CORROBORATED_BY_EVIDENCE"))
        self.assertIn("rule's own condition was not met", r["why"])
        # the same evidence without the alert opens nothing
        fx = fixture("12_alert_corroborated")
        fx["context"]["alerts"] = []
        fx["context"]["investigation"]["type"] = "suspicious_data_download"
        fx["context"]["authorization"]["scope"] = ["suspicious_data_download"]
        q = S.run_rounds2(REG, fx, POLICY, SPEC)["plans"][1]
        self.assertEqual(rule(q, "EXP-SENSITIVE-DRIVE-DOWNLOAD")["status"], "NOT_TRIGGERED")

    def test_13_a_failed_query_is_a_gap_retried_once_then_blocked(self):
        out = run("16_failed_query")
        p0, p1, p2 = out["plans"]
        self.assertEqual(beh_items(p1, "drive_sensitive_download")[0]["reRun"], "RETRY_AFTER_FAILURE")
        self.assertEqual(status(p2, "drive_sensitive_download"), "BLOCKED:REPEATED_FAILURE")
        self.assertIn("FAILED_OR_TIMED_OUT", [g["gap"] for g in out["record"]["gaps"]])
        self.assertNotIn("drive_sensitive_download", out["record"]["sourcesChecked"])

    def test_14_endpoint_staging_needs_a_verified_endpoint_alias(self):
        p = run("15_endpoint_identity_unverified")["plans"][0]
        self.assertEqual(p["selected"], [])
        self.assertEqual(status(p, "edr_archive_staging"), "BLOCKED:IDENTITY_UNVERIFIED")
        q = run("14_endpoint_archive_staging")["plans"][1]
        self.assertEqual(rule(q, "EXP-ARCHIVE-STAGED")["status"], "TRIGGERED")
        self.assertTrue(beh_items(q, "edr_network"))
        self.assertTrue(any("archive-specific" in w or "does not carry file extensions" in w for i in run("14_endpoint_archive_staging")["plans"][0]["selected"] for w in i["warnings"]))


class EvidenceLedger(unittest.TestCase):
    def test_planned_is_not_checked_and_only_executed_counts(self):
        out = run("01_departing_employee")
        p0 = out["plans"][0]
        self.assertEqual(p0["ledger"]["checked"], [])
        self.assertIn("drive_download", p0["ledger"]["plannedOnly"])
        rec = out["record"]
        self.assertNotIn("sfdc_export", rec["sourcesChecked"])
        self.assertIn("sfdc_export", rec["plannedNotExecuted"])
        self.assertIn("drive_sensitive_download", rec["sourcesChecked"])

    def test_the_record_tracks_the_required_fields_per_query(self):
        rec = run("01_departing_employee")["record"]
        row = next(r for r in rec["queryLedger"] if "drive_sensitive_download" in r["behaviors"])
        for k in ("whySelected", "requiredParameters", "sourceVerification", "authorizationStatus", "expectedEvidence", "executionStatus", "completeness", "originalEventTime", "ingestion",
                  "supportingEventIds", "evidenceConfidence", "findings"):
            if k == "authorizationStatus":
                k = "authorization"
            self.assertIn(k, row)
        self.assertEqual(row["executionStatus"], "EXECUTED")
        self.assertEqual(row["supportingEventIds"], ["syn-ev-1", "syn-ev-2"])
        self.assertEqual(row["originalEventTime"]["first"], "2026-12-01T09:00:00Z")
        planned = next(r for r in rec["queryLedger"] if "sfdc_export" in r["behaviors"])
        self.assertEqual((planned["executionStatus"], planned["completeness"], planned["supportingEventIds"]), ("PLANNED", None, []))

    def test_confidence_and_severity_are_separate_and_the_record_never_claims_exfiltration(self):
        rec = run("01_departing_employee")["record"]
        text = json.dumps(rec).lower()
        self.assertNotIn('"exfiltration confirmed"', text)
        self.assertEqual(rec["disposition"], "PENDING_ANALYST_DISPOSITION")
        for s in rec["sections"]["COLLECTION"]:
            self.assertIn("confidence", s)
            self.assertIn("severity", s)
        self.assertTrue(any("not exfiltration" in x or "does not show exfiltration" in x for x in rec["limits"]))

    def test_sensitivity_labels_are_kept_apart_in_the_facts(self):
        f = X.facts(run("01_departing_employee")["plans"][0] and [
            {"queryRef": {"variantId": "a"}, "behaviors": ["drive_download"], "execution": {"status": "EXECUTED"}, "completeness": "COMPLETE", "rows": 12, "labels": {"Highly Confidential": 12}},
            {"queryRef": {"variantId": "b"}, "behaviors": ["drive_download"], "execution": {"status": "EXECUTED"}, "completeness": "COMPLETE", "rows": 36, "labels": {"Confidential": 36}}])
        self.assertEqual(f["drive_download"]["labels"], {"highly confidential": 12, "confidential": 36})

    def test_evidence_that_does_not_validate_is_refused(self):
        ctx = copy.deepcopy(fixture("02_sensitive_drive_download")["context"])
        ctx["evidence"] = [{"queryRef": {"variantId": "x"}, "execution": {"status": "FAILED"}, "completeness": "COMPLETE", "rows": 5, "observations": ["made_up"]}]
        p = S.select2(REG, ctx, POLICY, SPEC)
        self.assertEqual(p["status"], "INVALID_EVIDENCE")
        self.assertEqual(p["selected"], [])
        self.assertTrue(any("cannot carry rows" in b for b in p["blocked"]))
        self.assertTrue(any("vocabulary" in b for b in p["blocked"]))

    def test_evidence_for_a_query_no_behaviour_accepts_is_listed_and_not_used(self):
        ctx = copy.deepcopy(fixture("02_sensitive_drive_download")["context"])
        ctx["evidence"] = [{"queryRef": {"canonicalId": "Q-a000004" + "00"}, "execution": {"status": "EXECUTED"}, "completeness": "COMPLETE", "rows": 99, "labels": {"highly confidential": 99}}]
        p = S.select2(REG, ctx, POLICY, SPEC)
        self.assertEqual(len(p["unattributedEvidence"]), 1)
        self.assertEqual(p["summary"]["rulesTriggered"], [])

    def test_a_missing_required_context_item_is_named(self):
        ctx = copy.deepcopy(fixture("02_sensitive_drive_download")["context"])
        del ctx["window"]
        p = S.select2(REG, ctx, POLICY, SPEC)
        self.assertEqual((p["status"], p["needs"]), ("NEEDS_CONTEXT", ["window"]))
        ctx = copy.deepcopy(fixture("02_sensitive_drive_download")["context"])
        ctx["investigation"]["type"] = "no_such_type"
        self.assertEqual(S.select2(REG, ctx, POLICY, SPEC)["status"], "UNSUPPORTED_TYPE")

    def test_dlp_alert_investigation_starts_from_the_alert(self):
        p = run("12_alert_corroborated")["plans"][0]
        self.assertEqual([b["behavior"] for b in p["behaviors"]][:2], ["drive_sensitive_download", "drive_download"])
        ctx = copy.deepcopy(fixture("12_alert_corroborated")["context"])
        ctx["alerts"] = []
        self.assertEqual(S.select2(REG, ctx, POLICY, SPEC)["status"], "NEEDS_CONTEXT")


class LegacySelectorStillWorks(unittest.TestCase):
    def test_a_version_1_context_is_still_answered_by_the_intent_level_selector(self):
        ctx = {"schema": "dl-investigation-context/1", "investigation": {"id": "T", "type": "departing_employee", "synthetic": True}, "subject": {"idKind": "email", "id": "<s>"},
               "authorization": {"caseId": "C", "scope": ["departing_employee"], "expires": "2027-01-01"}, "window": {"start": "2026-11-01", "end": "2026-12-01"}, "asOf": "2026-12-15", "evidence": []}
        p = S.select(REG, ctx, POLICY)
        self.assertEqual(p["schema"], "dl-investigation-plan/1")


def request(**kw):
    r = {"contract": K.REQUEST_SCHEMA, "requestId": "REQ-1", "synthetic": True, "profile": "Departing Employee", "subject": {"email": "<subject-email>", "monitoredUser": False},
         "aliases": [{"system": "endpoint", "value": "<endpoint-user>", "verified": True}, {"system": "slack", "value": "<slack-id>", "verified": False}], "start": "2026-11-01", "end": "2026-12-10", "asOf": "2026-12-15",
         "authorization": {"caseId": "SYN-CASE-1", "hrAuthorized": True}, "coverage": {"google_workspace": "AVAILABLE", "zia": "AVAILABLE"}, "alerts": [], "outcomes": [], "events": []}
    r.update(kw)
    return r


class ConsoleContract(unittest.TestCase):
    def ask(self, **kw):
        return K.plan_for_console(request(**kw), REG, POLICY, SPEC)

    def test_response_items_use_the_console_plan_item_shape_plus_stable_ids(self):
        r = self.ask()
        self.assertEqual((r["status"], r["contract"], r["tenantQueriesExecuted"]), ("OK", K.RESPONSE_SCHEMA, 0))
        q = next(x for x in r["queries"] if x["selected"])
        for k in ("id", "title", "selected", "reasons", "excluded", "validation", "evidence", "source", "required_sources", "required_fields"):  # the console's core.plan() keys
            self.assertIn(k, q)
        for k in ("capability_id", "variant_id", "canonical_id", "behaviors", "stage", "order", "run_form", "parameters", "approvals_required", "execution_status"):
            self.assertIn(k, q)
        self.assertEqual(q["id"], q["canonical_id"])
        self.assertTrue(q["canonical_id"].startswith("Q-"))
        self.assertEqual(q["execution_status"], "PLANNED")
        self.assertTrue(r["planId"])

    def test_the_response_carries_no_events_and_does_not_replace_the_timeline(self):
        r = self.ask()
        self.assertNotIn("events", r)
        self.assertNotIn("timeline", r)
        self.assertTrue(any("timeline" in n for n in r["notesForConsole"]))

    def test_a_profile_maps_to_a_type_only_when_unambiguous(self):
        self.assertEqual(self.ask()["investigationType"], "departing_employee")
        r = self.ask(profile="Insider Threat / DLP")
        self.assertEqual(r["status"], "NEEDS_TYPE")
        self.assertIn("suspected_data_exfiltration", r["candidates"])
        self.assertEqual(self.ask(profile="Insider Threat / DLP", investigationType="suspected_data_exfiltration")["investigationType"], "suspected_data_exfiltration")
        self.assertEqual(self.ask(profile="Location Compliance")["status"], "UNSUPPORTED_PROFILE")
        self.assertEqual(self.ask(profile="Nope")["status"], "UNSUPPORTED_PROFILE")

    def test_bad_requests_are_rejected_with_reasons(self):
        r = self.ask(contract="wrong")
        self.assertEqual(r["status"], "INVALID_REQUEST")
        r = self.ask(events=[{"query_id": "Q-1", "mystery": 1}])
        self.assertEqual(r["status"], "INVALID_REQUEST")
        self.assertIn("normalization.FIELDS", r["errors"][0])

    def test_console_coverage_statuses_map_and_a_stale_source_is_delayed(self):
        r = self.ask(coverage={"google_workspace": "STALE", "zia": "UNAVAILABLE"})
        self.assertEqual(r["telemetry"]["gws"]["status"], "DELAYED")
        self.assertEqual(r["telemetry"]["zia"]["status"], "DARK")
        self.assertTrue(any(x["excluded"] and "FEED_DARK" in x["excluded"][0] for x in r["queries"] if not x["selected"]))

    def test_imported_events_and_outcomes_become_evidence_and_open_an_expansion(self):
        first = self.ask()
        sens = next(q for q in first["queries"] if q["selected"] and "drive_sensitive_download" in q["behaviors"])
        events = [{"event_time_utc": "2026-12-01T09:0%d:00Z" % i, "ingestion_time_utc": "2026-12-01T10:30:00Z", "source": "google_workspace", "actor_email": "<subject-email>",
                   "action": "download", "classification": "Highly Confidential", "query_id": sens["canonical_id"], "evidence_reference": f"ev-{i}"} for i in range(3)]
        r = self.ask(events=events, outcomes=[{"query_id": sens["canonical_id"], "status": "MOCK_COMPLETE", "provenance": "SYNTHETIC"}])
        self.assertEqual(r["ledger"]["checked"].count("drive_sensitive_download"), 1)
        self.assertIn("EXP-SENSITIVE-DRIVE-DOWNLOAD", [e["rule"] for e in r["expansion"] if e["status"] == "TRIGGERED"])
        trig = next(e for e in r["expansion"] if e["rule"] == "EXP-SENSITIVE-DRIVE-DOWNLOAD")
        self.assertEqual(trig["evidence"][0]["canonicalId"], sens["canonical_id"])
        self.assertEqual(trig["evidence"][0]["eventIdsSeen"], 3)
        self.assertNotIn(sens["canonical_id"], [q["canonical_id"] for q in r["queries"] if q["selected"] and "drive_sensitive_download" in q["behaviors"]])

    def test_timestamps_and_ingestion_lag_come_from_the_console_event_fields(self):
        recs, rej = K.evidence_from_import(request(events=[
            {"event_time_utc": "2026-12-01T09:00:00Z", "ingestion_time_utc": "2026-12-01T10:30:00Z", "query_id": "Q-x"}, {"event_time_utc": "2026-12-02T09:00:00Z", "ingestion_time_utc": "2026-12-02T09:10:00Z", "query_id": "Q-x"}],
            outcomes=[{"query_id": "Q-x", "status": "COMPLETE"}]), {"Q-x": "v"}, False)
        self.assertEqual(rej, [])
        r = recs[0]
        self.assertEqual((r["rows"], r["originalEventTime"]["first"], r["originalEventTime"]["last"]), (2, "2026-12-01T09:00:00Z", "2026-12-02T09:00:00Z"))
        self.assertEqual(r["ingestion"]["maxLagSeconds"], 5400)

    def test_a_row_limit_makes_the_result_incomplete(self):
        recs, _ = K.evidence_from_import(request(events=[{"event_time_utc": "2026-12-01T09:00:00Z", "query_id": "Q-x"}] * 3, outcomes=[{"query_id": "Q-x", "status": "COMPLETE", "row_limit": 3}]), {"Q-x": "v"}, False)
        self.assertEqual(recs[0]["completeness"], "ROW_CAPPED")

    def test_a_timeout_is_a_gap_and_carries_no_rows(self):
        recs, _ = K.evidence_from_import(request(events=[], outcomes=[{"query_id": "Q-x", "status": "TIMEOUT"}]), {"Q-x": "v"}, False)
        self.assertEqual((recs[0]["execution"]["status"], recs[0]["rows"], recs[0]["completeness"]), ("TIMEOUT", 0, "UNKNOWN"))

    def test_mock_results_cannot_drive_a_real_investigation_and_unknown_console_ids_are_not_guessed(self):
        recs, rej = K.evidence_from_import(request(events=[], outcomes=[{"query_id": "Q-x", "status": "MOCK_COMPLETE", "provenance": "SYNTHETIC"}, {"query_id": "CON-Q001", "status": "COMPLETE"}]), {"Q-x": "v"}, False)
        self.assertEqual(recs, [])
        self.assertEqual(len(rej), 2)
        self.assertIn("synthetic or mock", rej[0]["reason"])
        self.assertIn("console to canonical join is UNKNOWN", rej[1]["reason"])
        recs, rej = K.evidence_from_import(request(events=[], queryAliases={"CON-Q001": "Q-x"}, outcomes=[{"query_id": "CON-Q001", "status": "COMPLETE"}]), {"Q-x": "v"}, False)
        self.assertEqual((len(recs), rej), (1, []))

    def test_a_blocked_investigation_returns_no_queries(self):
        r = self.ask(profile="Departing Employee", subject={"email": "<subject-email>", "monitoredUser": True})
        self.assertEqual((r["status"], r["queries"]), ("BLOCKED", []))

    def test_the_selector_does_not_change_query_text_or_id(self):
        r = self.ask()
        ids = {i["canonicalId"] for cap in REG["capabilities"] for v in cap["variants"] for i in v["implementations"]}
        for q in r["queries"]:
            if q["selected"]:
                self.assertIn(q["canonical_id"], ids)
                self.assertNotIn("query_text", q)
                self.assertNotIn("pq", q)

    def test_deterministic_plan_id(self):
        self.assertEqual(self.ask()["planId"], self.ask()["planId"])


class Fixtures(unittest.TestCase):
    def test_fixtures_are_synthetic_and_hold_no_real_identity(self):
        for name in ALL_FIXTURES:
            fx = fixture(name)
            text = json.dumps(fx)
            self.assertTrue(fx["context"]["investigation"]["synthetic"], name)
            self.assertNotIn("@sentinelone", text.lower(), name)
            self.assertIn("<subject-email>", text)


if __name__ == "__main__":
    unittest.main()
