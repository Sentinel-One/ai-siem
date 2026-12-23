"""Capability registry (dl_capmap.py) and the offline investigation selector (dl_select.py). Offline; synthetic queries and
registries only, no real person, host or tenant data.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import copy
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import dl_capmap as C  # noqa: E402
import dl_library as L  # noqa: E402
import dl_plan as P  # noqa: E402
import dl_select as S  # noqa: E402

POLICY = P.load_policy()
FIXTURE = os.path.join(HERE, "fixtures", "select_departing_employee.json")


def load_fixture():
    with open(FIXTURE, encoding="utf-8") as fh:
        return json.load(fh)


class IntentAndSkeleton(unittest.TestCase):
    def test_an_email_field_is_not_an_email_flow(self):
        t = "serverHost='x' | filter actor.email='?' | columns timestamp, actor.email"
        self.assertNotEqual(P.detect_intent(t, {}, POLICY)["intent"], "email_mail")

    def test_gmail_and_mail_forwarding_still_match(self):
        self.assertEqual(P.detect_intent("gmail forward to external mailbox", {}, POLICY)["intent"], "email_mail")

    def test_reading_the_ingest_time_column_is_not_source_health(self):
        t = "serverHost='x' | let ts=(timestamp || sca:ingestTime) | columns ts, user"
        self.assertNotEqual(P.detect_intent(t, {}, POLICY)["intent"], "source_health")

    def test_skeleton_keeps_the_source(self):
        a = P.skeleton("serverHost='okta' x=5 | filter a='b'")
        b = P.skeleton("serverHost='slack' x=7 | filter a='c'")
        self.assertNotEqual(a, b)
        self.assertEqual(P.skeleton("serverHost='okta' x=5"), P.skeleton("serverHost='OKTA' x=9"))


def an(q, **feat):
    f = {"group": False, "threshold": False, "timebucket": False, "union": False, "join": False, "lookup": False, "dataset": False,
         "subjectLiteral": False, "parameterized": False, "placeholderSubject": False}
    f.update(feat)
    return {"selectors": L.selectors_of(q), "features": f, "fields": [], "fieldContext": {}}


class Signature(unittest.TestCase):
    def test_action_lists_and_sensitivity_are_read_and_subjects_are_not_kept(self):
        q = "serverHost='google_workspace' event.name in:anycase ('download','copy') classificationLabel='Highly Confidential' actor.email='<subject-email>'"
        sig = C.behavior_signature(q, an(q))
        self.assertEqual(sig["actions"], ["copy", "download"])
        self.assertIn("highly confidential", sig["sensitivity"])
        self.assertNotIn("<subject-email>", json.dumps(sig))

    def test_endpoint_scope_fields_stand_in_for_a_missing_serverhost(self):
        q = "dataset='edr' event.type in ('Process Creation') | columns event.time"
        sig = C.behavior_signature(q, an(q))
        self.assertEqual(sig["source"].get("dataset"), ["edr"])
        self.assertEqual(sig["actions"], ["process creation"])

    def test_shape_follows_the_query(self):
        q = "serverHost='a' | group n=count() by user | filter n >= 5"
        self.assertEqual(C.behavior_signature(q, an(q, group=True, threshold=True))["shape"], "AGGREGATE_THRESHOLD")
        self.assertEqual(C.behavior_signature("serverHost='a' | columns x", an("serverHost='a'"))["shape"], "DETAIL")

    def test_an_aliased_group_key_still_groups(self):
        q = "serverHost='a' | group n=count() by url = event.url"
        self.assertIn("url", C.behavior_signature(q, an(q, group=True))["groupBy"])

    def test_labels_do_not_merge_into_one_cell(self):
        a = "serverHost='g' classificationLabel='Highly Confidential' | columns x"
        b = "serverHost='g' classificationLabel='Confidential' | columns x"
        ka, kb = C.cell_key(C.behavior_signature(a, an(a))), C.cell_key(C.behavior_signature(b, an(b)))
        self.assertNotEqual(ka, kb)


def mk_plan(primary="INVESTIGATION_LIBRARY", kind="FULL_PQ"):
    return {"primary": primary, "kind": kind, "cost": {"points": 1, "class": "LOW"}, "validation": {"validationStatus": "DETERMINISTIC_CLASSIFICATION",
            "reached": {"DETERMINISTIC_CLASSIFICATION": True, "ENGINEERING_REVIEWED": False}}, "evidenceLevel": "INFERRED", "reviewed": None,
            "fieldVerification": "NO_SCHEMA_EVIDENCE", "timing": {"latency": None}, "monitorLeads": []}


class Registry(unittest.TestCase):
    def setUp(self):
        qs = {"Q-1": "serverHost='slack' action='file_downloaded' | columns timestamp, actor.user.email",
              "Q-2": "serverHost='slack' action='file_downloaded' actor.user.email='<subject-email>' | columns timestamp",
              "Q-3": "serverHost='slack' action in ('file_downloaded','file_shared') | group n=count() by actor.user.email",
              "Q-4": "| filter x='y'"}
        self.canon = {k: {"canonical_id": k, "query": v, "kind": "FILTER_EXPR" if k == "Q-4" else "FULL_PQ", "dashboard_count": 1} for k, v in qs.items()}
        self.ledger = {k: {"analysis": an(v, group="group" in v, subjectLiteral="<subject-email>" in v)} for k, v in qs.items() if k != "Q-4"}
        self.plans = {k: mk_plan(kind=self.canon[k]["kind"]) for k in qs}
        self.catalog = {"policySha": "x", "capabilities": [{"capabilityId": "slack.file_download", "family": "Slack", "intent": "file_download", "group": "data_movement",
                        "members": ["Q-1", "Q-2", "Q-3"], "representatives": ["Q-1"], "dependencies": [], "requiresAuthorization": False, "costClass": "LOW", "fieldStatus": "NO_SCHEMA_EVIDENCE"}]}

    def build(self, review=None):
        return C.build_registry(self.catalog, self.plans, self.canon, self.ledger, POLICY, None, review, {"feeds": {"slack": {"events": 5}}}, "2026-12-15")

    def test_every_query_and_fragment_is_accounted_for_and_ids_are_kept(self):
        reg = self.build()
        ids = sorted(i["canonicalId"] for v in reg["capabilities"][0]["variants"] for i in v["implementations"])
        self.assertEqual(ids, ["Q-1", "Q-2", "Q-3"])
        self.assertEqual(reg["fragments"]["canonicalIds"], ["Q-4"])
        self.assertEqual(reg["coverage"]["accountedFor"], 4)
        self.assertEqual(reg["coverage"]["unaccounted"], [])

    def test_original_query_text_is_never_stored_in_the_registry(self):
        self.assertNotIn("<subject-email>", json.dumps(self.build()))

    def test_same_question_groups_and_a_different_action_set_stays_apart(self):
        v = self.build()["capabilities"][0]["variants"]
        sizes = sorted(x["queryCount"] for x in v)
        self.assertEqual(sizes, [1, 2])

    def test_a_listing_is_never_marked_proactive(self):
        for v in self.build()["capabilities"][0]["variants"]:
            if v["signature"]["shape"] == "DETAIL":
                self.assertNotIn("PROACTIVE", v["kinds"])
                self.assertIn("INVESTIGATION_CONTEXT_ONLY", v["alertingGuard"])

    def test_reviewer_decision_is_applied_and_a_stale_review_is_reported(self):
        reg0 = self.build()
        cell = next(v["variantId"].split("#")[1] for v in reg0["capabilities"][0]["variants"] if v["queryCount"] == 2)
        review = {"buckets": {"slack.file_download": {"verdict": "PARTLY_VALID", "cells": {cell: {"decision": "INTERCHANGEABLE_BY_PARAMETER", "as": "slack.dl", "parameters": ["actor"]}}}}}
        reg = self.build(review)
        v = next(x for x in reg["capabilities"][0]["variants"] if x["queryCount"] == 2)
        self.assertEqual((v["review"]["decision"], v["name"]), ("INTERCHANGEABLE_BY_PARAMETER", "slack.dl"))
        self.assertEqual(reg["capabilities"][0]["validation"]["status"], "SAMPLE_REVIEWED")
        self.assertEqual(C.check_review(review, reg), [])
        review["buckets"]["slack.file_download"]["cells"]["deadbeef"] = {"decision": "KEEP_SEPARATE"}
        self.assertEqual(len(C.check_review(review, reg)), 1)

    def test_candidate_improvements_are_recorded_not_deployed(self):
        reg = C.build_registry(self.catalog, self.plans, self.canon, self.ledger, POLICY, None, None, None, "2026-12-15", {"x": 1})
        self.assertTrue(all(c["production"] == "UNCHANGED" for c in reg["candidateImprovements"]))
        self.assertEqual(reg["candidateImprovements"][0]["status"], "CANDIDATE_NOT_DEPLOYED")


def variant(vid, queries=3, sens=(), actions=(), source=None, decision="NOT_REVIEWED", cohesion="COHESIVE", kinds=("INVESTIGATIVE",), cost="LOW", subject=True):
    return {"variantId": vid, "name": None, "queryCount": queries, "cohesion": cohesion, "signature": {"source": source or {}, "actions": list(actions), "shape": "DETAIL", "groupBy": [], "sensitivity": list(sens)},
            "representative": "Q-" + vid.split("#")[1], "parameters": ["actor"], "requiredFields": [], "fieldVerification": "NO_SCHEMA_EVIDENCE", "cost": cost, "requiresSubject": subject,
            "kinds": list(kinds), "alertingGuard": None, "review": {"decision": decision, "level": "INFERRED", "note": None, "confidence": None}}


def cap(cid, intent, family, variants, feeds=("f",), live="LIVE", deps=()):
    return {"capabilityId": cid, "name": cid, "family": family, "intent": intent, "sourceResolved": family not in ("unknown", "Other"), "queryCount": sum(v["queryCount"] for v in variants),
            "requiredTelemetry": {"feeds": list(feeds), "liveness": {f: live for f in feeds}}, "dependencies": list(deps), "sourceFreshness": None, "variants": variants}


def small_registry():
    return {"capabilities": [
        cap("google-workspace.file_download", "file_download", "Google Workspace", [variant("google-workspace.file_download#aaaaaaaa", sens=("highly confidential",), source={"serverhost": ["google_workspace"]}),
                                                                                   variant("google-workspace.file_download#bbbbbbbb", sens=("confidential",), source={"serverhost": ["google_workspace"]})], feeds=("google_workspace",)),
        cap("google-workspace.file_share_external", "file_share_external", "Google Workspace", [variant("google-workspace.file_share_external#cccccccc", source={"serverhost": ["google_workspace"]})], feeds=("google_workspace",)),
        cap("zscaler-zia-zpa.file_upload", "file_upload", "Zscaler ZIA/ZPA", [variant("zscaler-zia-zpa.file_upload#dddddddd", source={"serverhost": ["zia"]})], feeds=("zia",)),
        cap("zscaler-zia-zpa.web_activity", "web_activity", "Zscaler ZIA/ZPA", [variant("zscaler-zia-zpa.web_activity#eeeeeeee", source={"serverhost": ["zia"]})], feeds=("zia",)),
        cap("slack.file_download", "file_download", "Slack", [variant("slack.file_download#ffffffff", source={"serverhost": ["slack"]})], feeds=("slack",), live="NO_ROWS_24H"),
        cap("github.code_access", "code_access", "GitHub", [variant("github.code_access#11111111", source={"serverhost": ["github_s3"]})], feeds=("github_s3",), deps=("login map: UNKNOWN",)),
        cap("other.unclassified", "file_download", "Other", [variant("other.unclassified#22222222")], feeds=()),
        cap("hr-business-context.hr_context", "hr_context", "HR/Business context", [variant("hr-business-context.hr_context#33333333")], feeds=("workday",)),
        cap("sentinelone-edr-console.removable_media", "removable_media", "SentinelOne EDR/Console", [variant("sentinelone-edr-console.removable_media#44444444", source={"edr_fields": ["sentinelone"]})], feeds=()),
    ]}


def context(**kw):
    c = {"schema": "dl-investigation-context/1", "investigation": {"id": "T", "type": "departing_employee", "synthetic": True}, "subject": {"idKind": "email", "id": "<s>"},
         "authorization": {"caseId": "C", "scope": ["departing_employee"], "expires": "2027-01-01"}, "window": {"start": "2026-11-01", "end": "2026-12-01"}, "asOf": "2026-12-15", "evidence": []}
    c.update(kw)
    return c


class Selector(unittest.TestCase):
    def setUp(self):
        self.reg = small_registry()

    def ids(self, plan):
        return [i["variantId"].split("#")[0] for i in plan["selected"]]

    def test_deterministic(self):
        a, b = S.select(self.reg, context(), POLICY), S.select(copy.deepcopy(self.reg), context(), POLICY)
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))

    def test_executes_nothing_and_always_asks_for_tenant_approval(self):
        p = S.select(self.reg, context(), POLICY)
        self.assertEqual(p["tenantQueriesExecuted"], 0)
        self.assertEqual(p["approvals"][0]["approval"], "TENANT_QUERY_APPROVAL")
        self.assertTrue(all("TENANT_QUERY_APPROVAL" in i["requiresApproval"] for i in p["selected"]))

    def test_monitored_user_review_is_blocked_without_authorization(self):
        c = context()
        c["investigation"]["type"] = "monitored_user_review"
        p = S.select(self.reg, c, POLICY)
        self.assertEqual(p["selected"], [])
        self.assertTrue(p["blocked"])
        c["authorization"]["monitoredUserAuthorized"] = True
        c["authorization"]["scope"] = ["monitored_user_review"]
        self.assertTrue(S.select(self.reg, c, POLICY)["selected"])

    def test_expired_or_out_of_scope_authorization_blocks(self):
        c = context()
        c["authorization"]["expires"] = "2026-01-01"
        self.assertTrue(S.select(self.reg, c, POLICY)["blocked"])
        c = context()
        c["authorization"]["scope"] = ["account_compromise"]
        self.assertTrue(S.select(self.reg, c, POLICY)["blocked"])

    def test_an_alert_lead_raises_priority_but_does_not_open_an_expansion(self):
        p = S.select(self.reg, context(alerts=[{"name": "m", "intent": "file_download"}]), POLICY)
        self.assertEqual(p["flags"], {})
        self.assertFalse(any(i["stage"] == "EXPANSION" for i in p["selected"]))
        self.assertTrue(any("existing alert" in r for i in p["selected"] for r in i["reasons"]))

    def test_evidence_triggers_expansion_and_only_then(self):
        r1 = S.select(self.reg, context(), POLICY)
        self.assertNotIn("zscaler-zia-zpa.web_activity", self.ids(r1))
        ev = [{"variant": "google-workspace.file_share_external#cccccccc", "flags": ["external_share_seen"], "complete": True}]
        r2 = S.select(self.reg, context(evidence=ev), POLICY)
        self.assertIn("zscaler-zia-zpa.web_activity", self.ids(r2))
        self.assertEqual(next(i for i in r2["selected"] if i["capabilityId"] == "zscaler-zia-zpa.web_activity")["dependsOn"], ["external_share_seen"])

    def test_a_collected_variant_is_not_run_again_but_an_incomplete_one_is(self):
        ev = [{"variant": "google-workspace.file_share_external#cccccccc", "flags": [], "complete": True}]
        self.assertNotIn("google-workspace.file_share_external#cccccccc", [i["variantId"] for i in S.select(self.reg, context(evidence=ev), POLICY)["selected"]])
        ev[0]["complete"] = False
        again = [i for i in S.select(self.reg, context(evidence=ev), POLICY)["selected"] if i["variantId"] == "google-workspace.file_share_external#cccccccc"]
        self.assertTrue(again and again[0]["reRunOfIncomplete"])

    def test_highly_confidential_and_confidential_variants_are_not_treated_as_one(self):
        p = S.select(self.reg, context(), POLICY)
        both = [i["variantId"] for i in p["selected"] + [] if i["capabilityId"] == "google-workspace.file_download"]
        skipped = [s for s in p["skipped"] if s["capabilityId"] == "google-workspace.file_download"]
        self.assertEqual(len(both) + len([s for s in skipped if not s.get("coveredBy")]), 2)
        self.assertFalse(any(s.get("coveredBy") for s in skipped))

    def test_dark_feed_unmapped_identity_and_unresolved_source_are_skipped_with_reasons(self):
        p = S.select(self.reg, context(), POLICY)
        why = {s["capabilityId"]: s["reason"].split(":")[0] for s in p["skipped"]}
        self.assertEqual(why["slack.file_download"], "FEED_DARK")
        self.assertEqual(why["github.code_access"], "IDENTITY_UNMAPPED")
        self.assertEqual(why["other.unclassified"], "SOURCE_UNRESOLVED")

    def test_context_can_mark_a_feed_dark(self):
        p = S.select(self.reg, context(telemetry={"zia": {"status": "DARK"}}), POLICY)
        self.assertNotIn("zscaler-zia-zpa.file_upload", self.ids(p))

    def test_budget_is_respected(self):
        p = S.select(self.reg, context(budget={"costPoints": 3, "maxQueries": 2}), POLICY)
        self.assertLessEqual(len([i for i in p["selected"]]), 2)
        self.assertLessEqual(p["summary"]["estimatedCostPoints"], 3)
        self.assertTrue(any(s["reason"].startswith(("BUDGET", "DEFERRED")) for s in p["skipped"]))

    def test_coverage_adds_up_and_nothing_is_silently_lost(self):
        p = S.select(self.reg, context(), POLICY)
        cov = S.coverage_assessment(self.reg, p, POLICY)
        self.assertTrue(cov["adds_up"])
        self.assertEqual(cov["intentSourcePairs"]["silentlyLost"], 0)

    def test_context_must_say_what_it_is(self):
        with self.assertRaises(SystemExit):
            S.select(self.reg, {"schema": "wrong"}, POLICY)


class Demo(unittest.TestCase):
    def test_record_keeps_sensitivity_apart_and_never_claims_exfiltration(self):
        reg = small_registry()
        fx = load_fixture()
        ctx = fx["context"]
        plans = [S.select(reg, ctx, POLICY)]
        rec = S.build_record(plans, {**ctx, "evidence": [{"variant": "v", "finding": "f", "sensitivity": "Highly Confidential", "rows": 2, "intent": "file_download"},
                                                      {"variant": "v", "finding": "f", "sensitivity": "Confidential", "rows": 5, "intent": "file_download"}]})
        self.assertEqual(rec["sensitivityKeptApart"], {"Highly Confidential": 2, "Confidential": 5})
        self.assertEqual(rec["disposition"], "PENDING_ANALYST_DISPOSITION")
        self.assertNotIn("exfiltrat", json.dumps(rec["sections"]).lower())
        self.assertTrue(any("does not show exfiltration" in x for x in rec["limits"]))
        self.assertEqual(rec["executed"]["tenantQueriesExecuted"], 0)

    def test_the_fixture_is_synthetic_and_carries_no_real_identity(self):
        fx = load_fixture()
        self.assertTrue(fx["context"]["investigation"]["synthetic"])
        self.assertNotRegex(json.dumps(fx), r"[\w.]+@[\w.]+\.\w+")


if __name__ == "__main__":
    unittest.main()
