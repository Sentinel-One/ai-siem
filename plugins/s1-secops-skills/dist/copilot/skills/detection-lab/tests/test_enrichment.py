"""Offline enrichment-spec regressions: no tenant, network or real data. Bindings here are synthetic."""
import contextlib
import copy
from datetime import date
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL / "scripts"))
import dl_enrich  # noqa: E402

TODAY = date(2026, 12, 17)
DOC = json.loads((SKILL / "assets" / "enrichment-specs.json").read_text(encoding="utf-8"))
TYPES = json.loads((SKILL / "assets" / "investigation-types.json").read_text(encoding="utf-8"))


def fresh():
    return copy.deepcopy(DOC)


def spec(doc, sid):
    return next(s for s in doc["specs"] if s["id"] == sid)


def codes(findings):
    return {f["code"] for f in findings}


def claim(status, value=None, expires="2026-12-31", observed="2026-12-16"):
    if status == "UNKNOWN":
        return {"status": "UNKNOWN", "value": None, "evidence": None}
    return {"status": status, "value": value, "evidence": {"ref": "synthetic", "observedAt": observed, "expiresAt": expires}}


def obj(oid, specs, *, sens="INTERNAL", complete=False):
    o = {"id": oid, "kind": "datatable", "path": "/datatables/" + oid, "candidateFor": specs, "sensitivityPresumed": sens}
    for k in ("presence", "version", "schema", "rowCount", "owner", "refresh", "readers"):
        o[k] = claim("UNKNOWN")
    if complete:
        o["schema"] = claim("OBSERVED", {"columns": ["a"]})
        o["owner"] = claim("REPORTED", "Synthetic Owner")
        o["refresh"] = claim("OBSERVED", {"lastRefreshAt": "2026-12-17"})
        o["readers"] = claim("OBSERVED", "SOC_RESTRICTED")
    return o


def binding(objects, decisions, native=()):
    return {"schema": dl_enrich.BINDING_SCHEMA, "tenant": "synthetic", "observedAt": "2026-12-17",
            "objects": objects, "nativeObservations": list(native), "decisions": decisions}


class ShippedSpecs(unittest.TestCase):
    def test_shipped_specs_validate_against_the_real_investigation_types(self):
        self.assertEqual(dl_enrich.validate_specs(DOC, TYPES), [])

    def test_all_eight_domains_present_with_the_hr_overlay_split_out(self):
        self.assertEqual({s["domain"] for s in DOC["specs"]}, dl_enrich.REQUIRED_DOMAINS)
        self.assertEqual(len(DOC["specs"]), 9)
        self.assertEqual(spec(DOC, "ENR-IDENTITY-HR")["overlayOf"], "ENR-IDENTITY")

    def test_every_spec_documents_source_owner_refresh_reliability_access_and_consumers(self):
        for s in DOC["specs"]:
            g = s["governance"]
            self.assertTrue(g["source"]["systems"], s["id"])
            self.assertTrue(g["owner"]["role"], s["id"])
            self.assertTrue(g["refreshInterval"]["target"] and g["refreshInterval"]["maxStaleness"], s["id"])
            self.assertIn(g["reliability"]["grade"], DOC["vocab"]["reliability"], s["id"])
            self.assertTrue(g["accessControls"]["audience"] and g["accessControls"]["readRoles"] and g["accessControls"]["writeRoles"], s["id"])
            self.assertTrue(s["consumers"], s["id"])

    def test_no_owner_or_reliability_is_invented(self):
        for s in DOC["specs"]:
            self.assertEqual(s["governance"]["owner"]["status"], "UNASSIGNED", s["id"])
            self.assertIsNone(s["governance"]["owner"]["name"], s["id"])
            self.assertEqual(s["governance"]["reliability"]["grade"], "UNMEASURED", s["id"])

    def test_specs_are_tenant_free(self):
        blob = json.dumps(DOC)
        self.assertNotIn("/datatables/", blob)
        self.assertNotIn("users.workday", blob)
        poisoned = fresh()
        poisoned["specs"][0]["purpose"] += " contact person@corp.example"
        self.assertIn("E_TENANT_IDENTIFIER", codes(dl_enrich.validate_specs(poisoned, TYPES)))
        poisoned = fresh()
        poisoned["specs"][0]["purpose"] += " id 0000000000000000001"
        self.assertIn("E_TENANT_IDENTIFIER", codes(dl_enrich.validate_specs(poisoned, TYPES)))

    def test_the_user_stated_departure_principle_is_present(self):
        self.assertTrue(any("Departure status is context, not evidence of malicious intent" in p for p in DOC["principles"]))
        doc = fresh()
        doc["principles"] = [p for p in doc["principles"] if "Departure status" not in p]
        self.assertIn("E_PRINCIPLE", codes(dl_enrich.validate_specs(doc, TYPES)))


class Minimization(unittest.TestCase):
    def test_hr_data_lives_only_in_the_restricted_overlay(self):
        for s in DOC["specs"]:
            for f in s["fields"]:
                if f["class"] == "CONFIDENTIAL_HR":
                    self.assertEqual(s["id"], "ENR-IDENTITY-HR")
                    self.assertTrue(f["contextOnly"])
        core = {f["name"] for f in spec(DOC, "ENR-IDENTITY")["fields"]}
        self.assertFalse(core & {"employment_status", "departure_date"})

    def test_overlay_is_case_scoped_and_never_a_broad_table(self):
        s = spec(DOC, "ENR-IDENTITY-HR")
        self.assertEqual(s["governance"]["accessControls"]["audience"], "CASE_SCOPED")
        self.assertEqual(s["minimization"]["resolution"], "RESTRICTED_TABLE")
        self.assertTrue(s["governance"]["accessControls"]["audit"])

    def test_hr_field_added_to_the_broad_identity_spec_is_rejected(self):
        doc = fresh()
        spec(doc, "ENR-IDENTITY")["fields"].append({"name": "employment_status", "type": "string", "class": "INTERNAL", "description": "x"})
        self.assertIn("E_HR_FIELD", codes(dl_enrich.validate_specs(doc, TYPES)))
        doc = fresh()
        spec(doc, "ENR-IDENTITY")["fields"].append({"name": "departure_date", "type": "date", "class": "CONFIDENTIAL_HR", "contextOnly": True, "description": "x"})
        self.assertIn("E_SENSITIVE_BROAD", codes(dl_enrich.validate_specs(doc, TYPES)))

    def test_widening_a_restricted_spec_to_broad_audience_is_rejected(self):
        doc = fresh()
        spec(doc, "ENR-TRAVEL")["governance"]["accessControls"]["audience"] = "BROAD_SOC"
        self.assertIn("E_SENSITIVE_BROAD", codes(dl_enrich.validate_specs(doc, TYPES)))

    def test_classification_must_match_the_most_sensitive_field(self):
        doc = fresh()
        spec(doc, "ENR-IDENTITY")["governance"]["accessControls"]["classification"] = "INTERNAL"
        self.assertIn("E_ACCESS", codes(dl_enrich.validate_specs(doc, TYPES)))

    def test_travel_stores_country_and_dates_only(self):
        s = spec(DOC, "ENR-TRAVEL")
        self.assertEqual({f["name"] for f in s["fields"]}, {"subject_canonical_id", "approved_countries", "window_start", "window_end", "approval_ref"})
        self.assertEqual(s["minimization"]["resolution"], "AT_QUERY_TIME")
        self.assertTrue(any("roster" in x for x in s["minimization"]["doNotStore"]))


class ContextOnly(unittest.TestCase):
    def test_departure_status_cannot_be_an_alert_condition_suppression_or_severity(self):
        for role in ("ALERT_CONDITION", "SUPPRESSION", "TRIAGE_PRIORITY", "BASELINE_INPUT"):
            doc = fresh()
            spec(doc, "ENR-IDENTITY-HR")["consumers"][0]["role"] = role
            self.assertIn("E_CONTEXT_ONLY", codes(dl_enrich.validate_specs(doc, TYPES)), role)

    def test_departure_status_may_scope_and_display(self):
        s = spec(DOC, "ENR-IDENTITY-HR")
        self.assertEqual({c["role"] for c in s["consumers"]}, {"INVESTIGATION_SCOPING", "CONTEXT_DISPLAY"})

    def test_a_detection_rule_may_not_read_a_sensitive_field(self):
        doc = fresh()
        spec(doc, "ENR-IDENTITY-HR")["consumers"].append({"id": "C-X", "kind": "detection_rule_class", "refs": ["scheduled"], "role": "CONTEXT_DISPLAY", "uses": ["employment_status"]})
        self.assertIn("E_RULE_SENSITIVE", codes(dl_enrich.validate_specs(doc, TYPES)))

    def test_travel_is_context_only(self):
        doc = fresh()
        spec(doc, "ENR-TRAVEL")["consumers"][0]["role"] = "SUPPRESSION"
        self.assertIn("E_CONTEXT_ONLY", codes(dl_enrich.validate_specs(doc, TYPES)))


class Gates(unittest.TestCase):
    def test_hr_data_is_not_reachable_for_a_type_that_does_not_authorize_it(self):
        self.assertFalse(TYPES["types"]["monitored_user"]["authorization"]["hrData"])
        doc = fresh()
        spec(doc, "ENR-IDENTITY-HR")["consumers"][0]["refs"].append("monitored_user")
        self.assertIn("E_GATE", codes(dl_enrich.validate_specs(doc, TYPES)))
        plan = dl_enrich.plan("monitored_user", DOC, TYPES)
        self.assertNotIn("ENR-IDENTITY-HR", [e["spec"] for e in plan["enrichments"]])

    def test_departing_employee_plan_includes_hr_overlay_with_context_only_fields(self):
        plan = dl_enrich.plan("departing_employee", DOC, TYPES)
        hr = next(e for e in plan["enrichments"] if e["spec"] == "ENR-IDENTITY-HR")
        self.assertEqual(hr["contextOnlyFields"], ["departure_date", "employment_status"])
        self.assertTrue(plan["gates"]["hrData"])
        self.assertIn("never raises an alert", plan["note"])

    def test_unknown_type_and_behavior_are_rejected(self):
        doc = fresh()
        spec(doc, "ENR-DEVICE")["consumers"][0]["refs"].append("no_such_type")
        self.assertIn("E_CONSUMER", codes(dl_enrich.validate_specs(doc, TYPES)))
        doc = fresh()
        spec(doc, "ENR-DEVICE")["consumers"][0]["behaviors"].append("no_such_behavior")
        self.assertIn("E_CONSUMER", codes(dl_enrich.validate_specs(doc, TYPES)))

    def test_travel_only_serves_authentication_investigations(self):
        plans = {t: [e["spec"] for e in dl_enrich.plan(t, DOC, TYPES)["enrichments"]] for t in TYPES["types"]}
        self.assertEqual([t for t, specs in plans.items() if "ENR-TRAVEL" in specs], ["identity_compromise"])


class Governance(unittest.TestCase):
    def check(self, mutate, code):
        doc = fresh()
        mutate(spec(doc, "ENR-DEVICE")["governance"])
        self.assertIn(code, codes(dl_enrich.validate_specs(doc, TYPES)))

    def test_owner_rules(self):
        self.check(lambda g: g["owner"].update(status="ASSIGNED"), "E_GOV")
        self.check(lambda g: g["owner"].update(name="Someone"), "E_GOV")

    def test_refresh_rules(self):
        self.check(lambda g: g["refreshInterval"].update(maxStaleness="PT1H", target="P1D"), "E_GOV")
        self.check(lambda g: g["refreshInterval"].update(target="daily"), "E_GOV")

    def test_measured_reliability_needs_evidence(self):
        self.check(lambda g: g["reliability"].update(grade="HIGH"), "E_GOV")

    def test_a_missing_access_control_is_rejected(self):
        self.check(lambda g: g["accessControls"].update(readRoles=[]), "E_ACCESS")


class NativeSupport(unittest.TestCase):
    def matrix(self):
        return {r["spec"]: r for r in dl_enrich.support_matrix(DOC)}

    def test_a_table_alone_never_makes_a_field_supported(self):
        doc = fresh()
        s = spec(doc, "ENR-DESTINATION")
        s["mechanisms"] = [m for m in s["mechanisms"] if m["mechanism"] != "MECH-EXTERNAL-FEED-INGEST"]
        self.assertIn("E_UNCOVERED", codes(dl_enrich.validate_specs(doc, TYPES)))

    def test_known_native_and_non_native_classifications(self):
        m = self.matrix()
        self.assertEqual(m["ENR-DEVICE"]["fields"]["agent_uuid"], "NATIVE")
        self.assertEqual(m["ENR-DESTINATION"]["fields"]["destination_class"], "NATIVE")
        self.assertEqual(m["ENR-DESTINATION"]["fields"]["registrable_domain"], "EXTERNAL_FEED")
        self.assertEqual(m["ENR-BASELINE"]["fields"]["peer_p95"], "NATIVE")
        self.assertEqual(m["ENR-BASELINE"]["fields"]["max"], "NATIVE_WITH_SETUP")
        self.assertEqual(m["ENR-TRAVEL"]["fields"]["approved_countries"], "EXTERNAL_FEED")
        self.assertEqual(m["ENR-INVESTIGATION-CONTEXT"]["fields"]["enrolled"], "EXTERNAL_FEED")

    def test_no_hr_field_is_native(self):
        hr = self.matrix()["ENR-IDENTITY-HR"]
        self.assertEqual(hr["counts"]["NATIVE"], 0)
        self.assertEqual(hr["fields"]["employment_status"], "EXTERNAL_FEED")

    def test_every_field_has_a_source_so_nothing_is_a_gap(self):
        self.assertEqual(sum(r["counts"]["GAP"] for r in self.matrix().values()), 0)

    def test_limits_and_native_gaps_are_stated(self):
        self.assertGreaterEqual(len(DOC["limits"]), 5)
        self.assertTrue(any("HR" in g or "employment" in g for g in DOC["nativeGaps"]))


class Binding(unittest.TestCase):
    def test_sensitive_table_cannot_back_a_broad_spec(self):
        b = binding([obj("hr", ["ENR-IDENTITY"], sens="CONFIDENTIAL_HR")], [])
        self.assertIn("E_SENSITIVE_IN_BROAD_SPEC", codes(dl_enrich.validate_binding(b, DOC, today=TODAY)))
        b = binding([obj("hr", ["ENR-IDENTITY-HR"], sens="CONFIDENTIAL_HR")], [])
        self.assertEqual(dl_enrich.validate_binding(b, DOC, today=TODAY), [])

    def test_broadly_readable_table_cannot_back_a_restricted_spec(self):
        o = obj("ctx", ["ENR-INVESTIGATION-CONTEXT"], sens="RESTRICTED_INVESTIGATION")
        o["readers"] = claim("OBSERVED", "BROAD_SOC")
        self.assertIn("E_EXPOSURE", codes(dl_enrich.validate_binding(binding([o], []), DOC, today=TODAY)))

    def test_build_new_must_say_what_was_checked(self):
        d = {"specId": "ENR-DESTINATION", "decision": "BUILD_NEW", "objects": [], "reason": "none fit"}
        self.assertIn("E_BUILD_NEW", codes(dl_enrich.validate_binding(binding([], [d]), DOC, today=TODAY)))
        d["noExistingFound"] = True
        self.assertEqual(dl_enrich.validate_binding(binding([], [d]), DOC, today=TODAY), [])

    def test_claim_contract_matches_source_profiles(self):
        o = obj("t", ["ENR-DEVICE"])
        o["schema"] = {"status": "UNKNOWN", "value": ["x"], "evidence": None}
        self.assertIn("E_UNKNOWN", codes(dl_enrich.validate_binding(binding([o], []), DOC, today=TODAY)))
        o = obj("t", ["ENR-DEVICE"])
        o["schema"] = claim("OBSERVED", {"columns": ["a"]}, expires="2026-12-01", observed="2026-11-01")
        self.assertIn("E_STALE", codes(dl_enrich.validate_binding(binding([o], []), DOC, today=TODAY)))

    def test_require_all_reports_missing_decisions(self):
        self.assertIn("E_DECISION_MISSING", codes(dl_enrich.validate_binding(binding([], []), DOC, today=TODAY, require_all=True)))

    def test_decision_objects_must_be_candidates_for_the_spec(self):
        d = {"specId": "ENR-DEVICE", "decision": "REUSE_EXISTING", "objects": ["t"], "reason": "r"}
        self.assertIn("E_DECISION", codes(dl_enrich.validate_binding(binding([obj("t", ["ENR-IDENTITY"])], [d]), DOC, today=TODAY)))


class Readiness(unittest.TestCase):
    def ready(self, o, decision="REUSE_EXISTING", spec_id="ENR-DESTINATION", fieldmap=None, native=()):
        s = spec(DOC, spec_id)
        fm = fieldmap if fieldmap is not None else {f["name"]: "c_" + f["name"] for f in s["fields"]}
        d = {"specId": spec_id, "decision": decision, "objects": [o["id"]] if o else [], "reason": "r", "fieldMap": fm}
        return dl_enrich.readiness(s, DOC, binding([o] if o else [], [d], native), today=TODAY)

    def test_no_binding_is_unbound(self):
        self.assertEqual(dl_enrich.readiness(spec(DOC, "ENR-DEVICE"), DOC, None, today=TODAY)["state"], "UNBOUND")

    def test_a_table_that_merely_exists_is_a_candidate_never_ready(self):
        r = self.ready(obj("t", ["ENR-DESTINATION"]))
        self.assertEqual(r["state"], "CANDIDATE")
        joined = " ".join(r["blockers"])
        for needle in ("schema", "owner", "refresh", "read"):
            self.assertIn(needle, joined)

    def test_complete_current_evidence_with_a_named_owner_is_ready(self):
        self.assertEqual(self.ready(obj("t", ["ENR-DESTINATION"], complete=True))["state"], "READY")

    def test_missing_owner_or_stale_refresh_blocks_readiness(self):
        o = obj("t", ["ENR-DESTINATION"], complete=True)
        o["owner"] = claim("UNKNOWN")
        self.assertEqual(self.ready(o)["state"], "CANDIDATE")
        o = obj("t", ["ENR-DESTINATION"], complete=True)
        o["refresh"] = claim("OBSERVED", {"lastRefreshAt": "2026-10-01"})
        r = self.ready(o)
        self.assertEqual(r["state"], "CANDIDATE")
        self.assertTrue(any("older than maxStaleness" in b for b in r["blockers"]))

    def test_unmapped_fields_block_reuse_and_extend_is_never_ready(self):
        self.assertTrue(any("no column mapping" in b for b in self.ready(obj("t", ["ENR-DESTINATION"], complete=True), fieldmap={})["blockers"]))
        self.assertEqual(self.ready(obj("t", ["ENR-DESTINATION"], complete=True), decision="EXTEND_EXISTING")["state"], "CANDIDATE")

    def test_native_only_needs_observed_sufficiency(self):
        o = None
        s = spec(DOC, "ENR-THREAT-INTEL")
        d = {"specId": "ENR-THREAT-INTEL", "decision": "NATIVE_ONLY", "objects": [], "reason": "r", "nativeMechanisms": ["MECH-VULN-TI-DATASOURCES"]}
        n = {"mechanism": "MECH-VULN-TI-DATASOURCES", "sufficient": True, "claim": claim("OBSERVED", {"ok": True})}
        self.assertEqual(dl_enrich.readiness(s, DOC, binding([], [d], [n]), today=TODAY)["state"], "READY")
        n["sufficient"] = False
        self.assertEqual(dl_enrich.readiness(s, DOC, binding([], [d], [n]), today=TODAY)["state"], "NATIVE_UNVERIFIED")
        n["sufficient"], n["claim"] = True, claim("REPORTED", {"ok": True})
        self.assertEqual(dl_enrich.readiness(s, DOC, binding([], [d], [n]), today=TODAY)["state"], "NATIVE_UNVERIFIED")

    def test_blocked_and_build_new_are_reported_as_such(self):
        s = spec(DOC, "ENR-TRAVEL")
        d = {"specId": "ENR-TRAVEL", "decision": "BLOCKED", "objects": [], "reason": "no register", "noExistingFound": True}
        self.assertEqual(dl_enrich.readiness(s, DOC, binding([], [d]), today=TODAY)["state"], "BLOCKED")


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = dl_enrich.main(list(args))
        return rc, out.getvalue()

    def test_validate_matrix_and_plan_succeed(self):
        rc, text = self.run_cli("validate")
        self.assertEqual(rc, 0, text)
        rc, text = self.run_cli("matrix", "--format", "text")
        self.assertEqual(rc, 0)
        self.assertIn("ENR-IDENTITY-HR", text)
        rc, text = self.run_cli("plan", "--type", "departing_employee")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(text)["readinessCounts"], {"UNBOUND": 7})

    def test_unknown_type_fails(self):
        rc, text = self.run_cli("plan", "--type", "nope")
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(text)["code"], "E_TYPE")

    def test_invalid_specs_fail_matrix_and_validate(self):
        bad = fresh()
        spec(bad, "ENR-DEVICE")["governance"]["owner"]["status"] = "ASSIGNED"
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "specs.json"
            p.write_text(json.dumps(bad), encoding="utf-8")
            self.assertEqual(self.run_cli("validate", "--specs", str(p))[0], 1)
            self.assertEqual(self.run_cli("matrix", "--specs", str(p))[0], 1)

    def test_validate_with_a_binding_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "b.json"
            p.write_text(json.dumps(binding([obj("t", ["ENR-DEVICE"])], [])), encoding="utf-8")
            rc, text = self.run_cli("validate", "--binding", str(p), "--today", "2026-12-17")
            self.assertEqual(rc, 0, text)
            rc, _ = self.run_cli("validate", "--binding", str(p), "--require-all", "--today", "2026-12-17")
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
