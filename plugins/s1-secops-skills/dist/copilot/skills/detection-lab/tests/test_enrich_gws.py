#!/usr/bin/env python3
"""Tests for the GWS download enrichment pipeline. Run as a script: python detection-lab/tests/test_enrich_gws.py"""
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import dl_enrich_gws as g  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "enrichment-gws"
EXPECTED = ROOT / "tests" / "fixtures" / "enrichment-gws-expected" / "example-record.json"
POLICY = g.load_policy()
MAPPINGS = json.loads(g.DEFAULT_MAPPINGS.read_text(encoding="utf-8"))


def fixture(name):
    return json.loads(next(FIX.glob(f"{name}*.json")).read_text(encoding="utf-8"))


def run(name, **over):
    fx = fixture(name)
    pol = copy.deepcopy(POLICY)
    for path, val in {**(fx.get("policyOverrides") or {}), **over}.items():
        node = pol
        parts = path.split(".")
        for p in parts[:-1]:
            node = node[p]
        node[parts[-1]] = val
    return g.enrich(fx["event"], fx.get("evidence"), pol, fx.get("authorization"), g.parse_time(fx["now"]), mappings=MAPPINGS)


class Assets(unittest.TestCase):
    def test_mappings_valid(self):
        self.assertEqual(g.validate_mappings(MAPPINGS), [])

    def test_policy_valid(self):
        self.assertEqual(g.validate_policy(json.loads(g.DEFAULT_POLICY.read_text(encoding="utf-8"))), [])

    def test_policy_parameters_labelled_unvalidated(self):
        self.assertIs(POLICY["parametersValidated"], False)

    def test_departure_cannot_be_a_weighted_signal(self):
        p = copy.deepcopy(POLICY)
        p["weights"]["DEPARTURE_NOTICE"] = 2
        self.assertTrue(g.validate_policy(p))
        p = copy.deepcopy(POLICY)
        del p["weights"]["ROUTINE_HEAVY_USER"]
        self.assertTrue(g.validate_policy(p))

    def test_departure_modifier_off_by_default(self):
        self.assertFalse(POLICY["departureModifier"]["enabled"])
        self.assertIsNone(POLICY["departureModifier"]["approval"])

    def test_mapping_rejects_untested_native_claim(self):
        m = copy.deepcopy(MAPPINGS)
        m["mappings"][0]["evidence"] = {"status": "UNKNOWN", "observedAt": None, "ref": None, "metric": None}
        m["mappings"][0].pop("limit", None)
        self.assertTrue(any("untested" in e for e in g.validate_mappings(m)))

    def test_mapping_rejects_observed_without_date(self):
        m = copy.deepcopy(MAPPINGS)
        m["mappings"][0]["evidence"] = {"status": "OBSERVED", "ref": "x"}
        self.assertTrue(g.validate_mappings(m))

    def test_mapping_rejects_blocked_without_reason_and_addresses(self):
        m = copy.deepcopy(MAPPINGS)
        blocked = next(e for e in m["mappings"] if e["support"] == "BLOCKED")
        blocked.pop("reason")
        self.assertTrue(g.validate_mappings(m))
        m = copy.deepcopy(MAPPINGS)
        m["note"] += " someone@example.test"
        self.assertTrue(any("addresses" in e for e in g.validate_mappings(m)))

    def test_no_candidate_marked_production_ready(self):
        blob = json.dumps(MAPPINGS).lower()
        self.assertNotIn("production-ready\"", blob.replace("not production-ready", ""))
        for e in MAPPINGS["mappings"]:
            if e["support"] == "LOOKUP":
                self.assertIn("limit", e)

    def test_device_id_and_confirmed_transfer_blocked(self):
        by = {e["id"]: e for e in MAPPINGS["mappings"]}
        self.assertEqual(by["gws.device_id"]["support"], "BLOCKED")
        self.assertEqual(by["context.confirmed_transfer"]["support"], "BLOCKED")
        self.assertEqual(by["context.monitored_user"]["support"], "BLOCKED")


class Replay(unittest.TestCase):
    def test_all_fixtures_pass(self):
        res = g.replay(FIX, POLICY, MAPPINGS)
        self.assertGreaterEqual(len(res), 25)
        bad = [r for r in res if not r["ok"]]
        self.assertEqual(bad, [])

    def test_example_record_is_current(self):
        rec = run("05_")
        self.assertEqual(rec, json.loads(EXPECTED.read_text(encoding="utf-8")))


class Invariants(unittest.TestCase):
    def records(self):
        for p in sorted(FIX.glob("*.json")):
            yield p.name, run(p.stem)

    def test_every_record_validates(self):
        for name, rec in self.records():
            self.assertEqual(g.validate_record(rec), [], name)

    def test_no_departure_signal_ever(self):
        for name, rec in self.records():
            for s in rec["risk"]["signals"]:
                self.assertNotRegex(s["signal"], r"(?i)depart|employ|notice|hr", name)
            self.assertIs(rec["context"]["departure"]["affectsSignals"], False)

    def test_high_needs_transfer_related_evidence(self):
        for name, rec in self.records():
            if rec["risk"]["priority"] == "HIGH":
                self.assertTrue({s["signal"] for s in rec["risk"]["signals"]} & {"EXTERNAL_SHARE_FOLLOWON", "UPLOAD_TO_NONAPPROVED_CLASS", "CONFIRMED_EXTERNAL_TRANSFER"}, name)

    def test_confirmed_transfer_only_with_verified_receipt(self):
        for name, rec in self.records():
            st = rec["evidence"]["confirmed_external_transfer"]["status"]
            self.assertEqual(st == "ESTABLISHED", name.startswith("23_"), name)

    def test_five_evidence_categories_distinct(self):
        rec = run("05_")
        self.assertEqual(set(rec["evidence"]), {"collection", "download", "external_share", "transfer_attempt", "confirmed_external_transfer"})
        self.assertEqual(rec["evidence"]["external_share"]["status"], "OBSERVED")
        self.assertEqual(rec["evidence"]["transfer_attempt"]["status"], "NOT_OBSERVED_IN_PERIOD")

    def test_download_device_never_linked(self):
        for name, rec in self.records():
            self.assertIs(rec["device"]["downloadDeviceLinked"], False, name)

    def test_disposition_always_pending(self):
        for name, rec in self.records():
            self.assertEqual(rec["risk"]["disposition"], "PENDING_ANALYST_DISPOSITION", name)

    def test_provenance_mappings_exist(self):
        ids = g.mapping_ids(MAPPINGS)
        for name, rec in self.records():
            self.assertTrue(set(rec["provenance"]["mappings"]) <= ids, name)


class Privacy(unittest.TestCase):
    def test_no_address_or_hr_key_in_record(self):
        for p in sorted(FIX.glob("*.json")):
            blob = json.dumps(run(p.stem))
            self.assertNotRegex(blob, g.EMAIL.pattern, p.name)
            for k in ("hire_time", "manager_email", "doc_title", "employee_uid", "given_name"):
                self.assertNotIn(k, blob)

    def test_identifiers_only_when_requested(self):
        fx = fixture("05_")
        rec = g.enrich(fx["event"], fx["evidence"], POLICY, None, g.parse_time(fx["now"]), include_identifiers=True)
        self.assertEqual(rec["subject"]["email"], "user01@example.test")
        self.assertEqual(g.validate_record(rec), [])

    def test_validator_rejects_leaks(self):
        rec = run("05_")
        bad = copy.deepcopy(rec)
        bad["identity"]["manager_email"] = "x"
        self.assertTrue(g.validate_record(bad))
        bad = copy.deepcopy(rec)
        bad["identity"]["note"] = "see someone@example.test"
        self.assertTrue(g.validate_record(bad))

    def test_validator_rejects_exfiltration_shortcuts(self):
        rec = run("05_")
        bad = copy.deepcopy(rec)
        bad["evidence"]["confirmed_external_transfer"] = {"status": "ESTABLISHED"}
        self.assertTrue(g.validate_record(bad))
        bad = copy.deepcopy(rec)
        bad["device"]["downloadDeviceLinked"] = True
        self.assertTrue(g.validate_record(bad))
        bad = copy.deepcopy(rec)
        bad["risk"]["signals"].append({"signal": "DEPARTURE_NOTICE", "weight": 1})
        self.assertTrue(g.validate_record(bad))
        bad = copy.deepcopy(rec)
        bad["risk"]["disposition"] = "CONFIRMED_MALICIOUS"
        self.assertTrue(g.validate_record(bad))

    def test_subject_key_stable_and_salt_dependent(self):
        self.assertEqual(g.subject_key("A@x.test"), g.subject_key("a@x.test "))
        self.assertNotEqual(g.subject_key("a@x.test"), g.subject_key("a@x.test", "salt"))


class Departure(unittest.TestCase):
    def test_spec_forbids_triage_priority_today(self):
        self.assertTrue(g.spec_forbids_departure_priority())

    def test_unreadable_spec_is_treated_as_forbidding(self):
        self.assertTrue(g.spec_forbids_departure_priority(ROOT / "missing.json"))

    def test_modifier_blocked_even_with_approval(self):
        rec = run("19_")
        self.assertIn("POLICY_CONFLICT_SPEC_FORBIDS", rec["risk"]["departureModifier"]["blockedBy"])
        self.assertTrue(any("POLICY_CONFLICT" in n for n in rec["risk"]["notes"]))
        self.assertEqual(rec["risk"]["priority"], "MEDIUM")

    def test_departure_hidden_without_hr_scope(self):
        fx = fixture("17_")
        fx["authorization"]["hrData"] = False
        fx["authorization"]["scopes"] = ["monitored_user"]
        rec = g.enrich(fx["event"], fx["evidence"], POLICY, fx["authorization"], g.parse_time(fx["now"]))
        self.assertNotEqual(rec["context"]["departure"]["status"], "NOTICE")


class Sections(unittest.TestCase):
    def test_baseline_math(self):
        rec = run("02_")
        b = rec["baseline"]
        self.assertEqual((b["activeDays"], b["p50"], b["p95"]), (15, 3, 3))
        self.assertTrue(b["volumeAboveBaseline"])

    def test_missing_data_is_unavailable_not_zero(self):
        rec = run("13_")
        self.assertEqual(rec["baseline"]["volumeAboveBaseline"], None)
        self.assertEqual(rec["evidence"]["external_share"]["status"], "UNAVAILABLE")
        self.assertTrue({"identity", "device", "baseline"} <= {x["section"] for x in rec["gaps"]})

    def test_stale_lookup_flagged(self):
        rec = run("15_")
        self.assertEqual(rec["identity"]["freshness"]["state"], "STALE")

    def test_gmail_host_not_classified_as_personal(self):
        self.assertEqual(g._dest_class("mail.google.com", POLICY), "UNCLASSIFIED")
        self.assertEqual(g._dest_class("www.dropbox.com", POLICY), "personal_cloud_storage")
        self.assertEqual(g._dest_class("notdropbox.com", POLICY), "UNCLASSIFIED")

    def test_test_table_is_not_authorization(self):
        rec = run("12_")
        self.assertEqual(rec["context"]["monitoredUser"]["status"], "UNKNOWN")
        self.assertTrue(any(x["status"] == "IGNORED_SOURCE" for x in rec["gaps"]))

    def test_authorization_expiry_boundary(self):
        fx = fixture("09_")
        rec = g.enrich(fx["event"], fx["evidence"], POLICY, fx["authorization"], g.parse_time("2026-12-20T00:00:00Z"))
        self.assertEqual(rec["context"]["monitoredUser"]["status"], "EXPIRED")


EXAMPLE_BINDING = json.loads((ROOT / "assets" / "gws-binding.example.json").read_text(encoding="utf-8"))


def binding(**changes):
    """The example binding with synthetic anchors and table names, so every step can render."""
    b = copy.deepcopy(EXAMPLE_BINDING)
    b["sources"]["drive"]["anchor"] = "dataSource.name='synthetic-drive'"
    b["sources"]["acl"]["anchor"] = "dataSource.name='synthetic-drive'"
    b["sources"]["web"]["anchor"] = "dataSource.name='synthetic-proxy'"
    b.update(changes)
    return b


class Queries(unittest.TestCase):
    W = ("2026-12-16T12:00:00Z", "2026-12-17T12:00:00Z")

    def build(self, b, user="a@x.test"):
        return g.build_queries(user, *self.W, b, POLICY)

    def step(self, q, sid):
        return next(s for s in q["steps"] if s["id"] == sid)

    def test_steps_and_window(self):
        q = self.build(binding())
        ids = [s["id"] for s in q["steps"]]
        self.assertEqual(ids, ["identity", "device", "device_mgmt", "classification", "baseline", "external_share", "web_upload", "related_alerts"])
        self.assertTrue(all(s.get("readOnly") for s in q["steps"]), [s for s in q["steps"] if s.get("skipped")])
        base = self.step(q, "baseline")
        self.assertEqual(base["endTime"], "2026-12-16T12:00:00Z")
        self.assertEqual(base["startTime"], "2026-11-16T12:00:00Z")

    def test_rendered_queries_have_no_tokens_and_start_with_the_anchor(self):
        q = self.build(binding())
        for s in q["steps"]:
            if "query" in s:
                self.assertNotIn("<<", s["query"], s["id"])
        self.assertTrue(self.step(q, "classification")["query"].startswith("(dataSource.name='synthetic-drive') "))
        self.assertTrue(self.step(q, "web_upload")["query"].startswith("(dataSource.name='synthetic-proxy') "))
        self.assertTrue(self.step(q, "identity")["query"].startswith("| dataset 'config://datatables/example_directory_users' "))

    def test_no_source_anchor_is_hardcoded(self):
        q = self.build(binding())
        blob = json.dumps(q)
        for literal in ("google_workspace", "Google Workspace", "Zscaler", "zscalernss"):
            self.assertNotIn(literal, blob)

    def test_no_writing_commands(self):
        q = self.build(binding())
        for s in q["steps"]:
            self.assertNotRegex(s.get("query", ""), r"savelookup|\| *delete|\| *write")

    def test_unbound_tables_are_skipped_not_guessed(self):
        q = self.build({})
        self.assertTrue(self.step(q, "identity")["skipped"])
        self.assertTrue(all(s.get("skipped") for s in q["steps"] if s["id"] != "related_alerts"))

    def test_unbound_source_is_skipped_and_named(self):
        b = binding()
        del b["sources"]["web"]
        q = self.build(b)
        s = self.step(q, "web_upload")
        self.assertTrue(s["skipped"])
        self.assertIsNone(s["tool"])
        self.assertIn("'web'", s["why"])
        self.assertNotIn("query", s)
        self.assertTrue(self.step(q, "external_share")["readOnly"])

    def test_source_without_anchor_is_unbound(self):
        b = binding()
        b["sources"]["acl"]["anchor"] = ""
        s = self.step(self.build(b), "external_share")
        self.assertTrue(s["skipped"])
        self.assertIn("'acl'", s["why"])

    def test_missing_field_is_skipped_and_named(self):
        b = binding()
        b["sources"]["drive"]["fields"].remove("classificationLabel")
        q = self.build(b)
        for sid in ("classification", "baseline"):
            s = self.step(q, sid)
            self.assertTrue(s["skipped"], sid)
            self.assertIn("'drive'", s["why"])
            self.assertIn("classificationLabel", s["why"])
        self.assertTrue(self.step(q, "external_share")["readOnly"])

    def test_source_with_no_discovered_fields_is_skipped(self):
        b = binding()
        del b["sources"]["web"]["fields"]
        s = self.step(self.build(b), "web_upload")
        self.assertTrue(s["skipped"])
        self.assertIn("http_request.http_method", s["why"])

    def test_field_map_rename_is_rendered(self):
        b = binding()
        b["sources"]["drive"]["fieldMap"] = {"classificationLabel": "doc.label"}
        b["sources"]["drive"]["fields"] = [f for f in b["sources"]["drive"]["fields"] if f != "classificationLabel"] + ["doc.label"]
        q = self.build(b)
        cls = self.step(q, "classification")["query"]
        self.assertIn("by label=doc.label", cls)
        self.assertNotIn("classificationLabel", cls)
        self.assertIn("doc.label in:anycase (", self.step(q, "baseline")["query"])

    def test_field_map_target_must_be_discovered(self):
        b = binding()
        b["sources"]["drive"]["fieldMap"] = {"classificationLabel": "doc.label"}
        s = self.step(self.build(b), "classification")
        self.assertTrue(s["skipped"])
        self.assertIn("doc.label", s["why"])

    def test_table_columns_gate_and_rename(self):
        b = binding()
        b["mdm"]["columns"].remove("is_compliant")
        b["workstation"]["fieldMap"] = {"agent.uuid": "agent_id"}
        b["workstation"]["columns"] = ["email", "agent_id", "endpoint.type", "endpoint.os"]
        q = self.build(b)
        mdm = self.step(q, "device_mgmt")
        self.assertTrue(mdm["skipped"])
        self.assertIn("MDM table", mdm["why"])
        self.assertIn("is_compliant", mdm["why"])
        self.assertIn("agent_uuid=agent_id", self.step(q, "device")["query"])

    def test_output_column_is_aliased_only_when_renamed(self):
        q = self.build(binding())
        self.assertIn("by is_managed, is_compliant", self.step(q, "device_mgmt")["query"])
        b = binding()
        b["mdm"]["fieldMap"] = {"is_managed": "mdm.managed"}
        b["mdm"]["columns"] = ["owner.email_addr", "mdm.managed", "is_compliant"]
        self.assertIn("by is_managed=mdm.managed, is_compliant", self.step(self.build(b), "device_mgmt")["query"])

    def test_bare_string_table_is_skipped(self):
        q = self.build(binding(identity="t.identity"))
        s = self.step(q, "identity")
        self.assertTrue(s["skipped"])
        self.assertIn("columns were not discovered", s["why"])

    def test_bad_anchor_raises(self):
        for bad in ("dataSource.name='x' | filter y", "dataSource.name='x", "dataSource.name=\"x", "a='x'\nb='y'",
                    "dataSource.name=`x`", "(dataSource.name='x'", 42):
            b = binding()
            b["sources"]["drive"]["anchor"] = bad
            with self.subTest(bad), self.assertRaises(g.EnrichError):
                self.build(b)

    def test_unsafe_field_map_raises(self):
        b = binding()
        b["sources"]["web"]["fieldMap"] = {"dst_endpoint.hostname": "x') | delete"}
        with self.assertRaises(g.EnrichError):
            self.build(b)

    def test_identity_query_selects_minimal_columns(self):
        ident = self.step(self.build(binding()), "identity")["query"]
        for banned in ("hire_time", "given_name", "surname", "location"):
            self.assertNotIn(banned, ident)

    def test_example_binding_cannot_run_unedited(self):
        for src in EXAMPLE_BINDING["sources"].values():
            self.assertIn("<", src["anchor"])
            self.assertTrue(src["fields"])
        with self.assertRaises(g.EnrichError) as ctx:
            self.build(EXAMPLE_BINDING)
        self.assertIn("placeholder", str(ctx.exception))

    def test_anchor_cannot_absorb_or_comment_out_the_step(self):
        q = self.build(binding(sources={**binding()["sources"],
                                        "drive": {**binding()["sources"]["drive"], "anchor": "dataSource.name='a' or dataSource.name='b'"}}))
        self.assertTrue(self.step(q, "classification")["query"].startswith("(dataSource.name='a' or dataSource.name='b') "))
        for bad in ("x='1' // ", "x='1' /* y */", ") or (x='1'", "x='a\\'", "a='1')("):
            drive = {**binding()["sources"]["drive"], "anchor": bad}
            with self.assertRaises(g.EnrichError, msg=bad):
                self.build(binding(sources={**binding()["sources"], "drive": drive}))

    def test_user_with_trailing_newline_rejected(self):
        with self.assertRaises(g.EnrichError):
            self.build(binding(), user="a@x.test\n")

    def test_policy_labels_and_hosts_must_be_plain(self):
        import copy
        p = copy.deepcopy(POLICY)
        p["sensitiveLabels"] = ["X') | delete"]
        self.assertTrue(any("sensitiveLabels" in e for e in g.validate_policy(p)))
        p = copy.deepcopy(POLICY)
        first = next(iter(p["destinationReference"]["classes"]))
        p["destinationReference"]["classes"][first] = ["evil' or x='1"]
        self.assertTrue(any("destinationReference" in e for e in g.validate_policy(p)))
        self.assertEqual(g.validate_policy(copy.deepcopy(POLICY)), [])

    def test_injection_and_bad_window_rejected(self):
        for bad in ("a'b@x.test", "a b@x.test", "a@x.test') | x", "nobody"):
            with self.assertRaises(g.EnrichError):
                self.build(binding(), user=bad)
        with self.assertRaises(g.EnrichError):
            g.build_queries("a@x.test", self.W[1], self.W[0], binding(), POLICY)
        with self.assertRaises(g.EnrichError):
            self.build({"identity": "x'; drop"})
        with self.assertRaises(g.EnrichError):
            self.build({"identity": {"name": "x'; drop", "columns": ["email_addr"]}})


if __name__ == "__main__":
    unittest.main(verbosity=1)
