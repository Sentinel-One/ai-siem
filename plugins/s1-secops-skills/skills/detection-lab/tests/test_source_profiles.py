"""Offline profile and cross-source evidence regressions; no tenant or network access."""
import contextlib
import io
import tempfile
from datetime import date, timedelta
import json
from pathlib import Path
import sys
import unittest

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL / "scripts"))
import dl_profile  # noqa: E402
import dl_intake  # noqa: E402
from dl_common import field_gate  # noqa: E402

TODAY = date(2026, 12, 11)


def claim(kind, name, value, *, expires="2027-01-01", parser="p1", tenant="lab"):
    return {
        "kind": kind, "name": name, "value": value, "status": "OBSERVED",
        "evidence": {"kind": "tenant", "ref": "query:q1", "scope": "test account",
                     "observedAt": "2026-12-11", "expiresAt": expires, "tenant": tenant,
                     "selector": "Lab Auth", "parserVersion": parser,
                     "windowStart": "2026-12-10T00:00:00Z",
                     "windowEnd": "2026-12-11T00:00:00Z", "queryId": "q1"},
    }


def profile():
    p = json.loads((SKILL / "assets" / "source-profiles" / "identity-okta.json").read_text())
    p["template"] = False
    for c in p["claims"]:
        if c["kind"] == "selector":
            c.update(claim("selector", "selector", "Lab Auth"))
        if c["kind"] == "parser_version":
            c.update(claim("parser_version", "parser_version", "p1"))
    p["claims"].append(claim("field", "actor.id", {"type": "string", "eventTypes": ["login"]}))
    return p


def link(kind, basis, **extra):
    return {"schema": dl_profile.LINK_SCHEMA, "kind": kind, "basis": basis,
            "evidence": {"status": "OBSERVED", "ref": "query:q1", "scope": "test account",
                         "expiresAt": "2027-01-01", "observedAt": "2026-12-11",
                         "leftSource": "a", "rightSource": "b"}, **extra}


class Profiles(unittest.TestCase):
    def test_all_starters_validate_but_export_no_tenant_fields(self):
        files = sorted((SKILL / "assets" / "source-profiles").glob("*.json"))
        self.assertEqual(len(files), 8)
        for f in files:
            p = json.loads(f.read_text())
            self.assertEqual(dl_profile.validate(p, today=TODAY), [], f.name)
            self.assertFalse(dl_profile.observed_schema(p, tenant="lab", parser_version="p1", today=TODAY)["ok"])
            self.assertFalse(any(c["status"] == "OBSERVED" for c in p["claims"]))

    def test_current_observations_reuse_schema_but_missing_query_field_stays_missing(self):
        p = profile()
        schema = dl_profile.observed_schema(p, tenant="lab", parser_version="p1", today=TODAY)
        self.assertTrue(schema["ok"], schema)
        spec = {"query": "dataSource.name='Lab Auth' actor.id = 'a' actor.email = 'x'",
                "entities": []}
        out = dl_intake.coverage(spec, schema)
        self.assertEqual([x["field"] for x in out["missing"]], ["actor.email"])

    def test_stale_profile_blocks_export(self):
        p = profile()
        p["claims"][-1]["evidence"]["observedAt"] = "2026-12-01"
        p["claims"][-1]["evidence"]["expiresAt"] = "2026-12-10"
        out = dl_profile.observed_schema(p, tenant="lab", parser_version="p1", today=TODAY)
        self.assertFalse(out["ok"])
        self.assertIn("E_STALE", [f["code"] for f in out["findings"]])

    def test_parser_version_change_blocks_export(self):
        out = dl_profile.observed_schema(profile(), tenant="lab", parser_version="p2", today=TODAY)
        self.assertEqual(out["findings"][0]["code"], "E_PARSER_CHANGED")

    def test_tenant_scope_change_blocks_export(self):
        out = dl_profile.observed_schema(profile(), tenant="other", parser_version="p1", today=TODAY)
        self.assertEqual(out["findings"][0]["code"], "E_SCOPE")

    def test_reported_fields_and_ocsf_never_become_observed(self):
        p = profile()
        p["claims"].append({"kind": "field", "name": "raw.reported",
                            "value": {"type": "string"}, "status": "REPORTED",
                            "evidence": {"ref": "index.html", "scope": "synthetic",
                                         "observedAt": "2026-12-11", "expiresAt": "2027-01-01"}})
        ocsf = next(c for c in p["claims"] if c["kind"] == "ocsf_mapping")
        self.assertEqual(ocsf["status"], "UNKNOWN")
        out = dl_profile.observed_schema(p, tenant="lab", parser_version="p1", today=TODAY)
        self.assertEqual(out["schemas"]["Lab Auth"], ["actor.id"])

    def test_observed_requires_bounded_tenant_evidence(self):
        p = profile()
        p["claims"][-1]["evidence"].pop("windowEnd")
        self.assertIn("E_WINDOW", [f["code"] for f in dl_profile.validate(p, today=TODAY)])

    def test_coverage_profile_keeps_probe_gate_and_expiry(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            pp, sp, cp = (folder / n for n in ("profile.json", "spec.json", "counts.json"))
            current = profile()
            for c in current["claims"]:  # coverage_main compares with the real date
                if c["status"] == "OBSERVED":
                    c["evidence"]["expiresAt"] = (date.today() + timedelta(days=21)).isoformat()
            pp.write_text(json.dumps(current), encoding="utf-8")
            spec = {"query": "dataSource.name='Lab Auth' actor.id = 'a'", "entities": []}
            sp.write_text(json.dumps(spec), encoding="utf-8")
            cp.write_text(json.dumps({"Lab Auth": {"__total__": 10, "actor.id": 9}}), encoding="utf-8")
            base = [str(sp), "--profile", str(pp), "--tenant", "lab", "--parser-version", "p1", "--write"]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(dl_intake.coverage_main(base), 1)  # missing population
            self.assertEqual(field_gate(json.loads(sp.read_text()))["status"], "E_FIELDS_UNPROBED")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(dl_intake.coverage_main(base + ["--probe", str(cp)]), 0)
            updated = json.loads(sp.read_text())
            self.assertEqual(updated["fieldCheck"]["provenance"]["profile"], "identity-okta")
            self.assertEqual(field_gate(updated)["status"], "ok")
            updated["fieldCheck"]["provenance"]["profileExpiresAt"] = "2026-01-01"
            self.assertEqual(field_gate(updated)["status"], "E_PROFILE_STALE")


class Links(unittest.TestCase):
    def test_alias_is_not_identity(self):
        r = dl_profile.evaluate_link(link("identity", "alias", leftKey="a", rightKey="b"), today=TODAY)
        self.assertEqual(r["relation"], "IDENTITY_ALIAS")
        self.assertFalse(r["canAssert"])

    def test_incorrect_exact_identity_join_fails(self):
        r = dl_profile.evaluate_link(link("identity", "exact_verified_key", leftKey="a", rightKey="b"), today=TODAY)
        self.assertEqual(r["relation"], "UNVERIFIED_SAME_IDENTITY")
        self.assertFalse(r["canAssert"])

    def test_device_association_and_similar_document_are_weak(self):
        for kind, basis in [("device", "associated"), ("document", "similar_name")]:
            self.assertFalse(dl_profile.evaluate_link(link(kind, basis), today=TODAY)["canAssert"])

    def test_app_on_behalf_does_not_prove_human(self):
        r = dl_profile.evaluate_link(link("initiation", "app_delegation"), today=TODAY)
        self.assertEqual(r["relation"], "APPLICATION_ON_BEHALF_OF")
        self.assertFalse(r["canAssert"])
        self.assertFalse(dl_profile.evaluate_link(link("initiation", "independent_interactive_session"), today=TODAY)["canAssert"])

    def test_event_time_proximity_does_not_prove_session_and_ingest_time_fails(self):
        base = link("session", "time_proximity", leftTime="2026-12-10T10:00:00Z",
                    rightTime="2026-12-10T10:00:30Z", maxSkewSeconds=60)
        event = dl_profile.evaluate_link(dict(base, timeBasis="event", evidence=dict(base["evidence"], clockVerified=True)), today=TODAY)
        ingest = dl_profile.evaluate_link(dict(base, timeBasis="ingest"), today=TODAY)
        self.assertEqual(event["relation"], "EVENT_TIME_PROXIMITY")
        self.assertEqual(event["secondsApart"], 30)
        self.assertFalse(event["canAssert"])
        self.assertFalse(ingest["evidenceVerified"])
        self.assertEqual(ingest["relation"], "UNVERIFIED_EVENT_TIME_PROXIMITY")

    def test_unknown_attribution_and_observed_event_do_not_prove_outcome(self):
        self.assertFalse(dl_profile.evaluate_link(link("initiation", "independent_interactive_session"), today=TODAY)["canAssert"])
        r = dl_profile.evaluate_link(link("outcome", "observed_event"), today=TODAY)
        self.assertEqual(r["relation"], "OBSERVED_EVENT")
        self.assertFalse(r["canAssert"])


if __name__ == "__main__":
    unittest.main()

