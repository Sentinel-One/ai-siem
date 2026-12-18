"""Query Library Rationalization batch (dl_library.py). Offline; synthetic queries and schemas only.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import contextlib
import copy
import csv
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import dl_library as L  # noqa: E402


def _sha(t):
    return hashlib.sha256(t.encode("utf-8")).hexdigest()


Q_OKTA = "dataSource.name='Okta' event.type='user.session.start' | group n=count() by actor.alternateId | filter n > 20"
Q_DRIVE = "serverHost='google_workspace' event.name='download' | group n=count() by actor.email | sort -n"
Q_HOST = "serverHost='ghe_server_prod' | limit 10"
Q_COPY = "serverHost='google_workspace' event.name='download'  |  group n=count() by actor.email | sort -n"  # whitespace twin of Q_DRIVE
IDS = {n: "Q-" + format(i + 1, "x").rjust(20, "0") for i, n in enumerate(["okta", "drive", "host"])}


def make_lib():
    canon, occ = [], []
    for name, q in (("okta", Q_OKTA), ("drive", Q_DRIVE), ("host", Q_HOST)):
        cid = IDS[name]
        oid = "O-" + name
        canon.append({"canonical_id": cid, "query": q, "kind": "FULL_PQ", "occurrence_ids": [oid], "occurrence_count": 1,
                      "representative_occurrence_id": oid, "sources_inferred": [], "categories": [], "priority": "P3"})
        occ.append({"occurrence_id": oid, "canonical_id": cid, "query": q, "content_sha256": _sha(q)})
    ss = [{"saved_search_id": "S1", "query": Q_DRIVE, "content_sha256": _sha(Q_DRIVE), "canonical_ids": [IDS["drive"]], "match_confidence": "EXACT"},
          {"saved_search_id": "S2", "query": Q_COPY, "content_sha256": _sha(Q_COPY), "canonical_ids": [IDS["drive"]], "match_confidence": "WHITESPACE"},
          {"saved_search_id": "S3", "query": "serverHost='nothing' | limit 1", "content_sha256": _sha("serverHost='nothing' | limit 1"),
           "canonical_ids": [], "match_confidence": "NONE"}]
    return {"metadata": {}, "stats": {}, "dashboards": [], "occurrences": occ, "canonical": canon, "candidate_overlaps": [],
            "mismatches": [], "saved_searches": ss}


def write(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
    return path


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name
        self.addCleanup(self._tmp.cleanup)
        self.lib = make_lib()
        self.libpath = write(os.path.join(self.tmp, "lib.json"), self.lib)

    def cli(self, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = L.main(list(args))
        out = buf.getvalue()
        return rc, (json.loads(out) if out.strip() else None)

    def schema_file(self, name="Okta", fields=("event.type", "actor.alternateId", "other.field")):
        raw = write(os.path.join(self.tmp, f"raw_{name}.json"),
                    {"structuredContent": {"dataSourceName": name, "confirmedFields": list(fields), "sampleEventCount": 7, "via": "test",
                                           "sampleEvents": [{"actor.alternateId": "someone@example.invalid"}]}})
        return raw


class TestVerify(Base):
    def test_clean_library_is_ok(self):
        res = L.verify(self.lib)
        self.assertTrue(res["ok"], res["errors"])
        self.assertTrue(res["allOccurrencesResolve"])
        self.assertTrue(res["occurrenceHashesMatch"])
        self.assertEqual(res["savedSearches"]["recomputed"], {"EXACT": 1, "WHITESPACE_EQUAL": 1, "NONE": 1})
        self.assertEqual(res["savedSearches"]["disagreeWithCodex"], [])

    def test_text_drift_and_unresolved_ids_are_caught(self):
        lib = copy.deepcopy(self.lib)
        lib["occurrences"][0]["query"] += " "  # hash no longer matches
        lib["occurrences"][1]["canonical_id"] = "Q-ffffffffffffffffffff"
        res = L.verify(lib)
        self.assertFalse(res["ok"])
        self.assertIn("occurrenceHashMismatch", res["errors"])
        self.assertIn("unresolvedOccurrence", res["errors"])
        self.assertFalse(res["allOccurrencesResolve"])

    def test_bad_id_shape(self):
        lib = copy.deepcopy(self.lib)
        lib["canonical"][0]["canonical_id"] = "Q-short"
        self.assertIn("badIdShape", L.verify(lib)["errors"])

    def test_saved_search_disagreement_is_reported(self):
        lib = copy.deepcopy(self.lib)
        lib["saved_searches"][2]["query"] = Q_OKTA  # exact match, but coded as no match
        lib["saved_searches"][2]["content_sha256"] = _sha(Q_OKTA)
        res = L.verify(lib)
        self.assertEqual(res["savedSearches"]["disagreeWithCodex"][0][0], "S3")

    def test_sheet_export_text_equality(self):
        def export(rows):
            p = os.path.join(self.tmp, "sheet.csv")
            with open(p, "w", encoding="utf-8", newline="") as fh:
                csv.writer(fh).writerows(rows)
            return p
        # the Master sheet has the canonical id in column A and the original PowerQuery in column Q (index 16)
        head = ["Canonical ID"] + [""] * 15 + ["Original PowerQuery"]

        def row(cid, q):
            r = [""] * 17
            r[0], r[16] = cid, q
            return r
        good = export([head] + [row(c["canonical_id"], c["query"]) for c in self.lib["canonical"]])
        res = L.verify(self.lib, sheet_export=good)
        self.assertFalse(res["sheetExport"].get("missingFromSheet"), res["sheetExport"])
        self.assertFalse(res["sheetExport"].get("textDiffersCount"), res["sheetExport"])
        bad = export([head] + [row(c["canonical_id"], c["query"] + ("x" if i == 0 else "")) for i, c in enumerate(self.lib["canonical"])])
        res = L.verify(self.lib, sheet_export=bad)
        self.assertTrue(res["sheetExport"].get("textDiffersCount"))


class TestAnalysis(unittest.TestCase):
    def test_selectors_and_families(self):
        a = L.analyze_query(Q_OKTA)
        self.assertEqual(a["selectors"]["dataSource.name"], ["Okta"])
        self.assertIn("Okta", a["families"])
        a = L.analyze_query(Q_DRIVE)
        self.assertEqual(a["selectors"]["serverHost"], ["google_workspace"])
        self.assertIn("Google Workspace", a["families"])

    def test_fields_are_read_from_the_query(self):
        a = L.analyze_query(Q_OKTA)
        self.assertIn("actor.alternateId", a["fields"])

    def test_threshold_shape_is_structural_not_semantic(self):
        a = L.analyze_query(Q_OKTA)
        self.assertEqual(a["structuralClass"], "THRESHOLD_SHAPE")
        self.assertNotEqual(L.analyze_query(Q_HOST)["structuralClass"], "THRESHOLD_SHAPE")

    def test_redact_removes_addresses(self):
        self.assertEqual(L.redact("filter x='jo.doe@example.com' ok"), "filter x='<email>' ok")


class TestFieldVerification(Base):
    def test_no_schema_is_never_verified(self):
        fv = L.verify_fields(L.analyze_query(Q_OKTA), {})
        self.assertEqual(fv["status"], "NO_SCHEMA_EVIDENCE")

    def test_schema_matches_on_the_queries_own_selector(self):
        L.ingest_schema(self.schema_file(), self.tmp + "/sch")
        schemas = L.load_schemas(self.tmp + "/sch")
        fv = L.verify_fields(L.analyze_query(Q_OKTA), schemas)
        self.assertIn(fv["status"], ("DISCOVERED_IN_SAMPLE", "PARTIAL_IN_SAMPLE"))
        self.assertIn("actor.alternateId", fv["present"])
        # a different feed for the same product is a hint, never a verification
        fv2 = L.verify_fields(L.analyze_query("serverHost='okta' event.type='x' | group n=count() by actor.alternateId"), schemas)
        self.assertEqual(fv2["status"], "NO_SCHEMA_EVIDENCE")
        self.assertTrue(fv2.get("otherFeedSchemas"))

    def test_ingest_keeps_field_names_only(self):
        res = L.ingest_schema(self.schema_file(), self.tmp + "/sch")
        with open(res["wrote"], encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("someone@example.invalid", text)
        self.assertEqual(json.loads(text)["schema"], "dl-schema-evidence/1")
        self.assertEqual(res["fields"], 3)

    def test_ingest_rejects_a_non_schema_file(self):
        p = write(os.path.join(self.tmp, "x.json"), {"hello": 1})
        with self.assertRaises(SystemExit):
            L.ingest_schema(p, self.tmp + "/sch")


class TestBatch(Base):
    def ids(self):
        return [c["canonical_id"] for c in self.lib["canonical"]]

    def test_batch_runs_offline_and_writes_a_ledger(self):
        work = self.tmp + "/w"
        stats = L.run_batch(self.lib, self.ids(), work, {}, None)
        self.assertEqual(stats["evaluated"], 3)
        led = L.read_ledger(work)
        self.assertEqual(set(led), set(self.ids()))
        for rec in led.values():
            self.assertEqual(rec["executed"]["tenantQueries"], 0)
            self.assertIn(rec["coverage"]["class"], L.BATCH_MAY_ASSIGN)

    def test_resume_skips_finished_work_and_stop_after_checkpoints(self):
        work = self.tmp + "/w"
        s1 = L.run_batch(self.lib, self.ids(), work, {}, None, stop_after=2)
        self.assertEqual(s1.get("stoppedEarly"), 1)
        self.assertEqual(len(L.read_ledger(work)), 2)
        s2 = L.run_batch(self.lib, self.ids(), work, {}, None)
        self.assertEqual(s2["resumed"], 2)
        self.assertEqual(s2["evaluated"], 1)
        self.assertEqual(len(L.read_ledger(work)), 3)

    def test_cache_survives_a_fresh_ledger(self):
        work = self.tmp + "/w"
        L.run_batch(self.lib, self.ids(), work, {}, None)
        s = L.run_batch(self.lib, self.ids(), work, {}, None, resume=False)
        self.assertEqual(s["cacheHit"], 3)
        self.assertNotIn("evaluated", s)
        self.assertTrue(os.path.exists(os.path.join(work, "ledger.jsonl.prev")))

    def test_new_schema_evidence_invalidates_the_cache(self):
        work = self.tmp + "/w"
        L.run_batch(self.lib, self.ids(), work, {}, None)
        L.ingest_schema(self.schema_file(), self.tmp + "/sch")
        s = L.run_batch(self.lib, self.ids(), work, L.load_schemas(self.tmp + "/sch"), None)
        self.assertEqual(s["evaluated"], 3)
        led = L.read_ledger(work)
        self.assertNotEqual(led[IDS["okta"]]["fieldVerification"]["status"], "NO_SCHEMA_EVIDENCE")

    def test_edited_query_text_invalidates_only_that_query(self):
        work = self.tmp + "/w"
        L.run_batch(self.lib, self.ids(), work, {}, None)
        lib2 = copy.deepcopy(self.lib)
        lib2["canonical"][2]["query"] += " | limit 5"
        s = L.run_batch(lib2, self.ids(), work, {}, None)
        self.assertEqual(s["evaluated"], 1)
        self.assertEqual(s["resumed"], 2)

    def test_unknown_id_is_refused(self):
        with self.assertRaises(SystemExit):
            L.run_batch(self.lib, ["Q-ffffffffffffffffffff"], self.tmp + "/w", {}, None)

    def test_the_library_file_is_never_modified(self):
        def snap():
            with open(self.libpath, "rb") as fh:
                return fh.read()
        before = snap()
        self.cli("batch", self.libpath, "--work", self.tmp + "/w")
        self.assertEqual(before, snap())


class TestCoverage(Base):
    def index(self):
        rules = [{"id": "r1", "name": "Okta Session Burst", "status": "Active", "queryType": "scheduled", "severity": "Medium",
                  "scheduledParams": {"query": "dataSource.name='Okta' event.type='user.session.start' | group n=count() by actor.alternateId | filter n > 20"}}]
        raw = write(os.path.join(self.tmp, "rules.json"), {"data": rules})
        out = os.path.join(self.tmp, "cov.json")
        rc, _ = self.cli("coverage-index", "--custom-rules", raw, "--out", out)
        self.assertEqual(rc, 0)
        return out

    def test_index_builds_and_a_lead_is_only_a_lead(self):
        idx = L.load_json(self.index())
        self.assertEqual(len(idx["customRules"]), 1)
        work = self.tmp + "/w"
        L.run_batch(self.lib, [IDS["okta"], IDS["host"]], work, {}, idx)
        led = L.read_ledger(work)
        for rec in led.values():
            # the batch can never claim a confirmed or partial overlap, nor "no match": that is a reviewer's call
            self.assertIn(rec["coverage"]["class"], L.BATCH_MAY_ASSIGN)
            self.assertNotIn(rec["coverage"]["class"], ("CONFIRMED_EXISTING", "PARTIAL_OVERLAP", "NO_MATCH_IN_REVIEWED_SCOPE"))

    def test_without_an_index_coverage_is_unknown(self):
        led = L.evaluate(self.lib["canonical"][0], {}, None)
        self.assertEqual(led["coverage"]["class"], "UNKNOWN")


class TestReview(Base):
    def review(self, **kw):
        r = {"canonicalId": IDS["okta"], "behavior": "counts session starts per user", "securityRelevance": "x",
             "existingCoverage": {"class": "NO_MATCH_IN_REVIEWED_SCOPE"}, "implementationType": "scheduled", "requiredFields": [],
             "expectedFalsePositives": "", "correlation": "", "hyperautomation": "", "optimization": "", "outstandingValidation": "",
             "classification": "REUSABLE_INVESTIGATION"}
        r.update(kw)
        return r

    def ledger(self):
        work = self.tmp + "/w"
        L.run_batch(self.lib, [c["canonical_id"] for c in self.lib["canonical"]], work, {}, None)
        return L.read_ledger(work)

    def test_valid_review_passes(self):
        self.assertEqual(L.validate_reviews([self.review()], self.lib, self.ledger()), [])

    def test_partial_or_confirmed_needs_the_compared_rule(self):
        for cls in ("PARTIAL_OVERLAP", "CONFIRMED_EXISTING"):
            p = L.validate_reviews([self.review(existingCoverage={"class": cls})], self.lib, self.ledger())
            self.assertTrue(any("comparedRule" in x["problem"] for x in p), cls)
        ok = L.validate_reviews([self.review(existingCoverage={"class": "PARTIAL_OVERLAP", "comparedRule": "Okta Session Burst"})], self.lib, self.ledger())
        self.assertEqual(ok, [])

    def test_bad_class_missing_field_and_unbatched_id(self):
        r = self.review(classification="GREAT")
        del r["behavior"]
        probs = " ".join(x["problem"] for x in L.validate_reviews([r], self.lib, self.ledger()))
        self.assertIn("missing", probs)
        self.assertIn("classification", probs)
        p = L.validate_reviews([self.review(canonicalId="Q-ffffffffffffffffffff")], self.lib, self.ledger())
        self.assertTrue(any("does not resolve" in x["problem"] for x in p))
        self.assertTrue(any("no batch record" in x["problem"] for x in p))

    def test_report_redacts_addresses_and_exits_nonzero_on_problems(self):
        work = self.tmp + "/w"
        L.run_batch(self.lib, [IDS["okta"]], work, {}, None)
        good = write(os.path.join(self.tmp, "rev.json"), [self.review(behavior="watches jo.doe@example.com")])
        csvp = os.path.join(self.tmp, "out.csv")
        rc, res = self.cli("report", self.libpath, "--work", work, "--reviews", good, "--csv", csvp)
        self.assertEqual(rc, 0, res)
        with open(csvp, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("jo.doe@example.com", text)
        self.assertIn("<email>", text)
        bad = write(os.path.join(self.tmp, "bad.json"), [self.review(classification="NOPE")])
        rc, res = self.cli("report", self.libpath, "--work", work, "--reviews", bad)
        self.assertEqual(rc, 1)
        self.assertTrue(res["problems"])


class TestSelectionAndProbes(Base):
    def test_selection_is_deterministic(self):
        a = L.select_pilot(self.lib)
        b = L.select_pilot(self.lib)
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))

    def test_probes_are_pending_approval_and_nothing_runs(self):
        res = L.plan_probes(self.lib, [IDS["okta"], IDS["drive"]])
        self.assertEqual(res["status"], "PENDING_APPROVAL")
        self.assertEqual(len(res["queries"]), 2)
        with open(os.path.join(SKILL, "scripts", "dl_library.py"), encoding="utf-8") as fh:
            src = fh.read()
        for banned in ("urllib", "requests", "socket", "subprocess", "http.client"):
            self.assertNotIn("import " + banned, src, "the batch tool must stay offline")


if __name__ == "__main__":
    unittest.main()
