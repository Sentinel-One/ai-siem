"""Synthetic regression for recovering an accepted monitor decision by name."""
from datetime import date, timedelta
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import dl_evidence_index as E  # noqa: E402


def sha(data):
    return hashlib.sha256(data).hexdigest()


class EvidenceRecovery(unittest.TestCase):
    NAME = "example_mobile_collection"
    QUERY = "dataSource.name='Synthetic Drive' event.name='download' | group unique_docs=estimate_distinct(event.doc_id) by actor.email | filter unique_docs >= 10"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.profile = self.root / "profile.json"
        self.body = self.root / "monitors.hjson"
        self.export = self.root / "export.json"
        self.record = self.root / "decision.json"
        self.index = self.root / "evidence-index.json"
        profile = json.loads((Path(__file__).resolve().parents[1] / "assets" / "source-profiles" /
                              "google-workspace.json").read_text(encoding="utf-8"))
        profile.update(id="synthetic-drive", template=False)
        for claim in profile["claims"]:  # lookup compares with the real date
            if (claim.get("evidence") or {}).get("expiresAt"):
                claim["evidence"]["expiresAt"] = (date.today() + timedelta(days=21)).isoformat()
        profile["source"] = {"name": "Synthetic Drive", "aliases": []}
        self.profile.write_text(json.dumps(profile), encoding="utf-8")
        body = ("{executionIntervalMinutes: 10, monitors: [{type: 'powerquery', "
                "logAttributes: {pqEvent: 'example_mobile_collection'}, "
                "queries: [{query: " + json.dumps(self.QUERY) + ", startTime: '120 minutes', "
                "endTime: '5 minutes'}]}]}")
        self.body.write_text(body, encoding="utf-8")
        self.export.write_text(json.dumps({"name": "/scalyr/monitors", "version": 123,
                                           "content": body}), encoding="utf-8")
        self.record.write_text(json.dumps({"schema": "dl-accepted-decision/1", "name": self.NAME,
                                           "status": "accepted", "disposition": "KEEP",
                                           "placement": "SDL pqEvent"}), encoding="utf-8")
        self.manifest = {"schema": "dl-evidence-index/1", "sourceProfiles": [{
            "id": "synthetic-drive", "path": "profile.json", "sha256": sha(self.profile.read_bytes())}],
            "monitors": [{"name": self.NAME, "sourceProfile": "synthetic-drive",
                          "config": {"path": "monitors.hjson", "sha256": sha(self.body.read_bytes()),
                                     "exportPath": "export.json", "exportSha256": sha(self.export.read_bytes()),
                                     "version": 123},
                          "querySha256": sha(self.QUERY.encode()),
                          "decision": {"status": "accepted", "disposition": "KEEP", "placement": "SDL pqEvent",
                                       "recordPath": "decision.json", "recordSha256": sha(self.record.read_bytes())}}]}
        self.save()

    def save(self):
        self.index.write_text(json.dumps(self.manifest), encoding="utf-8")

    def test_exact_name_recovers_verified_query_and_accepted_decision(self):
        result = E.lookup(str(self.index), self.NAME)
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["originalQuerySha256"], sha(self.QUERY.encode()))
        self.assertEqual(result["sourceProfile"]["id"], "synthetic-drive")
        self.assertEqual(result["config"]["version"], 123)
        self.assertEqual(result["decision"]["disposition"], "KEEP")
        self.assertEqual(result["decision"]["placement"], "SDL pqEvent")
        self.assertEqual(result["decision"]["verification"], "structured accepted record")
        self.assertNotIn("recommendation", result)

    def test_exact_name_required_and_query_drift_fails_closed(self):
        self.assertEqual(E.lookup(str(self.index), "example_mobile")["status"], "NOT_FOUND")
        self.manifest["monitors"][0]["querySha256"] = "0" * 64
        self.save()
        with self.assertRaisesRegex(E.EvidenceError, "original query hash mismatch"):
            E.lookup(str(self.index), self.NAME)

    def test_changed_source_or_decision_record_fails_closed(self):
        self.body.write_text(self.body.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        with self.assertRaisesRegex(E.EvidenceError, "SHA-256 mismatch"):
            E.lookup(str(self.index), self.NAME)
        self.body.write_text(self.body.read_text(encoding="utf-8").rstrip("\n"), encoding="utf-8")
        self.record.write_text("Different decision", encoding="utf-8")
        with self.assertRaisesRegex(E.EvidenceError, "SHA-256 mismatch"):
            E.lookup(str(self.index), self.NAME)

    def test_manifest_cannot_invent_a_new_disposition(self):
        self.manifest["monitors"][0]["decision"]["disposition"] = "TUNE"
        self.save()
        with self.assertRaisesRegex(E.EvidenceError, "indexed decision differs"):
            E.lookup(str(self.index), self.NAME)


if __name__ == "__main__":
    unittest.main()
