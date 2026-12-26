"""Tests for the generated API references, the notes overlay and the lookup scripts.

No network, no tenant. The references under references/ are generated from
spec/swagger_2_1.json by tools/build_mgmt_api_refs.py; these tests keep the
committed files, the spec and the scripts in step.

Run:
    python3 -m unittest discover -s mgmt-console-api/tests
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

SKILL_DIR = pathlib.Path(__file__).resolve().parent.parent
SPEC = SKILL_DIR / "spec" / "swagger_2_1.json"
SCRIPTS = SKILL_DIR / "scripts"
METHODS = ("get", "post", "put", "delete", "patch")


def _find_generator():
    for parent in [SKILL_DIR, *SKILL_DIR.parents]:
        candidate = parent / "tools" / "build_mgmt_api_refs.py"
        if candidate.exists():
            spec = importlib.util.spec_from_file_location("build_mgmt_api_refs", candidate)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


GEN = _find_generator()


def _spec():
    return json.loads(SPEC.read_text(encoding="utf-8"))


def _op_count(spec) -> int:
    return sum(1 for ops in spec["paths"].values() for m in ops if m in METHODS)


def _run(script: str, *args: str) -> str:
    out = subprocess.run([sys.executable, str(SCRIPTS / script), *args],
                         capture_output=True, text=True, check=True)
    return out.stdout


class SpecInvariants(unittest.TestCase):
    def test_source_matches_spec(self):
        meta = dict(l.split("=", 1) for l in
                    (SKILL_DIR / "spec" / "SOURCE").read_text().splitlines() if "=" in l)
        for key in ("release", "build", "downloaded", "sha256"):
            self.assertIn(key, meta)
        self.assertEqual(hashlib.sha256(SPEC.read_bytes()).hexdigest(), meta["sha256"],
                         "spec/SOURCE sha256 does not match spec/swagger_2_1.json")

    def test_spec_has_no_example_token_values(self):
        import re
        self.assertIsNone(re.search(r'"[A-Za-z_]*[Tt]oken"\s*:\s*"[^"<]{20,}"', SPEC.read_text(encoding="utf-8")),
                          "run tools/build_mgmt_api_refs.py to replace example token values")

    def test_index_covers_every_operation(self):
        spec = _spec()
        index = json.loads((SKILL_DIR / "references" / "endpoint_index.json").read_text())
        self.assertEqual(len(index), _op_count(spec))
        keys = {(e["method"], e["path"]) for e in index}
        self.assertEqual(len(keys), len(index), "duplicate operations in the index")
        for e in index[:50]:
            for field in ("method", "path", "tag", "summary", "params", "bodyFields", "permissions"):
                self.assertIn(field, e)

    def test_tag_index_totals_match_spec(self):
        spec = _spec()
        text = (SKILL_DIR / "references" / "TAG_INDEX.md").read_text()
        self.assertIn(str(_op_count(spec)), text)
        tags = {(op.get("tags") or ["untagged"])[0]
                for ops in spec["paths"].values() for m, op in ops.items() if m in METHODS}
        self.assertIn(str(len(tags)), text)

    def test_no_tenant_hosts_in_references(self):
        # Only placeholders and shared service hosts may appear; a console host name
        # identifies a tenant and must never land in a shipped reference.
        allowed = {"your-tenant.sentinelone.net", "ingest.us1.sentinelone.net",
                   "metrics-proxy-use1.na1.sentinelone.net", "id.na1.sentinelone.net"}
        for path in (SKILL_DIR / "references").rglob("*"):
            if path.is_file() and path.suffix in (".md", ".json"):
                hosts = set(re.findall(r"[A-Za-z0-9-][A-Za-z0-9.-]*\.sentinelone\.net",
                                       path.read_text(encoding="utf-8")))
                self.assertFalse(hosts - allowed, f"{path.name}: console host name in a reference")

    def test_capabilities_record_no_console_url(self):
        caps = json.loads((SKILL_DIR / "references" / "tenant_capabilities.json").read_text())
        self.assertNotIn("base_url", json.dumps(caps.get("summary", caps))[:2000])


@unittest.skipIf(GEN is None, "tools/build_mgmt_api_refs.py is not in this tree")
class Generator(unittest.TestCase):
    def test_committed_references_are_current(self):
        self.assertEqual(GEN.main(["--check"]), 0)

    def test_every_note_key_is_a_spec_operation(self):
        by_tag = GEN.operations(_spec())
        notes = GEN.load_notes(SKILL_DIR / "references" / "tags" / "_notes", by_tag)
        self.assertTrue(notes, "notes overlay is empty")

    def test_unknown_operation_in_notes_fails_the_build(self):
        by_tag = GEN.operations(_spec())
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "Custom_Detection_Rule.md").write_text(
                "<!-- op: GET /web/api/v2.1/cloud-detection/no-such-path -->\nnote\n")
            with self.assertRaises(SystemExit):
                GEN.load_notes(pathlib.Path(d), by_tag)

    def test_unknown_notes_file_fails_the_build(self):
        by_tag = GEN.operations(_spec())
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "No_Such_Tag.md").write_text("<!-- tag: top -->\nnote\n")
            with self.assertRaises(SystemExit):
                GEN.load_notes(pathlib.Path(d), by_tag)

    def test_op_note_lands_after_its_operation(self):
        text = (SKILL_DIR / "references" / "tags" / "Custom_Detection_Rule.md").read_text()
        head = text.index("**Export Rules as DAC YAML**")
        section = text[head:text.index("Required permissions", head)]
        self.assertIn("> **Returns a ZIP, not JSON:**", section)


class LookupScripts(unittest.TestCase):
    def test_describe_endpoint_resolves_a_concrete_id(self):
        out = _run("describe_endpoint.py", "PUT", "/web/api/v2.1/cloud-detection/rules/123")
        self.assertIn("/cloud-detection/rules/{rule_id}", out)
        self.assertIn("data.severity", out)

    def test_describe_endpoint_without_the_leading_slash(self):
        """Copilot CLI refuses an argument that looks like an absolute file path."""
        self.assertEqual(_run("describe_endpoint.py", "GET", "web/api/v2.1/agents"),
                         _run("describe_endpoint.py", "GET", "/web/api/v2.1/agents"))

    def test_describe_endpoint_json(self):
        data = json.loads(_run("describe_endpoint.py", "--json", "GET", "/sdl/v2/api/datatables"))
        self.assertEqual(data["method"].upper(), "GET")

    def test_search_finds_isolate(self):
        out = _run("search_endpoints.py", "isolate endpoint", "--limit", "3")
        self.assertIn("/agents/actions/disconnect", out.splitlines()[1])

    def test_search_param_and_field_filters(self):
        out = _run("search_endpoints.py", "--param", "includeScheduledRules")
        self.assertIn("GET    /web/api/v2.1/cloud-detection/rules ", out)
        out = _run("search_endpoints.py", "--field", "scheduledParams", "--method", "PUT")
        self.assertIn("/cloud-detection/rules/{rule_id}", out)
        self.assertIn(" N PUT", out)


if __name__ == "__main__":
    unittest.main()
