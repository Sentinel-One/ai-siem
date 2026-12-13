#!/usr/bin/env python3
"""Offline checks for the design-only workflow validator."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
SCRIPT = Path(__file__).resolve().parent / "validate_workflow.py"
TEMPLATE = ROOT / "plugins/s1-secops-skills/skills/sdl-solutions/assets/ha_watchdog.workflow.template.json"


def run(path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(path)],
        check=False,
        capture_output=True,
        text=True,
    )


class ValidateWorkflowTests(unittest.TestCase):
    def test_shipped_template_passes(self) -> None:
        result = run(TEMPLATE)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ok:", result.stdout)

    def test_parent_action_on_non_loop_fails(self) -> None:
        doc = json.loads(TEMPLATE.read_text(encoding="utf-8"))
        doc["actions"][1]["parent_action"] = doc["actions"][0]["export_id"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad-parent.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            result = run(path)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("parent_action", result.stdout)

    def test_api_envelope_is_rejected(self) -> None:
        doc = json.loads(TEMPLATE.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wrapped.json"
            path.write_text(json.dumps({"data": doc}), encoding="utf-8")
            result = run(path)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("wrapped", result.stdout)

    def test_stacked_layout_fails(self) -> None:
        doc = json.loads(TEMPLATE.read_text(encoding="utf-8"))
        for item in doc["actions"]:
            item["action"]["client_data"]["position"] = {"x": 0, "y": 0}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "stacked.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            result = run(path)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("position", result.stdout)


if __name__ == "__main__":
    unittest.main()
