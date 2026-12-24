#!/usr/bin/env python3
"""Write lib/pq-lint-rules.json from the powerquery skill's scripts/pq_lint.py,
and copy pq_lint.py into the skills that carry their own copy (detection-lab).

The MCP server's pre-flight lint (s1-secops-mcp/lib/pq-lint.js) is a JavaScript
port of pq_lint.py, because the server image has no Python. Its data (the rule
catalogue, the unknown-function table and the EDR field patterns) is generated
here from the Python engine, so the two cannot drift. A skill that installs on its
own carries an identical copy of pq_lint.py; --check fails when a copy differs.

The skills are found beside s1-secops-mcp/ or, in the ai-siem layout, under
plugins/s1-secops-skills/skills/.

Usage (from s1-secops-mcp/):
  python3 scripts/sync_pq_lint_rules.py           # write the JSON
  python3 scripts/sync_pq_lint_rules.py --check   # exit 1 when the JSON or a copy is out of date
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]   # s1-secops-mcp
SKILLS = next((d for d in (PKG.parent, PKG.parent.parent / "plugins" / "s1-secops-skills" / "skills")
               if (d / "powerquery" / "SKILL.md").is_file()), PKG.parent)
ROOT = Path(os.path.commonpath([PKG, SKILLS]))   # for readable messages
ENGINE = SKILLS / "powerquery" / "scripts" / "pq_lint.py"
OUT = PKG / "lib" / "pq-lint-rules.json"
COPIES = [SKILLS / "detection-lab" / "scripts" / "pq_lint.py"]
RERUN = "run python3 scripts/sync_pq_lint_rules.py in s1-secops-mcp"


def build() -> str:
    spec = importlib.util.spec_from_file_location("pq_lint", ENGINE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    data = {
        "generatedFrom": "powerquery/scripts/pq_lint.py",
        "version": mod.__version__,
        "rules": {k: {"severity": v[0], "message": v[1], "fix": v[2], "case": v[4]} for k, v in mod.RULES.items()},
        "unknownFunctions": dict(mod.UNKNOWN_FUNCTIONS),
        "edrFields": [
            {"pattern": rx.pattern, "flags": "i" if rx.flags & re.I else "", "message": why}
            for rx, why in mod.EDR_FIELDS
        ],
        "writeCommands": list(mod.WRITE_COMMANDS),
    }
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str]) -> int:
    text = build()
    engine = ENGINE.read_bytes()
    if "--check" in argv:
        rc = 0
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT.relative_to(ROOT)} is out of date: {RERUN}", file=sys.stderr)
            rc = 1
        else:
            print(f"{OUT.relative_to(ROOT)} is up to date")
        for copy in COPIES:
            if not copy.exists() or copy.read_bytes() != engine:
                print(f"{copy.relative_to(ROOT)} differs from {ENGINE.relative_to(ROOT)}: {RERUN}", file=sys.stderr)
                rc = 1
            else:
                print(f"{copy.relative_to(ROOT)} matches {ENGINE.relative_to(ROOT)}")
        return rc
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    for copy in COPIES:
        copy.write_bytes(engine)
        print(f"wrote {copy.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
