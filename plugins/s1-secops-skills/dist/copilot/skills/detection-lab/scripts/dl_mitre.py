#!/usr/bin/env python3
"""Validate the ATT&CK mapping of a detection spec.

Usage: dl_mitre.py spec.json [--stix enterprise-attack.json]

Without --stix: checks id formats and that every tactic is an Enterprise
tactic, and says plainly that technique existence was NOT checked.
With --stix (the MITRE ATT&CK Enterprise STIX bundle, downloaded by the user
from the official ATT&CK repository): also checks that each technique exists,
is not revoked or deprecated, and that the mapped tactic is one of its phases.

Output: {"ok": bool, "checked": "format"|"stix", "findings": [...], "footer": "ATT&CK: ..."}
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import TACTIC_RE, TECH_RE, emit, load_json  # noqa: E402

ENTERPRISE_TACTICS = {
    "TA0043": "reconnaissance", "TA0042": "resource-development", "TA0001": "initial-access", "TA0002": "execution",
    "TA0003": "persistence", "TA0004": "privilege-escalation", "TA0005": "defense-evasion", "TA0006": "credential-access",
    "TA0007": "discovery", "TA0008": "lateral-movement", "TA0009": "collection", "TA0011": "command-and-control",
    "TA0010": "exfiltration", "TA0040": "impact",
}
DISPLAY_NOTE = {"TA0005": "The alert console displays TA0005 as 'Stealth'."}


def load_stix(path: str) -> dict:
    """Techniques by id, plus "_tactics": {TA id: shortname} read from the bundle's x-mitre-tactic objects."""
    with open(path, encoding="utf-8") as fh:
        bundle = json.load(fh)
    out: dict = {"_tactics": {}}
    for o in bundle.get("objects", []):
        if o.get("type") == "x-mitre-tactic" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            ext = next((r.get("external_id") for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
            if ext:
                out["_tactics"][ext] = o.get("x_mitre_shortname")
            continue
        if o.get("type") != "attack-pattern":
            continue
        ext = next((r.get("external_id") for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if ext:
            out[ext] = {"name": o.get("name"), "revoked": bool(o.get("revoked")), "deprecated": bool(o.get("x_mitre_deprecated")),
                        "phases": [p.get("phase_name") for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]}
    return out


def validate(spec: dict, stix: dict | None = None) -> dict:
    findings = []
    items = spec.get("mitre") or []
    if not items:
        findings.append({"severity": "error", "message": "no ATT&CK mapping"})
    for m in items:
        t, ta = str(m.get("technique", "")), str(m.get("tactic", ""))
        if not TECH_RE.match(t):
            findings.append({"severity": "error", "message": f"technique {t!r} is not T####[.###]"})
            continue
        tactics = (stix or {}).get("_tactics") or ENTERPRISE_TACTICS
        if not TACTIC_RE.match(ta):
            findings.append({"severity": "error", "message": f"tactic {ta!r} is not TA####"})
            continue
        if ta not in tactics:
            if stix is not None and stix.get("_tactics"):
                findings.append({"severity": "error", "message": f"tactic {ta} is not in the supplied ATT&CK bundle"})
                continue
            # the built-in table can lag a newer ATT&CK release (library records already carry ids it lacks):
            # stay strict, and let the current bundle settle it
            findings.append({"severity": "error", "message": f"tactic {ta} is not in the built-in Enterprise table: if it comes from a newer "
                             "ATT&CK release, validate with --stix and the current Enterprise bundle"})
            continue
        if ta in DISPLAY_NOTE and {"severity": "info", "message": DISPLAY_NOTE[ta]} not in findings:
            findings.append({"severity": "info", "message": DISPLAY_NOTE[ta]})
        if stix is not None:
            rec = stix.get(t)
            if not rec or t == "_tactics":
                findings.append({"severity": "error", "message": f"{t} is not in the supplied ATT&CK bundle"})
            elif rec["revoked"] or rec["deprecated"]:
                findings.append({"severity": "error", "message": f"{t} ({rec['name']}) is revoked or deprecated: remap it"})
            elif tactics[ta] not in rec["phases"]:
                findings.append({"severity": "error", "message": f"{t} ({rec['name']}) is not under {ta}; its tactics are {rec['phases']}"})
    if stix is None:
        findings.append({"severity": "info", "message": "Technique existence was not checked: pass --stix with the Enterprise ATT&CK bundle to check it."})
    footer = "ATT&CK: " + ", ".join(f"{m['technique']} ({m['tactic']})" for m in items if m.get("technique")) if items else ""
    return {"ok": not any(f["severity"] == "error" for f in findings), "checked": "stix" if stix is not None else "format",
            "findings": findings, "footer": footer}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("spec")
    ap.add_argument("--stix")
    a = ap.parse_args(argv)
    r = validate(load_json(a.spec), load_stix(a.stix) if a.stix else None)
    emit(r)
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
