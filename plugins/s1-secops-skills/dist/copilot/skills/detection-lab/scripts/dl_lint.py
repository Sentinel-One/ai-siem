#!/usr/bin/env python3
"""Offline lint for a detection spec (dl-spec/1) or a bare PowerQuery.

Usage:
  dl_lint.py spec.json [--type scheduled]
  dl_lint.py --query "<pq>" [--type scheduled]

Exit code 0 when there are no errors, 1 otherwise. Output: JSON
{"errors": n, "warnings": n, "findings": [...]}.

Every rule here is a trap that was hit on a live tenant: a silent zero-row
result, an HTTP 400/500, or a rule that was accepted and never fired. The
query rules are the shared PowerQuery linter, pq_lint.py (vendored from the
powerquery skill); the spec rules (ATT&CK, entities, false positives, field
check, First Seen fields) are here.
"""
from __future__ import annotations

import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import (FACTS, FIELD_RE, TACTIC_RE, TECH_RE, emit, field_gate, finding, load_json,  # noqa: E402
                       spec_queries, strip_strings)

# Query rules come from the shared PowerQuery linter (pq_lint.py, vendored unchanged from the powerquery skill:
# update it by copying the new file, never by editing it here). This file adds the spec rules.
from pq_lint import __version__ as PQ_LINT_VERSION, lint_query  # noqa: E402,F401


def lint_spec(spec: dict, rule_type: str | None) -> list[dict]:
    f: list[dict] = []
    rt = rule_type or spec.get("type")
    g = field_gate(spec)
    if not g["ok"]:
        x = next(x for x in g["findings"] if x["severity"] == "error")
        f.append(finding("W_FIELDS_UNVERIFIED", "warning", f"Field check {g['status']}: {x['message']} The payload and proof "
                         "plan refuse this spec until it passes.", x.get("fix", "")))
    if spec.get("schema") != "dl-spec/1":
        f.append(finding("W_SCHEMA", "warning", "spec.schema is not dl-spec/1."))
    for label, q in spec_queries(spec):
        sub_rt = rt
        if label.startswith("correlation"):
            sub_rt = "correlation"  # a sub-query is a filter expression
        elif label.startswith("firstSeen") or rt == "uebafirstseen":
            sub_rt = "uebafirstseen"
            if re.search(r"\b[\w.]*cmdline\b", strip_strings(q)):
                f.append({**finding("E_FIRSTSEEN_DENIED_FIELD", "error", "A command-line field in a First Seen filter is rejected (denylist terminal_token='cmdline'), not only when tracked.",
                                    "Filter on another field; keep the command line out of First Seen rules."), "where": label})
        for x in lint_query(q, sub_rt):
            x["where"] = label
            f.append(x)
    for g in ((spec.get("firstSeen") or {}).get("entitiesAndFields") or []) if rt == "uebafirstseen" else []:
        for fld in g if isinstance(g, list) else []:
            if str(fld).strip().startswith("#"):
                f.append(finding("E_SHORTCUT_FIELD", "error", f"Tracked field {fld!r} is a shortcut field.", "Use the full field name."))
            elif str(fld).strip().split(".")[-1].lower() in FACTS["firstseen_denied_terminal_tokens"]:
                f.append(finding("E_FIRSTSEEN_DENIED_FIELD", "error", f"Tracked field {fld!r} is denylisted for First Seen.", "Track a field other than the command line."))
    mitre = spec.get("mitre") or []
    if not mitre:
        f.append(finding("E_MITRE_MISSING", "error", "Every detection carries at least one ATT&CK technique and tactic."))
    for m in mitre:
        if not TECH_RE.match(str(m.get("technique", ""))):
            f.append(finding("E_MITRE_TECHNIQUE", "error", f"Bad technique id {m.get('technique')!r}."))
        if not TACTIC_RE.match(str(m.get("tactic", ""))):
            f.append(finding("E_MITRE_TACTIC", "error", f"Bad tactic id {m.get('tactic')!r}."))
    if len(mitre) > 3:
        f.append(finding("W_MITRE_TOO_MANY", "warning", "More than 3 techniques usually means the rule does more than one thing."))
    if not spec.get("falsePositives"):
        f.append(finding("E_FP_MISSING", "error", "State the known false positives (benign look-alikes) before building."))
    if not spec.get("tuning"):
        f.append(finding("W_TUNING_MISSING", "warning", "List the tuning knobs (thresholds, exclusions) the SOC can turn."))
    ents = spec.get("entities") or []
    if not ents:
        f.append(finding("E_ENTITY_MISSING", "error", "Name at least one entity column (user, host, IP, hash) so the alert can be pivoted."))
    for e in ents:
        if not FIELD_RE.match(str(e.get("column", ""))):
            f.append(finding("E_ENTITY_FIELD", "error", f"Entity column {e.get('column')!r} fails the rule-service field allowlist."))
    if rt == "scheduled" and ents:
        first = str(ents[0].get("column", ""))
        it = ents[0].get("identifierType")
        binds = (it in ("agent.uuid", "serial_number") or (first == "agent.uuid" and not it)
                 or (not it and re.search(r"agent_?id|asset_?id|device\.uid", first, re.I)))
        if not binds and (ents[0].get("kind") == "host" or first in ("endpoint.name", "src.endpoint.name") or it in ("hostname", "mac_addresses")):
            f.append(finding("W_SCHEDULED_HOST_MAPPING", "warning",
                             f"Scheduled entity {first!r} (identifierType {it!r}): a hostname binds only when the asset record's hostname field holds the value, and MAC and IP mappings bound placeholder assets; agent.uuid (identifierType agent.uuid), a console agent id, an asset id and serial_number bound the real endpoint.",
                             "Map agent.uuid (the payload builder sets identifierType agent.uuid) first. Map a hostname only after confirming the asset's hostname field is populated (asset_inventory_search fields name, hostname)."))
    if rt == "scheduled" and len(ents) > FACTS["max_entity_mappings"]:
        f.append(finding("E_TOO_MANY_ENTITIES", "error", f"At most {FACTS['max_entity_mappings']} entity mappings."))
    return f


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("spec", nargs="?")
    ap.add_argument("--query")
    ap.add_argument("--type", choices=["events", "correlation", "scheduled", "uebafirstseen", "ha_watchdog"])
    a = ap.parse_args(argv)
    if a.query is not None:
        fs = lint_query(a.query, a.type)
    elif a.spec:
        fs = lint_spec(load_json(a.spec), a.type)
    else:
        ap.error("give a spec file or --query")
    errors = sum(1 for x in fs if x["severity"] == "error")
    emit({"errors": errors, "warnings": len(fs) - errors, "findings": fs})
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
