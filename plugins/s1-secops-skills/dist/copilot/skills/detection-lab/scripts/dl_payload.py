#!/usr/bin/env python3
"""Build and validate the cloud-detection rule payload for a detection spec.

Usage:
  dl_payload.py spec.json --account <accountId> [--site <siteId>] [--type T]
                [--mitre-native] [--proof-tag TAG]

Prints {"ok": bool, "type": T, "errors": [...], "warnings": [...],
        "request": {"method": "POST", "path": ..., "body": {...}},
        "enable": {...}}.

The body is exactly what POST /web/api/v2.1/cloud-detection/rules accepted on
2026-12-09 for each type. A create always lands as Draft, so the plan always
carries the explicit enable call and a read-back.

--proof-tag TAG builds the temporary proof rule instead: the name gets a
DLTEST-<TAG> prefix, every query is scoped to dtest_run='<TAG>' so the rule can
only match the synthetic events of this run, and a scheduled rule keeps its
own lookback (at least 5 minutes) and runs every minute when that lookback is
60 minutes or less, every 5 minutes otherwise (dl_common.proof_schedule), so
the proof reads the window the rule ships with and finishes quickly.
"""
from __future__ import annotations

import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import (FACTS, FIELD_GATE_OVERRIDE, FIELD_RE, RUN_FIELD, TAG_RE, emit, field_gate, load_json, proof_rule_name,  # noqa: E402
                       proof_schedule,
                       scheduled_max_lookback, split_initial, strip_strings)

RULES_PATH = "/web/api/v2.1/cloud-detection/rules"
SEVERITIES = ("Low", "Medium", "High", "Critical")
THRESHOLD_OPERATORS_MEASURED = ("Greater",)


JOIN_HEAD = re.compile(r"\|\s*(?:(?:left|inner|outer|right|full)\s+)?(?:join|union)\b", re.I)


def _scope_subqueries(q: str, tag: str) -> str:
    """A query that opens with | join or | union: tag every subquery, because nothing may precede the join
    (measured 400 'join can only be used as the first command'). Subqueries are the top-level parentheses of
    the join clause, which ends at the first pipe outside them."""
    lead = len(q) - len(q.lstrip())
    m = JOIN_HEAD.match(q, lead)
    out, i, depth, quote, start = [q[:m.end()]], m.end(), 0, None, None
    while i < len(q):
        ch = q[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            if depth == 0:
                start = i
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                out.append("(" + scope_query(q[start + 1:i], tag) + ")")
                start = None
                i += 1
                continue
        elif ch == "|" and depth == 0:
            out.append(q[i:])
            return "".join(out)
        if start is None:
            out.append(ch)
        i += 1
    return "".join(out)


def scope_query(q: str, tag: str | None) -> str:
    if not tag:
        return q
    first, rest = split_initial(q)
    if not first.strip() and JOIN_HEAD.match(rest.lstrip()):
        return _scope_subqueries(q, tag)
    if not first:
        return f"{RUN_FIELD}='{tag}' {rest.lstrip()}".rstrip()
    return f"{RUN_FIELD}='{tag}' AND ({first}) {rest.lstrip()}".rstrip()


def source_credit(spec: dict) -> str:
    """'Source: <title>, <author>, <link>, licence <licence or not stated>' for a spec taken from an external library."""
    src = spec.get("source") if isinstance(spec.get("source"), dict) else {}
    if not src.get("provider"):
        return ""
    parts = [str(src.get("title") or spec.get("title") or "").strip(), str(src.get("author") or "").strip(),
             str(src.get("url") or "").strip()]
    lic = str(src.get("license") or "").strip() or "not stated"
    return "Source: " + ", ".join([p for p in parts if p] + [f"licence {lic}"])[:600]


def scope_filter(q: str, tag: str | None) -> str:
    """For single-filter bodies (events s1ql, correlation sub-queries, First Seen). The tag goes after the body's own
    first predicate so a body that opens with ! is proven in the same shape it ships in."""
    return f"({q}) AND {RUN_FIELD} = '{tag}'" if tag else q


def mitre_footer(spec: dict) -> str:
    items = [f"{m['technique']} ({m['tactic']})" for m in spec.get("mitre") or [] if m.get("technique")]
    return f"ATT&CK: {', '.join(items)}" if items else ""


def build(spec: dict, account: str | None, site: str | None, rtype: str | None = None,
          mitre_native: bool = False, proof_tag: str | None = None) -> dict:
    errors: list[str] = []
    warnings: list[str] = []
    t = rtype or spec.get("type")
    if t not in ("events", "correlation", "scheduled", "uebafirstseen"):
        if t == "ha_watchdog":
            return {"ok": True, "type": t, "errors": [], "warnings": [],
                    "request": None,
                    "watchdog": {"note": "Not a cloud-detection rule. Build the Hyperautomation workflow with the hyperautomation skill "
                                         "(sdl-solutions 'custom detections with MITRE mapping' is the reference shape): scheduled trigger, "
                                         "LRQ PowerQuery, poll, then POST /v1/alerts with class_uid 99602001 and attacks[] on "
                                         "finding_info.related_events[].",
                                 "query": spec.get("query"), "mitre": spec.get("mitre"), "entities": spec.get("entities")}}
        if t == "discovery":
            return {"ok": False, "type": t, "errors": ["a discovery query is not a rule: it has no condition that singles out "
                                                       "suspicious rows. Keep it as a hunt or dashboard panel, or add the condition "
                                                       "(or declare a threshold) and classify again"], "warnings": [], "request": None}
        return {"ok": False, "type": t, "errors": [f"unknown or missing type {t!r}; run dl_classify.py first"], "warnings": [], "request": None}
    if proof_tag and not TAG_RE.match(proof_tag):
        errors.append("proof tag must be 4 to 64 characters of [A-Za-z0-9_-]")
    if not account and not site:
        errors.append("an --account or --site scope is required")

    title = spec.get("title") or spec.get("id") or "detection"
    name = proof_rule_name(proof_tag, title) if proof_tag else title
    desc = (spec.get("description") or spec.get("behaviour") or "").strip()
    footer = mitre_footer(spec)
    if footer and footer not in desc:
        desc = f"{desc}\n{footer}".strip()
    credit = source_credit(spec)
    if credit and credit not in desc:
        room = 4000 - len(credit) - 1
        desc = (desc[:max(room, 0)].rstrip() + "\n" + credit).strip()  # the credit survives the description cap
    sev = spec.get("severity", "Medium")
    if sev not in SEVERITIES:
        errors.append(f"severity must be one of {SEVERITIES}")

    data: dict = {"name": name[:255], "description": desc[:4000], "severity": sev, "status": "Disabled",
                  "expirationMode": "Permanent", "queryLang": "2.0", "queryType": t, "s1ql": ""}

    if spec.get("treatAsThreat", "UNDEFINED") != "UNDEFINED" or spec.get("networkQuarantine"):
        if t not in ("events", "correlation"):
            errors.append(f"mitigation (treatAsThreat / networkQuarantine) is supported on events and correlation rules, not {t}")

    if t == "events":
        q = spec.get("query") or ""
        if "|" in strip_strings(q):  # a | inside a quoted literal (a regex alternation) is not a pipe
            errors.append("events rules take one filter expression, no pipes")
        data["s1ql"] = scope_filter(q, proof_tag)
        data["treatAsThreat"] = spec.get("treatAsThreat", "UNDEFINED")
        data["networkQuarantine"] = bool(spec.get("networkQuarantine", False))
    elif t == "scheduled":
        sp = dict(spec.get("scheduled") or {})
        lb = int(sp.get("lookbackWindowMinutes", 60))
        iv = int(sp.get("runIntervalMinutes", 60))
        if proof_tag:
            ps = proof_schedule(spec)
            lb, iv = ps["lookbackWindowMinutes"], ps["runIntervalMinutes"]
        if iv < FACTS["scheduled_interval_min"] or 1440 % iv:
            errors.append(f"runIntervalMinutes {iv} must divide 1440 (the platform rejects 14: 'should fill whole day without remainder')")
        cap = scheduled_max_lookback(iv)
        if lb > cap:
            errors.append(f"lookbackWindowMinutes {lb} exceeds the measured cap {cap} for interval {iv}")
        if lb < iv:
            warnings.append("lookback shorter than the interval leaves gaps between runs")
        for below, top in FACTS["scheduled_lookback_accepted"]:
            if iv < below:
                if lb > top:
                    warnings.append(f"lookbackWindowMinutes {lb} is above the highest value measured as accepted ({top}) for interval {iv}: "
                                    "unmeasured, not known to fail")
                break
        if iv and lb / iv > FACTS["scheduled_lookback_ratio_older"]:
            warnings.append(f"lookback/interval ratio {lb / iv:g} is above {FACTS['scheduled_lookback_ratio_older']}: accepted on 2026-12-09, "
                            "but an older console measurement (2026-08-09) returned Validation Error; read the create response")
        thr = sp.get("threshold") or {"operator": "Greater", "value": 0}
        if thr.get("operator") not in THRESHOLD_OPERATORS_MEASURED:
            warnings.append(f"threshold operator {thr.get('operator')!r} is not one of the measured values {THRESHOLD_OPERATORS_MEASURED}")
        q = spec.get("query") or ""
        bare = strip_strings(q)
        if "|" in bare and not re.search(r"\|\s*group\b", bare):
            errors.append("a scheduled body with pipes must aggregate with | group (a bare filter with no pipes is also valid)")
        elif "|" not in bare:
            warnings.append("bare-filter scheduled body: the threshold counts matching events; add | group to alert per entity")
        if len(q) > FACTS["scheduled_max_query_length"]:
            errors.append(f"scheduled query is longer than {FACTS['scheduled_max_query_length']} characters")
        data["scheduledParams"] = {"query": scope_query(q, proof_tag), "lookbackWindowMinutes": lb, "runIntervalMinutes": iv,
                                   "threshold": {"operator": thr.get("operator", "Greater"), "value": thr.get("value", 0)},
                                   "alertPerRow": bool(sp.get("alertPerRow", False)),
                                   "disableStreaksLogic": bool(sp.get("disableStreaksLogic", False))}
        if data["scheduledParams"]["disableStreaksLogic"]:
            warnings.append("disableStreaksLogic true alerts on every run while the result row persists; the default (false) alerts once per row")
        if sp.get("coolOffMinutes") is not None:
            data["coolOffSettings"] = {"renotifyMinutes": int(sp["coolOffMinutes"])}
        data["treatAsThreat"] = "UNDEFINED"
        data["networkQuarantine"] = False
        ent_rows = [e for e in spec.get("entities") or [] if e.get("column")]
        ents = [e["column"] for e in ent_rows]
        if len(ents) > FACTS["max_entity_mappings"]:
            errors.append(f"at most {FACTS['max_entity_mappings']} entity mappings")
        bad = [c for c in ents if not FIELD_RE.match(c)]
        if bad:
            errors.append(f"entity columns fail the field allowlist: {bad}")
        if ents:
            # columnName plus an optional identifierType. role is never sent: it returned "Entity mappings feature is
            # not enabled for this scope" on the probe account.
            # agent.uuid binds the endpoint only with identifierType agent.uuid; without it the alert got a placeholder.
            def _row(e):
                it = e.get("identifierType") or ("agent.uuid" if e["column"] == "agent.uuid" else None)
                return dict({"columnName": e["column"]}, **({"identifierType": it} if it else {}))
            data["entityMappings"] = [_row(e) for e in ent_rows[: FACTS["max_entity_mappings"]]]
    elif t == "correlation":
        cp = spec.get("correlation") or {}
        win = int(cp.get("windowMinutes", 60))
        if win not in FACTS["correlation_windows"]:
            errors.append(f"windowMinutes must be one of {FACTS['correlation_windows']}")
        if win < 60:
            warnings.append("windows under 60 minutes can miss sequences that straddle ingest lag")
        ent = cp.get("entity", "endpoint")
        if ent in FACTS["correlation_entities_rejected"]:
            errors.append(f"correlation entity {ent!r} is rejected by the API")
        elif ent not in FACTS["correlation_entities_accepted"]:
            warnings.append(f"correlation entity {ent!r} is not one of the measured values {FACTS['correlation_entities_accepted']}")
        subs = cp.get("subQueries") or []
        if not 1 <= len(subs) <= FACTS["correlation_subqueries_max"]:
            errors.append(f"correlation needs 1 to {FACTS['correlation_subqueries_max']} sub-queries")
        elif len(subs) == 1 and int(subs[0].get("matchesRequired", 1)) <= 1:
            errors.append("a single sub-query needs matchesRequired above 1 (a threshold); one match of one sub-query is an events rule")
        for i, s in enumerate(subs, 1):
            sq = s.get("query", "") or ""
            mr = int(s.get("matchesRequired", 1))
            if not 1 <= mr <= FACTS["correlation_matches_required_max"]:
                errors.append(f"sub-query {i}: matchesRequired must be 1 to {FACTS['correlation_matches_required_max']}")
            if len(sq) > FACTS["correlation_subquery_max_chars"]:
                errors.append(f"sub-query {i} is longer than {FACTS['correlation_subquery_max_chars']} characters")
            if "|" in strip_strings(sq):
                errors.append(f"sub-query {i} takes one filter expression, no pipes")
            if sq.lstrip().startswith("!"):
                warnings.append(f"sub-query {i} starts with !: the platform guidance is to open with a positive predicate")
        body = {"entity": ent, "matchInOrder": bool(cp.get("matchInOrder", False)),
                "subQueries": [{"matchesRequired": int(s.get("matchesRequired", 1)), "subQuery": scope_filter(s.get("query", ""), proof_tag)} for s in subs],
                "timeWindow": {"windowMinutes": win}}
        if ent == "custom":
            groups = cp.get("entitiesAndFields") or []
            if not groups or not all(isinstance(g, list) and g for g in groups):
                errors.append("custom entity needs entitiesAndFields as a list of non-empty lists (OR within a group, AND across groups)")
            if len(groups) > FACTS["correlation_custom_groups_max"]:
                errors.append(f"at most {FACTS['correlation_custom_groups_max']} entity groups")
            if any(len(g) > FACTS["correlation_aliases_per_group_max"] for g in groups if isinstance(g, list)):
                errors.append(f"at most {FACTS['correlation_aliases_per_group_max']} aliases per group")
            seen: dict[str, int] = {}
            for gi, g in enumerate(groups if isinstance(groups, list) else [], 1):
                for fld in g if isinstance(g, list) else []:
                    f = str(fld)
                    if not FIELD_RE.match(f):
                        errors.append(f"entity field {f!r} fails the field allowlist")
                    if f.lower() in FACTS["correlation_reserved_fields"]:
                        errors.append(f"entity field {f!r} is reserved")
                    if f in seen and seen[f] != gi:
                        errors.append(f"entity field {f!r} appears in groups {seen[f]} and {gi}: one path, one group")
                    seen.setdefault(f, gi)
            if isinstance(groups, list) and len(groups) > 1:
                warnings.append("groups are ANDed: every matching event must carry a field from each group. "
                                "One group per sub-query never fires; put the aliases for one entity in one group.")
            body["entitiesAndFields"] = groups
        data["correlationParams"] = body
        data["treatAsThreat"] = spec.get("treatAsThreat", "UNDEFINED")
        data["networkQuarantine"] = bool(spec.get("networkQuarantine", False))
    elif t == "uebafirstseen":
        fs = spec.get("firstSeen") or {}
        try:
            win = int(fs.get("windowMinutes", 1440))
        except (TypeError, ValueError):
            errors.append(f"First Seen windowMinutes must be an integer, got {fs.get('windowMinutes')!r}")
            win = 0
        if not FACTS["firstseen_window_min"] <= win <= FACTS["firstseen_window_max"]:
            errors.append(f"First Seen windowMinutes must be between {FACTS['firstseen_window_min']} and {FACTS['firstseen_window_max']}")
        groups = fs.get("entitiesAndFields") or []
        if not groups or not all(isinstance(g, list) and g for g in groups):
            errors.append("First Seen needs entitiesAndFields as a list of non-empty lists")
        for g in groups if isinstance(groups, list) else []:
            for fld in g if isinstance(g, list) else []:
                name = str(fld).strip()
                last = name.split(".")[-1].lower()
                if name.startswith("#"):
                    errors.append(f"First Seen field {fld!r} is a shortcut field: use the full field name")
                elif not FIELD_RE.match(name) or name != fld:
                    errors.append(f"First Seen field {fld!r} is not a plain field name")
                if last in FACTS["firstseen_denied_terminal_tokens"]:
                    errors.append(f"First Seen field {fld!r} is denylisted (terminal token {last!r})")
        if isinstance(groups, list) and all(isinstance(g, list) for g in groups):
            comps = sum(len(g) for g in groups)
            prod = 1
            for g in groups:
                prod *= max(len(g), 1)
            if comps > FACTS["firstseen_components_max"]:
                errors.append(f"First Seen tracks at most {FACTS['firstseen_components_max']} field components in total (got {comps})")
            if prod > FACTS["firstseen_alias_product_max"]:
                errors.append(f"First Seen alias counts across groups multiply to at most {FACTS['firstseen_alias_product_max']} (got {prod})")
        q = fs.get("query") or spec.get("query") or ""
        if not q:
            errors.append("First Seen rules need a query")
        elif "|" in strip_strings(q):
            errors.append("First Seen queries are a single filter: a pipe is rejected (\"Don't understand [|]\")")
        else:
            used = {m.lower() for m in re.findall(r"[A-Za-z_][\w.]*", strip_strings(q))}
            hit = sorted(u for u in used if u.split(".")[-1] in FACTS["firstseen_denied_terminal_tokens"])
            if hit:
                errors.append(f"First Seen filter uses denylisted field(s) {hit}: cmdline is denied in the filter as well as in tracked fields")
        data["s1ql"] = scope_filter(q, proof_tag)
        data["uebaParams"] = {"entitiesAndFields": groups, "windowMinutes": win}
        warnings.append("At most 10 active First Seen rules per scope; editing a First Seen rule resets its baseline.")

    if mitre_native and spec.get("mitre"):
        ids = sorted({m["technique"] for m in spec["mitre"] if m.get("technique")})
        if len(ids) > FACTS["max_mitre_mappings"]:
            errors.append(f"at most {FACTS['max_mitre_mappings']} MITRE mappings")
        data["mitre"] = [{"id": i} for i in ids]
        warnings.append("Native MITRE is per scope: a scope without it returns 'MITRE mapping is not enabled', and older consoles "
                        "returned 400 Unknown field 'mitre'. Probe first; on refusal drop --mitre-native.")
    elif spec.get("mitre"):
        warnings.append("Native MITRE mapping was not requested (it returned 'MITRE mapping is not enabled for scope' on the probe tenant): "
                        "the ATT&CK ids ride in the description footer; use the MITRE watchdog if analysts need ATT&CK on the alert.")

    filt = {"siteIds": [site]} if site else {"accountIds": [account]}
    req = {"method": "POST", "path": RULES_PATH, "body": {"data": data, "filter": filt}}
    enable = {"method": "PUT", "path": RULES_PATH + "/enable",
              "body": {"filter": {"ids": ["<rule id from the create response>"], **filt}},  # the same scope as the create
              "note": "A create lands as Draft. Enable explicitly, then read back with GET ... isLegacy=false and confirm status Active."}
    return {"ok": not errors, "type": t, "errors": errors, "warnings": warnings, "request": req, "enable": enable}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("spec")
    ap.add_argument("--account")
    ap.add_argument("--site")
    ap.add_argument("--type")
    ap.add_argument("--mitre-native", action="store_true")
    ap.add_argument("--proof-tag")
    ap.add_argument(FIELD_GATE_OVERRIDE, dest="allow_unverified_fields", action="store_true",
                    help="build even though the field check did not pass; the output records it (never for a deploy)")
    a = ap.parse_args(argv)
    spec = load_json(a.spec)
    if not isinstance(spec, dict):
        emit({"ok": False, "errors": ["the spec is not a JSON object"], "warnings": []})
        return 1
    gate = field_gate(spec)
    try:
        r = build(spec, a.account, a.site, a.type, a.mitre_native, a.proof_tag)
    except (TypeError, ValueError) as e:  # a non-numeric window, interval or count in the spec
        r = {"ok": False, "errors": [f"spec value has the wrong type: {e}"], "warnings": []}
    gate_errors = [f"{x['rule']}: {x['message']}" for x in gate["findings"] if x["severity"] == "error"]
    r["warnings"] = list(r.get("warnings") or []) + [f"{x['rule']}: {x['message']}" for x in gate["findings"]
                                                     if x["severity"] != "error" or a.allow_unverified_fields]
    r["fieldGate"] = {"status": gate["status"], "overridden": bool(a.allow_unverified_fields and not gate["ok"])}
    if gate_errors and not a.allow_unverified_fields:
        r["errors"] = list(r.get("errors") or []) + gate_errors
        r["ok"] = False
        r.pop("request", None)
        r.pop("enable", None)
    emit(r)
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
