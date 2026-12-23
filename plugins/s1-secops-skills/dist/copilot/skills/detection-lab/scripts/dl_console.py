#!/usr/bin/env python3
"""Contract between a SOC console and the Detection Intelligence Lab selector (dl-console-contract/1).

The console already has a profile planner (core.plan), a normalized event (normalization.FIELDS), an authorization record and a
rule that it never runs a query itself: collection is done outside it from an approved exact-query manifest and the console imports the
recorded result. This adapter keeps all of that. It takes what the console already holds (profile, subject email, aliases, source
coverage, alerts, imported events and outcomes), asks dl_select for a plan, and answers in the console's own plan-item shape plus stable
capability ids and canonical query ids. It returns no events, so the console's normalized timeline and evidence export stay as they are.

Offline and read-only: no query is run, no connection is opened, and the original query text is never changed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import emit, load_json  # noqa: E402
import dl_expand as X  # noqa: E402
import dl_plan as P  # noqa: E402
import dl_select as S  # noqa: E402

REQUEST_SCHEMA = "dl-console-plan-request/1"
RESPONSE_SCHEMA = "dl-console-plan-response/1"
CONTRACT = "dl-console-contract/1"
# normalization.FIELDS of the console, copied by name so a change there is caught by a contract test, not silently followed
CONSOLE_EVENT_FIELDS = ("event_time_utc", "ingestion_time_utc", "source", "actor_email", "endpoint", "action", "object", "destination", "classification", "query_id", "evidence_reference",
                        "record_type", "src_ip", "geo", "execution_hash", "raw_ref")
OUTCOME_STATUS = {"COMPLETE": "EXECUTED", "MOCK_COMPLETE": "EXECUTED", "OK": "EXECUTED", "FAILED": "FAILED", "TIMEOUT": "TIMEOUT"}
REQUEST_REQUIRED = ("contract", "requestId", "subject", "start", "end")


def validate_request(req: dict, spec: dict) -> list[str]:
    errs = []
    if req.get("contract") != REQUEST_SCHEMA:
        errs.append(f"contract must be {REQUEST_SCHEMA}")
    for k in REQUEST_REQUIRED:
        if k not in req and not (k == "subject" and req.get("investigationType") == "dlp_alert_investigation"):
            errs.append(f"missing {k}")
    if not req.get("profile") and not req.get("investigationType"):
        errs.append("give profile (a console profile name) or investigationType (a Lab type)")
    if req.get("investigationType") and req["investigationType"] not in spec["types"]:
        errs.append(f"investigationType {req['investigationType']} is not one of {sorted(spec['types'])}")
    for ev in req.get("events", []):
        extra = set(ev) - set(CONSOLE_EVENT_FIELDS)
        if extra:
            errs.append(f"event has fields outside normalization.FIELDS: {sorted(extra)}")
            break
    return errs


def resolve_type(req: dict, spec: dict) -> tuple[str | None, dict | None]:
    """A console profile maps to a Lab type only where that is unambiguous; otherwise the caller must choose, and the candidates are returned."""
    if req.get("investigationType"):
        return req["investigationType"], None
    prof = spec["consoleProfiles"].get(req["profile"])
    if prof is None:
        return None, {"status": "UNSUPPORTED_PROFILE", "why": f"{req['profile']} is not a console profile this selector knows: {sorted(spec['consoleProfiles'])}", "candidates": []}
    if prof["default"]:
        return prof["default"], None
    return None, {"status": "NEEDS_TYPE" if prof["candidates"] else "UNSUPPORTED_PROFILE", "why": prof.get("why", ""), "candidates": prof["candidates"]}


def _utc(s):
    if not s:
        return None
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return d.astimezone(timezone.utc) if d.tzinfo else None
    except ValueError:
        return None


def evidence_from_import(req: dict, c2v: dict[str, str], synthetic: bool) -> tuple[list[dict], list[dict]]:
    """Console outcomes and normalized events -> evidence records (one per query). Returns (records, rejected). Mock or synthetic results are
    accepted only for a synthetic request: they must never open an expansion in a real investigation."""
    aliases = req.get("queryAliases") or {}
    events: dict[str, list] = defaultdict(list)
    for e in req.get("events", []):
        events[e.get("query_id")].append(e)
    recs, rejected = [], []
    seen = set()
    for oc in req.get("outcomes", []):
        qid = oc.get("query_id")
        canon = qid if str(qid).startswith("Q-") else aliases.get(qid)
        mock = oc.get("provenance") == "SYNTHETIC" or oc.get("status") == "MOCK_COMPLETE"
        if not canon or canon not in c2v:
            rejected.append({"query_id": qid, "reason": "no canonical id: the console id has no recorded alias (the console to canonical join is UNKNOWN until supplied in queryAliases)"})
            continue
        if mock and not synthetic:
            rejected.append({"query_id": qid, "reason": "synthetic or mock result in a request that is not marked synthetic: it cannot drive an investigation"})
            continue
        if canon in seen:
            rejected.append({"query_id": qid, "reason": "duplicate outcome for the same query: the first is used"})
            continue
        seen.add(canon)
        st = OUTCOME_STATUS.get(oc.get("status"), "NOT_RUN")
        evs = events.get(qid, [])
        rows = int(oc["row_count"]) if "row_count" in oc else len(evs)
        cap = oc.get("row_limit")
        times = sorted(t for t in (e.get("event_time_utc") for e in evs) if _utc(t))
        ing = sorted(t for t in (e.get("ingestion_time_utc") for e in evs) if _utc(t))
        lag = [(_utc(e.get("ingestion_time_utc")) - _utc(e.get("event_time_utc"))).total_seconds() for e in evs if _utc(e.get("ingestion_time_utc")) and _utc(e.get("event_time_utc"))]
        labels: Counter = Counter(str(e["classification"]) for e in evs if e.get("classification"))
        completeness = "UNKNOWN" if st != "EXECUTED" else ("ROW_CAPPED" if (oc.get("truncated") or (cap and rows >= cap)) else oc.get("completeness", "COMPLETE"))
        rec = {"queryRef": {"canonicalId": canon, "variantId": c2v[canon]}, "execution": {"status": st, "runId": oc.get("run_id"), "consoleStatus": oc.get("status")}, "completeness": completeness,
               "rows": rows if st == "EXECUTED" else 0, "rowCap": cap, "eventIds": sorted({e["evidence_reference"] for e in evs if e.get("evidence_reference")})[:50],
               "originalEventTime": {"first": times[0], "last": times[-1]} if times else None,
               "ingestion": {"lastIngestTime": ing[-1] if ing else None, "maxLagSeconds": max(lag) if lag else None},
               "labels": dict(labels), "observations": list(oc.get("observations", [])), "finding": oc.get("finding"), "confidence": oc.get("confidence", "MEDIUM")}
        recs.append(rec)
    return recs, rejected


def build_context(req: dict, itype: str, spec: dict, records: list[dict]) -> dict:
    sub = req.get("subject") or {}
    aliases = {}
    for a in req.get("aliases", []):
        if a.get("system"):
            aliases[a["system"]] = {"value": a.get("value"), "status": "VERIFIED" if a.get("verified") else "UNVERIFIED"}
    if (req.get("endpoint") or {}).get("value"):
        aliases["endpoint"] = {"value": req["endpoint"]["value"], "status": "VERIFIED" if req["endpoint"].get("verified") else "UNVERIFIED"}
    auth = req.get("authorization") or {}
    tele = {}
    for src, st in (req.get("coverage") or {}).items():
        key = spec["consoleSources"].get(src)
        if key:
            tele[key] = {"status": spec["consoleFreshness"].get(st, "UNKNOWN"), "basis": "console coverage", "note": f"console status {st}"}
    return {"schema": S.CONTEXT_SCHEMA_2, "investigation": {"id": req["requestId"], "type": itype, "synthetic": bool(req.get("synthetic")), "pivots": req.get("pivots", [])},
            "subject": {"id": sub.get("email"), "monitoredUser": sub.get("monitoredUser", "UNKNOWN")}, "identity": {"aliases": aliases},
            "authorization": {"caseId": auth.get("caseId") or auth.get("case_id"), "scope": auth.get("scope"), "expires": auth.get("expires"),
                              "monitoredUserAuthorized": bool(auth.get("monitoredUserAuthorized")), "hrAuthorized": bool(auth.get("hrAuthorized"))},
            "window": {"start": req.get("start"), "end": req.get("end")}, "asOf": req.get("asOf"), "alerts": req.get("alerts", []), "telemetry": tele,
            "budget": req.get("budget") or {}, "evidence": records}


def to_console_items(plan: dict, spec: dict) -> list[dict]:
    """The console's plan() item shape (id, title, selected, reasons, excluded, validation, evidence, source, required_sources, required_fields)
    with the Lab's stable ids added. id is the canonical query id."""
    out = []
    for it in plan["selected"]:
        reasons = []
        for h in it["selectedBy"]:
            reasons.append(f"{h['kind']}: {h.get('ruleLabel') or h.get('why')}" + (f" (evidence: {', '.join(sorted({str(r.get('canonicalId')) for r in h.get('triggeredBy', [])}))})" if h.get("triggeredBy") else ""))
        reasons.append(f"covers behaviour {', '.join(it['behaviors'])}; {it['alsoCoveredQueries']} sibling library queries differ only in literals or parameters (INFERRED)")
        out.append({"id": it["canonicalId"], "title": it["title"], "selected": True, "reasons": reasons, "excluded": [], "validation": it["validation"]["variant"], "evidence": "CANONICAL_LIBRARY",
                    "source": it["family"], "required_sources": [it["sourceVerification"]["source"]], "required_fields": it["sourceVerification"]["requiredFields"],
                    "capability_id": it["capabilityId"], "variant_id": it["variantId"], "canonical_id": it["canonicalId"], "behaviors": it["behaviors"], "stage": it["stage"], "order": it["order"],
                    "run_form": it["runForm"], "parameters": it["requiredParameters"], "cost_points": it["estimatedCostPoints"], "approvals_required": it["authorization"]["requiresApproval"],
                    "warnings": it["warnings"], "alternates": it["alternates"], "re_run": it["reRun"], "execution_status": it["execution"]["status"]})
    for b in plan["behaviors"]:
        if b["status"].startswith(("BLOCKED", "GAP", "DEFERRED")):
            out.append({"id": None, "title": b["label"], "selected": False, "reasons": [], "excluded": [f"{b['status']}: {b['reason']}"], "validation": None, "evidence": None, "source": None,
                        "required_sources": [], "required_fields": [], "capability_id": None, "variant_id": None, "canonical_id": None, "behaviors": [b["behavior"]], "stage": b["stage"]})
    return out


def plan_for_console(req: dict, reg: dict, policy: dict, spec: dict | None = None) -> dict:
    spec = spec or X.load_types()
    base = {"contract": RESPONSE_SCHEMA, "contractVersion": "1", "requestId": req.get("requestId"), "tenantQueriesExecuted": 0}
    errs = validate_request(req, spec)
    if errs:
        return {**base, "status": "INVALID_REQUEST", "errors": errs, "queries": []}
    itype, why = resolve_type(req, spec)
    if why:
        return {**base, "status": why["status"], "why": why["why"], "candidates": why["candidates"], "queries": []}
    c2v = S.canonical_to_variant(reg)
    records, rejected = evidence_from_import(req, c2v, bool(req.get("synthetic")))
    ctx = build_context(req, itype, spec, records)
    plan = S.select2(reg, ctx, policy, spec)
    resp = {**base, "status": plan["status"], "investigationType": itype, "typeLabel": spec["types"][itype]["label"], "rejectedEvidence": rejected, "approvals": plan["approvals"],
            "blocked": plan.get("blocked", []), "needs": plan.get("needs", []), "queries": to_console_items(plan, spec) if plan["status"] == "OK" else [], "monitoredUser": plan.get("monitoredUser")}
    if plan["status"] == "OK":
        resp.update({"expansion": [{k: r[k] for k in ("rule", "label", "status", "basis", "why", "selects", "claim", "evidence")} for r in plan["ruleTrace"]],
                     "telemetry": plan["telemetry"], "ledger": plan["ledger"], "poolFunnel": plan["poolFunnel"], "availablePivots": plan["availablePivots"], "unattributedEvidence": plan["unattributedEvidence"],
                     "summary": plan["summary"],
                     "notesForConsole": ["The selector executes nothing. selected=true means proposed, not run; execution_status stays PLANNED until an imported outcome says EXECUTED.",
                                         "Keep your normalized timeline and evidence export as they are: this response carries query ids and plans, never events.",
                                         "Send imported outcomes and events back in the next request; only EXECUTED results count as checked and only they open an expansion."]})
        resp["planId"] = hashlib.sha256(json.dumps([[q["canonical_id"], q["stage"], q["order"]] for q in resp["queries"] if q["selected"]], sort_keys=True).encode()).hexdigest()[:16]
    return resp


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("registry")
    ap.add_argument("request")
    ap.add_argument("--policy")
    ap.add_argument("--types")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    resp = plan_for_console(load_json(a.request), load_json(a.registry), P.load_policy(a.policy), X.load_types(a.types) if a.types else None)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(resp, fh, indent=1)
    emit({"status": resp["status"], "queries": len([q for q in resp.get("queries", []) if q["selected"]]), "wrote": a.out})
    return 0 if resp["status"] in ("OK", "NEEDS_TYPE") else 1


if __name__ == "__main__":
    sys.exit(main())
