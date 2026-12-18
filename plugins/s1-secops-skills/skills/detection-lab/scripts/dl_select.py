#!/usr/bin/env python3
"""Offline investigation capability selector. Reads the capability registry (dl_capmap.py registry) and one investigation context,
and returns a small, ordered plan: which capability variants to run, with which canonical query, which parameters, at what
estimated cost, why, what was skipped and why, and what needs approval. It executes nothing, opens no connection and reads no
tenant data: every number it prints comes from the registry, the policy and the context it was given.

  plan      select capabilities for a context (round 1: context and triage; later rounds add evidence-triggered expansion)
  record    fold supplied (synthetic or approved) findings into one consolidated investigation record
  demo      run the rounds of a fixture end to end: plan, supplied evidence, expansion plan, record

Two context schemas. dl-investigation-context/2 is the investigation-aware selector (select2, below): behaviours per investigation type,
narrowing by source, action, sensitivity and subject scope, evidence-triggered expansion with a rule trace, and a planned-versus-executed
ledger. dl-investigation-context/1 is the earlier intent-level selector, kept so its results stay comparable and its tests keep running.

Stages (v1): CONTEXT (case context and feed freshness) -> TRIAGE (the investigation type's first intents) -> EXPANSION (intents a
finding triggers) -> TIMELINE (corroboration, only once something was found) -> FINDINGS (the record). Deterministic: the same
registry, policy and context give the same plan.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import emit, load_json  # noqa: E402
import dl_plan as P  # noqa: E402
import dl_expand as X  # noqa: E402

PLAN_SCHEMA = "dl-investigation-plan/1"
CONTEXT_SCHEMA = "dl-investigation-context/1"
CONTEXT_INTENTS = ["hr_context"]
TIMELINE_INTENTS = ["auth_login", "location_travel", "data_classification"]
STAGE_CAP = {"CONTEXT": 2, "EXPANSION": 5, "TIMELINE": 3}  # TRIAGE uses selection.initialMax; selection.totalMax caps the whole plan
STAGE_ORDER = {"CONTEXT": 0, "TRIAGE": 1, "EXPANSION": 2, "TIMELINE": 3}
PHASE = {"file_download": "COLLECTION", "saas_export": "COLLECTION", "code_access": "COLLECTION", "data_classification": "COLLECTION",
         "endpoint_file": "STAGING", "removable_media": "POTENTIAL_TRANSFER", "file_upload": "POTENTIAL_TRANSFER",
         "file_share_external": "POTENTIAL_TRANSFER", "email_mail": "POTENTIAL_TRANSFER", "web_activity": "POTENTIAL_TRANSFER"}
FLAG_PHASE = {"bulk_download_seen": "COLLECTION", "external_share_seen": "POTENTIAL_TRANSFER", "upload_seen": "POTENTIAL_TRANSFER",
              "code_access_seen": "COLLECTION", "removable_media_seen": "POTENTIAL_TRANSFER", "suspicious_process_seen": "STAGING"}


def cost_points(policy: dict, klass: str) -> int:
    return 1 + int(policy["costModel"]["classes"].get(klass, 2))


def validate_context(ctx: dict) -> list[str]:
    errs = []
    if ctx.get("schema") != CONTEXT_SCHEMA:
        errs.append(f"schema must be {CONTEXT_SCHEMA}")
    for k in ("investigation", "subject", "authorization", "window"):
        if k not in ctx:
            errs.append(f"missing {k}")
    if (ctx.get("investigation") or {}).get("synthetic") is not True and not (ctx.get("authorization") or {}).get("caseId"):
        errs.append("a real investigation needs authorization.caseId")
    return errs


def active_flags(ctx: dict) -> dict[str, dict]:
    """flag -> {basis}. Only collected evidence triggers expansion. An existing alert is a lead: it raises a capability's priority
    but never opens an expansion on its own, because a lead is not a finding."""
    flags: dict[str, dict] = {}
    for e in ctx.get("evidence", []):
        for f in e.get("flags", []):
            flags[f] = {"basis": "OBSERVED" if e.get("complete", True) else "OBSERVED_INCOMPLETE", "from": e.get("variant")}
    return flags


def stage_intents(policy: dict, itype: str, flags: dict) -> tuple[dict[str, str], list[dict]]:
    spec = policy["investigationTypes"][itype]
    want: dict[str, str] = {i: "TRIAGE" for i in CONTEXT_INTENTS}
    want.update({i: "TRIAGE" for i in spec["initialIntents"]})
    pending = []
    for ex in spec.get("expansion", []):
        on = ex["when"] in flags
        pending.append({"when": ex["when"], "intents": ex["intents"], "status": "TRIGGERED" if on else "NOT_TRIGGERED", "basis": (flags.get(ex["when"]) or {}).get("basis")})
        if on:
            for i in ex["intents"]:
                want.setdefault(i, "EXPANSION")
    if flags:
        for i in TIMELINE_INTENTS:
            want.setdefault(i, "TIMELINE")
    for i in CONTEXT_INTENTS:
        want[i] = "CONTEXT"
    return want, pending


def feed_state(feed: str, ctx: dict, cap: dict) -> tuple[str, str]:
    t = (ctx.get("telemetry") or {}).get(feed)
    if t:
        return t.get("status", "UNKNOWN"), "context"
    live = cap["requiredTelemetry"]["liveness"].get(feed, "UNMEASURED")
    return {"LIVE": "LIVE", "NO_ROWS_24H": "DARK"}.get(live, "UNKNOWN"), "registry 24 h snapshot"


def lag_note(cap: dict, ctx: dict) -> str | None:
    f = cap.get("sourceFreshness")
    w = (ctx.get("window") or {}).get("end")
    asof = ctx.get("asOf")
    if not f or not w or not asof:
        return None
    try:
        gap = (date.fromisoformat(asof[:10]) - date.fromisoformat(w[:10])).days * 86400
    except ValueError:
        return None
    if gap <= (f["p99UpperSec"] or 0):
        return f"the window ends within the {f['feed']} ingestion lag (p99 up to {f['p99UpperSec']} s): the newest events may not be ingested yet"
    return None


def variant_key(cap: dict, v: dict) -> tuple:
    """Two variants with the same key ask the same question of the same source: running both is redundant. The sensitivity terms are
    part of the key, so a Highly Confidential variant and a Confidential variant are never treated as one."""
    sg = v["signature"]
    return (cap["capabilityId"], json.dumps(sg["source"], sort_keys=True), tuple(sg["actions"]) or ("*",), sg["shape"] in ("DETAIL", "LOOKUP"), tuple(sg["sensitivity"]))


def select_v1(reg: dict, ctx: dict, policy: dict) -> dict:
    """The earlier intent-level selector (context schema 1)."""
    errs = validate_context(ctx)
    if errs:
        raise SystemExit("; ".join(errs))
    itype = ctx["investigation"]["type"]
    spec = policy["investigationTypes"][itype]
    approvals: list[dict] = [{"approval": "TENANT_QUERY_APPROVAL", "why": "this selector executes nothing; every selected query needs a recorded approval before a tenant run"}]
    auth = ctx["authorization"]
    blocked = []
    if spec.get("requiresAuthorization") and not auth.get("monitoredUserAuthorized"):
        blocked.append("monitored-user review needs explicit case authorization: none recorded; nothing is selected")
    if auth.get("expires") and ctx.get("asOf") and str(auth["expires"]) < str(ctx["asOf"]):
        blocked.append(f"case authorization expired {auth['expires']}")
    if itype not in (auth.get("scope") or [itype]):
        blocked.append(f"case authorization scope {auth.get('scope')} does not include {itype}")
    flags = active_flags(ctx)
    want, pending = stage_intents(policy, itype, flags)
    base = {"_evidence": [{"variant": e.get("variant")} for e in ctx.get("evidence", []) if e.get("complete", True)], "schema": PLAN_SCHEMA, "investigationId": ctx["investigation"].get("id"), "type": itype, "synthetic": bool(ctx["investigation"].get("synthetic")),
            "asOf": ctx.get("asOf"), "tenantQueriesExecuted": 0, "flags": flags, "expansionRules": pending, "approvals": approvals, "blocked": blocked}
    if blocked:
        return {**base, "selected": [], "skipped": [], "summary": {"selected": 0, "note": "blocked before selection"}}

    done_variants = {e.get("variant") for e in ctx.get("evidence", []) if e.get("complete", True)}
    done_incomplete = {e.get("variant") for e in ctx.get("evidence", []) if not e.get("complete", True)}
    alert_intents = {a.get("intent") for a in ctx.get("alerts", [])}
    w = policy["selection"]["weights"]
    cands, skipped, out_of_scope = [], [], Counter()
    for cap in reg["capabilities"]:
        stage = want.get(cap["intent"])
        if not stage:
            out_of_scope["intent not used by this investigation type or not triggered"] += cap["queryCount"]
            continue
        if not cap["sourceResolved"]:
            skipped.append({"capabilityId": cap["capabilityId"], "variantId": None, "stage": stage, "queries": cap["queryCount"], "reason": "SOURCE_UNRESOLVED: the bucket has no source selector yet"})
            continue
        for v in cap["variants"]:
            row = {"capabilityId": cap["capabilityId"], "variantId": v["variantId"], "stage": stage, "queries": v["queryCount"]}
            if stage == "CONTEXT" and not cap["family"].startswith("HR"):
                skipped.append({**row, "reason": "CONTEXT_FAMILY: case context is taken from an HR source only"})
                continue
            if "INVESTIGATIVE" not in v["kinds"]:
                skipped.append({**row, "reason": "OPERATIONAL_ONLY: not an investigation pivot"})
                continue
            dec = v["review"]["decision"]
            if dec == "NEEDS_SPLIT":
                skipped.append({**row, "reason": "NEEDS_SPLIT: the reviewer found more than one question in this variant"})
                continue
            if dec == "NOT_REVIEWED" and v["cohesion"] == "HETEROGENEOUS":
                skipped.append({**row, "reason": "HETEROGENEOUS: its signature cannot tell its queries apart and no reviewer has"})
                continue
            if v["variantId"] in done_variants:
                skipped.append({**row, "reason": "EVIDENCE_ALREADY_COLLECTED: a complete result for this variant is in the context"})
                continue
            blockers = [d for d in cap["dependencies"] if "UNKNOWN" in d]
            if blockers and cap["family"].lower().startswith("github") and not (ctx.get("identity") or {}).get("githubLogin"):
                skipped.append({**row, "reason": "IDENTITY_UNMAPPED: needs the subject's GitHub login; the login to email map is UNKNOWN"})
                continue
            states = {f: feed_state(f, ctx, cap) for f in cap["requiredTelemetry"]["feeds"]}
            if states and all(s[0] == "DARK" for s in states.values()):
                skipped.append({**row, "reason": f"FEED_DARK: {sorted(states)} wrote no rows ({sorted({s[1] for s in states.values()})[0]})"})
                continue
            score = (w["intentFit"] if stage == "TRIAGE" else 3 if stage == "EXPANSION" else 1) + (w["alertFit"] if cap["intent"] in alert_intents else 0) \
                + (w["validationBonus"] if dec == "INTERCHANGEABLE_BY_PARAMETER" else 0) \
                + (w["fieldVerifiedBonus"] if str(v["fieldVerification"]).startswith("VERIFIED") else 0) \
                - w["costPenaltyPerClass"] * ["LOW", "MEDIUM", "HIGH"].index(v["cost"] if v["cost"] in ("LOW", "MEDIUM", "HIGH") else "MEDIUM") \
                - (w["stalePenalty"] if (cap["sourceFreshness"] or {}).get("status") == "STALE" else 0) + min(3, cap["queryCount"] // 10) * w["capabilityValue"]
            cands.append({"cap": cap, "v": v, "stage": stage, "score": score, "states": states, "resumed": v["variantId"] in done_incomplete})
    # Within a stage, take the best variant of each intent in turn (round robin) so one intent cannot use the whole allowance;
    # one variant per capability, source set and action; the rest are covered by it or overlap it.
    cands.sort(key=lambda c: (STAGE_ORDER[c["stage"]], -c["score"], cost_points(policy, c["v"]["cost"]), c["v"]["variantId"]))
    ordered = []
    for st in STAGE_ORDER:
        by_intent: dict[str, list] = defaultdict(list)
        for c in [x for x in cands if x["stage"] == st]:
            by_intent[c["cap"]["intent"]].append(c)
        queues = sorted(by_intent.values(), key=lambda q: (-q[0]["score"], q[0]["v"]["variantId"]))
        while any(queues):
            for q in queues:
                if q:
                    ordered.append(q.pop(0))
    taken: dict[tuple, str] = {}
    chosen = []
    budget = ctx.get("budget") or {}
    done_stage: Counter = Counter()
    spent_done = 0
    vindex = {v["variantId"]: (cap, v) for cap in reg["capabilities"] for v in cap["variants"]}
    for vid in sorted(done_variants):  # what already ran counts against the same stage, cost and overlap rules
        if vid in vindex:
            cap_d, v_d = vindex[vid]
            taken[variant_key(cap_d, v_d)] = vid
            done_stage[want.get(cap_d["intent"], "TRIAGE")] += 1
            spent_done += cost_points(policy, v_d["cost"])
    max_cost = budget.get("costPoints", policy["selection"]["costBudgetPoints"])
    max_total = budget.get("maxQueries", policy["selection"]["totalMax"])
    stage_cap = {**STAGE_CAP, "TRIAGE": budget.get("initialMax", policy["selection"]["initialMax"])}
    spent = spent_done
    for c in ordered:
        v, cap = c["v"], c["cap"]
        key = variant_key(cap, v)
        row = {"capabilityId": cap["capabilityId"], "variantId": v["variantId"], "stage": c["stage"], "queries": v["queryCount"]}
        if key in taken:
            skipped.append({**row, "reason": f"OVERLAPS_SELECTED: same capability, source and action as {taken[key]}", "coveredBy": taken[key]})
            continue
        pts = cost_points(policy, v["cost"])
        in_stage = len([x for x in chosen if x["stage"] == c["stage"]]) + done_stage[c["stage"]]
        if c["stage"] in stage_cap and in_stage >= stage_cap[c["stage"]]:
            skipped.append({**row, "reason": f"DEFERRED_STAGE_CAP: {c['stage'].lower()} is limited to {stage_cap[c['stage']]} variants; this one scored lower and can be added on request"})
            continue
        if len(chosen) + sum(done_stage.values()) >= max_total or spent + pts > max_cost:
            skipped.append({**row, "reason": f"BUDGET: {len(chosen) + sum(done_stage.values())} planned or done, {spent} of {max_cost} cost points used"})
            continue
        taken[key] = v["variantId"]
        spent += pts
        reasons = [f"intent {cap['intent']} is a {c['stage'].lower()} intent for {itype}"]
        if cap["intent"] in alert_intents:
            reasons.append("an existing alert points here (LEAD, not a finding)")
        if v["review"]["decision"] == "INTERCHANGEABLE_BY_PARAMETER":
            reasons.append("reviewer confirmed the variant is interchangeable by parameter")
        reasons.append(f"{v['queryCount']} library queries are covered by this one run form")
        rep = v["representative"]
        warn = [x for x in (lag_note(cap, ctx),) if x]
        warn += [f"{f}: freshness {s[0]} ({s[1]})" for f, s in c["states"].items() if s[0] in ("UNKNOWN",)]
        item = {"order": 0, "stage": c["stage"], "capabilityId": cap["capabilityId"], "intent": cap["intent"], "family": cap["family"], "variantId": v["variantId"], "name": v["name"] or cap["name"],
                "canonicalId": rep, "alsoCoveredQueries": v["queryCount"] - 1, "runForm": "PARAMETERIZE_REQUIRED" if v["requiresSubject"] else "AS_WRITTEN",
                "parameters": sorted(set(v["parameters"]) | {"time_range"}), "estimatedCostPoints": pts, "costClass": v["cost"], "score": c["score"],
                "reasons": reasons, "warnings": warn, "reRunOfIncomplete": c["resumed"],
                "dependsOn": sorted(flags) if c["stage"] == "EXPANSION" else [],
                "validation": {"variant": v["review"]["level"], "decision": v["review"]["decision"], "fieldVerification": v["fieldVerification"]},
                "alertingGuard": v["alertingGuard"], "requiresApproval": ["TENANT_QUERY_APPROVAL"] + (["COST_APPROVAL"] if v["cost"] == "HIGH" else [])
                + (["HR_DATA_AUTHORIZATION"] if cap["intent"] == "hr_context" else []) + (["CASE_AUTHORIZATION_FOR_SUBJECT"] if v["requiresSubject"] else [])}
        chosen.append(item)
    for i, it in enumerate(sorted(chosen, key=lambda x: (STAGE_ORDER[x["stage"]], -x["score"], x["variantId"])), 1):
        it["order"] = i
    chosen.sort(key=lambda x: x["order"])
    for it in chosen:
        for a in it["requiresApproval"]:
            if a not in {x["approval"] for x in approvals}:
                approvals.append({"approval": a, "why": {"COST_APPROVAL": "a HIGH-cost variant", "HR_DATA_AUTHORIZATION": "HR context is personal data",
                                                         "CASE_AUTHORIZATION_FOR_SUBJECT": "the run filters on a named subject"}.get(a, a)})
    relevant = sum(c["queryCount"] for c in reg["capabilities"] if c["intent"] in want and c["sourceResolved"])
    covered = sum(1 + it["alsoCoveredQueries"] for it in chosen)
    return {**base, "selected": chosen, "skipped": skipped, "outOfScopeQueries": dict(out_of_scope),
            "summary": {"selected": len(chosen), "alreadyCollected": sum(done_stage.values()), "estimatedCostPoints": spent - spent_done, "costBudget": max_cost, "byStage": dict(Counter(i["stage"] for i in chosen)),
                        "relevantQueriesInResolvedBuckets": relevant, "queriesRunAsWritten": len(chosen), "queriesCoveredBySelectedVariants": covered,
                        "skippedVariants": len(skipped), "skippedByReason": dict(Counter(s["reason"].split(":")[0] for s in skipped)),
                        "note": "coverage is by the registry's variant grouping (INFERRED for unreviewed variants), not by proof that two queries return the same rows"}}


def coverage_assessment(reg: dict, plan: dict, policy: dict) -> dict:
    """For every query the investigation type could use, where it went: selected, covered by a selected variant, not triggered, or
    skipped with a reason. Nothing is dropped silently: the totals must add up."""
    itype = plan["type"]
    spec = policy["investigationTypes"][itype]
    all_intents = set(spec["initialIntents"]) | {i for ex in spec.get("expansion", []) for i in ex["intents"]} | set(TIMELINE_INTENTS) | set(CONTEXT_INTENTS)
    triggered = {i for r in plan["expansionRules"] if r["status"] == "TRIGGERED" for i in r["intents"]}
    initial = set(spec["initialIntents"]) | set(CONTEXT_INTENTS)
    sel = {i["variantId"]: i for i in plan["selected"]}
    skip = {s["variantId"]: s for s in plan["skipped"] if s.get("variantId")}
    skip_cap = {s["capabilityId"]: s for s in plan["skipped"] if not s.get("variantId")}
    by: Counter = Counter()
    unresolved_examples = []
    total = 0
    for cap in reg["capabilities"]:
        if cap["intent"] not in all_intents:
            continue
        for v in cap["variants"]:
            n = v["queryCount"]
            total += n
            vid = v["variantId"]
            if vid in sel:
                by["SELECTED_VARIANT_QUERIES"] += n
            elif vid in skip:
                r = skip[vid]
                if r.get("coveredBy"):
                    by["COVERED_BY_SELECTED_VARIANT"] += n
                else:
                    by["SKIPPED:" + r["reason"].split(":")[0]] += n
                    if len(unresolved_examples) < 6 and not r["reason"].startswith("OVERLAPS"):
                        unresolved_examples.append({"variantId": vid, "queries": n, "reason": r["reason"]})
            elif cap["capabilityId"] in skip_cap:
                by["SKIPPED:SOURCE_UNRESOLVED"] += n
            elif cap["intent"] not in initial and cap["intent"] not in triggered and cap["intent"] not in (TIMELINE_INTENTS if plan["flags"] else []):
                by["NOT_TRIGGERED"] += n
            else:
                by["NOT_SELECTED_OTHER"] += n
    # coverage by question: every (intent, source family) pair the type could use is either planned, already collected, or carries a
    # recorded reason and a way to get it back. A pair is lost only if it vanishes without a reason.
    done = {e.get("variant") for e in plan.get("_evidence", [])}
    pairs: dict[tuple, Counter] = defaultdict(Counter)
    for cap in reg["capabilities"]:
        if cap["intent"] not in all_intents:
            continue
        for v in cap["variants"]:
            vid = v["variantId"]
            if vid in sel:
                st = "PLANNED"
            elif vid in done:
                st = "COLLECTED"
            elif vid in skip:
                st = skip[vid]["reason"].split(":")[0]
                st = "COVERED_BY_PLANNED" if skip[vid].get("coveredBy") else st
            elif cap["capabilityId"] in skip_cap:
                st = "SOURCE_UNRESOLVED"
            elif cap["intent"] not in initial and cap["intent"] not in triggered and cap["intent"] not in (TIMELINE_INTENTS if plan["flags"] else []):
                st = "NOT_TRIGGERED"
            else:
                st = "NOT_SELECTED_OTHER"
            pairs[(cap["intent"], cap["family"])][st] += 1
    good = ("PLANNED", "COLLECTED", "COVERED_BY_PLANNED")
    deferrable = ("DEFERRED_STAGE_CAP", "BUDGET", "NOT_TRIGGERED")
    rows = []
    for (intent, fam), c in sorted(pairs.items()):
        if any(c[k] for k in good):
            status = "COVERED"
        elif any(c[k] for k in deferrable):
            status = "DEFERRED_WITH_REASON"
        else:
            status = "BLOCKED:" + c.most_common(1)[0][0]
        rows.append({"intent": intent, "family": fam, "status": status, "variants": dict(c)})
    pair_counts = Counter(r["status"].split(":")[0] for r in rows)
    return {"relevantQueries": total, "disposition": dict(by), "adds_up": sum(by.values()) == total,
            "runAsWritten": len(plan["selected"]), "examplesNeedingFollowUp": unresolved_examples,
            "intentSourcePairs": {"total": len(rows), "byStatus": dict(pair_counts), "silentlyLost": sum(1 for r in rows if r["status"] == "NOT_SELECTED_OTHER"),
                                  "rows": rows}}


def build_record(plans: list[dict], ctx: dict) -> dict:
    """One consolidated record from the plan rounds and the supplied evidence. Findings keep the evidence label they were given;
    confidence and severity are separate fields; the record never states exfiltration."""
    ev = ctx.get("evidence", [])
    sections: dict[str, list] = defaultdict(list)
    for e in ev:
        phase = e.get("phase") or next((FLAG_PHASE[f] for f in e.get("flags", []) if f in FLAG_PHASE), None) or PHASE.get(e.get("intent"), "CONTEXT")
        sections[phase].append({"variant": e.get("variant"), "canonicalId": e.get("canonicalId"), "finding": e.get("finding"), "label": e.get("label", "OBSERVED"),
                                "rows": e.get("rows"), "complete": e.get("complete", True), "sensitivity": e.get("sensitivity"),
                                "attribution": e.get("attribution", "ACTOR_PRESENT_NOT_HUMAN_VERIFIED"), "confidence": e.get("confidence", "MEDIUM"),
                                "severity": e.get("severity", "UNSET")})
    sens = defaultdict(int)
    for items in sections.values():
        for f in items:
            if f["sensitivity"]:
                sens[f["sensitivity"]] += f["rows"] or 0
    last = plans[-1]
    fam_of = {s_.get("capabilityId"): s_.get("capabilityId", "").split(".")[0] for s_ in last["skipped"]}
    agg: dict[tuple, dict] = {}
    for s_ in last["skipped"]:
        code = s_["reason"].split(":")[0]
        if code in ("FEED_DARK", "IDENTITY_UNMAPPED", "SOURCE_UNRESOLVED"):
            g = agg.setdefault((code, fam_of[s_["capabilityId"]]), {"gap": code, "source": fam_of[s_["capabilityId"]], "reason": s_["reason"], "variants": 0, "queries": 0})
            g["variants"] += 1
            g["queries"] += s_["queries"]
    gaps = sorted(agg.values(), key=lambda g: (-g["queries"], g["gap"], g["source"]))
    gaps += [{"gap": "INCOMPLETE_RESULT", "source": e.get("variant"), "reason": "row cap or window hit: re-run narrowed before relying on it", "variants": 1, "queries": None}
             for e in ev if not e.get("complete", True) and not any(x.get("variant") == e.get("variant") and x.get("complete", True) for x in ev)]
    return {"schema": "dl-investigation-record/1", "investigationId": last["investigationId"], "type": last["type"], "synthetic": last["synthetic"],
            "sections": {k: sections.get(k, []) for k in ("CONTEXT", "COLLECTION", "STAGING", "POTENTIAL_TRANSFER")},
            "sensitivityKeptApart": dict(sens), "coverageGaps": gaps,
            "executed": {"rounds": len(plans), "distinctVariantsPlanned": len({i["variantId"] for p in plans for i in p["selected"]}), "tenantQueriesExecuted": 0},
            "limits": ["A download, an upload or a share does not show exfiltration; POST/PUT and temporal proximity do not either.",
                       "Actor presence is not human attribution: app-mediated and human activity stay separate.",
                       "Missing EDR data is not evidence of an unmanaged device.",
                       "Results below a row cap or inside an ingestion-lag window are incomplete and are labelled so.",
                       "Confidence is how well the evidence supports the finding; severity is how much it matters. They are separate fields."],
            "disposition": "PENDING_ANALYST_DISPOSITION"}


# ---------------------------------------------------------------------------------------------------------------------------------
# Investigation-aware selector (context schema 2)
# ---------------------------------------------------------------------------------------------------------------------------------
CONTEXT_SCHEMA_2 = "dl-investigation-context/2"
PLAN_SCHEMA_2 = "dl-investigation-plan/2"
RECORD_SCHEMA_2 = "dl-investigation-record/2"
STAGE2 = {"CONTEXT": 0, "INITIAL": 1, "PIVOT": 2, "EXPANSION": 3, "TIMELINE": 4}
EXCLUSION_RANK = ["SOURCE_UNRESOLVED", "SOURCE_MISMATCH", "BROAD_MULTI_SOURCE", "ACTION_MISMATCH", "SENSITIVITY_NOT_IN_VARIANT", "SENSITIVITY_RESTRICTED_VARIANT", "SHAPE_NOT_SUBJECT_LISTING",
                  "NOT_INVESTIGATIVE", "NEEDS_SPLIT", "UNREVIEWED_HETEROGENEOUS", "NOT_SUBJECT_SCOPED"]


def _user_field(fields: list[str], subject_kind: str) -> bool:
    import re
    rx = r"(endpoint|hostname|agent|device|src\.process\.user|username)" if subject_kind == "ENDPOINT" else r"(actor|user|email|login|owner|principal)"
    return any(re.search(rx, f.lower()) for f in fields)


def variant_feeds(v: dict) -> list[str]:
    return [f.lower() for f in v["signature"]["source"].get("serverhost", [])]


def subject_tier(v: dict, subject_kind: str) -> str:
    """BOUND: the text carries the subject filter. FILTERABLE: org-wide text with a per-user field, usable only after a reviewed filter is
    added. ORG_WIDE: returns other people's rows and is never used for a person-subject investigation."""
    import re
    if v["requiresSubject"] or (v["review"]["decision"] != "NOT_REVIEWED" and any(re.match(r"(actor|employee|user|email|subject|account)", p) for p in v.get("parameters", []))):
        return "BOUND"   # the text carries it, or a reviewer named a subject parameter for this variant
    return "FILTERABLE" if _user_field(v.get("requiredFields", []), subject_kind) else "ORG_WIDE"


def restricted_to_labels(v: dict, spec: dict) -> bool:
    """True if the variant filters on a literal sensitivity label: it sees only labelled documents, so it cannot stand for the general behaviour."""
    return any(t in spec["matching"]["sensitiveLabels"] for t in v["signature"]["sensitivity"])


def match_variant(b: dict, cap: dict, v: dict, spec: dict, subject_kind: str) -> tuple[str | None, dict]:
    """(exclusion reason or None, facts). The order is fixed so the funnel is reproducible: the first reason that applies is reported."""
    m = spec["matching"]
    src = spec["sources"][b["source"]]
    sg = v["signature"]
    info: dict = {"tier": None, "actionMatch": None}
    if not cap["sourceResolved"]:
        return "SOURCE_UNRESOLVED", info
    feeds = variant_feeds(v)
    if src.get("edr"):
        ok = "edr_fields" in sg["source"] or cap["family"] == "SentinelOne EDR/Console"
    elif src.get("families"):
        ok = cap["family"] in src["families"]
    else:
        ok = bool(set(feeds) & set(src["feeds"]))
    if not ok:
        return "SOURCE_MISMATCH", info
    if not src.get("edr") and len(feeds) > m["maxFeedBreadth"]:
        return "BROAD_MULTI_SOURCE", info
    if b.get("actions"):
        va = set(sg["actions"])
        if va and not va & set(b["actions"]):
            return "ACTION_MISMATCH", info
        info["actionMatch"] = "MATCH" if va else "UNCONSTRAINED"
    if b.get("sensitivity") == "REQUIRED" and not sg["sensitivity"]:
        return "SENSITIVITY_NOT_IN_VARIANT", info
    if not b.get("sensitivity") and restricted_to_labels(v, spec):
        return "SENSITIVITY_RESTRICTED_VARIANT", info
    if sg["shape"] not in m["allowedShapes"]:
        return "SHAPE_NOT_SUBJECT_LISTING", info
    if "INVESTIGATIVE" not in v["kinds"]:
        return "NOT_INVESTIGATIVE", info
    dec = v["review"]["decision"]
    if dec == "NEEDS_SPLIT":
        return "NEEDS_SPLIT", info
    if dec == "NOT_REVIEWED" and v["cohesion"] == "HETEROGENEOUS":
        return "UNREVIEWED_HETEROGENEOUS", info
    info["tier"] = subject_tier(v, subject_kind)
    if info["tier"] == "ORG_WIDE":
        return "NOT_SUBJECT_SCOPED", info
    return None, info


def rank_variant(v: dict, info: dict, policy: dict, lead: bool, stale: bool) -> int:
    w = policy["selection"]["weights"]
    sc = 6 if info["tier"] == "BOUND" else 0
    sc += 3 if info["actionMatch"] == "MATCH" else 0
    sc += w["validationBonus"] if v["review"]["decision"] == "INTERCHANGEABLE_BY_PARAMETER" else (1 if v["review"]["decision"] == "KEEP_SEPARATE" else 0)
    sc += 1 if v["cohesion"] in ("SINGLE", "COHESIVE") else 0
    sc += w["fieldVerifiedBonus"] if str(v["fieldVerification"]).startswith("VERIFIED") else 0
    sc -= max(0, len(variant_feeds(v)) - 1)
    sc -= w["costPenaltyPerClass"] * ["LOW", "MEDIUM", "HIGH"].index(v["cost"] if v["cost"] in ("LOW", "MEDIUM", "HIGH") else "MEDIUM")
    sc += min(3, v["queryCount"] // 10) * w["capabilityValue"]
    sc += w["alertFit"] if lead else 0
    sc -= w["stalePenalty"] if stale else 0
    return sc


def _get(d, path: str):
    for k in path.split("."):
        if not isinstance(d, dict) or k not in d:
            return None
        d = d[k]
    return d


def validate_context2(ctx: dict, spec: dict) -> dict:
    """status OK | NEEDS_CONTEXT | UNSUPPORTED_TYPE, with the missing paths. A synthetic investigation does not need a case id."""
    itype = (ctx.get("investigation") or {}).get("type")
    if ctx.get("schema") != CONTEXT_SCHEMA_2:
        return {"status": "NEEDS_CONTEXT", "missing": [f"schema must be {CONTEXT_SCHEMA_2}"]}
    if itype not in spec["types"]:
        return {"status": "UNSUPPORTED_TYPE", "missing": [f"{itype} is not one of {sorted(spec['types'])}"]}
    missing = []
    for path in spec["types"][itype]["requiredContext"]:
        if path == "authorization.caseId" and ctx["investigation"].get("synthetic") is True:
            continue
        if path == "alerts":
            if not ctx.get("alerts"):
                missing.append("alerts: at least one alert is needed to start from an alert")
            continue
        if path.startswith("identity."):
            key = path.split(".", 1)[1]
            if not _get(ctx, "identity.aliases." + key + ".value"):
                missing.append(f"{path}: no alias recorded (identity.aliases.{key}.value)")
            continue
        if _get(ctx, path) in (None, "", []):
            missing.append(path)
    return {"status": "NEEDS_CONTEXT" if missing else "OK", "missing": missing}


def telemetry_state(src_key: str, spec: dict, ctx: dict, itype: str, feeds_live: dict) -> dict:
    """LIVE, DELAYED, DARK or UNKNOWN for one source, from the context first, then the registry's 24-hour snapshot."""
    t = (ctx.get("telemetry") or {}).get(src_key) or {}
    maxlag = ((spec["types"][itype].get("freshness") or {}).get(src_key) or {}).get("maxLagSeconds")
    if t:
        st = t.get("status", "UNKNOWN")
        if st == "LIVE" and maxlag and t.get("lagSeconds") and t["lagSeconds"] > maxlag:
            st = "DELAYED"
        return {"status": st, "basis": "context", "lagSeconds": t.get("lagSeconds"), "maxLagSeconds": maxlag, "note": t.get("note")}
    live = [feeds_live.get(f, "UNMEASURED") for f in spec["sources"][src_key]["feeds"]]
    if "LIVE" in live:
        return {"status": "LIVE", "basis": "registry 24 h snapshot", "lagSeconds": None, "maxLagSeconds": maxlag, "note": None}
    if live and all(x == "NO_ROWS_24H" for x in live):
        return {"status": "DARK", "basis": "registry 24 h snapshot", "lagSeconds": None, "maxLagSeconds": maxlag, "note": None}
    return {"status": "UNKNOWN", "basis": "no measurement", "lagSeconds": None, "maxLagSeconds": maxlag, "note": None}


def slices(window: dict, days: int = 7) -> list[dict]:
    from datetime import timedelta
    try:
        a, z = date.fromisoformat(window["start"][:10]), date.fromisoformat(window["end"][:10])
    except (KeyError, ValueError, TypeError):
        return []
    out = []
    while a <= z:
        e = min(a + timedelta(days=days - 1), z)
        out.append({"start": a.isoformat(), "end": e.isoformat()})
        a = e + timedelta(days=1)
    return out


def identity_state(src_key: str, spec: dict, ctx: dict) -> tuple[str, str | None]:
    key = spec["sources"][src_key]["identity"]
    req = spec["identityRequirements"][key]
    if key == "email":
        return ("OK", None) if (ctx.get("subject") or {}).get("id") else ("IDENTITY_UNMAPPED", "no subject id")
    al = ((ctx.get("identity") or {}).get("aliases") or {}).get(key) or {}
    if not al.get("value"):
        return "IDENTITY_UNMAPPED", f"no {key} alias recorded: {req.get('why', '')}".strip()
    if req["min"] == "VERIFIED" and al.get("status") != "VERIFIED":
        return "IDENTITY_UNVERIFIED", f"the {key} alias is {al.get('status', 'UNKNOWN')} and this source needs a VERIFIED one: {req.get('why', '')}".strip()
    return ("OK" if al.get("status") == "VERIFIED" else "OK_UNVERIFIED"), None


def canonical_to_variant(reg: dict) -> dict[str, str]:
    return {im["canonicalId"]: v["variantId"] for cap in reg["capabilities"] for v in cap["variants"] for im in v.get("implementations", [])}


def authorization_gate(ctx: dict, itype_spec: dict, itype: str) -> tuple[list[str], list[str], str]:
    blocked, extra = [], []
    auth = ctx.get("authorization") or {}
    mon = (ctx.get("subject") or {}).get("monitoredUser", "UNKNOWN")
    rule = itype_spec["authorization"]["monitoredUser"]
    state = "NOT_APPLICABLE"
    if rule == "REQUIRED" or (rule == "IF_SUBJECT_MONITORED" and mon is True):
        state = "AUTHORIZED" if auth.get("monitoredUserAuthorized") else "MISSING"
        if state == "MISSING":
            blocked.append("monitored-user review needs explicit case authorization: none recorded; nothing is selected")
    elif rule == "IF_SUBJECT_MONITORED" and mon == "UNKNOWN":
        state = "STATUS_UNKNOWN"
        extra.append("MONITORED_USER_STATUS_CHECK")
    if auth.get("expires") and ctx.get("asOf") and str(auth["expires"]) < str(ctx["asOf"]):
        blocked.append(f"case authorization expired {auth['expires']}")
    if auth.get("scope") and itype not in auth["scope"]:
        blocked.append(f"case authorization scope {auth['scope']} does not include {itype}")
    return blocked, extra, state


def _no_plan(base: dict, status: str, blocked: list, needs: list, approvals: list, note: str, mon: str | None = None) -> dict:
    return {**base, "status": status, "blocked": blocked, "needs": needs, "selected": [], "behaviors": [], "ruleTrace": [], "approvals": approvals, "monitoredUser": mon, "summary": {"selected": 0, "note": note}}


def select2(reg: dict, ctx: dict, policy: dict, spec: dict | None = None) -> dict:
    spec = spec or X.load_types()
    inv = ctx.get("investigation") or {}
    itype = inv.get("type")
    base = {"schema": PLAN_SCHEMA_2, "investigationId": inv.get("id"), "type": itype, "synthetic": bool(inv.get("synthetic")), "asOf": ctx.get("asOf"), "tenantQueriesExecuted": 0, "typesSchema": spec["schema"]}
    v0 = validate_context2(ctx, spec)
    approvals = [{"approval": "TENANT_QUERY_APPROVAL", "why": "this selector executes nothing; every selected query needs a recorded approval before a tenant run"}]
    if v0["status"] != "OK":
        return _no_plan(base, v0["status"], [], v0["missing"], approvals, "no plan: " + "; ".join(v0["missing"]))
    ts = spec["types"][itype]
    blocked, approvals_extra, mon_state = authorization_gate(ctx, ts, itype)
    for a in approvals_extra:
        approvals.append({"approval": a, "why": "no monitored-user lookup is connected: the subject's monitored status is UNKNOWN and is not assumed either way"})
    if blocked:
        return _no_plan(base, "BLOCKED", blocked, [], approvals, "blocked before selection", mon_state)
    records = json.loads(json.dumps(ctx.get("evidence", [])))
    bad = [f"evidence[{i}]: {e}" for i, rec in enumerate(records) for e in X.check_evidence(rec, spec["observationVocabulary"])]
    if bad:
        return _no_plan(base, "INVALID_EVIDENCE", bad, [], approvals, "evidence records failed validation", mon_state)

    alerts = ctx.get("alerts", [])
    alert_b = {b for a in alerts for b in X.alert_behaviors(a, spec)}
    c2v = canonical_to_variant(reg)
    live: dict = {}
    for cap in reg["capabilities"]:
        live.update(cap["requiredTelemetry"]["liveness"])
    subject_kind = "ENDPOINT" if ts["subject"] == "ENDPOINT" else "PERSON"
    tele = {k: telemetry_state(k, spec, ctx, itype, live) for k in spec["sources"]}
    dark = {k for k, t in tele.items() if t["status"] == "DARK"}

    init = [b for b in ts["initial"] if b != "FROM_ALERTS"] + ([b for a in alerts for b in X.alert_behaviors(a, spec)] if "FROM_ALERTS" in ts["initial"] else [])
    # the funnel over the whole registry, for every behaviour this type could ever use
    all_b = set(ts["context"]) | set(init) | set(ts["pivots"]) | set(ts["timeline"]) | {x for rid in ts["expansion"] for x in spec["rules"][rid]["select"] + (spec["rules"][rid]["when"].get("behaviorAny") or [spec["rules"][rid]["when"]["behavior"]])} | alert_b
    intents_all = {i for b in all_b for i in spec["behaviors"][b]["intents"]}
    total_q = sum(c["queryCount"] for c in reg["capabilities"])
    funnel = {"registered": total_q, "intentRelevant": 0, "sourceMatched": 0, "behaviourMatched": 0, "subjectScopedEligible": 0}
    vdisp: dict[str, str] = {}
    elig_beh: dict[str, set] = defaultdict(set)
    eligible: dict[str, list] = defaultdict(list)
    excluded_by: dict[str, Counter] = defaultdict(Counter)
    for cap in reg["capabilities"]:
        for vv in cap["variants"]:
            n = vv["queryCount"]
            if cap["intent"] not in intents_all:
                vdisp[vv["variantId"]] = "OUT_OF_SCOPE_INTENT"
                continue
            funnel["intentRelevant"] += n
            reach = -1
            for b in sorted(all_b):
                bd = spec["behaviors"][b]
                if cap["intent"] not in bd["intents"]:
                    continue
                why, info = match_variant(bd, cap, vv, spec, subject_kind)
                if why:
                    excluded_by[b][why] += n
                    reach = max(reach, EXCLUSION_RANK.index(why))
                else:
                    eligible[b].append((cap, vv, info))
                    elig_beh[vv["variantId"]].add(b)
            if elig_beh.get(vv["variantId"]):
                vdisp[vv["variantId"]] = "ELIGIBLE"
                funnel["sourceMatched"] += n
                funnel["behaviourMatched"] += n
                funnel["subjectScopedEligible"] += n
            else:
                vdisp[vv["variantId"]] = "NARROWED_OUT:" + EXCLUSION_RANK[max(reach, 0)]
                if reach >= EXCLUSION_RANK.index("ACTION_MISMATCH"):
                    funnel["sourceMatched"] += n
                if reach >= EXCLUSION_RANK.index("NOT_SUBJECT_SCOPED"):
                    funnel["behaviourMatched"] += n
    # evidence is attributed to its planned behaviours plus the behaviours its variant is eligible for. A variant restricted to sensitivity labels
    # stands only for the sensitive behaviour, never for the general one. Evidence for a variant no behaviour accepts is listed and never used.
    vmap = {vv["variantId"]: vv for cap in reg["capabilities"] for vv in cap["variants"]}
    unattributed = []
    for rec in records:
        q = rec.get("queryRef") or {}
        vid = q.get("variantId") or c2v.get(q.get("canonicalId"))
        vv = vmap.get(vid)
        inferred = {b for b in elig_beh.get(vid, ()) if vv and (not restricted_to_labels(vv, spec) or spec["behaviors"][b].get("sensitivity") in ("REQUIRED", "ANY"))}
        both = sorted(set(X.evidence_behaviors(rec)) | inferred)
        if both:
            rec["behaviors"] = both
            rec.pop("behavior", None)
        else:
            unattributed.append({"canonicalId": q.get("canonicalId"), "variantId": q.get("variantId"), "reason": "no behaviour of this investigation type accepts this query"})
    fx = X.facts(records, ctx.get("window"))
    rules = X.evaluate_rules(spec, itype, fx, alerts, True, dark)
    triggered = [r for r in rules if r["status"] == "TRIGGERED"]
    # behaviours in scope this round, in a fixed order
    scope: dict[str, dict] = {}

    def add(bid, stage, how):
        if bid not in scope:
            scope[bid] = {"stage": stage, "selectedBy": [how]}
        elif how.get("rule") and not any(h.get("rule") == how["rule"] for h in scope[bid]["selectedBy"]):
            scope[bid]["selectedBy"].append(how)

    for b in ts["context"]:
        add(b, "CONTEXT", {"kind": "CONTEXT", "why": "case context"})
    for b in init:
        add(b, "INITIAL", {"kind": "MANDATORY_INITIAL_CHECK", "why": f"mandatory first check for {itype}" + ("; an alert points here (a lead, not evidence)" if b in alert_b else "")})
    for b in ts["pivots"]:
        if b in (inv.get("pivots") or []):
            add(b, "PIVOT", {"kind": "ANALYST_REQUESTED_PIVOT", "why": "the analyst asked for this pivot"})
    for r in triggered:
        for b in r["selects"]:
            add(b, "EXPANSION", {"kind": "EVIDENCE_EXPANSION", "rule": r["rule"], "ruleLabel": r["label"], "basis": r["basis"], "triggeredBy": r["evidence"], "claim": r["claim"]})
    if triggered:   # corroborating context is added only once a finding has justified expanding
        for b in ts["timeline"]:
            add(b, "TIMELINE", {"kind": "CORROBORATION", "why": "something was collected, so corroborating context is added"})
    declared = {b: i for i, b in reversed(list(enumerate(ts["context"] + init + ts["pivots"] + [x for r in triggered for x in r["selects"]] + ts["timeline"])))}
    order = sorted(scope, key=lambda b: (STAGE2[scope[b]["stage"]], declared.get(b, 99)))

    vstate = {vid: X.variant_state(recs, ctx.get("window")) for vid, recs in X.by_variant([{**r, "queryRef": {**(r.get("queryRef") or {}), "variantId": (r.get("queryRef") or {}).get("variantId") or c2v.get((r.get("queryRef") or {}).get("canonicalId"))}} for r in records]).items()}
    done_exec = {vid: st for vid, st in vstate.items() if st["executed"]}
    failed_count: Counter = Counter({vid: st["failed"] for vid, st in vstate.items() if st["failed"]})

    budget = {**ts["budget"], **(ctx.get("budget") or {})}
    max_cost, max_q = budget.get("costPoints", policy["selection"]["costBudgetPoints"]), budget.get("maxQueries", policy["selection"]["totalMax"])
    spent = 0
    chosen: list[dict] = []
    by_vid: dict[str, dict] = {}
    taken: dict[tuple, str] = {}
    beh_status: list[dict] = []
    hr_ok = (ctx.get("authorization") or {}).get("hrAuthorized", False) or not ts["authorization"]["hrData"]
    win = ctx.get("window") or {}
    subj = (ctx.get("subject") or {}).get("id") or ((ctx.get("identity") or {}).get("aliases") or {}).get("endpoint", {}).get("value")

    def status(b, st, why=None, **kw):
        beh_status.append({"behavior": b, "label": spec["behaviors"][b]["label"], "stage": scope[b]["stage"], "status": st, "reason": why, **kw})

    for b in order:
        bd, sk = spec["behaviors"][b], scope[b]
        srcs = bd["source"]
        have = fx.get(b)
        if have and have["executed"] and have["complete"]:
            status(b, "COLLECTED", f"{have['rows']} rows already collected; a repeat would add nothing", rows=have["rows"])
            continue
        if bd["phase"] == "CONTEXT" and not hr_ok:
            status(b, "BLOCKED:HR_NOT_AUTHORIZED", "HR data needs its own authorization (authorization.hrAuthorized)")
            continue
        ident, ident_why = identity_state(srcs, spec, ctx)
        if ident in ("IDENTITY_UNMAPPED", "IDENTITY_UNVERIFIED"):
            status(b, "BLOCKED:" + ident, ident_why)
            continue
        st = tele[srcs]
        if st["status"] == "DARK":
            status(b, "BLOCKED:FEED_DARK", f"{spec['sources'][srcs]['label']} wrote no rows ({st['basis']})" + (f": {st['note']}" if st["note"] else ""))
            continue
        el = [(rank_variant(vv, info, policy, b in alert_b, (cap.get("sourceFreshness") or {}).get("status") == "STALE"), cap, vv, info) for cap, vv, info in eligible.get(b, [])]
        el.sort(key=lambda t: (-t[0], cost_points(policy, t[2]["cost"]), t[2]["variantId"]))
        if not el:
            top = excluded_by[b].most_common(3)
            status(b, "GAP:NO_ELIGIBLE_VARIANT", "no registry variant passes the source, action, sensitivity and subject-scope requirements: " + ", ".join(f"{k} ({n} queries)" for k, n in top), excludedBy=dict(excluded_by[b]))
            continue
        pick = None
        for sc, cap, vv, info in el:   # a variant with an incomplete result is re-run narrowed instead of choosing another
            stv = done_exec.get(vv["variantId"])
            if stv and not stv["complete"]:
                pick = (sc, cap, vv, info, "RERUN_NARROWED")
                break
        if pick is None:
            sc, cap, vv, info = el[0]
            if failed_count[vv["variantId"]] >= 2:
                status(b, "BLOCKED:REPEATED_FAILURE", f"{vv['variantId']} failed or timed out {failed_count[vv['variantId']]} times; try an alternate or check the feed", alternates=[x[2]["representative"] for x in el[1:4]])
                continue
            pick = (sc, cap, vv, info, "RETRY_AFTER_FAILURE" if failed_count[vv["variantId"]] else None)
        sc, cap, vv, info, again = pick
        key = variant_key(cap, vv)
        alt = [x[2]["representative"] for x in el if x[2]["variantId"] != vv["variantId"]][:3]
        share = by_vid.get(vv["variantId"]) or (by_vid.get(taken[key]) if key in taken else None)
        if share is not None:
            share["behaviors"].append(b)
            share["selectedBy"] += [h for h in sk["selectedBy"] if h not in share["selectedBy"]]
            status(b, "COVERED_BY_PLANNED", f"the same query ({share['variantId']}) answers this behaviour too", variant=share["variantId"])
            continue
        pts = cost_points(policy, vv["cost"])
        if len(chosen) >= max_q or spent + pts > max_cost:
            status(b, "DEFERRED:BUDGET", f"{len(chosen)} planned, {spent} of {max_cost} cost points used; can be added on request", variant=vv["variantId"])
            continue
        spent += pts
        taken[key] = vv["variantId"]
        warn = []
        lab = spec["sources"][srcs]["label"]
        if st["status"] == "DELAYED":
            warn.append(f"{lab} is DELAYED ({st['lagSeconds']} s, expected under {st['maxLagSeconds']} s): results are incomplete until it catches up")
        if st["status"] == "UNKNOWN":
            warn.append(f"{lab} freshness is UNKNOWN: no measurement; an empty result would not be evidence of absence")
        if ident == "OK_UNVERIFIED":
            warn.append(f"the {spec['sources'][srcs]['identity']} alias is UNVERIFIED")
        if bd.get("timing"):
            warn.append(bd["timing"])
        mx = st["maxLagSeconds"]
        if mx and win.get("end") and ctx.get("asOf"):
            try:
                if (date.fromisoformat(ctx["asOf"][:10]) - date.fromisoformat(win["end"][:10])).days * 86400 <= mx:
                    warn.append(f"the window ends within the {lab} ingestion lag (p99 up to {mx} s): the newest events may not be ingested yet; re-check later")
            except ValueError:
                pass
        if info["tier"] == "FILTERABLE":
            warn.append("the original text has no subject filter: a reviewed subject filter must be added before it runs (the original text is not changed)")
        if info["actionMatch"] == "UNCONSTRAINED":
            warn.append("the variant names no action literal, so it may include actions outside this behaviour")
        if bd.get("matchBasis"):
            warn.append(bd["matchBasis"])
        reqs = ["TENANT_QUERY_APPROVAL"] + (["COST_APPROVAL"] if vv["cost"] == "HIGH" else []) + (["HR_DATA_AUTHORIZATION"] if bd["phase"] == "CONTEXT" else []) \
            + ["CASE_AUTHORIZATION_FOR_SUBJECT"] + (["QUERY_ADAPTATION_REVIEW"] if info["tier"] == "FILTERABLE" else []) + approvals_extra
        it = {"order": 0, "stage": sk["stage"], "behaviors": [b], "capabilityId": cap["capabilityId"], "intent": cap["intent"], "family": cap["family"], "variantId": vv["variantId"],
              "title": vv["name"] or f"{bd['label']} ({cap['family']})", "canonicalId": vv["representative"],
              "alsoCoveredCanonicalIds": [im["canonicalId"] for im in vv.get("implementations", []) if im["canonicalId"] != vv["representative"]][:8], "alsoCoveredQueries": vv["queryCount"] - 1, "presetCount": vv.get("presetCount"),
              "alternates": alt, "runForm": {"BOUND": "PARAMETERIZE_SUBJECT", "FILTERABLE": "ADAPT_SUBJECT_FILTER_REVIEW_REQUIRED"}[info["tier"]],
              "requiredParameters": {"subject": {"kind": "endpoint" if subject_kind == "ENDPOINT" else "email", "value": subj}, "time_range": {"start": win.get("start"), "end": win.get("end"), "slices7d": (done_exec.get(vv["variantId"]) or {}).get("remainingSlices") or slices(win)},
                                     "names": sorted(set(vv["parameters"]) | {"time_range"})},
              "estimatedCostPoints": pts, "costClass": vv["cost"], "score": sc, "selectedBy": list(sk["selectedBy"]), "reRun": again, "warnings": warn,
              "sourceVerification": {"source": srcs, "feeds": variant_feeds(vv), "feedStatus": st["status"], "feedBasis": st["basis"], "identity": ident, "fieldVerification": vv["fieldVerification"], "requiredFields": vv.get("requiredFields", [])},
              "authorization": {"case": "SATISFIED_BY_CONTEXT" if (ctx.get("authorization") or {}).get("caseId") or inv.get("synthetic") else "MISSING", "monitoredUser": mon_state, "requiresApproval": reqs},
              "expectedEvidence": {"phase": bd["phase"], "shows": bd["shows"], "doesNotShow": bd["doesNotShow"]},
              "validation": {"variant": vv["review"]["level"], "decision": vv["review"]["decision"], "cohesion": vv["cohesion"]}, "alertingGuard": vv["alertingGuard"],
              "existingMonitorLeads": dict(cap["existingCoverage"].get("monitorLeadsFromQueries") or {}), "execution": {"status": "PLANNED", "completeness": None, "checked": False}}
        chosen.append(it)
        by_vid[vv["variantId"]] = it
        status(b, "PLANNED", None, variant=vv["variantId"], alternates=alt)
    for i, it in enumerate(sorted(chosen, key=lambda x: (STAGE2[x["stage"]], declared.get(x["behaviors"][0], 99), x["variantId"])), 1):
        it["order"] = i
    chosen.sort(key=lambda x: x["order"])
    why_text = {"COST_APPROVAL": "a HIGH-cost variant", "HR_DATA_AUTHORIZATION": "HR context is personal data", "CASE_AUTHORIZATION_FOR_SUBJECT": "the run filters on a named subject", "QUERY_ADAPTATION_REVIEW": "the original query has no subject filter"}
    for it in chosen:
        for a in it["authorization"]["requiresApproval"]:
            if a not in {x["approval"] for x in approvals}:
                approvals.append({"approval": a, "why": why_text.get(a, a)})

    # accounting: where every registered query went
    final: Counter = Counter()
    stat = {s["behavior"]: s["status"] for s in beh_status}
    for cap in reg["capabilities"]:
        for vv in cap["variants"]:
            n, vid = vv["queryCount"], vv["variantId"]
            if vid in by_vid:
                final["PLANNED_REPRESENTATIVE"] += 1
                final["COVERED_BY_PLANNED_VARIANT"] += n - 1
            elif vid in done_exec:
                final["COLLECTED"] += n
            elif vdisp.get(vid) == "ELIGIBLE":
                sts = [stat[b] for b in elig_beh[vid] if b in stat]
                if not sts:
                    final["NOT_TRIGGERED"] += n
                elif any(s in ("PLANNED", "COVERED_BY_PLANNED", "COLLECTED") for s in sts):
                    final["ALTERNATE_FOR_PLANNED_BEHAVIOUR"] += n
                else:
                    final[sorted(sts)[0]] += n
            else:
                final[vdisp.get(vid) or "UNACCOUNTED"] += n
    needed = {spec["behaviors"][b]["source"] for b in all_b}
    return {**base, "status": "OK", "blocked": [], "needs": [], "monitoredUser": mon_state, "approvals": approvals, "selected": chosen, "behaviors": beh_status, "ruleTrace": rules,
            "telemetry": {k: t for k, t in tele.items() if k in needed},
            "availablePivots": [{"behavior": b, "label": spec["behaviors"][b]["label"]} for b in ts["pivots"] if b not in scope],
            "poolFunnel": funnel, "accounting": {"byDisposition": dict(final), "total": sum(final.values()), "registered": total_q, "adds_up": sum(final.values()) == total_q},
            "ledger": X.ledger(chosen, records, ctx.get("window")), "unattributedEvidence": unattributed,
            "summary": {"selected": len(chosen), "estimatedCostPoints": spent, "costBudget": max_cost, "byStage": dict(Counter(i["stage"] for i in chosen)),
                        "behaviorStatus": dict(Counter(s["status"].split(":")[0] for s in beh_status)), "queriesRunAsWritten": len(chosen),
                        "queriesCoveredBySelectedVariants": sum(i["alsoCoveredQueries"] for i in chosen), "rulesTriggered": [r["rule"] for r in triggered],
                        "note": "behaviour matching is structural (source, action, sensitivity, subject scope); unreviewed variants are INFERRED, not proven equivalent"}}


def select(reg: dict, ctx: dict, policy: dict, spec: dict | None = None) -> dict:
    if ctx.get("schema") == CONTEXT_SCHEMA_2:
        return select2(reg, ctx, policy, spec)
    return select_v1(reg, ctx, policy)


def build_record2(plans: list[dict], ctx: dict, spec: dict) -> dict:
    """What was planned and never run, what was executed, what it showed and what is unknown. A source is listed as checked only when an
    EXECUTED record exists for it. Confidence and severity are separate fields; the record never states exfiltration."""
    ev = ctx.get("evidence", [])
    last = plans[-1]
    sections: dict[str, list] = defaultdict(list)
    for rec in ev:
        q = rec.get("queryRef") or {}
        if (rec.get("execution") or {}).get("status") != "EXECUTED":
            continue
        for b in X.evidence_behaviors(rec) or ["UNKNOWN"]:
            sections[(spec["behaviors"].get(b) or {}).get("phase", "CONTEXT")].append(
                {"behavior": b, "variantId": q.get("variantId"), "canonicalId": q.get("canonicalId"), "finding": rec.get("finding"), "label": rec.get("label", "OBSERVED"), "rows": rec.get("rows"),
                 "complete": X.is_complete(rec), "labels": rec.get("labels") or {}, "confidence": rec.get("confidence", "MEDIUM"), "severity": rec.get("severity", "UNSET"),
                 "attribution": rec.get("attribution", "ACTOR_PRESENT_NOT_HUMAN_VERIFIED")})
    items = {it["variantId"]: it for p in plans for it in p["selected"]}
    qledger = []
    for vid, it in items.items():
        rec = next((r for r in ev if (r.get("queryRef") or {}).get("variantId") == vid), None)
        qledger.append({"variantId": vid, "canonicalId": it["canonicalId"], "capabilityId": it["capabilityId"], "behaviors": it["behaviors"],
                        "whySelected": [h.get("rule") or h["kind"] for h in it["selectedBy"]], "requiredParameters": it["requiredParameters"]["names"], "sourceVerification": it["sourceVerification"],
                        "authorization": {"monitoredUser": it["authorization"]["monitoredUser"], "case": it["authorization"]["case"]}, "expectedEvidence": it["expectedEvidence"]["shows"],
                        "executionStatus": ((rec or {}).get("execution") or {}).get("status", "PLANNED"), "completeness": (rec or {}).get("completeness"),
                        "originalEventTime": (rec or {}).get("originalEventTime"), "ingestion": (rec or {}).get("ingestion"), "supportingEventIds": ((rec or {}).get("eventIds") or [])[:20],
                        "evidenceConfidence": (rec or {}).get("confidence"), "findings": (rec or {}).get("finding")})
    fx = X.facts(ev, ctx.get("window"))
    gaps = [{"gap": s["status"], "behavior": s["behavior"], "reason": s["reason"]} for s in last["behaviors"] if s["status"].startswith(("BLOCKED", "GAP", "DEFERRED"))]
    gaps += [{"gap": "INCOMPLETE_RESULT", "behavior": b, "reason": "row cap, ingestion lag or window limit: re-run narrowed before relying on it"} for b, f in fx.items() if f["executed"] and not f["complete"]]
    gaps += [{"gap": "FAILED_OR_TIMED_OUT", "behavior": b, "reason": "no result: a failed query is a gap, not an absence"} for b, f in fx.items() if f["failed"]]
    lg = last["ledger"]
    return {"schema": RECORD_SCHEMA_2, "investigationId": last["investigationId"], "type": last["type"], "synthetic": last["synthetic"], "sourcesChecked": lg["checked"], "plannedNotExecuted": lg["plannedOnly"],
            "sections": {k: sections.get(k, []) for k in ("CONTEXT", "COLLECTION", "STAGING", "POTENTIAL_TRANSFER", "IDENTITY", "TAMPERING")}, "queryLedger": qledger, "gaps": gaps,
            "expansionHistory": [[r["rule"] for r in p["ruleTrace"] if r["status"] == "TRIGGERED"] for p in plans],
            "executed": {"rounds": len(plans), "distinctVariantsPlanned": len(items), "tenantQueriesExecutedByThisTool": 0},
            "limits": ["A download, an upload or a share does not show exfiltration; POST/PUT and temporal proximity do not either.",
                       "Actor presence is not human attribution: app-mediated and human activity stay separate.", "Missing EDR data is not evidence of an unmanaged device.",
                       "A planned query has not been run. Only EXECUTED results count as checked.", "Results below a row cap or inside an ingestion-lag window are incomplete and are labelled so.",
                       "Confidence is how well the evidence supports the finding; severity is how much it matters. They are separate fields."],
            "disposition": "PENDING_ANALYST_DISPOSITION"}


def run_rounds2(reg: dict, fx: dict, policy: dict, spec: dict) -> dict:
    """Run a fixture: plan, then for each round bind the supplied synthetic evidence to what the previous plan selected and re-plan. Evidence
    for a behaviour the plan did not select is reported and never used."""
    ctx = json.loads(json.dumps(fx["context"]))
    plans, unresolved = [], []
    for rnd in [{}] + fx.get("rounds", []):
        for e in rnd.get("evidence", []):
            hit = next((i for i in (plans[-1]["selected"] if plans else []) if e.get("forBehavior") in i["behaviors"]), None)
            if not hit:
                unresolved.append(e)
                continue
            rec = {"queryRef": {"variantId": hit["variantId"], "canonicalId": hit["canonicalId"], "capabilityId": hit["capabilityId"]}, "behaviors": list(hit["behaviors"]),
                   "execution": {"status": e.get("status", "EXECUTED")}, "completeness": e.get("completeness", "COMPLETE"), "rows": e.get("rows", 0)}
            rec.update({k: e[k] for k in ("labels", "observations", "originalEventTime", "ingestion", "eventIds", "finding", "label", "confidence", "severity", "window", "rowCap") if k in e})
            ctx.setdefault("evidence", []).append(rec)
        plans.append(select2(reg, ctx, policy, spec))
    return {"plans": plans, "record": build_record2(plans, ctx, spec) if plans[-1].get("status") == "OK" else None, "unresolvedSyntheticEvidence": unresolved, "evidence": ctx.get("evidence", [])}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("registry")
    p.add_argument("context")
    p.add_argument("--policy")
    p.add_argument("--types", help="investigation types asset (default: assets/investigation-types.json)")
    p = sub.add_parser("demo")
    p.add_argument("registry")
    p.add_argument("fixture", help="a JSON file: {context, rounds: [{evidence: [...]}]}")
    p.add_argument("--policy")
    p.add_argument("--types")
    p.add_argument("--out")
    a = ap.parse_args(argv)
    policy = P.load_policy(a.policy)
    reg = load_json(a.registry)
    if a.cmd == "plan":
        emit(select(reg, load_json(a.context), policy, X.load_types(a.types) if a.types else None))
        return 0
    fx = load_json(a.fixture)
    if fx["context"].get("schema") == CONTEXT_SCHEMA_2:
        out = run_rounds2(reg, fx, policy, X.load_types(a.types) if a.types else X.load_types())
        if a.out:
            with open(a.out, "w", encoding="utf-8") as fh:
                json.dump(out, fh, indent=1)
        emit({"rounds": len(out["plans"]), "selectedPerRound": [len(p_["selected"]) for p_ in out["plans"]], "statusPerRound": [p_["status"] for p_ in out["plans"]],
              "rulesTriggeredPerRound": [p_["summary"].get("rulesTriggered") for p_ in out["plans"]], "unresolvedSyntheticEvidence": len(out["unresolvedSyntheticEvidence"]), "wrote": a.out})
        return 0
    ctx = json.loads(json.dumps(fx["context"]))
    plans = []
    unresolved = []
    for rnd in [{}] + fx.get("rounds", []):
        for e in rnd.get("evidence", []):
            if "variant" not in e:  # synthetic evidence names an intent and family; the demo binds it to what the last plan selected
                hit = next((i for i in (plans[-1]["selected"] if plans else []) if i["intent"] == e.get("forIntent") and (not e.get("forFamily") or i["family"] == e["forFamily"])), None)
                if not hit:
                    unresolved.append(e)
                    continue
                e = {**e, "variant": hit["variantId"], "canonicalId": hit["canonicalId"], "intent": hit["intent"]}
            ctx.setdefault("evidence", []).append(e)
        plans.append(select(reg, ctx, policy))
    demo = {"plans": plans, "coverage": [coverage_assessment(reg, p_, policy) for p_ in plans], "record": build_record(plans, ctx), "unresolvedSyntheticEvidence": unresolved}
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(demo, fh, indent=1)
    emit({"rounds": len(plans), "selectedPerRound": [len(p_["selected"]) for p_ in plans], "coverage": [c["disposition"] for c in demo["coverage"]], "wrote": a.out})
    return 0


if __name__ == "__main__":
    sys.exit(main())
