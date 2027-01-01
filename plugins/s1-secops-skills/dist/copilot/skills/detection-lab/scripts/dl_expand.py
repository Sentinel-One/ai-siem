#!/usr/bin/env python3
"""Evidence ledger and deterministic expansion rules for the offline investigation selector (dl_select.py).

Pure functions over data: no query is run and no file other than the types asset is read. Two jobs:

1. Evidence lifecycle. A plan item is PLANNED. Only an evidence record that says EXECUTED turns it into collected evidence, and
   only that record can make a source count as checked. FAILED and TIMEOUT records are gaps, never absence. A row-capped or
   lag-affected result is incomplete: its row count is a lower bound that can satisfy "at least N" but never "none".
2. Expansion rules (assets/investigation-types.json). A rule is triggered by collected evidence. A monitor alert alone never
   triggers one; an alert can corroborate evidence that is below the rule's own threshold, but only when evidence exists,
   authorization holds and the evidence source is not dark. Every result names the rule and the evidence that fired it.
"""
from __future__ import annotations

import json
import os
from collections import defaultdict

TYPES_SCHEMA = "dl-investigation-types/1"
EVIDENCE_SCHEMA = "dl-evidence-record/1"
EXEC_STATUS = ("EXECUTED", "FAILED", "TIMEOUT", "NOT_RUN")
COMPLETENESS = ("COMPLETE", "ROW_CAPPED", "INGEST_LAG", "WINDOW_PARTIAL", "UNKNOWN")
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TYPES = os.path.join(HERE, "..", "assets", "investigation-types.json")


def load_types(path: str | None = None) -> dict:
    with open(path or DEFAULT_TYPES, encoding="utf-8") as fh:
        spec = json.load(fh)
    errs = validate_types(spec)
    if errs:
        raise SystemExit("investigation types invalid: " + "; ".join(errs))
    return spec


def validate_types(spec: dict) -> list[str]:
    """Every reference resolves: types name known behaviours and rules, rules name known behaviours, behaviours name known sources."""
    errs = []
    if spec.get("schema") != TYPES_SCHEMA:
        errs.append(f"schema must be {TYPES_SCHEMA}")
    beh, rules, srcs = spec.get("behaviors", {}), spec.get("rules", {}), spec.get("sources", {})
    for b, d in beh.items():
        if d.get("source") not in srcs:
            errs.append(f"behavior {b}: unknown source {d.get('source')}")
        if not d.get("intents"):
            errs.append(f"behavior {b}: no intents")
    for r, d in rules.items():
        w = d.get("when", {})
        for b in ([w["behavior"]] if "behavior" in w else []) + w.get("behaviorAny", []) + d.get("select", []) + (d.get("alertAssist") or {}).get("alertBehaviors", []) \
                + (d.get("alertAssist") or {}).get("evidenceBehaviors", []):
            if b not in beh:
                errs.append(f"rule {r}: unknown behavior {b}")
        for o in w.get("observationAny", []):
            if o not in spec.get("observationVocabulary", []):
                errs.append(f"rule {r}: observation {o} is not in the vocabulary")
        if not d.get("claim"):
            errs.append(f"rule {r}: every rule states what it does not show (claim)")
    for t, d in spec.get("types", {}).items():
        for b in d.get("context", []) + d.get("initial", []) + d.get("pivots", []) + d.get("timeline", []):
            if b != "FROM_ALERTS" and b not in beh:
                errs.append(f"type {t}: unknown behavior {b}")
        for r in d.get("expansion", []):
            if r not in rules:
                errs.append(f"type {t}: unknown rule {r}")
        for s in d.get("requiredSources", []):
            if s not in srcs:
                errs.append(f"type {t}: unknown source {s}")
        if d.get("authorization", {}).get("monitoredUser") not in ("REQUIRED", "IF_SUBJECT_MONITORED", "NOT_REQUIRED"):
            errs.append(f"type {t}: authorization.monitoredUser missing or invalid")
    return errs


def check_evidence(rec: dict, vocab: list[str]) -> list[str]:
    errs = []
    ex = (rec.get("execution") or {}).get("status")
    if ex not in EXEC_STATUS:
        errs.append(f"execution.status must be one of {EXEC_STATUS}")
    if rec.get("completeness") not in COMPLETENESS:
        errs.append(f"completeness must be one of {COMPLETENESS}")
    if not isinstance(rec.get("rows", 0), int) or rec.get("rows", 0) < 0:
        errs.append("rows must be a non-negative integer")
    if ex != "EXECUTED" and rec.get("rows", 0):
        errs.append("a record that did not execute cannot carry rows")
    for o in rec.get("observations", []):
        if o not in vocab:
            errs.append(f"observation {o} is not in the vocabulary")
    if not ((rec.get("queryRef") or {}).get("variantId") or (rec.get("queryRef") or {}).get("canonicalId")):
        errs.append("queryRef needs a variantId or canonicalId")
    return errs


def evidence_behaviors(rec: dict) -> list[str]:
    return list(rec.get("behaviors") or ([rec["behavior"]] if rec.get("behavior") else []))


def is_complete(rec: dict) -> bool:
    return (rec.get("execution") or {}).get("status") == "EXECUTED" and rec.get("completeness") == "COMPLETE"


def ref(rec: dict) -> dict:
    q = rec.get("queryRef") or {}
    return {"variantId": q.get("variantId"), "canonicalId": q.get("canonicalId"), "behaviors": evidence_behaviors(rec), "rows": rec.get("rows", 0),
            "completeness": rec.get("completeness"), "labels": rec.get("labels") or {}, "eventIdsSeen": len(rec.get("eventIds") or [])}


def _days(a: str, z: str) -> set:
    from datetime import date, timedelta
    try:
        d, e = date.fromisoformat(a[:10]), date.fromisoformat(z[:10])
    except (TypeError, ValueError):
        return set()
    out = set()
    while d <= e:
        out.add(d.isoformat())
        d += timedelta(days=1)
    return out


def variant_state(recs: list[dict], window: dict | None) -> dict:
    """One variant's results. Complete records replace earlier incomplete ones for the same variant. If the complete records carry windows they
    must cover the whole investigation window: a gap is reported as remaining 7-day slices, not assumed done. Rows are a lower bound unless complete."""
    ex = [r for r in recs if (r.get("execution") or {}).get("status") == "EXECUTED"]
    failed = [r for r in recs if (r.get("execution") or {}).get("status") in ("FAILED", "TIMEOUT")]
    done = [r for r in ex if is_complete(r)]
    inc = [r for r in ex if not is_complete(r)]
    remaining: list[dict] = []
    complete = bool(done)
    if done and window and window.get("start") and window.get("end") and all((r.get("window") or {}).get("start") for r in done):
        want = _days(window["start"], window["end"])
        have = set().union(*[_days(r["window"]["start"], r["window"]["end"]) for r in done])
        miss = sorted(want - have)
        if miss:
            complete = False
            from datetime import date, timedelta
            d0 = date.fromisoformat(miss[0])
            run = [d0]
            for m in miss[1:]:
                dm = date.fromisoformat(m)
                if dm == run[-1] + timedelta(days=1):
                    run.append(dm)
                else:
                    remaining.append({"start": run[0].isoformat(), "end": run[-1].isoformat()})
                    run = [dm]
            remaining.append({"start": run[0].isoformat(), "end": run[-1].isoformat()})
    rows = sum(int(r.get("rows", 0)) for r in done) if done else max([int(r.get("rows", 0)) for r in inc] or [0])
    return {"executed": bool(ex), "complete": complete, "rows": rows, "failed": len(failed), "remainingSlices": remaining,
            "labels": _sum_labels(done or inc), "observations": sorted({o for r in (done or inc) for o in (r.get("observations") or [])}), "refs": [ref(r) for r in (done or inc)]}


def _sum_labels(recs: list[dict]) -> dict:
    out: dict = defaultdict(int)
    for r in recs:
        for k, n in (r.get("labels") or {}).items():
            out[k.lower()] += int(n)
    return dict(out)


def by_variant(records: list[dict]) -> dict[str, list[dict]]:
    out: dict[str, list] = defaultdict(list)
    for r in records:
        q = r.get("queryRef") or {}
        out[q.get("variantId") or q.get("canonicalId")].append(r)
    return out


def facts(records: list[dict], window: dict | None = None) -> dict[str, dict]:
    """behavior -> {rows (a lower bound unless complete), labels, observations, complete, executed, failed, refs}. Only EXECUTED records give rows."""
    out: dict[str, dict] = defaultdict(lambda: {"rows": 0, "labels": defaultdict(int), "observations": set(), "complete": True, "executed": 0, "failed": 0, "refs": []})
    for vid, recs in by_variant(records).items():
        st = variant_state(recs, window)
        bs = {b for r in recs for b in evidence_behaviors(r)}
        for b in bs:
            f = out[b]
            if st["executed"]:
                f["executed"] += 1
                f["rows"] += st["rows"]
                for k, n in st["labels"].items():
                    f["labels"][k] += n
                f["observations"].update(st["observations"])
                f["complete"] = f["complete"] and st["complete"]
                f["refs"] += st["refs"]
            if st["failed"] and not st["executed"]:
                f["failed"] += st["failed"]
                f["complete"] = False
    return {b: {**v, "labels": dict(v["labels"]), "observations": sorted(v["observations"])} for b, v in out.items()}


def alert_behaviors(alert: dict, spec: dict) -> list[str]:
    """Which behaviours an alert is a lead for: an explicit behavior, else the (intent, source) map; a sensitive monitor name adds the sensitive variant."""
    if alert.get("behavior"):
        return [alert["behavior"]]
    out = []
    for m in spec.get("alertBehaviorMap", []):
        if m["intent"] == alert.get("intent") and m["source"] == alert.get("source"):
            out.append(m["behavior"])
            if m.get("sensitiveBehavior") and any(w in (alert.get("name") or "").lower() for w in m.get("sensitiveWords", [])):
                out.insert(0, m["sensitiveBehavior"])
    return out


def _rows_for(f: dict, behaviors: list[str]) -> tuple[int, dict, list, list, bool, bool]:
    rows, labels, obs, refs = 0, defaultdict(int), set(), []
    complete, any_exec, failed = True, False, False
    for b in behaviors:
        x = f.get(b)
        if not x:
            continue
        rows += x["rows"]
        for k, n in x["labels"].items():
            labels[k] += n
        obs.update(x["observations"])
        refs += x["refs"]
        complete = complete and x["complete"]
        any_exec = any_exec or x["executed"] > 0
        failed = failed or x["failed"] > 0
    return rows, dict(labels), sorted(obs), refs, complete and any_exec, failed


def evaluate_rules(spec: dict, itype: str, fx: dict, alerts: list[dict], auth_ok: bool, dark_sources: set[str]) -> list[dict]:
    # dark_sources are source keys (gws, slack, ...). Alert corroboration is blocked only if a source the corroborating evidence came from is dark.
    """Every rule of the type, in declared order, with status, basis, the evidence that fired it, and the reason when it did not."""
    out = []
    alert_map = {b for a in alerts for b in alert_behaviors(a, spec)}
    for rid in spec["types"][itype]["expansion"]:
        rule = spec["rules"][rid]
        w = rule["when"]
        behaviors = w.get("behaviorAny") or [w["behavior"]]
        rows, labels, obs, refs, complete, failed = _rows_for(fx, behaviors)
        res = {"rule": rid, "label": rule["label"], "status": "NOT_TRIGGERED", "basis": None, "why": None, "selects": rule["select"], "claim": rule["claim"],
               "evidence": [], "thresholds": {"minRows": w.get("minRows", 1), "kind": "POLICY_PARAMETER_NOT_VALIDATED_AGAINST_A_BASELINE" if w.get("minRows", 1) > 1 else "PRESENCE"}}
        if not auth_ok:
            res["why"] = "SUPPRESSED: case authorization does not hold, so nothing expands"
            out.append(res)
            continue
        miss = None
        if rows < w.get("minRows", 1):
            miss = (f"ROWS_BELOW_THRESHOLD: {rows} observed, {w.get('minRows', 1)} needed" if rows else
                    ("EVIDENCE_FAILED: the query failed or timed out, which is a gap and not an absence" if failed else
                     f"NO_EVIDENCE: {behaviors} has no executed result" + (" (an alert exists: a lead is not evidence)" if alert_map & set(behaviors) else "")))
        elif w.get("labelsAny") and not any(labels.get(l, 0) for l in w["labelsAny"]):
            miss = f"NO_SENSITIVITY_LABEL_IN_RESULT: {rows} rows but none carried one of {w['labelsAny']}"
        elif w.get("observationAny") and not set(obs) & set(w["observationAny"]):
            miss = f"OBSERVATION_MISSING: rows seen but none of {w['observationAny']} was recorded from them"
        if miss is None:
            res.update({"status": "TRIGGERED", "basis": "EVIDENCE_COMPLETE" if complete else "EVIDENCE_INCOMPLETE_LOWER_BOUND", "why": f"{rows} rows" + ("" if complete else " (a lower bound: the result is incomplete)"), "evidence": refs})
            out.append(res)
            continue
        aa = rule.get("alertAssist")
        if aa and set(aa["alertBehaviors"]) & alert_map:
            arows, _l, _o, arefs, acomplete, _f = _rows_for(fx, aa["evidenceBehaviors"])
            if arows >= aa.get("minRows", 1):
                dark = {spec["behaviors"][b]["source"] for b in aa["evidenceBehaviors"]} & set(dark_sources)
                if not dark:
                    res.update({"status": "TRIGGERED", "basis": "ALERT_CORROBORATED_BY_EVIDENCE", "why": f"an alert points at {sorted(set(aa['alertBehaviors']) & alert_map)} and {arows} executed rows corroborate it; the rule's own condition was not met ({miss.split(':')[0]})", "evidence": arefs})
                    out.append(res)
                    continue
                miss += "; alert corroboration blocked because a source is dark: " + ", ".join(sorted(dark))
            else:
                miss += "; an alert exists but no executed rows corroborate it"
        res["why"] = miss
        out.append(res)
    return out


def ledger(plans_items: list[dict], records: list[dict], window: dict | None = None) -> dict:
    """Planned versus executed, per behaviour. A source is 'checked' only where an EXECUTED record exists."""
    fx = facts(records, window)
    planned = {b for it in plans_items for b in it.get("behaviors", [])}
    rows = []
    for b in sorted(planned | set(fx)):
        f = fx.get(b)
        if f and f["executed"]:
            st = "EXECUTED_COMPLETE" if f["complete"] else "EXECUTED_INCOMPLETE"
        elif f and f["failed"]:
            st = "FAILED_OR_TIMED_OUT"
        elif b in planned:
            st = "PLANNED_NOT_EXECUTED"
        else:
            st = "NOT_PLANNED"
        rows.append({"behavior": b, "status": st, "rows": (f or {}).get("rows"), "checked": bool(f and f["executed"])})
    return {"behaviors": rows, "checked": sorted(r["behavior"] for r in rows if r["checked"]),
            "plannedOnly": sorted(r["behavior"] for r in rows if r["status"] == "PLANNED_NOT_EXECUTED")}
