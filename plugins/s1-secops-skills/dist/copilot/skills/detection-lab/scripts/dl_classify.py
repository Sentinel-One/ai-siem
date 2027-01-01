#!/usr/bin/env python3
"""Choose the rule type for a detection spec, with a reason an analyst can read.

Usage: dl_classify.py spec.json

The type is read from the query structure (spec.query, firstSeen.query, the
correlation sub-queries) and the spec's own type signals (a correlation or
firstSeen block, declared signals). Narrative fields count only while a spec has
no query yet: an attacker "next step" sentence is not a sequence.

Rules are applied in a fixed order (first match wins). The order matters:
capabilities that a cheaper type cannot express are checked first, and the
single-event type is the last resort, not the default, because a real-time
rule only proves anything when one event alone is sufficient evidence.

  0  a platform library rule already covers it  -> reuse   (decided outside this script, L1)
  1  absence, external list match, self-join, impossible travel -> ha_watchdog
  2  first time / never seen / rare               -> uebafirstseen (fallback: scheduled + baseline lookup)
  3  scheduled evaluator would refuse the body     -> ha_watchdog
  4  ordered / multi-signal sequence on one entity -> correlation
  5  discovery: nothing singles out suspicious rows -> discovery (not a rule: a hunt or dashboard panel)
  6  threshold, aggregation, join, union, unknown  -> scheduled
  7  one event is sufficient evidence              -> events

A discovery query ranks, counts or lists a source with no condition that selects
suspicious rows: the initial filter holds only scope terms (dataSource.*,
serverHost, tag, event.type, event.category, site.*, account.*, presence checks
such as `field = *`, the proof exclusion) and no `| filter` follows, or it aggregates
and no condition follows the aggregation. A spec that declares a threshold or a
scheduled block is never discovery.

Output: {"type": ..., "rule": n, "reason": ..., "signals": {...}, "fallback": ...}
"""
from __future__ import annotations

import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import FACTS, emit, load_json, strip_strings  # noqa: E402

FIRST_SEEN_WORDS = re.compile(r"\b(first[- ]time|first[- ]seen|for the first time|never (?:been )?seen|not seen before|rarely seen|new (?:to|for) (?:this|the|that|a|each) (?:host|user|account|endpoint|machine|device|environment|tenant))\b", re.I)
ABSENCE_WORDS = re.compile(r"\b(stopp?ed (?:sending|reporting|logging)|went silent|no (?:events|logs|heartbeat)|absence|missing heartbeat)\b", re.I)
TRAVEL_WORDS = re.compile(r"\bimpossible travel\b", re.I)
SEQUENCE_WORDS = re.compile(r"\b(then|followed by|after which|sequence|within \d+\s*(?:s|sec|seconds|m|min|minutes|h|hours?) of)\b", re.I)


def _multi_source_sequence(raw: str) -> bool:
    """A join whose sides read two different sources, keyed on one entity, then a filter that orders the sides in time
    (| filter ShadowTime >= StageTime): an ordered two-step sequence, which a correlation rule expresses without a join."""
    if not re.search(r"\|\s*(?:(?:left|inner|outer|right|full)\s+)?join\b", raw):
        return False
    sources = set(re.findall(r"dataSource\.name\s*==?\s*['\"]([^'\"]+)['\"]", raw))
    tail = re.split(r"\bon\s+[\w.]+", strip_strings(raw), maxsplit=1)
    ordered = len(tail) == 2 and re.search(r"\|\s*filter\b[^|]*\b[A-Za-z_]\w*\s*(?:<=|>=|<|>)\s*[A-Za-z_]\w*\b", tail[1])
    return len(sources) >= 2 and bool(ordered)


ANCHOR_TERM = re.compile(
    r"(?:dataSource\.\w+|serverHost|tag|event\.(?:type|category)|site\.\w+|account\.\w+|i\.scheme)\s*"
    r"(?:==?|!=|contains(?::\w+)?|in)\s*(?:'[^']*'|\"[^\"]*\"|\([^)]*\))"
    r"|[\w.]+\s*=\s*\*(?![\w'\"])|!\(\s*dtest_run\s*=\s*\*\s*\)|\b(?:and|or|AND|OR|not|NOT)\b|[()]", re.I)
AGG_STAGE = re.compile(r"^\s*(group|top|compare|union)\b", re.I)
RANK_STAGE = re.compile(r"^\s*top\b", re.I)


def _pipe_stages(raw: str) -> list[str]:
    """Pipe stages of a query, split outside string literals (`||` is OR, not a pipe)."""
    blank = strip_strings(raw)
    cuts = [m.start() for m in re.finditer(r"(?<!\|)\|(?!\|)", blank)]
    out, prev = [], 0
    for c in cuts:
        out.append(raw[prev:c].strip())
        prev = c + 1
    out.append(raw[prev:].strip())
    return out


def _discovery(raw: str) -> tuple[bool, str]:
    """(is discovery, why). Ranks, counts or lists a source without a condition that singles out suspicious rows."""
    if not raw.strip():
        return False, ""
    st = _pipe_stages(raw)
    head, rest = st[0], [x for x in st[1:] if x]
    anchors_only = not ANCHOR_TERM.sub(" ", head).strip()
    agg_at = next((i for i, x in enumerate(rest) if AGG_STAGE.match(x)), None)
    filters = [i for i, x in enumerate(rest) if re.match(r"^\s*filter\b", x, re.I)]
    if agg_at is not None:
        if RANK_STAGE.match(rest[agg_at]) and not any(i > agg_at for i in filters):
            return True, "it ranks values with top and no condition follows"
        if not any(i > agg_at for i in filters) and anchors_only and not any(i < agg_at for i in filters):
            return True, "it aggregates a whole source with no condition before or after the aggregation"
        return False, ""
    if anchors_only and not filters:
        return True, "the initial filter holds only source anchors and no condition follows: it lists a source"
    return False, ""


def _no_condition_after_agg(raw: str) -> bool:
    rest = _pipe_stages(raw)[1:]
    at = next((i for i, x in enumerate(rest) if AGG_STAGE.match(x)), None)
    return at is not None and not any(re.match(r"^\s*filter\b", x, re.I) for x in rest[at + 1:])


def _denied_first_seen(spec: dict) -> list[str]:
    """Tracked fields or First Seen filter fields the First Seen denylist refuses (last token cmdline)."""
    fs = spec.get("firstSeen") or {}
    tracked = [str(f) for g in fs.get("entitiesAndFields") or [] for f in (g if isinstance(g, list) else [g])]
    used = re.findall(r"[A-Za-z_][\w.]*", strip_strings(fs.get("query") or ""))
    denied = FACTS["firstseen_denied_terminal_tokens"]
    return sorted({f for f in tracked + used if f.split(".")[-1].lower() in denied})


def signals_for(spec: dict) -> dict:
    raw = spec.get("query") or (spec.get("firstSeen") or {}).get("query") or ""
    q = strip_strings(raw)
    subs = [strip_strings(str((x or {}).get("query") or "")) for x in (spec.get("correlation") or {}).get("subQueries") or []]
    text = " ".join(str(spec.get(k) or "") for k in ("title", "behaviour", "behavior"))
    has_query = bool(q.strip() or any(x.strip() for x in subs))
    declared = spec.get("signals") or {}
    fs = spec.get("firstSeen") or {}
    sig = {
        "absence": bool(declared.get("absence") or ABSENCE_WORDS.search(text)),
        "external_list": bool(declared.get("externalList")),
        "impossible_travel": bool(declared.get("impossibleTravel") or TRAVEL_WORDS.search(text)),
        "self_join": bool(re.search(r"\|\s*join\b", q) and declared.get("selfJoin")),
        # a firstSeen block counts only with tracked fields; a bare block is not by itself a First Seen design
        "first_seen": bool(declared.get("firstSeen") or (fs and fs.get("entitiesAndFields")) or FIRST_SEEN_WORDS.search(text)),
        "first_seen_denied": _denied_first_seen(spec),
        "scheduled_unsupported": bool(re.match(r"\s*\|?\s*(dataset|datasource)\b", q) or re.search(r"\|\s*savelookup\b", q)
                                      or re.search(r"now\(\)[\s\S]*\|\s*group\b", q)),
        "aggregation": bool(re.search(r"\|\s*(group|join|union|compare|top|lookup)\b", q) or re.match(r"\s*union\b", q)),
        "threshold": bool(declared.get("threshold") or spec.get("scheduled")),
        "needs_mitigation": bool(declared.get("needsMitigation")),
        "single_event": bool((q.strip() and len(_pipe_stages(raw)) == 1)
                             or (subs and all(x.strip() and len(_pipe_stages(x)) == 1 for x in subs))),
        "multi_source_sequence": _multi_source_sequence(raw),
    }
    disc, why = _discovery(raw) if not subs else (False, "")
    sig["discovery"] = bool(disc and not sig["threshold"] and not declared.get("detection"))
    sig["discovery_reason"] = why if sig["discovery"] else ""
    sig["unbounded_aggregate"] = bool(sig["aggregation"] and not subs and not disc and not sig["threshold"] and _no_condition_after_agg(raw))
    prose_sequence = (not has_query and bool(SEQUENCE_WORDS.search(text)) and declared.get("sequence") is not False
                      and not sig["aggregation"])
    sig["sequence"] = bool(declared.get("sequence") or spec.get("correlation") or prose_sequence or sig["multi_source_sequence"])
    return sig


def classify(spec: dict, capabilities: dict | None = None) -> dict:
    caps = capabilities or spec.get("capabilities") or {}
    sig = signals_for(spec)
    forced = spec.get("type")

    def out(rtype: str, rule: int, reason: str, **extra) -> dict:
        r = {"type": rtype, "rule": rule, "reason": reason, "signals": sig,
             "classified": {"type": rtype, "rule": rule, "reason": reason}}
        r.update(extra)
        if forced and forced != rtype:
            why = str(spec.get("typeReason") or spec.get("overrideReason") or "").strip()
            r["override"] = {"requested": forced, "classifier": rtype,
                             "reason": why or "not stated: record the analyst's reason in the spec (typeReason) and the review packet",
                             "note": "The spec forces a type; the classifier's own choice and reason are under classified."}
            r["type"] = forced
            r["reason"] = f"Type {forced} is the spec's override ({r['override']['reason']}); the classifier chose {rtype}: {reason}"
        return r

    if sig["absence"] or sig["external_list"] or sig["impossible_travel"] or sig["self_join"]:
        why = [k for k in ("absence", "external_list", "impossible_travel", "self_join") if sig[k]]
        return out("ha_watchdog", 1, f"Needs state no rule type holds ({', '.join(why)}): a Hyperautomation watchdog runs the query and posts the alert.")
    if sig["first_seen"]:
        if sig["first_seen_denied"]:
            return out("scheduled", 2, f"The behaviour is 'never seen before', but First Seen denies {', '.join(sig['first_seen_denied'])} "
                                       "(command-line fields are refused in the filter and the tracked fields): take the newness key from "
                                       "another event that carries it, or keep the baseline in a lookup for a scheduled rule.",
                       fallback={"type": "uebafirstseen", "when": "the newness key is moved to a field First Seen accepts"})
        if caps.get("firstSeen", True):
            return out("uebafirstseen", 2, "The behaviour is 'never seen before' for an entity: First Seen keeps the baseline per entity and alerts on the first new value.",
                       fallback={"type": "scheduled", "pattern": "savelookup baseline + scheduled | lookup ... | filter !(baseline = *)",
                                 "when": "First Seen is off for the scope, the 10 active First Seen rules are used up, or a tracked field is denylisted"})
        return out("scheduled", 2, "First Seen is not available on this scope, so the baseline is kept in a lookup and a scheduled rule alerts on values missing from it.", fallback=None)
    if sig["scheduled_unsupported"]:
        return out("ha_watchdog", 3, "The scheduled evaluator refuses this body (leading dataset/datasource, savelookup, or now() before the group).")
    if sig["sequence"]:
        if sig["multi_source_sequence"]:
            return out("correlation", 4, "The join orders two steps from different sources on one entity in time: a correlation rule "
                                         "with matchInOrder matches that sequence without a join (one sub-query per step).")
        return out("correlation", 4, "Two or more distinct signals must occur on the same entity within a window: a correlation rule matches the sequence without a join.")
    if sig["discovery"]:
        return out("discovery", 5, f"A discovery query, not a detection: {sig['discovery_reason']}. Every run would alert on every row, so "
                                   "it belongs in a hunt or a dashboard panel. To make it a detection, add the condition that singles out "
                                   "suspicious rows (a predicate, or a | filter on the aggregate), or declare a threshold in the spec.",
                   route="hunt-or-dashboard")
    if sig["aggregation"] or sig["threshold"] or not sig["single_event"]:
        extra = {}
        if sig["unbounded_aggregate"]:
            extra["warning"] = ("No condition follows the aggregation, so every group row alerts on every run. Add a | filter on the "
                                "aggregate (for example | filter n > 5) or declare the threshold in the spec.")
        return out("scheduled", 6, "The logic counts, aggregates, joins or thresholds over a window: a scheduled PowerQuery rule evaluates it on an interval.", **extra)
    if sig["needs_mitigation"]:
        return out("events", 7, "One event is sufficient evidence and the response needs mitigation, which events and correlation rules support (scheduled and First Seen do not).")
    return out("events", 7, "One event is sufficient evidence: a real-time single-event rule alerts on it as it arrives.")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("spec")
    a = ap.parse_args(argv)
    emit(classify(load_json(a.spec)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
