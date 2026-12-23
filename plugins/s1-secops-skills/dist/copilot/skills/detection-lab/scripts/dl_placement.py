#!/usr/bin/env python3
"""Recommend where a detection's logic belongs, from its measured backtest.

Usage:
  dl_placement.py queries spec.json      # distribution queries to run with powerquery_run (L6)
  dl_placement.py advise spec.json --backtest backtest.json [--budget N]

A rule earns an alert only when its backtest fits the SOC's alert budget. When it
does not, the logic still has value for investigations, so the advice names a
home for it instead of dropping it:

  UNMEASURED          no usable backtest: no advice until L6 runs
  ALERT               projected notifications per day fit the budget
  ALERT_AFTER_TUNING  over budget, but the top 3 entities carry >= 80% of the
                      matches and the rest fits: tune (L7), then rerun the backtest
  CORRELATION_SIGNAL  over budget by up to 10x: keep it as one sub-query of a
                      correlation rule with a second, independent signal
  INVESTIGATION_AID   more than 10x over budget (or already a correlation): no
                      alert. Keep it as an entity pivot for triage (dashboard
                      panel and hunt query), plus a context lookup when the same
                      few entities match on most days

backtest.json (dl_packet's shape plus the distribution fields):
  {"days": n, "sourceEvents": n, "historicalMatches": n,
   "projectedNotificationsPerDay": x, "citation": "<queryId>",
   "entityMatches": [n, ...],      # per-entity counts, largest first (top 10)
   "entityTotal": n,               # the sum of all per-entity counts
   "distinctEntities": n,          # entities with at least one match
   "activeDays": n}                # days with at least one match
The last four come from the `queries` output. The top-entity share is
entityMatches over entityTotal from the same query; without entityTotal, or
when the figures disagree, tuning is not considered. For a piped body the
share is measured on the rule's input events, so it counts only when the
entity column is one of the body's group-by keys.

The budget is notifications per rule per day: --budget, else
spec.alertBudgetPerDay, else 2. The output names which one it used and notes a
spec value it could not use. Reasons print the thresholds they were compared
against.
"""
from __future__ import annotations

import argparse
import math
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import emit, load_json  # noqa: E402
from dl_monitors import _stages  # noqa: E402

DEFAULT_BUDGET = 2.0            # notifications per rule per day when neither --budget nor the spec sets one
MIN_SOURCE_EVENTS = 100         # same floor as dl_packet: below it the noise is unmeasured
CONCENTRATION_TOP = 3           # entities that count as "a few"
CONCENTRATION_SHARE = 0.8       # share of matches those few must carry for tuning to be the fix
CORRELATION_MAX_OVER = 10.0     # over budget by more than this: no alert at all
STABLE_DAY_SHARE = 0.8          # matched on at least this share of days: a standing population
STABLE_MAX_ENTITIES = 50        # and no more than this many entities: small enough for a lookup table
PLACEHOLDER = "<entity value>"
EXCLUDE_PROOF = "!(dtest_run = *)"


def entity_column(spec: dict) -> str | None:
    ents = spec.get("entities") or []
    for e in ents:
        if isinstance(e, dict) and e.get("column"):
            return e["column"]
    return None


def bodies(spec: dict) -> list[str]:
    subs = (spec.get("correlation") or {}).get("subQueries") or []
    if subs:
        return [q.get("query", "") for q in subs if isinstance(q, dict) and q.get("query")]
    q = spec.get("query") or (spec.get("firstSeen") or {}).get("query")
    return [q] if q else []


def _split(body: str) -> tuple[str, list[str]]:
    st = _stages(body)
    return st[0], st[1:]


def with_filter(body: str, term: str) -> str:
    """Add a term to the initial filter of a body, before its first pipe."""
    head, rest = _split(body)
    head = f"{term} ({head})" if head else term
    return " | ".join([head] + rest)


def _defining_stage(col: str, stages: list[str]) -> int | None:
    """Index of the last pipe stage that defines col as an output name (let x = ..., group x = ..., columns x = ...)."""
    pat = re.compile(r"(?:^|[\s,])" + re.escape(col) + r"\s*=(?!=)")
    hit = None
    for i, st in enumerate(stages):
        if re.match(r"\s*(let|group|columns|parse)\b", st) and pat.search(re.sub(r"\bby\b.*$", "", st) if st.lstrip().startswith("group") else st):
            hit = i
    return hit


def group_keys(body: str) -> set[str]:
    """Columns named after `by` in the body's group stages."""
    keys = set()
    for st in _split(body)[1]:
        m = re.match(r"\s*group\b.*?\bby\b(.*)$", st)
        if m:
            keys.update(k.split("=")[0].strip() for k in m.group(1).split(",") if k.strip())
    return keys


def pivot(body: str, col: str) -> str | None:
    """The rule body narrowed to one entity, for triage, or None when it cannot be.

    A source field goes into the initial filter, so the pivot reads only that
    entity's events and any group, sort or limit after it sees only them. A column
    the body defines itself (let x = ..., group x = ...) is filtered right after
    the stage that defines it, before any later sort or limit. A body with no
    initial filter (it starts with a pipe) gets no pivot: say so instead."""
    head, rest = _split(body)
    term = f"{col} = '{PLACEHOLDER}'"
    i = _defining_stage(col, rest)
    if i is not None:
        return " | ".join([head] + rest[:i + 1] + [f"filter {term}"] + rest[i + 1:])
    if not head:
        return None
    return with_filter(body, term)


def distribution_queries(spec: dict) -> dict:
    """Queries that measure how the matches spread over entities and days.

    They run on the body's initial filter (the events that feed the rule), with
    proof events excluded. For a single-event rule that is the rule itself. For a
    piped body it is the rule's input, a proxy for its result rows: a grouped
    output has no timestamp to bucket and one row per entity to count."""
    col = entity_column(spec)
    bs = bodies(spec)
    if not bs:
        return {"ok": False, "reason": "spec has no query to measure", "queries": []}
    if not col:
        return {"ok": False, "reason": "spec names no entity column (spec.entities[].column)", "queries": []}
    if len(bs) > 1:
        return {"ok": False, "reason": "a correlation's noise is measured per sub-query: run queries on a spec per sub-query",
                "queries": []}
    head, rest = _split(bs[0])
    if not head:
        return {"ok": False, "reason": "the body has no initial filter (it starts with a pipe): the distribution "
                "would scan the whole tenant; measure it from the backtest rows instead", "queries": []}
    if _defining_stage(col, rest) is not None:
        return {"ok": False, "reason": f"{col} is defined inside the body, not a source field: measure the distribution "
                "from the backtest rows instead", "queries": []}
    base = with_filter(head, EXCLUDE_PROOF)
    unit = "source events feeding the rule (a proxy for its result rows)" if rest else "events"
    return {"ok": True, "entityColumn": col, "unit": unit, "queries": [
        {"name": "entityMatches", "query": f"{base} | group dl_n=count() by {col} | sort -dl_n | limit 10",
         "record": "the dl_n column, largest first, as entityMatches"},
        {"name": "distinctEntities", "query": f"{base} | group dl_n=count() by {col} | group distinctEntities=count(), entityTotal=sum(dl_n)",
         "record": "distinctEntities and entityTotal"},
        {"name": "activeDays", "query": f"{base} | group dl_n=count() by dl_day = timebucket('1d') | group activeDays=count()",
         "record": "activeDays"},
    ]}


def _num(v):
    """A finite, non-negative number, or None (bools, strings that are not numbers, NaN, inf, negatives)."""
    if v is None or isinstance(v, bool):
        return None
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if math.isfinite(x) and x >= 0 else None


def advise(spec: dict, backtest: dict | None, budget: float | None = None) -> dict:
    notes = []
    if budget is not None:
        if isinstance(budget, bool) or not (_num(budget) or 0) > 0:
            raise ValueError(f"budget must be a finite number greater than 0, got {budget!r}")
        b, b_src = float(budget), "--budget"
    elif (_num(spec.get("alertBudgetPerDay")) or 0) > 0:
        b, b_src = _num(spec.get("alertBudgetPerDay")), "spec.alertBudgetPerDay"
    else:
        b, b_src = DEFAULT_BUDGET, "default (set spec.alertBudgetPerDay to the SOC's figure)"
        if "alertBudgetPerDay" in spec:
            notes.append(f"spec.alertBudgetPerDay {spec.get('alertBudgetPerDay')!r} is not a number greater than 0: "
                         f"the default of {DEFAULT_BUDGET:g} was used")
    out = {"schema": "dl-placement/1", "id": spec.get("id"), "budgetPerDay": b, "budgetSource": b_src,
           "type": spec.get("type"), "entityColumn": entity_column(spec), "measured": {}, "homes": [], "notes": notes}

    def done(tier, reason):
        out.update(tier=tier, reason=reason)
        return out

    if not isinstance(backtest, dict):
        return done("UNMEASURED", "no backtest: run L6 before choosing where the logic lives")
    src, matches = _num(backtest.get("sourceEvents")), _num(backtest.get("historicalMatches"))
    rate, days = _num(backtest.get("projectedNotificationsPerDay")), _num(backtest.get("days"))
    out["measured"] = {k: backtest.get(k) for k in ("days", "sourceEvents", "historicalMatches", "projectedNotificationsPerDay",
                                                    "distinctEntities", "entityTotal", "activeDays", "entityMatches", "citation") if k in backtest}
    if src is None or src < MIN_SOURCE_EVENTS:
        return done("UNMEASURED", f"backtest source events {backtest.get('sourceEvents')!r}: under {MIN_SOURCE_EVENTS} the noise is unmeasured")
    if matches is None or rate is None:
        return done("UNMEASURED", "backtest lacks historicalMatches or projectedNotificationsPerDay (bucket it to the rule cadence)")
    if (spec.get("type") == "uebafirstseen") or spec.get("firstSeen"):
        notes.append("First Seen: a backtest over-counts, because every value is new until the baseline fills; "
                     "judge the noise after the learning period")
    span = f"{days:g} days" if days else "an unrecorded number of days"
    if rate <= b:
        return done("ALERT", f"{rate:g} projected notifications per day fit the budget of {b:g} "
                             f"({matches:g} matches over {span}, {src:g} source events)")
    over = rate / b
    col = entity_column(spec)
    bs = bodies(spec)
    piped = any(_split(q)[1] for q in bs)
    em = [x for x in (_num(v) for v in (backtest.get("entityMatches") or [])) if x is not None]
    total = _num(backtest.get("entityTotal"))
    if not em:
        notes.append("entityMatches not recorded: concentration unknown, so tuning was not considered "
                     "(run the distribution queries)")
    elif not total:
        notes.append("entityTotal not recorded: the top-entity share needs the total from the same query, "
                     "so tuning was not considered")
    else:
        top = sum(sorted(em, reverse=True)[:CONCENTRATION_TOP])
        if top > total:
            notes.append(f"entityMatches top {CONCENTRATION_TOP} ({top:g}) exceed entityTotal ({total:g}): the figures "
                         "come from different queries or windows, so tuning was not considered")
        elif piped and col not in set().union(*(group_keys(q) for q in bs)):
            notes.append(f"the share was measured on the rule's input events, and {col} is not a group-by key of the "
                         "body, so it does not say which entities raise notifications: tuning was not considered")
        else:
            share = top / total
            residual = rate * (1 - share)
            out["measured"]["topEntityShare"] = round(share, 3)
            if share >= CONCENTRATION_SHARE and residual <= b:
                basis = " (measured on the rule's input events, a proxy for its rows)" if piped else ""
                out["homes"].append({"home": "tuned alert", "next": "L7: name the noise driver on the top entities, exclude the "
                                     "benign twin's distinguishing field (an allow-list needs a policy source and an owner), "
                                     "then rerun the backtest on the tuned body", "skill": "detection-lab L7"})
                return done("ALERT_AFTER_TUNING", f"{rate:g} per day is {over:.1f}x the budget of {b:g}, but the top "
                            f"{CONCENTRATION_TOP} entities carry {share:.0%} of the matches (threshold "
                            f"{CONCENTRATION_SHARE:.0%}){basis}; without them the estimate is {residual:.2g} per day "
                            "(an estimate: the rerun backtest decides)")
    pivots = [pivot(q, col) for q in bs] if col else []
    if col and any(p is None for p in pivots):
        notes.append("a body with no initial filter gets no pivot: write the entity filter into it by hand")
    pivots = [p for p in pivots if p]
    pivot_home = {"home": "investigation pivot", "queries": pivots,
                  "next": f"an SDL dashboard panel with a {col} parameter (sdl-dashboard skill, parameters and filters), "
                          f"and the same query in the description of the alerting rules whose alerts carry {col}, so "
                          "triage runs it for the alert's entity and time", "skill": "sdl-dashboard"} if col else \
        {"home": "investigation pivot", "queries": [], "next": "name an entity column (spec.entities) first: a pivot needs one"}
    is_corr = spec.get("type") == "correlation" or bool((spec.get("correlation") or {}).get("subQueries"))
    if over <= CORRELATION_MAX_OVER and not is_corr:
        out["homes"] = [{"home": "correlation sub-query", "next": f"L3/L4: pair this query with a second, independent signal "
                         f"on the same {col or 'entity'} in a correlation rule (rule-types.md row 4), then prove and "
                         "backtest the correlation", "skill": "detection-lab L3"}, pivot_home]
        return done("CORRELATION_SIGNAL", f"{rate:g} per day is {over:.1f}x the budget of {b:g} (correlation up to "
                    f"{CORRELATION_MAX_OVER:g}x): too noisy alone, useful when it co-occurs with a second signal")
    homes = [pivot_home]
    ent, act = _num(backtest.get("distinctEntities")), _num(backtest.get("activeDays"))
    missing = [k for k, v in (("distinctEntities", ent), ("activeDays", act), ("days", days)) if not v]
    if missing:
        notes.append(f"{', '.join(missing)} not recorded: a context lookup was not considered")
    elif act > days or (total and ent > total):
        notes.append(f"inconsistent figures (activeDays {act:g} of {days:g} days, distinctEntities {ent:g}, entityTotal "
                     f"{total if total is None else format(total, 'g')}): a context lookup was not considered")
    elif act >= STABLE_DAY_SHARE * days and ent <= STABLE_MAX_ENTITIES:
        homes.append({"home": "context lookup", "next": f"a baseline table of the {ent:g} {col or 'entity'} values that "
                      f"match on most days ({act:g} of {days:g}; thresholds {STABLE_DAY_SHARE:.0%} of days and at most "
                      f"{STABLE_MAX_ENTITIES} entities), refreshed one day per run by a scheduled job outside the rule "
                      "(savelookup is refused in a scheduled body); triage joins it with | lookup to see whether an "
                      "alert's entity normally does this", "skill": "powerquery, hyperautomation"})
    else:
        notes.append(f"no context lookup: {ent:g} entities on {act:g} of {days:g} days (needs at most "
                     f"{STABLE_MAX_ENTITIES} entities on at least {STABLE_DAY_SHARE:.0%} of days)")
    out["homes"] = homes
    why = (f"already a correlation ({over:.1f}x the budget of {b:g})" if is_corr and over <= CORRELATION_MAX_OVER
           else f"{over:.1f}x the budget of {b:g} (more than {CORRELATION_MAX_OVER:g}x)")
    return done("INVESTIGATION_AID", f"{rate:g} per day is {why}: no alert; keep the logic where investigations can use it")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("queries")
    q.add_argument("spec")
    a_ = sub.add_parser("advise")
    a_.add_argument("spec")
    a_.add_argument("--backtest")
    a_.add_argument("--budget", type=float)
    a = ap.parse_args(argv)
    spec = load_json(a.spec)
    if not isinstance(spec, dict):
        print("spec must be a JSON object", file=sys.stderr)
        return 1
    if a.cmd == "queries":
        r = distribution_queries(spec)
        emit(r)
        return 0 if r["ok"] else 1
    try:
        emit(advise(spec, load_json(a.backtest) if a.backtest else None, a.budget))
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
