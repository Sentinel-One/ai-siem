#!/usr/bin/env python3
"""Choose the Tier 2 DFIR queries for the entities that earned a deep look. Standard library only.

Entry: an entity group with score >= 45, or hits in two or more tactics, or a critical-severity hit,
or an entity named with --trigger. At most `maxEntities` entities (highest score first).

Per entity the queries are ordered by stage (selection.json `stages`):
  technique  queries matching a confirmed technique (exact id, then the same parent technique)
  core       the entity type's core set
  tactic     other queries of a confirmed tactic
  next       queries of the follow-on tactics in pivotMap
  trigger    for a triggered entity, every remaining query that pivots on its type

`maxQueries` is shared across entities by need (water fill). Within an entity's share, technique
queries take up to `techniqueShare`, technique plus core up to `coreShare`, then stages take turns.

Writes <case>/analysis/hunt/tier2_targets.json for `hunt_compile.py compile --tier 2`.
"""

import argparse
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
import math
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hunt_compile as hc  # noqa: E402

UTC = timezone.utc
ENTRY_SCORE = 45
PIVOT_TYPES = {"host", "user", "ip", "domain", "hash"}


def to_iso(ns_value, fallback):
    if ns_value:
        return datetime.fromtimestamp(ns_value / 1e9, UTC).replace(microsecond=0)
    return fallback


def iso(value):
    return value.isoformat().replace("+00:00", "Z")


def eligible(groups, hits_by_fp, triggers, max_entities):
    chosen = []
    for group in groups:
        if group["entityType"] not in PIVOT_TYPES or not group.get("entity"):
            continue
        critical = any(hits_by_fp.get(fp, {}).get("severity") == "critical" for fp in group["hits"])
        triggered = group["entity"] in triggers
        reasons = []
        if group["score"] >= ENTRY_SCORE:
            reasons.append(f"score {group['score']}")
        if len(group["tactics"]) >= 2:
            reasons.append(f"{len(group['tactics'])} tactics")
        if critical:
            reasons.append("critical hit")
        if triggered:
            reasons.append("analyst trigger")
        if reasons:
            chosen.append({**group, "entry": reasons, "triggered": triggered})
    chosen.sort(key=lambda g: (not g["triggered"], -g["score"], -len(g["tactics"])))
    return chosen[:max_entities]


def staged(group, packs, selection):
    etype = group["entityType"]
    usable = [q for q in packs if etype in q.get("pivots", [])]
    techniques = group["techniques"]
    parents = {t.split(".")[0] for t in techniques}
    stages = OrderedDict((s, []) for s in selection.get("stages", ["technique", "core", "tactic", "next", "trigger"]))
    taken = set()

    def take(stage, query):
        if query["id"] not in taken:
            taken.add(query["id"])
            stages[stage].append(query["id"])

    for exact in (True, False):
        for q in usable:
            qt = q.get("techniques", [])
            if (exact and set(qt) & set(techniques)) or (not exact and {t.split(".")[0] for t in qt} & parents):
                take("technique", q)
    by_id = {q["id"]: q for q in usable}
    for qid in selection.get("core", {}).get(etype, []):
        if qid in by_id:
            take("core", by_id[qid])
    for q in usable:
        if q.get("tactic") in group["tactics"]:
            take("tactic", q)
    for tactic in group["tactics"]:
        for nxt in selection.get("pivotMap", {}).get(tactic, []):
            if nxt in group["tactics"]:
                continue
            for q in usable:
                if q.get("tactic") == nxt:
                    take("next", q)
    if group.get("triggered"):
        for q in usable:
            take("trigger", q)
    return stages


def fit(stages, share, budgets):
    picked = []
    technique_cap = math.ceil(share * float(budgets.get("techniqueShare", 0.4)))
    core_cap = math.ceil(share * float(budgets.get("coreShare", 0.7)))
    for qid in stages.get("technique", [])[:technique_cap]:
        picked.append((qid, "technique"))
    for qid in stages.get("core", []):
        if len(picked) >= core_cap:
            break
        picked.append((qid, "core"))
    queues = {s: [q for q in ids if q not in {p for p, _ in picked}] for s, ids in stages.items()}
    while len(picked) < share and any(queues.values()):
        for stage, queue in queues.items():
            if queue and len(picked) < share:
                picked.append((queue.pop(0), stage))
    return picked[:share]


def water_fill(needs, total):
    shares = [0] * len(needs)
    remaining = total
    active = [i for i, n in enumerate(needs) if n > 0]
    while remaining > 0 and active:
        each = max(1, remaining // len(active))
        for i in list(active):
            give = min(each, needs[i] - shares[i], remaining)
            shares[i] += give
            remaining -= give
            if shares[i] >= needs[i]:
                active.remove(i)
            if remaining <= 0:
                break
    return shares


def select(hits, packs, selection, case_window, triggers=()):
    budgets = selection.get("budgets", {})
    hits_by_fp = {h["fingerprint"]: h for h in hits.get("hits", [])}
    groups = eligible(hits.get("groups", []), hits_by_fp, set(triggers), int(budgets.get("maxEntities", 8)))
    plans = [staged(g, packs, selection) for g in groups]
    needs = [len({q for ids in p.values() for q in ids}) for p in plans]
    shares = water_fill(needs, int(budgets.get("maxQueries", 120)))
    by_id = {q["id"]: q for q in packs}
    lookback = timedelta(hours=float(budgets.get("lookbackHours", 6)))
    long_days = timedelta(days=float(budgets.get("longLookbackDays", 7)))
    win_start, win_end = case_window
    targets, entities = [], []
    for group, plan, share in zip(groups, plans, shares):
        first = to_iso(group.get("first"), win_start)
        last = to_iso(group.get("last"), win_end)
        picked = fit(plan, share, budgets)
        entities.append({"entity": group["entity"], "entityType": group["entityType"], "group": group["group"],
                         "entry": group["entry"], "share": share, "queries": [q for q, _ in picked]})
        for qid, stage in picked:
            query = by_id[qid]
            start = (last - long_days) if query.get("long") else (first - lookback)
            end = min(win_end, last + timedelta(hours=1)) if last < win_end else win_end
            if end <= start:
                end = start + timedelta(hours=1)
            targets.append({"query": qid, "entityType": group["entityType"], "entity": group["entity"],
                            "values": [group["entity"]], "start": iso(start), "end": iso(end), "stage": stage})
    return targets, entities


def merge_hits(files):
    """Merge hits files (baseline and threat-led Tier 1, full runs): one hit per fingerprint, regrouped."""
    import hunt_eval
    by_fp = {}
    for data in files:
        for hit in data.get("hits", []):
            by_fp.setdefault(hit["fingerprint"], hit)
    hits = list(by_fp.values())
    return {"hits": hits, "groups": hunt_eval.group_hits([h for h in hits if h.get("status") != "suppressed"])}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--case-dir", default=".")
    parser.add_argument("--hits", type=Path, nargs="*",
                        help="hits files (default: every hits_tier1*.json and hits_tierfull.json of the run, merged)")
    parser.add_argument("--trigger", action="append", default=[], help="Entity value to take deep regardless of score")
    args = parser.parse_args(argv)
    root, case = hc.load_case(args.case_dir)
    hunt_dir = root / "analysis" / "hunt"
    paths = args.hits or sorted([*hunt_dir.glob("hits_tier1*.json"), *hunt_dir.glob("hits_tierfull.json")])
    if not paths:
        raise SystemExit("No hits file. Evaluate Tier 1 (or a full run) first.")
    hits = merge_hits([hc.read_json(p) for p in paths])
    lib = hc.tenant_library(case)
    sc, _ = hc.postmortem()
    targets, entities = select(hits, lib["packs"], lib["selection"], sc.window(case), args.trigger)
    unmatched = set(args.trigger) - {e.get("entity") for e in entities}
    if unmatched:
        print(f"warning: no hit group for trigger(s) {', '.join(sorted(unmatched))}: nothing selected for them. "
              "Hunt them first (Tier 1 targets), or investigate them with soc-investigator.", file=sys.stderr)
    hc.write_json(hunt_dir / "tier2_targets.json", targets)
    hc.write_json(hunt_dir / "tier2_entities.json", entities)
    print(f"Tier 2: {len(entities)} entities, {len(targets)} DFIR queries -> {hunt_dir / 'tier2_targets.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
