#!/usr/bin/env python3
"""Offline replay: test a rule body on cached or synthetic events before spending tenant queries.

The loop it supports:
  1. plan     one projection query per UTC day that pulls only the fields the rule reads
  2. ingest   file each day's powerquery_run output (outputFile *.jsonl) into a local cache
  3. parity   prove the offline result equals one tenant run over the same window
  4. replay   re-run the rule at its real cadence over the cached history
  5. sweep    alert counts across threshold values
  6. fixtures labelled positive and negative events, with a gate verdict
  7. run      one offline run (event-level output feeds lab_bridge.mjs diff)

Correlation and First Seen specs (dl_realtime.py) pull one projection per sub-query or filter; the tenant does
the matching in the pull, and replay models the sequence or newness logic over the cached events. Every replay
also reports the asset each predicted alert would bind to.

The tenant stays the last step: a final backtest and the alert proof
(prove-it-fires.md). Offline results are only trusted after `parity` passes.

Usage:
  dl_replay.py plan     --spec spec.json --cache DIR --days 30 [--end YYYY-MM-DD]
  dl_replay.py ingest   --cache DIR --day YYYY-MM-DD --file out.jsonl
  dl_replay.py run      --spec spec.json --cache DIR [--from D --to D] [--out rows.json]
  dl_replay.py parity   --spec spec.json --cache DIR --tenant tenant.json --from D --to D
  dl_replay.py replay   --spec spec.json --cache DIR [--from D --to D]
  dl_replay.py sweep    --spec spec.json --cache DIR (--threshold 0,1,5 | --literal 250 --values 100..500:50)
  dl_replay.py fixtures --spec spec.json --fixtures cases.json

  (--query '<pq>' may replace --spec for plan, run and parity.)

Exit status: 0 done or PASS, 2 bad input, 3 BLOCK, 4 WITHHELD, 5 UNSUPPORTED (run it on the tenant).
The cache must live outside every git repository: it holds real telemetry.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import os
import re
import sys
from bisect import bisect_left
from collections import Counter, defaultdict
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import RUN_FIELD, emit, load_json, strip_strings  # noqa: E402
from dl_pqeval import Compiled, PQError, Unsupported, parse_ts  # noqa: E402
import dl_realtime as RT  # noqa: E402

EXIT_OK, EXIT_BAD, EXIT_BLOCK, EXIT_WITHHELD, EXIT_UNSUPPORTED = 0, 2, 3, 4, 5
CACHE_SCHEMA = "dl-replay-cache/1"
DAY_ROW_CAP = 100000          # the projection query's | limit; a day that reaches it is incomplete
NS_MIN = 60 * 10 ** 9
NS_DAY = 86400 * 10 ** 9
THRESHOLD_OPS = {"Greater": lambda c, v: c > v, "GreaterOrEqual": lambda c, v: c >= v, "Less": lambda c, v: c < v,
                 "LessOrEqual": lambda c, v: c <= v, "Equal": lambda c, v: c == v}
THRESHOLD_OPS_MEASURED = ("Greater",)


class BadInput(Exception):
    pass


# ----------------------------------------------------------------------------- cache

def _git_root_of(path: str) -> str | None:
    d = os.path.realpath(path)
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


def guard_cache(cache: str) -> None:
    """The cache holds real telemetry: refuse any directory inside a git work tree."""
    probe = cache
    while not os.path.exists(probe):
        parent = os.path.dirname(os.path.abspath(probe))
        if parent == probe:
            break
        probe = parent
    root = _git_root_of(probe)
    if root:
        raise BadInput(f"the replay cache must live outside every git repository (inside {root}): use a folder in your "
                       "working directory, never a repo")


def projection(query: str, extra: tuple | list = ()) -> tuple[str, str, list[str]]:
    """(projection query, key, fields): the rule's initial filter, proof events excluded, only the fields it reads
    plus `extra` (entity and binding fields a real-time model needs)."""
    comp = Compiled(query)
    fields = sorted(comp.fields() | {"timestamp"} | set(extra))
    head = comp.initial_text.strip()
    parts = [f"({head})" if head else "", f"!({RUN_FIELD} = *)"]
    pq = " ".join(p for p in parts if p) + " | columns " + ", ".join(fields) + f" | limit {DAY_ROW_CAP}"
    key = hashlib.sha256(pq.encode()).hexdigest()[:16]
    return pq, key, fields


def _day_bounds(day: str) -> tuple[str, str]:
    d = dt.date.fromisoformat(day)
    a = dt.datetime(d.year, d.month, d.day, tzinfo=dt.timezone.utc)
    b = a + dt.timedelta(days=1)
    return a.strftime("%Y-%m-%dT%H:%M:%SZ"), b.strftime("%Y-%m-%dT%H:%M:%SZ")


def plan(query: str, cache: str, days: int, end: str | None, extra: tuple | list = ()) -> dict:
    guard_cache(cache)
    pq, key, fields = projection(query, extra)
    last = dt.date.fromisoformat(end) if end else (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=1))
    day_list = [(last - dt.timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)]
    have = set(_manifest(cache, key).get("days", {}))
    pulls = []
    for d in day_list:
        if d in have:
            continue
        a, b = _day_bounds(d)
        pulls.append({"day": d, "startTime": a, "endTime": b, "query": pq,
                      "outputFile": os.path.join(os.path.abspath(cache), "incoming", f"{key}-{d}.jsonl")})
    return {"key": key, "fields": fields, "projection": pq, "daysWanted": len(day_list), "daysCached": len(day_list) - len(pulls),
            "pulls": pulls,
            "how": "Run each pull with powerquery_run (startTime, endTime, query, outputFile), then dl_replay.py ingest. "
                   "Past UTC days never change, so a cached day is never pulled again."}


def _sha256_file(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _manifest_path(cache: str, key: str) -> str:
    return os.path.join(cache, key, "manifest.json")


def _manifest(cache: str, key: str) -> dict:
    p = _manifest_path(cache, key)
    if os.path.exists(p):
        with open(p, encoding="utf-8") as fh:
            return json.load(fh)
    return {"schema": CACHE_SCHEMA, "key": key, "days": {}}


def _read_rows(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    s = text.strip()
    if not s:
        return []
    try:
        data = json.loads(s)
    except json.JSONDecodeError:
        data = None
    if data is None:  # JSON lines: one row object per line
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(data, dict) and not any(k in data for k in ("rows", "values", "data")):
        return [data]  # one JSON line
    if isinstance(data, dict):
        if isinstance(data.get("data"), dict):
            data = data["data"]
        if isinstance(data.get("rows"), list):
            return data["rows"]
        if isinstance(data.get("values"), list) and isinstance(data.get("columns"), list):
            names = [c.get("name") if isinstance(c, dict) else c for c in data["columns"]]
            return [dict(zip(names, v)) for v in data["values"]]
    if isinstance(data, list):
        return data
    raise BadInput(f"{path}: expected JSON lines, {{rows}} or {{columns, values}}")


def ingest(cache: str, day: str, file: str, key: str | None = None) -> dict:
    guard_cache(cache)
    dt.date.fromisoformat(day)
    m = re.search(r"([0-9a-f]{16})-(\d{4}-\d{2}-\d{2})\.jsonl$", os.path.basename(file))
    key = key or (m.group(1) if m else None)
    if not key:
        raise BadInput("pass --key (the plan's key) or keep the planned outputFile name")
    rows = _read_rows(file)
    if not rows:
        note = "no rows for this day"
    else:
        note = ""
    a, b = _day_bounds(day)
    lo, hi = parse_ts(a), parse_ts(b)
    bad = [r for r in rows if not (isinstance(r, dict) and parse_ts(r.get("timestamp")) is not None)]
    if bad:
        raise BadInput(f"{len(bad)} rows have no readable timestamp column: the projection must include timestamp")
    outside = sum(1 for r in rows if not (lo <= parse_ts(r["timestamp"]) < hi))
    if outside:
        raise BadInput(f"{outside} rows fall outside {day} UTC: pull exactly one UTC day per file")
    truncated = len(rows) >= DAY_ROW_CAP
    rows.sort(key=lambda r: parse_ts(r["timestamp"]))
    d = os.path.join(cache, key)
    os.makedirs(d, exist_ok=True)
    out = os.path.join(d, f"{day}.jsonl")
    with open(out + ".tmp", "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    os.replace(out + ".tmp", out)
    h = _sha256_file(out)
    man = _manifest(cache, key)
    man["days"][day] = {"rows": len(rows), "sha256": h, "truncated": truncated,
                        "ingestedAt": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    with open(_manifest_path(cache, key) + ".tmp", "w", encoding="utf-8") as fh:
        json.dump(man, fh, indent=1, sort_keys=True)
    os.replace(_manifest_path(cache, key) + ".tmp", _manifest_path(cache, key))
    return {"key": key, "day": day, "rows": len(rows), "truncated": truncated, "sha256": h,
            "note": ("the day reached the row cap: it is incomplete, so replay marks it and parity is withheld" if truncated else note)}


def load_cache(cache: str, key: str, start: str | None, end: str | None) -> tuple[list[dict], dict]:
    man = _manifest(cache, key)
    days = sorted(man.get("days", {}))
    if start:
        days = [d for d in days if d >= start]
    if end:
        days = [d for d in days if d <= end]
    rows: list[dict] = []
    for d in days:
        p = os.path.join(cache, key, f"{d}.jsonl")
        if _sha256_file(p) != man["days"][d]["sha256"]:
            raise BadInput(f"cached day {d} does not match its manifest hash: re-pull it")
        with open(p, encoding="utf-8") as fh:
            rows += [json.loads(line) for line in fh if line.strip()]
    info = {"days": days, "truncatedDays": [d for d in days if man["days"][d].get("truncated")]}
    return rows, info


# ----------------------------------------------------------------------------- spec helpers

REALTIME_TYPES = ("correlation", "uebafirstseen")


def is_realtime(spec: dict) -> bool:
    return spec.get("type") in REALTIME_TYPES


def spec_legs(spec: dict) -> list[tuple[str, list[str]]]:
    """(query, extra fields) per cached projection. A correlation has one per sub-query, First Seen one, a scheduled
    or single-event rule one (single-event adds the fields its alerts bind by)."""
    t = spec.get("type")
    if t == "correlation":
        cp = spec.get("correlation") or {}
        subs = cp.get("subQueries") or []
        if not isinstance(subs, list) or not subs:
            raise BadInput("correlation spec has no subQueries")
        for n, sq in enumerate(subs, 1):
            if not isinstance(sq, dict) or not isinstance(sq.get("query"), str) or not sq["query"].strip():
                raise BadInput(f"correlation sub-query {n} must be an object with a non-empty query")
            if "|" in strip_strings(sq["query"]):
                raise BadInput("a correlation sub-query takes one filter expression, no pipes")
        ent = cp.get("entity", "custom")
        if ent not in ("custom", "none") and ent not in RT.BUILTIN_ENTITY_FIELDS and not cp.get("entityFields"):
            raise Unsupported(f"correlation entity {ent!r} is not modelled")
        try:
            extra = RT.correlation_fields(cp)
            RT.minutes(cp.get("windowMinutes") or (cp.get("timeWindow") or {}).get("windowMinutes"), 60, "windowMinutes")
            for sq in subs:
                RT.minutes(sq.get("matchesRequired"), 1, "matchesRequired")
        except ValueError as exc:
            raise BadInput(str(exc))
        return [(sq["query"], extra) for sq in subs]
    if t == "uebafirstseen":
        fs = spec.get("firstSeen") or {}
        if not isinstance(fs.get("query"), str) or not fs["query"].strip():
            raise BadInput("First Seen spec needs firstSeen.query and firstSeen.entitiesAndFields")
        try:
            extra = RT.firstseen_fields(fs)
            RT.minutes(fs.get("windowMinutes"), 1440, "firstSeen.windowMinutes")
        except ValueError as exc:
            raise BadInput(str(exc))
        return [(fs["query"], extra)]
    return [(spec_query(spec), list(RT.BINDING_FIELDS) if t == "events" else [])]


def spec_query(spec: dict) -> str:
    if spec.get("type") not in (None, "scheduled", "events"):
        raise Unsupported(f"{spec.get('type')} rules (offline replay covers scheduled, single-event, correlation and "
                          "First Seen rules)")
    q = spec.get("query")
    if not q:
        raise BadInput("spec has no query")
    return q


def entity_columns(spec: dict) -> list:
    """The spec's entity columns. Each entry is {"column": name} or a bare column name."""
    out = []
    for e in spec.get("entities") or []:
        col = e if isinstance(e, str) else e.get("column") if isinstance(e, dict) else None
        if e is not None and not isinstance(e, (str, dict)):
            raise BadInput(f"entities: expected {{\"column\": name}} or a column name, got {e!r}")
        if col:
            out.append(col)
    return out


def schedule_of(spec: dict) -> dict:
    sp = spec.get("scheduled") or {}
    if spec.get("type") == "events":
        return {"interval": 1, "lookback": 1, "threshold": {"operator": "Greater", "value": 0}, "alertPerRow": True,
                "dedup": False}
    thr = sp.get("threshold") or {"operator": "Greater", "value": 0}
    if thr.get("operator") not in THRESHOLD_OPS:
        raise BadInput(f"threshold operator {thr.get('operator')!r} is not modelled")
    return {"interval": int(sp.get("runIntervalMinutes", 60)), "lookback": int(sp.get("lookbackWindowMinutes", 60)),
            "threshold": {"operator": thr.get("operator", "Greater"), "value": thr.get("value", 0)},
            "alertPerRow": bool(sp.get("alertPerRow", False)),
            "dedup": not bool(sp.get("disableStreaksLogic", False))}


# ----------------------------------------------------------------------------- run / parity

def _canon(v: Any) -> Any:
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, (int, float)):
        if isinstance(v, float) and math.isnan(v):
            return "NaN"
        return round(float(v), 6)
    if isinstance(v, str) and re.fullmatch(r"-?\d+(\.\d+)?", v):
        return round(float(v), 6)
    if isinstance(v, list):
        return tuple(sorted(json.dumps(x, sort_keys=True) for x in v))
    return v


def _canon_row(r: dict, cols: list[str]) -> tuple:
    return tuple((c, _canon(r.get(c))) for c in cols)


def run_offline(query: str, rows: list[dict], initial_applied: bool) -> list[dict]:
    comp = Compiled(query)
    return comp.run(rows, initial=not initial_applied)


def parity(offline: list[dict], tenant: list[dict], approximate: bool) -> dict:
    cols_o = sorted({k for r in offline for k in r})
    cols_t = sorted({k for r in tenant for k in r})
    if not offline and not tenant:
        return {"verdict": "WITHHELD", "reason": "both sides returned 0 rows: parity proves nothing on an empty window",
                "offlineRows": 0, "tenantRows": 0}
    if cols_o != cols_t:
        return {"verdict": "WITHHELD", "reason": "column sets differ", "offlineOnlyColumns": sorted(set(cols_o) - set(cols_t)),
                "tenantOnlyColumns": sorted(set(cols_t) - set(cols_o)), "offlineRows": len(offline), "tenantRows": len(tenant)}
    a = Counter(_canon_row(r, cols_o) for r in offline)
    b = Counter(_canon_row(r, cols_o) for r in tenant)
    only_o, only_t = a - b, b - a
    res = {"offlineRows": len(offline), "tenantRows": len(tenant), "columns": cols_o,
           "offlineOnly": sum(only_o.values()), "tenantOnly": sum(only_t.values())}
    if not only_o and not only_t:
        res["verdict"] = "PASS"
        return res
    res["verdict"] = "WITHHELD"
    res["reason"] = "rows differ" + (": the query uses an aggregate the tenant approximates (estimate_distinct)" if approximate else "")
    res["sampleOfflineOnly"] = [dict(k) for k in list(only_o)[:3]]
    res["sampleTenantOnly"] = [dict(k) for k in list(only_t)[:3]]
    return res


# ----------------------------------------------------------------------------- replay

def _fires(count: int, thr: dict) -> bool:
    return THRESHOLD_OPS[thr["operator"]](count, float(thr["value"]))


def run_offsets(interval_min: int, most: int = 12) -> list[int]:
    """Run start offsets (minutes) to try: the tenant staggers rule runs, so the offset is not known in advance."""
    n = max(1, min(interval_min, most))
    return sorted({round(k * interval_min / n) for k in range(n)})


def replay_rows(query: str, rows: list[dict], sched: dict, start_ns: int, end_ns: int, entities: list[str],
                initial_applied: bool, offset_min: int = 0, binding: list | None = None) -> dict:
    """Run the rule every `interval` minutes over [t - lookback, t), for t in (start + lookback, end], with runs at
    `offset_min` past the interval grid."""
    comp = Compiled(query)
    # apply the row-local prefix once; keep each surviving row's source time (a | columns stage may drop timestamp)
    timed = []
    for r_src, r in zip(rows, _prefix_with_source(comp, rows, initial_applied)):
        ts = parse_ts(r_src.get("timestamp"))
        if r is not None and ts is not None:
            timed.append((ts, r))
    timed.sort(key=lambda x: x[0])
    ts_sorted = [t for t, _ in timed]
    rows_sorted = [r for _, r in timed]
    iv, lb = sched["interval"] * NS_MIN, sched["lookback"] * NS_MIN
    aggregated = comp.first_group < len(comp.stages)
    first = start_ns + lb
    off = (offset_min % sched["interval"]) * NS_MIN
    first += (off - first) % iv  # runs fall at the chosen offset past the interval grid
    runs = fired = alerts = 0
    per_day: dict[str, int] = defaultdict(int)
    per_entity: Counter = Counter()
    alert_times = []
    alert_rows: list[dict] = []
    t = first
    while t <= end_ns:
        runs += 1
        lo, hi = bisect_left(ts_sorted, t - lb), bisect_left(ts_sorted, t)
        result = comp.rest(rows_sorted[lo:hi])
        count = len(result)
        if count and _fires(count, sched["threshold"]):
            fired += 1
            n = count if sched["alertPerRow"] else 1
            alerts += n
            per_day[dt.datetime.fromtimestamp(t / 1e9, dt.timezone.utc).date().isoformat()] += n
            alert_times.append(t)
            if binding is not None:
                alert_rows.extend(result)
            if entities:
                for ent in {tuple(str(r.get(e)) for e in entities) for r in result}:
                    per_entity[ent] += 1
        t += iv
    days = max(1, round((end_ns - start_ns) / NS_DAY))
    out = {"runs": runs, "firingRuns": fired, "alerts": alerts, "alertsPerDay": round(alerts / days, 2),
           "byDay": dict(sorted(per_day.items())), "entities": len(per_entity),
           "topEntities": [{"entity": list(k), "firingRuns": v} for k, v in per_entity.most_common(10)],
           "firstAlert": _iso(alert_times[0]) if alert_times else None, "lastAlert": _iso(alert_times[-1]) if alert_times else None,
           "model": f"every {sched['interval']} min over the previous {sched['lookback']} min; threshold "
                    f"{sched['threshold']['operator']} {sched['threshold']['value']} on the "
                    + ("result row count" if aggregated else "matching event count")
                    + ("; one alert per row" if sched["alertPerRow"] else "; one alert per firing run")}
    if sched.get("dedup"):
        out["dedup"] = ("deduplication is on (disableStreaksLogic false): the tenant can suppress an alert when the same "
                        "result repeats on the next run, so this count is an upper bound")
    if lb > iv:
        out["overlap"] = (f"lookback {sched['lookback']} min is longer than the interval {sched['interval']} min: one burst of "
                          "activity can fire on several consecutive runs; count unique entities, not alerts, for analyst load")
    if comp.approximate:
        out["approximate"] = "estimate_distinct is exact here and approximate on the tenant: thresholds near the edge can differ"
    if binding is not None:
        out["binding"] = (RT.binding_realtime(alert_rows) if sched["alertPerRow"] and not aggregated
                          else RT.binding_scheduled(alert_rows, binding))
    return out


def _prefix_with_source(comp: Compiled, rows: list[dict], initial_applied: bool) -> list[dict | None]:
    out = []
    for r in rows:
        if not initial_applied and not comp.initial_match(r):
            out.append(None)
            continue
        out.append(comp._row_stages(dict(r), comp.stages[:comp.row_local]))
    return out


def _iso(ns: int) -> str:
    return dt.datetime.fromtimestamp(ns / 1e9, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _window_ns(info_days: list[str], start: str | None, end: str | None) -> tuple[int, int]:
    if not info_days and not (start and end):
        raise BadInput("no cached days in the window")
    a = start or info_days[0]
    b = end or info_days[-1]
    return parse_ts(_day_bounds(a)[0]), parse_ts(_day_bounds(b)[1])


# ----------------------------------------------------------------------------- sweep

def _expand_values(spec: str) -> list[float]:
    m = re.fullmatch(r"\s*(-?\d+(?:\.\d+)?)\s*\.\.\s*(-?\d+(?:\.\d+)?)\s*:\s*(\d+(?:\.\d+)?)\s*", spec)
    if m:
        a, b, step = float(m.group(1)), float(m.group(2)), float(m.group(3))
        if step <= 0:
            raise BadInput("step must be positive")
        vals, x = [], a
        while x <= b + 1e-9:
            vals.append(x)
            x += step
        return vals
    return [float(x) for x in spec.split(",") if x.strip()]


def substitute_literal(query: str, literal: str, value: float) -> str:
    """Replace one numeric literal (outside strings) with a new value; it must occur exactly once."""
    blank = strip_strings(query)
    hits = [m for m in re.finditer(rf"(?<![\w.]){re.escape(literal)}(?![\w.])", blank)]
    if len(hits) != 1:
        raise BadInput(f"literal {literal!r} occurs {len(hits)} times outside strings; it must occur exactly once")
    m = hits[0]
    v = str(int(value)) if float(value).is_integer() else str(value)
    return query[:m.start()] + v + query[m.end():]


# ----------------------------------------------------------------------------- fixtures

def run_fixtures(spec: dict, fixtures: dict) -> dict:
    if is_realtime(spec):
        results = realtime_fixtures(spec, fixtures)
        return _fixture_verdict(results, "each case is one window; First Seen cases put prior values in `baseline`. "
                                         "They prove the logic, not the alert (prove-it-fires.md)")
    q = spec_query(spec)
    sched = schedule_of(spec)
    comp = Compiled(q)
    unit = "result rows" if comp.first_group < len(comp.stages) else "events"
    results = []
    for case in fixtures.get("cases") or []:
        label = case.get("label")
        if label not in ("positive", "negative"):
            raise BadInput(f"case {case.get('id')!r}: label must be positive or negative")
        events = case.get("events") or []
        if not events:
            raise BadInput(f"case {case.get('id')!r} has no events")
        res = comp.run(events, initial=True)
        count = len(res)
        fired = bool(count) and _fires(count, sched["threshold"])
        ok = fired if label == "positive" else not fired
        results.append({"id": case.get("id"), "label": label, "fired": fired, "count": count, "ok": ok,
                        "unit": unit})
    return _fixture_verdict(results, "fixtures run as one lookback window each; they prove the logic, not the schedule "
                                     "(use replay) or the alert (prove-it-fires.md)")


def _fixture_verdict(results: list[dict], note: str) -> dict:
    missed = [r["id"] for r in results if r["label"] == "positive" and not r["ok"]]
    noisy = [r["id"] for r in results if r["label"] == "negative" and not r["ok"]]
    pos = sum(1 for r in results if r["label"] == "positive")
    neg = sum(1 for r in results if r["label"] == "negative")
    if missed or noisy:
        verdict = "BLOCK"
    elif not pos or not neg:
        verdict = "WITHHELD"
    else:
        verdict = "PASS"
    out = {"verdict": verdict, "positives": pos, "negatives": neg, "missedPositives": missed, "firingNegatives": noisy,
           "cases": results, "note": note}
    if not pos or not neg:
        out["reason"] = "a fixture set needs at least one positive and one negative case"
    return out


# ----------------------------------------------------------------------------- real-time rules

def _ts(r: dict) -> int | None:
    return parse_ts(r.get("timestamp"))


def _load_leg(cache: str, query: str, extra: list, start: str | None, end: str | None) -> tuple[list[dict], dict]:
    _, key, _ = projection(query, extra)
    return load_cache(cache, key, start, end)


def realtime_replay(spec: dict, cache: str, start: str | None, end: str | None) -> dict:
    legs = spec_legs(spec)
    if spec["type"] == "correlation":
        cp = spec.get("correlation") or {}
        # every cached day is loaded: a sequence can start before --from; only alerts are bounded by it
        loaded = [_load_leg(cache, q, x, None, end) for q, x in legs]
        missing = [n + 1 for n, (_, i) in enumerate(loaded) if not i["days"]]
        if missing:
            raise BadInput(f"sub-quer{'y' if len(missing) == 1 else 'ies'} {missing} have no cached days: run plan and ingest each leg")
        days = sorted(d for d in set().union(*[set(i["days"]) for _, i in loaded]) if not start or d >= start)
        if not days:
            raise BadInput("no cached days from --from on")
        start_ns, end_ns = _window_ns(days, start, end)
        res = RT.correlation_replay([rows for rows, _ in loaded], cp, start_ns, end_ns, _ts)
        trunc = sorted({d for _, i in loaded for d in i["truncatedDays"] if d in days})
        gaps = {n + 1: sorted(set(days) - set(i["days"])) for n, (_, i) in enumerate(loaded) if set(days) - set(i["days"])}
        if gaps:
            res["legDayGaps"] = {"perLeg": gaps, "note": "a leg with a missing day cannot complete a sequence on that day"}
    else:
        fs = spec.get("firstSeen") or {}
        q, x = legs[0]
        rows, info = _load_leg(cache, q, x, None, end)
        if not info["days"]:
            raise BadInput("no cached days: run plan and ingest first")
        act_day = start or info["days"][0]
        start_ns, end_ns = _window_ns(info["days"], act_day, end)
        base_from = parse_ts(_day_bounds(info["days"][0])[0])
        res = RT.firstseen_replay(rows, fs, start_ns, end_ns, _ts, base_from)
        wmin = RT.minutes(fs.get("windowMinutes"), 1440, "firstSeen.windowMinutes")
        need, d = [], dt.datetime.fromtimestamp((start_ns - wmin * 60 * 10**9) / 1e9, dt.timezone.utc).date()
        while d.isoformat() < act_day:
            need.append(d.isoformat())
            d += dt.timedelta(days=1)
        gap = [x for x in need if x not in info["days"] and x >= info["days"][0]]
        if gap:
            res["baselineMissingDays"] = {"days": gap, "note": "values seen only on these days look new, so the count "
                                                               "is inflated: pull and ingest them"}
        days = [d for d in info["days"] if d >= act_day]
        trunc = info["truncatedDays"]
        if not start:
            res["activation"] = ("no --from: activation is the first cached day, so the baseline is empty and every value "
                                 "looks new. Pass --from a day at least windowMinutes after the first cached day")
    res["window"] = {"from": _iso(start_ns), "to": _iso(end_ns), "days": len(days)}
    if trunc:
        res["incompleteDays"] = trunc
    res["check"] = ("the tenant matched every event in the pull, so leg membership is exact; the sequence or newness logic "
                    "is the model above. The alert proof (prove-it-fires.md) is the check of record")
    return res


def realtime_fixtures(spec: dict, fixtures: dict) -> dict:
    spec_legs(spec)  # refuses a malformed spec before any case runs
    results = []
    if spec.get("type") == "correlation":
        cp = spec.get("correlation") or {}
        comps = [Compiled(s.get("query") or "") for s in cp.get("subQueries") or []]
    for case in fixtures.get("cases") or []:
        label = case.get("label")
        if label not in ("positive", "negative"):
            raise BadInput(f"case {case.get('id')!r}: label must be positive or negative")
        events = case.get("events") or []
        if not events:
            raise BadInput(f"case {case.get('id')!r} has no events")
        try:
            if spec.get("type") == "correlation":
                r = RT.correlation_fixture(events, lambda i, row: comps[i].initial_match(row), cp, _ts)
            else:
                fs = spec.get("firstSeen") or {}
                comp = Compiled(fs.get("query") or "")
                keep = [e for e in events if comp.initial_match(e)]
                base = [e for e in case.get("baseline") or [] if comp.initial_match(e)]
                r = RT.firstseen_fixture(base, keep, fs, _ts) if keep else {"fired": False, "count": 0, "unit": "alerts"}
        except ValueError as exc:
            raise BadInput(f"case {case.get('id')!r}: {exc}")
        ok = r["fired"] if label == "positive" else not r["fired"]
        results.append(dict(r, id=case.get("id"), label=label, ok=ok))
    return results


# ----------------------------------------------------------------------------- CLI

def _query_from(a) -> tuple[str, dict]:
    if a.spec:
        spec = load_json(a.spec)
        if is_realtime(spec):
            spec_legs(spec)  # validates the spec
            return "", spec
        return spec_query(spec), spec
    if getattr(a, "query", None):
        return a.query, {"query": a.query}
    raise BadInput("give --spec or --query")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p, cache=True, window=True):
        p.add_argument("--spec")
        p.add_argument("--query")
        if cache:
            p.add_argument("--cache", required=True)
        if window:
            p.add_argument("--from", dest="start")
            p.add_argument("--to", dest="end")
    p = sub.add_parser("plan"); common(p, window=False); p.add_argument("--days", type=int, default=30); p.add_argument("--end")
    p = sub.add_parser("ingest"); p.add_argument("--cache", required=True); p.add_argument("--day", required=True)
    p.add_argument("--file", required=True); p.add_argument("--key")
    p = sub.add_parser("run"); common(p); p.add_argument("--out"); p.add_argument("--id-field")
    p = sub.add_parser("parity"); common(p); p.add_argument("--tenant", required=True)
    p = sub.add_parser("replay"); common(p)
    p = sub.add_parser("sweep"); common(p); p.add_argument("--threshold"); p.add_argument("--literal"); p.add_argument("--values")
    p = sub.add_parser("fixtures"); p.add_argument("--spec", required=True); p.add_argument("--fixtures", required=True)
    a = ap.parse_args(argv)

    try:
        if a.cmd == "plan":
            q, spec = _query_from(a)
            legs = spec_legs(spec) if a.spec else [(q, [])]
            plans = [plan(lq, a.cache, a.days, a.end, x) for lq, x in legs]
            if is_realtime(spec):
                for n, p_ in enumerate(plans, 1):
                    p_["leg"] = n
                emit({"legs": plans, "pulls": sum(len(p_["pulls"]) for p_ in plans),
                      "how": plans[0]["how"] + (" First Seen needs windowMinutes of history before the day you replay "
                                                "from: add those days to --days." if spec["type"] == "uebafirstseen" else "")})
            else:
                emit(plans[0])
            return EXIT_OK
        if a.cmd == "ingest":
            emit(ingest(a.cache, a.day, a.file, a.key))
            return EXIT_OK
        if a.cmd == "fixtures":
            res = run_fixtures(load_json(a.spec), load_json(a.fixtures))
            emit(res)
            return {"PASS": EXIT_OK, "BLOCK": EXIT_BLOCK}.get(res["verdict"], EXIT_WITHHELD)

        q, spec = _query_from(a)
        guard_cache(a.cache)
        if is_realtime(spec):
            if a.cmd == "replay":
                emit(realtime_replay(spec, a.cache, a.start, a.end))
                return EXIT_OK
            if a.cmd == "parity":
                emit({"verdict": "NOT_APPLICABLE",
                      "reason": "the tenant evaluates each sub-query or filter when the cache is pulled, so there is no "
                                "offline filter to check; the alert proof checks the sequence or newness logic"})
                return EXIT_OK
            raise Unsupported(f"{a.cmd} for {spec['type']} rules: use replay and fixtures")
        _, key, _ = projection(q, spec_legs(spec)[0][1] if a.spec else ())
        rows, info = load_cache(a.cache, key, a.start, a.end)
        start_ns, end_ns = _window_ns(info["days"], a.start, a.end)
        rows = [r for r in rows if start_ns <= (parse_ts(r.get("timestamp")) or -1) < end_ns]
        if a.cmd == "run":
            out = run_offline(q, rows, initial_applied=True)
            res = {"rows": len(out), "days": info["days"], "truncatedDays": info["truncatedDays"]}
            if a.id_field:
                missing = sum(1 for r in out if r.get(a.id_field) in (None, ""))
                if missing:
                    raise BadInput(f"{missing} result rows have no {a.id_field}: the Detection Diff needs one row per event with a stable id")
                res["eventLevel"] = True
            if a.out:
                with open(a.out, "w", encoding="utf-8") as fh:
                    json.dump({"rows": out}, fh)
                res["out"] = a.out
            else:
                res["sample"] = out[:5]
            emit(res)
            return EXIT_OK
        if a.cmd == "parity":
            if info["truncatedDays"]:
                emit({"verdict": "WITHHELD", "reason": f"cached days {info['truncatedDays']} reached the row cap"})
                return EXIT_WITHHELD
            tenant = _read_rows(a.tenant)
            comp = Compiled(q)
            res = parity(run_offline(q, rows, initial_applied=True), tenant, comp.approximate)
            res["window"] = {"from": _iso(start_ns), "to": _iso(end_ns)}
            res["how"] = "Run the same query on the tenant with exactly this startTime and endTime."
            emit(res)
            return EXIT_OK if res["verdict"] == "PASS" else EXIT_WITHHELD
        sched = schedule_of(spec)
        ents = entity_columns(spec)
        if a.cmd == "replay":
            res = replay_rows(q, rows, sched, start_ns, end_ns, ents, initial_applied=True,
                              binding=spec.get("entities") or [])
            offs = run_offsets(sched["interval"])
            if len(offs) > 1:
                counts = [replay_rows(q, rows, sched, start_ns, end_ns, ents, True, o)["alerts"] for o in offs]
                res["alertsByRunOffset"] = {"min": min(counts), "max": max(counts), "offsetsMinutes": offs,
                                            "note": "the tenant staggers rule runs; the headline numbers use offset 0"}
            res["window"] = {"from": _iso(start_ns), "to": _iso(end_ns), "days": len(info["days"])}
            if info["truncatedDays"]:
                res["incompleteDays"] = info["truncatedDays"]
            if sched["threshold"]["operator"] not in THRESHOLD_OPS_MEASURED:
                res["warning"] = f"threshold operator {sched['threshold']['operator']} is modelled but not measured on the tenant"
            emit(res)
            return EXIT_OK
        if a.cmd == "sweep":
            points = []
            if a.threshold:
                for v in _expand_values(a.threshold):
                    s2 = dict(sched, threshold={"operator": sched["threshold"]["operator"], "value": v})
                    r = replay_rows(q, rows, s2, start_ns, end_ns, ents, True)
                    points.append({"threshold": v, "alerts": r["alerts"], "firingRuns": r["firingRuns"], "entities": r["entities"]})
            elif a.literal and a.values:
                for v in _expand_values(a.values):
                    q2 = substitute_literal(q, a.literal, v)
                    r = replay_rows(q2, rows, sched, start_ns, end_ns, ents, True)
                    points.append({"value": v, "alerts": r["alerts"], "firingRuns": r["firingRuns"], "entities": r["entities"]})
            else:
                raise BadInput("sweep needs --threshold LIST or --literal N --values LIST")
            emit({"window": {"from": _iso(start_ns), "to": _iso(end_ns)}, "points": points,
                  "note": "a sweep shows volume only, with runs at offset 0 and every firing run counted; pick a value with the "
                          "tuning gates (dl_tune_gate.py) and labelled cases"})
            return EXIT_OK
    except Unsupported as exc:
        emit({"verdict": "UNSUPPORTED", "reason": str(exc), "next": "run this query on the tenant; the offline evaluator does not model it"})
        return EXIT_UNSUPPORTED
    except PQError as exc:
        emit({"verdict": "BLOCK", "reason": f"the tenant rejects this query or silently returns 0 rows: {exc}", "next": "fix it (dl_lint.py names the rule)"})
        return EXIT_BLOCK
    except (BadInput, ValueError, OSError, json.JSONDecodeError) as exc:
        emit({"error": str(exc)})
        return EXIT_BAD
    return EXIT_BAD


if __name__ == "__main__":
    sys.exit(main())
