#!/usr/bin/env python3
"""Compare grouped counts from a baseline and a candidate query, at the aggregate level only.

Usage:
  dl_compare.py aggregate --baseline b.json --candidate c.json --key k1[,k2] --count COL
                          [--protect protect.json] [--window-days N]

Use it when the candidate returns grouped counts (one row per key with a count
column) and no event ids. The event-level Detection Diff (lab_bridge.mjs diff)
needs a stable event id on both sides and refuses aggregate rows. This script
reads counts per group, so it shows how much each group shrank, never which
events or required positives were kept. It never passes.

b.json / c.json: a powerquery_run result, either {"rows": [{...}, ...]} or the
2-D form {"columns": [{"name": ...}, ...], "values": [[...], ...]}, or a bare
list of row objects. Each row carries the key columns and the count column.

protect.json: {"keys": [<key>, ...], "why": "<what these keys carry>"}. A key is
a value (one key column), a list of values in --key order, or an object keyed
by column. Protected keys are the groups that carry required positives or
true-positive alerts.

Verdicts (precedence BLOCK > WITHHELD > AGGREGATE_ONLY):
  BLOCK           a protected key drops to 0 in the candidate              exit 3
  WITHHELD        a protected key decreases, is absent from the baseline,
                  no protected keys were given, or input rows were
                  rejected (the totals are incomplete)                     exit 4
  AGGREGATE_ONLY  the reduction figures, with the aggregate banner         exit 0
  bad input       key or count column absent from every row, bad files     exit 2
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import emit, load_json  # noqa: E402

SCHEMA = "dl-aggregate-compare/1"
BANNER = ("Aggregate comparison: counts per group, not event-level. It cannot show which events or required "
          "positives were kept.")
EXIT = {"AGGREGATE_ONLY": 0, "BLOCK": 3, "WITHHELD": 4}
NOTE_CAP = 20  # rejected rows listed one by one before the rest are summarised


def rows_of(data, label: str = "input") -> list[dict]:
    """Row objects from a powerquery_run result: {rows: [...]}, {columns, values} (2-D), or a bare list of rows.

    A {data: {...}} wrapper (the LRQ API shape) is unwrapped. Row lists of arrays are zipped with the column
    names. Anything else is a ValueError."""
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        data = data["data"]
    cols = None
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict):
        cols = data.get("columns")
        if isinstance(data.get("rows"), list):
            rows = data["rows"]
        elif isinstance(data.get("values"), list):
            rows = data["values"]
        else:
            raise ValueError(f"{label}: expected {{rows: [...]}}, {{columns, values}} or a list of row objects")
    else:
        raise ValueError(f"{label}: expected a JSON object or list, got {type(data).__name__}")
    names = None
    if cols is not None:
        if not isinstance(cols, list):
            raise ValueError(f"{label}: columns must be a list")
        names = [c.get("name") if isinstance(c, dict) else c for c in cols]
        if any(not isinstance(n, str) or not n for n in names):
            raise ValueError(f"{label}: every column needs a name")
    out = []
    for i, r in enumerate(rows):
        if isinstance(r, dict):
            out.append(r)
        elif isinstance(r, list) and names is not None:
            if len(r) != len(names):
                raise ValueError(f"{label}: row {i} has {len(r)} values for {len(names)} columns")
            out.append(dict(zip(names, r)))
        else:
            raise ValueError(f"{label}: row {i} is not a row object (a list of ids is event-level input: "
                             "use lab_bridge.mjs diff)")
    return out


def _count(v):
    """(value, problem). A finite non-negative number; numeric strings are read; bools and other types are not."""
    if v is None or isinstance(v, bool):
        return None, f"count {v!r} is not a number"
    x = None
    if isinstance(v, (int, float)):
        x = float(v)
    elif isinstance(v, str):
        try:
            x = float(v.strip())
        except ValueError:
            x = None
    if x is None or not math.isfinite(x):
        return None, f"count {v!r} is not a number"
    if x < 0:
        return None, f"count {v!r} is negative"
    return x, None


def _n(x):
    """An integral float as int, for output."""
    return int(x) if isinstance(x, float) and x.is_integer() else x


def _canon(v) -> str | None:
    """A match form for a key value: numbers and their string form compare equal ("5" == 5 == 5.0)."""
    if v is None:
        return None
    if isinstance(v, bool):
        return str(v).lower()
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, (dict, list)):
        return json.dumps(v, sort_keys=True)
    return str(v)


def _sort_key(t: tuple) -> tuple:
    return tuple((0, "") if x is None else (1, x) for x in t)


def _label(keydict: dict) -> str:
    return ", ".join(f"{k}={v!r}" for k, v in keydict.items())


def pct(n, d):
    return round(100.0 * n / d, 1) if d else None


def fold(rows: list[dict], keys: list[str], count_col: str, label: str, notes: list[str]) -> tuple[dict, int]:
    """{canonical key tuple: {"key": {col: value}, "count": n}} and the number of rejected rows."""
    if rows:
        absent = [c for c in keys + [count_col] if not any(c in r for r in rows)]
        if absent:
            raise ValueError(f"{label}: column(s) {', '.join(absent)} absent from every row: not grouped counts by "
                             f"--key {','.join(keys)} --count {count_col}")
    out: dict = {}
    seen: dict = {}
    rejected = []
    nonint = 0
    for i, r in enumerate(rows):
        miss = [c for c in keys + [count_col] if c not in r]
        if miss:
            rejected.append(f"row {i} lacks {', '.join(miss)}")
            continue
        x, prob = _count(r[count_col])
        if prob:
            rejected.append(f"row {i} ({_label({k: r[k] for k in keys})}): {prob}")
            continue
        if not x.is_integer():
            nonint += 1
        t = tuple(_canon(r[k]) for k in keys)
        seen[t] = seen.get(t, 0) + 1
        if t in out:
            out[t]["count"] += x
        else:
            out[t] = {"key": {k: r[k] for k in keys}, "count": x}
    for t, n in seen.items():
        if n > 1:
            notes.append(f"{label}: key {_label(out[t]['key'])} appears in {n} rows: their counts were summed")
    if rejected:
        shown = rejected[:NOTE_CAP]
        more = f"; and {len(rejected) - NOTE_CAP} more" if len(rejected) > NOTE_CAP else ""
        notes.append(f"{label}: {len(rejected)} row(s) rejected: " + "; ".join(shown) + more)
    if nonint:
        notes.append(f"{label}: {nonint} row(s) carry a non-integer count: check --count names a count column")
    return out, len(rejected)


def _protected(protect, keys: list[str]) -> tuple[list[tuple], list[dict], str | None]:
    if not isinstance(protect, dict) or not isinstance(protect.get("keys"), list):
        raise ValueError('protect.json must be {"keys": [...], "why": "..."}')
    tuples, shown = [], []
    for i, e in enumerate(protect["keys"]):
        if isinstance(e, dict):
            miss = [k for k in keys if k not in e]
            if miss:
                raise ValueError(f"protect.json keys[{i}] lacks {', '.join(miss)}")
            vals = [e[k] for k in keys]
        elif isinstance(e, list):
            if len(e) != len(keys):
                raise ValueError(f"protect.json keys[{i}] has {len(e)} values for {len(keys)} key columns")
            vals = e
        elif len(keys) == 1:
            vals = [e]
        else:
            raise ValueError(f"protect.json keys[{i}]: with {len(keys)} key columns, give a list or an object")
        tuples.append(tuple(_canon(v) for v in vals))
        shown.append(dict(zip(keys, vals)))
    why = protect.get("why")
    return tuples, shown, why if isinstance(why, str) and why.strip() else None


def aggregate(baseline, candidate, keys: list[str], count_col: str, protect=None, window_days=None) -> dict:
    if not keys or any(not isinstance(k, str) or not k for k in keys) or len(set(keys)) != len(keys):
        raise ValueError("--key must name one or more distinct columns")
    if not isinstance(count_col, str) or not count_col or count_col in keys:
        raise ValueError("--count must name a column that is not a key column")
    if window_days is not None:
        if isinstance(window_days, bool) or not isinstance(window_days, (int, float)) or \
                not math.isfinite(window_days) or window_days <= 0:
            raise ValueError(f"--window-days must be a finite number greater than 0, got {window_days!r}")
    notes = ["Both inputs must come from the same window, the same initial filter and the same grouping: the "
             "script cannot check that."]
    brows, crows = rows_of(baseline, "baseline"), rows_of(candidate, "candidate")
    if not brows:
        raise ValueError("baseline: no rows: nothing to compare against")
    if not crows:
        notes.append("candidate: no rows: every baseline key reads as removed. Confirm the candidate query ran over "
                     "the same window.")
    b, b_rej = fold(brows, keys, count_col, "baseline", notes)
    c, c_rej = fold(crows, keys, count_col, "candidate", notes)
    block, withheld = [], []
    if b_rej or c_rej:
        withheld.append(f"{b_rej + c_rej} input row(s) were rejected (see notes): the totals are incomplete")

    universe = sorted(set(b) | set(c), key=_sort_key)
    tb = sum(v["count"] for v in b.values())
    tc = sum(v["count"] for v in c.values())
    rows, removed_keys, new_keys, unchanged = [], [], [], []
    for t in universe:
        kd = (b.get(t) or c.get(t))["key"]
        bv = b[t]["count"] if t in b else 0.0
        cv = c[t]["count"] if t in c else 0.0
        rows.append({"key": kd, "baseline": _n(bv), "candidate": _n(cv), "delta": _n(cv - bv), "sharePct": pct(bv, tb)})
        if bv > 0 and cv == 0:
            removed_keys.append(kd)
        elif bv == 0 and cv > 0:
            new_keys.append(kd)
        elif bv == cv:
            unchanged.append(kd)
    rows.sort(key=lambda r: (r["delta"], -r["baseline"]))

    removed = tb - tc
    totals = {"baseline": _n(tb), "candidate": _n(tc), "removed": _n(removed), "removedPct": pct(removed, tb),
              "text": (f"the candidate counts {_n(removed)} fewer than the baseline: {_n(removed)} of {_n(tb)} "
                       f"({pct(removed, tb)}%) by {count_col}" if removed >= 0 else
                       f"the candidate counts {_n(-removed)} more than the baseline ({_n(tc)} against {_n(tb)}) by "
                       f"{count_col}")}
    if window_days is not None:
        wd = float(window_days)
        totals["perDay"] = {"windowDays": _n(wd), "baseline": round(tb / wd, 2), "candidate": round(tc / wd, 2),
                            "text": f"{_n(tb)} over {_n(wd)} days is {round(tb / wd, 2)} per day; {_n(tc)} over "
                                    f"{_n(wd)} days is {round(tc / wd, 2)} per day"}
        notes.append(f"Per-day rates assume both queries ran over the same {_n(wd)}-day window.")

    protected = []
    why = None
    if protect is not None:
        ptuples, pshown, why = _protected(protect, keys)
        if ptuples and not why:
            notes.append("protect.json gives no why: record which required positives or true-positive alerts each "
                         "protected key carries.")
        for t, kd in zip(ptuples, pshown):
            bv = b[t]["count"] if t in b else 0.0
            cv = c[t]["count"] if t in c else 0.0
            if bv == 0:
                status = "NOT_IN_BASELINE"
                withheld.append(f"protected key {_label(kd)} has no baseline count: its coverage cannot be shown")
            elif cv == 0:
                status = "DROPPED_TO_ZERO"
                block.append(f"protected key {_label(kd)} drops from {_n(bv)} to 0: the candidate loses every "
                             "event of a group that carries required positives")
            elif cv < bv:
                status = "DECREASED"
                withheld.append(f"protected key {_label(kd)} falls from {_n(bv)} to {_n(cv)}: an aggregate cannot "
                                "show whether the removed events were the required positives")
            else:
                status = "KEPT_COUNT"
            protected.append({"key": kd, "baseline": _n(bv), "candidate": _n(cv), "status": status})
        if protected and all(p["status"] == "KEPT_COUNT" for p in protected):
            notes.append("Every protected key kept its count. A kept count is not proof the same events were kept.")
    if not protected:
        withheld.append("coverage of required positives not shown: aggregate only (no protected keys given)")

    verdict = "BLOCK" if block else "WITHHELD" if withheld else "AGGREGATE_ONLY"
    return {"schema": SCHEMA, "level": "aggregate", "eventLevel": False, "banner": BANNER,
            "verdict": verdict, "reasons": block + withheld if verdict != "AGGREGATE_ONLY" else
            [f"reduction by {count_col}: {totals['text']}; protected keys kept their counts"],
            "keyColumns": keys, "countColumn": count_col,
            "totals": totals, "rows": rows, "removedKeys": removed_keys, "newKeys": new_keys, "unchanged": unchanged,
            "protected": protected, "protectWhy": why,
            "next": "For event-level proof of which events and required positives were kept, return a stable event "
                    "id from both queries and run lab_bridge.mjs diff (tuning-and-diff.md).",
            "notes": notes}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("aggregate", help="compare grouped counts (never event-level)")
    g.add_argument("--baseline", required=True)
    g.add_argument("--candidate", required=True)
    g.add_argument("--key", required=True, help="key column(s), comma separated")
    g.add_argument("--count", required=True, help="the count column")
    g.add_argument("--protect", help="protect.json: keys that carry required positives or true-positive alerts")
    g.add_argument("--window-days", type=float)
    a = ap.parse_args(argv)
    try:
        keys = [k.strip() for k in a.key.split(",") if k.strip()]
        r = aggregate(load_json(a.baseline), load_json(a.candidate), keys, a.count.strip(),
                      load_json(a.protect) if a.protect else None, a.window_days)
    except (ValueError, OSError) as e:
        print(str(e), file=sys.stderr)
        return 2
    emit(r)
    return EXIT[r["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
