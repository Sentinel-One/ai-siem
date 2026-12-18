#!/usr/bin/env python3
"""Find every source on a tenant and measure whether it can carry a rule (L2 source readiness).

Usage:
  dl_sources.py discover-queries [--days N]
  dl_sources.py reconcile names.json hosts.json [--cross cross.json]
  dl_sources.py profile-queries --anchor-field dataSource.name|serverHost --anchor VALUE [--fields a,b]
                [--attribution a,b] [--discriminator F] [--event-time F [--time-format P | --event-time-unit U]]
                [--ingest-time F --ingest-time-unit U] [--top-values] [--days N]
  dl_sources.py profile results.json [--min-attribution PCT]
  dl_sources.py variants a.json b.json [--name-a A] [--name-b B] [--proven-by CITATION]
  dl_sources.py overlap-queries --a-field F --a VALUE --a-key FIELD --b-field F --b VALUE --b-key FIELD
                [--minutes N] [--end ISO]
  dl_sources.py overlap a.json b.json [--name-a A] [--name-b B] [--plan plan.json]
  dl_sources.py audit-selectors overlaps.json queries.json

A source is anchored by dataSource.name OR by serverHost: some sources carry no dataSource.name and are only found by
serverHost, so discovery enumerates both. Every generated query is UNTESTED until it runs on the tenant; each excludes
proof events (!(dtest_run = *)) and ingest-metering rows (tag != 'logVolume') in its initial filter.

discover-queries -> byDataSourceName, byServerHostOnly (rows with no dataSource.name) and nameHostPairs (serverHost per
dataSource.name). Save each result and run reconcile, which lists the sources with their anchor field and value and
flags the host-only ones (hostOnly: true).

profile-queries -> counts for one source: events, eventsPerDay, one population count per field, attribution coverage
(every attribution field present on the same event, against all events), per-variant counts of a discriminator field,
and ingestion latency. Latency compares the vendor's own event time (--event-time, a source field, parsed with
strptime and --time-format, default '%Y-%m-%dT%H:%M:%SZ', or an epoch number with --event-time-unit) against the
receive time, which defaults to SDL's `timestamp` (--ingest-time and --ingest-time-unit override it). `timestamp` is
the receive time only when the parser does not set event time from the log: when it does, the lag reads about 0 and
latency cannot be measured from these two fields, and the profile says so. A negative lag (clock skew or a
future-dated event) is reported, never clamped.

profile results.json -> dl-source-profile/1. results.json is the profile-queries resultsTemplate with each query's
result filled in (a number, a row object, a list of rows, or a powerquery_run result with columns and values):
  {"schema": "dl-source-profile/1", "anchor", "measuredAt", "window", "events",
   "fields": {name: {"populated", "of", "sharePct", "display"}},
   "attribution": {"fields", "populated", "of", "sharePct", "display", "minPct", "ok"} | null,
   "variants": [{"value", "events"}], "latency": {"p50Minutes", "p95Minutes", "maxMinutes", "samples", "basis"} | null,
   "notes"}

variants a.json b.json -> compares two variants' field lists (powerquery_schema_discover confirmedFields, a JSON list,
or an object with confirmedFields or fields). equivalent is true only when the field sets match AND --proven-by cites
the evidence that the fields mean the same thing; otherwise the statement is "not proven equivalent".

overlap-queries -> two key-list queries over one short window (default 5 minutes), one per feed: does a second feed
carry the same events as the first? Each lists the dedup key's values with a count per value. overlap a.json b.json
compares them -> dl-source-overlap/1 with the shared keys, the keys only one feed holds, keys repeated within a feed,
and a verdict: EXACT_DUPLICATE (every key in both), MOSTLY_SHARED (at least 90% of keys shared), PARTIAL_OVERLAP,
DISJOINT (none shared: complementary feeds, or a key that differs between them), or INCONCLUSIVE (a result was
row-capped, cut short, or empty). A wider window can hit the row cap and must not be quoted: the result shows it.

audit-selectors overlaps.json queries.json -> checks every query's dataSource.name and serverHost anchors against the
recorded overlaps (a list of overlap results): E_DOUBLE_COUNT when a query selects both copies of a duplicated feed,
W_OVERLAP_COUNTED_TWICE when it selects both of two partly overlapping feeds, W_INCOMPLETE_FEED when it selects one of
two feeds that each hold events the other lacks. queries.json is the dl_bulk.py input (JSON list, {"queries": [...]}
or CSV). Exit 1 when any query is flagged.

Bad input exits 2. Offline, stdlib only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
import sys
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import FIELD_RE, RUN_FIELD, emit, load_json  # noqa: E402

QUERIES_SCHEMA = "dl-source-queries/1"
LIST_SCHEMA = "dl-source-list/1"
PROFILE_SCHEMA = "dl-source-profile/1"
VARIANTS_SCHEMA = "dl-source-variants/1"
OVERLAP_SCHEMA = "dl-source-overlap/1"
AUDIT_SCHEMA = "dl-selector-audit/1"
OVERLAP_CAP = 100000
MOSTLY_SHARED_PCT = 90.0
ANCHOR_FIELDS = ("dataSource.name", "serverHost")
PLATFORM_HOST_PREFIX = "scalyr-"
EXCLUDE = f"tag != 'logVolume' !({RUN_FIELD} = *)"
ROW_CAP = 1000
DEFAULT_DAYS = 7
DEFAULT_MIN_ATTRIBUTION = 80.0
NS_PER = {"ns": 1, "us": 1_000, "ms": 1_000_000, "s": 1_000_000_000}
NS_PER_MINUTE = 60_000_000_000
DEFAULT_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
NEAR_ZERO_MINUTES = 0.5         # every lag within this of 0: the parser likely set timestamp from the event time
UNTESTED = "UNTESTED"


# --------------------------------------------------------------------------- shared helpers

def _num(v):
    """A finite, non-negative number, or None (bools, strings that are not numbers, NaN, inf, negatives)."""
    if v is None or isinstance(v, bool):
        return None
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if math.isfinite(x) and x >= 0 else None


def _signed(v):
    if v is None or isinstance(v, bool):
        return None
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if math.isfinite(x) else None


def _g(x: float) -> str:
    return f"{x:,.0f}" if float(x).is_integer() else f"{x:,.1f}"


def share(populated: float, total: float) -> dict:
    pct = round(100.0 * populated / total, 1) if total else None
    shown = "n/a" if pct is None else f"{pct:g}%"
    return {"populated": populated, "of": total, "sharePct": pct, "display": f"{shown} ({_g(populated)} of {_g(total)})"}


def _field(name: str, what: str) -> str:
    if not isinstance(name, str) or not FIELD_RE.match(name):
        raise ValueError(f"{what} {name!r} is not a field name")
    return name


def _csv(text: str | None, what: str) -> list[str]:
    if not text:
        return []
    out = [_field(x.strip(), what) for x in text.split(",") if x.strip()]
    return list(dict.fromkeys(out))


def anchor_term(field: str, value: str) -> str:
    if field not in ANCHOR_FIELDS:
        raise ValueError(f"--anchor-field must be one of {', '.join(ANCHOR_FIELDS)}, got {field!r}")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("--anchor is empty")
    if any(c in value for c in "'\"\\\n\r"):
        raise ValueError(f"--anchor {value!r} holds a quote, backslash or line break: anchor it by hand")
    return f"{field} = '{value}'"


def rows(obj: Any) -> list[dict]:
    """Normalise a query result to a list of row objects: a list of rows, {"rows": [...]}, or a powerquery_run
    result ({"data": {"columns": [{"name"}], "values": [[...]]}} or the same at the top level)."""
    if isinstance(obj, list):
        return [r for r in obj if isinstance(r, dict)]
    if not isinstance(obj, dict):
        return []
    for k in ("rows", "results"):
        if isinstance(obj.get(k), list):
            return rows(obj[k])
    data = obj.get("data") if isinstance(obj.get("data"), dict) else obj
    cols, vals = data.get("columns"), data.get("values")
    if isinstance(cols, list) and isinstance(vals, list):
        names = [c.get("name") if isinstance(c, dict) else c for c in cols]
        return [dict(zip(names, v)) for v in vals if isinstance(v, list)]
    return [obj]


def scalar(obj: Any, col: str) -> Any:
    if isinstance(obj, (int, float)) and not isinstance(obj, bool):
        return obj
    for r in rows(obj):
        if col in r:
            return r[col]
    return None


def _count_col(r: dict, key: str) -> Any:
    for c in ("events", "count", "dl_n"):
        if c in r:
            return r[c]
    return next((v for k, v in r.items() if k != key and _num(v) is not None), None)


# --------------------------------------------------------------------------- discovery

def discover_queries(days: int = DEFAULT_DAYS) -> dict:
    days = _days(days)
    w = f"{days}d"
    return {"schema": QUERIES_SCHEMA, "status": UNTESTED, "window": {"days": days, "startTime": w}, "queries": [
        {"name": "byDataSourceName", "status": UNTESTED, "startTime": w,
         "query": f"dataSource.name = * {EXCLUDE} | group events=count() by dataSource.name | sort -events | limit {ROW_CAP}",
         "record": "save the result as names.json"},
        {"name": "byServerHostOnly", "status": UNTESTED, "startTime": w,
         "query": f"!(dataSource.name = *) serverHost = * {EXCLUDE} | group events=count() by serverHost "
                  f"| sort -events | limit {ROW_CAP}",
         "record": "save the result as hosts.json: these sources are found only by serverHost"},
        {"name": "nameHostPairs", "status": UNTESTED, "startTime": w,
         "query": f"dataSource.name = * serverHost = * {EXCLUDE} | group events=count() by dataSource.name, serverHost "
                  f"| sort -events | limit {ROW_CAP}",
         "record": f"optional, save as cross.json for reconcile --cross; {ROW_CAP} rows means the list is capped"},
    ], "notes": [f"a source absent over {days} days is not proof it is not ingested: widen the window before concluding",
                 "run the queries with powerquery_run; each is UNTESTED until it has run"]}


def _days(v: Any) -> int:
    if isinstance(v, bool) or _num(v) is None or not float(v).is_integer() or int(v) < 1:
        raise ValueError(f"--days must be a whole number of days of at least 1, got {v!r}")
    return int(v)


def _named_counts(obj: Any, key: str, what: str) -> tuple[list[tuple[str, float]], list[str]]:
    out, notes = [], []
    rs = rows(obj)
    for r in rs:
        v = r.get(key)
        if not isinstance(v, str) or not v.strip():
            continue
        n = _num(_count_col(r, key))
        if n is None:
            raise ValueError(f"{what}: row for {v!r} has no event count")
        out.append((v, n))
    if len(rs) >= ROW_CAP:
        notes.append(f"{what} returned {len(rs)} rows: the list is capped, so sources may be missing")
    return out, notes


def reconcile(names: Any, hosts: Any, cross: Any = None) -> dict:
    named, notes = _named_counts(names, "dataSource.name", "names.json")
    host_only, n2 = _named_counts(hosts, "serverHost", "hosts.json")
    notes += n2
    pairs: list[tuple[str, str, float]] = []
    if cross is not None:
        for r in rows(cross):
            nm, h = r.get("dataSource.name"), r.get("serverHost")
            if isinstance(nm, str) and nm and isinstance(h, str) and h:
                pairs.append((nm, h, _num(_count_col(r, "serverHost")) or 0.0))
        if len(rows(cross)) >= ROW_CAP:
            notes.append(f"cross.json returned {ROW_CAP} or more rows: the host list per source is capped")
    sources = []
    for nm, n in sorted(named, key=lambda x: -x[1]):
        s = {"anchorField": "dataSource.name", "anchor": nm, "anchorQuery": anchor_term("dataSource.name", nm)
             if not any(c in nm for c in "'\"\\\n\r") else None, "events": n, "hostOnly": False}
        if cross is not None:
            s["serverHosts"] = sorted({h for a, h, _ in pairs if a == nm})
        sources.append(s)
    for h, n in sorted(host_only, key=lambda x: -x[1]):
        s = {"anchorField": "serverHost", "anchor": h, "anchorQuery": anchor_term("serverHost", h)
             if not any(c in h for c in "'\"\\\n\r") else None, "events": n, "hostOnly": True}
        if h.startswith(PLATFORM_HOST_PREFIX):
            s["platform"] = True
        also = sorted({a for a, hh, _ in pairs if hh == h})
        if also:
            s["alsoNamedAs"] = also
            notes.append(f"serverHost {h} also carries dataSource.name {', '.join(also)} on some events: "
                         f"{_g(n)} of its events carry no dataSource.name; profile both anchors")
        sources.append(s)
    platform = [h for h, _ in host_only if h.startswith(PLATFORM_HOST_PREFIX)]
    if platform:
        notes.append(f"{', '.join(platform)}: platform-internal streams (alert evaluation logs, ingest accounting), "
                     "not a customer log source; a rule rarely belongs on them")
    if host_only:
        notes.append(f"{len(host_only)} source(s) found only by serverHost: anchor their queries with serverHost, "
                     "a dataSource.name filter never matches them")
    notes.append("a source missing here is not proof it is absent: widen the window before concluding")
    return {"schema": LIST_SCHEMA, "sources": sources, "hostOnly": [h for h, _ in host_only], "notes": notes}


# --------------------------------------------------------------------------- profile

def profile_queries(anchor_field: str, anchor: str, fields: list[str] | None = None,
                    attribution: list[str] | None = None, discriminator: str | None = None,
                    event_time: str | None = None, ingest_time: str | None = None,
                    event_unit: str | None = None, ingest_unit: str | None = None,
                    time_format: str = DEFAULT_TIME_FORMAT,
                    top_values: bool = False, days: int = DEFAULT_DAYS) -> dict:
    days = _days(days)
    w = f"{days}d"
    base = f"{anchor_term(anchor_field, anchor)} {EXCLUDE}"
    # Every name below is spliced into a query: validate here too, not only in the CLI.
    fields = [_field(f, "field") for f in (fields or [])]
    attribution = [_field(f, "attribution field") for f in (attribution or [])]
    discriminator = _field(discriminator, "discriminator") if discriminator else None
    event_time = _field(event_time, "event time field") if event_time else None
    ingest_time = _field(ingest_time, "ingest time field") if ingest_time else None
    for f in attribution + ([discriminator] if discriminator else []):
        if f not in fields:
            fields.append(f)
    notes: list[str] = []
    qs = [{"name": "events", "query": f"{base} | group events=count()", "record": "events"},
          {"name": "eventsPerDay", "query": f"{base} | group events=count() by day = timebucket('1d') | sort day",
           "record": "events per day (complete days only for peak volume)"}]
    for f in fields:
        qs.append({"name": f"field:{f}", "query": f"{base} {f} = * | group populated=count()", "record": "populated"})
        if top_values:
            qs.append({"name": f"topValues:{f}", "query": f"{base} {f} = * | group events=count() by {f} "
                       "| sort -events | limit 10", "record": "the top values: a raw blob means the field is unparsed"})
    if attribution:
        qs.append({"name": "attribution", "query": f"{base} {' '.join(a + ' = *' for a in attribution)} "
                   "| group populated=count()", "record": "events with every attribution field present"})
    if discriminator:
        qs.append({"name": "variants", "query": f"{base} | group events=count() by {discriminator} | sort -events "
                   "| limit 100", "record": "events per variant"})
        qs.append({"name": "variantMissing", "query": f"{base} !({discriminator} = *) | group events=count()",
                   "record": "events with no discriminator value"})
    if ingest_time and not event_time:
        raise ValueError("--ingest-time needs --event-time: latency compares the two")
    if event_time:
        if ingest_time and ingest_unit not in NS_PER:
            raise ValueError("--ingest-time needs --ingest-time-unit (ns, us, ms or s): read a sample event, never guess")
        if event_unit is not None and event_unit not in NS_PER:
            raise ValueError("--event-time-unit must be ns, us, ms or s")
        if not isinstance(time_format, str) or not time_format or any(c in time_format for c in "'\"\\\n"):
            raise ValueError(f"--time-format {time_format!r} is empty or holds a quote or backslash")
        if event_unit:
            evt = f"number({event_time})" + (f" * {NS_PER[event_unit]}" if NS_PER[event_unit] != 1 else "")
            how = f"{event_time} as epoch {event_unit}"
        else:
            evt = f"strptime({event_time}, '{time_format}')"
            how = f"{event_time} parsed with '{time_format}'"
        if ingest_time:
            rcv = f"number({ingest_time})" + (f" * {NS_PER[ingest_unit]}" if NS_PER[ingest_unit] != 1 else "")
            present = f" {ingest_time} = *"
        else:
            rcv, present = "timestamp", ""
        qs.append({"name": "latency", "query": f"{base} {event_time} = *{present} | let dl_evt = {evt} "
                   f"| let dl_lag_min = ({rcv} - dl_evt) / {NS_PER_MINUTE} | group samples=count(), "
                   "p50Minutes=p50(dl_lag_min), p95Minutes=p95(dl_lag_min), maxMinutes=max(dl_lag_min), "
                   "minMinutes=min(dl_lag_min), avgMinutes=avg(dl_lag_min)",
                   "record": "samples, p50Minutes, p95Minutes, maxMinutes, minMinutes, avgMinutes"})
        notes.append(f"latency: receive time {ingest_time or 'timestamp'} minus event time {how}; a format that "
                     "does not match the values gives no samples")
        if not ingest_time:
            notes.append("timestamp is the receive time only when the parser does not set event time from the log: "
                         "if it does, the lag reads about 0 and is not a measurement")
    for q in qs:
        q["status"] = UNTESTED
        q["startTime"] = w
    template = {"anchor": {"field": anchor_field, "value": anchor}, "window": {"days": days},
                "measuredAt": "<UTC time the queries ran>", "attributionFields": attribution,
                "discriminator": discriminator, "results": {q["name"]: None for q in qs}}
    return {"schema": QUERIES_SCHEMA, "status": UNTESTED, "anchor": template["anchor"], "window": {"days": days,
            "startTime": w}, "queries": qs, "resultsTemplate": template, "notes": notes}


def _looks_unparsed(v: Any) -> bool:
    return isinstance(v, str) and (len(v) > 200 or v.lstrip()[:1] in ("{", "[") or "=" in v and " " in v.strip())


def profile(results: dict, min_attribution: float = DEFAULT_MIN_ATTRIBUTION, now: dt.datetime | None = None) -> dict:
    if not isinstance(results, dict):
        raise ValueError("results must be a JSON object keyed by query name")
    if _num(min_attribution) is None or min_attribution > 100:
        raise ValueError(f"--min-attribution must be a percentage from 0 to 100, got {min_attribution!r}")
    res = results.get("results") if isinstance(results.get("results"), dict) else results
    anchor = results.get("anchor") if isinstance(results.get("anchor"), dict) else {}
    if anchor.get("field") and anchor.get("value"):
        anchor = dict(anchor, query=anchor_term(anchor["field"], anchor["value"]))
    window = results.get("window") if isinstance(results.get("window"), dict) else {}
    measured = results.get("measuredAt")
    if not isinstance(measured, str) or measured.startswith("<"):
        measured = (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    notes: list[str] = []
    events = _num(scalar(res.get("events"), "events"))
    if events is None:
        raise ValueError("results.events is missing or not a count: run the events query first")
    out = {"schema": PROFILE_SCHEMA, "anchor": anchor, "measuredAt": measured, "window": window, "events": events,
           "fields": {}, "attribution": None, "variants": [], "latency": None, "notes": notes}
    if events == 0:
        notes.append("0 events in the window: nothing below is measured; widen the window or check the anchor")
    for key, val in res.items():
        if not isinstance(key, str) or not key.startswith("field:"):
            continue
        name = key[len("field:"):]
        pop = _num(scalar(val, "populated"))
        if pop is None:
            notes.append(f"{name}: no populated count recorded")
            continue
        if pop > events:
            notes.append(f"{name}: populated {_g(pop)} exceeds events {_g(events)}: the figures come from different "
                         "windows; rerun both")
            continue
        out["fields"][name] = share(pop, events)
        if pop == 0:
            notes.append(f"{name} is never populated on this source")
    for key, val in res.items():
        if isinstance(key, str) and key.startswith("topValues:"):
            name = key[len("topValues:"):]
            if any(_looks_unparsed(r.get(name)) for r in rows(val)):
                notes.append(f"{name}: top values look like an unparsed blob; a populated count does not make it usable")
    afields = results.get("attributionFields") or []
    if afields or res.get("attribution") is not None:
        pop = _num(scalar(res.get("attribution"), "populated"))
        if pop is None:
            notes.append("attribution: no populated count recorded")
            out["attribution"] = {"fields": afields, "populated": None, "of": events, "sharePct": None,
                                  "display": "not measured", "minPct": min_attribution, "ok": False}
        elif pop > events:
            notes.append(f"attribution populated {_g(pop)} exceeds events {_g(events)}: figures from different windows")
            out["attribution"] = {"fields": afields, "populated": pop, "of": events, "sharePct": None,
                                  "display": "inconsistent", "minPct": min_attribution, "ok": False}
        else:
            a = share(pop, events)
            a.update(fields=afields, minPct=min_attribution, ok=a["sharePct"] is not None and a["sharePct"] >= min_attribution)
            out["attribution"] = {k: a[k] for k in ("fields", "populated", "of", "sharePct", "display", "minPct", "ok")}
            if not a["ok"]:
                notes.append(f"attribution {a['display']} is under {min_attribution:g}%: most events do not say who "
                             "acted; a rule on this source cannot name the actor")
    disc = results.get("discriminator")
    if res.get("variants") is not None:
        vs = []
        for r in rows(res.get("variants")):
            key = disc if disc in r else next((k for k in r if k not in ("events", "count", "dl_n")), None)
            n = _num(_count_col(r, key or ""))
            if key is None or n is None:
                continue
            vs.append({"value": r.get(key), "events": n})
        out["variants"] = sorted(vs, key=lambda v: -v["events"])
        live = [v for v in out["variants"] if v["events"] > 0]
        if len(live) > 1:
            notes.append(f"{len(live)} variants of {disc or 'the discriminator'} "
                         f"({', '.join('(no value)' if v['value'] is None else str(v['value']) for v in live[:5])}): their schemas are not proven equivalent; "
                         "compare them with dl_sources.py variants, or scope the rule to one")
        missing = _num(scalar(res.get("variantMissing"), "events"))
        if missing:
            notes.append(f"{_g(missing)} events carry no {disc or 'discriminator'} value")
    lat = res.get("latency")
    if lat is not None:
        r0 = (rows(lat) or [{}])[0]
        samples = _num(r0.get("samples"))
        p50, p95, mx = _signed(r0.get("p50Minutes")), _signed(r0.get("p95Minutes")), _signed(r0.get("maxMinutes"))
        mn, avg = _signed(r0.get("minMinutes")), _signed(r0.get("avgMinutes"))
        if not samples:
            notes.append("latency: no samples (no event carries a parsable event time): not measured")
        elif p95 is None and mx is None:
            notes.append("latency: no p95 or max recorded: not measured")
        elif all(abs(x) < NEAR_ZERO_MINUTES for x in (p50, p95, mx, mn) if x is not None):
            notes.append(f"latency reads about 0 (every figure within {NEAR_ZERO_MINUTES:g} min): the parser likely "
                         "set timestamp from the event time, so these two fields cannot measure the lag; find a "
                         "receive-time field and pass --ingest-time")
        else:
            out["latency"] = {"p50Minutes": p50, "p95Minutes": p95, "maxMinutes": mx, "minMinutes": mn,
                              "avgMinutes": avg, "samples": samples, "basis": "p95" if p95 is not None else "max"}
            neg = [f"{k} {x:g}" for k, x in (("min", mn), ("p50", p50), ("p95", p95), ("max", mx))
                   if x is not None and x < 0]
            if neg:
                notes.append(f"negative lag ({', '.join(neg)} minutes): clock skew or future-dated events; reported "
                             "as measured, not clamped")
    if out["latency"] is None:
        notes.append("ingestion latency not measured: no window or lookback may be sized from a guess")
    return out


# --------------------------------------------------------------------------- variants

def _field_list(obj: Any, what: str) -> list[str]:
    if isinstance(obj, dict):
        obj = obj.get("confirmedFields", obj.get("fields"))
    if not isinstance(obj, list):
        raise ValueError(f"{what}: expected a list of field names or an object with confirmedFields")
    out = []
    for x in obj:
        if isinstance(x, dict):
            x = x.get("name", x.get("field"))
        if isinstance(x, str) and x:
            out.append(x)
    return sorted(set(out))


def variants(a: Any, b: Any, name_a: str = "A", name_b: str = "B", proven_by: str | None = None) -> dict:
    fa, fb = set(_field_list(a, name_a)), set(_field_list(b, name_b))
    same = fa == fb
    proven = bool(proven_by and proven_by.strip())
    eq = same and proven
    if eq:
        stmt = f"equivalent: same field set, proven by {proven_by.strip()}"
    elif same:
        stmt = ("not proven equivalent: the field names match, but names do not prove the same meaning; cite a "
                "controlled event or vendor documentation with --proven-by")
    else:
        stmt = (f"not proven equivalent: {len(fa - fb)} field(s) only in {name_a}, {len(fb - fa)} only in {name_b}"
                + ("; a citation does not override a field difference" if proven else ""))
    return {"schema": VARIANTS_SCHEMA, "a": name_a, "b": name_b, "onlyInA": sorted(fa - fb), "onlyInB": sorted(fb - fa),
            "shared": sorted(fa & fb), "sameFieldSet": same, "equivalent": eq,
            "provenBy": proven_by.strip() if proven else None, "statement": stmt}


# --------------------------------------------------------------------------- feed overlap

def overlap_queries(a_field: str, a: str, a_key: str, b_field: str, b: str, b_key: str, minutes: int = 5,
                    end: str | None = None) -> dict:
    if not isinstance(minutes, int) or not 1 <= minutes <= 1440:
        raise ValueError("--minutes must be 1 to 1440")
    if end:
        try:
            t1 = dt.datetime.strptime(end, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
        except ValueError:
            raise ValueError("--end must be an ISO time such as 2027-01-15T10:00:00Z") from None
    else:
        t1 = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)).replace(second=0, microsecond=0)
    t0 = t1 - dt.timedelta(minutes=minutes)
    iso = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
    out = []
    for name, field, value, key in (("a", a_field, a, a_key), ("b", b_field, b, b_key)):
        key = _field(key, f"--{name}-key")
        q = (f"{anchor_term(field, value)} {key} = * {EXCLUDE} | group n = count() by k = {key} "
             f"| limit {OVERLAP_CAP}")
        out.append({"name": name, "status": UNTESTED, "anchor": {"field": field, "value": value}, "key": key,
                    "startTime": iso(t0), "endTime": iso(t1), "query": q,
                    "record": f"save the full powerquery_run result as {name}.json (maxRows {OVERLAP_CAP})"})
    return {"schema": QUERIES_SCHEMA, "status": UNTESTED, "window": {"startTime": iso(t0), "endTime": iso(t1)},
            "queries": out,
            "notes": ["both queries must run over exactly this window",
                      "each feed stamps its own receive time, so keys near the window edges can land on one side only; "
                      "a handful of edge-only keys does not disprove a duplicate",
                      "a result with omittedEvents, a time-limit cut or rows at the cap is INCONCLUSIVE: shorten the window"]}


def _truncated(obj: Any, n_rows: int) -> str | None:
    meta = obj.get("data") if isinstance(obj, dict) and isinstance(obj.get("data"), dict) else obj
    if isinstance(meta, dict):
        if _num(meta.get("omittedEvents")):
            return f"omittedEvents {meta.get('omittedEvents')}"
        if meta.get("partialResultsDueToTimeLimit"):
            return "partial results (time limit)"
        tot, got = _num(meta.get("totalRows")), _num(meta.get("rowCount"))
        if tot is not None and got is not None and tot > got:
            return f"{_g(got)} of {_g(tot)} rows returned (raise maxRows)"
    if n_rows >= OVERLAP_CAP:
        return f"{n_rows} rows: the row cap"
    return None


def _key_counts(obj: Any, what: str) -> tuple[dict[str, float], str | None]:
    rs = rows(obj)
    out: dict[str, float] = {}
    for r in rs:
        if "k" not in r:
            raise ValueError(f"{what}: rows need the k column of the overlap query")
        k = r.get("k")
        if k in (None, ""):
            continue
        out[str(k)] = out.get(str(k), 0) + (_num(r.get("n")) or 1)
    return out, _truncated(obj, len(rs))


def overlap(a: Any, b: Any, name_a: str = "A", name_b: str = "B", plan: Any = None) -> dict:
    ka, ta = _key_counts(a, name_a)
    kb, tb = _key_counts(b, name_b)
    sa, sb = set(ka), set(kb)
    shared, only_a, only_b = sa & sb, sa - sb, sb - sa
    union = sa | sb
    pct = round(100.0 * len(shared) / len(union), 1) if union else None
    res = {"schema": OVERLAP_SCHEMA, "a": name_a, "b": name_b,
           "keys": {"a": len(sa), "b": len(sb), "shared": len(shared), "onlyA": len(only_a), "onlyB": len(only_b)},
           "events": {"a": sum(ka.values()), "b": sum(kb.values())},
           "repeatedWithinFeed": {"a": sum(1 for v in ka.values() if v > 1), "b": sum(1 for v in kb.values() if v > 1)},
           "sharedPctOfKeys": pct}
    if plan is not None:
        qs = {q.get("name"): q for q in (plan.get("queries") or []) if isinstance(q, dict)} if isinstance(plan, dict) else {}
        if not ({"a", "b"} <= set(qs)):
            raise ValueError("--plan: expected the overlap-queries output (queries a and b)")
        res["anchors"] = {x: qs[x]["anchor"] for x in ("a", "b")}
        res["keyFields"] = {x: qs[x]["key"] for x in ("a", "b")}
        res["window"] = plan.get("window")
    why = ([f"{name_a}: {ta}"] if ta else []) + ([f"{name_b}: {tb}"] if tb else [])
    if why:
        res.update(verdict="INCONCLUSIVE", reason="; ".join(why) + ": the key lists are incomplete, so no share can be quoted")
        return res
    if not sa or not sb:
        res.update(verdict="INCONCLUSIVE", reason="a feed returned no keys in the window: widen it or check the key field")
        return res
    if not only_a and not only_b:
        v, rec = "EXACT_DUPLICATE", "Use one feed per rule, or dedupe on the key; selecting both counts every event twice."
    elif shared and (not only_a or not only_b):
        big, small = (name_a, name_b) if not only_b else (name_b, name_a)
        res["completeFeed"] = "a" if not only_b else "b"
        v, rec = "SUPERSET", (f"{big} holds every key {small} holds, plus {len(only_a) + len(only_b)} more: select {big} "
                              f"alone. Selecting both counts every {small} event twice; selecting {small} alone misses "
                              "events. A handful of extra keys can be window edges: confirm on a second window.")
    elif pct >= MOSTLY_SHARED_PCT:
        v, rec = "MOSTLY_SHARED", ("Nearly the same events: check the keys only one feed holds (window edges or a real "
                                   "gap) before choosing one feed; selecting both counts shared events twice.")
    elif shared:
        v, rec = "PARTIAL_OVERLAP", (f"Neither feed is complete: select both and dedupe on the key. {name_a} alone misses "
                                     f"{len(only_b)} key(s), {name_b} alone misses {len(only_a)}.")
    else:
        v, rec = "DISJOINT", ("No key shared: complementary feeds (select both for coverage), or the key differs between "
                              "them. Confirm the key is the same identifier in both before concluding.")
    res.update(verdict=v, recommendation=rec)
    return res


# --------------------------------------------------------------------------- selector audit

def _anchor_set(q: str) -> set[tuple[str, str]]:
    from dl_bulk import source_anchors
    out = set()
    for a in source_anchors(q):
        if a["op"] in ("=", "==", "in"):
            out.add((a["field"], a["value"].strip("'\"").lower()))
    return out


def audit_selectors(overlaps: Any, items: list[dict]) -> dict:
    recs = overlaps if isinstance(overlaps, list) else overlaps.get("overlaps") if isinstance(overlaps, dict) else None
    if not isinstance(recs, list) or not recs:
        raise ValueError("overlaps.json: expected a list of overlap results, each with a, b, anchors and verdict")
    pairs = []
    for i, r in enumerate(recs, 1):
        an = r.get("anchors") if isinstance(r, dict) else None
        if not (isinstance(an, dict) and all(isinstance(an.get(x), dict) for x in ("a", "b"))):
            raise ValueError(f"overlap {i}: no anchors: run overlap with --plan so it records the two feeds")
        fa = (an["a"].get("field"), str(an["a"].get("value", "")).lower())
        fb = (an["b"].get("field"), str(an["b"].get("value", "")).lower())
        pairs.append((r, fa, fb))
    rows_out, counts = [], {}
    for idx, it in enumerate(items, 1):
        q = it.get("query")
        if not isinstance(q, str) or not q.strip():
            continue
        have = _anchor_set(q)
        flags = []
        for r, fa, fb in pairs:
            v = r.get("verdict")
            in_a, in_b = fa in have, fb in have
            label = f"{fa[1]} / {fb[1]}"
            if in_a and in_b and v in ("EXACT_DUPLICATE", "MOSTLY_SHARED"):
                flags.append({"rule": "E_DOUBLE_COUNT", "feeds": label, "message": "selects both copies of a duplicated "
                              "feed: every shared event is counted twice. Select one, or dedupe on the key."})
            elif in_a and in_b and v in ("PARTIAL_OVERLAP", "SUPERSET"):
                flags.append({"rule": "W_OVERLAP_COUNTED_TWICE", "feeds": label, "message": "selects both overlapping "
                              "feeds: shared events count twice unless the query dedupes on the key."})
            elif in_a != in_b and v == "SUPERSET" and r.get("completeFeed") == ("b" if in_a else "a"):
                other = fb if in_a else fa
                flags.append({"rule": "W_INCOMPLETE_FEED", "feeds": label, "message": f"selects the smaller feed only: "
                              f"{other[1]} holds every key this one holds, and more (SUPERSET)."})
            elif (in_a != in_b) and v in ("PARTIAL_OVERLAP", "DISJOINT"):
                other = fb if in_a else fa
                flags.append({"rule": "W_INCOMPLETE_FEED", "feeds": label, "message": f"selects one feed only: "
                              f"{other[1]} holds events this one lacks ({r.get('verdict')})."})
        for f in flags:
            counts[f["rule"]] = counts.get(f["rule"], 0) + 1
        if flags:
            rows_out.append({"id": str(it.get("id") or f"q{idx}"), "title": it.get("title") or "", "flags": flags})
    return {"schema": AUDIT_SCHEMA, "queries": len(items), "flagged": len(rows_out), "byRule": counts,
            "rows": rows_out,
            "notes": ["only = and in anchors are matched; a contains or matches anchor is not checked",
                      "an overlap result is evidence for its window only: re-measure after a pipeline change"]}


# --------------------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("discover-queries")
    d.add_argument("--days", type=int, default=DEFAULT_DAYS)
    r = sub.add_parser("reconcile")
    r.add_argument("names")
    r.add_argument("hosts")
    r.add_argument("--cross")
    p = sub.add_parser("profile-queries")
    p.add_argument("--anchor-field", required=True, choices=ANCHOR_FIELDS)
    p.add_argument("--anchor", required=True)
    p.add_argument("--fields")
    p.add_argument("--attribution")
    p.add_argument("--discriminator")
    p.add_argument("--event-time")
    p.add_argument("--ingest-time")
    p.add_argument("--time-format", default=DEFAULT_TIME_FORMAT)
    p.add_argument("--event-time-unit", choices=tuple(NS_PER))
    p.add_argument("--ingest-time-unit", choices=tuple(NS_PER))
    p.add_argument("--top-values", action="store_true")
    p.add_argument("--days", type=int, default=DEFAULT_DAYS)
    pr = sub.add_parser("profile")
    pr.add_argument("results")
    pr.add_argument("--min-attribution", type=float, default=DEFAULT_MIN_ATTRIBUTION)
    v = sub.add_parser("variants")
    v.add_argument("a")
    v.add_argument("b")
    v.add_argument("--name-a", default="A")
    v.add_argument("--name-b", default="B")
    v.add_argument("--proven-by")
    oq = sub.add_parser("overlap-queries")
    for x in ("a", "b"):
        oq.add_argument(f"--{x}-field", required=True, choices=ANCHOR_FIELDS)
        oq.add_argument(f"--{x}", required=True)
        oq.add_argument(f"--{x}-key", required=True)
    oq.add_argument("--minutes", type=int, default=5)
    oq.add_argument("--end")
    ov = sub.add_parser("overlap")
    ov.add_argument("a")
    ov.add_argument("b")
    ov.add_argument("--name-a", default="A")
    ov.add_argument("--name-b", default="B")
    ov.add_argument("--plan", help="the overlap-queries output: records the anchors, keys and window")
    au = sub.add_parser("audit-selectors")
    au.add_argument("overlaps")
    au.add_argument("queries")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "discover-queries":
            emit(discover_queries(args.days))
        elif args.cmd == "reconcile":
            emit(reconcile(load_json(args.names), load_json(args.hosts), load_json(args.cross) if args.cross else None))
        elif args.cmd == "profile-queries":
            emit(profile_queries(args.anchor_field, args.anchor, _csv(args.fields, "--fields"),
                                 _csv(args.attribution, "--attribution"),
                                 _field(args.discriminator, "--discriminator") if args.discriminator else None,
                                 _field(args.event_time, "--event-time") if args.event_time else None,
                                 _field(args.ingest_time, "--ingest-time") if args.ingest_time else None,
                                 args.event_time_unit, args.ingest_time_unit, args.time_format,
                                 args.top_values, args.days))
        elif args.cmd == "profile":
            emit(profile(load_json(args.results), args.min_attribution))
        elif args.cmd == "variants":
            emit(variants(load_json(args.a), load_json(args.b), args.name_a, args.name_b, args.proven_by))
        elif args.cmd == "overlap-queries":
            emit(overlap_queries(args.a_field, args.a, args.a_key, args.b_field, args.b, args.b_key, args.minutes, args.end))
        elif args.cmd == "overlap":
            emit(overlap(load_json(args.a), load_json(args.b), args.name_a, args.name_b,
                         load_json(args.plan) if args.plan else None))
        else:
            from dl_bulk import load_items
            res = audit_selectors(load_json(args.overlaps), load_items(args.queries))
            emit(res)
            return 1 if res["flagged"] else 0
    except (ValueError, OSError, json.JSONDecodeError) as e:
        print(str(e), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
