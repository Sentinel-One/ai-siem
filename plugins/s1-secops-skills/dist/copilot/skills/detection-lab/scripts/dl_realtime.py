#!/usr/bin/env python3
"""Offline models for real-time rules: correlation and First Seen, plus the asset each alert would bind to.

dl_replay.py owns the cache and the CLI. This module turns cached events into predicted alerts:

  correlation  per entity, fire when every sub-query reaches its matchesRequired inside the window
               (in order with matchInOrder)
  First Seen   one alert per tracked tuple not seen in the baseline before activation
  binding      for every predicted alert, whether it would bind a real asset or an "Unknown Device"

The tenant matches each sub-query or filter when the cache is pulled, so leg membership is exact. The
sequence and newness logic is the model below. Every semantic the model relies on is listed in SEMANTICS
with whether it was measured on a tenant; where it was not, replay reports both readings as a range.
The alert proof (prove-it-fires.md) stays the check of record.
"""
from __future__ import annotations

import datetime as dt
from collections import Counter, defaultdict
from typing import Any, Iterable

NS_MIN = 60 * 10 ** 9

# What the model relies on. status: measured (on a tenant, 2026-12-17 unless noted) or assumed (replay reports a
# range or a caveat). platform-facts.md holds the probes behind each measured line.
SEMANTICS = {
    "correlation.window": {"status": "measured", "text": "the window is judged on event time and was wider than "
                                                        "windowMinutes: on a 10-minute rule, legs 11 and 13 minutes "
                                                        "apart fired and 26 minutes apart did not; the exact edge is "
                                                        "not measured"},
    "correlation.time": {"status": "measured", "text": "event time, not arrival: legs 1 minute apart by event time "
                                                      "fired although they arrived 12 minutes apart, and legs 26 minutes "
                                                      "apart by event time did not fire although they arrived together"},
    "correlation.order": {"status": "measured", "text": "matchInOrder judges order on arrival (2026-12-09); replay orders "
                                                        "by event time"},
    "correlation.refire": {"status": "measured", "text": "an alert uses up the events that completed it: another leg "
                                                        "inside the window did not fire again"},
    "correlation.builtin_entity": {"status": "measured", "text": "endpoint joined on agent.uuid and on device.uid, not on "
                                                               "endpoint.name; user joined on actor.user.name and on "
                                                               "src.process.user, not on user.name. ip, process and "
                                                               "storyline are not measured"},
    "firstseen.baseline": {"status": "measured", "text": "values already in the data at activation are learned and do not "
                                                        "alert (2026-12-09 and 2026-12-17)"},
    "firstseen.tuple": {"status": "measured", "text": "newness is per tuple: a value known on one entity alerted on another"},
    "firstseen.group": {"status": "measured", "text": "fields in one group are fallback names for one value: a live event "
                                                     "uses the first field that is present, and the baseline is built from "
                                                     "the first listed field only (2027-01-01)"},
    "firstseen.repeat": {"status": "measured", "text": "one alert per new tuple: the same tuple again minutes later did not "
                                                      "alert"},
    "firstseen.expiry": {"status": "assumed", "text": "whether a value expires after windowMinutes unseen (the window is at "
                                                     "least a day): replay reports both readings"},
    "binding.realtime": {"status": "measured", "text": "an alert binds the real endpoint when its event carries device.uid "
                                                      "(console agent id) and class_uid"},
}

# Built-in correlation entities: the fields each joins on. endpoint and user are measured field by field (each probe
# shared one field); whether two different fields carrying the same value join is not measured. ip, process and
# storyline are assumptions, and replay says so.
BUILTIN_ENTITY_FIELDS = {
    "endpoint": ["agent.uuid", "device.uid"],
    "user": ["actor.user.name", "src.process.user"],
    "ip": ["src.ip.address", "src_endpoint.ip"],
    "process": ["src.process.uid", "tgt.process.uid"],
    "storyline": ["src.process.storyline.id"],
}
MEASURED_BUILTINS = ("endpoint", "user")

BINDING_FIELDS = ("device.uid", "class_uid")
FIRSTSEEN_STATE_CAP = 25000
WINDOW_SLACK_NS = 3 * 60 * 10**9  # a 13-minute gap fired a 10-minute rule (measured 2026-12-17)

# Scheduled entityMappings by identifierType: the outcome measured on the test account (entity-context.md).
MAPPING_OUTCOME = {
    "agent.uuid": ("binds", "agent.uuid with identifierType agent.uuid bound the real endpoint"),
    "serial_number": ("binds", "a serial number with identifierType serial_number bound the real endpoint"),
    "hostname": ("asset-dependent", "binds only when the asset record's hostname field holds the value: check it with "
                                    "asset_inventory_search, or map agent.uuid"),
    "object_sid": ("asset-dependent", "binds only when the asset record holds the value"),
    "object_guid": ("asset-dependent", "binds only when the asset record holds the value"),
    "distinguished_name": ("asset-dependent", "binds only when the asset record holds the value"),
    "user_principal_name": ("asset-dependent", "binds only when the asset record holds the value"),
    "cloud_resource_id": ("asset-dependent", "binds only when the asset record holds the value"),
    "mac_addresses": ("placeholder", "a MAC mapping bound an Unknown Device named after the MAC although the value matched"),
}


def _empty(v: Any) -> bool:
    return v is None or v == "" or v == []


def _iso(ns: int) -> str:
    return dt.datetime.fromtimestamp(ns / 1e9, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _day(ns: int) -> str:
    return dt.datetime.fromtimestamp(ns / 1e9, dt.timezone.utc).date().isoformat()


# ----------------------------------------------------------------------------- entities

def group_key(row: dict, groups: list[list[str]]) -> tuple | None:
    """OR within a group (first alias with a value), AND across groups (every group needs one). None when a group is
    empty: the event does not join."""
    key = []
    for g in groups:
        v = next((row.get(f) for f in g if not _empty(row.get(f))), None)
        if _empty(v):
            return None
        key.append(str(v))
    return tuple(key)


def entity_groups(value: Any, what: str) -> list[list[str]]:
    """A list of groups, each a non-empty list of field names. A flat list of strings is refused."""
    if not isinstance(value, list) or not value:
        raise ValueError(f"{what} must be a non-empty list of field groups, such as [[\"endpoint.name\"]]")
    out = []
    for g in value:
        if not isinstance(g, list) or not g or not all(isinstance(f, str) and f for f in g):
            raise ValueError(f"{what}: each group must be a non-empty list of field names, got {g!r}")
        out.append(list(g))
    return out


def minutes(value: Any, default: int, what: str) -> int:
    if value is None or value == "":
        return default
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{what} must be a whole number of minutes, got {value!r}")
    if n <= 0:
        raise ValueError(f"{what} must be positive, got {n}")
    return n


def correlation_groups(cp: dict) -> tuple[list[list[str]], bool]:
    """(entity groups, measured): the groups the entity joins on. custom is exact; built-ins are an assumption."""
    ent = cp.get("entity", "custom")
    if ent == "custom":
        return entity_groups(cp.get("entitiesAndFields"), "correlation.entitiesAndFields"), True
    if ent == "none":
        return [], True
    if cp.get("entityFields"):
        ef = cp["entityFields"]
        if not isinstance(ef, list) or not all(isinstance(f, str) and f for f in ef):
            raise ValueError(f"correlation.entityFields must be a list of field names, got {ef!r}")
        return [list(ef)], False
    if ent not in BUILTIN_ENTITY_FIELDS:
        raise ValueError(f"correlation entity {ent!r} is not modelled")
    return [BUILTIN_ENTITY_FIELDS[ent]], ent in MEASURED_BUILTINS


def correlation_fields(cp: dict) -> list[str]:
    groups, _ = correlation_groups(cp)
    return sorted({f for g in groups for f in g} | set(BINDING_FIELDS))


def firstseen_fields(fs: dict) -> list[str]:
    return sorted({f for g in entity_groups(fs.get("entitiesAndFields"), "firstSeen.entitiesAndFields") for f in g}
                  | set(BINDING_FIELDS))


# ----------------------------------------------------------------------------- binding

def realtime_binds(row: dict) -> bool:
    return not _empty(row.get("device.uid")) and not _empty(row.get("class_uid"))


def binding_realtime(events: list[dict]) -> dict:
    """Alerts of events, correlation and First Seen rules bind by the event's device.uid and class_uid (measured)."""
    n = len(events)
    bound = sum(1 for r in events if realtime_binds(r))
    out = {"alerts": n, "bindRealAsset": bound, "unknownDevice": n - bound,
           "basis": SEMANTICS["binding.realtime"]["text"] + " (measured 2026-12-09); without them the alert shows "
                    "Unknown Device. A fabricated id never resolves: the value must match a real inventory asset."}
    if n and bound < n:
        out["fix"] = ("enrich the source so its events carry device.uid and class_uid (sdl-solutions asset enrichment); "
                      "this skill does not add them")
    return out


def binding_scheduled(rows: list[dict], entities: list) -> dict:
    """Scheduled alerts bind through entityMappings (the first three entities)."""
    maps = []
    for e in (entities or [])[:3]:
        col = e if isinstance(e, str) else e.get("column")
        it = None if isinstance(e, str) else e.get("identifierType")
        if col == "agent.uuid" and not it:
            it = "agent.uuid"  # dl_payload.py sends identifierType agent.uuid for this column
        with_value = sum(1 for r in rows if not _empty(r.get(col)))
        if it in MAPPING_OUTCOME:
            outcome, basis = MAPPING_OUTCOME[it]
        elif it is None:
            outcome, basis = ("asset-dependent", "no identifierType: a column holding the console agent id or the unified "
                                                 "asset id bound the real endpoint; any other value binds a placeholder")
        else:
            outcome, basis = ("unknown", f"identifierType {it!r} is not one the API accepts")
        maps.append({"column": col, "identifierType": it, "rowsWithValue": with_value, "rows": len(rows),
                     "outcome": outcome, "basis": basis})
    out = {"mappings": maps}
    if not maps:
        out["warning"] = "no entity mappings: every alert shows Unknown Device"
    elif maps[0]["outcome"] != "binds":
        out["advice"] = "map agent.uuid (identifierType agent.uuid), the console agent id or a serial number first"
    return out


# ----------------------------------------------------------------------------- correlation

def _satisfied(window: list[tuple[int, int]], legs: list[int], ordered: bool) -> bool:
    """window: (ts, leg) sorted by time. legs: matchesRequired per leg."""
    if ordered:
        k = c = 0
        for _, leg in window:
            if leg == k:
                c += 1
                if c >= legs[k]:
                    k, c = k + 1, 0
                    if k == len(legs):
                        return True
        return False
    counts = Counter(leg for _, leg in window)
    return all(counts[i] >= m for i, m in enumerate(legs))


def _sequences(by_entity: dict, legs: list[int], win: int, ordered: bool, start_ns: int) -> list:
    alerts = []
    last = len(legs) - 1
    for key, evs in by_entity.items():
        evs.sort(key=lambda x: (x[0], x[1]))
        # a sliding window over (t - win, t] holding only events no alert has used yet
        left = 0
        cnt = Counter()
        for j, (t, leg, r) in enumerate(evs):
            cnt[leg] += 1
            lo = t - win
            while left <= j and evs[left][0] <= lo:
                cnt[evs[left][1]] -= 1
                left += 1
            ok = all(cnt[i] >= m for i, m in enumerate(legs))
            if ok and ordered:
                # in order, only an event of the last leg can complete a sequence the window did not already hold
                ok = leg == last and _satisfied([(x[0], x[1]) for x in evs[left:j + 1]], legs, True)
            if ok:
                if t >= start_ns:  # a sequence completed before start fired then; it is used up but not counted
                    alerts.append((t, key, r))
                cnt.clear()  # an alert uses up the events that completed it (measured)
                left = j + 1
    return alerts


def correlation_replay(leg_rows: list[list[dict]], cp: dict, start_ns: int, end_ns: int, ts_of) -> dict:
    """leg_rows[i] holds the events sub-query i matched (the tenant matched them in the pull). ts_of(row) -> ns."""
    groups, measured_entity = correlation_groups(cp)
    legs = [minutes(s.get("matchesRequired"), 1, "matchesRequired") for s in cp.get("subQueries") or []]
    if len(legs) != len(leg_rows):
        raise ValueError("one cached leg per sub-query")
    win = minutes(cp.get("windowMinutes") or (cp.get("timeWindow") or {}).get("windowMinutes"), 60,
                  "windowMinutes") * NS_MIN
    ordered = bool(cp.get("matchInOrder"))
    by_entity: dict[tuple, list] = defaultdict(list)
    unjoined = Counter()
    for i, rows in enumerate(leg_rows):
        for r in rows:
            t = ts_of(r)
            if t is None or not (start_ns - win - WINDOW_SLACK_NS - 1 < t < end_ns):
                continue
            key = group_key(r, groups) if groups else ()
            if key is None:
                unjoined[i] += 1
                continue
            by_entity[key].append((t, i, r))
    alerts = _sequences(by_entity, legs, win, ordered, start_ns)
    wider = _sequences(by_entity, legs, win + WINDOW_SLACK_NS + 1, ordered, start_ns)  # 13 minutes inclusive
    alerts.sort(key=lambda x: x[0])
    per_ent = Counter(k for _, k, _ in alerts)
    out = {
        "alerts": len(alerts),
        "alertsRange": {"min": len(alerts), "max": max(len(alerts), len(wider)),
                        "note": f"min: legs within windowMinutes by event time; max: within windowMinutes plus "
                                f"{WINDOW_SLACK_NS // NS_MIN} minutes, the widest gap measured to fire. "
                                + SEMANTICS["correlation.window"]["text"]},
        "byDay": dict(sorted(Counter(_day(t) for t, _, _ in alerts).items())),
        "entities": len(per_ent),
        "topEntities": [{"entity": list(k), "alerts": v} for k, v in per_ent.most_common(10)],
        "firstAlert": _iso(alerts[0][0]) if alerts else None, "lastAlert": _iso(alerts[-1][0]) if alerts else None,
        "eventsPerLeg": [len(r) for r in leg_rows],
        "binding": binding_realtime([r for _, _, r in alerts]),
        "model": f"{len(legs)} sub-queries, matchesRequired {legs}, window {win // NS_MIN} min, "
                 + ("in order" if ordered else "any order") + f", entity {cp.get('entity', 'custom')}",
        "semantics": {k: v for k, v in SEMANTICS.items() if k.startswith("correlation.") or k == "binding.realtime"},
    }
    if sum(unjoined.values()):
        out["unjoinedEvents"] = {"perLeg": [unjoined[i] for i in range(len(legs))],
                                 "note": "events with no value for an entity group cannot join a sequence"}
    if not measured_entity:
        out["entityAssumption"] = (f"entity {cp.get('entity')!r} is joined on the first of {groups[0]} that has a value: "
                                   "not measured. Set correlation.entityFields to override, or use entity custom")
    out["timeNote"] = SEMANTICS["correlation.time"]["text"]
    return out


def correlation_fixture(events: list[dict], leg_match, cp: dict, ts_of) -> dict:
    """One labelled case: leg_match(i, row) -> bool decides membership; the case is one window."""
    n = len(cp.get("subQueries") or [])
    leg_rows = [[r for r in events if leg_match(i, r)] for i in range(n)]
    ts = [ts_of(r) for r in events if ts_of(r) is not None]
    if not ts:
        raise ValueError("fixture events need timestamps")
    res = correlation_replay(leg_rows, cp, min(ts), max(ts) + 1, ts_of)
    return {"fired": res["alerts"] > 0, "count": res["alerts"], "unit": "alerts"}


# ----------------------------------------------------------------------------- First Seen

def firstseen_replay(rows: Iterable[dict], fs: dict, activate_ns: int, end_ns: int, ts_of,
                     baseline_from_ns: int | None) -> dict:
    """Activation at activate_ns. The baseline is every cached event in [activate - windowMinutes, activate)."""
    groups = entity_groups(fs.get("entitiesAndFields"), "firstSeen.entitiesAndFields")
    first_fields = [g[:1] for g in groups]  # the baseline reads the first listed field of each group (firstseen.group)
    wmin = minutes(fs.get("windowMinutes"), 1440, "firstSeen.windowMinutes")
    win = wmin * NS_MIN
    b_lo = activate_ns - win
    timed, skipped = [], 0
    for r in rows:
        t = ts_of(r)
        if t is None or not (b_lo <= t < end_ns):
            continue
        k = group_key(r, first_fields if t < activate_ns else groups)
        if k is None:
            skipped += 1
            continue
        timed.append((t, k, r))
    timed.sort(key=lambda x: x[0])
    seen_perm: set = set()
    last_seen: dict = {}
    for t, k, _ in timed:
        if t < activate_ns:
            seen_perm.add(k)
            last_seen[k] = t
    baseline_values = len(seen_perm)
    perm, slide = [], []
    for t, k, r in timed:
        if t < activate_ns:
            continue
        if k not in seen_perm:
            perm.append((t, k, r))
            seen_perm.add(k)
        prev = last_seen.get(k)
        if prev is None or prev <= t - win:
            slide.append((t, k, r))
        last_seen[k] = t
    per_ent = Counter(k[0] for _, k, _ in perm)
    per_day = Counter(_day(t) for t, _, _ in perm)
    per_ent_day = Counter((k[0], _day(t)) for t, k, _ in perm)
    out = {
        "alerts": len(perm),
        "alertsRange": {"min": len(perm), "max": len(slide),
                        "note": "min: a value once seen stays known; max: a value unseen for windowMinutes is new again "
                                "(" + SEMANTICS["firstseen.expiry"]["status"] + ")"},
        "byDay": dict(sorted(per_day.items())),
        "entities": len(per_ent),
        "topEntities": [{"entity": e, "newValues": v} for e, v in per_ent.most_common(10)],
        "spikes": [{"entity": e, "day": d, "newValues": v} for (e, d), v in per_ent_day.most_common(5) if v >= 10],
        "baselineValues": baseline_values,
        "trackedValues": len(last_seen),
        "firstAlert": _iso(perm[0][0]) if perm else None, "lastAlert": _iso(perm[-1][0]) if perm else None,
        "binding": binding_realtime([r for _, _, r in perm]),
        "model": f"activation {_iso(activate_ns)}, baseline {wmin} min before it, "
                 f"entity {groups[0]}, tracked {groups[1:]}",
        "semantics": {k: v for k, v in SEMANTICS.items() if k.startswith("firstseen.") or k == "binding.realtime"},
    }
    if skipped:
        out["skippedEvents"] = {"count": skipped, "note": "events with no value for a tracked group are not tracked"}
    if baseline_from_ns is None or baseline_from_ns > b_lo:
        out["baselineIncomplete"] = ("the cache does not cover the whole baseline window before activation: values seen "
                                     "only in the missing part look new, so the count is inflated. Pull "
                                     f"{-(-win // (24 * 60 * NS_MIN))} more day(s) before --from")
    if len(last_seen) > FIRSTSEEN_STATE_CAP:
        out["stateCap"] = (f"{len(last_seen)} tracked values exceed the measured state cap of {FIRSTSEEN_STATE_CAP}: the "
                           "tenant's behaviour past the cap is not measured")
    if out["spikes"]:
        out["spikeNote"] = "an entity with many new values in one day is usually a new or rebuilt host: suppress or accept it"
    return out


def firstseen_fixture(baseline: list[dict], events: list[dict], fs: dict, ts_of) -> dict:
    ts = [ts_of(r) for r in baseline + events if ts_of(r) is not None]
    ev_ts = [ts_of(r) for r in events if ts_of(r) is not None]
    if not ev_ts:
        raise ValueError("a First Seen case needs events after activation")
    act = min(ev_ts)
    if any(ts_of(r) is not None and ts_of(r) >= act for r in baseline):
        raise ValueError("baseline events must be older than every case event")
    fs2 = dict(fs)
    res = firstseen_replay(baseline + events, fs2, act, max(ts) + 1, ts_of, min(ts))
    return {"fired": res["alerts"] > 0, "count": res["alerts"], "unit": "alerts"}
