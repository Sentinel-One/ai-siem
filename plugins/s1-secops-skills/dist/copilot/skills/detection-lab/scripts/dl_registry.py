#!/usr/bin/env python3
"""Telemetry registry and source advisors, built from tenant evidence files (offline, stdlib only).

The engine is tenant-agnostic: source names, classifications and evidence live in a private catalog
(see references/telemetry-registry.md). This file never reads a tenant. It

  * validates a source-evidence file (dl-source-evidence/1), including a privacy screen,
  * interprets ingest-lag measurements (real delay vs timezone offset vs receive-stamped timestamps),
  * merges census, lag, volume, evidence, coverage and overlap inputs into registry rows,
  * emits one dl-source-profile/1 advisor profile (validated by dl_profile.py) and a Markdown advisor
    per source family.

Evidence labels follow the repository convention: OBSERVED (tenant query with queryId and window),
INFERRED (reasoned from observed facts, exported as REPORTED claims), UNKNOWN.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dl_profile  # noqa: E402

EVIDENCE_SCHEMA = "dl-source-evidence/1"
LABELS = {"OBSERVED", "INFERRED", "UNKNOWN"}
VERDICTS = {"EXACT_DUPLICATE", "PARTIAL_OVERLAP", "COMPLEMENTARY", "DISTINCT", "UNKNOWN"}
HAZARD_CODES = {
    "INGESTION_GAP": "events are missing for a stretch of event time; counts and baselines over it are invalid",
    "TIMESTAMP_OFFSET": "event time is shifted from real time (timezone or ingest-stamped); windows must be widened or the field re-derived",
    "REPLAYED_EVENTS": "the collector re-emits already-delivered events; volume is redundant",
    "DUPLICATE_RECORDS": "the same event is stored more than once; count() inflates unless deduplicated",
    "BATCH_DELAY": "events arrive in batches or late; short windows miss them",
    "SELECTOR_DRIFT": "dataSource.name changes over time; select by serverHost",
    "SHAPE_DRIFT": "the record schema changed over time; field names are not stable across eras",
    "ROW_CAP": "the poller caps rows; absence of an event proves nothing",
    "HOST_CONTAMINATION": "the host also carries other producers' output; filter on the parser or event type",
    "SILENT": "no events in the last 24 hours",
}
FIELD_GROUPS = ("actor", "identity", "device", "file", "destination", "outcome", "network", "time", "other")

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}")
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_QUERY_ID = re.compile(r"\bv2\.eyJ[A-Za-z0-9_-]+")
_LOOPBACK = re.compile(r"\b(?:127\.0\.0\.1|0\.0\.0\.0)\b")
_SECRET = re.compile(r"\b(?:eyJ[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|gh[pousr]_[A-Za-z0-9]{20,})")


# ---------------------------------------------------------------- evidence validation
def _walk(node, path=""):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _walk(v, f"{path}.{k}" if path else str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk(v, f"{path}[{i}]")
    else:
        yield path, node


def privacy_findings(doc) -> list[dict]:
    """Reject values that look like user emails, IPv4 addresses or credentials. Field names are fine."""
    out = []
    for path, value in _walk(doc):
        if not isinstance(value, str):
            continue
        # queryIds and generated v2 tokens are opaque identifiers, not secrets.
        if re.search(r"(?:^|\.)queryIds?(?:\[\d+\])?$", path) or path.startswith("queryIndex."):
            continue
        for name, rx in (("email", _EMAIL), ("ipv4", _IPV4), ("secret", _SECRET)):
            text = _QUERY_ID.sub("", value)  # opaque tool query ids may appear in notes
            hit = rx.search(_LOOPBACK.sub("", text)) if name == "ipv4" else rx.search(text)
            if hit:
                out.append({"code": "E_PRIVACY", "where": path, "message": f"value looks like a {name}; use counts and field names only"})
    return out


def validate_hazard(hz, where="hazard") -> list[dict]:
    """A hazard is a structured, source-specific warning: code, label, detail and an optional dedupeKey (field names)."""
    bad = lambda m: [{"code": "E_HAZARD", "where": where, "message": m}]
    if not isinstance(hz, dict) or hz.get("code") not in HAZARD_CODES:
        return bad("code must be one of " + ", ".join(sorted(HAZARD_CODES)))
    if hz.get("status") not in LABELS:
        return bad("status OBSERVED|INFERRED|UNKNOWN required")
    if not isinstance(hz.get("detail"), str) or not hz["detail"].strip():
        return bad("detail required")
    wf = hz.get("withFeeds")
    if wf is not None and (not isinstance(wf, list) or not wf or not all(isinstance(x, str) and x for x in wf)):
        return bad("withFeeds must be a nonempty list of feed keys")
    dk = hz.get("dedupeKey")
    if dk is not None and (not isinstance(dk, list) or not dk or not all(isinstance(x, str) and x for x in dk)):
        return bad("dedupeKey must be a nonempty list of field names")
    return []


def validate_evidence(doc, *, privacy=True) -> list[dict]:
    f: list[dict] = []
    add = lambda code, where, msg: f.append({"code": code, "where": where, "message": msg})
    if not isinstance(doc, dict) or doc.get("schema") != EVIDENCE_SCHEMA:
        return [{"code": "E_SCHEMA", "where": "schema", "message": f"expected {EVIDENCE_SCHEMA}"}]
    for key in ("familyId", "family", "generatedAt"):
        if not isinstance(doc.get(key), str) or not doc[key].strip():
            add("E_REQUIRED", key, "nonempty string required")
    feeds = doc.get("feeds")
    if not isinstance(feeds, list) or not feeds:
        add("E_REQUIRED", "feeds", "nonempty list required")
        feeds = []
    seen = set()
    for i, feed in enumerate(feeds):
        w = f"feeds[{i}]"
        if not isinstance(feed, dict):
            add("E_FEED", w, "object required")
            continue
        for key in ("key", "selector", "role"):
            if not isinstance(feed.get(key), str) or not feed[key].strip():
                add("E_REQUIRED", f"{w}.{key}", "nonempty string required")
        if feed.get("key") in seen:
            add("E_DUPLICATE", w, "duplicate feed key")
        seen.add(feed.get("key"))
        fields = feed.get("fields", {})
        if not isinstance(fields, dict) or set(fields) - set(FIELD_GROUPS):
            add("E_FIELDS", f"{w}.fields", "fields must be an object with groups: " + ", ".join(FIELD_GROUPS))
        else:
            for g, items in fields.items():
                for j, item in enumerate(items if isinstance(items, list) else []):
                    pct = item.get("populationPct") if isinstance(item, dict) else None
                    if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                        add("E_FIELDS", f"{w}.fields.{g}[{j}]", "object with name required")
                    elif pct is not None and (isinstance(pct, bool) or not isinstance(pct, (int, float)) or not 0 <= pct <= 100):
                        add("E_FIELDS", f"{w}.fields.{g}[{j}].populationPct", "number 0-100 required")
        for j, hz in enumerate(feed.get("hazards", []) or []):
            f.extend(validate_hazard(hz, f"{w}.hazards[{j}]"))
        obs = feed.get("observations", [])
        if not isinstance(obs, list):
            add("E_OBS", f"{w}.observations", "list required")
            obs = []
        for j, o in enumerate(obs):
            ow = f"{w}.observations[{j}]"
            if not isinstance(o, dict) or o.get("status") not in LABELS or not isinstance(o.get("claim"), str):
                add("E_OBS", ow, "claim and status OBSERVED|INFERRED|UNKNOWN required")
                continue
            if o["status"] == "OBSERVED":
                # A sliced query returns no single id: accept it only with the exact query text and a window.
                sliced = o.get("queryId") in (None, "") and isinstance(o.get("query"), str) and o["query"].strip()
                for key in ("queryId", "windowStart", "windowEnd"):
                    if key == "queryId" and sliced:
                        continue
                    if not isinstance(o.get(key), str) or not o[key].strip():
                        add("E_OBSERVED", f"{ow}.{key}", "OBSERVED needs queryId (or the exact query text for a sliced query) and a bounded window")
    for i, ov in enumerate(doc.get("overlaps", []) or []):
        w = f"overlaps[{i}]"
        if not isinstance(ov, dict) or ov.get("verdict") not in VERDICTS:
            add("E_OVERLAP", w, "verdict must be one of " + ", ".join(sorted(VERDICTS)))
        elif ov["verdict"] in ("EXACT_DUPLICATE", "PARTIAL_OVERLAP") and ov.get("status") == "OBSERVED" and not ov.get("queryIds"):
            add("E_OVERLAP", w, "observed duplicate/overlap verdict needs queryIds")
    if privacy:
        f.extend(privacy_findings(doc))
    return f


# ---------------------------------------------------------------- lag interpretation
def interpret_lag(p50, p95, mx=None, neg=0, n=0) -> dict:
    """Classify an ingest-lag distribution (sca:ingestTime - timestamp, seconds).

    The class is INFERRED from the distribution only; it cannot see the source system's real event time.
    """
    if p50 is None or p95 is None:
        return {"class": "UNMEASURED", "lookbackSeconds": None, "note": "no lag measurement"}
    off = abs(p50 - round(p50 / 3600.0) * 3600.0) if p50 >= 3000 else None
    if p50 >= 3000 and off is not None and off <= 300 and (p95 - p50) <= 600:
        cls, note = "TZ_OFFSET_SUSPECT", "constant lag near a whole-hour multiple with a narrow spread: timestamp probably carries a timezone offset; the feed may be near real time"
    elif p50 >= 900:
        cls, note = "BATCH_DELAYED", "events arrive in batches or after export delay; short event-time windows will miss them"
    elif p50 >= 120:
        cls, note = "DELAYED", "minutes-scale pipeline delay (poller, queue or S3 hop)"
    elif p50 < 0:
        cls, note = "RECEIVE_STAMPED_LIKELY", "event time is at or after the ingest stamp: the parser probably used receive time, so lag does not measure source delay"
    elif p95 <= 10:
        cls, note = "NEAR_REALTIME", "near real time, or receive-stamped (cannot tell from lag alone)"
    else:
        cls, note = "NEAR_REALTIME_TAIL", "median near real time with a tail"
    # Window guidance: cover the p95 tail plus a 5 minute margin. A whole-hour offset is not a delay, so no
    # lookback is derived; the offset must be corrected or the rule must slice on ingest time instead.
    look = None
    if cls not in ("UNMEASURED", "TZ_OFFSET_SUSPECT"):
        look = int(math.ceil((max(p95, 0) + 300) / 60.0) * 60)
    if neg and n:
        note += f"; {neg} of {n} events had lag below -5 s"
    return {"class": cls, "lookbackSeconds": look, "note": note,
            "offsetSeconds": int(round(p50 / 3600.0) * 3600) if cls == "TZ_OFFSET_SUSPECT" else None}


def liveness(age_minutes, *, last_seen_days=None, expected_daily=False) -> str:
    if age_minutes is None:
        return "NO_EVENTS_24H" if last_seen_days is None else f"SILENT_24H_LAST_SEEN_{last_seen_days}"
    if age_minutes <= 15:
        return "LIVE"
    if age_minutes <= 180:
        return "DELAYED_OR_BATCH"
    return "STALE_OR_DAILY_BATCH" if expected_daily else "STALE_UNVERIFIED"


def volume_trend(events_24h, events_7d_total, days=7.0, band=(0.5, 2.0)) -> dict:
    if not events_7d_total or events_7d_total <= 0:
        return {"ratio": None, "flag": "NO_7D_BASELINE"}
    ratio = events_24h / (events_7d_total / days)
    flag = "STABLE" if band[0] <= ratio <= band[1] else ("SURGE" if ratio > band[1] else "DROP")
    return {"ratio": round(ratio, 2), "flag": flag}


# ---------------------------------------------------------------- readers
def _read_tsv(path):
    with open(path, encoding="utf-8", newline="") as fh:
        return [{k: (v if v != "-" else "") for k, v in r.items()} for r in csv.DictReader(fh, delimiter="\t")]


def load_census(path):
    return _read_tsv(path)


def load_evidence_dir(path) -> list[dict]:
    docs = []
    for p in sorted(Path(path).glob("*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(d, dict) and d.get("schema") == EVIDENCE_SCHEMA:
            d["_file"] = p.name
            docs.append(d)
    return docs


def _num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------- registry rows
def _int(x):
    try:
        return int(float(x))
    except (TypeError, ValueError):
        return 0


def build_rows(census, *, classify, census_end, console=(), lag=(), seven_day=(), prev_census=(), evidence_docs=(),
               coverage=None, library_counts=None, drift=None, daily_batch=(), gaps=None, hazards=None, today=None) -> list[dict]:
    """One registry row per source key (serverHost, else dataSource.name). Tenant knowledge comes in through ``classify``.

    census/lag/seven_day/prev_census are lists of TSV row dicts. ``coverage`` maps key -> {"monitors": [...], "rules": [...]},
    ``library_counts`` maps key -> int, ``drift`` maps key -> selector-drift note, ``gaps`` maps key -> history-gap note (baselines over the gap are invalid), ``daily_batch`` is a set of keys expected to deliver daily.
    ``hazards`` maps key -> [hazard] (see validate_hazard) and adds to those a feed's evidence declares; every row also
    gets warnings derived from its own measurements (gap, lag class, selector drift, silence).
    """
    coverage, library_counts, drift, gaps = coverage or {}, library_counts or {}, drift or {}, gaps or {}
    cons = set(console)
    groups: dict[str, dict] = {}
    for r in census:
        ds, host = r.get("dataSource.name", ""), r.get("serverHost", "")
        key = host or ds
        g = groups.setdefault(key, {"events": 0, "last": 0, "ds": {}, "host": host, "metering": 0})
        n = _int(r.get("events_24h"))
        g["events"] += n
        g["last"] = max(g["last"], _int(r.get("last_epoch_s")))
        g["ds"][ds] = g["ds"].get(ds, 0) + n
    def agg(rows, col):
        out: dict[str, int] = {}
        for r in rows:
            k = r.get("serverHost") or r.get("dataSource.name")
            out[k] = out.get(k, 0) + _int(r.get(col))
        return out
    prev, seven = agg(prev_census, "events_24h"), agg(seven_day, "events_7d")
    lagby: dict[str, dict] = {}
    for r in lag:
        k = r.get("serverHost") or r.get("dataSource.name")
        if k not in lagby or _int(r.get("n")) > _int(lagby[k].get("n")):
            lagby[k] = r
    ev_feed = {}
    group_feeds = []
    for d in evidence_docs:
        for f in d.get("feeds", []):
            ev_feed[f["key"]] = (d, f)
            if re.match(r"\s*serverHost\s+in\s*\(", f.get("selector", "")):
                group_feeds.append((d, f))
    for d, f in group_feeds:  # a group feed documents every member host it lists; an explicit feed for a host wins
        for host in re.findall(r"'([^']+)'", f["selector"]):
            ev_feed.setdefault(host, (d, f))
    rows = []
    for i, (key, g) in enumerate(sorted(groups.items(), key=lambda kv: -kv[1]["events"]), 1):
        host = g["host"]
        ds_names = sorted(d for d in g["ds"] if d)
        c = classify(key, ds_names, host) or {}
        age = (census_end - g["last"]) / 60.0 if g["last"] else None
        l = lagby.get(key)
        interp = interpret_lag(_num(l.get("p50_s")), _num(l.get("p95_s")), _num(l.get("max_s")), _int(l.get("neg_lt_minus5s")), _int(l.get("n"))) if l else interpret_lag(None, None)
        variants = [d for d, n in g["ds"].items() if n]
        stable = "stable (single dataSource.name shape)"
        if host and (len(variants) > 1 or key in drift):
            stable = "UNSTABLE dataSource.name: select by serverHost. " + drift.get(key, "")
        elif host and not ds_names:
            stable = "stable by serverHost; no dataSource.name on records"
        doc_feed = ev_feed.get(key)
        feed = doc_feed[1] if doc_feed else {}
        et = feed.get("eventTypes") or {}
        flds = feed.get("fields") or {}
        fmt = lambda grp: "; ".join(f"{x['name']}" + (f" {x['populationPct']}%" if x.get("populationPct") is not None else "") for x in (flds.get(grp) or [])[:8])
        row = {
            "registry_id": f"SRC-{i:03d}", "source_key": key, "aliases": "|".join(feed.get("aliases") or ds_names),
            "dataSource_names": "|".join(ds_names), "serverHost": host,
            "selector": f"serverHost='{host}'" if host else f"dataSource.name='{key}'",
            "selector_stability": stable,
            "in_console_list": ("Y" if host in cons else "N") if host else "n/a (no serverHost)",
            "family": c.get("family", "UNCLASSIFIED"), "owning_application": c.get("owning_application", "UNKNOWN"),
            "role": feed.get("role") or c.get("role", "UNKNOWN"), "content_kind": feed.get("contentKind", ""),
            "alert_suitability": feed.get("alertSuitability") or c.get("alert_suitability", "UNKNOWN"),
            "security_priority_tier": c.get("tier", 9), "classification_note": c.get("note", ""),
            "events_24h": g["events"], "events_prev_24h": prev.get(key, ""), "events_7d": seven.get(key, ""),
            "volume_trend": ("BASELINE_GAP (7d baseline spans a history gap)" if key in gaps else
                             volume_trend(g["events"], seven.get(key))["flag"] + (f" x{volume_trend(g['events'], seven.get(key))['ratio']}" if seven.get(key) else "")),
            "history_gap": gaps.get(key, ""),
            "last_event_age_min": round(age, 1) if age is not None else "", 
            "liveness": liveness(age, expected_daily=key in set(daily_batch)),
            "lag_p50_s": l.get("p50_s") if l else "", "lag_p95_s": l.get("p95_s") if l else "", "lag_max_s": l.get("max_s") if l else "",
            "lag_window": l.get("window", "") if l else "", "lag_class": interp["class"],
            "lag_note": interp["note"] + ("; measured on a short window, tail unverified over days" if l and str(l.get("window", "")).startswith(("20min", "10min", "5min", "1h")) else ""),
            "lookback_s": interp["lookbackSeconds"] or "",
            "parser_shape": (feed.get("parser") or {}).get("schemaShape", ""),
            "parser_name": (feed.get("parser") or {}).get("name") or "",
            "event_type_field": et.get("field", ""),
            "event_types_top": "; ".join(f"{n} ({cn})" for n, cn in (et.get("top") or [])[:8]),
            "actor_fields": fmt("actor"), "identity_fields": fmt("identity"), "device_fields": fmt("device"),
            "file_fields": fmt("file"), "destination_fields": fmt("destination"), "outcome_fields": fmt("outcome"),
            "event_semantics": feed.get("semantics", ""), "limitations": "; ".join(feed.get("limitations") or []),
            "sensitivity": feed.get("sensitivity", ""),
            "schema_status": "OBSERVED" if any(o.get("status") == "OBSERVED" for o in feed.get("observations", [])) else ("INFERRED" if feed else "UNVERIFIED"),
            "existing_detection_coverage": "; ".join(coverage.get(key, {}).get("monitors", [])[:6]) + (f" (+{len(coverage[key]['monitors']) - 6} more)" if len(coverage.get(key, {}).get("monitors", [])) > 6 else ""),
            "monitor_count": len(coverage.get(key, {}).get("monitors", [])),
            "library_query_count": library_counts.get(key, 0),
            "enrichment_opportunities": "; ".join(feed.get("enrichmentOpportunities") or []),
            "cross_source_keys": "; ".join(f"{k['key']}~{k['with']} ({k['strength']})" for k in feed.get("crossSourceKeys") or []),
            "detection_value": feed.get("detectionValue", ""),
            "evidence_ref": (f"source_evidence/{doc_feed[0].get('_file', doc_feed[0]['familyId'] + '.json')}" if doc_feed else ""),
            "last_verified": (today or date.today()).isoformat(),
        }
        row["warnings"] = json.dumps(row_warnings(row, list(feed.get("hazards") or []) + list((hazards or {}).get(key, []))))
        row["warning_codes"] = "|".join(dict.fromkeys(w["code"] for w in json.loads(row["warnings"])))
        apply_health(row)
        rows.append(row)
    return rows


def row_warnings(row: dict, hazards=()) -> list[dict]:
    """Source-specific warnings: derived from the row's own measurements first, then declared hazards. Never upgrades a
    label: a derived lag warning is INFERRED when the lag class is, and a declared hazard keeps its own label."""
    w = []
    add = lambda code, status, detail, fix="": w.append({"code": code, "status": status, "detail": detail, "mitigation": fix})
    if row.get("history_gap"):
        add("INGESTION_GAP", "OBSERVED", row["history_gap"], "Do not baseline over the gap; rerun counts after the source is re-ingested, or exclude the days.")
    lc = row.get("lag_class")
    if lc == "TZ_OFFSET_SUSPECT":
        add("TIMESTAMP_OFFSET", "INFERRED", row.get("lag_note") or "lag is a whole number of hours", "Do not derive a lookback from this lag; confirm the offset, then correct event time in the query.")
    elif lc in ("BATCH_DELAYED", "DELAYED"):
        add("BATCH_DELAY", "OBSERVED", f"lag p50 {row.get('lag_p50_s')}s, p95 {row.get('lag_p95_s')}s ({row.get('lag_window')})", f"Look back at least {row.get('lookback_s') or 'p95+5min'} s; not suitable for near-real-time alerting.")
    if str(row.get("selector_stability", "")).startswith("UNSTABLE"):
        add("SELECTOR_DRIFT", "OBSERVED", row["selector_stability"], f"Select with {row.get('selector')}.")
    live = str(row.get("liveness", ""))
    if live.startswith(("SILENT", "NO_EVENTS")):
        add("SILENT", "OBSERVED", live, "A rule on this source cannot fire until events resume; confirm whether it is a daily batch export.")
    for hz in hazards:
        same = next((x for x in w if x["code"] == hz["code"]), None)
        if same is not None:  # a measured hazard enriches the derived warning of the same code instead of repeating it
            for extra in ("evidence", "measured", "threshold", "dedupeKey"):
                if hz.get(extra) is not None:
                    same[extra] = hz[extra]
            same["detail"] += f" | {hz['detail']}"
            continue
        add(hz["code"], hz["status"], hz["detail"], hz.get("mitigation", ""))
        if hz.get("dedupeKey"):
            w[-1]["dedupeKey"] = list(hz["dedupeKey"])
        if hz.get("withFeeds"):
            w[-1]["withFeeds"] = list(hz["withFeeds"])
        for extra in ("evidence", "measured", "threshold"):  # discovered hazards keep the measurement and rule that produced them
            if hz.get(extra) is not None:
                w[-1][extra] = hz[extra]
    return w


# ---------------------------------------------------------------- advisor profile
def _iso(d: date) -> str:
    return d.isoformat()


def _sliced_id(o):
    return "sliced:" + hashlib.sha1(o["query"].encode("utf-8")).hexdigest()[:12]


def _anchor(feed):
    obs = []
    for o in feed.get("observations", []):
        if o.get("status") != "OBSERVED":
            continue
        if not o.get("queryId") and o.get("query"):
            o = {**o, "queryId": _sliced_id(o)}
        if o.get("queryId"):
            obs.append(o)
    for o in obs:
        if re.search(r"field|populat|schema", o.get("claim", ""), re.I):
            return o
    return obs[0] if obs else None


def _evidence(status, anchor, *, tenant, selector, parser_version, observed, ttl, ref):
    base = {"ref": ref, "scope": "tenant-wide, unscoped read-only", "observedAt": _iso(observed),
            "expiresAt": _iso(observed + timedelta(days=ttl))}
    if status != "OBSERVED":
        return base
    base.update({"kind": "tenant", "tenant": tenant, "selector": selector, "parserVersion": parser_version,
                 "windowStart": anchor["windowStart"], "windowEnd": anchor["windowEnd"], "queryId": anchor["queryId"]})
    return base


def profile_slug(key: str) -> str:
    """A file-safe, case-folded slug. Windows and macOS filesystems ignore case, so two keys that differ only in case
    ('google_workspace' and 'Google Workspace') must not share a slug: a changed key gets a short hash of the original."""
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", key).lower()
    return slug if slug == key else f"{slug}-{hashlib.sha1(key.encode('utf-8')).hexdigest()[:6]}"


def assert_unique_profile_ids(ids) -> None:
    ids = list(ids)
    lowered = [i.lower() for i in ids]
    dup = sorted({i for i, low in zip(ids, lowered) if lowered.count(low) > 1})
    if dup:
        raise ValueError("profile ids collide on a case-insensitive filesystem: " + ", ".join(dup))


def profile_from_feed(doc, feed, *, tenant, observed: date, lag=None, coverage=None, ttl_days=30) -> dict:
    """Build a dl-source-profile/1 advisor profile from one evidence feed.

    OBSERVED claims inherit the feed's anchor observation window and queryId; INFERRED evidence is exported as
    REPORTED, never upgraded. ``lag`` is the measured row {n,p50,p95,max,queryId,window...}.
    """
    parser = feed.get("parser") or {}
    anchor = _anchor(feed)
    selector = feed["selector"]
    pv = parser.get("version") or "unversioned"
    ref = f"source-evidence:{doc.get('_file') or doc['familyId']}#{feed['key']}"
    claims: list[dict] = []

    def put(kind, name, value, status="OBSERVED", *, a=None, expires=None):
        a = a or anchor
        if value is None or value == [] or value == {}:
            claims.append({"kind": kind, "name": name, "value": None, "status": "UNKNOWN", "evidence": None})
            return
        if status == "OBSERVED" and not a:
            status = "REPORTED"
        if status == "INFERRED":
            status = "REPORTED"
        claims.append({"kind": kind, "name": name, "value": value, "status": status,
                       "evidence": _evidence(status, a, tenant=tenant, selector=selector, parser_version=pv,
                                              observed=observed, ttl=expires or ttl_days, ref=ref)})

    def names(group):
        return [x["name"] for x in (feed.get("fields", {}).get(group) or []) if isinstance(x, dict) and "name" in x]

    put("selector", "selector", selector, "OBSERVED" if anchor else "REPORTED")
    put("parser_name", "parser_name", parser.get("name"), "OBSERVED" if parser.get("status") == "OBSERVED" else "REPORTED")
    put("schema_version", "schema_version", parser.get("schemaVersion"), "OBSERVED" if parser.get("status") == "OBSERVED" else "REPORTED")
    put("parser_version", "parser_version", pv if (parser.get("version") or parser.get("status") == "OBSERVED") else None,
        "OBSERVED" if parser.get("status") == "OBSERVED" else "REPORTED")
    put("event_semantics", "event_semantics",
        {"summary": feed.get("semantics"), "eventTypes": feed.get("eventTypes")} if feed.get("semantics") else None, "INFERRED")
    put("actor", "actor", names("actor"))
    put("target", "target", names("file") + names("destination"))
    put("application", "application", feed.get("owningApplication"), "INFERRED")
    put("delegation", "delegation", [n for n in names("other") + names("actor") if re.search(r"delegat|applicationInfo|third|on.?behalf|app", n, re.I)])
    put("event_time", "event_time", names("time")[:1] or None)
    if lag and lag.get("n"):
        la = {"windowStart": lag.get("windowStart"), "windowEnd": lag.get("windowEnd"), "queryId": lag.get("queryId")}
        has = all(la.values())
        put("ingest_time", "ingest_time", "sca:ingestTime", "OBSERVED" if has else "REPORTED", a=la if has else None)
        interp = interpret_lag(lag.get("p50"), lag.get("p95"), lag.get("max"), lag.get("neg", 0), lag.get("n", 0))
        put("latency", "latency", {"p50Seconds": lag["p50"], "p95Seconds": lag["p95"], "maxSeconds": lag.get("max"),
                                   "events": lag["n"], "class": interp["class"], "lookbackSeconds": interp["lookbackSeconds"],
                                   "note": interp["note"]}, "OBSERVED" if has else "REPORTED", a=la if has else None, expires=14)
    else:
        put("ingest_time", "ingest_time", None)
        put("latency", "latency", None)
    keys = feed.get("crossSourceKeys") or []
    put("identity_key", "identity_key", [k for k in keys if re.search(r"user|email|login|actor|account|identity|owner", k.get("key", ""), re.I)] or names("identity") or None, "INFERRED")
    put("device_key", "device_key", [k for k in keys if re.search(r"device|host|serial|agent|endpoint", k.get("key", ""), re.I)] or names("device") or None, "INFERRED")
    put("document_key", "document_key", [k for k in keys if re.search(r"doc|file|repo|object|report|path|bucket", k.get("key", ""), re.I)] or names("file") or None, "INFERRED")
    put("session_key", "session_key", [k for k in keys if re.search(r"session|request|trace|correlation", k.get("key", ""), re.I)] or None, "INFERRED")
    shape = parser.get("schemaShape")
    put("ocsf_mapping", "ocsf_mapping", {"shape": shape} if shape and shape != "unknown" else None, "OBSERVED" if parser.get("status") == "OBSERVED" else "REPORTED")
    put("benign_pattern", "benign_pattern", feed.get("benignPatterns") or None, "INFERRED")
    put("limitation", "limitation", feed.get("limitations") or None, "INFERRED")
    seen = set()
    for group in FIELD_GROUPS:
        for item in feed.get("fields", {}).get(group) or []:
            if not isinstance(item, dict) or item["name"] in seen:
                continue
            seen.add(item["name"])
            val = {"type": item.get("type") or "unspecified", "group": group}
            for k in ("populationPct", "note"):
                if item.get(k) is not None:
                    val[k] = item[k]
            put("field", item["name"], val, "OBSERVED" if anchor and item.get("populationPct") is not None else "INFERRED")
    for m in (coverage or {}).get("monitors", [])[:20]:
        claims.append({"kind": "monitor", "name": m, "value": {"inventory": "sdl-monitors"}, "status": "REPORTED",
                       "evidence": _evidence("REPORTED", None, tenant=tenant, selector=selector, parser_version=pv,
                                              observed=observed, ttl=ttl_days, ref="monitor-inventory")})
    questions = list(doc.get("openQuestions") or [])
    if parser.get("status") != "OBSERVED":
        questions.append(f"Which parser name and version produce {feed['key']}? No version field was observed.")
    if not anchor:
        questions.append(f"Re-run field discovery for {feed['key']}: no OBSERVED field observation with a queryId exists.")
    return {"schema": dl_profile.SCHEMA, "id": f"{doc['familyId']}.{profile_slug(feed['key'])}",
            "family": doc["family"], "source": {"name": feed["key"], "aliases": list(feed.get("aliases") or [])},
            "template": False, "claims": claims, "verificationQuestions": questions or ["Re-verify at expiry."]}


# ---------------------------------------------------------------- advisor markdown
def advisor_markdown(doc, rows: list[dict]) -> str:
    """Human-readable source advisor for one family. ``rows`` are registry rows for the family's feeds."""
    L = [f"# Source advisor: {doc['family']}", "",
         f"Evidence file `{doc.get('_file', doc['familyId'] + '.json')}`, generated {doc['generatedAt']}. "
         "Labels: OBSERVED = tenant query with queryId; INFERRED = reasoned; UNKNOWN = untested.", ""]
    by_key = {r.get("source_key"): r for r in rows}
    L += ["## Feeds at a glance", "", "| Feed | Selector | Role | 24h events | Lag p50/p95 (s) | Lag class | Alert suitability |", "|---|---|---|---|---|---|---|"]
    for feed in doc["feeds"]:
        r = by_key.get(feed["key"], {})
        L.append("| `{}` | `{}` | {} | {} | {}/{} | {} | {} |".format(
            feed["key"], feed["selector"], feed.get("role", "?"), r.get("events_24h", "?"), r.get("lag_p50_s", "?"),
            r.get("lag_p95_s", "?"), r.get("lag_class", "?"), feed.get("alertSuitability", r.get("alert_suitability", "?"))))
    if doc.get("overlaps"):
        L += ["", "## Overlap and selector rules", ""]
        for ov in doc["overlaps"]:
            L.append(f"- **{ov['id']}** {ov['verdict']} ({ov.get('status', 'UNKNOWN')}): {', '.join('`'+x+'`' for x in ov.get('feeds', []))}. "
                     f"Dedup key: {ov.get('dedupKey') or 'none verified'}. {ov.get('evidence', '')} {ov.get('caveats', '')}".rstrip())
    for feed in doc["feeds"]:
        r = by_key.get(feed["key"], {})
        L += ["", f"## `{feed['key']}`", "", f"- Selector: `{feed['selector']}` ({r.get('selector_stability', 'stability not assessed')})",
              f"- What an event is: {feed.get('semantics') or 'UNKNOWN'}", f"- Sensitivity: {feed.get('sensitivity') or 'UNKNOWN'}"]
        for wn in json.loads(r.get("warnings") or "[]"):
            L.append(f"- **Warning {wn['code']}** ({wn['status']}): {wn['detail']}" + (f" Mitigation: {wn['mitigation']}" if wn.get("mitigation") else "")
                     + (f" Dedupe on: {', '.join(wn['dedupeKey'])}." if wn.get("dedupeKey") else ""))
        if r.get("lag_note"):
            L.append(f"- Latency: {r['lag_note']}" + (f" Use a window of at least {r['lookback_s']} s behind now for event-time rules." if r.get("lookback_s") else ""))
        et = feed.get("eventTypes") or {}
        if et.get("top"):
            L.append(f"- Event discriminator `{et.get('field')}`: " + ", ".join(f"{n} ({c})" for n, c in et["top"][:8]))
        for g in FIELD_GROUPS:
            items = (feed.get("fields") or {}).get(g) or []
            if items:
                L.append(f"- {g.capitalize()} fields: " + ", ".join(
                    f"`{i['name']}`" + (f" {i['populationPct']}%" if i.get("populationPct") is not None else "") for i in items[:10]))
        if feed.get("limitations"):
            L.append("- Limitations: " + "; ".join(feed["limitations"]))
        if feed.get("crossSourceKeys"):
            L.append("- Join keys: " + "; ".join(f"`{k['key']}` with `{k['with']}` ({k['strength']})" for k in feed["crossSourceKeys"]))
        if feed.get("enrichmentOpportunities"):
            L.append("- Enrichment: " + "; ".join(feed["enrichmentOpportunities"]))
        L.append(f"- Detection value: {feed.get('detectionValue') or 'UNASSESSED'}")
        if r.get("existing_detection_coverage"):
            L.append(f"- Existing coverage: {r['existing_detection_coverage']}")
    if doc.get("findings"):
        L += ["", "## Findings", ""] + [f"{i}. {x}" for i, x in enumerate(doc["findings"], 1)]
    if doc.get("openQuestions"):
        L += ["", "## Open questions", ""] + [f"- {x}" for x in doc["openQuestions"]]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- CLI
def _cli_validate(a):
    doc = json.loads(Path(a.evidence).read_text(encoding="utf-8"))
    findings = validate_evidence(doc)
    print(json.dumps({"ok": not findings, "schema": EVIDENCE_SCHEMA, "findings": findings}, indent=2))
    return 0 if not findings else 1


def _cli_advisor(a):
    doc = json.loads(Path(a.evidence).read_text(encoding="utf-8"))
    doc["_file"] = Path(a.evidence).name
    findings = validate_evidence(doc)
    if findings:
        print(json.dumps({"ok": False, "findings": findings}, indent=2))
        return 1
    lag_rows = {}
    if a.lag:
        for r in _read_tsv(a.lag):
            key = r.get("serverHost") or r.get("dataSource.name")
            lag_rows[key] = {"n": int(float(r["n"])), "p50": _num(r["p50_s"]), "p95": _num(r["p95_s"]), "max": _num(r["max_s"]),
                             "neg": int(float(r.get("neg_lt_minus5s") or 0)), "queryId": a.lag_query_id,
                             "windowStart": a.lag_start, "windowEnd": a.lag_end}
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    problems, written = [], []
    assert_unique_profile_ids([f"{doc['familyId']}.{profile_slug(f['key'])}" for f in doc["feeds"]])
    for feed in doc["feeds"]:
        prof = profile_from_feed(doc, feed, tenant=a.tenant, observed=date.fromisoformat(a.observed), lag=lag_rows.get(feed["key"]))
        pf = dl_profile.validate(prof)
        if pf:
            problems.append({"feed": feed["key"], "findings": pf})
        p = out / f"{prof['id']}.json"
        p.write_text(json.dumps(prof, indent=1) + "\n", encoding="utf-8")
        written.append(p.name)
    (out / f"{doc['familyId']}.advisor.md").write_text(advisor_markdown(doc, []), encoding="utf-8")
    print(json.dumps({"ok": not problems, "written": written, "problems": problems}, indent=2))
    return 0 if not problems else 1


# ---------------------------------------------------------------- automated hazard discovery
PROBES_SCHEMA = "dl-hazard-probes/1"
# Thresholds are policy, not measurements; each is recorded on the hazard it produces so a reviewer can disagree with it.
DUP_RATIO_MIN = 1.05        # rows / distinct keys above this is a duplicate
REPLAY_STALE_SHARE = 0.5    # share of rows whose event time is a day or more behind ingest
REPLAY_DUP_RATIO = 2.0
GAP_FRACTION = 0.2          # a day under this fraction of the median day is a gap
GAP_MIN_DAYS = 5
CAP_MIN_RUN = 5             # identical daily counts on this many consecutive days read as a row cap
CAP_MIN_COUNT = 1000
SHAPE_STEP_PCT = 50.0       # field presence moving this many points between adjacent buckets
CONTAMINATION_MIN_SHARE = 0.1


def _probe_evidence(pr):
    """The evidence a probe must carry before it may produce an OBSERVED hazard: a query id, or exact query text, plus a window."""
    have_q = (isinstance(pr.get("queryId"), str) and pr["queryId"].strip()) or (isinstance(pr.get("query"), str) and pr["query"].strip())
    win = all(isinstance(pr.get(k), str) and pr[k].strip() for k in ("windowStart", "windowEnd"))
    if not (have_q and win):
        return None
    ev = {"windowStart": pr["windowStart"], "windowEnd": pr["windowEnd"]}
    ev["queryId" if pr.get("queryId") else "query"] = pr.get("queryId") or pr["query"]
    return ev


def _median(xs):
    xs = sorted(xs)
    n = len(xs)
    return None if not n else (xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2)


def discover_hazards(doc: dict) -> dict:
    """Turn recorded measurements into hazards by fixed rules. A probe without a query reference and a window is rejected, never
    downgraded into a guess. Returns {"hazards": {key: [hazard]}, "rejected": [...]}; every hazard is OBSERVED or INFERRED as
    its rule says and carries the measurement and threshold it came from."""
    out: dict[str, list] = {}
    rejected = []
    if not isinstance(doc, dict) or doc.get("schema") != PROBES_SCHEMA:
        return {"hazards": {}, "rejected": [{"where": "schema", "code": "E_SCHEMA", "message": f"expected {PROBES_SCHEMA}"}]}
    for i, pr in enumerate(doc.get("probes") or []):
        where = f"probes[{i}]"
        key, kind = pr.get("key"), pr.get("kind")
        ev = _probe_evidence(pr) if isinstance(pr, dict) else None
        if not isinstance(key, str) or not key:
            rejected.append({"where": where, "code": "E_KEY", "message": "key required"})
            continue
        if ev is None:
            rejected.append({"where": where, "key": key, "code": "E_NO_EVIDENCE", "message": "probe needs queryId (or exact query text) and a window; no hazard derived"})
            continue
        add = lambda code, status, detail, fix="", **extra: out.setdefault(key, []).append(
            {"code": code, "status": status, "detail": detail, "mitigation": fix, "evidence": ev, **extra})
        if kind == "duplicate_ratio":
            rows, distinct, dk = pr.get("rows"), pr.get("distinct"), pr.get("dedupeKey")
            if not (isinstance(rows, int) and isinstance(distinct, int) and 0 < distinct <= rows and isinstance(dk, list) and dk):
                rejected.append({"where": where, "key": key, "code": "E_MEASURE", "message": "rows >= distinct > 0 (ints) and dedupeKey list required"})
                continue
            ratio = rows / distinct
            if ratio < DUP_RATIO_MIN:
                continue
            stale = pr.get("staleShare")
            replay = isinstance(stale, (int, float)) and stale >= REPLAY_STALE_SHARE and ratio >= REPLAY_DUP_RATIO
            add("REPLAYED_EVENTS" if replay else "DUPLICATE_RECORDS", "OBSERVED",
                f"{rows} rows for {distinct}{' (estimate_distinct, about 2% error)' if pr.get('approximate') else ''} distinct {'+'.join(dk)} ({ratio:.2f}x)" + (f"; {stale:.0%} of rows are a day or more behind ingest" if replay else ""),
                "Count distinct keys, not rows." if replay else "Dedupe before counting or thresholding.",
                dedupeKey=list(dk), measured={"rows": rows, "distinct": distinct, "ratio": round(ratio, 2)},
                threshold={"ratioMin": DUP_RATIO_MIN, **({"staleShareMin": REPLAY_STALE_SHARE, "replayRatioMin": REPLAY_DUP_RATIO} if replay else {})})
        elif kind == "daily_counts":
            counts = pr.get("counts")
            if not isinstance(counts, dict) or not all(isinstance(v, int) and v >= 0 for v in counts.values()):
                rejected.append({"where": where, "key": key, "code": "E_MEASURE", "message": "counts must map date -> non-negative int"})
                continue
            counts = dict(counts)
            try:  # a day with no rows at all is absent from a group-by: inside the probe window it is a zero, not unknown
                d0, d1 = date.fromisoformat(pr["windowStart"][:10]), date.fromisoformat(pr["windowEnd"][:10])
                for k in range((d1 - d0).days):
                    counts.setdefault((d0 + timedelta(days=k)).isoformat(), 0)
            except ValueError:
                rejected.append({"where": where, "key": key, "code": "E_WINDOW", "message": "windowStart/windowEnd must start with an ISO date"})
                continue
            days = sorted(counts)
            grace = pr.get("trailingGraceDays", 0)
            if isinstance(grace, bool) or not isinstance(grace, int) or grace < 0:
                rejected.append({"where": where, "key": key, "code": "E_MEASURE", "message": "trailingGraceDays must be a non-negative int"})
                continue
            med = _median([counts[d] for d in days[:len(days) - grace]]) if grace < len(days) else None
            if len(days) - grace >= GAP_MIN_DAYS and med:  # a batch feed's newest days have not landed yet: not a gap
                low = [d for d in days[:len(days) - grace] if counts[d] < GAP_FRACTION * med]
                if low:
                    add("INGESTION_GAP", "OBSERVED", f"{len(low)} day(s) under {GAP_FRACTION:.0%} of the median day ({int(med)}): {', '.join(low)}",
                        "Do not baseline over these days.", measured={"days": low, "median": med}, threshold={"fractionOfMedian": GAP_FRACTION, "minDays": GAP_MIN_DAYS})
            run, best, run_n = 1, (0, None), None
            for a, b in zip(days, days[1:]):
                run = run + 1 if counts[a] == counts[b] else 1
                if run > best[0]:
                    best, run_n = (run, counts[b]), counts[b]
            if best[0] >= CAP_MIN_RUN and (run_n or 0) >= CAP_MIN_COUNT:
                add("ROW_CAP", "INFERRED", f"{best[0]} consecutive days of exactly {run_n} events: a poller cap or fixed export size",
                    "Absence of an event proves nothing on this feed.", measured={"days": best[0], "count": run_n}, threshold={"minRun": CAP_MIN_RUN})
        elif kind == "field_presence":
            series, fld = pr.get("series"), pr.get("field")
            if not (isinstance(series, list) and len(series) >= 4 and isinstance(fld, str) and all(isinstance(x, dict) and isinstance(x.get("presentPct"), (int, float)) for x in series)):
                rejected.append({"where": where, "key": key, "code": "E_MEASURE", "message": "field and a series of >=4 {bucket, presentPct} required"})
                continue
            steps = [(a, b) for a, b in zip(series, series[1:]) if abs(b["presentPct"] - a["presentPct"]) >= SHAPE_STEP_PCT]
            if steps:
                a, b = steps[0]
                add("SHAPE_DRIFT", "OBSERVED", f"{fld} presence moved {a['presentPct']}% -> {b['presentPct']}% between {a.get('bucket')} and {b.get('bucket')}",
                    "Do not rely on this field across the change; use fields stable on both sides.", measured={"field": fld, "from": a["presentPct"], "to": b["presentPct"]},
                    threshold={"stepPct": SHAPE_STEP_PCT})
        elif kind == "producer_mix":
            shares = pr.get("shares")
            if not isinstance(shares, dict) or len(shares) < 1 or not all(isinstance(v, (int, float)) and 0 <= v <= 1 for v in shares.values()):
                rejected.append({"where": where, "key": key, "code": "E_MEASURE", "message": "shares must map producer -> fraction 0..1"})
                continue
            ranked = sorted(shares.items(), key=lambda kv: -kv[1])
            others = [(k, v) for k, v in ranked[1:] if v >= CONTAMINATION_MIN_SHARE]
            if others:
                add("HOST_CONTAMINATION", "INFERRED", "host mixes producers: " + ", ".join(f"{k} {v:.0%}" for k, v in ranked[:4]),
                    f"Filter to the producer the rule needs ({ranked[0][0]} is the largest).", measured={"shares": dict(ranked[:6])},
                    threshold={"minSecondaryShare": CONTAMINATION_MIN_SHARE})
        else:
            rejected.append({"where": where, "key": key, "code": "E_KIND", "message": "kind must be duplicate_ratio, daily_counts, field_presence or producer_mix"})
    return {"hazards": out, "rejected": rejected}


# ---------------------------------------------------------------- source health
# penalty points per warning code; blocks_realtime codes make a source unfit for an events (real-time) rule
HEALTH_PENALTY = {"SILENT": 60, "TIMESTAMP_OFFSET": 25, "BATCH_DELAY": 15, "REPLAYED_EVENTS": 15, "ROW_CAP": 15, "INGESTION_GAP": 10,
                  "DUPLICATE_RECORDS": 10, "SELECTOR_DRIFT": 5, "SHAPE_DRIFT": 5, "HOST_CONTAMINATION": 5}
BLOCKS_REALTIME = {"SILENT", "TIMESTAMP_OFFSET", "BATCH_DELAY"}


def source_health(row: dict) -> dict:
    """Ingestion-quality indicators from a row's warnings and measurements. Deterministic; the score ranks, the reasons decide.

    alert_fit: NOT_FIT (silent, or not an alert source), RETROSPECTIVE_ONLY (offset timestamps, unusable until corrected),
    SCHEDULED_ONLY (batch or stale: look back by the measured tail), REALTIME_OK."""
    warns = json.loads(row.get("warnings") or "[]")
    codes = [w["code"] for w in warns]
    reasons = [f"{w['code']} ({w['status']})" for w in warns]
    score = 100 - sum(HEALTH_PENALTY.get(c, 0) for c in dict.fromkeys(codes))
    if row.get("lag_class") in (None, "", "UNMEASURED"):
        score -= 10
        reasons.append("latency UNMEASURED")
    if row.get("schema_status") in (None, "", "UNVERIFIED"):
        score -= 10
        reasons.append("schema UNVERIFIED")
    stale = str(row.get("liveness", "")).startswith("STALE_UNVERIFIED")
    if stale:
        score -= 30
        reasons.append("no events for over 3 h and not a known batch feed")
    score = max(0, score)
    if "SILENT" in codes or row.get("alert_suitability") == "N":
        fit = "NOT_FIT"
        if row.get("alert_suitability") == "N":
            reasons.append("not an alert source (alert suitability N)")
    elif "TIMESTAMP_OFFSET" in codes:
        fit = "RETROSPECTIVE_ONLY"
    elif set(codes) & BLOCKS_REALTIME or stale:
        fit = "SCHEDULED_ONLY"
    else:
        fit = "REALTIME_OK"
    status = "HEALTHY" if score >= 85 else "DEGRADED" if score >= 50 else "UNRELIABLE"
    return {"health_score": score, "health_status": status, "alert_fit": fit, "health_reasons": "; ".join(reasons)}


def apply_health(row: dict) -> dict:
    row.update(source_health(row))
    return row


# ---------------------------------------------------------------- enrichment links (pointers into the enrichment specs, not a copy)
# Which registry field group points at which enrichment spec. The spec file and dl_enrich.py own fields, join keys, controls and
# readiness; this only says "a candidate reading this source has the inputs spec X joins on". HR specs are never suggested.
ENRICHMENT_GROUPS = (("actor_fields", ("ENR-IDENTITY", "ENR-BASELINE")), ("device_fields", ("ENR-DEVICE",)), ("file_fields", ("ENR-DATA-SENSITIVITY",)),
                     ("destination_fields", ("ENR-DESTINATION", "ENR-THREAT-INTEL")))
RESTRICTED_ENRICHMENT = {"ENR-IDENTITY-HR", "ENR-INVESTIGATION-CONTEXT"}


def load_enrichment_specs(path=None):
    path = Path(path) if path else Path(__file__).resolve().parent.parent / "assets" / "enrichment-specs.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        return {sp["id"]: sp for sp in doc.get("specs", [])}
    except (OSError, ValueError, KeyError):
        return {}


def enrichment_links(row: dict, specs: dict) -> list[dict]:
    out = []
    for col, ids in ENRICHMENT_GROUPS:
        have = [x for x in re.split(r"[;/]", row.get(col) or "") if x.strip()]
        if not have:
            continue
        for sid in ids:
            sp = specs.get(sid)
            if sid in RESTRICTED_ENRICHMENT or not sp:
                continue
            out.append({"spec": sid, "title": sp.get("title"), "via": col.replace("_fields", ""), "sourceFieldsAvailable": len(have),
                        "joinKeys": [k["key"] for k in sp.get("joinKeys", [])],
                        "authority": "dl_enrich.py decides readiness, owner, binding and access; this link is a pointer, not a readiness claim"})
    return out


# ---------------------------------------------------------------- consult: what the registry knows about a candidate
CONSULT_SCHEMA = "dl-registry-consult/1"
METERING_KEYS = {"scalyr-metalog"}
_HOST_EQ = re.compile(r"serverHost\s*==?\s*(['\"])(.*?)\1")
_HOST_IN = re.compile(r"serverHost\s+in(?::\w+)?\s*\(([^)]*)\)")
_DS_EQ = re.compile(r"dataSource\.name\s*==?\s*(['\"])(.*?)\1")
_DS_IN = re.compile(r"dataSource\.name\s+in(?::\w+)?\s*\(([^)]*)\)")
_LIT = re.compile(r"(['\"])(.*?)\1")


def load_registry(root) -> dict:
    """Read a private registry directory: telemetry_registry_v2.jsonl, overlap_matrix_v2.csv and
    source_advisors/profiles/*.json. Missing pieces are reported, not guessed."""
    root = Path(root)
    reg = {"rows": {}, "overlaps": [], "profiles": {}, "missing": []}
    jl = root / "telemetry_registry_v2.jsonl"
    if jl.is_file():
        for line in jl.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                reg["rows"][r["source_key"]] = r
    else:
        reg["missing"].append("telemetry_registry_v2.jsonl")
    ov = root / "overlap_matrix_v2.csv"
    if ov.is_file():
        reg["overlaps"] = _read_csv(ov)
    pdir = root / "source_advisors" / "profiles"
    if pdir.is_dir():
        loaded = [json.loads(f.read_text(encoding="utf-8")) for f in sorted(pdir.glob("*.json"))]
        for prof in loaded:
            reg["profiles"][(prof.get("source") or {}).get("name", "")] = prof
        for prof in loaded:  # a group profile (serverHost in (...)) also describes each member host that has no profile of its own
            sel = next((c.get("value", "") for c in prof.get("claims", []) if c.get("kind") == "selector"), "")
            if re.match(r"\s*serverHost\s+in\s*\(", sel):
                for host in re.findall(r"'([^']+)'", sel):
                    reg["profiles"].setdefault(host, prof)
    return reg


def _read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def spec_sources(spec: dict) -> dict:
    """serverHost and dataSource.name literals in every query's initial filter: {"serverHost": [...], "dataSource.name": [...]}."""
    from dl_common import spec_queries, split_initial
    out = {"serverHost": [], "dataSource.name": []}
    for _lbl, q in spec_queries(spec):
        init = split_initial(q or "")[0]
        out["serverHost"] += [m.group(2) for m in _HOST_EQ.finditer(init)]
        out["dataSource.name"] += [m.group(2) for m in _DS_EQ.finditer(init)]
        for m in _HOST_IN.finditer(init):
            out["serverHost"] += [x[1] for x in _LIT.findall(m.group(1))]
        for m in _DS_IN.finditer(init):
            out["dataSource.name"] += [x[1] for x in _LIT.findall(m.group(1))]
    return {k: list(dict.fromkeys(v)) for k, v in out.items()}


def _profile_fields(prof) -> dict:
    return {c["name"]: c["status"] for c in (prof or {}).get("claims", []) if c.get("kind") == "field" and c.get("name")}


_ROW_FIELD_COLS = ("actor_fields", "identity_fields", "device_fields", "file_fields", "destination_fields", "outcome_fields")


def _row_fields(row) -> set:
    """Field names the registry row itself records (event-type field and the field-group columns), without population percentages."""
    names = {row["event_type_field"]} if row.get("event_type_field") else set()
    for col in _ROW_FIELD_COLS:
        for part in re.split(r"[;/]", row.get(col) or ""):
            m = re.match(r"\s*([\w.@:-]+)", part)
            if m:
                names.add(m.group(1))
    return names


def _overlaps_for(reg, key):
    pat = re.compile(r"(?<![\w-])" + re.escape(key) + r"(?![\w-])")
    return [{"overlapId": o["overlap_id"], "verdict": o["verdict"], "label": o["evidence_label"], "nextProbe": o.get("next_probe", "")}
            for o in reg["overlaps"] if pat.search(o.get("feeds", ""))]


def consult(spec: dict, reg: dict, enrichment_specs=None) -> dict:
    """What the registry knows about every source a candidate spec reads: schema, warnings, duplication risk, enrichment.

    Advisory only. Field presence comes from a profile whose parser version is unobserved, so a field is KNOWN with the
    profile's own label (OBSERVED or REPORTED), never promoted to the observed schema the field gate needs."""
    from dl_common import spec_queries
    from dl_intake import fields_used
    used, _ = fields_used(spec)
    especs = load_enrichment_specs() if enrichment_specs is None else enrichment_specs
    rtype = (spec.get("ruleType") or {}).get("type") if isinstance(spec.get("ruleType"), dict) else None
    texts = [q or "" for _l, q in spec_queries(spec)]
    src = spec_sources(spec)
    findings, resolved = [], {}
    def hit(row, via):
        resolved.setdefault(row["source_key"], {"row": row, "via": set()})["via"].add(via)
    for host in src["serverHost"]:
        if host in reg["rows"]:
            hit(reg["rows"][host], "serverHost")
        else:
            findings.append({"code": "W_SOURCE_NOT_IN_REGISTRY", "severity": "warning", "message": f"serverHost '{host}' is not in the registry: schema, latency and duplication are UNKNOWN"})
    for ds in src["dataSource.name"]:
        rows = [r for r in reg["rows"].values() if (ds in (r.get("dataSource_names") or "").split("|") or r["source_key"] == ds)
                and r["source_key"] not in METERING_KEYS]  # ingest accounting rows carry every source's name; they are not a source
        for r in rows:
            hit(r, "dataSource.name")
        if not rows:
            findings.append({"code": "W_SOURCE_NOT_IN_REGISTRY", "severity": "warning", "message": f"dataSource.name '{ds}' is not in the registry: schema, latency and duplication are UNKNOWN"})
        elif len(rows) > 1:
            findings.append({"code": "W_SELECTOR_AMBIGUOUS", "severity": "warning", "message": f"dataSource.name '{ds}' matches {len(rows)} feeds ({', '.join(sorted(r['source_key'] for r in rows))}); select by serverHost to name one"})
    if not src["serverHost"] and not src["dataSource.name"]:
        findings.append({"code": "W_NO_SOURCE_SELECTOR", "severity": "warning", "message": "the spec names no serverHost or dataSource.name literal in an initial filter: nothing to look up"})
    sources = []
    for key, rec in sorted(resolved.items()):
        r = rec["row"]
        warns = json.loads(r.get("warnings") or "[]")
        prof = reg["profiles"].get(key)
        known = _profile_fields(prof)
        for nm in _row_fields(r):  # a registry-recorded field is REPORTED at best; a profile's own label wins
            known.setdefault(nm, "REPORTED")
        entry = {
            "key": key, "registryId": r.get("registry_id"), "family": r.get("family"), "role": r.get("role"),
            "alertSuitability": r.get("alert_suitability"), "selector": r.get("selector"),
            "selectorAdvice": (f"select with {r['selector']}" if "dataSource.name" in rec["via"] and r.get("serverHost") else ""),
            "schemaStatus": r.get("schema_status"), "evidenceRef": r.get("evidence_ref"), "lastVerified": r.get("last_verified"),
            "lag": {"class": r.get("lag_class"), "p50": r.get("lag_p50_s"), "p95": r.get("lag_p95_s"), "lookbackSeconds": r.get("lookback_s")},
            "limitations": r.get("limitations"), "warnings": warns,
            "overlaps": _overlaps_for(reg, key),
            "enrichment": [x for x in (r.get("enrichment_opportunities") or "").split("; ") if x],
            "enrichmentLinks": enrichment_links(r, especs),
            "health": {k: r.get(k) for k in ("health_score", "health_status", "alert_fit", "health_reasons")},
            "crossSourceKeys": r.get("cross_source_keys"),
            "existingCoverage": {"monitors": r.get("monitor_count"), "libraryQueries": r.get("library_query_count")},
            "profile": prof["id"] if prof else None,
        }
        entry["fieldCheck"] = {f: known.get(f, "UNKNOWN") for f in sorted(used)} if prof else None
        sources.append(entry)
        for wn in warns:
            if wn.get("withFeeds") and not (set(wn["withFeeds"]) & (set(resolved) - {key})):
                continue  # a cross-feed duplicate only matters when the candidate reads the other feed too
            sev = "warning"
            findings.append({"code": "W_" + wn["code"], "severity": sev, "source": key, "label": wn["status"],
                             "message": f"{key}: {wn['detail']}" + (f" Mitigation: {wn['mitigation']}" if wn.get("mitigation") else "")})
            dk = wn.get("dedupeKey")
            if wn["code"] in ("DUPLICATE_RECORDS", "REPLAYED_EVENTS") and dk and not all(any(k in t for t in texts) for k in dk):
                findings.append({"code": "W_DEDUPE_MISSING", "severity": "warning", "source": key, "label": wn["status"],
                                 "message": f"{key} stores duplicates or replays but no query dedupes on {', '.join(dk)}: counts and thresholds are inflated"})
        fit = r.get("alert_fit")
        if rtype == "events" and fit and fit != "REALTIME_OK":
            findings.append({"code": "W_NOT_FIT_FOR_REALTIME", "severity": "warning", "source": key, "label": "INFERRED",
                             "message": f"{key} is {fit} ({r.get('health_reasons')}): an events (real-time) rule on it will miss or misfire; use a scheduled rule with the measured lookback or fix the source"})
        elif rtype == "scheduled" and fit == "NOT_FIT":
            findings.append({"code": "W_SOURCE_NOT_FIT", "severity": "warning", "source": key, "label": "INFERRED",
                             "message": f"{key} is NOT_FIT for alerting ({r.get('health_reasons')})"})
        if entry["fieldCheck"] is None:
            findings.append({"code": "W_NO_PROFILE", "severity": "warning", "source": key, "message": f"{key} has no advisor profile: its fields are UNKNOWN to the registry"})
    profiled = [x for x in sources if x["fieldCheck"] is not None]
    for fld in sorted(used):  # one finding per field, not per feed: unknown everywhere, or known on some feeds only
        have = [x["key"] for x in profiled if x["fieldCheck"][fld] != "UNKNOWN"]
        lack = [x["key"] for x in profiled if x["fieldCheck"][fld] == "UNKNOWN"]
        if profiled and not have:
            findings.append({"code": "W_FIELD_UNVERIFIED", "severity": "warning", "field": fld,
                             "message": f"{fld} is in no resolved profile ({len(lack)} feed(s)): UNKNOWN, may be derived in the query or may not exist"})
        elif have and lack:
            findings.append({"code": "W_FIELD_PARTIAL", "severity": "warning", "field": fld,
                             "message": f"{fld} is known on {', '.join(have[:5])} but not on {', '.join(lack[:5])}{' ...' if len(lack) > 5 else ''}: a union over these feeds will see it only on the first"})
    return {"schema": CONSULT_SCHEMA, "advisoryOnly": True, "registryMissing": reg["missing"], "fieldsUsed": sorted(used),
            "sources": sources, "findings": findings,
            "note": "Registry knowledge is advisory. It does not satisfy the field gate: that needs a profile with an observed parser version, or schema discovery."}


def _cli_discover(a):
    res = discover_hazards(json.loads(Path(a.probes).read_text(encoding="utf-8")))
    print(json.dumps(res, indent=2))
    return 0 if not res["rejected"] else 1


def _cli_consult(a):
    spec = json.loads(Path(a.spec).read_text(encoding="utf-8-sig"))
    print(json.dumps(consult(spec, load_registry(a.registry)), indent=2))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)
    v = sub.add_parser("validate-evidence")
    v.add_argument("evidence")
    ad = sub.add_parser("advisor")
    ad.add_argument("evidence")
    ad.add_argument("--tenant", required=True)
    ad.add_argument("--observed", default=date.today().isoformat())
    ad.add_argument("--lag", help="lag TSV (dataSource.name, serverHost, n, p50_s, p95_s, max_s, neg_lt_minus5s)")
    ad.add_argument("--lag-query-id")
    ad.add_argument("--lag-start")
    ad.add_argument("--lag-end")
    ad.add_argument("--out", required=True)
    dh = sub.add_parser("discover-hazards", help="derive hazards from recorded measurements by fixed rules (rejects probes without evidence)")
    dh.add_argument("probes")
    c = sub.add_parser("consult", help="what the registry knows about the sources a candidate spec reads")
    c.add_argument("spec")
    c.add_argument("--registry", required=True, help="private registry directory (telemetry_registry_v2.jsonl, overlap_matrix_v2.csv, source_advisors/profiles/)")
    a = ap.parse_args(argv)
    return {"validate-evidence": _cli_validate, "advisor": _cli_advisor, "consult": _cli_consult, "discover-hazards": _cli_discover}[a.command](a)


if __name__ == "__main__":
    sys.exit(main())
