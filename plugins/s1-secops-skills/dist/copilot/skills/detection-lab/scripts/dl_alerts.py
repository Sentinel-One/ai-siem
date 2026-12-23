#!/usr/bin/env python3
"""Native-alert noise: population, unique alerts, exclusion evaluation and pre/post rates.

Usage:
  dl_alerts.py queries [--source inventory|stream] [--entity-field F] [--verdict-field F]
                       [--rule-title TEXT] [--days N] [--title-field F] [--uid-field F] [--status-field F]
  dl_alerts.py analyze alerts.json --dedupe-keys a,b[,c] [--window-minutes N] [--days N]
  dl_alerts.py exclusion alerts.json --field F --values v1,v2 [--match equals|contains]
  dl_alerts.py prepost before.json after.json --change-date ISO [--before-start ISO] [--after-end ISO]

`queries` prints UNTESTED PowerQueries. The default source is the alerts
inventory (`| datasource alerts`): one row per alert with alertName, id,
assetName, analystVerdict, status and detectedAt (epoch ms). --source stream
reads dataSource.name='alert' instead; its field names vary per tenant and it
may carry no verdict column, so discover them first (powerquery_schema_discover
on source 'alert') and pass --entity-field and --verdict-field. Indexed or
wildcard array fields (resources[0].name, resources[*].name) are refused.

alerts.json: a powerquery_run result ({rows}, {columns, values}, or a list of
row objects), one row per alert. `queries` prints an alertRows export whose
columns are the defaults the other subcommands read: time (or timestamp),
title, uid, entity, verdict, status. --time-field, --title-field,
--entity-field, --verdict-field, --status-field and --uid-field name other
columns.

Every share is printed with its numerator and denominator ("62 of 400 alerts
(15.5%)"), never as a bare percentage.

exclusion verdicts:   ALLOW_WITH_EVIDENCE 0, BLOCK 3, WITHHELD 4, bad input 2
prepost status:       MEASURED 0, INSUFFICIENT_DATA 4, bad input 2
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import PROOF_PREFIX, emit, load_json  # noqa: E402
from dl_compare import rows_of  # noqa: E402

SCHEMA_QUERIES = "dl-alerts-queries/1"
SCHEMA_ANALYSIS = "dl-alerts-analysis/1"
SCHEMA_EXCLUSION = "dl-alerts-exclusion/1"
SCHEMA_PREPOST = "dl-alerts-prepost/1"
STREAM_FILTER = "dataSource.name='alert' tag != 'logVolume' !(dtest_run = *)"
FIELD_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
EXPORT_LIMIT = 10000
TOP_N = 10
LIST_CAP = 50
MIN_FULL_DAYS = 7      # pre/post: fewer full days on either side and no reduction percentage is claimed
MIN_ALERTS = 30        # pre/post: fewer alerts on either side and no reduction percentage is claimed
NO_VALUE = "(none)"
EXCLUSION_EXIT = {"ALLOW_WITH_EVIDENCE": 0, "BLOCK": 3, "WITHHELD": 4}
PREPOST_EXIT = {"MEASURED": 0, "INSUFFICIENT_DATA": 4}


# ---------------------------------------------------------------- helpers

def share(n, d, unit: str = "alerts") -> dict:
    """A share with its numerator and denominator. The text never carries a bare percentage."""
    p = round(100.0 * n / d, 1) if d else None
    text = f"{n} of {d} {unit} ({p}%)" if d else f"{n} of 0 {unit} (no denominator)"
    return {"count": n, "of": d, "pct": p, "text": text}


def _field(name: str, opt: str) -> str:
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"{opt} must name a field")
    name = name.strip()
    if "[" in name or "]" in name:
        raise ValueError(f"{opt} {name!r}: indexed or wildcard array fields are fragile on the alert stream; use a "
                         "flat field discovered with powerquery_schema_discover on source 'alert'")
    if not FIELD_NAME.match(name):
        raise ValueError(f"{opt} {name!r} is not a plain field name")
    return name


def _literal(s: str) -> str:
    if any(ord(ch) < 32 for ch in s):
        raise ValueError("--rule-title must not contain control characters or line breaks")
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def parse_time(v) -> tuple[datetime | None, bool]:
    """(UTC datetime, read_as_utc_without_zone). Epoch seconds, ms, us or ns (number or digit string), or ISO-8601."""
    if v is None or isinstance(v, bool):
        return None, False
    if isinstance(v, (int, float)) or (isinstance(v, str) and re.fullmatch(r"\s*\d+(\.\d+)?\s*", v)):
        x = float(v)
        if not math.isfinite(x) or x < 0:
            return None, False
        if x > 1e17:
            x /= 1e9
        elif x > 1e14:
            x /= 1e6
        elif x > 1e11:
            x /= 1e3
        try:
            return datetime.fromtimestamp(x, tz=timezone.utc), False
        except (OverflowError, OSError, ValueError):
            return None, False
    if not isinstance(v, str):
        return None, False
    s = v.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    m = re.search(r"\.(\d+)(?=[+-]\d\d:?\d\d$|$)", s)
    if m:  # Python 3.9 reads only 3 or 6 fraction digits
        s = s[:m.start(1)] + (m.group(1) + "000000")[:6] + s[m.end(1):]
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None, False
    if d.tzinfo is None:
        return d.replace(tzinfo=timezone.utc), True
    return d.astimezone(timezone.utc), False


def _iso(d: datetime | None) -> str | None:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


def verdict_class(v) -> str:
    """true_positive, benign or unreviewed. TRUE_POSITIVE_BENIGN is benign: the detection was real, the cause benign.
    TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS needs review, so it never counts as benign evidence."""
    if v is None:
        return "unreviewed"
    s = re.sub(r"[\s-]+", "_", str(v).strip()).upper()
    if not s:
        return "unreviewed"
    if s == "TRUE_POSITIVE_BENIGN":
        return "benign"
    if s in ("TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS", "UNDEFINED", "UNKNOWN", "SUSPICIOUS"):
        return "unreviewed"
    if s.startswith("TRUE_POSITIVE") or s == "MALICIOUS":
        return "true_positive"
    if s.startswith("FALSE_POSITIVE") or s == "BENIGN":
        return "benign"
    return "unreviewed"


def _val(r: dict, col: str | None):
    v = r.get(col) if col else None
    if isinstance(v, (dict, list)):
        return json.dumps(v, sort_keys=True)
    return NO_VALUE if v is None or (isinstance(v, str) and not v.strip()) else v


class Fields:
    def __init__(self, time=None, title="title", entity="entity", verdict="verdict", status="status", uid="uid"):
        self.time, self.title, self.entity, self.verdict, self.status, self.uid = time, title, entity, verdict, status, uid

    def time_col(self, rows: list[dict]) -> str | None:
        if self.time:
            return self.time
        for c in ("time", "timestamp"):
            if any(c in r for r in rows):
                return c
        return None

    def present(self, rows: list[dict], col: str | None) -> bool:
        return bool(col) and any(col in r for r in rows)


def _times(rows: list[dict], tcol: str | None, notes: list[str], label: str = "") -> list[datetime | None]:
    out, naive = [], 0
    for r in rows:
        d, n = parse_time(r.get(tcol)) if tcol else (None, False)
        naive += n
        out.append(d)
    if naive:
        notes.append(f"{label}{naive} timestamp(s) carry no zone and were read as UTC")
    return out


def _brief(r: dict, f: Fields, tcol: str | None) -> dict:
    return {"uid": r.get(f.uid), "time": r.get(tcol) if tcol else None, "title": r.get(f.title),
            "entity": r.get(f.entity), "verdict": r.get(f.verdict), "status": r.get(f.status)}


def _mix(values: list, total: int) -> list[dict]:
    return [dict(value=v, **share(n, total)) for v, n in Counter(values).most_common()]


# ---------------------------------------------------------------- queries

INVENTORY = {"title": "alertName", "uid": "id", "entity": "assetName", "verdict": "analystVerdict",
             "status": "status", "time": "detectedAt"}
STREAM = {"title": "finding_info.title", "uid": "finding_info.uid", "entity": None, "verdict": None,
          "status": "status", "time": "timestamp"}


def queries(entity: str | None = None, verdict: str | None = None, rule_title: str | None = None, days: int = 30,
            title: str | None = None, uid: str | None = None, status: str | None = None,
            source: str = "inventory") -> dict:
    """UNTESTED queries. source 'inventory' reads `| datasource alerts` (one row per alert, with the analyst
    verdict and the asset); source 'stream' reads dataSource.name='alert', which carries no verdict column on
    some tenants, so --entity-field and --verdict-field are required there."""
    if source not in ("inventory", "stream"):
        raise ValueError("--source must be inventory or stream")
    d = INVENTORY if source == "inventory" else STREAM
    if source == "stream" and (not entity or not verdict):
        raise ValueError("--source stream needs --entity-field and --verdict-field: discover them first "
                         "(powerquery_schema_discover on source 'alert')")
    entity = _field(entity or d["entity"], "--entity-field")
    verdict = _field(verdict or d["verdict"], "--verdict-field")
    title, uid = _field(title or d["title"], "--title-field"), _field(uid or d["uid"], "--uid-field")
    status = _field(status or d["status"], "--status-field")
    if isinstance(days, bool) or not isinstance(days, int) or days < 1:
        raise ValueError(f"--days must be a whole number of at least 1, got {days!r}")
    if source == "inventory":
        tm = d["time"]
        base = (f"| datasource alerts | filter {tm} >= querystart() / 1000000 "
                f"| filter !({title} contains '{PROOF_PREFIX}')")
        if rule_title:
            base += f" | filter {title} = {_literal(rule_title)}"
        day = f"dl_day = timebucket({tm} * 1000000, '1d')"
        tcol = f"time = {tm}"
    else:
        base = STREAM_FILTER + (f" {title} = {_literal(rule_title)}" if rule_title else "")
        day = "dl_day = timebucket('1d')"
        tcol = "time = timestamp"

    def col(name, src):
        return name if name == src else f"{name} = {src}"

    qs = [
        ("population", f"{base} | group alerts=count(), entities=estimate_distinct({entity}), "
                       f"rules=estimate_distinct({title})",
         "alerts: the denominator for every share; entities and rules are estimates"),
        ("perRule", f"{base} | group alerts=count() by {title} | sort -alerts | limit 100", "alerts per rule"),
        ("perEntity", f"{base} | group alerts=count() by {entity} | sort -alerts | limit 100", "alerts per entity"),
        ("perDay", f"{base} | group alerts=count() by {day} | sort dl_day | limit 1000",
         "alerts per UTC day (days with no alerts have no row)"),
        ("perStatus", f"{base} | group alerts=count() by {status} | sort -alerts | limit 50", "alerts per status"),
        ("perVerdict", f"{base} | group alerts=count() by {verdict} | sort -alerts | limit 50",
         "alerts per analyst verdict (UNDEFINED or empty = not reviewed)"),
        ("dedupKeyCount", f"{base} | group alerts=count() by {title}, {entity}, {day} | "
                          "group uniqueAlerts=count(), totalAlerts=sum(alerts)",
         "unique alerts by rule + entity + day, and the total they come from"),
        ("dailyRate", f"{base} | group alerts=count() by {day} | group activeDays=count(), totalAlerts=sum(alerts), "
                      "minPerDay=min(alerts), maxPerDay=max(alerts), avgPerDay=avg(alerts), "
                      "p50PerDay=p50(alerts), p95PerDay=p95(alerts)",
         "daily spread over active days"),
        ("alertRows", f"{base} | columns {tcol}, {col('title', title)}, {col('uid', uid)}, "
                      f"{col('entity', entity)}, {col('verdict', verdict)}, {col('status', status)} | "
                      f"sort -time | limit {EXPORT_LIMIT}",
         "one row per alert, the input of analyze, exclusion and prepost"),
    ]
    src = "| datasource alerts" if source == "inventory" else "dataSource.name='alert'"
    notes = [
        f"Run each query with powerquery_run over the same window ({days * 24} hours). Every query is UNTESTED "
        "until it has run.",
        "The rule title filter is an exact match." if rule_title else
        "No --rule-title: the queries read every rule.",
        "perDay buckets are UTC days. A day with no alerts has no bucket, so avgPerDay is over active days: "
        f"the rate over the window is totalAlerts / {days}.",
        f"alertRows stops at {EXPORT_LIMIT} rows. Compare its row count with population.alerts before "
        "analyze: a capped export is a sample, and its figures describe the sample only.",
    ]
    if source == "inventory":
        notes[1:1] = [
            f"The alerts inventory holds one row per alert with its analyst verdict and asset. {d['time']} is epoch "
            "milliseconds; the window filter and the day bucket convert it. Proof alerts (titles carrying "
            f"'{PROOF_PREFIX}') are excluded.",
            "Other inventory columns to group or exclude on: alertType, detectionProduct, analyticsUid, "
            "assetTypeClassifier, classification, the detectionKubernetes* fields.",
        ]
    else:
        notes[1:1] = [
            "Every field must be discovered on the tenant first (powerquery_schema_discover on source 'alert'): "
            "names and values on the alert stream vary per tenant, and the entity may sit only in a JSON array.",
            "Proof events (dtest_run) and ingest-metering rows (tag 'logVolume') are excluded in the initial filter.",
        ]
    return {"schema": SCHEMA_QUERIES, "source": src,
            "window": {"days": days, "hours": days * 24},
            "fields": {"title": title, "uid": uid, "status": status, "entity": entity, "verdict": verdict},
            "ruleTitle": rule_title,
            "queries": [{"name": n, "query": q, "status": "UNTESTED", "record": rec} for n, q, rec in qs],
            "notes": notes}


# ---------------------------------------------------------------- analyze

def analyze(rows: list[dict], dedupe_keys: list[str], window_minutes=None, fields: Fields | None = None,
            days=None) -> dict:
    f = fields or Fields()
    if not rows:
        raise ValueError("no alert rows to analyze (an empty result is a finding: report the zero from the query)")
    if not dedupe_keys:
        raise ValueError("--dedupe-keys must name one or more columns")
    absent = [k for k in dedupe_keys if not any(k in r for r in rows)]
    if absent:
        raise ValueError(f"dedupe key column(s) {', '.join(absent)} absent from every row")
    if window_minutes is not None and (isinstance(window_minutes, bool) or not math.isfinite(window_minutes)
                                       or window_minutes <= 0):
        raise ValueError(f"--window-minutes must be greater than 0, got {window_minutes!r}")
    if days is not None and (isinstance(days, bool) or not math.isfinite(days) or days <= 0):
        raise ValueError(f"--days must be greater than 0, got {days!r}")
    notes = []
    total = len(rows)
    tcol = f.time_col(rows)
    times = _times(rows, tcol, notes)
    undated = sum(1 for t in times if t is None)
    if undated:
        notes.append(f"{undated} of {total} alerts have no readable time ({tcol or 'no time column'})")
    missing_key = sum(1 for r in rows if any(k not in r or r.get(k) is None for k in dedupe_keys))
    if missing_key:
        notes.append(f"{missing_key} of {total} alerts lack a value for a dedupe key: the empty value counts as "
                     "its own key")

    keys = [tuple(str(_val(r, k)) for k in dedupe_keys) for r in rows]
    key_counts = Counter(keys)
    if window_minutes is None:
        unique = len(key_counts)
        method = f"distinct ({', '.join(dedupe_keys)}) across the whole file"
    else:
        win = timedelta(minutes=window_minutes)
        anchor: dict = {}
        unique = 0
        for i in sorted((i for i in range(total) if times[i] is not None), key=lambda i: times[i]):
            k = keys[i]
            if k in anchor and times[i] - anchor[k] < win:
                continue
            anchor[k] = times[i]
            unique += 1
        unique += undated
        method = (f"({', '.join(dedupe_keys)}) in time order: an alert within {window_minutes:g} minutes of the last "
                  "counted alert with the same key is a duplicate")
        if undated:
            notes.append(f"{undated} alerts without a time each count as unique: they cannot be placed in a window")
    dup = total - unique
    out = {"schema": SCHEMA_ANALYSIS, "dedupeKeys": dedupe_keys, "windowMinutes": window_minutes,
           "totalAlerts": total, "uniqueAlerts": unique, "dedupeMethod": method,
           "duplicates": share(dup, total),
           "duplicationRatio": {"alerts": total, "unique": unique, "ratio": round(total / unique, 2) if unique else None,
                                "text": f"{total} alerts for {unique} unique alerts: "
                                        f"{round(total / unique, 2) if unique else 'n/a'} alerts per unique alert"},
           "topDedupeKeys": [dict(key=dict(zip(dedupe_keys, k)), **share(n, total))
                             for k, n in key_counts.most_common(TOP_N)]}
    for name, col in (("topRules", f.title), ("topEntities", f.entity)):
        if f.present(rows, col):
            out[name] = [dict(value=v, **share(n, total)) for v, n in Counter(_val(r, col) for r in rows).most_common(TOP_N)]
        else:
            out[name] = []
            notes.append(f"no {col!r} column: {name} not measured")
    if f.present(rows, f.verdict):
        vals = [_val(r, f.verdict) for r in rows]
        classes = Counter(verdict_class(None if v == NO_VALUE else v) for v in vals)
        out["verdictMix"] = _mix(vals, total)
        out["verdictClasses"] = {c: share(classes.get(c, 0), total) for c in ("true_positive", "benign", "unreviewed")}
    else:
        out["verdictMix"], out["verdictClasses"] = [], {}
        notes.append(f"no {f.verdict!r} column: the verdict mix is not measured, so no alert can be called noise")
    if f.present(rows, f.status):
        out["statusMix"] = _mix([_val(r, f.status) for r in rows], total)
    else:
        out["statusMix"] = []
        notes.append(f"no {f.status!r} column: statusMix not measured")

    dated = [t for t in times if t is not None]
    per_day = Counter(t.date().isoformat() for t in dated)
    rate = {"perDay": [{"day": d, "alerts": n} for d, n in sorted(per_day.items())], "datedAlerts": len(dated)}
    if dated:
        span = (max(dated).date() - min(dated).date()).days + 1
        if days is not None:
            denom, basis = float(days), f"the queried window of {days:g} days (--days)"
        else:
            denom, basis = float(span), (f"the observed span of {span} UTC days, first to last alert (pass --days "
                                         "for the queried window: quiet days at either end are not counted)")
        rate.update(days=denom, basis=basis, activeDays=len(per_day), alertsPerDay=round(len(dated) / denom, 2),
                    text=f"{len(dated)} alerts over {denom:g} days: {round(len(dated) / denom, 2)} per day")
    else:
        rate.update(days=None, alertsPerDay=None, text="no dated alerts: no rate")
    out["rate"] = rate
    out["notes"] = notes + ["Counts are alert rows. A reduction claim needs these denominators and a pre/post rate "
                            "(prepost)."]
    return out


# ---------------------------------------------------------------- exclusion

def exclusion(rows: list[dict], field: str, values: list[str], match: str = "equals",
              fields: Fields | None = None) -> dict:
    f = fields or Fields()
    if not rows:
        raise ValueError("no alert rows to evaluate the exclusion on")
    if not field or not any(field in r for r in rows):
        raise ValueError(f"--field {field!r} is absent from every row")
    values = [v for v in values if v != ""]
    if not values:
        raise ValueError("--values must name one or more values")
    if match not in ("equals", "contains"):
        raise ValueError("--match must be equals or contains")
    if not f.present(rows, f.verdict):
        raise ValueError(f"verdict column {f.verdict!r} is absent from every row: an exclusion cannot be judged "
                         "without verdicts")
    notes = []
    total = len(rows)
    tcol = f.time_col(rows)

    def hit(v, want) -> bool:
        if v is None:
            return False
        s = str(v)
        return s == want if match == "equals" else want.lower() in s.lower()

    lacking = sum(1 for r in rows if r.get(field) is None)
    if lacking:
        notes.append(f"{lacking} of {total} alerts have no {field!r} value: the exclusion cannot match them")
    removed_idx = [i for i, r in enumerate(rows) if any(hit(r.get(field), v) for v in values)]
    removed = [rows[i] for i in removed_idx]
    nr = len(removed)
    cls = [verdict_class(r.get(f.verdict)) for r in removed]
    tp = [r for r, c in zip(removed, cls) if c == "true_positive"]
    unrev = [r for r, c in zip(removed, cls) if c == "unreviewed"]
    benign = [r for r, c in zip(removed, cls) if c == "benign"]

    dims = [d for d in dict.fromkeys([f.title, f.entity, f.status]) if d and d != field and f.present(rows, d)]
    by_dim = {}
    for d in dims:
        totals = Counter(_val(r, d) for r in rows)
        rem = Counter(_val(r, d) for r in removed)
        by_dim[d] = [dict(value=v, removed=n, **{"ofValue": share(n, totals[v], f"alerts with this {d}")})
                     for v, n in rem.most_common()]
    warnings = []
    for v in values:
        matched = [r for r in rows if hit(r.get(field), v)]
        for d in dims:
            distinct = sorted({str(_val(r, d)) for r in matched})
            if len(distinct) > 1:
                shown = ", ".join(distinct[:5]) + (f" and {len(distinct) - 5} more" if len(distinct) > 5 else "")
                warnings.append(f"broad exclusion: {field} {match} {v!r} covers {len(distinct)} distinct {d} values "
                                f"({shown}). Check each one is the same benign activity, or scope the exclusion "
                                f"with a second field.")

    reasons = []
    if nr == 0:
        verdict = "WITHHELD"
        reasons.append(f"the exclusion removes 0 of {total} alerts: nothing to evaluate. Check --field and --values "
                       "against the alert rows.")
    elif tp:
        verdict = "BLOCK"
        reasons.append(f"the exclusion removes {share(len(tp), nr, 'removed alerts')['text']} with a true-positive "
                       "verdict: it would hide real detections")
    elif unrev:
        verdict = "WITHHELD"
        reasons.append(f"{share(len(unrev), nr, 'removed alerts')['text']} have no verdict, an unknown verdict, or a "
                       "verdict that asks for review (TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS): review them before the "
                       "exclusion is judged")
    else:
        verdict = "ALLOW_WITH_EVIDENCE"
        mix = ", ".join(f"{v} {n}" for v, n in Counter(str(_val(r, f.verdict)) for r in benign).most_common())
        reasons.append(f"every one of the {nr} removed alerts carries a benign verdict ({mix})")
    if tp and unrev:
        reasons.append(f"also: {share(len(unrev), nr, 'removed alerts')['text']} are not reviewed")

    return {"schema": SCHEMA_EXCLUSION, "verdict": verdict, "reasons": reasons,
            "exclusion": {"field": field, "values": values, "match": match,
                          "matchRule": "exact, case-sensitive" if match == "equals" else "substring, case-insensitive"},
            "removed": share(nr, total), "kept": share(total - nr, total),
            "byVerdict": _mix([_val(r, f.verdict) for r in removed], nr),
            "verdictClasses": {"true_positive": share(len(tp), nr, "removed alerts"),
                               "benign": share(len(benign), nr, "removed alerts"),
                               "unreviewed": share(len(unrev), nr, "removed alerts")},
            "byDimension": by_dim,
            "truePositiveAlerts": [_brief(r, f, tcol) for r in tp[:LIST_CAP]],
            "needsReview": [_brief(r, f, tcol) for r in unrev[:LIST_CAP]],
            "listCap": LIST_CAP, "warnings": warnings,
            "notes": notes + [
                "Verdicts are the analysts'; the script does not infer them. TRUE_POSITIVE_BENIGN counts as benign; "
                "TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS and UNDEFINED count as not reviewed.",
                "The evaluation covers the alerts in this file. The exclusion also suppresses future alerts that "
                "match it.",
                "A standing exclusion across rules is sdl-solutions work (detection exclusions); noise reduction "
                "across many rules is sdl-solutions alert noise reduction.",
            ]}


# ---------------------------------------------------------------- prepost

def _side(rows: list[dict], label: str, change: datetime, before: bool, f: Fields, notes: list[str]) -> list[tuple]:
    tcol = f.time_col(rows)
    times = _times(rows, tcol, notes, f"{label}: ")
    kept, undated, wrong = [], 0, 0
    for r, t in zip(rows, times):
        if t is None:
            undated += 1
        elif (t < change) != before:
            wrong += 1
        else:
            kept.append((t, r))
    if undated:
        notes.append(f"{label}: {undated} alert(s) without a readable time were left out")
    if wrong:
        notes.append(f"{label}: {wrong} alert(s) on the other side of the change date were left out")
    return kept


def _rate_side(kept: list[tuple], start: datetime | None, end: datetime | None, inferred: str | None) -> dict:
    n = len(kept)
    if start is None or end is None or end <= start:
        return {"alerts": n, "start": _iso(start), "end": _iso(end), "elapsedDays": None, "fullDays": 0,
                "alertsPerDay": None, "windowBasis": inferred or "given", "text": f"{n} alerts; no measurable window"}
    el = (end - start).total_seconds() / 86400.0
    r = n / el
    per_day = Counter(t.date().isoformat() for t, _ in kept)
    return {"alerts": n, "start": _iso(start), "end": _iso(end), "elapsedDays": round(el, 2),
            "fullDays": int(math.floor(el + 1e-9)), "alertsPerDay": round(r, 2),
            "windowBasis": inferred or "given",
            "perDay": [{"day": d, "alerts": c} for d, c in sorted(per_day.items())],
            "text": f"{n} alerts over {el:.2f} days: {r:.2f} per day"}


def _claim(b: dict, a: dict) -> tuple[float | None, list[str]]:
    why = []
    for name, s in (("before", b), ("after", a)):
        if s["fullDays"] < MIN_FULL_DAYS:
            why.append(f"{name} side has {s['fullDays']} full days (needs at least {MIN_FULL_DAYS})")
        if s["alerts"] < MIN_ALERTS:
            why.append(f"{name} side has {s['alerts']} alerts (needs at least {MIN_ALERTS})")
    for name, s, opt in (("before", b, "--before-start"), ("after", a, "--after-end")):
        if s.get("windowBasis", "given") != "given":
            why.append(f"the {name} window is inferred from alert times, so its rate denominator is a guess: pass {opt} "
                       "with the queried window")
    if why or not b["alertsPerDay"]:
        return None, why
    return round(100.0 * (b["alertsPerDay"] - a["alertsPerDay"]) / b["alertsPerDay"], 1), why


def prepost(before_rows: list[dict], after_rows: list[dict], change_date: str, fields: Fields | None = None,
            before_start: str | None = None, after_end: str | None = None) -> dict:
    f = fields or Fields()
    change, _ = parse_time(change_date)
    if change is None:
        raise ValueError(f"--change-date {change_date!r} is not an ISO-8601 time")
    bs = ae = None
    if before_start:
        bs, _ = parse_time(before_start)
        if bs is None or bs >= change:
            raise ValueError("--before-start must be an ISO-8601 time before --change-date")
    if after_end:
        ae, _ = parse_time(after_end)
        if ae is None or ae <= change:
            raise ValueError("--after-end must be an ISO-8601 time after --change-date")
    notes = []
    bk = _side(before_rows, "before", change, True, f, notes)
    ak = _side(after_rows, "after", change, False, f, notes)
    b_start = bs or (min(t for t, _ in bk) if bk else None)
    a_end = ae or (max(t for t, _ in ak) if ak else None)
    inferred = "inferred from the first alert time (a lower bound of the queried window: pass --before-start)"
    b = _rate_side(bk, b_start, change, None if bs else inferred)
    a = _rate_side(ak, change, a_end, None if ae else
                   "inferred from the last alert time (a lower bound of the queried window: pass --after-end)")
    pct, why = _claim(b, a)
    if pct is None:
        status = "INSUFFICIENT_DATA"
        claim = ("no reduction percentage: insufficient denominator (" + "; ".join(why) + ")") if why else \
            "no reduction percentage: the before side has no alert rate"
    else:
        status = "MEASURED"
        word = "lower" if pct >= 0 else "higher"
        claim = (f"the rate went from {b['alertsPerDay']} per day ({b['alerts']} alerts over {b['elapsedDays']} days) "
                 f"to {a['alertsPerDay']} per day ({a['alerts']} alerts over {a['elapsedDays']} days): "
                 f"{abs(pct)}% {word}")

    per_rule = []
    if f.present(before_rows, f.title) or f.present(after_rows, f.title):
        bc = Counter(_val(r, f.title) for _, r in bk)
        ac = Counter(_val(r, f.title) for _, r in ak)
        for t in sorted(set(bc) | set(ac), key=lambda x: (-(bc[x] + ac[x]), str(x))):
            rb = _rate_side([x for x in bk if _val(x[1], f.title) == t], b_start, change, b["windowBasis"])
            ra = _rate_side([x for x in ak if _val(x[1], f.title) == t], change, a_end, a["windowBasis"])
            for s in (rb, ra):
                s.pop("perDay", None)
                s.pop("windowBasis", None)
            p, w = _claim(rb, ra)
            per_rule.append({"title": t, "before": rb, "after": ra, "changePct": p,
                             "claim": (f"{abs(p)}% {'lower' if p >= 0 else 'higher'} per day" if p is not None else
                                       "no percentage: insufficient denominator (" + "; ".join(w) + ")" if w else
                                       "no percentage: no before rate")})
    else:
        notes.append(f"no {f.title!r} column: per-rule rates not measured")

    return {"schema": SCHEMA_PREPOST, "status": status, "changeDate": _iso(change),
            "thresholds": {"minFullDays": MIN_FULL_DAYS, "minAlerts": MIN_ALERTS},
            "before": b, "after": a, "reductionPct": pct, "claim": claim, "perRule": per_rule,
            "notes": notes + [
                "Counts are alert rows, not unique alerts: run analyze on each side for unique-alert counts.",
                "A rate change after the change date is consistent with the change, not proof of it: other changes "
                "in the same window (new hosts, other exclusions, an ingest gap) move rates too.",
            ]}


# ---------------------------------------------------------------- CLI

def _row_fields(p: argparse.ArgumentParser) -> None:
    p.add_argument("--time-field", help="time column (default: time, else timestamp)")
    p.add_argument("--title-field", default="title")
    p.add_argument("--entity-field", default="entity")
    p.add_argument("--verdict-field", default="verdict")
    p.add_argument("--status-field", default="status")
    p.add_argument("--uid-field", default="uid")


def _fields(a) -> Fields:
    return Fields(a.time_field, a.title_field, a.entity_field, a.verdict_field, a.status_field, a.uid_field)


def _csv(s: str) -> list[str]:
    return [x.strip() for x in s.split(",") if x.strip()]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("queries", help="UNTESTED PowerQueries over the alert stream")
    q.add_argument("--source", choices=("inventory", "stream"), default="inventory",
                   help="inventory: | datasource alerts (default); stream: dataSource.name='alert'")
    q.add_argument("--entity-field", help="default assetName (inventory); required for stream")
    q.add_argument("--verdict-field", help="default analystVerdict (inventory); required for stream")
    q.add_argument("--rule-title")
    q.add_argument("--days", type=int, default=30)
    q.add_argument("--title-field")
    q.add_argument("--uid-field")
    q.add_argument("--status-field")
    an = sub.add_parser("analyze", help="population, unique alerts, verdict mix, rate per day")
    an.add_argument("alerts")
    an.add_argument("--dedupe-keys", required=True)
    an.add_argument("--window-minutes", type=float)
    an.add_argument("--days", type=float, help="the queried window in days (the rate denominator)")
    _row_fields(an)
    ex = sub.add_parser("exclusion", help="evaluate a proposed exclusion against alert verdicts")
    ex.add_argument("alerts")
    ex.add_argument("--field", required=True)
    ex.add_argument("--values", required=True)
    ex.add_argument("--match", choices=("equals", "contains"), default="equals")
    _row_fields(ex)
    pp = sub.add_parser("prepost", help="alert rates before and after a change")
    pp.add_argument("before")
    pp.add_argument("after")
    pp.add_argument("--change-date", required=True)
    pp.add_argument("--before-start")
    pp.add_argument("--after-end")
    _row_fields(pp)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "queries":
            emit(queries(a.entity_field, a.verdict_field, a.rule_title, a.days, a.title_field, a.uid_field,
                         a.status_field, a.source))
            return 0
        if a.cmd == "analyze":
            emit(analyze(rows_of(load_json(a.alerts), "alerts"), _csv(a.dedupe_keys), a.window_minutes,
                         _fields(a), a.days))
            return 0
        if a.cmd == "exclusion":
            r = exclusion(rows_of(load_json(a.alerts), "alerts"), a.field.strip(), _csv(a.values), a.match, _fields(a))
            emit(r)
            return EXCLUSION_EXIT[r["verdict"]]
        r = prepost(rows_of(load_json(a.before), "before"), rows_of(load_json(a.after), "after"), a.change_date,
                    _fields(a), a.before_start, a.after_end)
        emit(r)
        return PREPOST_EXIT[r["status"]]
    except (ValueError, OSError) as e:
        print(str(e), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
