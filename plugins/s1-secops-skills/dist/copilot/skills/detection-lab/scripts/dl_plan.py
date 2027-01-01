#!/usr/bin/env python3
"""Operationalization Planner: where should each canonical query live, and how should it improve?

Builds on dl_library.py (the batch ledger it writes is this tool's input) and never edits the canonical library. It is
offline and stdlib-only: it reads exported evidence files and never touches a tenant, a credential or a production rule.

  plan      destinations, capability catalog, optimization backlog, existing-detection improvements, new-detection
            shortlist and dashboard consolidation map, with a checkpointed, cached, resumable per-query ledger
  explain   one canonical id: its full recommendation
  freshness the age of each ingest-latency reference measurement

Rules the planner keeps
  - A recommendation is a hypothesis. Every one carries its evidence level, confidence, prerequisites and validation
    rung (DETERMINISTIC_CLASSIFICATION < ENGINEERING_REVIEWED < FIELD_VERIFIED < SYNTAX_VALIDATED < HISTORICALLY_TESTED
    < READY_FOR_REVIEW). The planner reaches DETERMINISTIC_CLASSIFICATION for every query; the higher rungs come only
    from reviewer records and tenant probes someone supplied.
  - No query is a detection candidate merely because it sits on a dashboard. A coverage lead makes the primary
    destination NEEDS_VALIDATION (compare first), and NO_LEAD_FOUND is the absence of a lead, not a gap.
  - Ingest-latency measurements are dated reference evidence with a freshness check, not constants. They never rewrite
    a monitor window. Whether SDL applies a monitor's startTime/endTime to event time or ingest time is UNVERIFIED, so
    every window finding is stated for the event-time case and marked as such.
  - A concrete optimized query is produced only when it preserves the field set, the original parses, no lint error is
    present and every field is DISCOVERED_IN_SAMPLE; otherwise the proposal carries a draft (when one is mechanical) and
    explicit blockers. The original text is never replaced and no draft counts as SYNTAX_VALIDATED.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import date, datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dl_library as L  # noqa: E402
from dl_common import emit, load_json, split_initial, strip_strings  # noqa: E402

PLANNER_VERSION = "1"
INFERRED = "INFERRED"
PLAN_SCHEMA = "dl-ops-plan/1"
LATENCY_SCHEMA = "dl-ingest-latency/1"
LIVENESS_SCHEMA = "dl-feed-liveness/1"
CATALOG_SCHEMA = "dl-capability-catalog/1"

DESTINATIONS = ("EXISTING_DETECTION_REUSE", "EXISTING_DETECTION_TUNE", "NEW_STAR_CANDIDATE", "NEW_PQ_MONITOR_CANDIDATE",
                "CORRELATION_CANDIDATE", "HYPERAUTOMATION", "ALERT_ENRICHMENT", "INVESTIGATION_LIBRARY", "THREAT_HUNT",
                "DASHBOARD", "MERGE", "RETIRE", "NEEDS_VALIDATION")
LADDER = ("DETERMINISTIC_CLASSIFICATION", "ENGINEERING_REVIEWED", "FIELD_VERIFIED", "SYNTAX_VALIDATED",
          "HISTORICALLY_TESTED", "READY_FOR_REVIEW")
# TENANT_EVIDENCED: a population probe or monitor read supports it. ENGINEERING_REVIEWED: a reviewer read the query and
# the rule it was compared with. STRUCTURAL_FACT: the query text alone decides it. INFERRED: heuristic or Codex hint.
EVIDENCE_LEVELS = ("TENANT_EVIDENCED", "ENGINEERING_REVIEWED", "STRUCTURAL_FACT", "INFERRED")
EVIDENCE_BACKED = ("TENANT_EVIDENCED", "ENGINEERING_REVIEWED", "STRUCTURAL_FACT")
DETECTION_DESTINATIONS = ("NEW_STAR_CANDIDATE", "NEW_PQ_MONITOR_CANDIDATE", "CORRELATION_CANDIDATE")
MONITOR_DESTINATIONS = DETECTION_DESTINATIONS + ("EXISTING_DETECTION_REUSE", "EXISTING_DETECTION_TUNE")
OPT_TYPES = ("PERFORMANCE", "DETECTION_TUNING", "INVESTIGATION")
OPT_CATEGORIES = ("QUERY_CORRECTNESS", "VERIFIED_FIELD_USAGE", "EXECUTION_EFFICIENCY", "PARAMETERIZATION", "GROUPING_THRESHOLDS",
                  "NOISE_REDUCTION", "EXCLUSIONS", "INGESTION_AWARE_LOOKBACK", "CROSS_SOURCE_CORRELATION", "INVESTIGATION_ENRICHMENT")

DEFAULT_POLICY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets", "operationalization-policy.json")
DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(second|sec|s|minute|min|m|hour|hr|h|day|d)s?\s*$", re.I)
STR_RE = re.compile(r"""'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*\"""")
NUM_RE = re.compile(r"(?<![\w.])\d+(?:\.\d+)?(?![\w.])")
APP_RE = re.compile(r"id\.applicationName\s*=\s*['\"]([^'\"]+)['\"]", re.I)
EVENT_TYPE_RE = re.compile(r"EVENT_TYPE\s*(?:=\s*['\"]([^'\"]+)['\"]|in\s*\(([^)]*)\))", re.I)
OR_RUN_RE = re.compile(r"(?:[A-Za-z_][\w.]*\s*=\s*(?:'[^']*'|\"[^\"]*\")(?:\s+(?:OR|or)\s+)?)+")
ITEM_RE = re.compile(r"([A-Za-z_][\w.]*)\s*=\s*('[^']*'|\"[^\"]*\")")
FILTER_WORDS = frozenset("and or not in contains matches true false null anycase starts_with ends_with".split())


# ----- small helpers -------------------------------------------------------------------------------------------------

def parse_duration_sec(text) -> float | None:
    m = DURATION_RE.match(str(text or ""))
    if not m:
        return None
    n, unit = float(m.group(1)), m.group(2).lower()
    return n * {"s": 1, "sec": 1, "second": 1, "m": 60, "min": 60, "minute": 60, "h": 3600, "hr": 3600, "hour": 3600, "d": 86400, "day": 86400}[unit]


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-") or "unknown"


def _date(text) -> date | None:
    try:
        return datetime.strptime(str(text)[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def load_policy(path: str | None = None) -> dict:
    pol = load_json(path or DEFAULT_POLICY)
    if pol.get("schema") != "dl-ops-policy/1":
        raise SystemExit(f"{path or DEFAULT_POLICY}: not a dl-ops-policy/1 file")
    pol["_sha"] = L.sha(json.dumps({k: v for k, v in pol.items() if k != "_sha"}, sort_keys=True))
    return pol


# ----- ingest-latency reference: dated measurements, not constants ---------------------------------------------------

def summarize_latency(e: dict) -> dict:
    """Percentile ranges from a bucket histogram (start, count) or from stored points. Ranges, not exact values."""
    if e.get("histogram"):
        w = int(e["bucketWidthSec"])
        h = sorted((int(k), int(n)) for k, n in e["histogram"])
        tot = sum(n for _, n in h)

        def q(p: float) -> list[int]:
            c = 0
            for k, n in h:
                c += n
                if c >= tot * p:
                    return [k, k + w]
            return [h[-1][0], h[-1][0] + w]

        return {"basis": "HISTOGRAM", "events": tot, "resolutionSec": w, "minSec": h[0][0], "p50": q(0.5), "p95": q(0.95),
                "p99": q(0.99), "maxSecUpper": h[-1][0] + w}
    pts = e.get("points") or {}
    rng = lambda k: [pts[k], pts[k]] if k in pts else None
    return {"basis": "POINTS", "events": e.get("events"), "resolutionSec": 0, "minSec": pts.get("min"), "p50": rng("p50"),
            "p95": rng("p95"), "p99": rng("p99"), "maxSecUpper": pts.get("max")}


def load_latency(path: str | None) -> list[dict]:
    if not path:
        return []
    ref = load_json(path)
    if ref.get("schema") != LATENCY_SCHEMA:
        raise SystemExit(f"{path}: not a {LATENCY_SCHEMA} file")
    out = []
    for e in ref.get("entries", []):
        e = dict(e)
        e["summary"] = summarize_latency(e)
        out.append(e)
    return out


def freshness(entry: dict, as_of: date | None) -> dict:
    measured = _date(entry.get("measuredOn"))
    limit = int(entry.get("staleAfterDays", 30))
    if not measured or not as_of:
        return {"status": "UNKNOWN", "ageDays": None, "staleAfterDays": limit}
    age = (as_of - measured).days
    return {"status": "FRESH" if age <= limit else "STALE", "ageDays": age, "staleAfterDays": limit}


def match_latency(selectors: dict, text: str, entries: list[dict]) -> tuple[dict | None, str]:
    """The reference entry whose feed this query or monitor reads, and how well the scope matches. A Drive measurement says
    nothing about other Google Workspace applications, so a feed match with an unknown or different application is only
    FEED_MATCH_SCOPE_UNCONFIRMED."""
    hosts = {v.lower() for vs in selectors.values() for v in vs}
    apps = {a.lower() for a in APP_RE.findall(text or "")}
    for e in entries:
        m = e.get("match", {})
        if hosts & {x.lower() for x in m.get("serverHost", [])}:
            want_app = (m.get("applicationName") or "").lower()
            if want_app:
                if want_app in apps:
                    return e, "EXACT"
                return e, "FEED_MATCH_APPLICATION_OTHER" if apps else "FEED_MATCH_SCOPE_UNCONFIRMED"
            return e, "EXACT"
    return None, "UNMEASURED"


def match_latency_all(selectors: dict, text: str, entries: list[dict]) -> list[tuple[dict, str]]:
    """Every reference entry a multi-feed query or monitor reads (one per feed leg)."""
    out, seen = [], set()
    for host in sorted({v.lower() for vs in selectors.values() for v in vs}):
        e, scope = match_latency({"serverHost": [host]}, text, entries)
        if e and e["key"] not in seen:
            seen.add(e["key"])
            out.append((e, scope))
    return out


def window_assessment(entry: dict, window_sec: float, interval_sec: float | None) -> dict:
    """Is a lookback of `window_sec` run every `interval_sec` compatible with the measured lag, if the window applies to EVENT
    time? An event with lag L is seen by some run only if window >= L, and by every run phase only if window - interval >= L."""
    interval = interval_sec or 0.0
    if entry.get("histogram"):
        w = int(entry["bucketWidthSec"])
        h = [(int(k), int(n)) for k, n in entry["histogram"]]
        tot = sum(n for _, n in h)
        lower = sum(n for k, n in h if k + w <= window_sec - interval) / tot
        upper = sum(n for k, n in h if k < window_sec) / tot
        if upper == 0:
            cls = "WINDOW_BELOW_MIN_LAG"
        elif upper < 0.5:
            cls = "WINDOW_BELOW_MEDIAN_LAG"
        elif lower >= 0.99:
            cls = "COMPATIBLE_AT_P99"
        elif upper >= 0.99:
            cls = "BORDERLINE"
        else:
            cls = "PARTIAL_COVERAGE"
        return {"class": cls, "guaranteedFractionLower": round(lower, 4), "possibleFractionUpper": round(upper, 4),
                "basis": "histogram bounds at bucket resolution"}
    s = entry["summary"]
    p50, p95, mx = (s["p50"] or [None])[0], (s["p95"] or [None])[0], s["maxSecUpper"]
    if p50 is not None and window_sec < p50:
        cls = "WINDOW_BELOW_MEDIAN_LAG"
    elif p95 is not None and window_sec < p95:
        cls = "PARTIAL_COVERAGE"
    elif mx is not None and window_sec - interval >= mx:
        cls = "COMPATIBLE_AT_P99"
    else:
        cls = "BORDERLINE"
    return {"class": cls, "guaranteedFractionLower": None, "possibleFractionUpper": None, "basis": "stored percentile points only"}


def expected_emissions_per_event(entry: dict, start_sec: float, end_sec: float, interval_sec: float) -> dict | None:
    """Expected rows one source event produces from a monitor that re-reads [now-start, now-end] every `interval_sec`, when the
    window applies to event time. A run emits the event if it ran after the event was ingested (lag L) and while the event is
    still inside the window: run offsets in [max(L, end), start], about (start - max(L, end)) / interval runs. Uses the
    entry's lag histogram at bucket-midpoint resolution; points-only entries return None. A model, checked against observed
    emission counts, never a measurement."""
    if not entry.get("histogram") or interval_sec <= 0:
        return None
    w = int(entry["bucketWidthSec"])
    h = [(int(k), int(n)) for k, n in entry["histogram"]]
    tot = sum(n for _, n in h)
    exp = sum(n * max(0.0, start_sec - max(k + w / 2, end_sec)) / interval_sec for k, n in h) / tot
    never = sum(n for k, n in h if k + w / 2 >= start_sec) / tot
    return {"expectedRowsPerEvent": round(exp, 2), "shareNeverSeen": round(never, 4), "maxRowsPerEvent": int((start_sec - end_sec) // interval_sec) + 1,
            "label": "INFERRED", "model": "event-time window; uniform run phase; bucket midpoints"}


INCOMPATIBLE = ("WINDOW_BELOW_MIN_LAG", "WINDOW_BELOW_MEDIAN_LAG", "PARTIAL_COVERAGE")


def slices_on_ingest_time(q: str) -> bool:
    """True when a filter compares sca:ingestTime (or a variable computed from it) with now(). A bare mention, such as
    `let ts=(timestamp || sca:ingestTime)`, only picks a display time and does not slice on ingest time."""
    names = {"sca:ingestTime"}
    for _ in range(3):
        for m in re.finditer(r"\blet\s+(\w+)\s*=([^|]*)", q or ""):
            if any(n in m.group(2) for n in names):
                names.add(m.group(1))
    for i, seg in enumerate((q or "").split("|")):
        if (i == 0 or re.match(r"\s*filter\b", seg)) and "now()" in seg and any(re.search(r"(?<![\w.:])" + re.escape(n) + r"(?![\w])", seg) for n in names):
            return True
    return False


def time_basis(text: str, feat: dict | None = None) -> dict:
    """The four clocks, as the query text shows them. Monitor execution time exists only on a monitor record."""
    t = text or ""
    feat = feat or {}
    return {
        "eventTime": bool(re.search(r"\b(timestamp|id\.time|TIMESTAMP_DERIVED|event\.time)\b", t)),
        "ingestTime": "sca:ingestTime" in t,
        "ingestTimeSlice": slices_on_ingest_time(t),
        "monitorExecutionTime": None,
        "correlationTime": bool(feat.get("join") or feat.get("union")),
        "note": "ingestTime true = the query slices or compares on sca:ingestTime; monitor execution time is a property of the "
                "monitor record (interval, startTime, endTime), not of query text; correlationTime true = the query joins or unions streams",
    }


# ----- SDL monitor definitions: reading them and comparing a query with one -----------------------------------------

def parse_monitor_file(text: str) -> list[dict]:
    """Monitors from the SDL /scalyr/monitors text. Reads unquoted keys and JSON-quoted keys: the 2026-12-15 shadow pilots use
    "pqEvent": "..." and were missed by a parser that only knew the first spelling. Commented lines are ignored."""
    raw = "\n".join(l for l in text.splitlines() if not l.strip().startswith("//"))
    out = []
    for ch in re.split(r"\"?\btype\"?\s*:\s*\"", raw):
        m = re.search(r"\"?(pq(?:Alert|Event|Lookup))\"?\s*:\s*\"([^\"]+)\"", ch)
        if not m:
            continue
        q = re.search(r"\"?query\"?\s*:\s*\"((?:[^\"\\]|\\.)*)\"", ch)
        qtext = q.group(1).encode().decode("unicode_escape") if q else ""
        se = re.search(r"\"?startTime\"?\s*:\s*\"([^\"]+)\"(?:[^}]*?\"?endTime\"?\s*:\s*\"([^\"]+)\")?", ch)
        iv = re.search(r"\"?executionIntervalMinutes\"?\s*:\s*\"?([\d.]+)", ch)
        out.append({"name": m.group(2), "kind": m.group(1), "query": qtext, "start": se.group(1) if se else None,
                    "end": se.group(2) if se and se.group(2) else None, "intervalMin": iv.group(1) if iv else None,
                    "queryHash": L.sha(qtext) if qtext else None})
    return out


LIT_RE = re.compile(r"'([^']*)'|\"([^\"]*)\"")
THRESH_RE = re.compile(r"([A-Za-z_][\w.]*)\s*(>=|>)\s*(\d+)")
GROUP_BY_RE = re.compile(r"\bby\s+([^|]+)", re.I)


def predicate_profile(q: str) -> dict:
    sel = L.selectors_of(q)
    lits = {(a or b).lower() for a, b in LIT_RE.findall(q) if (a or b)}
    host_lits = {v.lower() for vs in sel.values() for v in vs}
    return {"selectors": {k: sorted(v) for k, v in sel.items()},
            "literals": sorted(lits - host_lits),
            "thresholds": sorted({f"{f} {op} {n}" for f, op, n in THRESH_RE.findall(q)}),
            "groupBy": sorted({k.strip() for g in GROUP_BY_RE.findall(q) for k in g.split(",")}),
            "impersonationFilter": bool(re.search(r"impersonation\s*=\s*false", q, re.I)),
            "excludesAutomationApps": bool(re.search(r"!\s*\(\s*App\s+in", q)),
            "ingestSlice": slices_on_ingest_time(q)}


def compare_query_to_monitor(query: str, monitor: dict) -> dict:
    return compare_profiles(predicate_profile(query), predicate_profile(monitor["query"]), monitor)


def compare_profiles(a: dict, b: dict, monitor: dict) -> dict:
    la, lb = set(a["literals"]), set(b["literals"])
    shared = sorted(la & lb)
    jac = round(len(la & lb) / max(1, len(la | lb)), 2)
    same_sel = a["selectors"] == b["selectors"]
    if same_sel and jac >= 0.8 and a["thresholds"] == b["thresholds"]:
        verdict = "SAME_PREDICATES_AND_THRESHOLD"
    elif same_sel and la <= lb:
        verdict = "MONITOR_PREDICATES_COVER_QUERY"
    elif same_sel and lb <= la:
        verdict = "QUERY_PREDICATES_COVER_MONITOR"
    elif same_sel and jac >= 0.4:
        verdict = "PARTIAL_OVERLAP"
    else:
        verdict = "DIFFERENT_LOGIC"
    return {"monitor": monitor["name"], "label": INFERRED, "verdict": verdict, "sameSelectors": same_sel, "literalJaccard": jac,
            "sharedLiterals": shared[:12], "onlyInQuery": sorted(la - lb)[:12], "onlyInMonitor": sorted(lb - la)[:12],
            "thresholds": {"query": a["thresholds"], "monitor": b["thresholds"]}, "groupBy": {"query": a["groupBy"], "monitor": b["groupBy"]},
            "monitorWindow": {"start": monitor.get("start"), "end": monitor.get("end"), "intervalMin": monitor.get("intervalMin")},
            "impersonationFilter": {"query": a["impersonationFilter"], "monitor": b["impersonationFilter"]},
            "excludesAutomationApps": {"query": a["excludesAutomationApps"], "monitor": b["excludesAutomationApps"]},
            "note": "a structural comparison of text: a reviewer decides equivalence. Same literals do not prove the same behaviour."}



def monitor_leads(profile: dict, mon_profiles: list[tuple[dict, dict]], limit: int = 3) -> list[dict]:
    """Monitors that read the same selectors and share predicate literals with a query. Text evidence only: a lead, never coverage."""
    out = []
    if not profile["selectors"]:
        return out
    for mon, mp in mon_profiles:
        if mp["selectors"] != profile["selectors"]:
            continue
        shared = set(profile["literals"]) & set(mp["literals"])
        if len(shared) < 2 and not (shared and set(profile["literals"]) <= set(mp["literals"])):
            continue
        r = compare_profiles(profile, mp, mon)
        if r["verdict"] != "DIFFERENT_LOGIC":
            out.append({"monitor": mon["name"], "verdict": r["verdict"], "literalJaccard": r["literalJaccard"],
                        "thresholdsQuery": r["thresholds"]["query"], "thresholdsMonitor": r["thresholds"]["monitor"]})
    out.sort(key=lambda x: (x["verdict"] != "SAME_PREDICATES_AND_THRESHOLD", -x["literalJaccard"], x["monitor"]))
    return out[:limit]


def guidance_for(entry: dict, fresh: dict) -> dict:
    s = entry["summary"]
    return {"feed": entry["key"], "p99UpperSec": (s["p99"] or [None, None])[1], "maxUpperSec": s["maxSecUpper"],
            "rule": "an event-time window must be at least p99 lag plus the evaluation interval (at least max lag plus the interval to "
                    "be guaranteed), or the rule must slice on sca:ingestTime. No value is set here.",
            "measuredOn": entry.get("measuredOn"), "freshness": fresh["status"], "scope": entry.get("scopeNote")}


# ----- cost, intent, merge groups ------------------------------------------------------------------------------------

def detect_intent(text: str, a: dict, policy: dict) -> dict:
    """Keyword score per intent. A keyword must start a word: `mail` matches `gmail` and `mail_forward` but not the `mail` inside
    `actor.email`, which made every query that reads an email field look like an email-flow query (found in the 2026-12-15
    capability validation)."""
    t = L.EMAIL_RE.sub(" ", (text or "").lower())
    t = t.replace("sca:ingesttime", " ")  # reading the ingest-time column is not a source-health question
    scores = []
    for i, it in enumerate(policy["intents"]):
        hits = sum(1 for kw in it["keywords"] if re.search(r"(?<![a-z])" + re.escape(kw), t))
        if hits:
            scores.append((hits * it.get("weight", 1), -i, it["id"], it["group"]))
    scores.sort(reverse=True)
    if not scores:
        return {"intent": "unclassified", "group": "unclassified", "secondary": [], "basis": "no intent keyword in the query text"}
    return {"intent": scores[0][2], "group": scores[0][3], "secondary": [s[2] for s in scores[1:3]],
            "basis": f"keyword hits in query text (score {scores[0][0]})"}


def cost_estimate(a: dict, liveness: dict | None, policy: dict) -> dict:
    cm = policy["costModel"]
    points, basis = 0, []
    f = a["features"]
    for k, flag in (("join", f["join"]), ("union", f["union"]), ("lookup", f["lookup"])):
        if flag:
            points += cm["structural"][k]
            basis.append(k)
    if not a["selectors"]:
        points += cm["structural"]["noSelector"]
        basis.append("noSelector")
    if "W_ALL_FIELD_SEARCH" in {x["rule"] for x in a["lint"]}:
        points += cm["structural"]["wildcardSearch"]
        basis.append("wildcardSearch")
    if a["stages"] and not f["group"] and not f["limit"] and not f["columns"]:
        points += cm["structural"]["noGroupOnListing"]
        basis.append("unboundedListing")
    vol = "UNMEASURED"
    hosts = [v for v in a["selectors"].get("serverHost", [])]
    if liveness and hosts:
        counts = [liveness["feeds"].get(h.lower(), liveness["feeds"].get(h, {})).get("events") for h in hosts]
        known = [c for c in counts if c is not None]
        if known:
            top = max(known)
            vol = "HIGH" if top >= cm["feedVolumeClass"]["HIGH"] else "MEDIUM" if top >= cm["feedVolumeClass"]["MEDIUM"] else "LOW"
            points += cm["classes"][vol]
            basis.append(f"feed volume {vol}")
    if vol == "UNMEASURED" and hosts:
        points += 1
        basis.append("feed volume unmeasured")
    cls = "HIGH" if points >= 6 else "MEDIUM" if points >= 3 else "LOW"
    return {"class": cls, "points": points, "feedVolume": vol, "basis": basis}


def skeleton(q: str) -> str:
    """Query text with literals masked but selector values kept: two queries that differ only in a value (an event name, a
    threshold, a person) share a skeleton, two sources never do."""
    keep = re.compile(r"(\b(?:serverHost|dataSource\.name)\s*(?:==|=)\s*)(['\"][^'\"]*['\"])", re.I)
    kept: list[str] = []

    def tag(i: int) -> str:  # letters only: the number mask below must not touch the placeholder (it did, and dropped every selector)
        return "@@k" + "".join(chr(97 + int(d)) for d in str(i)) + "@@"

    def stash(m):
        kept.append(m.group(2).lower())
        return f"{m.group(1)}{tag(len(kept) - 1)}"

    s = keep.sub(stash, q or "")
    s = STR_RE.sub("'?'", s)
    s = NUM_RE.sub("N", s)
    s = re.sub(r"\s+", " ", s.lower()).strip()
    for i, v in enumerate(kept):
        s = s.replace(tag(i), v)
    return s


def merge_groups(lib: dict) -> dict[str, dict]:
    """Union-find over Codex parameter-variant groups and equal skeletons. The survivor keeps the most dashboard use."""
    canon = {c["canonical_id"]: c for c in lib["canonical"]}
    parent = {cid: cid for cid in canon}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    basis: dict[str, set] = defaultdict(set)
    for g in lib.get("candidate_overlaps", []):
        ids = [i for i in g.get("canonical_ids", []) if i in canon]
        for i in ids[1:]:
            union(ids[0], i)
        for i in ids:
            basis[i].add("CODEX_PARAMETER_VARIANT")
    by_skel: dict[str, list[str]] = defaultdict(list)
    for cid, c in canon.items():
        if c["kind"] != "FULL_PQ":
            continue
        sk = skeleton(c["query"])
        # a skeleton too short to mean anything (one stage, little text) would merge unrelated listings
        if sk.count("|") >= 1 and len(sk) >= 60:
            by_skel[sk].append(cid)
    for ids in by_skel.values():
        if len(ids) > 1:
            for i in ids[1:]:
                union(ids[0], i)
            for i in ids:
                basis[i].add("EQUAL_SKELETON")
    groups: dict[str, list[str]] = defaultdict(list)
    for cid in canon:
        groups[find(cid)].append(cid)
    out: dict[str, dict] = {}
    for members in groups.values():
        if len(members) < 2:
            continue
        rank = lambda i: (-int(canon[i].get("dashboard_count") or 0), -int(canon[i].get("occurrence_count") or 0), i)
        survivor = sorted(members, key=rank)[0]
        gid = "G-" + L.sha("|".join(sorted(members)))[:12]
        for cid in members:
            out[cid] = {"group": gid, "size": len(members), "survivor": survivor, "isSurvivor": cid == survivor,
                        "basis": sorted(basis.get(cid, {"UNION_CHAIN"}))}
    return out


# ----- optimization findings -----------------------------------------------------------------------------------------

def _split_top(text: str) -> list[str]:
    out, depth, cur = [], 0, ""
    for ch in text:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def group_keys(stage: str) -> tuple[set, set]:
    """(plain by-keys, aliases defined in the group) of one group stage."""
    m = re.search(r"\bby\b\s+(.*)$", stage, re.I | re.S)
    keys, aliases = set(), set()
    if m:
        for k in _split_top(m.group(1)):
            if re.match(r"^[A-Za-z_][\w.]*\s*=", k):
                aliases.add(k.split("=")[0].strip())
            elif re.match(r"^[A-Za-z_][\w.]*$", k):
                keys.add(k)
    head = stage[:m.start()] if m else stage
    for k in _split_top(re.sub(r"^\s*group\b", "", head, flags=re.I)):
        if "=" in k:
            aliases.add(k.split("=")[0].strip())
    return keys, aliases


def pushdown_candidate(q: str) -> dict | None:
    """`| group ... by k | filter <only k>`: the filter can run before the group. Semantics-preserving only when the predicate
    reads plain grouping keys, never an alias or an aggregate."""
    init, _ = split_initial(q)
    sts = L.stages(q)
    for i in range(len(sts) - 1):
        if re.match(r"group\b", sts[i], re.I) and re.match(r"filter\b", sts[i + 1], re.I):
            keys, aliases = group_keys(sts[i])
            pred = sts[i + 1][len("filter"):]
            idents = {x for x in re.findall(r"[A-Za-z_][\w.:]*(?!\w*\()", strip_strings(pred)) if x.lower() not in FILTER_WORDS}
            idents = {x for x in idents if not re.search(re.escape(x) + r"\s*\(", strip_strings(pred))}
            if idents and idents <= keys and not (idents & aliases):
                new = sts[:i] + [sts[i + 1], sts[i]] + sts[i + 2:]
                return {"predicate": pred.strip(), "draft": init.strip() + "".join(" | " + s for s in new)}
    return None


def or_to_in(q: str) -> dict | None:
    """f='a' OR f='b' OR f='c' (three or more, one field, a self-contained clause) -> f in ('a','b','c')."""
    for m in OR_RUN_RE.finditer(q):
        items = ITEM_RE.findall(m.group(0))
        if len(items) < 3 or len({f for f, _ in items}) != 1:
            continue
        before, after = q[:m.start()].rstrip(), q[m.end():].lstrip()
        if not (before == "" or before.endswith("(") or before.endswith("|")) or not (after == "" or after.startswith(")") or after.startswith("|")):
            continue
        rep = f"{items[0][0]} in ({', '.join(v for _, v in items)})"
        return {"field": items[0][0], "values": len(items), "draft": q[:m.start()] + rep + q[m.end():]}
    return None


def subject_parameter(q: str) -> dict | None:
    emails = sorted(set(L.EMAIL_RE.findall(q)))
    if len(emails) != 1:
        return None
    draft = re.sub(r"(['\"])" + re.escape(emails[0]) + r"\1", r"\1${actor_email}\1", q)
    if draft == q:
        return None
    return {"literals": 1, "draft": draft}


def optimization_findings(c: dict, rec: dict, plan: dict, ctx: dict) -> list[dict]:
    a, q = rec["analysis"], c["query"]
    f = a["features"]
    out: list[dict] = []
    fv = (rec.get("fieldVerification") or {}).get("status")
    lint_err = [x for x in a["lint"] if x["severity"] == "error"]

    def add(oid, category, typ, title, basis, blockers=None, draft=None, preserves_fields=False, extra=None):
        blockers = list(blockers or [])
        concrete = False
        if draft:
            if not a["parse"]["ok"]:
                blockers.append("ORIGINAL_DOES_NOT_PARSE")
            if lint_err:
                blockers.append("ORIGINAL_HAS_LINT_ERRORS")
            if not preserves_fields:
                blockers.append("DRAFT_CHANGES_THE_FIELD_SET")
            if fv != "DISCOVERED_IN_SAMPLE":
                blockers.append(f"FIELDS_NOT_VERIFIED ({fv or 'NO_SCHEMA_EVIDENCE'})")
            concrete = not blockers
            blockers.append("SYNTAX_NOT_VALIDATED_ON_TENANT")
        item = {"id": oid, "category": category, "type": typ, "title": title, "basis": basis, "blockers": blockers,
                "concrete": concrete, "validationStatus": "DETERMINISTIC_CLASSIFICATION"}
        if draft:
            item["draft"] = L.redact(draft)
        if extra:
            item.update(extra)
        out.append(item)

    # query correctness: what the parser and lint already say
    for x in a["lint"]:
        add(f"LINT:{x['rule']}", "QUERY_CORRECTNESS", "PERFORMANCE" if x["severity"] != "error" else "INVESTIGATION",
            f"lint {x['severity']} {x['rule']}", "dl_lint on the original text", ["needs a corrected rewrite and a tenant syntax check"])
    if not a["parse"]["ok"]:
        add("PARSE", "QUERY_CORRECTNESS", "INVESTIGATION", "the offline parser cannot read the query", a["parse"].get("error", "parse failure"),
            ["needs a corrected rewrite and a tenant syntax check"])
    # verified field usage
    if a["fields"] and fv in ("NO_SCHEMA_EVIDENCE", "MISSING_FROM_SAMPLE", "PARTIAL_IN_SAMPLE"):
        add("FIELDS", "VERIFIED_FIELD_USAGE", "INVESTIGATION", f"field verification is {fv}: {len(a['fields'])} fields read",
            (rec.get("fieldVerification") or {}).get("basis", ""), ["needs schema discovery for the selector, then an approved population probe"])
    # execution efficiency, semantics-preserving
    pd = pushdown_candidate(q) if a["parse"]["ok"] else None
    if pd:
        add("PUSHDOWN_FILTER", "EXECUTION_EFFICIENCY", "PERFORMANCE", "a filter on grouping keys can run before the group",
            f"filter `{L.redact(pd['predicate'])[:80]}` reads only plain by-keys", draft=pd["draft"], preserves_fields=True)
    oi = or_to_in(q) if a["parse"]["ok"] else None
    if oi:
        add("OR_TO_IN", "EXECUTION_EFFICIENCY", "PERFORMANCE", f"{oi['values']} OR-ed equalities on {oi['field']} can be one `in (...)`",
            "same field, self-contained clause", draft=oi["draft"], preserves_fields=True)
    if not a["selectors"] and a["stages"] and plan["kind"] != "FILTER_EXPR":
        add("NO_SELECTOR", "EXECUTION_EFFICIENCY", "PERFORMANCE", "no serverHost or dataSource.name selector: the query scans every source",
            "selector literal absent in the text", ["the intended source cannot be read off the text; a reviewer must name it"])
    if "W_ALL_FIELD_SEARCH" in {x["rule"] for x in a["lint"]}:
        add("ALL_FIELD_SEARCH", "EXECUTION_EFFICIENCY", "PERFORMANCE", "an all-field search is slow", "W_ALL_FIELD_SEARCH",
            ["needs the field the term lives in, from a schema sample"])
    if a["structuralClass"] == "EVENT_LISTING" and not f["limit"] and plan["kind"] != "FILTER_EXPR":
        draft = q.rstrip() + " | limit 1000" if a["parse"]["ok"] else None
        add("BOUND_LISTING", "EXECUTION_EFFICIENCY", "INVESTIGATION", "a raw event listing has no `limit`",
            "no limit or aggregate stage", draft=draft, preserves_fields=True, extra={"changesResults": "truncates after 1000 rows"})
    # parameterization
    sp = subject_parameter(q) if a["parse"]["ok"] else None
    if f["subjectLiteral"] or f["placeholderSubject"]:
        add("PARAMETERIZE_SUBJECT", "PARAMETERIZATION", "INVESTIGATION",
            "a person is hard-coded in the filter: bind the subject to an input" if f["subjectLiteral"] else "a placeholder subject is in the text",
            f"{a['emails']} email literal(s) in the text", ["the console parameter syntax is not confirmed"] if not sp else [],
            draft=sp["draft"] if sp else None, preserves_fields=True)
    if plan.get("merge"):
        m = plan["merge"]
        add("MERGE_VARIANTS", "PARAMETERIZATION", "INVESTIGATION",
            f"one of {m['size']} queries that differ only in literals" + (" (survivor)" if m["isSurvivor"] else f": merge into {m['survivor']}"),
            ", ".join(m["basis"]), ["an analyst must confirm each variant means the same thing; the literals become a parameter table"])
    # detection tuning (changes matching behaviour)
    primary = plan["primary"]
    detection_like = primary in MONITOR_DESTINATIONS + ("NEEDS_VALIDATION",) and a["features"]["group"]
    if f["threshold"] and primary != "INVESTIGATION_LIBRARY":
        add("TIERED_THRESHOLD", "GROUPING_THRESHOLDS", "DETECTION_TUNING", "a hard-coded threshold: split into Tier A (enterprise) and Tier B (authorized monitored users)",
            "count or total compared with a literal after a group", ["needs a baseline replay (not approved) and a Tier B authorization record"])
    if f["group"] and any(x["rule"] == "W_GROUP_NO_ENTITY" for x in a["ruleFit"]):
        add("GROUP_ENTITY", "GROUPING_THRESHOLDS", "DETECTION_TUNING", "the group has no entity key", "W_GROUP_NO_ENTITY", ["needs the entity field for the feed"])
    intent = plan["intent"]["intent"]
    marks = ctx["policy"]["automationMarkers"]
    names = a["fields"] + [x.lower() for x in re.findall(r"[A-Za-z_]+", strip_strings(q))]
    has_exclusion = bool(re.search(r"!\s*\(|!=|\bnot\b", strip_strings(q), re.I))
    if intent in ctx["policy"]["sensitiveIntents"] and (detection_like or primary in ("THREAT_HUNT", "INVESTIGATION_LIBRARY")):
        if not any(any(mk in str(n).lower() for mk in marks) for n in names):
            add("SEPARATE_AUTOMATION", "NOISE_REDUCTION", "DETECTION_TUNING" if detection_like else "INVESTIGATION",
                "nothing separates user-initiated from automated activity",
                "no actor-type, impersonation, bot or service-account term in the query",
                ["an actor-type field must be verified for the feed; Stage A found one integration at 13% of Slack downloads"])
    if detection_like and not has_exclusion:
        add("EXCLUSIONS", "EXCLUSIONS", "DETECTION_TUNING", "no exclusion clause: approved partners, service accounts and test users are not separated",
            "no negated predicate in the text", ["needs a benign-twin review and an analyst-approved exclusion list; nothing is excluded here"])
    # ingestion-aware lookback
    if primary in MONITOR_DESTINATIONS + ("NEEDS_VALIDATION",) and (plan["timing"].get("latency") or {}).get("scope") in ("EXACT", "FEED_MATCH_SCOPE_UNCONFIRMED"):
        lat = plan["timing"]["latency"]
        if not plan["timing"]["timeBasis"]["ingestTimeSlice"]:
            add("INGEST_LOOKBACK", "INGESTION_AWARE_LOOKBACK", "DETECTION_TUNING",
                f"the feed lags up to {lat['guidance']['maxUpperSec']} s (p99 up to {lat['guidance']['p99UpperSec']} s) and the query does not slice on ingest time",
                f"reference {lat['guidance']['feed']} measured {lat['guidance']['measuredOn']} ({lat['freshness']['status']})",
                ["whether SDL applies a monitor window to event time or ingest time is UNVERIFIED", "scope of the measurement: " + str(lat["scope"])],
                extra={"guidance": lat["guidance"]})
    # cross-source correlation (a lead from the policy's pairs)
    fams = set(a["families"])
    for pair in ctx["policy"]["correlationPairs"]:
        if fams & set(pair["families"]) and len(fams) == 1 and (a["fields"] and any("email" in x or "user" in x or "actor" in x for x in a["fields"])):
            partner = [x for x in pair["families"] if x not in fams]
            if partner:
                add("CORRELATION_LEAD:" + slug(partner[0]), "CROSS_SOURCE_CORRELATION", "INVESTIGATION",
                    f"pairs with {partner[0]} on {pair['key']}: {pair['note']}", "policy correlation pair; the join key is not verified across the two feeds",
                    ["the join key must be verified in both feeds", "mind each leg's ingest lag"])
    # investigation enrichment
    if a["structuralClass"] == "EVENT_LISTING" and not f["columns"] and plan["kind"] != "FILTER_EXPR":
        add("NORMALIZE_COLUMNS", "INVESTIGATION_ENRICHMENT", "INVESTIGATION", "no `columns`: results do not share a timeline shape (time, actor, action, object, source)",
            "no columns stage", ["needs the verified actor/action/object field map for the feed"])
    return out


# ----- per-query plan ------------------------------------------------------------------------------------------------

def _ladder(reviewed: bool, field_verified: bool, syntax: bool, historical: bool, primary: str) -> dict:
    ready = reviewed and field_verified and primary != "NEEDS_VALIDATION"
    reached = {"DETERMINISTIC_CLASSIFICATION": True, "ENGINEERING_REVIEWED": reviewed, "FIELD_VERIFIED": field_verified,
               "SYNTAX_VALIDATED": syntax, "HISTORICALLY_TESTED": historical, "READY_FOR_REVIEW": ready}
    top = "READY_FOR_REVIEW" if ready else max((k for k in LADDER[:5] if reached[k]), key=LADDER.index)
    return {"reached": reached, "validationStatus": top}


def _dest(name, level, basis, conf, prereq, status="DETERMINISTIC_CLASSIFICATION", **extra):
    assert name in DESTINATIONS, name
    d = {"destination": name, "primary": False, "evidenceLevel": level, "evidenceBasis": basis, "confidence": conf,
         "prerequisites": prereq, "validationStatus": status}
    d.update(extra)
    return d


def disposition_of(primary: str, merge: dict | None) -> str:
    if primary == "MERGE":
        return "ABSORBED_INTO_PARAMETERIZED_QUERY"
    if primary == "RETIRE":
        return "RETIRE_CANDIDATE"
    if primary in MONITOR_DESTINATIONS:
        return "MOVES_TO_AUTOMATED_DETECTION"
    if primary in ("ALERT_ENRICHMENT", "HYPERAUTOMATION"):
        return "MOVES_TO_AUTOMATED_ENRICHMENT"
    if primary == "DASHBOARD":
        return "FOLDS_INTO_CONSOLIDATED_DASHBOARD"
    if primary in ("INVESTIGATION_LIBRARY", "THREAT_HUNT"):
        return "COLLAPSES_INTO_CAPABILITY"
    return "UNDECIDED_NEEDS_VALIDATION"


def plan_query(c: dict, rec: dict, ctx: dict) -> dict:
    a = rec["analysis"]
    policy = ctx["policy"]
    cid, q = c["canonical_id"], c["query"]
    kind = c["kind"]
    intent = detect_intent(q, a, policy)
    fam = a["families"][0] if a["families"] else "unknown"
    cap = f"{slug(fam)}.{intent['intent']}"
    cov = rec.get("coverage") or {"class": "UNKNOWN", "candidates": []}
    # the batch's coverage index holds STAR, platform and workflow rules; the SDL monitors are a separate inventory compared here
    mleads = monitor_leads(predicate_profile(q), ctx["monitorProfiles"]) if ctx.get("monitorProfiles") and kind != "FILTER_EXPR" and a["parse"]["ok"] else []
    if mleads:
        cov = {"class": "POSSIBLE_OVERLAP", "reason": "an SDL monitor reads the same selectors and shares predicate literals",
               "candidates": [{"kind": "monitor", "name": m["monitor"], "status": "defined", "score": m["literalJaccard"]} for m in mleads] + list(cov.get("candidates", []))}
    review = ctx["reviews"].get(cid)
    stage_a = ctx["stageA"].get(cid)
    merge = ctx["merge"].get(cid)
    fv = (rec.get("fieldVerification") or {}).get("status", "NO_SCHEMA_EVIDENCE")
    sel_hosts = [v for vs in a["selectors"].values() for v in vs]
    live = ctx["liveness"]["feeds"] if ctx["liveness"] else {}
    dead = [h for h in a["selectors"].get("serverHost", []) if h.lower() in live and live[h.lower()].get("events") == 0]
    entry, scope = match_latency(a["selectors"], q, ctx["latency"])
    timing = {"timeBasis": time_basis(q, a["features"]), "latency": None}
    if entry:
        fr = freshness(entry, ctx["asOf"])
        timing["latency"] = {"feed": entry["key"], "scope": scope, "summary": entry["summary"], "freshness": fr,
                             "measuredOn": entry.get("measuredOn"), "guidance": guidance_for(entry, fr)}
    else:
        timing["latency"] = None
        timing["note"] = "no ingest-latency measurement for this feed" if sel_hosts else "no feed selector in the query"
    cost = cost_estimate(a, ctx["liveness"], policy)
    plan = {"schema": PLAN_SCHEMA, "plannerVersion": PLANNER_VERSION, "canonicalId": cid, "queryHash": L.sha(q), "kind": kind,
            "families": a["families"], "structuralClass": a["structuralClass"], "intent": intent, "capabilityId": cap,
            "dashboardDestination": policy["intentGroups"].get(intent["group"], policy["intentGroups"]["unclassified"])["dashboard"],
            "timing": timing, "cost": cost, "merge": merge, "deadFeeds": dead, "monitorLeads": mleads, "coverage": {"class": cov["class"],
            "leads": [{k: x.get(k) for k in ("kind", "name", "status", "score")} for x in cov.get("candidates", [])[:3]]}}
    dests: list[dict] = []
    reviewed = review is not None
    field_verified = stage_a is not None
    flags: list[str] = []

    def prereq_common():
        p = []
        if fv in ("NO_SCHEMA_EVIDENCE", "MISSING_FROM_SAMPLE", "PARTIAL_IN_SAMPLE") and a["fields"]:
            p.append("verify the fields against the feed (schema discovery, then an approved population probe)")
        if not a["selectors"] and kind != "FILTER_EXPR":
            p.append("name the source selector")
        if dead:
            p.append(f"the feed(s) {dead} have 0 events in the liveness evidence: confirm renamed, obsolete or scoped")
        return p

    # 1. a reviewer's conclusion decides the primary
    if review:
        cls = review["classification"]
        ccls = (review.get("existingCoverage") or {}).get("class")
        if ccls == "CONFIRMED_EXISTING":
            name = "EXISTING_DETECTION_REUSE"  # a reviewer who read the existing rule decides coverage, whatever the query's own shape
        elif ccls == "PARTIAL_OVERLAP":
            name = "EXISTING_DETECTION_TUNE"
        elif cls == "EXISTING_DETECTION_OVERLAP":
            name = "NEEDS_VALIDATION"
        else:
            name = policy["reviewMap"].get(cls, "NEEDS_VALIDATION")
        level = "TENANT_EVIDENCED" if stage_a else "ENGINEERING_REVIEWED"
        status = "READY_FOR_REVIEW" if (stage_a and name != "NEEDS_VALIDATION") else "FIELD_VERIFIED" if stage_a else "ENGINEERING_REVIEWED"
        d = _dest(name, level, [f"reviewer classification {cls}", f"coverage {ccls}", "compared: " + L.redact(str((review.get('existingCoverage') or {}).get('comparedRule', ''))[:160])],
                  "HIGH" if stage_a else "MEDIUM", prereq_common() + ([L.redact(str(stage_a.get("recommendedNext")))[:300]] if stage_a and stage_a.get("recommendedNext") else []), status)
        d["primary"] = True
        dests.append(d)
    else:
        sc, feat = a["structuralClass"], a["features"]
        lead = cov["class"] == "POSSIBLE_OVERLAP"
        sensitive = a["sensitiveScore"]
        codex_cats = set((c.get("categories") or []) if isinstance(c.get("categories"), list) else [])
        # 2. structure alone decides these
        if kind == "FILTER_EXPR":
            dests.append(_dest("DASHBOARD", "STRUCTURAL_FACT", ["a dashboard filter expression, not a runnable PowerQuery"], "HIGH",
                               ["keep with the widget it filters when the dashboard is consolidated"]))
        elif sc == "UNVERIFIED_OR_BROKEN":
            dests.append(_dest("NEEDS_VALIDATION", "STRUCTURAL_FACT", ["the parser or a lint error flags the text: " + (a["parse"].get("error") or ", ".join(x["rule"] for x in a["lint"] if x["severity"] == "error"))], "HIGH",
                               ["correct the query, then re-run the batch"]))
        elif mleads and mleads[0]["verdict"] == "SAME_PREDICATES_AND_THRESHOLD":
            dests.append(_dest("EXISTING_DETECTION_REUSE", "INFERRED", [f"same selectors, predicate literals and threshold as the SDL monitor {mleads[0]['monitor']} (text comparison)"],
                               "MEDIUM", ["a reviewer confirms the logic is equivalent and reads the monitor's output", "check the monitor's window against the feed's ingest lag"]))
            dests.append(_dest("INVESTIGATION_LIBRARY", "INFERRED", ["the query still serves as a drill-down for the monitor's rows"], "LOW", prereq_common()))
        elif merge and not merge["isSurvivor"]:
            dests.append(_dest("MERGE", "INFERRED", [f"equal structure to {merge['survivor']} after masking literals ({', '.join(merge['basis'])})"], "MEDIUM",
                               ["an analyst confirms the variants mean the same thing", "the literals become a parameter table"]))
        elif sc == "ENRICHMENT_OR_LOOKUP":
            dests.append(_dest("ALERT_ENRICHMENT", "STRUCTURAL_FACT", ["reads or writes a lookup or dataset rather than matching behaviour"], "MEDIUM",
                               ["name the alert types that use the lookup", "confirm the lookup owner and refresh path"] + prereq_common()))
            if (a.get("ruleType") or {}).get("type") == "ha_watchdog":
                dests.append(_dest("HYPERAUTOMATION", "INFERRED", ["the Lab classifier routes this body to a watchdog (state a scheduled rule cannot hold)"], "LOW", ["a workflow owner designs the refresh"]))
        elif sc == "SUBJECT_INVESTIGATION":
            dests.append(_dest("INVESTIGATION_LIBRARY", "STRUCTURAL_FACT", ["filters to a named subject or a dashboard parameter, so it cannot run as a detection as written"], "MEDIUM",
                               ["bind the subject to an input"] + prereq_common()))
            if sensitive >= 3:
                dests.append(_dest("THREAT_HUNT", "INFERRED", ["sensitive terms in a subject query: reusable as a hunt once parameterized"], "LOW", prereq_common()))
        elif sc == "CORRELATION_SHAPE":
            multi = len(set(sel_hosts)) >= 2 or len(a["families"]) >= 2
            if multi:
                dests.append(_dest("CORRELATION_CANDIDATE", "INFERRED", [f"joins or unions {len(set(sel_hosts))} selectors across {len(a['families'])} source families"], "LOW",
                                   ["verify the join key in every leg", "measure each leg's ingest lag", "check existing correlation rules"] + prereq_common()))
                dests.append(_dest("INVESTIGATION_LIBRARY", "INFERRED", ["works as a multi-source investigation query before it is a rule"], "LOW", prereq_common()))
            else:
                dests.append(_dest("INVESTIGATION_LIBRARY", "INFERRED", ["joins or unions streams of one source"], "LOW", prereq_common()))
        elif sc == "THRESHOLD_SHAPE":
            rt = (a.get("ruleType") or {}).get("type")
            if lead:
                leads = ", ".join(x["name"] for x in cov["candidates"][:2])
                dests.append(_dest("NEEDS_VALIDATION", "INFERRED", [f"a threshold query with a coverage lead ({leads}); term overlap only"], "LOW",
                                   ["a reviewer compares this logic with the lead before choosing reuse, tune or new"]))
                dests.append(_dest("EXISTING_DETECTION_REUSE", "INFERRED", ["term overlap with " + leads], "LOW", ["compare logic"]))
                dests.append(_dest("NEW_PQ_MONITOR_CANDIDATE" if rt != "ha_watchdog" else "HYPERAUTOMATION", "INFERRED", ["threshold query"], "LOW", ["only if the comparison finds a gap"]))
            elif sensitive >= 3 and a["families"]:
                conf = "MEDIUM" if sensitive >= 5 and not a["lint"] else "LOW"
                tgt = "NEW_PQ_MONITOR_CANDIDATE" if rt != "ha_watchdog" else "HYPERAUTOMATION"
                dests.append(_dest(tgt, "INFERRED", ["aggregates and thresholds on a sensitive-action term", f"coverage: {cov['class']} (no lead is not a gap)"], conf,
                                   ["a reviewer reads the nearest existing rules (NO_LEAD_FOUND is not NO_MATCH)", "population probe", "baseline replay needs approval"] + prereq_common()))
                dests.append(_dest("THREAT_HUNT", "INFERRED", ["usable as a hunt before it is a monitor"], "LOW", []))
            else:
                dests.append(_dest("THREAT_HUNT", "INFERRED", ["aggregates and thresholds, but no strong sensitive-action term"], "LOW", prereq_common()))
        elif sc == "VISUALIZATION":
            dests.append(_dest("DASHBOARD", "STRUCTURAL_FACT", ["time-bucketed aggregate with no threshold: a trend, not a match"], "MEDIUM", ["place in a consolidated dashboard view"]))
        elif sc == "AGGREGATE_REVIEW":
            if "Telemetry health or coverage check" in codex_cats or intent["intent"] == "source_health":
                dests.append(_dest("DASHBOARD", "INFERRED", ["a source health or coverage summary"], "MEDIUM", ["place in the operational health view"]))
            elif sensitive >= 3:
                dests.append(_dest("THREAT_HUNT", "INFERRED", ["aggregate with a sensitive-action term and no threshold"], "LOW", prereq_common()))
                if lead:
                    dests.append(_dest("EXISTING_DETECTION_REUSE", "INFERRED", ["term overlap with " + cov["candidates"][0]["name"]], "LOW", ["compare logic"]))
            else:
                dests.append(_dest("INVESTIGATION_LIBRARY", "INFERRED", ["an aggregate summary that supports triage"], "LOW", prereq_common()))
                dests.append(_dest("DASHBOARD", "INFERRED", ["or a standing summary view"], "LOW", []))
        elif sc == "EVENT_LISTING":
            if sensitive >= 5 and a["selectors"] and not lead and (a.get("families") or [""])[0] == "SentinelOne EDR/Console":
                dests.append(_dest("NEW_STAR_CANDIDATE", "INFERRED", ["endpoint events filtered on a sensitive-action term"], "LOW",
                                   ["a single event must be sufficient evidence (benign twins)", "check existing STAR rules"] + prereq_common()))
            dests.append(_dest("INVESTIGATION_LIBRARY", "INFERRED", ["returns raw events for drill-down"], "LOW" if not a["selectors"] else "MEDIUM", prereq_common()))
            if "Threat-hunting query" in codex_cats:
                dests.append(_dest("THREAT_HUNT", "INFERRED", ["Codex tagged it a hunting query"], "LOW", []))
        else:
            dests.append(_dest("NEEDS_VALIDATION", "INFERRED", ["no structural signal"], "LOW", prereq_common()))
        # a dead feed makes any destination unproven
        if dead and dests and dests[0]["destination"] not in ("NEEDS_VALIDATION", "DASHBOARD"):
            dests.insert(0, _dest("NEEDS_VALIDATION", "STRUCTURAL_FACT", [f"the feed(s) {dead} wrote 0 events in the liveness evidence"], "MEDIUM",
                                  ["confirm the feed was renamed, scoped differently or is obsolete before relying on this query"]))
        if dead and all(h.lower() in live and live[h.lower()].get("events") == 0 for h in sel_hosts) and sel_hosts:
            dests.append(_dest("RETIRE", "INFERRED", ["every selector in the query is a feed with 0 events"], "LOW", ["retire only after a reviewer confirms the feed is gone"]))
        if cov["class"] == "POSSIBLE_OVERLAP" and not any(d["destination"].startswith("EXISTING") for d in dests) and sc not in ("THRESHOLD_SHAPE",):
            dests.append(_dest("EXISTING_DETECTION_REUSE", "INFERRED", ["term overlap with " + cov["candidates"][0]["name"]], "LOW", ["compare logic; a lead is not coverage"]))
        # unnamed source: confidence cannot exceed LOW
        if not a["families"] and kind != "FILTER_EXPR":
            for d in dests:
                if d["confidence"] != "LOW":
                    d["confidence"] = "LOW"
                    d["evidenceBasis"].append("confidence capped: no source selector in the query")
        if dests:
            dests[0]["primary"] = True
    primary = next(d for d in dests if d["primary"])
    ladder = _ladder(reviewed, field_verified, False, False, primary["destination"])
    plan["destinations"] = dests
    plan["primary"] = primary["destination"]
    plan["evidenceLevel"] = primary["evidenceLevel"]
    plan["validation"] = ladder
    plan["fieldVerification"] = (rec.get("fieldVerification") or {}).get("status")
    plan["disposition"] = disposition_of(primary["destination"], merge)
    plan["reviewed"] = {"classification": review["classification"], "stageA": bool(stage_a)} if review else None
    plan["optimization"] = optimization_findings(c, rec, plan, ctx)
    return plan


# ----- capability catalog --------------------------------------------------------------------------------------------

def build_catalog(lib: dict, plans: dict[str, dict], ledger: dict[str, dict], ctx: dict) -> dict:
    canon = {c["canonical_id"]: c for c in lib["canonical"]}
    occ_by_cid: dict[str, list[dict]] = defaultdict(list)
    for o in lib["occurrences"]:
        occ_by_cid[o["canonical_id"]].append(o)
    caps: dict[str, dict] = {}
    for cid, p in plans.items():
        if p["kind"] == "FILTER_EXPR":
            continue
        cap = caps.setdefault(p["capabilityId"], {"capabilityId": p["capabilityId"], "family": (p["families"] or ["unknown"])[0],
                                                  "intent": p["intent"]["intent"], "group": p["intent"]["group"],
                                                  "dashboardDestination": p["dashboardDestination"], "members": [], "dispositions": Counter(),
                                                  "primaries": Counter(), "dashboards": set(), "codexDashboards": Counter()})
        cap["members"].append(cid)
        cap["dispositions"][p["disposition"]] += 1
        cap["primaries"][p["primary"]] += 1
        for o in occ_by_cid.get(cid, []):
            cap["dashboards"].add(o["dashboard_name"])
            cap["codexDashboards"][o.get("proposed_dashboard")] += 1
    out = []
    for capid in sorted(caps):
        cap = caps[capid]
        usable = [m for m in cap["members"] if plans[m]["primary"] in ("INVESTIGATION_LIBRARY", "THREAT_HUNT") or plans[m]["reviewed"]]
        rank = lambda m: (not plans[m]["reviewed"], plans[m]["validation"]["validationStatus"] != "READY_FOR_REVIEW",
                          plans[m]["cost"]["points"], -(len(occ_by_cid.get(m, []))), m)
        reps = sorted(usable or cap["members"], key=rank)[:ctx["policy"]["selection"]["perCapabilityRepresentatives"]]
        a_all = [ledger[m]["analysis"] for m in cap["members"] if m in ledger]
        inputs = set()
        deps = set()
        for m in cap["members"]:
            an = ledger[m]["analysis"] if m in ledger else None
            if not an:
                continue
            f = an["features"]
            if f["subjectLiteral"] or f["placeholderSubject"] or f["parameterized"]:
                inputs.add("actor")
            if "endpoint.name" in an["fields"] or any("host" in x for x in an["fields"]):
                inputs.add("asset")
            if f["lookup"] or f["dataset"]:
                deps.add("lookup_or_dataset")
            if "monitored_users" in canon[m]["query"].lower():
                deps.add("monitored_users_lookup")
        rep = reps[0] if reps else None
        feeds = sorted({v for m in cap["members"] for vs in (ledger[m]["analysis"]["selectors"].values() if m in ledger else []) for v in vs})
        agree = cap["codexDashboards"].get(cap["dashboardDestination"], 0)
        out.append({
            "capabilityId": capid, "family": cap["family"], "intent": cap["intent"], "group": cap["group"],
            "dashboardDestination": cap["dashboardDestination"], "memberCount": len(cap["members"]), "sourceDashboards": len(cap["dashboards"]),
            "representatives": reps, "requiredInputs": sorted(inputs) or ["time_range"], "dependencies": sorted(deps),
            "requiresAuthorization": "monitored_users_lookup" in deps, "feeds": feeds[:8],
            "costClass": plans[rep]["cost"]["class"] if rep else "UNKNOWN",
            "fieldStatus": plans[rep]["fieldVerification"] if rep else None,
            "validationStatus": plans[rep]["validation"]["validationStatus"] if rep else None,
            "evidenceLevel": plans[rep]["evidenceLevel"] if rep else None,
            "avgSensitiveScore": round(sum(x["sensitiveScore"] for x in a_all) / max(1, len(a_all)), 2),
            "dispositions": dict(cap["dispositions"]), "primaries": dict(cap["primaries"]),
            "codexDashboardAgreement": round(agree / max(1, sum(cap["codexDashboards"].values())), 2),
            "timing": (plans[rep]["timing"]["latency"] or {}).get("guidance") if rep else None,
            "members": cap["members"],
        })
    return {"schema": CATALOG_SCHEMA, "plannerVersion": PLANNER_VERSION, "policySha": ctx["policy"]["_sha"], "capabilities": out}


# ----- monitors: ingestion-aware assessment and improvement ranking ---------------------------------------------------

def assess_monitors(monitors: list[dict], latency: list[dict], as_of: date | None, liveness: dict | None,
                    routing_unknown_prefix: str | None = None) -> list[dict]:
    rows = []
    for m in monitors:
        interval = parse_duration_sec(f"{m.get('intervalMin')} minutes") if m.get("intervalMin") else None
        start = parse_duration_sec(m.get("start"))
        end = parse_duration_sec(m.get("end")) if m.get("end") else None
        text = " ".join(f"id.applicationName='{a}'" for a in m.get("applications", []))
        legs = match_latency_all(m.get("selectors", {}), text, latency)
        row = {"name": m["name"], "kind": m.get("kind"), "intervalSec": interval, "windowStartSec": start, "windowEndSec": end,
               "sliceWidthSec": (start - (end or 0)) if start is not None else None, "rowsEmitted24h": m.get("rowsEmitted24h"),
               "selectors": m.get("selectors", {}), "families": m.get("families", []), "slicesOnIngestTime": bool(m.get("slicesOnIngestTime")),
               "applications": m.get("applications", []), "issues": [], "semanticsStatus": "UNVERIFIED: whether SDL applies startTime/endTime to event time or ingest time is not confirmed"}
        score = 0
        if legs and start is not None:
            wlev = {"WINDOW_BELOW_MIN_LAG": 5, "WINDOW_BELOW_MEDIAN_LAG": 4, "PARTIAL_COVERAGE": 3, "BORDERLINE": 1, "COMPATIBLE_AT_P99": 0}
            per_leg = []
            for entry, scope in legs:
                fr = freshness(entry, as_of)
                wa = window_assessment(entry, start, interval)
                w = wlev[wa["class"]]
                if scope == "FEED_MATCH_SCOPE_UNCONFIRMED":
                    w = max(0, w - 1) if w > 1 else w
                if scope == "FEED_MATCH_APPLICATION_OTHER":
                    w = 0
                per_leg.append({"feed": entry["key"], "scope": scope, "class": wa["class"], "weight": w, "guaranteedFractionLower": wa["guaranteedFractionLower"],
                                "possibleFractionUpper": wa["possibleFractionUpper"], "freshness": fr["status"], "measuredOn": entry.get("measuredOn"),
                                "p99": entry["summary"]["p99"], "maxSecUpper": entry["summary"]["maxSecUpper"]})
            row["latency"] = {"legs": per_leg}
            bad = [l for l in per_leg if l["weight"] > 0]
            if bad:
                partial = len(bad) < len(per_leg)
                w = max(l["weight"] for l in bad) - (2 if partial else 0)
                score += max(w, 1)
                # an ingest-time slice inside the query does not remove the outer startTime/endTime range, which still bounds what it can see
                row["issues"].append({"id": "INGEST_WINDOW", "status": "PARTIAL_LEGS" if partial else max(bad, key=lambda l: l["weight"])["class"],
                                      "ingestSliceInQuery": row["slicesOnIngestTime"],
                                      "detail": f"if the window applies to event time: a {int(start)} s lookback every {int(interval or 0)} s; legs " +
                                                "; ".join(f"{l['feed']}: {l['class']} (guaranteed >= {l['guaranteedFractionLower']}, possible <= {l['possibleFractionUpper']}, "
                                                          f"max<{l['maxSecUpper']} s, scope {l['scope']}, {l['freshness']})" for l in per_leg),
                                      "legs": per_leg})
        if row["sliceWidthSec"] is not None and interval and row["sliceWidthSec"] < interval:
            score += 1
            row["issues"].append({"id": "SLICE_NARROWER_THAN_INTERVAL", "status": "OBSERVED_IN_CONFIG",
                                  "detail": f"the slice is {int(row['sliceWidthSec'])} s wide and runs every {int(interval)} s: events can fall between runs if the window applies to event time"})
        live_events = None
        if liveness:
            vals = [liveness["feeds"].get(h.lower(), {}).get("events") for h in m.get("selectors", {}).get("serverHost", [])]
            vals = [v for v in vals if v is not None]
            live_events = max(vals) if vals else None
        if m.get("rowsEmitted24h") == 0 and live_events:
            score += 2
            row["issues"].append({"id": "NO_OUTPUT_24H_ON_LIVE_FEED", "status": "OBSERVED",
                                  "detail": f"wrote 0 rows in 24 h while its feed wrote {live_events} events; not proof it is inactive (a rare condition also writes 0)"})
        if routing_unknown_prefix and m["name"].startswith(routing_unknown_prefix):
            score += 1
            row["issues"].append({"id": "ROUTING_UNKNOWN", "status": "UNKNOWN", "detail": "no alert trigger found that references this monitor"})
        if any(t in m["name"].lower() for t in ("download", "share", "export", "exposure", "bulk", "upload", "exfil")):
            score += 1
        row["priorityScore"] = score
        rows.append(row)
    rows.sort(key=lambda r: (-r["priorityScore"], r["name"]))
    return rows


def link_reviews_to_monitors(rows: list[dict], reviews: dict[str, dict], stage_a: dict[str, dict]) -> None:
    names = {r["name"]: r for r in rows}
    for cid, rv in reviews.items():
        text = str((rv.get("existingCoverage") or {}).get("comparedRule", ""))
        for n, r in names.items():
            if n in text:
                r.setdefault("reviewFindings", []).append({"canonicalId": cid, "classification": rv["classification"],
                                                           "coverage": (rv.get("existingCoverage") or {}).get("class"), "stageA": cid in stage_a})
                r["priorityScore"] += 3 if cid in stage_a else 1
    rows.sort(key=lambda r: (-r["priorityScore"], r["name"]))


def stage_a_items(reviews: dict[str, dict], stage_a: dict[str, dict], plans: dict[str, dict]) -> list[dict]:
    out = []
    for cid, sa in stage_a.items():
        rv = reviews.get(cid, {})
        out.append({"canonicalId": cid, "primary": plans[cid]["primary"] if cid in plans else None,
                    "classification": rv.get("classification"), "coverage": (rv.get("existingCoverage") or {}).get("class"),
                    "comparedRule": L.redact(str((rv.get("existingCoverage") or {}).get("comparedRule", "")))[:240],
                    "feedSuitability": L.redact(str(sa.get("feedSuitability", ""))),
                    "nextAction": L.redact(str(sa.get("recommendedNext", ""))),
                    "fieldFindings": [L.redact(str(x)) for x in (sa.get("fieldFindings") or [])]})
    return sorted(out, key=lambda x: x["canonicalId"])


# ----- the batch: checkpointed, cached, resumable --------------------------------------------------------------------

def make_context(policy: dict, latency: list[dict], liveness: dict | None, reviews: dict, stage_a: dict, merge: dict, as_of: date | None,
                 monitor_defs: list[dict] | None = None) -> dict:
    defs = monitor_defs or []
    return {"policy": policy, "latency": latency, "liveness": liveness, "reviews": reviews, "stageA": stage_a, "merge": merge, "asOf": as_of,
            "monitorProfiles": [(d, predicate_profile(d["query"])) for d in defs if d.get("query")], "monitorSha": L.sha(json.dumps(sorted((d["name"], d.get("queryHash")) for d in defs)))}


def global_stamp(ctx: dict) -> str:
    lat = [(e["key"], e.get("measuredOn"), e["summary"]) for e in ctx["latency"]]
    with open(os.path.abspath(__file__), "rb") as fh:  # a code change invalidates the cache, so a re-run never mixes old and new rules
        code = L.sha(fh.read().decode("utf-8", "replace"))
    return L.sha(json.dumps([PLANNER_VERSION, code, ctx["policy"]["_sha"], lat, ctx["liveness"], str(ctx["asOf"]), ctx.get("monitorSha")], sort_keys=True, default=str))


def plan_key(c: dict, rec: dict, ctx: dict, gstamp: str) -> str:
    cid = c["canonical_id"]
    return L.sha(json.dumps([gstamp, L.sha(c["query"]), rec.get("cacheKey"), ctx["reviews"].get(cid), ctx["stageA"].get(cid), ctx["merge"].get(cid)],
                            sort_keys=True, default=str))


def run_plan(lib: dict, ledger: dict[str, dict], ctx: dict, work: str, resume: bool = True, stop_after: int | None = None) -> dict:
    os.makedirs(os.path.join(work, "cache"), exist_ok=True)
    path = os.path.join(work, "plan_ledger.jsonl")
    done: dict[str, dict] = {}
    if resume and os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    r = json.loads(line)
                    done[r["canonicalId"]] = r
    elif os.path.exists(path):
        os.replace(path, path + ".prev")
    gstamp = global_stamp(ctx)
    stats: Counter = Counter()
    missing = [c["canonical_id"] for c in lib["canonical"] if c["canonical_id"] not in ledger]
    if missing:
        raise SystemExit(f"{len(missing)} canonical ids have no batch record (run dl_library.py batch first), e.g. {missing[:3]}")
    n = 0
    with open(path, "a", encoding="utf-8") as out:
        for c in lib["canonical"]:
            cid = c["canonical_id"]
            key = plan_key(c, ledger[cid], ctx, gstamp)
            prev = done.get(cid)
            if prev and prev.get("planKey") == key:
                stats["resumed"] += 1
                continue
            cp = os.path.join(work, "cache", key + ".json")
            if os.path.exists(cp):
                rec = load_json(cp)
                stats["cacheHit"] += 1
            else:
                rec = plan_query(c, ledger[cid], ctx)
                rec["planKey"] = key
                with open(cp + ".tmp", "w", encoding="utf-8") as fh:
                    json.dump(rec, fh)
                os.replace(cp + ".tmp", cp)
                stats["evaluated"] += 1
            out.write(json.dumps(rec) + "\n")
            out.flush()
            n += 1
            if stop_after is not None and n >= stop_after:
                stats["stoppedEarly"] = 1
                break
    return dict(stats)


def read_plans(work: str) -> dict[str, dict]:
    out = {}
    path = os.path.join(work, "plan_ledger.jsonl")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    r = json.loads(line)
                    out[r["canonicalId"]] = r
    return out


# ----- summaries and deliverables ------------------------------------------------------------------------------------

def summarize(lib: dict, plans: dict[str, dict], catalog: dict, backlog: list[dict]) -> dict:
    n = len(plans)
    prim = Counter(p["primary"] for p in plans.values())
    lvl = Counter(p["evidenceLevel"] for p in plans.values())
    conf = Counter(next(d["confidence"] for d in p["destinations"] if d["primary"]) for p in plans.values())
    rung = Counter(p["validation"]["validationStatus"] for p in plans.values())
    reached = Counter(k for p in plans.values() for k, v in p["validation"]["reached"].items() if v)
    disp = Counter(p["disposition"] for p in plans.values())
    caps = catalog["capabilities"]
    collapsed = [p for p in plans.values() if p["disposition"] == "COLLAPSES_INTO_CAPABILITY"]
    cap_of_collapsed = {p["capabilityId"] for p in collapsed}
    backed = sum(v for k, v in lvl.items() if k in EVIDENCE_BACKED)
    by_level_disp: dict[str, Counter] = defaultdict(Counter)
    for p in plans.values():
        by_level_disp[p["disposition"]][p["evidenceLevel"]] += 1
    eliminated = sum(v for k, v in disp.items() if k in ("ABSORBED_INTO_PARAMETERIZED_QUERY", "RETIRE_CANDIDATE", "MOVES_TO_AUTOMATED_DETECTION",
                                                         "MOVES_TO_AUTOMATED_ENRICHMENT", "FOLDS_INTO_CONSOLIDATED_DASHBOARD"))
    return {
        "schema": "dl-ops-summary/1", "plannerVersion": PLANNER_VERSION, "queries": n,
        "primaryDestination": dict(prim.most_common()), "evidenceLevelOfPrimary": dict(lvl),
        "evidenceBacked": backed, "inferredOrUnverified": n - backed, "confidenceOfPrimary": dict(conf),
        "validationRungReached": {k: reached.get(k, 0) for k in LADDER}, "highestRung": dict(rung),
        "disposition": dict(disp),
        "manualWorkflowImpact": {
            "analystFacingQueriesToday": n,
            "noLongerNeededAsIndividualManualQueries": eliminated,
            "collapseIntoCapabilities": {"queries": len(collapsed), "capabilities": len(cap_of_collapsed)},
            "undecided": disp.get("UNDECIDED_NEEDS_VALIDATION", 0),
            "caveat": "potential, per recommendation: nothing is eliminated until its destination is validated and built. Counted by evidence level below.",
            "byDispositionAndEvidence": {k: dict(v) for k, v in by_level_disp.items()},
        },
        "detectionCandidates": {"primaryNewOrCorrelation": sum(prim.get(d, 0) for d in DETECTION_DESTINATIONS),
                                "anyDestinationNewOrCorrelation": sum(1 for p in plans.values() if any(d["destination"] in DETECTION_DESTINATIONS for d in p["destinations"])),
                                "shareOfLibrary": round(sum(prim.get(d, 0) for d in DETECTION_DESTINATIONS) / max(1, n), 4)},
        "capabilities": {"count": len(caps), "membersMean": round(sum(c["memberCount"] for c in caps) / max(1, len(caps)), 1)},
        "optimizationBacklog": {"items": len(backlog), "byType": dict(Counter(b["type"] for b in backlog)),
                                "byCategory": dict(Counter(b["category"] for b in backlog)),
                                "concreteQueries": sum(1 for b in backlog if b["concrete"]),
                                "draftsWithBlockers": sum(1 for b in backlog if b.get("hasDraft") and not b["concrete"])},
    }


def optimization_backlog(plans: dict[str, dict], canon: dict[str, dict]) -> list[dict]:
    rows = []
    for cid, p in plans.items():
        sens = 0
        for o in p["optimization"]:
            sens = 0
            weight = {"QUERY_CORRECTNESS": 3, "VERIFIED_FIELD_USAGE": 1, "EXECUTION_EFFICIENCY": 2, "PARAMETERIZATION": 2, "GROUPING_THRESHOLDS": 2,
                      "NOISE_REDUCTION": 3, "EXCLUSIONS": 2, "INGESTION_AWARE_LOOKBACK": 4, "CROSS_SOURCE_CORRELATION": 1, "INVESTIGATION_ENRICHMENT": 1}[o["category"]]
            prim_w = {"READY_FOR_REVIEW": 4, "FIELD_VERIFIED": 3, "ENGINEERING_REVIEWED": 2}.get(p["validation"]["validationStatus"], 0)
            dest_w = 2 if p["primary"] in MONITOR_DESTINATIONS else 1 if p["primary"] in ("INVESTIGATION_LIBRARY", "THREAT_HUNT") else 0
            rows.append({"canonicalId": cid, "capabilityId": p["capabilityId"], "family": (p["families"] or ["unknown"])[0], "primary": p["primary"],
                         "optimizationId": o["id"], "category": o["category"], "type": o["type"], "title": o["title"],
                         "concrete": o["concrete"], "hasDraft": bool(o.get("draft")), "blockers": "; ".join(o["blockers"]),
                         "priorityScore": weight + prim_w + dest_w + (1 if p["cost"]["class"] == "HIGH" and o["category"] == "EXECUTION_EFFICIENCY" else 0),
                         "validationStatus": o["validationStatus"]})
    rows.sort(key=lambda r: (-r["priorityScore"], r["canonicalId"], r["optimizationId"]))
    for r in rows:
        if r["optimizationId"].startswith("LINT:") or r["optimizationId"] == "PARSE":
            r["title"] = r["title"]
    return rows


def new_detection_shortlist(plans: dict[str, dict], limit: int = 30) -> list[dict]:
    rows = []
    for cid, p in plans.items():
        d = next(x for x in p["destinations"] if x["primary"])
        cand = [x for x in p["destinations"] if x["destination"] in DETECTION_DESTINATIONS]
        if not cand or p["primary"] == "NEEDS_VALIDATION" and p["coverage"]["class"] == "POSSIBLE_OVERLAP":
            continue
        lead = cand[0]
        score = 2 * (p["validation"]["reached"]["ENGINEERING_REVIEWED"]) + (3 if p["validation"]["reached"]["FIELD_VERIFIED"] else 0) \
            + {"HIGH": 3, "MEDIUM": 2, "LOW": 0}[lead["confidence"]] + (2 if p["coverage"]["class"] == "NO_LEAD_FOUND" else 0) \
            + (1 if p["timing"]["latency"] else 0) - (2 if p["deadFeeds"] else 0) - (p["cost"]["points"] // 3)
        rows.append({"canonicalId": cid, "capabilityId": p["capabilityId"], "family": (p["families"] or ["unknown"])[0], "candidateDestination": lead["destination"],
                     "primary": p["primary"], "confidence": lead["confidence"], "evidenceLevel": lead["evidenceLevel"], "coverageClass": p["coverage"]["class"],
                     "score": score, "validationStatus": p["validation"]["validationStatus"], "prerequisites": "; ".join(lead["prerequisites"]),
                     "latency": (p["timing"]["latency"] or {}).get("feed", "UNMEASURED")})
    rows.sort(key=lambda r: (-r["score"], r["canonicalId"]))
    return rows[:limit]


def dashboard_map(lib: dict, plans: dict[str, dict], catalog: dict) -> dict:
    cap_dash = {c["capabilityId"]: c["dashboardDestination"] for c in catalog["capabilities"]}
    per_dash: dict[str, Counter] = defaultdict(Counter)
    dash_targets: dict[str, Counter] = defaultdict(Counter)
    for o in lib["occurrences"]:
        p = plans.get(o["canonical_id"])
        if not p:
            continue
        per_dash[o["dashboard_name"]][p["disposition"]] += 1
        dash_targets[o["dashboard_name"]][p["dashboardDestination"]] += 1
    rows = []
    for name, c in per_dash.items():
        total = sum(c.values())
        rows.append({"sourceDashboard": name, "queries": total, "dispositions": dict(c),
                     "consolidationTarget": dash_targets[name].most_common(1)[0][0],
                     "undecided": c.get("UNDECIDED_NEEDS_VALIDATION", 0),
                     "foldCandidate": c.get("UNDECIDED_NEEDS_VALIDATION", 0) == 0})
    rows.sort(key=lambda r: (-r["queries"], r["sourceDashboard"]))
    return {"schema": "dl-dashboard-consolidation/1", "note": "a fold candidate is a dashboard whose every query has a non-undecided destination; it is a review lead, not a retirement decision",
            "targets": dict(Counter(cap_dash.values())), "sourceDashboards": rows}


# ----- loading evidence ----------------------------------------------------------------------------------------------

def load_reviews(path: str | None) -> dict[str, dict]:
    if not path:
        return {}
    obj = load_json(path)
    items = obj.get("reviews", obj) if isinstance(obj, dict) else obj
    return {r["canonicalId"]: r for r in items}


def stage_a_from_reviews(reviews: dict[str, dict]) -> dict[str, dict]:
    """A review that carries a `stageA` block was checked against tenant population counts (approved aggregate probes)."""
    return {cid: rv["stageA"] for cid, rv in reviews.items() if isinstance(rv.get("stageA"), dict)}


def load_liveness(path: str | None) -> dict | None:
    if not path:
        return None
    obj = load_json(path)
    if obj.get("schema") != LIVENESS_SCHEMA:
        raise SystemExit(f"{path}: not a {LIVENESS_SCHEMA} file")
    obj["feeds"] = {k.lower(): v for k, v in obj["feeds"].items()}
    return obj


def _write_csv(path: str, rows: list[dict]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]) if rows else ["empty"])
        w.writeheader()
        w.writerows(rows)


def destination_rows(plans: dict[str, dict]) -> list[dict]:
    rows = []
    for cid, p in sorted(plans.items()):
        pd = next(d for d in p["destinations"] if d["primary"])
        rows.append({"canonicalId": cid, "kind": p["kind"], "family": (p["families"] or ["unknown"])[0], "intent": p["intent"]["intent"],
                     "capabilityId": p["capabilityId"], "structuralClass": p["structuralClass"], "primary": p["primary"],
                     "secondary": "; ".join(d["destination"] for d in p["destinations"] if not d["primary"]),
                     "evidenceLevel": pd["evidenceLevel"], "confidence": pd["confidence"], "validationStatus": p["validation"]["validationStatus"],
                     "disposition": p["disposition"], "coverage": p["coverage"]["class"], "fieldVerification": p["fieldVerification"],
                     "costClass": p["cost"]["class"], "latencyFeed": (p["timing"]["latency"] or {}).get("feed", ""),
                     "mergeGroup": (p["merge"] or {}).get("group", ""), "mergeSurvivor": (p["merge"] or {}).get("survivor", ""),
                     "prerequisites": L.redact("; ".join(pd["prerequisites"]))[:300], "dashboardDestination": p["dashboardDestination"]})
    return rows


# ----- CLI -----------------------------------------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("library")
    p.add_argument("--ledger", required=True, help="the dl_library.py batch work folder (its ledger.jsonl)")
    p.add_argument("--work", required=True, help="folder for plan_ledger.jsonl and cache/")
    p.add_argument("--out-dir", required=True, help="where the deliverables are written")
    p.add_argument("--policy")
    p.add_argument("--latency")
    p.add_argument("--liveness")
    p.add_argument("--reviews")
    p.add_argument("--monitors", help="scalyr_monitors_index.json (monitor inventory with windows)")
    p.add_argument("--monitors-file", help="SDL /scalyr/monitors text: monitor definitions compared with every query")
    p.add_argument("--routing-unknown-prefix", help="monitor name prefix whose alert routing could not be found")
    p.add_argument("--as-of", help="YYYY-MM-DD for measurement freshness (default: today)")
    p.add_argument("--no-resume", action="store_true")
    p.add_argument("--stop-after", type=int)
    p = sub.add_parser("explain")
    p.add_argument("--work", required=True)
    p.add_argument("canonical_id")
    p = sub.add_parser("freshness")
    p.add_argument("--latency", required=True)
    p.add_argument("--as-of")
    a = ap.parse_args(argv)
    as_of = _date(a.as_of) if getattr(a, "as_of", None) else date.today()

    if a.cmd == "explain":
        plans = read_plans(a.work)
        if a.canonical_id not in plans:
            raise SystemExit(f"{a.canonical_id}: no plan in {a.work}")
        emit(plans[a.canonical_id])
        return 0
    if a.cmd == "freshness":
        emit([{"key": e["key"], "measuredOn": e.get("measuredOn"), "window": e.get("window"), **freshness(e, as_of), "p99": e["summary"]["p99"],
               "maxSecUpper": e["summary"]["maxSecUpper"]} for e in load_latency(a.latency)])
        return 0

    lib = L.load_library(a.library)
    ledger = L.read_ledger(a.ledger)
    policy = load_policy(a.policy)
    reviews = load_reviews(a.reviews)
    ctx = make_context(policy, load_latency(a.latency), load_liveness(a.liveness), reviews, stage_a_from_reviews(reviews), merge_groups(lib), as_of,
                       parse_monitor_file(L._read_text(a.monitors_file)) if a.monitors_file else None)
    stats = run_plan(lib, ledger, ctx, a.work, not a.no_resume, a.stop_after)
    plans = read_plans(a.work)
    if len(plans) < len(lib["canonical"]):
        emit({"stats": stats, "planned": len(plans), "note": "stopped early: no deliverables written"})
        return 0
    canon = {c["canonical_id"]: c for c in lib["canonical"]}
    catalog = build_catalog(lib, plans, ledger, ctx)
    backlog = optimization_backlog(plans, canon)
    os.makedirs(a.out_dir, exist_ok=True)
    out = lambda n: os.path.join(a.out_dir, n)
    summary = summarize(lib, plans, catalog, backlog)
    monitors = []
    if a.monitors:
        inv = load_json(a.monitors)
        monitors = assess_monitors(inv["monitors"], ctx["latency"], as_of, ctx["liveness"], a.routing_unknown_prefix)
        link_reviews_to_monitors(monitors, ctx["reviews"], ctx["stageA"])
        summary["monitors"] = {"assessed": len(monitors), "withIngestWindowIssue": sum(1 for m in monitors if any(i["id"] == "INGEST_WINDOW" for i in m["issues"])),
                               "withNoOutputOnLiveFeed": sum(1 for m in monitors if any(i["id"] == "NO_OUTPUT_24H_ON_LIVE_FEED" for i in m["issues"])),
                               "semantics": "UNVERIFIED (event time vs ingest time)"}
    shortlist = new_detection_shortlist(plans)
    dm = dashboard_map(lib, plans, catalog)
    summary["freshness"] = [{"key": e["key"], "measuredOn": e.get("measuredOn"), **freshness(e, as_of)} for e in ctx["latency"]]
    summary["asOf"] = str(as_of)
    summary["tenantQueriesExecuted"] = 0
    with open(out("ops_summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=1)
    with open(out("capability_catalog.json"), "w", encoding="utf-8") as fh:
        json.dump(catalog, fh)
    _write_csv(out("ops_destinations.csv"), destination_rows(plans))
    _write_csv(out("optimization_backlog.csv"), backlog)
    _write_csv(out("new_detection_shortlist.csv"), shortlist)
    with open(out("dashboard_consolidation.json"), "w", encoding="utf-8") as fh:
        json.dump(dm, fh, indent=1)
    if monitors:
        with open(out("existing_detection_improvements.json"), "w", encoding="utf-8") as fh:
            json.dump({"schema": "dl-existing-improvements/1", "asOf": str(as_of), "note": "no monitor window is rewritten; findings assume event-time windows and are UNVERIFIED",
                       "stageAExamples": stage_a_items(ctx["reviews"], ctx["stageA"], plans), "monitors": monitors}, fh, indent=1)
    drafts = [{"canonicalId": r["canonicalId"], "optimizationId": o["id"], "type": o["type"], "concrete": o["concrete"], "blockers": o["blockers"], "draft": o["draft"]}
              for r in plans.values() for o in r["optimization"] if o.get("draft")]
    with open(out("optimization_drafts.json"), "w", encoding="utf-8") as fh:
        json.dump({"schema": "dl-optimization-drafts/1", "note": "proposals only: the original queries are untouched, no draft is SYNTAX_VALIDATED", "drafts": drafts}, fh, indent=1)
    emit({"stats": stats, "planned": len(plans), "out": a.out_dir, "tenantQueriesExecuted": 0, "primaryDestination": summary["primaryDestination"],
          "evidenceBacked": summary["evidenceBacked"], "inferredOrUnverified": summary["inferredOrUnverified"]})
    return 0


if __name__ == "__main__":
    sys.exit(main())
