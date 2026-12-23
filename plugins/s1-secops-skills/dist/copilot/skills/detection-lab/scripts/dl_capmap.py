#!/usr/bin/env python3
"""Capability map: one link table between registries that already exist, plus the mobile data-loss overlap helpers.

This is not another library. It joins, by explicit keys only, four things that each stay authoritative:
  canonical_library.json (query text and ids) + the dl_plan ledger (destination, validation, capability)
  the SDL monitor file (the monitors that exist and their windows)
  the departure-risk module registry (modules.json, module_bindings.json: stable module ids and reuse decisions)
  the reviewed pilot records (reviewer conclusions)
A link is labelled OBSERVED (an explicit key or a reviewer record), or INFERRED (a name alias, a shared source family and
intent). Nothing here runs a query, reads a credential or writes to a tenant.

  build     write capability_map.json (stable capability ids -> module, monitors, canonical queries, validation, limits)
  trace     everything linked to a canonical id, a monitor name, a module id or a capability id
  compare   a canonical query against a monitor definition: selectors, predicates, thresholds, window, dedupe
  episodes  merge supplied monitor-output rows into actor episodes and count avoidable duplicate notifications
  probes    the identity-free aggregate probes a reviewer must approve, for monitors named by --monitor or a capability map (printed, never run)
  registry  the capability registry: one record per capability bucket, behaviour-cell variants, kinds, coverage, validation
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dl_library as L  # noqa: E402
import dl_plan as P  # noqa: E402
from dl_plan import compare_query_to_monitor, parse_monitor_file, predicate_profile  # noqa: E402,F401
from dl_common import emit, load_json  # noqa: E402

MAP_SCHEMA = "dl-capability-map/1"
OBSERVED = "OBSERVED"
from dl_plan import INFERRED  # noqa: E402

MODULE_FAMILY = {
    "google_drive": "Google Workspace", "gmail": "Google Workspace", "slack": "Slack", "zia": "Zscaler ZIA/ZPA", "zpa": "Zscaler ZIA/ZPA",
    "salesforce": "Salesforce", "github": "GitHub", "atlassian": "Atlassian", "okta": "Okta", "edr": "SentinelOne EDR/Console",
    "box": "Other file/SaaS", "onedrive": "Other file/SaaS", "aws": "Identity/Other cloud", "gcp": "Identity/Other cloud",
    "jumpcloud": "Identity/Other cloud", "1password": "Identity/Other cloud",
}
EVENT_INTENT = {
    "download": "file_download", "file_download": "file_download", "mobile_download": "file_download", "attachment_download": "file_download", "object_download": "file_download",
    "archive_download": "file_download", "external_share": "file_share_external", "label_downgrade": "data_classification",
    "bulk_export": "saas_export", "report_export": "saas_export", "export": "saas_export", "vault_export": "saas_export",
    "repository_clone": "code_access", "external_upload": "file_upload", "external_attachment": "email_mail", "forwarding_change": "email_mail",
    "removable_media_write": "removable_media", "archive_creation": "endpoint_file", "file_creation": "endpoint_file",
    "mobile_login": "auth_login", "new_device": "auth_login",
}
AUTHORIZATION = {
    "actorSpecificQueries": "REQUIRES_CASE_AUTHORIZATION (subject, sources and window recorded before any run)",
    "monitoredUserTierB": "REQUIRES_EXPLICIT_AUTHORIZATION (never inferred from a lookup or a monitor row)",
    "monitorOutputReuse": "aggregate counts only unless a case authorizes the actor",
}


# ----- build and trace -----------------------------------------------------------------------------------------------

def _monitor_matches(tag_text: str, names: list[str]) -> list[dict]:
    toks = set(re.findall(r"[A-Za-z0-9_]+", tag_text or ""))
    out = []
    for n in names:
        if n in toks:
            out.append({"name": n, "match": "EXACT_NAME", "label": OBSERVED})
        elif any(len(t) >= 12 and n.startswith(t + "_") for t in toks):
            out.append({"name": n, "match": "ALIAS_PREFIX", "label": INFERRED})
    return out


MOBILE_RE = re.compile(r"\b(?:for iOS|on iOS|Android|iPhone)\b|mobile", re.I)


def build_map(modules: list[dict], bindings: dict, monitors: list[dict], plans: dict[str, dict], catalog: dict, reviews: dict[str, dict],
              module_path_sha: str | None = None, texts: dict[str, str] | None = None) -> dict:
    bind = {b["module_id"]: b for b in bindings.get("bindings", [])}
    mon_by = {m["name"]: m for m in monitors}
    caps = {c["capabilityId"]: c for c in catalog["capabilities"]}
    rows, linked_monitors = [], set()
    for mod in modules:
        b = bind.get(mod["id"], {})
        fam = MODULE_FAMILY.get(mod["source"])
        intent = EVENT_INTENT.get(mod["semantic_event"])
        derived = f"{re.sub(r'[^a-z0-9]+', '-', fam.lower()).strip('-')}.{intent}" if fam and intent else None
        cap = caps.get(derived)
        mons = []
        for mm in _monitor_matches(b.get("monitor_tag", ""), list(mon_by)):
            m = mon_by[mm["name"]]
            linked_monitors.add(mm["name"])
            mons.append({**mm, "kind": m.get("kind"), "intervalMin": m.get("intervalMin"), "window": m.get("start"), "end": m.get("end"),
                         "assessment": m.get("assessment")})
        mon_names = {x["name"] for x in mons}
        members = list((cap or {}).get("members", []))
        refined = None
        if "mobile" in mod["semantic_event"] and texts:
            # mobile is a property of the text, not of the intent keyword the planner picked, so search the whole source family
            members = sorted(c for c, p in plans.items() if (p["families"] or [None])[0] == fam and MOBILE_RE.search(texts.get(c, "")) and p["kind"] != "FILTER_EXPR")
            refined = "same source family, query text mentions iOS, Android, iPhone or mobile (INFERRED from text)"
        reps_seed = [c for c in (cap or {}).get("representatives", []) if c in members] if refined else list((cap or {}).get("representatives", []))
        pool = list(dict.fromkeys(reps_seed[:2] + [c for c in members if c in reviews][:3] + (members[:3] if refined else [])))
        reps = []
        for cid in pool:
            if cid not in plans:
                continue
            compared = str((reviews.get(cid) or {}).get("existingCoverage", {}).get("comparedRule", ""))
            explicit = bool(mon_names) and any(n in compared for n in mon_names)
            reps.append({"canonicalId": cid, "primary": plans[cid]["primary"], "validationStatus": plans[cid]["validation"]["validationStatus"],
                         "evidenceLevel": plans[cid]["evidenceLevel"], "reviewed": cid in reviews,
                         "link": OBSERVED if explicit else INFERRED,
                         "basis": "a reviewer compared this query with a linked monitor" if explicit else "same source family and intent as the module"})
        limits = []
        if b.get("blocker"):
            limits.append(b["blocker"])
        if not b:
            limits.append("no binding: the module has no validated reuse decision")
        if cap and cap["timing"]:
            limits.append(f"ingest lag reference {cap['timing']['feed']} (p99 up to {cap['timing']['p99UpperSec']} s, max {cap['timing']['maxUpperSec']} s), measured {cap['timing']['measuredOn']}")
        limits.append("no linked monitor has a known alert route; analyst routing is UNKNOWN")
        rows.append({
            "capabilityId": f"CAP-{mod['id']}", "idBasis": "module registry id (stable)", "module": {"id": mod["id"], "source": mod["source"], "event": mod["semantic_event"],
                                                                                                          "stage": mod.get("stage"), "status": mod.get("status")},
            "reuse": {"class": b.get("reuse_class"), "decision": b.get("reuse_decision"), "bindingValidation": b.get("validation_status")} if b else None,
            "sourceShape": b.get("source_shape"), "monitors": mons, "derivedCapability": derived if cap else None,
            "canonicalQueries": reps, "queryPoolSize": len(members) if refined else (cap or {}).get("memberCount", 0), "poolRefinedBy": refined, "cost": (cap or {}).get("costClass"),
            "existingCoverage": ("MONITOR_REUSE_WITH_CAVEATS" if mons and b.get("reuse_class") == "REUSE" else "MONITOR_NEEDS_RAW_ENRICH" if mons else "NO_MONITOR_LINKED"),
            "requiresMonitoredUserLookup": bool((cap or {}).get("requiresAuthorization")),
            "limitations": limits})
    unbound = sorted(set(mon_by) - linked_monitors)
    qi = {cid: {"capabilityId": p["capabilityId"], "primary": p["primary"], "validation": p["validation"]["validationStatus"],
                "mergeSurvivor": (p["merge"] or {}).get("survivor")} for cid, p in plans.items()}
    return {"schema": MAP_SCHEMA, "authorization": AUTHORIZATION,
            "sources": {"modulesSha": module_path_sha, "bindingsRegistrySha": bindings.get("registry_sha256"), "plans": len(plans),
                        "monitors": len(monitors), "reviews": len(reviews)},
            "labels": {OBSERVED: "explicit key or reviewer record", INFERRED: "name alias, or shared source family and intent"},
            "capabilities": rows, "unboundMonitors": [{"name": n, "kind": mon_by[n].get("kind"), "families": mon_by[n].get("families")} for n in unbound],
            "queryIndex": qi, "derivedCapabilities": {k: {"members": v["memberCount"], "dashboard": v["dashboardDestination"], "cost": v["costClass"]} for k, v in caps.items()}}


def trace(cmap: dict, key: str) -> dict:
    out = {"key": key, "found": False, "paths": []}
    for row in cmap["capabilities"]:
        hit = (key in (row["capabilityId"], row["module"]["id"], row.get("derivedCapability")) or any(m["name"] == key for m in row["monitors"])
               or any(q["canonicalId"] == key for q in row["canonicalQueries"]))
        if hit:
            out["found"] = True
            out["paths"].append(row)
    qi = cmap["queryIndex"].get(key)
    if qi:
        out["found"] = True
        out["query"] = {**qi, "derivedCapability": cmap["derivedCapabilities"].get(qi["capabilityId"])}
        out["linkedModules"] = [r["capabilityId"] for r in cmap["capabilities"] if r.get("derivedCapability") == qi["capabilityId"]]
    for u in cmap["unboundMonitors"]:
        if u["name"] == key:
            out["found"] = True
            out["unboundMonitor"] = u
    return out


# ----- query versus monitor comparison -------------------------------------------------------------------------------

# ----- episodes: unique actor episodes and avoidable duplicate notifications -----------------------------------------

def _seconds(v) -> float | None:
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x / 1e9 if x > 1e14 else x / 1e3 if x > 1e11 else x


def build_episodes(rows: list[dict], gap_sec: float, non_human_apps: set[str] | None = None) -> dict:
    """Merge monitor-output rows of one actor into episodes: a row joins the open episode when its first activity is within `gap_sec`
    of the episode's last activity. Row time is activity time (first/last seen), never the monitor run time. Actor presence is not
    human attribution: rows keep an attribution label and app-mediated rows are counted apart."""
    non_human = {a.lower() for a in (non_human_apps or set())}
    by_actor: dict[str, list[dict]] = defaultdict(list)
    skipped = 0
    for r in rows:
        actor = (r.get("actor") or r.get("actor.email") or r.get("user") or r.get("User") or "").strip().lower()
        s, e = _seconds(r.get("firstTs", r.get("first_seen.timestamp"))), _seconds(r.get("lastTs", r.get("last_seen.timestamp")))
        if not actor or s is None:
            skipped += 1
            continue
        by_actor[actor].append({"s": s, "e": e if e is not None else s, "apps": [x.lower() for x in (r.get("apps") or [])], "imp": r.get("impersonation")})
    episodes = 0
    app_mediated = 0
    for items in by_actor.values():
        items.sort(key=lambda x: x["s"])
        cur_end = None
        for it in items:
            if cur_end is None or it["s"] > cur_end + gap_sec:
                episodes += 1
            cur_end = max(cur_end or it["e"], it["e"])
    for items in by_actor.values():
        for it in items:
            if it["imp"] is True or (non_human and set(it["apps"]) & non_human):
                app_mediated += 1
    n = sum(len(v) for v in by_actor.values())
    return {"rows": n, "rowsSkippedNoActorOrTime": skipped, "actors": len(by_actor), "episodes": episodes,
            "rowsPerEpisode": round(n / episodes, 2) if episodes else None, "avoidableNotificationsIfRouted": n - episodes,
            "appMediatedRows": app_mediated, "gapSec": gap_sec,
            "attribution": "ACTOR_PRESENT_NOT_HUMAN_VERIFIED: an actor field and impersonation=false do not prove a person acted"}


PLAIN_NAME = re.compile(r"^[A-Za-z0-9_.\-]+$")
# An actor field is written unquoted into group-by and estimate_distinct, where a hyphen reads as subtraction.
FIELD_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")


def monitors_from_capmap(cmap: dict) -> list[dict]:
    """Monitors linked to mobile modules in a capability map, with the actor field the binding recorded (None when it recorded none)."""
    out = []
    for row in (cmap or {}).get("capabilities", []):
        if "mobile" not in str((row.get("module") or {}).get("event") or ""):
            continue
        shape = row.get("sourceShape") if isinstance(row.get("sourceShape"), dict) else {}
        for m in row.get("monitors", []):
            out.append({"monitor": m.get("name"), "actorField": m.get("actorField") or shape.get("actorField")})
    return out


def parse_monitor_args(values: list[str]) -> list[dict]:
    """--monitor TAG=ACTOR_FIELD; a bare TAG keeps actorField None so the missing field is reported."""
    out = []
    for v in values or []:
        tag, _, actor = v.partition("=")
        out.append({"monitor": tag.strip() or None, "actorField": actor.strip() or None})
    return out


def mobile_probes(monitors: list[dict] | None) -> dict:
    """Identity-free aggregates over the named monitors' OWN output rows. Monitor tags and actor fields come from the caller
    (--monitor or a capability map); a monitor without an actor field is reported, never guessed. Printed for approval; never run here."""
    out, missing = [], []
    if not monitors:
        missing.append({"monitor": None, "reason": "no monitors supplied: pass --monitor TAG=ACTOR_FIELD or --capmap capability_map.json"})
    for m in monitors or []:
        tag, actor = m.get("monitor"), m.get("actorField")
        if not tag or not PLAIN_NAME.match(str(tag)):
            missing.append({"monitor": tag, "reason": "monitor tag is missing or not a plain name"})
            continue
        if not actor:
            missing.append({"monitor": tag, "reason": "no actor field for this monitor: pass --monitor TAG=ACTOR_FIELD or record actorField in the binding"})
            continue
        if not FIELD_NAME.match(str(actor)):
            missing.append({"monitor": tag, "reason": "actor field is not a plain field name (letters, digits, _ and . only; a hyphen reads as subtraction)"})
            continue
        out.append({"monitor": tag, "actorField": actor, "window": "7 days", "readsOnly": "rows the monitor wrote (serverHost='monitor'), not source events",
                    "rowsAndActors": f"pqEvent='{tag}' | group rows=count(), actors=estimate_distinct({actor})",
                    "episodesApprox": f"pqEvent='{tag}' | group n=count() by {actor}, ep=floor(timestamp/7200000000000) | group episodes=count(), rows=sum(n)",
                    "returns": "counts only: no actor, file or document value leaves the query"})
    return {"schema": "dl-mobile-overlap-probes/1", "status": "PENDING_APPROVAL" if out else "NO_PROBES", "note": "episodesApprox buckets monitor run time (timestamp), a lower bound on "
            "merging; exact episodes need first/last activity times and come from build_episodes on approved rows", "probes": out, "missingInputs": missing}


def candidate_improvements(pilot: dict) -> list[dict]:
    """Mobile overlap candidates from a supplied pilot record: {monitors: [{monitor, actorField, decision, rows, actors, episodes,
    linkedCapabilities}]}. Each is recorded, never deployed. A missing monitor or actor field is listed as unresolved, never filled in."""
    entries = pilot.get("monitors") if isinstance(pilot, dict) and isinstance(pilot.get("monitors"), list) else []
    out = []
    for i, m in enumerate(entries, 1):
        m = m if isinstance(m, dict) else {}
        reuse = str(m.get("decision") or "").upper() == "REUSE"
        counts = {k: m[k] for k in ("rows", "actors", "episodes", "days") if m.get(k) is not None}
        unresolved = []
        if not m.get("monitor"):
            unresolved.append("target monitor: the pilot entry names none")
        if not m.get("actorField"):
            unresolved.append("actor field: the pilot entry names none, so episodes cannot be computed")
        if not reuse:
            unresolved += ["device-management attribution (no management status on any output)", "exact episodes by activity time"]
        unresolved.append("alert routing (no linked monitor has a known route)")
        out.append({"id": f"CI-MOBILE-{'REUSE' if reuse else 'DEDUP'}-{i}", "status": "DECISION_RECORDED" if reuse else "CANDIDATE_NOT_DEPLOYED",
                    "target": m.get("monitor"), "actorField": m.get("actorField"),
                    "proposal": "reuse; no new detection" if reuse else "collapse rows to one per actor episode and enrich with document id and label by raw retrieval",
                    "evidence": {"source": "supplied pilot record", "counts": counts, "label": "counts only"} if counts else "no counts supplied",
                    "unresolved": unresolved, "linkedCapabilities": list(m.get("linkedCapabilities") or []), "production": "UNCHANGED"})
    if not out:
        out.append({"id": "CI-MOBILE-DEDUP", "status": "CANDIDATE_NOT_DEPLOYED", "target": None, "actorField": None,
                    "proposal": "collapse rows to one per actor episode and enrich with document id and label by raw retrieval", "evidence": "no counts supplied",
                    "unresolved": ["target monitor: the pilot record lists no monitors, so none is named", "actor field", "alert routing"],
                    "linkedCapabilities": [], "production": "UNCHANGED"})
    return out


# ----- behaviour cells: what is truly the same question inside a capability bucket -------------------------------------
# A planner capability id is `family.intent`: a bucket chosen from keywords. Two queries in one bucket may ask different questions
# (a different source selector, action, grouping key or sensitivity). A CELL is the finest grouping this module will call one
# behaviour: same source selectors, same action literals, same result shape, same grouping keys, same sensitivity terms.
# Inside a cell, queries are interchangeable for investigation by supplying parameters (subject, time, threshold, columns);
# they are NOT interchangeable for alerting, because a threshold or a sensitivity term is part of the rule.

ACTION_FIELD_RE = re.compile(r"\b(event\.(?:type|name|action|category)|action|operationName|eventName|event_type|activity|"
                             r"[\w.]*(?:Action|Activity|EventType|eventType|event_name|actionType|operation))\b", re.I)
ACTION_LIT_RE = re.compile(r"(?P<f>[A-Za-z_][\w.]*)\s*(?:=|==|in:anycase|in:matchcase|\bin\b|contains:anycase|contains|matches)\s*(?:\(\s*)?(?P<v>(?:'[^']*'|\"[^\"]*\")(?:\s*(?:,|\bor\b)\s*(?:'[^']*'|\"[^\"]*\"))*)", re.I)
SCOPE_RE = re.compile(r"(?<![\w.])(dataset|pqAlert|cat|event\.category|tag)\s*(?:==|=)\s*['\"]([^'\"]+)['\"]", re.I)
SENS_RE = re.compile(r"highly confidential|confidential|restricted|sensitive|\bpii\b|\bphi\b|secret|classif|label|dlp", re.I)
HOST_FIELDS = {"serverhost", "datasource.name", "tag", "dataset"}
SUBJECT_FIELD_RE = re.compile(r"(email|user|actor|principal|login|username|account|owner|sender|recipient)", re.I)


def _lits(v: str) -> list[str]:
    return [(a or b).lower() for a, b in re.findall(r"'([^']*)'|\"([^\"]*)\"", v)]


def behavior_signature(q: str, an: dict) -> dict:
    """The parts of a query that define its question, read from text only. Literal subjects are never kept: a person's name or
    email is masked to '?' so no identity enters a signature, a cell id or a report."""
    sel = {k.lower(): sorted(v.lower() for v in vs) for k, vs in (an.get("selectors") or {}).items()}
    head = (q or "").split("|", 1)[0]
    for m in SCOPE_RE.finditer(head):  # endpoint queries have no serverHost: dataset, pqAlert, cat and similar scope them
        sel.setdefault(m.group(1).lower(), []).append(m.group(2).lower())
    sel = {k: sorted(set(v)) for k, v in sel.items()}
    if not sel and any(f.startswith(("src.", "tgt.", "endpoint.", "agent.")) for f in an.get("fields") or []):
        sel = {"edr_fields": ["sentinelone"]}
    actions: set[str] = set()
    sens: set[str] = set()
    for m in ACTION_LIT_RE.finditer(q or ""):
        f = m.group("f")
        if f.lower() in HOST_FIELDS:
            continue
        vals = _lits(m.group("v"))
        if ACTION_FIELD_RE.search(f) and not SUBJECT_FIELD_RE.search(f):
            actions.update(v for v in vals if "@" not in v and len(v) < 60)
        if SENS_RE.search(f) or any(SENS_RE.search(v) for v in vals):
            sens.update(v for v in vals if "@" not in v and len(v) < 60)
    for m in SENS_RE.finditer(" ".join(an.get("fields") or [])):
        sens.add("field:" + m.group(0).lower())
    gkeys: set[str] = set()
    for st in L.stages(q or ""):
        if re.match(r"\s*group\b", st, re.I):
            k, al = P.group_keys(st)
            gkeys.update(x.lower() for x in k)
            m = re.search(r"\bby\b\s+(.*)$", st, re.I | re.S)  # a key written `name = expr` still groups by something
            if m:
                gkeys.update(x.lower() for x in al if any(x == t.split("=")[0].strip() for t in P._split_top(m.group(1))))
    f = an.get("features") or {}
    if f.get("join") or f.get("union"):
        shape = "CORRELATION"
    elif f.get("timebucket"):
        shape = "TIMESERIES"
    elif f.get("group") and f.get("threshold"):
        shape = "AGGREGATE_THRESHOLD"
    elif f.get("group"):
        shape = "AGGREGATE"
    elif f.get("lookup") or f.get("dataset"):
        shape = "LOOKUP"
    else:
        shape = "DETAIL"
    ctxs = an.get("fieldContext") or {}
    filt = sorted(x for x, c in ctxs.items() if "filter" in c and not SUBJECT_FIELD_RE.search(x) and x.lower() not in HOST_FIELDS)[:4]
    thresholds = sorted({f"{a}{op}{n}" for a, op, n in P.THRESH_RE.findall(q or "")})
    window = sorted({t for t in re.findall(r"now\(\)|-\s*\d+\s*[smhd]\b|\btimestamp\s*[<>]", q or "")})
    return {"source": sel, "actions": sorted(actions)[:12], "shape": shape, "groupBy": sorted(gkeys), "sensitivity": sorted(sens)[:8],
            "thresholds": thresholds, "windowInQuery": window or ["EXTERNAL: set by the dashboard range or the monitor"],
            "filterFields": filt, "subjectBound": bool(f.get("subjectLiteral")), "parameterized": bool(f.get("parameterized") or f.get("placeholderSubject"))}


def cell_key(sig: dict) -> tuple:
    """Source, action, shape, grouping and sensitivity. When a query has no action, grouping or sensitivity to tell it apart, the
    fields it filters on stand in, so two listings that filter on different things are not called one question."""
    fallback = tuple(sig["filterFields"]) if not (sig["actions"] or sig["groupBy"] or sig["sensitivity"]) else ()
    return (json.dumps(sig["source"], sort_keys=True), tuple(sig["actions"]), sig["shape"], tuple(sig["groupBy"]), tuple(sig["sensitivity"]), fallback)


def cell_id(capid: str, key: tuple) -> str:
    return f"{capid}#{hashlib.sha256(json.dumps(key, sort_keys=True).encode()).hexdigest()[:8]}"


def cluster_capability(capid: str, members: list[str], canon: dict[str, dict], ledger: dict[str, dict], plans: dict[str, dict]) -> list[dict]:
    """Cells of one capability bucket with the interchangeability classes of their members."""
    cells: dict[tuple, list[str]] = defaultdict(list)
    sigs: dict[str, dict] = {}
    for m in members:
        if m not in ledger:
            continue
        sigs[m] = behavior_signature(canon[m]["query"], ledger[m]["analysis"])
        cells[cell_key(sigs[m])].append(m)
    out = []
    for key, ids in cells.items():
        skel: dict[str, list[str]] = defaultdict(list)
        for m in ids:
            skel[P.skeleton(canon[m]["query"])].append(m)
        sig = sigs[ids[0]]
        thr = sorted({tuple(sigs[m]["thresholds"]) for m in ids})
        fsets = [set(ledger[m]["analysis"].get("fields") or []) for m in ids]
        jac = [len(fsets[0] & f) / max(1, len(fsets[0] | f)) for f in fsets[1:]]
        mean_j = round(sum(jac) / len(jac), 2) if jac else None
        discrim = "NONE" if not sig["actions"] and not sig["groupBy"] and not sig["sensitivity"] and not sig["filterFields"] else "PARTIAL" if not sig["actions"] or not sig["groupBy"] else "FULL"
        cohesion = ("SINGLE" if len(ids) == 1 else "COHESIVE" if discrim != "NONE" and mean_j is not None and mean_j >= 0.6
                    else "HETEROGENEOUS" if discrim == "NONE" or (mean_j is not None and mean_j < 0.4) else "MIXED")
        litsets = {frozenset(x for x in P.predicate_profile(canon[m]["query"])["literals"] if "@" not in x and len(x) < 60) for m in ids}
        wins = sorted({w for m in ids for w in sigs[m]["windowInQuery"]})
        out.append({
            "variation": {"distinctLiteralSets": len(litsets), "thresholdSets": len(thr), "windowTokens": wins,
                          "note": "literal sets are the quoted values a query filters on (event names, apps, user agents, labels); emails are dropped"},
            "cellId": cell_id(capid, key), "size": len(ids), "queries": sorted(ids), "signature": {k: sig[k] for k in ("source", "actions", "shape", "groupBy", "sensitivity")},
            "exactGroups": sorted((sorted(v) for v in skel.values()), key=lambda g: (-len(g), g[0])),
            "thresholdVariants": [list(t) for t in thr] if len(thr) > 1 else [],
            "discrimination": discrim, "meanFieldJaccard": mean_j, "cohesion": cohesion, "subjectBound": sum(1 for m in ids if sigs[m]["subjectBound"]), "parameterized": sum(1 for m in ids if sigs[m]["parameterized"]),
            "primaries": dict(Counter(plans[m]["primary"] for m in ids)),
            "interchangeable": {"investigation": "BY_PARAMETER" if len(ids) > 1 else "SINGLE", "alerting": "ONLY_SAME_SKELETON_AND_THRESHOLD",
                                "label": INFERRED}})
    out.sort(key=lambda c: (-c["size"], c["cellId"]))
    return out


# ----- capability registry -------------------------------------------------------------------------------------------
# One record per planner capability bucket (family.intent), holding its behaviour cells as variants. A variant lists every
# canonical query that implements it without forcing them into one PowerQuery. The registry is derived: the library, the plan
# ledger, the monitor map and the reviewer sample stay authoritative, and nothing here is written back to them.

REGISTRY_SCHEMA = "dl-capability-registry/1"
SIGNATURE_VERSION = "1"
INTENT_PURPOSE = {
    "file_download": "Which files a person downloaded, from where, and by what client.",
    "file_share_external": "Which documents were made visible outside the organisation, and by whom.",
    "file_upload": "What a person sent out through a web, SaaS or proxy path.",
    "saas_export": "Bulk, API or report exports from a SaaS application.",
    "code_access": "Repository, token and OAuth activity of a person.",
    "email_mail": "Mail, forwarding, attachment and mailbox activity.",
    "removable_media": "Data written to removable media or a printer.",
    "data_classification": "Which sensitively labelled documents a person touched, and how.",
    "auth_login": "Sign-in and session activity of an identity.",
    "mfa_credential": "Factor, password and credential changes.",
    "privilege_admin": "Role, permission and administrative changes.",
    "location_travel": "Where an identity signed in from and whether that is unusual.",
    "web_activity": "Web destinations, categories and proxy activity.",
    "network_conn": "Network connections of an endpoint or user.",
    "endpoint_process": "What ran on an endpoint and what it touched.",
    "endpoint_file": "File activity on an endpoint.",
    "cloud_infra": "Cloud audit and infrastructure activity.",
    "ai_usage": "AI-tool use by a person: chats, files, tool calls and prompts.",
    "source_health": "Whether a telemetry source or monitor is alive and current.",
    "hr_context": "Employment status, manager and location of a person, as case context.",
    "unclassified": "No intent rule matched: the queries here need a source and a purpose before they can be used.",
}
PROACTIVE_DESTS = {"NEW_STAR_CANDIDATE", "NEW_PQ_MONITOR_CANDIDATE", "CORRELATION_CANDIDATE", "EXISTING_DETECTION_REUSE", "EXISTING_DETECTION_TUNE", "HYPERAUTOMATION"}
INVESTIGATIVE_DESTS = {"INVESTIGATION_LIBRARY", "THREAT_HUNT", "ALERT_ENRICHMENT", "MERGE"}
OPERATIONAL_SOURCES = {"monitor", "pqalert", "pqevent", "pqsummary"}
PREREQUISITES = {
    "github": ["GitHub login to email map: UNKNOWN (actors are logins)"],
    "salesforce": ["salesforce_event lags 5 to 5.25 h at p99: use event time and a lookback of at least 6.5 h; real-time alerting belongs on salesforce-realtime"],
    "hr_context": ["HR data: explicit case authorization"],
}
NEXT_BY_VERDICT = {
    "VALID_DOMAIN_WITH_REUSABLE_CELLS": "Register the interchangeable cells as parameterised capabilities; resolve NEEDS_SPLIT cells; verify the required fields.",
    "VALID_TEMPLATE_DOMAIN": "Register the template cells with their presets; review the single-query cells by size.",
    "VALID_SMALL_DOMAIN": "Register the interchangeable cell; keep the aggregate as an existing-detection reuse.",
    "PARTLY_VALID": "Register the reviewed cells; split the NEEDS_SPLIT cells; leave the rest as individual queries until reviewed.",
    "MIXED_BUCKET": "Split the bucket by source and behaviour before registering anything from it.",
    "BLOCKED_BY_IDENTITY_MAPPING": "Obtain the GitHub login to email map, then register the reviewed cells.",
    "OPERATIONAL_OR_DASHBOARD": "Keep as an operational view; do not use in insider cases.",
    "MISCLASSIFIED_OR_UNRESOLVED": "Add the missing intents to the policy (monitor health, telemetry inventory, identity lookup) and re-plan.",
    "CONTEXT_NOT_A_DETECTION": "Keep as case context; never alert; require case authorization.",
}


def _litkey(q: str) -> str:
    lits = sorted(x for x in P.predicate_profile(q)["literals"] if "@" not in x and len(x) < 60)
    return hashlib.sha256("|".join(lits).encode()).hexdigest()[:6]


def variant_kinds(cell: dict, plans: dict[str, dict], intent: str, reviewer_as: str | None) -> dict:
    prim = Counter(plans[m]["primary"] for m in cell["queries"])
    src = set(cell["signature"]["source"])
    kinds = []
    if (reviewer_as or "").startswith("ops.") or src & OPERATIONAL_SOURCES or intent == "source_health" or prim.get("DASHBOARD", 0) * 2 >= cell["size"]:
        kinds.append("OPERATIONAL")
    proactive = cell["signature"]["shape"] == "AGGREGATE_THRESHOLD" or any(prim.get(d) for d in PROACTIVE_DESTS)
    if proactive and cell["subjectBound"] * 2 < cell["size"]:
        kinds.append("PROACTIVE")
    if any(prim.get(d) for d in INVESTIGATIVE_DESTS) or cell["subjectBound"] or cell["parameterized"] or not kinds:
        kinds.append("INVESTIGATIVE")
    guard = None
    if "PROACTIVE" not in kinds:
        guard = "INVESTIGATION_CONTEXT_ONLY: a listing or subject lookup; converting it to an alert would raise ordinary activity"
    elif "INVESTIGATIVE" in kinds:
        guard = "CANDIDATE_ONLY: serves both; the alert form needs its own threshold, rule-fit check and backtest"
    return {"kinds": kinds, "alertingGuard": guard}


def _variant(cap: dict, cell: dict, plans: dict[str, dict], canon: dict[str, dict], ledger: dict[str, dict], rev_cell: dict | None) -> dict:
    ids = cell["queries"]
    rank = lambda m: (not plans[m]["reviewed"], plans[m]["validation"]["validationStatus"] != "READY_FOR_REVIEW", plans[m]["cost"]["points"],
                      -int(canon[m].get("dashboard_count") or 0), m)
    rep = sorted(ids, key=rank)[0]
    rep_lit = _litkey(canon[rep]["query"])
    skel_of = {m: g[0] for gi in cell["exactGroups"] for g in [gi] for m in gi}
    impls = []
    for m in sorted(ids, key=rank):
        lk = _litkey(canon[m]["query"])
        role = "REPRESENTATIVE" if m == rep else "EQUIVALENT" if (lk == rep_lit and skel_of.get(m) == skel_of.get(rep)) else "PRESET" if lk != rep_lit else "VARIANT"
        impls.append({"canonicalId": m, "role": role, "presetKey": lk, "primary": plans[m]["primary"], "validation": plans[m]["validation"]["validationStatus"]})
    an = ledger[rep]["analysis"]
    ctx = an.get("fieldContext") or {}
    req = sorted(x for x, c in ctx.items() if "filter" in c and x.lower() not in HOST_FIELDS)[:8]
    params = list((rev_cell or {}).get("parameters") or ["time_range"] + (["actor"] if cell["subjectBound"] or cell["parameterized"] else []))
    kinds = variant_kinds(cell, plans, cap["intent"], (rev_cell or {}).get("as"))
    return {"variantId": cell["cellId"], "name": (rev_cell or {}).get("as"), "queryCount": cell["size"], "cohesion": cell["cohesion"], "signature": cell["signature"],
            "variation": cell["variation"], "thresholdVariants": cell["thresholdVariants"], "representative": rep, "implementations": impls,
            "presetCount": len({i["presetKey"] for i in impls}), "exactGroups": [g for g in cell["exactGroups"] if len(g) > 1], "parameters": params, "requiredFields": req, "fieldVerification": plans[rep]["fieldVerification"],
            "cost": plans[rep]["cost"]["class"], "requiresSubject": bool(cell["subjectBound"] or cell["parameterized"] or "actor" in params),
            **kinds, "interchangeable": cell["interchangeable"],
            "review": {"decision": rev_cell["decision"], "note": rev_cell.get("note"), "confidence": rev_cell.get("confidence"), "level": "ENGINEERING_REVIEWED"} if rev_cell
            else {"decision": "NOT_REVIEWED", "note": None, "confidence": None, "level": cell["interchangeable"]["label"]}}


def build_registry(catalog: dict, plans: dict[str, dict], canon: dict[str, dict], ledger: dict[str, dict], policy: dict, cmap: dict | None,
                   review: dict | None, liveness: dict | None, as_of: str | None, mobile: dict | None = None) -> dict:
    inv_types: dict[str, list[str]] = defaultdict(list)
    for t, spec in policy["investigationTypes"].items():
        for it in spec["initialIntents"]:
            inv_types[it].append(t)
        for ex in spec.get("expansion", []):
            for it in ex["intents"]:
                if t not in inv_types[it]:
                    inv_types[it].append(t)
    mod_by_bucket: dict[str, list[dict]] = defaultdict(list)
    for r in (cmap or {}).get("capabilities", []):
        if r.get("derivedCapability"):
            mod_by_bucket[r["derivedCapability"]].append(r)
    feeds_live = (liveness or {}).get("feeds", {})
    out, seen = [], set()
    for c in catalog["capabilities"]:
        capid = c["capabilityId"]
        rev_b = ((review or {}).get("buckets") or {}).get(capid)
        cells = cluster_capability(capid, c["members"], canon, ledger, plans)
        variants = []
        for cell in cells:
            rc = ((rev_b or {}).get("cells") or {}).get(cell["cellId"].split("#")[1])
            variants.append(_variant(c, cell, plans, canon, ledger, rc))
            seen.update(cell["queries"])
        prim = Counter(plans[m]["primary"] for m in c["members"])
        order = policy.get("primaryDestinationOrder") or []
        ranked = sorted(prim.items(), key=lambda kv: (-kv[1], order.index(kv[0]) if kv[0] in order else 99))
        real = [d for d, _ in ranked if d not in ("MERGE", "RETIRE", "NEEDS_VALIDATION")] or [d for d, _ in ranked]
        kinds_n = Counter(k for v in variants for k in v["kinds"])
        feeds = sorted({f for v in variants for fs in v["signature"]["source"].values() for f in fs})
        rep = c["representatives"][0] if c["representatives"] else c["members"][0]
        lat = (plans[rep]["timing"].get("latency") or {})
        fresh = None
        if lat:
            sm = lat["summary"]
            fresh = {"feed": lat["feed"], "scope": lat["scope"], "minSec": sm["minSec"], "p99UpperSec": sm["p99"][1] if sm["p99"] else None, "maxUpperSec": sm["maxSecUpper"],
                     "measuredOn": (lat.get("freshness") or {}).get("measuredOn"), "status": (lat.get("freshness") or {}).get("status"),
                     "rule": "event time, lookback at least the maximum lag plus the run interval; real-time alerting is not supported on a delayed feed"}
        cov_monitors = Counter(l["monitor"] for m in c["members"] for l in plans[m].get("monitorLeads", []))
        mods = mod_by_bucket.get(capid, [])
        ev = Counter(plans[m]["evidenceLevel"] for m in c["members"])
        backed = sum(n for k, n in ev.items() if k != "INFERRED")
        rungs = Counter()
        for m in c["members"]:
            for k, v in plans[m]["validation"]["reached"].items():
                rungs[k] += int(bool(v))
        coh = sum(v["queryCount"] for v in variants if v["cohesion"] == "COHESIVE")
        resolved = c["family"] not in ("unknown", "Other")
        nxt = NEXT_BY_VERDICT.get((rev_b or {}).get("verdict"), None) or (
            "Resolve the source selector (schema discovery) before any use." if not resolved else
            "Review the cohesive cells first, largest first." if coh else "Leave as individual queries: no cell groups more than one query with confidence.")
        deps = list(c["dependencies"]) + PREREQUISITES.get(c["family"].lower().split("/")[0].split()[0], []) + (PREREQUISITES["hr_context"] if c["intent"] == "hr_context" else [])
        out.append({
            "capabilityId": capid, "name": f"{c['family']}: {c['intent'].replace('_', ' ')}", "purpose": (rev_b or {}).get("purpose") or INTENT_PURPOSE.get(c["intent"], ""),
            "family": c["family"], "intent": c["intent"], "sourceResolved": resolved,
            "kinds": {"primary": "OPERATIONAL" if (rev_b or {}).get("verdict") == "OPERATIONAL_OR_DASHBOARD" else (kinds_n.most_common(1)[0][0] if kinds_n else "INVESTIGATIVE"),
                      "variantCounts": dict(kinds_n)},
            "relatedCanonicalIds": sorted(c["members"]), "queryCount": len(c["members"]), "variantCount": len(variants),
            "destinations": {"primary": real[0], "secondary": real[1:3], "counts": dict(prim)},
            "requiredTelemetry": {"feeds": feeds, "liveness": {f: ("LIVE" if (feeds_live.get(f) or {}).get("events") else "NO_ROWS_24H" if f in feeds_live else "UNMEASURED") for f in feeds}},
            "requiredVerifiedFields": {"fieldStatus": c["fieldStatus"], "byVariant": "see variants[].requiredFields"},
            "investigationTypes": sorted(inv_types.get(c["intent"], [])),
            "existingCoverage": {"monitorsFromModules": sorted({m["name"] for r in mods for m in r["monitors"]}), "monitorLeadsFromQueries": dict(cov_monitors.most_common(5)),
                                 "queriesWithReuseDestination": prim.get("EXISTING_DETECTION_REUSE", 0) + prim.get("EXISTING_DETECTION_TUNE", 0),
                                 "registryModules": [r["capabilityId"] for r in mods]},
            "dependencies": deps, "requiresAuthorization": c["requiresAuthorization"], "sourceFreshness": fresh, "costClass": c["costClass"],
            "evidenceConfidence": {"byLevel": dict(ev), "evidenceBacked": backed, "inferred": len(c["members"]) - backed},
            "validation": {"status": "SAMPLE_REVIEWED" if rev_b else "DETERMINISTIC_CLASSIFICATION", "rungCounts": dict(rungs),
                           "sampleVerdict": (rev_b or {}).get("verdict"), "sampleDifferences": (rev_b or {}).get("differences"), "sampleRemaining": (rev_b or {}).get("remaining")},
            "recommendedNextAction": nxt, "variants": variants})
    allq = {cid for cid, p in plans.items() if p["kind"] != "FILTER_EXPR"}
    cands = candidate_improvements(mobile) if mobile else []
    return {"schema": REGISTRY_SCHEMA, "signatureVersion": SIGNATURE_VERSION, "asOf": as_of, "policySha": catalog.get("policySha"),
            "idStability": {"bucketIds": "family.intent, derived from the policy keyword rules (policySha); they change when the rules change",
                            "variantIds": "bucketId#hash of (source, actions, shape, grouping, sensitivity[, filter fields]); stable while signatureVersion is unchanged",
                            "moduleIds": "CAP-<module registry id>, stable"},
            "authorization": AUTHORIZATION, "tenantQueriesExecuted": 0, "capabilities": out, "candidateImprovements": cands,
            "fragments": {"note": "filter expressions: pieces of a query, not standalone queries; kept in the library, not registered as capabilities",
                          "canonicalIds": sorted(cid for cid, p in plans.items() if p["kind"] == "FILTER_EXPR")},
            "coverage": {"canonicalIds": len(plans), "queriesRegistered": len(seen), "fragments": len(plans) - len(allq),
                         "accountedFor": len(seen) + len(plans) - len(allq), "unaccounted": sorted(allq - seen)[:20]},
            "labels": {"cohesion": "COHESIVE/MIXED/HETEROGENEOUS is INFERRED from text signatures; review decisions are ENGINEERING_REVIEWED on the sample only"}}


def registry_summary(reg: dict) -> dict:
    caps = reg["capabilities"]
    vs = [v for c in caps for v in c["variants"]]
    multi = [v for v in vs if v["queryCount"] > 1]
    rev = Counter(v["review"]["decision"] for v in vs)
    return {"capabilities": len(caps), "variants": len(vs), "queries": sum(c["queryCount"] for c in caps),
            "variantsByCohesion": dict(Counter(v["cohesion"] for v in vs)), "queriesByCohesion": {k: sum(v["queryCount"] for v in vs if v["cohesion"] == k) for k in ("SINGLE", "COHESIVE", "MIXED", "HETEROGENEOUS")},
            "multiQueryVariants": len(multi), "reviewDecisions": dict(rev), "sampleReviewedCapabilities": sum(1 for c in caps if c["validation"]["status"] == "SAMPLE_REVIEWED"),
            "kinds": dict(Counter(c["kinds"]["primary"] for c in caps)), "unresolvedSource": sum(1 for c in caps if not c["sourceResolved"]),
            "coverage": reg["coverage"]}


def check_review(review: dict, reg: dict) -> list[str]:
    """Every cell a reviewer names must exist in its bucket; a stale review is reported, never silently ignored."""
    errs = []
    caps = {c["capabilityId"]: c for c in reg["capabilities"]}
    for b, rb in review["buckets"].items():
        if b not in caps:
            errs.append(f"{b}: bucket not in registry")
            continue
        have = {v["variantId"].split("#")[1] for v in caps[b]["variants"]}
        errs += [f"{b}: cell {c} not found" for c in rb.get("cells", {}) if c not in have]
    return errs


# ----- CLI -----------------------------------------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("build")
    p.add_argument("--package", required=True, help="the module registry package folder (modules.json, module_bindings.json)")
    p.add_argument("--monitors-file", required=True, help="SDL /scalyr/monitors text")
    p.add_argument("--monitors-index", help="dl_plan monitor inventory (adds feed families and rows); optional")
    p.add_argument("--plan-work", required=True, help="dl_plan work folder (plan_ledger.jsonl)")
    p.add_argument("--catalog", required=True)
    p.add_argument("--reviews")
    p.add_argument("--library", help="canonical_library.json: lets mobile modules narrow their query pool by text")
    p.add_argument("--out", required=True)
    p = sub.add_parser("registry", help="write the capability registry: buckets, behaviour-cell variants, kinds, coverage, validation")
    p.add_argument("library")
    p.add_argument("--ledger", required=True, help="the dl_library.py batch work folder")
    p.add_argument("--plan-work", required=True, help="dl_plan work folder")
    p.add_argument("--catalog", required=True, help="dl_plan capability_catalog.json")
    p.add_argument("--policy")
    p.add_argument("--capmap", help="capability_map.json (registry modules and monitors)")
    p.add_argument("--review", help="capability_review.json: reviewer decisions on a sample")
    p.add_argument("--liveness")
    p.add_argument("--mobile-pilot", help="mobile pilot JSON {monitors: [{monitor, actorField, decision: DEDUP|REUSE, rows, actors, episodes, linkedCapabilities}]}: records the candidate improvements, never deploys them")
    p.add_argument("--as-of")
    p.add_argument("--out", required=True)
    p = sub.add_parser("trace")
    p.add_argument("map")
    p.add_argument("key")
    p = sub.add_parser("compare")
    p.add_argument("library")
    p.add_argument("canonical_id")
    p.add_argument("--monitors-file", required=True)
    p.add_argument("--monitor", action="append", required=True)
    p = sub.add_parser("episodes")
    p.add_argument("rows", help="JSON list of monitor-output rows (actor, firstTs, lastTs, apps, impersonation)")
    p.add_argument("--gap-min", type=float, default=120)
    p.add_argument("--non-human-app", action="append", default=[])
    p = sub.add_parser("probes", help="print the mobile overlap probes for the monitors you name; nothing runs")
    p.add_argument("--monitor", action="append", default=[], help="TAG=ACTOR_FIELD, repeatable")
    p.add_argument("--capmap", help="capability_map.json: take the monitors linked to mobile modules and their recorded actor fields")
    a = ap.parse_args(argv)
    if a.cmd == "probes":
        mons = parse_monitor_args(a.monitor) + (monitors_from_capmap(load_json(a.capmap)) if a.capmap else [])
        out = mobile_probes(mons)
        emit(out)
        return 0 if out["probes"] and not out["missingInputs"] else 1
    if a.cmd == "registry":
        lib = L.load_library(a.library)
        reg = build_registry(load_json(a.catalog), P.read_plans(a.plan_work), {c["canonical_id"]: c for c in lib["canonical"]}, L.read_ledger(a.ledger),
                             P.load_policy(a.policy), load_json(a.capmap) if a.capmap else None, load_json(a.review) if a.review else None,
                             P.load_liveness(a.liveness), a.as_of, load_json(a.mobile_pilot) if a.mobile_pilot else None)
        errs = check_review(load_json(a.review), reg) if a.review else []
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(reg, fh, indent=1)
        emit({"wrote": a.out, **registry_summary(reg), "reviewErrors": errs})
        return 1 if errs else 0
    if a.cmd == "trace":
        emit(trace(load_json(a.map), a.key))
        return 0
    if a.cmd == "episodes":
        emit(build_episodes(load_json(a.rows), a.gap_min * 60, set(a.non_human_app)))
        return 0
    if a.cmd == "compare":
        lib = L.load_library(a.library)
        q = next(c for c in lib["canonical"] if c["canonical_id"] == a.canonical_id)["query"]
        defs = {m["name"]: m for m in parse_monitor_file(L._read_text(a.monitors_file))}
        emit([compare_query_to_monitor(q, defs[n]) for n in a.monitor if n in defs])
        return 0
    pkg = a.package
    mods = load_json(os.path.join(pkg, "modules.json"))
    mods = mods if isinstance(mods, list) else mods.get("modules", [])
    bindings = load_json(os.path.join(pkg, "module_bindings.json"))
    monitors = parse_monitor_file(L._read_text(a.monitors_file))
    if a.monitors_index:
        inv = {m["name"]: m for m in load_json(a.monitors_index)["monitors"]}
        for m in monitors:
            m["families"] = (inv.get(m["name"]) or {}).get("families", [])
            m["rowsEmitted24h"] = (inv.get(m["name"]) or {}).get("rowsEmitted24h")
    plans = P.read_plans(a.plan_work)
    texts = {c["canonical_id"]: c["query"] for c in L.load_library(a.library)["canonical"]} if a.library else None
    cmap = build_map(mods, bindings, [{k: v for k, v in m.items() if k != "query"} for m in monitors], plans, load_json(a.catalog),
                     P.load_reviews(a.reviews), hashlib.sha256(open(os.path.join(pkg, "modules.json"), "rb").read()).hexdigest(), texts)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(cmap, fh, indent=1)
    emit({"wrote": a.out, "modules": len(cmap["capabilities"]), "withMonitor": sum(1 for r in cmap["capabilities"] if r["monitors"]),
          "noMonitorLinked": sum(1 for r in cmap["capabilities"] if not r["monitors"]), "unboundMonitors": len(cmap["unboundMonitors"]),
          "bindingsMatchModules": cmap["sources"]["bindingsRegistrySha"] == cmap["sources"]["modulesSha"]})
    return 0


if __name__ == "__main__":
    sys.exit(main())
