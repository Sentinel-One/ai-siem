#!/usr/bin/env python3
"""Enrich a Google Workspace sensitive-download detection into one investigation record.

Offline and stdlib-only. Tenant I/O stays outside: `queries` emits the read-only steps to run through the
SentinelOne tools, the caller saves their results as an evidence bundle, and `enrich` turns detection row plus
bundle into a `dl-enriched-investigation/1` record that Hyperautomation or SOC alerting can consume. Source anchors,
lookup tables and field names come from the tenant's discovered schema through the private --binding file; a step whose
source or fields were not discovered is skipped with the reason.

  dl_enrich_gws.py queries  --user EMAIL --start ISO --end ISO --binding B.json [--policy P]
  dl_enrich_gws.py enrich   --event E.json --evidence V.json [--auth A.json] [--now ISO] [--include-identifiers]
  dl_enrich_gws.py replay   --fixtures DIR
  dl_enrich_gws.py validate-record --record R.json
  dl_enrich_gws.py validate-mappings
  dl_enrich_gws.py subject-key --user EMAIL

Rules the record enforces: a download is not exfiltration; collection, download, external share, transfer
attempt and confirmed transfer are separate evidence categories; departure status is context and is never a
signal; missing evidence is UNKNOWN or UNAVAILABLE, never zero; a priority is not a finding.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import sys

RECORD_SCHEMA = "dl-enriched-investigation/1"
EVIDENCE_SCHEMA = "dl-enrichment-evidence/1"
POLICY_SCHEMA = "dl-enrichment-risk-policy/1"
MAPPINGS_SCHEMA = "dl-enrichment-mappings/1"
ASSETS = Path(__file__).resolve().parents[1] / "assets"
DEFAULT_POLICY = ASSETS / "enrichment-risk-policy.json"
DEFAULT_MAPPINGS = ASSETS / "gws-enrichment-mappings.json"
DEFAULT_SPECS = ASSETS / "enrichment-specs.json"

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SAFE_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SAFE_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._:/-]*")
SAFE_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*")
SUPPORT = {"NATIVE", "LOOKUP", "COMPUTED", "EXTERNAL", "BLOCKED"}
SECTION_STATUS = {"AVAILABLE", "UNKNOWN", "UNAVAILABLE", "STALE", "BLOCKED", "AMBIGUOUS", "INSUFFICIENT_HISTORY"}
CONFIDENCE_ORDER = ["NONE", "LOW", "MEDIUM", "HIGH"]
PRIORITIES = ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH"]
# Keys that must never appear in a record: HR, directory and document-content fields
FORBIDDEN_KEYS = {"email", "email_addr", "manager", "manager_email", "hire_time", "hire_date", "given_name", "surname",
                  "location", "doc_title", "document_title", "employee_uid", "employee_id", "salary", "reason_for_departure",
                  "departure_date", "caseId", "case_id"}
DOES_NOT_SHOW = [
    "that any data left the company: a download is a retrieval, not a transfer",
    "that the same device that is associated with the user performed the download: Drive events carry no device id",
    "that a share or proxy request carried the downloaded documents: those follow-ons are tied to user and time only",
    "malicious intent: priority orders analyst attention and is not a finding",
]
SHOWS = [
    "which sensitive documents were retrieved through a browser, against a computed 30-day history where enough exists",
    "what the directory, workstation and MDM lookups hold for the user, with their freshness",
    "whether follow-on external sharing or proxy upload activity was observed for the same user and period",
]


class EnrichError(ValueError):
    pass


# ------------------------------------------------------------------ helpers
def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def parse_time(value):
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        n = float(value)
        for div in (1e9, 1e6, 1e3, 1):  # ns, us, ms, s epoch
            if n / div < 4.2e9 and n / div > 1e8:
                return datetime.fromtimestamp(n / div, tz=timezone.utc)
        return None
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def iso(t):
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def to_int(v):
    try:
        return None if v is None or v == "" else int(float(v))
    except (TypeError, ValueError):
        return None


def to_bool(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("true", "false"):
        return v.strip().lower() == "true"
    return None


def subject_key(email, salt=None):
    """Pseudonymous key: a hash prefix of the lower-cased email. Unsalted hashes can be reversed by dictionary."""
    return hashlib.sha256(f"{salt or ''}:{str(email).strip().lower()}".encode()).hexdigest()[:16]


def _min_conf(*vals):
    vals = [v for v in vals if v in CONFIDENCE_ORDER]
    return min(vals, key=CONFIDENCE_ORDER.index) if vals else "NONE"


def _ints_in(v):
    """Pull integers out of '[64500]', ['[64500]'], 64500, or a list of those."""
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return sorted({n for x in v for n in _ints_in(x)})
    return sorted({int(m) for m in re.findall(r"\d+", str(v))})


def _codes_in(v):
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return sorted({c for x in v for c in _codes_in(x)})
    return sorted(set(re.findall(r"\b[A-Z]{2}\b", str(v))))


def load_policy(path=None):
    p = _load(path or DEFAULT_POLICY)
    errs = validate_policy(p)
    if errs:
        raise EnrichError("policy invalid: " + "; ".join(errs))
    return p


# ------------------------------------------------------------------ validation of assets
def validate_policy(p):
    errs = []
    if p.get("schema") != POLICY_SCHEMA:
        errs.append(f"schema must be {POLICY_SCHEMA}")
    for k in ("sensitiveLabels", "baseline", "tiers", "freshness", "network", "weights", "levels", "departureModifier", "destinationReference"):
        if k not in p:
            errs.append(f"missing {k}")
    if errs:
        return errs
    if p.get("parametersValidated") is not False and not p.get("parametersValidatedEvidence"):
        errs.append("parametersValidated true needs parametersValidatedEvidence")
    need = {"SENSITIVE_COLLECTION", "VOLUME_ABOVE_BASELINE", "OFF_CORPORATE_NETWORK", "NO_MANAGED_DEVICE_ASSOCIATED",
            "EXTERNAL_SHARE_FOLLOWON", "UPLOAD_TO_NONAPPROVED_CLASS", "CONFIRMED_EXTERNAL_TRANSFER", "ROUTINE_HEAVY_USER"}
    if set(p["weights"]) != need:
        errs.append(f"weights must be exactly {sorted(need)}")
    if any(k for k in p["weights"] if re.search(r"depart|employ|notice|terminat|resign", k, re.I)):
        errs.append("departure or employment status must not be a weighted signal")
    lv = p["levels"]
    if not (0 < lv.get("LOW", 0) < lv.get("MEDIUM", 0) < lv.get("HIGH", 0)):
        errs.append("levels must satisfy 0 < LOW < MEDIUM < HIGH")
    if "emails" in json.dumps(p).lower() and EMAIL.search(json.dumps(p)):
        errs.append("policy must not contain addresses")
    dm = p["departureModifier"]
    if dm.get("mode") != "PRIORITY_ONLY":
        errs.append("departureModifier.mode must be PRIORITY_ONLY")
    if dm.get("maxLevelRaise") not in (0, 1):
        errs.append("departureModifier.maxLevelRaise must be 0 or 1")
    # Labels and hosts are written into query text as quoted literals.
    labels = p["sensitiveLabels"]
    if not isinstance(labels, list) or not all(isinstance(x, str) and SAFE_LABEL.fullmatch(x) for x in labels):
        errs.append("sensitiveLabels must be a list of plain labels (letters, digits, space, . _ : / -)")
    classes = (p["destinationReference"] or {}).get("classes") or {}
    hosts = [h for v in classes.values() for h in (v if isinstance(v, list) else [v])]
    if not all(isinstance(h, str) and SAFE_HOST.fullmatch(h) for h in hosts):
        errs.append("destinationReference.classes must hold host names only (letters, digits, . and -)")
    return errs


def validate_mappings(m, base_dir=None):
    errs = []
    if m.get("schema") != MAPPINGS_SCHEMA:
        errs.append(f"schema must be {MAPPINGS_SCHEMA}")
    vocab = set((m.get("vocab") or {}).get("support") or [])
    if vocab != SUPPORT:
        errs.append("vocab.support must be exactly " + ", ".join(sorted(SUPPORT)))
    seen = set()
    for i, e in enumerate(m.get("mappings") or []):
        w = e.get("id") or f"mappings[{i}]"
        if w in seen:
            errs.append(f"{w}: duplicate id")
        seen.add(w)
        if e.get("support") not in SUPPORT:
            errs.append(f"{w}: support must be one of {sorted(SUPPORT)}")
        ev = e.get("evidence") or {}
        st = ev.get("status")
        if st not in ("UNKNOWN", "REPORTED", "OBSERVED"):
            errs.append(f"{w}: evidence.status must be UNKNOWN, REPORTED or OBSERVED")
        elif st == "UNKNOWN":
            if ev.get("observedAt") or ev.get("ref"):
                errs.append(f"{w}: UNKNOWN evidence must not carry observedAt or ref")
        else:
            if not ev.get("observedAt") or not ev.get("ref"):
                errs.append(f"{w}: {st} evidence needs observedAt and ref")
        if e.get("support") == "NATIVE" and st != "OBSERVED" and not e.get("limit"):
            errs.append(f"{w}: NATIVE support not OBSERVED must state its limit (untested)")
        if e.get("support") in ("BLOCKED", "EXTERNAL") and not e.get("reason"):
            errs.append(f"{w}: BLOCKED and EXTERNAL need a reason")
        if e.get("support") == "LOOKUP" and not e.get("dataset"):
            errs.append(f"{w}: LOOKUP needs a dataset kind")
        if e.get("support") == "LOOKUP" and st == "OBSERVED" and not e.get("limit"):
            errs.append(f"{w}: LOOKUP must state its limit (owner, refresh and coverage are not production-ready)")
    blob = json.dumps(m)
    if EMAIL.search(blob):
        errs.append("mappings must not contain addresses")
    if re.search(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", blob, re.I):
        errs.append("mappings must not contain identifiers")
    if not any(d.get("role") == "PRIMARY" for d in m.get("baseDetections") or []):
        errs.append("a PRIMARY base detection is required")
    return errs


def mapping_ids(m):
    return {e["id"] for e in m.get("mappings") or []}


# ------------------------------------------------------------------ query builders
def _check_user(user):
    if not isinstance(user, str) or not SAFE_EMAIL.fullmatch(user):
        raise EnrichError("user must be a plain address with no quotes or spaces")
    return user.lower()


# <<name>> renders the tenant field; <<as:name>> renders an output column called name, aliased only when the tenant field differs
TOKEN = re.compile(r"<<(as:)?([A-Za-z0-9_.\-]+)>>")
SAFE_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]*$")
SAFE_TABLE = re.compile(r"^[A-Za-z0-9_.\-]+$")
TABLE_LABEL = {"identity": "identity", "workstation": "workstation", "mdm": "MDM"}
# Each event step reads one bound source. Its anchor and its field names come from the tenant's discovered schema.
SOURCE_USE = {"drive": "Drive download events", "acl": "Drive access-change events", "web": "web proxy requests"}


def _field_map(where, spec):
    fmap = spec.get("fieldMap") or {}
    if not isinstance(fmap, dict):
        raise EnrichError(f"binding {where}.fieldMap must be an object")
    for k, v in fmap.items():
        if not isinstance(v, str) or not SAFE_FIELD.match(v):
            raise EnrichError(f"binding {where}.fieldMap[{k!r}]: unsafe field name")
    return fmap


def _discovered(where, spec, key):
    vals = spec.get(key)
    if vals is None:
        return None
    if not isinstance(vals, list) or not all(isinstance(x, str) for x in vals):
        raise EnrichError(f"binding {where}.{key} must be a list of field names")
    return set(vals)


def _check_anchor(where, anchor):
    """An anchor is one PowerQuery predicate that selects the source. It must not start a pipeline or break out of the filter."""
    bad = (not isinstance(anchor, str) or not anchor.strip() or re.search(r"[|\n\r`\\]|//|/\*", anchor)
           or anchor.count("'") % 2 or anchor.count('"') % 2 or not _parens_balanced(anchor))
    if bad:
        raise EnrichError(f"binding {where}.anchor: unsafe predicate (no pipe, newline, backtick, backslash or comment; "
                          "quotes and parentheses must balance)")
    if re.search(r"<[^<>]*>", anchor):
        raise EnrichError(f"binding {where}.anchor still holds a placeholder: replace every <...> with the tenant's value")
    # Parenthesised so an `or` inside the anchor cannot absorb the step's own predicates.
    return f"({anchor.strip()})"


def _parens_balanced(text):
    depth = 0
    for ch in text:
        depth += (ch == "(") - (ch == ")")
        if depth < 0:
            return False
    return depth == 0


def _source(binding, name):
    """(bound source, reason). A source is bound when it has an anchor; its discovered field list gates every step that reads it."""
    spec = ((binding or {}).get("sources") or {}).get(name)
    where = f"sources.{name}"
    if spec is None or (isinstance(spec, dict) and not spec.get("anchor")):
        return None, f"source '{name}' ({SOURCE_USE[name]}) is not bound: binding.{where}.anchor is missing"
    if not isinstance(spec, dict):
        raise EnrichError(f"binding {where} must be an object with anchor, fields and fieldMap")
    src = {"name": name, "prefix": _check_anchor(where, spec["anchor"]), "fields": _discovered(where, spec, "fields"),
           "fieldMap": _field_map(where, spec), "kind": "source"}
    return src, None


def _table(binding, key):
    """(bound table, reason). A table bound by name only has no discovered columns, so its step is skipped."""
    spec = (binding or {}).get(key)
    label = TABLE_LABEL[key]
    if not spec:
        return None, f"no {label} table bound"
    if isinstance(spec, str):
        name, cols, fmap = spec, None, {}
    elif isinstance(spec, dict):
        name, cols, fmap = spec.get("name"), _discovered(key, spec, "columns"), _field_map(key, spec)
    else:
        raise EnrichError(f"binding {key} must be a table name or an object with name and columns")
    if not isinstance(name, str) or not SAFE_TABLE.match(name):
        raise EnrichError(f"binding {key}: unsafe table name")
    if cols is None:
        return None, f"{label} table is bound by name only: its columns were not discovered (bind {{name, columns}})"
    return {"name": key, "prefix": f"| dataset 'config://datatables/{name}'", "fields": cols, "fieldMap": fmap, "kind": "table"}, None


def _render(src, template):
    """(query, missing). A token renders as fieldMap.get(name, name); every rendered field must be in the discovered list."""
    names = list(dict.fromkeys(n for _, n in TOKEN.findall(template)))
    mapped = {n: src["fieldMap"].get(n, n) for n in names}
    missing = list(dict.fromkeys(mapped[n] for n in names if mapped[n] not in (src["fields"] or set())))
    if missing:
        return None, missing

    def sub(m):
        name, field = m.group(2), mapped[m.group(2)]
        return (name if field == name else f"{name}={field}") if m.group(1) else field
    return TOKEN.sub(sub, template), []


def build_queries(user, start, end, binding, policy):
    """Read-only steps, gated on discovery. Source anchors, lookup tables and field names come from a private binding:
    a step runs only when its source is bound and every field it reads was discovered on the tenant; otherwise it is skipped
    with the source and the missing fields named."""
    user = _check_user(user)
    s, e = parse_time(start), parse_time(end)
    if not s or not e or e <= s:
        raise EnrichError("start and end must be ISO times with end after start")
    lookback = int(policy["baseline"]["lookbackDays"])
    follow_end = e + timedelta(hours=24)
    labels = " ".join(f"'{x}'" for x in policy["sensitiveLabels"])
    steps = []

    def skipped(sid, why):
        steps.append({"id": sid, "tool": None, "skipped": True, "why": why})

    def pq(sid, bound, start_t, end_t, template, why):
        src, reason = bound
        if src is None:
            return skipped(sid, reason)
        query, missing = _render(src, template)
        if missing:
            what = f"source '{src['name']}'" if src["kind"] == "source" else f"{TABLE_LABEL[src['name']]} table"
            listed = "fields" if src["kind"] == "source" else "columns"
            return skipped(sid, f"{what}: {listed} not discovered on the tenant: {', '.join(missing)}")
        steps.append({"id": sid, "tool": "powerquery_run", "readOnly": True, "startTime": iso(start_t), "endTime": iso(end_t),
                      "query": f"{src['prefix']} {query}", "why": why})

    pq("identity", _table(binding, "identity"), s, e,
       f"| filter lower(<<email_addr>>) = '{user}' | columns employee_type=<<ldap_person.employee_type>>, "
       "<<as:account_status>>, has_uid=(<<ldap_person.employee_uid>> != null), "
       "has_manager=(<<ldap_person.manager.email_addr>> != null) | limit 3",
       "Account type and status only: hire date, location, names and manager address are not selected")
    pq("device", _table(binding, "workstation"), s, e,
       f"| filter lower(<<email>>) = '{user}' | columns agent_uuid=<<agent.uuid>>, endpoint_type=<<endpoint.type>>, "
       "endpoint_os=<<endpoint.os>> | limit 10", "Identity to workstation association; not the device that downloaded")
    pq("device_mgmt", _table(binding, "mdm"), s, e,
       f"| filter lower(<<owner.email_addr>>) = '{user}' | group devices=count() by <<as:is_managed>>, <<as:is_compliant>>",
       "MDM enrollment and compliance by owner")
    drive = _source(binding, "drive")
    sel = (f"<<id.applicationName>>='drive' <<event.name>>='download' <<actor.email>> in:anycase ('{user}')")
    browser = ("| let app=(<<actor.applicationInfo.applicationName>> || '') | let origin=(<<event.originating_app_id>> || '') "
               "| filter app='' | filter origin=''")
    pq("classification", drive, s, e,
       f"{sel} {browser} | group downloads=count(), docs=estimate_distinct(<<event.doc_id>>) by label=<<classificationLabel>>",
       "Label mix of this user's browser downloads in the window, same selector as the detection")
    pq("baseline", drive, s - timedelta(days=lookback), s,
       f"{sel} <<classificationLabel>> in:anycase ({labels}) {browser} "
       "| group docs=estimate_distinct(<<event.doc_id>>) by day=strftime(timestamp, '%Y-%m-%d') | sort day",
       f"Daily distinct sensitive browser documents for the {lookback} days before the window")
    pq("external_share", _source(binding, "acl"), s, follow_end,
       f"<<event.type>>='acl_change' <<event.name>>='change_user_access' <<actor.email>> in:anycase ('{user}') <<event.target_user>>=* "
       "| parse \"@$adom$\" from <<actor.email>> | parse \"@$tdom$\" from <<event.target_user>> | filter tdom != adom "
       "| group shares=count(), docs=estimate_distinct(<<event.doc_id>>), target_domains=estimate_distinct(tdom)",
       "The external share detection narrowed to one user: external-domain access grants, not opens")
    hosts = sorted({h for v in policy["destinationReference"]["classes"].values() for h in v})
    hostfilter = " or ".join(f"<<dst_endpoint.hostname>> contains '{h}'" for h in hosts)
    pq("web_upload", _source(binding, "web"), s, follow_end,
       f"<<http_request.http_method>> in ('POST','PUT') <<actor.user.email_addr>> in:anycase ('{user}') | filter {hostfilter} "
       "| group uploads=count(), req_bytes=sum(number(<<http_request.length>>)) by hostname=<<dst_endpoint.hostname>> "
       "| sort -req_bytes | limit 25",
       "The proxy upload hunt narrowed to one user and to the reference destination list, so a match is never lost below a "
       "top-N cut. Exact host matching is redone offline")
    steps.append({"id": "related_alerts", "tool": "uam_list_alerts", "readOnly": True,
                  "params": {"startTime": iso(s - timedelta(days=7)), "endTime": iso(follow_end), "first": 50},
                  "why": "Alerts in the surrounding period; keep those whose asset or user matches the subject. A related alert is a lead"})
    return {"schema": "dl-enrichment-queries/1", "window": {"start": iso(s), "end": iso(e)}, "followOnEnd": iso(follow_end), "steps": steps,
            "bundleSchema": EVIDENCE_SCHEMA,
            "bundleShape": "{schema, collectedAt, <stepId>: {status: OK|EMPTY|ERROR|SKIPPED, rows: [...], observedAt, lookupAsOf}}"}


# ------------------------------------------------------------------ section builders
def _step(bundle, name):
    s = (bundle or {}).get(name)
    return s if isinstance(s, dict) else None


def _unavailable(name, reason, mid, support):
    return {"status": "UNAVAILABLE", "support": support, "reason": reason, "mapping": mid, "confidence": "NONE"}


def _fresh(step, now, key, policy):
    """Return (state, ageDays). state: FRESH, STALE, UNKNOWN (no refresh time recorded)."""
    as_of = parse_time((step or {}).get("lookupAsOf"))
    if as_of is None:
        return "UNKNOWN", None
    age = (now - as_of).total_seconds() / 86400
    return ("STALE" if age > policy["freshness"]["maxLookupAgeDays"][key] else "FRESH"), round(age, 2)


def build_identity(bundle, now, policy):
    st = _step(bundle, "identity")
    base = {"support": "LOOKUP", "mapping": "identity.account_type"}
    if not st or st.get("status") in ("ERROR", "SKIPPED"):
        return _unavailable("identity", (st or {}).get("error") or "identity step not collected", "identity.account_type", "LOOKUP") | {"accountClass": "UNKNOWN"}
    rows = st.get("rows") or []
    if not rows:
        return base | {"status": "UNKNOWN", "reason": "NO_DIRECTORY_MATCH", "accountClass": "UNKNOWN", "confidence": "NONE", "aliasResolution": "UNRESOLVED"}
    if len(rows) > 1:
        return base | {"status": "AMBIGUOUS", "reason": f"{len(rows)} directory rows match: not treated as one identity", "accountClass": "UNKNOWN", "confidence": "NONE", "aliasResolution": "UNRESOLVED"}
    r = rows[0]
    etype = (r.get("employee_type") or "").upper() or None
    klass = {"EMPLOYEE": "PERSON", "CONTINGENT": "PERSON", "SERVICE": "SERVICE", "ADMIN": "ADMIN"}.get(etype, "UNKNOWN")
    state, age = _fresh(st, now, "identity", policy)
    out = base | {"status": "STALE" if state == "STALE" else "AVAILABLE", "employeeType": etype or "UNKNOWN", "accountClass": klass,
                  "accountStatus": r.get("account_status") or "UNKNOWN", "hasEmployeeUid": to_bool(r.get("has_uid")),
                  "hasManagerOnRecord": to_bool(r.get("has_manager")), "aliasResolution": "SINGLE_EXACT_EMAIL_MATCH",
                  "freshness": {"state": state, "ageDays": age, "lookupAsOf": st.get("lookupAsOf")},
                  "observedAt": st.get("observedAt"), "source": st.get("queryRef") or "identity"}
    out["confidence"] = "NONE" if state == "STALE" else ("LOW" if state == "UNKNOWN" else "MEDIUM")
    return out


def build_device(bundle, now, policy):
    dev, mdm = _step(bundle, "device"), _step(bundle, "device_mgmt")
    out = {"support": "LOOKUP", "mapping": "device.agent_uuid", "downloadDeviceLinked": False,
           "linkNote": "Drive events carry no device id: these are devices associated with the user, not proof of which one downloaded"}
    usable = lambda s: s and s.get("status") not in ("ERROR", "SKIPPED")
    if not usable(dev) and not usable(mdm):
        return out | {"status": "UNAVAILABLE", "managedStatus": "UNKNOWN", "confidence": "NONE", "reason": "device steps not collected"}
    agents, mdm_rows, fresh_states = [], [], []
    if usable(dev):
        for r in dev.get("rows") or []:
            if r.get("agent_uuid"):
                agents.append({"agentId": r["agent_uuid"], "type": r.get("endpoint_type"), "os": r.get("endpoint_os")})
        fresh_states.append(_fresh(dev, now, "device", policy))
    if usable(mdm):
        for r in mdm.get("rows") or []:
            mdm_rows.append({"managed": to_bool(r.get("is_managed")), "compliant": to_bool(r.get("is_compliant")), "devices": to_int(r.get("devices")) or 0})
        fresh_states.append(_fresh(mdm, now, "deviceManagement", policy))
    stale = any(s == "STALE" for s, _ in fresh_states)
    unknown_fresh = any(s == "UNKNOWN" for s, _ in fresh_states)
    mdm_known = [r for r in mdm_rows if r["managed"] is not None]
    if any(r["managed"] is True for r in mdm_rows):
        status_ = "MDM_MANAGED"
    elif mdm_known and all(r["managed"] is False for r in mdm_known) and agents:
        status_ = "NOT_MDM_MANAGED_EDR_PRESENT"
    elif mdm_known and all(r["managed"] is False for r in mdm_known):
        status_ = "UNMANAGED_EVIDENCE"
    elif agents:
        status_ = "EDR_ONLY"
    else:
        status_ = "UNKNOWN"
    compliant = [r["compliant"] for r in mdm_rows if r["managed"] is True]
    out |= {"status": "STALE" if stale else ("AVAILABLE" if (agents or mdm_rows) else "UNKNOWN"),
            "managedStatus": status_, "associatedAgents": agents[:5], "associatedAgentCount": len(agents),
            "mdm": {"records": sum(r["devices"] for r in mdm_rows), "managed": sum(r["devices"] for r in mdm_rows if r["managed"] is True),
                    "notManaged": sum(r["devices"] for r in mdm_rows if r["managed"] is False),
                    "managedUnknown": sum(r["devices"] for r in mdm_rows if r["managed"] is None),
                    "compliantManaged": sum(r["devices"] for r in mdm_rows if r["managed"] is True and r["compliant"] is True)} if usable(mdm) else None,
            "freshness": {"states": [s for s, _ in fresh_states], "ageDays": [a for _, a in fresh_states]},
            "notMdmManagedMeans": "not enrolled in this MDM, which is not proof the company does not manage the device",
            "observedAt": (dev or mdm or {}).get("observedAt")}
    if not agents and not mdm_rows:
        out["reason"] = "NO_DEVICE_RECORD_FOR_USER"
    out["confidence"] = "NONE" if stale or out["status"] == "UNKNOWN" else ("LOW" if unknown_fresh else "MEDIUM")
    return out


def build_activity(event):
    asns, countries = _ints_in(event.get("asns")), _codes_in(event.get("countries"))
    return {"support": "NATIVE", "mapping": "gws.actor", "status": "AVAILABLE", "channel": "browser",
            "downloads": to_int(event.get("downloads")), "distinctDocuments": to_int(event.get("docs")),
            "ownerCount": to_int(event.get("owners")),
            "network": {"asns": asns, "countries": countries,
                        "status": "AVAILABLE" if asns or countries else "UNKNOWN",
                        "note": "egress network only; the corporate proxy list is unconfirmed" if not asns else "egress network only"},
            "confidence": "HIGH"}


def build_classification(event, bundle, policy):
    docs, others, own, hc = (to_int(event.get(k)) for k in ("docs", "others_docs", "own_docs", "hc_docs"))
    out = {"support": "NATIVE", "mapping": "gws.label", "status": "AVAILABLE", "sensitiveLabels": policy["sensitiveLabels"],
           "sensitiveDocuments": docs, "othersOwnedSensitive": others, "ownOwnedSensitive": own, "highlyConfidentialDocuments": hc,
           "confidence": "HIGH",
           "labelLimit": "unlabelled documents are not low sensitivity; label is as of event time",
           "customerDataClass": {"status": "UNAVAILABLE", "support": "EXTERNAL", "mapping": "classification.customer_data"}}
    st = _step(bundle, "classification")
    if st and st.get("status") == "OK":
        mix = {}
        for r in st.get("rows") or []:
            k = str(r.get("label") or "unknown")
            mix[k] = mix.get(k, 0) + (to_int(r.get("docs")) or 0)
        total = sum(mix.values())
        unl = sum(v for k, v in mix.items() if k.lower() in ("unknown", "none", ""))
        out["labelMix"] = mix
        out["unlabelledShare"] = round(unl / total, 2) if total else None
        out["sensitiveShareOfLabelled"] = round(sum(v for k, v in mix.items() if k in policy["sensitiveLabels"]) / total, 2) if total else None
    else:
        out["labelMix"] = None
        out["labelMixStatus"] = "UNAVAILABLE"
    return out


def build_baseline(event, bundle, policy):
    b = policy["baseline"]
    st = _step(bundle, "baseline")
    base = {"support": "COMPUTED", "mapping": "behavior.baseline", "peerBaseline": {"status": "BLOCKED", "mapping": "behavior.peer_baseline"},
            "uebaTable": {"status": "BLOCKED", "mapping": "behavior.ueba_baseline", "reason": "no populated baseline table is bound"}}
    if not st or st.get("status") in ("ERROR", "SKIPPED"):
        return base | {"status": "UNAVAILABLE", "reason": (st or {}).get("error") or "baseline step not collected", "confidence": "NONE", "volumeAboveBaseline": None}
    days = [to_int(r.get("docs")) for r in (st.get("rows") or []) if (to_int(r.get("docs")) or 0) > 0]
    docs = to_int(event.get("docs"))
    w = parse_time(event.get("windowEnd")) - parse_time(event.get("windowStart"))
    window_days = max(w.total_seconds() / 86400, 1.0)
    rate = (docs / window_days) if docs is not None else None
    met = len(days) >= b["minActiveDays"]
    out = base | {"lookbackDays": b["lookbackDays"], "activeDays": len(days), "minActiveDays": b["minActiveDays"], "minHistoryMet": met,
                  "windowSensitiveDocsPerDay": round(rate, 2) if rate is not None else None}
    if not days or not met:
        return out | {"status": "INSUFFICIENT_HISTORY", "volumeAboveBaseline": None, "confidence": "LOW",
                      "note": "fewer active days than the policy minimum: no deviation claim is made in either direction"}
    days_sorted = sorted(days)
    p50 = statistics.median(days_sorted)
    p95 = days_sorted[min(len(days_sorted) - 1, int(round(0.95 * (len(days_sorted) - 1))))]
    ratio = round(rate / p50, 2) if rate is not None and p50 else None
    above = bool(rate is not None and rate > max(b["spikeRatio"] * p50, p95) and rate >= policy["tiers"]["sensitiveDocs"])
    routine = bool(ratio is not None and p50 >= policy["tiers"]["sensitiveDocs"] and ratio <= b["routineHeavyRatio"])
    return out | {"status": "AVAILABLE", "p50": p50, "p95": p95, "max": max(days_sorted), "ratioToMedian": ratio,
                  "volumeAboveBaseline": above, "routineHeavyUser": routine, "confidence": "MEDIUM",
                  "observedAt": st.get("observedAt"), "peerComparison": "UNAVAILABLE"}


def _dest_class(host, policy):
    h = (host or "").lower().rstrip(".")
    for klass, hosts in policy["destinationReference"]["classes"].items():
        if any(h == d or h.endswith("." + d) for d in hosts):
            return klass
    return "UNCLASSIFIED"


def build_follow_on(bundle, policy):
    out = {}
    sh = _step(bundle, "external_share")
    if not sh or sh.get("status") in ("ERROR", "SKIPPED"):
        out["external_share"] = {"status": "UNAVAILABLE", "reason": (sh or {}).get("error") or "step not collected", "support": "NATIVE", "mapping": "destination.share_followon"}
    else:
        r = (sh.get("rows") or [{}])[0] if sh.get("rows") else {}
        n = to_int(r.get("shares")) or 0
        docs = to_int(r.get("docs")) or 0
        out["external_share"] = {"status": "OBSERVED" if n else "NOT_OBSERVED_IN_PERIOD", "support": "NATIVE", "mapping": "destination.share_followon",
                                 "shares": n, "documents": docs, "targetDomains": to_int(r.get("target_domains")) or 0,
                                 "meets": docs >= policy["tiers"]["externalShareDocs"],
                                 "linkage": "USER_AND_TIME_ONLY", "means": "access was granted to a different domain, not that anyone opened it",
                                 "coverage": "acl_change retention varies by tenant: absence is not proof"}
    up = _step(bundle, "web_upload")
    if not up or up.get("status") in ("ERROR", "SKIPPED"):
        out["transfer_attempt"] = {"status": "UNAVAILABLE", "reason": (up or {}).get("error") or "step not collected", "support": "NATIVE", "mapping": "destination.web_upload"}
    else:
        dests, firing = [], 0
        for r in up.get("rows") or []:
            k = _dest_class(r.get("hostname") or r.get("dst_endpoint.hostname"), policy)
            n = to_int(r.get("uploads")) or 0
            dests.append({"host": r.get("hostname") or r.get("dst_endpoint.hostname"), "uploads": n, "bytes": to_int(r.get("req_bytes")), "referenceClass": k})
            if k in policy["destinationReference"]["firingClasses"]:
                firing += n
        out["transfer_attempt"] = {"status": "OBSERVED" if dests else "NOT_OBSERVED_IN_PERIOD", "support": "NATIVE", "mapping": "destination.web_upload",
                                   "destinations": dests[:10], "requests": sum(d["uploads"] for d in dests), "requestsToFiringClasses": firing,
                                   "destinationApproval": "UNKNOWN: no approved-destination list; reference classes are an unreviewed public list",
                                   "linkage": "USER_AND_TIME_ONLY", "means": "the proxy saw a POST or PUT: an attempt, not proof of receipt or of content"}
    ct = (bundle or {}).get("confirmed_transfer")
    ok = isinstance(ct, dict) and ct.get("verified") is True and ct.get("ref") and parse_time(ct.get("observedAt"))
    out["confirmed_external_transfer"] = ({"status": "ESTABLISHED", "support": "BLOCKED", "mapping": "context.confirmed_transfer",
                                           "receipt": {"ref": ct["ref"], "observedAt": iso(parse_time(ct["observedAt"]))}} if ok else
                                          {"status": "NOT_ESTABLISHED", "support": "BLOCKED", "mapping": "context.confirmed_transfer",
                                           "reason": "no source carries a receipt linking these documents to an outside party"})
    return out


# ------------------------------------------------------------------ context: authorization and departure
def build_context(auth, key, now, spec_forbids):
    ctx = {"monitoredUser": {"status": "UNKNOWN", "reason": "no case authorization context supplied", "mapping": "context.monitored_user", "support": "BLOCKED"},
           "departure": {"status": "NOT_REQUESTED", "role": "CONTEXT_ONLY", "affectsSignals": False}}
    if not isinstance(auth, dict):
        return ctx, False
    m = ctx["monitoredUser"]
    exp = parse_time(auth.get("expiresAt"))
    bound = auth.get("subjectKey") or (subject_key(auth["subject"], auth.get("salt")) if auth.get("subject") else None)
    if not auth.get("caseId") or not exp:
        m.update(status="INVALID", reason="authorization needs a case reference and an expiry")
        return ctx, False
    m["caseRefHash"] = hashlib.sha256(str(auth["caseId"]).encode()).hexdigest()[:10]
    if exp <= now:
        m.update(status="EXPIRED", reason="authorization expired")
        return ctx, False
    if bound and bound != key:
        m.update(status="NOT_AUTHORIZED_FOR_SUBJECT", reason="authorization names a different subject")
        return ctx, False
    if not bound:
        m.update(status="UNKNOWN", reason="authorization does not name the subject")
        return ctx, False
    scopes = set(auth.get("scopes") or [])
    enrolled = (auth.get("monitoredUser") or {}).get("enrolled")
    if enrolled is True and "monitored_user" in scopes:
        m.update(status="AUTHORIZED_MONITORED", reason="case authorization names this subject as monitored", expiresAt=iso(exp), support="NATIVE")
    elif enrolled is False:
        m.update(status="NOT_MONITORED", reason="case authorization states the subject is not enrolled")
    else:
        m.update(status="UNKNOWN", reason="authorization does not state enrollment for the monitored scope")
    hr = bool(auth.get("hrData")) and "hr_data" in scopes
    dep = auth.get("departure")
    if hr and isinstance(dep, dict) and dep.get("status") in ("NOTICE", "DEPARTED", "ACTIVE", "LEAVE"):
        ctx["departure"] = {"status": dep["status"], "verified": dep.get("verified") is True, "ref": dep.get("ref"), "role": "CONTEXT_ONLY",
                            "affectsSignals": False, "note": "shown to the authorized case only; never a signal and never a finding"}
    elif auth.get("hrData") or dep:
        ctx["departure"] = {"status": "UNKNOWN", "role": "CONTEXT_ONLY", "affectsSignals": False, "reason": "hrData scope or departure context incomplete"}
    return ctx, m["status"] == "AUTHORIZED_MONITORED"


def spec_forbids_departure_priority(specs_path=None):
    """True while ENR-IDENTITY-HR marks employment and departure fields context-only: the validator then rejects TRIAGE_PRIORITY use."""
    try:
        specs = _load(specs_path or DEFAULT_SPECS)
    except (OSError, ValueError):
        return True  # cannot prove it is allowed
    for s in specs.get("specs") or []:
        if s.get("id") == "ENR-IDENTITY-HR":
            return any(f.get("contextOnly") is True for f in s.get("fields") or [])
    return True


# ------------------------------------------------------------------ risk assessment
def assess(sections, ev, ctx, policy, spec_forbids):
    W, tiers = policy["weights"], policy["tiers"]
    ident, dev, act, cls, base = (sections[k] for k in ("identity", "device", "activity", "classification", "baseline"))
    fired, notes, not_eval = [], [], []

    def fire(sid, why, depends, evidence_cat):
        fired.append({"signal": sid, "weight": W[sid], "why": why, "dependsOn": depends, "evidenceCategory": evidence_cat})

    docs = cls.get("sensitiveDocuments") or 0
    if docs >= tiers["sensitiveDocs"]:
        others = cls.get("othersOwnedSensitive") or 0
        fire("SENSITIVE_COLLECTION", f"{docs} distinct Confidential or Highly Confidential documents retrieved in the window"
             + (f", {others} owned by others" if others else ""), ["classification"], "collection")
    if base.get("volumeAboveBaseline") is True:
        fire("VOLUME_ABOVE_BASELINE", f"{base['windowSensitiveDocsPerDay']} documents per day against a 30-day median of {base['p50']} (p95 {base['p95']})", ["baseline"], "download")
    elif base.get("volumeAboveBaseline") is None:
        not_eval.append({"signal": "VOLUME_ABOVE_BASELINE", "reason": base.get("status")})
    proxies = set(policy["network"]["corporateProxyAsns"])
    asns = act["network"]["asns"]
    if not proxies:
        not_eval.append({"signal": "OFF_CORPORATE_NETWORK", "reason": "no confirmed corporate proxy ASN list"})
    elif not asns:
        not_eval.append({"signal": "OFF_CORPORATE_NETWORK", "reason": "no network data on the detection row"})
    elif set(asns) - proxies:
        fire("OFF_CORPORATE_NETWORK", f"egress ASN outside the configured corporate list: {sorted(set(asns) - proxies)}", ["activity"], "download")
    if dev.get("status") == "AVAILABLE" and dev.get("managedStatus") == "UNMANAGED_EVIDENCE":
        fire("NO_MANAGED_DEVICE_ASSOCIATED", "MDM records exist for the user and none is managed, and no EDR agent is associated", ["device"], "download")
    else:
        not_eval.append({"signal": "NO_MANAGED_DEVICE_ASSOCIATED", "reason": f"device status {dev.get('status')}, managed status {dev.get('managedStatus')}"})
    sh = ev.get("external_share", {})
    if sh.get("status") == "OBSERVED" and sh.get("meets"):
        fire("EXTERNAL_SHARE_FOLLOWON", f"{sh['documents']} documents shared to {sh['targetDomains']} other domain(s) by the same user in the period (user and time only)", ["external_share"], "external_share")
    ta = ev.get("transfer_attempt", {})
    if ta.get("status") == "OBSERVED" and (ta.get("requestsToFiringClasses") or 0) >= tiers["uploadRequests"]:
        fire("UPLOAD_TO_NONAPPROVED_CLASS", f"{ta['requestsToFiringClasses']} proxy upload request(s) to destination classes on the unreviewed reference list (attempt, user and time only)", ["transfer_attempt"], "transfer_attempt")
    if ev.get("confirmed_external_transfer", {}).get("status") == "ESTABLISHED":
        fire("CONFIRMED_EXTERNAL_TRANSFER", "verified receipt evidence on file", ["confirmed_external_transfer"], "confirmed_external_transfer")
    if base.get("routineHeavyUser") is True:
        fire("ROUTINE_HEAVY_USER", f"window volume is {base['ratioToMedian']}x the user's own daily median of {base['p50']}", ["baseline"], "download")

    score = sum(f["weight"] for f in fired)
    lv = policy["levels"]
    prio = "HIGH" if score >= lv["HIGH"] else "MEDIUM" if score >= lv["MEDIUM"] else "LOW" if score >= lv["LOW"] else "INFORMATIONAL"
    caps = []
    transfer_related = any(f["signal"] in ("EXTERNAL_SHARE_FOLLOWON", "UPLOAD_TO_NONAPPROVED_CLASS", "CONFIRMED_EXTERNAL_TRANSFER") for f in fired)
    if prio == "HIGH" and lv.get("highRequiresTransferEvidence") and not transfer_related:
        prio = "MEDIUM"
        caps.append({"cap": "HIGH_NEEDS_TRANSFER_RELATED_EVIDENCE", "note": "collection and download evidence alone cannot reach HIGH"})
    if ident.get("accountClass") == "SERVICE" and prio != "INFORMATIONAL":
        prio = "INFORMATIONAL"
        caps.append({"cap": "SERVICE_ACCOUNT", "note": "account is a service account: routine automation until shown otherwise"})
    only_mitigation = fired and all(f["weight"] <= 0 for f in fired)
    if only_mitigation:
        prio = "INFORMATIONAL"

    names = {f["signal"] for f in fired}
    scenarios = []
    if "SENSITIVE_COLLECTION" in names:
        scenarios.append("SENSITIVE_COLLECTION")
    if "VOLUME_ABOVE_BASELINE" in names:
        scenarios.append("UNUSUAL_VOLUME")
    if names & {"NO_MANAGED_DEVICE_ASSOCIATED", "OFF_CORPORATE_NETWORK"}:
        scenarios.append("OFF_CORPORATE_PATH_OR_UNMANAGED")
    if "SENSITIVE_COLLECTION" in names and names & {"EXTERNAL_SHARE_FOLLOWON", "UPLOAD_TO_NONAPPROVED_CLASS", "CONFIRMED_EXTERNAL_TRANSFER"}:
        scenarios.append("COLLECTION_FOLLOWED_BY_TRANSFER_EVIDENCE")
    if ctx["monitoredUser"]["status"] == "AUTHORIZED_MONITORED":
        scenarios.append("MONITORED_USER_ACTIVITY")
    if not (names - {"ROUTINE_HEAVY_USER"}) or ("ROUTINE_HEAVY_USER" in names and not (names & {"VOLUME_ABOVE_BASELINE", "EXTERNAL_SHARE_FOLLOWON", "UPLOAD_TO_NONAPPROVED_CLASS", "CONFIRMED_EXTERNAL_TRANSFER", "NO_MANAGED_DEVICE_ASSOCIATED", "OFF_CORPORATE_NETWORK"})):
        scenarios.append("NORMAL_CORPORATE_DOWNLOAD")

    # departure modifier: context only; stays blocked unless approval, verified authorized context and the spec all allow it
    dm = policy["departureModifier"]
    dep = ctx["departure"]
    blocked = []
    if not dm.get("enabled"):
        blocked.append("MODIFIER_DISABLED")
    else:
        ap = dm.get("approval") or {}
        if not (ap.get("approvedBy") and ap.get("approvedAt") and ap.get("ref")):
            blocked.append("APPROVAL_MISSING")
        if spec_forbids:
            blocked.append("POLICY_CONFLICT_SPEC_FORBIDS")
    if dep.get("status") in ("NOT_REQUESTED", "UNKNOWN") or not dep.get("verified"):
        blocked.append("NO_VERIFIED_AUTHORIZED_DEPARTURE_CONTEXT")
    if ctx["monitoredUser"]["status"] != "AUTHORIZED_MONITORED":
        blocked.append("SUBJECT_NOT_AUTHORIZED_MONITORED")
    behavioural = [f for f in fired if f["weight"] > 0 and f["signal"] != "SENSITIVE_COLLECTION"]
    if not behavioural:
        blocked.append("NO_SUSPICIOUS_BEHAVIOUR_TO_PRIORITIZE")
    if PRIORITIES.index(prio) < PRIORITIES.index(dm.get("requiresBaseLevelAtLeast", "MEDIUM")):
        blocked.append("BASE_PRIORITY_BELOW_MINIMUM")
    modifier = {"enabled": bool(dm.get("enabled")), "applied": False, "blockedBy": sorted(set(blocked)), "firesSignal": False,
                "note": "Departure status never fires a signal or creates a finding. When applied it only raises analyst-queue priority by one step."}
    if not blocked:
        raised = PRIORITIES[min(PRIORITIES.index(prio) + dm.get("maxLevelRaise", 1), len(PRIORITIES) - 1)]
        modifier |= {"applied": raised != prio, "priorityBefore": prio, "priorityAfter": raised}
        prio = raised
    if dm.get("enabled") and "POLICY_CONFLICT_SPEC_FORBIDS" in blocked:
        notes.append("POLICY_CONFLICT_SPEC_FORBIDS: the policy enables the departure modifier but ENR-IDENTITY-HR marks departure fields context-only. Approval and a spec amendment are required before it can apply.")

    conf_inputs = [sections[d]["confidence"] for f in fired for d in f["dependsOn"] if d in sections and "confidence" in sections[d]]
    return {"assessment": "PRIORITIZATION_ONLY_NOT_A_FINDING", "priority": prio, "score": score, "signals": fired, "signalsNotEvaluated": not_eval,
            "capsApplied": caps, "scenarios": scenarios, "departureModifier": modifier,
            "confidence": _min_conf(*conf_inputs) if conf_inputs else "NONE",
            "parametersValidated": bool(policy.get("parametersValidated")), "notes": notes,
            "disposition": "PENDING_ANALYST_DISPOSITION"}


# ------------------------------------------------------------------ enrich
def enrich(event, bundle, policy, auth=None, now=None, include_identifiers=False, salt=None, mappings=None, specs_path=None):
    now = now or datetime.now(timezone.utc)
    user = _check_user(event.get("user") or "")
    ws, we = parse_time(event.get("windowStart")), parse_time(event.get("windowEnd"))
    if not ws or not we or we <= ws:
        raise EnrichError("event needs windowStart and windowEnd (ISO) with end after start")
    key = subject_key(user, salt)
    ev_in = bundle or {}
    if ev_in.get("schema") not in (None, EVIDENCE_SCHEMA):
        raise EnrichError(f"evidence schema must be {EVIDENCE_SCHEMA}")
    sections = {
        "identity": build_identity(ev_in, now, policy),
        "device": build_device(ev_in, now, policy),
        "activity": build_activity(event),
        "classification": build_classification(event, ev_in, policy),
        "baseline": build_baseline(event | {"windowStart": iso(ws), "windowEnd": iso(we)}, ev_in, policy),
    }
    follow = build_follow_on(ev_in, policy)
    ctx, _ = build_context(auth, key, now, True)
    forbids = spec_forbids_departure_priority(specs_path)
    evidence = {
        "collection": {"status": "OBSERVED" if (sections["classification"]["sensitiveDocuments"] or 0) >= policy["tiers"]["sensitiveDocs"] else "BELOW_THRESHOLD",
                       "sensitiveDocuments": sections["classification"]["sensitiveDocuments"], "othersOwned": sections["classification"]["othersOwnedSensitive"],
                       "highlyConfidential": sections["classification"]["highlyConfidentialDocuments"]},
        "download": {"status": "OBSERVED", "downloads": sections["activity"]["downloads"], "channel": "browser"},
        **follow,
    }
    risk = assess(sections, evidence, ctx, policy, forbids)
    gaps = []
    for name, sec in sections.items():
        if sec.get("status") in ("UNKNOWN", "UNAVAILABLE", "STALE", "INSUFFICIENT_HISTORY", "AMBIGUOUS", "BLOCKED"):
            gaps.append({"section": name, "status": sec["status"], "reason": sec.get("reason") or sec.get("note")})
    for name in ("external_share", "transfer_attempt"):
        if evidence[name]["status"] == "UNAVAILABLE":
            gaps.append({"section": name, "status": "UNAVAILABLE", "reason": evidence[name].get("reason")})
    gaps += [{"section": "peer_baseline", "status": "BLOCKED", "reason": "no usable peer table"},
             {"section": "destination_approval", "status": "UNKNOWN", "reason": "no approved-destination list"},
             {"section": "confirmed_external_transfer", "status": "BLOCKED", "reason": "no receipt-grade source"}]
    if ev_in.get("monitored_table"):
        gaps.append({"section": "monitored_user", "status": "IGNORED_SOURCE", "reason": "a monitored-user table in the bundle is not an authorization source and was not read"})
    detection = {"id": event.get("detection") or "UNKNOWN", "tier": event.get("tier"), "window": {"start": iso(ws), "end": iso(we)},
                 "followOnWindowEnd": iso(we + timedelta(hours=24))}
    subject = {"key": key, "keyBasis": "salted_hash" if salt else "unsalted_hash", "identifiersIncluded": bool(include_identifiers)}
    if include_identifiers:
        subject["email"] = user
    rid = hashlib.sha256(f"{key}|{detection['id']}|{detection['window']['start']}|{detection['window']['end']}".encode()).hexdigest()[:16]
    prov = sorted({s.get("mapping") for s in list(sections.values()) + list(follow.values()) if isinstance(s, dict) and s.get("mapping")} |
                  {c["mapping"] for c in (ctx["monitoredUser"],) if c.get("mapping")})
    if mappings:
        unknown = [m for m in prov if m not in mapping_ids(mappings)]
        if unknown:
            raise EnrichError(f"unknown mapping ids: {unknown}")
    return {"schema": RECORD_SCHEMA, "recordId": rid, "generatedAt": iso(now), "policyVersion": policy.get("version"),
            "mappingVersion": (mappings or {}).get("version"), "detection": detection, "subject": subject,
            "identity": sections["identity"], "device": sections["device"], "activity": sections["activity"],
            "classification": sections["classification"], "baseline": sections["baseline"], "evidence": evidence,
            "relatedAlerts": _alerts(ev_in), "context": ctx, "risk": risk, "gaps": gaps, "provenance": {"mappings": prov},
            "claims": {"shows": SHOWS, "doesNotShow": DOES_NOT_SHOW}}


def _alerts(bundle):
    st = _step(bundle, "related_alerts")
    if not st or st.get("status") in ("ERROR", "SKIPPED"):
        return {"status": "UNAVAILABLE", "support": "NATIVE", "mapping": "alerts.related", "reason": (st or {}).get("error") or "step not collected", "role": "LEAD_ONLY"}
    rows = st.get("rows") or []
    items = [{"alertId": r.get("id"), "name": r.get("name"), "severity": r.get("severity"), "status": r.get("status"), "detectedAt": r.get("detectedAt")} for r in rows[:10]]
    return {"status": "AVAILABLE" if items else "NONE_FOUND", "support": "NATIVE", "mapping": "alerts.related", "count": len(rows), "items": items,
            "role": "LEAD_ONLY", "note": "a related alert is a lead to open, not corroboration and not scored"}


# ------------------------------------------------------------------ record validation
def validate_record(rec, policy=None):
    errs = []
    if rec.get("schema") != RECORD_SCHEMA:
        errs.append(f"schema must be {RECORD_SCHEMA}")
    for k in ("recordId", "generatedAt", "detection", "subject", "identity", "device", "activity", "classification", "baseline", "evidence", "relatedAlerts", "context", "risk", "gaps", "claims", "provenance"):
        if k not in rec:
            errs.append(f"missing {k}")
    if errs:
        return errs

    def walk(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in FORBIDDEN_KEYS and not (k == "email" and path == "$.subject" and rec["subject"].get("identifiersIncluded")):
                    errs.append(f"{path}.{k}: forbidden key")
                walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")
        elif isinstance(node, str) and EMAIL.search(node) and not rec["subject"].get("identifiersIncluded"):
            errs.append(f"{path}: address in a record without identifiersIncluded")

    walk(rec, "$")
    for name in ("identity", "device", "baseline", "classification", "activity"):
        s = rec[name].get("status")
        if s not in SECTION_STATUS:
            errs.append(f"{name}.status {s!r} not one of {sorted(SECTION_STATUS)}")
        if s == "AVAILABLE" and rec[name].get("confidence") in (None, "NONE"):
            errs.append(f"{name}: AVAILABLE needs a confidence above NONE")
        if rec[name].get("support") not in SUPPORT and name != "device":
            errs.append(f"{name}.support missing")
    if rec["device"].get("downloadDeviceLinked") is not False:
        errs.append("device.downloadDeviceLinked must be false: Drive events carry no device id")
    cet = rec["evidence"].get("confirmed_external_transfer", {})
    if cet.get("status") == "ESTABLISHED" and not (cet.get("receipt") or {}).get("ref"):
        errs.append("confirmed_external_transfer ESTABLISHED needs receipt evidence")
    for cat in ("collection", "download", "external_share", "transfer_attempt", "confirmed_external_transfer"):
        if cat not in rec["evidence"]:
            errs.append(f"evidence.{cat} missing: the five categories stay distinct")
    risk = rec["risk"]
    if risk.get("disposition") != "PENDING_ANALYST_DISPOSITION":
        errs.append("risk.disposition must be PENDING_ANALYST_DISPOSITION")
    if risk.get("assessment") != "PRIORITIZATION_ONLY_NOT_A_FINDING":
        errs.append("risk.assessment must say prioritization only")
    if any(re.search(r"depart|employ|notice|terminat|resign|hr", s["signal"], re.I) for s in risk.get("signals", [])):
        errs.append("a departure or employment signal fired: departure status is context only")
    if rec["context"]["departure"].get("affectsSignals") is not False:
        errs.append("context.departure.affectsSignals must be false")
    if risk.get("priority") == "HIGH" and not any(s["signal"] in ("EXTERNAL_SHARE_FOLLOWON", "UPLOAD_TO_NONAPPROVED_CLASS", "CONFIRMED_EXTERNAL_TRANSFER") for s in risk.get("signals", [])):
        errs.append("HIGH priority needs transfer-related evidence")
    if not any("exfiltrat" in s.lower() or "transfer" in s.lower() for s in rec["claims"].get("doesNotShow", [])):
        errs.append("claims.doesNotShow must say a download is not a transfer")
    if rec["identity"].get("accountClass") == "SERVICE" and risk.get("priority") != "INFORMATIONAL":
        errs.append("service account must be INFORMATIONAL")
    return errs


# ------------------------------------------------------------------ replay
def replay(fixtures_dir, policy=None, mappings=None):
    policy = policy or load_policy()
    results = []
    for p in sorted(Path(fixtures_dir).glob("*.json")):
        fx = _load(p)
        now = parse_time(fx.get("now")) or datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        pol = json.loads(json.dumps(policy))
        for path, val in (fx.get("policyOverrides") or {}).items():
            node = pol
            parts = path.split(".")
            for part in parts[:-1]:
                node = node[part]
            node[parts[-1]] = val
        rec = enrich(fx["event"], fx.get("evidence"), pol, fx.get("authorization"), now, mappings=mappings, salt=fx.get("salt"))
        errs = validate_record(rec)
        exp, bad = fx.get("expect") or {}, []
        r = rec["risk"]
        if "priority" in exp and r["priority"] != exp["priority"]:
            bad.append(f"priority {r['priority']} != {exp['priority']}")
        for sc in exp.get("scenarios", []):
            if sc not in r["scenarios"]:
                bad.append(f"scenario {sc} missing")
        for sc in exp.get("scenariosAbsent", []):
            if sc in r["scenarios"]:
                bad.append(f"scenario {sc} present")
        fired = {s["signal"] for s in r["signals"]}
        for s in exp.get("signals", []):
            if s not in fired:
                bad.append(f"signal {s} not fired")
        for s in exp.get("signalsAbsent", []):
            if s in fired:
                bad.append(f"signal {s} fired")
        for path, want in (exp.get("fields") or {}).items():
            node = rec
            for part in path.split("."):
                node = node.get(part) if isinstance(node, dict) else None
            if node != want:
                bad.append(f"{path} = {node!r}, expected {want!r}")
        results.append({"fixture": p.name, "ok": not errs and not bad, "recordErrors": errs, "mismatches": bad, "priority": r["priority"]})
    return results


# ------------------------------------------------------------------ CLI
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("queries")
    q.add_argument("--user", required=True)
    q.add_argument("--start", required=True)
    q.add_argument("--end", required=True)
    q.add_argument("--binding", help="private JSON from the tenant's discovery: sources.{drive,acl,web} = {anchor: PowerQuery predicate, "
                   "fields: [discovered field names], fieldMap: {canonical: tenant name}} and identity, workstation, mdm = "
                   "{name: datatable, columns: [discovered columns]}. A step whose source, table or fields are not bound is skipped "
                   "with the reason. Example: assets/gws-binding.example.json")
    q.add_argument("--policy")
    e = sub.add_parser("enrich")
    e.add_argument("--event", required=True)
    e.add_argument("--evidence", required=True)
    e.add_argument("--auth")
    e.add_argument("--now")
    e.add_argument("--policy")
    e.add_argument("--include-identifiers", action="store_true")
    e.add_argument("--salt-env", default="DL_ENRICH_SALT")
    r = sub.add_parser("replay")
    r.add_argument("--fixtures", required=True)
    v = sub.add_parser("validate-record")
    v.add_argument("--record", required=True)
    sub.add_parser("validate-mappings")
    k = sub.add_parser("subject-key")
    k.add_argument("--user", required=True)
    k.add_argument("--salt-env", default="DL_ENRICH_SALT")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "queries":
            out = build_queries(a.user, a.start, a.end, _load(a.binding) if a.binding else {}, load_policy(a.policy))
        elif a.cmd == "enrich":
            mappings = _load(DEFAULT_MAPPINGS)
            out = enrich(_load(a.event), _load(a.evidence), load_policy(a.policy), _load(a.auth) if a.auth else None,
                         parse_time(a.now), a.include_identifiers, os.environ.get(a.salt_env) or None, mappings)
        elif a.cmd == "replay":
            out = replay(a.fixtures, mappings=_load(DEFAULT_MAPPINGS))
            if not all(x["ok"] for x in out):
                print(json.dumps(out, indent=2))
                return 1
        elif a.cmd == "validate-record":
            errs = validate_record(_load(a.record))
            out = {"ok": not errs, "errors": errs}
            if errs:
                print(json.dumps(out, indent=2))
                return 1
        elif a.cmd == "validate-mappings":
            errs = validate_mappings(_load(DEFAULT_MAPPINGS)) + ["policy: " + x for x in validate_policy(_load(DEFAULT_POLICY))]
            out = {"ok": not errs, "errors": errs}
            if errs:
                print(json.dumps(out, indent=2))
                return 1
        else:
            out = {"subjectKey": subject_key(a.user, os.environ.get(a.salt_env) or None)}
    except (EnrichError, OSError, ValueError, KeyError) as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}), file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
