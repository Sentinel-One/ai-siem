#!/usr/bin/env python3
"""Validate reusable enrichment specs, classify native support, and plan enrichment for an investigation type.

Offline and stdlib-only: JSON in, JSON out. It never queries a tenant and never writes a table.

  dl_enrich.py validate [--specs P] [--types P] [--binding P] [--require-all]
  dl_enrich.py matrix   [--specs P] [--format json|text]
  dl_enrich.py plan --type TYPE [--specs P] [--types P] [--binding P]
"""
from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import json
from pathlib import Path
import re
import sys

SPEC_SCHEMA = "dl-enrichment-specs/1"
BINDING_SCHEMA = "dl-enrichment-binding/1"
ASSETS = Path(__file__).resolve().parents[1] / "assets"
DEFAULT_SPECS = ASSETS / "enrichment-specs.json"
DEFAULT_TYPES = ASSETS / "investigation-types.json"

REQUIRED_DOMAINS = {
    "identity", "devices", "data_sensitivity", "destinations", "behavioral_baselines",
    "investigation_context", "threat_intelligence", "travel_context",
}
CLASS_RANK = {"PUBLIC_REFERENCE": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "CONFIDENTIAL_HR": 3, "RESTRICTED_INVESTIGATION": 3}
RESOLUTIONS = {"BROAD_TABLE", "RESTRICTED_TABLE", "AT_QUERY_TIME"}
MECH_ROLES = {"PRIMARY", "SUPPLEMENT", "FALLBACK"}
CONSUMER_KINDS = {"investigation_type", "detection_rule_class"}
DECISIONS = {"REUSE_EXISTING", "EXTEND_EXISTING", "NATIVE_ONLY", "BUILD_NEW", "BLOCKED"}
SUPPORT_ORDER = ["NATIVE", "NATIVE_WITH_SETUP", "SKILL_PATTERN", "EXTERNAL_FEED"]
DURATION = re.compile(r"^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?$")
HR_NAME = re.compile(r"employ|depart(?!ment)|terminat|resign|notice|\bhire|leave|salary|compens|disciplin|performance", re.I)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
LONG_ID = re.compile(r"\b\d{15,}\b|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
PRINCIPLE_DEPARTURE = "Departure status is context, not evidence of malicious intent"


def _date(value):
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def _seconds(value):
    m = DURATION.match(value) if isinstance(value, str) else None
    if not m or value == "P" or value.endswith("T"):
        return None
    d, h, mi = (int(x or 0) for x in m.groups())
    return d * 86400 + h * 3600 + mi * 60


def _nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def _strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)


def _claim_findings(claim, where, add, today):
    """Same status contract as dl-source-profile/1: UNKNOWN is empty, REPORTED and OBSERVED carry dated evidence."""
    if not isinstance(claim, dict) or claim.get("status") not in ("UNKNOWN", "REPORTED", "OBSERVED"):
        add("E_CLAIM", where, "claim with status UNKNOWN, REPORTED or OBSERVED required")
        return None
    status, value, ev = claim["status"], claim.get("value"), claim.get("evidence")
    if status == "UNKNOWN":
        if value is not None or ev is not None:
            add("E_UNKNOWN", where, "UNKNOWN must have null value and evidence")
        return status
    if value is None or not isinstance(ev, dict):
        add("E_EVIDENCE", where, "value and evidence required")
        return status
    for key in ("ref", "observedAt", "expiresAt"):
        if not _nonempty(ev.get(key)):
            add("E_EVIDENCE", where + ".evidence." + key, "nonempty string required")
    observed, expires = _date(ev.get("observedAt")), _date(ev.get("expiresAt"))
    if observed is None or expires is None or expires < observed:
        add("E_DATE", where, "valid observation and expiry dates in order required")
    elif expires < today:
        add("E_STALE", where, "expired claim; reverify before reuse")
    return status


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- specs

def validate_specs(doc, types=None):
    """Return machine-readable findings for a dl-enrichment-specs/1 document."""
    findings = []

    def add(code, where, message):
        findings.append({"code": code, "where": where, "message": message})

    if not isinstance(doc, dict) or doc.get("schema") != SPEC_SCHEMA:
        return [{"code": "E_SCHEMA", "where": "schema", "message": f"expected {SPEC_SCHEMA}"}]
    vocab = doc.get("vocab") or {}
    classes, audiences = vocab.get("classes") or {}, vocab.get("audiences") or {}
    roles, support = vocab.get("consumerRoles") or {}, vocab.get("support") or {}
    provides = vocab.get("provides") or {}
    context_only_roles = set(vocab.get("contextOnlyRoles") or [])
    rule_classes = set(vocab.get("ruleClasses") or [])
    for key, val in (("classes", classes), ("audiences", audiences), ("consumerRoles", roles), ("support", support), ("provides", provides)):
        if not val:
            add("E_VOCAB", "vocab." + key, "vocabulary required")
    if not context_only_roles <= set(roles):
        add("E_VOCAB", "vocab.contextOnlyRoles", "must be consumer roles")

    if not any(PRINCIPLE_DEPARTURE in p for p in (doc.get("principles") or []) if isinstance(p, str)):
        add("E_PRINCIPLE", "principles", "the departure-status principle must be stated")

    for text in _strings(doc):
        if EMAIL.search(text) or LONG_ID.search(text):
            add("E_TENANT_IDENTIFIER", "document", "specs must be tenant-free: found an email or long identifier in text beginning " + text[:40])
            break

    mechs = {}
    for i, m in enumerate(doc.get("mechanisms") or []):
        where = f"mechanisms[{i}]"
        mid = m.get("id") if isinstance(m, dict) else None
        if not _nonempty(mid) or mid in mechs:
            add("E_MECH", where, "unique nonempty id required")
            continue
        mechs[mid] = m
        if m.get("support") not in support:
            add("E_MECH", where, "support must be in vocab.support")
        if m.get("provides") not in provides:
            add("E_MECH", where, "provides must be in vocab.provides")
        if not all(_nonempty(m.get(k)) for k in ("what", "use")) or not isinstance(m.get("constraints"), list):
            add("E_MECH", where, "what, use and constraints required")
        ev = m.get("evidence")
        if not isinstance(ev, dict) or ev.get("status") not in ("REPORTED", "OBSERVED") or not _nonempty(ev.get("ref")):
            add("E_MECH", where + ".evidence", "REPORTED or OBSERVED evidence with a ref required")
    for i, lim in enumerate(doc.get("limits") or []):
        if not all(_nonempty((lim or {}).get(k)) for k in ("id", "statement", "route")):
            add("E_LIMIT", f"limits[{i}]", "id, statement and route required")
    if not doc.get("nativeGaps"):
        add("E_GAPS", "nativeGaps", "state what is not natively supported")

    specs = doc.get("specs") or []
    spec_ids = [s.get("id") for s in specs if isinstance(s, dict)]
    if len(spec_ids) != len(set(spec_ids)):
        add("E_DUPLICATE", "specs", "spec ids must be unique")
    domains = {s.get("domain") for s in specs if isinstance(s, dict)}
    for missing in sorted(REQUIRED_DOMAINS - domains):
        add("E_DOMAIN_MISSING", "specs", "no spec for domain " + missing)

    type_defs = (types or {}).get("types") or {}
    behavior_defs = (types or {}).get("behaviors") or {}
    for s in specs:
        sid = s.get("id", "?")
        where = sid
        for key in ("title", "purpose"):
            if not _nonempty(s.get(key)):
                add("E_SPEC", f"{where}.{key}", "nonempty string required")
        if not isinstance(s.get("verificationQuestions"), list) or not s["verificationQuestions"]:
            add("E_QUESTIONS", where, "verification questions required")
        if not isinstance(s.get("usageRules"), list) or not s["usageRules"]:
            add("E_USAGE", where, "usage rules required")
        if not isinstance(s.get("reuseOrder"), list) or not s["reuseOrder"]:
            add("E_REUSE", where, "reuseOrder required: name what to check before building")
        if s.get("overlayOf") and s["overlayOf"] not in spec_ids:
            add("E_SPEC", where, "overlayOf names an unknown spec")

        fields = {}
        for j, f in enumerate(s.get("fields") or []):
            fw = f"{where}.fields[{j}]"
            name = f.get("name") if isinstance(f, dict) else None
            if not _nonempty(name) or name in fields:
                add("E_FIELD", fw, "unique nonempty name required")
                continue
            fields[name] = f
            if f.get("class") not in classes:
                add("E_FIELD", fw, "class must be in vocab.classes")
            if not _nonempty(f.get("type")) or not _nonempty(f.get("description")):
                add("E_FIELD", fw, "type and description required")
            if HR_NAME.search(name) and not (f.get("class") == "CONFIDENTIAL_HR" and f.get("contextOnly") is True):
                add("E_HR_FIELD", fw, "an employment or departure attribute must be CONFIDENTIAL_HR and contextOnly")
            if f.get("contextOnly") is True and not (classes.get(f.get("class")) or {}).get("sensitive"):
                add("E_CONTEXT_CLASS", fw, "contextOnly fields must be in a sensitive class")
        if not fields:
            add("E_FIELD", where, "fields required")
        sensitive_classes = {f["class"] for f in fields.values() if (classes.get(f.get("class")) or {}).get("sensitive")}

        for j, k in enumerate(s.get("joinKeys") or []):
            if (k or {}).get("key") not in fields:
                add("E_JOINKEY", f"{where}.joinKeys[{j}]", "join key must be a field")
        if not s.get("joinKeys"):
            add("E_JOINKEY", where, "join keys required")

        covered = set()
        for j, mm in enumerate(s.get("mechanisms") or []):
            mw = f"{where}.mechanisms[{j}]"
            mech = mechs.get((mm or {}).get("mechanism"))
            if not mech:
                add("E_MECH_REF", mw, "unknown mechanism")
                continue
            if mm.get("role") not in MECH_ROLES:
                add("E_MECH_REF", mw, "role must be PRIMARY, SUPPLEMENT or FALLBACK")
            for c in mm.get("covers") or []:
                if c not in fields:
                    add("E_MECH_REF", mw, "covers names an unknown field: " + str(c))
                elif mech.get("provides") in ("SOURCE", "COMPUTE"):
                    covered.add(c)
        for name in fields:
            if name not in covered:
                add("E_UNCOVERED", f"{where}.fields.{name}", "no SOURCE or COMPUTE mechanism covers this field; a table or parser only delivers a value")

        gov = s.get("governance") or {}
        src = gov.get("source") or {}
        if not isinstance(src.get("systems"), list) or not src["systems"] or not _nonempty(src.get("authoritativeFor")):
            add("E_GOV", where + ".governance.source", "systems and authoritativeFor required")
        owner = gov.get("owner") or {}
        if not _nonempty(owner.get("role")) or owner.get("status") not in (vocab.get("ownerStatus") or []):
            add("E_GOV", where + ".governance.owner", "role and a valid status required")
        elif owner["status"] == "ASSIGNED" and not _nonempty(owner.get("name")):
            add("E_GOV", where + ".governance.owner", "ASSIGNED requires a name")
        elif owner["status"] == "UNASSIGNED" and owner.get("name") is not None:
            add("E_GOV", where + ".governance.owner", "UNASSIGNED must have a null name")
        ri = gov.get("refreshInterval") or {}
        target, stale = _seconds(ri.get("target")), _seconds(ri.get("maxStaleness"))
        if target is None or stale is None or not _nonempty(ri.get("mechanism")):
            add("E_GOV", where + ".governance.refreshInterval", "ISO 8601 target and maxStaleness and a mechanism required")
        elif stale < target:
            add("E_GOV", where + ".governance.refreshInterval", "maxStaleness must be at least target")
        rel = gov.get("reliability") or {}
        if rel.get("grade") not in (vocab.get("reliability") or []):
            add("E_GOV", where + ".governance.reliability", "grade must be in vocab.reliability")
        elif rel["grade"] != "UNMEASURED":
            ev = rel.get("evidence")
            if not isinstance(ev, dict) or not _nonempty(ev.get("ref")) or _date(ev.get("observedAt")) is None:
                add("E_GOV", where + ".governance.reliability", "a measured grade needs evidence with ref and observedAt")
        if not rel.get("failureModes") or not _nonempty(rel.get("howToMeasure")) or not _nonempty(rel.get("expectation")):
            add("E_GOV", where + ".governance.reliability", "expectation, failureModes and howToMeasure required")
        ac = gov.get("accessControls") or {}
        aud = audiences.get(ac.get("audience"))
        if aud is None:
            add("E_ACCESS", where + ".governance.accessControls", "audience must be in vocab.audiences")
        if ac.get("classification") not in classes:
            add("E_ACCESS", where + ".governance.accessControls", "classification must be in vocab.classes")
        for k in ("readRoles", "writeRoles"):
            if not isinstance(ac.get(k), list) or not ac[k]:
                add("E_ACCESS", f"{where}.governance.accessControls.{k}", "nonempty list required")
        if not _nonempty(ac.get("retention")) or not isinstance(ac.get("audit"), bool):
            add("E_ACCESS", where + ".governance.accessControls", "retention and audit flag required")
        max_rank = max([CLASS_RANK.get(f.get("class"), -1) for f in fields.values()] or [-1])
        if ac.get("classification") in CLASS_RANK and CLASS_RANK[ac["classification"]] < max_rank:
            add("E_ACCESS", where + ".governance.accessControls", "classification is lower than the most sensitive field")
        if sensitive_classes and ac.get("classification") not in sensitive_classes:
            add("E_ACCESS", where + ".governance.accessControls", "classification must be the sensitive class its fields carry")

        mini = s.get("minimization") or {}
        resolution = mini.get("resolution")
        if resolution not in RESOLUTIONS or not mini.get("store") or not mini.get("doNotStore"):
            add("E_MINIMIZATION", where + ".minimization", "store, doNotStore and a resolution of " + "/".join(sorted(RESOLUTIONS)) + " required")
        broad = bool((aud or {}).get("broad"))
        if sensitive_classes and (broad or resolution == "BROAD_TABLE"):
            add("E_SENSITIVE_BROAD", where, "sensitive fields (" + ", ".join(sorted(sensitive_classes)) + ") may not sit in a broadly readable table")
        if resolution == "BROAD_TABLE" and aud is not None and not broad:
            add("E_MINIMIZATION", where, "BROAD_TABLE needs a broad audience")
        if resolution == "RESTRICTED_TABLE" and broad:
            add("E_MINIMIZATION", where, "RESTRICTED_TABLE needs a non-broad audience")

        for j, c in enumerate(s.get("consumers") or []):
            cw = f"{where}.consumers[{j}]"
            kind, refs, role = c.get("kind"), c.get("refs"), c.get("role")
            if kind not in CONSUMER_KINDS or not isinstance(refs, list) or not refs or role not in roles:
                add("E_CONSUMER", cw, "kind, refs and a valid role required")
                continue
            uses = c.get("uses")
            if not isinstance(uses, list) or not uses or any(u not in fields for u in uses):
                add("E_CONSUMER", cw, "uses must list fields of this spec")
                continue
            used = [fields[u] for u in uses]
            for f in used:
                if f.get("contextOnly") is True and role not in context_only_roles:
                    add("E_CONTEXT_ONLY", cw, f"{f['name']} is context only: role {role} is not allowed (allowed: {', '.join(sorted(context_only_roles))})")
            used_sensitive = {f["class"] for f in used if (classes.get(f.get("class")) or {}).get("sensitive")}
            if kind == "detection_rule_class":
                bad = [r for r in refs if r not in rule_classes]
                if bad:
                    add("E_CONSUMER", cw, "unknown rule class: " + ", ".join(bad))
                if used_sensitive:
                    add("E_RULE_SENSITIVE", cw, "a detection rule may not read sensitive fields")
                continue
            if not type_defs:
                add("E_TYPES_MISSING", cw, "investigation types are required to check consumers")
                continue
            for r in refs:
                t = type_defs.get(r)
                if not t:
                    add("E_CONSUMER", cw, "unknown investigation type " + str(r))
                    continue
                for cls in used_sensitive:
                    need = classes[cls].get("requires")
                    if need == "hrData" and not (t.get("authorization") or {}).get("hrData"):
                        add("E_GATE", cw, f"{r} does not authorize HR data but would read {cls} fields")
                    if need == "caseId" and "authorization.caseId" not in (t.get("requiredContext") or []):
                        add("E_GATE", cw, f"{r} has no case authorization but would read {cls} fields")
            for b in c.get("behaviors") or []:
                if b not in behavior_defs:
                    add("E_CONSUMER", cw, "unknown behavior " + str(b))
    return findings


def support_matrix(doc):
    """Per field, the most native SOURCE or COMPUTE mechanism that covers it. A table or parser is delivery only."""
    mechs = {m["id"]: m for m in doc["mechanisms"]}
    out = []
    for s in doc["specs"]:
        best = {f["name"]: None for f in s["fields"]}
        for mm in s["mechanisms"]:
            m = mechs[mm["mechanism"]]
            if m["provides"] == "DELIVERY":
                continue
            for c in mm["covers"]:
                cur = best[c]
                if cur is None or SUPPORT_ORDER.index(m["support"]) < SUPPORT_ORDER.index(cur):
                    best[c] = m["support"]
        counts = {k: 0 for k in SUPPORT_ORDER + ["GAP"]}
        for v in best.values():
            counts[v or "GAP"] += 1
        out.append({"spec": s["id"], "domain": s["domain"], "title": s["title"], "counts": counts,
                    "fields": {k: v or "GAP" for k, v in best.items()},
                    "owner": s["governance"]["owner"]["status"], "audience": s["governance"]["accessControls"]["audience"],
                    "refresh": s["governance"]["refreshInterval"]["target"], "reliability": s["governance"]["reliability"]["grade"]})
    return out


# --------------------------------------------------------------------------- binding

def validate_binding(binding, doc, *, today=None, require_all=False):
    """Check a private tenant binding against the specs. Status contract matches dl-source-profile/1."""
    today = today or datetime.now(timezone.utc).date()
    findings = []

    def add(code, where, message):
        findings.append({"code": code, "where": where, "message": message})

    if not isinstance(binding, dict) or binding.get("schema") != BINDING_SCHEMA:
        return [{"code": "E_SCHEMA", "where": "schema", "message": f"expected {BINDING_SCHEMA}"}]
    for key in ("tenant",):
        if not _nonempty(binding.get(key)):
            add("E_REQUIRED", key, "nonempty string required")
    if _date(binding.get("observedAt")) is None:
        add("E_DATE", "observedAt", "ISO date required")
    specs = {s["id"]: s for s in doc["specs"]}
    classes = doc["vocab"]["classes"]
    audiences = doc["vocab"]["audiences"]
    objects = {}
    for i, o in enumerate(binding.get("objects") or []):
        where = f"objects[{i}]"
        oid = o.get("id") if isinstance(o, dict) else None
        if not _nonempty(oid) or oid in objects:
            add("E_OBJECT", where, "unique nonempty id required")
            continue
        objects[oid] = o
        if o.get("kind") not in ("datatable", "lookup", "native"):
            add("E_OBJECT", where, "kind must be datatable, lookup or native")
        if not _nonempty(o.get("path")):
            add("E_OBJECT", where, "path required")
        if o.get("sensitivityPresumed") not in classes:
            add("E_OBJECT", where, "sensitivityPresumed must be in vocab.classes")
        for sid in o.get("candidateFor") or []:
            spec = specs.get(sid)
            if not spec:
                add("E_OBJECT", where, "candidateFor names an unknown spec " + str(sid))
                continue
            aud = audiences[spec["governance"]["accessControls"]["audience"]]
            if aud["broad"] and (classes.get(o.get("sensitivityPresumed")) or {}).get("sensitive"):
                add("E_SENSITIVE_IN_BROAD_SPEC", where, f"{oid} is presumed {o['sensitivityPresumed']} and cannot back broadly readable {sid}")
        for key in ("presence", "version", "schema", "rowCount", "owner", "refresh", "readers"):
            if key in o:
                _claim_findings(o[key], f"{where}.{key}", add, today)
        readers = o.get("readers") or {}
        if readers.get("status") in ("REPORTED", "OBSERVED") and readers.get("value") == "BROAD_SOC":
            for sid in o.get("candidateFor") or []:
                spec = specs.get(sid)
                if spec and not audiences[spec["governance"]["accessControls"]["audience"]]["broad"]:
                    add("E_EXPOSURE", where, f"{oid} is readable by every analyst but backs restricted {sid}")
    for i, n in enumerate(binding.get("nativeObservations") or []):
        where = f"nativeObservations[{i}]"
        if n.get("mechanism") not in {m["id"] for m in doc["mechanisms"]}:
            add("E_NATIVE", where, "unknown mechanism")
        _claim_findings(n.get("claim"), where + ".claim", add, today)
    seen = set()
    for i, d in enumerate(binding.get("decisions") or []):
        where = f"decisions[{i}]"
        sid = d.get("specId")
        if sid not in specs or sid in seen:
            add("E_DECISION", where, "known, unique specId required")
            continue
        seen.add(sid)
        if d.get("decision") not in DECISIONS:
            add("E_DECISION", where, "decision must be one of " + ", ".join(sorted(DECISIONS)))
            continue
        if not _nonempty(d.get("reason")):
            add("E_DECISION", where, "reason required")
        bound = d.get("objects") or []
        for oid in bound + list(d.get("existingConsidered") or []):
            if oid not in objects and oid not in {m["id"] for m in doc["mechanisms"]}:
                add("E_DECISION", where, "unknown object or mechanism " + str(oid))
        for oid in bound:
            if sid not in (objects.get(oid, {}).get("candidateFor") or []):
                add("E_DECISION", where, f"{oid} is not a candidate for {sid}")
        if d["decision"] in ("REUSE_EXISTING", "EXTEND_EXISTING") and not bound:
            add("E_DECISION", where, "reuse or extend needs at least one object")
        if d["decision"] == "BUILD_NEW" and not (d.get("existingConsidered") or d.get("noExistingFound") is True):
            add("E_BUILD_NEW", where, "BUILD_NEW must list what existing objects or mechanisms were considered, or state noExistingFound")
    if require_all:
        for sid in sorted(set(specs) - seen):
            add("E_DECISION_MISSING", "decisions", "no decision for " + sid)
    return findings


def readiness(spec, doc, binding, *, today=None):
    """READY only when the evidence is current and a named owner exists. Everything else says why not."""
    today = today or datetime.now(timezone.utc).date()
    if not binding:
        return {"state": "UNBOUND", "blockers": ["no tenant binding supplied"]}
    d = next((x for x in binding.get("decisions") or [] if x.get("specId") == spec["id"]), None)
    if not d:
        return {"state": "UNBOUND", "blockers": ["no decision recorded for this spec"]}
    objects = {o["id"]: o for o in binding.get("objects") or []}
    mechs = {m["id"]: m for m in doc["mechanisms"]}
    decision = d["decision"]
    if decision == "BLOCKED":
        return {"state": "BLOCKED", "decision": decision, "blockers": [d["reason"]]}
    if decision == "BUILD_NEW":
        return {"state": "TO_BUILD", "decision": decision, "blockers": ["nothing to reuse: owner, schema and refresh must be agreed before any table exists"]}

    def current(claim):
        if not isinstance(claim, dict) or claim.get("status") not in ("REPORTED", "OBSERVED"):
            return False
        exp = _date((claim.get("evidence") or {}).get("expiresAt"))
        return exp is not None and exp >= today

    blockers = []
    if decision == "NATIVE_ONLY":
        needed = d.get("nativeMechanisms") or []
        if not needed:
            blockers.append("no native mechanisms named")
        have = {n["mechanism"] for n in binding.get("nativeObservations") or []
                if (n.get("claim") or {}).get("status") == "OBSERVED" and current(n.get("claim")) and n.get("sufficient") is True}
        for m in needed:
            if m not in have:
                blockers.append(f"{m}: no current OBSERVED sufficiency on this tenant")
        return {"state": "READY" if not blockers else "NATIVE_UNVERIFIED", "decision": decision, "blockers": blockers}

    fieldmap = d.get("fieldMap") or {}
    native_covered = set()
    for mm in spec["mechanisms"]:
        if mechs[mm["mechanism"]]["provides"] != "DELIVERY" and mechs[mm["mechanism"]]["support"] == "NATIVE":
            native_covered |= set(mm["covers"])
    issues = {}

    def issue(text, oid):
        issues.setdefault(text, []).append(oid)

    stale = _seconds(spec["governance"]["refreshInterval"]["maxStaleness"])
    bound = d.get("objects") or []
    for oid in bound:
        o = objects[oid]
        sch = o.get("schema")
        if not (current(sch) and sch.get("status") == "OBSERVED"):
            issue("schema is not OBSERVED and current", oid)
        own = o.get("owner")
        if not (current(own) and isinstance(own.get("value"), str) and own["value"].strip()):
            issue("no named owner on record", oid)
        rf = o.get("refresh")
        if not current(rf):
            issue("refresh not on record", oid)
        else:
            last = _date((rf.get("value") or {}).get("lastRefreshAt"))
            if last is None or (today - last).total_seconds() > stale:
                issue("last refresh is older than maxStaleness " + spec["governance"]["refreshInterval"]["maxStaleness"], oid)
        if not current(o.get("readers")):
            issue("who can read it is not on record", oid)
    blockers.extend(f"{len(v)} of {len(bound)} candidate objects: {k}" for k, v in issues.items())
    unmapped = [f["name"] for f in spec["fields"] if f["name"] not in fieldmap and f["name"] not in native_covered]
    if decision == "EXTEND_EXISTING":
        blockers.append("extension required: " + (", ".join(unmapped) or "see reason"))
    elif unmapped:
        blockers.append("fields with no column mapping: " + ", ".join(unmapped))
    return {"state": "READY" if not blockers else "CANDIDATE", "decision": decision, "blockers": blockers}


def plan(type_id, doc, types, binding=None, *, today=None):
    t = (types.get("types") or {}).get(type_id)
    if not t:
        return {"ok": False, "code": "E_TYPE", "message": "unknown investigation type " + str(type_id)}
    auth = t.get("authorization") or {}
    items = []
    for s in doc["specs"]:
        uses = []
        for c in s["consumers"]:
            if c["kind"] == "investigation_type" and type_id in c["refs"]:
                uses.append({"consumer": c["id"], "role": c["role"], "uses": c["uses"], "behaviors": c.get("behaviors", [])})
        if not uses:
            continue
        classes = {f["name"]: f["class"] for f in s["fields"]}
        gated = sorted({classes[u] for x in uses for u in x["uses"] if doc["vocab"]["classes"][classes[u]].get("sensitive")})
        items.append({"spec": s["id"], "domain": s["domain"], "title": s["title"], "sensitiveClasses": gated,
                      "audience": s["governance"]["accessControls"]["audience"],
                      "contextOnlyFields": sorted({u for x in uses for u in x["uses"] if next(f for f in s["fields"] if f["name"] == u).get("contextOnly")}),
                      "uses": uses, "readiness": readiness(s, doc, binding, today=today)})
    states = {}
    for i in items:
        states[i["readiness"]["state"]] = states.get(i["readiness"]["state"], 0) + 1
    return {"ok": True, "type": type_id, "label": t.get("label"),
            "gates": {"requiredContext": t.get("requiredContext"), "monitoredUser": auth.get("monitoredUser"), "hrData": bool(auth.get("hrData"))},
            "enrichments": items, "readinessCounts": states,
            "note": "Enrichment is context. Employment or departure status never raises an alert and is not evidence of intent; a missing enrichment is unknown, not negative."}


# --------------------------------------------------------------------------- CLI

def _text_matrix(rows):
    head = f"{'spec':27} {'native':>6} {'setup':>5} {'skill':>5} {'extern':>6} {'gap':>3}  owner       audience       refresh reliability"
    lines = [head, "-" * len(head)]
    for r in rows:
        c = r["counts"]
        lines.append(f"{r['spec']:27} {c['NATIVE']:>6} {c['NATIVE_WITH_SETUP']:>5} {c['SKILL_PATTERN']:>5} {c['EXTERNAL_FEED']:>6} {c['GAP']:>3}  "
                     f"{r['owner']:11} {r['audience']:14} {r['refresh']:7} {r['reliability']}")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("validate", "matrix", "plan"):
        p = sub.add_parser(name)
        p.add_argument("--specs", default=str(DEFAULT_SPECS))
        p.add_argument("--types", default=str(DEFAULT_TYPES))
        if name != "matrix":
            p.add_argument("--binding")
            p.add_argument("--today")
        if name == "validate":
            p.add_argument("--require-all", action="store_true")
        if name == "matrix":
            p.add_argument("--format", choices=("json", "text"), default="json")
        if name == "plan":
            p.add_argument("--type", required=True)
    a = ap.parse_args(argv)
    try:
        doc, types = load_json(a.specs), load_json(a.types)
        today = _date(getattr(a, "today", None)) if getattr(a, "today", None) else None
        binding = load_json(a.binding) if getattr(a, "binding", None) else None
        if a.command == "validate":
            findings = validate_specs(doc, types)
            out = {"ok": False, "schema": SPEC_SCHEMA, "findings": findings}
            if binding is not None and not findings:
                bf = validate_binding(binding, doc, today=today, require_all=a.require_all)
                out["binding"] = {"schema": BINDING_SCHEMA, "findings": bf}
                findings = findings + bf
            out["ok"] = not findings
        else:
            bad = validate_specs(doc, types)
            if bad:
                out = {"ok": False, "code": "E_SPECS_INVALID", "findings": bad}
            elif a.command == "matrix":
                rows = support_matrix(doc)
                if a.format == "text":
                    print(_text_matrix(rows))
                    return 0
                out = {"ok": True, "matrix": rows, "nativeGaps": doc["nativeGaps"], "limits": doc["limits"]}
            else:
                bf = validate_binding(binding, doc, today=today) if binding is not None else []
                out = {"ok": False, "code": "E_BINDING_INVALID", "findings": bf} if bf else plan(a.type, doc, types, binding, today=today)
    except (OSError, json.JSONDecodeError, KeyError) as e:
        out = {"ok": False, "code": "E_READ", "message": str(e)}
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
