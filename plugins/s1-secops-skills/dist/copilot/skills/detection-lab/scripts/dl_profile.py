#!/usr/bin/env python3
"""Validate reusable source profiles and evaluate cross-source evidence offline."""
from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import json
from pathlib import Path
import sys

SCHEMA = "dl-source-profile/1"
LINK_SCHEMA = "dl-evidence-link/1"
KINDS = {
    "field", "selector", "parser_name", "parser_version", "schema_version", "event_semantics", "actor", "target", "application", "delegation",
    "event_time", "ingest_time", "latency", "identity_key", "device_key",
    "document_key", "session_key", "ocsf_mapping", "benign_pattern",
    "limitation", "monitor", "detection",
}
STATUSES = {"UNKNOWN", "REPORTED", "OBSERVED"}
REQUIRED_KINDS = KINDS - {"field", "monitor", "detection"}


def _date(value):
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def validate(profile, *, today=None):
    """Return machine-readable findings. OBSERVED is tenant-scoped, not a documentation claim."""
    today = today or datetime.now(timezone.utc).date()
    findings = []
    def add(code, where, message):
        findings.append({"code": code, "where": where, "message": message})
    if not isinstance(profile, dict) or profile.get("schema") != SCHEMA:
        return [{"code": "E_SCHEMA", "where": "schema", "message": f"expected {SCHEMA}"}]
    for key in ("id", "family"):
        if not isinstance(profile.get(key), str) or not profile[key].strip():
            add("E_REQUIRED", key, "nonempty string required")
    source = profile.get("source")
    if not isinstance(source, dict):
        add("E_REQUIRED", "source", "object required")
        source = {}
    if not isinstance(source.get("name"), str) or not source["name"].strip():
        add("E_REQUIRED", "source.name", "nonempty string required")
    if not isinstance(source.get("aliases"), list) or any(not isinstance(a, str) or not a.strip() for a in source.get("aliases", [])):
        add("E_ALIASES", "source.aliases", "list of nonempty strings required")
    if not isinstance(profile.get("template"), bool):
        add("E_TEMPLATE", "template", "boolean required")
    q = profile.get("verificationQuestions")
    if not isinstance(q, list) or any(not isinstance(x, str) or not x.strip() for x in q):
        add("E_QUESTIONS", "verificationQuestions", "list of nonempty strings required")
    claims = profile.get("claims")
    if not isinstance(claims, list):
        add("E_REQUIRED", "claims", "list required")
        claims = []
    seen = set()
    for i, c in enumerate(claims):
        where = f"claims[{i}]"
        if not isinstance(c, dict):
            add("E_CLAIM", where, "object required")
            continue
        kind, name, status = c.get("kind"), c.get("name"), c.get("status")
        if kind not in KINDS or not isinstance(name, str) or not name.strip():
            add("E_CLAIM", where, "known kind and nonempty name required")
            continue
        pair = (kind, name.casefold())
        if pair in seen:
            add("E_DUPLICATE", where, "claim kind and name must be unique")
        seen.add(pair)
        if status not in STATUSES:
            add("E_STATUS", where, "status must be UNKNOWN, REPORTED, or OBSERVED")
            continue
        value, ev = c.get("value"), c.get("evidence")
        if status == "UNKNOWN":
            if value is not None or ev is not None:
                add("E_UNKNOWN", where, "UNKNOWN must have null value and evidence")
            continue
        if value is None or not isinstance(ev, dict):
            add("E_EVIDENCE", where, "value and evidence required")
            continue
        for key in ("ref", "scope", "observedAt", "expiresAt"):
            if not isinstance(ev.get(key), str) or not ev[key].strip():
                add("E_EVIDENCE", where + ".evidence." + key, "nonempty string required")
        observed, expires = _date(ev.get("observedAt")), _date(ev.get("expiresAt"))
        if observed is None or expires is None or (observed and expires and expires < observed):
            add("E_DATE", where, "valid observation and expiry dates in order required")
        elif expires < today:
            add("E_STALE", where, "expired claim; reverify before reuse")
        if status == "OBSERVED":
            if ev.get("kind") != "tenant":
                add("E_TENANT", where, "OBSERVED requires tenant evidence")
            for key in ("tenant", "selector", "parserVersion", "windowStart", "windowEnd", "queryId"):
                if not isinstance(ev.get(key), str) or not ev[key].strip():
                    add("E_TENANT", where + ".evidence." + key, "tenant observation required")
            try:
                start = datetime.fromisoformat(ev["windowStart"].replace("Z", "+00:00"))
                end = datetime.fromisoformat(ev["windowEnd"].replace("Z", "+00:00"))
                if start.tzinfo is None or end.tzinfo is None or end <= start:
                    raise ValueError()
            except (KeyError, TypeError, ValueError):
                add("E_WINDOW", where, "bounded UTC window required")
        if kind == "field" and (not isinstance(value, dict) or not isinstance(value.get("type"), str) or not value["type"]):
            add("E_FIELD_TYPE", where, "field value requires type")
    missing = sorted(REQUIRED_KINDS - {c.get("kind") for c in claims if isinstance(c, dict)})
    if missing:
        add("E_CATEGORIES", "claims", "missing: " + ", ".join(missing))
    return findings


def observed_schema(profile, *, tenant, parser_version, today=None):
    findings = validate(profile, today=today)
    if findings:
        return {"ok": False, "findings": findings}
    if profile.get("template") is not False:
        return {"ok": False, "findings": [{"code": "E_TEMPLATE", "message": "starter templates cannot supply tenant fields"}]}
    claims = profile["claims"]
    def one(kind):
        return next((c for c in claims if c["kind"] == kind and c["status"] == "OBSERVED"), None)
    selector, parser = one("selector"), one("parser_version")
    # Selector and parser version live as claims as well as descriptive source identity.
    if not selector or not parser:
        return {"ok": False, "findings": [{"code": "E_DISCOVERY", "message": "observed selector and parser_version required"}]}
    if parser["value"] != parser_version:
        return {"ok": False, "findings": [{"code": "E_PARSER_CHANGED", "message": "current parser version differs from profile"}]}
    fields = [c for c in claims if c["kind"] == "field" and c["status"] == "OBSERVED"]
    if not fields:
        return {"ok": False, "findings": [{"code": "E_FIELDS_UNDISCOVERED", "message": "no observed fields"}]}
    selected = [selector, parser] + fields
    if any(c["evidence"]["tenant"] != tenant or c["evidence"]["parserVersion"] != parser_version or
           c["evidence"]["selector"] != selector["value"] for c in selected):
        return {"ok": False, "findings": [{"code": "E_SCOPE", "message": "tenant, selector, or parser evidence differs"}]}
    dates = [c["evidence"]["observedAt"] for c in selected]
    expiry = min(c["evidence"]["expiresAt"] for c in selected)
    ttl = (_date(expiry) - _date(min(dates))).days
    return {"ok": True, "schemas": {selector["value"]: sorted(c["name"] for c in fields)},
            "schema_cache_version": min(dates) + "T00:00:00Z", "ttl_days": ttl,
            "profile": profile["id"], "profileExpiresAt": expiry, "note": "Profile-derived field list only; dl_intake.py coverage --probe and field gate still apply."}


LINK_RESULTS = {
    ("identity", "exact_verified_key"): "SAME_IDENTITY",
    ("identity", "verified_mapping"): "SAME_IDENTITY",
    ("identity", "alias"): "IDENTITY_ALIAS",
    ("device", "exact_verified_key"): "SAME_DEVICE",
    ("device", "associated"): "ASSOCIATED_DEVICE",
    ("document", "exact_verified_key"): "SAME_DOCUMENT",
    ("document", "similar_name"): "SIMILAR_DOCUMENT",
    ("session", "verified_session_id"): "VERIFIED_SESSION",
    ("session", "time_proximity"): "EVENT_TIME_PROXIMITY",
    ("initiation", "independent_interactive_session"): "HUMAN_INITIATION",
    ("initiation", "app_delegation"): "APPLICATION_ON_BEHALF_OF",
    ("outcome", "observed_event"): "OBSERVED_EVENT",
    ("outcome", "verified_receipt"): "OBSERVED_RECEIPT",
}
STRONG = {"SAME_IDENTITY", "SAME_DEVICE", "SAME_DOCUMENT", "VERIFIED_SESSION", "HUMAN_INITIATION", "OBSERVED_RECEIPT"}


def evaluate_link(link, *, today=None):
    today = today or datetime.now(timezone.utc).date()
    if not isinstance(link, dict) or link.get("schema") != LINK_SCHEMA:
        return {"ok": False, "code": "E_SCHEMA"}
    result = LINK_RESULTS.get((link.get("kind"), link.get("basis")))
    if not result:
        return {"ok": False, "code": "E_RELATION"}
    ev = link.get("evidence") or {}
    observed, expires = _date(ev.get("observedAt")), _date(ev.get("expiresAt"))
    verified = (ev.get("status") == "OBSERVED" and bool(ev.get("ref")) and bool(ev.get("scope")) and
                bool(ev.get("leftSource")) and bool(ev.get("rightSource")) and observed is not None and
                expires is not None and observed <= today <= expires)
    if link.get("kind") in ("identity", "device", "document", "session") and link.get("basis") in ("exact_verified_key", "verified_session_id"):
        verified = verified and bool(link.get("leftKey")) and link.get("leftKey") == link.get("rightKey")
    if link.get("basis") == "verified_mapping":
        verified = verified and bool(ev.get("mappingRef")) and bool(link.get("leftKey")) and bool(link.get("rightKey"))
    if link.get("basis") == "independent_interactive_session":
        verified = verified and bool(ev.get("independentSource")) and bool(ev.get("sessionRef"))
    if link.get("basis") == "verified_receipt":
        verified = verified and bool(ev.get("receiptRef"))
    seconds_apart = None
    if link.get("kind") == "session" and link.get("basis") == "time_proximity":
        # Ingest timestamps can differ by pipeline lag and cannot establish event order.
        try:
            left = datetime.fromisoformat(link["leftTime"].replace("Z", "+00:00"))
            right = datetime.fromisoformat(link["rightTime"].replace("Z", "+00:00"))
            seconds_apart = abs((right - left).total_seconds())
            bound = link.get("maxSkewSeconds")
            verified = (verified and ev.get("clockVerified") is True and link.get("timeBasis") == "event" and
                        left.tzinfo is not None and right.tzinfo is not None and
                        isinstance(bound, (int, float)) and not isinstance(bound, bool) and
                        bound >= 0 and seconds_apart <= bound)
        except (KeyError, TypeError, ValueError):
            verified = False
    assertable = result in STRONG and verified
    return {"ok": True, "relation": result if verified else "UNVERIFIED_" + result,
            "canAssert": assertable, "evidenceVerified": verified, "secondsApart": seconds_apart,
            "note": "A weak relation is a lead, not proof of the stronger claim." if not assertable else ""}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)
    v = sub.add_parser("validate")
    v.add_argument("profile")
    s = sub.add_parser("schema")
    s.add_argument("profile")
    s.add_argument("--tenant", required=True)
    s.add_argument("--parser-version", required=True)
    l = sub.add_parser("link")
    l.add_argument("link")
    a = ap.parse_args(argv)
    try:
        data = json.loads(Path(a.profile if a.command != "link" else a.link).read_text(encoding="utf-8"))
        if a.command == "validate":
            findings = validate(data)
            out = {"ok": not findings, "schema": SCHEMA, "findings": findings}
        elif a.command == "schema":
            out = observed_schema(data, tenant=a.tenant, parser_version=a.parser_version)
        else:
            out = evaluate_link(data)
    except (OSError, json.JSONDecodeError) as e:
        out = {"ok": False, "code": "E_READ", "message": str(e)}
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

