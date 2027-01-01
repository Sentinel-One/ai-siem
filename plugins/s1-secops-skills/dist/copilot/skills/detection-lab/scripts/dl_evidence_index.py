#!/usr/bin/env python3
"""Recover a previously accepted monitor assessment from a local, hashed index.

Usage: dl_evidence_index.py lookup MONITOR_NAME [--index PATH]

The default index is DETECTION_LAB_EVIDENCE_INDEX or
proof-runs/evidence-index.json. This script is offline and read-only. It does
not infer a decision from a query or turn historical evidence into field proof.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import emit  # noqa: E402
from dl_monitors import monitor_list, parse_relaxed  # noqa: E402
from dl_profile import validate as validate_profile  # noqa: E402

SCHEMA = "dl-evidence-index/1"
PROFILE_SCHEMA = "dl-source-profile/1"
DEFAULT_INDEX = "proof-runs/evidence-index.json"
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


class EvidenceError(ValueError):
    pass


def _path(index: Path, value: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise EvidenceError("indexed path is missing")
    p = Path(value).expanduser()
    return p if p.is_absolute() else index.parent / p


def _verified_file(index: Path, ref: dict, path_key: str, hash_key: str) -> tuple[Path, bytes]:
    if not isinstance(ref, dict):
        raise EvidenceError("file reference must be an object")
    expected = ref.get(hash_key)
    if not isinstance(expected, str) or not HEX64.fullmatch(expected):
        raise EvidenceError(f"{hash_key} must be a SHA-256 hex digest")
    p = _path(index, ref.get(path_key))
    try:
        data = p.read_bytes()
    except OSError as exc:
        raise EvidenceError(f"cannot read {p}: {exc.strerror or exc}") from exc
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected.lower():
        raise EvidenceError(f"SHA-256 mismatch for {p}: expected {expected.lower()}, got {actual}")
    return p, data


def _json(data: bytes, label: str) -> dict:
    try:
        obj = json.loads(data.decode("utf-8-sig"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"{label} is not a JSON object: {exc}") from exc
    if not isinstance(obj, dict):
        raise EvidenceError(f"{label} must be a JSON object")
    return obj


def _source_export(export: bytes, body: str, version: object) -> None:
    """Check the saved /scalyr/monitors envelope, including unescaped exports.

    Some saved tool outputs contain an unescaped HJSON content string and are
    not valid JSON. Exact body containment plus anchored name/version headers
    verifies those exports without rewriting their bytes.
    """
    try:
        text = export.decode("utf-8-sig")
    except UnicodeError as exc:
        raise EvidenceError(f"source export is not UTF-8: {exc}") from exc
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        name = re.search(r'^\s*"name"\s*:\s*"([^"]+)"\s*,?\s*$', text, re.M)
        found = re.search(r'^\s*"version"\s*:\s*(\d+)\s*,?\s*$', text, re.M)
        content_ok = body in text
        if not (name and name.group(1) == "/scalyr/monitors" and found and
                found.group(1) == str(version) and content_ok):
            raise EvidenceError("saved export does not contain the expected /scalyr/monitors version and body")
    else:
        if not isinstance(obj, dict) or obj.get("name") != "/scalyr/monitors" or \
                str(obj.get("version")) != str(version) or obj.get("content") != body:
            raise EvidenceError("saved export does not match the indexed /scalyr/monitors version and body")


def lookup(index_path: str, name: str) -> dict:
    index = Path(index_path).expanduser().resolve()
    try:
        manifest = _json(index.read_bytes(), "evidence index")
    except OSError as exc:
        raise EvidenceError(f"cannot read evidence index {index}: {exc.strerror or exc}") from exc
    if manifest.get("schema") != SCHEMA:
        raise EvidenceError(f"evidence index schema must be {SCHEMA}")
    entries = manifest.get("monitors")
    profiles = manifest.get("sourceProfiles")
    if not isinstance(entries, list) or not isinstance(profiles, list):
        raise EvidenceError("evidence index needs monitors and sourceProfiles lists")
    hits = [e for e in entries if isinstance(e, dict) and e.get("name") == name]
    if not hits:
        return {"schema": "dl-evidence-lookup/1", "status": "NOT_FOUND", "name": name,
                "index": str(index), "decision": None}
    if len(hits) != 1:
        raise EvidenceError(f"multiple index entries for exact monitor name {name!r}")
    entry = hits[0]
    profile_id = entry.get("sourceProfile")
    matches = [p for p in profiles if isinstance(p, dict) and p.get("id") == profile_id]
    if len(matches) != 1:
        raise EvidenceError(f"source profile {profile_id!r} is missing or ambiguous")
    profile_ref = matches[0]
    profile_path, profile_bytes = _verified_file(index, profile_ref, "path", "sha256")
    profile = _json(profile_bytes, "source profile")
    if profile.get("schema") != PROFILE_SCHEMA or profile.get("id") != profile_id:
        raise EvidenceError("source profile schema or id does not match the index")
    if profile.get("template") is not False:
        raise EvidenceError("source profile is a starter template, not a local assessment")
    profile_findings = validate_profile(profile)
    if profile_findings:
        raise EvidenceError(f"source profile is invalid or stale: {profile_findings[0]['code']}")

    config = entry.get("config")
    config_path, config_bytes = _verified_file(index, config, "path", "sha256")
    try:
        body = config_bytes.decode("utf-8-sig")
        parsed = parse_relaxed(body)
    except (UnicodeError, ValueError) as exc:
        raise EvidenceError(f"monitor configuration cannot be parsed: {exc}") from exc
    export_path, export_bytes = _verified_file(index, config, "exportPath", "exportSha256")
    if not isinstance(config.get("version"), int) or isinstance(config["version"], bool):
        raise EvidenceError("config.version must be an integer")
    _source_export(export_bytes, body, config["version"])
    monitors, _ = monitor_list(parsed)
    queries = []
    for mon in monitors:
        attrs = mon.get("logAttributes") or mon.get("attrs") or {}
        if not isinstance(attrs, dict) or attrs.get("pqEvent") != name and attrs.get("pqAlert") != name:
            continue
        queries.extend(q.get("query") for q in (mon.get("queries") or [mon]) if isinstance(q, dict))
    if len(queries) != 1 or not isinstance(queries[0], str):
        raise EvidenceError(f"configuration has {len(queries)} queries for {name!r}; expected exactly one")
    expected_query = entry.get("querySha256")
    if not isinstance(expected_query, str) or not HEX64.fullmatch(expected_query):
        raise EvidenceError("querySha256 must be a SHA-256 hex digest")
    query_hash = hashlib.sha256(queries[0].encode("utf-8")).hexdigest()
    if query_hash != expected_query.lower():
        raise EvidenceError(f"original query hash mismatch for {name!r}: expected {expected_query.lower()}, got {query_hash}")

    decision = entry.get("decision")
    record_path, record_bytes = _verified_file(index, decision, "recordPath", "recordSha256")
    if decision.get("status") != "accepted" or not decision.get("disposition") or not decision.get("placement"):
        raise EvidenceError("decision must be accepted and name its disposition and placement")
    decision_verification = "hashed record; acceptance transcribed in index"
    if record_path.suffix.lower() == ".json":
        record = _json(record_bytes, "accepted decision record")
        expected = {"schema": "dl-accepted-decision/1", "name": name, "status": "accepted",
                    "disposition": decision["disposition"], "placement": decision["placement"]}
        if any(record.get(key) != value for key, value in expected.items()):
            raise EvidenceError("indexed decision differs from the accepted decision record")
        decision_verification = "structured accepted record"
    return {"schema": "dl-evidence-lookup/1", "status": "VERIFIED", "name": name,
            "index": str(index), "sourceProfile": {"id": profile_id, "path": str(profile_path),
                                                   "sha256": profile_ref["sha256"].lower()},
            "config": {"path": str(config_path), "sha256": config["sha256"].lower(),
                       "exportPath": str(export_path), "exportSha256": config["exportSha256"].lower(),
                       "version": config["version"]},
            "originalQuerySha256": query_hash,
            "decision": {"status": "accepted", "disposition": decision["disposition"],
                         "placement": decision["placement"], "recordPath": str(record_path),
                         "recordSha256": decision["recordSha256"].lower(),
                         "verification": decision_verification},
            "limits": ["historical decision only; field coverage, placement backtest, tenant state and write gates remain separate"]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)
    q = sub.add_parser("lookup")
    q.add_argument("name", help="exact monitor label")
    q.add_argument("--index", default=os.environ.get("DETECTION_LAB_EVIDENCE_INDEX", DEFAULT_INDEX))
    args = ap.parse_args(argv)
    try:
        result = lookup(args.index, args.name)
    except EvidenceError as exc:
        emit({"schema": "dl-evidence-lookup/1", "status": "INVALID", "name": args.name,
              "index": str(Path(args.index).expanduser()), "decision": None, "reason": str(exc)})
        return 2
    emit(result)
    return 0 if result["status"] == "VERIFIED" else 1


if __name__ == "__main__":
    sys.exit(main())
