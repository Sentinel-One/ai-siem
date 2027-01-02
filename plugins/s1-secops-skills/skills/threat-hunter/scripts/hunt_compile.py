#!/usr/bin/env python3
"""Compile the threat-hunter library into bounded, read-only PowerQuery plan items.

Standard library only, offline. No credentials. The output is a plan of `powerquery_run`
calls in the post-mortem case format, so `storyline_case.py ingest-pq` records each result
(redaction, status, truncation) and `gen_query_annex.py` cites it.

Subcommands:
  validate                      check the library (ids, techniques, tactics, roles, kinds, shapes)
  registry-plan  --case-dir D   probe queries that measure field population per source and event type
  registry-build --case-dir D   build hunt_registry.json from the ingested probe results
  compile --tier 0|1|2|full     write <case>/analysis/hunt/plan_tier<N>.json
  spot <id|prefix*|word> ...    print ready queries for a spot check, with no case or registry

A hunt the tenant cannot run is skipped with a reason. Skips are coverage findings.
"""

import argparse
import errno
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
ASSETS = SKILL / "assets"
POSTMORTEM = Path(os.environ.get("S1_POSTMORTEM_DIR")
                  or SKILL.parent / "sdl-solutions" / "scripts" / "postmortem")
UTC = timezone.utc

ID = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\[\*\])?(?:\.[A-Za-z_][A-Za-z0-9_]*(?:\[\*\])?)*$")
SEVERITIES = {"low": 10, "medium": 25, "high": 45, "critical": 65}
FAMILIES = {"endpoint", "identity", "network", "proxy", "cloud", "saas", "email"}
ENTITY_TYPES = {"host", "user", "ip", "domain", "hash"}
SHAPES = {"match", "threshold", "burst", "distinct", "fail_then_success", "first_seen", "beacon", "volume",
          "travel", "filter"}
OPS = {"contains_any", "not_contains_any", "equals_any", "equals_num", "gt_num", "present", "absent", "is_true", "any", "all"}
FILTER_TESTS = {"nonstandard_port", "external_ip", "lookalike_domain", "ransom_ext"}
# SentinelOne's own derived records quote detections; they are never hunted as raw telemetry.
DERIVED_SOURCES = {"alert", "indicator", "activityfeed", "asset", "assets", "vulnerability", "misconfiguration",
                   "finding"}
DERIVED_ROLES = {"process", "parent_process", "target_process", "cmdline", "spawn_parent", "spawn_child",
                 "process_any", "event_type"}
DISCRIMINATORS_DEFAULT = ["event.type", "winEventLog.id", "activity_name", "class_uid"]
PROBE_CHUNK = 40
MAX_VALUE = 512
NS_PER_MINUTE = 60 * 1_000_000_000


# ---------------------------------------------------------------------------------------------
# Post-mortem helpers (evidence paths, read-only guard, redaction). One implementation, reused.
# ---------------------------------------------------------------------------------------------

def postmortem():
    if not (POSTMORTEM / "storyline_case.py").is_file():
        raise SystemExit(f"Post-mortem scripts not found at {POSTMORTEM}. Install the sdl-solutions skill "
                         "beside threat-hunter, or set S1_POSTMORTEM_DIR.")
    if str(POSTMORTEM) not in sys.path:
        sys.path.insert(0, str(POSTMORTEM))
    import storyline_case  # noqa: E402
    import edr_fields  # noqa: E402
    return storyline_case, edr_fields


def read_json(path):
    with Path(path).open(encoding="utf-8-sig") as stream:
        return json.load(stream)


LOCK_OFFSET = 1024


@contextmanager
def run_lock(root, command):
    """One writer per case. A second threat-hunter command that rewrites plans, results or state while
    another is running refuses at once instead of racing it. The OS releases the lock if a run dies."""
    path = Path(root) / "analysis" / "hunt" / ".run.lock"
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    stream = os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT, 0o600), "r+", encoding="utf-8")
    try:
        if os.name == "nt":
            import msvcrt
            stream.seek(LOCK_OFFSET)  # lock past the holder text so a refused run can still read it
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK, errno.EDEADLK):
            stream.close()
            raise  # not contention (for example a file system without locks): show the real error
        try:
            stream.seek(0)
            holder = stream.read(LOCK_OFFSET).strip()
        except OSError:
            holder = ""
        stream.close()
        raise SystemExit(f"Another threat-hunter command is writing this case ({holder or 'holder unknown'}). "
                         "Wait for it to finish, then run this again. Two runs on one case overwrite each "
                         "other's plans and results.") from None
    try:
        stream.seek(0)
        stream.truncate()
        stream.write(f"pid {os.getpid()}, {command}, since {now_iso()}\n")
        stream.flush()
        yield
    finally:
        stream.close()


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    os.replace(tmp, path)


def now_iso():
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------------------------
# Library
# ---------------------------------------------------------------------------------------------

PACKS_ENV = "S1_HUNT_PACKS_DIR"


def pack_dirs():
    """Private hunt packs: directories listed in S1_HUNT_PACKS_DIR (os.pathsep-separated)."""
    raw = os.environ.get(PACKS_ENV, "")
    dirs = [Path(d).expanduser() for d in raw.split(os.pathsep) if d.strip()]
    missing = [str(d) for d in dirs if not d.is_dir()]
    if missing:
        raise SystemExit(f"{PACKS_ENV} names a folder that does not exist: {', '.join(missing)}")
    return dirs


def overlay_pack(lib, pack):
    """Merge one private pack into the library. A hunt, DFIR query or playbook with a public id replaces
    it; roles.json may add roles, kinds and source overrides and extend existing role paths."""
    digest = hashlib.sha256()
    info = {"name": pack.name, "hunts": 0, "dfir": 0, "playbooks": 0, "replaced": []}
    files = sorted(pack.glob("hunts/*.json")) + sorted(pack.glob("dfir_packs/*.json"))
    files += [f for f in (pack / "cve_playbooks.json", pack / "roles.json") if f.is_file()]
    for path in files:
        digest.update(path.read_bytes())

    def merge(items, new, key):
        index = {x["id"]: i for i, x in enumerate(items)}
        for entry in new:
            if entry.get("id") in index:
                items[index[entry["id"]]] = entry
                info["replaced"].append(entry["id"])
            else:
                items.append(entry)
            info[key] += 1

    for path in sorted(pack.glob("hunts/*.json")):
        merge(lib["hunts"], [{**h, "_file": f"{pack.name}/{path.name}", "_private": True}
                             for h in read_json(path).get("hunts", [])], "hunts")
    for path in sorted(pack.glob("dfir_packs/*.json")):
        merge(lib["packs"], [{**q, "_file": f"{pack.name}/{path.name}", "_private": True}
                             for q in read_json(path).get("queries", [])], "dfir")
    if (pack / "cve_playbooks.json").is_file():
        merge(lib["playbooks"], read_json(pack / "cve_playbooks.json").get("playbooks", []), "playbooks")
    if (pack / "roles.json").is_file():
        extra = read_json(pack / "roles.json")
        for role, spec in extra.get("roles", {}).items():
            if role in lib["roles"].setdefault("roles", {}):
                for key in ("paths", "fallbackPaths"):
                    paths = lib["roles"]["roles"][role].setdefault(key, [])
                    paths += [x for x in spec.get(key, []) if x not in paths]
            else:
                lib["roles"]["roles"][role] = spec
        for kind, entries in extra.get("kinds", {}).items():
            lib["roles"].setdefault("kinds", {}).setdefault(kind, []).extend(entries)
        for source, mapping in extra.get("sourceOverrides", {}).items():
            lib["roles"].setdefault("sourceOverrides", {}).setdefault(source, {}).update(mapping)
    info["sha256"] = digest.hexdigest()
    lib["privatePacks"].append(info)


# Per-tenant tuning keys: numbers only, never the shape kind, roles or predicates.
TUNABLE = {"minCount", "minPerBucket", "minSum", "min", "maxCount", "minDistinct", "minBuckets", "minTotal",
           "maxCv", "withinMinutes", "minFailures", "baselineDays", "noveltyKeys"}
# Smallest value that still means something for the shape (a beacon needs two buckets to have a rhythm).
TUNABLE_MIN = {"minCount": 1, "minPerBucket": 1, "minDistinct": 1, "minBuckets": 2, "minTotal": 1, "withinMinutes": 1,
               "minFailures": 1, "baselineDays": 1}


def override_problems(lib, overrides):
    hunts = {h["id"]: h for h in lib["hunts"]}
    problems = []
    for hid, spec in (overrides or {}).items():
        where = f"case.json hunt.overrides[{hid}]"
        if hid not in hunts:
            problems.append(f"{where}: no such hunt")
            continue
        if not isinstance(spec, dict) or set(spec) - {"shape", "bucketMinutes", "severity", "disabled", "reason"}:
            problems.append(f"{where}: allowed keys are shape, bucketMinutes, severity, disabled, reason")
            continue
        shape = spec.get("shape") or {}
        if not isinstance(shape, dict):
            problems.append(f"{where}: shape must be an object of tunable values")
            shape = {}
        for key, value in shape.items():
            floor = TUNABLE_MIN.get(key, 0)
            if key not in TUNABLE:
                problems.append(f"{where}: shape.{key} is not tunable (allowed: {', '.join(sorted(TUNABLE))})")
            elif isinstance(value, bool) or not isinstance(value, (int, float)) or value < floor:
                problems.append(f"{where}: shape.{key} must be a number >= {floor}")
        bucket = spec.get("bucketMinutes")
        if bucket is not None and (isinstance(bucket, bool) or not isinstance(bucket, int) or not 1 <= bucket <= 1440):
            problems.append(f"{where}: bucketMinutes must be a whole number from 1 to 1440")
        if spec.get("severity") is not None and spec["severity"] not in SEVERITIES:
            problems.append(f"{where}: severity must be one of {sorted(SEVERITIES)}")
        if "disabled" in spec and not isinstance(spec["disabled"], bool):
            problems.append(f"{where}: disabled must be true or false")
        if spec.get("disabled") and not str(spec.get("reason", "")).strip():
            problems.append(f"{where}: a disabled hunt needs a reason, so the report can say why it did not run")
    return problems


def apply_overrides(lib, overrides):
    """Apply case.json hunt.overrides: tune numeric shape values and leg buckets, change severity, or
    disable a hunt for this tenant. Records what changed in lib['tuned'] and lib['disabled']."""
    problems = override_problems(lib, overrides)
    if problems:
        raise SystemExit("\n".join(problems))
    tuned, disabled, kept = {}, [], []
    for hunt in lib["hunts"]:
        spec = (overrides or {}).get(hunt["id"])
        if not spec:
            kept.append(hunt)
            continue
        if spec.get("disabled"):
            disabled.append({"hunt": hunt["id"], "reason": spec.get("reason", "")})
            continue
        hunt = json.loads(json.dumps(hunt))
        change = {}
        for key, value in (spec.get("shape") or {}).items():
            if hunt["shape"].get(key) != value:
                change[f"shape.{key}"] = [hunt["shape"].get(key), value]
                hunt["shape"][key] = value
        if spec.get("bucketMinutes"):
            for leg in hunt.get("legs", []):
                current = leg.get("bucketMinutes") or (60 if hunt["shape"].get("kind") == "beacon" else None)
                if current and current != spec["bucketMinutes"]:
                    change[f"{leg.get('name')}.bucketMinutes"] = [current, spec["bucketMinutes"]]
                    leg["bucketMinutes"] = spec["bucketMinutes"]
        if spec.get("severity") and spec["severity"] != hunt.get("severity"):
            change["severity"] = [hunt.get("severity"), spec["severity"]]
            hunt["severity"] = spec["severity"]
        if change:
            tuned[hunt["id"]] = {"changes": change, "reason": spec.get("reason", "")}
        kept.append(hunt)
    lib["hunts"], lib["tuned"], lib["disabled"] = kept, tuned, disabled
    return lib


def tenant_library(case, assets=ASSETS):
    """The library as this tenant runs it: public assets, private packs from S1_HUNT_PACKS_DIR, then
    the case's hunt.overrides."""
    return apply_overrides(load_library(assets), (case or {}).get("hunt", {}).get("overrides"))


def load_library(assets=ASSETS, pack_paths=None):
    roles = read_json(assets / "roles.json")
    catalogue = read_json(assets / "attack" / "enterprise-attack.json")
    hunts = []
    for path in sorted((assets / "hunts").glob("*.json")):
        data = read_json(path)
        for hunt in data.get("hunts", []):
            hunts.append({**hunt, "_file": path.name})
    packs = []
    selection = {}
    pack_dir = assets / "dfir_packs"
    if pack_dir.is_dir():
        for path in sorted(pack_dir.glob("*.json")):
            if path.name == "selection.json":
                selection = read_json(path)
                continue
            data = read_json(path)
            for query in data.get("queries", []):
                packs.append({**query, "_file": path.name})
    playbooks = read_json(assets / "cve_playbooks.json").get("playbooks", []) if (assets / "cve_playbooks.json").is_file() else []
    lib = {"roles": roles, "catalogue": catalogue, "hunts": hunts, "packs": packs, "selection": selection,
           "playbooks": playbooks, "privatePacks": [], "tuned": {}, "disabled": []}
    for pack in (pack_dirs() if pack_paths is None else pack_paths):
        overlay_pack(lib, pack)
    return lib


def known_roles(roles):
    return set(roles.get("roles", {})) | set(roles.get("derived", {}))


def predicate_roles(pred):
    if pred.get("op") in ("any", "all"):
        for child in pred.get("of", []):
            yield from predicate_roles(child)
    elif "role" in pred:
        yield pred["role"]


def key_roles(keys):
    for key in keys or []:
        if isinstance(key, list):
            yield from key
        else:
            yield key


def check_leg(leg, where, roles, errors):
    names = known_roles(roles)
    kinds = roles.get("kinds", {})
    for kind in leg.get("kinds", []):
        if kind != "any" and kind not in kinds:
            errors.append(f"{where}: unknown kind {kind!r}")
    for pred in leg.get("where", []):
        check_predicate(pred, where, names, errors)
    for role in [*key_roles(leg.get("keys")), *key_roles(leg.get("optionalKeys")), *leg.get("sums", [])]:
        if role not in names and role != "tb":
            errors.append(f"{where}: unknown role {role!r}")
    if not leg.get("keys"):
        errors.append(f"{where}: a leg needs at least one key")
    minutes = leg.get("bucketMinutes")
    if minutes is not None and (type(minutes) is not int or minutes < 1):
        errors.append(f"{where}: bucketMinutes must be a positive integer")


def check_predicate(pred, where, names, errors):
    op = pred.get("op")
    if op not in OPS:
        errors.append(f"{where}: unknown predicate op {op!r}")
        return
    if op in ("any", "all"):
        if not pred.get("of"):
            errors.append(f"{where}: {op} needs a non-empty 'of'")
        for child in pred.get("of", []):
            check_predicate(child, where, names, errors)
        return
    if pred.get("role") not in names:
        errors.append(f"{where}: unknown role {pred.get('role')!r}")
    if op in ("contains_any", "not_contains_any", "equals_any"):
        values = pred.get("values")
        if not isinstance(values, list) or not values:
            errors.append(f"{where}: {op} needs a non-empty values list")
        elif any(not isinstance(v, (str, int, float)) or isinstance(v, bool) for v in values):
            errors.append(f"{where}: values must be strings or numbers")
    if op in ("equals_num", "gt_num"):
        values = pred.get("values")
        if not isinstance(values, list) or not values or any(not re.fullmatch(r"\d+", str(v)) for v in values):
            errors.append(f"{where}: {op} needs values as digit strings")
        elif op == "gt_num" and len(values) != 1:
            errors.append(f"{where}: gt_num takes exactly one value")


def check_shape(hunt, where, roles, errors):
    shape = hunt.get("shape", {})
    kind = shape.get("kind")
    names = known_roles(roles)
    if kind not in SHAPES:
        errors.append(f"{where}: unknown shape {kind!r}")
        return
    legs = [leg.get("name") for leg in hunt.get("legs", [])]
    if kind == "fail_then_success" and sorted(legs) != ["fail", "success"]:
        errors.append(f"{where}: fail_then_success needs legs named fail and success")
    if kind == "distinct":
        for field in ("by", "distinctOf"):
            if shape.get(field) not in names:
                errors.append(f"{where}: distinct.{field} must be a role")
    if kind == "volume" and shape.get("sumRole") not in names:
        errors.append(f"{where}: volume.sumRole must be a role")
    if kind == "filter":
        if shape.get("test") not in FILTER_TESTS:
            errors.append(f"{where}: filter.test must be one of {sorted(FILTER_TESTS)}")
        if shape.get("role") not in names:
            errors.append(f"{where}: filter.role must be a role")
    if kind in ("burst", "beacon") or (kind == "distinct" and shape.get("perBucket")):
        if not any(leg.get("bucketMinutes") for leg in hunt.get("legs", [])) and kind != "beacon":
            errors.append(f"{where}: {kind} needs bucketMinutes on its leg")
    if kind == "first_seen" and not hunt.get("anomaly"):
        errors.append(f"{where}: first_seen hunts are baseline hunts; set anomaly: true")


PLAYBOOK_FIELDS = {"software", "software_vendor", "title", "any"}


def validate(lib):
    errors = []
    roles, catalogue = lib["roles"], lib["catalogue"]
    techniques = catalogue["techniques"]
    tactics = {t["id"] if isinstance(t, dict) else t for t in catalogue["tactics"]}
    seen = {}
    for role, spec in roles.get("roles", {}).items():
        if spec.get("entity") not in (None, "host", "user", "ip", "domain", "url", "process", "cmdline", "file",
                                      "hash", "package"):
            errors.append(f"roles.json: role {role} has an unknown entity type {spec.get('entity')!r}")
        for path in spec.get("paths", []) + spec.get("fallbackPaths", []) + spec.get("probeWith", []):
            if not FIELD.match(path):
                errors.append(f"roles.json: role {role} path {path!r} is not a dotted field (indexed [0] paths are refused)")
    for source, mapping in roles.get("sourceOverrides", {}).items():
        for path, role in mapping.items():
            if not FIELD.match(path) or role not in known_roles(roles):
                errors.append(f"roles.json: sourceOverrides[{source}] {path!r} -> {role!r} is invalid")
    for kind, entries in roles.get("kinds", {}).items():
        for entry in entries:
            if not FIELD.match(entry.get("field", "")) or not entry.get("values"):
                errors.append(f"roles.json: kind {kind} has an entry without a field or values")
    for hunt in lib["hunts"]:
        hid = hunt.get("id", "")
        where = f"{hunt['_file']}:{hid}"
        if not ID.match(hid):
            errors.append(f"{where}: id does not match {ID.pattern}")
        if hid in seen:
            errors.append(f"{where}: duplicate id (also in {seen[hid]})")
        seen[hid] = hunt["_file"]
        tech = hunt.get("technique", "")
        if not TECHNIQUE.match(tech) or tech not in techniques:
            hint = catalogue.get("remap", {}).get(tech)
            errors.append(f"{where}: technique {tech!r} is not live in ATT&CK {catalogue['attack']['version']}"
                          + (f" (use {hint})" if hint else ""))
        elif hunt.get("tactic") not in techniques[tech]["tactics"]:
            errors.append(f"{where}: tactic {hunt.get('tactic')} is not a tactic of {tech}")
        if hunt.get("tactic") not in tactics:
            errors.append(f"{where}: unknown tactic {hunt.get('tactic')!r}")
        if hunt.get("severity") not in SEVERITIES:
            errors.append(f"{where}: severity must be one of {sorted(SEVERITIES)}")
        if not set(hunt.get("families", [])) or set(hunt.get("families", [])) - FAMILIES:
            errors.append(f"{where}: families must be a non-empty subset of {sorted(FAMILIES)}")
        for field in ("title", "description", "noise"):
            if not str(hunt.get(field, "")).strip():
                errors.append(f"{where}: {field} is required")
        if not hunt.get("legs"):
            errors.append(f"{where}: at least one leg is required")
        for leg in hunt.get("legs", []):
            check_leg(leg, f"{where}/{leg.get('name')}", roles, errors)
        check_shape(hunt, where, roles, errors)
    selection = lib["selection"]
    pack_ids = set()
    for query in lib["packs"]:
        qid = query.get("id", "")
        where = f"dfir_packs/{query['_file']}:{qid}"
        if not ID.match(qid):
            errors.append(f"{where}: id does not match {ID.pattern}")
        if qid in seen:
            errors.append(f"{where}: duplicate id (also in {seen[qid]})")
        seen[qid] = query["_file"]
        pack_ids.add(qid)
        for tech in query.get("techniques", []):
            if tech not in techniques:
                errors.append(f"{where}: technique {tech!r} is not live")
        if query.get("tactic") != "context" and query.get("tactic") not in tactics:
            errors.append(f"{where}: unknown tactic {query.get('tactic')!r}")
        if not set(query.get("pivots", [])) or set(query.get("pivots", [])) - ENTITY_TYPES:
            errors.append(f"{where}: pivots must be a non-empty subset of {sorted(ENTITY_TYPES)}")
        if set(query.get("families", [])) - FAMILIES:
            errors.append(f"{where}: unknown families")
        check_leg(query.get("leg", {}), where, roles, errors)
    for entity, ids in selection.get("core", {}).items():
        for qid in ids:
            if qid not in pack_ids:
                errors.append(f"selection.json: core[{entity}] names unknown query {qid!r}")
    for source, targets in selection.get("pivotMap", {}).items():
        for tactic in [source, *targets]:
            if tactic not in tactics:
                errors.append(f"selection.json: pivotMap uses unknown tactic {tactic!r}")
    for entity, rnames in selection.get("pivotRoles", {}).items():
        for role in rnames:
            if role not in known_roles(roles):
                errors.append(f"selection.json: pivotRoles[{entity}] uses unknown role {role!r}")
    hunt_ids = {h.get("id") for h in lib["hunts"]}
    book_ids = set()
    for book in lib.get("playbooks", []):
        bid = book.get("id", "")
        where = f"cve_playbooks.json:{bid}"
        if not ID.match(bid) or bid in book_ids:
            errors.append(f"{where}: id is missing, malformed or duplicated")
        book_ids.add(bid)
        if not str(book.get("title", "")).strip():
            errors.append(f"{where}: title is required")
        rules = book.get("match", {})
        if bid != "generic_exploitation" and not rules and not book.get("cves"):
            errors.append(f"{where}: needs match rules or a cves list")
        for field, pattern in rules.items():
            if field not in PLAYBOOK_FIELDS:
                errors.append(f"{where}: match field {field!r} is not one of {sorted(PLAYBOOK_FIELDS)}")
            try:
                re.compile(pattern)
            except re.error as exc:
                errors.append(f"{where}: match[{field}] is not a valid regex ({exc})")
        for cve in book.get("cves", []):
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
                errors.append(f"{where}: {cve!r} is not a CVE id")
        if not book.get("hunts"):
            errors.append(f"{where}: at least one hunt is required")
        for hid in book.get("hunts", []):
            if hid not in hunt_ids:
                errors.append(f"{where}: unknown hunt {hid!r}")
        for qid in book.get("dfir", []):
            if qid not in pack_ids:
                errors.append(f"{where}: unknown DFIR query {qid!r}")
    if lib.get("playbooks") and "generic_exploitation" not in book_ids:
        errors.append("cve_playbooks.json: the generic_exploitation fallback is required")
    return errors


# ---------------------------------------------------------------------------------------------
# Query values
# ---------------------------------------------------------------------------------------------

def value_problem(value):
    if isinstance(value, bool):
        return "is a boolean"
    if isinstance(value, (int, float)):
        return None
    if not isinstance(value, str) or not value:
        return "is empty"
    if len(value) > MAX_VALUE:
        return f"is longer than {MAX_VALUE} characters"
    if re.search(r"[\x00-\x1f\x7f‪-‮⁦-⁩]", value):
        return "holds a control or bidirectional character"
    return None


def literal(value, double=False):
    problem = value_problem(value)
    if problem:
        raise ValueError(f"query value {str(value)[:40]!r} {problem}")
    if isinstance(value, (int, float)):
        return repr(value)
    escaped = value.replace("\\", "\\\\")
    return f'"{escaped.replace(chr(34), chr(92) + chr(34))}"' if double else f"'{escaped.replace(chr(39), chr(92) + chr(39))}'"


def in_list(field, values):
    return f"{field} in ({', '.join(literal(v) for v in values)})"


# ---------------------------------------------------------------------------------------------
# Registry (field population per source and event type)
# ---------------------------------------------------------------------------------------------

def source_family(roles, text):
    for family, pattern in roles.get("families", []):
        if re.search(pattern, text, re.IGNORECASE):
            return family
    return None


def is_derived(source):
    return source.casefold() in DERIVED_SOURCES


def all_role_paths(roles, source=None):
    paths = []
    for spec in roles.get("roles", {}).values():
        paths.extend(spec.get("paths", []) + spec.get("fallbackPaths", []))
    paths.extend(roles.get("sourceOverrides", {}).get(source, {}).keys())
    for entries in roles.get("kinds", {}).values():
        for entry in entries:
            paths.append(entry["field"])
    return list(dict.fromkeys(p for p in paths if FIELD.match(p)))



IDENTITY_ENTITIES = ("user", "host", "ip")  # entities a hit is grouped by; one value across a source cannot tell them apart


def identity_paths(roles, source=None):
    """Candidate paths of the user, host and IP roles (plain fields only), for the distinct-value probe."""
    spec = roles.get("roles", {})
    paths = [p for r in spec.values() if r.get("entity") in IDENTITY_ENTITIES
             for p in r.get("paths", []) + r.get("fallbackPaths", [])]
    paths += [p for p, r in roles.get("sourceOverrides", {}).get(source, {}).items()
              if spec.get(r, {}).get("entity") in IDENTITY_ENTITIES]
    return list(dict.fromkeys(p for p in paths if FIELD.match(p) and "[*]" not in p))


SCHEMA_STEPS = ("the shared schema discovery every s1-secops skill uses: powerquery_enumerate_sources, then "
                "powerquery_schema_discover per source, written to s1_sdl_schema_cache.json (CLAUDE.md Step 0 to 2)")
UNDISCOVERED = ("no schema in the shared cache; run powerquery_schema_discover for it, add it to the cache's "
                "schemas, then plan again")


def schema_cache_or_exit(path, now=None):
    """The shared schema cache, fresh. The registry only probes fields that discovery has seen."""
    if not path or not Path(path).is_file():
        raise SystemExit(f"registry-plan needs --schema-cache. Build it with {SCHEMA_STEPS}.")
    cache = read_json(path)
    version = cache.get("schema_cache_version")
    try:
        built = datetime.fromisoformat(str(version).replace("Z", "+00:00"))
    except ValueError:
        raise SystemExit(f"{path} has no valid schema_cache_version. Rebuild it with {SCHEMA_STEPS}.")
    ttl = cache.get("ttl_days", 30)
    age = ((now or datetime.now(timezone.utc)) - built).days
    if age > ttl:
        raise SystemExit(f"{path} is {age} days old (ttl_days {ttl}). Refresh it with {SCHEMA_STEPS}.")
    return cache


def cached_fields(schema_cache, source):
    fields = (schema_cache or {}).get("schemas", {}).get(source)
    return set(fields) if isinstance(fields, list) and fields else None


def plausible(path, fields):
    """Keep a candidate path the schema cache shows, a sibling of one (same parent object), or any wildcard
    path whose prefix it shows. A cache built from a few sample events misses sparse fields, so an exact
    match alone would leave populated roles unprobed; counting an absent field costs nothing extra."""
    if fields is None:
        return True
    if "[*]" in path:
        prefix = path.split("[*]")[0]
        return any(f == prefix or f.startswith(prefix + ".") or f.startswith(prefix + "[") for f in fields)
    if path in fields:
        return True
    parent = path.rsplit(".", 1)[0] if "." in path else None
    return bool(parent) and any(f.startswith(parent + ".") for f in fields)


def companion_paths(roles, fields):
    """Paths of roles whose `probeWith` field the schema cache shows. A record type can carry fields too rare
    for a few sample events (the request body of a Kubernetes audit event), in objects of their own."""
    return {p for spec in roles.get("roles", {}).values() if fields and fields & set(spec.get("probeWith", []))
            for p in spec.get("paths", []) + spec.get("fallbackPaths", [])}


REGISTRY_HOURS = 24  # field population needs a representative day, not the whole case window
VALUES_CAP = 50  # values kept per discriminator per event type; past it, a kind resolves on the field


def registry_plan(case_root, case, roles, sources, schema_cache, discriminators, hours=REGISTRY_HOURS,
                  mcp_dir=None):
    """Probe queries over the last `hours` of the case window (0: the whole window)."""
    sc, edr = postmortem()
    start, end = sc.window(case)
    if hours:
        start = max(start, end - timedelta(hours=hours))
    scope = sc.data_lake_scope(case.get("scope"))
    items = []
    for source in sources:
        if is_derived(source):
            continue
        fields = cached_fields(schema_cache, source)
        companions = companion_paths(roles, fields)
        candidates = [p for p in all_role_paths(roles, source)
                      if p not in discriminators and (p in companions or plausible(p, fields))]
        chunks = [candidates[i:i + PROBE_CHUNK] for i in range(0, len(candidates), PROBE_CHUNK)] or [[]]
        slug = slugify(source)
        for index, chunk in enumerate(chunks):
            # An absent wildcard array reads as an empty array, which `!= null` counts on every row: count its
            # length instead (measured on a parser-flattened array and on a source without one).
            lets = [f"a{i} = len({p})" for i, p in enumerate(chunk) if "[*]" in p]
            counts = ", ".join([f"p{i}=count(a{i} > 0)" if "[*]" in p else f"p{i}=count({p} != null)"
                                for i, p in enumerate(chunk)])
            query = (f"tag != 'logVolume' and dataSource.name = {literal(source)}"
                     + (f" | let {', '.join(lets)}" if lets else "")
                     + f" | group n=count(){', ' + counts if counts else ''}"
                     f" by dataSource.vendor, dataSource.category, {', '.join(discriminators)}"
                     " | sort -n | limit 300")
            edr.check_query(query)
            name = f"registry-{slug}-{index}"
            items.extend(plan_items(sc, case_root, case, scope, name, query, start, end,
                                   f"Measure field population per event type in {source}", 300,
                                   extra={"registry": {"source": source, "paths": chunk,
                                                       "discriminators": discriminators}}, mcp_dir=mcp_dir))
        # How many values each identity field holds. A field with one value across the source (a parser
        # constant, such as an identity type written into a user name field) ranks last for its role.
        # Optional: a failed or missing result only leaves the count unknown.
        wanted = [p for p in identity_paths(roles, source) if p in candidates]
        for index in range(0, len(wanted), PROBE_CHUNK):
            chunk = wanted[index:index + PROBE_CHUNK]
            query = (f"tag != 'logVolume' and dataSource.name = {literal(source)}"
                     " | group n=count(), " + ", ".join(f"d{i}=estimate_distinct({p})" for i, p in enumerate(chunk))
                     + " | limit 1")
            edr.check_query(query)
            items.extend(plan_items(sc, case_root, case, scope, f"registry-{slug}-distinct-{index // PROBE_CHUNK}",
                                   query, start, end, f"Count the values of identity fields in {source}", 1,
                                   extra={"registry": {"source": source, "paths": chunk, "measure": "distinct"}},
                                   mcp_dir=mcp_dir))
    return items


def rows_of(path):
    sc, _ = postmortem()
    rows, _meta = sc.read_export(Path(path)) if Path(path).is_file() else ([], {})
    return [row.get("values") if isinstance(row.get("values"), dict) else row for row in rows if isinstance(row, dict)]


def latest_evidence(case_root):
    """Map each ingested label to its newest pq_log record."""
    log = Path(case_root) / "raw" / "pq_log.jsonl"
    latest = {}
    if log.is_file():
        for line in log.read_text(encoding="utf-8").splitlines():
            if line.strip():
                record = json.loads(line)
                latest[(record["label"], record["start"], record["end"], record.get("query"))] = record
                if record.get("query_redacted"):
                    latest[(REDACTED, record["label"], record["start"], record["end"])] = record
    return latest


REDACTED = "<query redacted>"


def find_record(latest, item):
    """The newest ingested record for a plan item. A record whose query was redacted at ingest is
    matched on its label and window, because its stored query no longer equals the plan's."""
    args = item["arguments"]
    record = latest.get((item["label"], args["startTime"], args["endTime"], args["query"]))
    if record is None:
        record = latest.get((REDACTED, item["label"], args["startTime"], args["endTime"]))
    return record


def evidence_rows(case_root, item, latest):
    record = find_record(latest, item)
    if record is None:
        return None, None
    path = Path(case_root) / record["evidence_file"]
    rows = []
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                rows.append(row.get("values") if isinstance(row.get("values"), dict) else row)
    return rows, record


def _numeric(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    try:
        return int(str(value))
    except (TypeError, ValueError):
        try:
            return float(str(value))
        except (TypeError, ValueError):
            return None


def merge_rows(rows, spec):
    """Recombine group-by rows from window parts: sum, min, max per key (the MCP's slice merge)."""
    keys = spec.get("keys", [])
    out, order = {}, []
    for row in rows:
        key = tuple(json.dumps(row.get(f), sort_keys=True, default=str) for f in keys)
        if key not in out:
            out[key] = dict(row)
            order.append(key)
            continue
        acc = out[key]
        for field in spec.get("sum", []):
            a, b = _numeric(acc.get(field)), _numeric(row.get(field))
            if a is not None or b is not None:
                acc[field] = (a or 0) + (b or 0)
        for field, pick in [(f, min) for f in spec.get("min", [])] + [(f, max) for f in spec.get("max", [])]:
            a, b = _numeric(acc.get(field)), _numeric(row.get(field))
            if b is not None and (a is None or pick(a, b) == b):
                acc[field] = row.get(field)
    return [out[k] for k in order]


def apply_post(rows, post):
    """Apply a query's trailing `sort` (nulls last) and `limit` to recombined rows."""
    sort, limit = (post or {}).get("sort"), (post or {}).get("limit")
    if sort:
        fields = [f.strip() for f in re.sub(r"^sort\s+", "", sort, flags=re.I).split(",") if f.strip()]
        for spec in reversed(fields):
            name = spec.lstrip("+-").strip()
            present = [r for r in rows if r.get(name) is not None]
            absent = [r for r in rows if r.get(name) is None]
            present.sort(key=lambda r: (0, _numeric(r[name])) if _numeric(r[name]) is not None else (1, str(r[name])),
                         reverse=spec.startswith("-"))
            rows = present + absent
    return rows[:limit] if limit is not None else rows


def logical_results(case_root, items, latest):
    """One (item, rows, record, parts) per logical query, with window parts recombined exactly.

    rows is None while any part is not ingested. A recombined record is ERROR when every part failed,
    PARTIAL when some did (the rows then undercount and are never clean), truncated when any part was
    cut off. parts lists (part item, its record or None) for coverage.
    """
    groups, order = {}, []
    for item in items:
        key = item.get("partOf") or item["label"]
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(item)
    out = []
    for key in order:
        parts = groups[key]
        results = [(part, *evidence_rows(case_root, part, latest)) for part in parts]
        records = [(part, record) for part, _, record in results]
        if len(parts) == 1 and not parts[0].get("partOf"):
            out.append((parts[0], results[0][1], results[0][2], records))
            continue
        lead = dict(parts[0], label=key)
        lead["arguments"] = dict(parts[0]["arguments"], startTime=min(p["arguments"]["startTime"] for p in parts),
                                 endTime=max(p["arguments"]["endTime"] for p in parts))
        if any(rows is None for _, rows, _ in results):
            out.append((lead, None, None, records))
            continue
        statuses = [record["status"] for _, _, record in results]
        good = [row for _, rows, record in results if record["status"] != "ERROR" for row in rows]
        if parts[0].get("combine", "merge") == "merge":
            good = merge_rows(good, parts[0].get("merge") or parts[0]["arguments"].get("merge") or {})
        rows = apply_post(good, parts[0].get("post"))
        status = ("ERROR" if all(s == "ERROR" for s in statuses)
                  else "PARTIAL" if any(s in ("ERROR", "PARTIAL") for s in statuses) else statuses[0])
        out.append((lead, rows, {"status": status, "parts": len(parts),
                                 "truncated": any(record.get("truncated") for _, _, record in results)}, records))
    return out


def apply_source_families(registry, case):
    """The case's hunt.sourceFamilies override the family a source's name, vendor and category suggest."""
    for source, family in (case or {}).get("hunt", {}).get("sourceFamilies", {}).items():
        if source in registry.get("sources", {}):
            registry["sources"][source]["family"] = family
    return registry


def registry_build(case_root, roles, plan, previous=None, case=None):
    latest = latest_evidence(case_root)
    sources = {}
    missing = []
    distinct = {}
    for item, rows, record, _parts in logical_results(case_root, plan["items"], latest):
        reg = item.get("registry")
        if not reg:
            continue
        if reg.get("measure") == "distinct":
            for row in rows or []:
                counts = distinct.setdefault(reg["source"], {})
                for i, p in enumerate(reg["paths"]):
                    if row.get(f"d{i}") is not None:
                        counts[p] = max(counts.get(p, 0), number(row.get(f"d{i}")))
            continue
        if rows is None:
            missing.append(item["label"])
            continue
        entry = sources.setdefault(reg["source"], {"vendor": None, "category": None, "groups": [],
                                                   "status": set()})
        entry["status"].add(record["status"])
        for row in rows:
            entry["vendor"] = entry["vendor"] or row.get("dataSource.vendor")
            entry["category"] = entry["category"] or row.get("dataSource.category")
            fields = {p: number(row.get(f"p{i}")) for i, p in enumerate(reg["paths"])}
            entry["groups"].append(({d: row.get(d) for d in reg["discriminators"]}, number(row.get("n")), fields))
    registry = {"registry_version": now_iso(), "ttl_days": 30, "window": plan.get("window"), "sources": {},
                "incomplete": missing}
    for source, entry in sources.items():
        discriminators = plan["discriminators"]
        totals = {d: sum(n for disc, n, _ in entry["groups"] if disc.get(d) not in (None, "")) for d in discriminators}
        chosen = max(discriminators, key=lambda d: (totals[d], -discriminators.index(d)))
        if totals[chosen] == 0:
            chosen = None
        types = {}
        for disc, n, fields in entry["groups"]:
            value = "*" if chosen is None or disc.get(chosen) in (None, "") else str(disc.get(chosen))
            slot = types.setdefault(value, {"n": 0, "fields": {}, "_seen": set()})
            # The same event-type group appears once per probe chunk; count its events once.
            key = json.dumps(disc, sort_keys=True, default=str)
            first = key not in slot["_seen"]
            if first:
                slot["_seen"].add(key)
                slot["n"] += n
            for path, count in fields.items():
                if count:
                    slot["fields"][path] = slot["fields"].get(path, 0) + count
            # The other discriminators: which of their values each event type carries, and how often, so a
            # hunt kind keyed on class_uid or activity_name resolves on a source typed by event.type.
            for d, v in disc.items():
                if first and d != chosen and v not in (None, ""):
                    slot["fields"][d] = slot["fields"].get(d, 0) + n
                    values = slot.setdefault("values", {}).setdefault(d, [])
                    if str(v) in values:
                        continue
                    if len(values) < VALUES_CAP:
                        values.append(str(v))
                    else:
                        truncated = slot.setdefault("valuesTruncated", [])
                        if d not in truncated:
                            truncated.append(d)
        for slot in types.values():
            slot.pop("_seen")
        text = " ".join(str(x) for x in (source, entry["vendor"], entry["category"]) if x)
        registry["sources"][source] = {
            "vendor": entry["vendor"], "category": entry["category"], "family": source_family(roles, text),
            "discriminator": chosen, "events": sum(slot["n"] for slot in types.values()), "types": types,
            "probe_status": sorted(entry["status"]),
        }
        if distinct.get(source):
            registry["sources"][source]["distinct"] = distinct[source]
    if previous:
        for source, data in previous.get("sources", {}).items():
            registry["sources"].setdefault(source, data)
    return apply_source_families(registry, case)


def number(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


# ---------------------------------------------------------------------------------------------
# Role resolution per source
# ---------------------------------------------------------------------------------------------

SINGLE_VALUE_MIN_EVENTS = 100  # below this a source may really have one user or host
COLLAPSE_RATIO = 10  # another field of the role with this many times the values tells entities apart better
FALLBACK_COLLAPSE_RATIO = 100  # a fallback (often per session) must outnumber a primary field by far more
COLLAPSE_MIN_VALUES = 100
# In these Windows events the account is the target. The subject is the computer that logged the event, or "-".
WINDOWS_SIGNIN_IDS = {"4624", "4625", "4740", "4768", "4769", "4771", "4776"}


class SourceView:
    """What one source in this tenant can answer: its discriminator, event types and populated fields."""

    compact = False

    def __init__(self, name, data, roles):
        self.name = name
        self.data = data
        self.roles = roles
        self.discriminator = data.get("discriminator")
        self.types = data.get("types", {})
        self.overrides = roles.get("sourceOverrides", {}).get(name, {})

    def population(self, path, event_types=None):
        selected = self.types if event_types is None else {t: self.types[t] for t in event_types if t in self.types}
        return sum(slot.get("fields", {}).get(path, 0) for slot in selected.values())

    def role_paths(self, role):
        spec = self.roles.get("roles", {})
        # Derived roles split the process and command-line paths (self, parent, target) whatever roles.json lists.
        base = self.derived(role) if role in DERIVED_ROLES else list(spec.get(role, {}).get("paths", []))
        base += [path for path, r in self.overrides.items() if r == role]
        base += [] if role in DERIVED_ROLES else spec.get(role, {}).get("fallbackPaths", [])
        return list(dict.fromkeys(base))

    def fallback_paths(self, role):
        """Fallback paths of a role, less any this source maps to the role on purpose."""
        if role in DERIVED_ROLES:
            return set()
        listed = self.roles.get("roles", {}).get(role, {}).get("fallbackPaths", [])
        return {p for p in listed if self.overrides.get(p) != role}

    def collapsed(self, path, role):
        """True when the field cannot tell this role's entities apart on a busy source: it holds one value,
        or another populated field of the role holds far more values (a parser writing one generic value
        for a whole identity type, such as every assumed-role session). Measured across the whole source."""
        counts = self.data.get("distinct", {})
        count = counts.get(path)
        if count is None or self.population(path) < SINGLE_VALUE_MIN_EVENTS:
            return False
        if count <= 1:
            return True
        fallback = self.fallback_paths(role)
        for other in self.role_paths(role):
            n = counts.get(other)
            if other == path or n is None or n < COLLAPSE_MIN_VALUES or self.population(other) <= 0:
                continue
            if n >= (FALLBACK_COLLAPSE_RATIO if other in fallback else COLLAPSE_RATIO) * count:
                return True
        return False

    def derived(self, role):
        process = self.roles.get("roles", {}).get("process", {}).get("paths", [])
        cmdline = self.roles.get("roles", {}).get("cmdline", {}).get("paths", [])
        if role == "parent_process":
            return [p for p in process if "parent" in p.lower()]
        if role == "target_process":
            return [p for p in process if p.startswith("tgt.")]
        if role == "process":
            return [p for p in process if "parent" not in p.lower() and not p.startswith("tgt.")]
        if role == "cmdline":
            return [p for p in cmdline if "parent" not in p.lower()]
        if role == "process_any":
            return self.derived("process") + self.derived("target_process")
        if role in ("spawn_parent", "spawn_child"):
            has_target = any(self.population(p) for p in self.derived("target_process"))
            if role == "spawn_parent":
                return self.derived("process") if has_target else self.derived("parent_process")
            return self.derived("target_process") if has_target else self.derived("process")
        if role == "event_type":
            return [self.discriminator] if self.discriminator else []
        return []

    def fields(self, role, event_types=None):
        """Populated fields of a role for the given event types, best populated first, plain before [*].
        Fallback paths join only when every populated primary field is collapsed or none is populated."""
        paths = [p for p in self.role_paths(role) if self.population(p, event_types) > 0]
        fallback = self.fallback_paths(role)
        if any(p not in fallback and not self.collapsed(p, role) for p in paths):
            paths = [p for p in paths if p not in fallback]
        signin = bool(event_types) and {str(t) for t in event_types} <= WINDOWS_SIGNIN_IDS
        return sorted(paths, key=lambda p: (signin and p.endswith(".subjectUserName"),
                                            self.collapsed(p, role), p in fallback, "[*]" in p,
                                            -self.population(p, event_types)))

    def key_field(self, role, event_types=None):
        fields = self.fields(role, event_types)
        return fields[0] if fields else None


class Unresolved(Exception):
    pass


def resolve_kinds(view, leg):
    """Return (term, event_types). event_types None means every type."""
    kinds = leg.get("kinds") or ["any"]
    if kinds == ["any"]:
        return None, None
    terms, types = [], set()
    catalogue = view.roles.get("kinds", {})
    for kind in kinds:
        for entry in catalogue.get(kind, []):
            field, values = entry["field"], entry["values"]
            if field == view.discriminator:
                present = [v for v in values if str(v) in view.types]
                if not present:
                    continue
                matched = {str(v) for v in present}
            else:
                wanted = {str(v) for v in values}
                matched, present = set(), set()
                for t, slot in view.types.items():
                    if not slot.get("fields", {}).get(field):
                        continue
                    seen = slot.get("values", {}).get(field)
                    if field in slot.get("valuesTruncated", []):  # more values than the registry keeps
                        seen = None
                    if seen is None:  # a role field, a capped list, or a registry built before values were kept
                        matched.add(t)
                        present |= wanted
                    elif wanted & set(seen):
                        matched.add(t)
                        present |= wanted & set(seen)
                if not matched:
                    continue
                present = [v for v in values if str(v) in present]
            term = in_list(field, present)
            extra = entry.get("where")
            if extra:
                try:
                    initial, post = compile_predicates(view, extra, matched)
                except Unresolved:
                    continue
                if post:
                    continue
                term = f"({term} and {' and '.join(initial)})" if initial else term
            terms.append(term)
            types |= matched
    if not terms:
        raise Unresolved(f"no {'/'.join(kinds)} events in this source (discriminator values not in the registry)")
    return (terms[0] if len(terms) == 1 else "(" + " or ".join(terms) + ")"), types


def compile_predicate(view, pred, types):
    """Return (text, needs_filter_stage)."""
    op = pred["op"]
    if op in ("any", "all"):
        parts = []
        for child in pred["of"]:
            try:
                parts.append(compile_predicate(view, child, types))
            except Unresolved:
                if op == "all":
                    raise
        if not parts:
            raise Unresolved("no alternative of an any predicate is present")
        joiner = " or " if op == "any" else " and "
        return "(" + joiner.join(text for text, _ in parts) + ")", any(post for _, post in parts)
    fields = view.fields(pred["role"], types)
    if not fields:
        raise Unresolved(f"role {pred['role']} is not present")
    if view.compact and op in ("contains_any", "not_contains_any"):
        # contains ('a', 'b') matches any of the values, whatever the case, like contains:anycase on each.
        text = " or ".join(f"{f} contains ({', '.join(literal(v) for v in pred['values'])})" for f in fields)
        return ("!" if op == "not_contains_any" else "") + f"({text})", False
    if op == "contains_any":
        alts = [f"{f} contains:anycase({literal(v, True)})" for f in fields for v in pred["values"]]
        return "(" + " or ".join(alts) + ")", False
    if op == "not_contains_any":
        alts = [f"!({' or '.join(f'{f} contains:anycase({literal(v, True)})' for v in pred['values'])})"
                for f in fields]
        return "(" + " and ".join(alts) + ")", False
    if op == "equals_any":
        return "(" + " or ".join(in_list(f, pred["values"]) for f in fields) + ")", False
    if op == "equals_num":
        numbers = [int(v) for v in pred["values"]]
        return "(" + " or ".join(f"{f} = {n}" for f in fields for n in numbers) + ")", False
    if op == "gt_num":
        limit = int(pred["values"][0])
        return "(" + " or ".join(f"number({f}) > {limit}" for f in fields) + ")", True
    if op == "present":
        return "(" + " or ".join(f"{f} = *" for f in fields) + ")", False
    if op == "absent":  # only the source's populated fields: a role it never fills is unresolved, not absent
        return "(" + " and ".join(f"!({f} = *)" for f in fields) + ")", False
    if op == "is_true":
        return "(" + " or ".join(f"{f} = true" for f in fields) + ")", False
    raise Unresolved(f"unknown op {op}")


def compile_predicates(view, preds, types):
    initial, post = [], []
    for pred in preds:
        text, needs_filter = compile_predicate(view, pred, types)
        (post if needs_filter else initial).append(text)
    return initial, post


def resolve_keys(view, keys, types, optional=False):
    resolved = {}
    for key in keys or []:
        alternatives = key if isinstance(key, list) else [key]
        for role in alternatives:
            field = view.key_field(role, types)
            if field:
                resolved[role] = field
                break
        else:
            if not optional:
                raise Unresolved(f"role {'/'.join(alternatives)} is not present")
    return resolved


def build_query(view, leg, shape, tier, scope_term=None):
    kind_term, types = resolve_kinds(view, leg)
    initial, post = compile_predicates(view, leg.get("where", []), types)
    keys = resolve_keys(view, leg.get("keys"), types)
    if tier == 0:
        keys = dict(list(keys.items())[:2])
    else:
        keys.update({r: f for r, f in resolve_keys(view, leg.get("optionalKeys"), types, optional=True).items()
                     if r not in keys})
    # Ingest metering rows (tag='logVolume') carry the source's own dataSource.name: exclude them first.
    terms = ["tag != 'logVolume'", f"dataSource.name = {literal(view.name)}"]
    if kind_term:
        terms.append(kind_term)
    terms += initial
    if scope_term:
        terms.append(scope_term)
    # A match hit needs only its primary key: an event with no user (kernel or system activity) is still a
    # hit, grouped with an empty user. Counting shapes keep every key, because their counts are per key.
    present = list(dict.fromkeys(keys.values()))
    if shape.get("kind") == "match":
        present = present[:1]
    terms += [f"{field} = *" for field in present]
    query = " and ".join(terms)
    for text in post:
        query += f" | filter {text}"
    group_by = list(dict.fromkeys(keys.values()))
    minutes = leg.get("bucketMinutes") or (60 if shape.get("kind") == "beacon" else None)
    if minutes and tier != 0:
        query += f" | let tb = floor(timestamp / {minutes * NS_PER_MINUTE})"
        group_by.append("tb")
    aggregates = ["n=count()", "first=min(timestamp)", "last=max(timestamp)"]
    sums = {}
    for role in leg.get("sums", []):
        field = view.key_field(role, types)
        if field:
            sums[role] = f"s_{role}"
            aggregates.append(f"s_{role}=sum(number({field}))")
    # first_seen wants the NEWEST entities: sorting oldest-first would fill the limit with baseline.
    order = "sort -first" if shape.get("kind") == "first_seen" else "sort -n"
    limit = 200
    query += f" | group {', '.join(aggregates)} by {', '.join(group_by)} | {order} | limit {limit}"
    return query, keys, sums, limit, ("tb" if "tb" in group_by else None)


# ---------------------------------------------------------------------------------------------
# Spot check: one named threat or a few hunts, across every source, with no registry and no case
# ---------------------------------------------------------------------------------------------

# hunt_eval applies the same two lists to the rows of a full run.
STANDARD_PORTS = {20, 21, 22, 25, 53, 80, 110, 123, 143, 389, 443, 465, 587, 636, 993, 995, 3389, 5985, 5986, 8080, 8443}
RANSOM_EXT = {"lock", "locked", "crypt", "crypted", "encrypted", "enc", "lockbit", "akira", "blackcat", "ryuk",
              "conti", "phobos", "basta", "royal", "rhysida", "medusa", "8base", "hive", "play", "clop"}
SPOT_MAX = 12  # hunts one spot check prints; past it, the terms are too wide
SPOT_REAL = "'[^-]'"  # a field that is missing, empty or "-" does not match, and a number does
SPOT_DIGIT = "'^[0-9]'"
SPOT_SIGNIN_KINDS = {"auth_success", "auth_failure", "kerberos", "lockout"}
SPOT_DERIVED = ["alert", "indicator", "ActivityFeed", "asset", "vulnerability", "misconfiguration", "finding"]


class AnySourceView(SourceView):
    """Every source at once. Nothing is measured, so a role answers with all of its paths, and a source that
    stores a value under any of them matches. has_target picks the process model for the spawn roles."""

    compact = True  # compile_predicate writes one multi-value contains per field

    def __init__(self, roles, has_target=True):
        super().__init__("any source", {}, roles)
        self.has_target = has_target
        for paths in roles.get("sourceOverrides", {}).values():
            for path, role in paths.items():
                self.overrides.setdefault(path, role)

    def derived(self, role):
        if role == "event_type":
            return list(DISCRIMINATORS_DEFAULT)
        if role in ("spawn_parent", "spawn_child"):
            if role == "spawn_parent":
                return super().derived("process" if self.has_target else "parent_process")
            return super().derived("target_process" if self.has_target else "process")
        return super().derived(role)

    def fields(self, role, event_types=None):
        return self.role_paths(role)

    def key_fields(self, role, kinds=()):
        """The fields that name an entity in the result, in order: a cloud identity's ARN (its user name can be one
        role name shared by many sessions), the role's own paths, the Windows event log's, another source's renamed
        fields, then the fallbacks, which can hold one value for many entities. In a Windows sign-in event the
        account is the target: the subject is the computer that logged it. The osSrc.* copies are searched but
        never name an entity: a SentinelOne event that has them has src.process too."""
        fallback = self.fallback_paths(role)
        signin = bool(SPOT_SIGNIN_KINDS & set(kinds or ()))
        return sorted((f for f in self.fields(role) if not f.startswith("osSrc.")),
                      key=lambda p: (not p.endswith(".arn"), p in fallback, p in self.overrides,
                                     not p.startswith("winEventLog."),
                                     not (signin and p.endswith(".targetUserName"))))


def any_kind_term(view, leg):
    """The event kinds of a leg, over every discriminator the catalogue knows."""
    kinds = leg.get("kinds") or ["any"]
    if kinds == ["any"]:
        return None
    terms = []
    for kind in kinds:
        for entry in view.roles.get("kinds", {}).get(kind, []):
            term = in_list(entry["field"], entry["values"])
            initial, _ = compile_predicates(view, entry.get("where", []), None)
            terms.append(f"({term} and {' and '.join(initial)})" if initial else term)
    if not terms:
        raise Unresolved(f"no {'/'.join(kinds)} events in the catalogue")
    return "(" + " or ".join(dict.fromkeys(terms)) + ")"


def first_value(fields, test=SPOT_REAL, empty="''"):
    """A let expression with the first of these fields that holds a real value. Windows writes "-" for no value."""
    expr = empty
    for field in reversed([f for f in fields if "[*]" not in f]):
        expr = f"({field} matches {test}) ? {field} : ({expr})"
    return expr


def predicate_field_terms(view, pred):
    """Terms that say an event holds the fields a predicate reads. Exclusions need no field. Nearly every event
    has an event type, so an alternative that reads only that says nothing and is left out when another exists."""
    if pred["op"] in ("any", "all"):
        children = pred["of"]
        if pred["op"] == "any":
            children = [c for c in children if set(predicate_roles(c)) != {"event_type"}] or children
        terms = [" and ".join(t) for t in (predicate_field_terms(view, c) for c in children) if t] \
            if pred["op"] == "any" else [t for c in children for t in predicate_field_terms(view, c)]
        if pred["op"] == "any":
            return ["(" + " or ".join(dict.fromkeys(f"({t})" for t in terms)) + ")"] if terms else []
        return terms
    if pred["op"] in ("not_contains_any", "absent"):
        return []
    return ["(" + " or ".join(f"{f} = *" for f in view.key_fields(pred["role"])) + ")"]


# net_private does not cover these, and hunt_eval does not count them as public addresses.
SPOT_NOT_PUBLIC = ["0.0.0.0/8", "127.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "192.0.2.0/24", "198.18.0.0/15",
                   "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"]
SPOT_IS_ADDRESS = "'^[0-9.]+$|:'"  # net_private is false for a value that is not an address
SPOT_LOCAL_V6 = "'(?i)^(::|fe[89ab]|f[cdf])'"
# What a spot check cannot decide from its rows, by shape.
SPOT_UNDECIDED = {
    "first_seen": "The rows show activity, newest first. Whether it is new needs the baseline that a full run keeps.",
    "travel": "The rows show where each user signed in from. Judging travel needs the full run.",
    "beacon": "The rows show steady connections. Whether their spacing is regular needs the full run.",
}
SPOT_ROW_CAP = 1000


def shape_stages(shape, leg, column):
    """(stages after the first group, order) that leave only the rows the shape's rule accepts, so the row limit
    cannot cut a hit off behind busier benign rows. column maps a role to its k_ column."""
    kind = shape["kind"]
    bucket = ["tb"] if leg.get("bucketMinutes") else []
    spread = "n=sum(n), first=min(first), last=max(last)"
    if kind in ("match", "threshold"):
        need = int(shape.get("minCount", 1))
        return ([f"filter n >= {need}"] if need > 1 else []), "-n"
    if kind == "burst":
        return [f"filter n >= {int(shape.get('minPerBucket', 10))}"], "-n"
    if kind == "volume":
        total = f"s_{shape['sumRole']}"
        return [f"filter {total} >= {int(shape.get('minSum', 0))}"], f"-{total}"
    if kind == "distinct":
        by = ", ".join(["dataSource.name", column(shape["by"])] + (bucket if shape.get("perBucket") else []))
        of = column(shape["distinctOf"])
        extra = {column(k[0] if isinstance(k, list) else k) for k in leg["keys"]} - {column(shape["by"]), of}
        pairs = [f"group {spread} by {by}, {of}"] if extra or (bucket and not shape.get("perBucket")) else []
        return pairs + [f"group distinct=count(), {spread} by {by}",
                        f"filter distinct >= {int(shape.get('min', 5))}"], "-distinct"
    if kind == "beacon":
        keys = ", ".join(["dataSource.name"] + [column(k[0] if isinstance(k, list) else k) for k in leg["keys"]])
        return [f"group buckets=count(), {spread} by {keys}",
                f"filter buckets >= {int(shape.get('minBuckets', 6))} and n >= {int(shape.get('minTotal', 12))}"], "-n"
    if kind == "fail_then_success":
        need = int(shape.get("minFailures", 5))
        return ([f"filter n >= {need}"] if leg["name"] == "fail" and need > 1 else []), "-n"
    if kind == "filter":
        col = column(shape["role"])
        test = shape["test"]
        need = int(shape.get("minCount", 1))
        stages = [f"filter n >= {need}"] if need > 1 else []
        if test == "external_ip":
            stages += [f"filter {col} matches {SPOT_IS_ADDRESS}", f"filter !net_private({col})",
                       f"filter !({col} matches {SPOT_LOCAL_V6})"]
            stages += [f"filter !net_ipsubnet({col}, '{net}')" for net in SPOT_NOT_PUBLIC]
        elif test == "nonstandard_port":
            stages += [f"filter {col} matches '^[0-9]+$'",
                       f"filter !(number({col}) in ({', '.join(str(n) for n in sorted(STANDARD_PORTS))}))"]
        elif test == "ransom_ext":  # an extension field holds no dot, a file name does
            stages.append(f"filter lower({col}) matches '(^|\\\\.)({'|'.join(sorted(RANSOM_EXT))})$'")
        return stages, "-n"  # a lookalike domain is judged by eye
    return [], ("-first" if kind == "first_seen" else "-n")


def spot_queries(roles, leg, shape):
    """(hits query, coverage query) for one leg over every source."""
    views = [AnySourceView(roles)]
    used = {r for pred in leg.get("where", []) for r in predicate_roles(pred)}
    target = views[0].derived("target_process")
    guards = [None]
    if used & {"spawn_parent", "spawn_child"}:
        # Both process models: src.process creates tgt.process, or a parent process creates the process.
        views.append(AnySourceView(roles, has_target=False))
        present = "(" + " or ".join(f"{f} = *" for f in target) + ")"
        guards = [present, "!" + present]
    hits, post, held = [], [], []
    for view, guard in zip(views, guards):
        initial, later = compile_predicates(view, leg.get("where", []), None)
        hits.append(" and ".join([guard] * bool(guard) + initial))
        post.append(" and ".join(([guard] if guard else []) + later) if later else "")
        held.append(" and ".join([guard] * bool(guard) + [t for p in leg.get("where", [])
                                                          for t in predicate_field_terms(view, p)]))
    base = ["tag != 'logVolume'", f"!({in_list('dataSource.name', SPOT_DERIVED)})"]
    kind = any_kind_term(views[0], leg)
    base += [kind] if kind else []
    def joined(parts):
        parts = [x for x in parts if x]
        return [parts[0] if len(parts) == 1 else "(" + " or ".join(f"({x})" for x in parts) + ")"] if parts else []
    query = " and ".join(base + joined(hits))
    for text in joined(post):
        query += f" | filter {text}"
    columns, lets, held_keys, needed = {}, [], [], []
    for key in leg.get("keys") or []:
        group = key if isinstance(key, list) else [key]
        name = "k_" + group[0]
        if name in columns.values():
            continue
        columns.update({role: name for role in group})
        models = [[f for role in group for f in AnySourceView(roles, model).key_fields(role, leg.get("kinds"))]
                  for model in (True, False)]
        exprs = [first_value(fields) for fields in models]
        expr = exprs[0] if exprs[0] == exprs[1] else f"({target[0]} != null) ? ({exprs[0]}) : ({exprs[1]})"
        lets.append(f"{name} = {expr}")
        fields = list(dict.fromkeys(models[0] + models[1]))
        # first_value cannot read an array field. In a filter hunt the tested value decides, so another key may stay
        # empty. In any other hunt an empty key would count unrelated events as one entity.
        if shape["kind"] == "filter" and shape["role"] not in group and any("[*]" in f for f in fields):
            continue
        fields = [f for f in fields if "[*]" not in f]
        if not fields and shape["kind"] != "match":
            raise Unresolved(f"a spot check cannot group by {'/'.join(group)}: only array fields hold it")
        needed.append(name)
        held_keys.append("(" + " or ".join(f"{f} matches {SPOT_REAL}" for f in fields) + ")")
    names = list(dict.fromkeys(columns.values()))
    for text in lets:
        query += f" | let {text}"
    if shape["kind"] != "match":  # counts are per key, so a counting shape needs every key, as in a full run
        query += "".join(f" | filter {name} != ''" for name in needed)
        base = base + held_keys
    if leg.get("bucketMinutes"):
        query += f" | let tb = floor(timestamp / {leg['bucketMinutes'] * NS_PER_MINUTE})"
        names.append("tb")
    aggregates = ["n=count()", "first=min(timestamp)", "last=max(timestamp)"]
    for role in leg.get("sums", []):
        fields = views[0].key_fields(role)
        # number('') is NaN, and one NaN makes the whole sum NaN.
        aggregates.append(f"s_{role}=sum(number({first_value(fields, test=SPOT_DIGIT, empty='0')}))")
        base = base + ["(" + " or ".join(f"{f} = *" for f in fields) + ")"]
    stages, order = shape_stages(shape, leg, lambda role: columns[role])
    query += f" | group {', '.join(aggregates)} by {', '.join(['dataSource.name'] + names)}"
    query += "".join(f" | {stage}" for stage in stages) + f" | sort {order} | limit {SPOT_ROW_CAP}"
    coverage = " and ".join(base + joined(held)) + " | group n=count() by dataSource.name | sort -n | limit 200"
    return query, coverage


def spot_absent_query(roles, leg):
    """The sources that hold a field the leg wants empty, or None. An event that lacks the field proves something
    only in a source that fills it in on other events."""
    wanted = [pred["role"] for pred in leg.get("where", []) if pred["op"] == "absent"]
    if not wanted:
        return None
    view = AnySourceView(roles)
    terms = ["(" + " or ".join(f"{f} = *" for f in view.key_fields(role)) + ")" for role in wanted]
    return " and ".join(["tag != 'logVolume'"] + terms) + " | group n=count() by dataSource.name | sort -n | limit 200"


def spot_select(lib, terms):
    """Hunts named by id, by id prefix (ends in *), or by a word in the id, title or description."""
    chosen, missing = [], []
    for term in terms:
        low = term.casefold()
        found = [h for h in lib["hunts"] if hunt_selected(h["id"], [low])]
        if not found and not term.endswith("*"):
            found = [h for h in lib["hunts"] if low in f"{h['id']} {h['title']} {h.get('description', '')}".casefold()]
        if not found:
            missing.append(term)
        chosen += [h for h in found if h not in chosen]
    return chosen, missing


def spot_reading(shape):
    """How to read the rows of a hunt's hits queries."""
    kind = shape["kind"]
    if kind in SPOT_UNDECIDED:
        return {"notDecided": SPOT_UNDECIDED[kind], "rule": shape}
    if kind == "fail_then_success":
        return {"candidatesOnly": "A hit is an entity in the fail leg that also has a success row after its first failure. "
                                  "When the success leg is cut short, filter it to the entities of the fail leg.",
                "rule": shape}
    if kind == "filter" and shape["test"] == "lookalike_domain":
        return {"candidatesOnly": "A hit is a sender domain that imitates a known brand. Read the domains.", "rule": shape}
    return "every row is a hit"


def spot_check(lib, terms, hours, scope=None, most=SPOT_MAX):
    chosen, missing = spot_select(lib, terms)
    out = {"mode": "spot check, not a hunt run", "hours": hours, "notInLibrary": missing}
    if len(chosen) > most:
        out.update({"tooMany": len(chosen), "choose": [{"id": h["id"], "title": h["title"]} for h in chosen],
                    "next": f"Run spot again with at most {most} of these ids, or do a full run."})
        return out
    if not chosen:
        out.update({"hunts": [], "next": "The library has no hunt for these terms. Say so. Do not invent a hunt id."})
        return out
    end = datetime.now(UTC)
    start = end - timedelta(hours=hours)
    hunts = []
    for hunt in chosen:
        legs = []
        for leg in hunt["legs"]:
            entry = {"leg": leg["name"]}
            try:
                queries = dict(zip(("hits", "coverage"), spot_queries(lib["roles"], leg, hunt["shape"])))
                absent = spot_absent_query(lib["roles"], leg)
                if absent:
                    queries["countOnlyFrom"] = absent
                for name, query in queries.items():
                    postmortem()[1].check_query(query)
                    slices, merge = slice_plan(query, start, end)
                    entry[name] = {"query": query, "hours": hours, "maxRows": SPOT_ROW_CAP,
                                   **({"scope": scope} if scope else {}),
                                   **({"slices": slices, "merge": merge} if merge else {})}
            except Unresolved as reason:
                entry = {"leg": leg["name"], "skipped": str(reason)}
            legs.append(entry)
        hunts.append({"id": hunt["id"], "title": hunt["title"], "technique": hunt["technique"],
                      "severity": hunt["severity"], "noise": hunt.get("noise", ""),
                      "sourceFamilies": hunt.get("families", []),
                      "readRows": spot_reading(hunt["shape"]),
                      "legs": legs})
    out["hunts"] = hunts
    out["next"] = ("Pass each hits object to powerquery_run unchanged, and read its rows as readRows says. When every "
                   "row is a hit, a hunt's count is the sum of n over the rows of all its legs. Otherwise apply the rule "
                   "in readRows first and do not add the rows up. A leg is not a hunt id. When a leg has countOnlyFrom, "
                   "run it too: a hit counts only from a source it lists. A spot check reads every source, so a hit from "
                   f"outside the hunt's sourceFamilies is a lead to check, not a finding. {SPOT_ROW_CAP} rows means the list "
                   "was cut short: run it again with fewer hours. For a source with no hits, run the coverage query. A "
                   "source it lists holds the fields the hunt reads, so its zero means no match. A source it does not "
                   "list held nothing this hunt could read in the window (cannot see). Report the hunt ids and say this "
                   "was a spot check.")
    return out


# ---------------------------------------------------------------------------------------------
# Compile
# ---------------------------------------------------------------------------------------------

def slugify(value, size=40):
    slug = re.sub(r"[^\w.-]+", "_", value).strip("._")[:size] or "source"
    return f"{slug}_{hashlib.sha256(value.encode()).hexdigest()[:6]}"


SLICE_HOURS = 24
SLICE_MIN_HOURS = 48  # measured: two slices of a 1.2-day window were no faster than one query
MAX_SLICES = 15
MIN_SLICE_HOURS = 1  # resplit never goes below one-hour slices
PART_ROW_CAP = 5000  # rows a window part may return once its trailing | limit moves after the merge
INLINE_PART_ROW_CAP = 1000  # the same, when results come back in the tool response (--inline)
# --inline: no outputFile; the MCP returns the rows in its response and the agent saves that response to the
# item's inputFile. For an MCP that cannot write to a folder this machine reads (a container with no shared
# output folder). Every row passes through the model's context, so it costs more.
INLINE = "<inline>"
RESPLIT_FACTOR = 4
_RETRYABLE = re.compile(r"time\s?d?\s?out|deadline|\b(429|5\d\d)\b|rate.?limit|too many|cancel|exceeded|"
                        r"unavailable|overloaded|reset|hang up|did not complete", re.I)
_PERMANENT = re.compile(r"\b(400|401|403|404)\b|syntax|unknown (field|function|command)|parse error|"
                        r"don't understand|read-only", re.I)
# A long-running query the server dropped while it was being polled: the request was valid, run it again.
_LOST = re.compile(r"poll(ing)? failed:? (\(|HTTP )(404|410)\b|poll HTTP (404|410)\b|requested token=\S* not found|"
                   r"query (was )?(not found|expired|evicted|no longer exists)", re.I)
# Backend throughput errors (often an HTTP 500 on launch): transient, however the message is worded.
_THROUGHPUT = re.compile(r"RequestLimitExceeded|ProvisionedThroughputExceeded|throttl", re.I)
# A 403 with an empty body is transient; a permission 403 carries an error body. Retried once, then reported.
_EMPTY_403 = re.compile(r"\b403\b\)?:\s*(\(empty response body\)|\{\})(\s|$)", re.I)
# The hint powerquery_run appends to every launch 500. It names "syntax", which is not evidence of a bad query.
_LAUNCH_500_HINT = re.compile(r"SDL can return HTTP 500 for an invalid query\..*?powerquery skill\.", re.I | re.S)
_ROW_BREAKING = re.compile(r"\|\s*(group|top|join|union|compare|savelookup|transpose|dedup|nolimit)\b", re.I)
_TRAILING_POST = re.compile(r"(\s*\|\s*sort\s+[^|]+?)?(\s*\|\s*limit\s+(\d+))?\s*$", re.I)
_NON_MERGEABLE = re.compile(r"\b(estimate_distinct|count_distinct|avg|median|percentile|p\d{2}|stddev|savelookup)"
                            r"\s*\(|\|\s*(top|savelookup|join|union|compare)\b", re.I)
_MERGEABLE_AGG = re.compile(r"^([A-Za-z_][\w.]*)\s*=\s*(count|sum|min|max)\s*\(", re.I)
_KEY = re.compile(r"[A-Za-z_][\w.]*")


def _split_top(text, sep):
    """Split on sep outside quotes and parentheses."""
    out, cur, depth, quote = [], "", 0, None
    for ch in text:
        if quote:
            cur += ch
            quote = None if ch == quote else quote
            continue
        if ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == sep and depth == 0:
            out.append(cur)
            cur = ""
            continue
        cur += ch
    out.append(cur)
    return [part.strip() for part in out]


def slice_plan(query, start, end):
    """Time slices and merge spec for powerquery_run, or (1, None) when the query must run whole.

    Slicing pays on windows over two days (one slice per day, at most 15). Only a single `| group` of count, sum, min or max with
    plain keys, followed by nothing but `| sort` / `| limit`, merges exactly across slices; a
    distinct count, a second group stage or a computed key would change the answer, so those run
    unsliced.
    """
    hours = (end - start).total_seconds() / 3600
    spec = merge_spec(query) if hours > SLICE_MIN_HOURS else None
    if not spec:
        return 1, None
    return min(MAX_SLICES, -(-int(hours) // SLICE_HOURS)), spec


def merge_spec(query):
    """How the rows of time slices or window parts of this query recombine exactly, whatever the window:
    {"keys", "sum", "min", "max"} for a single `| group` of count, sum, min or max with plain keys followed
    by nothing but `| sort` / `| limit`, else None."""
    if _NON_MERGEABLE.search(query):
        return None
    parts = _split_top(query, "|")
    groups = [i for i, part in enumerate(parts) if i > 0 and re.match(r"group\b", part, re.I)]
    if len(groups) != 1:
        return None
    last = groups[0]
    if any(not re.fullmatch(r"(sort\s+\S.*|limit\s+\d+)", part, re.I | re.S) for part in parts[last + 1:]):
        return None
    match = re.fullmatch(r"group\s+(.+?)(?:\s+by\s+(.+))?", parts[last], re.I | re.S)
    if not match:
        return None
    keys = _split_top(match.group(2), ",") if match.group(2) else []
    if any(not _KEY.fullmatch(key) for key in keys):
        return None
    spec = {"keys": keys, "sum": [], "min": [], "max": []}
    for agg in _split_top(match.group(1), ","):
        found = _MERGEABLE_AGG.match(agg)
        if not found:
            return None
        fn = found.group(2).lower()
        spec["sum" if fn in ("count", "sum") else fn].append(found.group(1))
    return {k: v for k, v in spec.items() if v or k == "keys"}


def error_class(error):
    """How resplit treats a failed query: "retry" (a timeout, 429, 5xx, a backend throughput error or a
    query the server dropped while polling, a 404 such as "Requested token=... not found"), "never" (a 400,
    auth, syntax or read-only error: splitting cannot fix it) or "once" (a 403 with an empty body, a launch
    500 with no other detail, or an error neither list knows: split once, and report it if the smaller
    parts fail again)."""
    text = str(error or "").strip()
    if not text:
        return "never"  # no error text: nothing says splitting would help
    if _LOST.search(text) or _THROUGHPUT.search(text):
        return "retry"
    if _EMPTY_403.search(text):
        return "once"
    if _LAUNCH_500_HINT.search(text):
        # A launch 500 is an invalid query or a transient backend error; the body decides when it can.
        rest = _LAUNCH_500_HINT.sub("", text)
        if _PERMANENT.search(rest):
            return "never"
        return "retry" if _RETRYABLE.search(re.sub(r"\b5\d\d\b", "", rest)) else "once"
    if _PERMANENT.search(text):
        return "never"
    return "retry" if _RETRYABLE.search(text) else "once"


def retryable(error):
    """True when resplit may split the failed query: every error except a 400, auth, syntax or read-only one."""
    return error_class(error) != "never"


def combine_mode(query, merge):
    """How window parts of this query recombine exactly: "merge" (sum, min, max by key), "rows" (events,
    re-sorted and re-limited) or None when splitting the window would change the answer."""
    if merge:
        return "merge"
    if _ROW_BREAKING.search(query) or _NON_MERGEABLE.search(query):
        return None
    return "rows"


def trailing_post(query):
    """(query without a trailing | limit, sort clause, limit) for the post-merge step."""
    match = _TRAILING_POST.search(query)
    sort = match.group(1).strip().lstrip("|").strip() if match and match.group(1) else None
    limit = int(match.group(3)) if match and match.group(3) else None
    body = query[:match.start(2)] if match and match.group(2) else query
    return body.rstrip(), sort, limit


def window_parts(start, end, hours_each):
    parts, cur = [], start
    while cur < end:
        nxt = min(end, cur + timedelta(hours=hours_each))
        parts.append((cur, nxt))
        cur = nxt
    return parts


def _part_item(sc, case_root, scope, name, query, start, end, purpose, limit, extra, mcp_dir,
               slices, merge, label, part_of, index, total, combine, post):
    qid = sc.signature(query, scope)
    _, stage = sc.evidence_paths(case_root, "datalake", name, None, start, end, qid, query)
    arguments = {"query": query, "startTime": sc.iso(start), "endTime": sc.iso(end), "slices": slices,
                 "maxRows": limit}
    if mcp_dir != INLINE:
        arguments.update(previewRows=0, outputFile=sc.server_path(case_root, stage, mcp_dir))
    if merge and slices > 1:
        arguments["merge"] = merge
    if scope:
        arguments["scope"] = scope
    item = {"label": label, "purpose": purpose, "tool": "powerquery_run", "arguments": arguments,
            "inputFile": str(stage)}
    item.update(extra or {})
    if mcp_dir == INLINE:
        item["inline"] = True
    if part_of:
        item.update({"partOf": part_of, "part": index, "parts": total, "combine": combine, "post": post,
                     **({"merge": merge} if merge else {})})
    if stage.is_file():
        item["inputReady"] = True
    return item


def plan_items(sc, case_root, case, scope, name, query, start, end, purpose, limit, extra=None, mcp_dir=None):
    """One powerquery_run item, or consecutive window parts when one call would need slices over a day.

    A call takes at most 15 slices, so a mergeable query over more than 15 days is split into parts of
    up to 15 one-day slices each; hunt_eval.py recombines the parts exactly (sum, min, max by key, then
    the query's trailing sort and limit). The trailing limit moves after the merge, so a part returns
    every group (up to PART_ROW_CAP rows) and the top N is taken over the whole window.
    """
    postmortem()[1].check_query(query)
    slices, merge = slice_plan(query, start, end)
    base = f"datalake|{name}|{sc.iso(start)}"
    hours = (end - start).total_seconds() / 3600
    if not merge or hours <= MAX_SLICES * SLICE_HOURS:
        return [_part_item(sc, case_root, scope, name, query, start, end, purpose, limit, extra, mcp_dir,
                           slices, merge, base, None, 0, 1, None, None)]
    body, sort, post_limit = trailing_post(query)
    part_query = f"{body} | {sort}" if sort else body
    spans = window_parts(start, end, MAX_SLICES * SLICE_HOURS)
    post = {"sort": sort, "limit": post_limit}
    return [_part_item(sc, case_root, scope, name, part_query, a, b, purpose, max(limit, part_row_cap(mcp_dir)), extra,
                       mcp_dir, min(MAX_SLICES, -(-int((b - a).total_seconds() // 3600) // SLICE_HOURS)) or 1,
                       merge, f"{base}~{n + 1}", base, n + 1, len(spans), "merge", post)
            for n, (a, b) in enumerate(spans)]


def part_row_cap(mcp_dir):
    return INLINE_PART_ROW_CAP if mcp_dir == INLINE else PART_ROW_CAP


def resplit(case_root, plan, errors, factor=RESPLIT_FACTOR, mcp_dir=None, max_slices=MAX_SLICES):
    """Replace each item that failed with a retryable error by `factor` smaller window parts.

    Returns (plan, replaced, stuck): stuck lists items that cannot be split further (a query whose
    answer changes when split, or slices already at MIN_SLICE_HOURS) with the reason. Items kept as they
    are and already recorded without an error are marked inputReady, so a rerun skips them. max_slices
    caps the parallel slices inside one part (1 runs each part as a single query).
    """
    sc, _ = postmortem()
    if plan.get("inline"):
        mcp_dir = INLINE
    latest = latest_evidence(case_root)
    items, replaced, stuck = [], [], []
    for item in plan["items"]:
        error = errors.get(item["label"])
        kind = error_class(error) if error is not None else None
        optional = (item.get("registry") or {}).get("measure") == "distinct"  # registry-build works without it
        if kind is None or kind == "never" or optional:
            if kind is None and recorded(latest, item):
                item = dict(item, inputReady=True)
            items.append(item)
            continue
        if kind == "once" and item.get("retriedUnknown"):
            stuck.append((item["label"], "failed again after one re-split with an error resplit retries only once; "
                                         f"read it before retrying: {str(error)[:160]}"))
            items.append(item)
            continue
        args = item["arguments"]
        query = args["query"]
        # A window of two days or less was planned without slices, so it carries no merge spec: derive it.
        merge = item.get("merge") or args.get("merge") or merge_spec(query)
        mode = item.get("combine") or combine_mode(query, merge)
        start, end = parse_iso(args["startTime"]), parse_iso(args["endTime"])
        hours = (end - start).total_seconds() / 3600
        if mode is None:
            stuck.append((item["label"], "its answer changes if the window is split (distinct count, top, join, "
                                         "a second group); narrow the sources or the window instead"))
            items.append(item)
            continue
        part_hours = hours / factor
        slices = max(1, min(max_slices, MAX_SLICES, int(part_hours // MIN_SLICE_HOURS))) if mode == "merge" else 1
        if part_hours < MIN_SLICE_HOURS or (mode == "merge" and part_hours / slices < MIN_SLICE_HOURS / 2):
            stuck.append((item["label"], f"already split to about {hours:.1f} h; a smaller window would go "
                                         f"below {MIN_SLICE_HOURS} h slices"))
            items.append(item)
            continue
        if item.get("partOf"):
            part_of, post = item["partOf"], item.get("post")
            part_query = query
        else:
            part_of = item["label"]
            body, sort, post_limit = trailing_post(query)
            post = {"sort": sort, "limit": post_limit}
            part_query = (f"{body} | {sort}" if sort else body) if mode == "merge" else query
        name = item["label"].split("|")[1]
        extra = {k: v for k, v in item.items() if k not in ("label", "purpose", "tool", "arguments", "inputFile",
                                                            "inputReady", "partOf", "part", "parts", "combine",
                                                            "post", "merge")}
        if kind == "once":
            extra["retriedUnknown"] = True  # its parts get one more chance, not an endless loop
        limit = max(args.get("maxRows", 200), part_row_cap(mcp_dir)) if mode == "merge" else args.get("maxRows", 200)
        spans = window_parts(start, end, part_hours)
        for n, (a, b) in enumerate(spans):
            items.append(_part_item(sc, case_root, args.get("scope"), name, part_query, a, b, item.get("purpose", ""),
                                    limit, extra, mcp_dir, slices, merge,
                                    f"{item['label']}~{n + 1}", part_of, n + 1, len(spans), mode,
                                    post))
        replaced.append(item["label"])
    plan = dict(plan, items=items)
    plan.setdefault("resplits", []).extend(replaced)
    return plan, replaced, stuck


def recorded(latest, item):
    """True when this item's newest ingested record ran (any status but ERROR)."""
    record = find_record(latest, item)
    return bool(record) and record.get("status") != "ERROR"


def logged_errors(case_root, plan):
    """Plan label -> error text for every item whose newest ingested record is an ERROR."""
    latest = latest_evidence(case_root)
    out = {}
    for item in plan["items"]:
        record = find_record(latest, item)
        if record and record.get("status") == "ERROR":
            out[item["label"]] = record.get("error") or "ERROR"
    return out


def healable(case_root, plan):
    """Labels of failed items that resplit can still split (a dry run of resplit on the logged errors)."""
    errors = logged_errors(case_root, plan)
    return resplit(case_root, plan, errors)[1] if errors else []


def parse_iso(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def eligible_sources(registry, families):
    for name, data in sorted(registry.get("sources", {}).items()):
        if is_derived(name) or not data.get("events"):
            continue
        if data.get("family") in families:
            yield name, data


def entity_scope(view, entity_type, values, selection, types):
    fields = []
    for role in selection.get("pivotRoles", {}).get(entity_type, []):
        fields += view.fields(role, types)
    fields = list(dict.fromkeys(fields))
    if not fields:
        raise Unresolved(f"no {entity_type} field in this source")
    return "(" + " or ".join(in_list(f, values) for f in fields) + ")"


def hunt_selected(hunt_id, hunt_filter):
    """A --hunts entry names a hunt id, or a prefix when it ends in * (ag_* is every agentic hunt: frameworks, agent behaviour and AI activity)."""
    return any(hunt_id.startswith(f[:-1]) if f.endswith("*") else hunt_id == f for f in hunt_filter)


def compile_plan(case_root, case, lib, registry, tier, targets=None, max_queries=None, mcp_dir=None,
                 hunt_filter=None, tactic_filter=None):
    sc, _ = postmortem()
    start, end = sc.window(case)
    scope = sc.data_lake_scope(case.get("scope"))
    roles, selection = lib["roles"], lib["selection"]
    items, skipped = [], []
    groups = []  # Tier 1 and 2: where each target's items start, for a fair share of the query budget
    severity_order = lambda hunt: -SEVERITIES.get(hunt.get("severity"), 0)  # noqa: E731

    if tier in ("0", "full"):
        hunts = [h for h in lib["hunts"] if (not hunt_filter or hunt_selected(h["id"], hunt_filter))
                 and (not tactic_filter or h["tactic"] in tactic_filter)]
        for hunt in sorted(hunts, key=severity_order):
            sources = list(eligible_sources(registry, set(hunt["families"])))
            if not sources:
                skipped.append({"hunt": hunt["id"], "source": None, "leg": None,
                                "reason": f"no primary source of family {'/'.join(hunt['families'])}"})
                continue
            shape = hunt["shape"]
            window_start = start
            if shape["kind"] == "first_seen":
                window_start = start - timedelta(days=int(shape.get("baselineDays", 7)))
            for source, data in sources:
                view = SourceView(source, data, roles)
                # Legs are independent queries, so a source runs every leg it can resolve. Only
                # fail_then_success pairs its legs on one source and needs both.
                paired = shape["kind"] == "fail_then_success"
                compiled, leg_skips = [], []
                for leg in hunt["legs"]:
                    try:
                        query, keys, sums, limit, bucket = build_query(view, leg, shape, 0 if tier == "0" else 1)
                        compiled.append((leg, query, keys, sums, limit, bucket))
                    except Unresolved as reason:
                        leg_skips.append({"hunt": hunt["id"], "source": source, "leg": leg["name"], "reason": str(reason)})
                    except (ValueError, PermissionError) as reason:
                        leg_skips.append({"hunt": hunt["id"], "source": source, "leg": leg["name"],
                                          "reason": f"query refused: {reason}"})
                if paired and leg_skips:
                    skipped.append({**leg_skips[0], "leg": None})
                    continue
                skipped.extend(leg_skips)
                for leg, query, keys, sums, limit, bucket in compiled:
                    name = f"t{tier}-{hunt['id']}-{leg['name']}-{slugify(source)}"
                    items.extend(plan_items(
                        sc, case_root, case, scope, name, query, window_start, end,
                        f"{hunt['technique']} {hunt['title']} ({source})", limit, mcp_dir=mcp_dir,
                        extra={"hunt": hunt["id"], "leg": leg["name"], "source": source, "tier": tier,
                               "keys": keys, "sums": sums, "bucket": bucket, "shape": shape,
                               "severity": hunt["severity"], "technique": hunt["technique"],
                               "tactic": hunt["tactic"], "anomaly": bool(hunt.get("anomaly"))}))
    elif tier == "1":
        by_id = {h["id"]: h for h in lib["hunts"]}
        for target in targets or []:
            groups.append(len(items))
            hunt = by_id.get(target["hunt"])
            data = registry.get("sources", {}).get(target["source"])
            if not hunt or not data:
                skipped.append({**target, "reason": "unknown hunt or source"})
                continue
            view = SourceView(target["source"], data, roles)
            values = target["values"]
            for i in range(0, len(values), 20):
                chunk = values[i:i + 20]
                for leg in hunt["legs"]:
                    try:
                        _, types = resolve_kinds(view, leg)
                        field = view.key_field(target["role"], types)
                        if not field:
                            raise Unresolved(f"role {target['role']} is not present")
                        query, keys, sums, limit, bucket = build_query(view, leg, hunt["shape"], 1,
                                                                       scope_term=in_list(field, chunk))
                    except Unresolved as reason:
                        skipped.append({"hunt": hunt["id"], "source": view.name, "leg": leg["name"], "reason": str(reason)})
                        continue
                    except (ValueError, PermissionError) as reason:
                        skipped.append({"hunt": hunt["id"], "source": view.name, "leg": leg["name"],
                                        "reason": f"query refused: {reason}"})
                        continue
                    shape = hunt["shape"]
                    window_start = start - timedelta(days=int(shape.get("baselineDays", 7))) \
                        if shape["kind"] == "first_seen" else start
                    name = f"t1-{hunt['id']}-{leg['name']}-{slugify(view.name)}-{i // 20}"
                    items.extend(plan_items(
                        sc, case_root, case, scope, name, query, window_start, end,
                        f"{hunt['technique']} {hunt['title']}: {len(chunk)} entities ({view.name})", limit,
                        mcp_dir=mcp_dir,
                        extra={"hunt": hunt["id"], "leg": leg["name"], "source": view.name, "tier": "1",
                               "keys": keys, "sums": sums, "bucket": bucket, "shape": shape,
                               "severity": hunt["severity"], "technique": hunt["technique"], "tactic": hunt["tactic"],
                               "anomaly": bool(hunt.get("anomaly")), "scopeRole": target["role"],
                               **({"intel": {v: target["intel"][v] for v in chunk if v in target["intel"]},
                                   "cves": target.get("cves", [])} if target.get("intel") else {})}))
    elif tier == "2":
        packs = {q["id"]: q for q in lib["packs"]}
        budgets = selection.get("budgets", {})
        row_limit = int(budgets.get("rowLimit", 100))
        for target in targets or []:
            groups.append(len(items))
            query_def = packs.get(target["query"])
            if not query_def:
                skipped.append({**target, "reason": "unknown DFIR query"})
                continue
            families = set(query_def.get("families") or FAMILIES)
            t_start, t_end = sc.interval(target["start"], target["end"])
            produced = False
            reasons = []
            for source, data in eligible_sources(registry, families):
                view = SourceView(source, data, roles)
                if query_def.get("edr") and not view.population("agent.uuid"):
                    continue
                leg = query_def["leg"]
                if target.get("stage") == "ioc":
                    # A batch of indicators: also group by the indicator's own fields, so each row says
                    # which indicator matched.
                    pivot = selection.get("pivotRoles", {}).get(target["entityType"], [])
                    leg = {**leg, "optionalKeys": list(dict.fromkeys([*leg.get("optionalKeys", []), *pivot]))}
                try:
                    _, types = resolve_kinds(view, leg)
                    scope_term = entity_scope(view, target["entityType"], target["values"], selection, types)
                    query, keys, sums, _, bucket = build_query(view, leg, {"kind": "match"}, 2, scope_term=scope_term)
                    query = re.sub(r"\| limit \d+$", f"| limit {row_limit}", query)
                except Unresolved as reason:
                    reasons.append(f"{source}: {reason}")
                    continue
                except (ValueError, PermissionError) as reason:
                    reasons.append(f"{source}: query refused: {reason}")
                    continue
                produced = True
                name = f"t2-{query_def['id']}-{slugify(target['entity'])}-{slugify(source)}"
                items.extend(plan_items(
                    sc, case_root, case, scope, name, query, t_start, t_end,
                    f"{query_def['title']} for {target['entityType']} {target['entity']} ({source})", row_limit,
                    mcp_dir=mcp_dir,
                    extra={"dfir": query_def["id"], "family": query_def["family"], "source": source, "tier": "2",
                           "keys": keys, "sums": sums, "bucket": bucket, "entity": target["entity"],
                           "entityType": target["entityType"], "tactic": query_def["tactic"],
                           "techniques": query_def.get("techniques", []), "stage": target.get("stage"),
                           **({"control": True} if target.get("control") else {})}))
            if not produced:
                skipped.append({"query": query_def["id"], "entity": target["entity"],
                                "reason": "no source can answer this query for the entity",
                                "detail": reasons[:10]})
    else:
        raise ValueError("Tier must be 0, 1, 2 or full")

    budget_skipped = []
    if max_queries is not None and len(items) > max_queries:
        items, over = fair_share(items, groups, max_queries)
        budget_skipped = [{"label": i["label"], "hunt": i.get("hunt") or i.get("dfir"), "source": i["source"],
                           "reason": f"over the query budget of {max_queries}"} for i in over]
    return {"tier": tier, "generated": now_iso(), "window": {"start": sc.iso(start), "end": sc.iso(end)},
            "scope": scope, "items": items, "skipped": skipped + budget_skipped}


def fair_share(items, starts, budget):
    """Keep at most `budget` items. With target groups (Tier 1 and 2), take one query from each target in turn
    so a few large targets cannot use the whole budget; without, keep the first ones (Tier 0 is in severity
    order). Window parts of one query stay together. Returns (kept, over), both in plan order."""
    def units_of(seq):
        units = []
        for item in seq:
            if units and item.get("partOf") and units[-1][0].get("partOf") == item["partOf"]:
                units[-1].append(item)
            else:
                units.append([item])
        return units

    chosen, used = set(), 0
    if not starts:  # a prefix: stop at the first query that does not fit, so order is never skipped
        for unit in units_of(items):
            if used + len(unit) > budget:
                break
            chosen.update(id(i) for i in unit)
            used += len(unit)
    else:
        bounds = sorted({0, *starts, len(items)})
        queues = [units for a, b in zip(bounds, bounds[1:]) if (units := units_of(items[a:b]))]
        progress = True
        while progress:
            progress = False
            for units in queues:
                if units and used + len(units[0]) <= budget:
                    unit = units.pop(0)
                    chosen.update(id(i) for i in unit)
                    used += len(unit)
                    progress = True
    return [i for i in items if id(i) in chosen], [i for i in items if id(i) not in chosen]


# ---------------------------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------------------------

def load_case(case_dir):
    sc, _ = postmortem()
    root = sc.case_root(case_dir)
    return root, read_json(root / "case.json")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--assets", type=Path, default=ASSETS, help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command", required=True)
    va = sub.add_parser("validate", help="Check the hunt library, DFIR packs, playbooks, roles, private packs and "
                                         "(with --case-dir) the case's hunt.overrides")
    va.add_argument("--case-dir", type=Path, help="Also check this case's hunt.overrides")
    rp = sub.add_parser("registry-plan", help="Plan field-population probes for each source")
    rb = sub.add_parser("registry-build", help="Build hunt_registry.json from ingested probe results")
    cp = sub.add_parser("compile", help="Compile one tier into a plan of powerquery_run calls")
    qc = sub.add_parser("spot", help="Print ready queries for one named threat or a few hunts: every source, every "
                                       "field name of a role, no case or registry")
    qc.add_argument("terms", nargs="+", help="Hunt ids, id prefixes ending in *, or a word such as hulud")
    qc.add_argument("--hours", type=float, default=24, help="Window, back from now (default 24, at most 360)")
    qc.add_argument("--scope", help="Scope to put in each query: <accountId> or <accountId>:<siteId>")
    rs = sub.add_parser("resplit", help="Self-heal: replace items that failed with a timeout, 429 or 5xx by smaller "
                                        "window parts, recombined exactly at evaluation")
    rs.add_argument("--plan", type=Path, required=True, help="The plan file to rewrite in place")
    rs.add_argument("--errors", type=Path, help="JSON object: plan label -> error text (default: the errors "
                    "already ingested for this plan, from the case's query log)")
    rs.add_argument("--factor", type=int, default=RESPLIT_FACTOR, help="Parts per failed item (default 4)")
    rs.add_argument("--slices", type=int, default=MAX_SLICES,
                    help="Most parallel slices inside one part (default 15). 1 runs each part as one query: use it "
                         "when parallel slices time out on a busy tenant, and run the parts one at a time")
    for cmd in (rp, rb, cp, rs):
        cmd.add_argument("--case-dir", default=".")
        cmd.add_argument("--mcp-case-dir", help="Absolute path of this case on the MCP server")
    for cmd in (rp, cp):
        cmd.add_argument("--inline", action="store_true",
                         help="No outputFile: the MCP returns rows in its response and you save that response, "
                              "unchanged, to each item's inputFile. For an MCP that cannot write to a folder "
                              "this machine reads (a container started without an output folder)")
    rp.add_argument("--sources", help="Comma-separated dataSource.name values (default: the schema cache enumeration)")
    rp.add_argument("--schema-cache", type=Path, help="s1_sdl_schema_cache.json, to narrow the probe to known fields")
    rp.add_argument("--discriminators", default=",".join(DISCRIMINATORS_DEFAULT))
    rp.add_argument("--hours", type=float, default=REGISTRY_HOURS,
                    help="Probe the last N hours of the case window (default 24; 0 = the whole window). Field "
                         "population needs a representative day, and a 7-day probe of every source times out")
    rb.add_argument("--registry", type=Path, required=True, help="hunt_registry.json to write (merged with an existing one)")
    cp.add_argument("--registry", type=Path, required=True)
    cp.add_argument("--tier", choices=("0", "1", "2", "full"), required=True)
    cp.add_argument("--targets", type=Path, help="Tier 1 or 2 targets from hunt_eval.py or dfir_select.py")
    cp.add_argument("--max-queries", type=int)
    cp.add_argument("--hunts", help="Comma-separated hunt ids to compile; an entry ending in * is a prefix, "
                                     "for example ag_* (default: all)")
    cp.add_argument("--tactics", help="Comma-separated TA ids to compile (default: all)")
    cp.add_argument("--name", help="Plan name suffix, e.g. cve for the threat-led Tier 1 (plan_tier1_cve.json), so "
                    "it does not replace the baseline-driven plan of the same tier")
    args = parser.parse_args(argv)
    lib = load_library(args.assets)

    if args.command == "validate":
        errors = validate(lib)
        if args.case_dir:
            errors += override_problems(lib, load_case(args.case_dir)[1].get("hunt", {}).get("overrides"))
        for error in errors:
            print(error)
        tactics = {}
        for hunt in lib["hunts"]:
            tactics[hunt["tactic"]] = tactics.get(hunt["tactic"], 0) + 1
        print(f"{len(lib['hunts'])} hunts over {len(tactics)} tactics, {len(lib['packs'])} DFIR queries, "
              f"{len(lib['playbooks'])} CVE playbooks, ATT&CK {lib['catalogue']['attack']['version']}"
              + "".join(f"; private pack {p['name']}: {p['hunts']} hunts, {p['dfir']} DFIR, {p['playbooks']} playbooks"
                        + (f", replaces {', '.join(p['replaced'])}" if p["replaced"] else "") for p in lib["privatePacks"])
              + f": {'FAIL, ' + str(len(errors)) + ' problem(s)' if errors else 'OK'}")
        return 1 if errors else 0

    if args.command == "spot":
        if not 0 < args.hours <= MAX_SLICES * SLICE_HOURS:
            raise SystemExit(f"--hours must be more than 0 and at most {MAX_SLICES * SLICE_HOURS}")
        if args.scope and not re.fullmatch(r"\d{1,20}(:\d{1,20})?", args.scope):
            raise SystemExit("--scope must be <accountId> or <accountId>:<siteId>")
        result = spot_check(lib, args.terms, args.hours, args.scope)
        print(json.dumps(result, indent=1, ensure_ascii=False))
        return 0 if result.get("hunts") else 1

    root, case = load_case(args.case_dir)
    with run_lock(root, args.command):
        return run_command(args, lib, root, case)


def run_command(args, lib, root, case):
    lib = apply_overrides(lib, case.get("hunt", {}).get("overrides"))
    hunt_dir = root / "analysis" / "hunt"
    if getattr(args, "inline", False) and args.mcp_case_dir:
        raise SystemExit("--inline and --mcp-case-dir exclude each other: inline results have no outputFile")
    if args.command == "registry-plan":
        cache = schema_cache_or_exit(args.schema_cache)
        if args.sources:
            sources = [s.strip() for s in args.sources.split(",") if s.strip()]
        else:
            enum = cache.get("data_source_enumeration", {})
            sources = enum.get("UniqueDataSourceNames") or list(cache.get("schemas", {}))
        # Events with no dataSource.name enumerate as a null name: nothing to probe.
        sources = [s.strip() for s in sources if isinstance(s, str) and s.strip()]
        undiscovered = [s for s in sources if not is_derived(s) and cached_fields(cache, s) is None]
        discriminators = [d.strip() for d in args.discriminators.split(",") if d.strip()]
        for d in discriminators:
            if not FIELD.match(d):
                raise SystemExit(f"Bad discriminator field {d!r}")
        if args.hours < 0:
            raise SystemExit("--hours must be 0 or more")
        items = registry_plan(root, case, lib["roles"], [s for s in sources if s not in undiscovered], cache,
                              discriminators, args.hours, INLINE if args.inline else args.mcp_case_dir)
        plan = {"tier": "registry", "generated": now_iso(), "window": case["window"], "discriminators": discriminators,
                **({"inline": True} if args.inline else {}),
                "items": items, "skipped": [{"source": s, "reason": "SentinelOne derived stream, not hunted"}
                                            for s in sources if is_derived(s)]
                + [{"source": s, "reason": UNDISCOVERED} for s in undiscovered]}
        write_json(hunt_dir / "plan_registry.json", plan)
        print(f"{len(items)} probe queries for {len(sources) - len(plan['skipped'])} sources -> "
              f"{hunt_dir / 'plan_registry.json'}")
        for source in undiscovered:
            print(f"not probed, {UNDISCOVERED}: {source}")
        return 0

    if args.command == "registry-build":
        plan = read_json(hunt_dir / "plan_registry.json")
        previous = read_json(args.registry) if args.registry.is_file() else None
        registry = registry_build(root, lib["roles"], plan, previous, case)
        write_json(args.registry, registry)
        unfamilied = [s for s, d in registry["sources"].items() if not d.get("family")]
        print(f"{len(registry['sources'])} sources, {len(registry['incomplete'])} probe(s) not yet ingested"
              + (f"; no family for: {', '.join(unfamilied)} (add a sourceFamilies entry or a roles.json family pattern)"
                 if unfamilied else ""))
        return 1 if registry["incomplete"] else 0

    if args.command == "resplit":
        if args.factor < 2:
            raise SystemExit("--factor must be 2 or more")
        if args.slices < 1:
            raise SystemExit("--slices must be 1 or more")
        plan = read_json(args.plan)
        errors = read_json(args.errors) if args.errors else logged_errors(root, plan)
        plan, replaced, stuck = resplit(root, plan, errors, args.factor, args.mcp_case_dir, args.slices)
        write_json(args.plan, plan)
        new = [i for i in plan["items"] if re.sub(r"~[0-9]+$", "", i["label"]) in replaced]
        ready = sum(1 for i in plan["items"] if i.get("inputReady"))
        print(f"{len(replaced)} failed item(s) split into {len(new)} smaller parts -> {args.plan}. "
              f"Run the items not marked inputReady ({len(plan['items']) - ready} of {len(plan['items'])}), "
              "then ingest and evaluate."
              if replaced else "No failed item to split.")
        for label, reason in stuck:
            print(f"cannot split {label}: {reason}")
        return 1 if stuck else 0

    registry = apply_source_families(read_json(args.registry), case)
    targets = read_json(args.targets) if args.targets else None
    if args.tier in ("1", "2") and targets is None:
        raise SystemExit("Tier 1 and 2 need --targets")
    plan = compile_plan(root, case, lib, registry, args.tier, targets, args.max_queries,
                        INLINE if args.inline else args.mcp_case_dir,
                        set(args.hunts.split(",")) if args.hunts else None,
                        set(args.tactics.split(",")) if args.tactics else None)
    if args.inline:
        plan["inline"] = True
    plan["skipped"] += [{"hunt": d["hunt"], "source": None, "leg": None, "reason": f"disabled for this tenant: {d['reason']}"}
                        for d in lib["disabled"] if args.tier in ("0", "full")]
    plan["tuned"] = lib["tuned"]
    plan["privatePacks"] = [{k: p[k] for k in ("name", "hunts", "dfir", "playbooks", "replaced", "sha256")}
                            for p in lib["privatePacks"]]
    if args.name:
        if not re.fullmatch(r"[a-z0-9]{1,16}", args.name):
            raise SystemExit("--name must be 1 to 16 lower-case letters or digits")
        plan["name"] = args.name
    out = hunt_dir / f"plan_tier{args.tier}{'_' + args.name if args.name else ''}.json"
    write_json(out, plan)
    print(f"Tier {args.tier}: {len(plan['items'])} queries, {len(plan['skipped'])} skipped -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
