"""Shared constants and helpers for the detection-lab scripts.

Every platform value below was measured on a live console with rule-create
probes on 2026-12-09 (see references/platform-facts.md for the exact probe and
the error text that settled it). Values marked DOC come from product
documentation and have not been probed. Scripts are stdlib-only, offline, JSON
in and JSON out; they never touch a tenant.
"""
from __future__ import annotations

import json
import re
import sys
from typing import Any

SPEC_SCHEMA = "dl-spec/1"
# Field that tags every synthetic event. The same name as the sdl-solutions detection-testing solution, so its
# real-data runs (and ours, with !(dtest_run = *)) exclude both sets of synthetic events.
RUN_FIELD = "dtest_run"
RULE_TYPES = ("events", "correlation", "scheduled", "uebafirstseen", "ha_watchdog")

FACTS: dict[str, Any] = {
    "measured_on": "2026-12-09",
    # events (single-event STAR)
    "events_querylang_default": "1.0",  # omitted queryLang is stored as 1.0
    # scheduled PowerQuery rules
    "scheduled_interval_divides_day": True,  # 14 rejected: "should fill whole day without remainder"
    "scheduled_interval_min": 1,
    "scheduled_lookback_caps": [  # (interval below, max lookback minutes)
        (5, 60),      # interval 1: max 60
        (15, 360),    # interval 5 or 10: max 360
    ],
    # highest lookback accepted per interval band on 2026-12-09; above it is not an error, it is unmeasured
    "scheduled_lookback_accepted": [(30, 1441), (60, 2881)],  # interval 15..29: 1441; 30..59: 2881
    "scheduled_lookback_max_measured": 43200,  # accepted at interval 60, 120, 1440
    "scheduled_lookback_ratio_older": 96,  # powerquery skill, 2026-08-09: lookback/interval above 96 was "Validation Error"
    "scheduled_max_query_length": 32768,
    "max_entity_mappings": 3,
    "max_mitre_mappings": 5,
    # correlation
    "correlation_windows": (10, 30, 60, 240, 480, 720),
    # endpoint, custom: measured here 2026-12-09; ip, process, storyline, none: powerquery skill (tenant-confirmed)
    "correlation_entities_accepted": ("user", "endpoint", "custom", "ip", "process", "storyline", "none"),
    "correlation_entities_rejected": ("device",),
    "correlation_custom_groups_max": 5,
    "correlation_aliases_per_group_max": 4,
    "correlation_subqueries_max": 10,  # 11 is HTTP 400 (powerquery skill)
    "correlation_subquery_max_chars": 8192,
    "correlation_matches_required_max": 1000,  # 1001 is HTTP 400
    "correlation_reserved_fields": ("account.id", "account.name", "accountid", "filterpurpose", "ruleid", "rule.id", "filterid", "oempurpose"),
    # First Seen (queryType "uebafirstseen", lowercase; "UEBAFirstSeen" is rejected)
    "firstseen_window_min": 1440,
    "firstseen_window_max": 43200,
    "firstseen_denied_terminal_tokens": ("cmdline",),  # measured; the full list is server-side
    "firstseen_denied_exact": ("event.time", "event.id", "message"),  # measured 2027-01-01 (denylist exact_aliases)
    "firstseen_active_rules_max": 10,
    "firstseen_components_max": 5,      # 6 single groups: "produces 6 component(s); must not exceed 5"
    "firstseen_alias_product_max": 4,   # 3+3 aliases: "maximum product of entities is 4"; 2+2+1 accepted
    # field allowlist the rule service applies to entity fields
    "field_regex": r"^[a-zA-Z][a-zA-Z0-9_]*(\[[0-9]+\])?(\.[a-zA-Z][a-zA-Z0-9_]*(\[[0-9]+\])?)*$",
}

FIELD_RE = re.compile(FACTS["field_regex"])
TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTIC_RE = re.compile(r"^TA\d{4}$")
TAG_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")


def firstseen_denied(field) -> bool:
    """True when First Seen refuses to track the field: by its last token (cmdline) or its exact name (event.time)."""
    name = str(field).strip().lower()
    return name.split(".")[-1] in FACTS["firstseen_denied_terminal_tokens"] or name in FACTS["firstseen_denied_exact"]


HOST_ANCHOR = "serverHost="


def anchor_term(label: str) -> str:
    """The initial-filter term for a source label: 'serverHost=<host>' for a source found only by its host, else the
    dataSource.name. Some sources carry no dataSource.name and are reachable only by serverHost."""
    lab = str(label)
    if any(ord(c) < 32 for c in lab):
        raise ValueError(f"source label {lab!r} contains a control character")

    def lit(v: str) -> str:
        return "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"

    if lab.startswith(HOST_ANCHOR):
        return "serverHost=" + lit(lab[len(HOST_ANCHOR):])
    return "dataSource.name=" + lit(lab)


def anchor_value(label: str) -> str:
    lab = str(label)
    return lab[len(HOST_ANCHOR):] if lab.startswith(HOST_ANCHOR) else lab


PROOF_PREFIX = "DLTEST-"
_PREFIXED_TITLE = re.compile(r"^(?:DLTEST-[A-Za-z0-9_-]+\s+)+", re.I)


def rule_prefix(tag: str) -> str:
    """The temporary rule's name prefix: DLTEST-<tag>, once, even when the tag already starts with DLTEST-."""
    t = str(tag)
    return PROOF_PREFIX + (t[len(PROOF_PREFIX):] if t.upper().startswith(PROOF_PREFIX) else t)


def proof_rule_name(tag: str, title: str) -> str:
    """DLTEST-<tag> <title>, with any DLTEST-... prefix a reused title already carries removed."""
    return f"{rule_prefix(tag)} {_PREFIXED_TITLE.sub('', str(title)).strip() or 'detection'}"


def check_tag(tag: str) -> str:
    """A run tag is interpolated into queries, rule names and cleanup filters: allow only [A-Za-z0-9_-]{4,64}."""
    if not isinstance(tag, str) or not TAG_RE.match(tag):
        raise SystemExit(f"invalid run tag {tag!r}: use 4 to 64 characters of [A-Za-z0-9_-]")
    return tag


def scheduled_max_lookback(interval: int) -> int:
    for below, cap in FACTS["scheduled_lookback_caps"]:
        if interval < below:
            return cap
    return FACTS["scheduled_lookback_max_measured"]


PROOF_FAST_LOOKBACK_MAX = 60   # a rule whose own lookback is at most this runs its proof every minute
PROOF_FAST_INTERVAL = 1        # accepted at create (measured 2026-12-09); its run cadence on alerts is unmeasured
PROOF_SLOW_INTERVAL = 5
PROOF_LOOKBACK_FLOOR = 5


def proof_schedule(spec: dict) -> dict:
    """runIntervalMinutes and lookbackWindowMinutes of the scheduled proof rule (dl_payload.py --proof-tag), read by
    dl_prove_plan.py for its quiet, resend, late-pass and window sizes. The proof keeps the rule's own lookback (at least
    PROOF_LOOKBACK_FLOOR): a rule that reads 60 minutes or less runs every minute, a longer one every 5 minutes, capped at
    the lookback that interval accepts."""
    sp = spec.get("scheduled") or {}
    try:
        own = int(sp.get("lookbackWindowMinutes", 60))
    except (TypeError, ValueError):
        own = 60
    if own <= PROOF_FAST_LOOKBACK_MAX:
        iv, lb = PROOF_FAST_INTERVAL, max(own, PROOF_LOOKBACK_FLOOR)
    else:
        iv = PROOF_SLOW_INTERVAL
        lb = min(own, scheduled_max_lookback(iv))
    return {"runIntervalMinutes": iv, "lookbackWindowMinutes": lb, "ruleLookbackMinutes": own}


def load_json(path: str) -> Any:
    if path == "-":
        return json.load(sys.stdin)
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def emit(obj: Any) -> None:
    json.dump(obj, sys.stdout, indent=2, sort_keys=False)
    sys.stdout.write("\n")


def finding(rule: str, severity: str, message: str, fix: str = "") -> dict:
    out = {"rule": rule, "severity": severity, "message": message}
    if fix:
        out["fix"] = fix
    return out


def strip_strings(q: str) -> str:
    """Blank out quoted literals so structural checks do not trip on text inside strings."""
    return re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], q)


def split_initial(q: str) -> tuple[str, str]:
    """(initial filter, rest starting at the first unquoted pipe). Backslash escapes inside quotes are honoured;
    `||` is the OR operator, not a pipe."""
    quote, esc = None, False
    skip = False
    for i, ch in enumerate(q):
        if skip:
            skip = False
            continue
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
        elif ch == "|" and q[i + 1:i + 2] == "|":
            skip = True
        elif ch == "|":
            return q[:i].strip(), q[i:]
    return q.strip(), ""


FIELDCHECK_SCHEMA = "dl-fieldcheck/1"
# Where a field list may come from. Each one was read off the tenant (or the parser that writes the source), so a
# field name in the rule is never an assumption. "list" (a hand-typed or analyst-supplied list) is not discovery.
DISCOVERED_ORIGINS = ("cache", "discover", "parser")
FIELD_GATE_OVERRIDE = "--allow-unverified-fields"
TOGETHER_PREFIX = "__together__:"  # population key of a co-occurrence probe: every field of one query leg on one event


def field_basis_hash(spec: dict) -> str:
    """A hash of everything the field check reads: the queries, entities, context columns and tracked fields. A field
    check whose hash differs was made for another version of the rule."""
    import hashlib
    basis = {"queries": spec_queries(spec), "entities": [(e or {}).get("column") for e in spec.get("entities") or []
                                                        if isinstance(e, dict)],
             "context": [(c.get("column") if isinstance(c, dict) else c) for c in spec.get("context") or []],
             "tracked": [(spec.get(k) or {}).get("entitiesAndFields") for k in ("correlation", "firstSeen")],
             "untestedOnRealData": bool(spec.get("untestedOnRealData"))}
    return hashlib.sha256(json.dumps(basis, sort_keys=True, default=str).encode()).hexdigest()[:16]


def field_gate(spec: dict) -> dict:
    """Whether every field the rule reads was discovered on the tenant and holds data. Returns {"ok", "status",
    "findings"}. Payload builds and proof plans refuse a spec that does not pass, unless the caller overrides it."""
    fc = spec.get("fieldCheck")
    untested = bool(spec.get("untestedOnRealData"))
    f: list[dict] = []
    if not isinstance(fc, dict):
        f.append(finding("E_FIELDS_UNDISCOVERED", "error", "No field check: the rule's field names were never checked "
                         "against the source on the tenant.", "Discover the source (schema cache or powerquery_schema_discover), "
                         "run the population probe, then dl_intake.py coverage spec.json --schema S --probe P --write."))
        return {"ok": False, "status": "E_FIELDS_UNDISCOVERED", "findings": f}
    if fc.get("queryHash") != field_basis_hash(spec):
        f.append(finding("E_FIELDCHECK_STALE", "error", "The field check was made for another version of the rule: a query, "
                         "entity, context column or tracked field changed since.", "Re-run coverage --write on this spec."))
    provenance = fc.get("provenance") or {}
    origin = provenance.get("origin")
    if provenance.get("profile"):
        from datetime import date, datetime, timezone
        try:
            profile_expired = date.fromisoformat(provenance["profileExpiresAt"]) < datetime.now(timezone.utc).date()
        except (KeyError, TypeError, ValueError):
            profile_expired = True
        if profile_expired:
            f.append(finding("E_PROFILE_STALE", "error", "The profile-backed field list expired.",
                             "Refresh the tenant observation and rerun coverage --profile."))
    if origin not in DISCOVERED_ORIGINS:
        f.append(finding("E_FIELDS_ASSUMED", "error", f"The field list came from {origin or 'an unknown origin'!r}, not from "
                         "the tenant: field names would be assumed.", "Use the schema cache, powerquery_schema_discover "
                         "output, or the source's parser (sdl_get_file) as the --schema."))
    missing = [m.get("field") if isinstance(m, dict) else m for m in fc.get("missing") or []]
    if missing:
        f.append(finding("E_FIELDS_MISSING", "error", f"The source does not carry: {', '.join(map(str, missing))}.",
                         "Adapt the query to the source's own field names (coverage lists candidates), or record a limitation."))
    elif fc.get("ok") is not True:
        f.append(finding("E_FIELDCHECK_INVALID", "error", "The field check does not record a passing coverage result.",
                         "Re-run coverage --write."))
    # Re-derive what the rule reads now and check the record covers it: the stored lists are never trusted alone.
    from dl_intake import field_sources  # local: dl_intake imports this module
    fs = field_sources(spec)
    lower = lambda d: {str(k).lower(): v for k, v in d.items()} if isinstance(d, dict) else {}
    unrecorded = sorted(set(fs) - set(fc.get("fieldsUsed") or []))
    if unrecorded:
        f.append(finding("E_FIELDCHECK_STALE", "error", f"The field check does not cover: {', '.join(unrecorded)}.",
                         "Re-run coverage --write on this spec."))
    sch = lower(fc.get("schemaFields"))
    if not sch:
        f.append(finding("E_FIELDCHECK_INVALID", "error", "The field check holds no discovered field list (schemaFields).",
                         "Re-run coverage --write with the schema cache or powerquery_schema_discover output."))
    else:
        absent = sorted(fld for fld, ss in fs.items() if fld not in unrecorded
                        and not all(fld in (sch.get(x.lower()) or []) for x in (ss or [next(iter(sch))])))
        if absent and not missing:
            f.append(finding("E_FIELDS_MISSING", "error", f"Not in the discovered field list of the source the rule "
                             f"reads: {', '.join(absent)}.", "Discover the source the query names, then rerun coverage --write."))
    pop = lower(fc.get("population"))
    if not untested:
        def count(src: str, fld: str) -> int | None:
            v = (lower(pop.get(src.lower())) if src else {}).get(fld.lower())
            return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None
        srcs = sorted({x for ss in fs.values() for x in ss})
        pairs = [(fld, x) for fld, ss in fs.items() for x in (ss or list(pop))]
        unprobed = sorted({fld for fld, x in pairs if count(x, fld) is None} | {fld for fld, ss in fs.items() if not ss and not pop})
        unprobed += sorted(f"{x} (__total__)" for x in srcs if count(x, "__total__") is None)
        if unprobed:
            f.append(finding("E_FIELDS_UNPROBED", "error", f"No probe count for: {', '.join(unprobed)}: field names were "
                             "checked but not whether they hold data on the source the rule reads.",
                             "Run the probe queries from dl_intake.py probe and pass the counts with --probe."))
        empty = sorted({fld for fld, x in pairs if count(x, fld) == 0} | {f"{x} (no events)" for x in srcs if count(x, "__total__") == 0})
        if empty:
            f.append(finding("E_FIELDS_NO_DATA", "error", f"No events on the tenant carry: {', '.join(empty)}.",
                             "A field with no values makes the rule silent. Use a populated field, or set "
                             "untestedOnRealData with a limitation when the source is not ingested here."))
        apart = sorted(k[len(TOGETHER_PREFIX):] for v in pop.values() if isinstance(v, dict)
                       for k, n in v.items() if k.startswith(TOGETHER_PREFIX) and n == 0)
        if apart:
            f.append(finding("W_FIELDS_NOT_TOGETHER", "warning", f"No single event carries every field of query "
                             f"{', '.join(apart)}: each is populated, but on different events. An AND across them "
                             "never matches; an OR across event types is fine.", "Check the query reads fields of "
                             "one event type, or split it by event type."))
    else:
        f.append(finding("W_UNTESTED_ON_REAL_DATA", "warning", "The source is not ingested here: field names come from "
                         f"{origin!r} and the proof runs on seeded events only."))
    ok = not any(x["severity"] == "error" for x in f)
    status = "ok" if ok else next(x["rule"] for x in f if x["severity"] == "error")
    return {"ok": ok, "status": status, "findings": f}


def spec_queries(spec: dict) -> list[tuple[str, str]]:
    """(label, query) pairs for every query a spec carries."""
    out: list[tuple[str, str]] = []
    if spec.get("query"):
        out.append(("query", spec["query"]))
    for i, sq in enumerate((spec.get("correlation") or {}).get("subQueries") or []):
        out.append((f"correlation.subQueries[{i}]", sq.get("query", "")))
    fs = spec.get("firstSeen") or {}
    if fs.get("query"):
        out.append(("firstSeen.query", fs["query"]))
    return out
