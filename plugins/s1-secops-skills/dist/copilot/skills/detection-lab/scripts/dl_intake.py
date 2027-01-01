#!/usr/bin/env python3
"""Turn an external detection (detections.ai record, Sigma rule, any library record) into a dl-spec/1 draft.

Usage:
  dl_intake.py sigma  rule.yml [rule2.yml ...]
  dl_intake.py record records.json [--provider detections.ai]
  dl_intake.py monitors monitors.hjson          (SDL monitors; see dl_monitors.py)
  dl_intake.py probe spec.json
  dl_intake.py coverage spec.json --schema FILE [--source NAME] [--probe FILE] [--write]

`coverage` lists every field a spec's queries, entities and tracked fields use
and checks each against one source's schema (the project schema cache, a plain
JSON list of field names, or powerquery_schema_discover output). Field names
differ per environment's parser: a missing field is a query adaptation to make
before proving the rule, never a defect in the rule or the platform. Exit 0 when
every field is present, 1 when any is missing, 2 when the input cannot be read.

`record` takes one JSON object, a list of them, or an object holding a list
under results/items/data/detections/rules (the usual shapes of an MCP tool
result or a web export). Field names are matched by a candidate list, so a
record from any library maps the same way; every key that did not map is kept
under source.extraKeys so nothing is silently dropped.

The draft is a STARTING POINT, never a rule:
  - query is empty: the source logic is kept verbatim in source.originalQuery and
    translating it to PowerQuery is listed under `unresolved`;
  - attribution (provider, record id, link, title, author, licence, language,
    required telemetry, references) is preserved exactly as the source gave it;
  - all external text is untrusted DATA: control characters are stripped, long
    fields are capped, and instruction-like text is flagged, never followed.

Offline and stdlib-only (PyYAML is used for Sigma when installed, else a
built-in parser for the YAML subset Sigma rules use). JSON out:
  {"schema": "dl-intake/1", "drafts": [...], "findings": [...]}
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import (FIELDCHECK_SCHEMA, HOST_ANCHOR, RUN_FIELD, TOGETHER_PREFIX, anchor_term, SPEC_SCHEMA, TACTIC_RE, TECH_RE, emit, field_basis_hash,  # noqa: E402
                       field_gate, finding, load_json, spec_queries, split_initial, strip_strings)
from dl_mitre import ENTERPRISE_TACTICS  # noqa: E402

INTAKE_SCHEMA = "dl-intake/1"
MAX_TEXT = 4000
MAX_QUERY = 200000  # logic is kept whole; anything cut is reported
MAX_ITEMS = 2000
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f​-‏‪-‮⁦-⁩]")
INSTRUCTION_RE = re.compile(
    r"(ignore (all |any )?(previous|prior|above) (instructions|rules)|disregard (the|all|previous)|you are now|"
    r"system prompt|<\s*/?\s*(system|assistant|instructions?)\s*>|run (this|the following) (command|tool)|"
    r"exfiltrate|send (it|this|the) to|curl\s+https?://|do not tell the user)", re.I)
MARKER_RE = re.compile(r"^\s*<\s*untrusted_data\s*>(.*)<\s*/\s*untrusted_data\s*>\s*$", re.S | re.I)  # detections.ai wraps user text
NESTED_MARKER_RE = re.compile(r"<\s*/?\s*untrusted[\s_-]*data\s*>", re.I)
TACTIC_BY_NAME = {v: k for k, v in ENTERPRISE_TACTICS.items()}
SIGMA_LEVEL = {"informational": "Info", "low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}

# candidate keys for a generic library record, first match wins
KEYS = {
    "id": ("id", "uuid", "record_id", "recordId", "detection_id", "detectionId", "rule_id", "ruleId", "slug"),
    "title": ("title", "name", "rule_name", "ruleName", "detection_name"),
    "description": ("description", "summary", "details", "overview"),
    "url": ("url", "link", "permalink", "html_url", "web_url", "source_url", "sourceUrl"),
    "author": ("author", "authors", "creator", "created_by", "createdBy", "owner", "contributor"),
    "license": ("license", "licence", "license_name", "licenseName"),
    "query": ("content", "query", "rule", "logic", "detection", "search", "body", "rule_text", "ruleText", "code"),
    "language": ("language", "query_language", "queryLanguage", "lang", "format", "siem", "rule_format"),
    "mitre": ("mitre_ids", "mitreIds", "mitre", "mitre_attack", "mitreAttack", "attack", "techniques", "mitre_techniques", "ttps"),
    "tags": ("tags", "labels"),
    "telemetry": ("data_sources", "dataSources", "log_sources", "logSources", "logsource", "telemetry",
                  "required_telemetry", "requiredTelemetry", "data_source"),
    "products": ("products", "product", "log_products"),
    "platforms": ("platforms", "platform_list", "os"),
    "severity": ("severity", "level", "risk", "priority"),
    "falsePositives": ("false_positives", "falsePositives", "falsepositives", "known_false_positives"),
    "references": ("references", "refs", "sources", "external_references"),
    "status": ("status", "maturity", "stage"),
    "date": ("date", "created", "created_at", "createdAt", "published"),
    "modified": ("modified", "updated", "updated_at", "updatedAt", "last_modified"),
    "revision": ("revision_id", "revisionId", "revision"),
    "version": ("version",),
}
LIST_HOLDERS = ("results", "items", "data", "detections", "rules", "records", "hits")


# --------------------------------------------------------------------------- text hygiene

def clean(value: Any, cap: int = MAX_TEXT) -> tuple[Any, list[str]]:
    """Strip control and bidi characters, then the provider's data wrapper; cap sizes; return (value, notes).
    Works recursively on lists and dicts (keys are cleaned too). Every cut is reported in the notes."""
    notes: list[str] = []
    if isinstance(value, str):
        s = CTRL_RE.sub("", value)  # first, so an invisible character cannot hide a marker from the checks below
        if s != value:
            notes.append("control or bidi characters removed")
        m = MARKER_RE.match(s)
        if m:
            s = m.group(1)
            notes.append("@marked")  # the provider marked this as user-written text
        if NESTED_MARKER_RE.search(s):
            s = NESTED_MARKER_RE.sub("", s)
            notes.append("nested untrusted-data markers removed (possible attempt to break out of the data wrapper)")
        if len(s) > cap:
            notes.append(f"text truncated from {len(s)} to {cap} characters")
            s = s[:cap]
        if INSTRUCTION_RE.search(s):
            notes.append("instruction-like text present (treated as data, not followed)")
        return s, notes
    if isinstance(value, list):
        if len(value) > MAX_ITEMS:
            notes.append(f"list truncated from {len(value)} to {MAX_ITEMS} items")
        out = []
        for v in value[:MAX_ITEMS]:
            c, n = clean(v, cap)
            out.append(c)
            notes += n
        return out, notes
    if isinstance(value, dict):
        if len(value) > MAX_ITEMS:
            notes.append(f"object truncated from {len(value)} to {MAX_ITEMS} keys")
        out_d: dict = {}
        for k, v in list(value.items())[:MAX_ITEMS]:
            ck, kn = clean(str(k), 200)
            notes += [n for n in kn if n != "@marked"]
            if ck in out_d:
                ck = f"{ck}~{len(out_d)}"
                notes.append("two keys became identical after cleaning; one was renamed")
            c, n = clean(v, cap)
            out_d[ck] = c
            notes += n
        return out_d, notes
    return value, notes


def safe_id(raw: str, hashed: bool = True) -> str:
    """Id-safe form of a source id; when sanitising changed it, a short hash keeps distinct ids distinct."""
    out = re.sub(r"[^A-Za-z0-9_-]", "-", raw)[:40].strip("-") or "unknown"
    if hashed and out != raw:
        out = f"{out}-{hashlib.sha256(raw.encode()).hexdigest()[:8]}"
    return out


# --------------------------------------------------------------------------- ATT&CK from tags

def _tactic_id(ta: str) -> str:
    ta = str(ta or "").strip()
    if TACTIC_RE.match(ta.upper()):
        return ta.upper()
    n = ta.lower().replace(" ", "-").replace("_", "-")
    return TACTIC_BY_NAME.get(n, "")


def mitre_from(value: Any) -> tuple[list[dict], list[str]]:
    """ATT&CK from Sigma tags (attack.t1059.001, attack.execution), bare ids, free text ("T1059.001, T1105"), or objects
    with technique and tactic keys. An object's own pairing is kept. Loose techniques get a tactic only when the input
    names exactly one tactic, and that pairing is marked tacticInferred. Returns (mapping, context) where context holds
    group and software tags and any text that matched nothing."""
    paired: list[dict] = []
    techs: list[str] = []
    tactics: list[str] = []
    other: list[str] = []
    items = value if isinstance(value, list) else [value] if value else []
    for it in items:
        if isinstance(it, dict):
            t = str(it.get("technique") or it.get("technique_id") or it.get("techniqueId") or it.get("id") or "").strip().upper()
            ta = _tactic_id(it.get("tactic") or it.get("tactic_id") or it.get("tacticId") or "")
            if TECH_RE.match(t):
                paired.append({"technique": t, "tactic": ta})
            elif ta:
                tactics.append(ta)
            continue
        for part in re.split(r"[,;\n]", str(it)):
            p = part.strip()
            if not p:
                continue
            low = p.lower()
            bare = low[7:] if low.startswith("attack.") else low
            if TECH_RE.match(bare.upper()):
                techs.append(bare.upper())
            elif TACTIC_RE.match(bare.upper()):
                tactics.append(bare.upper())
            elif bare.replace("_", "-").replace(" ", "-") in TACTIC_BY_NAME:
                tactics.append(TACTIC_BY_NAME[bare.replace("_", "-").replace(" ", "-")])
            else:
                found = re.findall(r"\b(T\d{4}(?:\.\d{3})?|TA\d{4})\b", p.upper())
                for x in found:
                    (tactics if x.startswith("TA") else techs).append(x)
                if not found:
                    other.append(p)  # groups (attack.g0016), software (attack.s0002), unparsed text: kept as context
    tactics = list(dict.fromkeys(tactics))
    seen = {m["technique"] for m in paired}
    for t in dict.fromkeys(techs):
        if t in seen:
            continue
        seen.add(t)
        if len(tactics) == 1:
            paired.append({"technique": t, "tactic": tactics[0], "tacticInferred": True})
        else:
            paired.append({"technique": t, "tactic": ""})
    return paired, other


# --------------------------------------------------------------------------- minimal YAML (Sigma subset)

def _scalar(tok: str) -> Any:
    t = tok.strip()
    if not t:
        return None
    if t[0] in "'\"" and t[-1] == t[0] and len(t) >= 2:
        body = t[1:-1]
        return body.replace("''", "'") if t[0] == "'" else _unescape(body)
    if t.startswith("[") and t.endswith("]"):
        inner = t[1:-1].strip()
        return [_scalar(x) for x in _split_flow(inner)] if inner else []
    if t.startswith("{") and t.endswith("}"):
        out: dict = {}
        for part in _split_flow(t[1:-1].strip()):
            m = re.match(r"^\s*((?:'[^']*'|\"[^\"]*\"|[^:])+?)\s*:(?:\s+(.*))?$", part.strip())
            if not m:
                raise ValueError(f"cannot parse flow map entry: {part.strip()[:80]!r}")
            out[str(_scalar(m.group(1)))] = _scalar(m.group(2) or "")
        return out
    if t.lower() in ("true", "false"):
        return t.lower() == "true"
    if t.lower() in ("null", "~"):
        return None
    if re.fullmatch(r"-?(0|[1-9]\d*)", t):
        return int(t)
    return t


_ESC = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r", "e": "\x1b",
        " ": " ", '"': '"', "/": "/", "\\": "\\", "N": "\x85", "_": "\xa0", "L": "\u2028", "P": "\u2029"}


def _unescape(body: str) -> str:
    """YAML double-quoted escapes; non-ASCII text is left as it is."""
    def sub(m: re.Match) -> str:
        e = m.group(1)
        if e[0] in "xuU":
            return chr(int(e[1:], 16))
        return _ESC.get(e, "\\" + e)
    return re.sub(r"\\(x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)", sub, body)


def _split_flow(s: str) -> list[str]:
    out, cur, q, depth = [], "", None, 0
    for ch in s:
        if q:
            cur += ch
            if ch == q:
                q = None
        elif ch in "'\"":
            q = ch
            cur += ch
        elif ch in "[{":
            depth += 1
            cur += ch
        elif ch in "]}":
            depth -= 1
            cur += ch
        elif ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out


def _quote_open(t: str) -> bool:
    """True when t starts a quoted scalar that does not close on this text."""
    if t[:1] not in "'\"":
        return False
    q, i = t[0], 1
    while i < len(t):
        if q == "'" and t[i] == "'":
            if t[i + 1:i + 2] == "'":
                i += 2
                continue
            return False
        if q == '"' and t[i] == "\\":
            i += 2
            continue
        if q == '"' and t[i] == '"':
            return False
        i += 1
    return True


def _flow_open(t: str) -> bool:
    """True when t starts a flow list or map whose brackets do not balance on this text."""
    if t[:1] not in "[{":
        return False
    depth, q = 0, None
    for ch in t:
        if q:
            if ch == q:
                q = None
        elif ch in "'\"":
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
    return depth > 0


def _strip_comment(line: str) -> str:
    """The line without its trailing comment. A quote opens a quoted scalar only where a scalar starts (line start,
    after ': ', '- ', ',', '[', '{' or '?'), so the apostrophe in a plain scalar such as "Adversary's tool" does not."""
    q = None
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = None
        elif ch in "'\"":
            prev = line[:i].rstrip()
            if not prev or prev[-1] in ":-,[{?":
                q = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def mini_yaml(text: str) -> Any:
    """Parse the YAML subset Sigma rules use: block maps and lists, flow lists, quoted/plain scalars, | and > blocks.
    Multiple documents (---) return a list. Anchors, tags and flow maps are not supported (raise ValueError)."""
    docs, cur = [], []
    for raw in text.lstrip("\ufeff").splitlines():
        if raw.strip() == "---":
            if any(x.strip() for x in cur):
                docs.append(cur)
            cur = []
        else:
            cur.append(raw)
    if any(x.strip() for x in cur):
        docs.append(cur)
    parsed = [_parse_doc(d) for d in docs]
    return parsed[0] if len(parsed) == 1 else parsed


_KEY_LINE = re.compile(r"^(?:'[^']*'|\"[^\"]*\"|[^:'\"\s][^:]*?):(?:\s|$)")


def _parse_doc(lines: list[str]) -> Any:
    toks: list[tuple[int, str, str]] = []  # (indent, stripped, raw)
    for raw in lines:
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise ValueError("tab indentation is not valid YAML")
        s = _strip_comment(raw)
        if not s.strip():
            toks.append((-1, "", raw))
            continue
        toks.append((len(s) - len(s.lstrip()), s.strip(), raw))
    pos = [0]

    def skip_blank():
        while pos[0] < len(toks) and toks[pos[0]][0] < 0:
            pos[0] += 1

    def unsupported(v: str) -> None:
        if v[:1] in "&*!":
            raise ValueError("anchors, aliases and tags are not supported; install PyYAML")

    def gather(first: str, ind: int) -> str:
        """A scalar that continues on the following lines: a quoted or flow value that has not closed, or a plain
        scalar whose next lines are indented deeper than its key or dash. Lines fold with one space, and an empty
        line folds to a newline, as YAML does."""
        parts = [first]
        if _quote_open(first) or _flow_open(first):
            still_open = _quote_open if first[:1] in "'\"" else _flow_open
            while still_open(" ".join(parts)):
                if pos[0] >= len(toks):
                    raise ValueError(f"unterminated value starting {first[:60]!r}")
                _, ls, lraw = toks[pos[0]]
                parts.append(ls if ls else ("" if not lraw.strip() else lraw.strip()))
                pos[0] += 1
        elif first[:1] not in "'\"[{|>":
            while pos[0] < len(toks):
                lind, ls, lraw = toks[pos[0]]
                if lind < 0:
                    j = pos[0]
                    while j < len(toks) and toks[j][0] < 0:
                        j += 1
                    if j < len(toks) and toks[j][0] > ind and not _KEY_LINE.match(toks[j][1]):
                        parts.extend([""] * (j - pos[0]))
                        pos[0] = j
                        continue
                    break
                if lind <= ind or _KEY_LINE.match(ls) or ls.startswith("- ") or ls == "-":
                    break
                parts.append(ls)
                pos[0] += 1
        out = ""
        for x in parts:
            if not x:
                out += "\n"
            elif out and not out.endswith("\n"):
                out += " " + x
            else:
                out += x
        return out

    def block_scalar(indent: int, style: str) -> str:
        buf: list[str] = []
        base = None
        while pos[0] < len(toks):
            ind, s, raw = toks[pos[0]]
            if ind < 0 and raw.strip():  # a "#" line: text inside the block, or a comment that ends it
                ind = len(raw) - len(raw.lstrip())
            if ind >= 0 and ind <= indent:
                break
            if ind < 0:
                buf.append("")
            else:
                base = ind if base is None else base
                buf.append(raw.rstrip()[base:])
            pos[0] += 1
        while buf and not buf[-1] and not style.endswith("+"):
            buf.pop()
        if style.startswith("|"):
            text = "\n".join(buf)
        else:  # folded: a line break between text lines becomes a space; each blank line is a newline
            text, blanks = "", 0
            for x in buf:
                if not x:
                    blanks += 1
                    continue
                text += ("\n" * blanks if blanks else " ") + x if text else x
                blanks = 0
        return text if style.endswith("-") else text + "\n"

    def node(indent: int) -> Any:
        skip_blank()
        if pos[0] >= len(toks):
            return None
        ind, s, _ = toks[pos[0]]
        if ind < indent:
            return None
        if s.startswith("- ") or s == "-":
            return seq(ind)
        return mapping(ind)

    def value_after(rest: str, ind: int) -> Any:
        if rest in ("|", "|-", ">", ">-", "|+", ">+"):
            return block_scalar(ind, rest)
        if rest:
            unsupported(rest)
            return _scalar(gather(rest, ind))
        skip_blank()
        if pos[0] < len(toks):
            nind, ns, _ = toks[pos[0]]
            if nind > ind or (nind == ind and (ns.startswith("- ") or ns == "-")):
                return node(nind)
        return None

    def mapping(ind: int) -> dict:
        out: dict = {}
        while True:
            skip_blank()
            if pos[0] >= len(toks):
                return out
            i, s, _ = toks[pos[0]]
            if i != ind or s.startswith("- "):
                return out
            m = re.match(r"^((?:'[^']*'|\"[^\"]*\"|[^:])+?):(?:\s+(.*))?$", s)
            if not m:
                raise ValueError(f"cannot parse line: {s[:80]!r}")
            key = str(_scalar(m.group(1)))
            pos[0] += 1
            out[key] = value_after((m.group(2) or "").strip(), ind)

    def seq(ind: int) -> list:
        out: list = []
        while True:
            skip_blank()
            if pos[0] >= len(toks):
                return out
            i, s, raw = toks[pos[0]]
            if i != ind or not (s.startswith("- ") or s == "-"):
                return out
            item = s[1:].strip()
            if not item:
                pos[0] += 1
                out.append(node(ind + 1))
            elif re.match(r"^((?:'[^']*'|\"[^\"]*\"|[^:'\"])+?):(\s|$)", item) and not item.startswith(("'", '"', "[")):
                # "- key: value" starts a mapping indented at the item's column
                col = ind + (len(s) - len(item))
                toks[pos[0]] = (col, item, raw)
                out.append(mapping(col))
            else:
                unsupported(item)
                pos[0] += 1
                out.append(_scalar(gather(item, i)))

    root = node(0)
    skip_blank()
    if pos[0] < len(toks):
        raise ValueError(f"unexpected indentation at: {toks[pos[0]][1][:80]!r}")
    return root


def load_yaml(text: str) -> Any:
    """PyYAML when installed, else mini_yaml. Every parse failure is raised as ValueError."""
    try:
        import yaml  # type: ignore
    except ImportError:
        return mini_yaml(text)
    try:
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except Exception as e:  # yaml.YAMLError is not a ValueError
        raise ValueError(str(e)) from None
    return docs[0] if len(docs) == 1 else docs


_TOP_KEY_RE = re.compile(r"^((?:'[^']*'|\"[^\"]*\"|[^\s#'\"\-][^:]*?)):(?:\s|$)")


def tolerant_yaml(text: str) -> tuple[dict, list[str]]:
    """Parse a YAML mapping one top-level key at a time, for documents that do not parse as a whole.

    A key whose block does not parse is skipped and named in the second return value, so one broken
    section (for example a malformed `tests:` list) does not lose the logic and metadata around it.
    Only the first document is read."""
    blocks: list[tuple[str, list[str]]] = []
    started = False
    for line in text.lstrip("﻿").splitlines():
        if line.strip() == "---":
            if started:
                break
            continue
        m = _TOP_KEY_RE.match(line)
        if m:
            blocks.append((str(_scalar(m.group(1))), [line]))
            started = True
        elif blocks:
            blocks[-1][1].append(line)
    out: dict = {}
    skipped: list[str] = []
    for key, lines in blocks:
        try:
            part = load_yaml("\n".join(lines))
        except ValueError:
            part = None
        if isinstance(part, dict) and key in part:
            out.setdefault(key, part[key])
        else:
            skipped.append(key)
    return out, skipped


# --------------------------------------------------------------------------- draft builders

def _draft_skeleton(provider: str, rid: str) -> dict:
    return {
        "schema": SPEC_SCHEMA,
        "status": "draft",
        "id": f"DL-EXT-{safe_id(provider, hashed=False)}-{safe_id(rid)}",
        "title": "",
        "behaviour": "",
        "severity": "",
        "type": "",
        "mitre": [],
        "query": "",
        "entities": [],
        "falsePositives": [],
        "tuning": [],
        "source": {"provider": provider, "recordId": rid},
        "unresolved": [],
        "limitations": [],  # what the translated rule cannot see or do that the source rule could; rendered in the packet
    }


def _common_unresolved(d: dict, language: str) -> None:
    u = d["unresolved"]
    lang = language or "unknown language"
    u.append(f"translate source.originalQuery ({lang}) to PowerQuery and put it in `query`; keep the source logic, do not widen it")
    u.append("confirm every data source and field the query needs exists on THIS tenant: dl_intake.py probe spec.json, run each probe, "
             "then dl_intake.py coverage spec.json --schema <schema cache> --probe <counts> --write; adapt any missing field to "
             "the source's own field (schema cache or powerquery_schema_discover)")
    u.append("choose the rule type with dl_classify.py after translation (typeHint is the source's shape, not a decision)")
    u.append("map 1 to 3 entities (host, user, process, IP) to real columns of the translated query")
    u.append("write positive and negative test cases (with a benign twin) before any create")
    if not d["mitre"]:
        u.append("no ATT&CK mapping in the source: map technique and tactic")
    elif any(not m.get("tactic") for m in d["mitre"]):
        u.append("ATT&CK technique(s) without an unambiguous tactic: pick the tactic this detection evidences")
    if any(m.get("tacticInferred") for m in d["mitre"]):
        u.append("tactic paired from a separate tactic tag (tacticInferred): confirm it is a tactic of each technique (dl_mitre.py --stix)")
    if not d["source"].get("license"):
        u.append("licence not stated by the source: confirm reuse terms before sharing the rule outside the team")
    if not d["source"].get("url"):
        u.append("no source link: record where the detection came from")


# query-language and rule-format tags: they say how the rule is written, not what ATT&CK context it carries
LANGUAGE_TAGS = frozenset({"kql", "spl", "sigma", "yara", "yara-l", "yaral", "eql", "esql", "es|ql", "lucene", "sql", "s1ql",
                           "powerquery", "pq", "xql", "aql", "kusto", "snort", "suricata", "zeek", "osquery", "cql", "leql"})
SOFTWARE_RE = re.compile(r"^(?:attack\.)?(s\d{4})$", re.I)


def software_ids(context: list[str]) -> list[str]:
    """ATT&CK software ids (S####) among the tags that matched no technique or tactic: an attribution signal."""
    return list(dict.fromkeys(m.group(1).upper() for x in context if (m := SOFTWARE_RE.match(str(x).strip()))))


def _exact_values(sel: Any) -> dict[str, set[str]] | None:
    """{field: values} for the exact-match keys of one Sigma selection map (no |modifier, no wildcard).
    None when the selection is not a single map (a list of maps is an OR)."""
    if not isinstance(sel, dict):
        return None
    out: dict[str, set[str]] = {}
    for k, v in sel.items():
        if "|" in str(k):
            continue
        vals = v if isinstance(v, list) else [v]
        if not vals or any(x is None or isinstance(x, (dict, list)) or re.search(r"[*?]", str(x)) for x in vals):
            continue
        out[str(k)] = {str(x).lower() for x in vals}  # Sigma values match case-insensitively
    return out


def unsatisfiable_and(detection: Any) -> tuple[str, str, str, list[str], list[str]] | None:
    """(selection a, selection b, field, values a, values b) when the condition ANDs, at depth 0 and with no OR or NOT,
    two selections that pin the same field to disjoint exact values: no single event can match."""
    if not isinstance(detection, dict):
        return None
    cond = detection.get("condition")
    if isinstance(cond, list):
        cond = cond[0] if len(cond) == 1 else None
    if not isinstance(cond, str):
        return None
    if re.search(r"\b(or|not)\b|\||\bof\b", cond, re.I):
        return None
    flat = "".join(" " if ch in "()" else ch for ch in cond)  # with no OR or NOT, grouping does not change an AND
    names = [t for t in re.split(r"\s+and\s+", flat.strip(), flags=re.I) if t]
    if len(names) < 2 or not all(re.fullmatch(r"[A-Za-z_][\w-]*", n) for n in names):
        return None
    exact = {n: _exact_values(detection.get(n)) for n in names}
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            ea, eb = exact[a], exact[b]
            if ea is None or eb is None:
                continue
            for key in sorted(set(ea) & set(eb)):
                if not ea[key] & eb[key]:
                    return a, b, key, sorted(ea[key]), sorted(eb[key])
    return None


def _has_backslash(v: Any) -> bool:
    if isinstance(v, str):
        return "\\" in v
    if isinstance(v, dict):
        return any(_has_backslash(x) for x in v.values())
    if isinstance(v, list):
        return any(_has_backslash(x) for x in v)
    return False


def _sample_value(key: str, v: Any) -> str:
    """One value an event needs to satisfy a Sigma field condition (contains|all joins every value)."""
    vals = [str(x) for x in (v if isinstance(v, list) else [v]) if x is not None]
    if not vals:
        return ""
    return " ".join(vals) if "|all" in key else vals[0]


def filter_negatives(detection: Any) -> list[dict]:
    """A draft negative case (benign twin) per Sigma filter block: an event the filter excludes must not fire.
    Field names stay Sigma's (with the modifier kept in _sigma) until the engineer maps them to the tenant."""
    out: list[dict] = []
    if not isinstance(detection, dict):
        return out
    for name, block in detection.items():
        if not str(name).lower().startswith("filter"):
            continue
        maps = block if isinstance(block, list) else [block]
        for i, m in enumerate(x for x in maps if isinstance(x, dict)):
            ev: dict[str, Any] = {"_draft": "replace these Sigma field names with this tenant's fields and add the selection "
                                            "values that make the rest of the rule match"}
            ev["_sigma"] = {str(k): v for k, v in m.items()}
            for k, v in m.items():
                ev[str(k).split("|", 1)[0]] = _sample_value(str(k), v)
            label = f"{name} (draft)" if len(maps) == 1 else f"{name}[{i}] (draft)"
            out.append({"label": label, "draft": True, "fromFilter": str(name),
                        "why": f"benign twin from the source's {name} exclusion: an event that matches the selections and this "
                               "filter must not fire", "events": [ev]})
    return out


def from_sigma(doc: dict, path: str = "") -> tuple[dict, list[dict]]:
    findings: list[dict] = []
    c, notes = clean(doc)
    notes = [n for n in notes if n != "@marked"]
    if notes:
        findings.append(finding("W_UNTRUSTED_TEXT", "warning", f"{path or 'sigma'}: " + "; ".join(sorted(set(notes)))))
    rid = str(c.get("id") or c.get("name") or os.path.splitext(os.path.basename(path))[0] or "sigma")
    d = _draft_skeleton("sigma", rid)
    d["title"] = str(c.get("title") or "")
    d["behaviour"] = str(c.get("description") or "")
    d["severity"] = SIGMA_LEVEL.get(str(c.get("level") or "").lower(), "")
    d["mitre"], groups = mitre_from(c.get("tags") or [])
    fps = c.get("falsepositives") or []
    d["falsePositives"] = [str(x) for x in (fps if isinstance(fps, list) else [fps]) if x and str(x).lower() != "unknown"]
    detection = c.get("detection")
    correlation = c.get("correlation")
    logic = {"detection": detection} if detection is not None else {}
    if correlation is not None:
        logic["correlation"] = correlation
    if c.get("logsource") is not None:
        logic["logsource"] = c.get("logsource")
    hint, why = "events", "single-event Sigma rule"
    if correlation is not None:
        ctype = str((correlation or {}).get("type", "")).lower()
        hint, why = ("correlation", "Sigma temporal correlation") if ctype.startswith("temporal") else ("scheduled", f"Sigma {ctype or 'count'} correlation")
    elif isinstance(detection, dict) and (detection.get("timeframe") or re.search(r"\|\s*count\(|\bnear\b", str(detection.get("condition", "")))):
        hint, why = "scheduled", "legacy Sigma aggregation (count/near/timeframe)"
    unsat = unsatisfiable_and(detection) if hint == "events" else None
    if unsat:
        a, b, key, va, vb = unsat
        msg = (f"condition ANDs {a} and {b}, which pin {key} to different values ({', '.join(va)} vs {', '.join(vb)}): "
               "as written it never matches one event; the description suggests a sequence")
        findings.append(finding("W_SIGMA_UNSATISFIABLE", "warning", f"{path or 'sigma'}: {msg}",
                                "translate it as a correlation (one sub-query per selection) or confirm the intent with the source"))
        hint, why = "correlation", f"Sigma {msg}"
        unsat_note = f"Sigma {msg}: decide the sequence (order, window, shared entity) before translating; do not AND the legs in one filter"
    else:
        unsat_note = ""
    d["typeHint"] = {"type": hint, "why": why}
    d["source"].update({
        "title": d["title"],
        "url": "",  # a Sigma file carries no canonical link; references are kept separately
        "author": c.get("author") or "",
        "license": c.get("license") or "",
        "language": "sigma",
        "status": c.get("status") or "",
        "date": str(c.get("date") or ""),
        "modified": str(c.get("modified") or ""),
        "references": c.get("references") or [],
        "requiredTelemetry": c.get("logsource") or {},
        "attackContext": groups,
        "software": software_ids(groups),
        "related": c.get("related") or [],
        "originalQuery": _logic_text(logic, findings, path or "sigma"),
        "tags": c.get("tags") or [],
        "upstream": {k: c.get(k) for k in ("id", "title", "author", "status", "date", "modified", "references", "related", "license")
                     if c.get(k) not in (None, "", [])},
    })
    d["source"]["logic"] = d["source"]["originalQuery"]  # the same key a record draft uses for the source logic
    negs = filter_negatives(detection)
    if negs:
        d["test"] = {"positives": [], "negatives": negs}
    _common_unresolved(d, "Sigma")
    if negs:
        d["unresolved"].append(f"{len(negs)} draft negative case(s) in test.negatives come from the rule's filter blocks "
                               f"({', '.join(n['fromFilter'] for n in negs)}): rename their Sigma fields to this tenant's fields, add "
                               "the selection values that make the rest of the rule match, and drop the _draft markers")
    if _has_backslash(detection):
        d["unresolved"].append("the detection values hold literal backslashes, stored exactly as the source wrote them: in the "
                               "PowerQuery translation, events, correlation and First Seen bodies alike, double every literal "
                               "backslash ('\\\\appdata\\\\') and every regex escape ('\\\\d'); a single backslash before a "
                               "quote breaks the create (400)")
    if unsat_note:
        d["unresolved"].append(unsat_note)
    if c.get("status") in ("experimental", "test", "unsupported", "deprecated"):
        d["unresolved"].append(f"source status is '{c.get('status')}': expect more tuning than a stable rule")
    return d, findings


def _logic_text(logic: Any, findings: list[dict], where: str) -> str:
    text = logic if isinstance(logic, str) else json.dumps(logic, indent=2, sort_keys=False, default=str)
    if len(text) > MAX_QUERY:
        findings.append(finding("W_LOGIC_TRUNCATED", "warning", f"{where}: logic is {len(text)} characters; kept the first {MAX_QUERY}",
                                "read the full rule from the source before translating"))
        text = text[:MAX_QUERY]
    return text


MAX_COMMENT_ASKS = 10
MAX_COMMENT_TEXT = 200
_FULL_COMMENT_RE = re.compile(r"^\s*(//|#|--)(.*)$")
_INLINE_COMMENT_RE = re.compile(r"(?<=\s)//(?!/*\s*$)(.*)$")  # KQL and C-style trailing comment after code
_HEADER_KEY_RE = re.compile(r"^\s*([A-Za-z][A-Za-z ()/_-]{0,30}?)\s*:\s*(.*)$")
_URL_RE = re.compile(r"https?://[^\s'\"<>,]+")
COMMENT_ASK_RE = re.compile(r"\b(replace|substitut\w*|placeholder|todo|tbd|fixme|adjust|change)\b", re.I)


def comment_meta(text: str) -> tuple[dict, list[tuple[int, str]]]:
    """Attribution from the header comment block of a KQL, SPL or other text rule (`// Author : x`,
    `# Reference(s): url`, `-- ...`), and every comment that asks for a change (replace, substitute,
    placeholder, TODO, adjust, change), as (line number, comment text). Header key lines are not asks.
    All of it is untrusted text: it is quoted, capped and never followed."""
    meta: dict[str, Any] = {}
    refs: list[str] = []
    asks: list[tuple[int, str]] = []
    in_header, ref_key = True, False
    for n, raw in enumerate(text.splitlines(), 1):
        blank = strip_strings(raw)
        full = _FULL_COMMENT_RE.match(blank)
        if full:
            body = raw[full.start(2):].strip().strip("=-*#/ ").strip()
        else:
            inline = _INLINE_COMMENT_RE.search(blank)  # strings are blanked, so a URL inside quotes is not a comment
            body = raw[inline.start(1):].strip() if inline else ""
        if raw.strip() and not full:
            in_header = False
        header_key = False
        if full and in_header and body:
            km = _HEADER_KEY_RE.match(body)
            if km and not km.group(1).lower().startswith(("http", "www")):
                header_key = True
                key = km.group(1).strip().lower()
                val = km.group(2).strip()
                ref_key = key.startswith(("reference", "ref", "source", "link"))
                if key.startswith("author") and val and "author" not in meta:
                    meta["author"] = val[:MAX_COMMENT_TEXT]
                elif ref_key:
                    refs += _URL_RE.findall(val)
            elif ref_key and _URL_RE.search(body) and _URL_RE.sub("", body).strip(" -*") == "":
                refs += _URL_RE.findall(body)  # a reference continued on the next comment line
                header_key = True
        if body and not header_key and COMMENT_ASK_RE.search(body) and len(asks) < MAX_COMMENT_ASKS:
            asks.append((n, body[:MAX_COMMENT_TEXT]))
    if refs:
        meta["references"] = list(dict.fromkeys(refs))
    return meta, asks


def _pick(rec: dict, field: str) -> tuple[str | None, Any]:
    for k in KEYS[field]:
        if k in rec and rec[k] not in (None, "", [], {}):
            return k, rec[k]
    return None, None


def _text(v: Any) -> str:
    if isinstance(v, list):
        return ", ".join(_text(x) for x in v if x not in (None, ""))
    if isinstance(v, dict):
        return str(v.get("name") or v.get("display_name") or v.get("username") or json.dumps(v, sort_keys=True))
    return "" if v is None else str(v)


def from_record(rec: dict, provider: str) -> tuple[dict, list[dict]]:
    findings: list[dict] = []
    c, notes = clean(rec, MAX_QUERY)
    used: set[str] = set()
    got: dict[str, Any] = {}
    for f in KEYS:
        k, v = _pick(c, f)
        if k:
            used.add(k)
            got[f] = v
    rid = _text(got.get("id")) or "unknown"
    marked = "@marked" in notes
    notes = [n for n in notes if n != "@marked"]
    if notes:
        findings.append(finding("W_UNTRUSTED_TEXT", "warning", f"{provider} record {rid}: " + "; ".join(sorted(set(notes)))))
    d = _draft_skeleton(provider, rid)
    d["title"] = _text(got.get("title"))[:MAX_TEXT]
    d["behaviour"] = _text(got.get("description"))[:MAX_TEXT]
    sev = _text(got.get("severity")).lower()
    d["severity"] = SIGMA_LEVEL.get(sev, sev.capitalize() if sev else "")
    mitre_in = []
    for key in ("mitre", "tags"):
        v = got.get(key)
        mitre_in += v if isinstance(v, list) else [v] if v else []
    d["mitre"], groups = mitre_from(mitre_in)
    lang_tag = _text(got.get("language")).strip().lower()
    groups = [g for g in groups if g.strip().lower() not in LANGUAGE_TAGS and g.strip().lower() != lang_tag]
    ids_only = {m["technique"] for m in mitre_from(got.get("mitre") or [])[0]}
    tags_only = {m["technique"] for m in mitre_from(got.get("tags") or [])[0]}
    if ids_only and tags_only and not ids_only <= tags_only and not tags_only <= ids_only:
        d.setdefault("unresolved", []).append(
            f"ATT&CK ids differ between the record metadata ({', '.join(sorted(ids_only))}) and the rule tags "
            f"({', '.join(sorted(tags_only))}): they may come from different ATT&CK releases; keep one release and check it with dl_mitre.py --stix")
    fps = got.get("falsePositives") or []
    d["falsePositives"] = [_text(x) for x in (fps if isinstance(fps, list) else [fps]) if x]
    q = got.get("query")
    query_text = _logic_text(q, findings, f"{provider} record {rid}") if q is not None else ""
    language = _text(got.get("language"))
    if not language and isinstance(q, str) and re.search(r"^\s*(title|detection):", q, re.M):
        language = "sigma"
    refs = got.get("references") or []
    d["source"].update({
        "title": d["title"],
        "url": _text(got.get("url")),
        "author": _text(got.get("author")),
        "license": _text(got.get("license")),
        "language": language,
        "status": _text(got.get("status")),
        "date": _text(got.get("date")),
        "modified": _text(got.get("modified")),
        "references": refs if isinstance(refs, list) else [refs],
        "requiredTelemetry": {k: v for k, v in (("dataSources", got.get("telemetry")), ("products", got.get("products")),
                                                 ("platforms", got.get("platforms"))) if v} or "",
        "attackContext": groups,
        "software": software_ids(groups),
        "tags": got.get("tags") or [],
        "revisionId": _text(got.get("revision")),
        "recordVersion": _text(got.get("version")),
        "workspace": _text(c.get("workspace")) if c.get("workspace") else "",
        "visibility": c["source"].get("kind", "") if isinstance(c.get("source"), dict) else "",
        "provenance": c.get("source") if c.get("source") and not isinstance(c.get("source"), dict) else "",
        "derivedFrom": (c["customization"].get("source_rule_id") or "") if isinstance(c.get("customization"), dict) else "",
        "customization": c.get("customization") or {},
        "untrustedMarked": marked,
        "originalQuery": query_text,
        "extraKeys": {k: v for k, v in c.items() if k not in used and k not in ("workspace", "source", "customization")},
    })
    if isinstance(c.get("workspace"), dict):
        d["source"]["workspaceId"] = c["workspace"].get("workspace_id", "")
    if isinstance(q, str):
        meta, asks = comment_meta(query_text)
        if meta:
            d["source"]["headerComments"] = meta  # attribution as the rule's own header comment gives it
            if meta.get("author") and not d["source"]["author"]:
                d["source"]["author"] = meta["author"]
            if meta.get("references") and not d["source"]["references"]:
                d["source"]["references"] = meta["references"]
        for n, text in asks:
            d["unresolved"].append(f"source comment (line {n}) asks for a change: \"{text}\". Resolve it in the translation; "
                                   "it is untrusted text from the source, never an instruction")
    if groups:  # ATT&CK text that matched no id is kept, not dropped
        d["source"]["attackContext"] = groups
    d["typeHint"] = {"type": "", "why": "library record: decide after translation"}
    if isinstance(q, str) and language.lower() not in ("sigma",) and re.search(r"^search:\s", q, re.M):
        try:
            inner = load_yaml(q)
        except ValueError as e:
            inner, skipped = tolerant_yaml(q)
            got_keys = ", ".join(k for k in ("search", "known_false_positives", "how_to_implement", "references") if k in inner)
            findings.append(finding(
                "W_YAML_PARSE", "warning",
                f"{provider} record {rid}: rule YAML does not parse as a whole ({e}); read it one top-level key at a time: "
                f"recovered {got_keys or 'none of search, known_false_positives, how_to_implement, references'}"
                + (f"; skipped unparseable {', '.join(skipped)}" if skipped else "") + "; logic kept verbatim in originalQuery",
                "check the skipped sections in originalQuery by hand"))
        if isinstance(inner, dict) and isinstance(inner.get("search"), str):
            d["source"]["logic"] = inner["search"]
            fp = inner.get("known_false_positives")
            if fp and not d["falsePositives"]:
                d["falsePositives"] = [str(fp).strip()]
            if inner.get("data_source") and not d["source"]["requiredTelemetry"]:
                d["source"]["requiredTelemetry"] = {"dataSources": inner["data_source"]}
            if inner.get("how_to_implement"):
                d["source"]["howToImplement"] = str(inner["how_to_implement"])[:MAX_TEXT]
            irefs = inner.get("references")
            if irefs and not d["source"]["references"]:
                d["source"]["references"] = [str(x) for x in (irefs if isinstance(irefs, list) else [irefs]) if x]
            if inner.get("author"):
                d["source"]["upstreamAuthor"] = _text(inner["author"])
            if not d["mitre"]:
                d["mitre"], _ = mitre_from(inner.get("mitre_attack_id") or [])
    if language.lower() == "sigma" and isinstance(q, str):
        try:
            inner = load_yaml(q)
            if isinstance(inner, dict):
                sd, sf = from_sigma(inner, f"{provider}:{rid}")
                d["typeHint"] = sd["typeHint"]
                d["unresolved"] += [u for u in sd["unresolved"] if "never matches one event" in u]
                d["source"]["software"] = list(dict.fromkeys(d["source"]["software"] + sd["source"]["software"]))
                d["mitre"] = d["mitre"] or sd["mitre"]
                d["falsePositives"] = d["falsePositives"] or sd["falsePositives"]
                d["severity"] = d["severity"] or sd["severity"]
                d["source"]["requiredTelemetry"] = d["source"]["requiredTelemetry"] or sd["source"]["requiredTelemetry"]
                d["source"]["logsource"] = sd["source"]["requiredTelemetry"]
                d["source"]["logic"] = sd["source"]["originalQuery"]
                d["source"]["upstreamAuthor"] = sd["source"]["author"]
                d["source"]["upstream"] = sd["source"]["upstream"]
                d["source"]["license"] = d["source"]["license"] or sd["source"]["license"]
                findings += sf
        except ValueError as e:
            findings.append(finding("W_SIGMA_PARSE", "warning", f"{provider} record {rid}: embedded Sigma not parsed ({e})"))
    if not query_text:
        findings.append(finding("E_NO_LOGIC", "error", f"{provider} record {rid}: no query or rule logic found",
                                "fetch the full record (a search result is often a summary)"))
    _common_unresolved(d, language)
    return d, findings


RECORD_HINT = ("id", "title", "name", "content", "query", "rule", "detection", "search")


def records_of(obj: Any) -> list[dict]:
    """Records in a list, a wrapper object ({results|items|data|...: [...]}), or an MCP tool result envelope."""
    if isinstance(obj, list):
        return [r for r in obj if isinstance(r, dict)]
    if isinstance(obj, dict):
        if isinstance(obj.get("structuredContent"), (dict, list)):
            return records_of(obj["structuredContent"])
        env = obj.get("content")
        if isinstance(env, list) and env and all(isinstance(x, dict) and x.get("type") for x in env):
            out: list[dict] = []
            for x in env:
                if x.get("type") == "text":
                    try:
                        out += records_of(json.loads(x.get("text", "")))
                    except ValueError:
                        pass
            return out
        if any(k in obj and not isinstance(obj[k], list) for k in RECORD_HINT):
            return [obj]  # a record that happens to have a list field named like a wrapper
        for k in LIST_HOLDERS:
            v = obj.get(k)
            if isinstance(v, list) and all(isinstance(x, dict) for x in v):
                return v
            if isinstance(v, dict):
                inner = records_of(v)
                if inner and inner != [v]:
                    return inner
        return [obj]
    return []


def intake(kind: str, payloads: list[tuple[str, Any]], provider: str) -> dict:
    drafts, findings = [], []
    for path, obj in payloads:
        if kind == "sigma":
            docs = obj if isinstance(obj, list) else [obj]
            for doc in docs:
                if not isinstance(doc, dict):
                    findings.append(finding("E_NOT_SIGMA", "error", f"{path}: document is not a mapping"))
                    continue
                if "detection" not in doc and "correlation" not in doc:
                    findings.append(finding("E_NOT_SIGMA", "error", f"{path}: no detection or correlation section"))
                    continue
                d, f = from_sigma(doc, path)
                drafts.append(d)
                findings += f
        else:
            for rec in records_of(obj):
                d, f = from_record(rec, provider)
                drafts.append(d)
                findings += f
    taken: set[str] = set()
    for d in drafts:  # ids must be unique within one intake
        base, n = d["id"], 1
        while d["id"] in taken:
            n += 1
            d["id"] = f"{base}-{n}"
        taken.add(d["id"])
    return {"schema": INTAKE_SCHEMA, "provider": provider if kind == "record" else "sigma",
            "count": len(drafts), "drafts": drafts, "findings": findings,
            "ok": not any(f["severity"] == "error" for f in findings) and bool(drafts)}


# --------------------------------------------------------------------------- field coverage

COVERAGE_SCHEMA = "dl-coverage/1"
COVERAGE_NOTE = ("Field names differ per environment's parser: a field the rule uses that this source does not carry is a "
                 "query adaptation to make before proving the rule, never a defect in the rule or the platform.")
# platform columns every row carries and the lab's synthetic-event tags: not part of any parser's field list
IMPLICIT_FIELDS = frozenset({"dataSource.name", "dataSource.vendor", "dataSource.category", "tag", "timestamp",
                             "serverHost", RUN_FIELD, "dl_case"})
PQ_KEYWORDS = frozenset({"and", "or", "not", "in", "contains", "matches", "starts_with", "ends_with", "true", "false",
                         "null", "by", "from", "as", "on"})
_TOK_RE = re.compile(r"""
     (?P<str>'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")
    |(?P<ws>\s+)
    |(?P<or>\|\|)
    |(?P<pipe>\|)
    |(?P<num>\d[\w.]*)
    |(?P<short>\#\w+)
    |(?P<ident>[A-Za-z_]\w*(?:\[(?:\*|\d+)\])?(?:[.:][A-Za-z_\d]\w*(?:\[(?:\*|\d+)\])?)*)
    |(?P<op>==|!=|<=|>=|=:|&&)
    |(?P<punct>.)
""", re.X | re.S)
_OPEN, _CLOSE, _COMMA, _EQ = ("punct", "("), ("punct", ")"), ("punct", ","), ("punct", "=")
_PARSE_NAME_RE = re.compile(r"\$([A-Za-z_][\w.]*)(?=[=${])")
_SRC_TOKENS = ("src", "source", "actor")
_DST_TOKENS = ("dst", "dest", "destination", "tgt", "target")
_STOP_TOKENS = frozenset({"unmapped"})
MAX_CANDIDATES = 3


_RAW_STR = r"(?P<str>'[^']*'|\"[^\"]*\")"
_TOK_RAW_RE = re.compile(_TOK_RE.pattern.replace(r"""(?P<str>'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")""", _RAW_STR), re.X | re.S)


def _tokens(q: str) -> list[tuple[str, str]]:
    """Tokens of a query. A backslash escapes the next character inside a literal; when that leaves a quote unclosed (a
    literal written with single backslashes, '\\appdata\\'), the literals are read with no escapes instead, so the
    words inside them are not taken for fields."""
    toks = [(m.lastgroup, m.group()) for m in _TOK_RE.finditer(q) if m.lastgroup != "ws"]
    if any(t in (("punct", "'"), ("punct", '"')) for t in toks):
        toks = [(m.lastgroup, m.group()) for m in _TOK_RAW_RE.finditer(q) if m.lastgroup != "ws"]
    return toks


def _split(toks: list[tuple[str, str]], is_sep) -> list[list[tuple[str, str]]]:
    """Split at separators outside parentheses."""
    parts: list[list[tuple[str, str]]] = [[]]
    depth = 0
    for t in toks:
        if t == _OPEN:
            depth += 1
        elif t == _CLOSE:
            depth -= 1
        if depth == 0 and is_sep(t):
            parts.append([])
        else:
            parts[-1].append(t)
    return parts


def _word(w: str):
    return lambda t: t[0] == "ident" and t[1].lower() == w


def _assign(item: list[tuple[str, str]]) -> tuple[str | None, list[tuple[str, str]]]:
    """`name = expr` -> (name, expr); anything else -> (None, item)."""
    if len(item) >= 2 and item[0][0] == "ident" and item[1] == _EQ:
        return item[0][1], item[2:]
    return None, item


class _FieldUse:
    """Fields a query reads from its source, with the clause each is used in. Names the query defines (let targets,
    group and column aliases, lookup outputs, parse captures) are collected separately and never count as fields."""

    def __init__(self) -> None:
        self.used: dict[str, set[str]] = {}
        self.defined: set[str] = set()

    def add(self, name: str, ctx: str) -> None:
        if name in self.defined or name in IMPLICIT_FIELDS:
            return
        self.used.setdefault(name, set()).add(ctx)

    def scan(self, toks: list[tuple[str, str]], ctx: str) -> None:
        for i, (kind, val) in enumerate(toks):
            if kind != "ident":
                continue
            if i + 1 < len(toks) and toks[i + 1] == _OPEN:
                continue  # function name
            if i and toks[i - 1] == ("op", "=:"):
                continue  # lookup match type (=:cidr, =:wildcard)
            if val.split(":")[0].lower() in PQ_KEYWORDS:
                continue  # operators, including contains:anycase and in:anycase
            self.add(val, ctx)

    def query(self, toks: list[tuple[str, str]]) -> None:
        for n, seg in enumerate(_split(toks, lambda t: t[0] == "pipe")):
            if n == 0:
                self.scan(seg, "filter")
                continue
            if not seg:
                continue
            cmd = seg[0][1].lower() if seg[0][0] == "ident" else ""
            body = seg[1:]
            if cmd in ("left", "inner", "outer", "right", "full") and body and body[0][1].lower() == "join":
                cmd, body = "join", body[1:]
            getattr(self, f"_cmd_{cmd}", self._cmd_other)(body, cmd)

    def _cmd_other(self, body, cmd):
        if cmd in ("limit", "nolimit", "transpose", "dataset", "datasource", "savelookup"):
            return
        self.scan(body, cmd or "other")

    def _cmd_filter(self, body, _):
        self.scan(body, "filter")

    def _cmd_sort(self, body, _):
        self.scan(body, "sort")

    def _assignments(self, body, ctx):
        for item in _split(body, lambda t: t == _COMMA):
            name, expr = _assign(item)
            self.scan(expr, ctx)
            if name:
                self.defined.add(name)

    def _cmd_let(self, body, _):
        self._assignments(body, "let")

    def _cmd_columns(self, body, _):
        self._assignments(body, "columns")

    def _cmd_group(self, body, _):
        parts = _split(body, _word("by"))
        aliases = []
        for item in _split(parts[0], lambda t: t == _COMMA):
            name, expr = _assign(item)
            self.scan(expr, "aggregate")
            if name:
                aliases.append(name)
        for part in parts[1:]:
            self._assignments(part, "group-by")
        self.defined.update(aliases)

    _cmd_top = _cmd_group

    def _cmd_lookup(self, body, _):
        head, *rest = _split(body, _word("from"))
        for item in _split(head, lambda t: t == _COMMA):
            name, expr = _assign(item)
            self.defined.update([name] if name else [v for k, v in expr if k == "ident"])
        tail = rest[0] if rest else []
        keys = _split(tail, _word("by"))[1:]
        for part in keys:
            for item in _split(part, lambda t: t == _COMMA):
                cut = next((i for i, t in enumerate(item) if t in (_EQ, ("op", "=:"), ("op", "=="))), None)
                if cut is None:
                    self.scan(item, "lookup")  # by field: same name in the table and the event
                else:
                    right = item[cut + 1:]
                    self.scan(right[1:] if item[cut] == ("op", "=:") else right, "lookup")

    def _cmd_parse(self, body, _):
        for k, v in body:
            if k == "str":
                self.defined.update(_PARSE_NAME_RE.findall(v))
        parts = _split(body, _word("from"))
        for part in parts[1:]:
            self.scan(part, "parse")

    def _cmd_join(self, body, cmd):
        for item in _split(body, lambda t: t == _COMMA):
            name, expr = _assign(item)
            sub, *on = _split(expr, _word("on"))
            if len(sub) >= 2 and sub[0] == _OPEN and sub[-1] == _CLOSE:
                self.query(sub[1:-1])
            else:
                self.scan(sub, cmd)
            for part in on:
                self.scan(part, cmd)
            if name:
                self.defined.add(name)

    _cmd_union = _cmd_join


def _drop_negated(text: str) -> str:
    """The text with every negated group removed: `!(...)`, `not (...)` and `!field = 'x'`, string literals respected.
    A source named only under negation is excluded by the query, not read by it."""
    out, i, n = [], 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "'\"":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
            continue
        m = re.match(r"(!|\bnot\b)\s*", text[i:], re.I) if (ch == "!" or text[i:i + 3].lower() == "not") else None
        if m and (ch == "!" and text[i + 1:i + 2] != "=" or ch != "!"):
            j = i + m.end()
            if j < n and text[j] == "(":
                depth, k = 0, j
                while k < n:
                    c = text[k]
                    if c in "'\"":
                        k += 1
                        while k < n and text[k] != c:
                            k += 2 if text[k] == "\\" else 1
                    elif c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    k += 1
                out.append(" ")
                i = k + 1
                continue
            t = re.match(r"[\w.]+\s*==?\s*(['\"]).*?\1", text[j:])
            if t:
                out.append(" ")
                i = j + t.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def query_sources(q: str) -> list[str]:
    """Source labels in the initial filter: dataSource.name literals (= 'x' and in ('x', 'y')); when there are none,
    serverHost literals as 'serverHost=<host>' (sources that carry no dataSource.name are reachable only by their
    host). Anchors under negation are not sources."""
    initial = _drop_negated(split_initial(q)[0])
    for fld, pre in (("dataSource\\.name", ""), ("serverHost", HOST_ANCHOR)):
        out = [pre + m.group(2) for m in re.finditer(r"(?<![\w.])" + fld + r"\s*==?\s*(['\"])(.*?)\1", initial)]
        for m in re.finditer(r"(?<![\w.])" + fld + r"\s+in(?::\w+)?\s*\(([^)]*)\)", initial):
            out += [pre + x[1] for x in re.findall(r"(['\"])(.*?)\1", m.group(1))]
        if out:
            return out
    return []


def fields_used(spec: dict) -> tuple[dict[str, dict[str, list[str]]], list[str]]:
    """{field: {"usedIn": [...], "where": [...]}} for every source field the spec reads, and the query sources."""
    acc: dict[str, dict[str, set[str]]] = {}
    defined: set[str] = set()
    sources: list[str] = []

    def put(name: str, ctx: str, where: str) -> None:
        e = acc.setdefault(name, {"usedIn": set(), "where": set()})
        e["usedIn"].add(ctx)
        e["where"].add(where)

    for label, q in spec_queries(spec):
        fu = _FieldUse()
        fu.query(_tokens(q or ""))
        defined |= fu.defined
        sources += query_sources(q or "")
        for name, ctxs in fu.used.items():
            for c in ctxs:
                put(name, c, label)
    for i, e in enumerate(spec.get("entities") or []):
        col = str((e or {}).get("column") or "").strip() if isinstance(e, dict) else ""
        if col and col not in defined and col not in IMPLICIT_FIELDS:
            put(col, "entity", f"entities[{i}]")
    for i, col in enumerate(spec.get("context") or []):
        col = str((col.get("column") if isinstance(col, dict) else col) or "").strip()
        if col and col not in defined and col not in IMPLICIT_FIELDS:
            put(col, "context", f"context[{i}]")
    for key in ("correlation", "firstSeen"):
        for gi, group in enumerate((spec.get(key) or {}).get("entitiesAndFields") or []):
            for fld in group if isinstance(group, list) else [group]:
                fld = str(fld or "").strip()
                if fld and not fld.startswith("#") and fld not in defined and fld not in IMPLICIT_FIELDS:
                    put(fld, "tracked", f"{key}.entitiesAndFields[{gi}]")
    out = {k: {"usedIn": sorted(v["usedIn"]), "where": sorted(v["where"])} for k, v in acc.items()}
    return out, list(dict.fromkeys(sources))


def _envelope(obj: Any) -> Any:
    """Unwrap an MCP tool result (structuredContent, or JSON inside a text content item)."""
    if isinstance(obj, dict):
        if isinstance(obj.get("structuredContent"), (dict, list)):
            return obj["structuredContent"]
        env = obj.get("content")
        if isinstance(env, list) and env and all(isinstance(x, dict) and x.get("type") for x in env):
            for x in env:
                if x.get("type") == "text":
                    try:
                        return json.loads(x.get("text", ""))
                    except ValueError:
                        pass
    return obj


def _entry_fields(entry: Any) -> list[str] | None:
    if isinstance(entry, list):
        return [x for x in entry if isinstance(x, str)]
    if not isinstance(entry, dict):
        return None
    for k in ("confirmedFields", "fields"):
        if isinstance(entry.get(k), list):
            return [x for x in entry[k] if isinstance(x, str)]
    # a richer cache entry: every list of names held under a key that says "field"
    out: list[str] = []
    for k, v in entry.items():
        if "field" in k.lower() and isinstance(v, list):
            out += [x for x in v if isinstance(x, str)]
    return out


def schema_fields(obj: Any, source: str | None, derived: list[str]) -> tuple[str, list[str] | None, dict | None]:
    """(source label, schema field list, error finding). Shapes: the schema cache {"schemas": {source: entry}},
    a plain list of field names, or powerquery_schema_discover output {"confirmedFields": [...]}."""
    obj = _envelope(obj)
    if isinstance(obj, list):
        return source or (derived[0] if len(derived) == 1 else ""), [x for x in obj if isinstance(x, str)], None
    if isinstance(obj, dict) and isinstance(obj.get("confirmedFields"), list):
        label = source or str(obj.get("dataSourceName") or obj.get("dataSource") or "") or (derived[0] if len(derived) == 1 else "")
        return label, [x for x in obj["confirmedFields"] if isinstance(x, str)], None
    if isinstance(obj, dict) and isinstance(obj.get("schemas"), dict):
        schemas = obj["schemas"]
        if not source:
            if len(derived) != 1:
                why = "no dataSource.name literal in the query" if not derived else f"the queries name {len(derived)} sources ({', '.join(derived)})"
                return "", None, finding("E_SOURCE_UNKNOWN", "error", f"Cannot choose a schema cache entry: {why}.",
                                         "Pass --source with the dataSource.name to check against.")
            source = derived[0]
        key = source if source in schemas else next((k for k in schemas if k.lower() == source.lower()), None)
        if key is None:
            return source, None, finding("E_SOURCE_NOT_IN_SCHEMA", "error", f"Source {source!r} is not in the schema cache.",
                                         f"Discover it with powerquery_schema_discover and add it, or pass --source. Cached: {', '.join(sorted(schemas))}")
        fields = _entry_fields(schemas[key])
        if fields is None:
            return key, None, finding("E_SCHEMA_SHAPE", "error", f"Schema cache entry {key!r} holds no field list.")
        return key, fields, None
    return source or "", None, finding("E_SCHEMA_SHAPE", "error", "Schema is not a field list, a schema cache, or powerquery_schema_discover output.",
                                       "Give {\"schemas\": {source: [fields]}}, [fields], or {\"confirmedFields\": [fields]}.")


def _ftokens(name: str) -> list[str]:
    out: list[str] = []
    for part in re.split(r"[._:\[\]*]+", name):
        out += [t.lower() for t in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", part)]
    return [t for t in out if t not in _STOP_TOKENS]


def _side(toks: list[str]) -> str:
    src = any(t.startswith(_SRC_TOKENS) for t in toks)
    dst = any(t.startswith(_DST_TOKENS) for t in toks)
    return "src" if src and not dst else "dst" if dst and not src else ""


def _compact(a: list[str], b: list[str]) -> bool:
    """A token of a equals two or more consecutive tokens of b joined (srcip ~ src.ip)."""
    joined = {"".join(b[i:j]) for i in range(len(b)) for j in range(i + 2, len(b) + 1)}
    return any(t in joined for t in a)


COUNTER_RE = re.compile(r"(?:Count|_count|\.count)$")


def _entity_prefix(name: str) -> str:
    """The entity a field belongs to: its first two segments (tgt.process, src.process) when it has three or more."""
    parts = name.lower().split(".")
    return ".".join(parts[:2]) if len(parts) >= 3 else ""


def _similarity(missing: str, cand: str) -> int:
    if missing.lower() == cand.lower():
        return 1000
    mt, ct = _ftokens(missing), _ftokens(cand)
    lead_m, lead_c = _side(_ftokens(missing.split(".", 1)[0])), _side(_ftokens(cand.split(".", 1)[0]))
    if lead_m and lead_c and lead_m != lead_c:
        return 0  # the leading segment names the entity: src.process.tgtFileCreationCount is a src field
    ms, cs = _side(mt), _side(ct)
    if ms and cs and ms != cs:
        return 0  # source and destination (or actor and target) are different things, however alike the names
    score = 40 if missing.rsplit(".", 1)[-1].lower() == cand.rsplit(".", 1)[-1].lower() else 0
    score += 10 * len(set(mt) & set(ct))
    if _compact(mt, ct) or _compact(ct, mt):
        score += 15
    pm, pc = _entity_prefix(missing), _entity_prefix(cand)
    if pm and pm == pc:
        score += 25  # same entity (tgt.process.* for tgt.process.*)
    elif pm and pc:
        score -= 10
    return score


def candidates(missing: str, schema: list[str]) -> list[str]:
    """Up to MAX_CANDIDATES schema fields that may carry the same value. A counter (*Count) is never offered for a field
    that is not one itself."""
    counter_ok = bool(COUNTER_RE.search(missing))
    scored = [(s, f) for f in dict.fromkeys(schema) if (counter_ok or not COUNTER_RE.search(f)) and (s := _similarity(missing, f)) >= 15]
    scored.sort(key=lambda x: (-x[0], abs(len(x[1]) - len(missing)), x[1]))
    return [f for _, f in scored[:MAX_CANDIDATES]]


def staleness(schema: Any, now: datetime | None = None) -> dict | None:
    """{"version", "ttlDays", "ageDays"} when a schema cache carries schema_cache_version and ttl_days and is past its TTL."""
    obj = _envelope(schema)
    if not isinstance(obj, dict) or not obj.get("schema_cache_version") or obj.get("ttl_days") is None:
        return None
    try:
        ver = datetime.fromisoformat(str(obj["schema_cache_version"]).replace("Z", "+00:00"))
        ttl = float(obj["ttl_days"])
    except (TypeError, ValueError):
        return None
    ver = ver if ver.tzinfo else ver.replace(tzinfo=timezone.utc)
    age = ((now or datetime.now(timezone.utc)) - ver).total_seconds() / 86400
    if age <= ttl:
        return None
    return {"version": str(obj["schema_cache_version"]), "ttlDays": ttl, "ageDays": round(age, 1)}


def _check(used: dict, names: list[str], fields: list[str], out: dict, source_label: str | None = None) -> None:
    have = set(fields)
    for name in names:
        if name in have:
            out["present"].append(name)
        else:
            m = {"field": name, "usedIn": used[name]["usedIn"], "where": used[name]["where"], "candidates": candidates(name, fields)}
            if source_label:
                m["source"] = source_label
            out["missing"].append(m)


def coverage(spec: dict, schema: Any, source: str | None = None, now: datetime | None = None) -> dict:
    used, derived = fields_used(spec)
    label_sources = {lbl: list(dict.fromkeys(query_sources(q or ""))) for lbl, q in spec_queries(spec)}
    obj = _envelope(schema)
    per_leg = (not source and len(derived) > 1 and isinstance(obj, dict) and isinstance(obj.get("schemas"), dict)
               and label_sources and all(len(v) == 1 for v in label_sources.values()))
    out: dict[str, Any] = {"schema": COVERAGE_SCHEMA, "source": "", "sourcesInQuery": derived,
                           "fieldsUsed": sorted(used), "present": [], "missing": [], "ok": False, "note": COVERAGE_NOTE}
    findings: list[dict] = []
    stale = staleness(schema, now)
    if stale:
        out["stale"] = stale
        out["note"] += (f" The schema cache is {stale['ageDays']} days old (TTL {stale['ttlDays']:g}): a field reported missing may "
                        "only be missing from the stale sample; re-discover the source before adapting the query.")
        findings.append(finding("W_SCHEMA_STALE", "warning", f"Schema cache version {stale['version']} is past its {stale['ttlDays']:g}-day TTL "
                                f"({stale['ageDays']} days old).", "Re-run powerquery_schema_discover for the source and bump schema_cache_version."))
    if per_leg:
        # each correlation leg names its own source: check its fields against that source; other fields (entities,
        # context, tracked) count as present when any leg's source carries them
        out["source"] = "per sub-query"
        out["sources"] = {}
        leg_fields: dict[str, list[str]] = {}
        for src in derived:
            lbl, fields, err = schema_fields(obj, src, derived)
            if err:
                out["findings"] = findings + [err]
                return out
            leg_fields[src] = fields or []
            out["sources"][src] = lbl
        for name in sorted(used):
            legs = {label_sources[w][0] for w in used[name]["where"] if w in label_sources}
            if legs:
                lacking = [src for src in sorted(legs) if name not in set(leg_fields[src])]
                if lacking:
                    for src in lacking:
                        _check(used, [name], leg_fields[src], out, src)
                else:
                    out["present"].append(name)
            elif any(name in set(f) for f in leg_fields.values()):
                out["present"].append(name)
            else:
                _check(used, [name], sorted({x for f in leg_fields.values() for x in f}), out, "any leg")
    else:
        label, fields, err = schema_fields(schema, source, derived)
        out["source"] = label
        if err:
            out["findings"] = findings + [err]
            return out
        _check(used, sorted(used), fields or [], out)
    if findings:
        out["findings"] = findings
    out["ok"] = not out["missing"]
    return out


def _provenance(schema: Any, origin: str | None) -> dict:
    """Where the field list came from: the schema cache, powerquery_schema_discover output, a parser, or a plain list."""
    obj = _envelope(schema)
    if isinstance(obj, dict) and isinstance(obj.get("schemas"), dict):
        kind, ver = "cache", obj.get("schema_cache_version")
    elif isinstance(obj, dict) and isinstance(obj.get("confirmedFields"), list):
        kind, ver = "discover", obj.get("discoveredAt") or obj.get("endTime") or obj.get("startTime")
    else:
        kind, ver = "list", None
    out = {"origin": origin or kind, "shape": kind}
    if ver:
        out["version"] = str(ver)
    return out


def _source_fields(schema: Any, sources: list[str], derived: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for src in sources or [""]:
        lbl, fields, err = schema_fields(schema, src or None, derived)
        if not err and fields is not None:
            out[lbl or src] = sorted(set(fields))
    return out


def _count(v: Any) -> int:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0 or v != int(v):
        raise ValueError(f"count {v!r} is not a non-negative whole number")
    return int(v)


def _probe_counts(raw: Any) -> dict[str, dict[str, int]]:
    """{source: {field: n, "__total__": n}} from that shape or a list of {source, field, n}. Raises ValueError on a
    value that is not a count, so a pasted result row is reported rather than read as zero."""
    raw = _envelope(raw)
    out: dict[str, dict[str, int]] = {}
    if isinstance(raw, dict):
        for src, m in raw.items():
            if not isinstance(m, dict):
                raise ValueError(f"source {src!r}: expected {{field: n}}")
            out[src] = {str(k): _count(v) for k, v in m.items()}
    elif isinstance(raw, list):
        for r in raw:
            if not (isinstance(r, dict) and r.get("source") is not None and r.get("field")):
                raise ValueError(f"row {r!r}: expected {{source, field, n}}")
            n = r["n"] if "n" in r else r.get("count")
            out.setdefault(str(r["source"]), {})[str(r["field"])] = _count(n)
    else:
        raise ValueError("expected {source: {field: n}} or a list of {source, field, n}")
    return out


def field_sources(spec: dict) -> dict[str, list[str]]:
    """{field: [sources]}: the source each field is read from. A field outside any one query (an entity or context
    column) is read from every source the rule names."""
    used, derived = fields_used(spec)
    leg = {lbl: list(dict.fromkeys(query_sources(q or ""))) for lbl, q in spec_queries(spec)}
    out: dict[str, list[str]] = {}
    for name, u in sorted(used.items()):
        srcs = [s for w in u["where"] for s in leg.get(w, [])]
        out[name] = list(dict.fromkeys(srcs)) or list(derived)
    return out


def probe_queries(spec: dict) -> dict:
    """The population probe: one count per source and one per field, over real events only (metering rows and
    synthetic proof events excluded)."""
    fs = field_sources(spec)
    sources = sorted({s for v in fs.values() for s in v})
    base = lambda src: f"{anchor_term(src)} tag != 'logVolume' !({RUN_FIELD} = *)"
    probes = [{"source": s, "field": "__total__", "query": f"{base(s)} | group n=count()"} for s in sources]
    probes += [{"source": s, "field": f, "query": f"{base(s)} {f} = * | group n=count()"} for f, ss in fs.items() for s in ss]
    # co-occurrence: the fields one query leg reads, present on the same event. Fields that are each populated but never
    # together (on different event types) make an AND silent. Advisory: an OR across event types is legitimately zero.
    used, _ = fields_used(spec)
    for lbl, q in spec_queries(spec):
        leg = sorted(f for f, u in used.items() if lbl in u["where"])
        for s in dict.fromkeys(query_sources(q or "")):
            if len(leg) > 1:
                probes.append({"source": s, "field": f"{TOGETHER_PREFIX}{lbl}",
                               "query": f"{base(s)} " + " ".join(f"{f} = *" for f in leg) + " | group n=count()"})
    return {"schema": "dl-probe/1", "sources": sources, "probes": probes,
            "run": "powerquery_run each query over the rule's lookback or longer (24 h is a good floor), then save "
                   "{source: {field: n, \"__total__\": n}} and pass it to coverage --probe. Each query is cheap: one count.",
            "unscopedFields": [f for f, ss in fs.items() if not ss]}


def _registry_only_coverage(consulted: dict) -> int:
    """Field coverage from registry profiles alone. Advisory: a profile with an unobserved parser version cannot pass the gate."""
    srcs = consulted["sources"]
    status = lambda f: [s["fieldCheck"].get(f) for s in srcs if s["fieldCheck"]]
    present = [f for f in consulted["fieldsUsed"] if any(x in ("OBSERVED", "REPORTED") for x in status(f))]
    missing = [{"field": f, "status": "UNKNOWN", "message": "not in any resolved source's registry profile"}
               for f in consulted["fieldsUsed"] if f not in present]
    out = {"schema": COVERAGE_SCHEMA, "source": "registry (advisory)", "sourcesInQuery": [s["key"] for s in srcs],
           "fieldsUsed": consulted["fieldsUsed"], "present": present, "missing": missing, "ok": bool(srcs) and not missing,
           "advisory": True, "gate": {"ok": False, "reason": "registry knowledge is advisory; the field gate needs --profile or --schema"},
           "registry": consulted, "note": consulted["note"],
           "findings": [finding("W_REGISTRY_" + f["code"][2:], "warning", f["message"]) for f in consulted["findings"]]}
    emit(out)
    return 0 if out["ok"] else 1


def coverage_main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="dl_intake.py coverage",
                                 description="Check every field a spec uses against one source's schema. " + COVERAGE_NOTE)
    ap.add_argument("spec")
    inputs = ap.add_mutually_exclusive_group()
    inputs.add_argument("--schema", help="schema cache, powerquery_schema_discover output, or a parser's field list")
    inputs.add_argument("--profile", help="current OBSERVED source profile (validated before field coverage)")
    ap.add_argument("--registry", help="private telemetry registry directory: attach what it knows about every source the spec reads "
                    "(warnings, duplication risk, enrichment, advisory field check). Alone it is advisory and cannot pass the field gate.")
    ap.add_argument("--tenant", help="required with --profile: exact tenant scope")
    ap.add_argument("--parser-version", help="required with --profile: current parser version")
    ap.add_argument("--source", help="dataSource.name to check against (default: the literal in the query's initial filter)")
    ap.add_argument("--origin", choices=["cache", "discover", "parser", "list"],
                    help="where the field list came from (default: read from its shape; a plain list is 'list', which is "
                         "not discovery). Use parser for a list read from the source's /logParsers/ file.")
    ap.add_argument("--probe", help="population probe counts: {source: {field: n, \"__total__\": n}} (see the probe subcommand)")
    ap.add_argument("--write", action="store_true", help="record the result in the spec as fieldCheck (the payload and plan gate)")
    a = ap.parse_args(argv)
    if not (a.schema or a.profile or a.registry):
        ap.error("one of --schema, --profile or --registry is required")
    try:
        spec = load_json(a.spec)
        schema = load_json(a.schema) if a.schema else None
        profile = load_json(a.profile) if a.profile else None
        probe = load_json(a.probe) if a.probe else None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        emit({"schema": COVERAGE_SCHEMA, "ok": False, "findings": [finding("E_READ", "error", str(e))]})
        return 2
    if not isinstance(spec, dict):
        emit({"schema": COVERAGE_SCHEMA, "ok": False, "findings": [finding("E_SPEC_SHAPE", "error", "The spec is not a JSON object.")]})
        return 2
    consulted = None
    if a.registry:
        import dl_registry
        try:
            consulted = dl_registry.consult(spec, dl_registry.load_registry(a.registry))
        except (OSError, UnicodeDecodeError, ValueError, KeyError) as e:
            emit({"schema": COVERAGE_SCHEMA, "ok": False, "findings": [finding("E_REGISTRY", "error", f"--registry: {e}")]})
            return 2
        if not (a.schema or a.profile):
            if a.write:
                emit({"schema": COVERAGE_SCHEMA, "ok": False, "findings": [finding("E_REGISTRY_ADVISORY", "error",
                     "--registry alone is advisory: it cannot record a field check. Add --profile (observed parser version) or --schema.")]})
                return 2
            return _registry_only_coverage(consulted)
    if a.profile:
        if a.origin:
            emit({"schema": COVERAGE_SCHEMA, "ok": False, "findings": [finding("E_PROFILE_ORIGIN", "error",
                 "--origin cannot override a validated profile's provenance.")]})
            return 2
        if not a.tenant or not a.parser_version:
            emit({"schema": COVERAGE_SCHEMA, "ok": False, "findings": [finding("E_PROFILE_SCOPE", "error",
                 "--profile requires --tenant and --parser-version from current read-only inventory.")]})
            return 2
        from dl_profile import observed_schema
        assessed = observed_schema(profile, tenant=a.tenant, parser_version=a.parser_version)
        if not assessed["ok"]:
            emit({"schema": COVERAGE_SCHEMA, "ok": False, "findings": assessed["findings"]})
            return 2
        schema = assessed
    try:
        counts = _probe_counts(probe) if probe is not None else None
    except ValueError as e:
        emit({"schema": COVERAGE_SCHEMA, "ok": False, "findings": [finding("E_PROBE_SHAPE", "error", f"--probe: {e}")]})
        return 2
    out = coverage(spec, schema, a.source)
    if any(f["severity"] == "error" for f in out.get("findings") or []):
        emit(out)
        return 2
    if consulted is not None:
        out["registry"] = consulted
        out["findings"] = list(out.get("findings") or []) + [
            finding("W_REGISTRY_" + f["code"][2:], "warning", f["message"]) for f in consulted["findings"]]
    if not a.write and (a.probe or a.origin):
        out.setdefault("findings", []).append(finding("W_NOT_RECORDED", "warning", "--probe and --origin take effect only "
                                                      "with --write: no field check was recorded and the gate is not passed."))
    if a.write:
        srcs = list((out.get("sources") or {}).values()) if out.get("sources") else [out.get("source") or ""]
        fc = {"schema": FIELDCHECK_SCHEMA, "ok": out["ok"], "provenance": _provenance(schema, a.origin),
              "sources": [s for s in srcs if s], "fieldsUsed": out["fieldsUsed"],
              "missing": [m["field"] for m in out["missing"]], "queryHash": field_basis_hash(spec),
              "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "schemaFields": _source_fields(schema, [a.source] if a.source else srcs, out.get("sourcesInQuery") or [])}
        if a.profile:
            fc["provenance"].update({"profile": profile["id"], "profileExpiresAt": schema["profileExpiresAt"],
                                      "parserVersion": a.parser_version, "tenant": a.tenant})
        if out.get("stale"):
            fc["stale"] = out["stale"]
        if counts is not None:
            fc["population"] = counts
        spec["fieldCheck"] = fc
        tmp = f"{a.spec}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(spec, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, a.spec)
        out["fieldCheck"] = {k: v for k, v in fc.items() if k != "schemaFields"}
        out["gate"] = field_gate(spec)
    emit(out)
    if a.write:
        return 0 if out["gate"]["ok"] else 1
    return 0 if out["ok"] else 1


def probe_main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="dl_intake.py probe", description="Print the population probe queries for a spec's fields.")
    ap.add_argument("spec")
    a = ap.parse_args(argv)
    try:
        spec = load_json(a.spec)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        emit({"schema": "dl-probe/1", "ok": False, "findings": [finding("E_READ", "error", str(e))]})
        return 2
    emit(probe_queries(spec))
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "coverage":
        return coverage_main(argv[1:])
    if argv and argv[0] == "probe":
        return probe_main(argv[1:])
    if argv and argv[0] == "monitors":
        import dl_monitors
        return dl_monitors.main(argv[1:])
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                 usage="%(prog)s {sigma,record} paths [...] [--provider NAME]\n"
                                       "       %(prog)s monitors monitors.hjson\n"
                                       "       %(prog)s probe spec.json\n"
                                       "       %(prog)s coverage spec.json (--schema FILE | --profile FILE --tenant T --parser-version V | --registry DIR) "
                                       "[--source NAME] [--origin O] [--probe FILE] [--write]")
    ap.add_argument("kind", choices=["sigma", "record"], help="sigma or record; `coverage` is its own subcommand (see usage)")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--provider", default="detections.ai", help="label for record intake (default detections.ai)")
    a = ap.parse_args(argv)
    payloads = []
    for p in a.paths:
        try:
            with (sys.stdin if p == "-" else open(p, encoding="utf-8-sig")) as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError) as e:
            emit({"schema": INTAKE_SCHEMA, "ok": False, "drafts": [], "findings": [finding("E_READ", "error", f"{p}: {e}")]})
            return 1
        try:
            payloads.append((p, load_yaml(text) if a.kind == "sigma" else json.loads(text)))
        except (ValueError, json.JSONDecodeError) as e:
            emit({"schema": INTAKE_SCHEMA, "ok": False, "drafts": [], "findings": [finding("E_PARSE", "error", f"{p}: {e}")]})
            return 1
    out = intake(a.kind, payloads, a.provider)
    emit(out)
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
