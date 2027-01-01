#!/usr/bin/env python3
"""Triage a batch of existing PowerQueries: dedupe them, name each one's role, and draft specs for the detections.

Usage:
  dl_bulk.py triage queries.json [--out-dir DIR]
  dl_bulk.py triage queries.csv  [--out-dir DIR]
  dl_bulk.py triage rules/       [--out-dir DIR]   (a folder of .pq files, or one .pq file)

Input: a JSON list of objects (or {"queries": [...]}) with at least `query`, and optionally `id`, `title`, `source`
(free text: where the query came from), `schedule`, `window`, `threshold` and `severity` as the owner stated them. A
path ending .csv is read as CSV with the columns id, title, query (other columns of the same names as above are kept).
A .pq file, or a folder of them, is read as one query per file: a // comment header (first line `ID [vN] - Title`,
`lookback N min`, `run every N min`, STATUS and ATT&CK lines) and the body verbatim. A comment-only file is reported.

Query text is never altered: each row records the SHA-256 of the text exactly as given, and a spec draft carries the
same text. Nothing is merged silently:

  exact duplicates  the same text once whitespace outside string literals is collapsed
  near duplicates   the same structure once comments are dropped, string and number literals are blanked, keywords
                    lowercased and columns / group-by lists sorted; the group lists the literal values that differ,
                    and each member is still triaged on its own
  related queries   the same source, compared fields and aggregation, with different logic: listed for review only

Each query gets one role, with a written reason and the signals that fired:

  detection    singles out suspicious rows: specific predicates with no aggregation, an aggregation followed by a
               condition on an aggregate (| group n=count() by user | filter n > 5), or a declared threshold
  discovery    inventory or exploration: an aggregation with no condition after it (| group count() by x, | top,
               | sort -count | limit), a listing, or no predicate beyond the source anchor and scope fields
  baseline     builds state (| savelookup)
  enrichment   joins or looks up context without selecting rows
  unknown      cannot decide; the reason says why

and one route: spec-draft (detection), dashboard (aggregated discovery), hunt-library (listing discovery),
context-lookup (baseline), investigation-pivot (enrichment), needs-review (unknown). A detection gets a draft
dl-spec/1 (status draft, no fieldCheck) and the rule type dl_classify.py chooses for it. A discovery query is not a
rule: it needs a condition first.

Output schema "dl-bulk-triage/1". With --out-dir, one draft JSON per detection (exact duplicates excluded) is written;
an existing file is never overwritten (a numeric suffix is added). Exit 0, or 1 when any row is unknown or
needs-review, or 2 on bad input. Offline, stdlib only.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sys
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_classify import classify  # noqa: E402
from dl_common import SPEC_SCHEMA, emit, strip_strings  # noqa: E402

SCHEMA = "dl-bulk-triage/1"
ROLES = ("detection", "discovery", "baseline", "enrichment", "unknown")
ROUTES = ("spec-draft", "hunt-library", "dashboard", "context-lookup", "investigation-pivot", "needs-review")
AGGREGATIONS = ("group", "top", "compare")
CONTEXT_JOINS = ("lookup", "join", "union")
PRESENTATION = ("columns", "sort", "limit", "nolimit")
DECLARED = ("schedule", "window", "threshold", "severity")
SEVERITIES = {"low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}
# Fields that scope a query to a source, a site or an event class. A predicate on them alone does not single out
# suspicious rows. A presence check (field = *) in the initial filter is scope too.
SCOPE_FIELD = re.compile(r"^(dataSource\.\w+|serverHost|tag|dtest_run|event\.type|event\.category|site\.\w+|"
                         r"account\.\w+|i\.scheme)$", re.I)
KEYWORDS = {"and", "or", "not", "in", "contains", "matches", "startswith", "endswith", "true", "false", "null", "by",
            "as", "from", "anycase", "matchcase"}
OP = r"(==|!=|<=|>=|=(?!=)|<|>|\b(?:contains|matches|in|startswith|endswith)(?::\w+)?\b)"
PRED_RE = re.compile(r"(?<![\w.$])(!\s*\(\s*)?([A-Za-z_$][\w$]*(?:\[[^\]]*\])?(?:\.[A-Za-z_$*][\w$]*(?:\[[^\]]*\])?)*)"
                     r"\s*" + OP, re.I)
VALUE_CONTEXT = re.compile(r"(?:[=<>(,]|\b(?:contains|matches|in|startswith|endswith)(?::\w+)?)\s*$", re.I)
NUM_CMP = re.compile(r"(?:<=|>=|<|>|==|!=|=)\s*-?\d|\d\s*(?:<=|>=|<|>)")
NUMBER = re.compile(r"(?<![\w.$])-?\d+(?:\.\d+)?(?![\w.])")
ANCHOR_RE = re.compile(r"(?<![\w.])(dataSource\.name|serverHost)\s*(==|=(?!=)|contains(?::\w+)?|matches(?::\w+)?)\s*(?=['\"])", re.I)
ANCHOR_IN_RE = re.compile(r"(?<![\w.])(dataSource\.name|serverHost)\s+in(?::\w+)?\s*\(", re.I)


# --------------------------------------------------------------------------- lexing

def segments(q: str) -> tuple[list[tuple[bool, str]], bool]:
    """Split into (is_string_literal, text) runs. Returns (runs, terminated)."""
    out: list[tuple[bool, str]] = []
    cur: list[str] = []
    quote, esc = None, False
    for c in q:
        if quote:
            cur.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == quote:
                out.append((True, "".join(cur)))
                cur, quote = [], None
        elif c in "'\"":
            if cur:
                out.append((False, "".join(cur)))
            cur, quote = [c], c
        else:
            cur.append(c)
    if cur:
        out.append((quote is not None, "".join(cur)))
    return out, quote is None


def stages(q: str) -> list[str]:
    """Top-level pipe stages: a pipe inside a string literal or inside parentheses (a join or union subquery) does not
    split, and `||` is the OR operator."""
    out, cur = [], []
    quote, esc, depth, skip = None, False, 0, False
    for i, c in enumerate(q):
        if skip:
            skip = False
            cur.append(c)
            continue
        if quote:
            cur.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == quote:
                quote = None
            continue
        if c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth = max(0, depth - 1)
        elif c == "|" and q[i + 1:i + 2] == "|":
            skip = True
        elif c == "|" and depth == 0:
            out.append("".join(cur).strip())
            cur = []
            continue
        cur.append(c)
    out.append("".join(cur).strip())
    return out


def command(stage: str) -> str:
    m = re.match(r"\s*([A-Za-z_]+)", stage)
    return m.group(1).lower() if m else ""


def literals(q: str) -> list[str]:
    """String and number literals in order of appearance (strings with their quotes)."""
    out: list[tuple[int, str]] = []
    pos = 0
    runs, _ = segments(q)
    for is_str, text in runs:
        if is_str:
            out.append((pos, text))
        else:
            out += [(pos + m.start(), m.group()) for m in NUMBER.finditer(text)]
        pos += len(text)
    return [t for _, t in sorted(out)]


def exact_key(q: str) -> str:
    """Whitespace outside string literals collapsed (and dropped around operators and punctuation); literals kept
    verbatim."""
    runs, _ = segments(q)
    code = lambda t: re.sub(r"\s*([|=!<>(),:])\s*", r"\1", re.sub(r"\s+", " ", t))
    return "".join(text if is_str else code(text) for is_str, text in runs).strip()


def strip_comments(q: str) -> str:
    """Drop // comments (to the end of the line) outside string literals."""
    runs, _ = segments(q)
    return "".join(text if is_str else re.sub(r"//[^\n]*", "", text) for is_str, text in runs)


def _sorted_lists(fp: str) -> str:
    """Order-insensitive | columns lists and | group ... by keys in a fingerprint."""
    parts = fp.split("|")
    for i, st in enumerate(parts):
        if st.startswith("columns"):
            parts[i] = "columns" + ",".join(sorted(_split_top(st[len("columns"):])))
        elif st.startswith("group"):
            m = re.search(r"\bby\b", st)
            if m:
                parts[i] = st[:m.end()] + " " + ",".join(sorted(_split_top(st[m.end():])))
    return "|".join(parts)


def fingerprint(q: str) -> str:
    """Structure only: comments dropped, string literals blanked (strip_strings), numbers replaced, keywords and pipe
    commands lowercased, whitespace collapsed and dropped around operators, columns and group-by lists sorted."""
    s = strip_strings(strip_comments(q))
    s = re.sub(r"'[^']*'|\"[^\"]*\"", "'?'", s)
    s = NUMBER.sub("0", s)
    s = re.sub(r"\b(" + "|".join(sorted(KEYWORDS)) + r")\b", lambda m: m.group(1).lower(), s, flags=re.I)
    s = re.sub(r"\|\s*([A-Za-z_]+)", lambda m: "|" + m.group(1).lower(), s)
    s = re.sub(r"\s+", " ", s).strip()
    return _sorted_lists(re.sub(r"\s*([|=!<>(),:])\s*", r"\1", s))


def signature(q: str) -> str | None:
    """Related-query key, weaker than a near duplicate: the same source anchors, the same compared fields and the same
    aggregation (functions and by keys). The logic between them may differ. None when the query has no source anchor,
    or neither a specific field nor an aggregation."""
    q = strip_comments(q)
    anchors = sorted({f"{a['field']}:{a['value'].strip(chr(39) + chr(34)).lower()}" for a in source_anchors(q)})
    fields: set[str] = set()
    funcs: set[str] = set()
    by: set[str] = set()
    for i, st in enumerate(stages(q)):
        cmd = command(st) if i else "filter"
        if cmd == "filter":
            fields |= set(predicates(st[len("filter"):] if i else st)["specific"])
        elif cmd in ("group", "top"):
            _, keys = aggregate_names(st)
            body = strip_strings(st)
            aggs = re.split(r"\bby\b", body, maxsplit=1, flags=re.I)[0]
            funcs |= {f.lower() + "(" + "".join(a.split()) + ")" for f, a in re.findall(r"([A-Za-z_]\w*)\s*\(([^()]*)\)", aggs)}
            by |= set(keys)
    if not anchors or not (fields or funcs):
        return None  # without a source anchor, shared generic fields group unrelated queries (measured on a library)
    raw = "|".join([",".join(anchors), ",".join(sorted(fields)), ",".join(sorted(funcs)), ",".join(sorted(by))])
    return hashlib.sha256(raw.encode()).hexdigest()[:20]


# --------------------------------------------------------------------------- reading a query

def _literal_at(q: str, pos: int) -> tuple[str, int]:
    """The string literal starting at q[pos] (a quote): (inner text, end index)."""
    quote, i, out = q[pos], pos + 1, []
    while i < len(q):
        c = q[i]
        if c == "\\" and i + 1 < len(q):
            out.append(q[i + 1])
            i += 2
            continue
        if c == quote:
            return "".join(out), i + 1
        out.append(c)
        i += 1
    return "".join(out), len(q)


def source_anchors(q: str) -> list[dict]:
    """dataSource.name and serverHost anchors anywhere in the query (=, ==, contains, matches, in), not negated."""
    s = strip_strings(q)
    seen, out = set(), []

    def add(field: str, op: str, value: str) -> None:
        key = (field, op, value)
        if key not in seen:
            seen.add(key)
            out.append({"field": field, "op": op, "value": value})

    def negated(start: int) -> bool:
        return bool(re.search(r"!\s*\(\s*$|\bnot\s+$", s[:start], re.I))

    for m in ANCHOR_RE.finditer(s):
        if negated(m.start()):
            continue
        value, _ = _literal_at(q, m.end())
        add(m.group(1), m.group(2).lower(), value)
    for m in ANCHOR_IN_RE.finditer(s):
        if negated(m.start()):
            continue
        end = s.find(")", m.end())
        end = len(s) if end < 0 else end
        i = m.end()
        while i < end:
            if q[i] in "'\"":
                value, i = _literal_at(q, i)
                add(m.group(1), "in", value)
            else:
                i += 1
    return out


def predicates(text: str) -> dict:
    """Fields compared in a filter expression, split into scope and specific, plus free-text search terms."""
    s = strip_strings(text)
    specific, scope, absent = [], [], []
    for m in PRED_RE.finditer(s):
        field = m.group(2)
        if field.lower() in KEYWORDS:
            continue
        rest = s[m.end():].lstrip()
        presence = m.group(3) in ("=", "==") and rest.startswith("*")
        if SCOPE_FIELD.match(field):
            scope.append(field)
        elif m.group(1) and presence:
            absent.append(field)
        elif presence:
            scope.append(field)
        else:
            specific.append(field)
    terms = []
    pos = 0
    runs, _ = segments(text)
    for is_str, run in runs:
        if is_str:
            before, after = s[:pos], s[pos + len(run):]
            if re.match(r"\s*" + OP, after, re.I) and not VALUE_CONTEXT.search(before):
                name = run[1:-1]
                (scope if SCOPE_FIELD.match(name) else specific).append(name)  # a quoted field name
            elif not VALUE_CONTEXT.search(before):
                terms.append(run)
        pos += len(run)
    dedupe = lambda xs: list(dict.fromkeys(xs))
    return {"specific": dedupe(specific), "scope": dedupe(scope), "absent": dedupe(absent), "terms": dedupe(terms)}


def _split_top(text: str, sep: str = ",") -> list[str]:
    out, cur, depth = [], [], 0
    for c in strip_strings(text):
        if c == "(":
            depth += 1
        elif c == ")":
            depth = max(0, depth - 1)
        if c == sep and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
    out.append("".join(cur))
    return [x.strip() for x in out if x.strip()]


def aggregate_names(stage: str) -> tuple[list[str], list[str]]:
    """(output names, by keys) of a | group stage. An unnamed aggregate is known by its function name."""
    body = strip_strings(stage)[len(command(stage)):].strip()
    parts = re.split(r"\bby\b", body, maxsplit=1, flags=re.I)
    names = []
    for item in _split_top(parts[0]):
        m = re.match(r"([A-Za-z_][\w.]*)\s*=", item)
        if m:
            names.append(m.group(1))
        else:
            f = re.match(r"([A-Za-z_]\w*)\s*\(", item)
            if f:
                names.append(f.group(1))
    keys = [re.sub(r"\s.*$", "", k) for k in _split_top(parts[1])] if len(parts) > 1 else []
    return names, keys


def let_names(stage: str) -> list[str]:
    body = strip_strings(stage)[len(command(stage)):]
    return [m.group(1) for item in _split_top(body) for m in [re.match(r"([A-Za-z_][\w.]*)\s*=", item)] if m]


def _idents(text: str) -> set[str]:
    """Identifiers in an expression, without keywords and function names."""
    s = strip_strings(text)
    return {m.group() for m in re.finditer(r"(?<![\w.$])[A-Za-z_][\w.]*(?!\s*\()", s)
            if m.group().lower() not in KEYWORDS}


def declared_threshold(value: Any) -> tuple[bool, str]:
    """(is a real condition, how it reads). Zero or 'any row' is not a condition."""
    if value is None or value == "" or value == {} or value == []:
        return False, ""
    if isinstance(value, dict):
        v = value.get("value")
        shown = f"{value.get('operator', '')} {v}".strip()
        try:
            return float(v) != 0, shown
        except (TypeError, ValueError):
            return bool(str(v or "").strip()), shown
    if isinstance(value, bool):
        return value, str(value).lower()
    if isinstance(value, (int, float)):
        return value != 0, f"{value:g}"
    text = str(value).strip()
    nums = re.findall(r"-?\d+(?:\.\d+)?", text)
    if nums and all(float(n) == 0 for n in nums) and not re.search(r"<", text):
        return False, text
    return True, text


# --------------------------------------------------------------------------- role

def role_of(q: Any, threshold: Any = None, declared_rule: bool = False) -> dict:
    sig: list[str] = []

    def done(role: str, route: str, reason: str, **extra) -> dict:
        r = {"role": role, "route": route, "reason": reason, "signals": sig}
        r.update(extra)
        return r

    if q is None:
        return done("unknown", "needs-review", "The item has no query.")
    if not isinstance(q, str):
        return done("unknown", "needs-review", f"The query is not text (got {type(q).__name__}).")
    if not q.strip():
        return done("unknown", "needs-review", "The query is empty.")
    _, terminated = segments(q)
    if not terminated:
        return done("unknown", "needs-review", "A string literal is not closed: the query cannot be read reliably.")
    st = stages(q)
    initial, pipes = st[0], st[1:]
    cmds = [command(s) for s in pipes]
    if not initial and not pipes:
        return done("unknown", "needs-review", "No filter and no pipe stages.")
    if any(not c for c in cmds):
        return done("unknown", "needs-review", "A pipe stage has no command (an empty `| |` or a trailing pipe).")
    present = [c for c in cmds if c in PRESENTATION]
    if present:
        sig.append("presentation stages: " + ", ".join(dict.fromkeys(present)))
    if "savelookup" in cmds:
        sig.append("savelookup")
        return done("baseline", "context-lookup", "The query writes a lookup table (| savelookup): it builds state for "
                    "other queries to read. Keep it as a context lookup refreshed outside rules (savelookup is refused "
                    "in a scheduled body).")
    if re.match(r"\s*(?:dataset|datasource)\b(?!\.)", initial or (pipes[0] if pipes else ""), re.I):
        sig.append("reads a dataset, not events")
        return done("discovery", "dashboard", "The query reads a platform dataset (| dataset / | datasource), an "
                    "inventory view. It needs a condition on the rows before it can become a detection.")
    init = predicates(initial)
    if init["scope"]:
        sig.append("scope predicates: " + ", ".join(init["scope"]))
    agg_at = [i for i, c in enumerate(cmds) if c in AGGREGATIONS]
    joins = [c for c in cmds if c in CONTEXT_JOINS]
    if joins:
        sig.append("context stages: " + ", ".join(dict.fromkeys(joins)))
    first_agg = agg_at[0] if agg_at else len(pipes)
    pre_specific = list(init["specific"]) + list(init["absent"])
    terms = list(init["terms"])
    after_join_select = []
    seen_join = False
    for i, (c, s) in enumerate(zip(cmds, pipes)):
        if i >= first_agg:
            break
        if c in CONTEXT_JOINS:
            seen_join = True
        if c == "filter":
            p = predicates(s[len("filter"):] if s.lower().startswith("filter") else s)
            if seen_join:
                after_join_select += p["specific"] + p["absent"] + p["scope"] + (["text search"] if p["terms"] else [])
            else:
                pre_specific += p["specific"] + p["absent"]
                terms += p["terms"]
    pre_specific = list(dict.fromkeys(pre_specific))
    if pre_specific:
        sig.append("specific predicates: " + ", ".join(pre_specific))
    if terms:
        sig.append("free-text terms: " + ", ".join(terms))
    if after_join_select:
        sig.append("filter on joined or looked-up context: " + ", ".join(dict.fromkeys(after_join_select)))
    thr_real, thr_text = declared_threshold(threshold)
    if thr_text:
        sig.append(f"declared threshold: {thr_text}" + ("" if thr_real else " (any row: not a condition)"))

    if agg_at:
        sig.append("aggregation: " + ", ".join(dict.fromkeys(cmds[i] for i in agg_at)))
        agg_names: set[str] = set()
        keys: set[str] = set()
        conditions, exclusions = [], []
        last_cond = -1
        for i in range(first_agg, len(pipes)):
            c, s = cmds[i], pipes[i]
            if c == "group":
                n, k = aggregate_names(s)
                agg_names.update(n)
                keys.update(k)
            elif c == "let":
                agg_names.update(let_names(s))
            elif c == "filter":
                expr = s[len("filter"):].strip()
                ids = _idents(expr)
                on_aggregate = bool(ids & agg_names)
                on_keys_only = bool(ids) and ids <= keys
                if on_aggregate or (not on_keys_only and NUM_CMP.search(strip_strings(expr))):
                    conditions.append(expr)
                    last_cond = i
                else:
                    exclusions.append(expr)
        if exclusions:
            sig.append("post-aggregation filter on group keys only: " + "; ".join(exclusions))
        if conditions:
            sig.append("post-aggregation condition: " + "; ".join(conditions))
            later = [i for i in agg_at if i > last_cond and cmds[i] == "group"]
            if later and not aggregate_names(pipes[later[-1]])[1]:
                return done("discovery", "dashboard", "The condition feeds a final | group with no `by`: the output is "
                            "one total, a metric for a panel, not rows to alert on. Drop the final total to make it a "
                            "detection.")
            return done("detection", "spec-draft", "An aggregation is followed by a condition on its result ("
                        + "; ".join(conditions) + "): only groups over the condition are returned.")
        if thr_real:
            return done("detection", "spec-draft", f"The aggregation has no condition in the query, but the owner "
                        f"declared a threshold ({thr_text}): write it into the body as | filter after the group.")
        if declared_rule and (pre_specific or terms) and keys:
            return done("detection", "spec-draft", "The owner declared it a rule (a schedule), and specific predicates "
                        "select rows before the aggregation, which rolls them up per " + ", ".join(sorted(keys))
                        + ": every group is a finding (threshold: any row). Confirm the rule should fire on one event.")
        ranking = [c for c in cmds if c in ("top", "sort", "limit")]
        how = " It ranks or caps the output (" + ", ".join(dict.fromkeys(ranking)) + ")." if ranking else ""
        return done("discovery", "dashboard", "An aggregation with no condition after it: every group is returned, so "
                    "it describes the data rather than singling out suspicious rows." + how + " It needs a condition "
                    "on an aggregate (| filter n > N) to become a detection.")

    if after_join_select or ((pre_specific or terms) and joins):
        return done("detection", "spec-draft", "Specific predicates select rows"
                    + (" after a join or lookup (match or no match on the context)" if after_join_select else "")
                    + ": each returned row is a candidate finding.")
    if joins:
        return done("enrichment", "investigation-pivot", "The query joins or looks up context ("
                    + ", ".join(dict.fromkeys(joins)) + ") and selects no rows by it: it adds context for an "
                    "investigation rather than finding anything. Keep it as an investigation pivot.")
    if pre_specific or terms:
        return done("detection", "spec-draft", "A single-event filter with specific predicates and no aggregation: "
                    "each returned row is a candidate finding.")
    if thr_real:
        return done("detection", "spec-draft", f"No predicate beyond the source and scope, but the owner declared a "
                    f"threshold ({thr_text}): a count over the window. Write it into the body as | group ... | filter.")
    listing = " It lists rows (" + ", ".join(dict.fromkeys(present)) + ")." if present else ""
    return done("discovery", "hunt-library", "No predicate beyond the source anchor and scope fields: it reads every "
                "event of the source." + listing + " It needs a condition to become a detection.")


# --------------------------------------------------------------------------- input

def _norm_item(raw: Any, idx: int) -> dict:
    if not isinstance(raw, dict):
        return {"id": None, "title": None, "query": None, "_bad": f"item {idx} is not an object (got {type(raw).__name__})"}
    return dict(raw)


PQ_TITLE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9])(?:\s+(v\d+[a-z]?))?\s+-\s+(.+?)\s*$")
PQ_LOOKBACK = re.compile(r"\blookback\s+(\d+)\s*min", re.I)
PQ_INTERVAL = re.compile(r"\b(?:run|runs)\s+every\s+(\d+)\s*min", re.I)
PQ_STATUS = re.compile(r"^\s*STATUS:\s*(.+?)\s*$", re.I)
PQ_ATTACK = re.compile(r"^\s*(?:ATT&CK|MITRE)\s*:\s*(.+)$", re.I)
TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?(?![.\d])(?!\s+(?:is\s+)?(?:not applicable|n/?a)\b)", re.I)


def parse_pq_file(text: str, name: str) -> dict:
    """One .pq file: a // comment header, then the query body (kept verbatim, comments inside it included). The header
    may name the id and title on its first line (`ID [vN] - Title`), the cadence (`lookback N min`, `run every N
    min`), a STATUS line and an ATT&CK line. Anything else in the header is kept as notes; nothing is guessed."""
    lines = text.splitlines()
    header, i = [], 0
    while i < len(lines) and (lines[i].lstrip().startswith("//") or not lines[i].strip()):
        if lines[i].strip():
            header.append(lines[i].lstrip()[2:].strip())
        i += 1
    body = "\n".join(lines[i:]).strip()
    stem = os.path.splitext(os.path.basename(name))[0]
    item: dict[str, Any] = {"id": stem, "title": "", "query": body or None, "source": f"file {os.path.basename(name)}"}
    if not body:
        item["_bad"] = "no query body: the file is a comment-only note (for example a pointer to an existing monitor)"
    m = PQ_TITLE.match(header[0]) if header else None
    if m:
        item["id"] = m.group(1) + (f"-{m.group(2)}" if m.group(2) else "")
        item["title"] = m.group(3)
    joined = " ".join(header)
    lb, iv = PQ_LOOKBACK.search(joined), PQ_INTERVAL.search(joined)
    if lb:
        item["window"] = f"{lb.group(1)} min"
    if iv:
        item["schedule"] = f"every {iv.group(1)} min"
    for h in header:
        st, at = PQ_STATUS.match(h), PQ_ATTACK.match(h)
        if st:
            item["status"] = st.group(1)
        if at:
            item["mitre"] = list(dict.fromkeys(TECHNIQUE.findall(at.group(1))))
    item["headerNotes"] = header
    return item


def _pq_paths(path: str) -> list[str]:
    if os.path.isdir(path):
        out = sorted(os.path.join(path, f) for f in os.listdir(path) if f.lower().endswith(".pq"))
        if not out:
            raise ValueError(f"{path} holds no .pq files")
        return out
    return [path]


def load_items(path: str) -> list[dict]:
    if os.path.isdir(path) or path.lower().endswith(".pq"):
        items = []
        for p in _pq_paths(path):
            with open(p, encoding="utf-8") as fh:
                items.append(parse_pq_file(fh.read(), p))
        return items
    if path.lower().endswith(".csv"):
        with open(path, encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames or "query" not in [f.strip() for f in reader.fieldnames]:
                raise ValueError("CSV needs a header row with a `query` column (id, title, query)")
            items = []
            for row in reader:
                items.append({(k or "").strip(): v for k, v in row.items() if k})
        if not items:
            raise ValueError("CSV holds no rows")
        return items
    with open(path, encoding="utf-8") as fh:
        obj = json.load(fh)
    if isinstance(obj, dict) and isinstance(obj.get("queries"), list):
        obj = obj["queries"]
    if not isinstance(obj, list):
        raise ValueError("expected a JSON list of queries or {\"queries\": [...]}")
    if not obj:
        raise ValueError("no queries found")
    return [_norm_item(x, i) for i, x in enumerate(obj, 1)]


def slug(text: str, cap: int = 60) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")
    return s[:cap].strip("-") or "query"


def _severity(v: Any) -> str:
    return SEVERITIES.get(str(v).strip().lower(), "") if v not in (None, "") else ""


# --------------------------------------------------------------------------- triage

def spec_draft(row: dict, item: dict, imported_from: str) -> dict:
    q = item["query"]
    declared = {k: item[k] for k in DECLARED + ("status", "mitre") if item.get(k) not in (None, "", [])}
    sev = _severity(item.get("severity"))
    unresolved = [
        "confirm the source and every field on this tenant: dl_intake.py probe, then coverage --write (the payload and "
        "proof plan refuse the draft until it passes)",
        "check L1 coverage: a platform or custom rule may already cover this behaviour",
        "write the behaviour (attacker intent and next step) and map ATT&CK",
        "map 1 to 3 entities to real columns of the output (host, user, process, IP)",
        "write positive and negative test cases (with a benign twin) before any create",
    ]
    if item.get("severity") not in (None, "") and not sev:
        unresolved.append(f"severity {item.get('severity')!r} is not Low, Medium, High or Critical: choose one")
    elif not sev:
        unresolved.append("no severity was stated: choose one")
    if any(k in declared for k in ("schedule", "window", "threshold")):
        unresolved.append("the owner's schedule, window or threshold is recorded under source.declared: map it to the "
                          "rule's interval, lookback and threshold after checking the accepted caps (nothing is defaulted)")
    if declared.get("mitre"):
        unresolved.append("the source names ATT&CK " + ", ".join(declared["mitre"]) + ": confirm the mapping with "
                          "dl_mitre.py (tactic and name) before it goes into mitre")
    if row.get("nearDuplicateOf"):
        unresolved.append(f"near duplicate of {row['nearDuplicateOf']}: consider one rule with the differing literals in "
                          "a lookup or a list")
    return {
        "schema": SPEC_SCHEMA, "status": "draft", "id": f"DL-BULK-{slug(row['id'], 48).upper()}",
        "title": row["title"] or f"Imported query {row['id']}", "behaviour": "", "severity": sev, "type": "",
        "mitre": [], "query": q, "entities": [], "falsePositives": [], "tuning": [],
        "provenance": {"source": item.get("source"), "importedFrom": imported_from, "sha256": row["sha256"],
                       "importedId": row["id"],
                       **({"headerNotes": item["headerNotes"]} if item.get("headerNotes") else {})},
        "source": {"provider": "bulk-import", "recordId": row["id"], "title": row["title"] or "", "originalQuery": q,
                   "originalQuerySha256": row["sha256"], "language": "PowerQuery", "declared": declared},
        "unresolved": unresolved, "limitations": [],
        # the owner's threshold makes an aggregation a detection: the classifier reads it from signals
        **({"signals": {"threshold": True}} if declared.get("threshold") not in (None, "") else {}),
    }


def _strip_presentation(q: str) -> str:
    st = stages(q)
    return " | ".join([st[0]] + [s for s in st[1:] if command(s) not in PRESENTATION])


def triage(items: list[dict], imported_from: str = "") -> tuple[dict, list[tuple[dict, dict]]]:
    rows: list[dict] = []
    drafts: list[tuple[dict, dict]] = []
    used_ids: dict[str, int] = {}
    exact: dict[str, str] = {}
    exact_members: dict[str, list[str]] = {}
    near: dict[str, str] = {}
    near_members: dict[str, list[tuple[str, str]]] = {}
    related: dict[str, str] = {}
    related_members: dict[str, list[str]] = {}
    for idx, item in enumerate(items, 1):
        raw_id = item.get("id")
        rid = str(raw_id).strip() if raw_id not in (None, "") else f"q{idx}"
        notes = []
        if rid in used_ids:
            used_ids[rid] += 1
            new = f"{rid}~{used_ids[rid]}"
            while new in used_ids:
                used_ids[rid] += 1
                new = f"{rid}~{used_ids[rid]}"
            notes.append(f"id {rid!r} is used by an earlier query: this row is {new}")
            rid = new
        used_ids.setdefault(rid, 1)
        title = item.get("title")
        title = str(title).strip() if title not in (None, "") else ""
        q = item.get("query")
        if item.get("_bad"):
            notes.append(item["_bad"])
        sha = hashlib.sha256(q.encode("utf-8")).hexdigest() if isinstance(q, str) else None
        row: dict[str, Any] = {"id": rid, "title": title, "sha256": sha}
        if isinstance(q, str) and q.strip():
            key = exact_key(q)
            if key in exact:
                row["duplicateOf"] = exact[key]
                exact_members[key].append(rid)
            else:
                exact[key] = rid
                exact_members[key] = [rid]
                fp = fingerprint(q)
                if fp in near:
                    row["nearDuplicateOf"] = near[fp]
                    near_members[fp].append((rid, q))
                else:
                    near[fp] = rid
                    near_members[fp] = [(rid, q)]
                    sig = signature(q)
                    if sig in related:
                        row["relatedTo"] = related[sig]
                        related_members[sig].append(rid)
                    elif sig:
                        related[sig] = rid
                        related_members[sig] = [rid]
        r = role_of(q, item.get("threshold"), item.get("schedule") not in (None, ""))
        row.update({"role": r["role"], "reason": r["reason"], "signals": r["signals"], "route": r["route"]})
        anchors = source_anchors(q) if isinstance(q, str) else []
        row["sources"] = anchors
        if isinstance(q, str) and q.strip() and not anchors:
            notes.append("no dataSource.name or serverHost anchor: whole-tenant scan")
        if r["role"] == "detection":
            draft = spec_draft(row, item, imported_from)
            c = classify(draft)
            draft["type"] = c["type"]
            row["ruleType"], row["ruleReason"] = c["type"], c["reason"]
            if any(command(s) in PRESENTATION for s in stages(q)[1:]):
                bare = classify(dict(draft, query=_strip_presentation(q), type=""))
                if bare["type"] != c["type"]:
                    row["ruleNote"] = (f"The presentation stages (columns, sort, limit) decide the type: without them the "
                                       f"classifier chooses {bare['type']}. A rule body does not need them, and | limit "
                                       "caps the matches a rule can return.")
            if "duplicateOf" not in row:
                drafts.append((row, draft))
        elif r["role"] == "discovery":
            notes.append("not a rule: route to a hunt or a dashboard panel; it needs a condition to become a detection")
        elif r["role"] == "baseline":
            notes.append("context lookup refreshed outside rules (savelookup is refused in a scheduled body)")
        elif r["role"] == "enrichment":
            notes.append("investigation pivot: run it for an alert's entity and time")
        if notes:
            row["notes"] = notes
        rows.append(row)

    groups = []
    for key, members in exact_members.items():
        if len(members) > 1:
            groups.append({"kind": "exact", "representative": members[0], "members": members[1:],
                           "differences": "none: the same text once whitespace outside string literals is collapsed"})
    for fp, members in near_members.items():
        if len(members) > 1:
            rep_id, rep_q = members[0]
            rep_lits = literals(rep_q)
            diffs = []
            for mid, mq in members[1:]:
                ml = literals(mq)
                d = [{"position": i, "representative": a, "member": b} for i, (a, b) in enumerate(zip(rep_lits, ml)) if a != b]
                diffs.append({"member": mid, "literals": d} if d else
                             {"member": mid, "literals": [], "note": "no literal differs: layout or keyword case only"})
            groups.append({"kind": "near", "representative": rep_id, "members": [m for m, _ in members[1:]],
                           "differences": diffs})
    for sig, members in related_members.items():
        if len(members) > 1:
            groups.append({"kind": "related", "representative": members[0], "members": members[1:],
                           "differences": "the same source, compared fields and aggregation; the logic may differ: "
                                          "review whether one rule can replace them"})
    summary = {"byRole": {}, "byRoute": {}, "byRuleType": {}}
    for row in rows:
        summary["byRole"][row["role"]] = summary["byRole"].get(row["role"], 0) + 1
        summary["byRoute"][row["route"]] = summary["byRoute"].get(row["route"], 0) + 1
        if row.get("ruleType"):
            summary["byRuleType"][row["ruleType"]] = summary["byRuleType"].get(row["ruleType"], 0) + 1
    out = {"schema": SCHEMA, "count": len(rows), "unique": sum(1 for r in rows if "duplicateOf" not in r),
           "duplicateGroups": groups, "rows": rows, "summary": summary}
    return out, drafts


def write_drafts(drafts: list[tuple[dict, dict]], out_dir: str) -> list[str]:
    os.makedirs(out_dir, exist_ok=True)
    paths = []
    for row, draft in drafts:
        base = slug(f"{row['id']}-{row['title']}" if row["title"] else row["id"])
        n = 1
        while True:
            name = f"{base}.json" if n == 1 else f"{base}-{n}.json"
            path = os.path.join(out_dir, name)
            try:
                with open(path, "x", encoding="utf-8") as fh:
                    json.dump(draft, fh, indent=2)
                    fh.write("\n")
                break
            except FileExistsError:
                n += 1
        row["draftPath"] = path
        paths.append(path)
    return paths


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("triage")
    t.add_argument("queries")
    t.add_argument("--out-dir")
    a = ap.parse_args(argv)
    try:
        items = load_items(a.queries)
    except (ValueError, OSError) as e:
        print(f"bad input: {e}", file=sys.stderr)
        return 2
    out, drafts = triage(items, os.path.basename(a.queries))
    if a.out_dir:
        out["written"] = write_drafts(drafts, a.out_dir)
    emit(out)
    return 1 if any(r["role"] == "unknown" or r["route"] == "needs-review" for r in out["rows"]) else 0


if __name__ == "__main__":
    sys.exit(main())
