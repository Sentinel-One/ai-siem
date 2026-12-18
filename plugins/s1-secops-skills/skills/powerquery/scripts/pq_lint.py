#!/usr/bin/env python3
r"""pq_lint.py: offline lint for SentinelOne PowerQuery.

One stdlib-only file, so other repositories can vendor it unchanged. Every rule
is a behaviour measured on a live tenant: an HTTP 400 or 500, a query that returns
0 rows (or every row) without an error, or a rule body that is accepted and never
matches. Each rule names its live regression case in
powerquery/tests/live/pq_live_cases.json.

Usage:
  pq_lint.py --query "<pq>" [--type scheduled]
  pq_lint.py --file query.pq [--type events]
  pq_lint.py --jsonl queries.jsonl --field query [--type scheduled]   # bulk, one JSON object per line
  pq_lint.py --query "<pq>" --perf --summary                         # add the opt-in tiers
  pq_lint.py --rules                                                  # print the rule catalogue

Output: JSON. Exit 1 when any finding has severity "error", 0 otherwise.

Python:
  from pq_lint import lint
  for f in lint(q, rule_type="scheduled"):
      print(f["rule"], f["severity"], f["message"], f["fix"], f["case"])

Severities: error (rejected, or a wrong result), warning (valid but usually not what
was meant), info (template placeholders), perf (slow shape), summary (blocks
Summary Service pre-aggregation for dashboards).

rule_type: None (hunt or dashboard query), "events", "correlation" (one sub-query),
"scheduled" or "uebafirstseen": adds the checks for that Custom Detection rule type.
"""
from __future__ import annotations

import argparse
import json
import re
import sys

__version__ = "1.2.3"

FACTS = {
    "correlation_subquery_max_chars": 8192,
    "scheduled_max_query_length": 32768,
}

REALTIME = ("events", "correlation", "uebafirstseen")
RULE_TYPES = ("events", "correlation", "scheduled", "uebafirstseen")
METERING_HOST = "scalyr-metalog"  # every tag='logVolume' row carries this serverHost

# ---------------------------------------------------------------------------- catalogue
# id: (severity, message, fix, evidence date, live case id)
RULES: dict[str, tuple[str, str, str, str, str]] = {
    "E_BARE_STAR": ("error", "A bare * as the initial filter returns HTTP 400 \"Don't understand [*]\".",
                    "Open with a field filter, such as dataSource.name=*.", "2026-12-17", "bare-star-initial"),
    "W_ALL_FIELD_SEARCH": ("warning", "* contains 'x' searches every field: valid in a hunt, slow, and not valid in PowerQuery Alerts.",
                           "Name the field.", "2026-12-09", ""),
    "E_NULL_EQ": ("error", "field == null (or = null) in a filter that runs before the first | limit, | group or | lookup returns HTTP 500 \"Illegal value [null]\", on a raw field and on a let field.",
                  "Absent is !(field = *); present is field = *. A null test is valid inside count() and a let ternary, in a | filter after | limit, | group or | lookup, and on a field a left join produced.",
                  "2026-12-17", "null-eq-filter-500"),
    "E_BARE_NEGATION": ("error", "Bare !field in the initial filter, or as a whole | filter expression, matches every row; !x contains / !x = without parentheses negates the bare field and returns 0 rows.",
                        "Put the negated predicate in parentheses: !(x contains 'y'), !(field = *).", "2026-12-17", "bare-bang-initial-every-row"),
    "E_NOT_IN": ("error", "Unparenthesised negation: 'x not in (...)' returns 0 rows with one value and HTTP 400 \"Expected )\" with two or more; 'NOT x contains', 'not contains' and 'NOT x = ...' return 0 rows.",
                 "Use !(x in (...)), !(x contains 'y'), !(x = 'y').", "2026-12-17", "not-in-silent-zero"),
    "E_QUERYLANG_1_OPERATOR": ("error", "A queryLang 1.0 operator in a PowerQuery body is accepted and matches nothing.",
                               "Use the 2.0 operators: contains:anycase, in:anycase, starts_with, ends_with, matches.", "2026-12-09", ""),
    "W_QUERYLANG_1_OPERATOR": ("warning", "'In (' is the queryLang 1.0 spelling.", "Write in (...) or in:anycase (...).", "2026-12-09", ""),
    "E_COUNT_PRESENCE": ("error", "count(field = *) and count(!(field = *)) return HTTP 400 \"Don't understand [*]\".",
                         "Use count(field != null), or count(field == null) for absent.", "2026-12-17", "count-presence-predicate-rejected"),
    "E_NOT_STAR": ("error", "field != * returns HTTP 400.", "Absent is !(field = *).", "2026-12-17", "not-star-400"),
    "W_FILTER_BARE_FIELD": ("warning", "| filter x with a bare field is a text search and returned 0 rows.",
                            "Compare it: | filter x = *, | filter x = true.", "2026-12-09", ""),
    "E_SHORTCUT_FIELD": ("error", "Shortcut fields such as #dns or #cmdline are not supported in rule bodies: the rule is auto-disabled with \"Don't understand [#]\".",
                         "Use the full field name (event.dns.request, tgt.process.cmdline).", "2026-12-09", ""),
    "E_ANY_QUOTED_FIELD": ("error", "A quoted name inside any(...) or all(...) returns HTTP 400 \"Expected )\": the field list takes bare field names only.",
                           "Write each field name bare: any(actor.email, user.name). For a name with a space, escape the space and leave it unquoted: any(actor.email, Source\\ User) parses.", "2026-12-18", "any-quoted-field"),
    "E_INDEXED_ARRAY_QUOTED": ("error", "A quoted indexed field name ('a[0].b') is read as a string literal and returned as the value.",
                               "Use the wildcard accessor [*] or the flat parent field.", "2026-12-09", ""),
    "E_INDEXED_ARRAY": ("error", "Indexed array fields ([0]) return HTTP 400 in filters, columns and group by.",
                        "Use the wildcard accessor [*] or the flat parent field.", "2026-12-17", "indexed-array-400"),
    "E_BRACKET_KEY": ("error", "Bracket key access field['key'] returns HTTP 400 \"Unable to parse the entire query\".",
                      "Use the flattened field name, or parse the JSON value.", "2026-12-17", "bracket-key-400"),
    "E_DOT_QUOTE": ("error", "Dot-quote sub-field access field.\"key\" in columns, group or let returns HTTP 400.",
                    "Use the flattened field name. A top-level \"quoted field\" reference is valid.", "2026-12-17", "dot-quote-columns-400"),
    "W_DOT_QUOTE": ("warning", "Dot-quote sub-field access field.\"key\" in a filter parses, but what it matches is not verified.",
                    "Use the flattened field name.", "2026-12-17", ""),
    "E_HEAD": ("error", "| head is not a command (HTTP 400 \"Unknown command [head]\").", "Use | limit N.", "2026-12-17", "head-unknown-command"),
    "E_SORT_DIRECTION": ("error", "sort field desc|asc returns HTTP 400.", "Use | sort -field or | sort field.", "2026-12-17", "sort-direction-400"),
    "E_UNKNOWN_FUNCTION": ("error", "Not a PowerQuery function (HTTP 400 \"Unknown function\").", "Use a function listed in references/functions-reference.md.", "2026-12-17", "unknown-function-400"),
    "E_BACKTICK": ("error", "Backtick-quoted identifiers return HTTP 400 \"Don't understand [`]\".", "Write dotted field names bare.", "2026-12-17", "backtick-400"),
    "E_COLUMNS_STAR": ("error", "| columns * returns HTTP 400.", "Name the columns, or run a LOG query for every field.", "2026-12-17", "columns-star-rejected"),
    "E_UNION_POSITION": ("error", "union and join are only valid as the first command of a pipeline (HTTP 400 \"union can only be used as the first command\").",
                         "Start the pipeline with | union or | join. Inside a subquery, union first is valid.", "2026-12-17", "union-not-first-400"),
    "E_TRANSPOSE_POSITION": ("error", "transpose must be the last command.", "Move transpose to the end; trailing // comments are fine.", "2026-12-17", "transpose-not-last-400"),
    "E_COMPARE_POSITION": ("error", "compare must be the last command.", "Move compare to the end.", "2026-12-09", "compare-not-last-400"),
    "E_LET_DUPLICATE": ("error", "A field is defined in more than one let stage of the same pipeline (HTTP 400 \"duplicate definition\").",
                        "Use a new name and rename it in columns. The same name in separate union or join branches is valid.", "2026-12-17", "let-duplicate-400"),
    "E_HYPHEN_ARITH": ("error", "A hyphen without spaces next to a name the query used or defined earlier (total-min) returns HTTP 400 \"Identifier is ambiguous\".",
                       "Add spaces: total - min.", "2026-12-17", "hyphen-arith-ambiguous"),
    "W_HYPHEN_FIELD": ("warning", "Two field names joined by a hyphen without spaces (a.b-c.d), neither used earlier in the query, are read as one field name, which is null when no such field exists.",
                       "Add spaces to subtract: a.b - c.d.", "2026-12-17", "hyphen-raw-fields-one-name"),
    "E_NAMED_SUBQUERY": ("error", "A named subquery (let name = (... | group ...)) is not supported.",
                         "Inline the values, use a join, or split the panel.", "2026-07-29", ""),
    "E_FIRST_LAST_NO_SORT": ("error", "first() / last() need an earlier | sort (\"requires a previous sort command\").",
                             "Add | sort before the group, or use min_by / max_by.", "2026-10-05", "first-needs-sort"),
    "E_NOLIMIT_SUBQUERY": ("error", "| nolimit cannot be combined with a membership subquery.", "Drop nolimit or the subquery.", "2026-10-05", ""),
    "E_ANYCASE_EQ": ("error", "field =:anycase 'v' returns 0 rows on a populated structured field, without an error.",
                     "Use field in:anycase ('v').", "2026-12-17", "anycase-eq-zero-rows"),
    "W_EDR_FIELD": ("warning", "Field not populated on SentinelOne EDR telemetry.", "Use the EDR field named in the message.", "2026-10-05", "edr-dns-request-field"),
    "E_BACKSLASH_QUOTE": ("error", "A string literal never closes: a backslash escapes the character after it, so a literal ending in one backslash escapes its own closing quote (HTTP 400 \"Start quote with no matching end quote\").",
                          "Double every literal backslash: '\\\\appdata\\\\'.", "2026-12-17", "trailing-backslash-unterminated"),
    "W_LITERAL_BACKSLASH": ("warning", "A single backslash in a literal: the engine reads backslash as an escape (\\\\ is one backslash, a single one before another character is dropped), so the value that reaches the engine is not the path written.",
                            "Double every literal backslash ('\\\\appdata\\\\'), or use a raw string r'...'.", "2026-12-09", ""),
    "E_REGEX_BACKSLASH": ("error", "A single backslash before a letter, a digit or a regex operator is dropped by the string: \\d reaches the regex as d, \\b as b, \\+ as + and \\- inside [...] as a range, so the regex misses or over-matches without an error.",
                          "Double every regex backslash ('\\\\d', '\\\\+'), use a raw string r'\\d', or a backslash-free class ([0-9]).", "2026-12-17", "regex-single-backslash-overmatch"),
    "W_REGEX_BACKSLASH": ("warning", "A single backslash before a dot or other punctuation is dropped by the string, so \\. reaches the regex as . (any character) and the pattern can over-match; the result is often the same. \\/, \\: and \\- outside [...] are not flagged: the regex is the same.",
                          "Double it ('\\\\.') or use a class ([.]).", "2026-12-17", "regex-lone-dot-is-any-char"),
    "W_REGEX_DOT": ("warning", "An unescaped dot between two word characters in a matches pattern matches any character.",
                    "Write '\\\\.' unless any character is intended.", "2026-12-17", ""),
    "E_CONTRADICTION": ("error", "The initial filter ANDs one field to two different values: no event carries both, so the query returns 0 rows.",
                        "Use in (...) for either value, or a correlation rule for a sequence.", "2026-12-09", ""),
    "W_SEVERITY_FIELD": ("warning", "The alert, vulnerability, misconfiguration, asset and Identity streams have no plain severity field (it is severity_).",
                         "Use severity_id (numeric) or severity_.", "2026-06-14", ""),
    "W_CASE_LITERAL": ("warning", "Hash or IP literal in the query: indicators belong in a lookup or the IOC store, not a detection body.",
                       "Move indicators to a lookup table or the IOC store.", "2026-12-09", ""),
    "W_WRITE_COMMAND": ("warning", "A write command changes tenant state (savelookup writes a lookup table).",
                        "Keep read-only queries free of write commands.", "2026-11-01", ""),
    "I_PLACEHOLDER": ("info", "Template placeholder (<X> or an upper-case %X%): replace it before running.", "Substitute the real value.", "", ""),
    # rule-type checks
    "E_EVENTS_PIPE": ("error", "Single-event, correlation sub-query and First Seen bodies are one filter expression; pipes are not allowed.",
                      "Use a scheduled rule for pipelines.", "2026-12-09", ""),
    "E_SUBQUERY_TOO_LONG": ("error", "A correlation sub-query is at most 8192 characters.", "Shorten the sub-query or split it into two.", "2026-12-09", ""),
    "W_SUBQUERY_LEADING_NOT": ("warning", "A correlation sub-query that opens with ! is accepted and misbehaves.",
                               "Open with a positive predicate and put the negation after it.", "2026-12-09", ""),
    "E_SCHEDULED_NO_GROUP": ("error", "Pipe commands with no | group are rejected (\"must include a 'group' command\").",
                             "Add | group hits=count() by <entity>, or use a bare filter with no pipes.", "2026-12-09", ""),
    "W_SCHEDULED_BARE_FILTER": ("warning", "A bare-filter scheduled body is valid, but its threshold counts matching events and the alert carries no entity column.",
                                "Group by the entity if analysts need to pivot from the alert.", "2026-12-09", ""),
    "E_SCHEDULED_TIME_FN": ("error", "now(), querystart(), queryend() and queryspan() before the first group are rejected.",
                            "Move them after the first | group.", "2026-12-09", ""),
    "E_SCHEDULED_LOOKUP_TYPE": ("error", "A =:cidr or =:wildcard lookup before the first group is rejected.", "Move the lookup after the first | group.", "2026-12-09", ""),
    "E_TIMEBUCKET_SMALL": ("error", "timebucket under 30 seconds is rejected in a scheduled rule.", "Use timebucket('30s') or longer.", "2026-12-09", ""),
    "E_SCHEDULED_NOLIMIT": ("error", "nolimit is not allowed in a scheduled rule body.", "Remove | nolimit.", "2026-12-09", ""),
    "W_UNION_BRANCH_GROUP": ("warning", "A | group after | union sees only the columns the union branches output (only timestamp and message without a group or columns stage): a missing key gives HTTP 400 \"undefined field\".",
                             "End each branch with | columns or | group that outputs every key the later group uses.", "2026-12-17", "union-ungrouped-branch-undefined-field"),
    "W_JOIN_UNION_GROUP": ("warning", "When the query aggregates, every sub-query inside a join or union needs its own | group.", "Group each side.", "2026-12-09", ""),
    "W_NUMBER_CAST": ("warning", "A column first ingested as text stays text: sum/avg/max/min then return NaN and thresholds fail.",
                      "Wrap numeric fields: sum(number(x)).", "2026-12-09", ""),
    "W_POST_GROUP_QUOTED_NUMBER": ("warning", "After a group, a quoted number is not converted: on a numeric column | filter p = '8652' returned 0 rows and != kept every row. Before the first group the same comparison converts.",
                                   "Write the number unquoted: | filter p = 8652. Keep the quotes only when the column holds text.", "2026-12-17", "post-group-comparison-is-strict"),
    "W_AGG_QUOTED_NUMBER": ("warning", "Inside count(), a quoted number is not converted: on a numeric field count(pid = '8652') and count(pid > '0') returned 0 and count(pid != '8652') counted every row. in ('8652') converts, and so does the same comparison in the initial filter or a | filter before the first group.",
                            "Write the number unquoted: count(pid = 8652). Keep the quotes only when the field holds text.", "2026-12-17", "agg-quoted-number-zero"),
    "W_LET_QUOTED_NUMBER": ("warning", "A number computed by let is not converted: after let x = number(pid) (also len(), arithmetic or a number literal), | filter x > '0' returned 0 rows and x != '5' kept every row. A let that only copies a field (let p = pid) converts.",
                            "Write the number unquoted: | filter x > 0.", "2026-12-17", "let-computed-quoted-number"),
    "W_METERING_ROWS": ("warning", "Ingest-metering rows (tag='logVolume') share the dataSource.name and inflate counts.",
                        "Add tag != 'logVolume' to the initial filter.", "2026-12-09", ""),
    "W_GROUP_NO_ENTITY": ("warning", "Grouping by dataSource.name alone gives no entity: one alert for the whole source.",
                          "Group by a user, host, IP or hash column.", "2026-12-09", ""),
    "E_QUERY_TOO_LONG": ("error", "Scheduled query longer than 32768 characters.", "Shorten the query, or move long value lists into a lookup table.", "2026-12-09", ""),
    "E_SCHEDULED_UNSUPPORTED": ("error", "Leading | dataset / | datasource or | savelookup is not a scheduled-rule body.",
                                "Use a Hyperautomation watchdog.", "2026-12-09", ""),
    # performance (opt-in)
    "PERF_OR_CONTAINS": ("perf", "OR-chained contains on the same field.", "Use field contains ('a', 'b').", "2026-10-05", ""),
    "PERF_ARRAY_AGG_CAP": ("perf", "array_agg / array_agg_distinct with no element cap.", "Pass a limit: array_agg_distinct(field, 20).", "2026-10-05", ""),
    "PERF_FORMAT_BEFORE_GROUP": ("perf", "format() runs per row before | group.", "Format after group / limit.", "2026-10-05", ""),
    "PERF_ALL_FIELD_OR": ("perf", "All-field * contains / * matches inside an OR branch widens the whole scan.", "Name the field.", "2026-10-05", ""),
    "PERF_TOP_ENTITY": ("perf", "| top on an entity datasource loses pushdown and can stall.", "Use | group ... | sort -n | limit N.", "2026-10-05", ""),
    "PERF_REGEX_ALIAS": ("perf", "The regex operator is an undocumented alias.", "Use matches, or contains for literals.", "2026-10-05", ""),
    # Summary Service eligibility (opt-in, dashboards)
    "SUM_NO_GROUP": ("summary", "No | group: ungrouped queries cannot use Summary Service.", "Aggregate with | group if the panel should be pre-aggregated.", "2026-10-05", ""),
    "SUM_RAW_TIMESTAMP": ("summary", "Raw timestamp in the first group by blocks Summary Service.", "Bucket with timebucket(...).", "2026-10-05", ""),
    "SUM_SMALL_BUCKET": ("summary", "First timebucket finer than 30s blocks Summary Service.", "Use 30s or coarser.", "2026-10-05", ""),
    "SUM_TIME_FN": ("summary", "now() / query*() before or inside the first group blocks Summary Service.", "Move the time function after the first group.", "2026-10-05", ""),
    "SUM_PARSE_NO_FILTER": ("summary", "| parse before the first group with no selective initial filter blocks Summary Service.", "Add a selective initial filter before | parse.", "2026-10-05", ""),
    "SUM_JOIN": ("summary", "| join blocks Summary Service.", "Accept the slower panel, or precompute the joined side into a lookup table.", "2026-10-05", ""),
    "SUM_SUBQUERY": ("summary", "A membership subquery blocks Summary Service.", "Accept the slower panel, or precompute the list into a lookup table.", "2026-10-05", ""),
    "SUM_COMPARE": ("summary", "| compare blocks Summary Service.", "Accept the slower panel, or chart two windows side by side.", "2026-10-05", ""),
}

# name -> what to write instead
UNKNOWN_FUNCTIONS = {
    "round": "floor(x*10+0.5)/10", "count_distinct": "estimate_distinct(x)", "lowercase": "lower(x)", "uppercase": "upper(x)",
    "day_of_week": "strftime(ts, '%a')", "replace_all": "replace(x, regex, repl)", "contains_any": "f contains ('a', 'b')",
    "coalesce": "a ? a : b", "ifnull": "a ? a : b", "percentile": "p50(x) / p95(x) / p99(x)", "formatdate": "strftime(ts)",
    "formattime": "strftime(ts)", "floor_time": "timebucket(unit) in group by", "date_trunc": "timebucket(unit)",
    "date_format": "strftime(ts, pattern)", "bin": "timebucket('1h')", "substring": "substr(x, start[, len])",
    "net_incidr": "net_ipsubnet(ip, cidr)", "count_if": "count(predicate)", "countif": "count(predicate)",
}

EDR_FIELDS = [
    (re.compile(r"(?<![\w.])dns\.(?:request|response)\b"), "dns.request / dns.response are not populated on EDR telemetry: use event.dns.request / event.dns.response."),
    (re.compile(r"\bregistry\.valueName\b"), "registry.valueName is not populated on EDR telemetry: the value name is the last segment of registry.keyPath."),
    (re.compile(r"\btgt\.process\.image\.originalFileName\b"), "tgt.process.image.originalFileName is not populated on EDR process events: match tgt.process.name or tgt.process.displayName."),
    (re.compile(r"event\.category\s*=+\s*['\"]network['\"]", re.I), "EDR telemetry has no network category: use ip, dns or url."),
]

WRITE_COMMANDS = ("savelookup", "deletelookup", "appendlookup", "outputlookup", "writelookup", "savedataset")


def finding(rule: str, message: str | None = None, fix: str | None = None, severity: str | None = None) -> dict:
    sev, msg, fx, _ev, case = RULES[rule]
    return {"rule": rule, "severity": severity or sev, "message": message or msg, "fix": fx if fix is None else fix, "case": case}


# ---------------------------------------------------------------------------- text helpers
_LITERAL_RE = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", re.S)


def strip_strings(q: str) -> str:
    """Blank out quoted literals (keeping the quotes and the length) so structure checks ignore text inside strings."""
    return _LITERAL_RE.sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], q)


def _strip_templates(q: str) -> str:
    """Hyperautomation {{...}} values are substituted before the query runs: they are not PowerQuery syntax."""
    return re.sub(r"\{\{.*?\}\}", lambda m: " " * len(m.group()), q, flags=re.S)


def _scan(q: str, keep_strings: bool = False) -> tuple[str, list[tuple[int, int]]]:
    """One left-to-right pass: // comments outside quotes blanked, and quoted literals blanked
    (quotes and length kept) unless keep_strings. Returns the text and the literal spans that sit
    outside comments. A quote inside a comment opens no string, and // inside a string is text."""
    out: list[str] = []
    spans: list[tuple[int, int]] = []
    i, n = 0, len(q)
    while i < n:
        c = q[i]
        if c in "'\"":
            m = _LITERAL_RE.match(q, i)
            if m:
                lit = m.group(0)
                out.append(lit if keep_strings else lit[0] + " " * (len(lit) - 2) + lit[-1])
                spans.append((i, m.end()))
                i = m.end()
                continue
        elif c == "/" and q.startswith("//", i):
            j = q.find("\n", i)
            j = n if j == -1 else j
            out.append(" " * (j - i))
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out), spans


def _blank(q: str) -> str:
    """Literals and comments blanked."""
    return _scan(q)[0]


def _uncomment(q: str) -> str:
    """Comments blanked, literals kept."""
    return _scan(q, keep_strings=True)[0]


def _any_quoted_field(qt: str) -> bool:
    """A quoted literal in the field list of any(...) / all(...): any(a, 'b c') contains 'x'."""
    blank, spans = _scan(qt)
    starts = {a for a, _ in spans}
    for m in re.finditer(r"\b(?:any|all)\s*\(", blank, re.I):
        d, j = 1, m.end()
        lits = False
        while j < len(blank) and d:
            if blank[j] == "(":
                d += 1
            elif blank[j] == ")":
                d -= 1
            elif d == 1 and j in starts:
                lits = True
            j += 1
        if lits and re.match(r"\s*(?:!?=|==|contains|matches|starts_with|ends_with|in\b)", blank[j:], re.I):
            return True
    return False


_VALUE_BEFORE = re.compile(r"(?:[=<>]|\b(?:contains|matches|starts_with|ends_with|in)(?::\w+)?)\s*$", re.I)


def _quoted_indexed_name(qt: str) -> bool:
    """A quoted literal that is an indexed field name ('a[0].b') in field position. A literal
    after an operator ('x contains 'list[1]'') or inside parentheses (an in-list or a function
    argument) is a value and is not flagged."""
    blank, spans = _scan(qt)
    depth = [0] * (len(blank) + 1)
    d = 0
    for k, ch in enumerate(blank):
        depth[k] = d
        d += ch == "("
        d -= ch == ")" and d > 0
    for a, b in spans:
        if not re.fullmatch(r"[A-Za-z_][\w.]*\[\d+\][\w.]*", qt[a + 1:b - 1]):
            continue
        if depth[a] > 0 or _VALUE_BEFORE.search(blank[:a]):
            continue
        return True
    return False


def prepare(q: str) -> str:
    """Templates, literals and comments blanked, and || read as OR."""
    return _blank(_strip_templates(q)).replace("||", " OR ")


def split_initial(q: str) -> tuple[str, str]:
    """(initial filter, rest starting at the first unquoted pipe). || is the OR operator, not a pipe."""
    s = prepare(q)
    for i, ch in enumerate(s):
        if ch == "|" and s[i + 1:i + 2] != "|" and (i == 0 or s[i - 1] != "|"):
            return q[:i].strip(), q[i:]
    return q.strip(), ""


def _depth_mask(s: str) -> str:
    """Text at parenthesis depth 0 kept, everything inside parentheses blanked."""
    out, depth = [], 0
    for ch in s:
        if ch == "(":
            depth += 1
            out.append(" " if depth > 1 else "(")
        elif ch == ")":
            out.append(" " if depth > 1 else ")")
            depth = max(0, depth - 1)
        else:
            out.append(ch if depth == 0 else " ")
    return "".join(out)


def _stages(s: str) -> list[str]:
    """Split prepared text on depth-0 single pipes."""
    parts, cur, depth, i = [], [], 0, 0
    while i < len(s):
        ch = s[i]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        if ch == "|" and depth == 0:
            if s[i + 1:i + 2] == "|":
                cur.append("  ")
                i += 2
                continue
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


def _cmd(stage: str) -> str:
    words = stage.split()
    if not words:
        return ""
    w0 = words[0].lower()
    if w0 in ("left", "inner", "outer", "right", "full", "sql") and len(words) > 1:
        if words[1].lower() == "join" or (len(words) > 2 and words[2].lower() == "join"):
            return "join"
    return w0


def _paren_groups(s: str) -> list[tuple[int, int]]:
    """(start, end) of every depth-1 parenthesised group in s (contents, exclusive of the parens)."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(s):
        if ch == "(":
            depth += 1
            if depth == 1:
                start = i + 1
        elif ch == ")" and depth:
            depth -= 1
            if depth == 0:
                out.append((start, i))
    return out


def pipelines(s: str) -> list[list[str]]:
    """Every pipeline in prepared text: the top level, then each subquery (a parenthesised group that
    holds a depth-0 pipe, or a branch of a union / join), recursively. Each is a list of stages."""
    out: list[list[str]] = []

    def walk(text: str, top: bool):
        stages = _stages(text)
        out.append(stages)
        for st in stages:
            branchy = _cmd(st) in ("union", "join")
            for a, b in _paren_groups(st):
                inner = st[a:b]
                if branchy or "|" in _depth_mask(inner).replace("||", ""):
                    walk(inner, False)
                else:
                    # a filter group such as (a OR b) can still hold a subquery deeper down
                    for c, d in _paren_groups(inner):
                        if "|" in _depth_mask(inner[c:d]):
                            walk(inner[c:d], False)

    walk(s, True)
    return out


def _mask_subqueries(stage: str) -> str:
    """A stage with nested subqueries (groups that hold a pipe) blanked, so a filter check sees its own text only."""
    chars = list(stage)
    for a, b in _paren_groups(stage):
        if "|" in stage[a:b]:
            for k in range(a, b):
                chars[k] = " "
    return "".join(chars)


_NULL_OK_AFTER = ("limit", "group", "lookup")


def _filter_contexts(pl: list[str], early_only: bool = False) -> list[tuple[str, bool]]:
    """(text, is_initial) for the initial filter and every | filter stage of one pipeline.
    early_only stops at the first | limit, | group or | lookup (filters after them are evaluated
    on fewer rows, where == null is accepted)."""
    out = []
    if pl and _cmd(pl[0]) not in ("union", "join"):
        out.append((_mask_subqueries(pl[0]), True))
    for st in pl[1:]:
        if early_only and _cmd(st) in _NULL_OK_AFTER:
            break
        if _cmd(st) == "filter":
            out.append((_mask_subqueries(st.strip()[len("filter"):]), False))
    return out


def _lookup_names(pl: list[str]) -> set[str]:
    names: set[str] = set()
    for st in pl[1:]:
        if _cmd(st) == "lookup":
            head = re.split(r"\bfrom\b", st.strip()[len("lookup"):], maxsplit=1)[0]
            names |= set(re.findall(r"([A-Za-z_][\w.]*)\s*=(?!=)", head))
    return names


# ---------------------------------------------------------------------------- backslash helpers
_REGEX_OP_RE = re.compile(r"\b(?:matches|regex)\s*(?::\w+)?\s*", re.I)
_LIT_LIST_RE = re.compile(r"\(\s*(?:[rR]?(?:'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")\s*,?\s*)+\)?", re.S)


def _is_raw(q: str, start: int) -> bool:
    """True when the literal at start carries an r prefix (r'...'), which is not an escape context."""
    return start > 0 and q[start - 1] in "rR" and (start < 2 or not (q[start - 2].isalnum() or q[start - 2] in "_."))


def _unterminated_quote(q: str) -> bool:
    """A literal that never closes because a backslash escapes its closing quote.

    Comments are skipped, and the open literal must contain a backslash before a
    quote of its kind, so an apostrophe in prose or a comment is not reported."""
    quote, start, i = None, 0, 0
    while i < len(q):
        ch = q[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch == "/" and q[i + 1:i + 2] == "/":
            nl = q.find("\n", i)
            i = len(q) if nl < 0 else nl
            continue
        elif ch in "'\"":
            quote, start = ch, i
        i += 1
    return quote is not None and ("\\" + quote) in q[start + 1:]


def _regex_literal_spans(q: str) -> list[tuple[int, int]]:
    out = []
    for m in _REGEX_OP_RE.finditer(q):
        rest = q[m.end():]
        lst = _LIT_LIST_RE.match(rest)
        if lst:
            out += [(m.end() + x.start(), m.end() + x.end()) for x in _LITERAL_RE.finditer(lst.group())]
            continue
        one = re.match(r"[rR]?", rest)
        lit = _LITERAL_RE.match(rest, one.end())
        if lit:
            out.append((m.end() + lit.start(), m.end() + lit.end()))
    return out


def _single_backslash(body: str, regex: bool = False) -> bool:
    i = 0
    while i < len(body):
        if body[i] == "\\":
            if i + 1 < len(body) and body[i + 1] in "\\'\"":
                i += 2
                continue
            if not regex or i + 1 >= len(body):
                return True
        i += 1
    return False


_RX_OPERATORS = set("+*?()[]{}|^$")
_RX_SAME = set("/:")


def _dropped_backslash(body: str) -> str | None:
    """How bad the backslashes the string drops are in a regex literal: "error" when the regex
    changes (a letter or digit, an operator, - inside [...], a trailing backslash), "warning" for
    a dot or other punctuation, None when none is dropped or the regex is the same (\\/, \\:, - outside [...])."""
    decoded = []  # (char, dropped); a doubled backslash decodes to one kept backslash
    i = 0
    while i < len(body):
        c = body[i]
        if c == "\\":
            if i + 1 >= len(body):
                return "error"
            n = body[i + 1]
            decoded.append((n, n not in "\\'\""))
            i += 2
            continue
        decoded.append((c, False))
        i += 1
    worst = None
    in_class = False
    j = 0
    while j < len(decoded):
        c, dropped = decoded[j]
        if c == "\\" and not dropped:
            j += 2
            continue
        if dropped:
            if c.isalnum() or c in _RX_OPERATORS or (c == "-" and in_class):
                return "error"
            if not (c in _RX_SAME or c == "-"):
                worst = "warning"
        if c == "[" and not in_class:
            in_class = True
        elif c == "]" and in_class:
            in_class = False
        j += 1
    return worst


# ---------------------------------------------------------------------------- other helpers
_EQ_PIN_RE = re.compile(r"(?<![\w.])([A-Za-z_][\w.]*)\s*==?\s*('[^']*'|\"[^\"]*\"|-?\d+(?:\.\d+)?(?![\w.]))")


def _negated_before(s: str, i: int) -> bool:
    """True when the text before position i ends in ! or the word not (spaces skipped)."""
    j = i - 1
    while j >= 0 and s[j].isspace():
        j -= 1
    if j < 0:
        return False
    if s[j] == "!":
        return True
    return bool(re.search(r"(?:^|[^\w])not$", s[max(0, j - 3):j + 1], re.I))


def _contradiction(q: str) -> tuple[str, str, str] | None:
    initial = split_initial(q)[0]
    blank = _blank(initial)
    if re.search(r"\bor\b|\|\|", blank, re.I):
        return None
    masked = list(blank)
    for m in re.finditer(r"(?:!|\bnot\b)\s*\(", blank, re.I):
        depth, j = 0, m.end() - 1
        while j < len(blank):
            depth += blank[j] == "("
            depth -= blank[j] == ")"
            masked[j] = " "
            if depth == 0:
                break
            j += 1
    masked_s = _depth_mask("".join(masked))
    pins: dict[str, dict[str, str]] = {}
    for m in _EQ_PIN_RE.finditer(masked_s):
        if _negated_before(masked_s, m.start()) or masked_s[m.start() - 1:m.start()] in (".", "!"):
            continue
        raw = initial[m.start(2):m.end(2)]
        val = raw[1:-1] if raw[:1] in "'\"" else raw
        key = str(float(val)) if re.fullmatch(r"-?\d+(?:\.\d+)?", val) else val
        pins.setdefault(m.group(1), {}).setdefault(key, raw)
    for fld, vals in pins.items():
        if len(vals) > 1:
            a, b = list(vals.values())[:2]
            return fld, a, b
    return None


def _pins_non_metering_host(q: str) -> bool:
    initial = split_initial(q)[0]
    top = _depth_mask(re.sub(r"'[^']*'|\"[^\"]*\"", "''", initial))
    if re.search(r"\bor\b|\|\|", top, re.I) or re.search(r"!\s*\(?\s*serverHost\b", initial):
        return False
    values = re.findall(r"\bserverHost\s*(?:==?\s*(['\"])(.*?)\1|in(?::anycase)?\s*\(([^)]*)\))", initial)
    hosts: list[str] = []
    for _, eq, lst in values:
        hosts += [eq] if eq else re.findall(r"['\"]([^'\"]*)['\"]", lst)
    return bool(hosts) and METERING_HOST not in [h.lower() for h in hosts]


_LET_NUMBER = re.compile(r"-?\d+(?:\.\d+)?")
_LET_NUMERIC_CALL = re.compile(r"(?:number|len)\s*\(", re.I)
_LET_ARITH = re.compile(r"[-+*/%]\s*-?\d|\d\s*[-+*/%]")


def _let_numeric(rhs: str) -> bool:
    """A let right-hand side that yields a number: a literal, number()/len(), or arithmetic with a digit."""
    return bool(_LET_NUMBER.fullmatch(rhs) or _LET_NUMERIC_CALL.match(rhs) or _LET_ARITH.search(rhs))


def _numeric_lets(blank: str) -> set[str]:
    """Names a | let stage sets to a computed number: a number literal, number(), len(), or
    arithmetic with a number. A plain field copy is left out: SDL converts a quoted number for it."""
    names = set()
    for m in re.finditer(r"\|\s*let\s+([^|]*)", blank, re.I):
        depth, start, body = 0, 0, m.group(1)
        parts = []
        for i, ch in enumerate(body):
            depth += (ch == "(") - (ch == ")")
            if ch == "," and depth == 0:
                parts.append(body[start:i])
                start = i + 1
        parts.append(body[start:])
        for part in parts:
            a = re.match(r"\s*([A-Za-z_][\w.]*)\s*=(?!=)\s*(.*?)\s*$", part, re.S)
            if a and _let_numeric(a.group(2)):
                names.add(a.group(1))
    return names


def _quoted_numbers(qt: str) -> tuple[bool, bool, bool]:
    """(inside count(), in a | filter after a group, in a | filter on a number computed by let):
    a quoted number compared where SDL does not convert it. qt is the query with templates blanked."""
    blank = _blank(qt)
    gm = re.search(r"\|\s*group\b", blank, re.I)
    agg = post = let = False
    for m in _LITERAL_RE.finditer(qt):
        if blank[m.start()] != m.group()[0] or not re.fullmatch(r"-?\d+(?:\.\d+)?", m.group()[1:-1]):
            continue
        pre = blank[:m.start()]
        if not re.search(r"(?:==?|!=|<=?|>=?)\s*$", pre):
            continue
        calls = list(re.finditer(r"\bcount\s*\(", pre, re.I))
        if calls:
            depth = 1
            for ch in pre[calls[-1].end():]:
                depth += (ch == "(") - (ch == ")")
                if depth == 0:
                    break
            if depth > 0:
                agg = True
                continue
        flat = pre.replace("||", "  ")
        if not re.match(r"\s*filter\b", flat[flat.rfind("|") + 1:], re.I):
            continue
        if gm and m.start() > gm.start():
            post = True
            continue
        name = re.search(r"([A-Za-z_][\w.]*)\s*(?:==?|!=|<=?|>=?)\s*$", pre)
        if name and name.group(1) in _numeric_lets(pre):
            let = True
    return agg, post, let


def _branch_output(branch: str) -> set[str]:
    """Columns a union branch hands on: its last group (keys and aliases) or columns stage, plus later
    let names; with neither, only timestamp and message (the default projection)."""
    out = {"timestamp", "message"}
    for st in _stages(branch)[1:]:
        c = _cmd(st)
        body = st.strip()[len(c):]
        if c in ("group", "columns"):
            out = set()
            for part in re.split(r",|\bby\b", body):
                part = part.strip()
                m = re.match(r"([A-Za-z_][\w.]*)\s*=(?!=)", part)
                if m:
                    out.add(m.group(1))
                elif re.fullmatch(r"[A-Za-z_][\w.]*", part):
                    out.add(part)
        elif c == "let":
            out |= set(_let_names(st))
    return out


def _let_names(stage: str) -> list[str]:
    body = stage.strip()[len("let"):]
    depth, part, parts = 0, "", []
    for ch in body:
        depth += ch == "("
        depth -= ch == ")"
        if ch == "," and depth == 0:
            parts.append(part)
            part = ""
        else:
            part += ch
    parts.append(part)
    return [m.group(1) for p in parts for m in [re.match(r"\s*([A-Za-z_][\w.]*)\s*=(?!=)", p)] if m]


_NEG_OP = r"(?:==?(?!=)|=:|\bin\b|\bin:|\bcontains\b|\bmatches\b|\bstarts_with\b|\bends_with\b)"
_BARE_BANG_OP = re.compile(r"(?<![!=<>\w])!\s*([A-Za-z_][\w.]*)\s*" + _NEG_OP, re.I)
_BARE_BANG = re.compile(r"(?<![!=<>\w.])!\s*(?![=(\s])([A-Za-z_][\w.]*)(?![\w.]*\s*\()(?!\s*" + _NEG_OP + r")", re.I)


# ---------------------------------------------------------------------------- the linter
# %X% is a template placeholder only in its upper-case form. Windows environment variables (%TEMP%, %SystemRoot%)
# and two-character hex escapes (%C0%) are literal text that detections match on, so they are not flagged.
WINDOWS_ENV_VARS = frozenset({
    "TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMW6432", "COMMONPROGRAMFILES",
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PUBLIC", "USERPROFILE", "ALLUSERSPROFILE", "HOMEDRIVE",
    "HOMEPATH", "USERDNSDOMAIN", "LOGONSERVER", "PATHEXT", "PSMODULEPATH", "ONEDRIVE", "DRIVERDATA"})


def _has_placeholder(text: str) -> bool:
    if re.search(r"<[A-Za-z][A-Za-z0-9_]*>", text):
        return True
    for m in re.finditer(r"%([A-Za-z][A-Za-z0-9_]*)%", text):
        name = m.group(1)
        if name == name.upper() and name not in WINDOWS_ENV_VARS and not re.fullmatch(r"[A-F][0-9A-F]", name):
            return True
    return False


def lint(q: str, rule_type: str | None = None, extra: tuple[str, ...] = ()) -> list[dict]:
    """Lint one PowerQuery. Returns findings (dicts: rule, severity, message, fix, case) of severity error,
    warning and info; add "perf" and/or "summary" to extra for the opt-in tiers."""
    f: list[dict] = []
    add = f.append
    q = q or ""
    s = prepare(q)
    t = s.strip()
    pls = pipelines(s)
    top = pls[0]
    initial = top[0]

    if _quoted_indexed_name(_strip_templates(q)):
        add(finding("E_INDEXED_ARRAY_QUOTED"))
    if _any_quoted_field(_strip_templates(q)):
        add(finding("E_ANY_QUOTED_FIELD"))
    if t == "*" or (t.startswith("*") and not re.match(r"\*\s*(contains|matches)\b", t)):
        add(finding("E_BARE_STAR"))
    elif t.startswith("*"):
        add(finding("W_ALL_FIELD_SEARCH"))

    # filter-context rules, per pipeline
    null_hit = neg_hit = False
    bare_field_hit = dot_quote_warn = anycase_hit = False
    for pl in pls:
        lookups = _lookup_names(pl)
        joined = bool(pl) and _cmd(pl[0] if pl[0].strip() else (pl[1] if len(pl) > 1 else "")) == "join"
        for text, _ in _filter_contexts(pl, early_only=True):
            for m in re.finditer(r"(?<![\w.])([A-Za-z_][\w.]*)\s*(?<![!<>=])==?\s*null\b", text):
                if m.group(1) in lookups or joined:
                    continue
                null_hit = True
        for text, is_initial in _filter_contexts(pl):
            if _BARE_BANG_OP.search(text):
                neg_hit = True
            if is_initial:
                if _BARE_BANG.search(_depth_mask(text)):
                    neg_hit = True
            elif re.fullmatch(r"\s*!\s*[A-Za-z_][\w.]*\s*", text):
                neg_hit = True
            elif re.fullmatch(r"\s*[A-Za-z_][\w.]*\s*", text):
                bare_field_hit = True
            if re.search(r"[\w\]]\.\"", text):
                dot_quote_warn = True
            if re.search(r"=:anycase\b", text, re.I):
                anycase_hit = True
    if null_hit:
        add(finding("E_NULL_EQ"))
    if neg_hit:
        add(finding("E_BARE_NEGATION"))
    if bare_field_hit:
        add(finding("W_FILTER_BARE_FIELD"))
    if anycase_hit:
        add(finding("E_ANYCASE_EQ"))

    if (re.search(r"[\w.\]]\s+not\s+in\s*\(", s, re.I) or re.search(r"\bnot\s+contains\b", s, re.I)
            or re.search(r"\bnot\s+[\w.]+\s*(==?|!=|in\b|in:|contains\b|matches\b|starts_with\b|ends_with\b)", s, re.I)):
        add(finding("E_NOT_IN"))
    if re.search(r"\b(ContainsCIS|StartsWithCIS|EndsWithCIS|RegExp)\b|\bIn\s+(Contains|AnyCase)\b", s):
        add(finding("E_QUERYLANG_1_OPERATOR"))
    elif re.search(r"[\w.\]]\s+In\s*\(", s):
        add(finding("W_QUERYLANG_1_OPERATOR"))
    if re.search(r"\bcount\s*\(\s*!?\(?\s*[\w.]+\s*=\s*\*", s):
        add(finding("E_COUNT_PRESENCE"))
    if re.search(r"!=\s*\*", s):
        add(finding("E_NOT_STAR"))
    if rule_type in RULE_TYPES and re.search(r"(?<![\w'\"])#[A-Za-z]\w*", s):
        add(finding("E_SHORTCUT_FIELD"))
    if re.search(r"(?<![\w.])[A-Za-z_][\w.]*\[\d+\]", s) and not any(x["rule"] == "E_INDEXED_ARRAY_QUOTED" for x in f):
        add(finding("E_INDEXED_ARRAY"))
    if re.search(r"[\w.\]]\[\s*['\"]", s):
        add(finding("E_BRACKET_KEY"))
    stage_dot_quote = any(_cmd(st) in ("columns", "group", "let") and re.search(r"[\w\]]\.\"", st) for pl in pls for st in pl[1:])
    if stage_dot_quote:
        add(finding("E_DOT_QUOTE"))
    elif dot_quote_warn:
        add(finding("W_DOT_QUOTE"))
    if re.search(r"\|\s*head\b", s):
        add(finding("E_HEAD"))
    if re.search(r"\|\s*sort\s+-?[\w.\"']+\s+(asc|desc)\b", s, re.I):
        add(finding("E_SORT_DIRECTION"))
    for fn, fix in UNKNOWN_FUNCTIONS.items():
        if re.search(rf"(?<![\w.]){fn}\s*\(", s, re.I):
            add(finding("E_UNKNOWN_FUNCTION", f"{fn}() is not a PowerQuery function (HTTP 400 \"Unknown function\").", f"Use {fix}."))
    if re.search(r"\bcount\s*\(\s*distinct\b", s, re.I):
        add(finding("E_UNKNOWN_FUNCTION", "count(distinct x) is a parse error.", "Use estimate_distinct(x)."))
    if re.search(r"\bsum\s*\(\s*if\s*\(", s, re.I):
        add(finding("E_UNKNOWN_FUNCTION", "sum(if(...)) is not valid: if() is not a function.", "Use count(predicate)."))
    if re.search(r"`[\w.]+`\s*(?:==?|!=|<|>|\bcontains\b|\bmatches\b|\bin\b|,|\))|"
                 r"(?:\b(?:by|columns|sort|let|filter)\s+-?|[=,(]\s*)`[\w.]+`", s, re.I):
        add(finding("E_BACKTICK"))
    if re.search(r"\|\s*columns\s+\*", s):
        add(finding("E_COLUMNS_STAR"))
    for rx, why in EDR_FIELDS:
        if rx.search(s if "'" not in rx.pattern else _uncomment(_strip_templates(q))):
            add(finding("W_EDR_FIELD", why))
    for m in re.finditer(r"\|\s*(" + "|".join(WRITE_COMMANDS) + r")\b", s, re.I):
        add(finding("W_WRITE_COMMAND", f"| {m.group(1).lower()} writes to the tenant."))
        break
    if _has_placeholder(_uncomment(q)):
        add(finding("I_PLACEHOLDER"))

    # stage rules, per pipeline
    pos_hit = transpose_hit = compare_hit = False
    dup: set[str] = set()
    first_last = nolimit_sub = False
    for pl in pls:
        stages = [p for p in pl]
        lets: dict[str, int] = {}
        for i, p in enumerate(stages):
            cmd = _cmd(p)
            if i >= 1 and cmd in ("union", "join") and not (i == 1 and stages[0].strip() == ""):
                pos_hit = True
            rest = [x for x in stages[i + 1:] if x.strip()]
            if cmd in ("transpose", "compare") and rest and _cmd(rest[0]) != cmd:
                if cmd == "transpose":
                    transpose_hit = True
                else:
                    compare_hit = True
            if cmd == "let":
                for nm in _let_names(p):
                    lets[nm] = lets.get(nm, 0) + 1
            if cmd == "group" and re.search(r"\b(?:first|last)\s*\(", p, re.I):
                if not any(_cmd(prev) == "sort" for prev in stages[1:i]):
                    first_last = True
        dup |= {n for n, c in lets.items() if c > 1}
        if any(_cmd(x) == "nolimit" for x in pl[1:]) and re.search(r"\bin\s*\([^)]*\|", s, re.I | re.S):
            nolimit_sub = True
    if pos_hit:
        add(finding("E_UNION_POSITION"))
    t_cmds = [_cmd(x) for x in top]
    if len(top) > 2 and not top[0].strip() and t_cmds[1] == "union" and "group" in t_cmds[2:]:
        gstage = top[t_cmds.index("group", 2)]
        by = re.search(r"\bby\b(.*)$", gstage, re.S)
        keys = set()
        for t in (by.group(1).split(",") if by else []):
            t = t.split("=")[-1].strip()
            if re.fullmatch(r"[A-Za-z_][\w.]*", t):
                keys.add(t)
        branches = [top[1][a:b] for a, b in _paren_groups(top[1]) if top[1][a:b].strip()]
        if keys and any(not keys <= _branch_output(br) for br in branches):
            add(finding("W_UNION_BRANCH_GROUP"))
    if transpose_hit:
        add(finding("E_TRANSPOSE_POSITION"))
    if compare_hit:
        add(finding("E_COMPARE_POSITION"))
    for name in sorted(dup):
        add(finding("E_LET_DUPLICATE", f"'{name}' is defined in more than one let stage of the same pipeline (HTTP 400 \"duplicate definition of field\")."))
    if first_last:
        add(finding("E_FIRST_LAST_NO_SORT"))
    if nolimit_sub:
        add(finding("E_NOLIMIT_SUBQUERY"))
    hy_err = hy_warn = False
    for pl in pls:
        seen = pl[0]
        for st in pl[1:]:
            body = re.sub(r"<[\w.-]+>", " ", st)
            if _cmd(st) in ("let", "group", "columns"):
                for m in re.finditer(r"(?<![\w.\\])([A-Za-z_][\w.]*)-([A-Za-z_][\w.]*)", body):
                    prefix = seen + " " + body[:m.start()]
                    if any(re.search(r"(?<![\w.-])" + re.escape(part) + r"(?![\w.(-])", prefix) for part in m.groups()):
                        hy_err = True
                    elif "." in m.group(1) and "." in m.group(2):
                        hy_warn = True
            seen += " " + body
    if hy_err:
        add(finding("E_HYPHEN_ARITH"))
    elif hy_warn:
        add(finding("W_HYPHEN_FIELD"))
    if re.search(r"\blet\s+\w+\s*=\s*\([^)]*\|\s*group\b", s, re.I | re.S):
        add(finding("E_NAMED_SUBQUERY"))

    # backslashes (original text: they live inside literals)
    qt = _strip_templates(q)
    if _unterminated_quote(qt):
        add(finding("E_BACKSLASH_QUOTE"))
    rx_spans = _regex_literal_spans(qt)
    rx_starts = {a for a, _ in rx_spans}
    plain_single = rx_dot = False
    rx_dropped = None
    for start, end in _scan(qt)[1]:
        if _is_raw(qt, start):
            continue
        body = qt[start + 1:end - 1]
        if start in rx_starts:
            level = _dropped_backslash(body)
            if level == "error" or (level and not rx_dropped):
                rx_dropped = level
            if re.search(r"(?<=\w)(?<!\\)\.(?=\w)", body):
                rx_dot = True
        elif _single_backslash(body):
            plain_single = True
    if plain_single:
        add(finding("W_LITERAL_BACKSLASH"))
    if rx_dropped == "error":
        add(finding("E_REGEX_BACKSLASH"))
    elif rx_dropped == "warning":
        add(finding("W_REGEX_BACKSLASH"))
    elif rx_dot:
        add(finding("W_REGEX_DOT"))

    contra = _contradiction(q)
    if contra:
        fld, a, b = contra
        add(finding("E_CONTRADICTION", f"The initial filter ANDs {fld} = {a} and {fld} = {b}: no event carries both values, so the query returns 0 rows."))
    if re.search(r"dataSource\.name\s*==?\s*['\"](alert|vulnerability|misconfiguration|asset|Identity)['\"]", q) and re.search(r"(?<![\w.])severity\s*(==?|!=|in\b)", s):
        add(finding("W_SEVERITY_FIELD"))
    if re.search(r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b", q) or re.search(r"'\d{1,3}(?:\.\d{1,3}){3}'", q):
        add(finding("W_CASE_LITERAL"))
    agg_q, post_q, let_q = _quoted_numbers(qt)
    if agg_q:
        add(finding("W_AGG_QUOTED_NUMBER"))
    if post_q:
        add(finding("W_POST_GROUP_QUOTED_NUMBER"))
    if let_q:
        add(finding("W_LET_QUOTED_NUMBER"))

    f += _rule_type_checks(q, s, t, top, rule_type)
    if "perf" in extra:
        f += perf(q, s, top)
    if "summary" in extra:
        f += summary(q, s, top)
    return f


def lint_query(q: str, rule_type: str | None = None, extra: tuple[str, ...] = ()) -> list[dict]:
    """Alias of lint(), for callers written against the detection-lab name."""
    return lint(q, rule_type, extra)


def _rule_type_checks(q: str, s: str, t: str, segs: list[str], rt: str | None) -> list[dict]:
    f: list[dict] = []
    add = f.append
    if rt in REALTIME:
        if "|" in s.replace("||", ""):
            add(finding("E_EVENTS_PIPE"))
        if rt == "correlation" and len(q) > FACTS["correlation_subquery_max_chars"]:
            add(finding("E_SUBQUERY_TOO_LONG"))
    if rt == "correlation" and re.match(r"\s*!", t):
        add(finding("W_SUBQUERY_LEADING_NOT"))
    if rt != "scheduled":
        return f
    gm = re.search(r"\|\s*group\b", s)
    if len(segs) > 1 and not gm:
        add(finding("E_SCHEDULED_NO_GROUP"))
    elif len(segs) == 1:
        add(finding("W_SCHEDULED_BARE_FILTER"))
    pre = s[:gm.start()] if gm else s
    if re.search(r"\b(now|querystart|queryend|queryspan)\s*\(", pre):
        add(finding("E_SCHEDULED_TIME_FN"))
    if re.search(r"=:\s*(cidr|wildcard)\b", pre, re.I):
        add(finding("E_SCHEDULED_LOOKUP_TYPE"))
    for m in re.finditer(r"timebucket\s*\(\s*['\"]?(\d+)\s*s(?:ec(?:ond)?s?)?['\"]?\s*\)", q, re.I):
        if int(m.group(1)) < 30:
            add(finding("E_TIMEBUCKET_SMALL"))
            break
    if re.search(r"\|\s*nolimit\b", s):
        add(finding("E_SCHEDULED_NOLIMIT"))
    if re.search(r"\|\s*(join|union)\b", s) and len(re.findall(r"\bgroup\b", s)) < 2:
        add(finding("W_JOIN_UNION_GROUP"))
    pipes = s.split("|", 1)[1] if "|" in s else ""
    derived = set(re.findall(r"(?:^|[\s,|])([A-Za-z_]\w*)\s*=(?!=)", pipes))
    raw_args = [m for m in re.findall(r"\b(?:sum|avg|max|min)\s*\(\s*(?!number\s*\()([A-Za-z_][\w.:]*)\s*\)", s)
                if m not in derived and m not in ("timestamp", "sca:ingestTime")]
    if raw_args:
        add(finding("W_NUMBER_CAST"))
    if "logVolume" not in q and not _pins_non_metering_host(q):
        add(finding("W_METERING_ROWS"))
    g = re.search(r"\|\s*group\b[^|]*\bby\b([^|]*)", s)
    if g and [x.strip() for x in g.group(1).split(",") if x.strip()] == ["dataSource.name"]:
        add(finding("W_GROUP_NO_ENTITY"))
    if len(q) > FACTS["scheduled_max_query_length"]:
        add(finding("E_QUERY_TOO_LONG"))
    if re.match(r"\|?\s*(dataset|datasource)\b", t) or re.search(r"\|\s*savelookup\b", s):
        add(finding("E_SCHEDULED_UNSUPPORTED"))
    return f


def perf(q: str, s: str | None = None, top: list[str] | None = None) -> list[dict]:
    s = prepare(q) if s is None else s
    stages = _stages(s) if top is None else top
    cmds = [x.strip() for x in stages[1:]]
    f: list[dict] = []
    bare = re.sub(r"'[^']*'|\"[^\"]*\"", "''", s)
    if re.search(r"(?<![\w.])([A-Za-z_][\w.]*)\s+contains((?::matchcase|:anycase)?)\s+''\s+(?:or|\|\|)\s+\1\s+contains\2\s+''", bare, re.I):
        f.append(finding("PERF_OR_CONTAINS"))
    for m in re.finditer(r"\b(array_agg(?:_distinct)?)\s*\(([^()]*)\)", s, re.I):
        if len([a for a in m.group(2).split(",") if a.strip()]) == 1:
            f.append(finding("PERF_ARRAY_AGG_CAP"))
            break
    groups = [i for i, c in enumerate(cmds) if _cmd(c) == "group"]
    if groups and any(re.search(r"\bformat\s*\(", c, re.I) for c in cmds[:groups[-1]]):
        f.append(finding("PERF_FORMAT_BEFORE_GROUP"))
    if re.search(r"(?:\bor\b|\|\|)\s*\*\s*(?:contains|matches)\b|\*\s*(?:contains|matches)\s+''\s*(?:\bor\b|\|\|)", bare, re.I):
        f.append(finding("PERF_ALL_FIELD_OR"))
    if cmds and re.match(r"^datasource\s+(?:assets|alerts|vulnerabilities|misconfigurations)\b", cmds[0], re.I):
        if any(_cmd(c) == "top" for c in cmds[1:]):
            f.append(finding("PERF_TOP_ENTITY"))
    if re.search(r"(?<![\w.])[A-Za-z_][\w.]*\s+regex\s+''", bare, re.I):
        f.append(finding("PERF_REGEX_ALIAS"))
    return f


_SMALL_BUCKET_RE = re.compile(r"\btimebucket\s*\([^)]*'(?:(\d+)\s*([smhd])|[^']*)'", re.I)


def summary(q: str, s: str | None = None, top: list[str] | None = None) -> list[dict]:
    s = prepare(q) if s is None else s
    stages = _stages(s) if top is None else top
    head = stages[0].strip()
    cmds = [x.strip() for x in stages[1:]]
    f: list[dict] = []
    groups = [i for i, c in enumerate(cmds) if _cmd(c) == "group"]
    if not groups:
        return [finding("SUM_NO_GROUP")]
    gi = groups[0]
    first_group = cmds[gi]
    by = re.search(r"\bby\b(.*)$", first_group, re.I | re.S)
    if by and re.search(r"(?<![\w.])timestamp(?![\w.])", re.sub(r"\btimebucket\s*\([^)]*\)", "", by.group(1), flags=re.I), re.I):
        f.append(finding("SUM_RAW_TIMESTAMP"))
    raw = _stages(_uncomment(_strip_templates(q)))
    raw_first_group = raw[1 + gi] if 1 + gi < len(raw) else ""
    for m in _SMALL_BUCKET_RE.finditer(raw_first_group):
        if m.group(1) and m.group(2) and m.group(2).lower() == "s" and int(m.group(1)) < 30:
            f.append(finding("SUM_SMALL_BUCKET"))
            break
    if any(re.search(r"\b(?:now|querystart|queryend|queryspan)\s*\(", x, re.I) for x in [head] + cmds[:gi + 1]):
        f.append(finding("SUM_TIME_FN"))
    if not head and any(_cmd(c) == "parse" for c in cmds[:gi]):
        f.append(finding("SUM_PARSE_NO_FILTER"))
    if any(_cmd(c) == "join" for c in cmds) or _cmd(head) == "join":
        f.append(finding("SUM_JOIN"))
    if re.search(r"\bin\s*\([^)]*\|", s, re.I | re.S):
        f.append(finding("SUM_SUBQUERY"))
    if any(_cmd(c) == "compare" for c in cmds):
        f.append(finding("SUM_COMPARE"))
    return f


# ---------------------------------------------------------------------------- CLI
def catalogue() -> list[dict]:
    return [{"rule": k, "severity": v[0], "message": v[1], "fix": v[2], "evidence": v[3], "case": v[4]} for k, v in RULES.items()]


def _summary(fs: list[dict]) -> dict:
    errors = sum(1 for x in fs if x["severity"] == "error")
    return {"errors": errors, "warnings": sum(1 for x in fs if x["severity"] == "warning"), "findings": fs}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--query")
    ap.add_argument("--file")
    ap.add_argument("--jsonl", help="one JSON object per line; lint the value of --field")
    ap.add_argument("--field", default="query")
    ap.add_argument("--type", choices=RULE_TYPES)
    ap.add_argument("--perf", action="store_true", help="add the performance tier")
    ap.add_argument("--summary", action="store_true", help="add the Summary Service tier (dashboards)")
    ap.add_argument("--rules", action="store_true", help="print the rule catalogue")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    if a.rules:
        print(json.dumps(catalogue(), indent=2))
        return 0
    extra = tuple(x for x, on in (("perf", a.perf), ("summary", a.summary)) if on)
    if a.jsonl:
        total = 0
        with open(a.jsonl, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                q = json.loads(line).get(a.field) or ""
                fs = lint(q, a.type, extra)
                total += any(x["severity"] == "error" for x in fs)
                print(json.dumps({"line": n, **_summary(fs)}))
        return 1 if total else 0
    if a.query is not None:
        q = a.query
    elif a.file:
        with open(a.file, encoding="utf-8") as fh:
            q = fh.read()
    else:
        ap.error("give --query, --file, --jsonl or --rules")
    out = _summary(lint(q, a.type, extra))
    print(json.dumps(out, indent=2))
    return 1 if out["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
