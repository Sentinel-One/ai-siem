#!/usr/bin/env python3
"""panel_safety_check.py: scan an SDL dashboard JSON for known-bad panel
patterns before deploy.

Run this before every put_file. It catches issues the SDL API will accept and
the renderer will silently fail on (or which produce HTTP 500 from PowerQuery).
Each rule traces back to a row in SKILL.md / references/lessons-learned.md.

Usage:
    python3 panel_safety_check.py path/to/dashboard.json
    python3 panel_safety_check.py dashboard.json --warn-only

Exit status:
    0  no issues
    1  one or more rule violations found
    2  could not parse the dashboard JSON

Rules implemented (each rule has an ID; --ignore lets you suppress one):

    L01  Every panel must have explicit x, y, w, h in `layout`.
    Q01  graphStyle: "area" with a `query:` field (use stacked_bar/line, or use plots:).
    M01  Markdown panel uses `content:` instead of `markdown:`.
    P01  Anything after `| transpose` (transpose must be terminal).
    P02  Hyphenated arithmetic: `total-min`, `max-min` without spaces, in `let`,
         `group`, and `columns` expressions (string literals are ignored).
    P03  Aggregate function `count_if(...)` or `countif(...)`.
    P04  `sum(if(predicate, value, 0))` or other `sum(if(...))` aggregate.
    P05  Mid-pipeline `| union (subquery)`. union-FIRST queries are allowed.
    P06  Named subquery `let totals = (... | group ...)` before main pipeline.
    P07  `\\s` or `\\d` regex escapes inside `matches '...'`.
    P08  Full-text predicate combined with `timebucket` + `transpose` (timeline timeout).
    N01  Number panel without terminal `| limit 1`.
    N02  Table panel without any `| limit N`.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ---------- helpers ----------------------------------------------------------

def _parse_dashboard(text: str) -> Dict[str, Any]:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        try:
            import json5  # type: ignore
            return json5.loads(text)
        except Exception as e:
            raise SystemExit(f"ERROR: dashboard JSON is not parseable as JSON or JSON5: {e}")


def _flatten_panels(dash: Dict[str, Any]) -> List[Tuple[str, int, Dict[str, Any]]]:
    out: List[Tuple[str, int, Dict[str, Any]]] = []
    if dash.get("configType") == "TABBED" and isinstance(dash.get("tabs"), list):
        for tab in dash["tabs"]:
            tab_name = tab.get("tabName") or "(unnamed tab)"
            for i, g in enumerate(tab.get("graphs") or []):
                out.append((tab_name, i, g))
    else:
        for i, g in enumerate(dash.get("graphs") or []):
            out.append(("(single-tab)", i, g))
    return out


def _label(tab: str, idx: int, panel: Dict[str, Any]) -> str:
    return f"{tab} :: panel#{idx} '{panel.get('title','(untitled)')}'"


# ---------- rules ------------------------------------------------------------

def rule_L01(tab: str, idx: int, panel: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    layout = panel.get("layout") or {}
    missing = [k for k in ("x", "y", "w", "h") if k not in layout]
    if missing:
        return ("L01", f"layout missing keys: {missing}. Every panel must specify explicit x, y, w, h.")
    return None


def rule_Q01(tab: str, idx: int, panel: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    if (panel.get("graphStyle") or "").lower() == "area" and "query" in panel:
        return ("Q01", "graphStyle 'area' with a `query:` field renders an indefinite spinner. "
                       "Switch to graphStyle 'stacked_bar' or 'line', or restructure to use `plots:` instead of `query:`.")
    return None


def rule_M01(tab: str, idx: int, panel: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    if (panel.get("graphStyle") or "").lower() == "markdown":
        if "content" in panel and "markdown" not in panel:
            return ("M01", "Markdown panel uses `content:` instead of `markdown:`. "
                           "The renderer will display a blank tile with no error. Rename to `markdown:`.")
    return None


# P01, P05 and P07 use the shared PowerQuery lint engine (powerquery/scripts/pq_lint.py)
# when the powerquery skill sits next to this one, so the dashboard check and the query
# linter agree. Without it, the local fallbacks below run.
_ENGINE = None
_ENGINE_LOADED = False


def _engine():
    global _ENGINE, _ENGINE_LOADED
    if not _ENGINE_LOADED:
        _ENGINE_LOADED = True
        path = Path(__file__).resolve().parents[2] / "powerquery" / "scripts" / "pq_lint.py"
        if path.is_file():
            import importlib.util
            spec = importlib.util.spec_from_file_location("pq_lint", path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules.setdefault("pq_lint", mod)
            spec.loader.exec_module(mod)
            _ENGINE = mod
    return _ENGINE


def _engine_rule(query: str, engine_rule: str, panel_rule: str) -> Optional[Tuple[str, str]]:
    for f in _ENGINE.lint(query):
        if f["rule"] == engine_rule:
            return (panel_rule, f"{f['message']} {f['fix']}".strip())
    return None


def rule_P01_transpose_not_terminal(query: str) -> Optional[Tuple[str, str]]:
    if _engine():
        return _engine_rule(query, "E_TRANSPOSE_POSITION", "P01")
    # Fallback: `| transpose` followed by another command. Quoted strings are blanked
    # first so a `|` inside a string literal is never read as a pipe.
    query = _strip_string_literals(query)
    m = re.search(r"\|\s*transpose\b", query, flags=re.IGNORECASE)
    if not m:
        return None
    tail = query[m.end():]
    if re.search(r"\|\s*\w", tail):
        return ("P01", "Pipeline contains commands AFTER `| transpose`. transpose must be the terminal command.")
    return None


def _strip_string_literals(expr: str) -> str:
    """Blank out quoted string literals so hyphenated label TEXT (e.g.
    'command-and-control', '1. 1-10 KB') is never mistaken for unspaced
    identifier arithmetic. Only identifiers OUTSIDE quotes can trigger P02."""
    # One pass over both quote styles, so a quote character inside the other kind of string
    # never opens a new literal. Strings may span lines. A backslash escapes the next character
    # in a double-quoted string only; a single-quoted string ends at the next single quote, so
    # a value such as 'C:\Users\' closes where it should.
    return re.sub(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"", '""', expr, flags=re.DOTALL)


def rule_P02_hyphen_arith(query: str) -> Optional[Tuple[str, str]]:
    if _engine():
        return _engine_rule(query, "E_HYPHEN_ARITH", "P02")
    # Detect `foo = bar-baz` style unspaced identifier arithmetic in expression
    # contexts: `| let`, `| group`, and `| columns` segments (all three accept
    # computed expressions where the PQ parser reads `a-b` as one identifier).
    # String literals are stripped from the WHOLE query first, before it is split into
    # stages: a `|` inside a quoted regex such as "[A-F0-9]{32}|[A-Z2-7]{40}" would otherwise
    # end the segment mid-string, the quotes would no longer pair up, and the character
    # class `A-Z` would be flagged as arithmetic.
    #
    # The segment terminator is a LOOKAHEAD, not a consumed `|`. Consuming it ate
    # the pipe that starts the next expression stage, so in the common
    # `... | group ... | let spread = max-min` shape only the `group` segment was
    # ever scanned and the `let` went unchecked.
    stripped = _strip_string_literals(query)
    for m in re.finditer(r"\|\s*(?:let|group|columns)\s+(.+?)(?=\||$)", stripped, flags=re.IGNORECASE | re.DOTALL):
        expr = m.group(1)
        if re.search(r"[A-Za-z_][A-Za-z0-9_.]*-[A-Za-z_][A-Za-z0-9_.]*", expr):
            return ("P02", "Hyphenated arithmetic without spaces (e.g. `total-min`). "
                           "Add spaces: `total - min`. The PQ parser otherwise reads it as one identifier.")
    return None


def rule_P03_count_if(query: str) -> Optional[Tuple[str, str]]:
    if re.search(r"\bcount_if\s*\(", query, flags=re.IGNORECASE) or re.search(r"\bcountif\s*\(", query, flags=re.IGNORECASE):
        return ("P03", "`count_if(...)` / `countif(...)` aggregates produce HTTP 500 in dashboards. "
                       "Replace with `| filter <pred> | group hits=count()` or a side-by-side breakdown panel.")
    return None


def rule_P04_sum_if(query: str) -> Optional[Tuple[str, str]]:
    if re.search(r"\bsum\s*\(\s*if\s*\(", query, flags=re.IGNORECASE):
        return ("P04", "`sum(if(predicate, value, 0))` aggregates produce HTTP 500 inside `| group`. "
                       "Replace with two adjacent panels (totals + breakdown) or a `| filter` before group.")
    return None


def rule_P05_union(query: str) -> Optional[Tuple[str, str]]:
    if _engine():
        return _engine_rule(query, "E_UNION_POSITION", "P05")
    m = re.search(r"\|\s*union\s*\(", query, flags=re.IGNORECASE)
    if not m:
        return None
    if query[:m.start()].strip() == "":
        # `union` as the FIRST command of the query is valid (live-verified 2026-07-29).
        return None
    return ("P05", "Mid-pipeline `| union (subquery)` returns HTTP 400. `union` is only valid as "
                   "the FIRST command of the query; restructure as union-first (one subquery per "
                   "row set) or use two adjacent panels.")


def rule_P06_named_subquery(query: str) -> Optional[Tuple[str, str]]:
    # `let <name> = (... | group ...)` pre-pipeline, with parens.
    if re.search(r"\blet\s+\w+\s*=\s*\([^)]*\|\s*group\b", query, flags=re.IGNORECASE | re.DOTALL):
        return ("P06", "Named subquery (`let name = (... | group ...)`) produces HTTP 500. "
                       "Inline the values or split into two adjacent panels.")
    return None


def rule_P07_regex_escapes(query: str) -> Optional[Tuple[str, str]]:
    # A single backslash in a `matches '...'` literal is consumed by the string, so
    # '\s' reaches the regex as 's'. Checked on the query text after json.loads.
    if _engine():
        return _engine_rule(query, "E_REGEX_BACKSLASH", "P07")
    if re.search(r"matches\s+'(?:[^'\\]|\\\\)*(?<!\\)\\[A-Za-z0-9][^']*'", query, flags=re.IGNORECASE):
        return ("P07", "A single backslash in a regex literal is dropped, so '\\s' matches the letter s. "
                       "Double it: '\\\\s'.")
    return None


def _has_fulltext(query: str) -> bool:
    """Heuristic: a bare-quoted string token in the index-level filter.

    Full-text predicates appear in the index-level filter before the first pipe
    (`dataSource.name='x' '<token>' | group ...`). The engine treats any quoted
    string that is NOT a structured-field RHS or a function argument as a
    substring search across raw_data.

    We strip the obvious structured constructs first, then any leftover quoted
    content in the head fragment is a full-text predicate.
    """
    # Only the head fragment (before the first `|`) carries the index-level filter.
    head = query.split("|", 1)[0]

    # Strip `<field>=`/`!=`/`contains`/`matches`/`in` followed by a quoted RHS.
    cleaned = re.sub(
        r"\b[\w.]+\s*(?:=|!=|contains|matches|in)\s*'[^']*'",
        " ",
        head,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(
        r'\b[\w.]+\s*(?:=|!=|contains|matches|in)\s*"[^"]*"',
        " ",
        cleaned,
        flags=re.IGNORECASE,
    )
    # Strip `name(...)` function calls (single-line, balanced parens).
    cleaned = re.sub(r"\b\w+\s*\([^)]*\)", " ", cleaned)

    # Anything left that contains a quoted token is treated as full-text.
    return bool(re.search(r"'[^']+'", cleaned) or re.search(r'"[^"]+"', cleaned))


def rule_P08_fulltext_timeline(query: str) -> Optional[Tuple[str, str]]:
    if not _has_fulltext(query):
        return None
    has_bucket = bool(re.search(r"\btimebucket\s*\(", query, flags=re.IGNORECASE))
    has_transpose = bool(re.search(r"\|\s*transpose\b", query, flags=re.IGNORECASE))
    if has_bucket and has_transpose:
        return ("P08", "Full-text predicate combined with `timebucket` + `transpose` reliably times out. "
                       "Use a structured-field equivalent for timelines, or restrict the timeline to a "
                       "narrower co-filter.")
    return None


def rule_N01_number_no_limit(panel: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    if (panel.get("graphStyle") or "").lower() != "number":
        return None
    q = (panel.get("query") or "").strip()
    if not q:
        return None
    # Must end with a `| limit 1` (allow trailing whitespace / comments).
    if not re.search(r"\|\s*limit\s+1\s*$", q, flags=re.IGNORECASE):
        return ("N01", "Number panel must terminate with `| limit 1`. "
                       "Without it the engine keeps scanning after the answer is computed.")
    return None


def rule_N02_table_no_limit(panel: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    style = (panel.get("graphStyle") or "table").lower()
    if style not in ("table", ""):  # default panel style for PQ is table
        return None
    q = (panel.get("query") or "").strip()
    if not q:
        return None
    if not re.search(r"\|\s*limit\s+\d+", q, flags=re.IGNORECASE):
        return ("N02", "Table panel must include an explicit `| limit N` somewhere in the pipeline. "
                       "Unbounded tables force a full scan.")
    return None


# ---------- scope rules (site-deployed dashboards) ---------------------------
#
# A dashboard deployed at a SITE must scope its panel queries to that site with
# an explicit `site.id` predicate. Two independent reasons:
#
#   1. Portability. A panel with no site predicate silently changes meaning when
#      the dashboard is copied to another scope or promoted to Account.
#   2. `site.name` is NOT a safe substitute. Measured on <console> 2026-08-17
#      for one site: `site.id='<id>'` matched 60,410 events, of which 510 carried
#      the site id but a NULL `site.name`. Those 510 included 10 `alert` records,
#      111 `asset` records, 172 `ActivityFeed` and 48 Windows Event Logs. A
#      `site.name` filter drops exactly the record types a SOC dashboard cares
#      about most, with no error and no empty panel to hint at it.
#
# `site.id` is also the same identifier as the `siteId` in the S1-Scope header,
# and it survives a site rename.

_SITE_ID_RE = re.compile(r"site\.id\s*(?:==?|\bin\b)", re.IGNORECASE)
# Same predicate, but capturing the value(s) it compares against, so S01 can ask
# "scoped to WHICH site" rather than "is the id mentioned anywhere in the text".
_SITE_ID_VALUE_RE = re.compile(
    r"site\.id\s*(?:==?|\bin\b)\s*(\[[^\]]*\]|'[^']*'|\"[^\"]*\"|[\w-]+)",
    re.IGNORECASE)
_SITE_NAME_RE = re.compile(r"site\.name\s*(?:==?|\bin\b|\bcontains\b)", re.IGNORECASE)


def _is_query_panel(panel: Dict[str, Any]) -> bool:
    """Markdown tiles and non-PQ widgets have nothing to scope."""
    style = (panel.get("graphStyle") or "").lower()
    if style in ("markdown", "alerts_table", "distribution"):
        return False
    return bool((panel.get("query") or "").strip())


def rule_S01_site_scope_missing(
    panel: Dict[str, Any], site_id: Optional[str]
) -> Optional[Tuple[str, str]]:
    """Site-deployed dashboard: every query panel needs a site.id predicate."""
    if not site_id or not _is_query_panel(panel):
        return None
    q = panel.get("query") or ""
    # Match the id inside a real `site.id = <value>` predicate, not anywhere in the
    # query text. A plain substring test passed any panel that merely mentioned
    # `site.id` and happened to contain the id in some other field value, string
    # literal or comment, and it short-circuited ahead of the structural check, so
    # a predicate genuinely pointing at a DIFFERENT site was reported as scoped.
    # That is the exact cross-site read this rule exists to catch.
    if any(site_id in m for m in _SITE_ID_VALUE_RE.findall(q)):
        return None
    if _SITE_ID_RE.search(q):
        return ("S01", f"Panel filters on site.id but not on the target site id {site_id}. "
                       "Either scope it to the deployment site or pass "
                       "--allow-account-scope-queries if the cross-site read is deliberate.")
    return ("S01", f"Dashboard targets site {site_id} but this panel has no `site.id` predicate. "
                   f"Add `site.id='{site_id}'` to the query, or pass "
                   "--allow-account-scope-queries if account-wide panels are intended.")


def rule_S02_site_name_as_scope(panel: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """site.name is a lossy scoping filter; site.id is the correct one."""
    if not _is_query_panel(panel):
        return None
    q = panel.get("query") or ""
    if not _SITE_NAME_RE.search(q):
        return None
    if _SITE_ID_RE.search(q):
        return None  # site.id present too; site.name is decorative here
    return ("S02", "Scoping on `site.name` drops records that carry site.id with a null "
                   "site.name (measured: alert, asset, ActivityFeed and Windows Event Log "
                   "records). Use `site.id='<siteId>'` instead; it is also rename-proof and "
                   "matches the S1-Scope siteId.")


# ---------- runner -----------------------------------------------------------

QUERY_RULES = (
    rule_P01_transpose_not_terminal,
    rule_P02_hyphen_arith,
    rule_P03_count_if,
    rule_P04_sum_if,
    rule_P05_union,
    rule_P06_named_subquery,
    rule_P07_regex_escapes,
    rule_P08_fulltext_timeline,
)

PANEL_RULES = (rule_L01, rule_Q01, rule_M01)
PANEL_QUERY_RULES = (rule_N01_number_no_limit, rule_N02_table_no_limit)


def check(
    dashboard: Dict[str, Any],
    ignore: List[str],
    site_id: Optional[str] = None,
    allow_account_scope_queries: bool = False,
) -> List[Tuple[str, str, str]]:
    """Return list of (rule_id, panel_label, message) tuples.

    `site_id` opts into the S01 scope rule: pass the site the dashboard is being
    deployed to. `allow_account_scope_queries` suppresses S01 only, for the
    deliberate case of an account-wide dashboard filed at a site.
    """
    violations: List[Tuple[str, str, str]] = []
    effective_site_id = None if allow_account_scope_queries else site_id
    for tab, idx, panel in _flatten_panels(dashboard):
        label = _label(tab, idx, panel)

        for r in (
            lambda p: rule_S01_site_scope_missing(p, effective_site_id),
            rule_S02_site_name_as_scope,
        ):
            v = r(panel)
            if v and v[0] not in ignore:
                violations.append((v[0], label, v[1]))

        for r in PANEL_RULES:
            v = r(tab, idx, panel)
            if v and v[0] not in ignore:
                violations.append((v[0], label, v[1]))

        for r in PANEL_QUERY_RULES:
            v = r(panel)
            if v and v[0] not in ignore:
                violations.append((v[0], label, v[1]))

        q = panel.get("query") or ""
        if q:
            for r in QUERY_RULES:
                v = r(q)
                if v and v[0] not in ignore:
                    violations.append((v[0], label, v[1]))
    return violations


def main() -> int:
    ap = argparse.ArgumentParser(description="Pre-deploy safety check for an SDL dashboard JSON.")
    ap.add_argument("dashboard", help="Path to dashboard JSON.")
    ap.add_argument("--ignore", default="", help="Comma-separated rule IDs to skip (e.g. 'L01,N02').")
    ap.add_argument("--warn-only", action="store_true", help="Always exit 0; print findings only.")
    ap.add_argument(
        "--site-id",
        default="",
        help="Site id this dashboard is being deployed to. Enables rule S01: every query panel "
             "must carry a site.id predicate for that site. Get it from GET /web/api/v2.1/sites; "
             "it is the same value as the siteId in the S1-Scope header.",
    )
    ap.add_argument(
        "--allow-account-scope-queries",
        action="store_true",
        help="Deploying at a site but deliberately querying account-wide. Suppresses S01 only. "
             "Use ONLY when the user explicitly asked for account-scoped queries on a "
             "site-deployed dashboard.",
    )
    args = ap.parse_args()

    path = Path(args.dashboard).resolve()
    if not path.exists():
        print(f"ERROR: dashboard not found: {path}", file=sys.stderr)
        return 2
    text = path.read_text(encoding="utf-8")
    try:
        dash = _parse_dashboard(text)
    except SystemExit as e:
        print(str(e), file=sys.stderr)
        return 2

    ignore = [s.strip() for s in args.ignore.split(",") if s.strip()]
    site_id = args.site_id.strip() or None
    if site_id and not re.fullmatch(r"\d+", site_id):
        print(f"ERROR: --site-id must be a numeric site id (got {site_id!r})", file=sys.stderr)
        return 2
    issues = check(
        dash,
        ignore,
        site_id=site_id,
        allow_account_scope_queries=args.allow_account_scope_queries,
    )

    if not issues:
        print(f"OK: panel_safety_check passed for {path.name} (no issues).")
        return 0

    print(f"FOUND {len(issues)} issue(s) in {path.name}:")
    print()
    for rule_id, label, msg in issues:
        print(f"  [{rule_id}] {label}")
        print(f"          {msg}")
        print()
    return 0 if args.warn_only else 1


if __name__ == "__main__":
    raise SystemExit(main())
