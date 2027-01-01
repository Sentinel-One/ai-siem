#!/usr/bin/env python3
"""Generate expected.json for tests/dashboard-validate.test.mjs from the Python dashboard scripts.

Sources of truth (sdl-dashboard/scripts):
  - panel_safety_check.py: the static rules, run through check() with the shared PowerQuery lint
    engine (powerquery/scripts/pq_lint.py) loaded, as it is inside the repository;
  - validate_dashboard.py: the panel walk (_parse_dashboard), _panel_key, _is_runnable and _verdict.
    Its replay calls the tenant and is not run here; the JS port injects runQuery instead.

Corpus: every dashboard JSON in the repository (dist/ excluded), synthetic dashboards with a bad
and a good panel for every rule, and the cases of sdl-dashboard/tests/test_panel_safety_check.py.

    python3 -I s1-secops-mcp/tests/fixtures/dashboard-validate/generate_expected.py           # write
    python3 -I s1-secops-mcp/tests/fixtures/dashboard-validate/generate_expected.py --check   # compare
"""
from __future__ import annotations

import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
PKG = HERE.parents[2]   # s1-secops-mcp
# The skills beside s1-secops-mcp/ (this repository) or, in the ai-siem layout, under
# plugins/s1-secops-skills/skills/. Only this repository's layout can rebuild the corpus (REPO).
SKILLS = next((d for d in (PKG.parent, PKG.parent.parent / "plugins" / "s1-secops-skills" / "skills")
               if (d / "powerquery" / "SKILL.md").is_file()), PKG.parent)
SOURCE_LAYOUT = SKILLS == PKG.parent
REPO = PKG.parent
OUT = HERE / "expected.json"
SCRIPTS = SKILLS / "sdl-dashboard" / "scripts"
SKIP_DIRS = {".git", "node_modules", "dist", "__pycache__"}

SITE_ID = "9876543210987654321"
OTHER_SITE_ID = "2175066823985525506"


def _load(name: str, path: pathlib.Path):
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


psc = _load("panel_safety_check", SCRIPTS / "panel_safety_check.py")
vd = _load("validate_dashboard", SCRIPTS / "validate_dashboard.py")
assert psc._engine() is not None, "powerquery/scripts/pq_lint.py must be loadable"

LAYOUT = {"x": 0, "y": 0, "w": 30, "h": 12}


def dash(*panels):
    return {"configType": "TABBED", "tabs": [{"tabName": "t", "graphs": list(panels)}]}


def panel(style, query=None, title="p", layout=LAYOUT, **extra):
    p = {"graphStyle": style, "title": title, "layout": layout}
    if query is not None:
        p["query"] = query
    p.update(extra)
    return p


def number(query, title="n"):
    return {"graphStyle": "number", "title": title, "query": query, "layout": {"x": 0, "y": 0, "w": 15, "h": 10}}


SYNTHETIC = {
    "L01": (dash(panel("number", "a=* | group c=count() | limit 1", layout={"x": 0, "w": 5})),
            dash(panel("number", "a=* | group c=count() | limit 1"))),
    "L01-no-layout": (dash({"graphStyle": "markdown", "title": "m", "markdown": "x"}), None),
    "L01-layout-list": (dash({"graphStyle": "markdown", "title": "m", "markdown": "x", "layout": ["x", "h"]}), None),
    "L01-layout-string": (dash({"graphStyle": "markdown", "title": "m", "markdown": "x", "layout": "xyw"}), None),
    "Q01": (dash(panel("area", "a=* | group c=count() by timestamp=timebucket('1h') | transpose c on timestamp")),
            dash(panel("area", plots=[{"filter": "a=*", "facet": "rate"}]))),
    "Q01-empty-query": (dash(panel("AREA", "")), None),
    "M01": (dash(panel("markdown", content="text")), dash(panel("markdown", markdown="text"))),
    "M01-both": (dash(panel("markdown", content="text", markdown="text")), None),
    "P01": (dash(panel("stacked_bar", "a=* | group c=count() by timestamp=timebucket('1h'), k | transpose k on timestamp | limit 10")),
            dash(panel("stacked_bar", "a=* | group c=count() by timestamp=timebucket('1h'), k | transpose k on timestamp"))),
    "P02": (dash(panel("table", "a=* | group mx=max(n), mn=min(n) by k | let d=mx-mn | limit 10")),
            dash(panel("table", "a=* | group mx=max(n), mn=min(n) by k | let d = mx - mn | limit 10"))),
    "P03": (dash(panel("number", "a=* | group c=count_if(x='y') | limit 1")),
            dash(panel("number", "a=* x='y' | group c=count() | limit 1"))),
    "P03-countif": (dash(panel("number", "a=* | group c=COUNTIF (x='y') | limit 1")), None),
    "P04": (dash(panel("number", "a=* | group c=sum( if(x='y', 1, 0)) | limit 1")),
            dash(panel("number", "a=* | filter x='y' | group c=count() | limit 1"))),
    "P05": (dash(panel("table", "a=* | group c=count() by k | union (b=* | group c=count() by k) | limit 5")),
            dash(panel("table", "| union (a=* | group c=count() by k), (b=* | group c=count() by k) | limit 5"))),
    "P06": (dash(panel("number", "let t = (a=* | group c=count()) | limit 1")),
            dash(panel("number", "a=* | let t = 1 | group c=count() | limit 1"))),
    "P06-multiline": (dash(panel("number", "let t = (a=*\n| GROUP c=count()) | limit 1")), None),
    "P07": (dash(panel("table", "a=* cmd matches '\\s-enc' | limit 5")),
            dash(panel("table", "a=* cmd matches '\\\\s-enc' | limit 5"))),
    "P08": (dash(panel("stacked_bar", "a=* 'mimikatz' | group c=count() by timestamp=timebucket('1h'), k | transpose k on timestamp")),
            dash(panel("stacked_bar", "a=* k contains 'mimikatz' | group c=count() by timestamp=timebucket('1h'), k | transpose k on timestamp"))),
    "P08-function-arg": (dash(panel("stacked_bar", "a=* lower(x) = \"y\" net_rfc1918(ip) | group c=count() by timestamp=timebucket(\"1h\"), k | transpose k on timestamp")), None),
    "N01": (dash(panel("number", "a=* | group c=count()")), dash(panel("number", "a=* | group c=count() | LIMIT 1  "))),
    "N01-limit-10": (dash(panel("number", "a=* | group c=count() | limit 10")), None),
    "N02": (dash(panel("table", "a=* | group c=count() by k")), dash(panel("table", "a=* | group c=count() by k | limit 25"))),
    "N02-default-style": (dash({"title": "x", "query": "a=* | columns k", "layout": LAYOUT}), None),
    "N02-empty-style": (dash({"graphStyle": "", "title": "x", "query": "a=* | columns k", "layout": LAYOUT}), None),
    "S02": (dash(number("site.name='Example' | group c=count() | limit 1")),
            dash(number(f"site.id='{SITE_ID}' site.name='Example' | group c=count() | limit 1"))),
    "S02-in": (dash(number("site.name in ('a', 'b') | group c=count() | limit 1")), None),
    "S02-skipped-for-distribution": (dash(panel("distribution", "site.name='Example' | group c=count()")), None),
    "unicode-word-boundary": (dash(panel("number", "a=* | group c=écount_if(x) | limit 1")), None),
    "unicode-word-in-site-value": (dash(number("site.id=é123 | group c=count() | limit 1")), None),
    "untitled-and-null-title": (dash({"graphStyle": "number", "query": "a=* | group c=count()", "layout": LAYOUT},
                                     {"graphStyle": "number", "title": None, "query": "a=* | group c=count()", "layout": LAYOUT}), None),
    "single-tab": ({"graphs": [panel("number", "a=* | group c=count()"), panel("markdown", content="x")]}, None),
    "tabs-without-tabbed": ({"tabs": [{"tabName": "x", "graphs": [panel("number", "a=* | group c=count()")]}],
                             "graphs": [panel("table", "a=* | columns k")]}, None),
    "tabbed-ignores-top-graphs": ({"configType": "TABBED", "graphs": [panel("number", "a=* | group c=count()")],
                                   "tabs": [{"graphs": [panel("table", "a=* | columns k")]}, {"tabName": "", "graphs": []}]}, None),
    "multi-rule-panel": (dash(panel("number", "site.name='x' 'tok' | group c=count_if(y) by timestamp=timebucket('1h') | transpose k on timestamp | limit 5",
                                    layout={"x": 1})), None),
}

RUNS = [
    {"site_id": None, "allow": False, "ignore": []},
    {"site_id": SITE_ID, "allow": False, "ignore": []},
    {"site_id": SITE_ID, "allow": True, "ignore": []},
    {"site_id": None, "allow": False, "ignore": ["N02", "L01", "P02"]},
]

# test_panel_safety_check.py cases, as (id, dashboard, run).
PSC_TESTS = [
    ("no-site-id", dash(number("event.time=* | group c=count() | limit 1")), RUNS[0]),
    ("no-site-predicate", dash(number("event.time=* | group c=count() | limit 1")), RUNS[1]),
    ("target-site", dash(number(f"site.id='{SITE_ID}' | group c=count() | limit 1")), RUNS[1]),
    ("other-site", dash(number(f"site.id='{OTHER_SITE_ID}' | group c=count() | limit 1")), RUNS[1]),
    ("target-id-outside-predicate", dash(number(f"site.id='{OTHER_SITE_ID}' account.name='tenant-{SITE_ID}' | group c=count() | limit 1")), RUNS[1]),
    ("target-id-in-comment", dash(number(f"site.id='{OTHER_SITE_ID}' | group c=count() | limit 1 // migrated from {SITE_ID}")), RUNS[1]),
    ("target-in-list", dash(number(f"site.id in ['{OTHER_SITE_ID}', '{SITE_ID}'] | group c=count() | limit 1")), RUNS[1]),
    ("double-equals-bare", dash(number(f"site.id=={SITE_ID} | group c=count() | limit 1")), RUNS[1]),
    ("allow-account-scope", dash(number("event.time=* | group c=count() | limit 1")), RUNS[2]),
    ("allow-keeps-N01", dash(number("event.time=* | group c=count()")), RUNS[2]),
    ("markdown-exempt", dash({"graphStyle": "markdown", "title": "hdr", "markdown": "text", "layout": {"x": 0, "y": 0, "w": 60, "h": 5}}), RUNS[1]),
    ("no-query-exempt", dash({"graphStyle": "alerts_table", "title": "a", "layout": {"x": 0, "y": 0, "w": 30, "h": 10}}), RUNS[1]),
    ("S01-ignorable", dash(number("event.time=* | group c=count() | limit 1")), {"site_id": SITE_ID, "allow": False, "ignore": ["S01"]}),
    ("every-offender", dash(number("event.time=* | group c=count() | limit 1", "a"), number(f"site.id='{SITE_ID}' | group c=count() | limit 1", "b"),
                            number("event.type=* | group c=count() | limit 1", "c")), RUNS[1]),
    ("S02-eq", dash(number("site.name='Example' | group c=count() | limit 1")), RUNS[0]),
    ("S02-contains", dash(number("site.name contains:anycase(\"meta\") | group c=count() | limit 1")), RUNS[0]),
    ("S02-with-site-id", dash(number(f"site.id='{SITE_ID}' site.name='Example' | group c=count() | limit 1")), RUNS[0]),
    ("S02-group-by", dash(number("event.time=* | group c=count() by site.name | limit 1")), RUNS[0]),
    ("S02-ignorable", dash(number("site.name='Example' | group c=count() | limit 1")), {"site_id": None, "allow": False, "ignore": ["S02"]}),
    ("clean-site-scoped", dash({"graphStyle": "markdown", "title": "hdr", "markdown": "x", "layout": {"x": 0, "y": 0, "w": 60, "h": 5}},
                               number(f"site.id='{SITE_ID}' | group c=count() | limit 1", "kpi"),
                               {"graphStyle": "", "title": "tbl", "query": f"site.id='{SITE_ID}' | group c=count() by event.type | sort -c | limit 25",
                                "layout": {"x": 0, "y": 15, "w": 30, "h": 16}}), RUNS[1]),
    ("transpose-still-fires", dash({"graphStyle": "stacked_bar", "title": "t",
                                    "query": f"site.id='{SITE_ID}' | group c=count() by timestamp=timebucket(\"1h\"), endpoint.name | transpose endpoint.name on timestamp | limit 10",
                                    "layout": {"x": 0, "y": 0, "w": 60, "h": 16}}), RUNS[1]),
]

# _verdict matrix: (graphStyle, ok, row_count, n_columns)
VERDICTS = [(s, ok, rows, cols)
            for s in [None, "", "table", "number", "NUMBER", "donut", "pie", "stacked_bar", "bar", "line", "area", "stacked", "honeycomb", "distribution", "markdown"]
            for ok, rows, cols in [(False, 0, 0), (True, 0, 0), (True, 0, 3), (True, 1, 1), (True, 1, 2), (True, 2, 1), (True, 5, 3), (True, None, 2)]]


def check(d, run):
    return [list(i) for i in psc.check(d, list(run["ignore"]), site_id=run["site_id"], allow_account_scope_queries=run["allow"])]


def walk(d):
    out = []
    for idx, p in enumerate(vd._parse_dashboard(d)):
        out.append({"key": vd._panel_key(p, idx), "tab": p["_tab"], "runnable": vd._is_runnable(p)})
    return out


def repo_dashboards():
    items = []
    for f in sorted(REPO.rglob("*.json")):
        rel = f.relative_to(REPO)
        if any(part in SKIP_DIRS for part in rel.parts) or rel.parts[:3] == ("s1-secops-mcp", "tests", "fixtures"):
            continue
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(d, dict) and (isinstance(d.get("graphs"), list) or isinstance(d.get("tabs"), list)):
            items.append((str(rel), d))
    return items


def build() -> dict:
    cases = []
    for source, d in repo_dashboards():
        cases.append({"id": source, "source": source, "dashboard": d, "panels": walk(d),
                      "runs": [{"opts": r, "issues": check(d, r)} for r in RUNS]})
    for rid, (bad, good) in SYNTHETIC.items():
        for kind, d in (("bad", bad), ("good", good)):
            if d is None:
                continue
            cases.append({"id": f"synthetic.{rid}.{kind}", "source": "synthetic", "dashboard": d, "panels": walk(d),
                          "runs": [{"opts": r, "issues": check(d, r)} for r in RUNS]})
    for cid, d, r in PSC_TESTS:
        cases.append({"id": f"test_panel_safety_check.{cid}", "source": "sdl-dashboard/tests/test_panel_safety_check.py",
                      "dashboard": d, "panels": walk(d), "runs": [{"opts": r, "issues": check(d, r)}]})
    verdicts = []
    for style, ok, rows, cols in VERDICTS:
        p = {} if style is None else {"graphStyle": style}
        res = {"ok": ok, "row_count": rows, "columns": [f"c{i}" for i in range(cols)]}
        verdicts.append({"graphStyle": style, "ok": ok, "rowCount": rows, "columns": cols, "verdict": vd._verdict(p, res)})
    return {
        "generatedBy": "s1-secops-mcp/tests/fixtures/dashboard-validate/generate_expected.py",
        "sources": ["sdl-dashboard/scripts/panel_safety_check.py", "sdl-dashboard/scripts/validate_dashboard.py"],
        "cases": cases,
        "verdicts": verdicts,
    }


def _same(a, b) -> bool:
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def check_cases(data: dict) -> list[str]:
    """Recompute every recorded case from its stored dashboard and options (any layout)."""
    bad = []
    for c in data["cases"]:
        if not _same(walk(c["dashboard"]), c["panels"]):
            bad.append(f"{c['id']}: panels")
        for r in c["runs"]:
            if not _same(check(c["dashboard"], r["opts"]), r["issues"]):
                bad.append(f"{c['id']}: issues for {r['opts']}")
    for v in data["verdicts"]:
        p = {} if v["graphStyle"] is None else {"graphStyle": v["graphStyle"]}
        res = {"ok": v["ok"], "row_count": v["rowCount"], "columns": [f"c{i}" for i in range(v["columns"])]}
        if not _same(vd._verdict(p, res), v["verdict"]):
            bad.append(f"verdict {v['graphStyle']}/{v['ok']}/{v['rowCount']}/{v['columns']}")
    return bad


def main(argv: list[str]) -> int:
    if "--check-cases" in argv:
        bad = check_cases(json.loads(OUT.read_text(encoding="utf-8")))
        for b in bad[:20]:
            print(f"differs: {b}", file=sys.stderr)
        if bad:
            print(f"expected.json disagrees with the Python scripts in {len(bad)} place(s)", file=sys.stderr)
            return 1
        print("expected.json matches the Python scripts on every recorded case")
        return 0
    if not SOURCE_LAYOUT:
        print("rebuilding the corpus needs this repository's layout; use --check-cases here", file=sys.stderr)
        return 2
    data = build()
    text = json.dumps(data, indent=1) + "\n"
    if "--stdout" in argv:
        sys.stdout.write(text)
        return 0
    if "--check" in argv:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != text:
            print("expected.json is stale: rerun generate_expected.py", file=sys.stderr)
            return 1
        print(f"expected.json is current ({len(data['cases'])} cases)")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT} ({len(data['cases'])} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
