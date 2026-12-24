#!/usr/bin/env python3
"""Generate expected.json for tests/parser-lint.test.mjs by running the Python parser linter.

The source of truth is sdl-log-parser/scripts/parser_rules.py. This script collects a corpus,
runs lint_text over every item in default and authoring (new=True) mode, and stores the text
with the findings so the JavaScript port (lib/parser-lint.js) can be compared field for field
without Python.

Corpus:
  1. every parser file in the repository (.conf/.json/.json5/.parser/.hjson whose top level has
     a parser key), excluding build output under dist/ and these fixtures;
  2. every fenced code block in the repository's markdown that looks like a parser (starts with
     `{` and names a parser key), parseable or not, so reader errors and their line numbers
     are covered too;
  3. the bad and good case for every rule from sdl-log-parser/tests/test_lint_parser.py;
  4. the synthetic edge cases below (Python value semantics, reader errors, rule corners).

Run from anywhere:
    python3 -I s1-secops-mcp/tests/fixtures/parser-lint/generate_expected.py           # write
    python3 -I s1-secops-mcp/tests/fixtures/parser-lint/generate_expected.py --check   # compare
    python3 -I s1-secops-mcp/tests/fixtures/parser-lint/generate_expected.py --stdout  # print
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import re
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
SKILL = SKILLS / "sdl-log-parser"

EXTS = {".conf", ".json", ".json5", ".parser", ".hjson"}
PARSER_KEYS = {"formats", "aliasTo", "patterns", "lineGroupers", "mappings"}
SKIP_DIRS = {".git", "node_modules", "dist", "__pycache__"}


def _load(name: str, path: pathlib.Path):
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


pr = _load("parser_rules", SKILL / "scripts" / "parser_rules.py")
tl = _load("test_lint_parser", SKILL / "tests" / "test_lint_parser.py")

BASE = tl.BASE
P = tl.P

# Synthetic edge cases: (id, text, extra runs). Each targets Python behaviour the JS port must
# reproduce. Placeholder names only.
EXTRA: list[tuple[str, str, list[dict]]] = [
    # --- Python value semantics in rule logic
    ("version-true-is-1", P('mappings: { version: true, mappings: [{ predicate: "true", transformations: [{ _comment: "x", rename: { from: "a", to: "b" } }] }] }'), []),
    ("version-false-is-0", P('mappings: { version: false, mappings: [{ predicate: "true", constants: [{ output: "a", value: 1 }] }] }'), []),
    ("version-float-1.0", P('mappings: { version: 1.0, mappings: [{ predicate: "true", transformations: [{ regex: { field: "a" } }] }] }'), []),
    ("version-float-2.0", P('mappings: { version: 2.0, mappings: [{ predicate: "true", transformations: [] }] }'), []),
    ("version-float-2.5", P('mappings: { version: 2.5, mappings: [] }'), []),
    ("version-exp", P('mappings: { version: 1e2, mappings: [] }'), []),
    ("version-big-exp", P('mappings: { version: 1e16, mappings: [] }'), []),
    ("version-small-exp", P('mappings: { version: 0.00001, mappings: [] }'), []),
    ("version-string-1", P('mappings: { version: "1", mappings: [{ predicate: "true", transformations: [] }] }'), []),
    ("version-hex", P('mappings: { version: 0x2, mappings: [] }'), []),
    ("version-neg-hex", P('mappings: { version: -0x1F, mappings: [] }'), []),
    ("version-unicode-digits", P('mappings: { version: \u0662, mappings: [] }, x: \u0661.\u0665e\u0663, y: \U0001D7D9\U0001D7E2'), []),
    ("version-unicode-digit-float", P('mappings: { version: \u0661.(, mappings: [] }'), []),
    ("version-null-with-mappings", P('mappings: { version: null, mappings: [{ predicate: "true" }] }'), []),
    ("version-list", P('mappings: { version: [1, "a"], mappings: [] }'), []),
    ("version-dict", P('mappings: { version: { a: 1, "b c": [true, null] }, mappings: [] }'), []),
    ("metadata-version-float", P('formats: [{ format: "$a$" }]', attrs='"dataSource.name": "X", "dataSource.vendor": "V", "dataSource.category": "security", "metadata.version": 1.0'), []),
    ("metadata-version-bool", P('formats: [{ format: "$a$" }]', attrs='"dataSource.name": "X", "dataSource.vendor": "V", "dataSource.category": "security", "metadata.version": true'), []),
    ("metadata-version-null", P('formats: [{ format: "$a$" }]', attrs='"dataSource.name": "X", "dataSource.vendor": "V", "dataSource.category": "security", "metadata.version": null'), []),
    ("metadata-version-two-part", P('formats: [{ format: "$a$" }]', attrs='"dataSource.name": "X", "dataSource.vendor": "V", "dataSource.category": "security", "metadata.version": "1.0"'), []),
    ("metadata-version-prerelease", P('formats: [{ format: "$a$" }]', attrs='"dataSource.name": "X", "dataSource.vendor": "V", "dataSource.category": "security", "metadata.version": "1.2.3-rc.1"'), []),
    ("metadata-version-newline", P('formats: [{ format: "$a$" }]', attrs='"dataSource.name": "X", "dataSource.vendor": "V", "dataSource.category": "security", "metadata.version": "1.2.3\\n"'), []),
    ("metadata-version-quote", P('formats: [{ format: "$a$" }]', attrs='"dataSource.name": "X", "dataSource.vendor": "V", "dataSource.category": "security", "metadata.version": "it\'s"'), []),
    ("metadata-version-both-quotes", P('formats: [{ format: "$a$" }]', attrs='"dataSource.name": "X", "dataSource.vendor": "V", "dataSource.category": "security", "metadata.version": "a\'b\\"c\\\\d\\te"'), []),
    ("metadata-version-unicode", P('formats: [{ format: "$a$" }]', attrs='"dataSource.name": "X", "dataSource.vendor": "V", "dataSource.category": "security", "metadata.version": "v\u00e9\u2028\u00a0\\u0001\U0001F680"'), []),
    ("metadata-version-arabic-digits", P('formats: [{ format: "$a$" }]', attrs='"dataSource.name": "X", "dataSource.vendor": "V", "dataSource.category": "security", "metadata.version": "\u0661.\u0662.\u0663"'), []),
    ("category-number", P('formats: [{ format: "$a$" }]', attrs='"dataSource.name": "X", "dataSource.vendor": "V", "dataSource.category": 5, "metadata.version": "1.0.0"'), []),
    ("category-per-format", P('formats: [{ format: "$a$", attributes: { "dataSource.category": "Security" } }, { format: "$b$", attributes: { "dataSource.category": "security" } }]'), []),
    ("attributes-string", P('formats: [{ format: "$a$" }]', attrs='') .replace("attributes: {  }", 'attributes: "dataSource.name"'), []),
    ("attributes-list", '{ attributes: ["dataSource.name", "dataSource.vendor"], formats: [{ format: "$a$" }] }', []),
    ("attributes-list-of-dict", '{ attributes: [{ a: 1 }], formats: [{ format: "$a$" }] }', []),
    ("attributes-number", '{ attributes: 5, formats: [{ format: "$a$" }] }', []),
    ("attributes-empty-list-is-falsy", '{ attributes: [], formats: [{ format: "$a$" }] }', []),
    ("formats-number", '{ attributes: { %s }, formats: 5 }' % BASE, []),
    ("formats-string", '{ attributes: { %s }, formats: "abc" }' % BASE, []),
    ("formats-dict", '{ attributes: { %s }, formats: { format: ".*$_=identifier$=$_=quoteOrSpace$" } }' % BASE, []),
    ("patterns-list", P('patterns: [".*?x"], formats: [{ format: "$a$" }]'), []),
    ("patterns-empty-list", P('patterns: [], formats: [{ format: "$a$" }]'), []),
    ("rewrites-number", P('formats: [{ format: "$a$", rewrites: 3 }]'), []),
    ("integer-like-keys-keep-order", P('patterns: { b: ".*?x", "2": ".*?y", "10": "{parse=syslogPriority}" }, formats: [{ format: "$a$" }]'), []),
    ("integer-like-key-walk-order", P('formats: [{ format: "$a$" }], z: { y: "claude_test_one", "1": "claude_test_two" }'), []),
    ("duplicate-keys-last-value-first-line", P('formats: [\n{ format: "$a$" }\n],\nformats: [\n\n{ format: "$_=identifier$=$_=quoteOrSpace$" }\n]'), []),
    ("unicode-word-in-pattern-name", P('patterns: { "p\u00e4": "(A|AB)" }, formats: [{ format: "$x=p\u00e4$" }]'), []),
    ("unicode-word-in-capture", P('formats: [{ format: "$severity\u00e9$ $severity_id$" }]'), []),
    ("astral-before-finding", P('formats: [{ format: "\U0001F680 $a$" },\n{ format: "\U0001F680\U0001F680$_=identifier$=$_=quoteOrSpace$", repeat: true }]'), []),
    ("same-name-rename-numbers", P('mappings: { version: 1, mappings: [{ predicate: "true", transformations: [{ rename: { from: 1, to: 1.0 } }] }] }'), []),
    ("same-name-rename-list", P('mappings: { version: 1, mappings: [{ predicate: "true", transformations: [{ rename: { from: ["a"], to: ["a"] } }] }] }'), []),
    ("same-name-rename-bool-int", P('mappings: { version: 1, mappings: [{ predicate: "true", transformations: [{ rename: { from: true, to: 1 } }] }] }'), []),
    ("rename-string-vs-number", P('mappings: { version: 1, mappings: [{ predicate: "true", transformations: [{ rename: { from: "1", to: 1 } }] }] }'), []),
    ("always-true-variants", P('mappings: { version: 1, mappings: [{ predicate: true }, { predicate: " TRUE " }, { predicate: "1 == 1" }, { predicate: "1==1" }, { predicate: 1 }, { predicate: "a" }] }'), []),
    ("escaped-dots-list", P('mappings: { version: 1, mappings: [{ predicate: "true", transformations: [{ copy: { from: ["a.b", "c\\\\.d", 5], to: "x" } }] }] }'), []),
    ("empty-brackets-in-transformation-predicate", P('mappings: { version: 1, mappings: [{ predicate: "a[] = 1", transformations: [{ drop: { field: "x", predicate: "b[] = *" } }] }] }'), []),
    ("kv-after-prefix", P('formats: [{ format: "<$pri$>.*$_=identifier$=$_=quoteOrSpace$", repeat: true }, { format: "x$_=identifier$=$_=quoteOrSpace$", repeat: true }, { format: ".$_=identifier$=$_=quoteOrSpace$", repeat: true }]'), []),
    ("repeat-false-present", P('formats: [{ format: "$_=identifier$=$_=quoteOrSpace$", repeat: false }]'), []),
    ("trailing-dotstar-whitespace", P('formats: [{ format: "a $b{regex=.*}$  " }, { format: "a $b{regex=.*}$x" }]'), []),
    ("lazy-in-linegroupers-and-patterns", P('lineGroupers: [{ start: ".*?x", continueThrough: "[\\\\s\\\\S]*?", haltWith: "(ERR|ERROR)" }, 5], patterns: { p: "[\\\\S\\\\s]*?", q: "(a|ab)" }, formats: [{ format: "$a=p$ $b=q$" }]'), []),
    ("inline-regex-nesting", P('formats: [{ format: "$a{regex=x{2}(GET|GETS)}$ $b{regex=\\\\{.*?\\\\}}$ $c{regex=ab|abc}$ $d{regex=" }]'), []),
    ("rewrite-match-checked-for-r09-not-r11", P('formats: [{ format: "$a$", rewrites: [{ input: "a", output: "a", match: ".*?(x|xy)", replace: "y" }, 7] }]'), []),
    ("syslog-priority-in-pattern", P('patterns: { pri: "{parse=syslogPriority}" }, formats: [{ format: "$a$" }]'), []),
    ("discard-format-level-string", P('discardAttributes: ["_a", "_b", "_a", "keep", 3], formats: [{ format: "$_a$ $_b$", discardAttributes: "_a" }]'), []),
    ("discard-root-not-list", P('discardAttributes: "_a", formats: [{ format: "$_a$" }]'), []),
    ("discard-format-number", P('discardAttributes: ["_a"], formats: [{ format: "$_a$", discardAttributes: 4 }]'), []),
    ("transformation-zero-keys", P('mappings: { version: 1, mappings: [{ predicate: "true", transformations: [{}, { _note: { a: 1 } }, { zip: { a: 1 } }, "str", 4] }] }'), []),
    ("transformation-many-keys-sorted", P('mappings: { version: 1, mappings: [{ predicate: "true", transformations: [{ z: 1, A: 2, _c: 3, b: 4 }] }] }'), []),
    ("v0-constant-both-keys", P('mappings: { version: 0, mappings: [{ predicate: "true", constants: [{ output: "a", field: "a", value: 1 }, { output: "b", value: 2 }, "x"] }] }'), []),
    ("mappings-entries-not-list", P('mappings: { version: 1, mappings: 7 }'), []),
    ("mappings-not-dict", P('mappings: [1, 2]'), []),
    ("severity-by-mapping", P('formats: [{ format: "$a$" }], mappings: { version: 1, mappings: [{ predicate: "true", transformations: [{ constant: { field: "severity", value: 1 } }, { copy: { from: "x", to: "severity_id" } }] }] }'), []),
    ("severity-by-v0-renames", P('formats: [{ format: "$a$" }], mappings: { version: 0, mappings: [{ predicate: "true", renames: [{ inputs: ["x"], output: "severity" }], copies: [{ inputs: ["y"], output: "severity_id" }] }] }'), []),
    ("alias-with-category", '{ aliasTo: "json", attributes: { "dataSource.category": "network" } }', []),
    ("claude-test-in-key-only", P('formats: [{ format: "$a$" }], claude_test_key: 1'), []),
    ("name-specifier", P('formats: [{ format: "$a{name=x}$" }, { format: 5 }]'), []),
    ("missing-everything", '{ formats: [{ format: "$a$" }] }', []),
    ("empty-object", '{}', []),
    ("top-level-array", '[{ formats: [] }]', []),
    ("top-level-string", '"formats"', []),
    ("top-level-number", '42', []),
    ("only-subset", P('formats: [{ format: "$_=identifier$=$_=quoteOrSpace$" }]', attrs=''), [{"new": False, "only": ["R02", "R16"]}, {"new": True, "only": ["R14"]}, {"new": False, "only": []}]),
    ("line-fallback-to-ancestor", '{\n  attributes: {\n    "dataSource.name": "X"\n  },\n  formats: [\n    {\n      format: ".*$_=identifier$=$_=quoteOrSpace$"\n    }\n  ]\n}\n', []),
    # --- reader: accepted syntax
    ("reader-features", '\ufeff// lead\n/* block\ncomment */ { attributes: { %s, "dataSource.name": "a" + \'b\' +\n "c" }, formats: [{ format: \'$a$\\\'\\u0041\\d\\\n\', },,], "x-y.z@$": -.5e1, n: 0X1f, m: 5., k: 007, w: 1abc, v: -, u: NaN, t: -Infinity }' % BASE, []),
    ("reader-missing-commas", '{ attributes: { %s } formats: [{ format: "$a$" } { format: "$b$" }] }' % BASE, []),
    ("reader-single-quoted-keys", "{ 'attributes': { %s }, 'formats': [{ 'format': '$a$' }] }" % BASE, []),
    ("reader-line-continuation-lines", '{\n attributes: { %s },\n formats: [{ format: "a\\\nb\\\nc" },\n { format: "$_=identifier$=$_=quoteOrSpace$" }] }' % BASE, []),
    # --- reader: errors and their lines
    ("err-empty", '', []),
    ("err-whitespace", '  \n\t\n', []),
    ("err-comments-only", '// nothing\n/* here */\n', []),
    ("err-hash-comment", '# placeholder\n# lines\n', []),
    ("err-unterminated-comment", '{\n  a: 1 /* open\n', []),
    ("err-unterminated-string", '{\n  a: "abc\n\n', []),
    ("err-unterminated-string-trailing-backslash", '{ a: "abc\\', []),
    ("err-plus-not-string", '{\n a: "x" +\n 5 }', []),
    ("err-plus-at-eof", '{ a: "x" + ', []),
    ("err-missing-colon", '{\n  "it\'s" 1 }', []),
    ("err-missing-colon-eof", '{ abc', []),
    ("err-bad-key-char", '{\n  [a]: 1 }', []),
    ("err-bad-key-astral", '{ \U0001F680: 1 }', []),
    ("err-unexpected-char", '{ a: #x }', []),
    ("err-unexpected-control-char", '{ a: \x01 }', []),
    ("err-unexpected-nbsp", '{ a: \u00a0 }', []),
    ("err-unexpected-line-sep", '{ a: \u2028 }', []),
    ("err-unexpected-astral", '{\n\n a: \U0001F680 }', []),
    ("err-unexpected-quote-char", "{ a: ` }", []),
    ("err-unterminated-object", '{\n a: 1,\n', []),
    ("err-unterminated-array", '{ a: [1,\n 2', []),
    ("err-eof-after-colon", '{ a:\n', []),
    ("err-trailing-content", '{ a: 1 }\n}\n', []),
    ("err-trailing-content-second-object", '{ a: 1 }\n\n{ b: 2 }', []),
]


def _blocks(md: str):
    for i, m in enumerate(re.finditer(r"```[^\n]*\n(.*?)```", md, re.S), 1):
        yield i, m.group(1)


def _looks_parser_block(block: str) -> bool:
    return block.lstrip().startswith("{") and bool(
        re.search(r"\b(formats|aliasTo|patterns|lineGroupers|mappings)\"?\s*:", block))


def corpus():
    items = []
    for f in sorted(REPO.rglob("*")):
        rel = f.relative_to(REPO)
        if any(part in SKIP_DIRS for part in rel.parts) or rel.parts[:3] == ("s1-secops-mcp", "tests", "fixtures"):
            continue
        if not f.is_file():
            continue
        if f.suffix in EXTS:
            text = f.read_text(encoding="utf-8", errors="replace")
            try:
                obj, _ = pr.load_augmented_json(text)
            except pr.ParseError:
                # lint_parser.py keeps unparseable files so they get reported; keep the ones
                # named as parsers (templates with placeholders), for R00 parity.
                if "parser" in f.name.lower():
                    items.append((str(rel), text))
                continue
            if isinstance(obj, dict) and PARSER_KEYS & obj.keys():
                items.append((str(rel), text))
        elif f.suffix == ".md":
            md = f.read_text(encoding="utf-8", errors="replace")
            for i, block in _blocks(md):
                if _looks_parser_block(block):
                    items.append((f"{rel}#block{i}", block))
    return items


def run(text: str, opts: dict) -> dict:
    out = {"opts": opts}
    try:
        out["findings"] = [f.as_dict() for f in pr.lint_text(text, new=opts.get("new", False), only=opts.get("only"))]
    except Exception as e:  # the Python lint raises on some shapes; the JS port reports lintError
        out["exception"] = type(e).__name__
    return out


def build() -> dict:
    cases = []
    seen: dict[str, dict] = {}

    def add(cid: str, source: str, text: str, extra_runs=()):
        # Identical texts are linted once; later ids are kept as aliases of the first.
        digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        if digest in seen and not extra_runs:
            seen[digest].setdefault("aliases", []).append(cid)
            return
        runs = [run(text, {"new": False}), run(text, {"new": True})]
        runs += [run(text, o) for o in extra_runs]
        case = {"id": cid, "source": source, "text": text, "runs": runs}
        seen.setdefault(digest, case)
        cases.append(case)

    for source, text in corpus():
        add(source, source, text)
    for rid, (bad, good) in tl.CASES.items():
        add(f"test_lint_parser.CASES.{rid}.bad", "sdl-log-parser/tests/test_lint_parser.py", bad)
        add(f"test_lint_parser.CASES.{rid}.good", "sdl-log-parser/tests/test_lint_parser.py", good)
    for cid, text, extra_runs in EXTRA:
        add(f"synthetic.{cid}", "synthetic", text, extra_runs)

    rules = [{"id": r.id, "severity": r.severity, "title": r.title, "ref": r.ref} for r in pr.RULES]
    return {
        "generatedBy": "s1-secops-mcp/tests/fixtures/parser-lint/generate_expected.py",
        "source": "sdl-log-parser/scripts/parser_rules.py",
        "disclaimer": pr.OFFLINE_DISCLAIMER,
        "rules": rules,
        "cases": cases,
    }


def _same(a, b) -> bool:
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def check_cases(data: dict) -> list[str]:
    """Recompute every recorded case from its stored text and options (any layout)."""
    bad = []
    rules = [{"id": r.id, "severity": r.severity, "title": r.title, "ref": r.ref} for r in pr.RULES]
    if not _same(rules, data["rules"]):
        bad.append("rules")
    if data.get("disclaimer") != pr.OFFLINE_DISCLAIMER:
        bad.append("disclaimer")
    for c in data["cases"]:
        for r in c["runs"]:
            if not _same(run(c["text"], r["opts"]), r):
                bad.append(f"{c['id']}: {r['opts']}")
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
