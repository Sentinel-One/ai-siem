"""Regression tests for powerquery/scripts/pq_lint.py.

Every query here is synthetic. Each rule has at least one query it must flag and,
where a near miss is easy to write, one valid query it must leave alone.
Run: python3 -m unittest powerquery/tests/test_pq_lint.py
"""
from __future__ import annotations

import importlib.util
import json
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
ENGINE = ROOT / "powerquery" / "scripts" / "pq_lint.py"
CASES = ROOT / "powerquery" / "tests" / "live" / "pq_live_cases.json"

_spec = importlib.util.spec_from_file_location("pq_lint", ENGINE)
pq_lint = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("pq_lint", pq_lint)
_spec.loader.exec_module(pq_lint)

S = "dataSource.name='SentinelOne' "

# (rule, query that must be flagged, rule_type)
BAD = [
    ("E_BARE_STAR", "* | group n=count()", None),
    ("E_HEAD", S + "// don't\n| filter msg contains 'y' | head 5", None),
    ("E_INDEXED_ARRAY_QUOTED", S + '| group n=count() by "a[0].b"', None),
    ("E_ANY_QUOTED_FIELD", "any(actor.email, 'Source User') contains \"x\" | limit 1", None),
    ("E_ANY_QUOTED_FIELD", S + "| filter all(endpoint.name, \"Source User\") contains 'x'", None),
    ("E_NULL_EQ", S + "| filter src.process.name == null | limit 5", None),
    ("E_NULL_EQ", S + "src.process.name = null", None),
    ("E_BARE_NEGATION", S + "!src.process.name", None),
    ("E_BARE_NEGATION", S + "| filter !x contains 'a'", None),
    ("E_NOT_IN", S + "src.process.name not in ('a.exe')", None),
    ("E_NOT_IN", S + "| filter src.process.name not in ('a.exe')", None),
    ("E_NOT_IN", S + "src.process.name not in ('a.exe', 'b.exe')", None),
    ("W_UNION_BRANCH_GROUP", "| union (event.type='A'), (event.type='B') | group n=count() by event.type", None),
    ("E_COUNT_PRESENCE", S + "| group n=count(src.process.name = *)", None),
    ("E_NOT_STAR", S + "src.process.name != *", None),
    ("E_INDEXED_ARRAY", S + "| columns resources[0].name", None),
    ("E_BRACKET_KEY", S + "| let s = a['Sensitive Data']", None),
    ("E_DOT_QUOTE", S + "| columns a.\"b c\"", None),
    ("E_HEAD", S + "| head 5", None),
    ("E_SORT_DIRECTION", S + "| group n=count() by endpoint.name | sort n desc", None),
    ("E_UNKNOWN_FUNCTION", S + "| let r = round(x)", None),
    ("E_UNKNOWN_FUNCTION", S + "| let r = coalesce(a, b)", None),
    ("E_UNKNOWN_FUNCTION", S + "| group n=count(distinct endpoint.name)", None),
    ("E_UNKNOWN_FUNCTION", S + "| group n=sum(if(x > 0, 1, 0))", None),
    ("E_BACKTICK", S + "| columns `endpoint.name`", None),
    ("E_COLUMNS_STAR", S + "| columns *", None),
    ("E_UNION_POSITION", S + "| union (event.type='DNS Resolved')", None),
    ("E_TRANSPOSE_POSITION", S + "| group n=count() by a | transpose a | limit 5", None),
    ("E_COMPARE_POSITION", S + "| group n=count() | compare timeshift('-1d') | limit 5", None),
    ("E_LET_DUPLICATE", S + "| let a = 1 | let a = 2", None),
    ("E_HYPHEN_ARITH", S + "| group total=count(), lo=min(x) | let d = total-lo", None),
    ("E_HYPHEN_ARITH", S + "| let a = 1 | let d = a-src.process.pid", None),
    ("W_HYPHEN_FIELD", S + "| let d = src.process.pid-tgt.process.pid", None),
    ("E_HYPHEN_ARITH", S + "src.process.pid=* | let d = src.process.pid-tgt.process.pid", None),
    ("E_FIRST_LAST_NO_SORT", S + "| group f=first(endpoint.name) by agent.uuid", None),
    ("E_NOLIMIT_SUBQUERY", "src.process.name in (event.type='DNS Resolved' | group 1 by src.process.name) | nolimit", None),
    ("E_ANYCASE_EQ", S + "user.name =:anycase 'jdoe'", None),
    ("E_BACKSLASH_QUOTE", S + "src.process.user = 'CORP\\'", None),
    ("E_REGEX_BACKSLASH", S + "src.process.cmdline matches '\\s-enc'", None),
    ("E_REGEX_BACKSLASH", S + "src.process.cmdline matches '[a-z]\\+[a-z]'", None),
    ("E_REGEX_BACKSLASH", S + "src.process.cmdline matches '[a\\-c]x'", None),
    ("W_REGEX_BACKSLASH", S + "src.process.cmdline matches 'cmd\\.exe'", None),
    ("E_CONTRADICTION", "dataSource.name='A' dataSource.name='B'", None),
    ("W_EDR_FIELD", S + "dns.request contains 'x'", None),
    ("W_LITERAL_BACKSLASH", S + "src.process.user in ('corp\\jdoe')", None),
    ("W_WRITE_COMMAND", S + "| group n=count() by a | savelookup 't'", None),
    ("I_PLACEHOLDER", S + "| filter name contains:anycase('<APP_NAME>')", None),
    ("E_SCHEDULED_NO_GROUP", S + "event.type='Process Creation' | limit 5", "scheduled"),
    ("W_AGG_QUOTED_NUMBER", S + "| group n=count(src.process.pid = '8652')", None),
    ("W_POST_GROUP_QUOTED_NUMBER", S + "| group n=count() by p = src.process.pid | filter p = '8652'", None),
    ("W_LET_QUOTED_NUMBER", S + "| let x = number(src.process.pid) | filter x > '0'", None),
]

# Valid queries that must produce no error.
GOOD = [
    S + "cmd contains 'list[1]' | limit 5",
    S + "cmd in ('a[0]', 'b[1]') | limit 5",
    S + "| limit 100 | filter owner == null",
    S + "| group n=count() by owner | filter owner == null",
    "| group ct=count() by event.type | sort -ct | limit 5",
    S + "| filter ts != null | limit 1",
    S + "| filter serverHost=* | limit 1",
    S + '| filter "Source User" contains:anycase("a") | limit 1',
    S + "| filter p contains 'exe' | limit 1",
    S + "| nolimit",
    S + "| filter name contains:anycase('{{app_name}}') | sort -ts | limit 10",
    S + "!(src.process.name = *)",
    S + "!(src.process.name in ('a.exe'))",
    S + "| group n=count(src.process.name == null), m=count(src.process.name != null)",
    S + "| let y = src.process.name == null ? 1 : 0 | limit 1",
    S + "| lookup excl = v from t by k = src.process.name | filter excl = null",
    "| union (event.type='Process Creation'), (event.type='DNS Resolved')",
    "| join a=(| union (x='1'), (x='2')), b=(y='3') on k",
    "| union (x='1' | group n=count() by k), (x='2' | group n=count() by k) | group t=sum(n) by k",
    "| union (x='1' | columns k, v), (x='2' | columns k, v) | group n=count() by k",
    S + "| group n=count() by a | transpose a // trailing comment",
    "| union (" + S + "| let a = 1), (" + S + "| let a = 2)",
    S + "src.process.cmdline matches '\\\\s-enc'",
    S + "src.process.user in ('corp\\\\jdoe')",
    S + "| sort timestamp | group f=first(endpoint.name) by agent.uuid",
    S + "| let note = '| head 10 | count_distinct(x)' | limit 5",
    S + "| group hits=count() by <secondary-discriminator> | sort -hits",
    S + "| columns timestamp, detail-type | limit 5",
    S + "| group n=count() by detail-type",
    S + "| let d = detail-type | filter type = 'x'",
    S + "| filter detail-type = 'x' | columns d = detail-type",
    "dataSource.name='A' (x = 'a') (x = 'b')",
    "Response (note = \"no hash\") then (note = \"clean\")",
    S + "| limit 1 // the user's host",
]


class EngineRules(unittest.TestCase):
    def test_bad_queries_are_flagged(self):
        missed = []
        for rule, q, rt in BAD:
            got = [f["rule"] for f in pq_lint.lint(q, rule_type=rt)]
            if rule not in got:
                missed.append(f"{rule}: {q!r} -> {got}")
        self.assertEqual([], missed, "\n".join(missed))

    def test_valid_queries_have_no_errors(self):
        noisy = []
        for q in GOOD:
            errs = [f["rule"] for f in pq_lint.lint(q) if f["severity"] == "error"]
            if errs:
                noisy.append(f"{q!r} -> {errs}")
        self.assertEqual([], noisy, "\n".join(noisy))

    def test_escaped_quotes_and_comments_are_not_single_backslashes(self):
        clean = [
            S + 'tgt.process.cmdline contains "a\\"b" | limit 1',
            S + "tgt.process.cmdline contains 'a\\'b' | limit 1",
            "// Sage's files under C:\\Windows\\Temp\n" + S + "| group n=count()",
            "any(actor.email, user.name) contains 'x' | limit 1",
        ]
        for q in clean:
            rules = [f["rule"] for f in pq_lint.lint(q)]
            self.assertNotIn("W_LITERAL_BACKSLASH", rules, q)
            self.assertNotIn("E_ANY_QUOTED_FIELD", rules, q)
        self.assertIn("W_LITERAL_BACKSLASH", [f["rule"] for f in pq_lint.lint(S + "tgt.file.path contains 'C:\\Windows' | limit 1")])

    def test_quoted_numbers_where_sdl_converts_them_are_not_flagged(self):
        for q in (S + "src.process.pid = '8652' | group n=count()",
                  S + "| filter src.process.pid > '8000' | group n=count()",
                  S + "| group n=count(src.process.pid in ('8652'))",
                  S + "| group n=count(src.process.name = 'cmd.exe')",
                  S + "| group n=count() by p = src.process.pid | filter p = 8652",
                  S + "// count(p = '5')\n| limit 1",
                  S + "| let p = src.process.pid | filter p > '0'",
                  S + "| let a = 1, p = src.process.pid | filter p = '5'",
                  S + "| let s = lower(src.process.name) | filter s = '5'",
                  S + "| let x = number(src.process.pid) | filter x > 0",
                  S + "| let x = 5 | filter y = '5'"):
            rules = {x["rule"] for x in pq_lint.lint(q)}
            self.assertFalse(rules & {"W_AGG_QUOTED_NUMBER", "W_POST_GROUP_QUOTED_NUMBER", "W_LET_QUOTED_NUMBER"}, q)

    def test_regex_backslash_split(self):
        cases = {"'\\s-enc'": "E_REGEX_BACKSLASH", "'\\bexe\\b'": "E_REGEX_BACKSLASH", "'\\(x86\\)'": "E_REGEX_BACKSLASH",
                 "'[a\\-c]'": "E_REGEX_BACKSLASH", "'x\\'": None, "'cmd\\.exe\\/'": "W_REGEX_BACKSLASH",
                 "'a\\,b'": "W_REGEX_BACKSLASH", "'a\\/b'": None, "'a\\:b'": None, "'a\\-b'": None,
                 "'cmd\\\\.exe'": None, "'\\\\[a\\-c]'": None, "'\\.exe\\b'": "E_REGEX_BACKSLASH"}
        for lit, want in cases.items():
            rules = {f["rule"] for f in pq_lint.lint(S + "src.process.cmdline matches " + lit)}
            got = rules & {"E_REGEX_BACKSLASH", "W_REGEX_BACKSLASH"}
            self.assertEqual(got, {want} if want else set(), lit)

    def test_placeholders_skip_windows_variables_and_literals(self):
        flagged = ("<APP_NAME>", "%HOSTNAME%", "%USERNAME%", "%AGENT_UUID%")
        literal = ("%TEMP%", "%SystemRoot%", "%AppData%", "%USERDNSDOMAIN%", "%C0%", "%c0%", "%s%", "%dT%")
        for v in flagged:
            self.assertIn("I_PLACEHOLDER", {f["rule"] for f in pq_lint.lint(S + f"tgt.file.path contains '{v}' | limit 1")}, v)
        for v in literal:
            self.assertNotIn("I_PLACEHOLDER", {f["rule"] for f in pq_lint.lint(S + f"tgt.file.path contains '{v}' | limit 1")}, v)
        self.assertNotIn("I_PLACEHOLDER", {f["rule"] for f in pq_lint.lint("// replace <HOST>\n" + S + "| limit 1")})

    def test_let_computed_numbers(self):
        for let in ("x = 5", "x = number(src.process.pid)", "x = src.process.pid + 0",
                    "x = len(src.process.name)", "a = src.process.pid, x = 7"):
            rules = {f["rule"] for f in pq_lint.lint(S + f"| let {let} | filter x != '5'")}
            self.assertIn("W_LET_QUOTED_NUMBER", rules, let)

    def test_finding_shape(self):
        f = pq_lint.lint("* | head 5")[0]
        self.assertEqual({"rule", "severity", "message", "fix", "case"}, set(f))
        self.assertEqual(pq_lint.lint("* | head 5"), pq_lint.lint_query("* | head 5"))

    def test_opt_in_tiers(self):
        self.assertEqual([], [f for f in pq_lint.lint(S + "| limit 10") if f["severity"] == "summary"])
        self.assertTrue(pq_lint.summary(S + "| limit 10"))
        self.assertTrue(pq_lint.perf(S + "| group a=array_agg_distinct(endpoint.name)"))


class Speed(unittest.TestCase):
    def test_long_queries_lint_in_linear_time(self):
        import time
        for q in ("a=* | filter " + "a." * 50000,
                  "a=* " + " ".join(f"f{i}='v'" for i in range(50000))):
            t = time.time()
            pq_lint.lint(q)
            pq_lint.perf(q)
            self.assertLess(time.time() - t, 5, f"lint took {time.time() - t:.1f}s on {len(q)} chars")


class Catalogue(unittest.TestCase):
    def test_every_rule_is_complete(self):
        for rid, (sev, msg, fix, evidence, case) in pq_lint.RULES.items():
            self.assertIn(sev, {"error", "warning", "info", "perf", "summary"}, rid)
            self.assertTrue(msg and fix, rid)
            self.assertNotIn("\u2014", msg + fix, rid)
            self.assertNotIn("\u2013", msg + fix, rid)

    def test_case_ids_exist_in_the_live_suite(self):
        ids = {c["id"] for c in json.loads(CASES.read_text())["cases"]}
        missing = sorted({r[4] for r in pq_lint.RULES.values() if r[4]} - ids)
        self.assertEqual([], missing)


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-I", str(ENGINE), *args], capture_output=True, text=True)

    def test_exit_codes(self):
        self.assertEqual(1, self.run_cli("--query", "* | head 5").returncode)
        self.assertEqual(0, self.run_cli("--query", S + "| limit 5").returncode)

    def test_rules_catalogue(self):
        r = self.run_cli("--rules")
        self.assertEqual(0, r.returncode)
        self.assertIn("E_NULL_EQ", r.stdout)


if __name__ == "__main__":
    unittest.main()
