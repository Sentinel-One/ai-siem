"""Structural tests for the `powerquery` skill. No network, no tenant.

These pin the things a careless edit would quietly break:

1. Every PowerQuery example in the skill's own markdown still passes the repo
   linter in `tools/run_evals.py`. The linter is imported, never reimplemented,
   so a new rule added there is enforced here on the next run.
2. The eval suite is structurally gradable and actually exercises `pq_valid`.
3. The detection-engineering section still documents the rule-type choice and
   the custom correlation-key shape, which is the part of this skill that is
   expensive to get wrong.

Run:
    python3 -m unittest discover -s powerquery/tests
"""
from __future__ import annotations

import importlib.util
import json
import pathlib
import re
import unittest

SKILL_DIR = pathlib.Path(__file__).resolve().parent.parent
ROOT = SKILL_DIR.parent


def _load_linter():
    """Import `tools/run_evals.py`, or return None where the repo has no such tree.

    A fixed `ROOT / "tools"` path exists only in this repo. Skills vendored into
    another repository land several levels deeper, and because this import runs
    at module scope the resulting FileNotFoundError aborted collection: the whole
    suite contributed no signal instead of failing anything visibly. Walk up for
    the linter, and skip only the tests that actually need it.
    """
    for base in [SKILL_DIR, *SKILL_DIR.parents]:
        cand = base / "tools" / "run_evals.py"
        if cand.is_file():
            spec = importlib.util.spec_from_file_location("run_evals", str(cand))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


LINTER = _load_linter()
NEEDS_LINTER = unittest.skipIf(
    LINTER is None, "tools/run_evals.py not present in this repository layout")

FENCE = re.compile(r"^```(\w*)\n(.*?)^```", re.M | re.S)
PQ_LANGS = {"text", "powerquery", "pq"}

# Blocks that deliberately show a WRONG query. The repo annotates these with a
# left-arrow callout or a "# Wrong" style comment; linting them would assert the
# opposite of what the docs are teaching.
COUNTER_EXAMPLE = re.compile(r"←|^\s*(?:#|//)\s*(?:wrong|bad|do not|don't)\b",
                             re.I | re.M)

# Floor on how many blocks get linted. Without it, an over-broad skip rule could
# hollow the test out while it still reported green.
MIN_BLOCKS = 120


# Other skills whose references carry PowerQuery bodies that agents copy into
# hunts and rules. Present only in the source repository layout; each is
# skipped when absent, so a vendored copy of this skill still runs.
OTHER_SKILLS = ("sdl-solutions", "mgmt-console-api", "soc-investigator", "sdl-dashboard")


def _pq_blocks():
    files = [SKILL_DIR / "SKILL.md"]
    files += sorted((SKILL_DIR / "examples").glob("*.md"))
    files += sorted((SKILL_DIR / "references").glob("*.md"))
    for other in OTHER_SKILLS:
        d = ROOT / other
        if d.is_dir():
            files += [d / "SKILL.md"] if (d / "SKILL.md").is_file() else []
            files += sorted((d / "references").glob("*.md"))
    for f in files:
        for lang, body in FENCE.findall(f.read_text(encoding="utf-8")):
            if lang not in PQ_LANGS:
                continue
            if COUNTER_EXAMPLE.search(body):
                continue
            yield f, body


class DocumentedQueriesLintClean(unittest.TestCase):
    @NEEDS_LINTER
    def test_examples_pass_the_repo_linter(self):
        failures = []
        for f, body in _pq_blocks():
            problems = LINTER.pq_problems(body)
            if problems:
                failures.append(
                    f"{f.relative_to(ROOT)}:\n{body.strip()[:200]}\n  -> "
                    + "; ".join(problems))
        self.assertEqual([], failures, "\n\n".join(failures))

    def test_enough_blocks_were_actually_linted(self):
        n = sum(1 for _ in _pq_blocks())
        self.assertGreaterEqual(
            n, MIN_BLOCKS,
            f"only {n} PowerQuery blocks linted; the skip rules have gone too "
            f"wide or the examples were deleted")


class EvalSuiteIsGradable(unittest.TestCase):
    def setUp(self):
        self.path = SKILL_DIR / "evals" / "evals.json"
        self.suite = json.loads(self.path.read_text(encoding="utf-8"))

    @NEEDS_LINTER
    def test_structure_is_clean(self):
        errs = LINTER.check_structure(self.suite, self.path)
        self.assertEqual([], errs, "\n".join(errs))

    def test_every_case_has_assertions(self):
        for case in self.suite["evals"]:
            self.assertTrue(case.get("assertions"),
                            f"case {case.get('name')} grades nothing")

    def test_suite_exercises_the_pq_linter(self):
        kinds = {a["type"] for c in self.suite["evals"] for a in c["assertions"]}
        self.assertIn("pq_valid", kinds,
                      "a PowerQuery suite that never runs pq_valid is not "
                      "testing the syntax rules this skill exists for")


class DetectionEngineeringDocumented(unittest.TestCase):
    def setUp(self):
        self.skill = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")

    def test_rule_type_choice_documented(self):
        for token in ("`events`", "`correlation`", "`scheduled`"):
            self.assertIn(token, self.skill,
                          f"rule-type table no longer mentions {token}")

    def test_custom_correlation_key_shape_documented(self):
        self.assertIn("entitiesAndFields", self.skill)
        self.assertIn("list of lists", self.skill)
        self.assertRegex(self.skill, r"(?i)duplicate alias",
                         "the unique-alias constraint is no longer documented")

    def test_entity_binding_documented(self):
        self.assertIn("entityMappings", self.skill)
        self.assertRegex(self.skill, r"(?i)unknown device")

    def test_banned_sort_and_head_forms_documented(self):
        self.assertRegex(self.skill, r"sort\s+count\s+desc")
        self.assertRegex(self.skill, r"(?i)\bnot a valid initial filter\b|"
                                     r"\*\* alone is NOT a valid initial filter")


class LiveFindings20261009(unittest.TestCase):
    """Facts measured live 2026-10-09 on three consoles."""

    def setUp(self):
        ref = SKILL_DIR / "references"
        self.rules = (ref / "detection-rules.md").read_text(encoding="utf-8")
        self.ds = (ref / "datasource-command.md").read_text(encoding="utf-8")
        self.lrq = (ref / "lrq-api.md").read_text(encoding="utf-8")

    def test_assets_list_queries_sort_on_id_then_let(self):
        self.assertIn("must start with `| sort id | let …` before `columns`", self.ds)
        self.assertIn("Never show `ipAddress` as the device's IP", self.ds)

    def test_scheduled_rules_toggle_error_is_a_console_setting(self):
        self.assertIn("4000010", self.rules)
        self.assertIn("scheduled rules toggle not enabled for scope site", self.rules)
        self.assertRegex(self.rules, r"(?i)per-console setting")
        self.assertRegex(self.rules, r"(?i)do not retry")

    def test_scheduled_rule_limit_is_documented(self):
        self.assertIn(
            "Reached the limit of 300 enabled scheduled rules for this account. "
            "To raise it, contact support to request a higher limit.", self.rules)
        self.assertRegex(self.rules, r"(?i)count headroom before a bulk deploy")

    def test_disable_streaks_logic_lives_under_scheduled_params(self):
        self.assertIn("`data.scheduledParams.disableStreaksLogic`", self.rules)
        self.assertIn("data: dict_values(['disableStreaksLogic']): Unknown field",
                      self.rules)

    def test_datasource_inventories_use_their_own_site_column(self):
        self.assertRegex(self.ds, r"`vulnerabilities` and `misconfigurations` use `siteId`")
        self.assertIn("filter siteId='<siteId>'", self.ds)
        self.assertRegex(self.ds, r"`alerts` has no site column")
        # assets columns are named but explicitly not validated.
        self.assertRegex(self.ds, r"s1OnboardedSiteId[^\n]*not yet validated")

    def test_site_id_string_and_number_forms(self):
        self.assertRegex(self.lrq, r"(?i)`site\.id` is stored as a string on some "
                                   r"events and as a number on others")
        self.assertIn("`site.id='<siteId>'`, which matches both forms", self.lrq)

    def test_lrq_api_copies_stay_identical(self):
        mine = (SKILL_DIR / "references" / "lrq-api.md").read_bytes()
        for sibling in ("sdl-api", "mgmt-console-api"):
            other = ROOT / sibling / "references" / "lrq-api.md"
            if other.is_file():
                self.assertEqual(mine, other.read_bytes(),
                                 f"powerquery and {sibling} copies of lrq-api.md diverged")

    def test_correlation_window_does_not_deduplicate(self):
        self.assertIn("A window also does not deduplicate.", self.rules)
        self.assertRegex(self.rules, r"two seeds of 10 matching events.*\n?.*raised two alerts|raised two alerts")


class MeteringRewriteAtTopLevelPipe(unittest.TestCase):
    """s1-secops-mcp 1.6.1: the metering and site terms go in at the first
    top-level pipe, outside any subquery in the initial filter."""

    def setUp(self):
        self.skill = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
        lrq = (SKILL_DIR / "references" / "lrq-api.md").read_text(encoding="utf-8")
        self.metering_section = lrq.split("## Ingest metering and site scope")[1].split("\n## ")[0]

    def test_metering_section_states_current_behaviour(self):
        self.assertIn("s1-secops-mcp 1.6.1 inserts the automatic predicate at the first top-level `|`",
                      self.metering_section)
        self.assertIn("parenthesis depth 0", self.metering_section)
        self.assertRegex(self.metering_section, r"`site\.id` term[^\n]*same point")
        self.assertIn("On s1-secops-mcp 1.6.0, upgrade to 1.6.1.", self.metering_section)

    def test_no_known_issue_narrative(self):
        self.assertNotIn("Known issue", self.skill)
        row = next(line for line in self.skill.splitlines()
                   if line.startswith("| `includeMetering`"))
        self.assertIn("first top-level", row)
        self.assertNotIn("1.6.0", row)

    def test_live_cases_cover_both_subquery_forms(self):
        cases = {c["id"]: c for c in json.loads(
            (SKILL_DIR / "tests" / "live" / "pq_live_cases.json").read_text())["cases"]}
        bare = cases["subquery-in-initial-filter"]["query"]
        self.assertNotIn("logVolume", bare)
        self.assertRegex(bare, r"\bin \(.*\|.*\) \|")
        self.assertIn("tag != 'logVolume'", cases["subquery-in-initial-filter-with-metering"]["query"])
        for c in cases.values():
            self.assertNotRegex(c.get("doc", ""), r"(?i)reproduce .*bug")

    def test_mcp_rewrite_mode_imports_the_tool(self):
        # The runner must execute the MCP's own modules, never a private copy of the split.
        tool = ROOT / "tools" / "pq_live_regression.py"
        if not tool.is_file():
            self.skipTest("tools/pq_live_regression.py not present in this layout")
        src = tool.read_text(encoding="utf-8")
        self.assertIn('"metering.js"', src)
        self.assertIn('"lrq-scope.js"', src)
        self.assertIn("addSiteFilter(", src)
        self.assertIn("excludeMetering(", src)
        self.assertIn('"--site"', src)
        self.assertNotIn("def _first_top_level_pipe", src)


class CustomCorrelationEntities(unittest.TestCase):
    """Custom correlation entity facts (live-validated on the rule-create API)."""

    def setUp(self):
        self.rules = (SKILL_DIR / "references" / "detection-rules.md").read_text(encoding="utf-8")
        a = self.rules.index('### Correlation (`queryType: "correlation"`)')
        b = self.rules.index('### Scheduled (`queryType: "scheduled"`)')
        self.section = self.rules[a:b]

    def test_group_model_and_live_table_kept(self):
        self.assertIn("**Fields inside one group are OR'd.**", self.section)
        self.assertIn("**Groups are AND'd.**", self.section)
        self.assertIn("`[[\"actor\"],[\"target\"]]`, two sub-queries", self.section)
        self.assertIn("entityFields contains duplicate alias(es)", self.section)

    def test_no_history_narrative(self):
        for phrase in ("previously", "used to", "earlier versions", "lesson"):
            self.assertNotIn(phrase, self.section.lower())
        self.assertNotIn("\u2014", self.section)
        self.assertNotIn("\u2013", self.section)

    def test_availability_and_builtin_field_sets(self):
        self.assertRegex(self.section, r"(?i)Custom grouping ships with Platform Detections")
        self.assertRegex(self.section, r"Entity type \*\*Custom\*\*")
        for row in ("| Process | `src.process.uid` AND `agent.uuid` |",
                    "| Device | `agent.uuid` OR `device.uid` |",
                    "| Storyline | `src.process.storyline.id` AND `agent.uuid` |"):
            self.assertIn(row, self.section)
        self.assertIn("`event.login.userName`", self.section)
        self.assertIn("`dst.ip.address` OR `src.ip.address`", self.section)

    def test_limits(self):
        self.assertIn("`10`, `30`, `60`, `240`, `480`, `720`", self.section)
        self.assertIn("You must provide between 1 and 10 queries.", self.section)
        self.assertIn("sub_query exceeds maximum length of 8192 characters", self.section)
        self.assertIn("2,000,000", self.section)
        self.assertRegex(self.section, r"Do not start a sub-query with `!`")
        self.assertIn('`os = "windows"`', self.section)

    def test_field_name_regex_and_reserved_names(self):
        self.assertIn(r"`^[a-zA-Z][a-zA-Z0-9_]*(\[[0-9]+\])?(\.[a-zA-Z][a-zA-Z0-9_]*(\[[0-9]+\])?)*$`",
                      self.section)
        for name in ("account.id", "account.name", "accountid", "filterpurpose",
                     "ruleid", "rule.id", "filterid", "oempurpose"):
            self.assertIn(f"`{name}`", self.section)
        self.assertIn("rejected by denylist rule exact_aliases=", self.section)
        # The concatenated forms were never real names.
        self.assertNotIn("filterpurposeruleid", self.section)
        self.assertNotIn("accountidoempurpose", self.section)

    def test_fanout_and_aliasing(self):
        self.assertIn("cartesian", self.section)
        self.assertRegex(self.section, r"(?i)cool-off period does \*\*not\*\* fix")
        self.assertRegex(self.section, r"(?i)never alias an IP field with a host-name field")
        self.assertIn("`real_user` and `effective_user` are related, not\naliases", self.section)

    def test_active_response_singleton_groups_and_rbac(self):
        self.assertIn("network_quarantine requires entity key with singleton group [agent.uuid]",
                      self.section)
        self.assertIn("treat_as_threat requires entity key with singleton groups", self.section)
        for perm in ("Endpoints: Disconnect from\n  network", "Endpoint Threats: Mark suspicious",
                     "Endpoint Threats: Mark threat"):
            self.assertIn(perm, self.section)
        self.assertIn("HTTP 403", self.section)
        self.assertRegex(self.section, r"(?i)suppressed by the rule's cool-off period gets no\s+mitigation")

    def test_decision_table_troubleshooting_and_dac(self):
        self.assertIn("#### Choosing the key across sources", self.section)
        self.assertRegex(self.section, r"enrich upstream")
        self.assertIn("#### Troubleshooting a correlation rule", self.section)
        for item in ("**Not firing.**", "**Duplicate alerts.**", "**Auto-disabled.**",
                     "**Active Response greyed out or refused.**"):
            self.assertIn(item, self.section)
        self.assertIn("`correlationParams: { entity: Custom, entitiesAndFields: [[...]] }`", self.section)

    def test_accepted_mitigation_layouts_and_identifier_types(self):
        self.assertIn('`[["agent.uuid"], ["src.process.uid"]]`', self.section)
        self.assertIn('`[["agent.uuid"], ["src.process.storyline.id"]]`', self.section)
        enum = ("`agent.uuid`, `cloud_resource_id`, `distinguished_name`, `hostname`, "
                "`mac_addresses`, `object_guid`, `object_sid`, `serial_number`, "
                "`user_principal_name`")
        self.assertIn(enum, self.rules)

    def test_new_custom_example_uses_a_60_minute_window(self):
        block = self.section.split("#### Custom correlation key")[1]
        first = re.search(r'"windowMinutes":\s*(\d+)', block)
        self.assertEqual(first.group(1), "60")

    def test_skill_points_at_the_reference(self):
        skill = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
        self.assertRegex(skill, r"Custom entities \([^\n]*\): `references/detection-rules\.md`, "
                                r"\"Custom correlation key\"")

    def test_public_doc_consistent(self):
        doc = ROOT / "docs" / "detection-rule-types.md"
        if not doc.is_file():
            self.skipTest("docs/detection-rule-types.md not present in this layout")
        text = doc.read_text(encoding="utf-8")
        self.assertIn("`10`, `30`, `60`, `240`, `480`, `720`", text)
        self.assertIn("1 to 10 entries", text)
        self.assertIn("`agent.uuid` alone in its own group", text)
        self.assertIn("entity: Custom", text)


class OutputFileUnderDocker(unittest.TestCase):
    """1.5.4: the outputFile row tells Claude what to say when no folder is shared."""

    def test_outputfile_row_points_at_install_output_dir(self):
        text = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
        row = next(line for line in text.splitlines() if line.startswith("| `outputFile`"))
        self.assertIn("install --output-dir", row)
        self.assertIn("-OutputDir", row)
        self.assertIn("do not ask them to set `S1_OUTPUT_DIRS`", row)


class MarkdownConventions(unittest.TestCase):
    """Enforce sync.sh punctuation rules across every powerquery Markdown file."""

    def test_no_en_or_em_dashes(self):
        bad = []
        for md in sorted(SKILL_DIR.rglob("*.md")):
            for lineno, line in enumerate(md.read_text(encoding="utf-8").splitlines(), 1):
                for ch, label in (("\u2013", "U+2013 EN DASH"), ("\u2014", "U+2014 EM DASH")):
                    if ch in line:
                        bad.append(f"{md.relative_to(SKILL_DIR)}:{lineno} ({label})")
        self.assertEqual([], bad, "Disallowed dashes found:\n" + "\n".join(bad))


class ExecutionContract(unittest.TestCase):
    """Pin PR #163/#164 + offline LOG export documentation in SKILL.md."""

    def setUp(self):
        self.skill = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")

    def test_log_export_documentation_and_json_example(self):
        for token in ("`previewRows`", "`logRowFormat`", "truncatedByServerCap",
                      "anySliceTruncated", "observedStart", "observedEnd", "undatedRows"):
            self.assertIn(token, self.skill)
        json_blocks = [body for lang, body in FENCE.findall(self.skill) if lang == "json"]
        parsed = [json.loads(b) for b in json_blocks]
        log_ex = next((obj for obj in parsed if obj.get("queryType") == "LOG"), None)
        self.assertIsNotNone(log_ex, "SKILL.md must include a valid JSON offline LOG export example")
        self.assertEqual(log_ex.get("logRowFormat"), "event")
        self.assertEqual(log_ex.get("previewRows"), 0)
        self.assertIn("outputFile", log_ex)

    def test_elapsed_and_sibling_failure_contract(self):
        for token in ("`elapsedMs`", "sliceSummary", "cancels active/queued sibling slices",
                      "partialResultsDueToTimeLimit"):
            self.assertIn(token, self.skill)


class SlicingGuidance(unittest.TestCase):
    """Pin reconciled parallel vs sequential slicing matrix and cost links."""

    def setUp(self):
        self.skill = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
        self.lrq = (SKILL_DIR / "references" / "lrq-api.md").read_text(encoding="utf-8")

    def test_skill_links_cost_and_slicing_matrix(self):
        self.assertIn("references/query-cost.md", self.skill)
        self.assertIn("references/lrq-api.md#slicing-decision-matrix", self.skill)
        self.assertIn("## Slicing decision matrix", self.lrq)
        self.assertIn("sequential", self.skill.lower())
        self.assertIn("savelookup", self.skill)
        self.assertNotIn("the tool does not check them", self.skill)


class SkillLoadBudget(unittest.TestCase):
    """Prevent silent entrypoint bloat from eroding progressive disclosure."""

    def test_entrypoint_byte_budget(self):
        size = (SKILL_DIR / "SKILL.md").stat().st_size
        self.assertLessEqual(
            size, 28_000,
            f"powerquery/SKILL.md grew to {size} bytes (ceiling 28,000); move detail to references/",
        )


class LinterTierTests(unittest.TestCase):
    """Prove Tier 1, Tier 2, and Tier 3 rules catch real bugs and pass clean controls."""

    @NEEDS_LINTER
    def test_tier1_hard_syntax_rules(self):
        bad_cases = [
            "event.type='Process Creation' | group n=count_distinct(endpoint.name)",
            "event.type='Process Creation' | group n=count(distinct endpoint.name)",
            "event.type='Process Creation' | group n=count_if(src.process.pid > 0)",
            "event.type='Process Creation' | group n=sum(if(src.process.pid > 0, 1, 0))",
            "event.type='Process Creation' | columns *",
            "event.type='Process Creation' src.process.name not in ('a.exe')",
            "event.type='Process Creation' | group n=count(endpoint.name = *)",
            "dataSource.name='Okta' user.name =:anycase 'alice@example.com'",
            "event.type='Process Creation' | group n=count() by endpoint.name | transpose endpoint.name | limit 5",
            "event.type='Process Creation' | union (event.type='DNS Resolved')",
            "event.type='Process Creation' | group f=first(endpoint.name) by agent.uuid",
            "src.process.name in (event.type='DNS Resolved' | group 1 by src.process.name) | nolimit",
            "event.type='Process Creation' | group n=round(avg(src.process.pid)) by endpoint.name",
            "event.type='Process Creation' | columns resources[0].name",
        ]
        for q in bad_cases:
            self.assertTrue(LINTER.pq_problems(q), f"Tier 1 missed: {q}")

        good_cases = [
            "| union (event.type='Process Creation'), (event.type='DNS Resolved')",
            "event.type='Process Creation' | sort timestamp | group f=first(endpoint.name) by agent.uuid",
            "event.type='Process Creation' | let note = '| head 10 | count_distinct(x)' | limit 5",
            "dataSource.name='Okta' user.name in:anycase ('alice@example.com') | group n=count(user.name != null)",
            "event.type='Process Creation' | let note = 'resources[0].name round(x)' | limit 5",
            "event.type='Process Creation' endpoint.name = {{trigger.data.resources[0].name}} | limit 5",
        ]
        for q in good_cases:
            self.assertEqual([], LINTER.pq_problems(q), f"Tier 1 false positive on: {q}")

    @NEEDS_LINTER
    def test_tier2_perf_and_tier3_summary_rules(self):
        self.assertTrue(LINTER.pq_perf_problems("src.process.cmdline contains 'a' or src.process.cmdline contains 'b'"))
        self.assertTrue(LINTER.pq_perf_problems("event.type='Process Creation' | group arr=array_agg_distinct(endpoint.name)"))
        self.assertTrue(LINTER.pq_perf_problems("| datasource assets | top 10 count() by assetStatus"))
        self.assertTrue(LINTER.pq_perf_problems("event.type='Process Creation' | let s=format('%s', endpoint.name) | group n=count() by s"))
        self.assertEqual([], LINTER.pq_perf_problems(
            "event.type='Process Creation' src.process.cmdline contains ('a','b') | group arr=array_agg_distinct(endpoint.name, 20) by endpoint.name"
        ))

        self.assertTrue(LINTER.pq_summary_problems("event.type='Process Creation' | limit 10"))
        self.assertTrue(LINTER.pq_summary_problems("event.type='Process Creation' | group n=count() by bucket=timebucket('10s')"))
        self.assertTrue(LINTER.pq_summary_problems("event.type='Process Creation' | group n=count() by timestamp"))
        self.assertTrue(LINTER.pq_summary_problems("event.type='Process Creation' | group n=count() | compare timeshift('-1d')"))
        self.assertEqual([], LINTER.pq_summary_problems(
            "dataSource.name='SentinelOne' event.type='Process Creation' | group n=count() by bucket=timebucket('1m'), endpoint.name | group n=sum(n) by bucket=timebucket(bucket, '1h'), endpoint.name"
        ))


if __name__ == "__main__":
    unittest.main()
