"""Exercise Markdown and offline HTML publication using only the standard library."""

from html.parser import HTMLParser
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


SKILL = Path(__file__).resolve().parents[1]
CASE = SKILL / "scripts/postmortem/storyline_case.py"
BUILDER = SKILL / "scripts/postmortem/build_report.py"
ANNEX = SKILL / "scripts/postmortem/gen_query_annex.py"
SIBLING_REPORT = SKILL.parent / "soc-investigator" / "evals/fixtures/correct-run/medium_run/report.md"
spec = importlib.util.spec_from_file_location("incident_report_builder", BUILDER)
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
QUERY = "event.type = 'Process Creation'\n| columns event.time, endpoint.name"


class Guards(unittest.TestCase):
    def test_placeholders_and_each_skeleton_chapter(self):
        for value in ("TODO", "tbd", "XXX", "AUTHOR:", "lorem ipsum", "FixMe", "%%ORG%%", "%%lower-case%%"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "placeholder"):
                builder.check_guards(value)
        # Every chapter of every skeleton must block publication until it is written.
        for name, expected in (("body_skeleton.md", 11), ("body_skeleton_single_alert.md", 6),
                               ("body_skeleton_non_endpoint.md", 9)):
            skeleton = (SKILL / "assets/postmortem" / name).read_text(encoding="utf-8")
            chapters = re.split(r"(?m)^# ", skeleton)[1:]
            self.assertEqual(len(chapters), expected, name)
            for chapter in chapters:
                with self.subTest(skeleton=name, chapter=chapter.splitlines()[0]), \
                        self.assertRaisesRegex(ValueError, "placeholder"):
                    builder.check_guards(chapter)

    def test_blame_wording_is_review_only(self):
        for wording in ("failed to", "should have", "negligence", "missed", "mistake", "fault", "blame",
                        "careless", "oversight", "lapse", "neglect", "inexcusable", "unacceptable"):
            with self.subTest(wording=wording):
                warnings = builder.check_guards("Evidence of " + wording, source="chapter")
                self.assertTrue(any("REVIEW chapter" in w and wording in w for w in warnings))
        self.assertEqual(builder.check_guards("Using the default policy."), [])

    def test_reserved_metadata_and_template(self):
        for field in ("organization", "team", "author", "author_title", "prepared_by", "title"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                builder.check_guards("", metadata={field: "Review group, SentinelOne"})
        with self.assertRaisesRegex(ValueError, "stem"):
            builder.check_guards("", metadata={"stem": "SeNtInElOnE_Customer_Report"})
        for color in ("#6B0AEA", "#0B0C1B", "#39F0BA"):
            with self.subTest(color=color):
                for call in ({"metadata": {"accent_color": color.lower()}},
                             {"template": f'<style>body {{ color: {color}; }}</style>'}):
                    with self.assertRaisesRegex(ValueError, "brand color"):
                        builder.check_guards("ordinary prose", **call)
        for claim in ("SentinelOne Solutions Engineering", "Official SentinelOne Report",
                      "Prepared by the response lead, SentinelOne", "<header>SentinelOne</header>"):
            with self.subTest(claim=claim), self.assertRaisesRegex(ValueError, "template"):
                builder.check_guards("", template=claim)

    def test_impersonation_and_factual_product_references(self):
        for claim in ("Official SentinelOne Report", "Prepared by SENTINELONE", "Issued by SentinelOne",
                      "SentinelOne Solutions Engineering", "**Prepared by** **SentinelOne**",
                      "**Prepared by:** SentinelOne", "Prepared by Response Lead, SentinelOne.", "# SentinelOne Incident Report"):
            with self.subTest(claim=claim), self.assertRaisesRegex(ValueError, "authorship"):
                builder.check_guards(claim)
        factual = ("SentinelOne agent 25.1 telemetry corroborated a SentinelOne STAR rule. "
                   "A SentinelOne MDR note recorded SentinelOne Remote Shell activity by SentinelRSHUser. "
                   "We checked Event Search. This independent review was not issued by SentinelOne. "
                   "The report was neither prepared nor endorsed by SentinelOne.")
        self.assertEqual(builder.check_guards(factual, metadata={"organization": "A&B", "author": "SOC",
                                                                "accent_color": "#1D4ED8"}), [])
        with self.assertRaisesRegex(ValueError, "authorship"):
            builder.check_guards(factual + " Prepared by SentinelOne.")


class Files(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def write_log(self, relative, runs):
        return self.write(relative, "".join(json.dumps(r) + "\n" for r in runs))

    def cli(self, script, *args, cwd=None, success=True, env=None):
        run = subprocess.run([sys.executable, str(script), *map(str, args)], cwd=cwd or self.root,
                             capture_output=True, encoding="utf-8", env=env, timeout=60)
        if success:
            self.assertEqual(run.returncode, 0, run.stderr)
        else:
            self.assertNotEqual(run.returncode, 0, run.stdout)
        return run


class QueryAnnex(Files):
    def test_grouped_verbatim_queries_and_all_runs_including_splits_empty_and_error(self):
        self.write("case.json", json.dumps({"console": "north.example", "scope": "Production",
                   "report": {"hunt_purposes": {"egress": "Review recorded egress"}}}))
        query = QUERY + "\n| filter note = '```'"
        base = dict(query=query, label="hunt|egress", ts="2026-12-10T13:00:00Z",
                    start="2026-12-10T09:00:00Z", end="2026-12-10T11:00:00Z",
                    n_rows=4, matchCount=8, status="OK", truncated=True, partial=True,
                    evidence_preview=[{"id": "R1", "value": "a" * 600}, {"id": "R2"}, {"id": "R3"}, {"id": "DROP4"}])
        empty = dict(query="event.type = 'DNS'", label="DNS", purpose="Check DNS",
                     scope="Branch", n_rows=0, status="OK", start=base["start"], end=base["end"])
        split = dict(base, label="hunt|egress~1", end="2026-12-10T10:00:00Z", n_rows=2,
                     matchCount=2, truncated=False, partial=False, evidence_preview=[])
        last = dict(split, label="hunt|egress~2", start=split["end"], end=base["end"], n_rows=0, matchCount=0)
        error = dict(last, label="hunt|egress~2~1", n_rows=None, matchCount=None, status="ERROR", error="Upstream | timeout")
        self.write_log("raw/pq_log.jsonl", [base, empty, split, last, error])
        self.cli(ANNEX, cwd=self.root / "raw")
        text = (self.root / "report/src/annex_queries.md").read_text(encoding="utf-8")
        sections = re.split(r"(?m)^## Q\.\d+ ", text)[1:]
        self.assertEqual(len(sections), 2)
        for section in sections:
            for field in ("Purpose", "Query", "Scope", "Result", "Evidence"):
                self.assertEqual(section.count("**" + field + ":**"), 1)
        self.assertEqual(text.count(query), 1)
        self.assertIn("````text\n" + query + "\n````", text)
        self.assertIn("north.example", sections[0])
        self.assertIn("Review recorded egress", sections[0])
        self.assertIn("Production", sections[0])
        self.assertIn("UTC", sections[0])
        self.assertIn("6 rows recorded across runs", sections[0])
        self.assertIn("truncated, partial", sections[0])
        self.assertIn("8 matches", sections[0])
        self.assertRegex(sections[0], r"(?m)^\| 5 \| .*part 2\.1.*\| ERROR \| No valid result \|$")
        self.assertIn(r"Run 5 error: Upstream \| timeout", sections[0])
        self.assertEqual(re.findall(r"(?m)^\| (\d+) \|", sections[0]), ["1", "3", "4", "5"])
        self.assertEqual(re.findall(r"(?m)^\| (\d+) \|", sections[1]), ["2"])
        self.assertIn("0 rows / empty", sections[0].split("**Evidence:**")[1])
        self.assertIn("0 rows / empty", sections[1].split("**Evidence:**")[1])
        self.assertIn('"id": "R3"', text)
        self.assertNotIn("DROP4", text)
        self.assertNotIn("a" * 360, text)

    def test_standard_run_without_case_and_explicit_input_output(self):
        self.write_log("powerquery_results.jsonl", [
            {"query": QUERY, "purpose": "Inspect events", "tenant": "North", "source": "Endpoint",
             "window": {"start": "2026-12-10T04:15:00-05:00", "end": "2026-12-10T10:00:00Z"},
             "results": [{"raw": "unredacted-row-do-not-publish"}]},
            {"query_text": "q2", "scope": {"tenant": "West", "site": "Lab"}, "result": {"data": {"values": []}}},
            {"query": "q3", "result": {"status": "ERROR", "error": "Query unavailable"}},
            {"query": "q4", "result": {"matchCount": 200}},
        ])
        dest = self.root / "selected/annex.md"
        self.cli(ANNEX, "--input", self.root / "powerquery_results.jsonl", "--output", dest)
        text = dest.read_text(encoding="utf-8")
        self.assertIn("1 row recorded across runs", text)
        self.assertIn("2026-12-10T09:15:00Z", text)
        self.assertIn("Endpoint · North", text)
        self.assertIn("0 rows / empty", text)
        self.assertIn("200 matches", text)
        self.assertIn("Returned row total not recorded", text)
        self.assertIn("Query unavailable", text)
        self.assertIn("No valid result", text)
        self.assertNotIn("unredacted-row-do-not-publish", text)
        self.cli(ANNEX)
        self.assertEqual((self.root / "report/src/annex_queries.md").read_text(encoding="utf-8"), text)

    def test_no_runs_and_invalid_input_preserves_previous_annex(self):
        source = self.write("powerquery_results.jsonl", "\n")
        self.cli(ANNEX)
        target = self.root / "report/src/annex_queries.md"
        previous = target.read_bytes()
        self.assertIn(b"Recorded runs: 0", previous)
        for line in ("{", '{"query": null}', '{"query":"q","n_rows":-1}'):
            source.write_text('{"query":"first","rows":[]}\n' + line, encoding="utf-8")
            self.assertIn("line 2", self.cli(ANNEX, success=False).stderr)
            self.assertEqual(target.read_bytes(), previous)

    def test_external_log_keeps_current_case_scope_and_destination(self):
        self.write("case.json", json.dumps({"console": "regional.example",
                   "window": {"start": "2026-12-01T12:00:00Z", "end": "2026-12-02T12:00:00Z"}}))
        with TemporaryDirectory() as logs:
            source = Path(logs) / "results.jsonl"
            source.write_text(json.dumps({"query": QUERY, "rows": []}), encoding="utf-8")
            self.cli(ANNEX, "--input", source)
            text = (self.root / "report/src/annex_queries.md").read_text(encoding="utf-8")
            self.assertIn("regional.example", text)
            self.assertIn("Case collection window (UTC): 2026-12-01T12:00:00Z", text)
            self.assertIn("UTC window: Not recorded to Not recorded", text)


class Build(Files):
    stem = "North_Coast_Incident_Report_v1.2_DRAFT_2026-12-10"

    def setUp(self):
        super().setUp()
        self.case = {"case_id": "sample", "organization": "North Coast", "team": "Security Operations",
                     "console": "north.example", "scope": "Production", "incident": "Service incident",
                     "host_names": ["EDGE-01", "APP-02"], "hosts": {"EDGE-01": "id1", "APP-02": "id2"},
                     "window": {"start": "2026-12-10T09:00:00Z", "end": "2026-12-10T11:00:00Z"},
                     "report": {"title": "Service incident review", "subtitle": "Timeline and follow-up",
                                "author": "Review Lead", "author_title": "Response Lead",
                                "prepared_for": "Operations", "date_iso": "2026-12-10", "version": "1.2",
                                "classification": "Internal", "scope_line": "Production sites",
                                "accent_color": "#275E68", "annexes": [
                                    {"title": "Annex Q. Executed queries", "file": "annex_queries.md"},
                                    {"title": "Annex B. Policy review", "file": "policy.md"}]}}
        self.save_case()
        self.body = self.write("report/src/body.md", "# Executive summary\n\nSentinelOne agent telemetry confirmed isolation.\n"
                               "\n## Timing\n\nThe review team missed a handoff.\n\n---\n\n"
                               "| Role | Action |\n|---|---|\n| On-call | Acknowledged |\n")
        self.write("analysis/report/EDGE-01.md", "# EDGE-01\n\n## Observations\n\nPrimary source for EDGE-01.\n\n"
                   "```text\n# keep this line verbatim\n```\n")
        self.write("analysis/customer/EDGE-01.md", "Older duplicate storyline.")
        self.write("analysis/customer/APP-02.md", "Fallback host observations.")
        self.write("report/src/policy.md", "The policy was reviewed.")
        self.write_log("raw/pq_log.jsonl", [{"purpose": "Check process events", "query": QUERY, "label": "EDGE-01|core",
                       **self.case["window"], "status": "OK", "n_rows": 1,
                       "evidence_preview": [{"event.id": "example-id"}]}])
        self.cli(ANNEX, "--case-dir", self.root)
        self.out = self.root / "deliverables"

    def save_case(self):
        self.write("case.json", json.dumps(self.case))

    def test_case_without_hosts_has_no_annex_a(self):
        self.case.update(host_names=[], hosts={}, report_type="non-endpoint")
        self.save_case()
        self.cli(BUILDER, "--markdown-only", cwd=self.root)
        md = (self.out / (self.stem + ".md")).read_text(encoding="utf-8")
        self.assertNotIn("Annex A", md)
        self.assertNotIn("Primary source for EDGE-01", md)
        self.assertIn("Annex Q. Executed queries", md)

    def test_markdown_case_discovery_and_stable_copy_without_tools(self):
        env = dict(os.environ, PATH=str(self.root / "no-tools"))
        run = self.cli(BUILDER, "--markdown-only", cwd=self.root / "analysis/report", env=env)
        self.assertIn("REVIEW", run.stderr)
        self.assertIn("missed", run.stderr)
        md = (self.out / (self.stem + ".md")).read_text(encoding="utf-8")
        for value in ("North Coast", "Security Operations", "Review Lead", "Internal", "authored by the customer",
                      "Primary source", "Fallback host observations", "```text\n# keep this line verbatim\n```",
                      "Annex B. Policy review", "The policy was reviewed.", QUERY):
            self.assertIn(value, md)
        self.assertNotIn("Older duplicate", md)
        self.assertLess(md.index("Annex B."), md.index("Annex Q."))
        self.assertEqual({p.name for p in self.out.glob("*.md")}, {self.stem + ".md", "storyline_report.md"})
        self.assertEqual((self.out / "storyline_report.md").read_bytes(), (self.out / (self.stem + ".md")).read_bytes())
        self.assertEqual(list(self.out.glob("*.html")), [])

    def test_annex_selection_missing_and_source_precedence(self):
        self.case["report"]["annex_a_hosts"] = ["APP-02", "GAP-03"]
        self.case["report"]["annexes"] = []
        self.save_case()
        self.assertIn("host storyline", self.cli(BUILDER, "--markdown-only", success=False).stderr)
        self.assertFalse(self.out.exists())
        result = self.cli(BUILDER, "--allow-missing", "--markdown-only")
        self.assertIn("REVIEW missing", result.stderr)
        md = (self.out / (self.stem + ".md")).read_text(encoding="utf-8")
        self.assertIn("No host storyline was supplied", md)
        self.assertIn("Annex Q.", md)
        self.assertNotIn("Primary source for EDGE-01.", md)
        (self.root / "report/src/annex_queries.md").unlink()
        self.cli(BUILDER, "--allow-missing", "--markdown-only")
        self.assertIn("No query appendix was supplied", (self.out / (self.stem + ".md")).read_text(encoding="utf-8"))

    def test_guard_applies_to_annexes_metadata_and_local_template_even_markdown_only(self):
        self.cli(BUILDER, "--markdown-only")
        target = self.out / (self.stem + ".md")
        original = target.read_bytes()
        self.write("report/src/policy.md", "This annex was prepared by SentinelOne.")
        result = self.cli(BUILDER, "--allow-missing", "--markdown-only", success=False)
        self.assertIn("authorship", result.stderr)
        self.assertNotIn("prepared by SentinelOne", result.stderr)
        self.assertEqual(target.read_bytes(), original)
        self.write("report/src/policy.md", "Policy reviewed.")
        self.case["report"]["scope_line"] = "Prepared by SentinelOne"
        self.save_case()
        self.assertIn("authorship", self.cli(BUILDER, "--markdown-only", success=False).stderr)
        self.case["report"]["scope_line"] = "Production"
        self.case["organization"] = "SentinelOne"
        self.save_case()
        self.assertIn("organization", self.cli(BUILDER, "--org", "North Coast", "--markdown-only", success=False).stderr)
        self.case["organization"] = "North Coast"
        self.save_case()
        self.write("report/src/neutral_report.html", '<style>body { color: #39F0BA; }</style>')
        self.assertIn("brand color", self.cli(BUILDER, "--markdown-only", success=False).stderr)
        self.assertEqual(target.read_bytes(), original)

    def test_custom_notice_and_publish_failure(self):
        notice = "This independent customer-authored report was not issued by SentinelOne."
        self.case["report"]["non_endorsement"] = notice
        self.save_case()
        self.cli(BUILDER, "--markdown-only")
        md = (self.out / (self.stem + ".md")).read_text(encoding="utf-8")
        self.assertEqual(md.count(notice), 1)
        self.assertNotIn(builder.NOTICE, md)
        names = ("report.md", "storyline_report.md", "report.html")
        staged = [self.write(f"staged/{name}", f"new {name}") for name in names]
        targets = [self.write(f"prior/{name}", f"old {name}") for name in names]
        original_replace = Path.replace

        def fail_final_replace(path, target):
            if path == staged[-1]:
                raise OSError("simulated publication interruption")
            return original_replace(path, target)

        with patch.object(Path, "replace", fail_final_replace), self.assertRaises(OSError):
            builder.install_outputs(list(zip(staged, targets)))
        self.assertEqual([path.read_text(encoding="utf-8") for path in targets],
                         [f"old {name}" for name in names])

    def test_standalone_markdown_without_case_and_with_explicit_case_dir(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            source = folder / "sweep_report.md"
            source.write_text("# Sweep findings\n\nA SentinelOne MDR note was reviewed.\n\n## Query appendix\n\n"
                              "No queries were recorded.\n", encoding="utf-8")
            args = ("--standalone-md", source, "--org", 'Coast & Hill', "--title", "Coverage review",
                    "--output-dir", folder / "published", "--date", "2026-12-10", "--markdown-only")
            self.cli(BUILDER, *args)
            target = folder / "published/Coast_Hill_Incident_Report_v0.1_DRAFT_2026-12-10.md"
            text = target.read_text(encoding="utf-8")
            self.assertIn("Coast & Hill", text)
            self.assertIn(source.read_text(encoding="utf-8"), text)
            self.assertIn("customer", text)
            source.write_text("Prepared by SentinelOne.", encoding="utf-8")
            self.assertIn("authorship", self.cli(BUILDER, *args, "--case-dir", self.root, success=False).stderr)

    def test_case_html_without_external_tools_and_release(self):
        env = dict(os.environ, PATH=str(self.root / "empty-bin"))
        run = self.cli(BUILDER, "--case-dir", self.root, env=env)
        self.assertIn("REVIEW", run.stderr)
        dest = self.out / (self.stem + ".html")
        page = dest.read_text(encoding="utf-8")
        dom = ParsedHTML(page)
        for value in ("North Coast", "Security Operations", "Review Lead", "Internal", "DRAFT FOR REVIEW v1.2",
                      "Document control", "Document provenance", "Primary source for EDGE-01", "Fallback host observations"):
            self.assertIn(value, page)
        self.assertNotIn("Older duplicate", page)
        self.assertNotIn("%%", page)
        self.assertIn("--accent: #275E68", page)
        csp_values = [a.get("content", "") for a in dom.attrs("meta")
                      if (a.get("http-equiv") or "").casefold() == "content-security-policy"]
        self.assertEqual(len(csp_values), 1)
        self.assertEqual(len(dom.scripts), 1)
        expected_hash = base64.b64encode(hashlib.sha256(dom.scripts[0].encode("utf-8")).digest()).decode("ascii")
        expected_csp = f"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{expected_hash}'; img-src data:;"
        self.assertEqual(csp_values[0], expected_csp)
        self.assertNotIn("script-src 'unsafe-inline'", csp_values[0])
        ids = [a["id"] for _, a in dom.tags if "id" in a]
        self.assertEqual(len(ids), len(set(ids)))
        anchors = [a["href"][1:] for a in dom.attrs("a") if a.get("href", "").startswith("#")]
        self.assertIn("executive-summary", anchors)
        self.assertIn("annex-q-executed-queries", anchors)
        self.assertTrue(set(anchors) <= set(ids))
        self.assertIn('<span class="number">1.1</span> Timing', page)
        self.assertIn('<h1 id="annex-a-host-storylines" class="annex-heading">Annex A.', page)
        self.assertIn('<footer class="report-footer">', page)
        self.assertIn('<span class="code-label">PowerQuery</span>', page)
        self.assertIn('<span class="code-label">Evidence JSON</span>', page)
        self.assertLess(page.index('<h1 id="annex-b'), page.index('<h1 id="annex-q'))
        self.assertIn("example-id", page)
        self.assertTrue(all("src" not in a for a in dom.attrs("script")))
        self.assertFalse(dom.attrs("link"))
        self.assertFalse(dom.attrs("img"))
        self.assertIn("Print / Save as PDF", page)
        for rule in ("@media print", "@page", "table-header-group", "break-inside: avoid",
                     "break-after: page", "print-color-adjust: exact", "white-space: pre-wrap"):
            self.assertIn(rule, page)
        self.assertIn("display: none !important", page.split("@media print", 1)[1].split("</style>", 1)[0])
        self.cli(BUILDER, "--release", env=env)
        release = (self.out / (self.stem.replace("_DRAFT", "") + ".html")).read_text(encoding="utf-8")
        self.assertIn('class="edition release">FINAL RELEASE v1.2', release)
        self.assertNotIn("DRAFT FOR REVIEW", release)
        self.assertEqual((self.out / "storyline_report.md").read_bytes(),
                         (self.out / (self.stem.replace("_DRAFT", "") + ".md")).read_bytes())

    @unittest.skipUnless(SIBLING_REPORT.is_file(), "needs the soc-investigator eval fixture in the same repository")
    def test_standalone_html_from_standard_medium_report(self):
        source = SIBLING_REPORT
        self.cli(BUILDER, "--standalone-md", source, "--org", "Example Group", "--title", "Endpoint review",
                 "--team", "Assurance", "--author", "Response Team", "--date", "2026-12-10", "--output-dir", self.out,
                 env=dict(os.environ, PATH=""))
        stem = "Example_Group_Incident_Report_v0.1_DRAFT_2026-12-10"
        self.assertEqual({p.name for p in self.out.iterdir() if not p.name.startswith(".")}, {stem + ".md", stem + ".html"})
        page = (self.out / (stem + ".html")).read_text(encoding="utf-8")
        self.assertIn("0 rows / empty", page)
        self.assertIn('<h2 id="query-appendix">Query appendix</h2>', page)
        self.assertIn('class="copy-button"', page)
        self.assertIn("Response Team", page)

    def test_safe_custom_stem_stable_opt_out_and_conflicting_names(self):
        self.case["report"].update(stem="AC-42.review_2", stable_md=False)
        self.save_case()
        self.cli(BUILDER)
        self.assertTrue((self.out / "AC-42.review_2.html").is_file())
        self.assertTrue((self.out / "AC-42.review_2.md").is_file())
        self.assertFalse((self.out / "storyline_report.md").exists())
        self.case["report"].update(stem="storyline_report", stable_md=True)
        self.save_case()
        self.cli(BUILDER)
        self.assertIn("Executive summary", (self.out / "storyline_report.md").read_text(encoding="utf-8"))
        for stem in ("../escape", "north/report", r"north\report", ".private", "unsafe name", "NUL", "SentinelOne_Review"):
            with self.subTest(stem=stem):
                self.case["report"]["stem"] = stem
                self.save_case()
                self.assertIn("stem", self.cli(BUILDER, "--markdown-only", success=False).stderr)

    def test_template_slot_policy_and_offline_resource_refusal(self):
        template = (SKILL / "assets/postmortem/neutral_report.html").read_text(encoding="utf-8")
        self.cli(BUILDER)
        before = {p: p.read_bytes() for p in self.out.glob("*") if p.is_file()}
        cases = [
            (template.replace("%%TOC%%", ""), "missing field"),
            (template.replace("%%TOC%%", "<!--%%TOC%%-->"), "missing field"),
            (template.replace("%%TOC%%", "%%NOT_A_SLOT%%"), "placeholder"),
            (template.replace(builder.CSP, "default-src *"), "Content-Security-Policy"),
            (template.replace("%%SCRIPT_CSP%%", "'unsafe-inline'"), "Content-Security-Policy"),
            (template.replace("</main>", "%%SCRIPT_CSP%%</main>"), "SCRIPT_CSP"),
            (template.replace("</head>", '<meta name="x" content="%%SCRIPT_CSP%%"></head>'), "unsafe attribute"),
            (template.replace("</head>", '<script src="https://cdn.example/sdk.js"></script></head>'), "resource"),
            (template.replace("</head>", "<LINK href=//cdn.example/css rel=stylesheet></head>"), "resource"),
            (template.replace("</style>", "@import 'https://cdn.example/theme.css';</style>"), "imports"),
            (template.replace("</style>", 'div { background: url("http://assets.example/a"); }</style>'), "CSS resource"),
            (template.replace("</style>", r'div { background: u\72l(https://assets.example/a); }</style>'), "CSS resource"),
            (template.replace("</main>", '<img src="https&#58;//assets.example/a"></main>'), "resource"),
            (template.replace("</main>", '<script src="./client.js"></script></main>'), "resource"),
            (template.replace("</main>", '<meta http-equiv="refresh" content="0;https://assets.example"></main>'), "navigation"),
            (template.replace("</script>", "const label = %%TITLE%%;</script>"), "slots"),
            (template.replace('<meta charset="utf-8">', '<script></script><meta charset="utf-8">'), "Content-Security-Policy"),
            (template.replace("</main>", '<a href="#%%BODY%%">Section</a></main>'), "unsafe attribute"),
            (template.replace('content="%%AUTHOR%%"', "content=%%AUTHOR%%"), "unsafe attribute"),
            (template.replace("%%ACCENT%%", "#6B0AEA"), "brand color"),
            (template.replace("</header>", "SentinelOne Solutions Engineering</header>"), "vendor authorship"),
        ]
        for candidate, message in cases:
            with self.subTest(message=message):
                self.write("report/src/neutral_report.html", candidate)
                result = self.cli(BUILDER, "--markdown-only", success=False)
                self.assertIn(message.lower(), result.stderr.lower())
                self.assertEqual({p: p.read_bytes() for p in before}, before)

    def test_user_content_and_metadata_are_escaped_in_context(self):
        self.case["report"].update(title="<script>alert(1)</script>", author='Team "Blue" <Review>',
                                   subtitle="<b>Display literally</b>", keywords=['" data-example="untrusted'])
        self.save_case()
        self.body.write_text("# Summary\n\n<script>alert(1)</script>\n\n"
                             "[bad](javascript:alert(1)) [protocol](//external.example) "
                             "[good](https://docs.example/report?a=1&b=2)\n\n"
                             "~~~text\n<script>alert(1)</script>\n# Literal evidence\n~~~\n\n"
                             "| Label | Value |\n|---|---|\n| raw | <img src=x> |\n",
                             encoding="utf-8")
        self.cli(BUILDER)
        page = (self.out / (self.stem + ".html")).read_text(encoding="utf-8")
        dom = ParsedHTML(page)
        self.assertEqual(len(dom.attrs("script")), 1)
        self.assertEqual(dom.attrs("img"), [])
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', page)
        self.assertIn('<code class="language-text">&lt;script&gt;alert(1)&lt;/script&gt;\n# Literal evidence</code>', page)
        self.assertIn('&lt;img src=x&gt;', page)
        self.assertIn('<title>&lt;script&gt;alert(1)&lt;/script&gt;</title>', page)
        self.assertIn({"name": "author", "content": 'Team "Blue" <Review>'}, dom.attrs("meta"))
        self.assertFalse(any("data-example" in attrs for _, attrs in dom.tags))
        self.assertNotIn("javascript:", page)
        self.assertIn("https://docs.example/report?a=1&b=2", [a.get("href") for a in dom.attrs("a")])
        self.assertNotIn("literal-evidence", page)

    def test_guards_also_inspect_visible_markdown(self):
        for text, category in (("Prepared by [SentinelOne](https://example.org)", "authorship"),
                               ("# [SentinelOne](#reference) incident report", "authorship")):
            with self.subTest(category=category):
                self.body.write_text(text, encoding="utf-8")
                self.assertIn(category, self.cli(BUILDER, "--markdown-only", success=False).stderr)
        self.assertFalse(self.out.exists())


class ParsedHTML(HTMLParser):
    def __init__(self, markup):
        super().__init__()
        self.tags = []
        self.scripts = []
        self._script = None
        self.feed(markup)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag == "script":
            self._script = []

    def handle_endtag(self, tag):
        if tag == "script" and self._script is not None:
            self.scripts.append("".join(self._script))
            self._script = None

    def handle_data(self, data):
        if self._script is not None:
            self._script.append(data)

    def attrs(self, tag):
        return [attrs for name, attrs in self.tags if name == tag]


class Markdown(unittest.TestCase):
    def render(self, text):
        return builder.MarkdownRenderer().blocks(text.splitlines())

    def test_headings_unique_ids_and_numbering_boundary(self):
        for boundary in ("Annex A. Hosts", "Annex Q. Queries", "Appendix", "Query appendix"):
            with self.subTest(boundary=boundary):
                renderer = builder.MarkdownRenderer({"contents-title"})
                rendered = renderer.blocks(("# Summary\n## Scope\n### Summary\n#### Summary-2\n##### 中文\n"
                    "###### Contents title\n# Findings\n## Scope\n# " + boundary + "\n## Evidence").splitlines())
                dom = ParsedHTML(rendered)
                ids = [a["id"] for _, a in dom.tags if "id" in a]
                self.assertEqual(len(ids), len(set(ids)))
                self.assertEqual(ids[:6], ["summary", "scope", "summary-2", "summary-2-2", "中文", "contents-title-2"])
                self.assertIn('<span class="number">2.1</span> Scope', rendered)
                self.assertIn('<h2 id="evidence">Evidence</h2>', rendered)
                for tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
                    self.assertTrue(dom.attrs(tag))
                self.assertEqual({a["href"][1:] for a in ParsedHTML("".join(renderer.toc)).attrs("a")}, set(ids))

    def test_tables_alignment_code_escaped_pipes_and_category_pills(self):
        text = (r"| Evidence | Actor | Count |" "\n|:---|:---:|---:|\n"
                r"| Observed | Attacker | 18 |" "\n" r"| Inferred | Responder | 7 |" "\n"
                r"| Unobserved | System/App | 0 |" "\n" r"| A \| B | `x|y` | 6 |")
        result = self.render(text)
        dom = ParsedHTML(result)
        self.assertIn('<div class="table-wrap"><table><thead>', result)
        self.assertIn("</thead><tbody>", result)
        self.assertEqual([a["class"] for a in dom.attrs("th")], ["align-left", "align-center", "align-right"])
        self.assertEqual(len(dom.attrs("td")), 12)
        self.assertIn("A | B", result)
        self.assertIn("<code>x|y</code>", result)
        for css in ("observed", "inferred", "unobserved", "attacker", "responder", "system"):
            self.assertIn('class="pill ' + css + '"', result)
        status_table = self.render("| Actor | Status | Note |\n|---|---|---|\n"
                                   "| Unknown | ERROR | Truncated |\n"
                                   "| System/App | 0 rows / empty | Partial |\n")
        for css in ("neutral", "danger", "warning"):
            self.assertIn('class="pill ' + css + '"', status_table)

    def test_both_fence_types_preserve_content_and_do_not_create_headings(self):
        query = "# hidden heading\n| filter field = '<tag>&value'\n```\n" + "x" * 300
        for fence in ("~~~~", "````"):
            with self.subTest(fence=fence):
                result = self.render(fence + "text\n" + query + "\n" + fence)
                self.assertIn("class=\"copy-button\"", result)
                self.assertIn(builder.html.escape(query), result)
                self.assertFalse(ParsedHTML(result).attrs("h1"))

    def test_callouts_nested_lists_horizontal_rules_and_inline_markup(self):
        result = self.render("> **Verdict:** *Observed* events.\n>\n> Further checks follow.\n\n"
                             "> **Assumption:** Source `clock` is UTC.\n\n"
                             "3. Response\n   - Collect\n     1. Check\n   - Review\n4. Close\n\n---\n\n"
                             "Use **strong**, *emphasis*, and `**literal**`.")
        dom = ParsedHTML(result)
        self.assertEqual([a["class"] for a in dom.attrs("blockquote")], ["callout verdict", "callout assumption"])
        self.assertEqual(len(dom.attrs("li")), 5)
        self.assertEqual(len(dom.attrs("ul")), 1)
        self.assertIn({"start": "3"}, dom.attrs("ol"))
        self.assertRegex(result, r"<li><p>Response</p>\s*<ul>\s*<li><p>Collect</p>\s*<ol>")
        self.assertIn("<hr>", result)
        for markup in ("<strong>strong</strong>", "<em>emphasis</em>", "<code>**literal**</code>"):
            self.assertIn(markup, result)

    def test_only_approved_navigation_and_no_network_media(self):
        for url in ("javascript:alert(1)", "data:text/plain,example", "VBScript:Example", "//example.org/a",
                    "file:///tmp/a", "relative/page", "mailto:role", "https:example.org", "http://",
                    "java&#x73;cript:example", "http://example.org/ bad", r"https:\example.org"):
            with self.subTest(url=url):
                self.assertFalse(ParsedHTML(self.render("[reference](" + url + ")")).attrs("a"))
        for url in ("#chapter-two", "HTTP://example.org", "https://example.org/a_(b)?q=1&v=2"):
            with self.subTest(url=url):
                self.assertEqual(ParsedHTML(self.render("[reference](" + url + ")")).attrs("a"), [{"href": url}])
        self.assertEqual(self.render("![Diagram](https://images.example/sample.png)"), "<p>Diagram</p>")

    def test_nested_emphasis_and_literal_delimiters(self):
        self.assertEqual(self.render("**Outer *inner*** and *outer **inner***"),
                         "<p><strong>Outer <em>inner</em></strong> and <em>outer <strong>inner</strong></em></p>")
        self.assertEqual(self.render(r"\*literal\* and **inline `x**y` value**"),
                         "<p>*literal* and <strong>inline <code>x**y</code> value</strong></p>")


class EndToEndPipeline(Files):
    def test_storyline_case_to_annex_to_offline_html(self):
        case_dir = self.root / "case"
        self.cli(CASE, "init", case_dir,
                 "--org", "Meridian Bancorp",
                 "--team", "Incident Response",
                 "--console", "meridian.example",
                 "--scope", "1001:2002",
                 "--hosts", "WEB-01",
                 "--incident", "Web worker child process review",
                 "--app-processes", "w3wp.exe",
                 "--start", "2026-12-10T09:00:00Z",
                 "--end", "2026-12-10T11:00:00Z",
                 "--accent-color", "#1E3A5F")
        self.assertTrue((case_dir / "report/src/neutral_report.html").is_file())
        agent_lookup = case_dir / "console/agent_lookup.json"
        agent_lookup.write_text(json.dumps({
            "data": [{
                "id": "9001", "uuid": "11111111-2222-3333-4444-555555555555",
                "computerName": "WEB-01", "accountId": "1001", "siteId": "2002",
                "groupId": "3003", "osType": "windows", "osName": "Windows Server 2022",
                "registeredAt": "2026-01-05T00:00:00Z", "lastActiveDate": "2026-12-10T11:00:00Z",
            }]
        }), encoding="utf-8")
        self.cli(CASE, "resolve-agents", "--input", agent_lookup, cwd=case_dir)
        console_plan = json.loads(self.cli(CASE, "plan-console", cwd=case_dir).stdout)
        self.assertTrue(console_plan)
        pq_plan = json.loads(self.cli(CASE, "plan-queries", "--mode", "hosts",
                                      "--host", "WEB-01", "--groups", "core", cwd=case_dir).stdout)
        core_job, = pq_plan
        raw_export = Path(core_job["inputFile"])
        raw_export.parent.mkdir(parents=True, exist_ok=True)
        raw_export.write_text(json.dumps({
            "event.time": 1796893500000, "event.id": "evt-e2e-1", "endpoint.name": "WEB-01",
            "src.process.name": "w3wp.exe", "tgt.process.name": "cmd.exe",
            "tgt.process.cmdline": "cmd.exe /c whoami",
        }) + "\n", encoding="utf-8")
        self.cli(CASE, "ingest-pq",
                 "--label", core_job["label"],
                 "--purpose", core_job["purpose"],
                 "--query", core_job["arguments"]["query"],
                 "--start", core_job["arguments"]["startTime"],
                 "--end", core_job["arguments"]["endTime"],
                 "--scope", "1001:2002",
                 "--row-limit", "1000",
                 "--input", raw_export,
                 cwd=case_dir)
        status_text = self.cli(CASE, "status", cwd=case_dir).stdout
        self.assertIn("COMPLETE", status_text)
        case_cfg = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
        case_cfg["report"].update({
            "date_iso": "2026-12-10",
            "annex_a_hosts": ["WEB-01"],
            "author": "Response Lead",
            "prepared_for": "Security Leadership",
        })
        (case_dir / "case.json").write_text(json.dumps(case_cfg, indent=2), encoding="utf-8")
        (case_dir / "report/src/body.md").write_text(
            "# Executive summary\n\n"
            "> **Verdict:** Confirmed suspicious execution on `WEB-01` from SentinelOne agent telemetry.\n\n"
            "| Time (UTC) | Host | Actor | Evidence | Event |\n"
            "|---|---|---|---|---|\n"
            "| `2026-12-10T09:05:00Z` | `WEB-01` | Attacker | Observed | `w3wp.exe` spawned `cmd.exe /c whoami` (`evt-e2e-1`) |\n",
            encoding="utf-8",
        )
        (case_dir / "analysis/report/WEB-01.md").write_text(
            "## Summary\n\nObserved `w3wp.exe` launching `cmd.exe` (`evt-e2e-1`).\n",
            encoding="utf-8",
        )
        env = dict(os.environ, PATH="")
        self.cli(ANNEX, "--case-dir", case_dir, env=env)
        self.cli(BUILDER, "--case-dir", case_dir, env=env)
        html_path = case_dir / "deliverables/Meridian_Bancorp_Incident_Report_v0.1_DRAFT_2026-12-10.html"
        self.assertTrue(html_path.is_file())
        page = html_path.read_text(encoding="utf-8")
        dom = ParsedHTML(page)
        self.assertIn("Meridian Bancorp", page)
        self.assertIn("evt-e2e-1", page)
        self.assertIn('<span class="code-label">PowerQuery</span>', page)
        self.assertIn('<span class="pill observed">Observed</span>', page)
        self.assertIn('<span class="pill attacker">Attacker</span>', page)
        csp = [a.get("content", "") for a in dom.attrs("meta")
               if (a.get("http-equiv") or "").casefold() == "content-security-policy"][0]
        digest = base64.b64encode(hashlib.sha256(dom.scripts[0].encode("utf-8")).digest()).decode("ascii")
        self.assertEqual(csp, f"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; img-src data:;")


if __name__ == "__main__":
    unittest.main()
