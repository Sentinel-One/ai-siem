"""Bulk triage of imported PowerQueries (dl_bulk.py). Offline; synthetic queries only.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import dl_bulk as B  # noqa: E402

WEL = "dataSource.name='Windows Event Logs' winEventLog.id=4625"
EDR = "dataSource.name='Example EDR'"


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = B.main(argv)
    text = out.getvalue()
    return rc, (json.loads(text) if text.strip() else None), err.getvalue()


def _triage(items):
    return B.triage(items, "queries.json")[0]


def _row(items, i=0):
    return _triage(items)["rows"][i]


class Tmp(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = self._td.name

    def tearDown(self):
        self._td.cleanup()

    def write(self, name, content):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(content if isinstance(content, str) else json.dumps(content))
        return path


class Roles(unittest.TestCase):
    def role(self, q, **kw):
        return B.role_of(q, kw.get("threshold"))

    def test_post_aggregation_condition_is_detection(self):
        r = self.role(f"{WEL} | group n=count() by user | filter n > 5")
        self.assertEqual((r["role"], r["route"]), ("detection", "spec-draft"))
        self.assertIn("post-aggregation condition: n > 5", r["signals"])

    def test_ranked_aggregation_is_discovery(self):
        r = self.role(f"{WEL} | group n=count() by user | sort -n | limit 10")
        self.assertEqual((r["role"], r["route"]), ("discovery", "dashboard"))
        self.assertIn("needs a condition", r["reason"])
        self.assertIn("sort, limit", r["reason"])

    def test_plain_group_and_top_are_discovery(self):
        self.assertEqual(self.role(f"{EDR} | group count() by src.process.name")["role"], "discovery")
        self.assertEqual(self.role(f"{EDR} | top 10 src.process.name")["role"], "discovery")
        self.assertEqual(self.role("| group count() by dataSource.name")["role"], "discovery")

    def test_condition_on_let_after_group(self):
        r = self.role(f"{EDR} | group a=count(), b=estimate_distinct(host) by user | let r = a / b | filter r >= 3")
        self.assertEqual(r["role"], "detection")

    def test_filter_on_group_key_only_is_not_a_condition(self):
        r = self.role(f"{EDR} | group n=count() by user | filter user != 'svc-backup'")
        self.assertEqual(r["role"], "discovery")
        self.assertTrue(any(s.startswith("post-aggregation filter on group keys only") for s in r["signals"]))

    def test_condition_feeding_a_total_is_a_metric(self):
        r = self.role(f"{EDR} | group n=count() by user | filter n > 5 | group users=count()")
        self.assertEqual((r["role"], r["route"]), ("discovery", "dashboard"))

    def test_declared_threshold_makes_aggregation_a_detection(self):
        q = f"{EDR} | group n=count() by user"
        self.assertEqual(self.role(q, threshold=10)["role"], "detection")
        self.assertEqual(self.role(q, threshold={"operator": "Greater", "value": 3})["role"], "detection")
        self.assertEqual(self.role(q, threshold=0)["role"], "discovery")
        self.assertEqual(self.role(q, threshold="> 0")["role"], "discovery")

    def test_single_event_specific_predicate(self):
        r = self.role(f"{EDR} src.process.name='mimikatz.exe'")
        self.assertEqual(r["role"], "detection")
        self.assertIn("specific predicates: src.process.name", r["signals"])

    def test_free_text_term_is_specific(self):
        self.assertEqual(self.role(f"{EDR} 'mimikatz'")["role"], "detection")

    def test_anchor_only_listing_is_discovery(self):
        r = self.role(f"{EDR} | columns timestamp, endpoint.name | limit 100")
        self.assertEqual((r["role"], r["route"]), ("discovery", "hunt-library"))
        self.assertEqual(self.role(EDR)["role"], "discovery")

    def test_scope_fields_alone_are_discovery(self):
        for q in (f"{EDR} event.type='Process Creation'", f"{EDR} tag != 'logVolume' src.process.cmdline = *",
                  f"{EDR} !(dtest_run = *)"):
            self.assertEqual(self.role(q)["role"], "discovery", q)

    def test_savelookup_is_baseline(self):
        r = self.role(f"{EDR} | group c=count() by src.process.name | savelookup 'example_baseline'")
        self.assertEqual((r["role"], r["route"]), ("baseline", "context-lookup"))
        self.assertIn("savelookup is refused", r["reason"])

    def test_lookup_without_selection_is_enrichment(self):
        r = self.role(f"{EDR} | lookup role from 'example_users' by user=src.process.user | columns user, role")
        self.assertEqual((r["role"], r["route"]), ("enrichment", "investigation-pivot"))

    def test_lookup_then_filter_is_detection(self):
        for f in ("!(role = *)", "role = *", "role = 'admin'"):
            q = f"{EDR} | lookup role from 'example_users' by user=src.process.user | filter {f}"
            self.assertEqual(self.role(q)["role"], "detection", q)

    def test_unknown_inputs(self):
        for q, why in ((None, "no query"), ("", "empty"), ("   ", "empty"), (42, "not text"), (["x"], "not text"),
                       (f"{EDR} src.process.name='open", "not closed"), (f"{EDR} | ", "no command")):
            r = self.role(q)
            self.assertEqual((r["role"], r["route"]), ("unknown", "needs-review"), repr(q))
            self.assertIn(why, r["reason"])

    def test_pipes_inside_strings_and_subqueries_do_not_split(self):
        st = B.stages("a='x|y' | join l=(b='1' | group n=count() by h), r=(c='2') on h | filter n > 1 || m < 2")
        self.assertEqual([B.command(s) for s in st[1:]], ["join", "filter"])

    def test_dataset_is_discovery(self):
        self.assertEqual(self.role("| dataset 'example'")["role"], "discovery")


class Sources(unittest.TestCase):
    def test_anchor_forms(self):
        q = ("(dataSource.name='A' or dataSource.name == \"B\" or serverHost='fw01.example.com' or serverHost == 'h2' "
             "or serverHost contains 'edge' or dataSource.name in ('C', 'D')) !(dataSource.name = 'E') src.ip.address='192.0.2.10'")
        got = [(a["field"], a["op"], a["value"]) for a in B.source_anchors(q)]
        self.assertEqual(got, [("dataSource.name", "=", "A"), ("dataSource.name", "==", "B"),
                               ("serverHost", "=", "fw01.example.com"), ("serverHost", "==", "h2"),
                               ("serverHost", "contains", "edge"), ("dataSource.name", "in", "C"),
                               ("dataSource.name", "in", "D")])

    def test_anchor_inside_string_is_ignored(self):
        self.assertEqual(B.source_anchors("msg='dataSource.name=\\'X\\'' user='a'"), [])

    def test_whole_tenant_note(self):
        row = _row([{"query": "src.process.name='example.exe'"}])
        self.assertEqual(row["sources"], [])
        self.assertIn("whole-tenant scan", " ".join(row["notes"]))

    def test_serverhost_only_row(self):
        row = _row([{"query": "serverHost='fw01.example.com' action='deny' | group n=count() by src | filter n > 50"}])
        self.assertEqual(row["sources"], [{"field": "serverHost", "op": "=", "value": "fw01.example.com"}])
        self.assertEqual(row["role"], "detection")
        self.assertNotIn("notes", row)


class Dedupe(unittest.TestCase):
    def test_exact_duplicate_by_whitespace(self):
        out = _triage([{"id": "a", "query": f"{WEL} | group n=count() by user | filter n > 5"},
                       {"id": "b", "query": "dataSource.name = 'Windows Event Logs'\n   winEventLog.id=4625|group n = count() by user|filter n>5"}])
        self.assertEqual((out["count"], out["unique"]), (2, 1))
        self.assertEqual(out["rows"][1]["duplicateOf"], "a")
        self.assertEqual(out["duplicateGroups"], [{"kind": "exact", "representative": "a", "members": ["b"],
                                                   "differences": out["duplicateGroups"][0]["differences"]}])

    def test_whitespace_inside_strings_is_not_collapsed(self):
        out = _triage([{"query": f"{EDR} msg='a  b'"}, {"query": f"{EDR} msg='a b'"}])
        self.assertEqual(out["unique"], 2)
        self.assertEqual(out["duplicateGroups"][0]["kind"], "near")

    def test_near_duplicate_lists_differing_literals(self):
        out = _triage([{"id": "a", "query": f"{WEL} | group n=count() by user | filter n > 5"},
                       {"id": "b", "query": "dataSource.name='Windows Event Logs' winEventLog.id=4771 | GROUP n=count() BY user | filter n > 20"}])
        self.assertEqual(out["unique"], 2)
        g = out["duplicateGroups"]
        self.assertEqual(len(g), 1)
        self.assertEqual((g[0]["kind"], g[0]["representative"], g[0]["members"]), ("near", "a", ["b"]))
        diffs = g[0]["differences"][0]["literals"]
        self.assertEqual([(d["representative"], d["member"]) for d in diffs], [("4625", "4771"), ("5", "20")])
        self.assertEqual(out["rows"][1]["nearDuplicateOf"], "a")
        self.assertEqual(out["rows"][1]["role"], "detection")  # still triaged on its own

    def test_near_ignores_comments_and_list_order(self):
        out = _triage([{"id": "a", "query": f"{WEL} // spray check\n| group n=count() by user, host | columns user, host, n"},
                       {"id": "b", "query": f"{WEL} | group n=count() by host, user | columns n, host, user"}])
        self.assertEqual(out["duplicateGroups"][0]["kind"], "near")
        self.assertEqual(out["rows"][1]["nearDuplicateOf"], "a")

    def test_related_same_source_fields_and_aggregation(self):
        out = _triage([{"id": "a", "query": f"{WEL} | filter (winEventLog.id in (4768, 4769)) | columns user"},
                       {"id": "b", "query": f"{WEL} | filter winEventLog.id = 41 or winEventLog.id = 1074"}])
        g = [x for x in out["duplicateGroups"] if x["kind"] == "related"]
        self.assertEqual((g[0]["representative"], g[0]["members"]), ("a", ["b"]))
        self.assertEqual(out["rows"][1]["relatedTo"], "a")
        self.assertNotIn("duplicateOf", out["rows"][1])  # review only: both stay

    def test_related_needs_a_source_and_matching_aggregate_args(self):
        self.assertIsNone(B.signature("pqAlert='x' | sort -timestamp | limit 5"))
        self.assertNotEqual(B.signature("dataSource.name='x' a=* | group n=estimate_distinct(a)"),
                            B.signature("dataSource.name='x' b=* | group n=estimate_distinct(b)"))

    def test_fingerprint_keeps_identifier_digits_and_case(self):
        self.assertNotEqual(B.fingerprint("p95 > 3"), B.fingerprint("p99 > 3"))
        self.assertEqual(B.fingerprint("a='x' AND b=1"), B.fingerprint("a = 'y' and b = 2"))
        self.assertNotEqual(B.fingerprint("User='x'"), B.fingerprint("user='x'"))

    def test_different_structure_not_grouped(self):
        out = _triage([{"query": f"{WEL} | group n=count() by user | filter n > 5"},
                       {"query": f"{WEL} | group n=count() by host | filter n > 5"}])
        self.assertEqual(out["duplicateGroups"], [])


class Rows(Tmp):
    def test_verbatim_and_sha(self):
        q = f"{EDR}   src.process.name='mimikatz.exe'  \t| columns timestamp , endpoint.name\n"
        out, drafts = B.triage([{"id": "x1", "title": "Credential tool", "query": q, "source": "example tracker",
                                 "severity": "high", "window": 60}], "tracker.json")
        row = out["rows"][0]
        sha = hashlib.sha256(q.encode("utf-8")).hexdigest()
        self.assertEqual(row["sha256"], sha)
        (_, d), = drafts
        self.assertEqual(d["query"], q)
        self.assertEqual(d["source"]["originalQuery"], q)
        self.assertEqual(d["provenance"], {"source": "example tracker", "importedFrom": "tracker.json", "sha256": sha,
                                           "importedId": "x1"})
        self.assertEqual((d["schema"], d["status"], d["severity"]), ("dl-spec/1", "draft", "High"))
        self.assertNotIn("fieldCheck", d)
        self.assertEqual(d["source"]["declared"], {"window": 60, "severity": "high"})

    def test_rule_type_and_presentation_note(self):
        row = _row([{"query": f"{EDR} src.process.name='mimikatz.exe' | columns timestamp | limit 5"}])
        self.assertEqual(row["ruleType"], "scheduled")
        self.assertIn("events", row["ruleNote"])
        row = _row([{"query": f"{EDR} src.process.name='mimikatz.exe'"}])
        self.assertEqual(row["ruleType"], "events")
        self.assertTrue(row["ruleReason"])
        self.assertNotIn("ruleNote", row)

    def test_discovery_has_no_rule_type(self):
        row = _row([{"query": f"{WEL} | group n=count() by user | sort -n | limit 10"}])
        self.assertNotIn("ruleType", row)
        self.assertIn("not a rule", " ".join(row["notes"]))

    def test_duplicate_ids_are_disambiguated(self):
        out = _triage([{"id": "dup", "query": f"{EDR} a='1'"}, {"id": "dup", "query": f"{EDR} b='2'"},
                       {"id": "dup", "query": f"{EDR} c='3'"}, {"query": f"{EDR} d='4'"}])
        ids = [r["id"] for r in out["rows"]]
        self.assertEqual(ids, ["dup", "dup~2", "dup~3", "q4"])

    def test_summary_counts(self):
        out = _triage([{"query": f"{EDR} a='1'"}, {"query": f"{EDR} | group count() by a"}, {"query": ""},
                       {"query": f"{EDR} | group c=count() by a | savelookup 't'"}])
        s = out["summary"]
        self.assertEqual(s["byRole"], {"detection": 1, "discovery": 1, "unknown": 1, "baseline": 1})
        self.assertEqual(s["byRoute"]["needs-review"], 1)
        self.assertEqual(s["byRuleType"], {"events": 1})

    def test_many_queries(self):
        items = [{"id": f"q{i}", "query": f"{EDR} src.process.name='tool{i}.exe' | group n=count() by host | filter n > {i}"}
                 for i in range(600)]
        out = _triage(items)
        self.assertEqual((out["count"], out["unique"]), (600, 600))
        self.assertEqual(len(out["duplicateGroups"]), 1)
        self.assertEqual(len(out["duplicateGroups"][0]["members"]), 599)
        self.assertEqual(out["summary"]["byRole"], {"detection": 600})


class Cli(Tmp):
    def test_json_and_wrapped_input(self):
        q = [{"id": "a", "query": f"{EDR} a='1'"}]
        for payload in (q, {"queries": q}):
            rc, out, _ = _run(["triage", self.write("q.json", payload)])
            self.assertEqual(rc, 0)
            self.assertEqual(out["schema"], "dl-bulk-triage/1")

    def test_csv_input(self):
        path = self.write("q.csv", 'id,title,query\nc1,Spray,"dataSource.name=\'Windows Event Logs\' winEventLog.id=4625 '
                                   '| group n=count() by user | filter n > 5"\nc2,Inventory,"| group count() by dataSource.name"\n')
        rc, out, _ = _run(["triage", path])
        self.assertEqual(rc, 0)
        self.assertEqual([(r["id"], r["title"], r["role"]) for r in out["rows"]],
                         [("c1", "Spray", "detection"), ("c2", "Inventory", "discovery")])
        self.assertEqual(out["rows"][0]["sources"], [{"field": "dataSource.name", "op": "=", "value": "Windows Event Logs"}])
        self.assertTrue(out["rows"][0]["sha256"])

    def test_unknown_row_exits_1(self):
        rc, out, _ = _run(["triage", self.write("q.json", [{"query": f"{EDR} a='1'"}, {"query": ""}])])
        self.assertEqual(rc, 1)
        self.assertEqual(out["rows"][1]["route"], "needs-review")

    def test_bad_input_exits_2(self):
        cases = [self.write("bad.json", "{not json"), self.write("obj.json", {"x": 1}), self.write("empty.json", []),
                 self.write("nohdr.csv", "id,title\n1,x\n"), self.write("rows.csv", "id,title,query\n"),
                 os.path.join(self.dir, "missing.json")]
        for path in cases:
            rc, out, err = _run(["triage", path])
            self.assertEqual(rc, 2, path)
            self.assertIsNone(out)
            self.assertIn("bad input", err)

    def test_out_dir_never_overwrites(self):
        out_dir = os.path.join(self.dir, "drafts")
        os.makedirs(out_dir)
        existing = os.path.join(out_dir, "a-spray.json")
        with open(existing, "w", encoding="utf-8") as fh:
            fh.write("keep me")
        items = [{"id": "a", "title": "Spray", "query": f"{WEL} | group n=count() by user | filter n > 5"},
                 {"id": "b", "query": f"{WEL} | group n=count() by user | filter n > 5"},  # exact duplicate: no draft
                 {"id": "c", "query": f"{EDR} | group count() by a"}]                       # discovery: no draft
        path = self.write("q.json", items)
        rc, out, _ = _run(["triage", path, "--out-dir", out_dir])
        self.assertEqual(rc, 0)
        self.assertEqual(out["written"], [os.path.join(out_dir, "a-spray-2.json")])
        with open(existing, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "keep me")
        with open(out["written"][0], encoding="utf-8") as fh:
            d = json.load(fh)
        self.assertEqual(d["query"], items[0]["query"])
        self.assertEqual(out["rows"][0]["draftPath"], out["written"][0])
        rc, out2, _ = _run(["triage", path, "--out-dir", out_dir])
        self.assertEqual(out2["written"], [os.path.join(out_dir, "a-spray-3.json")])

    def test_slug_is_safe(self):
        self.assertEqual(B.slug("../../etc/passwd"), "etc-passwd")
        self.assertEqual(B.slug("***"), "query")


class PqFiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def put(self, name, text):
        with open(os.path.join(self.tmp, name), "w") as fh:
            fh.write(text)

    def test_header_and_body(self):
        self.put("a.pq", "// DL-APP-001 v2 - App: bulk export\n// STATUS: NOT DEPLOYED. Rule type: SCHEDULED PowerQuery, "
                 "lookback 1440 min, run every 60 min\n// ATT&CK: T1530 Data from Cloud Storage; T1213.003 not applicable\n"
                 "dataSource.name='App' event.type='Export'\n| group n = count() by user\n| filter n > 100\n")
        self.put("b.pq", "// NOTE - reuse the existing monitor\n// nothing to deploy\n")
        items = B.load_items(self.tmp)
        a = items[0]
        self.assertEqual((a["id"], a["title"], a["window"], a["schedule"], a["mitre"]),
                         ("DL-APP-001-v2", "App: bulk export", "1440 min", "every 60 min", ["T1530"]))
        self.assertTrue(a["query"].startswith("dataSource.name='App'"))
        self.assertIn("comment-only", items[1]["_bad"])
        out, drafts = B.triage(items)
        self.assertEqual(out["rows"][0]["role"], "detection")
        self.assertEqual(drafts[0][1]["source"]["declared"]["mitre"], ["T1530"])

    def test_declared_rule_rolls_up_specific_matches(self):
        q = "dataSource.name='App' event.name in ('member_list_download') | group actions=count() by user"
        self.assertEqual(B.role_of(q)["role"], "discovery")
        self.assertEqual(B.role_of(q, declared_rule=True)["role"], "detection")
        self.assertEqual(B.role_of("dataSource.name='App' | group n=count() by user", declared_rule=True)["role"],
                         "discovery")


if __name__ == "__main__":
    unittest.main()


class DeclaredThresholdDraft(unittest.TestCase):
    def test_threshold_only_detection_is_scheduled_not_discovery(self):
        res, drafts = B.triage([{"id": "a", "query": "dataSource.name='x' | group n=count() by u", "threshold": "> 5"}])
        row = res["rows"][0] if "rows" in res else res["items"][0]
        self.assertEqual(row["role"], "detection")
        self.assertEqual(row["ruleType"], "scheduled")
        self.assertEqual(drafts[0][1]["type"], "scheduled")
