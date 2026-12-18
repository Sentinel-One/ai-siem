"""Regression tests for independent-testing findings: discovery queries, the proof rule prefix, multi-line Sigma
fields and serverHost-only sources. Offline; synthetic values only.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import copy
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))
sys.path.insert(0, HERE)

import dl_classify  # noqa: E402
import dl_common  # noqa: E402
import dl_intake  # noqa: E402
import dl_payload  # noqa: E402
import dl_prove_plan  # noqa: E402
import dl_seed  # noqa: E402
import test_detection_lab as TDL  # noqa: E402

G1 = TDL.GOLDEN["g1_events_defender_disabled.json"]
G2 = TDL.GOLDEN["g2_scheduled_password_spray.json"]


def cls(q, **kw):
    return dl_classify.classify(dict({"query": q}, **kw))


class Discovery(unittest.TestCase):
    def test_inventory_queries_are_discovery_not_scheduled(self):
        for q in ("dataSource.name='X' | group n=count() by event.type",
                  "serverHost='h1' | group n=count() by action | sort -n | limit 20",
                  "dataSource.name='X' | columns user, action | limit 100",
                  "dataSource.name='X' | top 10 user",
                  "dataSource.name='X' !(dtest_run = *) tag != 'logVolume' | group n=count() by user",
                  "dataSource.name in ('A','B') | group n=count() by dataSource.name"):
            c = cls(q)
            self.assertEqual(c["type"], "discovery", q)
            self.assertEqual(c["route"], "hunt-or-dashboard")
            self.assertIn("not a detection", c["reason"])

    def test_a_condition_makes_it_a_detection(self):
        self.assertEqual(cls("dataSource.name='X' | group n=count() by user | filter n > 5")["type"], "scheduled")
        self.assertEqual(cls("dataSource.name='X' action='ReportExport'")["type"], "events")
        self.assertEqual(cls("dataSource.name='X' | filter action contains 'export' | columns user")["type"], "scheduled")

    def test_a_declared_threshold_is_never_discovery(self):
        self.assertEqual(cls("dataSource.name='X' | group n=count() by user", signals={"threshold": True})["type"], "scheduled")
        self.assertEqual(cls("dataSource.name='X' | group n=count() by user", scheduled={"threshold": {"value": 0}})["type"], "scheduled")

    def test_a_selective_head_without_a_condition_after_the_group_warns(self):
        c = cls("dataSource.name='X' action='Login' | group n=count() by user")
        self.assertEqual(c["type"], "scheduled")
        self.assertIn("every group row alerts", c["warning"])
        self.assertNotIn("warning", cls("dataSource.name='X' action='Login' | group n=count() by user | filter n > 3"))

    def test_pipes_inside_strings_and_or_operators_do_not_split_stages(self):
        self.assertEqual(cls("dataSource.name='X' msg contains 'a | b' || user = 'u'")["type"], "events")

    def test_correlation_and_golden_specs_are_unchanged(self):
        for name, spec in TDL.GOLDEN.items():
            self.assertNotEqual(dl_classify.classify(spec)["type"], "discovery", name)

    def test_payload_refuses_a_discovery_query(self):
        spec = copy.deepcopy(G1)
        r = dl_payload.build(spec, account="1", site=None, rtype="discovery")
        self.assertFalse(r["ok"])
        self.assertIn("not a rule", r["errors"][0])


class ProofPrefix(unittest.TestCase):
    def test_prefix_appears_once(self):
        self.assertEqual(dl_common.rule_prefix("ab12"), "DLTEST-ab12")
        self.assertEqual(dl_common.rule_prefix("DLTEST-ab12"), "DLTEST-ab12")
        self.assertEqual(dl_common.rule_prefix("dltest-ab12"), "DLTEST-ab12")
        self.assertEqual(dl_common.proof_rule_name("DLTEST-ab12", "DLTEST-old1 Title"), "DLTEST-ab12 Title")
        self.assertEqual(dl_common.proof_rule_name("ab12", "DLTEST-x1 DLTEST-x2 Title"), "DLTEST-ab12 Title")

    def test_payload_and_plan_use_the_same_prefix(self):
        spec = copy.deepcopy(G1)
        spec["title"] = "DLTEST-prev1 " + spec["title"]
        name = dl_payload.build(spec, account="1", site=None, proof_tag="DLTEST-run1")["request"]["body"]["data"]["name"]
        self.assertTrue(name.startswith("DLTEST-run1 "), name)
        self.assertEqual(name.count("DLTEST-"), 1)
        txt = str(dl_prove_plan.plan(copy.deepcopy(G1), "DLTEST-run1", "1", allow_unverified_fields=True))
        self.assertNotIn("DLTEST-DLTEST", txt)
        self.assertIn("DLTEST-run1", txt)


class SigmaMultiline(unittest.TestCase):
    # expected values are what PyYAML returns for the same text
    CASES = {
        "a: one\n  two\n  three\nb: x\n": {"a": "one two three", "b": "x"},
        "title: Adversary's tool # note\nx: 1\n": {"title": "Adversary's tool", "x": 1},
        "- don't # c\n- b\n": ["don't", "b"],
        "a: >\n  one\n  two\n\n  three\n": {"a": "one two\nthree\n"},
        "a: >-\n  p\n\n\n  q\n": {"a": "p\n\nq"},
        "a: one\n  two\n\n  three\nb: x\n": {"a": "one two\nthree", "b": "x"},
        "l:\n  - first item\n    continued\n  - second\n": {"l": ["first item continued", "second"]},
        'a: "x\n  y \\" z"\nb: 1\n': {"a": 'x y " z', "b": 1},
        "a: 'it''s\n  long'\nb: 2\n": {"a": "it's long", "b": 2},
        "a: [one,\n  'two, three',\n  four]\nb: 3\n": {"a": ["one", "two, three", "four"], "b": 3},
        "a: {k: v, k2: 'w, x'}\n": {"a": {"k": "v", "k2": "w, x"}},
        "a: {k: v,\n   k2: w}\n": {"a": {"k": "v", "k2": "w"}},
        "a: [x, [y, z]]\n": {"a": ["x", ["y", "z"]]},
        "d:\n    sel:\n        A: 1\n    condition: sel and\n        not other\n": {"d": {"sel": {"A": 1}, "condition": "sel and not other"}},
        "a: |\n  line1\n  line2\nb: 1\n": {"a": "line1\nline2\n", "b": 1},
        "r:\n  - https://example.com/x:y\n": {"r": ["https://example.com/x:y"]},
    }

    def test_matches_pyyaml(self):
        for text, want in self.CASES.items():
            self.assertEqual(dl_intake.mini_yaml(text), want, text)

    def test_unterminated_quote_is_an_error(self):
        with self.assertRaises(ValueError):
            dl_intake.mini_yaml('a: "never closed\n  b: 1\n')

    def test_a_multiline_sigma_rule_imports(self):
        text = ("title: Export Spanning Lines\nid: 0c3f8f0e-1111-4a2b-9c3d-000000000001\nstatus: experimental\n"
                "description: Detects a report export that spans\n    several lines.\nauthor: Example Author\n"
                "logsource:\n    product: windows\n    category: process_creation\n"
                "detection:\n    selection:\n        CommandLine|contains|all:\n            - 'export'\n            - '-out'\n"
                "    filter_main: {User: 'SYSTEM',\n        IntegrityLevel: 'System'}\n"
                "    condition: selection and\n        not filter_main\n"
                "falsepositives:\n    - Admin activity that\n      wraps onto a second line\nlevel: high\n")
        r = dl_intake.intake("sigma", [("rule.yml", dl_intake.load_yaml(text))], "sigma")
        self.assertTrue(r["ok"], r.get("findings"))
        self.assertEqual(r["drafts"][0]["title"], "Export Spanning Lines")


class ServerHostSources(unittest.TestCase):
    Q = "serverHost='h1' action='git.clone' | group n=count() by actor | filter n > 50"

    def test_query_sources_names_host_only_sources(self):
        self.assertEqual(dl_intake.query_sources(self.Q), ["serverHost=h1"])
        self.assertEqual(dl_intake.query_sources("dataSource.name='A' serverHost in ('h1','h2')"), ["A"])
        self.assertEqual(dl_intake.query_sources("serverHost in ('h1','h2') x = 1"), ["serverHost=h1", "serverHost=h2"])
        self.assertEqual(dl_intake.query_sources("dataSource.name='A' !(dataSource.name='B') !serverHost='h'"), ["A"])

    def test_probe_anchors_on_the_host(self):
        spec = {"schema": "dl-spec/1", "title": "t", "query": self.Q, "entities": [{"column": "actor", "role": "user"}]}
        probes = dl_intake.probe_queries(spec)["probes"]
        self.assertTrue(probes)
        for p in probes:
            self.assertTrue(p["query"].startswith("serverHost='h1' "), p["query"])

    def test_anchor_term_escapes_quotes(self):
        self.assertEqual(dl_common.anchor_term("serverHost=a'b"), "serverHost='a\\'b'")
        self.assertEqual(dl_common.anchor_term("Okta"), "dataSource.name='Okta'")
        self.assertEqual(dl_common.anchor_term("x\\"), "dataSource.name='x\\\\'")
        self.assertEqual(dl_common.anchor_term("x\\' | group n=count()"), "dataSource.name='x\\\\\\' | group n=count()'")

    def test_preflight_finds_rules_that_read_the_same_host(self):
        spec = copy.deepcopy(G2)
        spec["query"] = "serverHost='h1' " + spec["query"]
        self.assertIn("serverHost=h1", dl_prove_plan.spec_sources(spec))
        rule = {"id": "9", "name": "other", "status": "Active", "scheduledParams": {"query": "serverHost='h1' x = 1"}}
        self.assertIn("serverHost 'h1'", dl_prove_plan._overlap(rule, ["serverHost=h1"], []) or "")


if __name__ == "__main__":
    unittest.main()
