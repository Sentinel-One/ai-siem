"""Unit tests for dl_intake.py coverage (field coverage against a source schema). Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import dl_intake  # noqa: E402

SCHEDULED = {
    "schema": "dl-spec/1",
    "type": "scheduled",
    "query": ("dataSource.name='Lab Auth' tag != 'logVolume' event.type='Authentication' outcome.result='Failure' "
              "| group fails=count(), bytes=sum(number(net.bytes_out)) by src.ip.address, actor.user.name "
              "| group accounts=count(), fails=sum(fails) by src.ip.address | filter accounts >= 5"),
    "entities": [{"column": "src.ip.address", "kind": "src_ip"}],
}
SCHEDULED_FIELDS = ["actor.user.name", "event.type", "net.bytes_out", "outcome.result", "src.ip.address"]


def used(spec):
    return dl_intake.fields_used(spec)[0]


def run_cli(args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = dl_intake.main(args)
    return code, json.loads(out.getvalue())


class FieldExtraction(unittest.TestCase):
    def test_filter_group_by_aggregate_and_entity(self):
        u = used(SCHEDULED)
        self.assertEqual(sorted(u), SCHEDULED_FIELDS)
        self.assertEqual(u["event.type"]["usedIn"], ["filter"])
        self.assertEqual(u["actor.user.name"]["usedIn"], ["group-by"])
        self.assertEqual(u["net.bytes_out"]["usedIn"], ["aggregate"])
        self.assertEqual(u["src.ip.address"]["usedIn"], ["entity", "group-by"])
        self.assertEqual(u["src.ip.address"]["where"], ["entities[0]", "query"])

    def test_aliases_and_let_targets_are_not_source_fields(self):
        spec = {"query": ("dataSource.name='Lab' a.b = 'x' | let lc = lower(c.d), twice = lc + lc "
                          "| group n=count(e.f) by bucket=timebucket('1h'), g.h | filter n > 1 and twice = 'y' "
                          "| columns g.h, total = n | sort -total"),
                "entities": [{"column": "g.h"}, {"column": "total"}]}
        u = used(spec)
        self.assertEqual(sorted(u), ["a.b", "c.d", "e.f", "g.h"])
        for name in ("lc", "twice", "n", "bucket", "total"):
            self.assertNotIn(name, u)
        self.assertEqual(u["c.d"]["usedIn"], ["let"])

    def test_literals_functions_keywords_and_implicit_fields_ignored(self):
        spec = {"query": ("dataSource.name = 'Lab Proc' AND dtest_run = * AND dl_case = 'p:1' AND tag != 'logVolume' "
                          "AND proc.cmd contains:anycase 'other.field = 1' AND proc.name in:anycase ('x.exe', \"y.exe\") "
                          "AND !(proc.user = *) AND proc.depth > 3 AND proc.flag = true OR proc.path matches '^c:'")}
        self.assertEqual(sorted(used(spec)), ["proc.cmd", "proc.depth", "proc.flag", "proc.name", "proc.path", "proc.user"])

    def test_every_query_and_tracked_fields(self):
        spec = {"type": "correlation",
                "correlation": {"entitiesAndFields": [["host.name"]],
                                "subQueries": [{"query": "dataSource.name='Lab' a.one = 'x'"},
                                               {"query": "dataSource.name='Lab' b.two = 'y'"}]},
                "firstSeen": {"query": "dataSource.name='Lab' c.three = *", "entitiesAndFields": [["c.three"], ["#cmdline"]]},
                "entities": [{"column": "host.name"}]}
        u = used(spec)
        self.assertEqual(sorted(u), ["a.one", "b.two", "c.three", "host.name"])
        self.assertEqual(u["a.one"]["where"], ["correlation.subQueries[0]"])
        self.assertEqual(u["host.name"]["usedIn"], ["entity", "tracked"])
        self.assertEqual(u["c.three"]["usedIn"], ["filter", "tracked"])

    def test_lookup_and_parse(self):
        spec = {"query": ("dataSource.name='Lab' x = * | parse \"$bin$ $args$\" from proc.cmd "
                          "| lookup ok = allowed, label from allow.csv by host = dev.name, net =:cidr dev.ip "
                          "| group n=count() by bin, ok, label")}
        u = used(spec)
        self.assertEqual(sorted(u), ["dev.ip", "dev.name", "proc.cmd", "x"])
        self.assertEqual(u["dev.ip"]["usedIn"], ["lookup"])
        self.assertEqual(u["proc.cmd"]["usedIn"], ["parse"])

    def test_source_derived_from_initial_filter(self):
        self.assertEqual(dl_intake.query_sources("dataSource.name in ('A', 'B') x = 1 | filter dataSource.name = 'C'"), ["A", "B"])
        self.assertEqual(dl_intake.fields_used(SCHEDULED)[1], ["Lab Auth"])


class SchemaShapes(unittest.TestCase):
    def test_cache_shape_with_derived_source(self):
        cache = {"schemas": {"Lab Auth": SCHEDULED_FIELDS, "Other": ["x"]}}
        out = dl_intake.coverage(SCHEDULED, cache)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "Lab Auth")
        self.assertEqual(out["present"], SCHEDULED_FIELDS)
        self.assertEqual(out["missing"], [])

    def test_cache_shape_rich_entry_and_case_insensitive_source(self):
        cache = {"schemas": {"lab auth": {"notes": "n", "key_investigation_fields": SCHEDULED_FIELDS[:3],
                                          "full_fields": SCHEDULED_FIELDS[3:], "observed_values": ["Failure"]}}}
        out = dl_intake.coverage(SCHEDULED, cache, "LAB AUTH")
        self.assertEqual(out["source"], "lab auth")
        self.assertTrue(out["ok"], out)

    def test_cache_shape_needs_a_known_source(self):
        cache = {"schemas": {"Other": ["x"]}}
        out = dl_intake.coverage(SCHEDULED, cache)
        self.assertFalse(out["ok"])
        self.assertEqual(out["findings"][0]["rule"], "E_SOURCE_NOT_IN_SCHEMA")
        out = dl_intake.coverage({"query": "a.b = 1", "entities": []}, cache)
        self.assertEqual(out["findings"][0]["rule"], "E_SOURCE_UNKNOWN")

    def test_plain_list_shape(self):
        out = dl_intake.coverage(SCHEDULED, SCHEDULED_FIELDS)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "Lab Auth")

    def test_schema_discover_shape(self):
        out = dl_intake.coverage(SCHEDULED, {"dataSourceName": "Lab Auth", "confirmedFields": SCHEDULED_FIELDS[1:]})
        self.assertFalse(out["ok"])
        self.assertEqual([m["field"] for m in out["missing"]], ["actor.user.name"])

    def test_unknown_shape(self):
        out = dl_intake.coverage(SCHEDULED, {"rows": []})
        self.assertEqual(out["findings"][0]["rule"], "E_SCHEMA_SHAPE")


class Candidates(unittest.TestCase):
    SCHEMA = ["src_endpoint.ip", "unmapped.srcip", "dst.ip.address", "dst_endpoint.ip", "actor.user.email_addr",
              "user.name", "Event.Type", "outcome.result", "net.bytes_out", "tgt.process.name"]

    def test_renamed_fields_get_ranked_candidates(self):
        out = dl_intake.coverage(SCHEDULED, self.SCHEMA)
        miss = {m["field"]: m for m in out["missing"]}
        self.assertEqual(sorted(miss), ["actor.user.name", "event.type", "src.ip.address"])
        self.assertEqual(miss["src.ip.address"]["candidates"], ["src_endpoint.ip", "unmapped.srcip"])
        self.assertEqual(miss["event.type"]["candidates"][0], "Event.Type")
        self.assertEqual(miss["actor.user.name"]["candidates"][0], "user.name")
        self.assertEqual(miss["src.ip.address"]["usedIn"], ["entity", "group-by"])

    def test_opposite_direction_is_never_a_candidate(self):
        self.assertNotIn("dst.ip.address", dl_intake.candidates("src.ip.address", self.SCHEMA))
        self.assertNotIn("tgt.process.name", dl_intake.candidates("src.process.name", self.SCHEMA))

    def test_at_most_three_and_deterministic(self):
        schema = ["a.user.name", "b.user.name", "c.user.name", "d.user.name"]
        got = dl_intake.candidates("user.name.x", schema + ["zzz"])
        self.assertLessEqual(len(got), 3)
        self.assertEqual(got, dl_intake.candidates("user.name.x", list(reversed(schema)) + ["zzz"]))


class Cli(unittest.TestCase):
    def _files(self, spec, schema):
        d = tempfile.mkdtemp()
        sp, sc = os.path.join(d, "spec.json"), os.path.join(d, "schema.json")
        for p, obj in ((sp, spec), (sc, schema)):
            with open(p, "w") as fh:
                json.dump(obj, fh)
        return sp, sc

    def test_exit_codes(self):
        sp, sc = self._files(SCHEDULED, {"schemas": {"Lab Auth": SCHEDULED_FIELDS}})
        code, out = run_cli(["coverage", sp, "--schema", sc])
        self.assertEqual((code, out["ok"]), (0, True))
        self.assertIn("never a defect", out["note"])
        sp, sc = self._files(SCHEDULED, ["event.type"])
        code, out = run_cli(["coverage", sp, "--schema", sc, "--source", "Lab Auth"])
        self.assertEqual((code, out["ok"]), (1, False))
        self.assertEqual(out["source"], "Lab Auth")
        sp, sc = self._files(SCHEDULED, {"schemas": {"Other": []}})
        code, out = run_cli(["coverage", sp, "--schema", sc])
        self.assertEqual(code, 2)

    def test_existing_subcommands_unchanged(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "r.json")
        with open(p, "w") as fh:
            json.dump({"id": "r1", "title": "t", "content": "x"}, fh)
        code, out = run_cli(["record", p, "--provider", "lib"])
        self.assertEqual(out["schema"], "dl-intake/1")


if __name__ == "__main__":
    unittest.main()
