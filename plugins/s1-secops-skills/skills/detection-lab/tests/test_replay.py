"""Offline evaluator (dl_pqeval.py) and replay (dl_replay.py). Offline; synthetic events only.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'

Every PowerQuery behaviour asserted here was measured on a live tenant first; the evaluator models it.
"""
import contextlib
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

import dl_pqeval as E  # noqa: E402
import dl_replay as R  # noqa: E402

T0 = 1_800_000_000 * 10 ** 9  # 2027-01-15T08:00:00Z, synthetic
MIN = 60 * 10 ** 9


def ev(minute, **kw):
    row = {"timestamp": T0 + minute * MIN, "event.type": "Upload", "user": "u1", "doc": "d1"}
    row.update(kw)
    return row


def run(q, rows, initial=True):
    return E.run_query(q, rows, initial=initial)


class Semantics(unittest.TestCase):
    """Measured tenant behaviour, one case per fact."""

    def test_eq_case_sensitive_contains_not(self):
        rows = [ev(0, user="Alice"), ev(1, user="alice")]
        self.assertEqual(len(run("user = 'alice'", rows)), 1)
        self.assertEqual(len(run("user contains 'ALICE'", rows)), 2)
        self.assertEqual(len(run("user contains:matchcase 'ALICE'", rows)), 0)

    def test_in_and_in_anycase(self):
        rows = [ev(0, user="Alice")]
        self.assertEqual(len(run("user in ('alice')", rows)), 0)
        self.assertEqual(len(run("user in:anycase ('alice')", rows)), 1)

    def test_null_filter_rejected_but_allowed_after_reshape_and_in_let(self):
        rows = [ev(0), ev(1, owner="x")]
        with self.assertRaises(E.PQError):
            run("event.type='Upload' | filter owner == null", rows)
        self.assertEqual(len(run("event.type='Upload' | limit 10 | filter owner == null", rows)), 1)
        out = run("event.type='Upload' | let o = owner == null ? 'none' : owner | columns o", rows)
        self.assertEqual(sorted(r["o"] for r in out), ["none", "x"])

    def test_presence_idioms(self):
        rows = [ev(0), ev(1, owner="x")]
        self.assertEqual(len(run("event.type='Upload' | filter !(owner = *)", rows)), 1)
        self.assertEqual(len(run("event.type='Upload' | filter owner = *", rows)), 1)
        with self.assertRaises(E.PQError):
            run("event.type='Upload' | filter owner != *", rows)

    def test_bare_negation_whole_filter_is_text_search(self):
        rows = [ev(0, has=True, message="a"), ev(1, has=False, message="b")]
        self.assertEqual(len(run("event.type='Upload' | filter !has", rows)), 2)
        self.assertEqual(len(run("event.type='Upload' | filter has AND !has", rows)), 0)

    def test_bare_word_in_initial_needs_message(self):
        with self.assertRaises(E.Unsupported):
            run("mimikatz", [ev(0)])
        self.assertEqual(len(run("mimikatz", [ev(0, message="ran MIMIKATZ"), ev(1, message="x")])), 1)
        self.assertIn("message", E.Compiled("event.type='Upload' mimikatz").fields())

    def test_regex_single_backslash_is_any_char(self):
        rows = [ev(0, url="www.dropboxXcom")]
        self.assertEqual(len(run("url matches '.*dropbox\\.com.*'", rows)), 1)
        self.assertEqual(len(run("url matches '.*dropbox\\\\.com.*'", rows)), 0)

    def test_number_against_quoted_text(self):
        rows = [ev(0, port=443), ev(1, port=80)]
        # initial filter and | filter: an event field is compared as numbers
        self.assertEqual(len(run("port = '443'", rows)), 1)
        self.assertEqual(len(run("port = '443.0'", rows)), 1)
        self.assertEqual(len(run("event.type='Upload' | filter port != '443'", rows)), 1)
        self.assertEqual(len(run("event.type='Upload' | filter port > '100'", rows)), 1)
        self.assertEqual(len(run("event.type='Upload' | filter port in ('443')", rows)), 1)
        self.assertEqual(len(run("event.type='Upload' | let p = port | filter p = '443'", rows)), 1)
        # a value computed by | let is never equal to quoted text
        self.assertEqual(len(run("event.type='Upload' | let x = 5 | filter x = '5'", rows)), 0)
        self.assertEqual(len(run("event.type='Upload' | let s = '443' | filter port = s", rows)), 0)
        # inside an aggregate and after a group: no conversion; in (...) still converts inside the aggregate
        out = run("event.type='Upload' | group a = count(port = '443'), b = count(port != '443'), "
                  "c = count(port > '100'), d = count(port in ('443'))", rows)
        self.assertEqual(out, [{"a": 0, "b": 2, "c": 0, "d": 1}])
        self.assertEqual(len(run("port = 443 | group c = count() by p = port | filter p = '443'", rows)), 0)
        self.assertEqual(len(run("event.type='Upload' | group c = count() by port | filter port != '443'", rows)), 2)
        # positions not measured are routed to the tenant
        with self.assertRaises(E.Unsupported):
            run("event.type='Upload' | let b = port = '443'", rows)

    def test_rejected_syntax(self):
        for q in ("event.type='Upload' | let a = 1 | let a = 2",
                  "event.type='Upload' | sort user desc",
                  "event.type='Upload' | head 5",
                  "event.type='Upload' | filter user not in ('a')",
                  "event.type='Upload' | let r = round(1.5)",
                  "event.type='Upload' | columns *",
                  "event.type='Upload' | filter NOT user contains 'a'",
                  "event.type='Upload' | filter !user contains 'a'",
                  "event.type='Upload' | filter `user` = 'a'",
                  "event.type='Upload' | filter a.b[0].c = 'x'",
                  "event.type='Upload' | columns t = a['k']"):
            with self.subTest(q=q), self.assertRaises(E.PQError):
                run(q, [ev(0)])

    def test_accepted_by_tenant_not_modelled(self):
        for q in ("event.type='Upload' | group n = count() by t = a.b[*].c",
                  "event.type='Upload' | let y = isempty(user)"):
            with self.subTest(q=q), self.assertRaises(E.Unsupported):
                run(q, [ev(0)])

    def test_quoted_names_accepted(self):
        out = run("event.type='Upload' | let 'a b' = 1 | group \"c d\" = count() by user", [ev(0), ev(1)])
        self.assertEqual(out, [{"user": "u1", "c d": 2}])

    def test_unparsed_text_routes_to_tenant_not_reject(self):
        with self.assertRaises(E.Unsupported):
            E.Compiled("event.type='Upload' | let x = a ~~ b")

    def test_hyphenated_name_routes_to_tenant(self):
        with self.assertRaises(E.Unsupported):
            E.Compiled("event.type='Upload' | columns detail-type")
        self.assertEqual(len(run("event.type='Upload' | let d = port - 1 | filter d = 442", [ev(0, port=443)])), 1)

    def test_comments_end_the_line(self):
        self.assertEqual(len(run("event.type='Upload' // note | head 5\n| limit 1", [ev(0), ev(1)])), 1)

    def test_unsupported_routes_to_tenant(self):
        for q in ("event.type='Upload' | join a = (x=1), b = (y=1) on k",
                  "| union (a=1), (b=1)",
                  "event.type='Upload' | parse 'x=$x$' from message"):
            with self.subTest(q=q), self.assertRaises(E.Unsupported):
                E.Compiled(q)

    def test_group_aggregates(self):
        rows = [ev(0, user="a", doc="1"), ev(1, user="a", doc="2"), ev(2, user="a", doc="2"), ev(3, user="b", doc="1")]
        out = run("event.type='Upload' | group n = count(), d = estimate_distinct(doc) by user | sort -n", rows)
        self.assertEqual(out, [{"user": "a", "n": 3, "d": 2}, {"user": "b", "n": 1, "d": 1}])
        self.assertTrue(E.Compiled("x=1 | group d = estimate_distinct(doc) by user").approximate)

    def test_fields_stop_at_reshape(self):
        f = E.Compiled("event.type='Upload' | let k = lower(user) | group n = count() by k | filter n > 2").fields()
        self.assertEqual(f, {"event.type", "user"})


SPEC = {"name": "DLTEST-Burst", "type": "scheduled",
        "query": "event.type='Upload' | group n = count() by user | filter n > 2",
        "scheduled": {"runIntervalMinutes": 60, "lookbackWindowMinutes": 60, "threshold": {"operator": "Greater", "value": 0}},
        "entities": [{"column": "user"}]}


class Cache(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.cache = os.path.join(self.dir, "cache")

    def tearDown(self):
        shutil.rmtree(self.dir)

    def cli(self, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = R.main(list(args))
        return code, json.loads(buf.getvalue())

    def put(self, name, obj):
        p = os.path.join(self.dir, name)
        with open(p, "w") as fh:
            json.dump(obj, fh)
        return p

    def put_jsonl(self, name, rows):
        p = os.path.join(self.dir, name)
        with open(p, "w") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        return p

    def test_cache_refused_inside_git_repo(self):
        if R._git_root_of(SKILL) is None:
            self.skipTest("not in a git checkout")
        with self.assertRaises(R.BadInput):
            R.guard_cache(os.path.join(SKILL, "replay-cache"))

    def test_projection_excludes_proof_events_and_reads_only_needed_fields(self):
        pq, key, fields = R.projection(SPEC["query"])
        self.assertIn("!(dtest_run = *)", pq)
        self.assertEqual(fields, ["event.type", "timestamp", "user"])
        self.assertTrue(pq.endswith(f"| limit {R.DAY_ROW_CAP}"))
        self.assertEqual(len(key), 16)

    def ingest_day(self, day, rows):
        _, key, _ = R.projection(SPEC["query"])
        f = self.put_jsonl(f"{key}-{day}.jsonl", rows)
        return self.cli("ingest", "--cache", self.cache, "--day", day, "--file", f)

    def day_rows(self, day_offset, minutes, user):
        base = T0 - (T0 % (86400 * 10 ** 9)) + day_offset * 86400 * 10 ** 9
        return [{"timestamp": str(base + m * MIN), "event.type": "Upload", "user": user} for m in minutes]

    def test_plan_ingest_replay_sweep(self):
        code, plan = self.cli("plan", "--spec", self.put("s.json", SPEC), "--cache", self.cache, "--days", "2",
                              "--end", "2027-01-16")
        self.assertEqual(code, 0)
        self.assertEqual([p["day"] for p in plan["pulls"]], ["2027-01-15", "2027-01-16"])
        # day 1: u1 bursts 4 uploads in one hour; day 2: u2 uploads twice (below the rule's n > 2)
        code, res = self.ingest_day("2027-01-15", self.day_rows(0, [600, 610, 620, 630], "u1"))
        self.assertEqual((code, res["rows"], res["truncated"]), (0, 4, False))
        code, _ = self.ingest_day("2027-01-16", self.day_rows(1, [600, 610], "u2"))
        self.assertEqual(code, 0)
        code, plan2 = self.cli("plan", "--spec", self.put("s.json", SPEC), "--cache", self.cache, "--days", "2",
                               "--end", "2027-01-16")
        self.assertEqual(plan2["pulls"], [])
        spec = self.put("s.json", SPEC)
        code, rep = self.cli("replay", "--spec", spec, "--cache", self.cache)
        self.assertEqual(code, 0)
        self.assertEqual((rep["firingRuns"], rep["alerts"], rep["entities"]), (1, 1, 1))
        self.assertEqual(rep["topEntities"][0]["entity"], ["u1"])
        # the run offset is not known in advance: a burst straddling a run boundary can fire or not
        byoff = rep["alertsByRunOffset"]
        self.assertEqual(byoff["offsetsMinutes"], list(range(0, 60, 5)))
        self.assertEqual((byoff["min"], byoff["max"]), (0, 1))
        self.assertIn("upper bound", rep["dedup"])
        code, sw = self.cli("sweep", "--spec", spec, "--cache", self.cache, "--literal", "2", "--values", "1..3:1")
        self.assertEqual(code, 0)
        self.assertEqual([p["alerts"] for p in sw["points"]], [2, 1, 1])

    def test_ingest_refuses_rows_outside_the_day(self):
        code, res = self.ingest_day("2027-01-15", self.day_rows(1, [5], "u1"))
        self.assertEqual(code, 2)
        self.assertIn("outside", res["error"])

    def test_parity_pass_and_withheld(self):
        self.ingest_day("2027-01-15", self.day_rows(0, [600, 610, 620, 630], "u1"))
        spec = self.put("s.json", SPEC)
        ok = self.put("t.json", {"columns": [{"name": "user"}, {"name": "n"}], "values": [["u1", "4"]]})
        code, res = self.cli("parity", "--spec", spec, "--cache", self.cache, "--tenant", ok,
                             "--from", "2027-01-15", "--to", "2027-01-15")
        self.assertEqual((code, res["verdict"]), (0, "PASS"))
        bad = self.put("t2.json", {"rows": [{"user": "u1", "n": 5}]})
        code, res = self.cli("parity", "--spec", spec, "--cache", self.cache, "--tenant", bad,
                             "--from", "2027-01-15", "--to", "2027-01-15")
        self.assertEqual((code, res["verdict"]), (4, "WITHHELD"))

    def test_unsupported_exit_code(self):
        spec = self.put("s.json", dict(SPEC, query="event.type='Upload' | parse 'x=$x$' from message"))
        self.ingest_day("2027-01-15", self.day_rows(0, [1], "u1"))
        code, res = self.cli("plan", "--spec", spec, "--cache", self.cache)
        self.assertEqual((code, res["verdict"]), (5, "UNSUPPORTED"))


class Fixtures(unittest.TestCase):
    def check(self, cases):
        return R.run_fixtures(SPEC, {"cases": cases})

    def test_pass(self):
        res = self.check([{"id": "p1", "label": "positive", "events": [ev(i) for i in range(3)]},
                          {"id": "n1", "label": "negative", "events": [ev(i) for i in range(2)]}])
        self.assertEqual(res["verdict"], "PASS")

    def test_block_on_missed_positive(self):
        res = self.check([{"id": "p1", "label": "positive", "events": [ev(0)]},
                          {"id": "n1", "label": "negative", "events": [ev(0)]}])
        self.assertEqual((res["verdict"], res["missedPositives"]), ("BLOCK", ["p1"]))

    def test_withheld_without_negative(self):
        res = self.check([{"id": "p1", "label": "positive", "events": [ev(i) for i in range(3)]}])
        self.assertEqual(res["verdict"], "WITHHELD")


class Offsets(unittest.TestCase):
    def test_run_offsets(self):
        self.assertEqual(R.run_offsets(1), [0])
        self.assertEqual(R.run_offsets(5), [0, 1, 2, 3, 4])
        self.assertEqual(R.run_offsets(1440), [k * 120 for k in range(12)])

    def test_dedup_off_drops_the_note(self):
        sched = R.schedule_of({"type": "scheduled", "query": "x",
                               "scheduled": {"runIntervalMinutes": 5, "lookbackWindowMinutes": 5,
                                             "disableStreaksLogic": True}})
        self.assertFalse(sched["dedup"])
        res = R.replay_rows("event.type='Upload'", [ev(1)], sched, T0, T0 + 10 * MIN, [], True)
        self.assertNotIn("dedup", res)


class Entities(unittest.TestCase):
    def test_column_objects_and_bare_names(self):
        spec = {"entities": [{"column": "user"}, "host", {"role": "actor"}, ""]}
        self.assertEqual(R.entity_columns(spec), ["user", "host"])

    def test_other_shapes_are_bad_input(self):
        with self.assertRaises(R.BadInput):
            R.entity_columns({"entities": [["user"]]})


class Literal(unittest.TestCase):
    def test_substitute_once_outside_strings(self):
        q = "x='250' | group n = count() by u | filter n > 250"
        self.assertEqual(R.substitute_literal(q, "250", 100), "x='250' | group n = count() by u | filter n > 100")
        with self.assertRaises(R.BadInput):
            R.substitute_literal("a > 5 | filter b > 5", "5", 1)


if __name__ == "__main__":
    unittest.main()
