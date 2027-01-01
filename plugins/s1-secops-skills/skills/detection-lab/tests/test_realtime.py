"""Correlation and First Seen replay (dl_realtime.py) and the asset-binding report. Offline; synthetic events only.
Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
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

import dl_realtime as RT  # noqa: E402
import dl_replay as R  # noqa: E402

DAY = 86400 * 10 ** 9
MIN = 60 * 10 ** 9
D0 = 1_800_000_000 * 10 ** 9 - (1_800_000_000 * 10 ** 9) % DAY  # 2027-01-15T00:00:00Z, synthetic


def ts(r):
    return r.get("timestamp")


def e(minute, host="h1", **kw):
    row = {"timestamp": D0 + minute * MIN, "endpoint.name": host}
    row.update(kw)
    return row


CP = {"entity": "custom", "entitiesAndFields": [["endpoint.name"]], "matchInOrder": True, "windowMinutes": 60,
      "subQueries": [{"query": "event.type = 'Disable'", "matchesRequired": 1},
                     {"query": "event.type = 'Clear'", "matchesRequired": 1}]}


def corr(legs, cp=None, start=0, end=24 * 60):
    return RT.correlation_replay(legs, cp or CP, D0 + start * MIN, D0 + end * MIN, ts)


class Correlation(unittest.TestCase):
    def test_in_order_inside_window_fires_once_per_entity(self):
        res = corr([[e(10), e(10, "h2")], [e(20), e(30, "h2")]])
        self.assertEqual((res["alerts"], res["entities"]), (2, 2))

    def test_wrong_order_does_not_fire_when_ordered(self):
        res = corr([[e(20)], [e(10)]])
        self.assertEqual(res["alerts"], 0)
        self.assertEqual(corr([[e(20)], [e(10)]], dict(CP, matchInOrder=False))["alerts"], 1)

    def test_outside_window_does_not_fire(self):
        self.assertEqual(corr([[e(10)], [e(71)]])["alerts"], 0)
        self.assertEqual(corr([[e(10)], [e(69)]])["alerts"], 1)

    def test_entities_do_not_mix(self):
        self.assertEqual(corr([[e(10, "h1")], [e(20, "h2")]])["alerts"], 0)

    def test_matches_required(self):
        cp = dict(CP, subQueries=[dict(CP["subQueries"][0], matchesRequired=3), CP["subQueries"][1]])
        self.assertEqual(corr([[e(1), e(2)], [e(5)]], cp)["alerts"], 0)
        self.assertEqual(corr([[e(1), e(2), e(3)], [e(5)]], cp)["alerts"], 1)

    def test_an_alert_uses_up_its_events(self):
        # one Disable, then three Clears: the first Clear uses up the Disable, so one alert (measured)
        res = corr([[e(10)], [e(20), e(25), e(30)]])
        self.assertEqual(res["alerts"], 1)
        self.assertEqual((res["alertsRange"]["min"], res["alertsRange"]["max"]), (1, 1))
        # a second full sequence after the first fires again
        self.assertEqual(corr([[e(10), e(40)], [e(20), e(50)]])["alerts"], 2)

    def test_window_edge_is_a_range(self):
        # measured on a 10-minute rule: 11 and 13 minutes apart fired, 26 did not
        cp = dict(CP, windowMinutes=10)
        for gap, want in ((9, (1, 1)), (11, (0, 1)), (13, (0, 1)), (26, (0, 0))):
            r = corr([[e(10)], [e(10 + gap)]], cp)["alertsRange"]
            self.assertEqual((r["min"], r["max"]), want, gap)

    def test_custom_groups_or_within_and_across(self):
        cp = dict(CP, entitiesAndFields=[["endpoint.name", "host.name"]])
        a = {"timestamp": D0 + 10 * MIN, "host.name": "h1"}
        b = {"timestamp": D0 + 20 * MIN, "endpoint.name": "h1"}
        self.assertEqual(corr([[a], [b]], cp)["alerts"], 1)
        cp2 = dict(CP, entitiesAndFields=[["endpoint.name"], ["user.name"]])
        res = corr([[e(10, **{"user.name": "u1"})], [e(20)]], cp2)
        self.assertEqual(res["alerts"], 0)
        self.assertEqual(res["unjoinedEvents"]["perLeg"], [0, 1])

    def test_a_sequence_completed_before_start_is_used_up_not_counted(self):
        # Disable and Clear complete before start; a lone Disable after start must not fire on the old Clear
        for ordered in (True, False):
            cp = dict(CP, windowMinutes=10, matchInOrder=ordered)
            res = corr([[e(0), e(5)], [e(1)]], cp, start=3)
            self.assertEqual(res["alerts"], 0, ordered)

    def test_in_order_scan_stays_fast_on_a_noisy_leg(self):
        import time
        many = [{"timestamp": D0 + k * 10**8, "endpoint.name": "h1"} for k in range(20000)]
        t0 = time.time()
        res = corr([many, [e(59)]])
        self.assertEqual(res["alerts"], 1)
        self.assertLess(time.time() - t0, 3)

    def test_malformed_entity_settings_are_refused(self):
        for cp in (dict(CP, entitiesAndFields=["endpoint.name"]), dict(CP, entitiesAndFields=[]),
                   {k: v for k, v in CP.items() if k != "entitiesAndFields"},
                   dict(CP, entity="user", entityFields="agent.uuid")):
            with self.assertRaises(ValueError, msg=cp):
                RT.correlation_groups(cp)
        with self.assertRaises(ValueError):
            RT.firstseen_fields({"entitiesAndFields": ["agent.uuid", "x"]})

    def test_window_minutes_null_uses_the_default_and_text_is_refused(self):
        self.assertEqual(RT.minutes(None, 1440, "w"), 1440)
        for bad in ("abc", 0, -5):
            with self.assertRaises(ValueError):
                RT.minutes(bad, 1440, "w")

    def test_builtin_endpoint_joins_on_measured_fields_only(self):
        cp = dict(CP, entity="endpoint")
        cp.pop("entitiesAndFields")
        for f in ("agent.uuid", "device.uid"):
            res = corr([[{"timestamp": D0 + 10 * MIN, f: "a1"}], [{"timestamp": D0 + 20 * MIN, f: "a1"}]], cp)
            self.assertEqual(res["alerts"], 1, f)
            self.assertNotIn("entityAssumption", res)
        # endpoint.name did not join on the tenant
        self.assertEqual(corr([[e(10)], [e(20)]], cp)["alerts"], 0)

    def test_builtin_user_joins_on_measured_fields_only(self):
        cp = dict(CP, entity="user")
        cp.pop("entitiesAndFields")
        for f in ("actor.user.name", "src.process.user"):
            res = corr([[{"timestamp": D0 + 10 * MIN, f: "u1"}], [{"timestamp": D0 + 20 * MIN, f: "u1"}]], cp)
            self.assertEqual(res["alerts"], 1, f)
        res = corr([[{"timestamp": D0 + 10 * MIN, "user.name": "u1"}], [{"timestamp": D0 + 20 * MIN, "user.name": "u1"}]], cp)
        self.assertEqual(res["alerts"], 0)

    def test_unmeasured_builtin_entity_is_flagged(self):
        cp = dict(CP, entity="ip")
        cp.pop("entitiesAndFields")
        res = corr([[{"timestamp": D0 + 10 * MIN, "src.ip.address": "10.0.0.1"}],
                    [{"timestamp": D0 + 20 * MIN, "src.ip.address": "10.0.0.1"}]], cp)
        self.assertEqual(res["alerts"], 1)
        self.assertIn("not measured", res["entityAssumption"])

    def test_events_before_start_count_toward_a_sequence_but_never_alert_alone(self):
        res = corr([[e(50)], [e(70)]], start=60)
        self.assertEqual(res["alerts"], 1)
        self.assertEqual(corr([[e(10)], [e(20)]], start=60)["alerts"], 0)

    def test_binding_needs_device_uid_and_class_uid(self):
        res = corr([[e(10)], [e(20, **{"device.uid": "1", "class_uid": 1007})]])
        self.assertEqual((res["binding"]["bindRealAsset"], res["binding"]["unknownDevice"]), (1, 0))
        res = corr([[e(10)], [e(20, **{"device.uid": "1"})]])
        self.assertEqual(res["binding"]["unknownDevice"], 1)
        self.assertIn("fix", res["binding"])


FS = {"query": "event.type = 'Process'", "entitiesAndFields": [["endpoint.name"], ["tgt.process.name"]],
      "windowMinutes": 1440}


def p(minute, host, name):
    return {"timestamp": D0 + minute * MIN, "endpoint.name": host, "tgt.process.name": name}


class FirstSeen(unittest.TestCase):
    def test_baseline_values_do_not_alert_new_ones_do_once(self):
        rows = [p(10, "h1", "a.exe"), p(1500, "h1", "a.exe"), p(1500, "h1", "b.exe"), p(1600, "h1", "b.exe"),
                p(1500, "h2", "a.exe")]
        res = RT.firstseen_replay(rows, FS, D0 + DAY, D0 + 2 * DAY, ts, D0)
        self.assertEqual(res["alerts"], 2)  # h1 b.exe, and h2 a.exe (the tuple is new even though the name is not)
        self.assertEqual(res["baselineValues"], 1)
        self.assertNotIn("baselineIncomplete", res)

    def test_baseline_reads_only_the_first_field_of_a_group(self):
        fs = dict(FS, entitiesAndFields=[["actor.user.name", "src.process.user"]])

        def e(minute, **kw):
            return dict({"timestamp": D0 + minute * MIN}, **{k.replace("__", "."): v for k, v in kw.items()})
        # measured: a value the baseline holds only under the second field alerts once when it is seen live
        res = RT.firstseen_replay([e(10, src__process__user="amy"), e(1500, src__process__user="amy")],
                                  fs, D0 + DAY, D0 + 2 * DAY, ts, D0)
        self.assertEqual((res["alerts"], res["baselineValues"]), (1, 0))
        # a value held under the first field is known, and live events fall back to the second field
        res = RT.firstseen_replay([e(10, actor__user__name="amy"), e(1500, src__process__user="amy"),
                                   e(1510, src__process__user="bob"), e(1520, actor__user__name="bob")],
                                  fs, D0 + DAY, D0 + 2 * DAY, ts, D0)
        self.assertEqual(res["alerts"], 1)

    def test_expiry_range(self):
        # a.exe last seen in the baseline 23h before activation, then again 2h after it: more than 24h unseen
        rows = [p(60, "h1", "a.exe"), p(24 * 60 + 120 + 10, "h1", "a.exe")]
        res = RT.firstseen_replay(rows, FS, D0 + DAY, D0 + 2 * DAY, ts, D0)
        self.assertEqual((res["alertsRange"]["min"], res["alertsRange"]["max"]), (0, 1))

    def test_incomplete_baseline_is_flagged(self):
        res = RT.firstseen_replay([p(1500, "h1", "a.exe")], FS, D0 + DAY, D0 + 2 * DAY, ts, D0 + DAY)
        self.assertIn("inflated", res["baselineIncomplete"])

    def test_spike_from_a_new_host(self):
        rows = [p(1500 + i, "h9", f"p{i}.exe") for i in range(12)]
        res = RT.firstseen_replay(rows, FS, D0 + DAY, D0 + 2 * DAY, ts, D0)
        self.assertEqual(res["spikes"][0]["entity"], "h9")
        self.assertIn("new or rebuilt host", res["spikeNote"])

    def test_events_missing_a_tracked_field_are_skipped(self):
        res = RT.firstseen_replay([{"timestamp": D0 + DAY + MIN, "endpoint.name": "h1"}], FS, D0 + DAY, D0 + 2 * DAY, ts, D0)
        self.assertEqual((res["alerts"], res["skippedEvents"]["count"]), (0, 1))


class Binding(unittest.TestCase):
    def test_scheduled_mapping_outcomes(self):
        rows = [{"agent.uuid": "x", "endpoint.name": "h1", "mac": "m"}, {"agent.uuid": "", "endpoint.name": "h2"}]
        res = RT.binding_scheduled(rows, [{"column": "agent.uuid"}, {"column": "endpoint.name", "identifierType": "hostname"},
                                          {"column": "mac", "identifierType": "mac_addresses"}])
        m = res["mappings"]
        self.assertEqual([x["outcome"] for x in m], ["binds", "asset-dependent", "placeholder"])
        self.assertEqual([x["rowsWithValue"] for x in m], [1, 2, 1])
        self.assertNotIn("advice", res)

    def test_scheduled_hostname_first_gets_advice(self):
        res = RT.binding_scheduled([{"h": "x"}], [{"column": "h", "identifierType": "hostname"}])
        self.assertIn("agent.uuid", res["advice"])
        self.assertIn("Unknown Device", RT.binding_scheduled([], [])["warning"])


SPEC_C = {"name": "DLTEST-Seq", "type": "correlation", "correlation": CP,
          "entities": [{"column": "endpoint.name"}]}
SPEC_F = {"name": "DLTEST-New", "type": "uebafirstseen", "firstSeen": FS, "entities": [{"column": "endpoint.name"}]}


class Cli(unittest.TestCase):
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
        path = os.path.join(self.dir, name)
        with open(path, "w") as fh:
            json.dump(obj, fh)
        return path

    def ingest(self, outfile, rows):
        os.makedirs(os.path.dirname(outfile), exist_ok=True)
        with open(outfile, "w") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        day = os.path.basename(outfile)[17:27]
        code, res = self.cli("ingest", "--cache", self.cache, "--day", day, "--file", outfile)
        self.assertEqual(code, 0, res)

    def test_correlation_plan_ingest_replay(self):
        spec = self.put("c.json", SPEC_C)
        code, plan = self.cli("plan", "--spec", spec, "--cache", self.cache, "--days", "1", "--end", "2027-01-15")
        self.assertEqual((code, len(plan["legs"]), plan["pulls"]), (0, 2, 2))
        leg1, leg2 = plan["legs"]
        self.assertNotEqual(leg1["key"], leg2["key"])
        for leg in plan["legs"]:
            self.assertIn("device.uid", leg["fields"])
            self.assertIn("endpoint.name", leg["fields"])
            self.assertIn("!(dtest_run = *)", leg["projection"])
        self.ingest(leg1["pulls"][0]["outputFile"], [dict(e(600), **{"event.type": "Disable"})])
        self.ingest(leg2["pulls"][0]["outputFile"], [dict(e(610), **{"event.type": "Clear", "device.uid": "9",
                                                                       "class_uid": 1007})])
        code, rep = self.cli("replay", "--spec", spec, "--cache", self.cache)
        self.assertEqual((code, rep["alerts"], rep["binding"]["bindRealAsset"]), (0, 1, 1))
        self.assertIn("alert proof", rep["check"])
        code, par = self.cli("parity", "--spec", spec, "--cache", self.cache, "--tenant", spec)
        self.assertEqual((code, par["verdict"]), (0, "NOT_APPLICABLE"))
        code, res = self.cli("sweep", "--spec", spec, "--cache", self.cache, "--threshold", "1")
        self.assertEqual((code, res["verdict"]), (5, "UNSUPPORTED"))

    def test_correlation_missing_leg_is_bad_input(self):
        spec = self.put("c.json", SPEC_C)
        _, plan = self.cli("plan", "--spec", spec, "--cache", self.cache, "--days", "1", "--end", "2027-01-15")
        self.ingest(plan["legs"][0]["pulls"][0]["outputFile"], [dict(e(600), **{"event.type": "Disable"})])
        code, res = self.cli("replay", "--spec", spec, "--cache", self.cache)
        self.assertEqual(code, 2)
        self.assertIn("[2]", res["error"])

    def test_pipe_in_a_sub_query_is_refused(self):
        bad = json.loads(json.dumps(SPEC_C))
        bad["correlation"]["subQueries"][0]["query"] = "event.type = 'Disable' | limit 1"
        code, res = self.cli("plan", "--spec", self.put("b.json", bad), "--cache", self.cache)
        self.assertEqual(code, 2)
        self.assertIn("no pipes", res["error"])

    def test_firstseen_plan_ingest_replay(self):
        spec = self.put("f.json", SPEC_F)
        code, plan = self.cli("plan", "--spec", spec, "--cache", self.cache, "--days", "2", "--end", "2027-01-16")
        self.assertEqual((code, len(plan["legs"]), plan["pulls"]), (0, 1, 2))
        self.assertIn("windowMinutes of history", plan["how"])
        pulls = plan["legs"][0]["pulls"]
        self.ingest(pulls[0]["outputFile"], [p(60, "h1", "a.exe")])
        self.ingest(pulls[1]["outputFile"], [p(1500, "h1", "a.exe"), p(1500, "h1", "b.exe")])
        code, rep = self.cli("replay", "--spec", spec, "--cache", self.cache, "--from", "2027-01-16")
        self.assertEqual((code, rep["alerts"], rep["window"]["days"]), (0, 1, 1))
        self.assertEqual(rep["binding"]["unknownDevice"], 1)
        code, rep = self.cli("replay", "--spec", spec, "--cache", self.cache)
        self.assertIn("baseline is empty", rep["activation"])

    def test_correlation_sequence_can_start_the_day_before_from(self):
        spec = self.put("c.json", dict(SPEC_C, correlation=dict(CP, windowMinutes=10)))
        _, plan = self.cli("plan", "--spec", spec, "--cache", self.cache, "--days", "2", "--end", "2027-01-16")
        leg1, leg2 = plan["legs"]
        self.ingest(leg1["pulls"][0]["outputFile"], [dict(e(1438), **{"event.type": "Disable"})])
        self.ingest(leg1["pulls"][1]["outputFile"], [])
        self.ingest(leg2["pulls"][0]["outputFile"], [])
        self.ingest(leg2["pulls"][1]["outputFile"], [dict(e(1443), **{"event.type": "Clear"})])
        code, rep = self.cli("replay", "--spec", spec, "--cache", self.cache, "--from", "2027-01-16")
        self.assertEqual((code, rep["alerts"], rep["window"]["days"]), (0, 1, 1))

    def test_malformed_specs_are_bad_input(self):
        bads = []
        for subs in ([{"query": "event.type = 'a'"}, "bad"], [{"query": ""}, {"query": "event.type = 'b'"}],
                     [{"query": "event.type = 'a'", "matchesRequired": "x"}]):
            bads.append(dict(SPEC_C, correlation=dict(CP, subQueries=subs)))
        bads.append(dict(SPEC_C, correlation={k: v for k, v in CP.items() if k != "entitiesAndFields"}))
        bads.append(dict(SPEC_C, correlation=dict(CP, windowMinutes="ten")))
        bads.append(dict(SPEC_F, firstSeen=dict(FS, entitiesAndFields=["endpoint.name", "tgt.process.name"])))
        bads.append(dict(SPEC_F, firstSeen=dict(FS, windowMinutes="day")))
        for n, bad in enumerate(bads):
            code, res = self.cli("plan", "--spec", self.put(f"b{n}.json", bad), "--cache", self.cache, "--days", "1",
                                 "--end", "2027-01-15")
            self.assertEqual(code, 2, (n, res))

    def test_firstseen_reports_a_missing_baseline_day(self):
        spec = self.put("f.json", dict(SPEC_F, firstSeen=dict(FS, windowMinutes=4320)))
        _, plan = self.cli("plan", "--spec", spec, "--cache", self.cache, "--days", "4", "--end", "2027-01-18")
        pulls = plan["legs"][0]["pulls"]
        self.ingest(pulls[0]["outputFile"], [p(60, "h1", "a.exe")])  # 01-15
        self.ingest(pulls[2]["outputFile"], [p(60 + 2880, "h1", "c.exe")])  # 01-17; 01-16 never pulled
        self.ingest(pulls[3]["outputFile"], [p(60 + 4320, "h1", "b.exe")])  # 01-18
        code, rep = self.cli("replay", "--spec", spec, "--cache", self.cache, "--from", "2027-01-18")
        self.assertEqual(code, 0, rep)
        self.assertEqual(rep["baselineMissingDays"]["days"], ["2027-01-16"])
        self.assertNotIn("baselineIncomplete", rep)

    def test_realtime_fixtures(self):
        cases = {"cases": [
            {"id": "seq", "label": "positive", "events": [e(1, **{"event.type": "Disable"}), e(5, **{"event.type": "Clear"})]},
            {"id": "rev", "label": "negative", "events": [e(1, **{"event.type": "Clear"}), e(5, **{"event.type": "Disable"})]}]}
        code, res = self.cli("fixtures", "--spec", self.put("c.json", SPEC_C), "--fixtures", self.put("x.json", cases))
        self.assertEqual((code, res["verdict"]), (0, "PASS"))
        fcases = {"cases": [
            {"id": "new", "label": "positive", "baseline": [p(100, "h1", "a.exe")],
             "events": [dict(p(1500, "h1", "b.exe"), **{"event.type": "Process"})]},
            {"id": "known", "label": "negative", "baseline": [dict(p(100, "h1", "a.exe"), **{"event.type": "Process"})],
             "events": [dict(p(1500, "h1", "a.exe"), **{"event.type": "Process"})]}]}
        code, res = self.cli("fixtures", "--spec", self.put("f.json", SPEC_F), "--fixtures", self.put("y.json", fcases))
        self.assertEqual((code, res["verdict"]), (0, "PASS"), res)

    def test_events_rule_binding_and_projection(self):
        spec = {"name": "DLTEST-One", "type": "events", "query": "event.type = 'Disable'"}
        legs = R.spec_legs(spec)
        self.assertEqual(legs[0][1], ["device.uid", "class_uid"])


if __name__ == "__main__":
    unittest.main()
