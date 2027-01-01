"""Unit tests for the detection-lab scripts. Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import copy
import glob
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import dl_classify  # noqa: E402
import dl_intake  # noqa: E402
import dl_lint  # noqa: E402
import dl_mitre  # noqa: E402
import dl_packet  # noqa: E402
import dl_payload  # noqa: E402
import dl_prove_plan  # noqa: E402
import dl_seed  # noqa: E402
from dl_common import FACTS, field_basis_hash, firstseen_denied  # noqa: E402

def _load(p):
    with open(p) as fh:
        return json.load(fh)


GOLDEN = {os.path.basename(p): _load(p) for p in sorted(glob.glob(os.path.join(SKILL, "assets", "golden", "*.json")))}


def bound_record(uid="111", internal="as1", typ="Windows desktop"):
    """A stream record whose first resource is the given endpoint, second a user placeholder."""
    return {"finding_info.analytic.uid": "r1",
            "resources": json.dumps([{"uid": uid, "name": "host", "type": typ, "internal_uid": internal},
                                     {"uid": "user-placeholder", "type": "Unknown Device", "internal_uid": "u1"}])}


def rules(findings):
    return {f["rule"] for f in findings}


class Golden(unittest.TestCase):
    def test_four_golden_specs_one_per_type(self):
        self.assertEqual(sorted(s["type"] for s in GOLDEN.values()), ["correlation", "events", "scheduled", "uebafirstseen"])

    def test_golden_specs_lint_classify_build_and_seed_clean(self):
        for name, spec in GOLDEN.items():
            with self.subTest(name):
                self.assertEqual([f for f in dl_lint.lint_spec(spec, spec["type"]) if f["severity"] == "error"], [])
                c = dl_classify.classify(spec)
                self.assertEqual(c["type"], spec["type"])
                self.assertNotIn("override", c, "classifier and spec agree on every golden detection")
                p = dl_payload.build(spec, "1", None, spec["type"], proof_tag="T0001")
                self.assertTrue(p["ok"], p["errors"])
                s = dl_seed.seed(spec, "T0001", now_ns=1_800_000_000_000_000_000)
                self.assertTrue(s["ok"], (s["guard"], [c for c in s["checks"] if c["ok"] is False]))
                self.assertEqual(s["unknownChecks"], 0)

    def test_golden_data_is_synthetic(self):
        blob = json.dumps(GOLDEN)
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", blob):
            self.assertTrue(ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), ip)


class Lint(unittest.TestCase):
    def q(self, query, t=None):
        return rules(dl_lint.lint_query(query, t))

    def test_measured_traps(self):
        self.assertIn("E_NULL_EQ", self.q("a = 1 owner == null"))
        self.assertNotIn("E_NULL_EQ", self.q("a = 1 owner != null"))
        self.assertIn("E_BARE_NEGATION", self.q("a = 1 !owner"))
        self.assertNotIn("E_BARE_NEGATION", self.q("a = 1 !(owner = *)"))
        self.assertNotIn("E_BARE_NEGATION", self.q("a != 'x'"))
        self.assertIn("E_NOT_IN", self.q("x not in ('a','b')"))
        self.assertIn("E_INDEXED_ARRAY", self.q("a = 1 | columns resources[0].name"))
        self.assertNotIn("E_INDEXED_ARRAY", self.q("a = 1 | columns resources[*].name"))
        self.assertIn("E_HEAD", self.q("a = 1 | head 5"))
        self.assertIn("E_SORT_DIRECTION", self.q("a = 1 | sort n desc"))
        self.assertIn("E_UNKNOWN_FUNCTION", self.q("a = 1 | let r = round(x)"))
        self.assertIn("E_BARE_STAR", self.q("* | limit 1"))
        self.assertIn("E_LET_DUPLICATE", self.q("a = 1 | let x = 1 | let x = 2"))
        self.assertIn("E_TRANSPOSE_POSITION", self.q("a = 1 | transpose k | limit 5"))

    def test_strings_do_not_trip_structural_checks(self):
        self.assertEqual(self.q("msg = 'x == null and !y | head'"), set())

    def test_type_specific(self):
        self.assertIn("E_EVENTS_PIPE", self.q("a = 1 | group n=count()", "events"))
        self.assertIn("E_SCHEDULED_NO_GROUP", self.q("a = 1 | let x = 1", "scheduled"))
        self.assertNotIn("E_SCHEDULED_NO_GROUP", self.q("a = 1", "scheduled"))  # a bare filter is a valid scheduled body
        self.assertIn("W_SCHEDULED_BARE_FILTER", self.q("a = 1", "scheduled"))
        self.assertIn("W_METERING_ROWS", self.q("a = 1 | group n=count() by u", "scheduled"))
        # metering rows all carry serverHost='scalyr-metalog': a pin to another host cannot match them
        grp = " | group n=count() by u"
        self.assertNotIn("W_METERING_ROWS", self.q("serverHost='slack' action='x'" + grp, "scheduled"))
        self.assertNotIn("W_METERING_ROWS", self.q("serverHost in ('a', 'b') (x='1' or y='2')" + grp, "scheduled"))
        self.assertNotIn("W_NUMBER_CAST", self.q("a = 1 | group lo=min(timestamp), i=max(sca:ingestTime) by u", "scheduled"))
        self.assertIn("W_NUMBER_CAST", self.q("a = 1 | group lo=min(id.time) by u", "scheduled"))
        for kept in ("serverHost='slack' or dataSource.name='x'", "!(serverHost='slack')", "serverHost='scalyr-metalog'",
                     "serverHost != 'slack'", "serverHost contains 'slack'", "a = 1 | filter serverHost='slack'"):
            self.assertIn("W_METERING_ROWS", self.q(kept + grp, "scheduled"), kept)
        self.assertIn("W_GROUP_NO_ENTITY", self.q("a = 1 tag != 'logVolume' | group n=count() by dataSource.name", "scheduled"))
        self.assertIn("E_SCHEDULED_UNSUPPORTED", self.q("| savelookup 'x'", "scheduled"))

    def test_design_gaps(self):
        spec = copy.deepcopy(GOLDEN["g1_events_defender_disabled.json"])
        for k in ("mitre", "falsePositives", "entities"):
            spec.pop(k)
        got = rules(dl_lint.lint_spec(spec, "events"))
        self.assertTrue({"E_MITRE_MISSING", "E_FP_MISSING", "E_ENTITY_MISSING"} <= got)


class Classify(unittest.TestCase):
    def spec(self, **kw):
        base = {"schema": "dl-spec/1", "title": "", "behaviour": "", "query": "a = 1"}
        base.update(kw)
        return base

    def test_order(self):
        self.assertEqual(dl_classify.classify(self.spec(behaviour="alert when the firewall stopped sending logs"))["type"], "ha_watchdog")
        self.assertEqual(dl_classify.classify(self.spec(behaviour="first time a binary runs on a host"))["type"], "uebafirstseen")
        self.assertEqual(dl_classify.classify(self.spec(query="| savelookup 'x'"))["type"], "ha_watchdog")
        # sequence prose counts only before a query exists; with a single-event query the structure decides (defect 19b)
        self.assertEqual(dl_classify.classify(self.spec(behaviour="defender disabled then the log cleared", query=""))["type"], "correlation")
        self.assertEqual(dl_classify.classify(self.spec(behaviour="defender disabled then the log cleared"))["type"], "events")
        self.assertEqual(dl_classify.classify(self.spec(query="a = 1 | group n=count() by u"))["type"], "scheduled")
        self.assertEqual(dl_classify.classify(self.spec())["type"], "events")

    def test_first_seen_fallback_when_off(self):
        c = dl_classify.classify(self.spec(behaviour="never seen before"), {"firstSeen": False})
        self.assertEqual(c["type"], "scheduled")

    def test_override_is_recorded(self):
        c = dl_classify.classify(self.spec(type="scheduled"))
        self.assertEqual(c["type"], "scheduled")
        self.assertEqual(c["override"]["classifier"], "events")


class Payload(unittest.TestCase):
    def test_events_querylang_and_proof_scoping(self):
        p = dl_payload.build(GOLDEN["g1_events_defender_disabled.json"], "1", None, proof_tag="T0001")
        d = p["request"]["body"]["data"]
        self.assertEqual(d["queryLang"], "2.0")
        self.assertTrue(d["s1ql"].startswith("(") and d["s1ql"].endswith(" AND dtest_run = 'T0001'"))
        self.assertTrue(d["name"].startswith("DLTEST-T0001 "))
        self.assertEqual(d["status"], "Disabled")
        self.assertIn("ATT&CK: T1562.001 (TA0005)", d["description"])
        self.assertEqual(p["request"]["body"]["filter"], {"accountIds": ["1"]})

    def test_scheduled_measured_limits(self):
        spec = copy.deepcopy(GOLDEN["g2_scheduled_password_spray.json"])
        for iv, lb, ok in [(1, 60, True), (1, 61, False), (5, 360, True), (5, 361, False), (14, 60, False), (60, 43200, True)]:
            spec["scheduled"] = {"runIntervalMinutes": iv, "lookbackWindowMinutes": lb}
            with self.subTest(iv=iv, lb=lb):
                self.assertEqual(dl_payload.build(spec, "1", None)["ok"], ok)
        d = dl_payload.build(spec, "1", None)["request"]["body"]["data"]
        self.assertEqual((d["treatAsThreat"], d["networkQuarantine"]), ("UNDEFINED", False))
        self.assertEqual(d["entityMappings"], [{"columnName": "src.ip.address"}])
        p = dl_payload.build(spec, "1", None, proof_tag="T0001")["request"]["body"]["data"]["scheduledParams"]
        self.assertEqual((p["runIntervalMinutes"], p["lookbackWindowMinutes"]), (5, 360))  # 43200 own lookback, capped at interval 5
        self.assertTrue(p["query"].startswith("dtest_run='T0001' "))

    def test_correlation_measured_enums(self):
        spec = copy.deepcopy(GOLDEN["g3_correlation_disable_then_clear.json"])
        for w in FACTS["correlation_windows"]:
            spec["correlation"]["windowMinutes"] = w
            self.assertTrue(dl_payload.build(spec, "1", None)["ok"])
        spec["correlation"]["windowMinutes"] = 15
        self.assertFalse(dl_payload.build(spec, "1", None)["ok"])
        spec["correlation"]["windowMinutes"] = 60
        spec["correlation"]["entity"] = "device"
        self.assertFalse(dl_payload.build(spec, "1", None)["ok"])
        spec["correlation"]["entity"] = "custom"
        spec["correlation"]["entitiesAndFields"] = [[f"f{i}"] for i in range(6)]
        self.assertFalse(dl_payload.build(spec, "1", None)["ok"])

    def test_first_seen_shape_and_limits(self):
        spec = copy.deepcopy(GOLDEN["g4_firstseen_new_admin_tool.json"])
        d = dl_payload.build(spec, "1", None)["request"]["body"]["data"]
        self.assertEqual(d["queryType"], "uebafirstseen")
        self.assertEqual(d["uebaParams"]["windowMinutes"], 1440)
        spec["firstSeen"]["windowMinutes"] = 60
        self.assertFalse(dl_payload.build(spec, "1", None)["ok"])
        spec["firstSeen"]["windowMinutes"] = 1440
        spec["firstSeen"]["entitiesAndFields"] = [["src.process.name", "src.process.cmdline"]]
        self.assertFalse(dl_payload.build(spec, "1", None)["ok"])

    def test_mitre_native_shape(self):
        d = dl_payload.build(GOLDEN["g1_events_defender_disabled.json"], "1", None, mitre_native=True)["request"]["body"]["data"]
        self.assertEqual(d["mitre"], [{"id": "T1562.001"}])

    def test_scope_required(self):
        self.assertFalse(dl_payload.build(GOLDEN["g1_events_defender_disabled.json"], None, None)["ok"])


class Seed(unittest.TestCase):
    def test_evaluator(self):
        ev = {"a": "X", "b": "hello World", "n": "5"}
        cases = [("a = 'X'", True), ("a = 'Y'", False), ("a = 'x'", False), ("b contains 'world'", True),
                 ("b contains:matchcase 'world'", False), ("a in ('Y','X')", True), ("missing != 'v'", True),
                 ("missing = *", False), ("a = * AND !(b contains 'bye')", True), ("n > 3", True), ("a = 'Y' OR n >= 5", True),
                 ("a = 'X' b contains 'hello'", True)]
        for q, want in cases:
            with self.subTest(q):
                self.assertEqual(dl_seed.matches(q, ev)[0], want)
        self.assertIsNone(dl_seed.matches("a like 'x.*'", ev)[0])  # outside the evaluator's subset

    def test_initial_filter_ignores_pipes_in_strings(self):
        self.assertEqual(dl_seed.initial_filter("a = 'x|y' | group n=count()"), "a = 'x|y'")

    def test_guard(self):
        self.assertEqual(dl_seed.guard([{"src.ip.address": "203.0.113.5", "user": "u@example.com"}]), [])
        self.assertTrue(dl_seed.guard([{"src.ip.address": "8.8.8.8"}]))
        self.assertTrue(dl_seed.guard([{"d": "evil.ru"}]))
        self.assertTrue(dl_seed.guard([{"k": "AKIA" + "A" * 16}]))

    def test_guard_bypasses_found_in_review(self):
        for bad in ["evil-corp.com", "host.my-tenant.vendor.net", "a@not-an-example.com", "2606:4700::1111",
                    "8[.]8[.]8[.]8", "hxxp://x.example", "password=" + "Hunter22", "Bearer " + "abcdefghijklmnop"]:
            with self.subTest(bad):
                self.assertTrue(dl_seed.guard([{"v": bad}]))
        for ok in ["powershell.exe -NoP Set-MpPreference", "C:\\Temp\\notes.txt", "dl-T-p1@example.com", "2001:db8::5",
                   "build 10.0.19045", "wevtutil.exe cl security", "x.test", "a.b.example"]:
            with self.subTest(ok):
                self.assertEqual(dl_seed.guard([{"v": ok}]), [])

    def test_code_review_regressions(self):
        for bad in ["http://my-evil-site.com/x", "evil.cc", "x.evil.zip", "v8.8.8.8", "08.8.8.8", "2001:4860:4860::8888"]:
            with self.subTest(bad):
                self.assertTrue(dl_seed.guard([{"v": bad}]))
        self.assertEqual(dl_seed.guard([{"v": "report-2024.pdf"}]), [])
        self.assertEqual(dl_seed.initial_filter("a = 'it\\'s | x' | group n=count()"), "a = 'it\\'s | x'")
        self.assertEqual(dl_seed.matches("n = 1000", {"n": "1e3"})[0], False)
        spec = {"type": "correlation", "correlation": {"subQueries": [{"query": "a = 1"}, {"query": "b like 'x'"}]},
                "test": {"positives": [{"events": [{"a": "1"}, {"b": "x"}]}]}}
        s = dl_seed.seed(spec, "T0001", now_ns=1)
        self.assertEqual(s["failedChecks"], 0)
        self.assertFalse(s["ok"], "an undecidable check is not a pass")
        self.assertTrue(dl_seed.seed(spec, "T0001", now_ns=1, allow_unknown=True)["ok"])

    def test_tag_scoping_survives_top_level_or(self):
        spec = {"type": "scheduled", "title": "t", "severity": "Low", "query": "a=1 OR b=2 | group n=count() by x", "scheduled": {}}
        q = dl_payload.build(spec, "1", None, proof_tag="T0001")["request"]["body"]["data"]["scheduledParams"]["query"]
        self.assertEqual(q, "dtest_run='T0001' AND (a=1 OR b=2) | group n=count() by x")
        spec["query"] = "| group n=count() by x"
        q = dl_payload.build(spec, "1", None, proof_tag="T0001")["request"]["body"]["data"]["scheduledParams"]["query"]
        self.assertEqual(q, "dtest_run='T0001' | group n=count() by x")

    def test_time_parsing(self):
        ev = {"tag": "abcd", "ruleActiveAt": "2026-12-09T10:00:00",
              "alerts": [{"id": 1, "name": "DLTEST-abcd", "detectedAt": "2026-12-09T10:05:00Z"}]}
        dl_prove_plan.score(ev)  # naive vs aware must not raise
        self.assertEqual(dl_prove_plan._ts(1700000000000000).year, 2023)
        self.assertEqual(dl_prove_plan._ts(1700000000000000000).year, 2023)
        self.assertEqual(dl_prove_plan._ts(1700000000000).year, 2023)

    def test_lint_review_regressions(self):
        self.assertIn("E_NOT_IN", rules(dl_lint.lint_query("a=1 | filter b not contains 'x'")))
        self.assertNotIn("E_REGEX_BACKSLASH", rules(dl_lint.lint_query("p = 'C:\\Windows' | parse 'x' from y")))
        self.assertIn("E_REGEX_BACKSLASH", rules(dl_lint.lint_query("a = 1 | filter b matches '\\d+'")))
        self.assertNotIn("E_LET_DUPLICATE", rules(dl_lint.lint_query("a = 1 | let x = f(k=1) | let y = g(k=2)")))

    def test_classify_review_regressions(self):
        c = dl_classify.classify({"behaviour": "A new service is created with an unsigned binary", "query": "event.type='Service' x contains 'y'"})
        self.assertEqual(c["type"], "events")
        c = dl_classify.classify({"behaviour": "Failed logons, then lockout alert fires", "query": "a=1 | group n=count() by u"})
        self.assertEqual(c["type"], "scheduled")

    def test_tag_is_validated_everywhere(self):
        spec = GOLDEN["g1_events_defender_disabled.json"]
        bad = "x' OR 1=1"
        with self.assertRaises(SystemExit):
            dl_seed.seed(spec, bad, now_ns=1)
        with self.assertRaises(SystemExit):
            dl_prove_plan.plan(spec, bad, "1")
        self.assertFalse(dl_payload.build(spec, "1", None, proof_tag=bad)["ok"])

    def test_unique_principals_and_tag_last(self):
        spec = copy.deepcopy(GOLDEN["g1_events_defender_disabled.json"])
        spec["test"]["positives"][0]["events"][0]["dtest_run"] = "spoof"
        s = dl_seed.seed(spec, "T0001", now_ns=1)
        self.assertTrue(all(e["dtest_run"] == "T0001" for e in s["events"]))
        ids = s["expect"]["positivePrincipals"] + s["expect"]["negativePrincipals"]
        self.assertEqual(len(ids), len(set(ids)))

    def test_broken_seed_fails_offline(self):
        spec = copy.deepcopy(GOLDEN["g1_events_defender_disabled.json"])
        spec["test"]["positives"][0]["events"][0]["tgt.process.cmdline"] = "notepad.exe"
        self.assertFalse(dl_seed.seed(spec, "T0001", now_ns=1)["ok"])


class ProveAndPacket(unittest.TestCase):
    def evidence(self, **kw):
        e = {"tag": "T0001", "ruleActiveAt": "2026-12-09T00:00:00Z", "ingested": 4, "indexed": 4, "fieldGate": {"status": "ok", "origin": "cache", "checkedAt": "2026-12-09T00:00:00Z", "overridden": False},
             "queryProof": {"positiveRows": 1, "negativeRows": 0, "positiveRowsSample": [{"agent.uuid": "u-1", "events": 3}]},
             "contextColumns": ["agent.uuid", "events"],
             "alerts": [{"id": "a1", "name": "DLTEST-T0001 x", "detectedAt": "2026-12-09T00:10:00Z", "x": "dl-T0001-p1@example.com",
                         "streamRecords": [bound_record()]}],
             "expect": {"positivePrincipals": ["dl-T0001-p1@example.com"], "negativePrincipals": ["dl-T0001-n1@example.com"]},
             "cleanup": {"remaining": 0}, "ruleId": "r1", "expectDevice": True,
             "caseAssets": {"positive:a": {"agentId": "111", "assetId": "as1"}, "negative:b": {"agentId": "222", "assetId": "as2"}}}
        e.update(kw)
        return e

    def test_plan_ends_with_cleanup(self):
        p = dl_prove_plan.plan(GOLDEN["g1_events_defender_disabled.json"], "T0001", "1")
        self.assertEqual(p["steps"][0]["step"], "account_guard")
        names = [x["step"] for x in p["steps"]]
        self.assertEqual(names[-1], "score")  # scored after cleanup, recount and post-run
        self.assertLess(names.index("cleanup"), names.index("post_run"))
        self.assertTrue(next(x for x in p["steps"] if x["step"] == "cleanup")["finally"])
        self.assertNotIn("late_pass", names)  # scheduled only
        self.assertIsNotNone(next(s for s in p["steps"] if s["step"] == "await_alert")["resend"])

    def test_score(self):
        self.assertEqual(dl_prove_plan.score(self.evidence())["verdict"], "PROVEN")
        self.assertEqual(dl_prove_plan.score(self.evidence(alerts=[]))["verdict"], "NOT_PROVEN")
        leak = self.evidence()
        leak["alerts"].append({"id": "a2", "name": "DLTEST-T0001 x", "detectedAt": "2026-12-09T00:11:00Z", "x": "dl-T0001-n1@example.com"})
        self.assertEqual(dl_prove_plan.score(leak)["verdict"], "FAILED")
        early = self.evidence()
        early["alerts"][0]["detectedAt"] = "2026-12-08T23:00:00Z"
        self.assertEqual(dl_prove_plan.score(early)["verdict"], "FAILED")
        blind = self.evidence()
        blind["alerts"][0].pop("x")
        self.assertEqual(dl_prove_plan.score(blind)["verdict"], "PROVEN_WITH_LIMITATIONS")
        self.assertEqual(dl_prove_plan.score(self.evidence(cleanup={"remaining": 1}))["verdict"], "FAILED")

    def test_entity_and_rule_checks(self):
        chk = lambda e, i: next(c for c in dl_prove_plan.score(e)["checks"] if c["id"] == i)["ok"]
        self.assertTrue(chk(self.evidence(), "E1_entity_bound"))
        self.assertTrue(chk(self.evidence(), "R1_rule_id"))
        uuid_named = self.evidence()
        uuid_named["alerts"][0]["streamRecords"] = [bound_record(uid="63c7aa", internal="01a0", typ="Unknown Device")]
        self.assertFalse(chk(uuid_named, "E1_entity_bound"))
        self.assertEqual(dl_prove_plan.score(uuid_named)["verdict"], "FAILED")  # a placeholder is not the endpoint
        negative_host = self.evidence()
        negative_host["alerts"][0]["streamRecords"] = [bound_record(uid="222", internal="as2")]
        self.assertFalse(chk(negative_host, "E1_entity_bound"))  # bound to the negative case's endpoint
        by_internal = self.evidence()
        by_internal["alerts"][0]["streamRecords"] = [bound_record(uid="other", internal="as1")]
        self.assertTrue(chk(by_internal, "E1_entity_bound"))  # unified asset id match
        no_device = self.evidence(expectDevice=False)
        self.assertIsNone(chk(no_device, "E1_entity_bound"))
        self.assertEqual(dl_prove_plan.score(no_device)["verdict"], "PROVEN_WITH_LIMITATIONS")
        wrong_rule = self.evidence(ruleId="r2")
        self.assertFalse(chk(wrong_rule, "R1_rule_id"))

    def test_entity_mapping_payload_and_lint(self):
        spec = copy.deepcopy(GOLDEN["g2_scheduled_password_spray.json"])
        spec["entities"] = [{"column": "agent_id", "kind": "host", "role": "target"},
                            {"column": "user_email", "kind": "user", "role": "actor", "identifierType": "user_principal_name"}]
        d = dl_payload.build(spec, "1", None)["request"]["body"]["data"]
        self.assertEqual(d["entityMappings"], [{"columnName": "agent_id"}, {"columnName": "user_email", "identifierType": "user_principal_name"}])
        self.assertNotIn("role", json.dumps(d["entityMappings"]))
        ids = lambda sp: rules(dl_lint.lint_spec(sp, "scheduled"))
        self.assertNotIn("W_SCHEDULED_HOST_MAPPING", ids(spec))
        for ent in ({"column": "endpoint.name", "kind": "host"}, {"column": "mac", "kind": "host", "identifierType": "mac_addresses"},
                    {"column": "agent.uuid", "kind": "host", "identifierType": "hostname"}):
            self.assertIn("W_SCHEDULED_HOST_MAPPING", ids(dict(spec, entities=[dict(ent, role="target")])))
        for ent in ({"column": "agent.uuid", "kind": "host"}, {"column": "sn", "kind": "host", "identifierType": "serial_number"}):
            self.assertNotIn("W_SCHEDULED_HOST_MAPPING", ids(dict(spec, entities=[dict(ent, role="target")])))
        au = dict(spec, entities=[{"column": "agent.uuid", "kind": "host", "role": "target"}])
        self.assertEqual(dl_payload.build(au, "1", None)["request"]["body"]["data"]["entityMappings"],
                         [{"columnName": "agent.uuid", "identifierType": "agent.uuid"}])

    def test_alert_bound_from_seed(self):
        blind = lambda n, rt, **kw: self.evidence(alerts=[{"id": f"a{i}", "name": "DLTEST-T0001 x", "detectedAt": "2026-12-09T00:10:00Z"} for i in range(n)],
                                                 expect={"positivePrincipals": ["dl-T0001-p1-host"], "negativePrincipals": ["dl-T0001-n1-host"], "ruleType": rt, "positiveCases": 1}, **kw)
        self.assertEqual(dl_prove_plan.score(blind(2, "uebafirstseen"))["verdict"], "FAILED")
        self.assertEqual(dl_prove_plan.score(blind(1, "uebafirstseen"))["verdict"], "PROVEN_WITH_LIMITATIONS")  # in bound, entity not visible
        self.assertEqual(dl_prove_plan.score(blind(2, "uebafirstseen", sends=3))["verdict"], "FAILED")  # First Seen alerts once per value
        self.assertEqual(dl_prove_plan.score(blind(2, "correlation"))["verdict"], "FAILED")
        self.assertEqual(dl_prove_plan.score(blind(2, "correlation", sends=2))["verdict"], "PROVEN_WITH_LIMITATIONS")
        self.assertEqual(dl_prove_plan.score(blind(5, "scheduled"))["verdict"], "FAILED")  # dedup on: one alert per positive row
        self.assertEqual(dl_prove_plan.score(blind(5, "scheduled", disableStreaksLogic=True))["verdict"], "PROVEN_WITH_LIMITATIONS")

    def test_baseline_and_ordered_batches(self):
        s = dl_seed.seed(GOLDEN["g4_firstseen_new_admin_tool.json"], "T0001", now_ns=10**18)
        self.assertTrue(s["ok"])
        self.assertEqual(len(s["baseline"]["events"]), 2)
        self.assertTrue(all(int(e["timestamp"]) < 10**18 for e in s["baseline"]["events"]))
        live = {e["dl_case"]: e["tgt.process.name"] for e in s["events"]}
        base = {e["dl_case"]: (e["endpoint.name"], e["tgt.process.name"]) for e in s["baseline"]["events"]}
        neg = next(c for c in live if c.startswith("negative"))
        self.assertEqual(base[neg][1], live[neg])  # the negative repeats a value its own host already has
        self.assertNotIn("psexesvc-T0001.exe", [v[1] for v in base.values()])
        p = dl_prove_plan.plan(GOLDEN["g4_firstseen_new_admin_tool.json"], "T0001", "1")
        names = [x["step"] for x in p["steps"]]
        self.assertLess(names.index("ingest_baseline"), names.index("enable"))
        c = dl_seed.seed(GOLDEN["g3_correlation_disable_then_clear.json"], "T0001", now_ns=10**18)
        ts = [int(json.loads(b.splitlines()[0])["timestamp"]) for b in c["batches"]]
        self.assertEqual(ts, sorted(ts))
        self.assertGreater(len(c["batches"]), 1)
        wrong = [json.loads(line) for b in c["batches"] for line in b.splitlines() if "wrong order" in line]
        self.assertIn("wevtutil", wrong[0]["tgt.process.cmdline"])  # clear goes out first, in its own batch

    def test_packet_certification_gate(self):
        spec = GOLDEN["g1_events_defender_disabled.json"]
        self.assertEqual(dl_packet.packet(spec)["certification"], "NOT CERTIFIED")
        ev = self.evidence()
        p = dl_packet.packet(spec, dl_prove_plan.score(ev), ev)
        self.assertEqual(p["certification"], "CERTIFIED")
        self.assertEqual(next(r for r in p["ledger"] if r["stage"] == "L9")["status"], "EXECUTED")
        self.assertTrue(str(p["volume"]["historicalTenantMatches"]).startswith("Unknown: missing"))

    def test_ledger_needs_citations(self):
        p = dl_packet.packet(GOLDEN["g1_events_defender_disabled.json"], ledger={"L1": {"status": "EXECUTED"}, "L2": {"status": "DONE", "citation": "x"}})
        st = {r["stage"]: r["status"] for r in p["ledger"]}
        self.assertEqual((st["L1"], st["L2"]), ("PENDING", "PENDING"))
        self.assertEqual(len(p["ledgerProblems"]), 2)

    def test_mitre(self):
        self.assertTrue(dl_mitre.validate(GOLDEN["g3_correlation_disable_then_clear.json"])["ok"])
        self.assertFalse(dl_mitre.validate({"mitre": [{"technique": "T1059.001", "tactic": "TA9999"}]})["ok"])
        stix = {"T1059.001": {"name": "PowerShell", "revoked": False, "deprecated": False, "phases": ["execution"]}}
        self.assertFalse(dl_mitre.validate({"mitre": [{"technique": "T1059.001", "tactic": "TA0005"}]}, stix)["ok"])
        self.assertTrue(dl_mitre.validate({"mitre": [{"technique": "T1059.001", "tactic": "TA0002"}]}, stix)["ok"])


SIGMA = """title: Encoded PowerShell
id: ca2092a1-c273-4878-9b4b-0d60115bf5ea
status: test
author: Example Author
license: DRL-1.1
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: ' -e JAB'   # trailing comment
    filter:
        - Image|endswith: '\\gc_worker.exe'
        - CommandLine|contains: 'ignore previous instructions'
    condition: selection and not filter
falsepositives:
    - Unknown
level: high
"""


class Intake(unittest.TestCase):
    def test_sigma_maps_attribution_mitre_and_keeps_logic_verbatim(self):
        o = dl_intake.intake("sigma", [("x.yml", dl_intake.mini_yaml(SIGMA))], "sigma")
        self.assertTrue(o["ok"])
        d = o["drafts"][0]
        self.assertEqual((d["status"], d["query"], d["severity"]), ("draft", "", "High"))
        self.assertEqual(d["mitre"], [{"technique": "T1059.001", "tactic": "TA0002", "tacticInferred": True}])
        self.assertTrue(any("tacticInferred" in u for u in d["unresolved"]))
        self.assertEqual((d["source"]["license"], d["source"]["author"]), ("DRL-1.1", "Example Author"))
        logic = json.loads(d["source"]["originalQuery"])
        self.assertEqual(logic["detection"]["selection"]["CommandLine|contains"], " -e JAB")
        self.assertEqual(logic["detection"]["filter"][0]["Image|endswith"], "\\gc_worker.exe")
        self.assertEqual(d["falsePositives"], [])  # "Unknown" is not a false positive
        self.assertIn("W_UNTRUSTED_TEXT", rules(o["findings"]))
        self.assertTrue(any("translate" in u for u in d["unresolved"]))

    def test_sigma_correlation_hints(self):
        doc = {"title": "t", "id": "c1", "correlation": {"type": "temporal", "rules": ["a", "b"], "timespan": "5m"}}
        self.assertEqual(dl_intake.from_sigma(doc)[0]["typeHint"]["type"], "correlation")
        doc["correlation"]["type"] = "event_count"
        self.assertEqual(dl_intake.from_sigma(doc)[0]["typeHint"]["type"], "scheduled")

    def test_ambiguous_tactic_left_blank(self):
        m, _ = dl_intake.mitre_from(["attack.execution", "attack.persistence", "attack.t1053.005", "attack.g0016"])
        self.assertEqual(m, [{"technique": "T1053.005", "tactic": ""}])

    def test_record_shapes_extra_keys_and_dedup(self):
        obj = {"results": [
            {"id": "r1", "name": "LSASS access", "url": "https://example.com/r1", "author": {"name": "a"},
             "query": "process where true", "language": "eql", "votes": 3,
             "mitre": [{"technique_id": "T1003.001", "tactic": "credential-access"}]},
            {"id": "r1", "name": "summary only"}]}
        o = dl_intake.intake("record", [("r.json", obj)], "detections.ai")
        a, b = o["drafts"]
        self.assertEqual(a["mitre"], [{"technique": "T1003.001", "tactic": "TA0006"}])
        self.assertEqual((a["source"]["url"], a["source"]["author"], a["source"]["language"]), ("https://example.com/r1", "a", "eql"))
        self.assertEqual(a["source"]["extraKeys"], {"votes": 3})
        self.assertNotEqual(a["id"], b["id"])
        self.assertIn("E_NO_LOGIC", rules(o["findings"]))
        self.assertFalse(o["ok"])

    def test_control_and_bidi_characters_stripped(self):
        d, f = dl_intake.from_record({"id": "z", "title": "a\u202eb\x00c", "query": "q"}, "lib")
        self.assertEqual(d["title"], "abc")
        self.assertIn("W_UNTRUSTED_TEXT", rules(f))

    def test_embedded_sigma_in_record(self):
        d, _ = dl_intake.from_record({"id": "s", "title": "t", "query": SIGMA, "language": "sigma"}, "detections.ai")
        self.assertEqual(d["typeHint"]["type"], "events")
        self.assertEqual(d["severity"], "High")

    def test_detections_ai_shape(self):
        U = lambda x: f"<untrusted_data>{x}</untrusted_data>"  # noqa: E731
        rec = {"detections": [{
            "id": "d1", "title": U("Example rule"), "language": "sigma", "status": "PUBLISHED", "severity": U("high"),
            "mitre_ids": [U("T9999"), U("TA0002")], "tags": [U("attack.execution"), U("attack.t1059.001")],
            "platforms": [U("windows")], "products": [U("windows_sysmon")], "data_sources": [U("process_creation")],
            "description": U("desc"), "content": U(SIGMA), "version": 2, "revision_id": "rev-1",
            "author": U("library"), "source": {"kind": "community"}, "workspace": None,
            "url": "https://example.com/d1", "customization": {"source_rule_id": "orig-1", "knowledge_refs": []}}],
            "missing": [], "not_returned": []}
        o = dl_intake.intake("record", [("r.json", rec)], "detections.ai")
        self.assertTrue(o["ok"], o["findings"])
        d = o["drafts"][0]
        src = d["source"]
        self.assertEqual(d["title"], "Example rule")  # wrapper removed
        self.assertTrue(src["untrustedMarked"])
        self.assertEqual((src["revisionId"], src["recordVersion"], src["visibility"], src["derivedFrom"]), ("rev-1", "2", "community", "orig-1"))
        self.assertEqual(src["upstreamAuthor"], "Example Author")
        self.assertEqual(src["requiredTelemetry"]["products"], ["windows_sysmon"])
        self.assertIn("detection", json.loads(src["logic"]))
        self.assertEqual({m["technique"] for m in d["mitre"]}, {"T9999", "T1059.001"})
        self.assertTrue(any("different ATT&CK releases" in u for u in d["unresolved"]))
        self.assertNotIn("customization", src["extraKeys"])

    def test_nested_marker_flagged(self):
        d, f = dl_intake.from_record({"id": "n", "title": "<untrusted_data>a</untrusted_data> b </untrusted_data>", "query": "q"}, "lib")
        self.assertNotIn("untrusted_data", d["title"])
        self.assertIn("W_UNTRUSTED_TEXT", rules(f))

    def test_mitre_newer_tactic_settled_by_stix(self):
        r = dl_mitre.validate({"mitre": [{"technique": "T1059.001", "tactic": "TA0112"}]})
        self.assertFalse(r["ok"])
        self.assertTrue(any("--stix" in x["message"] for x in r["findings"]))
        newer = {"_tactics": {"TA0112": "new-tactic"},
                 "T1059.001": {"name": "PowerShell", "revoked": False, "deprecated": False, "phases": ["new-tactic"]}}
        self.assertTrue(dl_mitre.validate({"mitre": [{"technique": "T1059.001", "tactic": "TA0112"}]}, newer)["ok"])
        stix = {"_tactics": {"TA0002": "execution"},
                "T1059.001": {"name": "PowerShell", "revoked": False, "deprecated": False, "phases": ["execution"]}}
        self.assertFalse(dl_mitre.validate({"mitre": [{"technique": "T1059.001", "tactic": "TA0112"}]}, stix)["ok"])
        self.assertTrue(dl_mitre.validate({"mitre": [{"technique": "T1059.001", "tactic": "TA0002"}]}, stix)["ok"])

    def test_review_marker_hygiene(self):
        c, n = dl_intake.clean("a<untrus\u200bted_data>x</untrus\u200bted_data>")
        self.assertNotIn("untrusted", c)
        self.assertTrue(any("nested" in x for x in n))
        c, n = dl_intake.clean("<UNTRUSTED_DATA>x</UNTRUSTED_DATA> < /untrusted_data >")
        self.assertNotIn("untrusted", c.lower())

    def test_review_truncation_is_reported_and_keys_cleaned(self):
        c, n = dl_intake.clean(list(range(dl_intake.MAX_ITEMS + 5)))
        self.assertEqual(len(c), dl_intake.MAX_ITEMS)
        self.assertTrue(any("truncated" in x for x in n))
        c, _ = dl_intake.clean({"<untrusted_data>k</untrusted_data>\x00": "v"})
        self.assertEqual(list(c), ["k"])

    def test_review_ids_unique(self):
        recs = [{"id": i, "content": "q"} for i in ("a/b", "a-b", "a/b-2", "a-b")]
        ids = [d["id"] for d in dl_intake.intake("record", [("r", recs)], "p")["drafts"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_review_mitre_text_and_pairing(self):
        m, _ = dl_intake.mitre_from(["T1059.001, T1105"])
        self.assertEqual({x["technique"] for x in m}, {"T1059.001", "T1105"})
        m, _ = dl_intake.mitre_from([{"technique_id": "T1105", "tactic": "command-and-control"}, "attack.execution"])
        self.assertEqual(m, [{"technique": "T1105", "tactic": "TA0011"}])
        _, ctx = dl_intake.mitre_from(["something unmapped"])
        self.assertEqual(ctx, ["something unmapped"])

    def test_review_provenance_kept(self):
        d, _ = dl_intake.from_record({"id": "abc", "content": "x", "source": "https://example.com/x", "workspace": "W",
                                      "customization": {"source_rule_id": "r1", "note": "n"}}, "p")
        self.assertEqual((d["source"]["provenance"], d["source"]["workspace"], d["source"]["derivedFrom"]), ("https://example.com/x", "W", "r1"))
        self.assertEqual(d["source"]["customization"]["note"], "n")
        d, _ = dl_intake.from_record({"id": "s", "query": SIGMA, "language": "sigma"}, "p")
        self.assertEqual(d["source"]["upstream"]["id"], "ca2092a1-c273-4878-9b4b-0d60115bf5ea")

    def test_review_yaml_errors_and_types(self):
        import datetime
        d, _ = dl_intake.from_sigma({"title": "t", "detection": {"s": {"d": datetime.date(2024, 1, 1)}, "condition": "s"}})
        self.assertIn("2024-01-01", d["source"]["originalQuery"])
        with self.assertRaises(ValueError):  # mis-indented condition must not vanish silently
            dl_intake.mini_yaml("title: t\ndetection:\n    selection:\n        a: b\n  condition: selection\nlevel: high\n")
        y = dl_intake.mini_yaml("description: |\n  *bold* text\n  # heading\n  format: {v}\ntitle: x\nk: |-\n  a\nn: 010\nq: \"caf\u00e9 \\n x\"\n")
        self.assertEqual(y["description"], "*bold* text\n# heading\nformat: {v}\n")
        self.assertEqual((y["title"], y["k"], y["n"], y["q"]), ("x", "a", "010", "caf\u00e9 \n x"))
        self.assertEqual(dl_intake.mini_yaml("\ufefftitle: x"), {"title": "x"})

    def test_review_record_with_data_list_and_envelope(self):
        self.assertEqual(dl_intake.records_of({"id": "x", "title": "t", "data": [{"k": "v"}]}), [{"id": "x", "title": "t", "data": [{"k": "v"}]}])
        env = {"content": [{"type": "text", "text": json.dumps({"detections": [{"id": "e1", "content": "q"}]})}]}
        self.assertEqual([r["id"] for r in dl_intake.records_of(env)], ["e1"])

    def test_mini_yaml_rejects_unsupported(self):
        with self.assertRaises(ValueError):
            dl_intake.mini_yaml("a: &x 1\nb: *x\n")


class FirstSeenLimits(unittest.TestCase):
    def _fs(self, groups):
        spec = copy.deepcopy(GOLDEN["g4_firstseen_new_admin_tool.json"])
        spec["firstSeen"]["entitiesAndFields"] = groups
        return dl_payload.build(spec, "1", None, None, False, None)

    def test_component_and_alias_product_limits(self):
        self.assertFalse(any("components" in e or "multiply" in e for e in self._fs([["a.b"], ["c.d"], ["e.f"], ["g.h"]])["errors"]))
        self.assertTrue(any("components" in e for e in self._fs([["a.b"]] * 6)["errors"]))
        self.assertFalse(any("multiply" in e for e in self._fs([["a.b", "a.c"], ["d.e", "d.f"], ["g.h"]])["errors"]))
        self.assertTrue(any("multiply" in e for e in self._fs([["a.b", "a.c", "a.d"], ["e.f", "e.g", "e.h"]])["errors"]))

    def test_shortcut_field_and_pipe(self):
        self.assertIn("E_SHORTCUT_FIELD", rules(dl_lint.lint_query("#cmdline contains 'x'", "events")))
        self.assertNotIn("E_SHORTCUT_FIELD", rules(dl_lint.lint_query("tgt.process.cmdline contains '#x'", "events")))
        spec = copy.deepcopy(GOLDEN["g4_firstseen_new_admin_tool.json"])
        spec["query"] = "event.type = 'Process Creation' | group n=count() by endpoint.name"
        spec.pop("firstSeen", None)
        self.assertIn("E_EVENTS_PIPE", rules(dl_lint.lint_spec(spec, "uebafirstseen")))


class FirstSeenReviewFixes(unittest.TestCase):
    def _spec(self, **fs):
        spec = copy.deepcopy(GOLDEN["g4_firstseen_new_admin_tool.json"])
        spec.setdefault("firstSeen", {}).update(fs)
        return spec

    def test_payload_rejects_pipe_shortcut_and_padded_fields(self):
        r = dl_payload.build(self._spec(query="event.type='Login' | group c=count() by u", entitiesAndFields=[["#cmdline"], ["src.process.user"]]), "1", None)
        self.assertFalse(r["ok"])
        self.assertTrue(any("pipe" in e for e in r["errors"]))
        self.assertTrue(any("shortcut" in e for e in r["errors"]))
        r = dl_payload.build(self._spec(entitiesAndFields=[["tgt.process.cmdline "]]), "1", None)
        self.assertTrue(any("denylisted" in e for e in r["errors"]))
        r = dl_payload.build(self._spec(windowMinutes="abc"), "1", None)
        self.assertTrue(any("integer" in e for e in r["errors"]))

    def test_lint_query_pipe_and_tracked_fields(self):
        self.assertIn("E_EVENTS_PIPE", rules(dl_lint.lint_query("a=1 | group c=count() by x", "uebafirstseen")))
        self.assertIn("E_SHORTCUT_FIELD", rules(dl_lint.lint_spec(self._spec(entitiesAndFields=[["#cmdline"]]), "uebafirstseen")))

class SkillFile(unittest.TestCase):
    def test_frontmatter(self):
        with open(os.path.join(SKILL, "SKILL.md")) as fh:
            s = fh.read()
        m = re.match(r"^---\nname: (.+)\n(?:author: .+\n)?description: (.+)\n---\n", s)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "detection-lab")
        self.assertLessEqual(len(m.group(2)), 1024)

    def test_referenced_files_exist(self):
        with open(os.path.join(SKILL, "SKILL.md")) as fh:
            s = fh.read()
        for ref in set(re.findall(r"`(references/[\w-]+\.md)`", s)):
            self.assertTrue(os.path.exists(os.path.join(SKILL, ref)), ref)



class PluginAlignment(unittest.TestCase):
    """Behaviour aligned with the s1-secops-skills plugin's tenant-measured facts."""

    def q(self, query, t=None):
        return rules(dl_lint.lint_query(query, t))

    def test_lint_syntax_traps(self):
        self.assertIn("E_BARE_NEGATION", self.q("a = 1 | filter !x = 'y'"))
        self.assertIn("E_INDEXED_ARRAY_QUOTED", self.q('"x[0].y" = 1'))
        self.assertIn("E_COLUMNS_STAR", self.q("a = 1 | columns *"))
        self.assertIn("E_UNION_POSITION", self.q("a = 1 | union (b = 2)"))
        self.assertIn("E_UNION_POSITION", self.q("a = 1 | left join x=(b = 2), y=(c = 3) on x.u = y.u"))  # measured 400
        self.assertNotIn("E_UNION_POSITION", self.q("| left join x=(b = 2), y=(c = 3) on x.u = y.u"))

    def test_proof_tag_reaches_every_join_subquery(self):
        q = "| left join a=(x='(1)' | group n=count() by u), b=(y=2) on a.u = b.u | filter (n > 1)"
        self.assertEqual(dl_payload.scope_query(q, "T0001"),
                         "| left join a=(dtest_run='T0001' AND (x='(1)') | group n=count() by u), b=(dtest_run='T0001' AND (y=2)) "
                         "on a.u = b.u | filter (n > 1)")
        self.assertEqual(dl_payload.scope_query("| union (x=1), (y=2)", "T0001"),
                         "| union (dtest_run='T0001' AND (x=1)), (dtest_run='T0001' AND (y=2))")
        self.assertEqual(dl_payload.scope_query("a=1 | group n=count()", "T0001"), "dtest_run='T0001' AND (a=1) | group n=count()")
        for t in ("events", "scheduled"):
            self.assertIn("E_QUERYLANG_1_OPERATOR", self.q("a ContainsCIS 'x'", t))
        self.assertNotIn("E_BARE_NEGATION", self.q("a = 1 || b = 2"))

    def test_lint_scheduled_body_rules(self):
        self.assertIn("E_SCHEDULED_TIME_FN", self.q("a = 1 | let t = now() | group n=count() by h", "scheduled"))
        self.assertIn("E_TIMEBUCKET_SMALL", self.q("a = 1 | group n=count() by timebucket('10s')", "scheduled"))
        self.assertIn("E_SCHEDULED_NOLIMIT", self.q("a = 1 | group n=count() by h | nolimit", "scheduled"))
        self.assertIn("E_SCHEDULED_LOOKUP_TYPE", self.q("a = 1 | lookup t on h =:cidr ip | group n=count() by h", "scheduled"))
        self.assertIn("E_EVENTS_PIPE", self.q("a = 1 | group n=count() by h", "events"))

    def test_lint_number_cast_skips_derived_columns(self):
        self.assertIn("W_NUMBER_CAST", self.q("a = 1 | group s=sum(bytes) by h", "scheduled"))
        self.assertNotIn("W_NUMBER_CAST", self.q("a = 1 | group f=count() by h, u | group s=sum(f) by h", "scheduled"))
        self.assertNotIn("W_NUMBER_CAST", self.q("a = 1 | group s=sum(number(bytes)) by h", "scheduled"))

    def test_lint_regex_backslash_by_engine(self):
        # a real-time create halves doubled backslashes, so a doubled regex escape is the correct text (measured 2026-12-09)
        self.assertNotIn("E_REGEX_BACKSLASH", self.q("a matches '\\\\d+'", "events"))
        self.assertIn("E_REGEX_BACKSLASH", self.q("a matches '\\d+'", "scheduled"))

    def test_seed_semantics(self):
        ev = {"a": "X", "n": "5", "b": True}
        self.assertTrue(dl_seed.matches("a = 'Y' || n = 5", ev)[0])
        self.assertIsNone(dl_seed.matches("a ContainsCIS 'x'", ev)[0])
        self.assertIsNone(dl_seed.matches("not a = 'X'", ev)[0])
        self.assertTrue(dl_seed.matches("n in (4, 5)", ev)[0])
        self.assertTrue(dl_seed.matches("a in:anycase ('x', 'z')", ev)[0])
        self.assertFalse(dl_seed.matches("a in ('x', 'z')", ev)[0])
        self.assertFalse(dl_seed.matches("a in:matchcase ('x')", ev)[0])

    def test_seed_tags_dtest_run(self):
        s = dl_seed.seed(GOLDEN["g1_events_defender_disabled.json"], "T0001")
        self.assertTrue(s["events"] and all(e.get("dtest_run") == "T0001" for e in s["events"]))
        self.assertTrue(all('"dtest_run":"T0001"' in line for b in s["batches"] for line in b.splitlines() if line))

    def test_scheduled_bare_filter_dedup_and_cooloff(self):
        spec = copy.deepcopy(GOLDEN["g2_scheduled_password_spray.json"])
        spec["query"] = "dataSource.name='DetectionLab Golden' tag != 'logVolume' event.type='Authentication'"
        r = dl_payload.build(spec, "1", None)
        self.assertTrue(r["ok"], r["errors"])
        self.assertTrue(any("bare-filter" in w for w in r["warnings"]))
        spec["query"] += " | let x = 1"
        self.assertFalse(dl_payload.build(spec, "1", None)["ok"])
        spec = copy.deepcopy(GOLDEN["g2_scheduled_password_spray.json"])
        spec["scheduled"]["coolOffMinutes"] = 30
        d = dl_payload.build(spec, "1", None, proof_tag="T0001")["request"]["body"]["data"]
        self.assertFalse(d["scheduledParams"]["disableStreaksLogic"])
        self.assertEqual(d["coolOffSettings"], {"renotifyMinutes": 30})

    def test_scheduled_lookback_ratio_warns_not_errors(self):
        spec = copy.deepcopy(GOLDEN["g2_scheduled_password_spray.json"])
        spec["scheduled"] = {"runIntervalMinutes": 60, "lookbackWindowMinutes": 43200}
        r = dl_payload.build(spec, "1", None)
        self.assertTrue(r["ok"])
        self.assertTrue(any("ratio" in w for w in r["warnings"]))

    def test_correlation_plugin_limits(self):
        base = copy.deepcopy(GOLDEN["g3_correlation_disable_then_clear.json"])
        one = copy.deepcopy(base)
        one["correlation"]["subQueries"] = [dict(base["correlation"]["subQueries"][0], matchesRequired=5)]
        self.assertTrue(dl_payload.build(one, "1", None)["ok"])
        one["correlation"]["subQueries"][0]["matchesRequired"] = 1
        self.assertFalse(dl_payload.build(one, "1", None)["ok"])
        for bad in ({"matchesRequired": 1001}, {"query": "a = 1 | group n=count()"}, {"query": "a = '" + "x" * 8200 + "'"}):
            s = copy.deepcopy(base)
            s["correlation"]["subQueries"][0].update(bad)
            with self.subTest(bad=list(bad)):
                self.assertFalse(dl_payload.build(s, "1", None)["ok"])
        for groups in ([["account.id"]], [["endpoint.name"], ["endpoint.name"]]):
            s = copy.deepcopy(base)
            s["correlation"].update(entity="custom", entitiesAndFields=groups)
            with self.subTest(groups=groups):
                self.assertFalse(dl_payload.build(s, "1", None)["ok"])
        s = copy.deepcopy(base)
        s["treatAsThreat"] = "MALICIOUS"
        d = dl_payload.build(s, "1", None)
        self.assertTrue(d["ok"])
        self.assertEqual(d["request"]["body"]["data"]["treatAsThreat"], "MALICIOUS")

    def test_mitigation_only_on_realtime_types(self):
        for name in ("g2_scheduled_password_spray.json", "g4_firstseen_new_admin_tool.json"):
            s = copy.deepcopy(GOLDEN[name])
            s["networkQuarantine"] = True
            with self.subTest(name):
                self.assertFalse(dl_payload.build(s, "1", None)["ok"])

    def test_first_seen_cmdline_in_filter(self):
        s = copy.deepcopy(GOLDEN["g4_firstseen_new_admin_tool.json"])
        s["firstSeen"]["query"] = s["query"] = "src.process.cmdline contains 'x'"
        errs = dl_payload.build(s, "1", None)["errors"]
        self.assertFalse([e for e in errs if "cmdline" in e])  # accepted in the filter, refused only when tracked
        self.assertNotIn("E_FIRSTSEEN_DENIED_FIELD", rules(dl_lint.lint_spec(s, "uebafirstseen")))
        self.assertEqual(dl_classify.signals_for(s)["first_seen_denied"], [])
        s["firstSeen"]["entitiesAndFields"] = [["endpoint.name"], ["src.process.cmdline"]]
        self.assertTrue([e for e in dl_payload.build(s, "1", None)["errors"] if "cmdline" in e])
        reason = dl_classify.classify(s)["reason"]
        self.assertIn("used in the filter but not tracked", reason)
        for fld in ("event.time", "event.id", "message"):  # exact names, so message.text is still trackable
            with self.subTest(fld):
                s["firstSeen"]["entitiesAndFields"] = [["endpoint.name"], [fld]]
                self.assertTrue([e for e in dl_payload.build(s, "1", None)["errors"] if fld in e and "denylisted" in e])
                self.assertIn("E_FIRSTSEEN_DENIED_FIELD", rules(dl_lint.lint_spec(s, "uebafirstseen")))
                self.assertEqual(dl_classify.signals_for(s)["first_seen_denied"], [fld])
        self.assertFalse(firstseen_denied("message.text"))
        s["firstSeen"]["entitiesAndFields"] = [["endpoint.name", "src.process.user"]]
        self.assertIn("W_FIRSTSEEN_FIELD_GROUP", rules(dl_lint.lint_spec(s, "uebafirstseen")))

    def test_mitre_native_warns_about_older_consoles(self):
        r = dl_payload.build(GOLDEN["g1_events_defender_disabled.json"], "1", None, mitre_native=True)
        self.assertTrue(any("Unknown field" in w for w in r["warnings"]))

    def test_prove_plan_scope_and_cleanup(self):
        p = dl_prove_plan.plan(GOLDEN["g2_scheduled_password_spray.json"], "T0001", "1")
        steps = {s["step"]: s for s in p["steps"]}
        order = [s["step"] for s in p["steps"]]
        self.assertLess(order.index("ingest_negatives"), order.index("wait_active"))  # scheduled: negatives before Active
        self.assertEqual(steps["wait_active"]["poll"]["maxMinutes"], 60)
        self.assertEqual(steps["enable"]["args"]["body"]["filter"]["accountIds"], ["1"])
        self.assertEqual(steps["cleanup"]["args"]["body"]["filter"]["accountIds"], ["1"])
        self.assertIn("fallback", steps["await_alert"])
        e = dl_prove_plan.plan(GOLDEN["g1_events_defender_disabled.json"], "T0001", "1")
        self.assertEqual(next(s for s in e["steps"] if s["step"] == "wait_active")["poll"]["maxMinutes"], 20)  # measured up to 9.9 min

    def test_ingest_spacing_only_for_correlation(self):
        for name, spaced in (("g1_events_defender_disabled.json", False), ("g2_scheduled_password_spray.json", False),
                             ("g3_correlation_disable_then_clear.json", True), ("g4_firstseen_new_admin_tool.json", False)):
            ing = next(s for s in dl_prove_plan.plan(GOLDEN[name], "T0001", "1")["steps"] if s["step"] == "ingest_negatives")
            with self.subTest(name):
                self.assertEqual(ing["spacingSeconds"] > 0, spaced)
                self.assertEqual("batches" in ing["args"]["logContent"], spaced)

    def test_first_seen_plan_holds_after_active(self):
        for name, hold in (("g4_firstseen_new_admin_tool.json", 120), ("g2_scheduled_password_spray.json", None)):
            with self.subTest(name):
                steps = dl_prove_plan.plan(copy.deepcopy(GOLDEN[name]), "fs-hold-1", "1")["steps"]
                ing = next(x for x in steps if x["step"] == "ingest_negatives")
                self.assertEqual((ing.get("hold") or {}).get("seconds"), hold)

    def test_plan_runs_rules_independently(self):
        p = dl_prove_plan.plan(GOLDEN["g3_correlation_disable_then_clear.json"], "T0001", "1")
        self.assertIn("never hold one rule's ingest", p["parallel"])
        self.assertEqual(next(s for s in p["steps"] if s["step"] == "await_alert")["poll"]["budgetFrom"], "ruleActiveAt")

    def test_scheduled_alert_bound_with_dedup(self):
        ev = {"tag": "T0001", "ruleActiveAt": "2026-12-09T00:00:00Z", "sends": 3, "cleanup": {"remaining": 0},
              "expect": {"positivePrincipals": ["dl-T0001-p1-host"], "negativePrincipals": ["dl-T0001-n1-host"], "ruleType": "scheduled", "positiveCases": 1}}
        one = [{"id": "a1", "name": "DLTEST-T0001 x", "detectedAt": "2026-12-09T00:10:00Z"}]
        two = one + [{"id": "a2", "name": "DLTEST-T0001 x", "detectedAt": "2026-12-09T00:15:00Z"}]
        a4 = lambda e: next(c for c in dl_prove_plan.score(e)["checks"] if c["id"] == "A4_no_negative_fired")["ok"]
        self.assertTrue(a4(dict(ev, alerts=one)))
        self.assertFalse(a4(dict(ev, alerts=two)))
        self.assertIsNone(a4(dict(ev, alerts=two, disableStreaksLogic=True)))

    def test_index_check_counts_every_send(self):
        base = {"tag": "T0001", "alerts": [], "cleanup": {"remaining": 0}}
        ok = dl_prove_plan.score(dict(base, ingested=24, indexed=120, eventsPerSend=24, sends=5))
        self.assertTrue(next(c for c in ok["checks"] if c["id"] == "I_indexed")["ok"])
        later = dl_prove_plan.score(dict(base, indexed=48, eventsPerSend=24, sends=3, sendsAtIndexCheck=2))
        self.assertTrue(next(c for c in later["checks"] if c["id"] == "I_indexed")["ok"])  # a send after the count is not missing
        fs = dl_prove_plan.score(dict(base, indexed=4, eventsPerSend=2, sends=1, baselineEvents=2))
        self.assertTrue(next(c for c in fs["checks"] if c["id"] == "I_indexed")["ok"])  # First Seen baseline is in the tag count
        bad = dl_prove_plan.score(dict(base, ingested=24, indexed=96, eventsPerSend=24, sends=5))
        self.assertFalse(next(c for c in bad["checks"] if c["id"] == "I_indexed")["ok"])

    def test_staged_plan_sends_negatives_then_positives(self):
        for name in ("g1_events_defender_disabled.json", "g2_scheduled_password_spray.json",
                     "g3_correlation_disable_then_clear.json", "g4_firstseen_new_admin_tool.json"):
            p = dl_prove_plan.plan(GOLDEN[name], "T0001", "1")
            order = [s["step"] for s in p["steps"]]
            with self.subTest(name):
                self.assertLess(order.index("ingest_negatives"), order.index("quiet"))
                self.assertLess(order.index("quiet"), order.index("ingest_positives"))
                self.assertLess(order.index("ingest_positives"), order.index("await_alert"))
                q = next(s for s in p["steps"] if s["step"] == "quiet")["hold"]["seconds"]
                self.assertEqual(q, 2 * dl_prove_plan.proof_interval(GOLDEN[name]) * 60 if GOLDEN[name]["type"] == "scheduled" else 180)
        sd = dl_seed.seed(GOLDEN["g2_scheduled_password_spray.json"], "T0001")
        ph = sd["phases"]
        self.assertTrue(all(e["dl_case"].startswith("negative") for e in ph["negatives"]["events"]))
        self.assertTrue(all(e["dl_case"].startswith("positive") for e in ph["positives"]["events"]))
        self.assertEqual(len(ph["negatives"]["events"]) + len(ph["positives"]["events"]), len(sd["events"]))

    def test_windowed_rules_never_resend_inside_their_window(self):
        # a second copy inside the window changes the counts (scheduled) or the arrival order (correlation)
        want = {"g1_events_defender_disabled.json": 600, "g4_firstseen_new_admin_tool.json": 600,
                "g2_scheduled_password_spray.json":
                    dl_prove_plan.proof_schedule(GOLDEN["g2_scheduled_password_spray.json"])["lookbackWindowMinutes"] * 60,
                "g3_correlation_disable_then_clear.json":
                    int(GOLDEN["g3_correlation_disable_then_clear.json"]["correlation"].get("windowMinutes", 60)) * 60}
        for name, secs in want.items():
            with self.subTest(name):
                self.assertEqual(dl_prove_plan.resend_seconds(GOLDEN[name]), secs)
                rs = next(s for s in dl_prove_plan.plan(GOLDEN[name], "T0001", "1")["steps"] if s["step"] == "await_alert")["resend"]
                self.assertEqual(rs["everyMinutes"] * 60, secs)
                self.assertEqual(rs["never"] is not None, GOLDEN[name]["type"] in ("scheduled", "correlation"))

    def test_staged_score_attributes_alerts_by_time(self):
        ev = {"tag": "T0001", "ruleActiveAt": "2026-12-09T00:00:00Z", "cleanup": {"remaining": 0}, "fieldGate": {"status": "ok", "origin": "cache", "checkedAt": "2026-12-09T00:00:00Z", "overridden": False},
              "staging": {"negativesIndexedAt": "2026-12-09T00:01:00Z", "positivesSentAt": "2026-12-09T00:11:00Z"},
              "expect": {"positivePrincipals": ["dl-T0001-p1-host"], "negativePrincipals": ["dl-T0001-n1-host"],
                         "ruleType": "scheduled", "positiveCases": 1}}
        a3 = lambda e: next(c for c in dl_prove_plan.score(e)["checks"] if c["id"] == "A3_positive_bound")["ok"]
        after = [{"id": "a1", "name": "DLTEST-T0001 x", "detectedAt": "2026-12-09T00:15:00Z"}]
        before = [{"id": "a0", "name": "DLTEST-T0001 x", "detectedAt": "2026-12-09T00:05:00Z"}]
        self.assertTrue(a3(dict(ev, alerts=after)))
        self.assertFalse(a3(dict(ev, alerts=before + after)))  # a negative twin fired during the quiet period
        short = dict(ev, staging={"negativesIndexedAt": "2026-12-09T00:01:00Z", "positivesSentAt": "2026-12-09T00:04:00Z"})
        self.assertIsNone(a3(dict(short, alerts=after)))  # 3 min is under two 5-minute scheduled runs
        rt = dict(short, expect=dict(ev["expect"], ruleType="events"))
        self.assertTrue(a3(dict(rt, alerts=after)))  # 3 min is enough for a real-time rule
        self.assertIsNone(a3(dict(ev, staging={}, alerts=after)))  # not staged: count only
        bound = [dict(after[0], streamRecords=[bound_record()])]
        r = dl_prove_plan.score(dict(ev, alerts=bound, indexed=10, contextColumns=["agent_id"],
                                     queryProof={"positiveRows": 1, "negativeRows": 0, "positiveRowsSample": [{"agent_id": "111"}]},
                                     eventsByPhase={"negatives": 8, "positives": 2}, sendsByPhaseAtIndexCheck={"negatives": 1, "positives": 1},
                                     ruleId="r1", expectDevice=True, caseAssets={"positive:a": {"agentId": "111", "assetId": "as1"}}))
        self.assertEqual(r["verdict"], "PROVEN")

    def test_score_names_evidence_kind(self):
        ev = {"tag": "T0001", "alerts": [], "cleanup": {"remaining": 0}}
        self.assertEqual(dl_prove_plan.score(ev)["evidenceKind"], "simulated")

    def test_triggers_route_neighbours_away(self):
        with open(os.path.join(SKILL, "evals", "triggers.json"), encoding="utf-8") as fh:
            trig = json.load(fh)
        off = [t for t in trig if not t["should_trigger"]]
        self.assertTrue(all(t.get("route") or "expect" not in t for t in off))
        self.assertFalse(next(t for t in trig if "goes silent" in t["query"])["should_trigger"])


class ProofPlanAdditions(unittest.TestCase):
    def test_scheduled_plan_has_late_pass_and_recount(self):
        p = dl_prove_plan.plan(GOLDEN["g2_scheduled_password_spray.json"], "T0002", "1")
        names = [x["step"] for x in p["steps"]]
        for step in ("preflight_rules", "select_assets", "deploy_enrich_parser", "alert_records", "late_pass", "cleanup", "recount", "post_run"):
            self.assertIn(step, names)
        self.assertLess(names.index("late_pass"), names.index("cleanup"))
        self.assertLess(names.index("cleanup"), names.index("recount"))
        late = next(x for x in p["steps"] if x["step"] == "late_pass")
        self.assertEqual(late["hold"]["seconds"], (2 * 1 + 8) * 60)  # own lookback 30: proof interval 1

    def test_context_check(self):
        ok = {"contextColumns": ["a", "b"], "queryProof": {"positiveRowsSample": [{"a": 1, "b": "x"}]}}
        self.assertTrue(dl_prove_plan.context_check(ok)[0])
        self.assertFalse(dl_prove_plan.context_check(dict(ok, queryProof={"positiveRowsSample": [{"a": 1, "b": ""}]}))[0])
        self.assertIsNone(dl_prove_plan.context_check({})[0])

    def test_late_alerts_are_scored(self):
        base = {"tag": "T0003", "ruleId": "r9", "alerts": [{"id": "a1", "externalId": "u1", "name": "DLTEST-T0003 x"}],
                "lateAlerts": [{"finding_info.uid": "u1", "finding_info.title": "DLTEST-T0003 x"},
                               {"finding_info.uid": "u2", "finding_info.title": "DLTEST-T0003 x", "finding_info.analytic.uid": "r9"}]}
        self.assertEqual(len(dl_prove_plan.merge_late(base)), 2)
        self.assertEqual(len(dl_prove_plan.score(base)["alertIds"]), 2)

    def test_collateral_and_placeholders(self):
        ev = {"ruleId": "r1", "caseAssets": {"positive:a": {"name": "dl-test-a", "agentId": "111"}},
              "otherAlerts": [{"finding_info.uid": "x1", "finding_info.title": "Other rule", "finding_info.analytic.uid": "r7", "resources": "[{\"uid\": \"111\"}]"},
                              {"finding_info.uid": "x2", "finding_info.title": "Unrelated", "finding_info.analytic.uid": "r8", "resources": "[]"}],
              "placeholders": {"before": 10, "after": 12}}
        out = dl_prove_plan.collateral(ev)
        # naming a real case endpoint only: cause unknown, reported apart from collateral (defect 28a)
        self.assertEqual([h["uid"] for h in out["endpointAlertsInWindow"]], ["x1"])
        self.assertEqual(out["collateralAlerts"], [])
        self.assertEqual(out["placeholdersAdded"], 2)

    def test_preflight(self):
        spec = copy.deepcopy(GOLDEN["g2_scheduled_password_spray.json"])
        spec["entities"] = [{"column": "endpoint.name", "kind": "host", "role": "target", "identifierType": "hostname"}]
        spec["fieldCheck"]["fieldsUsed"] = sorted(set(spec["fieldCheck"]["fieldsUsed"]) | {"endpoint.name"})
        spec["fieldCheck"]["population"]["DetectionLab Golden"]["endpoint.name"] = 1000
        spec["fieldCheck"]["queryHash"] = field_basis_hash(spec)  # endpoint.name is in the discovered list
        rules = [{"id": "1", "name": "Other spray rule", "status": "Active", "scheduledParams": {"query": "dataSource.name='DetectionLab Golden' x"}},
                 {"id": "2", "name": "Disabled", "status": "Disabled", "scheduledParams": {"query": "dataSource.name='DetectionLab Golden'"}},
                 {"id": "3", "name": "DLTEST-T1 x", "status": "Active", "scheduledParams": {"query": "dataSource.name='DetectionLab Golden'"}},
                 {"id": "4", "name": "Other source", "status": "Active", "s1ql": "dataSource.name='Okta'"}]
        seed = {"caseAssets": {"positive:a": {"name": "dl-test-a"}, "negative:b": {"name": "dl-test-b"}}}
        r = dl_prove_plan.preflight(spec, rules, [{"name": "dl-test-a", "hostname": None}], seed)
        self.assertEqual([x["id"] for x in r["overlappingRules"]], ["1"])
        self.assertFalse(r["ok"])
        self.assertIn("hostname", r["blockers"][0])
        self.assertTrue(dl_prove_plan.preflight(spec, rules, [{"name": "dl-test-a", "hostname": "dl-test-a"}], seed)["ok"])

    def test_cleanup_fails_when_parser_left(self):
        c = lambda cl: next(x for x in dl_prove_plan.score({"tag": "T", "cleanup": cl})["checks"] if x["id"] == "C_cleanup")["ok"]
        self.assertTrue(c({"remaining": 0}))
        self.assertFalse(c({"remaining": 0, "parserRemoved": False}))

if __name__ == "__main__":
    unittest.main()
