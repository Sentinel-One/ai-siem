"""Tests for the proof schedule, polling, E1 id binding, regex backslash handling, site-scoped seeding, the A1 report and
the packet's proof scope. Every host, principal, id and IP here is synthetic. Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import contextlib
import copy
import glob
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import dl_common  # noqa: E402
import dl_lint  # noqa: E402
import dl_packet  # noqa: E402
import dl_payload  # noqa: E402
import dl_prove_plan  # noqa: E402
import dl_seed  # noqa: E402


def _load(p):
    with open(p) as fh:
        return json.load(fh)


GOLDEN = {os.path.basename(p): _load(p) for p in sorted(glob.glob(os.path.join(SKILL, "assets", "golden", "*.json")))}
G1 = GOLDEN["g1_events_defender_disabled.json"]
G2 = GOLDEN["g2_scheduled_password_spray.json"]
G3 = GOLDEN["g3_correlation_disable_then_clear.json"]
COLS = ["device_ip", "device_host", "device_assetid", "device_os", "device_agentid", "device_agentuuid", "device_lastuser"]


def rules(findings):
    return {f["rule"] for f in findings}


def sched(lookback, interval=60):
    s = copy.deepcopy(G2)
    s["scheduled"] = dict(s.get("scheduled") or {}, lookbackWindowMinutes=lookback, runIntervalMinutes=interval)
    return s


def steps(spec, **kw):
    p = dl_prove_plan.plan(spec, "T0R2", "1", **kw)
    return p, {s["step"]: s for s in p["steps"]}


def table(n):
    return {"columnNames": COLS, "rows": [[f"10.30.0.{10 + i}", f"dl-r2-{chr(97 + i)}", f"asset{i:04d}", "windows",
                                           f"80000{i:02d}", f"0000bbbb{i:024x}", f"user{i}"] for i in range(n)]}


def agents(n, site_of):
    return {"data": [{"id": f"80000{i:02d}", "accountId": "1", "siteId": site_of(i)} for i in range(n)]}


class ProofSchedule(unittest.TestCase):
    def test_interval_and_lookback(self):
        for own, want in [(30, (1, 30)), (3, (1, 5)), (60, (1, 60)), (61, (5, 61)), (240, (5, 240)), (1440, (5, 360))]:
            with self.subTest(own=own):
                ps = dl_common.proof_schedule(sched(own))
                self.assertEqual((ps["runIntervalMinutes"], ps["lookbackWindowMinutes"]), want)
                self.assertLessEqual(ps["lookbackWindowMinutes"], dl_common.scheduled_max_lookback(ps["runIntervalMinutes"]))

    def test_payload_proof_build_uses_the_schedule(self):
        for own in (30, 240):
            p = dl_payload.build(sched(own), "1", None, proof_tag="T0R2")
            self.assertTrue(p["ok"], p["errors"])
            sp = p["request"]["body"]["data"]["scheduledParams"]
            ps = dl_common.proof_schedule(sched(own))
            self.assertEqual((sp["runIntervalMinutes"], sp["lookbackWindowMinutes"]),
                             (ps["runIntervalMinutes"], ps["lookbackWindowMinutes"]))
            self.assertNotEqual(sp["lookbackWindowMinutes"], 120)

    def test_plan_reads_the_same_values(self):
        for own in (30, 240):
            spec = sched(own)
            ps = dl_common.proof_schedule(spec)
            iv, lb = ps["runIntervalMinutes"], ps["lookbackWindowMinutes"]
            p, st = steps(spec)
            with self.subTest(own=own):
                self.assertEqual(p["proofSchedule"]["runIntervalMinutes"], iv)
                self.assertEqual(p["evidence"]["runIntervalMinutes"], iv)
                self.assertEqual(st["quiet"]["hold"]["seconds"], 2 * iv * 60)
                self.assertEqual(st["await_alert"]["resend"]["everyMinutes"], lb)
                self.assertEqual(dl_prove_plan.resend_seconds(spec), lb * 60)
                self.assertEqual(st["late_pass"]["hold"]["seconds"], (2 * iv + dl_prove_plan.ALERT_LAND_MIN) * 60)
                self.assertEqual(dl_prove_plan.rule_lookback_minutes(spec), lb)
                self.assertGreaterEqual(st["query_proof"]["args"]["hours"] * 60, lb + 60)
                self.assertIn(f"({lb} min)", st["query_proof"]["window"])

    def test_scheduled_negatives_refresh_after_one_lookback(self):
        spec = sched(30)
        _, st = steps(spec)
        self.assertIn("30 min", st["ingest_negatives"]["refresh"])
        _, st = steps(G1)
        self.assertNotIn("refresh", st["ingest_negatives"])

    def test_score_quiet_uses_recorded_interval(self):
        ev = {"tag": "T0R2", "ruleActiveAt": "2026-12-09T00:00:00Z", "runIntervalMinutes": 1,
              "staging": {"negativesIndexedAt": "2026-12-09T00:01:00Z", "positivesSentAt": "2026-12-09T00:03:30Z"},
              "expect": {"positivePrincipals": [], "negativePrincipals": [], "ruleType": "scheduled", "positiveCases": 1},
              "alerts": [{"id": "a1", "name": "DLTEST-T0R2 x", "detectedAt": "2026-12-09T00:05:00Z"}]}
        a3 = lambda e: next(c for c in dl_prove_plan.score(e)["checks"] if c["id"] == "A3_positive_bound")["ok"]
        self.assertTrue(a3(ev))  # 150 s quiet covers two 1-minute runs
        self.assertIsNone(a3({k: v for k, v in ev.items() if k != "runIntervalMinutes"}))  # unrecorded: two 5-minute runs


    def test_score_reads_created_at_before_detected_at(self):
        # a scheduled alert's detectedAt is the run's minute: 21 s before the positives here, created 49 s after them
        ev = {"tag": "T0R2", "ruleActiveAt": "2026-12-09T00:00:00Z", "enabledAt": "2026-12-08T23:50:00Z", "runIntervalMinutes": 1,
              "staging": {"negativesIndexedAt": "2026-12-09T00:00:05Z", "positivesSentAt": "2026-12-09T00:03:21Z"},
              "expect": {"positivePrincipals": [], "negativePrincipals": [], "ruleType": "scheduled", "positiveCases": 1},
              "alerts": [{"id": "a1", "name": "DLTEST-T0R2 x", "detectedAt": "2026-12-09T00:03:00Z",
                          "createdAt": "2026-12-09T00:04:10Z"}]}
        a3 = lambda e: next(c for c in dl_prove_plan.score(e)["checks"] if c["id"] == "A3_positive_bound")["ok"]
        self.assertTrue(a3(ev))
        quiet = copy.deepcopy(ev)
        quiet["alerts"][0]["createdAt"] = "2026-12-09T00:02:30Z"  # created while only the negatives were present
        self.assertFalse(a3(quiet))

class Polling(unittest.TestCase):
    def test_poll_cadence_and_caps(self):
        p, st = steps(G2)
        self.assertEqual(st["wait_active"]["poll"], {"everySeconds": 15, "maxMinutes": 60})
        for name in ("wait_indexed", "wait_indexed_all"):
            self.assertEqual(st[name]["poll"], {"everySeconds": 10, "maxMinutes": 10})
        self.assertEqual(st["await_alert"]["poll"]["everyMinutes"], 1)
        self.assertEqual(st["await_alert"]["poll"]["maxMinutes"], dl_prove_plan.BUDGET_MIN)
        self.assertEqual(p["budgetMinutes"], dl_prove_plan.budget_minutes(p["steps"]))
        fs = GOLDEN["g4_firstseen_new_admin_tool.json"]
        _, st = steps(fs)
        self.assertEqual(st["wait_baseline_indexed"]["poll"]["everySeconds"], 10)


def e1_evidence(resource):
    return {"tag": "T0R2", "ruleId": "r1", "ruleActiveAt": "2026-12-09T10:00:00Z", "expectDevice": True,
            "expect": {"ruleType": "correlation", "positiveCases": 1, "positivePrincipals": ["dl-T0R2-p1@example.com"],
                       "negativePrincipals": []},
            "caseAssets": {"positive:one": {"name": "dl-a", "agentId": "901", "assetId": "as-901", "type": "Windows desktop",
                                            "principal": "dl-T0R2-p1@example.com"}},
            "alerts": [{"id": "al1", "title": "DLTEST-T0R2 rule", "detectedAt": "2026-12-09T10:30:00Z",
                        "streamRecords": [{"finding_info.analytic.uid": "r1", "resources": json.dumps([resource])}]}],
            "cleanup": {"remaining": 0}}


class EntityBinding(unittest.TestCase):
    def e1(self, ev):
        return next(c for c in dl_prove_plan.score(ev)["checks"] if c["id"] == "E1_entity_bound")

    def test_internal_uid_match_with_generic_type_passes_with_note(self):
        c = self.e1(e1_evidence({"uid": "x", "internal_uid": "as-901", "name": "dl-a",
                                 "type": "device::other_device::unknown_device"}))
        self.assertTrue(c["ok"])
        self.assertIn("note", c["detail"])
        self.assertIn("asset type", c["detail"])

    def test_placeholder_is_only_an_id_mismatch(self):
        c = self.e1(e1_evidence({"uid": "dl-a", "internal_uid": "ph-1", "name": "dl-a", "type": "Unknown Device"}))
        self.assertFalse(c["ok"])
        self.assertIn("placeholder", c["detail"])

    def test_upn_placeholder_stays_unbound_identity(self):
        ev = e1_evidence({"uid": "dl-T0R2-p1@example.com", "internal_uid": "ph-2", "type": "Unknown Device"})
        ev["expectDevice"] = False
        c = self.e1(ev)
        self.assertIsNone(c["ok"])
        self.assertEqual(c["status"], "unbound-identity")


class RegexBackslash(unittest.TestCase):
    def test_tokenizer_drops_single_backslash(self):
        toks = dl_seed.tokenize(r"a matches 'x\s1' b = 'q\'r' c = 'p\\q'")
        lits = [v for k, v in toks if k == "str"]
        self.assertEqual(lits, ["xs1", "q'r", "p\\q"])

    def test_matches_follows_both_engines(self):
        single = r"tgt.process.cmdline matches 'MiniDump\s724'"
        doubled = r"tgt.process.cmdline matches 'MiniDump\\s724'"
        posix = "tgt.process.cmdline matches 'MiniDump[[:space:]]724'"
        real = {"tgt.process.cmdline": "comsvcs.dll, MiniDump 724 full"}
        probe = {"tgt.process.cmdline": "MiniDumps724"}
        self.assertFalse(dl_seed.matches(single, real)[0])
        self.assertTrue(dl_seed.matches(single, probe)[0])  # \s reads as the letter s
        self.assertTrue(dl_seed.matches(doubled, real)[0])
        self.assertFalse(dl_seed.matches(doubled, probe)[0])
        self.assertTrue(dl_seed.matches(posix, real)[0])
        self.assertFalse(dl_seed.matches(posix, probe)[0])
        self.assertTrue(dl_seed.matches("a matches 'x[[:digit:]]+'", {"a": "x42"})[0])

    def test_unknown_posix_class_is_unknown(self):
        got, how = dl_seed.matches("a matches 'x[[:nosuch:]]'", {"a": "x"})
        self.assertIsNone(got)
        self.assertIn("POSIX", how)

    def test_lint_error_for_any_single_backslash_in_every_type(self):
        for rt in ("events", "correlation", "scheduled", "uebafirstseen"):
            for body in (r"a matches 'x\+y'", r"a matches ('ok', 'x\d')", r"a matches 'x[a\-z]'"):
                with self.subTest(rt=rt, body=body):
                    f = [x for x in dl_lint.lint_query(body, rt) if x["rule"] == "E_REGEX_BACKSLASH"]
                    self.assertTrue(f)
                    self.assertEqual(f[0]["severity"], "error")
            # a dot reaches the regex as any character: a warning, since the rows are often the same
            f = [x for x in dl_lint.lint_query(r"a matches 'x\.exe'", rt) if x["rule"] == "W_REGEX_BACKSLASH"]
            self.assertEqual([x["severity"] for x in f], ["warning"], rt)
        for body in (r"a matches 'http:\/\/x'", r"a matches 'a\:b'", r"a matches 'a\-b'"):
            with self.subTest(body=body):  # the regex is the same as the doubled form
                self.assertFalse({"E_REGEX_BACKSLASH", "W_REGEX_BACKSLASH"} & set(rules(dl_lint.lint_query(body, "events"))))
        for body in (r"a matches 'x\\+y'", "a matches 'x[[:space:]]y'", "a matches 'x[0-9] y'", r"a matches 'it\'s'"):
            with self.subTest(body=body):
                self.assertNotIn("E_REGEX_BACKSLASH", rules(dl_lint.lint_query(body, "events")))
        self.assertNotIn("W_REGEX_BACKSLASH", rules(dl_lint.lint_query(r"a matches 'x\d'", "events")))

    def test_query_proof_note_states_the_shared_reading(self):
        _, st = steps(G1)
        note = st["query_proof"]["note"]
        self.assertIn("dropped", note)
        self.assertNotIn("still never alert", note)


class SiteScope(unittest.TestCase):
    def test_seed_stamps_site_id_and_skips_other_sites(self):
        s = dl_seed.seed(G1, "T0R2", now_ns=10**18, assets=table(12), account="1", site="77",
                         agents=agents(12, lambda i: "77" if i % 2 == 0 else "88"))
        self.assertTrue(s["ok"], (s["errors"], s["guard"]))
        self.assertEqual(s["site"], "77")
        self.assertTrue(all(e["site.id"] == "77" for e in s["events"] + s["baseline"]["events"]))
        sel = s["assetSelection"]
        self.assertEqual(sel["skippedOtherSite"], 6)
        self.assertEqual((sel["tableSize"], sel["eligible"]), (12, 6))
        self.assertEqual(sel["cases"], len(G1["test"]["positives"]) + len(G1["test"]["negatives"]))
        used = {a["agentId"] for a in s["caseAssets"].values()}
        self.assertTrue(all(int(x[-2:]) % 2 == 0 for x in used))

    def test_seed_without_site_stamps_nothing(self):
        s = dl_seed.seed(G1, "T0R2", now_ns=10**18)
        self.assertNotIn("site", s)
        self.assertFalse(any("site.id" in e for e in s["events"]))

    def test_seed_cli_site(self):
        with tempfile.TemporaryDirectory() as d:
            sp = os.path.join(d, "spec.json")
            with open(sp, "w") as fh:
                json.dump(G1, fh)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = dl_seed.main([sp, "--tag", "T0R2", "--site", "77"])
            out = json.loads(buf.getvalue())
        self.assertEqual(rc, 0)
        self.assertTrue(all(e["site.id"] == "77" for e in out["events"]))

    def test_plan_carries_site(self):
        p, st = steps(G1, site="77")
        self.assertTrue(p["ok"])
        self.assertIn("--site 77", p["seedCommand"])
        self.assertIn("--site 77", st["await_alert"]["resend"]["how"])
        self.assertIn("--site 77", st["build"]["local"])
        self.assertIn("--site 77", st["preflight_rules"]["then"]["local"])
        self.assertEqual(p["scope"], {"accountId": "1", "siteId": "77"})
        self.assertEqual(p["evidence"]["scope"], {"accountId": "1", "siteId": "77"})
        self.assertIn("accountIds", json.dumps(st["enable"]["args"]))
        self.assertEqual(p["warnings"], [])
        p, _ = steps(G3, site="77")
        self.assertTrue(any("measured for events rules only" in w for w in p["warnings"]))
        p, _ = steps(G1)
        self.assertNotIn("--site", p["seedCommand"])
        self.assertEqual(p["scope"], {"accountId": "1"})

    def test_plan_blocks_a_site_scope_with_no_site_id(self):
        p, _ = steps(G1, site="")
        self.assertFalse(p["ok"])
        self.assertTrue(p["blockers"])
        with contextlib.redirect_stdout(io.StringIO()):
            rc = dl_prove_plan.main(["plan", os.path.join(SKILL, "assets", "golden", "g1_events_defender_disabled.json"),
                                     "--tag", "T0R2", "--account", "1", "--site", ""])
        self.assertEqual(rc, 1)

    def test_preflight_blocks_a_seed_without_the_site(self):
        unstamped = dl_seed.seed(G1, "T0R2", now_ns=10**18)
        stamped = dl_seed.seed(G1, "T0R2", now_ns=10**18, site="77")
        self.assertTrue(dl_prove_plan.preflight(G1, [], seed=unstamped, site="77")["blockers"])
        self.assertFalse(dl_prove_plan.preflight(G1, [], seed=stamped, site="77")["blockers"])
        self.assertTrue(dl_prove_plan.preflight(G1, [], seed=stamped, site="78")["blockers"])
        self.assertFalse(dl_prove_plan.preflight(G1, [], seed=unstamped)["blockers"])


class NoAlert(unittest.TestCase):
    EV = {"tag": "T0R2", "alerts": [], "cleanup": {"remaining": 0}, "scope": {"accountId": "1", "siteId": "77"},
          "expect": {"ruleType": "events", "positiveCases": 1, "positivePrincipals": ["dl-T0R2-p1@example.com"],
                     "negativePrincipals": []}}

    def test_a3_and_failed_list_on_zero_alerts(self):
        sc = dl_prove_plan.score(self.EV)
        a3 = next(c for c in sc["checks"] if c["id"] == "A3_positive_bound")
        self.assertIsNone(a3["ok"])
        self.assertEqual(a3["detail"], "no alert (A1)")
        self.assertEqual(sc["failed"][0], "A1_alert_exists")
        self.assertEqual(sc["verdict"], "NOT_PROVEN")
        self.assertEqual(sc["scope"], {"accountId": "1", "siteId": "77"})

    def test_packet_shows_scope_and_a1(self):
        sc = dl_prove_plan.score(self.EV)
        p = dl_packet.packet(G1, score=sc, evidence=self.EV)
        self.assertEqual(p["proofScope"], "site 77 (account 1)")
        self.assertTrue(any("A1_alert_exists" in r for r in p["certificationReasons"]))
        md = dl_packet.to_md(p)
        self.assertIn("Proof scope: site 77 (account 1)", md)
        self.assertIn("A1_alert_exists", md.splitlines()[2])
        acc = dl_packet.packet(G1, score=dict(sc, scope=None), evidence={"scope": {"accountId": "1"}})
        self.assertEqual(acc["proofScope"], "account 1")


if __name__ == "__main__":
    unittest.main()
