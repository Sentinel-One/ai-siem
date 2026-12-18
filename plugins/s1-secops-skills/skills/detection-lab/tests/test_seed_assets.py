"""Tests for dl_seed endpoint binding (--assets), per-case ids, the group-key check and the parser route.
Every endpoint value here is made up. Run from the repository root:
python3 -m unittest discover -s detection-lab/tests -p 'test_*.py'
"""
import copy
import glob
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import dl_seed  # noqa: E402


def _load(p):
    with open(p) as fh:
        return json.load(fh)


GOLDEN = {os.path.basename(p): _load(p) for p in sorted(glob.glob(os.path.join(SKILL, "assets", "golden", "*.json")))}
G1, G2, G3, G4 = (GOLDEN[n] for n in ("g1_events_defender_disabled.json", "g2_scheduled_password_spray.json",
                                      "g3_correlation_disable_then_clear.json", "g4_firstseen_new_admin_tool.json"))
COLS = ["device_ip", "device_host", "device_assetid", "device_os", "device_agentid", "device_agentuuid", "device_lastuser"]


def fake_rows(n, ip=None):
    return [[ip or f"10.20.0.{10 + i}", f"dl-test-{chr(97 + i)}", f"asset{i:04d}", "windows", f"90000{i:02d}",
             f"0000aaaa{i:024x}", f"user{i}"] for i in range(n)]


def table(n, ip=None):
    return {"columnNames": COLS, "rows": fake_rows(n, ip)}


def n_cases(spec):
    return len(spec["test"].get("positives") or []) + len(spec["test"].get("negatives") or [])


def k_checks(s):
    return [c for c in s["checks"] if c.get("check") == "K_group_keys"]


class Assets(unittest.TestCase):
    def test_each_case_gets_its_own_endpoint_positives_first(self):
        s = dl_seed.seed(G1, "T0001", now_ns=10**18, assets=table(6))
        self.assertTrue(s["ok"], (s["errors"], s["guard"]))
        cases = list(dict.fromkeys(e["dl_case"] for e in s["events"]))
        hosts = {e["dl_case"]: e["endpoint.name"] for e in s["events"]}
        self.assertEqual(len(set(hosts.values())), len(cases))
        self.assertTrue(cases[0].startswith("positive"))
        self.assertEqual(hosts[cases[0]], "dl-test-a")
        self.assertEqual(list(s["caseAssets"]), cases)
        self.assertEqual(s["caseAssets"][cases[0]], {"name": "dl-test-a", "agentId": "9000000", "assetId": "asset0000",
                                                     "agentUuid": "0000aaaa" + "0" * 24, "principal": "dl-T0001-p1@example.com"})

    def test_list_of_objects_and_duplicate_hosts(self):
        rows = [dict(zip(COLS, r)) for r in fake_rows(4)]
        rows.insert(1, dict(rows[0], device_agentid="dup"))  # same host twice: one endpoint
        s = dl_seed.seed(G1, "T0001", now_ns=1, assets=rows)
        self.assertTrue(s["ok"], s["errors"])
        self.assertNotIn("dup", [v["agentId"] for v in s["caseAssets"].values()])

    def test_too_few_endpoints_fails(self):
        s = dl_seed.seed(G1, "T0001", now_ns=1, assets=table(n_cases(G1) - 1))
        self.assertFalse(s["ok"])
        self.assertTrue(any("distinct endpoints" in e for e in s["errors"]))
        rows = table(n_cases(G1))
        rows["rows"][0][1] = rows["rows"][1][1]  # two rows, one host
        self.assertFalse(dl_seed.seed(G1, "T0001", now_ns=1, assets=rows)["ok"])

    def test_placeholders_from_the_endpoint(self):
        spec = {"type": "events", "query": "a = '1'", "entities": [{"column": "endpoint.name", "kind": "host"}],
                "test": {"positives": [{"label": "p", "events": [{
                    "a": "1", "endpoint.name": "x", "agent.uuid": "y", "u": "{agent_uuid}", "i": "{agent_id}", "s": "{asset_id}",
                    "h": "{host}", "ip": "{ip}", "usr": "{user}", "sn": "{serial}"}]}],
                    "negatives": [{"label": "n", "events": [{"a": "2", "h": "{host}"}]}]}}
        rows = [dict(zip(COLS, r), device_serial=f"SN{i}") for i, r in enumerate(fake_rows(2))]
        s = dl_seed.seed(spec, "T0001", now_ns=1, assets=rows)
        self.assertTrue(s["ok"], (s["errors"], s["guard"]))
        e = s["events"][0]
        self.assertEqual((e["u"], e["i"], e["s"], e["h"], e["ip"], e["usr"], e["sn"]),
                         (rows[0]["device_agentuuid"], "9000000", "asset0000", "dl-test-a", "10.20.0.10", "user0", "SN0"))
        self.assertEqual((e["endpoint.name"], e["agent.uuid"]), ("dl-test-a", rows[0]["device_agentuuid"]))
        self.assertEqual(s["events"][1]["h"], "dl-test-b")
        self.assertTrue(s["expectDevice"])
        # no serial on the endpoint: fails instead of sending an empty value
        bare = [dict(zip(COLS, r)) for r in fake_rows(2)]
        self.assertFalse(dl_seed.seed(spec, "T0001", now_ns=1, assets=bare)["ok"])
        # asset placeholders without --assets fail
        self.assertTrue(any("needs --assets" in x for x in dl_seed.seed(spec, "T0001", now_ns=1)["errors"]))

    def test_without_assets_synthetic_values_unchanged(self):
        s = dl_seed.seed(G1, "T0001", now_ns=1)
        self.assertEqual(s["events"][0]["endpoint.name"], "dl-T0001-p1-host")
        self.assertEqual(s["caseAssets"], {})
        self.assertFalse(s["expectDevice"])
        self.assertNotIn("device.uid", s["events"][0])
        self.assertNotIn("enrichParser", s)

    def test_case_id_per_case_not_per_event(self):
        spec = copy.deepcopy(G3)
        for kind in ("positives", "negatives"):
            for c in spec["test"][kind]:
                for e in c["events"]:
                    e["corr.id"] = "{case_id}"
        s = dl_seed.seed(spec, "T0001", now_ns=1)
        by_case = {}
        for e in s["events"]:
            by_case.setdefault(e["dl_case"], set()).add(e["corr.id"])
        self.assertTrue(all(len(v) == 1 for v in by_case.values()))
        ids = [next(iter(v)) for v in by_case.values()]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(len(i) == 32 and "{" not in i for i in ids))
        again = dl_seed.seed(spec, "T0001", now_ns=1)
        self.assertNotEqual(s["events"][0]["corr.id"], again["events"][0]["corr.id"])

    def test_device_binding_by_rule_type(self):
        for spec in (G1, G3, G4):
            with self.subTest(spec["type"]):
                s = dl_seed.seed(spec, "T0001", now_ns=10**18, assets=table(n_cases(spec)))
                self.assertTrue(s["ok"], (s["errors"], [c for c in s["checks"] if c["ok"] is False]))
                for e in s["events"] + s["baseline"]["events"]:
                    self.assertEqual(e["device.uid"], s["caseAssets"][e["dl_case"]]["agentId"])
                    self.assertEqual(e["class_uid"], 1007)
                self.assertTrue(s["expectDevice"])
        s = dl_seed.seed(G2, "T0001", now_ns=1, assets=table(n_cases(G2)))
        self.assertTrue(s["ok"], s["errors"])
        self.assertFalse(any("device.uid" in e or "class_uid" in e for e in s["events"]))
        self.assertFalse(s["expectDevice"], "scheduled binds through entityMappings; the first entity is src_ip")
        off = copy.deepcopy(G1)
        off["test"]["bindDevice"] = False
        s = dl_seed.seed(off, "T0001", now_ns=1, assets=table(n_cases(off)))
        self.assertFalse(any("device.uid" in e for e in s["events"]))
        self.assertTrue(s["expectDevice"], "the first entity is a host")
        own = copy.deepcopy(G1)
        own["test"]["positives"][0]["events"][0]["device.uid"] = "preset"
        s = dl_seed.seed(own, "T0001", now_ns=1, assets=table(n_cases(own)))
        self.assertEqual(s["events"][0]["device.uid"], "preset")

    def test_principals_carry_agent_id_and_host(self):
        s = dl_seed.seed(G1, "T0001", now_ns=1, assets=table(n_cases(G1)))
        pos, neg = s["expect"]["positivePrincipals"], s["expect"]["negativePrincipals"]
        self.assertIn("9000000", pos)
        self.assertIn("dl-test-a", pos)
        self.assertIn("9000001", neg)
        self.assertEqual(len(pos), len(set(pos)))
        self.assertFalse(set(pos) & set(neg))

    def test_public_ip_fails(self):
        s = dl_seed.seed(G2, "T0001", now_ns=1, assets=table(n_cases(G2), ip="8.8.8.8"))
        self.assertFalse(s["ok"])
        self.assertTrue(s["guard"], "the public IP lands in src.ip.address and the guard catches it")
        self.assertTrue(any("internal" in e for e in s["errors"]))
        s = dl_seed.seed(G1, "T0001", now_ns=1, assets=table(n_cases(G1), ip="8.8.8.8"))
        self.assertFalse(s["ok"], "a template without {ip} still refuses an endpoint with a public IP")


class GroupKeys(unittest.TestCase):
    def test_golden_group_keys_pass(self):
        self.assertEqual(dl_seed.group_key_fields(G2), [["src.ip.address"]])
        self.assertEqual(dl_seed.group_key_fields(G3), [["endpoint.name"]])
        for spec in (G2, G3):
            k = k_checks(dl_seed.seed(spec, "T0001", now_ns=1))
            self.assertTrue(k and all(c["ok"] is True and c["query"] == "group keys" for c in k))
            self.assertTrue(all(c["case"].startswith("positive") for c in k))

    def test_group_by_parsing(self):
        self.assertEqual(dl_seed._group_by("group n=count() by h = endpoint.name, \"Source User\", timebucket('1h'), b"),
                         [("h", "endpoint.name"), ("Source User", "Source User"), ("b", "b")])
        self.assertIsNone(dl_seed._group_by("filter a = 1"))
        spec = {"type": "scheduled", "query": "a='x | by y' | let z = 1 | group n=count() by a, b | filter n > 1"}
        self.assertEqual(dl_seed.group_key_fields(spec), [["a"], ["b"]])

    def test_group_keys_fail_and_unknown(self):
        spec = {"type": "scheduled", "query": "k = 'x' | group n=count() by host, acct | filter n > 1",
                "test": {"positives": [{"label": "p", "events": [{"k": "x", "host": "h1", "acct": "a"},
                                                                 {"k": "x", "host": "h2", "acct": "a"}]}]}}
        s = dl_seed.seed(spec, "T0001", now_ns=1)
        k = {c["field"]: c for c in k_checks(s)}
        self.assertIs(k["host"]["ok"], False)
        self.assertIs(k["acct"]["ok"], True)
        self.assertFalse(s["ok"])
        self.assertGreaterEqual(s["failedChecks"], 1)
        spec["test"]["positives"][0]["events"][1]["host"] = "h1"
        self.assertTrue(dl_seed.seed(spec, "T0001", now_ns=1)["ok"])
        del spec["test"]["positives"][0]["events"][1]["host"]
        self.assertIs({c["field"]: c for c in k_checks(dl_seed.seed(spec, "T0001", now_ns=1))}["host"]["ok"], False)
        for e in spec["test"]["positives"][0]["events"]:
            e.pop("host", None)
        s = dl_seed.seed(spec, "T0001", now_ns=1)
        self.assertIsNone({c["field"]: c for c in k_checks(s)}["host"]["ok"])
        self.assertFalse(s["ok"])
        self.assertTrue(dl_seed.seed(spec, "T0001", now_ns=1, allow_unknown=True)["ok"])

    def test_correlation_split_endpoint_fails(self):
        spec = copy.deepcopy(G3)
        spec["test"]["positives"][0]["events"][1]["endpoint.name"] = "other-{host}"
        s = dl_seed.seed(spec, "T0001", now_ns=1)
        self.assertFalse(s["ok"])
        self.assertTrue(any(c["ok"] is False and c["field"] == "endpoint.name" for c in k_checks(s)))


class ParserRoute(unittest.TestCase):
    def spec(self, **enrichment):
        spec = copy.deepcopy(G1)
        spec["test"]["positives"][0]["events"].append(
            {"_route": "parser", "_expectMatch": False, "event.type": "Login", "ipAddress": "{ip}", "actor.user.name": "{user}"})
        spec["test"]["negatives"][0]["events"].append({"_route": "parser", "_expectMatch": False, "event.type": "Login", "ipAddress": "{ip}"})
        if enrichment:
            spec["test"]["enrichment"] = enrichment
        return spec

    def test_split_and_parser_content(self):
        s = dl_seed.seed(self.spec(), "T0001", now_ns=10**18, assets=table(4))
        self.assertTrue(s["ok"], (s["errors"], s["guard"], [c for c in s["checks"] if c["ok"] is False]))
        p = s["enrichParser"]
        self.assertEqual(p["path"], "/logParsers/dltest_enrich_t0001")
        self.assertEqual(p["name"], "dltest_enrich_t0001")
        self.assertIn("from assetEndpointByIp by device_ip = ipAddress", p["content"])
        self.assertIn('"dataSource.name": "DetectionLab Golden"', p["content"])
        self.assertNotIn("{{", p["content"])
        structured = s["hec"]["logContent"] + "\n".join(s["batches"]) + s["phases"]["positives"]["logContent"]
        self.assertNotIn('"Login"', structured)
        self.assertNotIn("_route", structured)
        pos = [json.loads(x) for x in s["phases"]["positives"]["parserContent"].splitlines()]
        neg = [json.loads(x) for x in s["phases"]["negatives"]["parserContent"].splitlines()]
        self.assertEqual((len(pos), len(neg)), (1, 1))
        self.assertEqual(pos[0]["dtest_run"], "T0001")
        self.assertTrue(pos[0]["dl_case"].startswith("positive"))
        self.assertEqual(pos[0]["ipAddress"], "10.20.0.10")
        self.assertNotIn("_route", pos[0])
        self.assertNotIn("device.uid", pos[0], "the parser sets device.uid from the IP lookup")
        self.assertEqual(s["baseline"]["parserContent"], "")
        self.assertTrue(all(b for b in s["batches"]))

    def test_enrichment_overrides_and_validation(self):
        s = dl_seed.seed(self.spec(lookupTable="myTable", ipField="src.ip", dataSourceName="My Source"), "T0001", now_ns=1, assets=table(4))
        c = s["enrichParser"]["content"]
        self.assertIn("from myTable by device_ip = src.ip", c)
        self.assertIn('"dataSource.name": "My Source"', c)
        pos = json.loads(s["phases"]["positives"]["parserContent"])
        self.assertEqual(pos["src.ip"], "10.20.0.10")
        bad = dl_seed.seed(self.spec(lookupTable="x; drop"), "T0001", now_ns=1, assets=table(4))
        self.assertFalse(bad["ok"])
        self.assertNotIn("enrichParser", bad)

    def test_no_parser_keys_without_route(self):
        s = dl_seed.seed(G1, "T0001", now_ns=1, assets=table(4))
        self.assertNotIn("enrichParser", s)
        self.assertNotIn("parserContent", s["phases"]["positives"])

    def test_cli_assets(self):
        import io
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as d:
            sp, ap = os.path.join(d, "spec.json"), os.path.join(d, "assets.json")
            with open(sp, "w") as fh:
                json.dump(G1, fh)
            with open(ap, "w") as fh:
                json.dump(table(4), fh)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = dl_seed.main([sp, "--tag", "T0001", "--assets", ap])
            self.assertEqual(rc, 0)
            self.assertEqual(len(json.loads(buf.getvalue())["caseAssets"]), 4)


if __name__ == "__main__":
    unittest.main()
