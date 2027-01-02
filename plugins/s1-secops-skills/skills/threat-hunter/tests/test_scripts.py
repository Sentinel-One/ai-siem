"""Offline tests for the threat-hunter scripts. No network, no tenant.

The full pipeline runs on a synthetic registry and synthetic query results:
registry plan, compile, ingest through the post-mortem case, evaluate, DFIR
selection, Tier 2 compile and the report annexes. The CVE ranking runs on
synthetic findings shaped like the XSPM GraphQL nodes. Tenant tuning
(case.json hunt.overrides) and private packs (S1_HUNT_PACKS_DIR) are checked
end to end, because both change what a run hunts.

Needs the sdl-solutions skill beside this one (or S1_POSTMORTEM_DIR); the
pipeline tests skip without it.

Run:
    python3 -m unittest discover -s threat-hunter/tests
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
SCRIPTS = SKILL / "scripts"
sys.path.insert(0, str(SCRIPTS))
import cve_rank  # noqa: E402
import dfir_select  # noqa: E402
import hunt_compile as hc  # noqa: E402

START, END = "2026-12-09T00:00:00Z", "2026-12-10T00:00:00Z"
HAVE_POSTMORTEM = (hc.POSTMORTEM / "storyline_case.py").is_file()


def run(script, *args, env=None):
    proc = subprocess.run([sys.executable, str(SCRIPTS / script), *map(str, args)], capture_output=True, text=True,
                          env={**os.environ, **(env or {})})
    return proc


def registry():
    common = {f: 1000 for f in [
        "endpoint.name", "src.process.name", "tgt.process.name", "src.process.parent.name", "src.process.cmdline",
        "tgt.process.cmdline", "src.process.user", "agent.uuid", "dst.ip.address", "dst.port.number", "src.ip.address",
        "event.dns.request", "tgt.file.path", "tgt.file.name", "registry.keyPath", "indicator.name",
        "src.process.storyline.id", "event.login.userName", "src.process.integrityLevel"]}
    types = {t: {"n": 1000, "fields": dict(common)} for t in [
        "Process Creation", "IP Connect", "DNS Resolved", "File Creation", "Registry Value Modified",
        "Behavioral Indicators", "Login", "Open Remote Process Handle", "Scheduled Task Register", "File Rename"]}
    return {"registry_version": "2026-12-09T00:00:00Z", "ttl_days": 30, "sources": {
        "SentinelOne": {"family": "endpoint", "discriminator": "event.type", "events": 10000, "types": types},
        "alert": {"family": None, "discriminator": "class_uid", "events": 10, "types": {}}}}


class LibraryTests(unittest.TestCase):
    def test_library_validates(self):
        lib = hc.load_library(pack_paths=[])
        self.assertEqual(hc.validate(lib), [])
        self.assertGreaterEqual(len(lib["hunts"]), 100)

    def test_ai_activity_hunts_compile_on_ai_events_only(self):
        """Every ag_ai_ hunt compiles where the source sends AI events and skips where it does not.
        Findings are an array: the plain event.ai.findings.name path returns nothing, without an error."""
        lib = hc.load_library(pack_paths=[])
        roles = lib["roles"]
        ai = [p for r, spec in roles["roles"].items() if r.startswith("ai_") or r == "mcp_server" for p in spec["paths"]]
        self.assertIn("event.ai.findings[*].name", ai)
        self.assertNotIn("event.ai.findings.name", ai)
        base = ["endpoint.name", "src.process.name", "src.process.user", "indicator.name"]
        types = {kind[0]["values"][0]: {"n": 9, "fields": {f: 9 for f in base + ai}}
                 for name, kind in roles["kinds"].items() if name.startswith("ai_")}
        types["Behavioral Indicators"] = {"n": 9, "fields": {f: 9 for f in base}}
        on = hc.SourceView("SentinelOne", {"discriminator": "event.type", "types": types}, roles)
        off = hc.SourceView("SentinelOne", registry()["sources"]["SentinelOne"], roles)
        hunts = [h for h in lib["hunts"] if h["id"].startswith("ag_ai_")]
        self.assertEqual(len(hunts), 8)
        for hunt in hunts:
            leg = hunt["legs"][0]
            self.assertIn("dataSource.name = 'SentinelOne'", hc.build_query(on, leg, hunt["shape"], 1)[0])
            if leg["kinds"] != ["behavior_indicator"]:
                with self.assertRaises(hc.Unresolved, msg=hunt["id"]):
                    hc.build_query(off, leg, hunt["shape"], 1)

    K8S_RAW = ["unmapped.requestReceivedTimestamp", "unmapped.objectRef.resource", "unmapped.objectRef.subresource",
               "unmapped.objectRef.namespace", "unmapped.verb", "unmapped.user.username", "unmapped.responseStatus.code"]
    K8S_EKS = ["unmapped.requestReceivedTimestamp", "resources.type", "unmapped.objectRef.subresource",
               "resources.group", "http_request.http_method", "actor.user.name", "status_code"]
    K8S_BODY = ["unmapped.requestObject.roleRef.name", "unmapped.requestObject.spec.hostPID",
                "unmapped.requestObject.spec.containers", "unmapped.requestObject.spec.initContainers",
                "unmapped.requestObject.spec.volumes"]

    def k8s_view(self, fields, roles):
        return hc.SourceView("EKS Logs", {"discriminator": None, "types": {"*": {"n": 9, "fields": {f: 9 for f in fields}}}}, roles)

    def test_kubernetes_hunts_compile_on_both_field_sets(self):
        """The audit log keeps its own names, or the EKS integration moves them. Both compile, and no other
        cloud source does, whatever its resources.type holds."""
        lib = hc.load_library(pack_paths=[])
        hunts = {h["id"]: h for h in lib["hunts"] if h["id"].startswith("ag_bhv_k8s_")}
        self.assertEqual(len(hunts), 8)
        other = self.k8s_view(["resources.type", "actor.user.name", "api.operation", "status_code", "resources.group"],
                              lib["roles"])
        for fields, user in ((self.K8S_RAW, "unmapped.user.username"), (self.K8S_EKS, "actor.user.name")):
            view = self.k8s_view(fields + self.K8S_BODY, lib["roles"])
            for hid, hunt in hunts.items():
                query = hc.build_query(view, hunt["legs"][0], hunt["shape"], 1)[0]
                self.assertIn(f"{user} = *", query, hid)
                self.assertIn("unmapped.requestReceivedTimestamp = *", query, hid)
                with self.assertRaises(hc.Unresolved, msg=hid):
                    hc.build_query(other, hunt["legs"][0], hunt["shape"], 1)
        pod = hc.build_query(view, hunts["ag_bhv_k8s_privileged_pod"]["legs"][0], {"kind": "match"}, 1)[0]
        self.assertIn('spec.initContainers contains:anycase("\\"privileged\\":true")', pod)
        self.assertEqual(hc.source_family(lib["roles"], "EKS Logs"), "cloud")
        self.assertEqual(hc.source_family(lib["roles"], "Kubernetes audit"), "cloud")

    def test_absent_matches_a_missing_field_and_is_unresolved_when_the_source_has_none(self):
        """One cluster-wide list of secrets has no namespace. A source that never sends a namespace cannot
        tell that from a list of one namespace, so the hunt is skipped there."""
        lib = hc.load_library(pack_paths=[])
        leg = next(h for h in lib["hunts"] if h["id"] == "ag_bhv_k8s_cluster_secrets_list")["legs"][0]
        query = hc.build_query(self.k8s_view(self.K8S_RAW, lib["roles"]), leg, {"kind": "match"}, 1)[0]
        self.assertIn("!(unmapped.objectRef.namespace = *)", query)
        self.assertNotIn("'watch'", query)
        with self.assertRaises(hc.Unresolved):
            hc.build_query(self.k8s_view([f for f in self.K8S_RAW if "namespace" not in f], lib["roles"]), leg,
                           {"kind": "match"}, 1)

    def test_request_body_fields_are_probed_when_the_cache_shows_an_audit_event(self):
        """Few audit events carry a request body, so a schema sample seldom shows one."""
        roles = hc.load_library(pack_paths=[])["roles"]
        found = hc.companion_paths(roles, {"unmapped.requestReceivedTimestamp", "actor.user.name"})
        self.assertLessEqual(set(self.K8S_BODY), found)
        self.assertEqual(hc.companion_paths(roles, {"actor.user.name", "api.operation"}), set())
        self.assertEqual(hc.companion_paths(roles, None), set())

    def test_windows_paths_and_new_markers_are_in_the_library(self):
        text = {h["id"]: json.dumps(h) for h in hc.load_library(pack_paths=[])["hunts"]}
        for hid, value in (("ag_cochise_host", "\\logs\\run-20"), ("ag_guardian_host", "\\.guardian\\guardian.yaml"),
                           ("ag_pentestcode_host", "\\.pentestcode\\engagements\\"),
                           ("ag_bhv_ai_assistant_settings_written", "\\.gemini\\settings.json"),
                           ("ag_bhv_ai_assistant_settings_written", "\\.cursor\\rules\\"),
                           ("ag_clpz_uri_markers", "/zqwscnh"), ("ag_clpz_uri_markers", "&breq="),
                           ("ag_artex_user_agent_web", "artex-recon"), ("ag_artex_cloud_identity_markers", "artex-recon"),
                           ("ag_bountyforge_web", "BountyForge/"), ("ag_openhack_web_probe", "/ph4-"),
                           ("ag_strix_web_user_agent", "git/strix")):
            self.assertIn(json.dumps(value)[1:-1], text[hid], hid)

    def test_literal_escaping_refuses_control_and_bidi_characters(self):
        self.assertIsNotNone(hc.value_problem("a\nb"))
        self.assertIsNotNone(hc.value_problem("a‮b"))
        self.assertIsNotNone(hc.value_problem("x" * 600))
        self.assertIsNone(hc.value_problem("powershell.exe"))
        self.assertNotIn("'", hc.literal("o'brien").strip("'").replace("\\'", ""))

    def test_override_problems_name_each_mistake(self):
        lib = hc.load_library(pack_paths=[])
        problems = hc.override_problems(lib, {
            "no_such_hunt": {},
            "ep_encoded_powershell": {"shape": {"kind": "match", "minCount": -1}, "disabled": True},
            "net_beaconing": {"bucketMinutes": 0, "severity": "urgent"},
            "ep_service_install": {"shape": [1]},
            "lat_remote_service_unc": {"shape": {"minBuckets": 1}}})
        text = "\n".join(problems)
        for needle in ("no such hunt", "shape.kind is not tunable", "shape.minCount must be a number >= 1",
                       "needs a reason", "bucketMinutes", "severity", "shape must be an object",
                       "shape.minBuckets must be a number >= 2"):
            self.assertIn(needle, text)

    def test_overrides_tune_disable_and_record(self):
        lib = hc.apply_overrides(hc.load_library(pack_paths=[]), {
            "net_beaconing": {"shape": {"maxCv": 0.3}, "bucketMinutes": 30, "reason": "updater cadence"},
            "ep_first_seen_process": {"disabled": True, "reason": "golden image churn"}})
        ids = {h["id"] for h in lib["hunts"]}
        self.assertNotIn("ep_first_seen_process", ids)
        beacon = next(h for h in lib["hunts"] if h["id"] == "net_beaconing")
        self.assertEqual(beacon["shape"]["maxCv"], 0.3)
        self.assertEqual(lib["tuned"]["net_beaconing"]["reason"], "updater cadence")
        self.assertEqual(lib["disabled"], [{"hunt": "ep_first_seen_process", "reason": "golden image churn"}])
        public = next(h for h in hc.load_library(pack_paths=[])["hunts"] if h["id"] == "net_beaconing")
        self.assertNotEqual(public["shape"].get("maxCv"), 0.3, "overrides must not leak into the shared library")

    def test_private_pack_adds_and_replaces_and_is_fingerprinted(self):
        with tempfile.TemporaryDirectory() as tmp:
            pack = Path(tmp) / "private"
            (pack / "hunts").mkdir(parents=True)
            base = next(h for h in hc.load_library(pack_paths=[])["hunts"] if h["id"] == "ep_encoded_powershell")
            added = {**base, "id": "priv_canary_tool", "title": "Canary tool execution"}
            hardened = {**base, "title": "Encoded PowerShell, hardened"}
            (pack / "hunts" / "p.json").write_text(json.dumps({"hunts": [added, hardened]}))
            lib = hc.load_library(pack_paths=[pack])
            self.assertEqual(hc.validate(lib), [])
            titles = {h["id"]: h["title"] for h in lib["hunts"]}
            self.assertEqual(titles["ep_encoded_powershell"], "Encoded PowerShell, hardened")
            self.assertIn("priv_canary_tool", titles)
            info = lib["privatePacks"][0]
            self.assertEqual(info["replaced"], ["ep_encoded_powershell"])
            self.assertEqual(len(info["sha256"]), 64)
            proc = run("hunt_compile.py", "validate", env={hc.PACKS_ENV: str(pack)})
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("private pack private", proc.stdout)
        proc = run("hunt_compile.py", "validate", env={hc.PACKS_ENV: "/definitely/not/here"})
        self.assertNotEqual(proc.returncode, 0)


class SpotCheckTests(unittest.TestCase):
    """hunt_compile.py spot: ready queries with no case, cache or registry."""

    @classmethod
    def setUpClass(cls):
        cls.lib = hc.load_library(pack_paths=[])

    def leg(self, hunt_id, name=None):
        hunt = next(h for h in self.lib["hunts"] if h["id"] == hunt_id)
        return next(leg for leg in hunt["legs"] if name in (None, leg["name"])), hunt["shape"]

    def test_every_hunt_builds_a_hits_and_a_coverage_query(self):
        for hunt in self.lib["hunts"]:
            for leg in hunt["legs"]:
                with self.subTest(hunt=hunt["id"], leg=leg["name"]):
                    for query in hc.spot_queries(self.lib["roles"], leg, hunt["shape"]):
                        self.assertTrue(query.startswith("tag != 'logVolume' and !(dataSource.name in ('alert', "))
                        code = re.sub(r"'(?:\\.|[^'\\])*'", "", query)  # brackets inside a value do not count
                        self.assertEqual(code.count("("), code.count(")"))

    def test_a_role_answers_with_every_path(self):
        query, coverage = hc.spot_queries(self.lib["roles"], *self.leg("ag_bhv_k8s_admin_binding"))
        for role in ("k8s_verb", "k8s_resource", "user"):
            for path in self.lib["roles"]["roles"][role]["paths"]:
                self.assertIn(path, query)
                if role != "user":  # the hunt only excludes users, so a source without them can still answer
                    self.assertIn(f"{path} = *", coverage)
        self.assertNotIn("actor.user.name = *", coverage)

    def test_exclusions_cover_every_path(self):
        query, _ = hc.spot_queries(self.lib["roles"], *self.leg("ag_bhv_k8s_pod_exec"))
        excluded = query.split("and !(")[-1].split(" | ")[0]
        for path in self.lib["roles"]["roles"]["user"]["paths"]:
            self.assertIn(f"{path} contains ('system:serviceaccount:kube-system:')", excluded)

    def test_spawn_roles_keep_both_process_models_apart(self):
        query, _ = hc.spot_queries(self.lib["roles"], *self.leg("ag_artex_serdia_supply_chain", "execution"))
        self.assertIn("((tgt.process.name = *", query)
        self.assertIn("(!(tgt.process.name = *", query)
        windows = query.split("(!(tgt.process.name = *")[1].split(" | let ")[0]
        self.assertNotIn("tgt.process.name contains", windows)

    def test_cli_selects_by_word_prefix_and_id_and_refuses_bad_input(self):
        proc = run("hunt_compile.py", "spot", "hulud", "--hours", "168", "--scope", "1:2")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual({h["id"] for h in out["hunts"]},
                         {"ag_bhv_ai_hulud_loader", "ag_bhv_ai_hulud_infrastructure"})
        hits = out["hunts"][0]["legs"][0]["hits"]
        self.assertEqual((hits["scope"], hits["hours"], hits["slices"]), ("1:2", 168.0, 7))
        self.assertIn("dataSource.name", hits["merge"]["keys"])
        none = run("hunt_compile.py", "spot", "no-such-threat")
        self.assertEqual(none.returncode, 1)
        self.assertEqual(json.loads(none.stdout)["notInLibrary"], ["no-such-threat"])
        wide = json.loads(run("hunt_compile.py", "spot", "ag_*").stdout)
        self.assertGreater(wide["tooMany"], hc.SPOT_MAX)
        self.assertNotIn("hunts", wide)
        for bad in (["hulud", "--hours", "0"], ["hulud", "--hours", "999"], ["hulud", "--scope", "1 or true"]):
            self.assertNotEqual(run("hunt_compile.py", "spot", *bad).returncode, 0)

    def hits(self, hunt_id, name=None):
        return hc.spot_queries(self.lib["roles"], *self.leg(hunt_id, name))[0]

    def test_predicates_search_fallback_and_ossrc_fields(self):
        self.assertIn("actor.user.uid contains ('CognitoIdentityCredentials'", self.hits("ag_bhv_cognito_identity_api_spread"))
        query, coverage = hc.spot_queries(self.lib["roles"], *self.leg("ag_bhv_agent_cli_attack_tool"))
        self.assertIn("osSrc.process.cmdline contains (", query)
        self.assertNotIn("osSrc.", coverage)

    def test_the_rule_is_applied_before_the_row_limit(self):
        for hunt_id, stage in (
                ("ag_bhv_fixed_rhythm_spray", "| filter distinct >= 20 | sort -distinct"),
                ("id_mfa_fatigue", "| filter n >= 4 | sort -n"),
                ("net_high_volume_outbound", "| filter s_bytes_out >= 50000000 | sort -s_bytes_out"),
                ("net_beaconing", "| filter buckets >= 8 and n >= 12 | sort -n"),
                ("ia_rdp_from_internet", "| filter k_src_ip matches '^[0-9.]+$|:' | filter !net_private(k_src_ip) |"),
                ("id_dormant_account_use", "| sort -first")):
            with self.subTest(hunt=hunt_id):
                self.assertIn(stage, self.hits(hunt_id))

    def test_distinct_counts_values_not_rows_when_the_leg_has_another_key(self):
        # src_ip, dst_port and dst_ip: one address on two ports is one address.
        self.assertIn("by dataSource.name, k_src_ip, tb, k_dst_ip | group distinct=count()",
                      self.hits("disc_internal_host_sweep"))

    def test_a_renamed_field_names_the_entity(self):
        query = self.hits("disc_internal_host_sweep")
        for path in ("unmapped.srcip", "unmapped.dstip"):
            self.assertIn(f"({path} matches '[^-]') ? {path}", query)

    def test_counting_hunts_need_every_key_and_arrays_are_never_required(self):
        self.assertIn("| filter k_src_ip != ''", self.hits("disc_internal_host_sweep"))
        self.assertNotIn("k_email_recipient != ''", self.hits("email_lookalike_sender"))
        self.assertNotIn("!= '' |", self.hits("ag_bhv_ai_hulud_loader"))

    def test_a_field_that_holds_a_dash_or_nothing_does_not_name_an_entity(self):
        # Windows writes "-" as the subject of a network sign-in, so the account that failed is the target.
        signin = self.hits("id_password_spray").split("| let k_user = ")[1].split(" | ")[0]
        self.assertLess(signin.index("targetUserName"), signin.index("subjectUserName"))
        self.assertNotIn("!= null", signin)
        other = self.hits("id_privilege_grant").split("| let k_user = ")[1].split(" | ")[0]
        self.assertLess(other.index("subjectUserName"), other.index("targetUserName"))

    def test_a_full_run_names_the_account_that_signed_in(self):
        event = "winEventLog.data.event.eventData."
        fields = {event + "subjectUserName": 50, event + "targetUserName": 50, event + "ipAddress": 50}
        data = {"discriminator": "winEventLog.id", "types": {"4625": {"fields": fields}, "4728": {"fields": fields}}}
        view = hc.SourceView("Windows Event Logs", data, self.lib["roles"])
        self.assertEqual(view.key_field("user", {"4625"}), event + "targetUserName")
        self.assertEqual(view.key_field("user", {"4728"}), event + "subjectUserName")

    def test_a_cloud_identity_is_named_by_its_arn_first(self):
        self.assertIn("| let k_user = (unmapped.userIdentity.arn matches '[^-]')", self.hits("disc_cloud_iam_enum"))

    def test_an_entity_held_only_in_an_array_is_not_counted_as_one_entity(self):
        query, coverage = hc.spot_queries(self.lib["roles"], *self.leg("id_password_spray"))
        self.assertIn("| filter k_user != ''", query)
        self.assertNotIn("email.to[*]", coverage)
        leg, shape = self.leg("id_password_spray")
        roles = {**self.lib["roles"], "roles": {**self.lib["roles"]["roles"], "only_array": {"paths": ["a.b[*]"]}}}
        with self.assertRaises(hc.Unresolved):
            hc.spot_queries(roles, {**leg, "keys": ["src_ip", "only_array"]}, {**shape, "distinctOf": "only_array"})

    def test_a_ransom_extension_is_matched_without_a_dot_and_needs_its_count(self):
        query = self.hits("imp_ransom_extension")
        self.assertIn("| filter n >= 20 | filter lower(k_file_ext) matches '(^|\\\\.)(8base|", query)
        pattern = re.search(r"lower\(k_file_ext\) matches '([^']+)'", query).group(1).replace("\\\\", "\\")
        for value, hit in (("lockbit", True), ("report.akira", True), ("block", False), ("docx", False)):
            self.assertEqual(bool(re.search(pattern, value)), hit, value)

    def test_a_sum_never_reads_an_empty_value(self):
        for hunt_id in ("net_high_volume_outbound", "exf_file_share_upload_volume"):
            total = re.search(r"sum\(number\((.*?)\)\) by ", self.hits(hunt_id)).group(1)
            self.assertNotIn("''", total)
            self.assertIn(": (0)", total)

    def test_an_absent_field_names_the_sources_a_hit_counts_from(self):
        leg = hc.spot_check(self.lib, ["ag_bhv_k8s_cluster_secrets_list"], 24)["hunts"][0]["legs"][0]
        self.assertIn("unmapped.objectRef.namespace = *", leg["countOnlyFrom"]["query"])
        other = hc.spot_check(self.lib, ["ag_bhv_k8s_pod_exec"], 24)["hunts"][0]["legs"][0]
        self.assertNotIn("countOnlyFrom", other)

    def test_an_event_type_alone_is_not_coverage(self):
        _, coverage = hc.spot_queries(self.lib["roles"], *self.leg("ag_bhv_app_credential_or_role_change"))
        self.assertNotIn("event.type = *", coverage)
        self.assertIn("api.operation = *", coverage)

    def test_shapes_say_how_to_read_their_rows(self):
        def reading(hunt_id):
            return hc.spot_check(self.lib, [hunt_id], 24)["hunts"][0]["readRows"]
        self.assertEqual(reading("ag_bhv_k8s_forbidden_sweep"), "every row is a hit")
        for hunt_id in ("id_dormant_account_use", "id_impossible_travel", "net_beaconing"):
            self.assertIn("notDecided", reading(hunt_id))
        self.assertIn("candidatesOnly", reading("id_bruteforce_then_success"))

    def test_an_id_in_capitals_is_found(self):
        self.assertEqual(len(hc.spot_select(self.lib, ["AG_BHV_K8S_POD_*"])[0]), 1)


class ScoringTests(unittest.TestCase):
    def test_prevalence_penalty_and_intel_points(self):
        import hunt_eval
        def hit(hunt, entity, **extra):
            return {"hunt": hunt, "entityType": "host", "entity": entity, "severity": "high", "family": "endpoint",
                    **extra}
        hits = [hit("wide", f"h{i}") for i in range(25)] + [hit("narrow", "h0"), hit("cve_hunt", "srv1", intel=15)]
        hunt_eval.score_hits(hits, set())
        wide = hits[1]
        self.assertEqual(wide["scoreParts"]["prevalence"], -30)
        self.assertEqual(wide["score"], 45 - 30)
        self.assertNotIn("prevalence", hits[-2]["scoreParts"])
        self.assertEqual(hits[-1]["scoreParts"]["intel"], 15)
        self.assertEqual(hits[-1]["score"], 60)
        self.assertEqual(hunt_eval.intel_points({"intel": {"srv1": 15}}, "SRV1.corp.example"), 15)
        self.assertEqual(hunt_eval.intel_points({"intel": {"srv1": 15}}, "other"), 0)
        self.assertEqual(hunt_eval.intel_points({"intel": {"srv1": 15}}, "w3wp.exe", "srv1.corp.example"), 15)


class CveRankTests(unittest.TestCase):
    @staticmethod
    def node(cve, asset, software="Windows 11 Pro", title="Windows Kernel Elevation of Privilege Vulnerability",
             epss=0.1, exploited=False, maturity=None, risk=5.0):
        return {"id": f"f-{cve}-{asset}", "name": title, "severity": "HIGH", "status": "NEW",
                "detectedAt": "2026-12-09T01:00:00Z", "product": "Vulnerability Management", "vendor": "Scanner",
                "asset": {"id": f"a-{asset}", "name": asset, "type": "Windows desktop"},
                "cve": {"id": cve, "epssScore": epss, "exploitedInTheWild": exploited, "exploitMaturity": maturity,
                        "riskScore": risk, "nvdBaseScore": 7.0},
                "software": {"name": software, "version": "1", "fixVersion": "kb1", "vendor": "Microsoft"}}

    def test_open_filter_keeps_risk_accepted_findings(self):
        bodies = cve_rank.requests()
        first = bodies[0]["body"]["variables"]["filters"][0]
        self.assertEqual(first, {"fieldId": "status", "stringIn": {"values": ["RESOLVED", "SUPPRESSED"]}, "isNegated": True})
        self.assertEqual([b["name"] for b in bodies][:2], ["kev", "exploited"])
        self.assertNotIn("kevAvailable", bodies[0]["body"]["query"])

    def test_priorities_and_playbooks(self):
        books = hc.load_library(pack_paths=[])["playbooks"]
        kev = [self.node("CVE-2024-11111", "ws-1")]
        findings = [*kev, self.node("CVE-2024-22222", "ws-2", software="Google Chrome", title="Type confusion in V8", epss=0.9),
                    self.node("CVE-2024-33333", "ws-3", software="Notepad++", title="Buffer overflow", maturity="PROOF_OF_CONCEPT")]
        result = cve_rank.rank(findings, kev, None, None, books)
        by = {r["cve"]: r for r in result["ranked"]}
        self.assertEqual(by["CVE-2024-11111"]["priority"], "P1")
        self.assertIn("windows_privilege_escalation", by["CVE-2024-11111"]["playbooks"])
        self.assertFalse(by["CVE-2024-11111"]["newlyKev"], "nothing is new on the first run")
        self.assertEqual(by["CVE-2024-22222"]["priority"], "P2")
        self.assertIn("browser", by["CVE-2024-22222"]["playbooks"])
        self.assertIn("CVE-2024-33333", [r["cve"] for r in result["watch"]])
        self.assertNotIn("Scanner", json.dumps(by["CVE-2024-11111"]["softwareVendors"]))

        lib = hc.load_library(pack_paths=[])
        targets, _ = cve_rank.targets(result, registry(), lib, {"P1", "P2"})
        self.assertTrue(targets)
        intel = {}
        for t in targets:
            for host, points in t["intel"].items():
                intel[host] = max(intel.get(host, 0), points)
        self.assertEqual(intel.get("ws-1"), cve_rank.INTEL_KEV)
        self.assertEqual(intel.get("ws-2"), cve_rank.INTEL_CRITICAL)


    @staticmethod
    def page(nodes, total=None):
        return {"data": {"vulnerabilities": {"totalCount": len(nodes) if total is None else total,
                                             "edges": [{"node": n} for n in nodes],
                                             "pageInfo": {"hasNextPage": False, "endCursor": None}}}}

    def test_web_app_playbook_matches_distro_php_and_dotnet_network_rce(self):
        books = hc.load_library(pack_paths=[])["playbooks"]
        php = self.node("CVE-2024-44444", "web-1", software="php8.3", title="Session serializer mismatch")
        dotnet = self.node("CVE-2024-55555", "web-2", software="Windows Server 2022 Datacenter",
                           title="Code injection in .NET Framework allows an attacker to execute code over a network.")
        result = cve_rank.rank([php, dotnet], [php, dotnet], None, None, books)
        for record in result["ranked"]:
            self.assertIn("public_web_app", record["playbooks"], record["cve"])

    def test_discovery_reads_cve_by_cve(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, err = cve_rank.next_request("kev", [])
            self.assertIsNone(err)
            variables = first["body"]["variables"]
            self.assertEqual(variables["sorts"], [{"by": "cveEpssScore", "order": "DESC"}])
            self.assertEqual(len(variables["filters"]), 2)
            p1 = Path(tmp) / "p1.json"
            p1.write_text(json.dumps(self.page([self.node("CVE-2024-11111", "a"), self.node("CVE-2024-11111", "b"),
                                                self.node("CVE-2024-22222", "c")], total=900)))
            second, err = cve_rank.next_request("kev", [p1])
            negated = second["body"]["variables"]["filters"][-1]
            self.assertEqual(negated, {"fieldId": "cveId", "match": {"values": ["CVE-2024-11111", "CVE-2024-22222"],
                                       "operator": "exactMatch"}, "isNegated": True})
            p2 = Path(tmp) / "p2.json"
            p2.write_text(json.dumps(self.page([])))
            done, reason = cve_rank.next_request("kev", [p1, p2])
            self.assertIsNone(done)
            self.assertIn("complete, 2 CVEs", reason)
            capped, reason = cve_rank.next_request("kev", [p1], max_cves=2)
            self.assertIsNone(capped)
            self.assertIn("--max-cves", reason)

    def test_hosted_target_reads_and_labels_maturity(self):
        base, hosted = cve_rank.requests(), cve_rank.requests(target="hosted")
        self.assertTrue(all(r["tool"] == "vuln_search" and "body" not in r for r in hosted))
        names = [r["name"] for r in hosted]
        self.assertIn("maturity_high", names)
        self.assertIn("maturity_functional", names)
        self.assertNotIn("maturity", names)
        # Every other set sends the same filters, sort and page size to either tool.
        same = {r["name"]: r["body"]["variables"] for r in base if r["name"] != "maturity"}
        for r in hosted:
            if r["name"] in same:
                self.assertEqual(r["arguments"], same[r["name"]], r["name"])
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "p1.json"
            lean = {"id": "f1", "name": "Type confusion in V8", "severity": "HIGH", "status": "NEW",
                    "asset": {"id": "a-ws-1", "name": "ws-1", "type": "Windows desktop"},
                    "cve": {"id": "CVE-2024-22222", "epssScore": 0.2, "exploitedInTheWild": False, "riskScore": 5.0},
                    "software": "Google Chrome"}
            page.write_text(json.dumps({"edges": [{"node": lean}], "pageInfo": {"hasNextPage": True}, "totalCount": 7}))
            self.assertEqual(cve_rank.total_count(page), 7)
            nxt, err = cve_rank.next_request("maturity_high", [page], target="hosted")
            self.assertIsNone(err)
            self.assertEqual(nxt["arguments"]["filters"][-1]["match"]["values"], ["CVE-2024-22222"])
            proc = run("cve_rank.py", "rank", "--maturity-high", page, "--out", Path(tmp) / "out.json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            record = json.loads((Path(tmp) / "out.json").read_text())["ranked"][0]
            self.assertEqual((record["priority"], record["exploitMaturity"]), ("P2", "HIGH"))
            self.assertEqual(record["software"], ["Google Chrome"])
        functional = cve_rank.label_maturity([{"cve": {"id": "CVE-2024-33333", "epssScore": 0.1}}], "FUNCTIONAL")
        result = cve_rank.rank(functional, [], None, None, hc.load_library(pack_paths=[])["playbooks"])
        self.assertEqual(result["ranked"][0]["priority"], "P3")
        reads, _ = cve_rank.asset_requests(result, {"P3"}, target="hosted")
        self.assertEqual((reads[0]["tool"], reads[0]["cve"]), ("vuln_search", "CVE-2024-33333"))
        self.assertIn({"fieldId": "assetType", "stringIn": {"values": ["Container Image"]}, "isNegated": True},
                      reads[0]["arguments"]["filters"])

    def test_asset_reads_and_host_targeting(self):
        books = hc.load_library(pack_paths=[])["playbooks"]
        kev = [self.node("CVE-2024-11111", "ws-1")]
        result = cve_rank.rank(kev, kev, None, None, books)
        reads, over = cve_rank.asset_requests(result, {"P1"})
        self.assertEqual([r["cve"] for r in reads], ["CVE-2024-11111"])
        self.assertEqual(over, [])
        many = [self.node(f"CVE-2024-2{i:04d}", "ws-1") for i in range(5)]
        capped, over = cve_rank.asset_requests(cve_rank.rank(many, many, None, None, books), {"P1"}, max_reads=3)
        self.assertEqual((len(capped), len(over)), (3, 2))
        filters = reads[0]["body"]["variables"]["filters"]
        self.assertIn({"fieldId": "assetType", "stringIn": {"values": ["Container Image"]}, "isNegated": True}, filters)
        image = self.node("CVE-2024-11111", "registry.example/app:1")
        image["asset"]["type"] = "Container Image"
        hosts = [self.node("CVE-2024-11111", f"srv-{i}") for i in range(3)]
        result = cve_rank.rank(kev, kev, None, None, books, asset_pages=[(hosts + [image], 40)])
        record = result["ranked"][0]
        self.assertEqual(record["hostFindings"], 40)
        self.assertTrue(record["assetsTruncated"])
        targets, reasons = cve_rank.targets(result, registry(), hc.load_library(pack_paths=[]), {"P1"})
        values = {v for t in targets for v in t["values"]}
        self.assertIn("srv-1", values)
        self.assertNotIn("registry.example/app:1", values)
        self.assertTrue(any("non-host assets left out" in r for r in reasons))


@unittest.skipUnless(HAVE_POSTMORTEM, "sdl-solutions post-mortem scripts not installed beside threat-hunter")
class IocTests(unittest.TestCase):
    def test_classify_refangs_and_drops_what_cannot_be_swept(self):
        c = dfir_select.classify_ioc
        self.assertEqual(c("203.0.113[.]5"), (None, "private, reserved or special-use IP"))
        self.assertEqual(c("hxxp://8.8.4[.]4/x"), ("ip", "8.8.4.4"))
        self.assertEqual(c("https://dl.badhost.top/a.exe"), ("domain", "dl.badhost.top"))
        self.assertEqual(c("10.1.2.3")[0], None)
        self.assertEqual(c("foo.example")[0], None)
        self.assertEqual(c("payload.exe"), (None, "file name, not a domain"))
        self.assertEqual(c("payload.exe", "file_name")[0], None)
        self.assertEqual(c("evil.zip", "domain"), ("domain", "evil.zip"))
        self.assertEqual(c("A" * 64), ("hash", "a" * 64))
        self.assertEqual(c("a" * 128)[0], None)

    def test_targets_batch_per_type_and_dedupe(self):
        from datetime import datetime, timezone
        window = (datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2026, 1, 2, tzinfo=timezone.utc))
        values = [(f"8.8.{i // 250}.{i % 250 + 1}", "ip") for i in range(25)] + [("8.8.0.1", None),
                  ("dl.badhost.top", "domain"), ("10.0.0.1", "ip"), ("x.exe", None)]
        targets, counts, dropped = dfir_select.ioc_targets(values, window)
        self.assertEqual(counts, {"ip": 25, "domain": 1, "hash": 0, "control": 0})
        self.assertEqual([len(t["values"]) for t in targets], [20, 5, 1])
        self.assertTrue(all(t["query"] == "ioc_sweep" and t["stage"] == "ioc" for t in targets))
        self.assertEqual(sum(dropped.values()), 2)


class IocInputTests(unittest.TestCase):
    def test_typed_text_lines_and_controls(self):
        from datetime import datetime, timezone
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "iocs.txt"
            path.write_text("# a comment\nip 8.8.4.4\ndomain: dl.badhost.top\nsha256,{}\nhxxp://9.9.9[.]9/x\n"
                            "control ip 1.1.1.1\ncontrol 8.8.8.8\n".format("c" * 64))
            values = dfir_select.read_iocs(path)
        self.assertEqual(values[0], ("8.8.4.4", None, False))
        self.assertEqual(values[1], ("dl.badhost.top", "domain", False))
        self.assertEqual(values[4], ("1.1.1.1", None, True))
        window = (datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2026, 1, 2, tzinfo=timezone.utc))
        targets, counts, dropped = dfir_select.ioc_targets(values, window)
        self.assertEqual(counts, {"ip": 2, "domain": 1, "hash": 1, "control": 2})
        self.assertEqual(dropped, {})
        control = [t for t in targets if t.get("control")]
        self.assertEqual([t["values"] for t in control], [["1.1.1.1", "8.8.8.8"]])
        self.assertTrue(all(not set(t["values"]) & {"1.1.1.1", "8.8.8.8"} for t in targets if not t.get("control")),
                        "a control never shares a batch with a real indicator")

    def test_control_prefix_needs_a_separator(self):
        self.assertEqual(dfir_select.parse_line("control.example.com"), ("control.example.com", None, False))
        self.assertEqual(dfir_select.parse_line("control-panel.org"), ("control-panel.org", None, False))
        self.assertEqual(dfir_select.parse_line("control: 8.8.8.8"), ("8.8.8.8", None, True))
        self.assertEqual(dfir_select.parse_line("control"), ("control", None, False))

    def test_a_redacted_query_still_matches_its_plan_item(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "raw"
            raw.mkdir()
            record = {"label": "ioc-1", "start": "s", "end": "e", "query": "<redacted>", "query_redacted": True,
                      "status": "OK", "evidence_file": "raw/none.jsonl"}
            (raw / "pq_log.jsonl").write_text(json.dumps(record) + "\n")
            latest = hc.latest_evidence(tmp)
        item = {"label": "ioc-1", "arguments": {"startTime": "s", "endTime": "e", "query": "token=abc123"}}
        self.assertIs(hc.find_record(latest, item), latest[("ioc-1", "s", "e", "<redacted>")])
        self.assertTrue(hc.recorded(latest, item))
        other = {"label": "ioc-2", "arguments": dict(item["arguments"])}
        self.assertFalse(hc.recorded(latest, other))


class BudgetTests(unittest.TestCase):
    def test_fair_share_gives_every_target_a_query_first(self):
        items = [{"label": f"big-{i}"} for i in range(10)] + [{"label": "small-0"}] + \
                [{"label": f"parted~{i}", "partOf": "parted"} for i in (1, 2)]
        kept, over = hc.fair_share(items, [0, 10, 11], 4)
        self.assertEqual([i["label"] for i in kept], ["big-0", "small-0", "parted~1", "parted~2"],
                         "one query per target first; window parts of one query stay together")
        self.assertEqual(len(over), 9)
        flat, _ = hc.fair_share(items, [], 3)
        self.assertEqual([i["label"] for i in flat], ["big-0", "big-1", "big-2"])
        # Without targets the budget is a prefix: a query that does not fit stops it, nothing behind it jumps ahead.
        ordered = [{"label": f"a~{i}", "partOf": "a"} for i in (1, 2, 3)] + [{"label": "b"}, {"label": "c"}]
        self.assertEqual(hc.fair_share(ordered, [], 2)[0], [])
        # Items before the first target start are still shared, never dropped.
        five = [{"label": x} for x in "vwxyz"]
        self.assertEqual(len(hc.fair_share(five, [1, 3], 5)[0]), 5)

    def test_threat_led_budget_is_shared_across_targets(self):
        books = hc.load_library(pack_paths=[])["playbooks"]
        node = CveRankTests.node
        wide = [node("CVE-2024-30001", f"srv-{i}") for i in range(200)]
        narrow = [node("CVE-2024-30002", "ws-9", software="Exchange Server", title="Exchange RCE")]
        result = cve_rank.rank(wide + narrow, wide + narrow, None, None, books)
        targets, reasons = cve_rank.targets(result, registry(), hc.load_library(pack_paths=[]), {"P1"}, max_queries=4)
        cost = sum(-(-len(t["values"]) // 20) for t in targets)
        self.assertLessEqual(cost, 4)
        cves = {c for t in targets for c in t["cves"]}
        self.assertIn("CVE-2024-30002", cves, "a wide CVE does not take the whole budget")
        self.assertTrue(any("over the query budget" in r for r in reasons))

    def test_cold_signals_share_the_cap(self):
        import hunt_eval
        signals = [{"hunt": "noisy", "source": "s", "severity": "high", "n": 100 - i, "entity": str(i)} for i in range(50)]
        signals += [{"hunt": "quiet", "source": "s", "severity": "high", "n": 1, "entity": "q"}]
        kept, dropped = hunt_eval.cap_signals(signals, 10)
        self.assertEqual(len(kept), 10)
        self.assertEqual(len(dropped), 41)
        self.assertIn("quiet", {s["hunt"] for s in kept})


class RegistryTests(unittest.TestCase):
    def test_single_valued_identity_field_ranks_last(self):
        roles = hc.load_library(pack_paths=[])["roles"]
        user = ["actor.user.name", "unmapped.userIdentity.arn"]
        probes = [{"label": "pop", "registry": {"source": "Cloud Audit", "paths": user, "discriminators": ["event.type"]},
                   "arguments": {"startTime": "a", "endTime": "b", "query": "q"}},
                  {"label": "distinct", "registry": {"source": "Cloud Audit", "paths": user, "measure": "distinct"},
                   "arguments": {"startTime": "a", "endTime": "b", "query": "q"}}]
        results = [(probes[0], [{"event.type": "api", "n": 5000, "p0": 5000, "p1": 5000}], {"status": "OK"}, []),
                   (probes[1], [{"n": 5000, "d0": 1, "d1": 6218}], {"status": "OK"}, [])]
        original = hc.logical_results
        hc.logical_results = lambda *_: results
        try:
            registry = hc.registry_build(Path("."), roles, {"discriminators": ["event.type"], "items": probes,
                                                            "window": None}, None, {})
        finally:
            hc.logical_results = original
        source = registry["sources"]["Cloud Audit"]
        self.assertEqual(source["distinct"], {"actor.user.name": 1, "unmapped.userIdentity.arn": 6218})
        self.assertEqual(registry["incomplete"], [])
        view = hc.SourceView("Cloud Audit", source, roles)
        self.assertEqual(view.key_field("user"), "unmapped.userIdentity.arn",
                         "a user field with one value across the source must not be the grouping key")
        # A field that folds many identities into a few values (52 names for 50,843 principals) ranks last too.
        folded = json.loads(json.dumps(source)); folded["distinct"] = {"actor.user.name": 52, "unmapped.userIdentity.arn": 50843}
        self.assertEqual(hc.SourceView("Cloud Audit", folded, roles).key_field("user"), "unmapped.userIdentity.arn")
        # One-to-one name and id fields keep the primary path.
        even = json.loads(json.dumps(source)); even["distinct"] = {"actor.user.name": 900, "unmapped.userIdentity.arn": 950}
        self.assertEqual(hc.SourceView("Cloud Audit", even, roles).key_field("user"), "actor.user.name")
        # A healthy name field stays first against a per-session fallback, and fallbacks stay out of predicates.
        session = json.loads(json.dumps(source)); session["distinct"] = {"actor.user.name": 60, "unmapped.userIdentity.arn": 2000}
        view = hc.SourceView("Cloud Audit", session, roles)
        self.assertEqual(view.fields("user"), ["actor.user.name"])
        self.assertEqual(hc.SourceView("Cloud Audit", folded, roles).fields("user"),
                         ["unmapped.userIdentity.arn", "actor.user.name"])
        # A source override that maps a fallback path to the role makes it a primary path for that source:
        # it joins the predicates and is compared at the primary ratio (2000 against 60 is over 10x).
        mapped = json.loads(json.dumps(roles)); mapped.setdefault("sourceOverrides", {})["Cloud Audit"] = {"unmapped.userIdentity.arn": "user"}
        self.assertEqual(hc.SourceView("Cloud Audit", session, mapped).fields("user"),
                         ["unmapped.userIdentity.arn", "actor.user.name"])
        # Without the count, or on a quiet source, the primary path keeps its place ahead of the fallback.
        self.assertEqual(hc.SourceView("Cloud Audit", {k: v for k, v in source.items() if k != "distinct"},
                                       roles).key_field("user"), "actor.user.name")
        quiet = json.loads(json.dumps(source))
        quiet["types"]["api"]["fields"] = {"actor.user.name": 40, "unmapped.userIdentity.arn": 40}
        self.assertEqual(hc.SourceView("Cloud Audit", quiet, roles).key_field("user"), "actor.user.name")
        # A failed distinct probe leaves the count unknown and is not reported as a missing probe.
        hc.logical_results = lambda *_: [results[0], (probes[1], None, {"status": "ERROR"}, [])]
        try:
            registry = hc.registry_build(Path("."), roles, {"discriminators": ["event.type"], "items": probes,
                                                            "window": None}, None, {})
        finally:
            hc.logical_results = original
        self.assertNotIn("distinct", registry["sources"]["Cloud Audit"])
        self.assertEqual(registry["incomplete"], [])

    def test_other_discriminators_resolve_kinds_and_families_apply(self):
        roles = hc.load_library(pack_paths=[])["roles"]
        plan = {"discriminators": ["event.type", "class_uid"], "items": [], "window": None}
        groups = [({"event.type": "traffic", "class_uid": 4001}, 50, {"dst.ip.address": 50}),
                  ({"event.type": "utm", "class_uid": 2004}, 5, {"dst.ip.address": 5})]
        # Feed registry_build one ingested probe result (two event types) in place of the case's evidence.
        original = hc.logical_results
        items = [{"label": "x", "registry": {"source": "Example FW", "paths": ["dst.ip.address"],
                                             "discriminators": ["event.type", "class_uid"]},
                  "arguments": {"startTime": "a", "endTime": "b", "query": "q"}}]
        rows = [{"dataSource.vendor": "ExampleVendor", "dataSource.category": "security", "event.type": d["event.type"],
                 "class_uid": d["class_uid"], "n": n, "p0": f["dst.ip.address"]} for d, n, f in groups]
        rows += rows  # the same event-type group comes back once per probe chunk
        hc.logical_results = lambda *_: [(items[0], rows, {"status": "OK"}, [])]
        try:
            registry = hc.registry_build(Path("."), roles, dict(plan, items=items), None,
                                         {"hunt": {"sourceFamilies": {"Example FW": "network"}}})
        finally:
            hc.logical_results = original
        source = registry["sources"]["Example FW"]
        self.assertEqual(source["family"], "network", "case.json sourceFamilies apply at build")
        self.assertEqual(source["discriminator"], "event.type")
        self.assertEqual(source["types"]["traffic"]["values"]["class_uid"], ["4001"])
        view = hc.SourceView("Example FW", source, roles)
        term, types = hc.resolve_kinds(view, {"kinds": ["network_conn"]})
        self.assertIn("class_uid", term)
        self.assertEqual(types, {"traffic"}, "only the event type carrying class_uid 4001")
        self.assertEqual(source["types"]["traffic"]["fields"]["class_uid"], 50, "counted once, not once per chunk")
        # A value list cut at the cap is inconclusive: the kind resolves on the field, as before values were kept.
        capped = json.loads(json.dumps(source))
        for slot in capped["types"].values():
            slot["values"]["class_uid"] = ["9999"]
            slot["valuesTruncated"] = ["class_uid"]
        _, types = hc.resolve_kinds(hc.SourceView("Example FW", capped, roles), {"kinds": ["network_conn"]})
        self.assertEqual(types, {"traffic", "utm"})


class ResplitErrorClassTests(unittest.TestCase):
    """resplit heals what a relaunch fixes: an expired query (poll 404) and a backend 5xx are retried as
    often as needed, an empty-body 403 once; a 400 or a 403 with an error body is never split."""
    HINT = (" SDL can return HTTP 500 for an invalid query. Check the query syntax in references/pitfalls.md of "
            "the powerquery skill.")

    def test_classes(self):
        for text, expected in [
                ('LRQ poll failed (404): {"message":"Requested token=abc not found"} (after one relaunch)', "retry"),
                ('Slice 3 of 15: poll HTTP 404: {"message": "Requested token=abc not found"}', "retry"),
                ("HTTP 503 Service Unavailable", "retry"),
                ('LRQ launch failed (500): {"message":"RequestLimitExceededException"}' + self.HINT, "retry"),
                ('LRQ launch failed (500): {"message":"internal error"}' + self.HINT, "once"),
                ('LRQ launch failed (500): {"message":"Unknown field foo"}' + self.HINT, "never"),
                ('LRQ launch failed (500): {"message":"request timed out"}' + self.HINT, "retry"),
                ("LRQ poll failed: HTTP 404 Requested token=abc not found", "retry"),
                ("LRQ poll failed: HTTP 410", "retry"),
                ("LRQ launch failed (403): (empty response body)", "once"),
                ("Slice 2 of 15: LRQ launch failed (403): (empty response body)", "once"),
                ("launch HTTP 403: {}", "once"),
                ('LRQ launch failed (403): {"errors":[{"code":4030010,"title":"Insufficient permissions"}]}',
                 "never"),
                ("HTTP 400: Unknown field foo", "never"),
                ("HTTP 404: no such endpoint", "never")]:
            self.assertEqual(hc.error_class(text), expected, text)


METERING = "tag != 'logVolume'"


def query_heads(query):
    """The initial filter of a query and of every subquery in it: the text before the first pipe at each
    parenthesis level that holds a pipeline. Quotes are skipped, so a pipe inside a string is not a stage."""
    heads, stack, quote = [], [{"text": "", "piped": False}], None
    for ch in query:
        top = stack[-1]
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            stack.append({"text": "", "piped": False})
            continue
        elif ch == ")" and len(stack) > 1:
            done = stack.pop()
            if done["piped"]:
                heads.append(done["text"].strip())
            if not stack[-1]["piped"]:
                stack[-1]["text"] += "(...)"
            continue
        elif ch == "|":
            top["piped"] = True
            continue
        if not top["piped"]:
            top["text"] += ch
    return [stack[0]["text"].strip()] + heads


@unittest.skipUnless(HAVE_POSTMORTEM, "needs the sdl-solutions post-mortem scripts")
class MeteringExclusionTests(unittest.TestCase):
    """Every compiled query excludes SDL ingest metering rows (tag='logVolume') first in its initial filter,
    and so does every subquery: registry probes, Tier 0, 1 and 2 hunts, DFIR packs and CVE playbooks."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        case_dir = Path(self.tmp.name) / "case"
        proc = subprocess.run([sys.executable, str(hc.POSTMORTEM / "storyline_case.py"), "init", str(case_dir),
                               "--org", "Example Org", "--start", START, "--end", END, "--unscoped",
                               "--report-type", "hunt"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.root, self.case = hc.load_case(case_dir)
        self.lib = hc.load_library(pack_paths=[])
        self.reg = registry()

    def tearDown(self):
        self.tmp.cleanup()

    def assert_heads(self, items, what):
        self.assertTrue(items, f"{what}: nothing compiled, so nothing was checked")
        for item in items:
            query = item["arguments"]["query"]
            for head in query_heads(query):
                self.assertTrue(head.startswith(METERING), f"{what} {item['label']}: initial filter {head[:120]!r}")

    def test_query_heads_finds_subqueries(self):
        heads = query_heads("tag != 'logVolume' and a='x|y' | join a=(tag != 'logVolume' and b=1 | group n=count()"
                            " by k), c=(d=2 | limit 1) on k | filter (e=1 or f=2)")
        self.assertEqual(heads[0], "tag != 'logVolume' and a='x|y'")
        self.assertIn("tag != 'logVolume' and b=1", heads)
        self.assertIn("d=2", heads, "a subquery without the exclusion is found, so the lint can fail")
        self.assertNotIn("e=1 or f=2", heads, "a parenthesised predicate is not a subquery")

    def test_registry_probes(self):
        fields = sorted({f for t in self.reg["sources"]["SentinelOne"]["types"].values() for f in t["fields"]})
        items = hc.registry_plan(self.root, self.case, self.lib["roles"], ["SentinelOne"],
                                 {"schemas": {"SentinelOne": fields}}, ["event.type"])
        self.assert_heads(items, "registry probe")

    def test_registry_counts_wildcard_arrays_by_length(self):
        """An absent wildcard array reads as an empty array, which `!= null` counts on every row."""
        items = hc.registry_plan(self.root, self.case, self.lib["roles"], ["Mail"], None, ["event.type"])
        queries = " ".join(i["arguments"]["query"] for i in items)
        self.assertIn("email.to[*]", queries)
        self.assertNotIn("email.to[*] != null", queries)
        self.assertRegex(queries, r"\| let [^|]*a\d+ = len\(email\.to\[\*\]\)")

    def test_tier_0_and_full_hunts(self):
        for tier in ("0", "full"):
            plan = hc.compile_plan(self.root, self.case, self.lib, self.reg, tier)
            self.assertGreater(len({i["hunt"] for i in plan["items"]}), 50, f"tier {tier} compiled too few hunts")
            self.assert_heads(plan["items"], f"tier {tier}")

    def test_tier_1_hunts_and_cve_playbooks(self):
        playbook_hunts = {h for book in self.lib["playbooks"] for h in book.get("hunts", [])}
        hunt_ids = {h["id"] for h in self.lib["hunts"]}
        self.assertTrue(playbook_hunts and playbook_hunts <= hunt_ids, "a CVE playbook names an unknown hunt")
        targets = [{"hunt": h, "source": "SentinelOne", "role": role, "values": ["val-a", "val-b"]}
                   for h in sorted(hunt_ids) for role in ("host", "user")]
        plan = hc.compile_plan(self.root, self.case, self.lib, self.reg, "1", targets=targets)
        compiled = {i["hunt"] for i in plan["items"]}
        self.assertGreater(len(compiled), 50, "tier 1 compiled too few hunts")
        self.assertTrue(compiled & playbook_hunts, "no CVE playbook hunt compiled on the synthetic registry")
        self.assert_heads(plan["items"], "tier 1")

    def test_tier_2_dfir_packs(self):
        pivots = self.lib["selection"]["pivotRoles"]
        targets = [{"query": pack["id"], "entityType": etype, "entity": "val-x", "values": ["val-x"],
                    "start": START, "end": END}
                   for pack in self.lib["packs"] for etype in (pack.get("pivots") or list(pivots))]
        plan = hc.compile_plan(self.root, self.case, self.lib, self.reg, "2", targets=targets)
        compiled = {i["dfir"] for i in plan["items"]}
        # The synthetic registry holds one endpoint source, so packs for other families do not compile.
        self.assertGreaterEqual(len(compiled), 30, "tier 2 compiled too few DFIR packs")
        self.assert_heads(plan["items"], "tier 2")


class LegResolutionTests(unittest.TestCase):
    """Tier 0 runs every leg a source can resolve and skips the rest per leg; fail_then_success needs both legs."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        case_dir = Path(self.tmp.name) / "case"
        proc = subprocess.run([sys.executable, str(hc.POSTMORTEM / "storyline_case.py"), "init", str(case_dir),
                               "--org", "Example Org", "--start", START, "--end", END, "--unscoped",
                               "--report-type", "hunt"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.root, self.case = hc.load_case(case_dir)
        self.lib = hc.load_library(pack_paths=[])
        self.reg = registry()

    def tearDown(self):
        self.tmp.cleanup()

    def hunt(self, hid, kind, legs):
        return {"id": hid, "title": hid, "tactic": "TA0002", "technique": "T1059", "severity": "high",
                "families": ["endpoint"], "shape": {"kind": kind, "minFailures": 5}, "legs": legs}

    def test_unresolved_leg_is_skipped_alone(self):
        self.lib["hunts"] = [
            self.hunt("t_match", "match", [
                {"name": "proc", "kinds": ["process_start"], "keys": ["host"],
                 "where": [{"role": "cmdline", "op": "contains_any", "values": ["x-marker"]}]},
                {"name": "cloud", "kinds": ["cloud_new_key"], "keys": ["user"],
                 "where": [{"role": "error_code", "op": "equals_any", "values": ["AccessDenied"]}]}]),
            self.hunt("t_pair", "fail_then_success", [
                {"name": "fail", "kinds": ["process_start"], "keys": ["host"]},
                {"name": "success", "kinds": ["cloud_new_key"], "keys": ["user"]}])]
        plan = hc.compile_plan(self.root, self.case, self.lib, self.reg, "0")
        ran = {(i["hunt"], i["leg"]) for i in plan["items"]}
        self.assertIn(("t_match", "proc"), ran, "the resolvable leg runs")
        self.assertNotIn(("t_match", "cloud"), ran)
        skips = {(s["hunt"], s["leg"]) for s in plan["skipped"]}
        self.assertIn(("t_match", "cloud"), skips, "the unresolved leg is skipped by name")
        self.assertFalse({h for h, _ in ran} & {"t_pair"}, "a pair with one unresolved leg does not run")
        self.assertIn(("t_pair", None), skips)

    def test_match_requires_only_the_primary_key(self):
        leg = {"name": "proc", "kinds": ["process_start"], "keys": ["host", "user"],
               "where": [{"role": "cmdline", "op": "contains_any", "values": ["x-marker"]}]}
        self.lib["hunts"] = [self.hunt("t_match", "match", [leg]), self.hunt("t_burst", "burst", [leg])]
        plan = hc.compile_plan(self.root, self.case, self.lib, self.reg, "0")
        query = {i["hunt"]: i["arguments"]["query"] for i in plan["items"]}
        self.assertIn("endpoint.name = *", query["t_match"])
        self.assertNotIn("src.process.user = *", query["t_match"], "a match hit keeps events with no user")
        self.assertIn("by endpoint.name, src.process.user", query["t_match"], "the user is still a group key")
        self.assertIn("src.process.user = *", query["t_burst"], "counting shapes need every key")

    def test_hunt_prefix_filter(self):
        self.assertTrue(hc.hunt_selected("ag_artex_agent_shell", {"ag_*"}))
        self.assertTrue(hc.hunt_selected("ag_artex_agent_shell", {"ep_x", "ag_artex_*"}))
        self.assertFalse(hc.hunt_selected("ep_lolbin_network", {"ag_*"}))
        self.assertTrue(hc.hunt_selected("ep_x", {"ep_x"}))
        self.assertFalse(hc.hunt_selected("ep_xy", {"ep_x"}), "without * an entry is an exact id")


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.case = Path(self.tmp.name) / "case"
        proc = subprocess.run([sys.executable, str(hc.POSTMORTEM / "storyline_case.py"), "init", str(self.case),
                               "--org", "Example Org", "--start", START, "--end", END, "--unscoped",
                               "--report-type", "hunt"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.reg = Path(self.tmp.name) / "registry.json"
        self.reg.write_text(json.dumps(registry()))

    def tearDown(self):
        self.tmp.cleanup()

    def ok(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        return proc

    def test_full_pipeline_with_tenant_tuning(self):
        case_json = self.case / "case.json"
        case = json.loads(case_json.read_text())
        case["hunt"] = {"overrides": {"ep_first_seen_process": {"disabled": True, "reason": "golden image churn"}}}
        case_json.write_text(json.dumps(case))
        hunt_dir = self.case / "analysis" / "hunt"

        self.assertNotEqual(run("hunt_compile.py", "registry-plan", "--case-dir", self.case,
                                "--sources", "SentinelOne").returncode, 0, "the shared schema cache is required")
        fields = sorted({f for t in registry()["sources"]["SentinelOne"]["types"].values() for f in t["fields"]})
        cache = Path(self.tmp.name) / "s1_sdl_schema_cache.json"
        stale = {"schema_cache_version": "2020-01-01T00:00:00Z", "ttl_days": 30, "schemas": {"SentinelOne": fields}}
        cache.write_text(json.dumps(stale))
        proc = run("hunt_compile.py", "registry-plan", "--case-dir", self.case, "--schema-cache", cache)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("days old", proc.stdout + proc.stderr)
        cache.write_text(json.dumps(stale | {"schema_cache_version": hc.now_iso(),
                                             "pending_rediscovery": ["Undiscovered Source"],
                                             "data_source_enumeration": {"UniqueDataSourceNames": [
                                                 "SentinelOne", None, "alert", "Undiscovered Source"]}}))
        self.ok(run("hunt_compile.py", "registry-plan", "--case-dir", self.case, "--schema-cache", cache))
        probe = json.loads((hunt_dir / "plan_registry.json").read_text())
        self.assertTrue(probe["items"][0]["arguments"]["query"].startswith("tag != 'logVolume' and "))
        self.assertEqual([s["source"] for s in probe["skipped"]], ["alert", "Undiscovered Source"])
        self.assertIn("powerquery_schema_discover", probe["skipped"][1]["reason"])
        probed = {p for item in probe["items"] for p in item["registry"]["paths"]}
        self.assertTrue(probed and all(hc.plausible(p, set(fields)) for p in probed),
                        "only fields discovery has seen, and their siblings, are probed")
        self.assertTrue(probed & set(fields))
        counted = [item for item in probe["items"] if item["registry"].get("measure") == "distinct"]
        self.assertTrue(counted, "identity fields get a distinct-value probe")
        for item in counted:
            self.assertTrue(item["arguments"]["query"].startswith("tag != 'logVolume' and "))
            self.assertIn("estimate_distinct(", item["arguments"]["query"])
            self.assertTrue(set(item["registry"]["paths"]) <= set(hc.identity_paths(hc.load_library(pack_paths=[])["roles"])))
        window = probe["items"][0]["arguments"]
        self.assertEqual(hc.parse_iso(window["endTime"]) - hc.parse_iso(window["startTime"]), hc.timedelta(hours=24),
                         "the registry probes the last day of the window")

        self.ok(run("hunt_compile.py", "compile", "--case-dir", self.case, "--registry", self.reg, "--tier", "full"))
        plan = json.loads((hunt_dir / "plan_tierfull.json").read_text())
        self.assertTrue(plan["items"])
        for item in plan["items"]:
            query = item["arguments"]["query"]
            self.assertTrue(query.startswith("tag != 'logVolume' and dataSource.name = 'SentinelOne'"), query[:120])
            self.assertIn("| limit", query)
            self.assertNotIn("savelookup", query)
        reasons = [s["reason"] for s in plan["skipped"] if s["hunt"] == "ep_first_seen_process"]
        self.assertEqual(reasons, ["disabled for this tenant: golden image churn"])

        for item in plan["items"]:
            if item["shape"]["kind"] == "first_seen":
                self.assertIn("| sort -first |", item["arguments"]["query"])
        # A multi-leg hunt (not fail_then_success) that matches only on its LAST leg must still hit.
        legs_of = {}
        for item in plan["items"]:
            if item["shape"]["kind"] != "fail_then_success":
                legs_of.setdefault(item["hunt"], []).append(item)
        # A hunt not among the first items: identical rows from two legs of one hunt dedup to one hit.
        first_hunts = {i["hunt"] for i in plan["items"][:3]}
        multi = next(items for hunt, items in legs_of.items()
                     if len({i["leg"] for i in items}) > 1 and hunt not in first_hunts)
        last_leg = multi[-1]
        hit_items = plan["items"][:3] + [last_leg]
        for item in plan["items"]:
            rows = []
            if item in hit_items:
                row = {field: f"val-{role}" for role, field in item["keys"].items()}
                row.update({"n": 25, "first": 1765238400000000000, "last": 1765242000000000000})
                if "tb" in item["arguments"]["query"]:
                    row["tb"] = 1
                rows = [row]
            path = Path(item["inputFile"])
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"rows": rows, "matchCount": len(rows),
                                        "startTime": item["arguments"]["startTime"], "endTime": item["arguments"]["endTime"]}))
        self.ok(run("hunt_eval.py", "ingest", "--case-dir", self.case, "--plan", hunt_dir / "plan_tierfull.json"))
        log = (self.case / "raw" / "pq_log.jsonl").read_text().splitlines()
        self.assertEqual(len(log), len(plan["items"]))
        self.ok(run("hunt_eval.py", "evaluate", "--case-dir", self.case, "--plan", hunt_dir / "plan_tierfull.json",
                    "--registry", self.reg))
        hits = json.loads((hunt_dir / "hits_tierfull.json").read_text())
        self.assertTrue(hits["hits"])
        self.assertTrue(all(h["fingerprint"].startswith("hf_") for h in hits["hits"]))
        self.assertIn(last_leg["label"], {h["label"] for h in hits["hits"]})

        # Suppressing an entity group (hg_) suppresses its hits; an expired suppression does not.
        group = hits["groups"][0]
        state = self.case / "state.json"
        state.write_text(json.dumps({"suppressions": [
            {"fingerprint": group["group"], "reason": "test"},
            {"fingerprint": hits["groups"][-1]["group"], "reason": "expired", "until": "2020-01-01T00:00:00Z"}]}))
        self.ok(run("hunt_eval.py", "evaluate", "--case-dir", self.case, "--plan", hunt_dir / "plan_tierfull.json",
                    "--registry", self.reg, "--state", state))
        again = json.loads((hunt_dir / "hits_tierfull.json").read_text())
        status = {h["fingerprint"]: h["status"] for h in again["hits"]}
        self.assertTrue(all(status[fp] == "suppressed" for fp in group["hits"]))
        if len(hits["groups"]) > 1:
            self.assertTrue(all(status[fp] != "suppressed" for fp in hits["groups"][-1]["hits"]))
        state.unlink()
        self.ok(run("hunt_eval.py", "evaluate", "--case-dir", self.case, "--plan", hunt_dir / "plan_tierfull.json",
                    "--registry", self.reg))

        # A named Tier 1 plan sits beside the unnamed one.
        targets = hunt_dir / "t1.json"
        targets.write_text(json.dumps([{"hunt": hit_items[0]["hunt"], "source": "SentinelOne", "role": "host",
                                        "values": ["val-host"], "cves": ["CVE-2024-11111"],
                                        "intel": {"val-host": 15}}]))
        self.ok(run("hunt_compile.py", "compile", "--case-dir", self.case, "--registry", self.reg, "--tier", "1",
                    "--targets", targets, "--name", "cve"))
        self.assertTrue((hunt_dir / "plan_tier1_cve.json").is_file())
        cve_plan = json.loads((hunt_dir / "plan_tier1_cve.json").read_text())
        self.assertEqual(cve_plan["name"], "cve")
        self.assertTrue(cve_plan["items"])
        self.assertTrue(all(i["intel"] == {"val-host": 15} for i in cve_plan["items"]))

        self.ok(run("dfir_select.py", "--case-dir", self.case, "--trigger", "val-host"))
        self.ok(run("hunt_compile.py", "compile", "--case-dir", self.case, "--registry", self.reg, "--tier", "2",
                    "--targets", hunt_dir / "tier2_targets.json"))
        # Indicators from outside the run: ioc_sweep targets, grouped by the indicator field too.
        iocs = hunt_dir / "iocs.json"
        iocs.write_text(json.dumps({"iocs": [{"type": "ip", "value": "8.8.4.4"}, {"type": "file_name", "value": "a.exe"},
                                             "dl.badhost.top", "b" * 64]}))
        dfir_targets = (hunt_dir / "tier2_targets.json").read_text()
        out = run("dfir_select.py", "--case-dir", self.case, "--iocs", iocs)
        self.ok(out)
        self.assertIn("1 IPs, 1 domains, 1 hashes", out.stdout)
        self.assertEqual((hunt_dir / "tier2_targets.json").read_text(), dfir_targets, "the DFIR targets are kept")
        self.ok(run("hunt_compile.py", "compile", "--case-dir", self.case, "--registry", self.reg, "--tier", "2",
                    "--targets", hunt_dir / "tier2_targets_ioc.json", "--name", "ioc"))
        ioc_plan = json.loads((hunt_dir / "plan_tier2_ioc.json").read_text())
        self.assertTrue(ioc_plan["items"])
        self.assertTrue(all(i["dfir"] == "ioc_sweep" for i in ioc_plan["items"]))
        for item in ioc_plan["items"]:
            pivots = hc.load_library(hc.ASSETS)["selection"]["pivotRoles"][item["entityType"]]
            self.assertTrue(set(item["keys"]) & set(pivots), item["keys"])
        self.ok(run("hunt_report.py", "annexes", "--case-dir", self.case, "--registry", self.reg))
        coverage = (self.case / "report" / "src" / "annex_hunt_coverage.md").read_text()
        self.assertIn("## Tenant tuning", coverage)
        self.assertIn("golden image churn", coverage)
        self.assertIn("## Blind spots", coverage)


    def test_state_update_waits_for_a_finished_run(self):
        state = Path(self.tmp.name) / "state.json"
        self.ok(run("hunt_state.py", "init", "--state", state))
        refused = run("hunt_state.py", "update", "--state", state, "--case-dir", self.case)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("Finish the run first", refused.stderr)
        self.assertEqual(json.loads(state.read_text())["runs"], [])
        self.ok(run("hunt_state.py", "update", "--state", state, "--case-dir", self.case,
                    "--incomplete", "query budget spent"))
        self.assertEqual(json.loads(state.read_text())["runs"][-1]["incomplete"], "query budget spent")
        src = self.case / "report" / "src"
        (src / "body.md").write_text("No hunt matched in this window.\n")
        (src / "annex_queries.md").write_text("# Annex Q\n")
        hunt_dir = self.case / "analysis" / "hunt"
        hunt_dir.mkdir(parents=True, exist_ok=True)
        (hunt_dir / "plan_tier0.json").write_text('{"tier": "0", "items": []}')
        (hunt_dir / "plan_tier1.json").write_text('{"tier": "1", "items": []}')
        (hunt_dir / "signals.json").write_text('{"signals": []}')
        not_run = run("hunt_report.py", "check", "--case-dir", self.case)
        self.assertIn("plan_tier1.json was compiled but never run", not_run.stdout)
        (hunt_dir / "hits_tier1.json").write_text('{"hits": [], "groups": []}')
        (hunt_dir / "plan_tier2.json").write_text('{"tier": "2", "items": []}')
        dfir_owed = run("hunt_report.py", "check", "--case-dir", self.case)
        self.assertIn("plan_tier2.json was compiled but never run", dfir_owed.stdout)
        (hunt_dir / "dfir_findings.json").write_text('{"entities": [], "coverage": {}}')
        (hunt_dir / "cve_priorities.json").write_text('{"counts": {"P1": 2, "P2": 1}, "ranked": []}')
        not_hunted = run("hunt_report.py", "check", "--case-dir", self.case)
        self.assertIn("ranks 3 P1 and P2 CVEs, but they were never hunted", not_hunted.stdout)
        (hunt_dir / "plan_tier1_cve.json").write_text('{"tier": "1", "name": "cve", "items": []}')
        (hunt_dir / "hits_tier1_cve.json").write_text('{"hits": [], "groups": []}')
        self.ok(run("hunt_state.py", "update", "--state", state, "--case-dir", self.case))
        self.assertNotIn("incomplete", json.loads(state.read_text())["runs"][-1])

@unittest.skipUnless(HAVE_POSTMORTEM, "needs the sdl-solutions post-mortem scripts")
class LongWindowTests(unittest.TestCase):
    """Windows longer than one call's 15 one-day slices, and self-healing after a timeout."""
    QUERY = ("dataSource.name = 'SentinelOne' and tag != 'logVolume' | group n=count(), first=min(event.time), "
             "last=max(event.time) by endpoint.name | sort -n | limit 2")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.case = Path(self.tmp.name) / "case"
        proc = subprocess.run([sys.executable, str(hc.POSTMORTEM / "storyline_case.py"), "init", str(self.case),
                               "--org", "Example Org", "--start", "2026-11-13T00:00:00Z", "--end", END,
                               "--unscoped", "--report-type", "hunt"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.sc, _ = hc.postmortem()
        self.root, self.data = hc.load_case(self.case)
        self.start, self.end = self.sc.window(self.data)
        self.plan_path = self.case / "analysis" / "hunt" / "plan_tier1.json"
        self.plan_path.parent.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        self.tmp.cleanup()

    def save(self, items):
        self.plan_path.write_text(json.dumps({"tier": "1", "window": self.data["window"], "items": items}))

    def ingest(self, rows_by_label, errors=None):
        plan = json.loads(self.plan_path.read_text())
        for item in plan["items"]:
            if item["label"] in rows_by_label:
                path = Path(item["inputFile"])
                path.parent.mkdir(parents=True, exist_ok=True)
                rows = rows_by_label[item["label"]]
                path.write_text(json.dumps({"rows": rows, "matchCount": len(rows), "startTime":
                                            item["arguments"]["startTime"], "endTime": item["arguments"]["endTime"]}))
        args = ["ingest", "--case-dir", self.case, "--plan", self.plan_path]
        if errors:
            err = Path(self.tmp.name) / "ingest_errors.json"
            err.write_text(json.dumps(errors))
            args += ["--errors", err]
        proc = run("hunt_eval.py", *args)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return hc.logical_results(self.root, plan["items"], hc.latest_evidence(self.root))

    @staticmethod
    def row(host, n, first, last):
        return {"endpoint.name": host, "n": n, "first": first, "last": last}

    def test_long_window_runs_as_day_slices_and_recombines_exactly(self):
        items = hc.plan_items(self.sc, self.root, self.data, None, "longwin", self.QUERY, self.start, self.end,
                              "test", 200)
        self.assertEqual(len(items), 2, "27 days is two calls of at most 15 one-day slices")
        for item in items:
            args = item["arguments"]
            hours = (hc.parse_iso(args["endTime"]) - hc.parse_iso(args["startTime"])).total_seconds() / 3600
            self.assertLessEqual(args["slices"], hc.MAX_SLICES)
            self.assertLessEqual(hours / args["slices"], hc.SLICE_HOURS, "no slice is stretched past a day")
            self.assertNotIn("limit", args["query"], "the limit moves after the merge")
            self.assertTrue(args["query"].endswith("| sort -n"))
            self.assertGreaterEqual(args["maxRows"], hc.PART_ROW_CAP)
            self.assertEqual(item["post"], {"sort": "sort -n", "limit": 2})
        self.save(items)
        # b is first over the whole window but never in the top 2 of either part on its own.
        results = self.ingest({
            items[0]["label"]: [self.row("a", 10, 5, 9), self.row("c", 9, 6, 7), self.row("b", 8, 3, 4)],
            items[1]["label"]: [self.row("d", 11, 50, 60), self.row("e", 9, 40, 41), self.row("b", 8, 20, 30)]})
        self.assertEqual(len(results), 1)
        lead, rows, record, parts = results[0]
        self.assertEqual([(r["endpoint.name"], r["n"]) for r in rows], [("b", 16), ("d", 11)])
        self.assertEqual((rows[0]["first"], rows[0]["last"]), (3, 30))
        self.assertEqual(lead["label"], items[0]["partOf"])
        self.assertEqual((lead["arguments"]["startTime"], lead["arguments"]["endTime"]),
                         (self.sc.iso(self.start), self.sc.iso(self.end)))
        self.assertNotIn(record["status"], ("ERROR", "PARTIAL"))
        self.assertEqual(len(parts), 2)

    def test_resplit_heals_a_timeout_and_keeps_the_answer(self):
        end = self.start + hc.timedelta(days=4)
        items = hc.plan_items(self.sc, self.root, self.data, None, "heal", self.QUERY, self.start, end, "test", 200)
        self.assertEqual(len(items), 1)
        self.save(items)
        label = items[0]["label"]
        errors = Path(self.tmp.name) / "errors.json"
        errors.write_text(json.dumps({label: "LRQ query did not complete: timed out after 300 s"}))
        proc = run("hunt_compile.py", "resplit", "--case-dir", self.case, "--plan", self.plan_path, "--errors", errors)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        parts = json.loads(self.plan_path.read_text())["items"]
        self.assertEqual(len(parts), 4)
        for part in parts:
            self.assertEqual(part["partOf"], label)
            self.assertNotIn("limit", part["arguments"]["query"])
            self.assertEqual(part["post"]["limit"], 2)
            self.assertIn("merge", part["arguments"], "a one-day part still runs as merged slices")
            self.assertLessEqual(part["arguments"]["slices"], hc.MAX_SLICES)
        results = self.ingest({
            parts[0]["label"]: [self.row("a", 5, 1, 2)], parts[1]["label"]: [self.row("a", 5, 3, 4)],
            parts[2]["label"]: [self.row("b", 9, 5, 6)], parts[3]["label"]: [self.row("c", 1, 7, 8)]})
        lead, rows, record, _ = results[0]
        self.assertEqual(lead["label"], label)
        self.assertEqual([(r["endpoint.name"], r["n"]) for r in rows], [("a", 10), ("b", 9)])
        self.assertEqual((rows[0]["first"], rows[0]["last"]), (1, 4))

        # A part that fails again is split again and stays part of the same query.
        errors.write_text(json.dumps({parts[1]["label"]: "HTTP 503 Service Unavailable"}))
        self.assertEqual(run("hunt_compile.py", "resplit", "--case-dir", self.case, "--plan", self.plan_path,
                             "--errors", errors).returncode, 0)
        again = json.loads(self.plan_path.read_text())["items"]
        self.assertEqual(len(again), 7)
        self.assertEqual({p["partOf"] for p in again}, {label})

    def test_a_failed_part_makes_the_result_partial(self):
        items = hc.plan_items(self.sc, self.root, self.data, None, "partial", self.QUERY, self.start, self.end,
                              "test", 200)
        self.save(items)
        results = self.ingest({items[0]["label"]: [self.row("a", 3, 1, 2)]},
                              errors={items[1]["label"]: "timed out"})
        _, rows, record, _ = results[0]
        self.assertEqual(record["status"], "PARTIAL", "an undercount is never reported as a full result")
        self.assertEqual([(r["endpoint.name"], r["n"]) for r in rows], [("a", 3)])
        # The run cannot be called finished while a failure can still be healed, and resplit reads the
        # failure from the case's query log without an errors file.
        plan = json.loads(self.plan_path.read_text())
        self.assertEqual(hc.healable(self.root, plan), [items[1]["label"]])
        check = run("hunt_report.py", "check", "--case-dir", self.case)
        self.assertIn("can still be split: run hunt_compile.py resplit", check.stdout)
        self.assertEqual(run("hunt_compile.py", "resplit", "--case-dir", self.case, "--plan",
                             self.plan_path).returncode, 0)
        healed = json.loads(self.plan_path.read_text())["items"]
        self.assertEqual(len(healed), 5)
        self.assertEqual(hc.healable(self.root, json.loads(self.plan_path.read_text())), [])

    def test_resplit_refuses_what_it_cannot_heal_exactly(self):
        for text, expected in [("timed out after 300 s", True), ("HTTP 429 Too Many Requests", True),
                               ("HTTP 500", True), ("HTTP 400: Unknown field foo", False),
                               ("s1-secops-mcp is in read-only mode (S1_READ_ONLY)", False),
                               ("Slice 11 of 13: LRQ poll failed (404): {} (after one relaunch)", True),
                               ("HTTP 404: no such endpoint", False)]:
            self.assertEqual(hc.retryable(text), expected, text)
        end = self.start + hc.timedelta(days=3)
        distinct = ("dataSource.name = 'SentinelOne' and tag != 'logVolume' "
                    "| group hosts=estimate_distinct(endpoint.name) by event.type")
        rows_query = ("dataSource.name = 'SentinelOne' and tag != 'logVolume' | columns event.time, endpoint.name "
                      "| sort -event.time | limit 50")
        tiny = hc.plan_items(self.sc, self.root, self.data, None, "tiny", self.QUERY, self.start,
                             self.start + hc.timedelta(minutes=90), "test", 200)
        items = (hc.plan_items(self.sc, self.root, self.data, None, "distinct", distinct, self.start, end, "t", 200)
                 + hc.plan_items(self.sc, self.root, self.data, None, "rows", rows_query, self.start, end, "t", 50)
                 + tiny)
        errors = {i["label"]: "timed out" for i in items}
        errors["permanent"] = "HTTP 400"
        plan, replaced, stuck = hc.resplit(self.root, {"items": items}, errors, 4)
        self.assertEqual(replaced, [items[1]["label"]], "row queries split exactly: concatenate, re-sort, re-limit")
        self.assertEqual({label for label, _ in stuck}, {items[0]["label"], items[2]["label"]})
        rows_parts = [i for i in plan["items"] if i.get("partOf") == items[1]["label"]]
        self.assertEqual(len(rows_parts), 4)
        self.assertTrue(all(p["combine"] == "rows" and p["arguments"]["query"] == rows_query for p in rows_parts))

    def test_an_unrecognised_error_is_split_once_then_reported(self):
        self.assertEqual(hc.error_class("socket closed by peer: ECONNABORTED"), "once")
        self.assertEqual(hc.error_class("timed out after 300 s"), "retry")
        self.assertEqual(hc.error_class("HTTP 400: Unknown field foo"), "never")
        self.assertEqual(hc.error_class(""), "never")
        self.assertEqual(hc.error_class(None), "never")
        end = self.start + hc.timedelta(days=4)
        items = hc.plan_items(self.sc, self.root, self.data, None, "odd", self.QUERY, self.start, end, "t", 200)
        odd = "socket closed by peer: ECONNABORTED"
        plan, replaced, stuck = hc.resplit(self.root, {"items": items}, {items[0]["label"]: odd}, 4)
        self.assertEqual((replaced, stuck), ([items[0]["label"]], []))
        parts = [i for i in plan["items"] if i.get("partOf")]
        self.assertTrue(parts and all(p.get("retriedUnknown") for p in parts))
        # The same unknown error on a part is reported, not split again.
        plan2, replaced2, stuck2 = hc.resplit(self.root, plan, {parts[0]["label"]: odd}, 4)
        self.assertEqual(replaced2, [])
        self.assertEqual([label for label, _ in stuck2], [parts[0]["label"]])
        self.assertIn("ECONNABORTED", stuck2[0][1])
        # A timeout on such a part is still healed as usual.
        _, replaced3, _ = hc.resplit(self.root, plan, {parts[0]["label"]: "timed out"}, 4)
        self.assertEqual(replaced3, [parts[0]["label"]])


    def test_a_short_group_query_still_splits(self):
        end = self.start + hc.timedelta(hours=24)
        items = hc.plan_items(self.sc, self.root, self.data, None, "day", self.QUERY, self.start, end, "t", 200)
        self.assertNotIn("merge", items[0]["arguments"], "a one-day window runs as one query")
        plan, replaced, stuck = hc.resplit(self.root, {"items": items}, {items[0]["label"]: "timed out"}, 4,
                                           max_slices=1)
        self.assertEqual((replaced, stuck), ([items[0]["label"]], []))
        parts = [i for i in plan["items"] if i.get("partOf")]
        self.assertEqual(len(parts), 4)
        self.assertTrue(all(p["combine"] == "merge" and p["arguments"]["slices"] == 1 for p in parts))
        self.assertTrue(all(p["merge"]["sum"] == ["n"] for p in parts))

    def test_resplit_marks_recorded_items_and_ingest_counts_them(self):
        end = self.start + hc.timedelta(days=4)
        a = hc.plan_items(self.sc, self.root, self.data, None, "done", self.QUERY, self.start, end, "t", 200)
        b = hc.plan_items(self.sc, self.root, self.data, None, "fails", self.QUERY, self.start, end, "t", 200)
        self.save(a + b)
        self.ingest({a[0]["label"]: [self.row("a", 1, 1, 2)]}, errors={b[0]["label"]: "timed out"})
        self.assertEqual(run("hunt_compile.py", "resplit", "--case-dir", self.case, "--plan",
                             self.plan_path).returncode, 0)
        plan = json.loads(self.plan_path.read_text())
        kept = next(i for i in plan["items"] if i["label"] == a[0]["label"])
        self.assertTrue(kept.get("inputReady"), "a recorded item is not run again")
        self.assertFalse(any(i.get("inputReady") for i in plan["items"] if i.get("partOf") == b[0]["label"]))
        proc = run("hunt_eval.py", "ingest", "--case-dir", self.case, "--plan", self.plan_path)
        self.assertIn("already recorded 1", proc.stdout)
        self.assertIn("not yet run 4", proc.stdout)

    def test_partial_results_are_counted_and_must_be_disclosed(self):
        items = hc.plan_items(self.sc, self.root, self.data, None, "grp", self.QUERY, self.start,
                              self.start + hc.timedelta(hours=12), "t", 200)
        self.save(items)
        path = Path(items[0]["inputFile"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"rows": [self.row("a", 1, 1, 2)], "omittedEvents": 12,
                                    "startTime": items[0]["arguments"]["startTime"],
                                    "endTime": items[0]["arguments"]["endTime"]}))
        self.assertEqual(run("hunt_eval.py", "ingest", "--case-dir", self.case, "--plan", self.plan_path).returncode, 0)
        plan = json.loads(self.plan_path.read_text())
        plan.update({"tier": "1"})
        for item in plan["items"]:
            item.update({"hunt": "h", "leg": "main", "source": "SentinelOne", "keys": {"host": "endpoint.name"},
                         "sums": {}, "bucket": None, "shape": {"kind": "match"}, "severity": "low",
                         "technique": "T1", "tactic": "TA0001"})
        self.plan_path.write_text(json.dumps(plan))
        proc = run("hunt_eval.py", "evaluate", "--case-dir", self.case, "--plan", self.plan_path)
        self.assertIn("1 partial", proc.stdout + proc.stderr)
        hits = json.loads((self.case / "analysis/hunt/hits_tier1.json").read_text())
        self.assertEqual(len(hits["coverage"]["partial"]), 1)
        body = self.case / "report/src/body.md"
        body.parent.mkdir(parents=True, exist_ok=True)
        body.write_text("Findings.\n")
        check = run("hunt_report.py", "check", "--case-dir", self.case)
        self.assertIn("came back PARTIAL", check.stdout)
        body.write_text("Findings. One result is partial: the engine omitted events.\n")
        self.assertNotIn("came back PARTIAL", run("hunt_report.py", "check", "--case-dir", self.case).stdout)

    def test_inline_items_carry_no_output_file(self):
        end = self.start + hc.timedelta(days=20)
        items = hc.plan_items(self.sc, self.root, self.data, None, "inl", self.QUERY, self.start, end, "t", 200,
                              mcp_dir=hc.INLINE)
        self.assertEqual(len(items), 2)
        for item in items:
            self.assertTrue(item["inline"])
            self.assertNotIn("outputFile", item["arguments"])
            self.assertNotIn("previewRows", item["arguments"])
            self.assertEqual(item["arguments"]["maxRows"], hc.INLINE_PART_ROW_CAP)
            self.assertTrue(item["inputFile"])
        plan, replaced, _ = hc.resplit(self.root, {"inline": True, "items": items},
                                       {items[0]["label"]: "timed out"}, 4)
        self.assertEqual(replaced, [items[0]["label"]])
        self.assertTrue(all("outputFile" not in i["arguments"] for i in plan["items"]), "resplit keeps inline")

    def test_a_second_writer_on_the_same_case_is_refused(self):
        with hc.run_lock(self.root, "evaluate"):
            with self.assertRaises(SystemExit) as refused:
                with hc.run_lock(self.root, "resplit"):
                    self.fail("a second writer got the lock")
            self.assertIn(f"pid {hc.os.getpid()}, evaluate", str(refused.exception))
        self.assertEqual((self.root / "analysis/hunt/.run.lock").stat().st_mode & 0o777, 0o600)
        with hc.run_lock(self.root, "resplit"):
            pass  # released when the first run ends

if __name__ == "__main__":
    unittest.main()
