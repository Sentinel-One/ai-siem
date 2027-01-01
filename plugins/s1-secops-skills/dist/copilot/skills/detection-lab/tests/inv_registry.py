"""A small synthetic capability registry for the investigation-aware selector tests. Every variant is invented: no real query text, host,
person or tenant value. It has the shape dl_capmap.py registry writes (only the keys the selector reads), and it covers every behaviour in
assets/investigation-types.json except mail forwarding, which is left out on purpose so a coverage gap is exercised."""
from __future__ import annotations


def v(vid, intent_hint, queries=3, source=None, actions=(), sens=(), shape="DETAIL", bound=True, fields=("actor.email",), decision="NOT_REVIEWED", cohesion="COHESIVE",
      kinds=("INVESTIGATIVE",), cost="LOW", params=("actor", "time_range"), presets=None):
    n = vid.split("#")[1]
    impl = [{"canonicalId": f"Q-{n}{i:02d}", "role": "REPRESENTATIVE" if i == 0 else "PRESET", "presetKey": f"p{i}", "primary": "INVESTIGATION_LIBRARY", "validation": "DETERMINISTIC_CLASSIFICATION"} for i in range(queries)]
    return {"variantId": vid, "name": None, "queryCount": queries, "cohesion": cohesion, "presetCount": presets or queries,
            "signature": {"source": source or {}, "actions": list(actions), "shape": shape, "groupBy": [], "sensitivity": list(sens)}, "representative": impl[0]["canonicalId"], "implementations": impl,
            "parameters": list(params), "requiredFields": list(fields), "fieldVerification": "NO_SCHEMA_EVIDENCE", "cost": cost, "requiresSubject": bound, "kinds": list(kinds),
            "alertingGuard": "INVESTIGATION_CONTEXT_ONLY", "review": {"decision": decision, "level": "ENGINEERING_REVIEWED" if decision != "NOT_REVIEWED" else "INFERRED", "note": None, "confidence": None}}


def cap(cid, intent, family, variants, feeds=(), live="LIVE", monitors=None):
    return {"capabilityId": cid, "name": cid, "family": family, "intent": intent, "sourceResolved": family not in ("unknown", "Other"), "queryCount": sum(x["queryCount"] for x in variants),
            "requiredTelemetry": {"feeds": list(feeds), "liveness": {f: live for f in feeds}}, "dependencies": [], "sourceFreshness": None,
            "existingCoverage": {"monitorsFromModules": [], "monitorLeadsFromQueries": monitors or {}}, "variants": variants}


def gws(x):
    return {"serverhost": ["google_workspace"]} if x is None else x


def registry() -> dict:
    G = {"serverhost": ["google_workspace"]}
    caps = [
        cap("google-workspace.file_download", "file_download", "Google Workspace", [
            v("google-workspace.file_download#a0000001", "", 5, G, ("download", "copy"), ("highly confidential",)),
            v("google-workspace.file_download#a0000002", "", 4, G, ("download", "copy"), ("confidential",)),
            v("google-workspace.file_download#a0000003", "", 6, G, ("download", "copy")),
            v("google-workspace.file_download#a0000004", "", 3, G, ("download",), bound=False, fields=()),                      # org-wide listing
            v("google-workspace.file_download#a0000005", "", 2, G, ("download",), bound=False, fields=("actor.email",)),        # filterable
            v("google-workspace.file_download#a0000006", "", 2, G, ("export",)),                                                 # another action
            v("google-workspace.file_download#a0000007", "", 2, {"serverhost": ["google_workspace", "okta", "zia", "slack", "box"]}),  # broad
            v("google-workspace.file_download#a0000008", "", 2, G, ("download",), decision="NEEDS_SPLIT"),
            v("google-workspace.file_download#a0000009", "", 2, G, ("download",), cohesion="HETEROGENEOUS"),
            v("google-workspace.file_download#a000000a", "", 2, G, ("download",), shape="TIMESERIES", kinds=("OPERATIONAL",)),
        ], ("google_workspace",), monitors={"example_gw_mobile_sensitive_retrieval": 4}),
        cap("google-workspace.file_share_external", "file_share_external", "Google Workspace", [v("google-workspace.file_share_external#b0000001", "", 4, G, ("share", "change_document_visibility"))], ("google_workspace",)),
        cap("google-workspace.data_classification", "data_classification", "Google Workspace", [v("google-workspace.data_classification#c0000001", "", 3, G, ("label_field_changed",), ("field:label",))], ("google_workspace",)),
        cap("slack.file_download", "file_download", "Slack", [v("slack.file_download#d0000001", "", 4, {"serverhost": ["slack"]}, ("file_downloaded",)),
                                                              v("slack.file_download#d0000002", "", 3, {"serverhost": ["slack"]}, ("file_downloaded", "file_shared"))], ("slack",)),
        cap("salesforce.saas_export", "saas_export", "Salesforce", [v("salesforce.saas_export#e0000001", "", 3, {"serverhost": ["salesforce_event"]}, ("report export",), cost="MEDIUM")], ("salesforce_event",)),
        cap("github.code_access", "code_access", "GitHub", [v("github.code_access#f0000001", "", 3, {"serverhost": ["github_s3"]}, ("git.clone", "git.fetch")),
                                                            v("github.code_access#f0000002", "", 2, {"serverhost": ["github_org_auth"]}, ("oauth", "token"))], ("github_s3", "github_org_auth")),
        cap("zscaler-zia-zpa.file_upload", "file_upload", "Zscaler ZIA/ZPA", [v("zscaler-zia-zpa.file_upload#10000001", "", 6, {"serverhost": ["zia"]}, cost="MEDIUM")], ("zia",)),
        cap("zscaler-zia-zpa.web_activity", "web_activity", "Zscaler ZIA/ZPA", [v("zscaler-zia-zpa.web_activity#10000002", "", 5, {"serverhost": ["zia"]}, cost="MEDIUM")], ("zia",)),
        cap("sentinelone-edr-console.endpoint_file", "endpoint_file", "SentinelOne EDR/Console", [v("sentinelone-edr-console.endpoint_file#20000001", "", 8, {"edr_fields": ["sentinelone"]}, ("file creation", "file modification"), params=("endpoint", "time_range"), fields=("endpoint.name", "tgt.file.path"))]),
        cap("sentinelone-edr-console.endpoint_process", "endpoint_process", "SentinelOne EDR/Console", [v("sentinelone-edr-console.endpoint_process#20000002", "", 12, {"edr_fields": ["sentinelone"]}, ("process creation",), params=("endpoint", "time_range"), fields=("endpoint.name", "src.process.cmdline"), presets=10)]),
        cap("sentinelone-edr-console.removable_media", "removable_media", "SentinelOne EDR/Console", [v("sentinelone-edr-console.removable_media#20000003", "", 3, {"edr_fields": ["sentinelone"]}, params=("endpoint", "time_range"), fields=("endpoint.name",))]),
        cap("sentinelone-edr-console.network_conn", "network_conn", "SentinelOne EDR/Console", [v("sentinelone-edr-console.network_conn#20000004", "", 3, {"edr_fields": ["sentinelone"]}, ("ip connect",), params=("endpoint", "time_range"), fields=("endpoint.name",))]),
        cap("okta.auth_login", "auth_login", "Okta", [v("okta.auth_login#30000001", "", 3, {"serverhost": ["okta"]}, ("user.session.start",))], ("okta",)),
        cap("okta.location_travel", "location_travel", "Okta", [v("okta.location_travel#30000002", "", 3, {"serverhost": ["okta"]}, ("user.session.start",))], ("okta",)),
        cap("okta.mfa_credential", "mfa_credential", "Okta", [v("okta.mfa_credential#30000003", "", 2, {"serverhost": ["okta"]}, ("user.mfa.factor.activate",))], ("okta",)),
        cap("okta.privilege_admin", "privilege_admin", "Okta", [v("okta.privilege_admin#30000004", "", 2, {"serverhost": ["okta"]}, ("user.account.privilege.grant",))], ("okta",)),
        cap("hr-business-context.hr_context", "hr_context", "HR/Business context", [v("hr-business-context.hr_context#40000001", "", 2, {"serverhost": ["workday"]}, decision="INTERCHANGEABLE_BY_PARAMETER", params=("employee_id_or_email",), bound=False, fields=())], ("workday",)),
        cap("other.unclassified", "file_download", "Other", [v("other.unclassified#50000001", "", 5)]),
    ]
    return {"schema": "dl-capability-registry/1", "capabilities": caps}
