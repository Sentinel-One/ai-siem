#!/usr/bin/env python3
"""Plan and score the end-to-end proof that a detection raises a real UAM alert.

  dl_prove_plan.py plan      spec.json --tag TAG --account ID [--site ID] [--asset-offset N]
  dl_prove_plan.py preflight spec.json --rules rules.json [--platform-rules platform_rules.json]
                             [--inventory inventory.json] [--seed seed.json] [--identities identities.json] [--site ID]
  dl_prove_plan.py score     evidence.json

`plan` prints the ordered s1-secops-mcp calls the agent makes (it never calls
a tenant itself). `score` reads the evidence the agent collected and returns
the four alert checks plus the leak check.

Why the plan looks the way it does (each step was a failure once):
  * a query proof is not an alert proof: query proofs passed while real-time
    rules stayed silent, so the run ends on a UAM alert id or it fails;
  * a create lands as Draft, so the rule is enabled explicitly and read back;
  * events rules have no backfill: only events that arrive after the rule is
    Active can fire it, so events are re-sent every 10 minutes;
  * a resend must never put two copies of a case inside one counting window:
    a scheduled rule counts every row in its lookback and a correlation rule
    judges the legs' sequence, so a resent "5 events, threshold 6" negative
    becomes 10 and fires, and a resent wrong-order pair (B, A) becomes B, A, B, A,
    which holds A then B. Those types resend only after the previous copy has
    left the window (resend_seconds);
  * HEC indexing takes from seconds to minutes, so the wait polls the exact
    count rather than sleeping a guessed interval;
  * a Log Write Key minted for an account lands events with no site.id, and a
    site-scoped events rule alerts only on events that carry site.id: a
    site-scoped plan seeds with --site, which stamps it on every event;
  * the first delete of an Activating rule can leave it disabled rather than
    gone, so cleanup reads back and deletes again, resending only the ids that
    are still listed (an id that is already gone makes the delete 400);
  * a scheduled rule can take up to an hour to leave Activating, so its
    negatives go in once before Active and stay inside the lookback;
  * alerts on simulated events carry no event fields, so the proof is staged:
    negatives alone for a quiet period, then positives, and every alert must be
    newer than the positives' send (A3 by time);
  * the events are simulated: the score says so, and a proof on simulated
    events is reported as such, never as real telemetry.

evidence.json shape:
  {"tag": ..., "ruleId": ..., "ruleActiveAt": "<iso>",
   "ingested": n, "indexed": n, "eventsPerSend": n,
   "sends": n,                # all sends: the alert bound scales with it
   "sendsAtIndexCheck": n,    # sends made before the index count was read
   "baselineEvents": n,       # First Seen baseline events, sent once before the rule exists
   "sendsByPhase": {"negatives": n, "positives": n},              # staged proof: sends per phase
   "eventsByPhase": {...}, "sendsByPhaseAtIndexCheck": {...},     # index check per phase
   "staging": {"negativesIndexedAt": "<iso>", "positivesSentAt": "<iso>", "quietSeconds": n},
   "runIntervalMinutes": n,   # scheduled: the quiet period is two runs
   "queryProof": {"positiveRows": n, "negativeRows": n},
   "alerts": [<uam_list_alerts / uam_get_alert objects, each with "streamRecords": [<alert stream rows>]>],
   "lateAlerts": [...],       # scheduled: alerts recounted after the late pass and cleanup
   "expect": {"positivePrincipals": [...], "negativePrincipals": [...]},
   "expectDevice": bool, "caseAssets": {"positive:<label>": {"name", "agentId", "assetId", "agentUuid"}},   # from dl_seed --assets
   "contextColumns": [...], "queryProof": {..., "positiveRowsSample": [<rule body rows on the tag>]},
   "otherAlerts": [<alert stream rows from other rules in the run window>],
   "placeholders": {"before": n, "after": n},
   "cleanup": {"deleted": bool, "remaining": n, "parserRemoved": bool},
   "scope": {"accountId": ..., "siteId": ...}}  # plan.evidence: where the proof ran (the packet shows it)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import (FIELD_GATE_OVERRIDE, HOST_ANCHOR, PROOF_SLOW_INTERVAL, anchor_value, check_tag, emit, field_gate, load_json, rule_prefix,  # noqa: E402
                       proof_schedule)

BUDGET_MIN = 60                 # await_alert: minutes after Active
# Enable to Active, longest wait per type (measured 2026-12-09: events 9.8 to 9.9 min, correlation 1.6 to 7.8, First Seen
# 10.97 and 10.99, scheduled 14.6 to 60), with headroom
ACTIVE_MAX_MIN = {"scheduled": 60, "uebafirstseen": 30, "events": 20, "correlation": 20}
RESEND_MIN = 10
ALERT_POLL_MIN = 1
ACTIVE_POLL_S = 15
COUNT_POLL_S = 10               # indexed-count waits
SPACING_S = 15
# Staged proof: how long only the negative twins sit in front of an Active rule before the positives go in.
QUIET_REALTIME_S = 180          # real-time alerts land in seconds (measured: first_seen inside the HEC call)
FIRSTSEEN_HOLD_S = 120          # a First Seen event sent 52 s after Active did not alert; the same event later did (measured)
QUIET_SCHEDULED_RUNS = 2        # scheduled runs that must see the negatives and stay silent
# A score whose evidence does not record runIntervalMinutes judges the quiet period against the longer proof interval.
PROOF_INTERVAL_DEFAULT = PROOF_SLOW_INTERVAL
ALERT_LAND_MIN = 8              # a scheduled alert lands in the alert stream up to about 8 min after its detectedAt (measured)
PARSER_ACTIVATE_MIN = 5         # a saved parser applies to new events after about 3 to 5 min
ID_TYPES_NEED_VALUE = ("hostname", "object_sid", "object_guid", "distinguished_name", "user_principal_name", "cloud_resource_id")
INVENTORY_FIELD = {"hostname": "hostname"}   # identifierType -> asset_inventory_search field, where one is known


def quiet_seconds(rtype: str | None, interval_min: int | None = None) -> int:
    """Two scheduled runs at the proof interval (dl_common.proof_schedule), else the real-time quiet period."""
    if rtype == "scheduled":
        return QUIET_SCHEDULED_RUNS * int(interval_min or PROOF_INTERVAL_DEFAULT) * 60
    return QUIET_REALTIME_S


def proof_interval(spec: dict) -> int:
    return proof_schedule(spec)["runIntervalMinutes"]


def resend_seconds(spec: dict) -> int:
    """How long after a send the same cases may be sent again.

    Events and First Seen rules judge each event on its own, so a fresh copy
    every RESEND_MIN minutes only gives a late-activating rule something to see.
    Scheduled and correlation rules judge a window: a copy sent while the last
    one is still inside it changes the counts or the order the rule sees, and
    can turn a negative into a positive. They wait out the whole window.
    """
    rtype = spec.get("type")
    if rtype == "scheduled":
        return proof_schedule(spec)["lookbackWindowMinutes"] * 60
    if rtype == "correlation":
        return int((spec.get("correlation") or {}).get("windowMinutes", 60)) * 60
    return RESEND_MIN * 60


def late_pass_seconds(spec: dict) -> int:
    """Scheduled rules raise further alerts on later runs, and each lands about ALERT_LAND_MIN after detection."""
    return (2 * proof_interval(spec) + ALERT_LAND_MIN) * 60


def seed_command(tag: str, asset_offset: int = 0, account: str | None = None, allow_unknown: bool = False,
                 site: str | None = None) -> str:
    """The one seed command of a run: the first seed and every resend use it unchanged, so a resend keeps each case on the
    same real endpoint (a resend on synthetic hosts turns a First Seen already-seen negative into a new value).
    --site stamps site.id on every event (a site-scoped rule alerts only on events that carry it).
    --allow-unknown is added only when asked for: it accepts offline checks the evaluator cannot decide."""
    return (f"dl_seed.py spec.json --tag {tag} --assets assets.json --agents agents.json"
            + (f" --account {account}" if account else "")
            + (f" --site {site}" if site else "")
            + (f" --asset-offset {int(asset_offset)}" if asset_offset else "")
            + (" --allow-unknown" if allow_unknown else ""))


def budget_minutes(steps: list[dict]) -> int:
    """Upper bound for one run: every step's poll limit plus every hold, in plan order."""
    total = 0.0
    for st in steps:
        total += float((st.get("poll") or {}).get("maxMinutes") or 0)
        total += float((st.get("hold") or {}).get("seconds") or 0) / 60
    return int(-(-total // 1))


def rule_lookback_minutes(spec: dict) -> int:
    """How far back one evaluation of the proof rule reads: the scheduled proof lookback (dl_common.proof_schedule, the
    value the proof build sets), the correlation window, else 0 (events and First Seen judge each event as it arrives)."""
    rtype = spec.get("type")
    if rtype == "scheduled":
        return proof_schedule(spec)["lookbackWindowMinutes"]
    if rtype == "correlation":
        return int((spec.get("correlation") or {}).get("windowMinutes", 60))
    return 0


def window_hours(spec: dict) -> int:
    """Query window for the tag count and query-proof steps: the oldest seeded event (the largest _offsetSeconds of any
    case, a baseline event an hour before the live ones) plus the rule's lookback, plus an hour for the run itself.
    A fixed 2 h window cannot see a case seeded further back."""
    test = spec.get("test") or {}
    oldest = 0
    for key in ("positives", "negatives"):
        for case in test.get(key) or []:
            for e in case.get("events") or []:
                off = abs(int(e.get("_offsetSeconds", 0) or 0))
                if e.get("_phase") == "baseline":
                    off += 3600
                oldest = max(oldest, off)
    return max(2, -(-(oldest + rule_lookback_minutes(spec) * 60) // 3600) + 1)


def maps_upn(spec: dict) -> bool:
    return any(e.get("identifierType") == "user_principal_name" for e in spec.get("entities") or [])


def gate_fields(spec: dict, allow_unverified: bool, blockers: list, warnings: list) -> dict:
    """The discovery gate: every field the rule reads was discovered on the tenant and holds data. Returns the
    evidence record {"status", "origin", "overridden"}."""
    g = field_gate(spec)
    for x in g["findings"]:
        msg = f"{x['rule']}: {x['message']}" + (f" Fix: {x['fix']}" if x.get("fix") else "")
        (warnings if x["severity"] != "error" or allow_unverified else blockers).append(msg)
    fc = spec.get("fieldCheck") or {}
    return {"status": g["status"], "origin": (fc.get("provenance") or {}).get("origin"),
            "checkedAt": fc.get("checkedAt"), "overridden": bool(allow_unverified and not g["ok"])}


def plan(spec: dict, tag: str, account: str, site: str | None = None, asset_offset: int = 0,
         allow_unknown: bool = False, allow_unverified_fields: bool = False) -> dict:
    check_tag(tag)
    rtype = spec.get("type")
    seed_cmd = seed_command(tag, asset_offset, account, allow_unknown, site)
    sched = proof_schedule(spec) if rtype == "scheduled" else None
    blockers, warnings = [], []
    field_ev = gate_fields(spec, allow_unverified_fields, blockers, warnings)
    if site is not None and not str(site).strip():
        blockers.append("the plan is site-scoped but names no site id: the seed cannot stamp site.id, so a site-scoped rule "
                        "would never see the events. Give --site <site id>, or plan at account scope")
    elif site and rtype != "events":
        warnings.append(f"site scope is measured for events rules only: whether a site-scoped {rtype} rule alerts on "
                        "site.id-stamped events is unmeasured, and this proof measures it")
    alert_scope = {"scopeIds": [account], "scopeType": "ACCOUNT"}  # a multi-account token lists every account without it
    rules = "/web/api/v2.1/cloud-detection/rules"
    ordered = rtype == "correlation"
    quiet_s = quiet_seconds(rtype, sched["runIntervalMinutes"] if sched else None)
    resend_s = resend_seconds(spec)
    windowed = rtype in ("scheduled", "correlation")
    hours = window_hours(spec)
    lookback = rule_lookback_minutes(spec)
    steps = [
        {"step": "account_guard", "tool": "s1_api_get", "args": {"path": f"/web/api/v2.1/accounts/{account}"},
         "pass": "Response names the account the user approved for writes. Stop on any mismatch."},
        {"step": "preflight_rules", "tool": "s1_api_get",
         "args": {"path": rules, "params": {"isLegacy": False, "accountIds": account, "limit": 1000}},
         "also": {"tool": "s1_api_get", "args": {"path": "/web/api/v2.1/detection-library/platform-rules",
                                                  "params": {"scopeLevel": "account", "scopeId": account, "limit": 1000,
                                                             "severities": "<each of Info, Low, Medium, High, Critical>"}},
                  "page": "one call per severity; a severity with more than 1000 rules takes skip=1000 (the cursor is rejected). "
                          "Save every page into one list as platform_rules.json"},
         "then": {"local": "dl_prove_plan.py preflight spec.json --rules rules.json --platform-rules platform_rules.json "
                           "--inventory inventory.json --seed seed.json" + (" --identities identities.json" if maps_upn(spec) else "")
                           + (f" --site {site}" if site else "")},
         "pass": "Show the user preflight.overlappingRules and preflight.overlappingPlatformRules (each with matchedBy): every "
                 "enabled rule that reads the same source sees the proof events and "
                 "can alert on them. Fix every preflight.blockers item before create (an identifier the entity mapping needs is "
                 "not on the case's asset record). Record placeholders.before (asset_inventory_search, name match 'dl-', countOnly)."},
        {"step": "select_assets", "tool": "sdl_get_file", "args": {"path": "/datatables/assetEndpointByIp"},
         "then": {"tool": "asset_inventory_search",
                  "args": {"filters": [{"fieldId": "name", "stringIn": {"values": ["<each chosen device_host>"]}}],
                           "fields": ["id", "name", "hostname", "macAddresses", "agent.uuid", "agent.id"]}},
         "agents": {"tool": "s1_api_get", "args": {"path": "/web/api/v2.1/agents", "params": {"accountIds": account, "limit": 1000}},
                    "save": "agents.json: the seed skips endpoint rows whose agent is not in this account"},
         "identities": ({"tool": "asset_inventory_search",
                         "args": {"surface": "IDENTITY", "first": 1000, "scope": {"scopeType": "ACCOUNT", "scopeIds": [account]}},
                         "save": "identities.json: preflight checks each positive case's user principal name against it (a UPN with "
                                 "no identity asset binds an Unknown Device placeholder)"} if maps_upn(spec) else None),
         "pass": "Save the table as assets.json (one distinct real endpoint per case, internal IPs only) and the inventory rows as "
                 "inventory.json. Proof events go only to a test account: these endpoints are real."},
        {"step": "build", "local": f"dl_payload.py spec.json --account {account} --proof-tag {tag}"
                                   + (f" --site {site}" if site else ""),
         "pass": "ok is true. Use request.body for create.",
         "note": ("The rule is created at the site. The seed stamps site.id on every event (--site in seedCommand): a "
                  "site-scoped events rule alerts only on events that carry it. Enable, read-back and delete keep the "
                  "accountIds filter, which reaches the site rule." if site else
                  "The rule is created at the account: an account Log Write Key lands events with no site.id.")},
        {"step": "seed", "local": seed_cmd,
         "pass": "ok is true: guard empty, no failed checks (the group-key check included). Copy seed.caseAssets, seed.expectDevice "
                 "and seed.expect into the evidence. Every resend runs this same command (seedCommand).",
         "unknownChecks": "When ok is false only because unknownChecks > 0 (a check the offline evaluator cannot decide: a group "
                          "key no event carries, an operator it does not model), read each unknown check. If the design accounts "
                          "for it, re-plan with --allow-unknown so seedCommand carries it for every resend, and record why in "
                          "the packet. Never add it to get past a failed check."},
        {"step": "deploy_enrich_parser", "when": "seed.enrichParser is present", "tool": "sdl_put_file",
         "args": {"path": "<seed.enrichParser.path>", "content": "<seed.enrichParser.content>"},
         "hold": {"seconds": PARSER_ACTIVATE_MIN * 60, "why": "a saved parser applies only to events ingested after it activates"},
         "pass": "Read back with sdl_get_file. Events routed to it go through hec_ingest endpoint raw, parser <seed.enrichParser.name>."},
        {"step": "create", "tool": "s1_api_post", "args": {"path": rules, "body": "<build.request.body>"},
         "pass": "data.id present. Record it for cleanup BEFORE anything else. Never retry a create automatically."},
        {"step": "enable", "tool": "s1_api_put",
         "args": {"path": rules + "/enable", "body": {"filter": {"ids": ["<ruleId>"], "accountIds": [account]}}},
         "pass": "data.affected == 1. Record enabledAt (the time just before the call): alert polls start there, because a rule "
                 "can raise alerts before Active is observed (a scheduled rule's first run can detect while status still reads "
                 "Activating)."},
        {"step": "wait_active", "tool": "s1_api_get",
         "args": {"path": rules, "params": {"isLegacy": False, "ids": "<ruleId>", "accountIds": account}},
         "poll": {"everySeconds": ACTIVE_POLL_S, "maxMinutes": ACTIVE_MAX_MIN.get(rtype or "", 20)},
         "pass": "data[0].status == 'Active'. Record ruleActiveAt. While it stays Activating, read statusReason; "
                 "a scheduled rule can take up to an hour, First Seen and events about 11 minutes."},
        {"step": "ingest_negatives", "tool": "hec_ingest",
         "args": {"endpoint": "event", "logContent": "<each of seed.phases.negatives.batches, in order>" if ordered
                  else "<seed.phases.negatives.logContent>"},
         "spacingSeconds": SPACING_S if ordered else 0,
         "pass": ("code == 0 on every send (HEC can answer 200 on a reject). Negative twins ONLY: the positives wait for the quiet "
                  "period, so any alert before they are sent can only have come from a negative. "
                  + (f"Send the batches oldest first, about {SPACING_S} s apart: an ordered correlation rule needs stage 1 timestamped "
                     "before stage 2 and arriving no later than it, and separate sends keep every case in the order it was written. " if ordered else
                     "Send the set in one call: only correlation needs ordered sends. ")
                  + "Send phases.negatives.parserContent too, if present (hec_ingest endpoint raw, parser <seed.enrichParser.name>). "
                  + "Record sendsByPhase.negatives and eventsByPhase.negatives.")},
        {"step": "wait_indexed", "tool": "powerquery_run",
         "args": {"query": f"dtest_run='{tag}' | group n=count()", "hours": hours, "scope": account},
         "poll": {"everySeconds": COUNT_POLL_S, "maxMinutes": 10},
         "pass": "n == baseline events + negative events x negative sends so far. Record staging.negativesIndexedAt. "
                 "Adaptive: never a fixed sleep."},
        {"step": "quiet", "tool": "uam_list_alerts",
         "args": {"searchText": rule_prefix(tag), "startTime": "<enabledAt>", "first": 50, **alert_scope},
         "hold": {"seconds": quiet_s, "from": "the later of ruleActiveAt and staging.negativesIndexedAt"},
         "pass": f"No {rule_prefix(tag)} alert while only the negatives are present ({quiet_s // 60} min: "
                 + (f"{QUIET_SCHEDULED_RUNS} scheduled runs" if rtype == "scheduled" else "real-time rules alert within seconds")
                 + "). An alert here means a negative twin fired: the proof FAILS. Record staging.quietSeconds."},
        {"step": "ingest_positives", "tool": "hec_ingest",
         "args": {"endpoint": "event", "logContent": "<each of seed.phases.positives.batches, in order>" if ordered
                  else "<seed.phases.positives.logContent>"},
         "spacingSeconds": SPACING_S if ordered else 0,
         "pass": "code == 0. Send phases.positives.parserContent too, if present (endpoint raw, parser <seed.enrichParser.name>). "
                 "Record staging.positivesSentAt (before the call), sendsByPhase.positives and eventsByPhase.positives: "
                 "every proof alert must be newer than positivesSentAt."},
        {"step": "wait_indexed_all", "tool": "powerquery_run",
         "args": {"query": f"dtest_run='{tag}' | group n=count()", "hours": hours, "scope": account},
         "poll": {"everySeconds": COUNT_POLL_S, "maxMinutes": 10},
         "pass": "n == baseline + negatives x negative sends + positives x positive sends. Record sendsByPhaseAtIndexCheck."},
        {"step": "query_proof", "tool": "powerquery_run",
         "args": {"query": f"dtest_run='{tag}' | group n=count() by dl_case", "hours": hours, "scope": account},
         "window": (f"{hours} h: the oldest seeded event plus the rule's lookback ({lookback} min) plus an hour. Run the rule body "
                    "over the rule's own lookback ending now" + (f" ({lookback} min)" if lookback else " (events and First Seen: "
                    "the window that holds the cases)") + ", the window the rule itself reads"),
         "note": "Run the rule body as written for create. A real-time create and PowerQuery read backslashes the same way "
                 "(measured 2026-12-09): a doubled backslash is one backslash, and a single backslash before any character "
                 "other than a backslash or a quote is dropped (\\s reads as s). The query proof and the rule agree, so a "
                 "body with a single-backslash regex class misses here as it misses in the rule.",
         "pass": "Then run the rule body scoped to the tag: positive cases return rows, negative cases return none. Record "
                 "queryProof.positiveRowsSample (up to 5 rows) and contextColumns (spec.context, else the entity columns): C1 checks "
                 "that every context column is present and non-empty on the rows the alert is built from."},
        {"step": "await_alert", "tool": "uam_list_alerts",
         "args": {"searchText": rule_prefix(tag), "startTime": "<enabledAt>", "first": 50, **alert_scope},
         "poll": {"everyMinutes": ALERT_POLL_MIN, "maxMinutes": BUDGET_MIN, "budgetFrom": "ruleActiveAt"},
         "resend": {"everyMinutes": resend_s // 60,
                    "how": f"{seed_cmd} (the seed command exactly: same endpoints and principals, fresh timestamps), "
                           "then hec_ingest both phases, negatives first; count each phase's sends",
                    "never": ("while the previous copy is still inside the rule's window: a second copy changes the counts "
                              "(scheduled) or the arrival order (correlation) and can make a negative fire") if windowed else None}
         if rtype in ("events", "correlation", "uebafirstseen", "scheduled") else None,
         "fallback": {"tool": "powerquery_run", "args": {"query": f"dataSource.name='alert' finding_info.title contains '{rule_prefix(tag)}' "
                                                                  "| columns time, finding_info.uid, finding_info.title", "hours": hours, "scope": account},
                      "when": "the alert list is empty but the rule is Active: a scope or filter mismatch hides alerts from the list"},
         "pass": "At least one alert whose title carries DLTEST-<tag>. Then uam_get_alert on each for the full record."},
        {"step": "alert_records", "tool": "powerquery_run",
         "args": {"query": "dataSource.name='alert' finding_info.analytic.uid='<ruleId>' | columns time, finding_info.uid, "
                           "finding_info.title, finding_info.analytic.uid, resources", "hours": 3, "scope": account},
         "pass": "Attach each row to its alert as streamRecords (finding_info.uid equals the alert's externalId). E1 reads the first "
                 "resource; R1 reads finding_info.analytic.uid. Record ruleId."},
        {"step": "late_pass", "when": "scheduled", "hold": {"seconds": late_pass_seconds(spec), "from": "the first proof alert's detectedAt"},
         "pass": "Keep the rule running for two more runs plus the alert landing time: later runs can raise further alerts."},
        {"step": "cleanup", "finally": True, "tool": "s1_api_delete",
         "args": {"path": rules, "body": {"filter": {"ids": ["<ruleId>"], "accountIds": [account]}}},
         "then": {"tool": "s1_api_get", "args": {"path": rules, "params": {"isLegacy": False, "name__contains": rule_prefix(tag), "accountIds": account}}},
         "parser": {"tool": "sdl_delete_file", "args": {"path": "<seed.enrichParser.path>"}, "when": "the parser was deployed",
                    "then": "sdl_get_file returns notFound: record cleanup.parserRemoved"},
         "pass": "Read-back totalItems == 0. If not, resend the delete with only the ids still listed (an id already gone "
                 "makes the call 400) and re-read. Runs even when an earlier step failed."},
        {"step": "recount", "when": "scheduled", "tool": "powerquery_run",
         "args": {"query": "dataSource.name='alert' finding_info.analytic.uid='<ruleId>' | columns time, finding_info.uid, "
                           "finding_info.title, finding_info.analytic.uid, resources", "hours": 3, "scope": account},
         "pass": "Record every row as lateAlerts: the score counts the alerts that landed after the first one too."},
        {"step": "post_run", "tool": "powerquery_run",
         "args": {"query": "dataSource.name='alert' !(finding_info.title contains 'DLTEST-') | columns time, finding_info.uid, "
                           "finding_info.title, finding_info.analytic.uid, resources", "startTime": "<enabledAt>", "scope": account},
         "then": {"tool": "asset_inventory_search", "args": {"filters": [{"fieldId": "name", "match": {"values": ["dl-"]}}], "countOnly": True}},
         "pass": "Record the rows as otherAlerts and the count as placeholders.after. The score reports collateral alerts (other "
                 "rules that alerted on a case's endpoint or principal) and new placeholders. Ask the user before resolving "
                 "proof and collateral alerts; on yes: uam_add_note naming the tag, then uam_set_status RESOLVED, then re-read."},
        {"step": "score", "local": "dl_prove_plan.py score evidence.json", "pass": "verdict == 'PROVEN'"},
    ]
    if rtype == "scheduled":
        # negatives go in once before Active so the quiet period starts at Active; never resent inside the lookback
        ing = next(i for i, s in enumerate(steps) if s["step"] == "ingest_negatives")
        wa = next(i for i, s in enumerate(steps) if s["step"] == "wait_active")
        steps[ing] = dict(steps[ing], refresh=(
            f"If the rule is still Activating {lookback} min (the proof lookback) after this send, send the negatives again "
            "and count the send: the earlier copy has left the window, so the quiet period would see no negative. Never "
            "send a copy while an earlier one is inside the lookback."))
        steps.insert(wa, steps.pop(ing))
    if rtype != "scheduled":
        steps = [x for x in steps if x.get("when") != "scheduled"]
    if rtype == "uebafirstseen":
        ing = next(i for i, s in enumerate(steps) if s["step"] == "ingest_negatives")
        steps[ing] = dict(steps[ing], hold={"seconds": FIRSTSEEN_HOLD_S, "from": "ruleActiveAt", "why": (
            "a First Seen rule can miss an event sent in its first minute or two as Active, and a negative sent then is "
            "silent whether or not the rule is right")})
        steps.insert(next(i for i, x in enumerate(steps) if x["step"] == "seed") + 1, {"step": "ingest_baseline", "tool": "hec_ingest", "args": {"endpoint": "event", "logContent": "<seed.baseline.logContent>"},
                         "pass": "Baseline events (\"_phase\": \"baseline\") are ingested and indexed BEFORE enable: First Seen learns only "
                                 "values it can see when it activates, and alerts on any value first seen after."})
        steps.insert(next(i for i, x in enumerate(steps) if x["step"] == "ingest_baseline") + 1,
                     {"step": "wait_baseline_indexed", "tool": "powerquery_run",
                      "args": {"query": f"dtest_run='{tag}' | group n=count()", "hours": hours, "scope": account},
                      "poll": {"everySeconds": COUNT_POLL_S, "maxMinutes": 10},
                      "pass": "n == the seed's baseline event count (len(seed.baseline.events)) before create and enable: a "
                              "baseline value First Seen cannot see when it activates counts as new. Adaptive: never a fixed sleep."})
    return {"tag": tag, "type": rtype, "budgetMinutes": budget_minutes(steps),
            "scope": {"accountId": account, **({"siteId": site} if site else {})},
            "proofSchedule": sched, "blockers": blockers, "warnings": warnings, "ok": not blockers,
            "evidence": {"scope": {"accountId": account, **({"siteId": site} if site else {})}, "fieldGate": field_ev,
                         **({"runIntervalMinutes": sched["runIntervalMinutes"]} if sched else {})},
            "budgetBasis": "the sum of every step's poll limit and hold in this plan (upper bound for one run)",
            "seedCommand": seed_cmd, "steps": steps,
            "parallel": "When several rules are proven at once, create and enable all of them first, then run each rule's "
                        "remaining steps on its own: never hold one rule's ingest until another is Active, never block on one "
                        "rule's wait, and count each budget from that rule's own enable (wait_active) or Active time (await_alert)."}


def _ts(x) -> datetime | None:
    if x is None:
        return None
    if isinstance(x, (int, float)) or (isinstance(x, str) and x.isdigit()):
        v = int(x)
        return datetime.fromtimestamp(v / (1e9 if v > 1e17 else 1e6 if v > 1e14 else 1e3 if v > 1e11 else 1), tz=timezone.utc)
    try:
        d = datetime.fromisoformat(str(x).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _resources(a: dict) -> list:
    """The alert's mapped entities, in mapping order, from its stream record (resources is a JSON string there)."""
    for rec in a.get("streamRecords") or []:
        r = rec.get("resources")
        if isinstance(r, str):
            try:
                r = json.loads(r)
            except ValueError:
                r = None
        if isinstance(r, list):
            return r
    r = a.get("resources")
    return r if isinstance(r, list) else []


PLACEHOLDER_TYPE_RE = re.compile(r"unknown[_ ]device", re.I)


def _names(ident: str, blob: str) -> bool:
    """ident appears in blob as a whole value, not inside a longer name or number (host1 is not host10)."""
    return bool(ident) and re.search(r"(?<![\w.-])" + re.escape(ident) + r"(?![\w-])", blob) is not None


def positive_case_ids(ev: dict) -> dict[str, list[str]] | None:
    """{positive case: identifiers seeded for it}: expect.caseIds from the seed, else the case assets. None when the evidence
    has no per-case identifiers."""
    ids = {k: [str(x) for x in v if x] for k, v in ((ev.get("expect") or {}).get("caseIds") or {}).items()
           if str(k).startswith("positive")}
    if ids:
        return ids
    assets = {k: [str(v[f]) for f in ("principal", "name", "agentId", "assetId", "agentUuid") if v.get(f)]
              for k, v in (ev.get("caseAssets") or {}).items() if str(k).startswith("positive")}
    return assets or None


def unbound_identity(ev: dict, alerts: list) -> str | None:
    """A user principal name with no identity asset binds an Unknown Device placeholder named by the UPN. That is neither
    a pass nor a fail: the alert carries the principal but no real identity asset."""
    seeded = set((ev.get("expect") or {}).get("positivePrincipals") or []) | set((ev.get("expect") or {}).get("negativePrincipals") or [])
    seeded |= {str(v.get("principal")) for v in (ev.get("caseAssets") or {}).values() if v.get("principal")}
    agents = {str(v.get(f)) for v in (ev.get("caseAssets") or {}).values() for f in ("agentId", "agentUuid") if v.get(f)}
    asset_ids = {str(v["assetId"]) for v in (ev.get("caseAssets") or {}).values() if v.get("assetId")}
    seeded -= agents
    hits = []
    for a in alerts:
        for r in _resources(a)[:1]:
            uid, typ = str(r.get("uid") or ""), str(r.get("type") or "")
            if uid in agents or str(r.get("internal_uid") or "") in asset_ids:
                continue  # an id match is the real asset, whatever its type
            if PLACEHOLDER_TYPE_RE.search(typ) and ("@" in uid or uid in seeded):
                hits.append(f"{uid!r} ({typ})")
    if not hits:
        return None
    return ("unbound-identity: the alert binds a placeholder named by the user principal name, not an identity asset: "
            f"{sorted(set(hits))}. Seed a principal the identity inventory holds to bind a real identity")


def entity_bound(ev: dict, alerts: list):
    """E1: each alert's first resource is the real endpoint of the positive case the alert belongs to (agent id or unified
    asset id). An alert is tied to its case by the case's seeded principal or label; when it names no single case, any
    positive case's endpoint is accepted and the detail says so. The ids decide: a resource whose uid is the case's agent
    id or whose internal_uid is the case's asset id is the real asset whatever its type string (correlation and First Seen
    alerts type the real asset device::other_device::unknown_device; measured 2026-12-09), and a type that differs from
    the asset's own is a note in the detail. A resource whose ids match no case endpoint is a placeholder or another
    endpoint: a fail. Judged only when the evidence says the rule maps a device (expectDevice) and names the case assets."""
    ub = unbound_identity(ev, alerts)
    if ub:
        return None, ub
    if not ev.get("expectDevice"):
        return None, "the rule maps no device entity, or the evidence does not say: entity binding not judged"
    cases = {k: v for k, v in (ev.get("caseAssets") or {}).items() if str(k).startswith("positive")}
    if not cases:
        return None, "no positive case asset recorded"
    if not alerts:
        return None, "no alert"
    bad, typed, untied, types = [], [], 0, []
    for a in alerts:
        res = _resources(a)
        if not res:
            return None, "the alert record carries no resources"
        first = res[0]
        blob = json.dumps({k: v for k, v in a.items() if k != "streamRecords"})
        tied = list(cases) if len(cases) == 1 else [k for k, v in cases.items()
                                                    if _names(str(v.get("principal") or ""), blob) or _names(str(k), blob)]
        want = [cases[tied[0]]] if len(tied) == 1 else list(cases.values())
        untied += len(tied) != 1
        uid, internal, typ = str(first.get("uid")), str(first.get("internal_uid")), str(first.get("type") or "")
        types.append(typ)
        hit = next((v for v in want if uid == str(v.get("agentId")) or internal == str(v.get("assetId"))), None)
        if hit is None:
            kind = "a placeholder" if PLACEHOLDER_TYPE_RE.search(typ) else "another asset"
            bad.append(f"{first.get('name')!r} ({typ}, {kind})" + (f" is not the endpoint of {tied[0]!r}" if len(tied) == 1 else ""))
        elif PLACEHOLDER_TYPE_RE.search(typ) or (hit.get("type") and str(hit["type"]) != typ):
            typed.append(f"{first.get('name')!r} type {typ!r}" + (f" (asset type {hit['type']!r})" if hit.get("type") else ""))
    if bad:
        return False, f"first resource is not the positive case's endpoint (its ids match no case endpoint): {bad}"
    note = f"; {untied} alert(s) name no single case, so any positive case's endpoint was accepted" if untied else ""
    if typed:
        note += (f"; note: {typed} carry a type other than the asset's own. The ids match the case endpoint, so the resource "
                 "is the real asset with a generic type label")
    return True, f"every alert's first resource is its positive case's endpoint by id ({len(alerts)} alert(s); types {sorted(set(types))})" + note


def rule_attributed(ev: dict, alerts: list):
    """R1: finding_info.analytic.uid on every alert equals the rule id."""
    rid = str(ev.get("ruleId") or "")
    if not rid or not alerts:
        return None, "no rule id or no alert"
    got = set()
    for a in alerts:
        for rec in a.get("streamRecords") or []:
            if rec.get("finding_info.analytic.uid"):
                got.add(str(rec["finding_info.analytic.uid"]))
        if a.get("analyticsUid"):
            got.add(str(a["analyticsUid"]))
    if not got:
        return None, "the alert records carry no analytic uid"
    return got == {rid}, f"analytic uid {sorted(got)} vs rule {rid}"


def _rule_text(r: dict) -> str:
    """Every query a rule carries: s1ql, the scheduled query, correlation sub-queries (subQuery) and First Seen params."""
    d = r.get("data") if isinstance(r.get("data"), dict) else r
    parts = [d.get("s1ql") or "", (d.get("scheduledParams") or {}).get("query") or "", json.dumps(d.get("correlationParams") or {}),
             json.dumps(d.get("uebaParams") or d.get("firstSeenParams") or {})]
    return " ".join(parts)


def _spec_texts(spec: dict) -> list[str]:
    texts = [spec.get("query") or ""] + [q.get("query", "") for q in (spec.get("correlation") or {}).get("subQueries") or []]
    texts.append((spec.get("firstSeen") or {}).get("query") or "")
    return [t for t in texts if t]


def _literals_after(field_re: str, texts: list[str]) -> list[str]:
    out: list[str] = []
    for t in texts:
        for m in re.finditer(field_re + r"\s*(?:==?\s*(['\"])(.*?)\1|in(?::\w+)?\s*\(([^)]*)\))", t):
            out += [m.group(2)] if m.group(1) else [x[1] for x in re.findall(r"(['\"])(.*?)\1", m.group(3) or "")]
    return list(dict.fromkeys(out))


def spec_sources(spec: dict) -> list[str]:
    """Every dataSource.name literal in the spec's queries (query, each correlation sub-query, firstSeen), else test.dataSource."""
    texts = _spec_texts(spec)
    found = _literals_after(r"dataSource\.name", texts) + [HOST_ANCHOR + h for h in _literals_after(r"serverHost", texts)]
    if found:
        return found
    ds = (spec.get("test") or {}).get("dataSource")
    return [ds] if ds else []


def _source_anchor(spec: dict) -> str | None:
    s = spec_sources(spec)
    return s[0] if s else None


def _overlap(d: dict, sources: list[str], event_types: list[str]) -> str | None:
    """Why a rule sees the proof events: a source named in its query or its sources list, else a shared event.type literal."""
    text = _rule_text(d)
    listed = [str(x) for x in d.get("sources") or []]
    for label in sources:
        src = anchor_value(label)
        if f"'{src}'" in text or f'"{src}"' in text:
            return f"its query names {'serverHost' if label.startswith(HOST_ANCHOR) else 'dataSource.name'} '{src}'"
        low = src.lower()
        for s in listed:
            if s.lower() == low or (len(low) >= 4 and (low in s.lower() or s.lower() in low)):
                return f"its sources list names {s!r} (spec source '{src}')"
    for et in event_types:
        if f"'{et}'" in text or f'"{et}"' in text:
            return f"its query names event.type '{et}' (the spec names no source, so the event type is the basis)"
    return None


def _identity_rows(identities) -> list:
    if isinstance(identities, dict):
        identities = (identities.get("result") or identities).get("rows") or []
    return [x for x in identities or [] if isinstance(x, dict)]


def preflight(spec: dict, rules: list, inventory: list | None = None, seed: dict | None = None,
              platform_rules: list | None = None, identities: list | None = None, site: str | None = None,
              allow_unverified_fields: bool = False) -> dict:
    """Before the proof rule exists: which enabled custom and platform rules will also see the proof events, and whether
    every identifier the entity mapping needs is present on each case's asset record (a mapped value binds only when the
    asset carries it). Every source the spec names counts; with none, its event.type literals are the basis."""
    texts = _spec_texts(spec)
    sources = _literals_after(r"dataSource\.name", texts) + [HOST_ANCHOR + h for h in _literals_after(r"serverHost", texts)]
    event_types = [] if sources else _literals_after(r"event\.type", _spec_texts(spec))
    if not sources and (spec.get("test") or {}).get("dataSource"):
        sources = [spec["test"]["dataSource"]]
    src = sources[0] if sources else None
    overlapping, overlapping_platform = [], []
    for kind, pool, out in (("custom", rules, overlapping), ("platform", platform_rules, overlapping_platform)):
        for r in pool or []:
            d = r.get("data") if isinstance(r.get("data"), dict) else r
            if str(d.get("name", "")).startswith("DLTEST-") or d.get("status") not in ("Active", "Activating"):
                continue
            why = _overlap(d, sources, event_types)
            if why:
                out.append({"id": d.get("id"), "name": d.get("name"), "kind": kind, "queryType": d.get("queryType"),
                            "status": d.get("status"), "severity": d.get("severity"), "matchedBy": why})
    blockers, warnings = [], []
    gate_fields(spec, allow_unverified_fields, blockers, warnings)
    if not sources and not event_types:
        warnings.append("the spec names no dataSource.name and no event.type: overlapping rules cannot be found from it; "
                        "check the library by hand for rules on the same events")
    if platform_rules is None:
        warnings.append("no platform rules given (--platform-rules): library rules on the same source are not checked")
    if "SentinelOne" in sources:
        warnings.append("the proof events are EDR-shaped (dataSource.name 'SentinelOne'): every EDR rule, dashboard and automation "
                        "on the account can see them")
    if site and seed is not None and str(seed.get("site") or "") != str(site):
        blockers.append(f"the proof rule is site-scoped (site {site}) but the seed stamped "
                        + (f"site {seed.get('site')}" if seed.get("site") else "no site.id")
                        + ": a site-scoped rule alerts only on events that carry its site.id. Re-run the plan's seedCommand "
                          "(it carries --site)")
    ents = spec.get("entities") or []
    inv = {str(x.get("name")): x for x in inventory or [] if isinstance(x, dict)}
    cases = (seed or {}).get("caseAssets") or {}
    if spec.get("type") == "scheduled":
        for e in ents:
            it = e.get("identifierType")
            if it == "mac_addresses":
                warnings.append(f"entity {e.get('column')!r}: a mac_addresses mapping bound a placeholder asset when measured; map agent.uuid")
            if it not in ID_TYPES_NEED_VALUE or it == "user_principal_name":
                continue  # a user principal name binds an identity asset, checked below
            field = INVENTORY_FIELD.get(it)
            for case, a in cases.items():
                if not str(case).startswith("positive"):
                    continue
                row = inv.get(str(a.get("name")))
                if field and row is not None:
                    if not row.get(field):
                        blockers.append(f"{case}: asset {a.get('name')!r} has no {field!r} value, so a {it} mapping on "
                                        f"{e.get('column')!r} cannot bind it; map agent.uuid or pick an endpoint whose asset record carries it")
                else:
                    warnings.append(f"{case}: confirm the asset record of {a.get('name')!r} carries the {it} value before mapping "
                                    f"{e.get('column')!r} (not checkable from the inventory rows given)")
    upn_ents = [e for e in ents if e.get("identifierType") == "user_principal_name"]
    if upn_ents:
        principals = {k: str(v.get("principal")) for k, v in cases.items() if str(k).startswith("positive") and v.get("principal")}
        if not principals:
            principals = {k: next((i for i in v if "@" in str(i)), "") for k, v in ((seed or {}).get("expect") or {}).get("caseIds", {}).items()
                          if str(k).startswith("positive")}
        if identities is None:
            warnings.append(f"entity {upn_ents[0].get('column')!r} maps a user principal name: give the identity inventory "
                            "(--identities) to check that each positive case's UPN has an identity asset")
        else:
            rows = [json.dumps(r).lower() for r in _identity_rows(identities)]
            for case, upn in principals.items():
                if upn and not any(upn.lower() in r for r in rows):
                    warnings.append(f"{case}: no identity asset carries the user principal name {upn!r}: the alert binds an "
                                    "Unknown Device placeholder named by the UPN, and E1 reports unbound-identity")
    return {"source": src, "sources": sources, "eventTypes": event_types, "overlappingRules": overlapping,
            "overlappingPlatformRules": overlapping_platform, "blockers": blockers, "warnings": warnings, "ok": not blockers}


def context_check(ev: dict):
    """C1: every context column is present and non-empty on the rows the alert is built from (the rule body on the tag)."""
    cols = ev.get("contextColumns") or []
    rows = (ev.get("queryProof") or {}).get("positiveRowsSample") or []
    if not cols or not rows:
        return None, "no context columns or no positive rows recorded"
    missing = sorted({c for r in rows for c in cols if r.get(c) in (None, "", [])})
    if missing:
        return False, f"context columns empty or absent on positive rows: {missing}"
    return True, f"{len(cols)} context column(s) present on {len(rows)} positive row(s)"


def _alert_key(a: dict) -> str:
    for k in ("externalId", "finding_info.uid", "id"):
        if a.get(k):
            return str(a[k])
    for rec in a.get("streamRecords") or []:
        if rec.get("finding_info.uid"):
            return str(rec["finding_info.uid"])
    return json.dumps(a, sort_keys=True)


def merge_late(ev: dict) -> list:
    """The alerts to score: the ones collected at await_alert plus any stream rows the recount found that were not seen."""
    alerts = list(ev.get("alerts") or [])
    seen = {_alert_key(a) for a in alerts}
    for row in ev.get("lateAlerts") or []:
        k = str(row.get("finding_info.uid") or _alert_key(row))
        if k in seen:
            continue
        seen.add(k)
        alerts.append({"externalId": k, "name": row.get("finding_info.title"), "time": row.get("time"), "streamRecords": [row]})
    return alerts


def collateral(ev: dict) -> dict:
    """Alerts from other rules in the run window. collateralAlerts carry the run's tag or a seeded synthetic principal: the
    proof events caused them. endpointAlertsInWindow only name a case's real endpoint: on a real endpoint that can be
    ordinary telemetry, so the cause is unknown. Both are reported, neither is scored."""
    tag = str(ev.get("tag") or "")
    endpoint_keys = set()
    for a in (ev.get("caseAssets") or {}).values():
        endpoint_keys.update(str(a[k]) for k in ("name", "agentId", "assetId", "agentUuid") if a.get(k))
    exp = ev.get("expect") or {}
    seeded = {str(x) for x in (exp.get("positivePrincipals") or []) + (exp.get("negativePrincipals") or []) if x} - endpoint_keys
    seeded.update(str(a["principal"]) for a in (ev.get("caseAssets") or {}).values() if a.get("principal"))
    rid = str(ev.get("ruleId") or "")
    hits, endpoint_hits = [], []
    for row in ev.get("otherAlerts") or []:
        if rid and str(row.get("finding_info.analytic.uid")) == rid:
            continue
        blob = json.dumps(row)
        item = {"uid": row.get("finding_info.uid"), "title": row.get("finding_info.title")}
        if (tag and tag in blob) or any(_names(k, blob) for k in seeded):
            hits.append(item)
        elif any(_names(k, blob) for k in endpoint_keys):
            endpoint_hits.append(item)
    ph = ev.get("placeholders") or {}
    added = (int(ph["after"]) - int(ph["before"])) if ph.get("after") is not None and ph.get("before") is not None else None
    return {"collateralAlerts": hits, "endpointAlertsInWindow": endpoint_hits, "placeholdersAdded": added}


def score(ev: dict) -> dict:
    tag = ev.get("tag", "")
    alerts = merge_late(ev)
    mine = [a for a in alerts if rule_prefix(tag) in json.dumps(a)]
    exp = ev.get("expect") or {}
    blobs = [json.dumps(a) for a in mine]
    active = _ts(ev.get("ruleActiveAt"))

    def alert_time(a):
        # createdAt first: a scheduled alert's detectedAt is the run's minute, which can precede the events it matched
        for k in ("createdAt", "detectedAt", "time", "eventTime"):
            if a.get(k):
                return _ts(a[k])
        return None

    checks = []
    checks.append({"id": "A1_alert_exists", "ok": bool(mine), "detail": f"{len(mine)} alert(s) carry {rule_prefix(tag)}"})
    times = [alert_time(a) for a in mine]
    # a scheduled rule can run, and detect, before Active is observed: judge it from enable (or its first run)
    enabled = _ts(ev.get("enabledAt") or (ev.get("timeline") or {}).get("enabled") or ev.get("firstRunAt"))
    sched = exp.get("ruleType") == "scheduled" or ev.get("type") == "scheduled"
    base, base_name = (enabled, "enable time") if sched and enabled else (active, "Active time")
    if sched and not enabled:
        base_name = "Active time (no enabledAt recorded)"
    if not mine:
        a2 = None
    elif base is None or any(t is None for t in times):
        a2 = None
    else:
        a2 = all(t >= base.replace(microsecond=0) for t in times)
    checks.append({"id": "A2_after_active", "ok": a2,
                   "detail": f"every proof alert is newer than the rule's {base_name}" if a2 else f"unknown or older than the rule's {base_name}"})
    pos = exp.get("positivePrincipals") or []
    neg = exp.get("negativePrincipals") or []
    found_pos = sorted({p for p in pos for b in blobs if p in b})
    leaked = sorted({p for p in neg for b in blobs if p in b})
    principal_visible = bool(found_pos or leaked)
    st = ev.get("staging") or {}
    pos_at, neg_idx = _ts(st.get("positivesSentAt")), _ts(st.get("negativesIndexedAt"))
    case_ids = positive_case_ids(ev)
    n_cases = int(exp.get("positiveCases") or (len(case_ids) if case_ids else 0))
    if not mine:
        a3, d3 = None, "no alert (A1)"
    elif principal_visible:
        if case_ids:
            silent = sorted(c for c, ids in case_ids.items() if not any(_names(i, b) for i in ids for b in blobs))
            if silent:
                a3, d3 = False, (f"{len(case_ids) - len(silent)} of {len(case_ids)} positive case(s) raised an alert; "
                                 f"no alert names {silent}")
            else:
                a3, d3 = True, f"every positive case ({len(case_ids)}) has an alert naming it: {found_pos}"
        elif n_cases > 1:
            a3, d3 = None, (f"positive principals on alerts: {found_pos}, but the evidence has no per-case identifiers "
                            "(expect.caseIds or caseAssets): which of the positive cases alerted is unknown")
        else:
            a3, d3 = bool(found_pos), f"positive principals on alerts: {found_pos}"
    elif pos_at and neg_idx and mine and all(t is not None for t in times) and n_cases > len(mine):
        # attributed by time, but fewer alerts than positive cases: at least one positive case raised none
        per_case = exp.get("ruleType") in ("events", "correlation", "uebafirstseen")
        a3, d3 = (False if per_case else None), (f"{len(mine)} alert(s) for {n_cases} positive case(s): "
                                                 + ("at least one positive case raised no alert" if per_case else
                                                    "a scheduled alert can cover several rows, so which case is silent is unknown"))
    elif pos_at and neg_idx and mine and all(t is not None for t in times):
        # staged: only the negatives were present for the quiet period, then the positives went in
        need = quiet_seconds(exp.get("ruleType"), ev.get("runIntervalMinutes"))
        quiet_from = max(neg_idx, active) if active else neg_idx
        quiet = (pos_at - quiet_from).total_seconds()
        early = [t for t in times if t < pos_at]
        if early:
            a3, d3 = False, f"{len(early)} alert(s) before the positives were sent: a negative twin fired"
        elif quiet < need:
            a3, d3 = None, f"quiet period {quiet:.0f} s is shorter than the {need} s needed to show the negatives stay silent"
        else:
            a3, d3 = True, (f"negatives alone for {quiet:.0f} s (need {need}) raised no alert; all {len(mine)} alert(s) are newer "
                            "than the positives' send: attributed to the positive case by time")
    else:
        a3, d3 = None, ("no seeded principal is visible on the alert record (rule type does not carry event fields) and the "
                        "proof was not staged (negatives first, then positives): judged by A4 count instead")
    checks.append({"id": "A3_positive_bound", "ok": a3, "detail": d3})
    if principal_visible:
        a4 = not leaked
        d4 = f"negative principals on alerts: {leaked}"
    else:
        expected_max = ev.get("expectedAlertsMax")
        rt = exp.get("ruleType")
        if expected_max is None and exp.get("positiveCases") and rt in ("events", "correlation", "uebafirstseen", "scheduled"):
            # events/correlation: one alert per positive case per send. First Seen: once per new value however often it is
            # sent. Scheduled with dedup on (disableStreaksLogic false, the default): a persisting row alerts once.
            if rt == "scheduled" and ev.get("disableStreaksLogic"):
                expected_max = None  # every run re-alerts: no count bound
            else:
                live_sends = (ev.get("sendsByPhase") or {}).get("positives", ev.get("sends"))
                sends = 1 if rt in ("uebafirstseen", "scheduled") else max(int(live_sends or 1), 1)
                expected_max = int(exp["positiveCases"]) * sends
        a4 = None if expected_max is None or not mine else len(mine) <= expected_max
        d4 = f"{len(mine)} alert(s) vs expected at most {expected_max}"
    checks.append({"id": "A4_no_negative_fired", "ok": a4, "detail": d4})
    e1, de1 = entity_bound(ev, mine)
    e1c = {"id": "E1_entity_bound", "ok": e1, "detail": de1}
    if de1.startswith("unbound-identity"):
        e1c["status"] = "unbound-identity"
    checks.append(e1c)
    r1, dr1 = rule_attributed(ev, mine)
    checks.append({"id": "R1_rule_id", "ok": r1, "detail": dr1})
    c1, dc1 = context_check(ev)
    checks.append({"id": "C1_context", "ok": c1, "detail": dc1})
    qp = ev.get("queryProof") or {}
    checks.append({"id": "Q_query_proof", "ok": (qp.get("positiveRows", 0) > 0 and qp.get("negativeRows", 0) == 0) if qp else None,
                   "detail": f"positive rows {qp.get('positiveRows')}, negative rows {qp.get('negativeRows')}"})
    ing, idx = ev.get("ingested"), ev.get("indexed")
    sent_before_check = ev.get("sendsAtIndexCheck") or ev.get("sends")
    per_phase, sent_phase = ev.get("eventsByPhase"), ev.get("sendsByPhaseAtIndexCheck")
    if per_phase and sent_phase:
        # staged: baseline once, then each phase's set once per send of that phase
        ing = int(ev.get("baselineEvents") or 0) + sum(int(per_phase.get(p) or 0) * int(sent_phase.get(p) or 0) for p in per_phase)
    elif ev.get("eventsPerSend") is not None and sent_before_check:
        # the tag count holds the First Seen baseline once, plus the full live set once per send
        ing = int(ev.get("baselineEvents") or 0) + int(ev["eventsPerSend"]) * int(sent_before_check)
    checks.append({"id": "I_indexed", "ok": (ing is not None and ing == idx) if ing is not None else None, "detail": f"ingested {ing}, indexed {idx}"})
    cl = ev.get("cleanup") or {}
    clean_ok = (cl.get("remaining") == 0 and cl.get("parserRemoved", True) is not False) if cl else None
    checks.append({"id": "C_cleanup", "ok": clean_ok,
                   "detail": f"remaining proof rules {cl.get('remaining')}" + ("; enrichment parser still deployed" if cl.get("parserRemoved") is False else "")})

    fg = ev.get("fieldGate") or {}
    if not fg:
        f_ok, f_detail = None, "no fieldGate in the evidence: whether the rule's fields were discovered on the tenant is unknown"
    elif fg.get("overridden"):
        f_ok, f_detail = None, (f"planned with {fg.get('status')} fields ({FIELD_GATE_OVERRIDE}): the proof shows the rule "
                                "matches its own events, not that the tenant's source carries those fields")
    else:
        f_ok = fg.get("status") == "ok"
        f_detail = f"fields discovered ({fg.get('origin')}, checked {fg.get('checkedAt')})" if f_ok else f"field check {fg.get('status')}"
    checks.append({"id": "F1_fields_discovered", "ok": f_ok, "detail": f_detail})

    hard_fail = [c["id"] for c in checks if c["ok"] is False and c["id"] != "A1_alert_exists"]
    unknown = [c["id"] for c in checks if c["ok"] is None]
    if hard_fail:
        verdict = "FAILED"
    elif not mine:
        verdict = "NOT_PROVEN"
    elif unknown:
        verdict = "PROVEN_WITH_LIMITATIONS"
    else:
        verdict = "PROVEN"
    # A1 decides NOT_PROVEN rather than FAILED, but a missing alert is still a failed check: it heads the failed list
    failed = (["A1_alert_exists"] if not mine else []) + hard_fail
    return {"tag": tag, "verdict": verdict, "evidenceKind": ev.get("evidenceKind", "simulated"),
            "scope": ev.get("scope"),
            "alertIds": [a.get("id") or a.get("externalId") for a in mine], "checks": checks, "failed": failed, "unknown": unknown,
            "postRun": collateral(ev)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("spec")
    p.add_argument("--tag", required=True)
    p.add_argument("--account", required=True)
    p.add_argument("--site")
    p.add_argument("--asset-offset", type=int, default=0, help="the seed's --asset-offset: every seed and resend repeats it")
    p.add_argument("--allow-unknown", action="store_true",
                   help="add --allow-unknown to seedCommand, after reading every unknown offline check (record why)")
    for q in (p,):
        q.add_argument(FIELD_GATE_OVERRIDE, dest="allow_unverified_fields", action="store_true",
                       help="plan even though the field check did not pass (the evidence records it, and the score caps at "
                            "PROVEN_WITH_LIMITATIONS)")
    f = sub.add_parser("preflight")
    f.add_argument("spec")
    f.add_argument("--rules", required=True, help="GET /cloud-detection/rules response (isLegacy=false) or its data list")
    f.add_argument("--inventory", help="asset_inventory_search rows (name, hostname, ...) for the case endpoints")
    f.add_argument("--seed", help="dl_seed.py output (for caseAssets)")
    f.add_argument("--platform-rules", help="GET /detection-library/platform-rules pages (a list, or a response with data)")
    f.add_argument("--identities", help="asset_inventory_search rows for the IDENTITY surface (checks user principal names)")
    f.add_argument("--site", help="the site of a site-scoped proof: the seed must have stamped this site.id (dl_seed --site)")
    f.add_argument(FIELD_GATE_OVERRIDE, dest="allow_unverified_fields", action="store_true")
    s = sub.add_parser("score")
    s.add_argument("evidence")
    a = ap.parse_args(argv)
    if a.cmd == "plan":
        pl = plan(load_json(a.spec), a.tag, a.account, a.site, asset_offset=a.asset_offset, allow_unknown=a.allow_unknown,
                  allow_unverified_fields=a.allow_unverified_fields)
        emit(pl)
        return 0 if pl["ok"] else 1
    if a.cmd == "preflight":
        rules = load_json(a.rules)
        rules = rules.get("data", []) if isinstance(rules, dict) else rules
        inv = load_json(a.inventory) if a.inventory else None
        inv = inv.get("rows", inv) if isinstance(inv, dict) else inv
        prules = load_json(a.platform_rules) if a.platform_rules else None
        prules = prules.get("data", []) if isinstance(prules, dict) else prules
        r = preflight(load_json(a.spec), rules, inv, load_json(a.seed) if a.seed else None, prules,
                      load_json(a.identities) if a.identities else None, a.site, a.allow_unverified_fields)
        emit(r)
        return 0 if r["ok"] else 1
    r = score(load_json(a.evidence))
    emit(r)
    return 0 if r["verdict"] in ("PROVEN", "PROVEN_WITH_LIMITATIONS") else 1


if __name__ == "__main__":
    sys.exit(main())
