# Common workflows

Ready-to-adapt multi-step recipes for the most common pre-sales / SecOps requests. Each lists the minimum set of endpoints you need to orchestrate, with the params that actually matter. The snippets use the Python client's call shape (`c.get`, `c.post`, `c.put`, `c.iter_items`) because it reads compactly. In Cowork or any MCP client, run each call with the matching `s1-secops-mcp` tool: `c.get(path, params=...)` is `s1_api_get` with `path` and `params`, `c.post(path, json_body=...)` is `s1_api_post` with `path` and `body`, and so on; follow `pagination.nextCursor` for `iter_items`. The Python client itself (`S1Client`, `scripts/call_endpoint.py`) is host-only: it runs from Claude Code or a terminal on the user's machine with credentials from environment variables or the OS keychain.

---

## 1. Threat triage: what fired in the last N hours?

```python
from datetime import datetime, timezone, timedelta
since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()

threats = list(c.iter_items(
    "/web/api/v2.1/threats",
    params={"createdAt__gte": since, "resolved": False, "limit": 200},
))
agent_ids = sorted({t["agentDetectionInfo"]["agentId"] for t in threats if t.get("agentDetectionInfo")})
agents = list(c.iter_items(
    "/web/api/v2.1/agents", params={"ids": ",".join(agent_ids[:500]), "limit": 500}
))
```

Key params: `createdAt__gte` (ISO-8601), `resolved=false`, `incidentStatuses=unresolved`, `confidenceLevels=malicious,suspicious`, `mitigationStatuses=not_mitigated`.

UAM alerts have a third confidence level, `INFORMATIONAL` (S-26.2.6): detections from pre-production or suppressed logic that never trigger automatic mitigation. They are **hidden from unfiltered UAM alert lists and from `| datasource alerts`**; filter `confidenceLevel` for `INFORMATIONAL` explicitly to see them. Include them in a full sweep and when explaining "why didn't this mitigate"; leave them out of an escalation queue unless corroborated. See `UNIFIED_ALERTS.md`, "Schema quirks".

---

## 2. Endpoint inventory: what's deployed, by site, with health?

```python
rows = []
for a in c.iter_items("/web/api/v2.1/agents", params={"limit": 1000}):
    rows.append({
        "id": a["id"], "name": a["computerName"], "site": a["siteName"],
        "os": a["osType"], "version": a["agentVersion"],
        "isActive": a["isActive"], "isDecommissioned": a["isDecommissioned"],
        "lastActive": a["lastActiveDate"],
        "infected": a["infected"], "encryptedApplications": a["encryptedApplications"],
    })
```

Useful filters: `isActive=true`, `osTypes=windows,macos,linux`, `siteIds=...`, `agentVersions__contains=24`.

---

## 3. Endpoint isolation (one or many)

**Always confirm blast radius first.**

```python
filt = {"computerName__contains": "laptop-", "isActive": True}
count = c.get("/web/api/v2.1/agents/count", params=filt)
# show user: count["data"]["total"]
# then, after explicit confirmation,
c.post("/web/api/v2.1/agents/actions/disconnect",
       json_body={"filter": filt})
# undo
c.post("/web/api/v2.1/agents/actions/connect",
       json_body={"filter": filt})
```

Destructive: network quarantine has no undo beyond the corresponding `connect` action. Prefer filter-based bulk ops over per-ID loops, the API is designed for them.

---

## 4. Deep Visibility / PowerQuery hunt via LRQ

The Deep Visibility endpoints (`/dv/init-query`, `/dv/query-status`, `/dv/events`, `/dv/events/pq`, `/dv/events/pq-ping`) are deprecated and sunset on 2027-02-15. Use the **Long Running Query (LRQ) API** for every programmatic query, whether S1QL log search or PowerQuery.

**Use the `powerquery_run` MCP tool.** It runs the whole launch / poll / cancel cycle below in one call. Pass `queryType: "LOG"` for an S1QL-style raw event search (filter only, every parsed field per event), `slices` plus `merge` for windows past a day, and `outputFile` to keep a large result on disk instead of in context:

```json
{
  "query": "dataSource.name='SentinelOne' dataSource.category='security' event.type='Process Creation' src.process.name='powershell.exe' | group ct=count() by endpoint.name, src.process.cmdline | sort -ct | limit 100",
  "hours": 24,
  "edrStrict": true
}
```

The raw wire protocol, for reference and for host-only scripts:

```python
import time, requests
from urllib.parse import urljoin

# Auth: the same S1Client.api_token works; swap the ApiToken prefix for Bearer
jwt = c.api_token
base = c.base_url.rstrip("/")  # tenant's own console host, not xdr.<region>.*

body = {
    "queryType": "PQ",          # or "LOG" for S1QL log search
    "tenant": True,             # query every account the token can reach
    "startTime": since, "endTime": now,
    "queryPriority": "HIGH",
    "pq": {
        "query": (
            "dataSource.name='SentinelOne' dataSource.category='security' "
            "event.type='Process Creation' src.process.name='powershell.exe' "
            "| group ct=count() by endpoint.name, src.process.cmdline "
            "| sort -ct | limit 100"
        ),
        "resultType": "TABLE",
    },
}

# Launch
r = requests.post(urljoin(base, "/sdl/v2/api/queries"),
                  headers={"Authorization": f"Bearer {jwt}"}, json=body,
                  timeout=30)
r.raise_for_status()
qid = r.json()["id"]
fwd = r.headers["X-Dataset-Query-Forward-Tag"]  # must echo on every GET/DELETE

# Poll (expires 30s after launch or 30s after last poll, so keep polling)
steps_seen = 0
while True:
    p = requests.get(urljoin(base, f"/sdl/v2/api/queries/{qid}"),
                     params={"lastStepSeen": steps_seen},
                     headers={"Authorization": f"Bearer {jwt}",
                              "X-Dataset-Query-Forward-Tag": fwd},
                     timeout=30)
    p.raise_for_status()
    js = p.json()
    steps_seen = js.get("stepsCompleted", steps_seen)
    if js.get("stepsTotal") and steps_seen >= js["stepsTotal"]:
        break
    time.sleep(1)

columns = js["data"]["columns"]             # list of column names
rows    = js["data"]["values"]              # 2-D array of rows

# Always clean up (releases concurrent-query budget)
requests.delete(urljoin(base, f"/sdl/v2/api/queries/{qid}"),
                headers={"Authorization": f"Bearer {jwt}",
                         "X-Dataset-Query-Forward-Tag": fwd},
                timeout=30)
```

Key points:

- `queryType: "PQ"` runs a PowerQuery; `queryType: "LOG"` runs S1QL log search. Both replace the old `/dv/*` endpoints.
- The `X-Dataset-Query-Forward-Tag` response header from the launch must be echoed on every subsequent GET/DELETE. GET/DELETE without it is rejected.
- One token sustains about 30 calls/s; only launches are throttled (measured 2026-10-05). For multi-slice parallel runs over long windows (7d+), see the `powerquery` skill's `references/lrq-api.md` for slicing (15 x 2d with 15 in flight for 30 days) and merge patterns.
- For interactive hunts, the `powerquery_run` MCP tool runs this same LRQ pattern for you (launch, poll, forward tag, cancel, `slices` for long windows); hand-roll it only for host-side scripts.
- **LOG queries have a different body shape than PQ.** A `LOG` body is `{queryType: "LOG", log: {filter, limit}}`, NOT `{pq: {query, resultType: "LOG"}}` (the latter returns HTTP 400). LOG also has a server-side `log.limit` cap (typically 5000) that silently truncates; detect cap-hit (`len(matches) == log.limit`) and subdivide the slice. For multi-slice or long-running LOG investigations, use the per-slice checkpoint pattern. Full LOG-specific guidance, including the investigation-noise separator (partition on `dataSource.name` presence) for identity hunts, is in `references/lrq-api.md`.

---

## 5. RemoteOps script execution (destructive - confirm)

```python
# discover scripts
scripts = c.get("/web/api/v2.1/remote-scripts", params={"limit": 50})
# upload a script (multipart form): scriptName, scriptType=action, osTypes,
# inputRequired=false, scopeLevel=account|site, scopeId, scriptRuntimeTimeoutSeconds, file
#   POST /web/api/v2.1/remote-scripts
# guardrails check first (read-only, safe): data.agentIds and data.scriptId
check = c.post("/web/api/v2.1/remote-scripts/guardrails/check",
               json_body={"data": {"scriptId": SCRIPT_ID, "agentIds": [AGENT_ID]}})
# execute after user consents: filter sits at the top level, not inside data
run = c.post("/web/api/v2.1/remote-scripts/execute",
             json_body={"data": {"scriptId": SCRIPT_ID,
                                 "taskDescription": "ad-hoc",
                                 "outputDestination": "SentinelCloud"},
                        "filter": {"ids": [AGENT_ID], "accountIds": [ACCOUNT_ID]}})
# poll status by the parent task id that execute returned
c.get("/web/api/v2.1/remote-scripts/status",
      params={"parentTaskId": PARENT_TASK_ID})
# remove an uploaded script when the test is done
c.delete("/web/api/v2.1/remote-scripts",
         json_body={"filter": {"ids": [SCRIPT_ID], "accountIds": [ACCOUNT_ID]}})
```

---

## 6. Audit trail - who did what, when

```python
since = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
events = list(c.iter_items("/web/api/v2.1/activities", params={
    "createdAt__gte": since,
    "activityTypes": "1100,1101,1102",   # filter by type; see /activities/types
    "limit": 500,
}))
```

Types are listed at `GET /web/api/v2.1/activities/types`. `1001` = threat created, `51`/`52` = agent uninstall, etc.

---

## 7. Tenant structure - accounts -> sites -> groups -> agents

```python
accounts = c.get("/web/api/v2.1/accounts", params={"limit": 100})
sites    = c.get("/web/api/v2.1/sites",    params={"limit": 1000})
groups   = c.get("/web/api/v2.1/groups",   params={"limit": 1000})
```

Many mutating endpoints require `accountIds` / `siteIds` / `groupIds`; always list these first to get the right scope.

---

## 8. Exclusions & blocklist inspection

```python
hashes = list(c.iter_items("/web/api/v2.1/restrictions",
                           params={"type": "black_hash", "limit": 500}))
paths  = list(c.iter_items("/web/api/v2.1/exclusions",
                           params={"type": "path", "limit": 500}))
```

Exclusions v2.1 (`/exclusions-v2`) is the newer API; prefer it on modern tenants.

---

## 9. Report a tenant's capability snapshot (perfect for pre-sales demos)

Run the read-only smoke test sweep from the user's host (it calls the tenant directly, so it does not run in the Cowork sandbox) and capture which endpoints are reachable on this tenant:

```bash
python scripts/smoke_test_queries.py --workers 12
# writes references/tenant_capabilities.{json,md}
```

Then filter future searches to only what works:

```bash
python scripts/search_endpoints.py "threats" --only-works
```

Useful when demoing to a prospect: "here are the 164 Mgmt API endpoints your token has access to right now, grouped by tag."

---

## 10. Deploy PowerQuery-based cloud detection rules

PowerQuery detections are deployed via `POST /web/api/v2.1/cloud-detection/rules` as **scheduled** rules, not events rules. Use `queryType: "scheduled"` + `queryLang: "2.0"`; the PowerQuery body goes in `data.scheduledParams.query`. The events path (`queryType: "events"`) does not accept pipe-syntax PowerQuery on any tenant.

```python
rule_body = {
    "data": {
        "name": "Rule name, keep under 100 chars",
        "description": "What it detects and why. Include MITRE technique IDs.",
        "queryType": "scheduled",   # always "scheduled" for PowerQuery rule bodies
        "queryLang": "2.0",         # required for scheduled PQ rules
        "severity": "High",         # Critical | High | Medium | Low
        "status": "Disabled",       # new rules land as Draft; enable separately via PUT
        "expirationMode": "Permanent",
        "scheduledParams": {
            "query": (
                "dataSource.name='MySource' event.type=*\n"
                "| filter severity_id >= 4\n"
                "| group count=count(), last_seen=newest(timestamp) by endpoint.name, src_endpoint.ip\n"
                "| columns endpoint.name, src_ip = src_endpoint.ip, count, last_seen\n"
                "| sort -count\n"
                "| limit 100"
            ),
            "runIntervalMinutes": 60,
            "lookbackWindowMinutes": 60,
            "threshold": {"value": 0, "operator": "Greater"},
        },
        # Asset/entity binding: reference the output column(s) that hold the entity.
        # Without entityMappings the scheduled-rule alert shows "Unknown Device".
        "entityMappings": [{"columnName": "endpoint.name"}, {"columnName": "src_ip"}],
    },
    "filter": {
        "accountIds": ["<account_id>"],   # or siteIds; account scope covers all sites
    },
}

resp = c.post("/web/api/v2.1/cloud-detection/rules", json_body=rule_body)
rule_id = resp["data"]["id"]

# Enable. A create with status "Disabled" is stored as Draft ("Active" goes straight to Activating).
c.put(
    "/web/api/v2.1/cloud-detection/rules/enable",
    json_body={"filter": {"ids": [rule_id], "accountIds": ["<account_id>"]}},
)
```

Key points:

- `queryType: "scheduled"` + `queryLang: "2.0"` is the supported PowerQuery detection path. `queryType: "events"` rejects pipe syntax; `queryLang: "2.1"` is not in the enum.
- The query string lives in `data.scheduledParams.query`. The `data.s1ql` field is for `queryType: "events"` (S1QL log-search) rules.
- Do NOT include `disableAgentMitigation`, `treatAsThreat: "Malicious"`, or `activeResponse` on scheduled rules. `disableAgentMitigation` returns HTTP 400 `Unknown field`. Mitigation actions are not supported on scheduled rules; the verdict surfaces via severity.
- **Asset/entity binding:** a scheduled-rule alert shows "Unknown Device" unless you set `data.entityMappings: [{"columnName": "<output column>"}]` (the UI's "Entity column mapping") referencing column(s) the query outputs from its `| group`, e.g. `| group count = count() by endpoint.name = device.hostname, src_ip = src_endpoint.ip` (a body with `| columns` and no `group` is rejected at save: `must include a 'group' command`). Projecting the columns alone is not enough; the `entityMappings` declaration is what binds the asset. Confirmed live. Other full-rule options (UI ↔ API field) are catalogued in `powerquery/references/detection-rules.md`.
- **Enable after create.** A new rule can be stored as `Draft` whatever `status` the POST sent. Always follow the create with `PUT /web/api/v2.1/cloud-detection/rules/enable` (`{"filter": {"ids": [...]}}`); it is harmless on a rule that is already activating. Then poll `status` (and `statusReason`) until `Active`, which can take up to an hour.
- **When test events must arrive.** An `events` or `correlation` rule evaluates only events that arrive after it is `Active`. A `scheduled` rule reads its lookback window on each run, so events sent earlier count if they are still inside the lookback at the first run after activation; keep the lookback long enough, or send the events again while the rule activates.
- **If the POST returns a feature-not-enabled / unlicensed response, stop and tell the user to enable Scheduled Detections on the tenant.** Do not silently downgrade to S1QL or retry as `queryType: "events"`.
- To list scheduled rules: `GET /web/api/v2.1/cloud-detection/rules?accountIds=...&isLegacy=false`. The `isLegacy=false` is required or the list call returns zero results for scheduled rules.
- To delete rules: `DELETE /web/api/v2.1/cloud-detection/rules` with body `{"filter": {"ids": [...], "accountIds": [...]}}`.
- When sources lack fully mapped OCSF fields, use `| parse "pattern=$var$ " from message` to extract fields from raw syslog/CEF message strings before grouping.

---

## 11. From a hunt finding to an alert (no rule)

Event Search can raise an alert from one event you found, with no detection rule behind it. Three
actions, one-time, nothing to tune afterwards. Per the product documentation:

| Console action (Event Search > Actions) | Events | Where the alert lands | API route |
|---|---|---|---|
| **Mark as alert** | EDR and third-party (XDR) events, one at a time | Alerts > Custom alerts: product STAR, detection engine "Custom Rule", Initiated by the user | None for this exact action. To raise an alert from a finding through the API, post it with `uam_post_alert` (`UNIFIED_ALERTS.md`) |
| **Mark as suspicious** | EDR events, one or more | Alerts > Endpoint; mitigation follows the endpoint policy | `POST /web/api/v2.1/threats/dv-mark-as-threat`, `status: "suspicious"` |
| **Mark as threat** | EDR events, one or more | Alerts > Endpoint; mitigation follows the endpoint policy | the same endpoint, `status: "threat"` |

Also per the product documentation: not eligible are events with neither `dataSource.name` nor
`dataSource.vendor`, and SentinelOne's own `alert` and `ActivityFeed` records. Mark as alert
raises one alert per mark (marking the same event again duplicates it), at most 20 per minute,
and lets you pick which storyline id roots the alert (`src.process.storyline.id` by default, or
`tgt.process.storyline.id`, `src.process.parent.storyline.id`, `osSrc.process.storyline.id`); its
Active Response option (network quarantine, treat as threat) applies to EDR events only.
Permissions: SDL Search Edit (for the Actions menu), "SDL - Mark as alert" Manage, Endpoint
Threats Mark suspicious / Mark threat, and Network Quarantine to isolate.

The API route for suspicious or threat:

```json
POST /web/api/v2.1/threats/dv-mark-as-threat
{"data": {"events": [{"storyline": "<tgt.process.storyline.id>", "agentUuid": "<agent.uuid>"}],
          "status": "suspicious", "initiatedBy": "dvManual"}}
```

`events` takes 1 to 1000 entries; the spec accepts `agentId` as well and gives `agentUuid`
precedence. Measured 2026-12-10 on S-26.4.2 against a Linux agent in protect mode, with a benign
test binary:

- **`affected: 1` means sent, not done.** The command goes to the agent. Confirm the outcome in
  the activity log (`GET /web/api/v2.1/activities`, the agent's site): 4101 "Mark as Suspicious
  command ... has been sent", then either the threat activities or 4103 with `error:
  "idNotFound"`.
- **The storyline must still be live on the endpoint.** Marking the storyline of a process that
  had exited three minutes earlier failed with 4103 ("the ID does not exist anymore in the
  agent") and raised no alert. Marking a running process worked: within 3 s the analyst verdict
  became Suspicious (2030), the protect policy killed the process (2001), and the file was
  quarantined (2004). Mark promptly. On a detect-only policy, expect the policy to decide
  mitigation (not measured).
- **A suspicious mark mitigates too.** Under a protect policy the marked process was killed and
  its file quarantined. Never mark a storyline whose image is a shared system binary or
  interpreter (`bash`, `python`, `powershell.exe`, or a renamed copy of one) without the user's
  explicit consent: on that endpoint it can be killed and quarantined.
- **What it creates.** A threat (`GET /threats?ids=...`) with `detectionEngines` Manual,
  `initiatedBy: "dv_command"`, `initiatingUsername` set to the caller, and `threatName` set to
  the file name; and a UAM alert (severity Medium here, product CWS for this Linux agent) named
  after the file and the storyline's behavioural indicator ("<file> - Creation of a suspicious
  executable file detected" in this test), whose `analystVerdict` the mark set to
  `TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS` within a second (activity 2030). In the `alert` data
  source it shows `finding_info.analytic.name` `Deep Visibility Command` and no
  `finding_info.analytic.uid`.
- **Blocklist.** `status: "suspicious"` added no blocklist entry. The endpoint description says a
  threat mark adds the item to the blocklist, so `status: "threat"` on a shared binary can block
  that hash across the scope. Test with a file whose hash is unique.

Treat these as actions with side effects: confirm with the user before marking, and close test
alerts with a note.

---

## Anti-patterns to avoid

- **Looping per-ID calls** when a `…/actions/...` filter-based endpoint exists. S1 is built for bulk filter ops; looping will hit rate limits fast.
- **Manual `skip`/`limit` math**: the cursor cap kicks in at 1000 items. Follow `pagination.nextCursor` with `s1_api_get`, or on the host use `client.paginate()` / `iter_items()`, which cursor-page automatically.
- **Using the legacy `/dv/init-query` + `/dv/query-status` + `/dv/events` flow**: deprecated and sunset 2027-02-15. Use LRQ with `queryType="LOG"` instead (see Section 4).
- **Trusting `totalItems`** on restricted-scope accounts: it reflects what the token can see, not the tenant total.
- **Re-reading `spec/swagger_2_1.json`** (14 MB) into context. Use the per-tag reference file or `search_endpoints.py`.
- **Reaching for an HA watchdog when a scheduled rule would do**: "run this query on a schedule and alert if rows > 0" belongs in `cloud-detection/rules` with `queryType: "scheduled"` + `queryLang: "2.0"`. The HA watchdog is the right answer when the scheduled evaluator rejects the query (`datasource`, `savelookup`, `now()`, time-shifted `timebucket`, unrestricted joins, results past the ~1,000-row cap, or an alert body built from the result). Both are supported; pick by what the query needs.
