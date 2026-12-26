# Common workflows

Ready-to-adapt multi-step recipes for the most common pre-sales / SecOps requests. Each lists the minimum set of endpoints you need to orchestrate, with the params that actually matter. The snippets use the Python client's call shape (`c.get`, `c.post`, `c.put`, `c.iter_items`) because it reads compactly. In any MCP client, run each call with the matching `s1-secops-mcp` tool: `c.get(path, params=...)` is `s1_api_get` with `path` and `params`, `c.post(path, json_body=...)` is `s1_api_post` with `path` and `body`, and so on; follow `pagination.nextCursor` for `iter_items`. The Python client itself (`S1Client`, `scripts/call_endpoint.py`) is host-only: it runs from a local shell on the user's machine with credentials from environment variables or the OS keychain.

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

UAM alerts have a third confidence level, `INFORMATIONAL`: detections from pre-production or suppressed logic that never trigger automatic mitigation. They are **hidden from unfiltered UAM alert lists and from `| datasource alerts`**; filter `confidenceLevel` for `INFORMATIONAL` explicitly to see them. Include them in a full sweep and when explaining "why didn't this mitigate"; leave them out of an escalation queue unless corroborated. See `UNIFIED_ALERTS.md`, "Schema details you need to know".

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
    "tenant": False,            # with accountIds: the account the user named
    "accountIds": [account_id], # tenant: True only on a single-account token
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

- `queryType: "PQ"` runs a PowerQuery; `queryType: "LOG"` runs S1QL log search. Both replace the deprecated `/dv/*` query endpoints.
- The `X-Dataset-Query-Forward-Tag` response header from the launch must be echoed on every subsequent GET/DELETE. GET/DELETE without it is rejected.
- One token sustains about 30 calls/s; only launches are throttled. For multi-slice parallel runs over long windows (7d+), see the `powerquery` skill's `references/lrq-api.md` for slicing (15 x 2d with 15 in flight for 30 days) and merge patterns.
- For interactive hunts, the `powerquery_run` MCP tool runs this same LRQ pattern for you (launch, poll, forward tag, cancel, `slices` for long windows); hand-roll it only for host-side scripts.
- **LOG queries have a different body shape than PQ.** A `LOG` body is `{queryType: "LOG", log: {filter, limit}}`, NOT `{pq: {query, resultType: "LOG"}}` (the latter returns HTTP 400). LOG also has a server-side `log.limit` cap (typically 5000) and truncates at it without an error; detect cap-hit (`len(matches) == log.limit`) and subdivide the slice. For multi-slice or long-running LOG investigations, use the per-slice checkpoint pattern. Full LOG-specific guidance, including the investigation-noise separator (partition on `dataSource.name` presence) for identity hunts, is in `references/lrq-api.md`.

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

Exclusions v2.1 (`/exclusions-v2`) is the current API; prefer it where the console offers it.

---

## 9. Report a tenant's capability snapshot (perfect for pre-sales demos)

Run the read-only smoke test sweep from the user's host (it calls the tenant directly, so it does not run in a client sandbox such as Claude Cowork's) and capture which endpoints are reachable on this tenant:

```bash
python3 scripts/smoke_test_queries.py --workers 12
# writes references/tenant_capabilities.{json,md}
```

Then filter future searches to only what works:

```bash
python3 scripts/search_endpoints.py "threats" --only-works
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
        "treatAsThreat": "UNDEFINED",  # required on scheduled rules by the MCP payload checks
        "networkQuarantine": False,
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
- Through the MCP, send the same body with `s1_api_post`. It checks the payload and lints `scheduledParams.query` before sending, and refuses a problem with the fix rather than rewriting the body (`skipRuleChecks` / `skipLint` override their own check only). See "Checks on save" in [detection-rules.md](detection-rules.md). Check the query first with `powerquery_lint`.
- The query string lives in `data.scheduledParams.query`. The `data.s1ql` field is for `queryType: "events"` (S1QL log-search) rules.
- Do NOT include `disableAgentMitigation`, `treatAsThreat: "Malicious"`, or `activeResponse` on scheduled rules. `disableAgentMitigation` returns HTTP 400 `Unknown field`. Mitigation actions are not supported on scheduled rules; the verdict surfaces via severity.
- **Asset/entity binding:** a scheduled-rule alert shows "Unknown Device" unless you set `data.entityMappings: [{"columnName": "<output column>"}]` (the UI's "Entity column mapping") referencing column(s) the query outputs from its `| group`, e.g. `| group count = count() by endpoint.name = device.hostname, src_ip = src_endpoint.ip` (a body with `| columns` and no `group` is rejected at save: `must include a 'group' command`). Projecting the columns alone is not enough; the `entityMappings` declaration is what binds the asset. Confirmed live. Other full-rule options (UI ↔ API field) are catalogued in `powerquery/references/detection-rules.md`.
- **Enable after create.** A new rule can be stored as `Draft` whatever `status` the POST sent. Always follow the create with `PUT /web/api/v2.1/cloud-detection/rules/enable` (`{"filter": {"ids": [...]}}`); it is harmless on a rule that is already activating. Then poll `status` (and `statusReason`) until `Active`, which can take up to an hour.
- **When test events must arrive.** An `events` or `correlation` rule evaluates only events that arrive after it is `Active`. A `scheduled` rule reads its lookback window on each run, so events sent earlier count if they are still inside the lookback at the first run after activation; keep the lookback long enough, or send the events again while the rule activates.
- **If the POST returns a feature-not-enabled / unlicensed response, stop and tell the user to enable Scheduled Detections on the tenant.** Do not downgrade to S1QL or retry as `queryType: "events"` on your own.
- To list scheduled rules: `GET /web/api/v2.1/cloud-detection/rules?accountIds=...&isLegacy=false`. The `isLegacy=false` is required or the list call returns zero results for scheduled rules. `s1_api_get` and `scripts/s1_client.py` add it when you leave `isLegacy` unset; send it explicitly from any other client.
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
precedence. Tested against a Linux agent in protect mode, with a benign test binary:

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

## 12. Remote Shell: who can open it, and who turned it on

**Only a console user can run Remote Shell.** A service-user token is refused on the session
endpoints: `POST /web/api/v2.1/agents/actions/can-start-remote-shell` returns HTTP 400 `Service
users are not allowed to initiate remote shell`. Starting a session
also needs the user's 2FA code and the console websocket, so this skill does not open sessions; to
inspect one, ask the user to open it in the console.

**Is a session open now.** `GET /web/api/v2.1/agents?ids=<agentId>` returns
`inRemoteShellSession: true` while a session is open, and `allowRemoteShell` says whether the
agent's policy permits one. On Windows the session shell is `powershell.exe` started by
`conhost.exe`, which `SentinelRemoteShellHost.exe` starts; soc-investigator
`references/evidence-and-verdict-discipline.md` has the full chain and what it raises.

**Who turned it on.** A group-level change is activity type 87 in `dataSource.name='ActivityFeed'`,
with `primary_description` "Enable remote shell setting was changed to on|off for <group>",
`data.new_value` (true or false), the user (`data.username`, `data.user.*`), `data.ip_address` and
`data.source_type`. `data.source_type` reads `API` for changes made in the console UI as well, so it
does not separate a script from a person. The account-level state is inside activity 5041, in
`data.setting_message` ("Remote Shell: Enabled"). To list group-level changes:

```text
dataSource.name='ActivityFeed' activity_type='87'
| columns time, primary_description, data.new_value, data.username, data.ip_address, data.source_type
| sort -time
| limit 50
```

A setting turned on by an unexpected user, from an unexpected IP or outside a change window, is
worth a question: Remote Shell gives full shell access to every endpoint in that scope.

**Who opened a session, and when.** Each session writes four activities in
`dataSource.name='ActivityFeed'`, all sharing the session ID in `data.channel_id` (observed
on a Linux agent):

| `activity_type` | Meaning | Useful fields |
|---|---|---|
| `3200` | The user initiated a Remote Shell session | `data.username`, `data.user.email`, `data.user.id`, `agent_id`, `data.computer_name` |
| `3201` | The session was created on the agent (`data.name` `rsh.created`) | as above |
| `3203` | The session ended (`data.name` `rsh.terminated`) | `data.reason` (`webTerminated` when the user closed it in the console), `data.description` |
| `3400` | The agent uploaded the session transcript | `data.uploaded_filename`, `data.download_url` (`/agents/<agentId>/uploads/<activityId>`) |

The transcript is a ZIP whose password is the session ID. It records what was typed, built-ins
included, so for an investigation it is the primary evidence of what the session did. A service-user
token can fetch it, even though it cannot open a session: `s1_api_download` on
`/web/api/v2.1<data.download_url>` returns the ZIP, holding `opt/sentinelone/tmp/remote_shell.log`
(the transcript) and `manifest.json`. To list sessions on one endpoint:

```text
dataSource.name='ActivityFeed' activity_type in ('3200','3201','3203','3400')
  data.computer_name='<endpoint>'
| columns time, activity_type, data.channel_id, data.username, data.reason, primary_description
| sort time
| limit 200
```

**The session in EDR telemetry.** On a Linux agent (26.3.1) the session shell
is a `/bin/bash` that starts its own storyline, with no parent process recorded, within a second of
activity `3201`. Every command typed is a child `Process Creation` in that storyline; shell
built-ins such as `printf` create no process and so appear only in the transcript. When the session
closes, the shell writes the user's `.bash_history`. To link an alert to a session, match the
alert's storyline to that parentless shell by time, then read the transcript. The transcript holds
the session's commands in plain text once decrypted: treat it as sensitive, and redact any secret
typed into the session before quoting it.

**Larger terminal.** The Remote Shell terminal fills the window on console S-26.3.6 or later (not
self-hosted consoles), with Windows and macOS Agent 26.2 or later and Linux Agent 26.1 or later.
Other agents use a fixed 79-character terminal. There is nothing to configure, and the API is the
same.

---

## Anti-patterns to avoid

- **Looping per-ID calls** when a `…/actions/...` filter-based endpoint exists. S1 is built for bulk filter ops; looping will hit rate limits fast.
- **Manual `skip`/`limit` math**: the cursor cap kicks in at 1000 items. Follow `pagination.nextCursor` with `s1_api_get`, or on the host use `client.paginate()` / `iter_items()`, which cursor-page automatically.
- **Using the legacy `/dv/init-query` + `/dv/query-status` + `/dv/events` flow**: deprecated and sunset 2027-02-15. Use LRQ with `queryType="LOG"` instead (see Section 4).
- **Trusting `totalItems`** on restricted-scope accounts: it reflects what the token can see, not the tenant total.
- **Re-reading `spec/swagger_2_1.json`** (14 MB) into context. Use the per-tag reference file or `search_endpoints.py`.
- **Reaching for an HA watchdog when a scheduled rule would do**: "run this query on a schedule and alert if rows > 0" belongs in `cloud-detection/rules` with `queryType: "scheduled"` + `queryLang: "2.0"`. The HA watchdog is the right answer when the scheduled evaluator rejects the query (`datasource`, `savelookup`, `now()`, time-shifted `timebucket`, unrestricted joins, results past the ~1,000-row cap, or an alert body built from the result). Both are supported; pick by what the query needs.
