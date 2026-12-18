# Playbook: RemoteOps results to SDL

Run a RemoteOps Data Collection script on chosen endpoints and land its results in the Singularity
Data Lake as structured, queryable events, with no parser and no HEC token on the endpoint. Use it
for any fleet inventory the EDR does not record on its own (crypto inventory, installed software
checks, configuration audits), then build dashboards and scheduled detections on the results.

Tools: `s1_api_get` / `s1_api_post` and `powerquery_run` in s1-secops-mcp. Endpoint reference:
`mgmt-console-api/references/tags/RemoteOps_Scripts.md`. A packaged example built on this playbook:
`references/pqc-readiness.md`.

## Invocation prompt (natural language)

> "Run `<script>` on these endpoints and send the results to the Data Lake."
>
> "Why are my RemoteOps results not showing in Event Search?"

## Parameters (ask few; default the rest)

| Parameter | Default | Ask? |
|---|---|---|
| Script | the library script the user names | yes; resolve the name to an id (`GET /web/api/v2.1/remote-scripts`) |
| Endpoints | none | yes, always: explicit agent ids, never a whole site or OS |
| Data Export Profile | the profile whose destination is this Data Lake | yes when there is more than one (`GET /web/api/v2.1/remote-ops/data-exporter/destination-profiles` with `scopeLevel` `account` or `site` and `scopeId`; without them the call returns 500) |
| Keyword | a short name for the run | no |
| Timeout | the script's own setting; at least 600 s for scans that write a results file at the end | no |
| Approval | `requiresApproval: true` | no |

## Prerequisites

- **Licence and site:** RemoteOps (Remote Script Orchestration) on the site, plus Data Lake ingest
  and retention.
- **Role:** RemoteOps view, view output, and run Data Collection scripts (upload too when the script
  is not in the library). Uploading, editing and running Data Collection scripts are protected
  actions: the console user re-authenticates with 2FA or SSO.
- **Data Export Profile:** a destination profile pointing at this Data Lake. Without one there is
  nowhere to send results. An administrator creates it with the console scope set to the account or
  site: Policy & Settings > Endpoint/Cloud Workload Security > RemoteOps Settings > Data Export >
  Add New Credential (name, a Data Lake Log Write Key from API Keys > Log Access Keys, and the XDR
  URL for the region, for example `https://xdr.us1.sentinelone.net`), or with Create New Profile in
  the Run Script wizard. It needs the Manage
  Destinations permission. The user enters the key; never handle it on their behalf.
- **Agents:** a file written to `S1_OUTPUT_DIR_PATH` (the preferred location) is collected on
  Windows 23.1+, macOS 23.1+ and Linux 23.2+; a file at `S1_XDR_OUTPUT_FILE_PATH` on macOS and
  Linux 22.4+ and on current Windows agents. Agents at 22.3 or lower collect one fixed file, `C:\ProgramData\Sentinel\RSO\dataset.json`
  (Windows), `/var/sentinelone/rso/dataset.json` (macOS) or `/opt/sentinelone/rso/dataset.json`
  (Linux), or the paths given in "Specify paths to collect results from".
- **Script type:** Data Collection, not Action.

## Steps

1. **Resolve ids.** Script id, the explicit agent ids (`GET /web/api/v2.1/agents` with
   `computerName__contains` or `uuids`), and the Data Export Profile id. Show the user the list
   before anything runs.
2. **Check guardrails (when the site uses them).** `POST /web/api/v2.1/remote-scripts/guardrails/check`
   with `{"data": {"scriptId": "<id>", "agentIds": [...]}}`. Read `data.requiresApproval` in the
   body, not only the HTTP status. A run that matches a guardrail waits under Pending Requests and
   the requester cannot approve it.
3. **Run.** On the user's yes:

   ```json
   POST /web/api/v2.1/remote-scripts/execute
   {
     "filter": { "ids": ["<agentId>", "..."], "osTypes": ["windows"] },
     "data": {
       "scriptId": "<scriptId>",
       "taskDescription": "<what and why>",
       "outputDestination": "SingularityXDR",
       "destinationProfileId": "<profileId>",
       "singularityxdrKeyword": "<keyword>",
       "scriptRuntimeTimeoutSeconds": 600,
       "requiresApproval": true,
       "inputParams": ""
     }
   }
   ```

   `filter` is required and sits next to `data`. One call per OS keeps each batch on the right
   script. `SingularityXDR` is the console's "Singularity Data Lake" destination. Keep batches to
   about 25 agents. Do not retry a timed-out execute call: read the task status first, or you start
   a second run.
4. **Watch the task.** `GET /web/api/v2.1/remote-scripts/status?parentTaskId=<id>` for per-agent
   status (the endpoint requires `parentTaskId` or `parentTaskId__in`). A completed task is not
   proof of delivery (see Known constraints).
5. **Prove it landed.** Query the records by `task.parentId` (below), per agent. An agent with records but no final or
   summary record was cut off; an agent with nothing at all did not deliver.
6. **Build on it.** Dashboards and scheduled rules read the same events (`sdl-dashboard`,
   `powerquery`). Prove each rule with `detection-testing.md` before enabling it.

## How results land

The script writes its records to a results file (JSON Lines in `S1_OUTPUT_DIR_PATH`, or a JSON
array at `S1_XDR_OUTPUT_FILE_PATH`). The agent ships the file to the Data Lake, where the records
are queryable in Event Search (XDR view) with no parser, one event per record, the script's own
fields at the top level and the script's JSON types kept (numbers stay numbers).

Every event from the run carries the same RemoteOps context:

| Field | Meaning |
|---|---|
| `dataSource.name` | `SentinelOne` |
| `event.type` | `RemoteOps Scripts` (also in `event.category` and `dataSource.product`) |
| `task.type` | `RemoteOps` |
| `task.parentId` | the run: the `parentTaskId` the execute call returns |
| `task.id` | the task on one endpoint |
| `task.runScript.name` | the script file name |
| `agent.uuid`, `endpoint.name`, `endpoint.ip.address`, `endpoint.os` | the endpoint |
| `site.id`, `site.name` | the endpoint's site |
| `artifact.type` | `stdout` or `stderr` on console output events; absent on results records |
| `task.runScript.stdData`, `task.runScript.stdLineNumber` | one line of console output, as text, and its line number |

Console output lands as well: each stdout and stderr line is its own event, with the text in
`task.runScript.stdData` and not parsed into fields. Count results with a field only the script
writes (a marker field), so console lines are never counted as records.

Records per endpoint for a run:

```text
event.type = 'RemoteOps Scripts' task.parentId = '<parentTaskId>' <marker_field> = *
| group records = count() by agent.uuid, endpoint.name
| sort -records
| limit 100
```

Console output for the same run:

```text
event.type = 'RemoteOps Scripts' task.parentId = '<parentTaskId>' artifact.type = *
| group lines = count() by artifact.type, endpoint.name
| limit 100
```

Before writing any panel, read a few records (`powerquery_schema_discover`, or `powerquery_run`
with `queryType: "LOG"`) and confirm the script's field names and types.

## Writing a script for this path

- Write one record per line or one JSON array, UTF-8 without a BOM, once, at the end of the run.
- Name the file `.json`, `.jsonl` or `.csv`. Those are parsed into fields; any other extension is
  sent as text, one event per line.
- Put a constant marker field on every record and a scan id, and finish with one summary record
  (status, counts, limits), so a cut-off run is visible as records without a summary.
- Print only the summary to stdout. Report errors in the summary, not by failing silently.
- Never put tokens, HEC URLs or secrets in an endpoint script.
- Keep the scan budget well under the timeout: a run killed before it writes the file sends nothing.

## Validation

- Every targeted agent has records for the run's `task.parentId`, and each has its summary record.
- Records carry `agent.uuid`, which host counts key on.
- Field types match what the panels and rules expect.

## Known constraints

- **Check the Data Export Profile first.** Data Lake delivery needs a profile whose destination is
  the Data Lake; without one there is nowhere to send results.
- **A profile the token can list is not always one the run may use.** An account-scoped token
  lists Global profiles too, and execute answers 403 "Destination profile is not allowed" for them.
  Use a profile whose `scopePath` includes the run's account (for example
  `Global\<account name>`); create one there if none exists.
- **The profile listing returns each profile's Data Lake API key.** Never print or store it; show
  only the name, id, destination URL and scope.
- **Judge delivery by the records.** A task status describes the script run; the records in the
  Data Lake show what arrived. Re-run only the agents with no summary record. "Cannot upload files
  to destination" is a failure status; on agents at 22.3 or lower it means the results path given
  does not exist.
- **Timeout below the scan time loses everything.** The file is written at the end; set the timeout
  well above the scan budget (600 s for a 420 s scan).
- **Never target by site or OS alone.** Play on a library script opens the run wizard for every
  endpoint in scope with that OS. Select endpoints first, or pass explicit ids.
- **Search the XDR view.** RemoteOps results are queryable in the XDR view of Event Search.
- **Approvals expire.** A pending approval request expires after 7 days; the requester cannot
  approve their own run.
- **Timeout range.** A run accepts 60 to 172,800 seconds; a task with no agent response for 5
  minutes moves to Expired.
