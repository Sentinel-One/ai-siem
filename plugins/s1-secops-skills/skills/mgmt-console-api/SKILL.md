---
name: mgmt-console-api
author: Prithvi Moses <prithvi.moses@sentinelone.com>
description: >-
  Use whenever the user wants to query, update, create, or act on a SentinelOne Management Console: threats, alerts, agents, sites, accounts, groups, exclusions, RemoteOps, Deep Visibility, Hyperautomation, Unified Alert Management (UAM), automatic alert action rules, log collection rules, cases (Case Management), Purple AI, IOCs, or any other S1 Mgmt API resource. Trigger on "console", "query/update/create console", "SentinelOne", "S1", "UAM", "/web/api/v2.1/...", S1 agent/threat/site IDs, asks for the fields an API call needs, or asks like "list endpoints", "triage alerts", "add note to alert", "open a case", "create an IOC", "isolate endpoint", "run RemoteOps", "collect log files from my servers". Alerts: GraphQL UAM (/web/api/v2.1/unifiedalerts/graphql) first, REST /cloud-detection/alerts second. Covers the S1 Mgmt REST API (843 ops, v2.1), UAM GraphQL and Purple AI GraphQL through the s1-secops-mcp tools (s1_api_*, uam_*, case_*, purple_ai_query, purple_ai_alert_summary), plus an endpoint index.
---

# SentinelOne Management Console API

Covers the SentinelOne Management Console API (Swagger 2.0, spec version 2.1, 843 operations) with a compact endpoint index, per-tag reference files, and the `s1-secops-mcp` MCP tools that make the calls.

## First: is the server connected?

Look in your tool list for the `s1-secops-mcp` tools, such as `powerquery_run` and `s1_api_get`. They can carry a prefix. If your client loads tools on demand, search for them first.

**If they are not there, stop.** Tell the user that the `s1-secops-mcp` server is not connected, and that they need to connect it. Do not run the Python scripts in this skill, do not write a script, and do not call the console over HTTP yourself, even if that would work. The server is what enforces read-only mode, access control and the audit trail. The only exception is a user who asks for the host scripts by name.

> **Primary path: the `s1-secops-mcp` MCP tools.** Every console call in this skill runs through them: `s1_api_get` / `s1_api_post` / `s1_api_put` / `s1_api_patch` / `s1_api_delete` for REST, `s1_api_download` for binary responses (RemoteOps fetch-files, threat file fetch, exports), `uam_list_alerts` / `uam_get_alert` / `uam_add_note` / `uam_set_status` / `uam_set_verdict` / `uam_assign_alert` / `uam_available_actions` / `uam_post_alert` for alerts, `case_list` / `case_get` / `case_for_alert` / `case_metadata` / `case_rules` and the case write tools (`case_create`, `case_update`, `case_triage`, `case_add_note`, `case_task`, `case_iocs`, `case_post_message`, `case_alerts`, `case_files`, `case_watchers`, `case_assets`, `case_rule_apply`, `case_rules_scope`) for Case Management, `purple_ai_alert_summary` and `purple_ai_query` for Purple AI, and `powerquery_run` / `powerquery_schema_discover` for logs. The server runs on the user's machine, so it reaches `*.sentinelone.net` where a client sandbox such as Claude Cowork's cannot; it reads credentials from environment variables or the OS keychain and masks tokens in all output. If the tools are missing, do not go around the server with a script or your own HTTP calls: say that it is not connected, and point the user to the s1-secops-mcp README (`s1-secops-mcp/README.md` in the s1-secops-skills source repo, `mcp/s1-secops-mcp/README.md` in ai-siem; not shipped inside the plugin). For natural-language Purple AI questions use `purple_ai_query` (console token, synchronous): it returns an answer or a draft PowerQuery that Purple does not run, so review the query and run it with `powerquery_run`. Purple AI auto-investigation (`aiInvestigation/run`) needs a browser session and is not exposed.
>
> **The Python clients under `scripts/` are a frozen, host-only fallback.** The `s1-secops-mcp` tools are the supported route; the scripts get no new features. Run them only when the user asks for them. `S1Client` (`s1_client.py`), `call_endpoint.py`, `pq.py`, `inspect_source.py`, `unified_alerts.py`, `uam_alert_interface.py` and the `scope_guard.py` they share work from a local shell on the user's machine, where they read the same environment variables or keychain entries as the MCP server. They cannot reach the tenant from a client sandbox such as Claude Cowork's, so do not try them there and do not treat a proxy error as an empty result.
>
> **Large results:** pass `outputFile` (an absolute path on the user's machine inside `S1_OUTPUT_DIRS`, default home and temp; under the Docker launcher, a path inside the `S1_OUTPUT_DIR` folder it mounted) to `s1_api_get`, `s1_api_post` (GraphQL query pages), `s1_api_download` or `powerquery_run`. The full result is written there and only a summary comes back, so bulk data does not pass through the context window. If the server refuses the path because no folder is shared with the container, tell the user to run `~/.local/bin/s1-secops-mcp-launch.sh install --output-dir <folder>` (Windows: `-OutputDir`) and restart Claude Desktop; do not ask them to set `S1_OUTPUT_DIRS`, which never reaches the container.
>
> **Load this skill BEFORE any console/UAM *write*, not just reads.** Add-note, set-analyst-verdict, set-status, assign, and IOC-create all run through the UAM `alertTriggerActions` mutation with a specific action-id + `OrFilterSelectionInput` shape (see `references/UNIFIED_ALERTS.md`): action ids are `S1/alert/addNote` / `analystVerdictUpdate` / `statusUpdate` / `assignUser` (payload `{assignUser:{value:"<numeric user id>"}}`, `value:null` unassigns; `userEmail` is a ValidationError), and in an MCP client `uam_set_status` / `uam_set_verdict` / `uam_assign_alert` send the console's exact request and verify by re-reading; the alert is targeted by `filter:{or:[{and:[{fieldId:"id",stringEqual:{value:<id>}}]}]}`, the alert id is the FILTER, never the action `id`. Hand-rolling this GraphQL from live schema introspection tends to produce a wrong action-id or filter, which returns an empty result rather than an error. Also: `alertTriggerActions` returns a success-shaped `ActionsTriggered` even when nothing changed, so pass the payload through `action_outcome()` (it reduces the union to `applied` plus the per-alert reasons) **and** re-query (`uam_get_alert`) to confirm the write landed. The refusal reason is in `actions[].failure[].errorMessage`, which is why `trigger_actions` selects that field. Before stating why an action failed, call `available_actions(...)` with a narrow filter and read `isDisabled` / `disabledReason`; `trigger_actions` does this on failure (`diagnose_failures=True`) and `explain_action_failure` reports `not_offered` / `disabled` / `offered`. Availability is filtered by the caller's permissions AND the alert type (one token can be offered `statusUpdate` on a native STAR alert and not on one ingested via `/v1/alerts`, while a console user session performs either), and is scope-sensitive (`S1/incident/*` is `INCIDENT_ACTIONS_ONLY_AVAILABLE_FROM_SITE_VIEW` under ACCOUNT, enabled under SITE). So `not_offered` means this identity lacks what this alert needs: check the service user's UAM permissions, and see `hyperautomation/references/integration-catalog.md` for native write-back actions.

## First step: token scope

Before the first query or console call:

- Find out what the token reaches: `s1_api_get` on `/web/api/v2.1/user` (`data.scope`) and on `/web/api/v2.1/accounts` with `countOnly=true` (`pagination.totalItems`).
- If it reaches more than one account, ask the user which account or site to use (with a question tool if your client has one). Never pick one yourself.
- Pass it as `scope` on every call. Never run unscoped or `"all"` unless the user explicitly asked for every account.
- `S1_SCOPE` sets the default scope.

## Setup: credentials live in the OS keychain or the environment

There is no credentials file. Each value resolves per name: environment variables first, then the OS keychain (service `sentinelone-mcp`, account `<profile>:<NAME>`, profile from `S1_PROFILE`, default `default`). The user stores the values once on their own machine:

```bash
s1-secops-mcp setup            # prompts without echo, stores in the keychain, verifies read-back
s1-secops-mcp status           # shows where each value comes from, masked
s1-secops-mcp forget --name S1_CONSOLE_API_TOKEN   # remove one value
```

| Name | What it is |
|---|---|
| `S1_CONSOLE_URL` | Tenant console URL (no trailing slash, no `/web/api/v2.1`). |
| `S1_CONSOLE_API_TOKEN` | API token from Settings → Users → Service Users. Authorises REST, UAM GraphQL, LRQ and SDL config calls. |
| `S1_HEC_INGEST_URL` | Regional ingest host (see [SentinelOne Endpoint URLs by Region](https://community.sentinelone.com/s/article/000004961)). Needed only to push alerts into UAM (`uam_post_alert`) or ingest logs. |
| `S1_HEC_TOKEN` | SDL Log Write Key, used only for raw log ingest (`hec_ingest`, see the `sdl-api` skill). UAM alert ingest uses the console token instead. |
| `S1_SCOPE` | Optional default `S1-Scope`, `<accountId>` or `<accountId>:<siteId>`. |

IOC writes (`/threat-intelligence/iocs`) refuse a token whose user spans several accounts (HTTP 403, code 4030010). The user needs a console API token minted at a single account or site, stored in its own keychain profile (`s1-secops-mcp setup --profile <name>`) and served by a second MCP entry with `S1_PROFILE=<name>` (or made the default token).

If a tool reports a missing credential, stop and ask the user to run `s1-secops-mcp setup` on their machine. Never ask the user to paste a token into the chat, and never write a token to a file.

## Workflow

When the user asks for something involving the S1 API, follow this pattern:

1. **Find the right endpoint.**
   - If the user's ask is verb-shaped ("list / count / isolate / hunt …") and you need orientation, read `references/CAPABILITY_MAP.md` first; it's a compact per-tag summary of what verbs each resource supports.
   - For a specific multi-step task ("threat triage", "endpoint isolation", "DV hunt"), `references/WORKFLOWS.md` has ready-to-adapt recipes.
   - For cases (an incident grouping alerts, with its own status, verdict, notes, tasks, IOCs and creation rules), read `references/CASE_MANAGEMENT.md` and use the `case_*` tools. Case state and alert state are independent: closing a case does not close its alerts.
   - For asset inventory counts, coverage and Missing Protection, unprotected endpoints, or one asset's criticality, tags and alert counts, read `references/ASSET_INVENTORY_GRAPHQL.md` and use the `asset_inventory_*` tools (GraphQL; the `surface:` argument is the console view).
   - To collect log files from machines that already have the agent ("collect the logs in this folder from my servers"), read `references/LOG_COLLECTION.md`. The answer always covers the rule, the parser and the check.
   - For automatic alert actions (rules that change an alert as it arrives, and their daily limit), read `references/platform-controls.md` (Automatic alert actions).
   - For vulnerability or misconfiguration findings (CISA KEV, exploited in the wild, EPSS, exploit maturity, affected assets, fix versions), read `references/XSPM_FINDINGS_GRAPHQL.md` and use `s1_api_post` on the XSPM findings GraphQL (a read; pass `outputFile` for pages you will process).
   - Otherwise go straight to `scripts/search_endpoints.py` with a keyword matching the user's intent. It ranks results by relevance (path segment hits + verb intent + tag) and supports synonyms ("isolate" → "disconnect", "endpoint" → "agent"). Add `--only-works` to restrict to endpoints confirmed reachable on this tenant by the most recent smoke test.
2. **Read the per-tag reference.** Open `references/tags/<Tag>.md` (names match the table in `references/TAG_INDEX.md`) to see full parameter lists, descriptions, required permissions, and response codes for that group. Only read the tag file(s) relevant to the task; don't read them all.
3. **Call the endpoint.** Use the MCP tools: `s1_api_get` for reads (issue independent GETs as parallel tool calls in one turn), `s1_api_post` / `s1_api_put` / `s1_api_patch` / `s1_api_delete` for writes, `s1_api_download` for binary responses. On the user's host (a local shell), `scripts/call_endpoint.py` and `S1Client` from `scripts/s1_client.py` remain available for loops, joins, and transforms; `c.get_many([(path, params), ...])` fans out in parallel over pooled connections.
4. **Paginate correctly.** S1 list endpoints use cursor-based pagination. With `s1_api_get`, pass `limit` and follow `pagination.nextCursor` with `cursor=<value>` until it is null; for a full export, write each page to its own `outputFile`. On the host, the client's `paginate()` and `iter_items()` handle this automatically. Avoid manual `skip`/`limit` math, which caps at 1000 items.
5. **Summarize the result for the user.** Don't dump raw JSON unless asked. Prefer a short prose summary plus a table or CSV/XLSX if the volume warrants.

## GET vs POST: the rule you must follow

The S1 API uses **GET for every read operation**, listing, counting, and exporting. POST is only for actions and mutations. Violating this produces HTTP 404, not a permissions error, because the path simply does not exist.

**Read (always GET):**

| Intent | Correct endpoint |
|---|---|
| List agents | `GET /web/api/v2.1/agents` |
| Count agents | `GET /web/api/v2.1/agents/count` → `{"data":{"total":N}}` |
| List threats | `GET /web/api/v2.1/threats` |
| Count threats | `GET /web/api/v2.1/threats?countOnly=true` or check `pagination.totalItems` from any list call |
| Export threats to CSV | `GET /web/api/v2.1/threats/export` (no extra params required) |
| List sites / accounts / groups | `GET /web/api/v2.1/{sites,accounts,groups}`. One site by id: `siteIds` on `/sites` (`ids` returns 400 `Unknown field`) |
| Get system info | `GET /web/api/v2.1/system/info` |

**Write / action (POST/PUT/DELETE):**

- Agent actions (isolate, reconnect, uninstall, scan): `POST /web/api/v2.1/agents/actions/<action>`
- Threat actions (mitigate, verdict, fetch-file): `POST /web/api/v2.1/threats/<action>`
- Mutations (notes, exclusions, IOCs, custom rules): POST/PUT/DELETE on the relevant resource path

**Paths that do not exist; never call these:**

These paths return HTTP 404 and are not in the v2.1 spec. They are plausible-sounding guesses:

| Wrong path | Why you might guess it | Correct alternative |
|---|---|---|
| `POST /web/api/v2.1/agents/ids` | "query agents by IDs" | `GET /web/api/v2.1/agents?ids=<id1>,<id2>` |
| `POST /web/api/v2.1/threats/summary` | "get a threat summary/count" | `GET /web/api/v2.1/threats?countOnly=true` |
| `POST /web/api/v2.1/export/threats` | "export threats" | `GET /web/api/v2.1/threats/export` |
| `POST /web/api/v2.1/threats/count` | "count threats via POST" | `GET /web/api/v2.1/threats?countOnly=true` |
| `POST /web/api/v2.1/agents/summary` | "agent summary" | `GET /web/api/v2.1/agents/count` + `GET /web/api/v2.1/agents` |

If you are about to call `s1_api_post` for a read/count/export operation, stop and switch to `s1_api_get`. Before any `s1_api_post` call, confirm the path exists: `python3 scripts/search_endpoints.py "<keyword>"` (local index search, no network, so it also works in the sandbox), or grep `references/endpoint_index.json`. If the path does not appear, it does not exist.

## Schema details: confirmed on live tenant

These are fields where the obvious guess is wrong. All verified against the live tenant.

The full request-body schema rules for Custom Detection / STAR rules, Saved Filters, and PowerQuery Scheduled Detections (the `queryType` / `queryLang` matrix, the `isLegacy=false` listing rule, confirmed CREATE / PUT / DELETE bodies, and the enable / disable endpoints) live in [references/detection-rules.md](references/detection-rules.md). Read it before composing any POST or PUT to `/cloud-detection/rules` or `/filters`. On a rule create or update, `s1_api_post` / `s1_api_put` check the payload (`queryLang`, and `treatAsThreat: "UNDEFINED"` with `networkQuarantine: false` on scheduled rules) and lint the PowerQuery bodies before sending, and refuse a problem with the fix; `skipRuleChecks` and `skipLint` each override only their own check. `s1_api_get` on the rules endpoint adds `isLegacy=false` unless you set it.

### Alert notes: UAM GraphQL

`deleteAlertNote` has a 30-90 second propagation window after creation before it can be deleted. The mutation uses `alertNoteId`, not `noteId`:

```graphql
mutation del($nid: ID!) {
  deleteAlertNote(alertNoteId: $nid) { data { id } }
}
```

If you call this immediately after creating a note you will get "Alert Note with ID ... does not have mgmt_note_id set". Retry with backoff; the `unified_alerts.delete_alert_note()` helper does this automatically.

## Probing a new tenant

When starting on an unfamiliar tenant, run the non-destructive smoke test once from the user's host (it calls the tenant directly, so it does not run in a client sandbox such as Claude Cowork's):

```text
python3 scripts/smoke_test_queries.py --workers 12
```

It enumerates every GET plus a curated allow-list of read-only query POSTs, records which ones return 200/403/404/etc., and writes `references/tenant_capabilities.md` and `.json`. Useful for "what's this token actually allowed to do" and as a pre-sales capability snapshot. The sweep is read-only, no writes, no agent actions, so tenant start-state and end-state are identical.

## Files in this skill

Every script below that calls the tenant is a host-only fallback (a local shell on the user's machine) that gets no new features; the `s1-secops-mcp` tools are the supported route. Each reads credentials from environment variables or the OS keychain, like the MCP server. In a client sandbox, use the MCP tool named in the Workflow section instead.

- `scripts/s1_client.py`: importable Python client. Handles auth, pooled HTTP connections, retries on 429/5xx, pagination, parallel fan-out via `get_many()`, and optional short-TTL response caching for rarely-changing reads (accounts, sites, groups, system/info, etc.).
- `scripts/call_endpoint.py`: CLI for one-shot calls: `python3 scripts/call_endpoint.py GET /web/api/v2.1/agents --param limit=5`.
- `scripts/search_endpoints.py`: ranked keyword search over the endpoint index, with synonym expansion, `--param` and `--field` filters (an operation that takes a query parameter or request-body field), and an `--only-works` filter that restricts to endpoints confirmed reachable on this tenant. Rows marked `N` carry working notes in the tag file.
- `scripts/describe_endpoint.py`: offline request lookup for one operation: `python3 scripts/describe_endpoint.py PUT /web/api/v2.1/cloud-detection/rules/123`. The path works with or without its leading slash. Prints parameters, the full request body with `$ref`s resolved (required fields and enums marked), permissions and the working notes. `--json` for structured output. Use it before any write whose body you have not built before.

**When you cannot run a script** (no shell, or the command is denied), use the `s1-secops-mcp` tools `s1_api_search_endpoints` and `s1_api_describe_endpoint`. They answer from the same bundled reference, with no console call.

- `scripts/smoke_test_queries.py`: non-destructive sweep of every GET + safe query POST. Writes `references/tenant_capabilities.{json,md}`. Read-only; tenant state unchanged.
- `scripts/purple_ai.py`: Purple AI natural-language wrapper over `POST /web/api/v2.1/graphql`. It sends the browser request shape, which returns `AsimovError` / `SERVICE_ERROR` for service-account tokens. Use the `purple_ai_query` MCP tool for NL queries. Kept for reference only.
- `scripts/call_purple.py`: CLI wrapper for `purple_query()`. Same browser request shape; use `purple_ai_query` instead.
- `scripts/unified_alerts.py`: Unified Alert Management (UAM) GraphQL wrapper over `POST /web/api/v2.1/unifiedalerts/graphql`. Covers the full query + mutation surface (list/filter/group/notes/history/trigger-actions). See `references/UNIFIED_ALERTS.md`.
- `scripts/call_unified_alerts.py`: CLI for UAM: `python3 scripts/call_unified_alerts.py list --filter detectionProduct=EDR --first 10`, `... add-note <id> "…"`, `... set-status --scope <acct> --alert-id <id> RESOLVED`.
- `references/CASE_MANAGEMENT.md`: Case Management reference: the `case_*` tools, behaviour to know before acting (case and alert state are independent, one case per alert, read-then-write updates, CLOSED hidden by default), the `/cases/graphql` request shapes and creation rules (inheritance, six-character expression ids).
- `references/XSPM_FINDINGS_GRAPHQL.md`: vulnerability and misconfiguration findings GraphQL: query document, `FilterInput` shapes and field ids (KEV is a filter, not a field), status values, score bands, sorting, paging, worked requests.
- `references/UNIFIED_ALERTS.md`: UAM reference: operation catalogue, schema details, filter patterns, action catalogue, worked recipes, and the steps from an alert to the event that triggered it.
- `references/TAG_INDEX.md`: table of all 120 tags with file pointers and op counts. Start here when you don't know which tag owns an endpoint.
- `references/CAPABILITY_MAP.md`: per-tag verb-and-resource summary (L=list, G=get-one, C=count, E=export, A=action, F=filter, S=search, X=mutate) plus an "I want to…" quick lookup. Your fastest orientation when you know the verb but not the path.
- `references/WORKFLOWS.md`: ready-to-adapt multi-step recipes: threat triage, endpoint isolation, DV / PowerQuery hunt, RemoteOps, audit trail, tenant capability snapshot, raising an alert from a hunt finding (Event Search Mark as alert / suspicious / threat and `dv-mark-as-threat`), Remote Shell (who can open it, who turned it on), etc. Each lists the endpoints you actually need and the params that matter.
- `references/tenant_capabilities.{json,md}`: auto-generated by `smoke_test_queries.py`: per-endpoint status (200/403/404/etc.) for the configured tenant. Regenerate whenever the token or tenant changes. The committed copy is a worked example from a lab console and records the console release, not the console address.
- `references/endpoint_index.json`: compact machine-readable index (one entry per op). Used by `search_endpoints.py` but can be read directly if you need to filter programmatically.
- `references/tags/<Tag>.md`: per-tag reference with parameters, descriptions, and required permissions. Load only the files you need.
- `references/common_params.md`: shared query params (`skip`, `limit`, `cursor`, `sortBy`, etc.) and the pagination pattern.
- `references/POWERQUERY_RECIPES.md`: PowerQuery / SDL query recipes tested on-tenant: indicator prevalence, PowerShell outbound to public IPs, failed-login triage, storyline activity summary, UAM-indicator SDL crosscheck, endpoint heartbeat. For full PQ language reference use the dedicated `powerquery` skill.
- `references/detection-rules.md`: request-body schema rules for Custom Detection / STAR rules, Saved Filters, and PowerQuery Scheduled Detections (queryType / queryLang matrix, `isLegacy=false` listing rule, confirmed CREATE / PUT / DELETE bodies, enable / disable endpoints).
- `references/platform-controls.md`: automatic alert actions (create, read, update, delete through GraphQL, with action limits), Event control filter syntax, and what Application Control and identity response actions need.
- `references/LOG_COLLECTION.md`: collect host and container logs with the SentinelOne agent: create, check, update, pause and delete log collection rules, and what to do when no events arrive.
- `references/licences.md`: setting account and site SKUs, add-ons and licence settings (account first, then site; site `PUT` rejects `settings`; console label to module name; audit against a golden account and stop on any gap).
- `references/purple-ai.md`: Purple AI GraphQL reference (hosts, endpoints, request shapes, operation flows, Python CLI notes, domain boundary, and the confirmed API-token limitations table).
- `references/querying-logs.md`: the foolproof PowerQuery / LRQ procedure via `scripts/pq.py`, plus the UAM, UAM Alert Interface, data-source and schema discovery, baseline anomaly, CTO reporting, common-workflow, `s1-secops-mcp`, and Hyperautomation operational playbooks.
- `references/python-client.md`: full `S1Client` Python usage examples (single page, `iter_items`, parallel `get_many` fan-out, action POSTs).
- `spec/swagger_2_1.json`, the original full Swagger spec (14 MB). Use `scripts/describe_endpoint.py` to read one operation from it. Never read this whole file into context. `spec/SOURCE` records the console release, build, download date and sha256.
- `references/tags/_notes/<Tag>.md`: hand-written working notes, merged into the generated tag files. Edit notes here, never in `references/tags/`.
- Refreshing the spec: download `/apidoc/swagger_2_1.json` from the console (Help > API Doc), replace `spec/swagger_2_1.json`, update `spec/SOURCE`, then run `python3 tools/build_mgmt_api_refs.py` from the repo root. It replaces the spec's example token values with `<token>`, records the new hash in `spec/SOURCE`, and regenerates the tag files, `endpoint_index.json`, `TAG_INDEX.md` and the table in `CAPABILITY_MAP.md`, and fails on a note that names an operation the spec no longer has. CI runs it with `--check`.
- `tests/test_ioc_lifecycle.py`: reversible CREATE → LIST → DELETE → VERIFY round-trip for Threat Intelligence IOCs. Uses a unique run-tag per invocation, scopes to a single account, and cleans up before exit. Covers the one "create content" path against the S1 detection surface.
- `tests/test_alerts_dual_api.py`: dual-API round-trip for alerts: GraphQL list/detail/addNote/notes/deleteNote plus a parallel REST `/cloud-detection/alerts` read. Demonstrates that UAM GraphQL is the PRIMARY alert surface and REST is SECONDARY, with the note mutation cleaned up before exit (handles the `mgmt_note_id` propagation delay).
- Other `tests/test_*_lifecycle.py` scripts: reversible round trips for custom detection and platform rules, unified exclusions, threat triage, blocklist, asset tags and dynamic tag rules, groups, saved filters (Deep Visibility, Inventory, alert views), Graph Explorer saved queries, scheduled reports, Hyperautomation import, connections and runs, and RemoteOps scripts. Each takes `--site-id` or `--account-id`, fails on a refusal and cleans up in `finally`; most write to the tenant, so run them only on a lab scope. The repository's testing guide lists what each one covers.
- `scripts/pq.py`: host-only PowerQuery runner over the LRQ API, the Python equivalent of the `powerquery_run` MCP tool. Wraps launch/poll/cancel, auth flip to `Bearer`, `X-Dataset-Query-Forward-Tag` capture, exponential backoff on 5xx/429/connection errors, a relaunch of the whole query (up to 4 times, with backoff) when a throttling or backend error persists or a poll returns 404 for an expired query (a 400, or a plain launch 500 from an invalid query, fails without a relaunch), and a best-effort cancel. One call: `run_pq(client, "<query>", hours=24)` returns `{row_count, columns, rows, matchCount, ...}`. Also exposes `list_data_sources(client, hours=24)` (MCP equivalent: `powerquery_enumerate_sources`). In a client sandbox, use `powerquery_run` instead.
- `scripts/inspect_source.py`: host-only, source-agnostic schema discovery (MCP equivalent: `powerquery_schema_discover`, or `powerquery_run` with `queryType: "LOG"` for a larger sample). For any `dataSource.name`, samples raw events via the LRQ `LOG` queryType (or sync `/sdl/api/query` when available) and classifies every attribute the parser emits into `principal_user` / `principal_host` / `principal_ip` / `action` / `temporal` / `network` / `file` / `process` / `grouping_candidate` / `other`. Picks `prim_key` + `action_key` from whatever the source actually carries, so downstream code never hardcodes field names. Exports `discover_schema(client, source, hours, sample, extra_filter, backend, escalate)` and `pick_keys(schema)`; CLI: `python3 scripts/inspect_source.py --source "<name>" --window 24h`. See "Data source + schema discovery" in [references/querying-logs.md](references/querying-logs.md).
- `scripts/uam_alert_interface.py`: host-only UAM (Unified Alert Management) Alert Interface client (MCP equivalent: `uam_post_alert`) for pushing OCSF alerts INTO UAM via `POST /v1/alerts` on the SentinelOne ingest host (e.g. `ingest.us1.sentinelone.net`, the same host used for log ingest). Handles the gzip-compressed concatenated-JSON body, `Bearer` auth (the endpoint rejects `ApiToken`), and the `S1-Scope` header. Exposes `UAMAlertInterfaceClient`, plus `build_file_indicator()`, `build_process_indicator()`, `build_network_indicator()`, and `build_alert_referencing()` payload helpers. URL defaults to `https://ingest.us1.sentinelone.net`; override via `S1_HEC_INGEST_URL` from the environment or the keychain. Indicators are carried inline in the alert's `finding_info.related_events[]` and sent with `post_alerts([alert], scope=...)`. The module has no `post_indicators()` or `post_alert_with_indicators()`, because the `/v1/indicators` endpoint is not reachable.
- `tests/test_uam_alert_interface_single.py` and `tests/test_uam_alert_interface_batch.py`: reversible write-side round-trips into UAM. Each makes one `post_alerts([alert], scope=...)` call with the indicators carried inline in `finding_info.related_events[]` (one indicator in the single test, three across OCSF 1001/1007/4001 in the batch test), asserts that exactly one request went out, polls UAM GraphQL until the alert surfaces, verifies the indicators and their observables, then closes via bulk-ops with status=RESOLVED and analystVerdict=TRUE_POSITIVE_BENIGN. The worked example in [references/querying-logs.md](references/querying-logs.md) is the same shape.
- `tests/test_ingestion_gateway_alert_with_indicator.py`: a pointer stub. Prints a pointer to `test_uam_alert_interface_single.py` and exits 2 when invoked directly, guarded so `unittest discover` can still import it. There is no `scripts/ingestion_gateway.py`.
- `scripts/build_source_report.py`: collector for the CTO report pipeline. Runs dimension probes + per-principal mix + timeline for a named data source via `scripts/pq.py` and writes `reports/<slug>_<window>/data.json`. Outputs to a per-source subfolder so multiple sources and windows coexist cleanly.
- `scripts/render_charts.py`: pure-function renderer. `data.json` in, PNG charts out under `reports/<slug>_<window>/charts/`. No tenant calls.
- `scripts/build_docx.py` / `scripts/build_pptx.py`: source-agnostic renderers that read `data.json` and emit `<Slug>_CTO_Report_<window>.docx` and `<Slug>_CTO_Deck_<window>.pptx`. Every section is gated on `dims` so dimension-sparse sources render cleanly. See "CTO report generation pipeline" in [references/querying-logs.md](references/querying-logs.md) for the full contract and renderer notes.
- `reports/<slug>_<window>/`: per-run artefact directory. Holds `data.json`, `charts/`, and the rendered `.docx` / `.pptx`. Treat this as the portable unit: move or archive the whole folder.

## Using the client in Python (host only)

On the user's host (a local shell), import `S1Client` from `scripts/s1_client.py` for anything needing loops, joins, or pagination; use `c.get_many([...])` for parallel independent GETs over pooled connections. Credentials come from environment variables or the OS keychain (Python `keyring` package for Windows Credential Manager). Full worked examples (single page, `iter_items`, parallel fan-out, and an action POST) are in [references/python-client.md](references/python-client.md). In a client sandbox, use the `s1_api_*` MCP tools instead.

## Authentication

The API uses header auth: `Authorization: ApiToken <token>`. The SDL REST paths under `/sdl/v2/api/` (datatables, saved searches, LRQ) take the same token as `Authorization: Bearer <token>`; `ApiToken` there returns HTTP 500 "Header must start with Bearer". The MCP tools and the Python client inject the right header; do not hand-roll headers.

Token scopes are enforced server-side. Each endpoint in the per-tag references lists `Required permissions`, if a 403 comes back, the token lacks one of those scopes, and the fix is a new token (not a code change). Surface this clearly to the user.

## Rate limits and retries

The MCP server and the Python client retry automatically on 429 and 5xx with exponential backoff (max 30s), honoring `Retry-After` when present. For bulk operations across thousands of entities, prefer a single filtered action endpoint (`/agents/actions/...`) over a loop of per-ID calls, the API is designed around filter-based bulk ops.

## Destructive actions: confirm first

Many endpoints are destructive or operationally sensitive: disconnect/reconnect agent, uninstall, isolate, shutdown, decommission, script execution via RemoteOps, policy changes, user mutations, account/site deletion. Before firing any `POST`/`PUT`/`DELETE` that affects agents, policies, or tenant config, summarize exactly what will happen (endpoint, filter, estimated scope) and get explicit user confirmation. A 200 response on a wrong filter can isolate thousands of endpoints; there is no undo on many of these.

The safe pattern: run the matching `GET` with `countOnly=true` first to show the blast radius, then the mutating call.

**Read-only mode.** s1-secops-mcp is read-only by default (`S1_READ_ONLY` unset or `true`). `s1_api_put`, `s1_api_patch`, `s1_api_delete`, `uam_add_note`, `uam_set_status`, `uam_set_verdict`, `uam_assign_alert`, `uam_post_alert` and `uam_ingest_alert` are refused in that mode, and `s1_api_post` runs only an allowlist of query POSTs and GraphQL `query` documents. `s1_api_get`, `uam_list_alerts`, `uam_get_alert` and `uam_available_actions` still run. Check the mode before a multi-step change: read it in the server's initialize instructions, or in `mode.readOnly` of the `sentinelone://credentials-status` resource (a local server only; a remote server does not offer it).

- If a write returns "s1-secops-mcp is in read-only mode (S1_READ_ONLY).", stop. Do not retry, and do not route around it with another tool (`s1_api_post` to a different endpoint, a hand-built GraphQL mutation, the host Python client).
- Tell the user which action was refused and how to enable write: Docker launcher `s1-secops-mcp-launch.sh install --read-write` (Windows `-ReadWrite`), then restart your MCP client; Claude Desktop extension (`.mcpb`): turn off "Read-only mode (recommended)"; Node install: `"S1_READ_ONLY": "false"` in the server's `env` block. Detail: `docs/read-only.md` in the source repo (not shipped).
- Offer what you prepared (request body, rule body, note text, verdict and status) as a local file via `outputFile` or your client's file-write tool so nothing is lost.
- Never enable write on the user's behalf by editing their MCP client config.

## Purple AI: natural-language query, alert summary, and auto-investigation

Purple AI covers natural-language to PowerQuery, per-alert summaries, and auto-investigation across three GraphQL endpoints. With an API token, `purpleLaunchQuery NATURAL_LANGUAGE` works through `purple_ai_query` (Purple returns the PowerQuery but does not run it, so review it and run it with `powerquery_run`), and `purpleAlertSummary` works through `purple_ai_alert_summary`. `aiInvestigation/run` needs a browser session and is not exposed. Full endpoint map, GraphQL request shapes, end-to-end operation flows, Python CLI notes, domain boundary, and the API-token limitations table: [references/purple-ai.md](references/purple-ai.md).

## Querying logs via the mgmt console API: the foolproof procedure

Do not hand-roll a `requests.post` for a PowerQuery. Use the `powerquery_run` MCP tool, which handles Bearer auth, the `/sdl/v2/api/queries` path, the mandatory `X-Dataset-Query-Forward-Tag`, account and site scoping (`scope: "<accountId>[:<siteId>]"` becomes `tenant: false` + `accountIds` plus a `site.id` term, which is what narrows a global or multi-account token; unscoped runs across every account the token reaches), transient-error retries, and cancel-on-exit. It also takes `queryType: "LOG"` for raw events with every parsed field (server cap 5000 per query or slice, `truncatedByServerCap` flags more), `slices` (2-15) plus `merge` for long windows, and `outputFile` for bulk results. `powerquery_enumerate_sources` lists data sources and `powerquery_schema_discover` samples a source's fields. On the host, `scripts/pq.py` (`run_pq` / `list_data_sources`) is the Python equivalent. The full playbook (surface-selection table, the 0-rows diagnostic ladder, window-scaling and slicing, LRQ response shape, and the pre-run checklist) is in [references/querying-logs.md](references/querying-logs.md).

## UAM, UAM Alert Interface, data-source discovery, reporting, and Hyperautomation

These operational playbooks are in [references/querying-logs.md](references/querying-logs.md). Open it when the task is one of:

- Unified Alert Management (UAM), the PRIMARY alert API: the GraphQL alerts inbox via the `uam_*` MCP tools (host-only Python: `scripts/unified_alerts.py`), alert vs threat routing, filter shapes, and blast-radius safety. Deeper schema details are in [references/UNIFIED_ALERTS.md](references/UNIFIED_ALERTS.md).
- UAM Alert Interface: pushing OCSF alerts INTO UAM via the ingest host, with indicators carried inline in `finding_info.related_events[]`, plus the required-field constraints and asset-linkage matrix ([references/ASSET_LINKAGE.md](references/ASSET_LINKAGE.md)).
- Data source and schema discovery: `powerquery_enumerate_sources` plus `powerquery_schema_discover` (host-only Python: `list_data_sources`, `inspect_source.discover_schema` / `pick_keys`), and the always-exclude-`logVolume` rule.
- Source-agnostic baseline and anomaly detection (`scripts/baseline_anomaly.py`).
- CTO report generation pipeline (`build_source_report.py`, `render_charts.py`, `build_docx.py`, `build_pptx.py`).
- Common high-value workflows, `s1-secops-mcp` direct-console usage, and the STAR / Custom Detection rule lifecycle notes.
