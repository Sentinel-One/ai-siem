# MCP Tools Reference

Full reference for the tools exposed by `s1-secops-mcp`, the one MCP server in the `sentinelone/secops-mcps` image. For architecture context see [architecture.md](./architecture.md).

Purple AI questions, VirusTotal enrichment and Shodan exposure lookups are built into `s1-secops-mcp` (`purple_ai_query`, `ti_vt_*`, `ti_shodan_*`). To add another MCP server yourself from its official source (for example VirusTotal's hosted MCP for VT Intelligence search, sandbox behaviour summaries and collections), see [connect-optional-tools.md](./connect-optional-tools.md).

---

## s1-secops-mcp

One server, run one of two ways: on the user's machine over stdio (a Node.js process, or the Docker image through the host launcher), or as the remote (HTTP) edition for clients that connect over the network ([remote-server.md](./remote-server.md)). Both serve the same 81 tools from the same code (`mcp/s1-secops-mcp/lib/server-core.js`). Two kinds of tool are listed only when the server can run them. The four threat-intelligence tools need their key, and `skill_script_run` needs Python 3.10 or later, which the Docker image always has. In the image, a client sees 77 tools with no threat-intelligence key, 79 with `VIRUSTOTAL_API_KEY` only and 81 with both `VIRUSTOTAL_API_KEY` and `SHODAN_API_KEY`. A Node.js install on a machine without Python 3.10 lists one fewer. The remote edition never offers `s1_api_download` and drops file-path arguments ([below](#what-the-remote-edition-changes)). Credentials resolve per value from environment variables, then the OS keychain. Setup: [credentials.md](./credentials.md).

### Read-only mode

s1-secops-mcp is **read-only by default**. Every call that would change the tenant is refused before any network request, with a message that explains how to enable write (`S1_READ_ONLY=false`; launcher `install --read-write`, Windows `-ReadWrite`). Every tool stays listed in read-only mode (the threat-intelligence tools still depend on their keys, as above). While read-only, the description of each Write tool starts with `[Disabled: read-only mode, S1_READ_ONLY]`, and each Conditional tool's with `[Read-only mode, S1_READ_ONLY: write forms are refused]`. Every tool carries the MCP annotations `readOnlyHint`, `destructiveHint` and `openWorldHint`. Enabling write, accepted values and the controls that apply when write is on: [read-only.md](./read-only.md). Any other MCP server you connect yourself is not covered by this setting.

| Access | Meaning | Tools |
|---|---|---|
| Read | Always runs | `s1_api_get`, `s1_api_download`, `uam_list_alerts`, `uam_get_alert`, `uam_available_actions`, `purple_ai_alert_summary`, `purple_ai_query`, `ti_vt_lookup`, `ti_vt_relationship`, `ti_shodan_host`, `ti_shodan_dns`, `powerquery_enumerate_sources`, `powerquery_schema_discover`, `powerquery_lint`, `sdl_list_files`, `sdl_get_file`, `sdl_parser_lint`, `sdl_dashboard_validate`, `sdl_list_dashboards`, `sdl_get_dashboard`, `sdl_datatable_list`, `sdl_datatable_get`, `sdl_datatable_quota`, `sdl_datatable_get_content`, `ha_list_workflows`, `ha_get_workflow`, `ha_export_workflow`, `dac_export`, `dac_diff`, `asset_inventory_counts`, `asset_inventory_search`, `asset_inventory_get`, `asset_inventory_filter_values`, `case_list`, `case_get`, `case_for_alert`, `case_metadata`, `case_rules`, `s1_api_search_endpoints`, `s1_api_describe_endpoint`, `ha_find_action`, `skill_script_run` (42) |
| Conditional | Read forms run; write forms are refused while read-only | `s1_api_post`: allowed for GraphQL documents with only `query` operations and, under `/web/api/v2.1/`, `/dv/init-query`, `/cloud-funnel/validate-query`, graph explorer queries (not the saved-query store under `/query/management/`), `available-actions` and `/xdr/assets/tags/count`; every other POST is treated as a write. `powerquery_run`: refused when the query contains `\| savelookup`. `case_post_message`: actions `thread`, `pinned` and `search` run; the others are writes. `case_files`: `list` and `download` run; `upload`, `update` and `delete` are writes. `case_watchers`: `list` runs; the others are writes (5) |
| Write | Refused while read-only | `s1_api_put`, `s1_api_patch`, `s1_api_delete`, `uam_add_note`, `uam_set_status`, `uam_set_verdict`, `uam_assign_alert`, `uam_post_alert`, `uam_ingest_alert`, `hec_ingest`, `sdl_put_file`, `sdl_delete_file`, `sdl_create_dashboard`, `sdl_share_dashboard`, `sdl_save_dashboard_layout`, `sdl_delete_dashboard`, `sdl_datatable_create`, `sdl_datatable_put_content`, `sdl_datatable_update`, `sdl_datatable_delete`, `ha_import_workflow`, `ha_delete_workflow`, `dac_apply`, `case_create`, `case_update`, `case_triage`, `case_add_note`, `case_task`, `case_iocs`, `case_alerts`, `case_assets`, `case_rule_apply`, `case_rules_scope`, `detection_prove` (34) |

Local file output (`outputFile`, `outputDir`, `s1_api_download`) writes only to your machine and is allowed in read-only mode. `dac_diff` sends a POST (`parse-vcs?mode=diff`) that changes nothing on the tenant, so it is classed Read and runs in read-only mode. Each tool heading below carries its access in brackets.

**Behaviour common to every tool:**

- **Redaction.** Token values are masked in every tool response and log line.
- **Large integers.** API and PowerQuery results keep integers beyond 2^53 exact: 17-19 digit ids and nanosecond timestamps come back as strings, not rounded numbers. SDL's own `sum()`, `min()` and `max()` aggregates are floats and stay numbers. Sliced merges add and compare exact integers exactly.
- **`outputFile`.** `powerquery_run`, `s1_api_get`, `s1_api_post`, `s1_api_download` and `ha_export_workflow` accept an absolute `outputFile` path on the machine running the server. The full result is written there and the response carries only a summary (path, bytes, sha256, counts, plus a configurable preview for queries, default 5 rows, and `observedStart`/`observedEnd`/`undatedRows` for LOG exports), so bulk data does not pass through the model's context. The path must resolve inside `S1_OUTPUT_DIRS` (path-list; default: the home and temp directories), symlinks, dot paths and autostart folders (LaunchAgents, Windows Startup) below the root are refused, an existing file is never replaced unless `overwrite: true`, files are created mode 0600, and the path is checked before the API call. Under Docker, only the folder set with `install --output-dir` reaches your machine (mounted at the same path by the macOS/Linux launcher, at `/output` by the Windows launcher). Without it, a path inside the container is lost when the container exits, and a path on your machine is refused. The server in the image refuses both, with that advice.

### PowerQuery tools

**`powerquery_enumerate_sources`** [Read]
Lists every `dataSource.name` active in SDL over the last 24 hours (`hours` to widen, optional `startTime`/`endTime` for fixed historical windows, `scope` for one site). Run this at the start of every session: never assume which sources are present. Returns unique source names, vendors, and categories.

**`powerquery_run`** [Conditional: `| savelookup` is refused while read-only]
Executes a query via the SDL Long-Running Query (LRQ) API: launch, poll, cancel, and launch-429 backoff are handled. Use for threat hunting, baseline queries, custom detection rule validation, dashboard panel validation, and any SDL telemetry question. Parameters beyond `query`, `hours` / `startTime` / `endTime`, `scope` and `maxRows`:

| Parameter | Effect |
|---|---|
| `scope` | `"<accountId>"` or `"<accountId>:<siteId>"`, one account or site under the token. Sent as `tenant: false` + `accountIds` in the launch body, plus a `site.id='<siteId>'` term in the initial filter for a site (the LRQ API has no site field). This is what narrows a global or multi-account token: the `S1-Scope` header alone does not. Unscoped, the query spans every account the token can reach. `scopeApplied` in the response says what was applied. For a leading `\| join` or `\| union` the site term goes into every subquery (lookup-table subqueries are left alone), and `\| datasource vulnerabilities` / `misconfigurations` get `\| filter siteId='<siteId>'`. Lookup tables are per scope (the same path at account and at site scope is two files), and the `S1-Scope` header, which the tool also sends, picks the copy that `\| dataset` and `\| lookup` read, on a global token too. A site scope is refused only for `\| datasource alerts`, which has no site column (use `uam_list_alerts` with `scopeType: "SITE"`). Same rules for `powerquery_enumerate_sources` and the `powerquery_schema_discover` fallback. |
| `queryType` | `"PQ"` (default) runs a PowerQuery pipeline. `"LOG"` runs a raw event search: `query` is a filter expression only (no pipes) and every parsed field of each event comes back in `matches`. Use LOG for evidence-grade exports, full-event forensic timelines and S1QL-style hunts. |
| `logLimit` | LOG only: server-side cap per query or slice (default and maximum 5000). `truncatedByServerCap: true` means the window held more events; slice it or narrow the filter. |
| `slices` | 2-15: split the window into equal time slices run in parallel. For windows over about 24 hours (30 days: about 5 s as 15 slices against 21-40 s unsliced, identical totals). |
| `merge` | With `slices` on a PQ group-by: `{"keys": [...], "sum": [...], "min": [...], "max": [...]}`. `count()` results are sums. Non-additive aggregates (`estimate_distinct`, `avg`, percentiles, `top`) are refused across merged slices, and `savelookup` is refused on any sliced call even without `merge`. `keys` must list every group-by column by its exact output name; the runner validates unknown or unaccounted columns preflight (when the group shape is recognisable) and post-flight against returned columns (it cannot know whether a real column assigned to `sum` was meant to be a key). A trailing `\| sort` / `\| limit` is applied after the merge; any other command after the last `\| group` is refused. Without `merge`, slice rows are concatenated. With LOG, `anySliceTruncated` reports a capped slice. |
| `outputFile`, `overwrite` | Write the full result as `.csv`, `.jsonl` / `.ndjson`, or JSON (any other extension); see above. For LOG exports, the receipt also includes `observedStart`, `observedEnd`, and `undatedRows`. |
| `previewRows` | With `outputFile`, return up to 50 preview rows (default 5). Use 0 to get the row count, byte count and checksum with an empty preview. The file contains all returned rows. |
| `logRowFormat` | LOG only. `"lrq"` (default) preserves the original match. `"event"` returns `{timestamp, severity, values}` in inline results, files and previews. Session fields from `serverInfo` are merged into `values`, with the event field winning on a shared key. Rows without an object-valued `values` are preserved. In `.csv`, `values` is serialized as JSON in one cell. |
| `edrStrict` | Sends top-level `scheme: "edr"` so an unknown or wrongly cased EDR field fails with HTTP 400 instead of returning 0 rows with no error. |
| `includeMetering` | Keep SDL ingest-metering rows (`tag='logVolume'`), which are excluded by default; the response's `effectiveQuery` shows what was sent. |
| `skipLint` | Send a PQ query even when the pre-flight lint finds an error (see below). The findings still come back in `lint.findings`. |
| `summary`, `summarySampleRows`, `summaryTopN`, `summaryDistinctCap` | Return per-column statistics (row count, null count, distinct count up to a cap, top values, numeric min and max) and a small sample instead of the rows, so large results stay out of the conversation. With `outputFile`, the full rows go to the file and the summary replaces the preview. |

**Pre-flight lint.** Before a PQ query is sent, the server checks it with the same rules as `powerquery/scripts/pq_lint.py` (the JavaScript port in `lib/pq-lint.js` returns identical findings; `tests/powerquery-lint.test.mjs` checks this). A query with an error-severity finding is refused before any request, and the refusal lists each rule, what it does and the fix. An error is either a shape SDL rejects (for example `sort n desc`, `| head`, `field != *`) or one that returns wrong rows without an error (for example a single backslash in a `matches` regex, `x not in (...)`, or bare `!field`). Warnings and template placeholders do not stop the query: they come back in `lint: {skipped, findings}` next to the result. A clean query has no `lint` key. LOG queries are not linted. Pass `skipLint: true` to send a query exactly as written, for example to reproduce an error.

Successful runs report `elapsedMs` for client-observed LRQ execution time (launch, polling, and cleanup). Each entry in a sliced run's `sliceSummary` also reports its own `elapsedMs`, and any backend completeness flags SDL returned (`partialResultsDueToTimeLimit`, `omittedEvents`, `discardedArrayItems`, `warnings`) are preserved per slice and rolled up on the sliced response. Completed POST launch responses with populated data are returned directly without a 1 s first-poll sleep. If a slice fails, the error identifies its index and UTC window, and the server aborts queued/active sibling queries before awaiting cleanup.

**`powerquery_lint`** [Read]
Checks a PowerQuery (`query`) with the same rules `powerquery_run` applies, without running it. `queryType` is `PQ` (the default); `LOG` returns no findings, because `powerquery_run` does not lint log filters. Returns the findings, a count per severity, and whether `powerquery_run` would refuse it. No tenant request; works in read-only mode.

**`powerquery_schema_discover`** [Read]
Fetches sample events as full attribute sets for one `dataSourceName` (exact `dataSource.name`), with `maxEvents` (default 5, max 50), `startTime` (`"24h"`, `"7d"` or ISO), optional `endTime` (ISO UTC for fixed historical windows) and `scope`. Use this before writing any query against a source: field names drift between sessions due to parser edits and reserved-field rewrites. Metering rows are dropped and counted in `excludedMeteringRows`. When the V1 query returns no events (an unscoped V1 query on a global or multi-account token returns none), it falls back to an LRQ LOG search with the same scope and window; `via` says which path answered (`v1-query` or `lrq-log`). The fallback also reports session-level fields (`account.id`, `site.id`, `serverHost`), which LOG returns under `serverInfo` for `addEvents` and agent-shipped data rather than with the event fields.

### Management Console REST tools

These six tools are generic REST wrappers over the S1 Management Console API v2.1 (843 operations, 120 tags). The path starts with `/web/api/v2.1/` or, for the SDL REST API, `/sdl/v2/api/`. The tools send `Authorization: Bearer <token>` for `/sdl/v2/api/` and `/web/api/v2.1/saved-filters/` (saved table filters), which accept only Bearer, and `Authorization: ApiToken <token>` for every other path; the request always goes to the configured console. To check an endpoint's method, parameters and body before calling it, use `s1_api_describe_endpoint` (or run `mgmt-console-api/scripts/describe_endpoint.py <METHOD> <path>`).

All of them send `S1_CONSOLE_API_TOKEN`. Some endpoints refuse a token whose user spans several accounts (for example `/threat-intelligence/iocs` writes, HTTP 403 code 4030010); the error then carries a hint. Use a console API token minted at a single account or site; store it in its own keychain profile (`s1-secops-mcp setup --profile <name>`) and run a second MCP entry with `S1_PROFILE=<name>` (or make that token your default).

**`s1_api_get`** [Read]
Read any resource: agents, threats, sites, alerts, detection rules, exclusions, IOCs, accounts, groups, policies, and more. Supports all query parameters as a `params` dict. Example: `GET /web/api/v2.1/agents?limit=20&siteIds=123`. With `outputFile`, the full JSON response is written to disk and only a summary (path, bytes, sha256, item count, pagination) returns; for binary responses use `s1_api_download`.

**`s1_api_download`** [Read]
Binary GET saved to `outputFile`: RemoteOps fetch-files results, threat file fetch, CSV and other exports. Returns the file size, sha256 and content type, never the bytes. Same `outputFile` rules as above; `params` as for `s1_api_get`.

**`s1_api_post`** [Conditional: only allowlisted query POSTs run while read-only]
Create or action: create IOC, create detection rule, isolate endpoint, add exclusion, create Hyperautomation workflow, etc. Body is passed as-is: the tool does not auto-wrap in `{"data": {...}}`. Check the swagger or SKILL.md for the correct envelope per endpoint. In read-only mode only the query POSTs listed in [Read-only mode](#read-only-mode) run; an endpoint missing from that allowlist is treated as a write. GraphQL query documents (UAM, XSPM vulnerability and misconfiguration findings, Asset Inventory) are reads. For a large query page pass `outputFile`: the response is written there and the tool returns path, bytes, sha256 and, for a GraphQL connection, its `totalCount`, edge count and `pageInfo`, so the next page can be requested without reading the file.

**`s1_api_put`** [Write]
Full-replace update: update detection rule, update policy, update exclusion. Requires all mandatory fields: omitting required fields returns 400.

**`s1_api_patch`** [Write]
Partial update: used for endpoints that support PATCH (fewer than PUT). Rare in the S1 API.

**`s1_api_delete`** [Write]
Delete with filter body: delete IOCs, detection rules, exclusions. Many S1 DELETE endpoints accept a filter body (e.g. `{"filter": {"ids": [...]}}`). Pass it as the `body` param.

Reference: `mgmt-console-api/SKILL.md` for confirmed body schemas and required fields per endpoint surface.

### UAM tools

**`uam_list_alerts`** [Read]
List UAM alerts via GraphQL. Filter with individual convenience params, not a single filter string: `status` (valid values `NEW`, `IN_PROGRESS`, `RESOLVED` only; there is no `OPEN` value, and it returns 0 results with no error), `severity` (e.g. `CRITICAL`), `detectionProduct` (e.g. `EDR`, or `CWS` for server and Linux agent alerts), `searchText` (matches the alert name only; the API rejects an all-fields search), plus `startTime`/`endTime` for a time window, `first`/`after` for pagination, and `viewType` (`ALL` default, `ENDPOINT`, `IDENTITY`, `STAR`, `CUSTOM_ALERTS`, `CLOUD`, `THIRD_PARTY`, `DLP`). `scopeIds` with `scopeType` (`ACCOUNT` default, or `SITE`) lists one account or site; without it a global or multi-account token lists every account's alerts. Returns UUID-based alert objects with full context, each with `accountId`, `accountName`, `siteId` and `siteName`.

**`uam_get_alert`** [Read]
Fetch a single UAM alert by UUID. Returns severity, status, analyst verdict, detection source, assignee, timestamps, external and storyline ids, the analyst notes, the alert's history (`history`: status, verdict and
assignment changes with their text and time, up to 500 entries; `historyTotalCount` and
`historyTruncated` say whether there are more), its indicators, and the alert's scope as `accountId`, `accountName`, `siteId` and `siteName` (where the alert is now). When the alert was detected under a different account or site, `detectionScope` holds that scope. Use the account and site as the scope of every follow-up query and action on the alert.

Each entry in `indicators` has its type, severity, title, description, message, event time and observables, plus `eventSearchParams`, the filter and time window that find the event in Event Search. `triggerMarked` is `true` when the alert marks exactly one indicator as its trigger, and `triggerIndicatorUid` names it. When it is `false`, which is normal for scheduled rules, no indicator should be called the trigger. If the console does not return indicators, `indicators` is `null` and `indicatorsError` says why; the rest of the alert is still returned.

**`uam_add_note`** [Write]
Add a text note to an alert. Appears in the alert's notes history.

**`uam_available_actions`** [Read]
Ask the API which actions can be triggered on a given UAM alert. Read-only: it changes nothing. Without `scopeIds` it asks in the alert's own account, as the writes do. Returns each action with `isDisabled` and, when disabled, a `disabledReason`. This is the authoritative way to explain a refused write, because availability is filtered by the caller's permissions AND the alert type AND the scope: `statusUpdate` is offered on a native STAR alert but not on an alert ingested via the UAM Alert Interface, and the `S1/incident/*` actions report `INCIDENT_ACTIONS_ONLY_AVAILABLE_FROM_SITE_VIEW` under ACCOUNT scope. An action missing from the list means this identity lacks what this alert needs, never that the action is impossible. Call it before concluding that a UAM write cannot be done. Optional `scopeIds` (default: every account visible to the token) and `scopeType` (`ACCOUNT`, `SITE` or `GROUP`; availability can differ between ACCOUNT and SITE).

**`uam_set_status`** [Write]
Set alert status. Valid values: `NEW`, `IN_PROGRESS`, `RESOLVED`. The analyst verdict is a separate field: set it with `uam_set_verdict`.

**`uam_set_verdict`** [Write]
Set the analyst verdict (action `S1/alert/analystVerdictUpdate`). The 20 valid values are the console's sub-verdicts, for example `TRUE_POSITIVE_MALWARE`, `TRUE_POSITIVE_BENIGN`, `FALSE_POSITIVE_BENIGN`, `FALSE_POSITIVE_USER_ERROR`, and `UNDEFINED` to clear. `TRUE_POSITIVE`, `FALSE_POSITIVE` and `SUSPICIOUS` alone are not values and are refused before any request.

**`uam_assign_alert`** [Write]
Assign an alert to a console user, or unassign it (action `S1/alert/assignUser`). Pass exactly one of `userId` (the numeric console user id, which is what the console sends), `email` (resolved to exactly one user with `GET /web/api/v2.1/users?email=`), or `unassign: true` (sends `value: null`). A service-user token can assign to a human user.

All three write tools also take optional `scopeIds` (default: the alert's own account, read from the alert) and `scopeType` (`ACCOUNT` default, `SITE` or `GROUP`).

**How the three write tools work.** Each sends the console's exact `alertTriggerActions` request (captured from a console HAR): operation `AlertTriggerActions`, `scope` set to the alert's own account, `viewType: "ALL"`, one action, filter by alert id. It then re-reads the alert and fails unless the alert shows the requested value. The result carries `outcome` (`applied`, `already_set` or `scheduled`), `verified: true`, and the `before` and `after` state. A refusal fails loudly. `errorType MISSING_PERMISSION` means the calling role lacks **Unified Alerts > *type* Alerts: Manage** for this alert type (STAR, Endpoint, Identity, Mobile or Generic); the error names the role and lists its missing Manage permissions when the token can read its own role. With a role that has no Unified Alerts Manage permission, writes on a native STAR alert succeed (that role has the legacy STAR Rule Alerts update permissions), and writes on an alert ingested via `/v1/alerts` fail with `MISSING_PERMISSION`. Ingested alerts most likely need **Generic Alerts: Manage**. Grant it at Policies and settings > User management > Console users > Roles.

**`purple_ai_alert_summary`** [Read]
Generate a Purple AI natural-language summary for a specific UAM alert. Pass the alert's OCSF JSON (as returned by `uam_get_alert`) and receive a `{ token, summary }` result that's identical to what the Purple AI card surfaces in the console alert detail. Synchronous; no polling.

**`purple_ai_query`** [Read]
Ask Purple AI a question in natural language (`purpleLaunchQuery` at `/web/api/v2.1/graphql`, synchronous, about 5 to 15 s). Uses the console API token; available whenever the console is configured, no extra key. Parameters: `question` (required, up to 4000 characters), `hours` (default 24) or `startTime` / `endTime` (ISO 8601 or epoch milliseconds) for the time range Purple scopes a generated query to. Returns `{resultType, message, summary, powerQuery {query, timeRange, viewSelector}, starRule, suggestedQuestions}`. `resultType` is `MESSAGE` for a written answer (for example "What is T1059?") or `POWER_QUERY` for a hunt question. Purple does **not** run the query: review `powerQuery.query`, then run it with `powerquery_run`. Purple can AND fields from different schema families (for example `event.type` with `winEventLog.id`), which returns nothing; split such a query by `dataSource.name`. Each call is a new conversation with no memory of earlier calls. Purple AI auto-investigation (`aiInvestigation/run`) needs a browser session and is not exposed.

**`uam_ingest_alert`** [Write]
Ingest a synthetic alert via the UAM Alert Interface. For creating test/synthetic alerts. One round-trip: a single `POST /v1/alerts` carrying its indicator inline in `finding_info.related_events[]`. That inline copy is what populates `alert.indicators`, the field the console Indicators tab renders. Requires `S1_HEC_INGEST_URL` and `S1_CONSOLE_API_TOKEN`. Parameters: `scope` (required, `<accountId>` or `<accountId>:<siteId>`), `title` (default `MCP Test Alert`), `description`, `hostname` (default `mcp-test-host`), `filename` (default `test-payload.exe`), `sha256` (64 lowercase hex; a zeroed placeholder when omitted). `inline` is accepted for compatibility and has no effect: indicators always ride inline.

**`uam_post_alert`** [Write]
Post a raw OCSF-formatted alert to `/v1/alerts` on the ingest host. Carry every indicator inline in `finding_info.related_events[]`.

> **Indicators cannot be ingested separately.** `POST /v1/indicators` accepts neither the console API token nor the SDL Log Write Key, so send indicators inline in the alert. Alert creation and IOCs use `S1_CONSOLE_API_TOKEN`.
>
> Verify an ingested alert with `alert(id) { indicators { type uid title description message severity observables { name value type } } }`. `Indicator` has no `name` and no `category` field; querying either returns `Validation error ... Field 'name' in type 'Indicator' is undefined`.

### SDL tools

**`sdl_list_files`** [Read]
List configuration files on the SDL tenant (parsers, dashboards, lookups, datatables) via `POST <console>/sdl/v2/graphql`. Returns each file's `name`, `version` and `udoId`. Optional `pathPrefix` scopes the listing, e.g. `/logParsers/` or `/dashboards/`, so a caller does not have to pull all 2,264 files into context. Paged with `limit` (default 500, max 5000) and `offset` (default 0); page with `offset += limit` while `offset` is below `totalCount`.

**`sdl_get_file`** [Read]
Download the content of a single SDL configuration file. Address it by `path` for name-addressed namespaces (`/logParsers/`, `/lookups/`, `/datatables/`, `/automaticLookups`) or by `udoId` for a dashboard. The console's Configuration Files grid displays a dashboard as `/dashboards/id/<udoId>/<name>`; that is a display string, not a path. Pass the number as `udoId` and the file's real name is `/dashboards/<name>`.

**`sdl_parser_lint`** [Read]
Checks parser text with the SDL parser linter (the JavaScript port of `sdl-log-parser/scripts/parser_rules.py`, same rules and messages): `content`, optional `new: true` for authoring mode and `only` for selected rules. Returns the findings and whether a save would be refused. No tenant request.

**`sdl_dashboard_validate`** [Read]
Checks a dashboard before or after it is deployed. Takes one of `config` (object or console-style JSON text), `udoId` or `path`, runs the static panel checks, then replays every runnable panel query in the caller's scope (10 at a time, 60 s timeout each, a few rows) and reports per panel: rows, elapsed time, error and verdict. `replay: false` runs the static checks only. The replay window is `startTime` and `endTime` (default: the dashboard's own duration, else 7 days, ending now), and `maxRows` sets the sample rows kept per panel (default 5, at most 100). A `udoId` or `path` fetch and the replay run in `scope`. Panels that write a lookup table are skipped. Supports `outputFile`.

**`sdl_put_file`** [Write]
Upload or update a configuration file on SDL. Used for deploying parsers and dashboards. Takes `path` or `udoId`, plus optional `expectedVersion`, which is enforced on both address forms. A path-addressed write to an existing dashboard is refused, because `addConfigFile(name:)` creates a duplicate rather than updating in place; the tool names the `udoId`s already holding that name. Create a dashboard by name once, then address it by `udoId`. Authorised by `S1_CONSOLE_API_TOKEN`.

**`sdl_delete_file`** [Write]
Delete a configuration file from SDL by `path` or `udoId`. The tool verifies removal by re-reading and returns `{status, deleted, raw}`.

**`hec_ingest`** [Write]
Ingest raw logs/events into SDL via the event collector (`/services/collector/raw` and `/event`). Applies a named parser via `?sourcetype` and lands the data for Event Search, PowerQuery, and detection rules. Posts to `S1_HEC_INGEST_URL`. Used for ingesting custom telemetry or test events during parser development. Parameters: `logContent` (required; on `raw`, each line is an event), `parser` (sent as `?sourcetype=`; omit to skip parsing), `fields` (object of extra key-value query params, each becoming a field; avoid HEC-reserved names), `endpoint` (`raw` default, or `event` for structured JSON), `compress` (gzip, default true), `isParsed` (with `event`: index the JSON fields directly, no parser). `scope` is accepted and has no effect: the Log Write Key sets the destination.

Raw log ingest authenticates with an **SDL Log Write Key** in `S1_HEC_TOKEN`, sent as `Authorization: Bearer <key>`. The key is minted for one account or site and fixes the destination; `hec_ingest` sends no `S1-Scope` header. Why the console token is not a substitute (the 400 and 403 it returns) and where to mint the key: [credentials.md](./credentials.md).

When ingesting pre-structured / OCSF JSON with `?isParsed=true` (no parser), every event MUST also include the SentinelOne source-attribution fields `dataSource.name`, `dataSource.vendor`, `dataSource.category` (set to `security`: a custom OCSF source with another category ingests but is not fully processed), and `event.type`. OCSF does not define these; without them events land with a null source (no attribution, degraded console rendering, and any `dataSource.name`-based filter or detection will not match). Emit `event.type` as a FLAT dotted key (e.g. `"event.type": "DNS Activity"`); a nested `event:{...}` object is dropped, because `event` is a HEC-reserved key. Placement comes from the Log Write Key, not from the event: an account key writes `site.id` null, and a `site_id` field in the event stays an ordinary field.

The SDL config-file and dashboard tools take an optional `scope` argument, `"<accountId>"` or `"<accountId>:<siteId>"`, sent as the `S1-Scope` header. (`hec_ingest` is the exception: its destination comes from the Log Write Key, not from a header.) **Reads are scope-FILTERED, not merely scope-tagged**: measured live on one tenant, the same dashboard listing returned 1,515 at account scope and 7 at a single site scope. An object created at site scope is invisible to an account-scoped listing, so every "not found" is scope-relative. `scope` falls back to `S1_SCOPE` (environment or keychain). On a one-account token, omitting both uses the token default; on a token that reaches more than one account, a call with no scope is refused (see Scope guard).

**One global token, any account or site.** A global or multi-account token can drive every account and site it is authorized for, one call at a time: pass the account or site the user named on each call (`scope` on the PowerQuery and SDL tools, `scopeIds`/`scopeType` on the UAM tools, `accountIds`/`siteIds` on the Hyperautomation and `s1_api_*` tools). On such a token a guarded call with no scope is refused (see Scope guard below). The SDL config and dashboard tools honour the `S1-Scope` header on such a token (measured: a dashboard created at one account was not visible from another). The LRQ PowerQuery tools do not rely on the header: see `scope` under `powerquery_run`. UAM alert writes act in the alert's own account automatically.

**Scope guard.** On a token that reaches more than one account, these tools refuse an unscoped call with `scope_required` and list the accounts, or with `tenant_wide_blocked` above `S1_MAX_TENANT_ACCOUNTS`. `scope: "all"` runs across every account only up to `S1_MAX_TENANT_ACCOUNTS` (default 100). See [scope.md](scope.md).

### SDL dashboard lifecycle tools

These run on the `dashboardsV2` GraphQL surface, the one the console itself drives. It is dashboard-aware where the config-file tools above are not: it carries name, description, tabs, sharing and authorship. A dashboard's `id` here is the same value as its `udoId` in `sdl_list_files`.

**`sdl_list_dashboards`** [Read]
List dashboards visible at a scope with `{id, name, description, configType, access:{public, users, owner}}`. Prefer this over `sdl_list_files` when you need the owner or sharing state; prefer `sdl_list_files` when you need the numeric version for optimistic locking. Paged with `limit` (default 100, max 1000) and `offset` (default 0); `totalCount` always reports the full number. `namesOnly: true` returns just `{id, name}`, the cheap way to resolve a name to an id.

**`sdl_get_dashboard`** [Read]
Read one dashboard including its tabs, by `id` (preferred) or `name`. Note `tabs[].graphs`, `.parameters`, `.filters` and `.options` come back as JSON **strings**, not objects. The `version` field here is a display string and is usually empty; it is NOT the optimistic-locking token, use `sdl_get_file` for that.

**`sdl_create_dashboard`** [Write]
Create a dashboard from a complete dashboard-JSON document passed as one `config` value (a JSON string or an object). This is the preferred deploy path: it takes the whole document (`configType`, `duration`, `description`, `tabs[]`) in one call, and it validates the JSON before sending. (A document appended to the console editor's new-dashboard stub becomes `{graphs: []}{...}`, which is refused with `Content is invalid json / Additional text after JSON object` and leaves an empty dashboard.) `isPublic` defaults to **true**, diverging from the raw API's false: `access.owner` is the calling identity, so with a service-account token a private dashboard is readable through the API but invisible in the console to a human at any scope, which is indistinguishable from a failed deploy. Names reject `( ) [ ] { } : , & ' % #` with only `Invalid name` as the error; letters, digits, space, `-`, `_`, `.` and `/` are accepted. `failIfNameExists: true` refuses when a dashboard of that name already exists at the scope (default false, which permits siblings; costs one extra listing call).

**`sdl_share_dashboard`** [Write]
Share or unshare a dashboard with the account or with users via `shareResource`. It is not a deployment route: to deploy a dashboard to a site, create it at the site with `sdl_create_dashboard` and `scope: "<accountId>:<siteId>"`. Note the two different scope arguments: the `scopes` array lists the share targets, while `scope` is the header for the call itself.

**`sdl_save_dashboard_layout`** [Write]
Save panel positions (layout x/y/w/h) for one tab. Layout only, matched by array index: titles, markdown and queries in the payload are not saved, and the panel count must match the tab's (the tool reads the tab first and refuses a mismatch, and warns when content changes were dropped). `graphs` is a JSON string shaped `{"graphs":[...]}`, including the wrapper key, even though the response echoes a bare array. To edit panel content or add or remove panels use `sdl_put_file` with `expectedVersion`; for a new document use `sdl_create_dashboard`.

**`sdl_delete_dashboard`** [Write]
Delete a dashboard by `id` or `name`. The mutation returns a bare boolean, so the tool re-reads afterwards and only reports success once removal is confirmed.

### SDL datatable tools

Datatables (lookup tables) through the SDL REST API, `/sdl/v2/api/datatables`, authenticated with `Authorization: Bearer`. A PowerQuery reads one with `| dataset 'config://datatables/<id>'`, using the id exactly as listed. Every tool takes an optional `scope` (`"<accountId>"` or `"<accountId>:<siteId>"`), sent as the `S1-Scope` header. Datatables are account-level objects: create one at account scope when a detection rule reads it.

Content goes in as `columnNames` plus `rows` (each value a string, number or boolean; numbers come back as numbers), or as `inputFile`: a `.csv` file whose first line is the header, or a `.json` file holding `{"columnNames": [...], "rows": [[...]]}`. The tools send it as the JSON document the API expects, with `Content-Type: application/octet-stream`. `inputFile` and `outputFile` follow the same folder rules as the other file tools (`S1_OUTPUT_DIRS`). An `inputFile` is also refused when it is a dot path or sits in an application data folder below the allowed root (a first folder named `Library` or `AppData`, or any folder named `Keychains`).

**`sdl_datatable_list`** [Read]
List the datatables at a scope: `id`, `description`, `sizeBytes`, `createdAt`, `updatedAt`. Optional `prefix` filters ids client-side.

**`sdl_datatable_get`** [Read]
Metadata of one datatable by `id`. A missing id is an error with HTTP 404.

**`sdl_datatable_quota`** [Read]
The account's datatable limits (`datatables:account-quota`): current and maximum count and storage, and the largest upload accepted (`fileUpload.maxSizeBytes`). Check it before a large create or content replace.

**`sdl_datatable_get_content`** [Read]
Read a table's columns and rows; `maxRows` (default 100, max 1000) are returned inline with the total `rowCount`. With `outputFile` the whole table is written to disk, as CSV when the name ends in `.csv` and as the JSON document otherwise, and only a summary is returned.

**`sdl_datatable_create`** [Write]
Create a datatable with `id`, optional `description` and its content. An existing id is refused with HTTP 409. Ids take letters, digits, `_`, `-` and `.`; use lowercase snake_case.

**`sdl_datatable_put_content`** [Write, destructive]
Replace the whole content of an existing table. Rows not in the new content are gone, so read the current rows first when adding to them. The description is kept.

**`sdl_datatable_update`** [Write]
Change a table's `description`. The content is not touched.

**`sdl_datatable_delete`** [Write, destructive]
Delete a table and its content. A query or detection rule that reads the table stops matching. The tool reads the table back and reports success only once it returns HTTP 404.

### Hyperautomation tools

**`ha_list_workflows`** [Read]
List Hyperautomation workflows on the tenant. Parameters: `limit` (default 50, max 200), `skip` (offset, default 0), `accountIds` (comma-separated; one account's account- and site-level workflows), `siteIds` (comma-separated; misses account-level workflows; omit both for every account the token can reach), `nameContains` (sent as `name__contains`, the API's name filter; `name`, `search` and `query` are not filters and return the unfiltered page), `sortBy` (`updated_at` default, `created_at`, `name`), `sortOrder` (`desc` default, `asc`). Returns each workflow's `id`, `name`, `state`, `status`, `revisionId`, and action list.

**`ha_get_workflow`** [Read]
Fetch a single workflow by `workflowId` and optional `revisionId`. Auto-resolves `revisionId` from the list if omitted. Returns the workflow's metadata and action stubs (`id`, `integration_id`, `type`), not each action's `data`; for the full definition call `s1_api_get` on `/web/api/v2.1/hyper-automate/api/public/workflow-import-export/export/{workflow_id}/{version_id}`.

**`ha_import_workflow`** [Write]
Import a workflow JSON into the tenant. Requires `Hyper Automate.write` permission. Creates the workflow in draft state. Response uses `id` (not `workflowId`) and `version_id` (not `versionId`).

**`ha_export_workflow`** [Read]
Export every workflow in scope as a ZIP archive (one workflow: see `ha_get_workflow`). Pass `outputFile` (absolute path ending in `.zip`) to save the archive to disk; the response then carries only its path, size and sha256.

**`ha_delete_workflow`** [Write]
Delete one or more workflows via `DELETE /workflows/{id}` (soft, recoverable). Scope with `accountIds` or `siteIds` to match where the workflow lives. An active workflow cannot be deleted (HTTP 400): the tool deactivates it, retries once and reports `deactivatedFirst: true`. Requires Hyper Automate.write permission.

### Detection as Code tools

These drive the console's native Detection as Code engine (`/web/api/v2.1/cloud-detection/rules/export-vcs` and `parse-vcs`). Rules are YAML files plus a `deployments.yaml` manifest that maps targets (`scopeId`, `scopeLevel: global|account|site`) to rule globs. In a repository with a CI pipeline, the official SentinelOne `detection-as-code` reference workflow applies on merge; these tools adopt existing rules, preview a change and apply where no pipeline exists. Playbook: `sdl-solutions/references/detection-as-code.md`.

**`dac_export`** [Read]
Export every custom detection rule the token can see as Detection as Code YAML. The console returns a ZIP per page of up to 500 rules (`export-summary.json` plus `rules/<scopeLevel>-<scopeId>/exported-rule-<id>.yaml`); the tool follows `nextCursor`. Each exported rule carries `importCustomRuleId`, the id of the existing console rule. Returns counts by scope folder and by `queryType`. Parameters: `outputFile` (raw ZIP; page 2 onward as `<name>-page<N>.zip`), `outputDir` (extract the archive there; unsafe entry names are refused, files mode 0600), `overwrite`, `maxPages` (default and max 100), `listLimit` (rule paths listed when no output path is given, default 50, max 500). Writes only to the local machine.

`filters` narrows the export with the console's export filters, sent on every page: `siteIds`, `accountIds`, `groupIds`, `ids`, `scopes`, `status`, `severity`, `queryType`, `queryLang`, `exclusionIds`, `query` and the `__contains` text filters (`name`, `description`, `creator`, `updater`, `scopeName`, `s1ql`) as arrays; `countOnly`, `skipCount`, `expired`, `reachedLimit` as booleans; `expirationMode` (`Permanent` or `Temporary`); `createdAt__gte`, `createdAt__lte`, `updatedAt__gte`, `updatedAt__lte` as dates; `skip` and `limit` (1 to 500 rules per page). With `skip` the console returns one page and no `nextCursor`. Arrays are sent comma-separated, the only form the console applies in full. `countOnly: true` returns `totalItems` without exporting any rule. `isLegacy`, `cursor` and unknown keys are refused before any request: the export endpoint rejects `isLegacy`, and the tool manages the cursor itself.

**`dac_diff`** [Read]
Preview a deployment: bundles the rule YAML and posts it to `parse-vcs?mode=diff`. The console validates every rule and returns what an apply would do (`creates`, `updates`, `deletes`, `imports`, `retains`, `summary.total*`) without changing anything; validation errors come back verbatim. Input is `files` (relative path to YAML text, including `deployments.yaml`) or `repoDir` (absolute path to the detections root inside the allowed output folders, with optional `deploymentsFile`; a `repoDir` or `deploymentsFile` that is a dot path or sits in an application data folder below the root, a first folder named `Library` or `AppData` or any folder named `Keychains`, is refused; symlinks and hidden entries such as `.git` inside the repository are skipped). Required: `vcsRepoId` (the id the CI pipeline uses for this repository; the console keys rule ownership on it), `vcsRepoName`, `vcsCommitId`. Optional `maxItems` (default 25, max 1000), `outputFile`, `overwrite`. Runs in read-only mode.

**`dac_apply`** [Write, destructive]
Apply a reviewed deployment (`parse-vcs?mode=apply`), for repositories without a CI pipeline or to bootstrap one. It rebuilds the bundle and refuses before sending anything unless it hashes to `expectedZipSha256` (`bundle.zipSha256` from the `dac_diff` the user reviewed), so the rule content is exactly what was reviewed. It then runs a fresh diff and refuses, showing both, unless every summary total equals `expectedSummary` (the `summary` from that diff). Apply creates and updates rules and deletes rules whose files were removed with `deletePolicy: Delete`. Same inputs as `dac_diff`, plus the required `expectedSummary` and `expectedZipSha256`. HTTP 429 is retried; a timeout, network error or 5xx is not, and the error says the apply may have been committed, so run `dac_diff` before trying again.

Rules managed this way are listed with source `DAC` and `editable: false`: change them in the repository, not on the console Detections page or through the custom-rule API. Only `queryLang` `"2.0"` rules can be managed. A rule removed from the repository follows its `deletePolicy`: `Retain` (the default) releases it as a normal console rule; `Delete` removes it, which takes two applies. A bundle under a different `vcsRepoId` cannot take over rules another repository owns.

### Detection Lab tools

**`detection_prove`** [Write, destructive]

> **Use it on a test account or site.** `detection_prove` is a write tool: it creates a temporary custom detection rule on the tenant, ingests proof events and raises real alerts, which analysts, integrations and response workflows on that scope will see. Run it only where that is expected.

Runs the detection-lab alert proof in one call: creates a temporary `DLTEST-` rule (refused unless it passes the rule lint and payload checks), enables it and waits for Active, sends the negative twins, holds the quiet period (measured from timestamps), sends the positives with the documented resends, awaits the UAM alert, checks for collateral alerts, then always disables and deletes the rule and reads back that it is gone. It needs an explicit `accountId` (optional site), never `"all"`. It returns the evidence record that `detection-lab/scripts/dl_prove_plan.py score` reads, or writes it to `outputFile`, and sends progress notifications when the client provides a progress token. Required: `rule` (the `dl_payload.py` create body, with a name that starts with `DLTEST-<tag>` and a space), `seed` (the `dl_seed.py` output for the same tag), `tag` and `accountId`; optional `siteId` for a site-scoped proof. Timing knobs, each refused below the protocol minimum: `quietSeconds`, `activeTimeoutMinutes`, `alertTimeoutMinutes`, `resendMinutes`, `indexTimeoutMinutes` and `deadlineMinutes`. Evidence extras for the score: `queryProofQuery` (the rule body scoped to the tag, for the query-proof checks), `contextColumns`, `fieldGate` (from `dl_prove_plan.py plan`) and `seedNowNs` (the `--now-ns` given to `dl_seed.py`). A run usually takes 15 minutes to over an hour. The default deadline is the sum of the step limits, about 2 hours for a real-time rule and at most 240 minutes, and cleanup runs after it, so set the client's tool timeout above the deadline. If the client cancels the call or disconnects, or the remote edition stops, the run ends with outcome `ABORTED` and the rule is still disabled, deleted and read back; on a stop the cleanup gets `MCP_SHUTDOWN_GRACE_MS`.

### Skill reference and script tools

These four answer from the skills' bundled reference data and helper scripts. None reaches the tenant, so all four run in read-only mode.

**`s1_api_search_endpoints`** [Read]
Searches the bundled Management Console REST API reference for operations. Filters: `query` (keywords, such as `isolate agent`), `tag` (an exact API tag, such as `Threats`), `method` (`GET`, `POST`, `PUT`, `PATCH` or `DELETE`), `path` (a substring of the endpoint path), `param` (a substring of a query or path parameter name) and `field` (a substring of a request-body field path). `limit` caps the results (default 30, at most 100). Returns each match's method, path and summary. Use it to find the endpoint before an `s1_api_*` call. It gives the same answers as `mgmt-console-api/scripts/search_endpoints.py`.

**`s1_api_describe_endpoint`** [Read]
Describes one operation from the bundled API spec: its parameters, request body fields and response. Takes `method` (`GET`, `POST`, `PUT`, `PATCH` or `DELETE`) and `path`, such as `/web/api/v2.1/agents/actions/disconnect`. Use it to build a correct `s1_api_*` call after `s1_api_search_endpoints` found the endpoint. It gives the same answers as `mgmt-console-api/scripts/describe_endpoint.py`.

**`ha_find_action`** [Read]
Searches the bundled Hyperautomation action library for the actions a workflow needs, and returns each action's integration, action id, URL and payload. `terms` is a list of words that must all appear, such as `["create", "ticket"]`. `integration` limits the search to integrations whose name, product key or id contains the value. `actionId` looks up one action by its public action id. `templates: true` searches the marketplace workflow templates instead, and `listIntegrations: true` lists the integrations. `limit` caps the results (default 20, `0` for all, at most 200). It gives the same answers as `hyperautomation/scripts/find_action.py`.

**`skill_script_run`** [Read]
Runs one of the 46 allowlisted offline skill scripts, the way the skill instructions describe, so a client that cannot run Python itself, such as Copilot Studio, still gets what the scripts do. `script` is the script id, such as `detection-lab/dl_classify.py` or `threat-hunter/cve_rank.py`, or `list` to list every id with what it does. `args` is the command-line argument list (add `--help` to see a script's usage). `files` places input files in the work folder: each has a relative `name`, its `content`, and an optional `encoding` (`utf-8` by default, or `base64` for binary files); refer to them by name in `args`. `timeoutSeconds` sets the time limit (default 60, at most 300). Files the script writes come back in the result: images as images, text as text, anything else as a base64 resource. Fetch tenant data with the other tools first and pass it in as files. Each run uses the script sandbox described in [remote-security.md](./remote-security.md#skill-script-sandbox): no network, no credentials, no tenant access, and a fresh work folder. It is listed where Python 3.10 or later is available, and `MCP_SKILL_SCRIPTS=false` removes it ([remote-configuration.md](./remote-configuration.md#skill-scripts)). Scripts that build Word, PowerPoint or chart files are not in the allowlist: run those on your own machine.

### Asset Inventory tools

GraphQL `query` documents on `POST /web/api/v2.1/graphql`, all read-only. The `surface` argument is the curated console view (`NETWORK_DISCOVERY` returns Active assets only, as on the console Network Discovery page; `ENDPOINT` returns agent-backed assets). The `surfaces` filter is the raw surface tag and also returns Inactive and agentless records. Every tool takes an optional `scope` (`{scopeType: "ACCOUNT"|"SITE"|"GROUP", scopeIds: ["<id>"]}` or `{scopeType: "TENANT", scopeIds: []}`). Reference: `mgmt-console-api/references/ASSET_INVENTORY_GRAPHQL.md`.

**`asset_inventory_counts`** [Read]
Totals per category (with subcategories) and per surface (`assetInventoryAssetCounts`), for a quick overview. Do not mix these totals with filtered or surface totals from `asset_inventory_search`: they are different views. For Network Discovery and Device numbers use `asset_inventory_search` with `countOnly`.

**`asset_inventory_search`** [Read]
List, filter, sort and page assets on any surface (`assetInventoryAssets`). Parameters: `surface`, `category` and `subCategory` (enums such as `SERVER`, `LAPTOP`), `filters` (AND-combined `{fieldId, <operator>}` items; filter values are display labels, `stringEqual` and `stringIn` are exact and case-sensitive, `match` is a case-insensitive contains), `sort`, `fields`, `first` (1 to 1000, default 50), `after`, `maxPages` (1 to 50), `countOnly`, `outputFile` (`.json`, `.jsonl` or `.csv`) and `overwrite`. Inline results are limited to 1000 rows.

**`asset_inventory_get`** [Read]
One asset's overview (`assetInventoryAssetOverview`) by `resourceId` (the `id` from `asset_inventory_search`) or, for Endpoint assets, by `agentUuid`: criticality, tags (including `S1_Asset_criticality`), infection status, risk factors, active and missing coverage, alert counts per severity, scope ids and agent. Optional `fields` overrides the default set. A missing asset returns `Asset with identifier ... not found`.

**`asset_inventory_filter_values`** [Read]
The values that exist for one or more fields, with the number of assets for each (`assetInventoryFiltersCount`). Required `fieldIds` (for example `["missingCoverage", "managedState"]`); optional `surface`, `filters` and `scope`. Use it to get exact filter labels before filtering, and as a fast group-by for coverage questions.

---

### Case Management tools

`POST /web/api/v2.1/cases/graphql`. Arguments are written as escaped GraphQL literals; every write re-reads what it changed and fails unless the re-read shows it. Case state and alert state are independent: no case tool changes an alert unless `case_triage` gets `alsoAlerts: true`. Reference: `mgmt-console-api/references/CASE_MANAGEMENT.md`.

**SentinelOne MDR cases.** A case MDR opened for a P1 or P2 incident or a P3 RFI comes back with `mdr: true` from `case_list`, `case_get` and `case_for_alert`. Either marker counts: the `SentinelOne MDR` assignee, or the GLOBAL case level, which stays when someone reassigns the case (cases opened from the console, the API or a creation rule are SITE or ACCOUNT). MDR owns its status, severity, verdict, assignee and alerts, so `case_update`, `case_triage`, `case_alerts` and `case_assets remove` refuse it with `mdr_case` unless the call passes `allowMdrCase: true`. `uam_set_status`, `uam_set_verdict` and `uam_assign_alert` refuse an alert in an MDR case the same way; their result carries `mdrCheck`, which says when the case lookup could not run, and lists under `noCaseVisible` any alert with no case visible to the token. Notes, tasks, messages, watchers and files stay open; to ask MDR for a change, use the MDR Support case. A token scoped to one account or site does not see GLOBAL cases: MDR cases are missing from `case_list`, and `case_for_alert` returns `null` with a note saying so.

**`case_list`** [Read]
Cases with filters (status, severity, analyst verdict, assignee or `unassigned`, case types, creation rule, words in the name, created range, raw `filters`), sort and cursor paging. Without a status filter the API leaves CLOSED cases out; `includeClosed: true` includes them. Default scope: every account the token can see.

**`case_get`** [Read]
One case with its detail fields (case level, severity type, grouping, alert ids, assets, products, MITRE ATT&CK, watchers, counts, SLO fields), notes, tasks, linked IOCs, latest messages, pinned messages and files. `includeAlerts: true` reads the member alerts from UAM.

**`case_for_alert`** [Read]
The case an alert belongs to, or `null`. `alertIds` looks up 1 to 100 alerts in one call and returns each alert with its case and the distinct cases.

**`case_metadata`** [Read]
Case fields with enum values and filter types, case type options, file upload limits.

**`case_rules`** [Read]
Creation rules of a scope in rank order, or one rule with its expression, grouping and default tasks; whether the scope inherits its rules (`linked`); with `includeMetadata`, the alert properties a rule can match and the grouping limits.

**`case_create`** [Write]
A case, waiting until it is ready. From UAM alert ids (up to 500), or empty with one site or account in `scopeIds` and `scopeType` `SITE` or `ACCOUNT`. An ACCOUNT case can hold alerts from any of the account's sites. Alerts that are already in another case stay there and are listed under `notAdded`. Default scope: the first alert's site. `severityType` `STATIC` keeps the severity you pass and a `DYNAMIC` case reads severity `UNDETERMINED`; `grouping` (`properties`, `deadline`, `lookbackMinutes`) keeps adding matching alerts until the deadline, which is required.

**`case_update`** [Write]
Name, status (not CLOSED), severity, severity type, grouping, analyst verdict, assignee or case types of one case. Reads first and sends every field, so omitted fields keep their value (a grouping whose deadline has passed is left off). `grouping: {enabled: false}` turns grouping off.

**`case_triage`** [Write]
Status, severity, verdict or assignee of 1 to 100 cases; CLOSED requires `closingReason`. `alsoAlerts: true` applies status (CLOSED as RESOLVED), verdict and assignee to every member alert, up to 200.

**`case_add_note`** [Write, destructive]
Add a note, or update or delete one by `noteId`. Plain text is sent as escaped HTML; `mentionUserIds` @mentions console users. Verified on the stored HTML.

**`case_task`** [Write]
Create, update (read-then-write) or delete a task. Status `TO_DO`, `IN_PROGRESS` or `DONE`.

**`case_iocs`** [Write]
Link Threat Intelligence IOCs (`ioCId`, `type`, `value`), creating missing ones at the case's account with `createMissing: true`; or unlink them.

**`case_post_message`** [Conditional, destructive]
The case's collaboration space. Writes: `post` (a message or reply, with `html`, `mentionUserIds` and attached `fileIds`), `edit`, `delete`, `pin`, `unpin`, `react` and `unreact`. Reads: `thread` (a message and its replies), `pinned` and `search`.

**`case_alerts`** [Write]
Add alerts to a case (listing any that stayed in another case) or remove them.

**`case_files`** [Conditional, destructive]
Case files. `list`; `upload` from a local `path` inside the allowed output folders (dot paths and application data folders below the root, a first folder named `Library` or `AppData` or any folder named `Keychains`, are refused) or from base64 `content`, checked against the console's upload limits and accepted file types (an upload that does not become available has its file entry removed); `download` to `outputFile` as `ORIGINAL` or `PASSWORD_ZIP` (the default, an AES-encrypted ZIP with the password `sentinel`; open it with 7-Zip or bsdtar); `update` (description, `markedAsDangerous`); `delete`.

**`case_watchers`** [Conditional]
`list` the watchers; `add` or `remove` users by `userIds` or `emails`; `watch` or `unwatch` the case as the token's user.

**`case_assets`** [Write]
Add or remove inventory assets (1 to 100 asset ids) on a case.

**`case_rule_apply`** [Write, destructive]
Create, update (read-then-write), enable, disable, rank or delete a creation rule. Takes `{match, conditions}` or the API tree, generates six-character node ids and validates the expression first. Also sets `severityType`, `caseTypes`, a default assignee (`defaultAssigneeUserId` or `defaultAssigneeEmail`; `clearDefaultAssignee` removes it) and `grouping.lookbackMinutes`. Refused while the scope inherits its rules.

**`case_rules_scope`** [Write, destructive]
Link a scope to inherited creation rules or unlink it (the inherited rules are copied in). Requires `confirm: true`; returns the state and rule count before and after.

---

<a id="shodan-mcp-optional"></a><a id="threat-intelligence-which-server-to-use"></a>

### Threat-intelligence tools

Built into s1-secops-mcp: our own read-only code that calls the VirusTotal API v3 and the Shodan API directly with the operator's own keys (`www.virustotal.com` and `api.shodan.io` only, GET only). No third-party MCP server or package is involved. Each tool is listed only when its key is stored: `VIRUSTOTAL_API_KEY` for the two `ti_vt_*` tools, `SHODAN_API_KEY` for the two `ti_shodan_*` tools. `s1-secops-mcp setup` (or the launcher's `setup`) prompts for both; see [credentials.md](./credentials.md). Key values are redacted from every response and error. Enrich external indicators only: RFC1918 addresses and internal hostnames are enrichment-not-applicable.

**`ti_vt_lookup`** [Read]
VirusTotal report for one indicator. Parameters: `indicator` (a file hash (MD5, SHA-1 or SHA-256), IP, domain or URL; defanged input such as `hxxp://` and `[.]` is accepted) and optional `type` (`auto` default, `file`, `hash`, `ip`, `domain`, `url`). Returns `lastAnalysisStats` (malicious, suspicious, harmless, undetected), `detections` (the engines that flagged it malicious or suspicious), `reputation`, `communityVotes`, `tags`, `lastAnalysisDate` and a `link` to the VirusTotal page, plus per type:

| Type | Extra fields |
|---|---|
| file | `sha256`, `sha1`, `md5`, `meaningfulName`, `names`, `typeDescription`, `size`, `threatLabel`, `threatCategories`, `threatNames`, `sandboxVerdicts`, `signature`, `yaraRules`, `sigmaStats`, `firstSubmission`, `lastSubmission` |
| ip | `asOwner`, `asn`, `country`, `network`, `jarm` |
| domain | `registrar`, `creationDate`, `categories`, `lastDnsRecords` |
| url | `finalUrl`, `title`, `httpResponseCode`, `redirectionChain` |

`found: false` means VirusTotal has no record of the indicator. That is not a benign verdict; report it as "no VirusTotal record".

**`ti_vt_relationship`** [Read]
One page of one VirusTotal relationship, to pivot from an indicator. Parameters: `indicator`, `relationship`, optional `type`, `limit` (1 to 40, default 10) and `cursor` (the `nextCursor` of a previous page). Items are trimmed to the fields used for pivoting (ids, names, detection counts). One relationship per call: to see contacted IPs and dropped files, make two calls.

| Indicator type | Allowed relationships |
|---|---|
| file | `contacted_domains`, `contacted_ips`, `contacted_urls`, `dropped_files`, `execution_parents`, `bundled_files`, `embedded_domains`, `embedded_ips`, `embedded_urls`, `itw_urls`, `related_threat_actors`, `similar_files`, `comments` |
| ip | `communicating_files`, `downloaded_files`, `referrer_files`, `resolutions`, `urls`, `related_threat_actors`, `historical_ssl_certificates`, `comments` |
| domain | `communicating_files`, `downloaded_files`, `referrer_files`, `resolutions`, `subdomains`, `siblings`, `urls`, `related_threat_actors`, `historical_ssl_certificates`, `comments` |
| url | `contacted_domains`, `contacted_ips`, `downloaded_files`, `communicating_files`, `redirects_to`, `redirecting_urls`, `last_serving_ip_address`, `related_threat_actors`, `comments` |

Some relationships (for example `related_threat_actors` and `similar_files`) need a premium VirusTotal key; on a free key the call returns a 403 that says so.

**VirusTotal limits.** A free key allows 4 lookups per minute and 500 per day. Each `ti_vt_lookup` and each `ti_vt_relationship` page counts as one lookup. A 429 is retried after a short wait; enrich the indicators that decide the verdict first.

**`ti_shodan_host`** [Read]
Shodan host information for one IP (`ip`, IPv4 or IPv6, defanged accepted): `org`, `isp`, `asn`, location, `os`, `hostnames`, `domains`, `tags` (for example `vpn`, `tor`, `honeypot`), `ports`, `vulns` (CVE ids Shodan associates with the host) and up to 25 services with product, version, HTTP title and TLS certificate. `found: false` means Shodan has not seen the IP, which is not a benign verdict. Does not spend query credits.

**`ti_shodan_dns`** [Read]
Resolve up to 25 `hostnames` to IP addresses, or reverse-resolve up to 25 `ips` to hostnames. Pass one list, not both. Does not spend query credits. Shodan allows about 1 request per second; a 429 is retried after a short wait.

**Not built in.** VT Intelligence search (query syntax such as `type:peexe positives:10+`), file sandbox behaviour summaries, collections (threat-actor, campaign and report objects), IOC submission or upload, Shodan device search and the Shodan CVEDB lookups. For those, connect an MCP server from its official source, for example VirusTotal's hosted MCP: see [connect-optional-tools.md](./connect-optional-tools.md).

---

## What the remote edition changes

The remote (HTTP) edition ([remote-server.md](./remote-server.md)) serves the same tools, with two changes for callers on another machine. It never offers `s1_api_download`, and it removes the file-path arguments (`outputFile`, `outputDir`, `inputFile`, `repoDir`, `deploymentsFile`, the `case_files` upload path) from the schemas, because a remote server has no folder of the caller's to write to. So in the image, with write on, a write key lists 76 tools with no threat-intelligence key, 78 with VirusTotal and 80 with both keys, and a read key lists 42, 44 or 46.

---

## Which tool to use for what

| Task | Tool |
|---|---|
| Hunt for process/network/file events in SDL | `powerquery_run` |
| Long-window aggregate (past about 24 h) | `powerquery_run` with `slices` + `merge` |
| Every parsed field of raw events, evidence export | `powerquery_run` with `queryType: "LOG"` and `outputFile` |
| Field schema of a source | `powerquery_schema_discover` |
| Natural-language question or a draft hunt query | `purple_ai_query`, then review the query and run it with `powerquery_run` |
| List, triage or annotate alerts (notes and history included) | `uam_list_alerts`, `uam_get_alert`; writes with `uam_add_note`, `uam_set_status`, `uam_set_verdict`, `uam_assign_alert` |
| Which case an alert is in; read, triage or close a case | `case_for_alert`, `case_get`; writes with `case_update`, `case_triage`, `case_add_note`, `case_iocs`, `case_task`, `case_post_message`, `case_files`, `case_watchers`, `case_assets` |
| Open a case from alerts, or automate case creation | `case_create`, `case_alerts`; rules with `case_rules`, `case_rule_apply` |
| Asset criticality, tags and coverage for one asset | `asset_inventory_get` |
| Asset counts, coverage gaps, unprotected devices | `asset_inventory_search` (`countOnly`), `asset_inventory_filter_values`; `asset_inventory_counts` for an overview |
| Agent inventory, vulnerabilities, misconfigurations | `s1_api_get` / `s1_api_post` (read) on the endpoints in the mgmt-console-api skill |
| Agents, threats, sites, groups, policies (REST) | `s1_api_get` / `s1_api_post` |
| Create/update/delete detection rules or exclusions | `s1_api_post` / `s1_api_put` / `s1_api_delete` |
| Put custom rules under Git (Detection as Code) | `dac_export` to adopt, `dac_diff` to preview, `dac_apply` where no CI pipeline applies |
| Create or delete IOCs | `s1_api_post` / `s1_api_delete` from an MCP entry whose token is minted at a single account or site (`S1_PROFILE`) |
| Download a fetched file, RemoteOps output, or export | `s1_api_download` |
| Deploy parser or dashboard to SDL | `sdl_put_file` |
| Read, create or update a lookup datatable | `sdl_datatable_list`, `sdl_datatable_get_content`; writes with `sdl_datatable_create`, `sdl_datatable_put_content`, `sdl_datatable_update`, `sdl_datatable_delete` |
| Ingest custom log events | `hec_ingest` |
| Import Hyperautomation workflow | `ha_import_workflow` |
| Enrich an IOC (hash, IP, domain, URL) | `ti_vt_lookup` (needs `VIRUSTOTAL_API_KEY`), or another threat-intel provider you have connected |
| Pivot on an IOC's relationships | `ti_vt_relationship`, one relationship per call |
| What an external IP exposes to the internet | `ti_shodan_host` (needs `SHODAN_API_KEY`); DNS with `ti_shodan_dns` |
| VT Intelligence search, sandbox behaviour summaries, collections | Not built in: a connected VirusTotal MCP ([connect-optional-tools.md](./connect-optional-tools.md)) |

Rows that create, update, delete, deploy, ingest, import or annotate through s1-secops-mcp need write enabled; in the default read-only mode those calls are refused. See [Read-only mode](#read-only-mode).
