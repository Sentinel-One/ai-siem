# Test Coverage

This document records what is validated against a live SentinelOne tenant: which endpoints and tools each test drives, what passes, and the console behaviour the tests rely on.

The tests take the account, site and user from command-line flags, never from values in the scripts, and print counts, status codes and field names, not tenant values.

Full test scripts live in `mgmt-console-api/tests/`. Every lifecycle test is reversible: it cleans up in a `finally` block, so a failed step still removes what it created.

The maintainer tool `tools/live_learnings_check.mjs` (not shipped in this repository) re-checks, against a console you choose, every API behaviour the skills document as measured live (detection-library paging and labels, UAM query shapes, Hyperautomation list/run/deactivate/delete/connections, functions, `addEvents` scoping, per-scope datatables, collector auth, the scheduled-rule toggle). It prints PASS, FAIL or INFO per check and exits 1 on any FAIL. Read-only by default; `--lab <accountId>:<siteId>` (or `--account` with `--site`) adds reversible writes in that site (objects named `zz-live-check-*`, all deleted). Credentials resolve as for the MCP server.

The Python tests are host-only: run them from a terminal or Claude Code on your machine, not from the Cowork sandbox. They read credentials from environment variables, then the OS keychain (service `sentinelone-mcp`, stored with `s1-secops-mcp setup`); there is no credentials file. The credential resolution itself is covered offline by `mgmt-console-api/tests/test_credential_resolution.py`, `test_s1_keystore.py` and their `sdl-api/tests/` twins, which run with `S1_KEYCHAIN=off` or a stubbed backend and need no tenant. The MCP server's own suite runs with `npm test` in `mcp/s1-secops-mcp/`.

## Scope in the lifecycle tests

Each lifecycle test names its scope on every create, update, list and delete. A write or list that names no account or site is taken by the console as global scope, which an account-level token answers with HTTP 403 or 400, or with an empty list. Pass `--site-id` or `--account-id`; with neither, the token must reach exactly one account, which is used. A test that cannot apply at the chosen scope (a group needs a site; the threat test needs a scope with at least one threat) exits 1 and says why, having changed nothing. A refusal (403, 404) always fails the test: it is never a skip.

---

## What was tested: at a glance

| Area | Test | Script | Reversible? | Result |
|---|---|---|---|---|
| Full API surface read-only sweep | Non-destructive sweep across all 120 tags | `scripts/smoke_test_queries.py` | N/A (read-only) | PASSED |
| Threat Intelligence IOCs | CREATE → LIST → DELETE → VERIFY, synthetic indicator values | `tests/test_ioc_lifecycle.py` | Yes | PASSED |
| Unified Alerts (UAM) GraphQL + REST | list → detail → addNote → deleteNote → verify; parallel REST read | `tests/test_alerts_dual_api.py` | Yes | PASSED |
| Saved filters | CREATE (scope in the body `filter`) → LIST → UPDATE → DELETE → VERIFY | `tests/test_saved_filter_lifecycle.py` | Yes | PASSED |
| Deep Visibility and Inventory saved filters | two round trips, each CREATE → LIST → UPDATE → DELETE → VERIFY; the Inventory filter through `/saved-filters/filters`, the route the Inventory page uses | `tests/test_dv_inventory_filter_lifecycle.py` | Yes | PASSED |
| Custom Detection Rules | CREATE (disabled) → LIST → UPDATE → DELETE → VERIFY | `tests/test_custom_rule_lifecycle.py` | Yes | PASSED |
| Alert status and verdict mutations | ingest a test alert → status round-trip → verdict round-trip → history check (`--alert-id` uses an existing alert and restores it) | `tests/test_alert_mutation_lifecycle.py` | Yes (the test alert ends resolved) | PASSED |
| Threat triage | note CREATE → read → edit → DELETE; verdict and incident status changed, read back, restored | `tests/test_threat_triage_lifecycle.py` | Yes (original verdict and status restored and read back) | PASSED |
| Scheduled default-report tasks | CREATE → LIST → UPDATE → DELETE → VERIFY, generated reports deleted too | `tests/test_scheduled_report_lifecycle.py` | Yes | PASSED |
| Alert → Indicator pivot | read alert.rawIndicators → pin to TI IOC → verify link → delete (synthetic hash by default, `--use-alert-hash` for the alert's own) | `tests/test_alert_indicator_pivot.py` | Yes | PASSED |
| UAM Alert Interface (single) | one `POST /v1/alerts` carrying 1 OCSF indicator inline → assert exactly one request was made → poll UAM → verify the indicator surfaced → close | `tests/test_uam_alert_interface_single.py` | Semi (alert closed; ingested events not hard-deletable) | PASSED |
| UAM Alert Interface (batch) | one `POST /v1/alerts` carrying 3 indicators inline (file/process/network, OCSF 1001/1007/4001) with 3+ observables each → poll UAM → verify all indicator and observable links → close | `tests/test_uam_alert_interface_batch.py` | Semi | PASSED |
| Unified Exclusions v2.1 | CREATE (EDR path) → LIST → DELETE → VERIFY | `tests/test_unified_exclusion_lifecycle.py` | Yes | PASSED |
| Blocklist (restrictions) | CREATE `black_hash` (SHA1 of the run tag) → LIST by value and id → DELETE → VERIFY | `tests/test_restriction_lifecycle.py` | Yes | PASSED |
| Tags and dynamic tag rules | endpoint tag CREATE → LIST by id and key → UPDATE → DELETE → VERIFY; asset tag CREATE → disabled rule CREATE → LIST → preview matches 0 assets → rule DELETE → tag DELETE → VERIFY | `tests/test_tag_lifecycle.py` | Yes | PASSED |
| Static groups | CREATE → read → LIST → rename → DELETE → VERIFY (404 by id) | `tests/test_group_lifecycle.py` (`--site-id`) | Yes | PASSED |
| Hyperautomation workflow import | IMPORT (minimal manual-trigger workflow) → LIST → DELETE → VERIFY | `tests/test_hyperautomation_import_lifecycle.py` | Yes (REST DELETE, 204) | PASSED |
| Hyperautomation run | connection CREATE → read → rename (PATCH) → DELETE; workflow IMPORT → PUBLISH → ACTIVATE → run now → execution Completed with its output read back → DEACTIVATE → DELETE | `tests/test_hyperautomation_run_lifecycle.py` | Yes (deletes are soft: a deleted connection reads back disabled, a workflow is restorable) | PASSED |
| Detection rule ENABLE/DISABLE | CREATE (disabled) → ENABLE → VERIFY_ON → DISABLE → VERIFY_OFF → DELETE → VERIFY (scheduled + events) | `tests/test_detection_rule_activate_lifecycle.py` | Yes (24 h window prevents real firing) | PASSED |
| Platform detection rules | inheritance saved and turned off if on → one Low rule ENABLE → Active → DISABLE → inheritance and the scope's Active count restored and read back | `tests/test_platform_rule_lifecycle.py` | Yes | PASSED |
| Graph Explorer saved queries | COUNT → CREATE → LIST → UPDATE (rename) → DELETE → VERIFY, through the console GraphQL saved-query operations the Graph Explorer uses | `tests/test_xdr_graph_query_lifecycle.py` | Yes | PASSED |
| STAR rules (events-type detection) | CREATE (Draft) → LIST → UPDATE → DELETE → VERIFY | `tests/test_star_rule_lifecycle.py` | Yes (Draft status, never activates) | PASSED |
| RemoteOps script library | UPLOAD (echo-only shell script) → READ content → EDIT → DELETE → VERIFY; never executes | `tests/test_remote_script_library_lifecycle.py` | Yes | PASSED |
| Detection rules fire alerts | events, correlation and scheduled rules deployed, each fires its UAM alert, rules deleted | maintainer tool `tools/e2e_detection_rules.py` (not shipped in this repository) | Yes (rules deleted; alerts remain) | PASSED |
| Parser lint rules (sdl-log-parser `scripts/parser_rules.py`) | per rule: deploy a bad and a good parser → HEC ingest a sample → query fields → delete (11 rules with an observable engine effect) | via MCP tools (`sdl_put_file`, `hec_ingest`, `powerquery_run`, `sdl_delete_file`) | Yes | PASSED |
| PowerQuery Scheduled Detection lifecycle | CREATE → GET → ENABLE → verify activating → DISABLE → GET → DELETE → verify gone | via MCP tools directly | Yes | PASSED |
| Case Management | ingest test alerts → CREATE case → LIST / GET / case for alert → add an alert held by another case (reported) → UPDATE (read-then-write) → TRIAGE → note, tasks, IOCs, messages → creation rule CREATE → automatic case from a test alert → rule UPDATE / DISABLE / DELETE → CLOSE with and without `alsoAlerts` → read-only refusal | `mcp/s1-secops-mcp/tests/case_lifecycle.py --account <id> --site <id> --user <id>` | Partly: rules and IOCs are deleted; test alerts and closed cases remain (cases cannot be deleted). Needs a scope with its own creation rules | PASSED (130/130) |
| MCP tool lifecycles | dashboards (create, layout, share to a user and back, delete), SDL files, `savelookup`, HEC ingest, UAM ingest and post with note, assign, verdict and status, Detection as Code apply and delete, Hyperautomation import, export and delete; ends with a leftover sweep | `mcp/s1-secops-mcp/tests/lifecycle-live.mjs` (`npm run test:lifecycle-live`) | Yes (test alerts end resolved; deleted workflows are restorable) | PASSED |
| MCP end to end | every tool family through the MCP protocol, a tool error counted as a failure | `mcp/s1-secops-mcp/tests/e2e-live.mjs` | Yes | PASSED (37/37) |

`lifecycle-live.mjs` takes the account, site and user from `LC_ACCOUNT_ID`, `LC_SITE_ID` and `LC_USER_ID` (or `--account`, `--site`, `--user`) and runs the server from `LC_SERVER_CMD`, so the same suite drives the Node server or the Docker image. It exits 2 when an id is missing.

### Console UI checks

What the tools write is also checked in the console:

- **Dashboards:** a dashboard built from `sdl-dashboard/examples/panel-showcase.json` renders every panel type with no error panel: number, gauge, donut, pie, stacked bar (time and grouped), honeycomb, funnel, tabbed table, bullet, line, heatmap, sankey, scatter bubble, bar histogram, stacked area, distribution, area with plots, drillthrough and dashboard filters. A dashboard filed at a site shows only events that carry that site's `site.id`; events written with an account-level Log Write Key carry none and show at account scope.
- **Alerts:** a note, assignee, analyst verdict and status set through the `uam_*` tools show on the alert's detail page and in its timeline.
- **IOCs:** an IOC created through the API is listed under IOC Management with its type, value, severity and source, and is gone from it after the delete.
- **Requests the console makes:** the calls the console sends to create, edit and delete asset tags, dynamic tag rules, Inventory saved filters and Hyperautomation connections are the ones the tests send.

---

## MCP tools validated (s1-secops-mcp)

The s1-secops-mcp tools are exercised against a live tenant, natively and in the Docker image. The table below lists 47 tools with their tested operation. The eight `sdl_datatable_*` tools run in `mcp/s1-secops-mcp/tests/e2e-live.mjs`, and 17 of the 18 case tools (all but `case_metadata`) run in `mcp/s1-secops-mcp/tests/case_lifecycle.py`. The server is read-only by default, so the write rows need `S1_READ_ONLY=false` ([read-only.md](./read-only.md)):

| Tool | Tested operation | Result |
|---|---|---|
| `powerquery_enumerate_sources` | List all active SDL data sources | PASSED |
| `powerquery_run` | Hunt query on EndpointSecurityWin source | PASSED |
| `powerquery_schema_discover` | Schema discovery on EndpointSecurityWin | PASSED |
| `s1_api_get` | agents, sites, accounts, threats, detection rules | PASSED |
| `s1_api_post` | Create detection rule, create exclusion, import HA workflow | PASSED |
| `s1_api_put` | Update detection rule body and description | PASSED |
| `s1_api_patch` | Rename a Hyperautomation connection (the PATCH the console sends) | PASSED |
| `s1_api_delete` | Delete detection rule, delete exclusion | PASSED |
| `s1_api_download` | Binary download saved with `outputFile` | PASSED |
| `uam_list_alerts` | List open UAM alerts | PASSED |
| `uam_get_alert` | Fetch full alert detail by UUID | PASSED |
| `uam_add_note` | Add text note to alert | PASSED |
| `uam_set_status` | Set status to NEW / IN_PROGRESS / RESOLVED | PASSED |
| `uam_set_verdict` | Set the analyst verdict (the tool verifies by re-read) | PASSED |
| `uam_assign_alert` | Assign an alert to a console user (the tool verifies by re-read) | PASSED |
| `uam_available_actions` | Read the actions offered on an alert | PASSED |
| `purple_ai_alert_summary` | Generate natural-language summary of a UAM alert | PASSED |
| `purple_ai_query` | A knowledge question (MESSAGE result) and a hunt question (POWER_QUERY result, query then run with `powerquery_run`), with the console API token | PASSED |
| `ti_vt_lookup` | Hash, IP, domain and URL reports, including defanged input and a `found:false` miss | PASSED |
| `ti_vt_relationship` | Relationship pages for a file, IP and domain; a premium-only relationship returns a 403 that says so | PASSED |
| `ti_shodan_host` | Host lookup for a public IP | PASSED |
| `ti_shodan_dns` | Forward and reverse lookups | PASSED |
| `dac_export` | Export every custom rule as YAML, listing and extracted to a folder; counts by scope and query type match a `/cloud-detection/rules` listing | PASSED |
| `dac_diff` | Diff an untouched export with a `deployments.yaml`: imports only, nothing created, updated or deleted; a missing manifest, a `..` path and a folder outside the shared one fail cleanly | PASSED |
| `dac_apply` | Apply Draft rules after a matching diff; refused in read-only mode. The bundle-hash and summary refusals are covered by unit tests (`dac-1.6.1`, `dac-1.6.2`) | PASSED |
| `asset_inventory_counts` | Totals per category and surface | PASSED |
| `asset_inventory_search` | Endpoint and Network Discovery views, with and without a `missingCoverage` `stringIn` filter; totals equal the PowerQuery `assets` datasource with `assetStatus = 'Active'` | PASSED |
| `asset_inventory_get` | One Network Discovery asset and one endpoint (agent and alert counts); an unknown id returns `NOT_FOUND` | PASSED |
| `asset_inventory_filter_values` | `missingCoverage` and `eppUnsupportedUnknown` values with counts | PASSED |
| `uam_ingest_alert` | POST one OCSF alert carrying its indicator inline | PASSED |
| `uam_post_alert` | POST OCSF alert envelope | PASSED |
| `sdl_list_files` | List `/logParsers/` and `/dashboards/` | PASSED |
| `sdl_get_file` | Download parser JSON | PASSED |
| `sdl_put_file` | Update dashboard JSON by `udoId` with `expectedVersion` | PASSED |
| `sdl_delete_file` | Delete test configuration file | PASSED |
| `sdl_list_dashboards` | List dashboards at a scope | PASSED |
| `sdl_get_dashboard` | Read one dashboard with its tabs | PASSED |
| `sdl_create_dashboard` | Create a dashboard at a scope | PASSED |
| `sdl_share_dashboard` | Share a dashboard | PASSED |
| `sdl_save_dashboard_layout` | Save panel positions for one tab | PASSED |
| `sdl_delete_dashboard` | Delete a dashboard (the tool verifies by re-read) | PASSED |
| `hec_ingest` | Ingest test events via HEC | PASSED |
| `ha_list_workflows` | List all workflows on tenant | PASSED |
| `ha_get_workflow` | Fetch single workflow | PASSED |
| `ha_import_workflow` | Import minimal manual-trigger workflow | PASSED |
| `ha_export_workflow` | Export all workflows as ZIP | PASSED |
| `ha_delete_workflow` | Delete workflow (REST DELETE) | PASSED (`DELETE /workflows/{id}?accountIds=`, 204) |

The unit suite `mcp/s1-secops-mcp/tests/cases-1.6.4.test.mjs` (part of `npm test`) covers the Case Management tools offline: the literal builder (escaping, enum and field-name checks), expression ids, read-then-write updates, the alert retry, and the refusals (closing without a reason, an inheriting scope, a missing confirm). No tenant needed.

The unit suite `mcp/s1-secops-mcp/tests/ti-1.6.0.test.mjs` (part of `npm test`) covers the threat-intel tools offline: listing by key, input validation and defanging, and error mapping. No tenant or key needed.

---

## Key API findings (confirmed against live tenant)

Field schemas and usage patterns confirmed through live testing that are essential for correct API usage.

### Unified Exclusions (`/unified-exclusions`)

- POST requires 7 fields: `modeType`, `type`, `engines`, `scopeLevel`, `scopeLevelId` (camelCase), `value`, and `recommendation`
- `engines` and `interactionLevel` are mutually exclusive; only one can be set
- POST returns `data` as a list, not a single object; parse as `items[0]`
- DELETE body: `{"data": {"exclusions": [{"id": ..., "type": "path"}]}}`

### UAM Alert Interface and raw log ingest

Two paths share the ingest host and take different credentials.

- **UAM alert ingest** (`POST /v1/alerts`) uses the console JWT (`S1_CONSOLE_API_TOKEN`) as the Bearer, posted to `S1_HEC_INGEST_URL`, with the `S1-Scope` header (accountId or accountId:siteId).
- **Raw log ingest** over the event collector (`/services/collector/raw` and `/event`) uses an SDL Log Write Key in `S1_HEC_TOKEN`, and the key's own scope fixes where events land. Why the console token is not a substitute: [credentials.md](./credentials.md).
- **Indicators travel with the alert.** Carry indicators inline in the alert, in `finding_info.related_events[]`, in a single `POST /v1/alerts`; that inline copy populates `alert.indicators`, the field the console Indicators tab renders. `tests/test_uam_alert_interface_single.py` and `tests/test_uam_alert_interface_batch.py` both drive the single POST and assert that exactly one request went out.
- Ingested alerts do not populate `assets[].agentUuid`; real agent linkage comes from S1 agent detections, not synthetic ingest
- The `metadata.product.name` + `metadata.product.vendor_name` envelope controls alert categorization

### Custom Detection Rules (`/cloud-detection/rules`)

- `queryType=scheduled` rules require `isLegacy=false` on GET to appear in results
- `queryType=events` (STAR rules) do not require `isLegacy=false`
- `activeResponse` is not accepted in the CREATE body for the current API version; omit it
- `queryLang` defaults to `"1.0"` for events rules; must be explicitly `"2.0"` for scheduled rules
- After ENABLE, status transitions through `"activating"` before settling on `"active"`; both are valid post-enable states
- DELETE body: top-level `{"filter": {"ids": [...], "siteIds": [...]}}` with no `"data"` wrapper
- Search rule names with `name__contains` (2 or more characters)
- STAR rules use `cloud-detection/rules` with `queryType=events`; there is no separate `/star-rules` endpoint

### Hyperautomation (`/hyper-automate/api/`)

- Dual base path: `/api/public/` for import/export/publish, `/api/v1/` for list/delete
- Import response uses `id` (not `workflowId`) and `version_id` (not `versionId`)
- List response shape: `{id, workflow: {id, name, state, version_id, ...}, actions: []}`; `workflow.id` == top-level `id`

#### Full lifecycle: validated end to end (account scope)

| Step | Call | Result |
|---|---|---|
| IMPORT | `POST /api/public/workflow-import-export/import?accountIds=<acct>` | `201`: returns `id` + `version_id`, state `draft` |
| LIST | `GET /api/public/workflows?accountIds=<acct>` | workflow present, state `draft` |
| PUBLISH | `POST /api/v1/workflows/{id}/publish?accountIds=<acct>` | `204`: state → `inactive` (Shared Draft, visible to team) |
| DELETE | `DELETE /api/v1/workflows/{id}?accountIds=<acct>` | `204`: soft, recoverable |
| VERIFY | `GET /api/public/workflows` | workflow absent from active list |

- **Scope:** account import/publish/delete use `?accountIds=<acct>`; site-level use `?siteIds=<site>`. Always pass the scope query parameter.
- **Delete** is the REST `DELETE` above.
- `nextCursor` returns literal string `"null"` (truthy in Python); loop by skip/limit, not cursor
- With large workflow counts, sort by `updated_at desc` and scan the top 20 to find a freshly imported workflow
- Workflows imported with a service user token are hidden from people in the console UI until they are published

### UAM GraphQL (`/unifiedalerts/graphql`)

- Primary alert surface: multi-source (EDR, XDR, Identity, STAR, Cloud, NGFW, ingested third-party)
- Alert IDs are UUIDs, distinct from REST `/cloud-detection/alerts` which uses int64 IDs
- `addAlertNote` mutation returns a `mgmt_note_id` which is required for `deleteAlertNote` (different from the `id` on the note object)
- Alerts are created by detection engines server-side; there is no `createAlert` mutation

### Threat Intelligence IOCs

- Writes require a token minted at a single account or site: a token whose user spans several accounts gets HTTP 403 code 4030010 ("This page doesn't support multi-scopes users yet"). Store that token in its own keychain profile (`s1-secops-mcp setup --profile <name>`) and run a second MCP entry, or the tests, with `S1_PROFILE=<name>`
- DELETE body uses `{"filter": {"accountId": "...", "uuids": [...]}}`: note `accountId` (singular), not `accountIds`

### Purple AI (GraphQL)

- `purpleLaunchQuery` at `/web/api/v2.1/graphql` works with a console API token when sent in the request shape `purple_ai_query` uses. Call the tool rather than hand-rolling the GraphQL
- The result is either `MESSAGE` (a written answer) or `POWER_QUERY` (a generated query and time range). Purple AI does not run the query; run it with `powerquery_run` after reviewing it
- Each call is a new conversation, and a call takes about 5 to 15 s
- Purple AI answers questions about SDL telemetry; use REST or UAM for questions about console entities

---

## Running the full test suite

From `mgmt-console-api/` on your machine, with `S1_CONSOLE_URL` and `S1_CONSOLE_API_TOKEN` in the keychain or the environment:

```bash
# Read-only sweep (~60s)
python scripts/smoke_test_queries.py --workers 16 --timeout 10

# Reversible lifecycle tests: pass --site-id <id> or --account-id <id> to each
python tests/test_ioc_lifecycle.py                       # IOC CRUD
python tests/test_alerts_dual_api.py                     # UAM + REST alert surfaces
python tests/test_saved_filter_lifecycle.py              # saved filter CRUD
python tests/test_dv_inventory_filter_lifecycle.py             # Deep Visibility and Inventory saved filters
python tests/test_custom_rule_lifecycle.py               # Custom Detection Rules
python tests/test_alert_mutation_lifecycle.py            # status + verdict round-trip on its own test alert
python tests/test_threat_triage_lifecycle.py             # threat note, verdict and status, restored
python tests/test_scheduled_report_lifecycle.py          # default-report tasks and their reports
python tests/test_alert_indicator_pivot.py               # alert→IOC pivot
python tests/test_uam_alert_interface_single.py          # 1 alert, 1 inline indicator, single POST /v1/alerts
python tests/test_uam_alert_interface_batch.py           # 1 alert, 3 inline indicators, single POST /v1/alerts
python tests/test_unified_exclusion_lifecycle.py         # EDR path exclusion CRUD
python tests/test_restriction_lifecycle.py               # blocklist entry CRUD
python tests/test_tag_lifecycle.py                       # endpoint tag CRUD, dynamic tag rule round trip
python tests/test_group_lifecycle.py --site-id <id>      # static group CRUD (a group lives in a site)
python tests/test_hyperautomation_import_lifecycle.py    # workflow IMPORT/LIST/DELETE
python tests/test_hyperautomation_run_lifecycle.py       # connection CRUD, workflow run to Completed
python tests/test_detection_rule_activate_lifecycle.py   # ENABLE/DISABLE scheduled + events
python tests/test_platform_rule_lifecycle.py             # platform rule enable/disable, inheritance restored
python tests/test_xdr_graph_query_lifecycle.py           # Graph Explorer saved query CRUD
python tests/test_star_rule_lifecycle.py                 # STAR rule (events) CREATE/UPDATE/DELETE
python tests/test_remote_script_library_lifecycle.py     # RemoteOps script library CRUD, never executed
```

All tests exit 0 on success and non-zero on any failed step or failed cleanup. The lifecycle tests accept `--keep` to skip cleanup and inspect what was created. `test_detection_rule_activate_lifecycle.py` takes `--activate-timeout` (default 300 s): a rule can take a few minutes to go from enabled to Active.

From the repo root, the MCP suites and the detection end to end:

```bash
cd mcp/s1-secops-mcp && npm test                                  # unit suite, no tenant
LC_ACCOUNT_ID=<id> LC_SITE_ID=<id> LC_USER_ID=<id> npm run test:lifecycle-live
node mcp/s1-secops-mcp/tests/e2e-live.mjs                         # see the file header for its flags
python3 mcp/s1-secops-mcp/tests/case_lifecycle.py --account <id> --site <id> --user <id>
python3 tools/e2e_detection_rules.py --account-id <id>      # maintainer tools, not in this repository
node tools/live_learnings_check.mjs --account <id> --site <id>
```

The live suites change the tenant, so the server needs `S1_READ_ONLY=false` ([read-only.md](./read-only.md)).

### Skill evals and A/B tests

Every skill carries `evals/evals.json`. The eval tools below are maintainer tools, not shipped in this repository. `python3 tools/run_evals.py` checks that every suite is
gradable (CI runs this); `--artifacts <dir>` grades a real run. `tools/ab_evals.py` A/B tests a skill:
it runs each case with this tree's plugin (arm A) and with no skills, or with an older plugin build
via `--b-plugin` (arm B), grades both arms with the same assertions, and reports the pass rate per
arm and the difference.

- **Clean arms.** Both arms run with no setting sources, so skills and plugins installed for the user
  load in neither. Sign-in comes from the CLI itself: run `claude auth login` once, and check with
  `claude auth status`.
- **Skill use is recorded.** The report shows in how many arm A runs the model invoked a skill. An
  arm A run that invoked none measured the model alone, not the skill.
- **No tenant data kept.** Only tool and skill names are recorded, never tool inputs. With
  `--discard-output`, each run folder is deleted after grading; what is kept is pass or fail per
  assertion and per-run metadata (turns, seconds, exit code, tool and skill names, a count of files
  written), so a run that ended early still shows why.
- **One arm at a time.** `--arms A` reruns only arm A, for example after a fix to the skill.

It is live: it spends model tokens and reads a tenant through the MCP servers in `--mcp-config`,
which should be read-only. Run it on demand, not in CI:

```bash
python3 tools/ab_evals.py --skill threat-hunter --mcp-config mcp.json --out ab_runs/ --runs 3 --discard-output
python3 tools/ab_evals.py --grade-only --skill threat-hunter --out ab_runs/     # re-grade a kept run
```

Use `--runs 3` or more: model output varies, and one run per arm can show a difference that is noise.

### Launcher install and config

The host launchers' `install` and `config` commands have hermetic tests: a temp HOME, a fake `docker`, no network and no keychain writes. Run them from the repo root:

```bash
sh mcp/docker/launcher-test.sh                # macOS and Linux: every case under sh, dash and bash
pwsh -NoProfile -File mcp/docker/launcher-test.ps1   # Windows launcher, PowerShell 7 on any OS
```

They cover: printed JSON is valid, carries the launcher's absolute path and holds the one `s1-secops-mcp` entry, `--with-shodan` / `-WithShodan` accepted with no effect, the removed server names exiting 78, read-only by default (no `S1_READ_ONLY` written) and `--read-write` / `-ReadWrite` writing `"S1_READ_ONLY": "false"` on the `s1-secops-mcp` entry only, plus the write NOTICE on `install`, `S1_READ_ONLY` forwarded to `docker run` only when the client sets it, `--profile`/`--output-dir`/`--claude-md`/`--image`, a fresh install, a merge that keeps other servers and settings (including a user's own purple-mcp that does not run this launcher), writes the `s1-secops-mcp` entry and drops older `purple-mcp`, `virustotal` and `shodan` entries and older launcher entries, the `Built-in tools:` summary line, a backup identical to the previous file, idempotent re-runs, an invalid config left untouched, `--config-path`, a script piped into the shell refused without copying anything, (Linux) the fallback that prints the entry when no JSON tool exists, `--claude-code` against a stub `claude` (one user-scope entry, the write opt-out on `s1-secops-mcp` only, older entries removed only when they run this launcher, `MCP_TIMEOUT` merged into settings with a larger value and a symlinked file preserved, automatic selection inside Claude Code), (Linux) the WSL credential path against a stand-in `powershell.exe` (timeout on a hung call, concurrent reads, `setup` write and read-back, with pwsh), and, with Docker and the image present, the `initialize` handshake over a pipe and over a Unix socket, which is how Claude Code connects. On Windows, also run the `.ps1` test under Windows PowerShell 5.1 (`powershell -NoProfile -ExecutionPolicy Bypass -File mcp\docker\launcher-test.ps1`).

### Read-only mode and image checks

- **Unit tests:** `mcp/s1-secops-mcp/tests/readonly-1.5.5.test.mjs` (part of `npm test`) covers the read-only gate in `lib/access.js`. No tenant needed.
- **Image smoke tests:** `mcp/docker/smoke-test.sh <image> --expect-version 1.7.11 [--platform <p>]` tests the image in both of its modes, with no tenant: 33 stdio checks (T) and 15 HTTP checks (H, with the container started by `serve`). The image has no shell, so in-image checks run with `--entrypoint /nodejs/bin/node`. Among the stdio checks:
  - T04 to T06: no shell, no npm, no package manager or git in the image, and Python present;
  - T12 and T13: `tools/list` returns 77 tools with no threat-intel keys and 81 with both keys;
  - T22: retired server names exit 78 with the update instruction;
  - T32: a write tool is refused in the default read-only mode, run with `--network none`, and the refusal says how to enable write;
  - T33: with `S1_READ_ONLY=false` the same call reaches its handler;
  - T34: a `powerquery_run` query containing `| savelookup` is refused;
  - T35 and T36: the notices and the AGPL LICENSE ship in the image;
  - T38 and T39: `skill_script_run` lists the 46 allowlisted scripts and runs one in the sandbox.

  And over HTTP:
  - H01 to H05: `serve` listens on 8080 with the version label, `/healthz`, 401 with no key or a wrong key, the server version on `initialize`;
  - H06 to H09: read-only by default; with write on, a read key lists 42 tools and a write key 76 (no threat-intel keys), and a write tool is refused for the read key;
  - H10 to H12: the 46 allowlisted skill scripts are listed with none unavailable, one runs in the sandbox, and the endpoint search works;
  - H13 to H15: a body over 1 MiB gets 413, write on with no write keys refuses to start unless `MCP_ALLOW_ALL_CALLERS_WRITE=true`, and the container stops promptly.

  The full list is in [`mcp/docker/README.md`](../../../mcp/docker/README.md#build-locally).

### Remote edition

The remote (HTTP) edition ([remote-server.md](./remote-server.md)) is tested offline, with no tenant, as part of `npm test` (`mcp/s1-secops-mcp/tests/http/`, plus the shared skill tool suites in `mcp/s1-secops-mcp/tests/`). Python 3.10 or later is needed for the skill script tests.

- **`http/http.test.mjs`:** Entra ID token validation with a locally generated key, and the 503 when the identity provider is down; the access key; protocol negotiation; body, host, origin and rate limits, including batches; the remote file policy (no `s1_api_download`, no file-path arguments); the Copilot Studio schema rules; the entry point starting and logging its start-up summary.
- **`http/okta.test.mjs`:** Okta token validation with a locally generated key: each claim, the read and write groups, tokens with no user, key discovery and outages, the write tools listed per group, and what the audit record holds.
- **`scripts.test.mjs`:** the script allowlist matches the skills, every allowed script starts in the sandbox, and the sandbox refuses network, programs, native code, secret files and writes outside its work folder. Both editions run `skill_script_run` through the same runner.
- **`reference-parity.test.mjs`:** `s1_api_search_endpoints`, `s1_api_describe_endpoint` and `ha_find_action` give the same answers as the skills' `search_endpoints.py`, `describe_endpoint.py` and `find_action.py`.
- **Parity with the skills' Python:** `powerquery-lint`, `parser-lint`, `dashboard-validate` and `detection-prove` compare the server's JavaScript with `pq_lint.py`, `parser_rules.py`, `panel_safety_check.py` and `validate_dashboard.py`, and `dl_prove_plan.py score`. These suites and `reference-parity` find the skills in either repository layout (beside `mcp/s1-secops-mcp/`, or under `plugins/s1-secops-skills/skills/`), so none of them skips for want of the skills. Where the repository also holds other dashboards and parsers, the fixture generators recompute only the recorded cases (`generate_expected.py --check-cases`). `npm run check:pq-lint` checks that `lib/pq-lint-rules.json` and detection-lab's copy of `pq_lint.py` match the powerquery skill.
- **`audit.test.mjs`, `audit-hec.test.mjs`, `audit-verify.test.mjs`:** the audit records, delivery to AI SIEM over HEC with retries, the queue and fail modes, and the hash-chain verifier.
- **`docs-sync-1.7.4.test.mjs`:** every tool has its own entry in [mcp-tools.md](./mcp-tools.md), and the newest tools have every argument described.

**Script allowlist.** [`mcp/s1-secops-mcp/scripts/audit_scripts.py`](../../../mcp/s1-secops-mcp/scripts/audit_scripts.py) reads the imports and calls of every skill script and writes the allowlist the server runs from:

```bash
cd mcp/s1-secops-mcp
python3 scripts/audit_scripts.py                    # the report, script by script
python3 scripts/audit_scripts.py --write-allowlist  # regenerate script-allowlist.json
npm run check:allowlist                             # fail if it is out of date
```

Run `--write-allowlist` after a skills change and review the diff: a script that gains network or native-code use drops out of the list, and a new offline script is added. The skill tools are in `tools/skills.js` and the runner in `lib/script-runner.js`.

**Configuration check.** `node mcp/s1-secops-mcp/http/index.js --check` validates the environment and exits without listening.

**Local HTTPS.** [`mcp/remote/dev/local-https.sh`](../../../mcp/remote/dev/local-https.sh) serves `https://localhost:8443/mcp` with a self-signed certificate, created once in `mcp/remote/dev/certs/` (ignored by git). Authentication is off, which the server allows only on loopback. Credentials come from the environment, or from the OS keychain with `node mcp/s1-secops-mcp/index.js exec -- mcp/remote/dev/local-https.sh`. The script allows the MCP Inspector's origin, `http://localhost:6274`:

```bash
NODE_EXTRA_CA_CERTS=mcp/remote/dev/certs/localhost.crt npx @modelcontextprotocol/inspector --cli https://localhost:8443/mcp --transport http --method tools/list
NODE_EXTRA_CA_CERTS=mcp/remote/dev/certs/localhost.crt npx @modelcontextprotocol/inspector --cli https://localhost:8443/mcp --transport http --method tools/call --tool-name asset_inventory_counts
```

For the browser UI, start `npx @modelcontextprotocol/inspector` with the same `NODE_EXTRA_CA_CERTS`, choose transport **Streamable HTTP** and enter the URL.

**Image.**

```bash
mcp/docker/build.sh                                     # tags sentinelone/secops-mcps:1.7.11
docker tag sentinelone/secops-mcps:1.7.11 secops-mcps:local
mcp/docker/smoke-test.sh secops-mcps:local --expect-version 1.7.11   # stdio and HTTP checks
```

The build fails if Node is not version 24, the server version does not match its label, a server module does not load or a skill script cannot run.

---

## Dependency and code scan baseline

The warn-only Snyk workflow reports against the findings recorded in [SNYK_BASELINE.md](./SNYK_BASELINE.md).

## Console behaviour the tests rely on

- **HA delete:** delete a workflow with `DELETE /api/v1/workflows/{id}?accountIds=<acct>` (204, soft and recoverable).
- **UAM indicator ingest:** indicators ride inline in the alert's `finding_info.related_events[]`. Both UAM Alert Interface tests make one `post_alerts([alert], scope=...)` call with the indicators inline and assert that exactly one request went out.
- **Graph Explorer saved queries:** the Graph Explorer saves, lists, renames and deletes queries through console GraphQL (`createEntityDbSavedQuery`, `entityDbSavedQueries`, `updateEntityDbSavedQuery`, `deleteEntityDbSavedQuery`), which the test uses. The REST `/xdr/graph-explorer/query/management/query` route is a separate store.
- **Bearer routes:** the saved table filters under `/web/api/v2.1/saved-filters/` (Inventory and alert-table filters) take the token as `Authorization: Bearer <token>`. The MCP server and the Python client pick the scheme by path. A DELETE there carries a JSON body (`{}`).
- **Dynamic tag rules:** a rule carries asset inventory tags, created through the unified tags GraphQL (`createTag` on `/web/api/v2.1/unifiedtags/graphql`); Tag Manager endpoint tags are a separate set. The console creates and deletes rules through the console GraphQL (`createTagRule`, `deleteTagRules`), which the test uses. `GET /xdr/assets/tags/rules` lists them.
- **Hyperautomation connections:** the console's Edit Connection sends PATCH to `/hyper-automate/api/v1/connections/{id}`, and the test renames a connection the same way.
- **Platform rules under inheritance:** while a scope inherits detection settings from its parent, rules are changed at the parent; the console shows each rule's toggle as disabled until inheritance is turned off. The platform rule test turns inheritance off first and restores it.
- **Soft deletes:** a deleted Hyperautomation connection still reads back by id with state `disabled`, and a deleted workflow is archived and restorable.
- **Detection as Code export:** rules already managed as code are not in `dac_export`; `lifecycle-live.mjs` asserts this for the rule it applies.
- **Purple AI questions:** use `purple_ai_query`, which sends `purpleLaunchQuery` in the shape that works with a console API token. Each call is a new conversation; there is no follow-up context between calls.

Full field reference per endpoint is in `mgmt-console-api/tests/README.md` and `mgmt-console-api/SKILL.md`.
