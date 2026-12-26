# SentinelOne MCP Server

Model Context Protocol server orchestrating the SentinelOne Management Console, Singularity Data Lake, UAM Alert Interface, and Hyperautomation APIs. Pure Node.js, zero required dependencies (Python 3.10 or later is optional, for `skill_script_run`), stdio transport for any client that launches the server as a subprocess: Claude Desktop, Cowork, Claude Code, GitHub Copilot CLI, VS Code and the AWS Quick desktop app.

Each user runs their own instance on their own machine, with their own credentials, which resolve from environment variables and then the OS keychain. There is no credentials file. For clients that connect over the network, such as Copilot Studio and the Gemini web app, the remote edition in [`http/`](./http/) serves the same tools over Streamable HTTP with caller authentication and an audit trail: see [docs/remote-server.md](../../plugins/s1-secops-skills/docs/remote-server.md).

## What this exposes

<!-- BEGIN AUTO-GENERATED TOOLS TABLE -->
**81 tools** across PowerQuery, Mgmt Console, SDL API, Hyperautomation, UAM Ingest, Detection as Code, Asset Inventory, Case Management, Detection Lab and Threat Intel (the Threat Intel tools are listed only when their key is stored):

| Group | Tool | Skill |
|-------|------|-------|
| Skill reference and scripts | `ha_find_action` | hyperautomation |
| Skill reference and scripts | `s1_api_describe_endpoint` | mgmt-console-api |
| Skill reference and scripts | `s1_api_search_endpoints` | mgmt-console-api |
| Skill reference and scripts | `skill_script_run` | every skill with offline scripts (Python 3.10+) |
| PowerQuery | `powerquery_enumerate_sources` | powerquery |
| PowerQuery | `powerquery_lint` | powerquery / detection-lab / sdl-dashboard |
| PowerQuery | `powerquery_run` | powerquery / threat-hunter |
| PowerQuery | `powerquery_schema_discover` | powerquery / threat-hunter |
| Mgmt Console | `purple_ai_alert_summary` | mgmt-console-api |
| Mgmt Console | `purple_ai_query` | mgmt-console-api / powerquery / soc-investigator |
| Mgmt Console | `s1_api_delete` | mgmt-console-api |
| Mgmt Console | `s1_api_download` | mgmt-console-api |
| Mgmt Console | `s1_api_get` | mgmt-console-api |
| Mgmt Console | `s1_api_patch` | mgmt-console-api |
| Mgmt Console | `s1_api_post` | mgmt-console-api / threat-hunter |
| Mgmt Console | `s1_api_put` | mgmt-console-api |
| Mgmt Console | `uam_add_note` | mgmt-console-api |
| Mgmt Console | `uam_assign_alert` | mgmt-console-api |
| Mgmt Console | `uam_available_actions` | mgmt-console-api |
| Mgmt Console | `uam_get_alert` | mgmt-console-api |
| Mgmt Console | `uam_list_alerts` | mgmt-console-api |
| Mgmt Console | `uam_set_status` | mgmt-console-api |
| Mgmt Console | `uam_set_verdict` | mgmt-console-api |
| SDL API | `hec_ingest` | sdl-api / sdl-log-parser |
| SDL API | `sdl_create_dashboard` | sdl-api / sdl-dashboard |
| SDL API | `sdl_dashboard_validate` | sdl-dashboard / sdl-api / powerquery |
| SDL API | `sdl_datatable_create` | sdl-api / powerquery |
| SDL API | `sdl_datatable_delete` | sdl-api / powerquery |
| SDL API | `sdl_datatable_get` | sdl-api / powerquery |
| SDL API | `sdl_datatable_get_content` | sdl-api / powerquery |
| SDL API | `sdl_datatable_list` | sdl-api / powerquery |
| SDL API | `sdl_datatable_put_content` | sdl-api / powerquery |
| SDL API | `sdl_datatable_quota` | sdl-api / powerquery |
| SDL API | `sdl_datatable_update` | sdl-api / powerquery |
| SDL API | `sdl_delete_dashboard` | sdl-api / sdl-dashboard |
| SDL API | `sdl_delete_file` | sdl-api |
| SDL API | `sdl_get_dashboard` | sdl-api / sdl-dashboard |
| SDL API | `sdl_get_file` | sdl-api / sdl-dashboard / sdl-log-parser |
| SDL API | `sdl_list_dashboards` | sdl-api / sdl-dashboard |
| SDL API | `sdl_list_files` | sdl-api / sdl-dashboard / sdl-log-parser |
| SDL API | `sdl_parser_lint` | sdl-log-parser / sdl-api |
| SDL API | `sdl_put_file` | sdl-api / sdl-dashboard / sdl-log-parser |
| SDL API | `sdl_save_dashboard_layout` | sdl-api / sdl-dashboard |
| SDL API | `sdl_share_dashboard` | sdl-api / sdl-dashboard |
| Hyperautomation | `ha_delete_workflow` | hyperautomation |
| Hyperautomation | `ha_export_workflow` | hyperautomation |
| Hyperautomation | `ha_get_workflow` | hyperautomation |
| Hyperautomation | `ha_import_workflow` | hyperautomation |
| Hyperautomation | `ha_list_workflows` | hyperautomation |
| UAM Ingest | `uam_ingest_alert` | mgmt-console-api (UAM Alert Interface) |
| UAM Ingest | `uam_post_alert` | mgmt-console-api (UAM Alert Interface) |
| Detection as Code | `dac_apply` | sdl-solutions (Detection as Code) |
| Detection as Code | `dac_diff` | sdl-solutions (Detection as Code) |
| Detection as Code | `dac_export` | sdl-solutions (Detection as Code) |
| Asset Inventory | `asset_inventory_counts` | mgmt-console-api / sdl-solutions |
| Asset Inventory | `asset_inventory_filter_values` | mgmt-console-api / sdl-solutions |
| Asset Inventory | `asset_inventory_get` | mgmt-console-api / soc-investigator |
| Asset Inventory | `asset_inventory_search` | mgmt-console-api / sdl-solutions |
| Case Management | `case_add_note` | mgmt-console-api / soc-investigator |
| Case Management | `case_alerts` | mgmt-console-api |
| Case Management | `case_assets` | mgmt-console-api |
| Case Management | `case_create` | mgmt-console-api / soc-investigator |
| Case Management | `case_files` | mgmt-console-api / soc-investigator |
| Case Management | `case_for_alert` | mgmt-console-api / soc-investigator |
| Case Management | `case_get` | mgmt-console-api / soc-investigator |
| Case Management | `case_iocs` | mgmt-console-api / soc-investigator |
| Case Management | `case_list` | mgmt-console-api / soc-investigator |
| Case Management | `case_metadata` | mgmt-console-api |
| Case Management | `case_post_message` | mgmt-console-api / soc-investigator |
| Case Management | `case_rule_apply` | mgmt-console-api / sdl-solutions |
| Case Management | `case_rules` | mgmt-console-api / sdl-solutions |
| Case Management | `case_rules_scope` | mgmt-console-api / sdl-solutions |
| Case Management | `case_task` | mgmt-console-api / soc-investigator |
| Case Management | `case_triage` | mgmt-console-api / soc-investigator |
| Case Management | `case_update` | mgmt-console-api |
| Case Management | `case_watchers` | mgmt-console-api |
| Detection Lab | `detection_prove` | detection-lab |
| Threat Intel | `ti_shodan_dns` | soc-investigator (SHODAN_API_KEY) |
| Threat Intel | `ti_shodan_host` | soc-investigator (SHODAN_API_KEY) |
| Threat Intel | `ti_vt_lookup` | soc-investigator / threat-hunter (VIRUSTOTAL_API_KEY) |
| Threat Intel | `ti_vt_relationship` | soc-investigator / threat-hunter (VIRUSTOTAL_API_KEY) |
<!-- END AUTO-GENERATED TOOLS TABLE -->

**Read-only by default.** Every call that would change the tenant is refused before any network request: the 34 write tools, plus the write forms of 5 conditional tools (`s1_api_post` outside its query allowlist, `powerquery_run` with `| savelookup`, and the write actions of `case_post_message`, `case_files` and `case_watchers`). The other 42 tools always run. Set `S1_READ_ONLY=false` to enable write. The classification lives in `lib/access.js`. Full reference and the per-tool list: **[docs/read-only.md](../../plugins/s1-secops-skills/docs/read-only.md)** and [docs/mcp-tools.md](../../plugins/s1-secops-skills/docs/mcp-tools.md#read-only-mode).

**PowerQuery lint before a query runs or is saved.** `powerquery_run` checks a PowerQuery before sending it and refuses one with a known fault (a query SDL rejects, or one that returns wrong rows without an error), naming the rule and the fix. The same lint runs when a Custom Detection rule is created or updated through `s1_api_post` / `s1_api_put` (the scheduled query, the real-time filter and correlation sub-queries of a `queryLang` "2.0" rule) and when a dashboard is saved through `sdl_create_dashboard` or `sdl_put_file` (every panel query, named by tab and panel). `skipLint: true` sends it unchanged. Rule writes also refuse a `queryLang` outside "1.0" / "2.0", a scheduled or correlation rule without "2.0", and a scheduled rule without `treatAsThreat: "UNDEFINED"` and `networkQuarantine: false`; `skipRuleChecks: true` sends those unchanged. `powerquery_lint` runs the lint on its own, with no tenant call. `s1_api_get` on `/cloud-detection/rules` adds `isLegacy=false` unless the caller set `isLegacy`, so scheduled rules are listed.

**Parser and dashboard checks before a save.** `sdl_put_file` to a `/logParsers/` path lints the parser offline with the sdl-log-parser rules and refuses an error (a parser that fails to deploy or parses wrongly), naming the rule, line and path; `skipLint: true` saves it unchanged, and warnings come back under `parserLint`. Dashboard saves (`sdl_create_dashboard`, and `sdl_put_file` to a dashboard by path or udoId) also run the static dashboard check of the sdl-dashboard skill after the panel lint. Only rules that stop a panel loading or rendering refuse the save (the P rules, Q01 and M01, naming the tab, panel, rule and fix; `skipDashboardChecks: true` saves it unchanged), while layout, limit, site-scoping and sizing rules (L01, N01, N02, S01, S02, T01, B01) come back as warnings under `dashboardChecks`; the list is `DASHBOARD_SAVE_POLICY` in `lib/dashboard-validate.js`. A fault the panel lint already reported is not repeated. `sdl_parser_lint` runs the parser lint on its own with no tenant call. `sdl_dashboard_validate` runs the save checks on a dashboard (given as JSON or fetched by udoId or path), reporting every rule at its own severity and marking the ones a save would refuse, and replays every panel query with the caller's scope, returning a status and verdict per panel; with `replay: false` it makes no tenant call. Both are read tools.

**Detection proof as one call.** `detection_prove` is a write tool that creates a temporary custom detection rule on the tenant and raises real alerts, so use it only on a test account or site. It runs detection-lab's alert proof (`detection-lab/references/prove-it-fires.md`) for a temporary `DLTEST-<tag>` rule: it creates and enables the rule, waits for Active, ingests the seeded negative twins through HEC, holds a quiet period measured from timestamps (180 s for real-time rules, two runs at the interval for scheduled rules), ingests the positives, resends on the protocol's schedule, waits for the UAM alert and reads it back with its alert stream rows. Cleanup always runs, even after a failure or the overall deadline: disable, delete by id, read back by name. A rule left behind fails the call with its ids. It refuses before any tenant call a rule name without the run's prefix, a rule that fails the lint or payload checks, a seed event without the run's tag, a missing or `"all"` account, and a timing knob below the protocol minimum. It returns the evidence record that `dl_prove_plan.py score` reads, or writes it to `outputFile`. A run usually takes 15 minutes to over an hour; the default deadline (`deadlineMinutes`) is the sum of the step limits, at most 240 minutes. It sends progress notifications when the client passes a progress token, and the client's tool timeout must be longer than the deadline.

**Column summary of a large result.** `powerquery_run` with `summary: true` returns the row count, the columns and per-column stats (type, null count, distinct count up to a cap, the most frequent values with counts, min and max for numeric columns, where numeric strings count as numbers) with a small sample, in place of the rows. With `outputFile` the full rows go to the file and only the summary comes back. It works with slices and merge, and with `queryType: "LOG"`.

**Built-in Purple AI and threat intelligence.** `purple_ai_query` asks Purple AI a natural-language question with the console token and returns its answer or a draft PowerQuery (Purple does not run it; review it, then run it with `powerquery_run`). `ti_vt_lookup` and `ti_vt_relationship` call the VirusTotal API v3 and are listed only when `VIRUSTOTAL_API_KEY` is stored; `ti_shodan_host` and `ti_shodan_dns` call the Shodan API and are listed only when `SHODAN_API_KEY` is stored. A client therefore sees 77 tools with no threat-intelligence key, 79 with VirusTotal only and 81 with both. All five are read-only and use only Node's `fetch`; no other MCP server or package is involved. To add another server yourself, see [docs/connect-optional-tools.md](../../plugins/s1-secops-skills/docs/connect-optional-tools.md).

**Detection as Code and Asset Inventory.** `dac_export` exports custom detection rules as Detection as Code YAML, `dac_diff` previews a rules bundle against the console without changing anything, and `dac_apply` applies a bundle only when a fresh diff equals the summary the user reviewed. `asset_inventory_counts`, `asset_inventory_search`, `asset_inventory_get` and `asset_inventory_filter_values` read the Asset Inventory GraphQL API (all `query` documents).

**Case Management.** `case_list`, `case_get`, `case_for_alert`, `case_metadata` and `case_rules` read cases, their notes, tasks, IOCs and messages, and the creation rules. The case writes open cases (with or without alerts, at site or account level) and triage them, add and edit notes, tasks, IOCs and messages, attach files, manage watchers and assets, move alerts in and out, and manage creation rules; each re-reads what it changed. `case_post_message`, `case_files` and `case_watchers` also read: message threads, pins and search, the file list and downloads, and the watcher list. Case state and alert state are independent: no case tool changes an alert unless `case_triage` is called with `alsoAlerts: true`. Reference: `mgmt-console-api/references/CASE_MANAGEMENT.md`.

**Scope guard.** On a token that reaches more than one account, the PowerQuery, SDL, UAM list, case list, asset inventory, Hyperautomation and Detection as Code tools need a scope. An unscoped call is refused with `scope_required` and the accounts the token reaches, or with `tenant_wide_blocked` above `S1_MAX_TENANT_ACCOUNTS` (default 100). `S1_SCOPE` sets the default. Results report what ran in `scopeApplied`. Details: [docs/scope.md](../../plugins/s1-secops-skills/docs/scope.md).

**SDL datatables.** `sdl_datatable_list`, `sdl_datatable_get`, `sdl_datatable_quota` and `sdl_datatable_get_content` read lookup tables through the SDL REST API (`/sdl/v2/api/datatables`); `sdl_datatable_create`, `sdl_datatable_put_content`, `sdl_datatable_update` and `sdl_datatable_delete` change them. A PowerQuery reads a table with `| dataset 'config://datatables/<id>'`. The `s1_api_*` tools also accept `/sdl/v2/api/` paths and send them with `Authorization: Bearer`.

Per-tool parameters and usage notes are in **[docs/mcp-tools.md](../../plugins/s1-secops-skills/docs/mcp-tools.md)**.

**2 resources:**

- `sentinelone://soc-context`: `CLAUDE.md`, the Principal SOC Analyst operating instructions.
- `sentinelone://credentials-status`: which credentials are configured (never their values), which API surfaces are available, and a `mode` object (read-only or write enabled, token expiry when the token is a JWT).

**2 prompts:**

- `soc_analyst`: embeds `CLAUDE.md` as a system prompt; call at session start.
- `session_init`: structured init: enumerate sources + triage alerts in parallel.

## Quick install

For the end-user install paths, see **[Supported clients](../../plugins/s1-secops-skills/docs/clients.md)** (a quick start per client) and the **[installation guide](../../plugins/s1-secops-skills/docs/installation.md)**; every credential value, the keychain model and its limits are in **[docs/credentials.md](../../plugins/s1-secops-skills/docs/credentials.md)**. This section is the MCP-server-specific reference.

### A. Docker, through the keychain launcher (recommended)

The server runs in a container on your machine, and the host launcher passes your keychain values to it over stdin, so no secret appears in the client config, in `docker inspect` or in the process list. Install steps, the config entry it writes, the read-write option and Windows: [docs/installation.md](../../plugins/s1-secops-skills/docs/installation.md) and [docs/docker.md](../../plugins/s1-secops-skills/docs/docker.md).

### B. Node

From a clone of this repo (Node 24 or later):

```bash
cd ai-siem/mcp/s1-secops-mcp
node index.js setup          # store values in the OS keychain
node index.js status         # confirm where each value resolves from
```

```json
{
  "mcpServers": {
    "s1-secops-mcp": { "command": "node", "args": ["/path/to/ai-siem/mcp/s1-secops-mcp/index.js"] }
  }
}
```

`npm link` in this folder puts the same entry point on your `PATH` as `s1-secops-mcp`, which is the name the docs use for the CLI. No secrets in an `env` block: the server reads the keychain. The only `env` entry you may add is `"S1_READ_ONLY": "false"` to enable write. On Windows, the keychain backend is the optional `@napi-rs/keyring` package (`npm install @napi-rs/keyring` in this folder); without it, use the Docker launcher or environment variables from a secret manager. Claude Code: `claude mcp add s1-secops-mcp -- node /path/to/s1-secops-skills/s1-secops-mcp/index.js`.

### C. Claude Desktop Extension (`.mcpb`)

An optional extension bundle lives in [`mcpb/`](./mcpb/). It declares the tokens as `user_config` fields with `"sensitive": true`, so Claude Desktop prompts for them in its UI and stores them in the OS keychain rather than in a config file. Its **Read-only mode (recommended)** setting is on by default; turn it off to enable write.

## Credentials

Every value, where to get it, the token types, migration from `credentials.json`, and the security limits are documented canonically in **[docs/credentials.md](../../plugins/s1-secops-skills/docs/credentials.md)**. This section adds the server-specific detail.

To change a stored value, re-run `s1-secops-mcp setup` (Enter keeps the current value) or `s1-secops-mcp setup --name <NAME>` for one value, check with `status`, remove with `forget`, and restart the MCP client, because the server reads the keychain once at start. Profiles, the OS keychain apps and token rotation: [Changing credentials in the keychain](../../plugins/s1-secops-skills/docs/credentials.md#changing-credentials-in-the-keychain).

### Resolution order (per value, highest wins)

1. **Environment variable** of the same name, or one of its aliases: `S1_BASE_URL`, `S1_API_TOKEN`, `SDL_CONSOLE_API_TOKEN`, `S1_UAM_ALERT_INTERFACE_URL`, `SDL_S1_SCOPE`, `VT_API_KEY` (full table: [Resolution order](../../plugins/s1-secops-skills/docs/credentials.md#resolution-order)). Environment values are read live on every call.
2. **OS keychain**, service `sentinelone-mcp`, account `<profile>:<NAME>`, profile from `S1_PROFILE` (default `default`). Read once, lazily, then cached for the process.

There is deliberately no file fallback. Backends: macOS login keychain via `/usr/bin/security`; Linux Secret Service via `secret-tool` (needs a D-Bus session and an unlocked collection; headless hosts use environment variables); Windows Credential Manager via the optional `@napi-rs/keyring`. `S1_KEYCHAIN=off` disables the keychain step; `S1_KEYCHAIN_BACKEND=macos|linux|native` forces a backend.

### Which value gates which tools

| Name | Required for |
|---|---|
| `S1_CONSOLE_URL` | Every Mgmt, PowerQuery, UAM, Hyperautomation and SDL tool |
| `S1_CONSOLE_API_TOKEN` | Every Mgmt, PowerQuery, UAM, Purple AI (`purple_ai_alert_summary`, `purple_ai_query`), Hyperautomation and SDL config-file tool, plus UAM alert ingest |
| `S1_HEC_INGEST_URL` | `uam_ingest_alert`, `uam_post_alert`, `hec_ingest` |
| `S1_HEC_TOKEN` | `hec_ingest` only: the SDL Log Write Key ([why it is separate](../../plugins/s1-secops-skills/docs/credentials.md)) |
| `S1_SCOPE` | Optional default scope, `<accountId>` or `<accountId>:<siteId>`. On a multi-account token it applies to every guarded tool (PowerQuery, SDL, UAM list, cases, asset inventory, Hyperautomation, Detection as Code); on a one-account token only the PowerQuery and SDL tools read it. See [scope.md](../../plugins/s1-secops-skills/docs/scope.md) |
| `S1_MAX_TENANT_ACCOUNTS` | Optional. Most accounts one call may cover, through `"all"` or a list (default 100, inclusive) |
| `S1_ALLOW_TENANT_WIDE` | Optional, operator only. `true` allows `"all"` and account lists above the cap; a call with no scope is still refused |
| `VIRUSTOTAL_API_KEY` | Optional. `ti_vt_lookup` and `ti_vt_relationship`, which are listed only when it is stored (alias `VT_API_KEY`). A free key allows 4 lookups per minute and 500 per day |
| `SHODAN_API_KEY` | Optional. `ti_shodan_host` and `ti_shodan_dns`, which are listed only when it is stored. Neither tool spends query credits |

IOC writes (`/threat-intelligence/iocs`) refuse a token whose user spans several accounts (HTTP 403, code 4030010), and the `s1_api_*` error says so. Use a console API token minted at a single account or site; store it in its own keychain profile (`s1-secops-mcp setup --profile <name>`) and run a second MCP entry with `S1_PROFILE=<name>` (or make that token your default).

### Redaction and output files

- Token values are masked in every tool response and every log line.
- `outputFile` (on `powerquery_run`, `s1_api_get`, `s1_api_post`, `s1_api_download`, `ha_export_workflow`) writes only inside `S1_OUTPUT_DIRS` (path-list; default: home and temp directories), refuses symlinks and dot or autostart paths below the root, never replaces an existing file unless `overwrite: true`, and creates files mode 0600. Local input files (the `case_files` upload `path`, the `sdl_datatable_*` `inputFile`, the `dac_diff` and `dac_apply` `repoDir` and `deploymentsFile`) follow the same roots and are refused when they are a dot path or sit in an application data folder below the root: a first folder named `Library` or `AppData`, or any folder named `Keychains`. In the Docker image (`S1_IN_CONTAINER=1`) there is no default root: only the folder shared with `install --output-dir` is allowed, and without one every `outputFile` is refused with that advice, because the container's home and temp folders are lost when it exits.

### Security limit

The keychain protects secrets at rest and keeps them out of config files and their backups. It does not isolate them from other processes running as the same user: any such process can read a `sentinelone-mcp` item without a prompt (measured on macOS for items created by `/usr/bin/security` and by Node). See [credentials.md](../../plugins/s1-secops-skills/docs/credentials.md#what-the-keychain-protects-and-what-it-does-not).

## CLI reference

```text
s1-secops-mcp                              Start the MCP server on stdio (what MCP clients launch)
s1-secops-mcp setup [--profile P] [--name N] [--import-json <path>]
                                           Prompt for each value without echo (or read NAME=value
                                           lines from stdin when there is no terminal), store it in
                                           the OS keychain, read it back to verify. --import-json
                                           copies the keys from an old credentials.json; delete the
                                           file afterwards.
s1-secops-mcp status [--profile P]         Show where each value resolves from (env or keychain), masked
s1-secops-mcp forget [--profile P] [--name N]
                                           Remove one value, or every value in the profile
s1-secops-mcp exec [--profile P] -- <command> [args...]
                                           Run another MCP server you installed yourself with the
                                           keychain values in its environment, also mapped to
                                           PURPLEMCP_CONSOLE_BASE_URL, PURPLEMCP_CONSOLE_TOKEN,
                                           PURPLEMCP_VT_API_KEY and VT_API_KEY
s1-secops-mcp --help | --version
```

Run `setup`, `status` and `forget` in a terminal on your own machine, never inside a chat. `--name` takes one of the names in the table above. Other environment settings: `S1_PROFILE`, `S1_KEYCHAIN=off`, `S1_KEYCHAIN_BACKEND`, `S1_KEYCHAIN_TIMEOUT_MS` (keychain call timeout, default 15000), `S1_DOWNLOAD_TIMEOUT_MS` (timeout for file transfers: `s1_api_download`, case files, Detection as Code bundles; default 600000), `S1_DOWNLOAD_MAX_BYTES` (largest file download, default 1 GiB), `S1_TI_TIMEOUT_MS` (VirusTotal and Shodan request timeout, default 30000), `S1_OUTPUT_DIRS`, `S1_CLAUDE_MD_PATH`, `S1_READ_ONLY` (unset, `true`, `1`, `yes` or `on` is read-only; `false`, `0`, `no` or `off` enables write; any other value stays read-only with a warning).

When write is enabled, a write is refused if no console token is configured (except `hec_ingest`) or the token is a JWT whose expiry has passed, startup warns when the token expires within 7 days, and each allowed write logs one stderr line, `[s1-secops-mcp] WRITE <time> tool=<name> path=...`, with no request bodies or tokens. The startup log always prints a `Mode:` line.

## Tool inputs and outputs

Every tool's input schema is documented in the `tools/list` response (the `inputSchema` JSON Schema on each tool). The response shape is always:

```json
{
  "content": [
    { "type": "text", "text": "<JSON-encoded result>" }
  ],
  "isError": false
}
```

Parse `content[0].text` as JSON to get the actual data the tool returned. Tool-level errors set `isError: true` and put the error text in the same field.

### Row / page limits (measured, not enforced)

The `maxRows` (`powerquery_run`) and `first` (`uam_list_alerts`) parameters are soft client-side hints, not hard backend caps. Verified on a live tenant:

- `powerquery_run` `maxRows`: default 1000, but not a ceiling. The LRQ engine returns as many rows as the query's own `| limit N` asks for. A `| limit 20000` query with `maxRows: 20000` returned 20,000 rows in a single response. For large results pass `outputFile` instead, which keeps every row on disk and returns a summary, and add `summary: true` for per-column stats in place of the preview (`summary` alone keeps the rows out of the response). `queryType: "LOG"` is different: the server caps it at `logLimit` (max 5000) per query or slice and reports `truncatedByServerCap`.
- `uam_list_alerts` `first`: default 20, not enforced client-side. The UAM GraphQL backend accepts larger pages: `first: 500` returned 500 alerts with `pageInfo.hasNextPage: true`. Paginate with the returned `pageInfo.endCursor` via `after` rather than requesting one unbounded page.

## Architecture

```text
mcp/s1-secops-mcp/
  index.js                    Entry: CLI (setup / status / forget / exec) or the stdio server
  lib/
    cli.js                    setup / status / forget / exec subcommands
    server-core.js            Tool registry, JSON-RPC dispatch
    version.js                Release version (serverInfo and User-Agent)
    http.js                   fetch for every outbound request; adds User-Agent: s1-secops-mcp/<version>
    stdio-transport.js        stdin/stdout JSON-RPC loop
    keystore.js               OS keychain backends (macOS security, Linux secret-tool, @napi-rs/keyring)
    credentials.js            Per-value resolution: env, then keychain
    redact.js                 Masks token values in tool output and logs
    output.js                 outputFile path checks and 0600 writes
    slicing.js                Parallel LRQ time slices and merge rules
    s1.js                     Mgmt REST + LRQ PowerQuery + Purple AI + UAM GraphQL
    sdl.js                    SDL config files, dashboards, V1 query
    hec.js                    Event collector ingest
    uam-ingest.js             UAM Alert Interface ingestion
    ti.js                     VirusTotal API v3 and Shodan clients (read-only GET)
    result-summary.js         Column summary of query rows (powerquery_run summary)
    detection-prove.js        detection_prove protocol: timings, evidence record, cleanup
    api-reference.js          Offline Mgmt Console API reference search (s1_api_search_endpoints, s1_api_describe_endpoint)
    ha-actions.js             Offline Hyperautomation action library search (ha_find_action)
    script-runner.js          skill_script_run: allowlisted skill scripts in a sandbox
  tools/
    powerquery.js             PowerQuery enumerate / run / schema-discover
    mgmt-console.js           S1 REST verbs, binary download, Purple AI summary and query, UAM
    sdl-api.js                SDL config file, dashboard and log ingestion tools
    hyperautomation.js        Hyperautomation list / get / import / export / delete
    uam-ingest.js             UAM Alert Interface ingestion tools
    threat-intel.js           ti_vt_lookup / ti_vt_relationship / ti_shodan_host / ti_shodan_dns
    detection-lab.js          detection_prove
    skills.js                 s1_api_search_endpoints / s1_api_describe_endpoint / ha_find_action / skill_script_run
  http/                       Streamable HTTP front end (the remote edition): auth, transport checks, audit trail
  python/sandbox_boot.py      Sandbox the skill scripts run under
  script-allowlist.json       The audited offline scripts skill_script_run may run (scripts/audit_scripts.py)
  mcpb/                       Optional Claude Desktop Extension bundle
  scripts/
    regen-readme-tools-table.mjs   Tools-table regenerator (no drift)
  tests/                      node --test suites
```

## Auth patterns (implemented)

| API surface | Auth header | Key |
|-------------|-------------|-----|
| S1 Mgmt REST API | `Authorization: ApiToken <jwt>` | `S1_CONSOLE_API_TOKEN` |
| LRQ PowerQuery | `Authorization: Bearer <jwt>`; scope is `tenant: false` + `accountIds` in the body plus a `site.id` term for a site (the `S1-Scope` header does not narrow event rows on a multi-account token, but it still picks which scope's copy of a lookup table is read) | Same token, different prefix |
| Purple AI GraphQL | `Authorization: ApiToken <jwt>` | `S1_CONSOLE_API_TOKEN` |
| VirusTotal API v3 (`www.virustotal.com`) | `x-apikey: <key>` | `VIRUSTOTAL_API_KEY` |
| Shodan API (`api.shodan.io`) | `key` query parameter (never echoed in errors) | `SHODAN_API_KEY` |
| UAM GraphQL | `Authorization: ApiToken <jwt>` | `S1_CONSOLE_API_TOKEN` |
| UAM alert ingest (`/v1/alerts`) | `Authorization: Bearer <jwt>`, `S1-Scope` required | `S1_CONSOLE_API_TOKEN` |
| Event collector log ingest | `Authorization: Bearer <write-key>` (`Splunk <write-key>` also accepted), no `S1-Scope`; the key's mint scope decides where events land | `S1_HEC_TOKEN` (the console token is not a reliable substitute: 400 `Missing S1-Scope header` without a scope header, 403 `User token not allowed for this endpoint` on some consoles either way) |
| SDL config files (`POST /sdl/v2/graphql`) | `Authorization: Bearer <jwt>`, plus an `s1-scope` header that IS honoured: listings and reads are scope-filtered (measured 113 files at account scope vs 4 at a site scope) | `S1_CONSOLE_API_TOKEN`, optional `S1_SCOPE` |

## Testing

```bash
npm test
```

The suites under `tests/` run with `S1_KEYCHAIN=off` or a stubbed keychain and need no tenant. `smoke.test.mjs` introspects `ALL_TOOLS` directly and asserts the tool set by name, which catches drift between code and the README regenerator; the stdio suite spawns the server and exercises `initialize`, `tools/list`, `resources/list`, `prompts/list`, and error handling.

The smoke suite is the source of truth for the tool count and is what `scripts/regen-readme-tools-table.mjs` derives the README table from. If the table goes stale, `npm run regen:readme -- --check` exits 1 (it is not wired into the CI workflows); `npm run regen:readme` fixes it. A new tool needs an entry in the script's `TOOL_SKILL` map first, or the script stops with `Missing TOOL_SKILL mapping`.

## Updating CLAUDE.md

The `sentinelone://soc-context` resource and `soc_analyst` prompt load `CLAUDE.md` at server startup. Resolution order:

1. `S1_CLAUDE_MD_PATH` env var (explicit absolute path).
2. `<cwd>/CLAUDE.md`: your Cowork project folder, when launched from there.
3. Same-dir / parent / grandparent of the server's `index.js`: when running from a git clone.

Without a CLAUDE.md nearby, set `S1_CLAUDE_MD_PATH` in the server entry's `env` block (a path, not a secret) to point at the one in your Cowork project folder. Restart Claude Desktop to pick up edits.

## Known client issue: omitted parameters that declare a default are rejected

On affected Claude Code / Claude Desktop builds, calling one of the tools below without
passing **every** parameter fails before the request reaches this server:

```text
MCP error -32602: Input validation error: Invalid arguments for tool powerquery_run: [
  { "code": "invalid_type", "expected": "nonoptional", "path": ["maxRows"],
    "message": "Invalid input: expected nonoptional, received undefined" } ]
```

**This is not a defect in this server, and upgrading it will not fix it.** This package
does not use zod; those are Zod v4 error codes, emitted by the host, and the error arrives
before dispatch. The host converts a tool's JSON Schema into a validator and maps a property
carrying `default` to a non-optional field, so an absent value raises an error instead of
taking the default. It validates against the schema's *output* type rather than its *input*
type. Any MCP server that declares defaults is affected.

**What to do:** pass every parameter explicitly, including the ones you want at their
default value.

**Affected tools and parameters:**

| Tool | Parameters carrying a `default` |
|---|---|
| `ha_list_workflows` | `limit`, `skip`, `sortBy`, `sortOrder` |
| `uam_list_alerts` | `first`, `viewType` |
| `powerquery_run` | `hours`, `maxRows` |
| `powerquery_schema_discover` | `maxEvents`, `startTime` |
| `powerquery_enumerate_sources` | `hours` |
| `sdl_create_dashboard` | `isPublic` |
| `uam_ingest_alert` | `title`, `hostname`, `filename`, `inline` |

Every other tool is unaffected, and within these tools only the listed parameters are
rejected. Parameters without a default (`query`, `scope`, `startTime` on
`powerquery_run`, `status`, `severity`, `siteIds`) work when omitted.

Other parameters (for example `limit`, `offset` and `namesOnly` on the SDL list tools, and
`queryType`, `logLimit`, `slices`, `merge`, `outputFile` and `overwrite` on `powerquery_run`)
omit the `default` keyword and document their defaults in the parameter description instead,
so they are not affected.

## Version history

See [CHANGELOG.md](./CHANGELOG.md).
