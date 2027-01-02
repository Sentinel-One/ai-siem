# Changelog

## 1.7.11 (image `sentinelone/secops-mcps:1.7.11`)

- The remote edition supports the 2026-07-28 version of the MCP standard, which ChatGPT asks for first (the standard names its versions by date). Such a client sends one message per tool call instead of four, so the rate limit allows about four times as many calls. Clients on its older versions work as before.
- A signed-in person who is in no allowed group or role is told to ask the administrator for access, in the `403` reply and its `WWW-Authenticate` header, and that signing in again will not help.
- The `s1_api_post` description states what the tool does instead of giving orders. ChatGPT had flagged the old text as a suspicious instruction.
- `studio-tunnel.sh` and `studio-tunnel.ps1` keep the public host name and origin on the tunnel port, so requests are no longer refused with `403`. Running `up` again corrects an existing tunnel. When the tunnel belongs to another account, `up` says so and stops before it changes the server.
- The server answers `resources/templates/list` with an empty list, and a "resource not found" error names the resource in `data.uri`.
- The image holds the plugin 1.4.19 skills: 434 hunts, and the `spot` command of `hunt_compile.py` for quick checks of one threat.
- The ChatGPT package has two ZIPs: `s1-secops-skills-chatgpt-plugin.zip` to upload, and `s1-secops-skills-chatgpt-workspace.zip` for an admin to publish to a workspace.
- `docker/build.sh` builds local images without attestations, which Docker's classic image store cannot load. Pushed images keep them.

## 1.7.10 (image `sentinelone/secops-mcps:1.7.10`)

- `uam_get_alert` returns the alert's `indicators`: type, severity, title, description, message, event time, observables and `eventSearchParams`, the filter and time window that find the event in Event Search. `triggerMarked` and `triggerIndicatorUid` name the trigger when the alert marks exactly one. If the console does not return indicators, `indicators` is `null`, `indicatorsError` says why, and the rest of the alert is still returned.
- `detection_prove` waits two minutes after a First Seen rule becomes Active before it sends the first event, because the rule can miss an event sent sooner. `detection-lab` plans do the same.
- `detection-lab` follows the First Seen rules for tracked fields: a command line is accepted in the filter, `event.time`, `event.id` and `message` are refused as tracked fields, a group with more than one field gives a warning, and the offline replay builds the baseline from the first field of each group.
- `threat-hunter` has eight hunts for AI agent activity recorded by the SentinelOne agent, eight for the Kubernetes API server audit log, and hunts for the AI Hulud worm, the ARTEX SerDia updater attack, BountyForge and the OpenHack and Strix web probes. The library holds 434 hunts.
- New references: `mgmt-console-api/references/LOG_COLLECTION.md` for log collection with the agent, and `platform-controls.md` for automatic alert actions, event collection filters, Application Control and identity response actions.
- The `uam_list_alerts` description names the `CWS` detection product, which server and Linux agent alerts carry.

## 1.7.9 (image `sentinelone/secops-mcps:1.7.9`)

- Okta sign-in for the remote edition: `MCP_AUTH=okta` validates access tokens from an Okta custom authorization server on every request. `MCP_OKTA_READ_GROUPS` and `MCP_OKTA_WRITE_GROUPS` give one group read-only access and another read-write, and the audit trail records the Okta user id. Guide: `docs/identity-providers.md`.
- The cloud kits take `--auth okta` with the `--okta-*` options, and `--entra-write-roles` for Entra ID. They set `MCP_ALLOW_ALL_CALLERS_WRITE=true` only when nothing limits who may write. An `--okta-*` or `--entra-*` option without the matching `--auth` stops the run, so a limit you asked for is never dropped.
- The audit trail names the workflows that `ha_delete_workflow` deletes, in `unmapped.mcp.args.targets.workflowIds`. Lists of ids (`workflowIds`, `accountIds`, `siteIds`) hold up to 1,000 characters of whole ids, then `+N` for the rest.
- The audit trail labels a write sent through `s1_api_post` by what it does, from the console API path or the GraphQL mutation: a new rule is Create and `deleteAlertNote` is Delete.
- The audit trail names who was refused at sign-in, once the token's signature, issuer and tenant are verified: a person in no allowed group, a missing scope or role, an app that is not allowed, a token for another server, or an expired token. Each named caller has its own `MCP_AUDIT_AUTH_FAIL_PER_MIN` limit. A request with no token or a forged one still names nobody, and the HTTP reply never carries the id.
- The `s1_api_get` description says how to read one detection rule: list with `ids=<rule id>`.
- `s1_api_describe_endpoint` and the `describe_endpoint.py` script accept a path without its leading slash, for terminals that refuse an argument that looks like a file path.
- The Copilot agent says when a skill script did not run instead of describing its output, and the Copilot guide lists the permissions that `copilot -p` needs.
- Each skill ZIP for Copilot Studio holds at most 100 files. `mgmt-console-api` groups its smallest API tag files, and `references/TAG_INDEX.md` names the file for every tag.
- The remote edition negotiates the MCP protocol version with clients that propose a newer one. An `initialize` request is answered with a version the server supports. Any other request with an unsupported `MCP-Protocol-Version` header gets a JSON-RPC error that lists the supported versions.
- Gemini web app: the plugin build makes a fourth distribution, `dist/gemini`, with one ZIP per skill and companion skills for the API reference, the action library and detection planning. Guide: `docs/gemini.md`, covering the connector, Okta sign-in, uploads, use, write access and troubleshooting.
- `docs/identity-providers.md` shows the Okta sign-in for VS Code and GitHub Copilot CLI step by step, and the Copilot user guide covers Copilot CLI, both with screenshots.
- `docs/aws-quick.md` shows how to connect an AWS Quick cloud connector to a server that signs people in with Okta, with screenshots.
- `docs/identity-providers.md` shows how to add the server as a connector in Claude, and `docs/copilot-studio.md` lists the Okta fields for Copilot Studio, both with screenshots.
- New guides: `docs/claude-code.md` and `docs/claude-code-user-guide.md` for Claude Code, and `docs/gemini-user-guide.md` for the Gemini web app, with worked examples and screenshots. `docs/validation-prompts.md` has ready-made prompts that check reads, writes, access and the audit trail in any client.
- A user whose group, role or key allows reading only is told so: the server's instructions and its refusal name the sign-in as the cause and say to ask the server's administrator, instead of describing the whole server as read-only.
- `docs/identity-providers.md` covers Gemini CLI step by step: folder trust, skills, Okta sign-in and the tools list, with screenshots.
- A malformed request to the remote edition is answered with an error (`400`, or a JSON-RPC `-32600` or `-32602`) and never stops the server.
- A request to the remote edition counts against its caller's rate limit before its body is read.
- Signing keys are fetched from the identity provider's own host only: a redirect is refused.
- The remote edition lists the Okta groups or Entra ID write roles it uses when it starts, each name as it was read from the settings.
- `hyperautomation` lays out a condition with its False step on the left and its True step on the right, the order the console draws them in. The threat response and detection exclusion templates follow it.
- The threat response template recognises an external destination address and reads the VirusTotal result, so its lookup and containment steps run. Every shipped workflow template is tested for references to steps that do not exist and for comparisons with an empty value.

## 1.7.8 (image `sentinelone/secops-mcps:1.7.8`)

- Cancelling a call works end to end on the remote edition. A client that disconnects cancels its running tool call, and `SIGTERM` cancels every running call and gives it `MCP_SHUTDOWN_GRACE_MS` (default 4000) to clean up before the server exits, so `detection_prove` still disables, deletes and reads back its temporary rule. A tool call that arrives after the stop begins is refused before it starts. The hard exit allows for the larger of the audit drain and the grace period.
- Running calls are tracked by a server-side key, not the client's request id. A cancel that matches more than one running call is ignored and logged instead of hitting the wrong call.
- Content a tool returns as a full MCP result is redacted in every part: text and resource text as before, and an image, audio or resource blob that contains a configured secret is withheld and replaced by a short note.
- Skill scripts read only the skill folders (the folders that hold a `SKILL.md`), not every file next to them.
- Entra ID: when both `MCP_ENTRA_REQUIRED_SCOPES` and `MCP_ENTRA_REQUIRED_ROLES` are set, a user token must carry the roles as well as the scopes, so roles can narrow which users may call. An app-only token is still accepted on its roles.
- `MCP_SCRIPT_PER_CALLER` (default 1) caps the script runs one remote caller can have running or queued, so one caller cannot hold every slot. A queued run leaves the queue when its caller cancels or disconnects.
- The audit trail names a write tool called on a read-only server (outcome `read_only_refused`, the tool name in clear) instead of recording an unknown tool. The client's reply is unchanged.
- The remote edition builds URLs from the `Host` header only when it is a valid host name, and accepts `X-Forwarded-Proto` only as `http` or `https`.
- The one-command installers refuse to update a folder that is a git copy of another repository. They compare the configured remote URL (not one rewritten by `insteadOf`) in any of its usual forms, and never print credentials it contains.

## 1.7.7 (image `sentinelone/secops-mcps:1.7.7`)

- One image for both editions: no command (or `s1-secops-mcp`) runs the server on stdio, `serve` runs it over MCP Streamable HTTP. Built from `mcp/docker/Dockerfile` on Chainguard Python with the Node 24 runtime copied in; there is no `-http` tag. `mcp/docker/smoke-test.sh` checks both modes.
- One tool list: `s1_api_search_endpoints`, `s1_api_describe_endpoint` and `ha_find_action` (native, from the bundled API reference and action library) and `skill_script_run` (46 audited offline skill scripts in a sandbox, Python 3.10 or later) are in the shared server, so stdio and HTTP list the same tools. 81 registered; stdio lists 77, 79 or 81 by threat-intelligence keys; the remote edition omits `s1_api_download`. `sdl_dashboard_check` is removed: use `sdl_dashboard_validate` with `replay: false`.
- The HTTP server refuses to start when write is on and no `MCP_WRITE_BEARER_TOKENS` or `MCP_ENTRA_WRITE_ROLES` names the callers that may write, unless `MCP_ALLOW_ALL_CALLERS_WRITE=true`. The cloud kits and local installers set it in their write mode.
- The `.mcpb` extension bundles the API reference and action library and lists 80 tools. Its build stages the JSON data the server reads at start (`lib/pq-lint-rules.json`, `script-allowlist.json`) and checks the tool list by importing the staged copy, so a file missing from the archive fails the build.
- A tool handler can return a full MCP result (text, images and resources) through the dispatcher, with the same redaction.

## 1.7.6 (images `sentinelone/secops-mcps:1.7.6` and `1.7.6-http`)

- Parser lint rule R23: a field matcher that names a pattern which is neither predefined nor defined under `patterns:` (for example `$timestamp=timestamp$`) is an error, which the platform refuses on save with `Unknown pattern "<name>"`. It runs in `sdl_parser_lint` and in the checks before an `sdl_put_file` save to `/logParsers/`, with the same messages as `sdl-log-parser/scripts/parser_rules.py`.
- Remote edition counts in the docs state what a caller sees: 82 registered, 77 for a write key with no threat-intelligence key, up to 81 with both keys.

## 1.7.5 (images `sentinelone/secops-mcps:1.7.5` and `1.7.5-http`)

### s1-secops-mcp: remote edition

- `http/` is a Streamable HTTP front end for the same 77 tools, for MCP clients that connect over the network, such as Microsoft Copilot Studio and VS Code. Run it with `node http/index.js` or the `s1-secops-mcp-http` command, or from the `1.7.5-http` image. Guide: `docs/remote-server.md`.
- Clients authenticate with a bearer access key or a Microsoft Entra ID token. The server is read-only unless it runs with `S1_READ_ONLY=false`; the local installers turn write on only after a typed confirmation. With write on, `MCP_WRITE_BEARER_TOKENS` or `MCP_ENTRA_WRITE_ROLES` limits changes to the callers you name, and everyone else stays read-only. Tools that read or write the server's own disk (`outputFile` and similar) are refused, and results come back in the response.
- Load limits: `MCP_MAX_CONCURRENT_REQUESTS` (default 32) and an optional `MCP_MAX_CONNECTIONS` per replica, an oversized upload is answered `413` and its connection closed, and a caller can cancel only its own calls. Entra ID signing keys are trusted for at most 24 hours after the last successful fetch.
- Five tools only the remote edition has, for clients that cannot run the skills' Python scripts themselves: `skill_script_run` runs an allowlisted skill script in a Python sandbox, and `s1_api_search_endpoints`, `s1_api_describe_endpoint`, `ha_find_action` and `sdl_dashboard_check` call one script each with typed arguments. 82 tools in all; remote callers are never offered `s1_api_download`, which only writes to the server's disk. The allowlist (`http/script-allowlist.json`) is generated by `scripts/audit_scripts.py --write-allowlist`; `npm run check:allowlist` checks it, and so does CI.
- Audit trail: every tool call is written as an OCSF record to standard output and, when a HEC key is set, to the Singularity Data Lake as `dataSource.name='SelfHosted SecOps MCP Audit Logs'`. Records are hash-chained; `http/tools/audit-verify.mjs` verifies the chain and compares it with the Data Lake copy. Guide: `docs/audit-trail.md`.

### Self-hosting

- `mcp/deploy/aws`, `mcp/deploy/azure` and `mcp/deploy/gcp`: one script per cloud deploys the remote edition behind TLS with secrets in the cloud's secret store, and removes everything it created with `down`. Guide: `plugins/s1-secops-skills/docs/self-hosting-cloud.md`.
- `mcp/remote/`: local installers for macOS, Linux and Windows that run the remote edition in a hardened container, with an access key, optional write, upgrade and uninstall.
- Reverse proxy: `docs/self-hosting-reverse-proxy.md` covers TLS termination, streaming and the headers the server expects.

### Clients

- Copilot Studio, VS Code and GitHub Copilot get their own guides: `docs/copilot.md`, `docs/copilot-studio.md`, `docs/copilot-vscode.md` and `docs/copilot-user-guide.md`.
- AWS Quick: `docs/aws-quick.md` covers install, the check step, troubleshooting and upgrades.

### Build

- `mcp/docker/build.sh` takes `EDITION=stdio|http|all`; the stdio image is unchanged and stays the default.
- The remote images run on Chainguard Python 3.15 with the Node 24 runtime, both pinned by digest: no shell, no package manager, non-root, and no critical or high scanner finding.
- CI parses the remote edition, checks the script allowlist, runs its tests with the MCP suite, and lints the cloud kits (shellcheck, Bicep, CloudFormation).

## 1.7.4 (image `sentinelone/secops-mcps:1.7.4`, plugin 1.4.14)

### s1-secops-mcp: added

- `powerquery_lint` checks a query with the same rules `powerquery_run` applies, without running it, and says whether `powerquery_run` would refuse it.
- Lint on save. Creating or updating a detection rule (`s1_api_post` / `s1_api_put` on `/web/api/v2.1/cloud-detection/rules`) lints its PowerQuery bodies: scheduled, events and correlation. Saving a dashboard (`sdl_create_dashboard`, `sdl_put_file`) lints every panel query and runs the dashboard checks. Saving a parser (`sdl_put_file` to `/logParsers/`) runs the parser linter. An error refuses the save before anything is sent and names the field or panel, the rule and the fix; `skipLint` (and `skipDashboardChecks` for dashboards) saves anyway. On dashboards only problems that stop a panel loading or rendering refuse; layout, limit, site-scoping and sizing findings come back as warnings.
- Rule payload checks. A rule with an invalid `queryLang`, a scheduled or correlation rule not on `"2.0"`, or a scheduled rule without `treatAsThreat: "UNDEFINED"` and `networkQuarantine: false` is refused with the fix, never rewritten. `skipRuleChecks` overrides these checks only.
- `sdl_parser_lint`: the SDL parser linter in the server, the same 22 rules and messages as `sdl-log-parser/scripts/parser_rules.py`.
- `sdl_dashboard_validate`: static dashboard checks, then a replay of every panel query in your scope, with rows, time and a verdict per panel.
- `detection_prove` (write): the detection-lab alert proof in one call, from a temporary `DLTEST-` rule to a real UAM alert, with the quiet period measured from timestamps and cleanup that always runs and reads back, also when the client cancels the call, the server is stopped or the client disconnects. Before creating the rule it checks that the Log Write Key lands events in the scope you named. It returns the evidence record `dl_prove_plan.py score` reads.
- `powerquery_run` `summary`: column statistics and a small sample instead of the rows, so large results stay out of the conversation; the full rows still go to `outputFile`.

### s1-secops-mcp: changed

- `s1_api_get` on `/cloud-detection/rules` adds `isLegacy=false` unless you set it, so scheduled rules are listed; the tool description says so.
- Server text works for any MCP client.
- `sdl_put_file` by udoId picks the parser or dashboard checks from the content's top-level keys; content of neither kind is saved unchecked and the response says so.
- An SDL config-file error carries the server's reason, line and column, for example `Unknown pattern "ts"`.
- 77 tools: 38 read, 34 write and 5 that depend on their arguments.

### Launcher

- `install --copilot`, `--vscode` and `--quick` (Windows `-Copilot`, `-VSCode`, `-Quick`) write the server entry for GitHub Copilot CLI, VS Code and AWS Quick. Other servers and keys in those files are kept, with a backup; an entry the launcher did not write, or a file with comments, is left untouched.
- `--default-output-dir` shares `~/s1-secops-mcp/output` with the server so `outputFile` works from the container.

### Skills (plugin 1.4.14)

- The plugin build makes three distributions from one source: the Claude `.skill` and `.plugin` files at the top of `dist/`, `dist/copilot` (skills, an agent file, and Copilot Studio skill ZIPs and instructions) and `dist/quick` (AWS Quick skill ZIPs and the operating guide). `build.sh --check` fails when `dist/` does not match a fresh build.
- Skill text works for any MCP client, and `docs/installation.md` covers GitHub Copilot CLI, VS Code, Copilot Studio and AWS Quick.
- The Python tenant clients are documented as a host-only fallback; the MCP tools are the supported route.
- CI runs the identical-copy check for the shared scripts, the frontmatter check, the MCP tests and `build.sh --check`.

## 1.7.3 (image `sentinelone/secops-mcps:1.7.3`, plugin 1.4.13)

### s1-secops-mcp: changed

- The PowerQuery linter (lint 1.2.3) refuses a quoted field name inside `any()` or `all()` with `E_ANY_QUOTED_FIELD`, since SDL rejects it with `Expected ")"`; the fix names the form that runs (a bare name, or an unquoted name with an escaped space such as `Source\ User`). An escaped quote (`\"`, `\'`) is no longer reported as a single backslash, and text inside a `//` comment is no longer checked. `I_PLACEHOLDER` needs an upper-case `%NAME%` or a `<NAME>`: Windows variables such as `%TEMP%` and literal text such as `%s%` or `%C0%` no longer raise it. Findings on the 4,319-query test corpus change only by the new error and the warnings that no longer appear; on the 9,625-query library corpus the placeholder change removes the note from 81 queries and nothing else.

### Skills (plugin 1.4.13)

- `threat-hunter`: eight behaviour hunts for LLMjacking and local models: Bedrock models listed then invoked by one identity, an invalid model call used to test a key, model access enabled through the API, an identity's first invocation, invocation logging or a guardrail deleted, Azure OpenAI and AI Services keys listed, a local model server started, and model weights written. The library holds 410 hunts, 65 of them behaviour hunts.
- `powerquery`: `pq_lint.py` 1.2.3 with the lint changes above; the `any()` and `all()` reference covers the field list and names with spaces.
- `sdl-solutions`: in a Custom Detection rule, an exclusion lookup by CIDR or wildcard goes after the first `| group`, keyed on a grouped field; the exclusions reference and its example rule use that placement.
- `detection-lab` (new, by Maxie Chubb, Kolin Giuliano and Prithvi Moses): designs one custom detection from the tenant's fields, proves it fires with a temporary `DLTEST-` rule and a real UAM alert, places and tunes it on evidence, and takes in detections.ai rules and indicators (IOC store push after a reputation check). powerquery, threat-hunter, mgmt-console-api and sdl-solutions point single-rule work to it.
- `sdl-dashboard`: the escaped array form returns values where the field is flattened, the same as `[*]`.
- Docs: new detection-lab and detections.ai pages; architecture, getting-started, solution, Hyperautomation and Purple AI diagrams converted to Mermaid.

## 1.7.2 (image `sentinelone/secops-mcps:1.7.2`, plugin 1.4.13)

### s1-secops-mcp: changed

- SentinelOne MDR cases are recognised by either marker: the `SentinelOne MDR` assignee, or the GLOBAL case level, which stays when someone reassigns the case. Cases opened from the console, the API or a creation rule are SITE or ACCOUNT.
- `uam_set_status`, `uam_set_verdict` and `uam_assign_alert` look up the alert's case first and refuse an alert in an MDR case with `mdr_case` unless the call passes `allowMdrCase: true`. The result carries `mdrCheck`; when the case lookup fails (for example on a tenant without Case Management) the change goes ahead and `mdrCheck` says the check did not run. When no case is visible for an alert, `mdrCheck` lists it under `noCaseVisible` with a note: a token scoped to one account or site does not see GLOBAL cases, so the alert may still be in an MDR case.
- `sdl_datatable_get_content` reads an empty CSV table as no columns and no rows, and keeps a one-column row with an empty value. A CSV `outputFile` writes that row as `""`, so it reads back as a row.
- `uam_list_alerts` refuses `endTime` without `startTime`, a time that does not parse, and a start after the end, instead of sending a window that does not match the request.
- A network error on a write (POST, PUT, PATCH, DELETE) is not re-sent unless it happened before the request reached the server (connection refused, DNS failure, connect timeout), so a write the server already committed is not repeated. Reads and read-only GraphQL queries retry as before.
- A merged sliced `powerquery_run` refuses `| sort` after `| limit`, which would sort different rows than the unsliced query; two limits keep the smaller.
- The test script runs every test file again: `regressions-1.6.7` and `regressions-1.7.1`/`cases-mdr-1.7.1` had dropped out of the list, and a smoke test now fails on a listed file that is missing, a test file that is not listed, or a file listed twice.
- The PowerQuery linter runs in linear time on very long queries (lint 1.2.2): a 100 KB dotted name or 500 KB of field pins lints in well under a second. Findings are unchanged on the 4,319-query test corpus.

### Skills (plugin 1.4.13)

- `mgmt-console-api`, `soc-investigator`: MDR cases are recognised by the assignee or the GLOBAL case level, and the `uam_*` alert writes leave alerts in MDR cases to MDR.
- `sdl-api`: how an empty CSV table and a one-column empty value read back.
- `mgmt-console-api` (`pq.py`, `scope_guard.py`), `sdl-api` and `sdl-solutions` (`scope_guard.py`): a query that opens with `| sql join` is left without a metering filter and refused under a site scope, like `| join`.
- `powerquery`: `pq_lint.py` 1.2.2 runs in linear time on very long queries.
- `powerquery`, `mgmt-console-api`, `sdl-solutions`: correlation rules judge the window on event time, the window runs a little past `windowMinutes`, an alert uses up the events that completed it, the Device preset's API value is `endpoint`, and correlation rules go Active within minutes. First Seen newness is per value combination.
- `soc-investigator`, `mgmt-console-api`: what a Windows Remote Shell session looks like (`SentinelRemoteShellHost.exe`, `conhost.exe`, the session shell and what its start raises) and `inRemoteShellSession`.
- `mgmt-console-api`, `sdl-api`, `sdl-solutions` (`scope_guard.py`): a scope of one account id with a trailing comma (`"<id>,"`) reads as that account, as in the MCP.
- The Python clients send `User-Agent: s1-secops-skills/1.4.13`.

## 1.7.1 (image `sentinelone/secops-mcps:1.7.1`, plugin 1.4.13), 2026-12-17

### s1-secops-mcp: added

- SentinelOne MDR cases. MDR opens a case for each incident it escalates and owns its status, severity, verdict, assignee and alerts. `case_list`, `case_get` and `case_for_alert` mark these cases with `mdr: true`, and `case_get` explains how to work with one. `case_update`, `case_triage`, `case_alerts` and `case_assets` (remove) leave an MDR case untouched and return `mdr_case`, pointing to the MDR Support case for change requests; pass `allowMdrCase: true` when the user has confirmed the change. Notes, tasks, messages, watchers and files work as on any case.
- MDR cases live at GLOBAL scope, which a token scoped to one account or site does not see. When `case_for_alert` finds no case, or `case_alerts` and `case_create` list an alert with no case, the result says the alert may still sit in an MDR case.

### s1-secops-mcp: changed

- `powerquery_run` lints a PQ query before sending it, with the rules of the `powerquery` skill's `pq_lint.py` (ported to `lib/pq-lint.js`, which returns identical findings). A query that SDL rejects, or that returns wrong rows without an error, is refused before any request, with each rule and its fix. Warnings come back in `lint.findings` and the query runs. `skipLint: true` sends the query as written. LOG queries are not linted. `tools/sync_pq_lint_rules.py` generates the rule data from the Python engine, and CI fails when the two differ.
- `powerquery_run` reads a `|` inside a `//` comment as part of the comment when it adds the metering filter or a site filter, so a commented-out stage stays commented out, and comment lines that open a query are skipped before the filter is added, so they are never wrapped as the initial filter. The Python client (`pq.py`) and the scope guards in `mgmt-console-api`, `sdl-api` and `sdl-solutions` do the same.
- `sdl_datatable_get_content` reads both kinds of Data Lake table: a table created from rows (JSON) and a table uploaded as a `.csv` file (CSV text). Both come back as `columnNames` and `rows`, with `format` set to `json` or `csv`. Anything that is not a table, such as an error page, comes back as a clear error.
- The CSV reader, used for `.csv` tables and input files, takes CRLF, LF or a lone CR as the row break. Quote a cell that has to keep a carriage return.

### Skills (plugin 1.4.13)

- Case Management (`mgmt-console-api`): a SentinelOne MDR cases section covering how to recognise one, what MDR owns, how to reach MDR, escalation, alerts and GLOBAL visibility.
- `soc-investigator`: an MDR case's verdict, notes and messages count as MDR's assessment. The investigator leaves MDR cases to MDR, never suggests assigning a case to MDR as an escalation, and on an account- or site-scoped token reads a `null` case as "no case visible".
- `hyperautomation`: case write-backs check the assignee and leave MDR cases to MDR; request bodies that carry an array are built in jq; a `fixed` loop gives a hard limit on rounds.
- Platform detection rules (`mgmt-console-api`): the listing takes `scopeLevel`; `sources` takes a comma list; send rule ids as strings; a settings call takes one of `core` and `autoDefault`, with `On` and `Off`; each settings call re-applies the managed rules.
- Custom scheduled rules: 50 enabled per account by default, a soft limit the SentinelOne account team can raise (`mgmt-console-api` and `powerquery`).
- Data Lake tables (`sdl-api`): the two content formats, the JSON document that create and put-content take, and the `Accept` header for the raw content GET.
- `powerquery`: `scripts/pq_lint.py` lints a query offline before it runs (Python standard library only). Each rule is a rejection or a wrong result measured on a live tenant and names its regression case in `tests/live/pq_live_cases.json`. `--type scheduled` adds the Custom Detection checks and `--perf` / `--summary` add the performance and Summary Service checks. It warns on a quoted number inside `count()`, in a `| filter` after a group, or compared with a number computed by `let`, where SDL does not convert it: `=` and `>` match no rows and `!=` matches every row. A single regex backslash is an error only where it changes the regex (before a letter, a digit, an operator, or `-` inside `[...]`); before a dot it is a warning, and before `/`, `:` or `-` outside `[...]` it is not flagged. The skill's workflow lints before it runs, and the eval grader and the dashboard checker (`panel_safety_check.py` P01, P02, P05, P07) use the same rules.
- PowerQuery facts in `powerquery` and `sdl-dashboard`: `sort ... desc` and `count_distinct()` return HTTP 400; `x not in (...)` returns 0 rows with one value and HTTP 400 with two or more; `== null` works inside `count()` and a `let` ternary; a single regex backslash is dropped, so write `'\\s'` or `r'\s'`; `a-b` is a name unless spaced; a `| group` after `| union` sees only the columns each branch outputs. The worked exclusion example in `sdl-solutions` doubles its backslashes.
- The Python clients send `User-Agent: s1-secops-skills/1.4.13`.

## 1.7.0 (image `sentinelone/secops-mcps:1.7.0`, plugin 1.4.12), 2026-12-16

### s1-secops-mcp: added

- Scope guard (`lib/scope-guard.js`, [docs/scope.md](../../plugins/s1-secops-skills/docs/scope.md)). The server reads what the token reaches (`GET /web/api/v2.1/user` and `GET /web/api/v2.1/accounts?countOnly=true`) and keeps the answer for five minutes. On a token that reaches more than one account, a guarded tool with no scope is refused before any request: `scope_required` lists the reachable accounts when there are up to `S1_MAX_TENANT_ACCOUNTS` (default 100), and `tenant_wide_blocked` refuses above that. Account-level and site-level tokens are unchanged.
- The scope value `"all"` asks for every account explicitly (`scope: "all"`, `scopeIds: ["all"]`, `accountIds: "all"`, `filters.accountIds: "all"`). It runs up to `S1_MAX_TENANT_ACCOUNTS` accounts; above that only `S1_ALLOW_TENANT_WIDE=true` in the server environment allows it. `"all"` skips `S1_SCOPE` for that call.
- `powerquery_run` and `powerquery_enumerate_sources` take a comma-separated account list in `scope`, sent as `tenant: false` with `accountIds`. A list longer than `S1_MAX_TENANT_ACCOUNTS` is refused on any token.
- `S1_SCOPE` is the default scope for every guarded tool on a multi-account token (on a one-account token only the PowerQuery and Data Lake tools read it), including `uam_list_alerts`, `case_list`, the asset inventory tools, `ha_list_workflows`, `ha_import_workflow`, `ha_export_workflow` and `dac_export`.
- Guarded results carry `scopeApplied.guard` (mode, scope, `accountIds` or `ids`, account count where known). `scopeApplied` from `powerquery_run` reports `accountCount`.
- `lrqRun` refuses a launch with no scope on a multi-account token even when it is reached without the tool gate.
- `s1_api_post` to `/sdl/v2/api/queries` follows the `powerquery_run` rule: on a multi-account token it needs numeric `accountIds` and `tenant: false`. Encoded or unusual spellings of the path are held to the same rule.
- Scope ids must be numeric; a blank value counts as no scope, and `"all"` cannot be combined with ids. `scopeType` must be `ACCOUNT` or `SITE`. `ha_import_workflow` refuses `"all"`. `dac_export` with rule or group ids needs no account scope.
- `s1_api_get` and `s1_api_post` add a `scopeWarning` on a multi-account token to a request that names no account or site: `agents`, `threats` or `cloud-detection/alerts` requests (a query string in the path counts; one object by id is not warned), and console GraphQL queries sent with `s1_api_post` (mutations are not warned). Group, agent and computer-name filters also count as a scope.
- `s1-secops-mcp setup` offers to store `S1_SCOPE` when the token reaches more than one account.

### s1-secops-mcp: changed

- Every tool is classified in `lib/scope-guard.js`; `tests/scope-guard-1.7.0.test.mjs` fails on a tool with no class and covers account, site and multi-account tokens, the cap at exactly 100 and at 101, `"all"`, account lists, the operator setting, `S1_SCOPE` defaults and a token whose reach cannot be read.
- Guarded tool descriptions state the scope rule.
- Read-only mode treats `POST /web/api/v2.1/xdr/graph-explorer/query/management/query` (save a graph query) as a write. Graph explorer query and subgraph POSTs stay allowed.
- The Docker launchers (`s1-secops-mcp-launch.sh`, `s1-secops-mcp-launch.ps1`) pass `S1_MAX_TENANT_ACCOUNTS` and `S1_ALLOW_TENANT_WIDE` to the container when the client sets them.
- The `s1_api_*` tools send `Authorization: Bearer` on `/web/api/v2.1/saved-filters/` paths (saved table filters, such as Inventory and alert views), which refuse `ApiToken`.
- `ha_get_workflow` returns an error when the workflow is not found without a `revisionId`. `ha_list_workflows` and `ha_get_workflow` describe the id as `revisionId`.
- `dac_export` states that rules already managed as code are not exported.
- `tests/lifecycle-live.mjs` (`npm run test:lifecycle-live`) runs create, read, update and delete round trips through the MCP tools against a lab site and checks that nothing is left behind.

### Skills (plugin 1.4.12)

- `scope_guard.py` (in `mgmt-console-api`, `sdl-api` and `sdl-solutions`) applies the same rules to the Python runners: `pq.py`, `inspect_source.py`, `lrq_sliced.py`, the `SDLClient` query methods and `tools/mgmt_api_notes_retest.py`. They take `--scope` (`scope=` in `pq.run_pq`), refuse an unscoped query on a multi-account token with `scope_required` or `tenant_wide_blocked`, and return `scopeApplied`. They read `S1_SCOPE` from the environment or the OS keychain and keep the reach for five minutes. On a site-level token, when the launch that names the account is refused, `pq.py` and `lrq_sliced.py` rerun it with `tenant: true` and the `site.id` filter. `tests/test_scope_guard.py` covers it.
- `S1Client` sends `Authorization: Bearer` on `/sdl/v2/api/` and `/web/api/v2.1/saved-filters/` paths and `ApiToken` elsewhere.
- New reversible lifecycle tests in `mgmt-console-api/tests`: threat triage, blocklist (restrictions), asset tags and dynamic tag rules, groups, Deep Visibility and Inventory saved filters, Hyperautomation connections (create, rename, delete) and workflow runs, platform detection rules and RemoteOps scripts. Every lifecycle test names its scope, fails on a refusal and cleans up in `finally`. Coverage and run commands: [docs/testing.md](../../plugins/s1-secops-skills/docs/testing.md).
- The bundled Management Console API specification adds the saved table filter routes (`/saved-filters/filters`) and the Hyperautomation connection routes, the scope field on saved endpoint filters and the Tag Manager type value, and points `/xdr/filters` and asset tag rule creation to the routes the Operations Center uses: 843 operations, all confirmed against a live console.
- `hyperautomation/references/connections.md` documents editing a connection (`PATCH`) and deleting one. The Filters and Dynamic tag rules notes in `mgmt-console-api` cover the routes the console uses for Inventory saved filters and tag rules.
- CLAUDE.md and every SKILL.md start with a token scope step: read what the token reaches, and on a multi-account token ask which account or site to use.
- LRQ examples send `tenant: false` with `accountIds` instead of `tenant: true`.

## 1.6.9 (image `sentinelone/secops-mcps:1.6.9`, plugin 1.4.12), 2026-12-16

### s1-secops-mcp: added

- `s1_api_get`, `s1_api_post`, `s1_api_put`, `s1_api_patch`, `s1_api_delete` and `s1_api_download` accept paths under `/sdl/v2/api/` as well as `/web/api/v2.1/`. A path under `/sdl/v2/api/` is sent with `Authorization: Bearer`, the only form that API accepts; every other path keeps `Authorization: ApiToken`. The choice is made on the resolved path, so a dot-segment path cannot pick the wrong header, and the request still goes only to the configured console. Read-only mode is unchanged: a POST under `/sdl/v2/api/` is a write.
- Eight datatable tools over `/sdl/v2/api/datatables`: `sdl_datatable_list`, `sdl_datatable_get`, `sdl_datatable_quota` and `sdl_datatable_get_content` (Read); `sdl_datatable_create`, `sdl_datatable_put_content`, `sdl_datatable_update` and `sdl_datatable_delete` (Write; content replace and delete are destructive). Content is given as `columnNames` plus `rows` or as a `.csv` or `.json` `inputFile`, and is sent as the JSON document the API expects with `Content-Type: application/octet-stream`. `sdl_datatable_get_content` writes the whole table to a `.csv` or `.json` `outputFile`. `sdl_datatable_delete` reports success only once the table reads back as HTTP 404. A table created this way is read in PowerQuery with `| dataset 'config://datatables/<id>'`.
- Three Case Management tools: `case_files`, `case_watchers` and `case_assets`. `case_files` lists, uploads, downloads, updates and deletes case files. An upload comes from a local `path` inside the allowed output folders (dot paths refused) or from base64 `content`, is checked against the console's upload limits and accepted file types, and is sent to the console's upload link with the console token; a failed upload removes the half-made file entry. A download is written to `outputFile` as `ORIGINAL` or `PASSWORD_ZIP` (the default, an AES-encrypted ZIP with the password `sentinel`). `case_watchers` lists watchers, adds or removes users by id or email, and watches or unwatches the case as the token's user. `case_assets` adds or removes inventory assets.
- `case_create`: `alertIds` is optional. An empty case needs one site or account in `scopeIds` with `scopeType` `SITE` or `ACCOUNT`; an ACCOUNT case can also be opened from site alerts. `severityType` (`STATIC` or `DYNAMIC`) and `grouping` (`properties`, `deadline`, `lookbackMinutes`; the deadline is required, as the API requires it) are new. A DYNAMIC case reads severity `UNDETERMINED`.
- `case_update` takes `severityType` and `grouping` (`{enabled: false}` turns grouping off). The API turns grouping off when an update leaves it out, so an update without `grouping` re-sends the case's grouping while its deadline is ahead. Switching an UNDETERMINED case to STATIC needs a severity.
- `case_task` accepts `IN_PROGRESS`.
- `case_add_note` writes with `createNote` and gains `update` and `delete` (by `noteId`) and `mentionUserIds`. Mentions carry the user's name, looked up among console users and then service users.
- `case_post_message` takes `html`, `mentionUserIds` and `fileIds`, and gains the actions `edit`, `delete`, `pin`, `unpin`, `react`, `unreact`, `thread`, `pinned` and `search`.
- `case_get` returns the case level, severity type, grouping, pinned messages and files.
- `case_for_alert` takes `alertIds`, up to 100 alerts in one call.
- `case_rule_apply` takes `severityType`, `caseTypes`, a default assignee (`defaultAssigneeUserId` or `defaultAssigneeEmail`; `clearDefaultAssignee` removes it) and `grouping.lookbackMinutes`. An update re-sends the current default assignee, so leaving it out keeps it.
- `dac_export` takes `filters`, the console's export filters (ids, sites, accounts, groups, scopes, status, severity, query type and language, text and date filters, `countOnly`, `skip`, `limit` and others), sent on every page. Arrays are sent comma-separated. `isLegacy`, `cursor` and unknown keys are refused before any request. `countOnly` returns `totalItems` from one page without exporting rules.

### s1-secops-mcp: changed

- The `s1_api_*` descriptions point to `mgmt-console-api/scripts/describe_endpoint.py` for an endpoint's method, parameters and body, and the `s1_api_post` example uses `/threats/analyst-verdict`, an operation in the current API specification.
- `tests/regressions-1.6.9.test.mjs` covers the datatable request shapes, content validation, CSV input and output, verified delete, the export filters and paging. `tests/ssrf-path.test.mjs` checks the header choice per path and method. `tests/e2e-live.mjs` runs the datatable REST reads, a datatable write cycle on `E2E_ACCOUNT_ID` with cleanup, and `dac_export` filter checks (count only, limit, ids, severity and query type narrowing the count, isLegacy refused).
- Read-only mode classifies `case_post_message`, `case_files` and `case_watchers` per action: `thread`, `pinned`, `search`, file `list` and `download` and watcher `list` run; every other action is refused. `case_assets` is a write. `case_add_note`, `case_post_message` and `case_files` carry `destructiveHint`, as they can delete. `tests/cases-1.6.9.test.mjs` covers the new schemas, the upload request, mention markup, input path checks and the per-action gate; `tests/case_lifecycle.py` drives every new action on a live console (`--new-only` runs just these) and checks that no tagged case is left open and no tagged rule is left.
- `tests/regressions-1.6.9.test.mjs` also checks read-only mode: the datatable reads and `/sdl/v2/api/` GETs run, and every datatable write tool, POST, PUT, PATCH and DELETE under `/sdl/v2/api/`, a GraphQL mutation, `dac_apply` and `| savelookup` are refused with no request sent. The `tools/list` test in `tests/readonly-1.5.5.test.mjs` turns the keychain off and unsets the threat-intelligence keys itself, so it passes on a machine that stores them, and checks that each `ti_*` tool is listed only with its key.

### mgmt-console-api

- The Management Console API references come from the S-26.4.2 specification: 834 operations in 120 tags. `tools/build_mgmt_api_refs.py` builds the endpoint index, tag files, `TAG_INDEX.md` and `CAPABILITY_MAP.md` from the spec plus a notes overlay, and `--check` fails when they drift. CI runs the check.
- `scripts/describe_endpoint.py` prints one operation's method, path, parameters, body fields and notes. `search_endpoints.py` gains `--param` and `--field`.
- `CASE_MANAGEMENT.md` covers case levels (site and account), empty cases, files, watchers, assets, task states, mentions and the case timeline, with the new case tools.

### sdl-api and powerquery

- The datatables REST API (`/sdl/v2/api/datatables`) is documented with the `sdl_datatable_*` tools: a table created there is read in PowerQuery with `| dataset` and `| lookup` by its id.

### soc-investigator

- Case investigations read pinned messages and attached files before the verdict, look up the cases of many alerts in one call, scope follow-ups per site on an account-level case, and can attach the report to the case. Reports open with a Case block.

### hyperautomation

- The Singularity Response Trigger documents `"event_type": "incident"` for cases created, the case fields in the trigger data, and that every filter group needs a condition. `validation-rules.md` checks both.

### sdl-solutions

- Case Management onboarding offers account-level cases and a default assignee per rule.

### threat-hunter

- `cve_rank.py --target hosted` runs the CVE ranking through the SentinelOne hosted MCP server. Its results carry no exploit maturity, so the HIGH and FUNCTIONAL maturity sets are passed in (`--maturity-high`, `--maturity-functional`). The default target is unchanged.

## 1.6.8 (image `sentinelone/secops-mcps:1.6.8`, plugin 1.4.11), 2026-12-14

### s1-secops-mcp: fixed

- `powerquery_run` retries a launch HTTP 500 whose body names backend throttling (`RequestLimitExceededException`, `ThrottlingException`, "Rate exceeded", "Throughput exceeds"), up to four times with backoff. A plain HTTP 500 is still returned at once, because SDL answers some invalid queries with it.
- A launch HTTP 403 with an empty body is retried once; a 403 with an error body is returned at once.
- A poll 404 for an expired or lost query relaunches the query up to four times with backoff (was once). The error names the number of relaunches. `tests/regressions-1.6.8.test.mjs` and `tests/uam-lifecycle-1.5.0.test.mjs` cover it.

### threat-hunter

- `registry-plan` adds one distinct-value probe per source over its user, host and IP candidate fields; `registry-build` records the counts as the source's `distinct` map. The probe is optional: a failed one leaves the counts unknown and `resplit` leaves it alone.
- Role resolution treats a field as collapsed when it holds one value, or when another populated field of the same role has at least 100 values and outnumbers it at least ten to one (a hundred to one for a fallback path), on a source with 100 or more events. A collapsed field ranks last.
- `assets/roles.json`: the user role gains `fallbackPaths` (`actor.user.uid`, `unmapped.userIdentity.arn`), which join a role only when no primary path is populated or every populated one is collapsed, so they never widen predicates on a source with a working user field. A source override that maps a fallback path makes it a primary path for that source. `references/field-roles.md` documents both.

## 1.6.7 (image `sentinelone/secops-mcps:1.6.7`, plugin 1.4.11), 2026-12-12

### s1-secops-mcp: added

- `s1_api_post` accepts `outputFile` and `overwrite`. The full JSON response is written to the path (checked against `S1_OUTPUT_DIRS` before the request is sent) and the tool returns `outputFile`, `bytesWritten`, `sha256` and, for a GraphQL connection, the first `data` field's `totalCount`, edge count (`items`) and `pageInfo`, plus the number of GraphQL `errors` returned alongside data. `connectionSummary()` is exported for tests. `tests/regressions-1.6.7.test.mjs` covers it.

### s1-secops-mcp: fixed

- `npm test` runs `tests/regressions-1.6.5.test.mjs` again; the test list named a file that does not exist.

### threat-hunter (new skill)

- `SKILL.md` and `references/`: proactive hunting across every connected source and ATT&CK tactic in three tiers (baseline, targeted, DFIR), threat-led hunting from the tenant's vulnerability findings and named threats, continuous operation, and reporting.
- `assets/hunts/TA*.json` (402 hunts over 14 tactics, 272 of them for agentic attack frameworks, written against field roles), `assets/roles.json` (role to field mappings and source overrides), `assets/dfir_packs/` (83 DFIR queries and their selection rules), `assets/cve_playbooks.json` (11 exposure-class playbooks), `assets/attack/enterprise-attack.json` (ATT&CK 20.1 catalog from `tools/gen_attack_catalog.py`).
- `scripts/`: `hunt_compile.py` (library validation, per-tenant overrides, private packs from `S1_HUNT_PACKS_DIR`, compiling hunts to PowerQuery per source), `hunt_eval.py` (hit evaluation with fingerprints, baselines and suppressions), `cve_rank.py` (XSPM findings requests, CVE ranking, playbook matching, per-CVE targets), `hunt_state.py`, `dfir_select.py`, `hunt_report.py` (annexes for the post-mortem report engine).
- Evals (5 cases), invariant tests and hermetic script tests.

### mgmt-console-api

- `references/XSPM_FINDINGS_GRAPHQL.md`: the vulnerability and misconfiguration findings GraphQL (filter types and field ids, score bands, status and maturity values, sorting, paging, worked requests). Linked from `SKILL.md`.

### sdl-solutions

- Incident post-mortem report: report type `hunt` (no hosts required, hunt annexes, `assets/postmortem/body_skeleton_hunt.md`).

### soc-investigator, powerquery, sdl-dashboard

- `soc-investigator/references/ttp-sweep.md` and `SKILL.md`: when to use SWEEP and when to use Threat Hunter. `powerquery/examples/detection-library.md`: promoting a hunt to a detection. `sdl-dashboard/references/data-source-patterns.md`: KEV data through the findings GraphQL.

### tools and CI

- Threat Hunter added to the plugin build, the ai-siem sync rules, the read-only check and the CI eval matrix (nine skills).

## 1.6.6 (image `sentinelone/secops-mcps:1.6.6`, plugin 1.4.11), 2026-12-11

Pier-Luc Charbonneau contributed the incident post-mortem report solution and the SOC Investigator EDR field corrections; his items are marked with his name.

### s1-secops-mcp: added

- Every outbound request (console, SDL, HEC, VirusTotal, Shodan) carries `User-Agent: s1-secops-mcp/<version>`. All server modules fetch through `lib/http.js`, which adds the header unless the caller sets one, and `lib/version.js` is the single release version for `serverInfo` and the header. Purple AI requests carry the same string as their `userAgent` and no longer send a fixed console version or build date. `tests/user-agent.test.mjs` covers every header shape and checks that no module calls the global `fetch` directly.

### s1-secops-mcp: fixed

- Launcher (`docker/s1-secops-mcp-launch.sh`): exits with docker's status as soon as the container exits, including when a Docker engine restart kills it, so the MCP client sees the server disconnect and can reconnect it. Docker and the stdin relay run as separate jobs joined by a FIFO in a private 0700 directory (FIFO mode 0600, removed on exit). A clean client close and SIGTERM behave as before, and a signal that arrives while the launcher is still starting stops the relay and exits without leaving a container behind.
- Image: base re-pinned to the current `gcr.io/distroless/nodejs24-debian13` build (Node v24.24.0, a security release for TLS, HTTP/2 and crypto; glibc 2.41-12+deb13u6). The Docker build default `BASE_IMAGE` in the Dockerfile matches the pin in `build.sh` and the publish workflow.

### sdl-solutions

- Solution 16, incident post-mortem report: `references/incident-postmortem.md` (playbook), `scripts/postmortem/` (case planner and ingester with secret redaction, verified EDR field schema and read-only PowerQuery guard, query annex generator, standard-library HTML and Markdown report builder with vendor-impersonation and brand guards), `assets/postmortem/` (report skeletons, read-only hunts, the neutral report template), `docs/solutions/incident-postmortem.md` (user guide). Report types `intrusion`, `single-alert` and `non-endpoint`; Data Lake collection with `plan-queries --mode sources` and `--mode datalake`. `init` needs `--scope` or an explicit `--unscoped`; every planned query sets `previewRows: 0`. Evals and invariants cover discoverability, customer ownership, evidence labels, read-only collection and standard-library-only imports. (Pier-Luc Charbonneau)
- `references/alert-noise-reduction.md`: no exclusion for alerts on the Remote Shell session itself (Windows Agent 26.2 and later); enable Live Security Updates instead.
- `scripts/lrq_sliced.py` and `assets/rba_console/server.py`: send `User-Agent: s1-secops-skills/<plugin version>`.

### mgmt-console-api

- `references/WORKFLOWS.md`: Remote Shell. Only a console user can open a session; who turned the setting on (activity 87, account state in 5041); the four session activities joined on `data.channel_id`; downloading the session transcript with `s1_api_download`; how the session appears in EDR telemetry.
- `scripts/` (`S1Client`, `pq.py`, `purple_ai.py`, `inspect_source.py`, the UAM Alert Interface client): send `User-Agent: s1-secops-skills/<plugin version>`.

### sdl-api

- `scripts/sdl_client.py`: sends `User-Agent: s1-secops-skills/<plugin version>`.

### soc-investigator

- `references/investigation-modes.md`: queries use the verified EDR field and event names and run through `powerquery_run` with `edrStrict: true` and explicit `startTime` and `endTime`. (Pier-Luc Charbonneau)
- `SKILL.md`, `references/investigation-modes.md` and `references/output-structure.md`: a customer-owned HTML post-mortem, or an HTML edition of a report from this skill, comes from the sdl-solutions incident post-mortem report. (Pier-Luc Charbonneau)
- `references/evidence-and-verdict-discipline.md`: checks before reading an alert on a Remote Shell session as hands-on-keyboard activity: the agent version and Live Security Updates, the session activities, what the session ran, and the user who opened it.

### tools and CI

- `tools/check_user_agent.py` (CI): fails when the User-Agent labels drift from `package.json` or `plugin.json` (`--fix` realigns them) or when a Python client sends an `Authorization` header without the label.

### docs

- `docs/architecture.md`: the User-Agent labels and how to filter on them.
- `docs/upgrading.md`: the 1.6.5 to 1.6.6 section and a rollback to 1.6.5; current-version references across the docs, launchers and build files move to 1.6.6.
- The solution lists in `README.md`, `CLAUDE.md`, `docs/zero-to-hero.md`, the plugin README and `sdl-solutions/README.md` say sixteen. (Pier-Luc Charbonneau)
- `README.md`: the documentation table links every solution guide under `docs/solutions/` (16). `sdl-solutions/README.md`: the outcomes table and example prompts cover PQC readiness and RemoteOps results to SDL.

## 1.6.5 (image `sentinelone/secops-mcps:1.6.5`, plugin 1.4.10), 2026-12-10

The skills document the new `powerquery_run` fields and parameters as "1.6.5 or later" in `powerquery/SKILL.md` and `docs/mcp-tools.md`.

Pier-Luc Charbonneau contributed the `powerquery_run` timing, completeness, export and diagnostics changes and the PowerQuery skill rework (cost table, slicing decision matrix, query linter and evals); his items are marked with his name.

### s1-secops-mcp: added

- `powerquery_run`: reports `elapsedMs` (client-observed LRQ time: launch, polling and cleanup) on single PQ and LOG results and on every `sliceSummary` entry, and passes through the completeness flags SDL returns (`partialResultsDueToTimeLimit`, `omittedEvents`, `discardedArrayItems`, `warnings`), rolled up on sliced results. (Pier-Luc Charbonneau)
- `powerquery_run`: `previewRows` (0 to 50, default 5) sets the preview size on `outputFile` receipts, and `logRowFormat` (`"lrq"` default or `"event"`) returns LOG rows as `{timestamp, severity, values}` with the `serverInfo` session fields merged under the event's own fields, in inline results, files and previews. LOG file receipts report `observedStart`, `observedEnd` and `undatedRows`. (Pier-Luc Charbonneau)
- `powerquery_enumerate_sources` and `powerquery_schema_discover`: accept `startTime`/`endTime` for fixed historical windows. On schema discovery both the V1 query and the LRQ LOG fallback get the same absolute window: a relative `startTime` such as `"24h"` counts back from `endTime`, and an `endTime` that is not a date is refused before any request. (Pier-Luc Charbonneau)

### s1-secops-mcp: fixed

- `powerquery_run`: a query that opens with a typed join (`| left join`, `| inner join`, `| outer join`, `| sql join` or `| sql left|inner|outer join`) is now sent unchanged, like `| join`. The metering filter used to be added in front of it, which SDL rejects with HTTP 400 "join can only be used as the first command in a query". The same fix is in `mgmt-console-api/scripts/pq.py`.
- `powerquery_run`: uses a completed LRQ `POST` launch response directly when the step counters and the mode-specific payload are complete, so a short query no longer waits for the 1 s first poll and an extra `GET`. The best-effort `DELETE` still runs, and a relaunch after a 404 that itself fails no longer deletes the first query twice. (Pier-Luc Charbonneau)
- `powerquery_run`: LRQ failures identify an empty response body and include `Retry-After` when present, add a syntax hint on a launch HTTP 500 and a scope and concurrency hint on a poll HTTP 403, and report the window length and last known progress on the 5 minute timeout. A failed slice names its index and UTC window and aborts active and queued siblings before cleanup is awaited, which fixes a race where an idle worker launched the next slice while the failed slice waited on its `DELETE`. (Pier-Luc Charbonneau)
- `powerquery_run`: a sliced `| savelookup` is refused even without `merge`, and `sliceWindow` keeps milliseconds on sub-second windows. A caller abort that lands between slices rejects with the abort reason. (Pier-Luc Charbonneau)
- `powerquery_run`: `outputFile` writes keep going until the whole buffer is flushed (a short `writeSync` used to leave a truncated file while the receipt reported the full size and hash); a write that fails removes the partial file, and sliced inline LOG results are capped to `maxRows` before the `"event"` conversion. (Pier-Luc Charbonneau)
- Image: base re-pinned to the current `gcr.io/distroless/nodejs24-debian13` build (Node v24.23.0).
- Docs: `docs/mcp-tools.md` now says the runner validates `merge` keys before launching and again against the returned columns, which it already did. (Pier-Luc Charbonneau)

### powerquery

- `SKILL.md`: progressive-disclosure slimming, from 52,550 bytes (499 lines) to 23,289 bytes (182 lines). The raw LRQ HTTP transcript, the metering rewrite, the HEC timestamp notes and the detection API payloads moved to the references that own them, and a "Query performance and cost" decision table now puts the cost rules in the entry point. (Pier-Luc Charbonneau)
- `references/lrq-api.md`: one slicing decision matrix (parallel 7 to 15 slices for moderate volumes, sequential narrow slices on saturated tenants, never slice `savelookup`), kept identical in the `sdl-api` and `mgmt-console-api` copies. (Pier-Luc Charbonneau)
- `references/query-cost.md`: a repeatable cold-window A/B benchmark protocol built on the `queryOutcome` audit fields, and the 15 to 30 day row re-measured (all windows completed). (Pier-Luc Charbonneau)
- `examples/` and `references/`: OR-chained `contains`, literal-only regexes and unbounded `array_agg_distinct` replaced with the cheaper forms, a `sd > 0` guard in the baseline example, and `sort id | let` before `columns` on `datasource assets`. (Pier-Luc Charbonneau)
- `evals/evals.json`: 8 new optimization and export evals (9 to 17 cases, 58 to 86 assertions). `tools/run_evals.py` grades saved PowerQuery in three tiers: `pq_valid` (hard syntax and correctness errors, including `count_distinct`, `count_if`, `sum(if())`, `| columns *`, infix `not in`, `count(f = *)`, `=:anycase` in a filter, a `transpose` or `compare` that is not last, a `union` that is not first, `first`/`last` without a `sort`, and `nolimit` with a subquery), plus the opt-in `pq_perf_clean` and `pq_summary_clean` (performance and Summary Service checks). Hyperautomation `{{...}}` template values inside a query are ignored by the linter, since they are substituted before the query runs. (Pier-Luc Charbonneau)
- `tests/test_powerquery_skill_invariants.py`: pins the metering section of `references/lrq-api.md`, the dash rule, the export contract, the slicing matrix links, a 28,000 byte budget for `SKILL.md` and the linter tiers. (Pier-Luc Charbonneau)
- `references/detection-rules.md` and `references/sigma-conversion.md`: "S1QL string escaping" rewritten (a single backslash escapes the next character, so double every backslash in the rule text; real-time alerts and PowerQuery agree case for case) and the JSON examples fixed; native MITRE as a per-scope capability; the interval must divide 1440 and the lookback cap depends on the interval, replacing the fixed ratio of 96; correlation intervals rounded up to a divisor of 1440.
- `SKILL.md` and `references/query-cost.md`: a timebucket is optional for Summary Service eligibility, a scheduled-rule `timebucket` is only required to be at least 30 s when used, and the scheduled lookback reaches 30 days.
- `SKILL.md` and `references/detection-rules.md`: custom correlation grouping across data sources: one entity group holding each source's field name, with a placeholder example and a second group for a compound key. Validated end to end on S-26.4.2 (alert as proof, positive and negative per shape). `matchInOrder: true` fires only when stage 1 is timestamped first and does not arrive in a later request than stage 2 (within one batch only event time counts), so cross-source rules should use `false`; a custom-entity alert carries one indicator per matched event, whose observables give the matched key, and events with no `site.id` put the alert in the account's Default site.

### mgmt-console-api

- `references/POWERQUERY_RECIPES.md`: replaced 7 calls to the nonexistent `count_distinct()` with `estimate_distinct()`. (Pier-Luc Charbonneau)
- `references/lrq-api.md`: the slicing decision matrix. (Pier-Luc Charbonneau)
- `references/detection-rules.md`, `references/WORKFLOWS.md` and `references/tags/Custom_Detection_Rule.md`: native MITRE as a per-scope capability, the first scheduled run before `Active`, First Seen activation in 2.5 to 11 minutes, the Device correlation preset is `endpoint`, a create with `status: "Active"` goes straight to Activating, and a bulk delete can leave Active rules disabled.
- `references/WORKFLOWS.md`: a new recipe, from a hunt finding to an alert with no rule: the Event Search actions Mark as alert, Mark as suspicious and Mark as threat, their eligibility, limits and permissions, and the API route `POST /threats/dv-mark-as-threat`. Measured on a lab endpoint: `affected: 1` means the command was sent, the storyline must still be live (an exited process fails with activity 4103 `idNotFound`), and a suspicious mark sets the verdict, mitigates under a protect policy and adds no blocklist entry.
- `references/querying-logs.md`: the UAM GraphQL mutations are the three note mutations and `alertTriggerActions` (introspected); alerts are raised with `uam_post_alert` or a mark.
- `references/detection-rules.md` and `references/tags/Platform_Detection_Rules.md`: the Detection Library lists `createdAt` and `updatedAt` per rule (enable or disable does not change `updatedAt`), the release-summary notification setting, and per-rule change history in the console; `/detection-library/rules` takes `limit` up to 1000, cursor paging with the default sort, and `sortBy`/`sortOrder`, while `/detection-library/platform-rules` refuses the sort parameters; the cross-source correlation summary.

### sdl-api

- `references/lrq-api.md`: the slicing decision matrix. (Pier-Luc Charbonneau)

### sdl-dashboard

- `references/panel-types.md`: spaces around the arithmetic in the honeycomb example, and a guard against a zero range. (Pier-Luc Charbonneau)
- Tests: the docs-lint harness no longer puts a filter in front of queries that start with `| union`, which the new Tier 1 rule requires to open the pipeline. (Pier-Luc Charbonneau)
- `references/query-performance.md`: Summary Service rules: a timebucket in the first `group` is optional, tables come from an explicit `group` with `count()` and `max(timestamp)` instead of a raw-row listing (with a before and after example), classify after the first `group`, additive aggregates, conditional counts instead of a `| union`, predicate cost order, and the LRQ API gives no signal about summary use.
- `references/panel-types.md`: the RFC1918 regex in the panel JSON doubles its backslashes, so `\.` reaches the query as an escaped dot instead of any character.

### sdl-solutions

- `references/query-slicing.md`: points at the unified slicing decision matrix. (Pier-Luc Charbonneau)
- `references/detection-testing.md`: the alert proof (step 4) covers single-event, correlation, First Seen and scheduled rules, with the measured create constraints per type, enable-to-Active times, staged sends (near misses, a quiet period, then positives), the First Seen baseline, correlation legs in event-time order, per-type resend rules, per-case alert judging with an alert-count bound, the scheduled late pass, collateral alerts, and delete-and-read-back until no proof rule remains. Also: account Log Write Keys write `site.id` null, HEC places events by a top-level `time`, `entityMappings` `identifierType` values, native MITRE as a per-scope capability, scheduled interval and lookback caps, the `severities=` platform-rule filter, and doubled backslashes in real-time bodies.
- `SKILL.md` and `docs/solutions/detection-testing.md`: alert timings per rule type and the staged-send rule.
- `SKILL.md`, `references/custom-detection-exclusions.md`, `references/detection-as-code.md` and `references/ingest-health-monitoring.md`: native MITRE as a per-scope capability; every backslash doubled in real-time rule text, with the JSON examples fixed to match; correlation windows 10 to 720 only; a single correlation sub-query allowed when `matchesRequired` is above 1; a scheduled first run can come before `Active`; a bulk delete can leave Active rules disabled; the ingest-loss watchdog runs as an HA LRQ because its baseline reads a `| dataset` table.
- `references/alert-noise-reduction.md`: alerts raised by hand from Event Search have no rule to tune and stay out of the noisiest-signature ranking; marked alerts carry `finding_info.analytic.name='Deep Visibility Command'`.

### soc-investigator

- `references/evidence-and-verdict-discipline.md`: recognising alerts a person raised from Event Search. A suspicious mark arrives with `TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS` already set; that records the hunter's escalation, not a review, so it is not a Benign precedence verdict.

### docs

- `docs/detection-rule-types.md`: the backslash rule and the JSON examples; custom correlation grouping across sources and the `matchInOrder` arrival rule.
- `docs/mcp-tools.md`: HEC placement comes from the Log Write Key (a `site_id` field in the event stays an ordinary field).
- `docs/upgrading.md`: the 1.6.4 to 1.6.5 section and a rollback to 1.6.4; current-version references across the docs, launchers and build files move to 1.6.5.

## Plugin 1.4.9 (skills only; image and s1-secops-mcp unchanged at 1.6.4), 2026-12-09

### mgmt-console-api

- `references/detection-rules.md`: First Seen rules (`queryType: "uebafirstseen"`): the create body, listing filter, validation rules measured against the live API, lifecycle, the alert they raise, and what they do not support yet. Detection Library (`GET /detection-library/rules`): rule types, required scope, cursor paging and duplication.
- `references/UNIFIED_ALERTS.md`: the alert Export API (`GET /unifiedalerts/export`, S-26.4.2+) for bulk and incremental export: required lower bound, filters, paging, the indexing-time window, checkpoint cycle, multi-account tokens, limits and error codes. Lateral Movement alerts: where the source asset and the exclusion hash live, and the new source and target actions.
- `references/purple-ai.md`: which alert types are eligible for an AI investigation, checked with `uam_available_actions`.
- `references/tags/Cloud_Funnel.md`: scope requirement, the onboarding response fields and the EDR Slim Schema option.
- Tests: `tests/test_star_rule_lifecycle.py` adds a reversible First Seen lifecycle (`--skip-first-seen` to skip). New `tests/test_uam_export.py` (read-only) checks the Export API contract.

### powerquery

- `references/detection-rules.md`: the five ways to build a detection, First Seen as a rule type, and MITRE mapping through the HA watchdog.
- `references/fields-and-schema.md`: Threat Intelligence Indicator events (`event.type = 'Threat Intelligence Indicators'`, `tiIndicator.*`), with per-endpoint and join-to-original-event queries.

### sdl-solutions

- UEBA anomaly detection: when to use a native First Seen rule and when to use NEW-BEHAVIOR or GEO-NEW.
- Detection as Code: First Seen rules appear in the export and stay managed in the console. Detection exclusions: a First Seen rule takes an exclusion as a clause in its own filter.
- Alert noise reduction: event collection filters for EDR volume (Linux and Container agents 24.3+) and the exclusion hit-count review.
- Ingest health: a volume drop can come from an event collection filter.
- Data source onboarding: choosing an ingest path (Data Pipelines integrations, Generic Collector, the WEF source, pipeline alerts).

### hyperautomation

- `references/workflow-schema.md`: MDR response action and escalation workflows (Wayfinder MDR Essentials or Elite), inheritance and how they combine with standard actions. Not tested in this skill: it needs the MDR add-on.
- `references/building-blocks.md`: the native LLM step in full. Model tiers (Quick, Balanced, Max) and how to read their ids from the target console; the three response formats (Off, JSON (Auto), JSON Schema (Strict)) and what each returns; `status` and `data`; schema rules for anything that branches; Test, credits, running out of credits, enablement per scope and limits. A guide to the ten LLM Cookbook templates by job.
- `references/api-integration.md`: the model tiers endpoint, and reading a run's marked output variables (`workflow-execution/output/{id}/raw`) to test a workflow from a script.
- `references/validation-rules.md`: checks for the LLM step (model id from the console, strict schema shape, the word "JSON" for auto, a Condition with a safe default, no secrets in prompts, an error branch).
- `SKILL.md`: LLM requests go to the native step (OpenAI only as a fallback), and a build-to-an-outcome loop that imports, runs and checks a workflow before handing it over.

### soc-investigator

- Threat Intelligence Indicator matches as a hunt step, and why they are not independent corroboration.
- Alert severity on Windows Agent 26.3 and later: include Informational when counting or comparing across agent versions.

### docs

- `docs/detection-rule-types.md`: First Seen as the fourth rule type; mitigation per rule type.

## Plugin 1.4.8 (skills only; image and s1-secops-mcp unchanged at 1.6.4), 2026-12-04

### sdl-solutions

- New solution: PQC readiness (`references/pqc-readiness.md`, `docs/solutions/pqc-readiness.md`). Runtime signals from native EDR telemetry (end-of-life OpenSSL 1.x, private-key export, forced legacy algorithms, rare writers of crypto configuration), the built-in Crypto Inventory RemoteOps scripts delivered to the Data Lake, the PQC dashboard, landing and coverage queries, the inventory schema, detection drafts and migration guidance.
- New solution: RemoteOps results to SDL (`references/remoteops-to-sdl.md`, `docs/solutions/remoteops-to-sdl.md`). Prerequisites, Data Export Profile lookup by `scopeLevel` and `scopeId`, guardrail check, the execute body with `SingularityXDR`, how results land (one event per record, the run in `task.parentId`, console output as separate events, XDR view), judging delivery by records, and troubleshooting.

### powerquery

- Shortcut fields: work in the initial filter and are rejected after a pipe (HTTP 400). `#cmdline` matches the three process command-line fields; `#name` covers more than the three process-name fields.
- `references/query-cost.md`: predicate cost ranking and query hygiene.
- `references/fields-and-schema.md`: RemoteOps script results: the run, endpoint and console-output fields (`task.parentId`, `agent.uuid`, `artifact.type`).
- `examples/investigations.md`: cryptography hunts and the fleet-prevalence rarity pattern.

### sdl-dashboard

- `references/query-performance.md`: Summary Service eligibility, re-bucketing with `timebucket(bucket, '<unit>')` in a second `group`, correct two-stage aggregates, and how to check a panel. Tip numbering is sequential.

### hyperautomation

- `references/building-blocks-catalog.md`: B15, running a RemoteOps Data Collection script into the Data Lake (guardrail check, batches, status by `parentTaskId`, delivery check by PowerQuery).

## Plugin 1.4.7 (skills only; image and s1-secops-mcp unchanged at 1.6.4), 2026-11-27

### hyperautomation

- Action library: all 3,690 packaged actions across 226 integrations ship with the skill (`assets/action-library.json`, index in `references/action-library-index.md`). `scripts/find_action.py` searches it locally and returns each action's `public_action_id`, `integration_id`, method, path, and `url` and `payload` templates. `--id` resolves an older id to the current entry.
- Marketplace templates: the 156 ready-made workflows are indexed in `references/marketplace-templates.md` (search with `find_action.py --templates`). The skill checks them before building a workflow from scratch.
- `references/integration-catalog.md` documents the action library API (`/public-actions`, `/integrations/all`, `/integrations/{id}`, `/templates`). Its usage tables show which actions workflows use most, and ids come from the library.
- Built-in `integration_id` values and library `public_action_id` values are the same on every console.
- The Agentic Investigation actions in `references/autonomous-soc-template.md` and the integration-backed example in `references/building-blocks-catalog.md` carry current library ids. A test checks every hard-coded `public_action_id` against the library.

### sdl-dashboard

- `scripts/panel_safety_check.py`: P01 and P02 ignore text inside quoted strings, including a `|` inside a quoted regex, so a regex such as `"[A-F0-9]{32}|[A-Z2-7]{40}"` is read as part of the string, not as a pipe or as hyphenated arithmetic. Regression tests added.

## Plugin 1.4.6 (skills only; image and s1-secops-mcp unchanged at 1.6.4), 2026-11-26

### sdl-solutions

- New solution: Detection testing (`references/detection-testing.md`, `docs/solutions/detection-testing.md`). Platform coverage, real-data validation, synthetic query proof, alert proof, real-telemetry proof on Windows and Linux test endpoints, native versus custom, A/B and shadow mode, evidence labelling, safe bulk deployment, and reference sections on Sigma conversion, EDR and third-party field facts and PowerQuery facts.
- Data source onboarding: field checks for Entra ID, Netskope, Microsoft 365, Proofpoint, FortiGate, Palo Alto, CloudTrail, AWS WAF and Zeek DNS, written as checks to measure on each tenant; detections are proven with the playbook before they are enabled.
- Detection exclusions and alert noise reduction: a regression check before deploying a suppression.
- Risk-Based Alerting: the SYSTEM and service-account exclusion is written `!( ... in:anycase (...))`.
- Detection as Code and MITRE mapping: pointers to the playbook; a rule-body change carries its A/B result.
- The solution summary reports simulated, real-telemetry and real-data evidence separately for every detection.
- Solution guides: onboarding, exclusions, noise reduction, Detection as Code, MITRE mapping and Risk-Based Alerting point to Detection testing for proof, the regression check and A/B results.

### powerquery

- EDR fields: `event.dns.request` / `event.dns.response`, the full `event.category` and `event.type` lists, registry Create and Modified value events, `MACHINE\` and `USER\<SID>\` key roots, process name fields. DNS, Run-key and UAC-bypass examples updated.
- Operators: `matches` is an unanchored search, `!` before a bare `let` variable is a text search, `=` is case-sensitive on enum-like fields, `count(!(f = *))` is rejected, `net_incidr` is banned (use `net_ipsubnet`).
- New `references/sigma-conversion.md` (Sigma, KQL and SPL to PowerQuery).
- Detection rules: enable after create; when test events count for `events`, `correlation` and `scheduled` rules; scheduled-rule restrictions in one table; lookup limits; `queryLang` for `events` rules.
- Value-anywhere searches leave out `alert`, `indicator` and `ActivityFeed` records.
- `SKILL.md` "Before you deploy" follows the detection testing lifecycle.
- Seven live regression cases for the field and operator facts.

### mgmt-console-api

- Detection rules: enable after create, test timing per rule type, `queryLang` for `events` rules, scheduled-rule restrictions by reference.
- Platform Detection Rules: rules that return no query are compared by metadata.
- RemoteOps recipe: upload, `guardrails/check`, `execute`, `status` with `parentTaskId`, delete.

### soc-investigator

- Corroboration counts only telemetry, not SentinelOne's own alert, indicator and activity records.
- TTP sweep: events with no `agent.uuid` are reported as test data.

### sdl-log-parser

- OCSF mapping: the fields detections read when onboarding web, proxy, DNS, cloud audit and identity sources.

### CLAUDE.md

- Cross-source IOC template and corroboration rule leave out SentinelOne's own records.

### Tests

- `tools/run_evals.py`: lint rules for unparenthesised `NOT`, `dns.request`, `registry.valueName`, `tgt.process.image.originalFileName`, `event.category = 'network'`, S1QL 1.0 operators and `net_incidr`. The documented-query lint now covers the sdl-solutions, mgmt-console-api, soc-investigator and sdl-dashboard references (364 blocks).

## 1.6.4 (image 1.6.4, plugin 1.4.5), 2026-11-23

### s1-secops-mcp

- Case Management tools (15), over `POST /web/api/v2.1/cases/graphql`:
  - reads: `case_list`, `case_get`, `case_for_alert`, `case_metadata`, `case_rules`;
  - writes: `case_create`, `case_update`, `case_triage`, `case_add_note`, `case_task`, `case_iocs`, `case_post_message`, `case_alerts`, `case_rule_apply`, `case_rules_scope`.
- Arguments are written as GraphQL literals by a strict builder: strings JSON-escaped, enum values and field names checked against a pattern, ids checked.
- Every write re-reads what it changed and returns `verified`, or fails with the last read.
- `case_update` and `case_task` update read the current values and send every field, because the API replaces the whole case or task.
- `case_create` and `case_alerts` report alerts that stayed in another case (`notAdded`, with that case).
- `case_triage` closes with a required `closingReason`; `alsoAlerts: true` applies status, verdict and assignee to the member alerts. No other case tool changes an alert.
- `case_rule_apply` generates six-character expression node ids, validates the expression before sending, reads before update so grouping and tasks are kept, and is refused while the scope inherits its rules.
- `case_rules_scope` requires `confirm: true`.
- `case_list` takes `includeClosed`: without a status filter the API leaves CLOSED cases out.
- Read-only mode: the five reads run, the ten writes are refused. `case_rule_apply` and `case_rules_scope` carry `destructiveHint`. The audit line records `caseId`, `ruleId`, `action` and the number of `caseIds`.
- Tests: `tests/cases-1.6.4.test.mjs` (literal builder, expression ids, read-then-write, refusals).
- Read-only classification of GraphQL documents ignores string literals: a `#` or the word `mutation` inside a string no longer changes how a document is classified, and an unterminated string is treated as a write.
- `scopeIds` must be a non-empty array, and `scopeType` without `scopeIds` is refused, so a scoped write cannot fall back to the default account.
- `case_task` update also checks the assignee and due date. Linking a newly created IOC matches the returned value case-insensitively. Alert lookups after a create or add are bounded. Creation rules are read eight levels deep, matching what `case_rule_apply` accepts.

### Image

- Base image re-pinned: Node 24.22.3 and the current Debian 13 glibc. Docker Scout reports no critical or high vulnerabilities, and no fixable ones at any severity.

### mgmt-console-api

- `references/CASE_MANAGEMENT.md`: the case tools, behaviour to know before acting, request shapes, filters, variable types and creation rules (inheritance, expression ids).
- `UNIFIED_ALERTS.md`: `S1/incident/create` (`{createIncident:{name, severity, description}}`) and `S1/incident/addToExisting` (`{addToIncident:{id}}`) payloads; the alert's `case { id }`.
- `CAPABILITY_MAP.md` and `SKILL.md` route case work to the case tools.
- `CAPABILITY_MAP.md`: moving an agent to a group uses `PUT /groups/{group_id}/move-agents`, and moving it to another site uses `POST /agents/actions/move-to-site`.

### soc-investigator

- Triage calls `case_for_alert` and investigates the case as one incident; the case's notes and verdict are read before the verdict.
- Findings are written back to the case (note, IOCs, tasks, message, verdict and status) only on the user's yes; `alsoAlerts` only when the user wants the alerts to follow.
- `case.json` in the investigation output.

### sdl-solutions

- Case Management onboarding (`references/case-management-onboarding.md`, `assets/case_creation_rules.json`): inheritance check, six starter creation rules with grouping and default tasks, and an end-to-end test with a test alert.

### CLAUDE.md

- Triage reads the alert's case before the verdict; case writes need the user's agreement and leave alert state unchanged.

### hyperautomation

- Case write-backs from a workflow through `/cases/graphql` with typed variables (`ID!` for ids, `String!` for text): find the alert's case, open one, add a note, post a message, link an IOC, close it.
- Condition rules: when the input is a string, a compared value that looks like a number or boolean is coerced and never matches, so emit `yes`/`no` from `Function.JQ` and wrap ID lists in commas for `contains`. Numeric inputs such as `status_code` still compare against `"200"`.
- Non-empty tests use a sentinel (`not_equals "NONE"`): the console UI rejects an empty compared value and `exists`, though both import. `not_contains` is verified; `simple` conditions are documented for reading only.
- Scalar variables never carry an empty `value` (the UI flags it as required), and a body variable is referenced as `{{local_var.x}}`, never wrapped in `<<...>>`.
- Agent moves: `PUT /groups/{id}/move-agents` returns 200 with `data.agentsMoved`; `POST /agents/actions/move-to-site` takes `data.targetSiteId`; there is no `agents/actions/move-to-group`.

## Plugin 1.4.4 (skills only; image and s1-secops-mcp unchanged at 1.6.3), 2026-11-10

### Unprotected endpoints dashboard template (1.0.1)

- New panel: Missing EPP by subnet. One row per account, site and subnet with active devices, missing EPP, deploy candidates and the percentage missing; the 500 subnets with the most unprotected devices.
- The device list shows each device's own IP (`internalIps`) and its subnet, with the site's public IP (`ipAddress`) as its own column, and returns up to 10,000 devices.
- The device list returns every unprotected device: it sorts on the asset id before a `let`, so the assets adapter neither returns a partial page nor skips devices that share a name. Matched against the Asset Inventory GraphQL API device by device on nine consoles.
- Sites are labelled with their account in the site, subnet and device list panels, so same-named sites in different accounts stay separate.
- The About panel shows the dashboard version and defines IP, public IP and subnet. Taller site, OS, review and subnet tables.
- Verdict labels say "Agent", in the template, `nd_agent_crosscheck.pq` and `nd_agent_crosscheck.py`.

### Unprotected endpoints report

- Device lists show IP from `internalIps`, with public IP as its own column, and the account, site and subnet breakdown carries active devices, deploy-ready and the percentage missing.
- The PowerQuery fallback list sorts on `id` and uses a `let` before `columns`, for the same reason as the dashboard.

### powerquery, mgmt-console-api, sdl-dashboard

- `| datasource assets` list queries start with `| sort id | let …` before `columns`, so the adapter neither returns a partial page nor skips assets that share a name (`powerquery/references/datasource-command.md`, `sdl-dashboard/references/uql-datasource.md`). The PowerQuery list example in `mgmt-console-api/references/ASSET_INVENTORY_GRAPHQL.md` follows the rule.
- Network Discovery fields: `internalIps` is the device's own address, `subnets` the networks it was found on, and `ipAddress` the public address the site's traffic leaves from.
- `sdl-dashboard/references/deployment.md`: when a write is refused (it can arrive as a generic GraphQL error), read the dashboard again and diff it before writing; a save in the dashboard UI, including a panel resize, creates a new version.

### Tests

- powerquery and mgmt-console-api invariants: the assets list rule and the documented list query; the Network Discovery IP fields.
- Dashboard invariants: the device list sorts on `id`, then a `let`, before `columns`; IP never reads `ipAddress`; the subnet panel groups by account, site and subnet; sites are grouped with their account; the About panel shows the template version; the report and dashboard verdict labels match.

## 1.6.3 (image `sentinelone/secops-mcps:1.6.3`, plugin 1.4.3), 2026-11-09

### Changed

- `uam_get_alert` and `uam_list_alerts` return the alert's `accountId`, `accountName`, `siteId` and `siteName` as flat fields, from `realTime.scope`. `uam_get_alert` adds `detectionScope` when `detectionTime.scope` names a different account or site.
- `uam_get_alert` returns the alert's history from the `alertHistory` connection: `history` (`createdAt`, `eventType`, `eventText`), `historyTotalCount` and `historyTruncated`. It reads up to 5 pages of 100 entries.

### Skills and docs (plugin 1.4.3)

- Unprotected endpoints report:
  - Every Network Discovery device with Missing EPP is checked against every agent, live and decommissioned, in every site, by MAC, by IP on the same gateway MAC, and by hostname.
  - Each device gets one verdict: likely false positive, review, or unprotected.
  - Guards: no randomised, shared, VPN or all-zero MACs; no shared gateways; no junk hostnames; IP plus hostname must point at the same agent.
  - New in the report: a False-positive check section, AD, Entra and cloud gap lists, a Network Discovery settings check, and a table of the options that close what no source can see.
  - Matcher: `sdl-solutions/scripts/nd_agent_crosscheck.py`.
- Unprotected endpoints dashboard template:
  - Two panels run the check in PowerQuery (`sdl-solutions/assets/nd_agent_crosscheck.pq`): devices per verdict, and the likely false positives and review items with the matched agent. A third shows Missing EPP devices by identity strength with the matcher's MAC and hostname rules.
  - The device-type, site and review-status panels map missing values to `Not reported`.
  - The device list is labelled as the 1,000 most recently active.
- CLAUDE.md alert triage reads the alert's account and site and uses them as the scope of follow-up queries and actions.

### Tests

- `tests/uam-scope-1.6.3.test.mjs`: scope fields on list and get, `detectionScope` only when it differs, a missing alert.
- `tests/uam-history-1.6.3.test.mjs`: history entries, paging by `endCursor`, the page cap with `historyTruncated`, an empty history, a missing alert.
- `sdl-solutions/tests/test_nd_agent_crosscheck.py`: every verdict and every guard of the matcher, the other-inventory rules and the command line.

## 1.6.2 (image `sentinelone/secops-mcps:1.6.2`, plugin 1.4.2), 2026-11-09

### Changed

- `dac_apply` requires `expectedZipSha256` (`bundle.zipSha256` from the reviewed `dac_diff`). It rebuilds the bundle and refuses before any request when the SHA-256 differs, so changed rule content with unchanged summary totals is refused. The fresh-diff summary check still runs after it.
- `dac_apply`: a timeout, network error or HTTP 5xx on `mode=apply` is not retried and the error says the apply may have been committed and to run `dac_diff` first. HTTP 429 is retried; the assumption that the console refuses a 429 before processing is stated in the tool description.
- `dac_diff` / `dac_apply`: `deploymentsFile` must have a `.yaml` or `.yml` extension.
- `asset_inventory_search` / `asset_inventory_filter_values` descriptions: `match` applies to text fields such as `name`; list fields (`missingCoverage`, `activeCoverage`, `surfaces`, `discoveryMethods`) refuse it with `Invalid filter type FULLTEXT` and take `stringIn`.

### Tests

- `tests/dac-1.6.2.test.mjs`: hash requirement and validation, refusal of edited content with equal totals before any request, upper-case hash accepted, apply timeout / network error / 5xx not retried and flagged, 4xx not flagged, 429 retried, `deploymentsFile` extension.

## 1.6.1 (image `sentinelone/secops-mcps:1.6.1`, plugin 1.4.2), 2026-11-09

### Fixed

- `powerquery_run` inserts the metering predicate (`tag != 'logVolume'`) and the site filter (`site.id='<siteId>'`) at the first `|` at parenthesis depth 0, outside quotes. A subquery in the initial filter (`f in (... | group 1 by f)`) works with metering exclusion and with a site scope; it no longer fails with HTTP 400 `Expected ")"`. `queryType: "LOG"` still rejects any pipe and does not accept subqueries.
- `s1_api_get` adds `isLegacy=false` only to `/cloud-detection/rules` and `/cloud-detection/rules/<id>`. Other sub-paths pass through unchanged: `/cloud-detection/rules/export-vcs` rejects `isLegacy` with HTTP 400 and returns a ZIP (use `s1_api_download` or `dac_export`). The same rule applies in `mgmt-console-api/scripts/s1_client.py`.

### New: Detection as Code tools

- `dac_export` (read): exports every custom detection rule the token can see as Detection as Code YAML (`export-vcs`, a ZIP per page of up to 500 rules), follows `nextCursor`, and returns counts by scope folder and `queryType`. Writes the raw ZIP (`outputFile`) or extracts it (`outputDir`, unsafe entry names refused, files mode 0600).
- `dac_diff` (read, runs in read-only mode): bundles rule YAML plus `deployments.yaml`, from inline `files` or a `repoDir`, and posts it to `parse-vcs?mode=diff`. Returns creates, updates, deletes, imports, retains and the summary totals; console validation errors come back verbatim. Nothing on the tenant changes. `vcsRepoId`, `vcsRepoName` and `vcsCommitId` are required.
- `dac_apply` (write, destructive): runs a fresh diff of the same bundle and sends `parse-vcs?mode=apply` only when every summary total equals the `expectedSummary` from the reviewed diff; otherwise it refuses and shows both.
- `lib/zip.js`: a ZIP writer and reader on `node:zlib`. No new dependency.

### New: Asset Inventory tools

- `asset_inventory_counts`, `asset_inventory_search`, `asset_inventory_get` and `asset_inventory_filter_values` (all read): GraphQL `query` documents on `/web/api/v2.1/graphql` (`assetInventoryAssetCounts`, `assetInventoryAssets`, `assetInventoryAssetOverview`, `assetInventoryFiltersCount`). The `surface` argument is the console view (`NETWORK_DISCOVERY` = Active assets only; `ENDPOINT` = agent-backed); the `surfaces` filter is the raw tag. Filters are sent as GraphQL variables, requested fields are allowlisted, and a GraphQL `errors` array on HTTP 200 is a tool error. `asset_inventory_search` pages with `maxPages` and writes `.json`, `.jsonl` or `.csv` with `outputFile`.
- 47 tools are registered; 43 are listed with no threat-intel keys.

### Skills and docs (plugin 1.4.2)

- sdl-solutions, Detection as Code: native engine only. Rules are YAML plus a `deployments.yaml` manifest per console; existing rules are adopted with `dac_export`, every pull request is reviewed with a console-computed diff, and a merge applies it through the official SentinelOne `detection-as-code` reference workflow (GitHub Actions; CLI mode for GitLab and Azure). Templates are in `sdl-solutions/assets/dac-native/`. The TOML starter (`detection-as-code-starter/`, `dac_lint.py`, `dac_sync.py`) is removed.
- sdl-solutions, new Unprotected endpoints report (`references/unprotected-endpoints.md`): Active Network Discovery devices missing EPP, split into deploy-ready, agent support unknown and cannot-take-an-agent, with breakdowns and Sentinel Deploy remediation. Read-only; optional PowerQuery telemetry check and an optional dashboard template (`assets/unprotected_endpoints_dashboard.template.json`). Eleven solutions in all.
- mgmt-console-api: new `references/ASSET_INVENTORY_GRAPHQL.md` (operations, filters, paging, scope, view semantics, coverage labels, recipes). `references/detection-rules.md` covers `export-vcs` and `parse-vcs`, and bulk rule delete as verify-and-repeat: a rule still activating is disabled rather than deleted, so re-list and repeat the delete for the remaining ids until none remain.
- powerquery and mgmt-console-api: custom correlation entities (the group model, reserved names, restricted categories, the 2,000,000-entity limit, at most 10 sub-queries, allowed `windowMinutes`, mitigation group requirements) with the API rejection for each mistake. Rule 21 matches the 1.6.1 metering placement.
- sdl-dashboard: on the `assets` adapter use `| filter`; `where (...)` returns at most 20 rows.
- soc-investigator: triage reads asset context (criticality, tags, infection status, alert counts) with `asset_inventory_get`.
- Plugin description lists the eleven solutions.

### Tests

- New `tests/regressions-1.6.1.test.mjs` (metering and site placement with subqueries, LOG pipe guard, `isLegacy` path table), `tests/dac-1.6.1.test.mjs` (ZIP round trip, unsafe entry names, size cap, `dac_apply` summary check and read-only refusal) and `tests/asset-inventory-1.6.1.test.mjs` (field allowlist, variables, GraphQL `errors` handling). `smoke.test.mjs` expects 47 tools.
- `docker/smoke-test.sh` expects 43 tools with no threat-intel keys and 47 with both.
- `tools/pq_live_regression.py` gains `--site <siteId>` (applies the tool's site filter and then the metering rewrite, in the server's order) and a live case `subquery-in-initial-filter`. Live run: 81 of 81 pass with the query unchanged, with `--mcp-rewrite`, and with `--mcp-rewrite --site` on a site holding EDR data.
- New evals: powerquery (reserved entity name, quarantine group, 11 sub-queries), sdl-solutions (native DaC repo and delete flow, import without drift, unprotected endpoints report). New invariants for the Unprotected Endpoints playbook and dashboard template and for the Asset Inventory GraphQL reference.

## Plugin 1.4.1 (skills only; image and s1-secops-mcp unchanged at 1.6.0), 2026-11-05

### powerquery

- Rule 3: lazy quantifiers are accepted and match lazily. Lookaheads and named groups are accepted by `matches`; lookbehinds are untested.
- `* contains` / `* matches` also work in `| filter` after a pipe; the initial filter is still cheaper.
- Rule 13: `first()` / `last()` need a `sort` earlier in the pipeline; prefer `min_by` / `max_by`. Same correction in the three identical `lrq-api.md` copies (powerquery, sdl-api, mgmt-console-api).
- `| columns *` is rejected (HTTP 400); the O365 example and reference use `queryType: "LOG"` instead. The O365 recipe that used the banned `(field = *) ? a : b` form uses the bare-field ternary.
- BANNED table: `count(distinct x)`, `count_distinct`, `date_format`, `bin`, `day_of_week`, `substring`, `lowercase` / `uppercase`, `replace_all`, `contains_any`, `f[0]`, `| columns *`, each with what to write instead. New verified-behaviours list (`pct()`, bare `limit`, default projection, unaliased group keys, `n / 0`).
- Rule 21 known issue: `powerquery_run` in s1-secops-mcp 1.6.0 fails on queries with a subquery in the initial filter (`Expected ")"`). Until the fix ships, write `tag != 'logVolume'` yourself, or `includeMetering: true`. The tool fix (split at the first top-level `|`) is planned for the next s1-secops-mcp release.
- 12 new live regression cases. Backtest on 2026-11-05: 65 of 65 non-fixture cases pass with the query unchanged; through the 1.6.0 rewrite, the 16 subquery cases fail as described above and everything else passes. `tools/pq_live_regression.py --mcp-rewrite` reproduces the tool's rewrite.

### mgmt-console-api

- `scripts/pq.py`: the automatic metering predicate is inserted at the first `|` at parenthesis depth 0, so subqueries in the initial filter no longer break (5 new unit tests; verified live).
- `sdl-api`: `| columns *` is documented as HTTP 400 "Don't understand [*]", as measured.

### hyperautomation

- `data_formation` never reached GA: no template generates it; the Generate UUID idiom and the catalog recipes use a Variable action, and a validation rule and a common-mistakes entry forbid it.
- Activity triggers are automatic only: `"event_type": "activity"` with `run_automatically: false` imports but never runs. Documented in the schema, building blocks and validation rules.
- New Switch action (release 26.3.6): cases, limits, evaluation modes, Default branch, the `switch_cases_matches` output and the confirmed start of its JSON. The evaluation-mode field, the Default-branch representation and the per-case edge handle are marked as unconfirmed, to be taken from a console export.

## 1.6.0 (image `sentinelone/secops-mcps:1.6.0`, plugin 1.4.0), 2026-11-05

### New: built-in Purple AI and threat intelligence

- `purple_ai_query`: natural-language Purple AI questions (`purpleLaunchQuery`, synchronous) with the console API token. Returns `resultType` (`MESSAGE` or `POWER_QUERY`), the answer, and any generated PowerQuery with its time range; the query is not run. Read-only, always listed when the console is configured.
- `ti_vt_lookup` and `ti_vt_relationship`: VirusTotal API v3 reports and one relationship page per call, with an allowlist of relationships per indicator type. Listed only when `VIRUSTOTAL_API_KEY` is set.
- `ti_shodan_host` and `ti_shodan_dns`: Shodan host information and DNS resolve or reverse. Listed only when `SHODAN_API_KEY` is set.
- The threat-intel client (`lib/ti.js`) uses Node's `fetch` only, pins each request to its service origin, validates and refangs indicators, retries 429 and network errors, and never puts a key in an error message. 40 tools are registered; 36 are listed with no threat-intel keys.
- `SHODAN_API_KEY` is a keychain name (Node and Python clients) and appears in `setup`, `status` and the credentials-status resource.

### Changed: one server, distroless image

- The image runs only `s1-secops-mcp`. The bundled `purple-mcp`, VirusTotal MCP and Shodan MCP servers are removed. Starting one of those names exits 78 with the update instruction.
- Base image `gcr.io/distroless/nodejs24-debian13` (Node.js 24.22.2), pinned by digest: no shell, no package manager, no npm, no Python, runs as uid 65532. `libssl3t64`, `zlib1g`, `libzstd1` and `libgomp1` are removed at build time because Node compiles in its own OpenSSL and zlib; a build step proves crypto, TLS and zlib still work. Docker Scout: 12 packages, 0 critical, 0 high, 0 medium, 7 low. Image size 224 MB.
- The stdin secrets preamble (`S1_SECRETS_STDIN=1`) is read by the server (`lib/stdio-transport.js`); the wire format is unchanged. The dispatcher is `docker/container-entry.mjs` (`s1-secops-mcp`, `versions`, `notices`, `help`). The server handles SIGTERM itself.
- Launchers: `install` and `config` write the `s1-secops-mcp` entry only and remove older entries that ran the launcher. `--with-shodan` / `-WithShodan` are accepted and have no effect. Install reports which built-in tools are on.
- `uam_list_alerts` description no longer refers to another server.

### Skills and docs (plugin 1.4.0)

- CLAUDE.md, soc-investigator, mgmt-console-api and powerquery use the built-in tools: `ti_vt_lookup` / `ti_vt_relationship` for enrichment (any connected threat-intel provider still satisfies the enrichment rule), `purple_ai_query` for Purple AI, `uam_get_alert` for alert notes and history.
- `mgmt-console-api/scripts/purple_ai.py` sends the request shape that works for API tokens.
- New `docs/connect-optional-tools.md`: adding VirusTotal's hosted MCP, SentinelOne's open-source purple-mcp or another provider from its official source. `docs/upgrading.md` has a 1.5.7 to 1.6.0 section with a tool-rename table.

### Tests

- New `tests/ti-1.6.0.test.mjs` (14 cases): indicator parsing, key-gated listing, read-only classification, request paths and headers, 404/429/401 handling, key redaction, Purple AI request shape and error handling.
- `docker/smoke-test.sh` rewritten for the distroless image (32 checks). Launcher tests cover the single entry, removal of pre-1.6.0 entries and the removed server names.

## Launcher update for Claude Code, Linux and WSL (image and MCP unchanged at 1.5.7), 2026-10-30

- Fixed: servers started by Claude Code on Linux timed out on connect. Claude Code connects stdio servers over a Unix socket, and the uutils `cat` shipped by recent Ubuntu releases does not forward socket input. The launcher now forwards stdin with `dd`, which handles pipes and sockets alike.
- `install --claude-code` registers the servers with `claude mcp add-json --scope user` and sets `MCP_TIMEOUT` to 120 s in `~/.claude/settings.json` (applies to every MCP server; a larger value and a symlinked settings file are preserved). Older entries are removed only when they run this launcher. Chosen automatically when `install` runs inside Claude Code, which reports that the Claude Desktop config was left unchanged.
- WSL: without a Linux Secret Service, credentials are stored in and read from Windows Credential Manager through `powershell.exe`, shared with the Windows launcher and Cowork.
- `install` and `setup` prompt through the terminal when stdin is a pipe, and print one clear `setup` command when no terminal is available. Missing Docker WSL integration is reported with the setting to change.
- `S1_LAUNCH_TRACE=<file>` logs launcher stages with timestamps for diagnosing slow starts (no values are logged).
- The Windows Credential Manager read has a wall-clock deadline (`S1_KEYCHAIN_TIMEOUT`).
- `launcher-test.sh` checks the initialize handshake over a Unix socket as well as a pipe, `--claude-code` against a stub `claude`, and the WSL credential path against a stand-in `powershell.exe`. CI runs shellcheck and `launcher-test.sh`.

## Windows launcher update (image and MCP unchanged at 1.5.7), 2026-10-28

- `install` also writes the Claude Desktop config in `%LOCALAPPDATA%\Claude-Data\<package id>\`, the per-account data folder some Claude Desktop builds use instead of the MSIX package copy. Previously the servers did not appear on those installs.
- `install` warns when it finds no existing Claude Desktop config, and explains how to target the right file with `-ConfigPath`.
- Folder discovery works on Windows PowerShell 5.1.

## 1.5.7 (image `sentinelone/secops-mcps:1.5.7`), 2026-10-26

### Security: dependency and base-image updates

- Base image `node:24-trixie-slim` moves to Node.js 24.22.1.
- Debian packages are fetched over HTTPS during the image build.
- purple-mcp environment: certifi 2026.10.23, fastmcp 4.1.2 or later, OpenTelemetry 1.45.1 or later, setuptools 84.1.0 or later. The build runs `pip check` after the upgrades.
- VirusTotal and Shodan MCPs: zod 4.6.7, follow-redirects 1.16.1, undici 7.30.1, body-parser 2.4.0, fast-uri 3.1.9, hono 4.13.13, ip-address 10.7.4. `npm audit` reports 0 vulnerabilities in both. IP-address validation now uses Node's `net.isIP`.
- Docker Scout: no fixable vulnerabilities remain. The one remaining HIGH (zlib1g, CVE-2026-85091) has no upstream fix and is covered by the VEX statements.
- No change to `s1-secops-mcp` behaviour or the plugin (1.3.17).

## Plugin 1.3.17 (skills only), 2026-10-16

No change to `s1-secops-mcp` or the image (1.5.6).

- hyperautomation: new `references/l1-triage-template.md`. `llm` `json_schema` is a JSON string
  (`""` with `response_format: "off"`) and output is read at `<slug>.data`; strict-output branching
  with a safe default; `run_automatically` is per filter group; account-scope workflow lists include
  site-level workflows of every site, filter on `scope_level` / `scope_id` before a delete-by-name;
  the export, patch, re-import, re-bind loop; raw-alert hash and `S1-Scope` extraction; an
  approval-email placeholder for shared flows; two new validation-rule checks; when a console does
  not accept the `llm` action, the user is pointed to their account team to enable it.
- mgmt-console-api: new `references/licences.md` (account then site, site `PUT` rejects
  `settings`, console label to module name, audit against a golden account).
- CLAUDE.md: Investigation Hygiene section.
- Tests: new invariant cases in the hyperautomation and mgmt-console-api suites.

## 1.5.6 (image `sentinelone/secops-mcps:1.5.6`), 2026-10-14

### Security: read-only mode path handling

- `s1_api_post` is now classified on the path the request is actually sent to. A path that could read one way and resolve another (a `#` fragment, `;` parameters, a backslash, whitespace, percent-encoded `#`, `;`, `/`, `\` or `.`, or `.` / `..` segments) is treated as a write and refused in read-only mode, before any network call.
- All Management API tools reject a `#` or `\` in the path, read or write.
- Tests: 2 new cases in `tests/readonly-1.5.5.test.mjs` covering 14 path forms; each asserts the refusal and that nothing is sent.
- No change to the tools, the plugin (1.3.16) or the image contents beyond `s1-secops-mcp`.

## 1.5.5 (image `sentinelone/secops-mcps:1.5.5`), 2026-10-14

### Changed: read-only by default

- **The server starts read-only.** `S1_READ_ONLY` unset, empty, `true`, `1`, `yes` or `on` is read-only; `false`, `0`, `no` or `off` enables write; any other value stays read-only and logs a warning (fails closed).
- **Refused before any network call while read-only:**
  - 18 write tools: `s1_api_put`, `s1_api_patch`, `s1_api_delete`, `uam_add_note`, `uam_set_status`, `uam_set_verdict`, `uam_assign_alert`, `uam_post_alert`, `uam_ingest_alert`, `hec_ingest`, `sdl_put_file`, `sdl_delete_file`, `sdl_create_dashboard`, `sdl_share_dashboard`, `sdl_save_dashboard_layout`, `sdl_delete_dashboard`, `ha_import_workflow`, `ha_delete_workflow`;
  - `s1_api_post`, except an allowlist of query POSTs: GraphQL documents with only `query` operations, `/dv/init-query`, `/cloud-funnel/validate-query`, graph explorer queries, `available-actions` and `/xdr/assets/tags/count`. An endpoint missing from the allowlist is treated as a write;
  - `powerquery_run` queries containing `| savelookup`.
- The other 15 tools always run. Every tool stays listed; while read-only, write tool descriptions start with `[Disabled: read-only mode, S1_READ_ONLY]` and conditional ones with `[Read-only mode, S1_READ_ONLY: write forms are refused]`. Every tool carries the MCP annotations `readOnlyHint`, `destructiveHint` and `openWorldHint`.
- The refusal names the tool and says how to enable write. Classification lives in one place, `lib/access.js`.
- purple-mcp, the VirusTotal MCP and the Shodan MCP are not affected. purple-mcp's `powerquery` can still run `| savelookup`.

### Added: controls when write is enabled

- A write is refused when no console API token is configured (except `hec_ingest`, which uses the SDL Log Write Key) or when the token is a JWT whose expiry has passed. Startup warns when the token expires within 7 days.
- Each allowed write logs one stderr line, `[s1-secops-mcp] WRITE <iso time> tool=<name> path=...`, with no request bodies, tokens or headers. The token's console role remains the authoritative control.
- The startup log prints a `Mode:` line, and `credentials-status` returns a `mode` object.

### Enabling write

- Docker launcher: `s1-secops-mcp-launch.sh install --read-write` (Windows: `s1-secops-mcp-launch.ps1 install -ReadWrite`) writes `"S1_READ_ONLY": "false"` into the `s1-secops-mcp` entry; `install` without the flag returns to read-only. The launcher forwards `S1_READ_ONLY` to the container only when the client config sets it, and `status` reports that the setting lives in the client config.
- `.mcpb` extension: new **Read-only mode (recommended)** setting, on by default.
- Node install: `"S1_READ_ONLY": "false"` in the entry's `env` block. Plain `docker run`: `-e S1_READ_ONLY=false`.
- Full reference: [docs/read-only.md](../../plugins/s1-secops-skills/docs/read-only.md).

### Added: third-party notices and build attestations (image)

- `THIRD_PARTY_NOTICES.md` at the repo root, copied into the image at `/usr/share/doc/secops-mcps/THIRD_PARTY_NOTICES.md`. The repo `LICENSE` (AGPL-3.0) is now in the image at `/opt/s1-secops-mcp/LICENSE`.
- New dispatcher command `notices` (aliases `licenses`, `license`), also on both launchers. The entrypoint help mentions read-only mode and `notices`.
- `docker/build.sh` and the CI workflow build with `--provenance=mode=max --sbom=true`: pushed images carry SLSA provenance and an SPDX SBOM attestation.

### Tests

- `tests/readonly-1.5.5.test.mjs`: 12 tests.
- `docker/smoke-test.sh` T32 to T36: read-only refusal under `--network none`, `S1_READ_ONLY=false` lifts it, `| savelookup` refused, `notices`, license files present.
- `docker/launcher-test.sh` and `launcher-test.ps1`: `--read-write` / `-ReadWrite` on `config` and `install`, and runtime forwarding of `S1_READ_ONLY`.

### Skills (plugin 1.3.16)

- Plugin 1.3.16 ships with this release. Install `s1-secops-skills-v1.3.16.plugin` (Cowork → Customize → Browse plugins → upload → **Replace**).
- Read-only mode guidance in all eight skills: check the mode before a multi-step deployment, stop on the refusal (no retry, no workaround through another tool), tell the user how to enable write, and offer the artifact as a local file. Never enable write on the user's behalf. Enforced by the new `tools/check_skill_readonly.py`, which runs in CI and in the plugin build.
- powerquery: two new rules, verified live: `round()` is an unknown function (use `floor(x * 10 + 0.5) / 10`), and a field cannot be defined twice in `let` (rename through `columns`). The presence-count rule gains a multi-field example.
- sdl-dashboard: table panels need `layout.h` of at least 10 or they show headers only; measure vendor field coverage before grouping, with a fallback for absent fields; count "blocked" with `matches '(?i)block|deny|drop|reject'`, because vendors use different words.
- sdl-solutions: prove a detection by its UAM alert, not a query match, and read each rule's `status` after deploy, since a rule left as Draft never alerts. The onboarding playbook adds a field-coverage check before shipping a preset, with field mappings observed for Entra ID, Netskope, Microsoft 365, Proofpoint, FortiGate, Palo Alto, Zscaler and Mimecast.

## 1.5.4 (image `sentinelone/secops-mcps:1.5.4`)

### Fixed

- **`outputFile` under the Docker image no longer loses files.**
  - **Before:** with no shared folder, a write to the container's `/tmp` or `/home/node` reported success (path, bytes, sha256), and the file was deleted when the container exited. A host path was refused with "Set S1_OUTPUT_DIRS", which does nothing under Docker because the client config never reaches the container.
  - **Now:** in the image (`S1_IN_CONTAINER=1`, set by the Dockerfile) there is no default root. Without a folder shared by `install --output-dir`, `outputFile` is refused before any API call, and the message says to run `s1-secops-mcp-launch.sh install --output-dir <folder>` (Windows: `-OutputDir`) and restart Claude Desktop.
  - **Unchanged:** the Node install keeps its home and temp default and its message.
- The `outputFile` descriptions on `powerquery_run`, `s1_api_get`, `s1_api_download` and `ha_export_workflow` tell Claude the same, so it stops repeating the "Set S1_OUTPUT_DIRS" advice.
- Tests: `tests/output-container-1.5.4.test.mjs` adds 8 tests. 7 of them fail on 1.5.3's `output.js`.

### Skills (plugin 1.3.15)

- `mgmt-console-api` ("Large results") and `powerquery` (`outputFile` row): if the server refuses
  `outputFile` because no folder is shared with the container, Claude tells the user to run
  `~/.local/bin/s1-secops-mcp-launch.sh install --output-dir <folder>` (Windows: `-OutputDir`) and
  restart Claude Desktop, and does not ask them to set `S1_OUTPUT_DIRS`. Each skill's invariant
  suite pins the sentence.

## Unreleased: host launchers and plugin 1.3.14 (image and MCP unchanged at 1.5.3)

### Skills (plugin 1.3.14)

- **sdl-log-parser: offline parser lint.** `scripts/lint_parser.py` checks a parser file against
  22 known error patterns before deploy, with no tenant and no dependencies, and exits non-zero on any
  ERROR. `--new` for a parser being authored, `--json` / `--csv` for a directory report,
  `--rules` to list the checks. Every rule is backed by a live-tenant result: a bad and good
  parser pair, or the exact `putFile` rejection it predicts (R09, R19 to R22). SKILL.md adds it as
  workflow step 4a; live validation stays the definition of done.
- **Eval grader:** new `lint_clean` assertion type (`tools/run_evals.py`), backed by the same rules
  module, now on the three parser-authoring cases.
- **Corrected guidance (live-validated 2026-10-13):** a v0 `constants` entry is rejected only when
  keyed `output`; keyed `field` it deploys and applies. A same-name rename nulls the field in v1
  only. A lazy `[\s\S]*?` prefix fails only without a literal anchor. When no format matches, the
  parser's root attributes are not applied either.

### Fixed

- **Windows launcher: Claude Desktop requests reached the server only when the connection closed.**
  The relay copied stdin into docker with `Stream.CopyToAsync`, which on Windows PowerShell 5.1
  (.NET Framework) leaves each message in the write buffer of the process's stdin stream. The
  server answered `initialize` only after Claude Desktop gave up and closed stdin, logged as
  `Couldn't start for Cowork and Code sessions. Error: Request timed out`. A relay thread now
  flushes every chunk. Present since 1.5.0; macOS and Linux were never affected. Windows users
  get the fix by running `install` again.

### Added

- **`install` and `config` on both launchers.** `install` copies the launcher to
  `~/.local/bin/` (Windows: `%USERPROFILE%\bin\`), adds `s1-secops-mcp`, `purple-mcp` and
  `virustotal` to the Claude Desktop config with the real path, keeps every other entry and a dated
  backup, pulls the image and runs `setup` when no token is stored. `config` prints the same
  entries for any MCP client. Both take `--image`, `--profile`, `--output-dir` and `--claude-md`
  (Windows: `-Image`, `-Profile`, `-OutputDir`, `-ClaudeMd`). Nobody types a home path into JSON
  any more, which was the most common first-run failure, and a launcher left under `~/Documents`
  on macOS is moved out of the folders Claude Desktop cannot run scripts from.
- **Windows MSIX installs.** The claude.ai installer now ships Claude Desktop as an MSIX package, and a
  fresh install reads `%LOCALAPPDATA%\Packages\Claude_<id>\LocalCache\Roaming\Claude\claude_desktop_config.json`,
  not the `%APPDATA%\Claude\` file that Settings > Developer > Edit config opens. The Windows `install`
  writes both, so the servers load either way.
- **No-clone install.** The docs lead with a one-line download from ai-siem followed by `install`.
- **`docker/launcher-test.sh` and `docker/launcher-test.ps1`:** hermetic tests for both commands.

## 1.5.3

One global token drives any account or site under it (issue #111). Tool count stays 35.

Measured live on 2026-10-09 against a service user spanning 385 accounts, with an
account-level token as the control.

### Fixed

- **`scope` now narrows PowerQuery on a global or multi-account token.** `lrqRun` launched
  every query with `tenant: true` and sent the scope only as an `S1-Scope` header, which
  `/sdl/v2/api/queries` does not apply for a multi-account user. `scope: "<A>"` returned 19 accounts
  (20 unscoped) and `scope: "<A>:<S>"` 29 account:site pairs. A scope is now sent as
  `tenant: false, accountIds: ["<A>"]`, and a site adds `site.id='<S>'` to the initial filter
  (the API has no site field). After the fix: 1 account and 1 account:site pair. On the
  account-level token the new body matches the old header exactly (184 = 184 for the account,
  106 = 106 for a site). Applies to `powerquery_run` (PQ, LOG and every slice),
  `powerquery_enumerate_sources` and the `powerquery_schema_discover` fallback. The response
  carries `scopeApplied` (`mode`, `accountIds`, `siteFilter`), and `effectiveQuery` shows the
  site term. For a leading `| join` or `| union` the term is added to every subquery
  (lookup-table subqueries are left as they are), and `| datasource vulnerabilities` /
  `misconfigurations` get `| filter siteId='<S>'`; all three matched the header ground truth on an
  account-level token (union 37,106 = 37,106, join identical per source, misconfigurations 0
  against 711 account-wide). Lookup tables need no filter: the same path at account and at
  site scope is two files, and the `S1-Scope` header (still sent) picks the copy `| dataset`
  reads, on the global token too (with `accountIds` and no header it found no table). A site
  scope is refused only for `| datasource alerts`, which has no site column. An account the token cannot reach is a clear error (HTTP 403
  "Not allowed to access requested resource" plus a hint); with a site scope the query retries
  with `tenant: true` and keeps the site term, for a site-level token.
- **`powerquery_schema_discover` falls back to an LRQ LOG search** when the V1 query returns no
  events. Unscoped, V1 returned 0 for every source on the global token; the fallback returned
  127 fields for `SentinelOne`. `via` reports which path answered (`v1-query` or `lrq-log`), and
  a failed fallback is reported as `fallbackError` instead of failing the call.
- **`uam_available_actions` defaults to the alert's own account**, as the write tools do. It
  used the first 100 accounts only, so an alert in account 101+ was offered 0 actions with no
  error (now 7). The write tools' all-accounts fallback follows the `/accounts` cursor too
  (`allAccountIds`).

### Added

- `uam_list_alerts`: `scopeIds` and `scopeType` (`ACCOUNT` default, or `SITE`), sent as the UAM
  `scope` argument. Unscoped the global token listed 135,303 alerts across accounts; scoped to
  one account 120,777, all in it; scoped to a site, all in that site. Each alert now carries
  `accountId` and `siteId`.
- `ha_list_workflows`: `accountIds`. One account returned 15 workflows (14 account-level, 1
  site-level); its sites via `siteIds` returned 1, and unscoped returned 105.
- `ha_list_workflows`: `nameContains`, sent as `name__contains`, the only name filter the API
  honours (`name`, `search` and `query` return the unfiltered page). Live: 83 workflows, 1 match.
- `ha_delete_workflow`: an ACTIVE workflow is refused with HTTP 400, so the tool now deactivates
  it and retries once, reporting `deactivatedFirst: true` (live: 204 after deactivation).
- `powerquery_schema_discover`: the LRQ fallback also reports session-level fields
  (`account.id`, `site.id`, `serverHost`), which LOG returns under `serverInfo` for `addEvents`
  and agent-shipped data.
- `sdl_create_dashboard`: `config` may be an object as well as a JSON string.
- `tools/live_learnings_check.mjs` (repo, host-only): re-checks every API behaviour the skills
  document as measured live; `--lab <accountId>:<siteId>` adds reversible writes.

### Docs

- Tool descriptions state that an unscoped call on a global token spans every account, and to
  pass the account or site the user named. `ha_export_workflow` notes that an unscoped export
  holds every account's workflows (253 KB against 26 KB for one account).
- The three `lrq-api.md` copies, `powerquery/SKILL.md`, `mgmt-console-api` (SKILL.md,
  UNIFIED_ALERTS.md, querying-logs.md), `hyperautomation/SKILL.md`, `query-slicing.md`,
  `CLAUDE.md`, `docs/mcp-tools.md` and the MCP README replace the old claim that `tenant: true`
  means "a default account" with the measured behaviour, and document scoping per tool.
- Skills (plugin 1.3.13) fold the API behaviours confirmed live on 2026-10-09 on several
  consoles; each has an invariant test. Detection library: the settings posture read, paging
  limits and the severity recipe, `core` labels, inheritance (500 while inheriting, per-rule site
  copies, independent scopes), `Activating` to `Active`, no backfill, back-dated events, activity
  3776, asset linking by `agent.uuid`. UAM: optional but answer-changing `scope` on
  `alertAvailableActions`, `alertName` filter, `sort`, introspection, AI Investigation
  availability. Hyperautomation: list filters and paging, run-now body `{"data": {}}`, deactivate
  and delete paths, response-trigger limits and conversion, connections by API and by name at
  run time, `send_email` per console, `GENERATE_UUID4`, JQ features.
  SDL: collector auth per console, scope attribution checks, `addEvents` behaviour, per-scope
  datatables, GraphQL introspection. PowerQuery: the scheduled-rule toggle, `disableStreaksLogic`
  placement, inventory site columns, `site.id` types, correlation alerts per seed.
- Code comments in `lib/hec.js` and `lib/credentials.js` now match the collector measurements.

## 1.5.2

One console token, a setup check that matches the tools, and a docs and code sync. Tool count
stays 35.

### Changed

- **`S1_CONSOLE_API_TOKEN_SINGLE_SCOPE` and `tokenKind` are removed** from the MCP, the
  launchers, the entrypoint allowlist, the `.mcpb` manifest, the Python clients
  (`S1Client(token_kind=...)` is gone) and the docs. Every call uses `S1_CONSOLE_API_TOKEN`.
  Live check 2026-10-08: IOC create, list and delete succeed with the regular token of a
  service user scoped to one account. A 403 with code 4030010 (a token whose user spans several
  accounts) now carries a hint: use a token minted at a single account or site, in its own
  keychain profile (`setup --profile <name>`), and a second MCP entry with `S1_PROFILE=<name>`.
  A stored `<profile>:S1_CONSOLE_API_TOKEN_SINGLE_SCOPE` item is no longer read, listed or
  removed by `forget`; delete it by hand (see docs/upgrading.md).
- **`S1_SCOPE` setup accepts `<accountId>` or `<accountId>:<siteId>` only** (`setup`, both
  launchers, Python `keychain_set`). A group part used to be accepted and then rejected by every
  SDL and PowerQuery tool (`Invalid S1-Scope`).
- `setup` accepts every environment alias the server resolves (`S1_BASE_URL`,
  `SDL_CONSOLE_API_TOKEN`, `S1_UAM_ALERT_INTERFACE_URL`, `SDL_S1_SCOPE`, `VT_API_KEY`, ...):
  `cli.js` now builds its alias map from `credentials.js`.
- Docker: `docker/.dockerignore` was never read (the build context is the repo root). It is now
  `docker/Dockerfile.dockerignore`, with root-relative patterns.
- **Licence: AGPL-3.0** (was MIT), matching ai-siem: the repo `LICENSE`, `package.json`, the
  `.mcpb` manifest, the plugin and marketplace entries, and the image label
  `org.opencontainers.image.licenses`.

### Docs

- Dashboards: first deploy is `sdl_create_dashboard {name, config, isPublic: true, scope}`,
  updates are `sdl_get_file` then `sdl_put_file {udoId, content, expectedVersion}` (SKILL.md,
  docs/skills.md and CLAUDE.md said `sdl_put_file` by path).
- Catalogs list all 8 skills and 10 sdl-solutions; docs/mcp-tools.md lists all 33 purple-mcp
  tools and the previously undocumented tool parameters; docs/testing.md lists all 35
  s1-secops-mcp tools; the Windows launcher's `versions`, `help` and `S1_CLAUDE_MD_PATH` support
  is documented; a troubleshooting step no longer prints a secret; broken in-text references
  fixed; release notes before 1.4.6 removed (this CHANGELOG is the full history).

### Plugin

- The plugin build leaves each skill's `tests/` and `evals/` out of the package, except files the
  skill's own SKILL.md or references name as user tools.

## 1.5.1

Security patch for the image. No tool, parameter or behaviour change in s1-secops-mcp; the tool
count stays 35.

- **Image `sentinelone/secops-mcps:1.5.1`:** the bundled VirusTotal MCP fork is repinned to
  `97ca2b8`, which overrides two transitive npm dependencies:
  - `proxy-addr` 2.0.7 to 2.0.8, CVE-2026-90711 (critical, CVSS 9.1);
  - `@modelcontextprotocol/sdk` 1.26.0 to 1.32.1, CVE-2026-104850 (high, CVSS 7.5).

  Neither was reachable: the VirusTotal server runs on stdio, never loads Express or `proxy-addr`
  (checked with a module-load hook through `tools/list`), and the SDK advisory excludes servers and
  stdio clients. Both are fixed anyway so that image scans come back clean. The remaining Scout
  findings are Debian 13 packages with no fixed version yet (expat, zlib, plus lows).
- The launchers default to `sentinelone/secops-mcps:1.5.1`, and the docs pin it.
- CI: `docker-publish.yml` carried `S1_MCP_VERSION: '1.4.0'`, which fails its own check against
  `docker/build.sh`; it now matches. `docker/README.md` lists the actual VirusTotal and Purple
  pins.

## 1.5.0

Credentials move to the OS keychain; plaintext files and the HTTP transport are gone.
Every change below was verified live on an S-26.3.4 tenant on 2026-10-07/08 (A/B against
1.4.0 and image 1.4.10). Tool count 35 (new: `s1_api_download`, `uam_set_verdict`,
`uam_assign_alert`).

### Breaking

- **No credentials file, anywhere.** The `credentials.json` discovery chain (`S1_CREDS_FILE`,
  `COWORK_WORKSPACE`, cwd walk-up, `~/mnt/*`, `CLAUDE_CONFIG_DIR/sentinelone`,
  `~/.config/sentinelone`) is removed. Values resolve per name from environment variables,
  then the OS keychain (service `sentinelone-mcp`, account `<profile>:<NAME>`, profile from
  `S1_PROFILE`, default `default`). Migrate with `s1-secops-mcp setup --import-json <file>`,
  check with `s1-secops-mcp status`, then delete the file.
- **stdio only.** The Streamable HTTP transport, bearer tokens (`MCP_BEARER_TOKENS*`) and the
  team VM deployment (`deploy/`: install.sh, systemd, Caddy, bridge) are removed.
  `--transport http` and `MCP_TRANSPORT=http` now exit 2 instead of starting.
- **Docker: secrets over stdin.** `-e S1_CONSOLE_API_TOKEN` still works but is readable through
  `docker inspect`. The new host launcher `docker/s1-secops-mcp-launch.sh` (macOS/Linux) and
  `.ps1` (Windows) read the keychain and send the values over stdin
  (`S1_SECRETS_STDIN=1` in `entrypoint.sh`), so the MCP client config holds no secret.
  Measured: secret hits in `docker inspect` and `ps eww` went from 3 to 0 per server.

### New

- Keychain backends: macOS `/usr/bin/security` (writes via `security -i` on stdin), Linux
  `secret-tool` (stdin; headless, missing-tool, locked and timeout cases give a clear reason
  and never fall back to a file), Windows Credential Manager via the optional
  `@napi-rs/keyring` dependency. `S1_KEYCHAIN=off` disables it.
- CLI: `setup` (no-echo prompts, or `NAME=value` lines on stdin; validates values; reads back
  every write), `status` (source per value, secrets masked), `forget`, and `exec -- <cmd>`,
  which runs purple-mcp or the VirusTotal MCP natively with keychain values mapped to
  `PURPLEMCP_*` and `VT_API_KEY`.
- purple-mcp threat intelligence enabled from the same keychain VT key. The launchers
  (`s1-secops-mcp-launch.sh` / `.ps1`) now send `VIRUSTOTAL_API_KEY` to purple-mcp, the
  entrypoint maps it to `PURPLEMCP_VT_API_KEY` for purple-mcp only and then unsets
  `VIRUSTOTAL_API_KEY` / `VT_API_KEY` in that container, and `exec` sets
  `PURPLEMCP_VT_API_KEY` too. Verified live 2026-10-08. The VirusTotal MCP stays the primary
  enrichment and pivot server; use purple-mcp `threat_intel_search` for VT Intelligence hunts
  and never call `threat_intel_get_file_relationships` or `threat_intel_get_file_behavior`
  (0.8M to 27M characters per call). See docs/mcp-tools.md.
- Redaction: configured secret values are masked in all tool output and logs; error output and
  logs also mask `ApiToken`/`Bearer`/`Basic`/`Splunk` token-shaped values.
- `powerquery_run`: `queryType: "LOG"` (raw events, every parsed field, `truncatedByServerCap`),
  `slices` (2-15, parallel) with `merge {keys,sum,min,max}`; a trailing `| sort` / `| limit` is
  applied after the merge, other post-group commands and non-additive aggregates are refused.
  Live: 2/8/15 slices match unsliced exactly over 24h and 7d.
- `outputFile` on `powerquery_run` (.csv/.jsonl/.json), `s1_api_get`, `ha_export_workflow` (ZIP),
  and the new `s1_api_download` (binary GET to file). Paths must be absolute and inside
  `S1_OUTPUT_DIRS` (default home and temp), no overwrite unless asked, no symlinks (including
  dangling ones), files mode 0600, path validated before the API call.
- `tokenKind: "single_scope"` on `s1_api_*` uses `S1_CONSOLE_API_TOKEN_SINGLE_SCOPE` (IOC
  writes); never falls back to the default token.
- Optional Claude Desktop extension (`mcpb/`), sensitive fields stored by Desktop in the OS store.
- UAM alert management matches the console. `uam_set_verdict` (S1/alert/analystVerdictUpdate,
  the 20 AnalystVerdict values, `TRUE_POSITIVE` / `FALSE_POSITIVE` / `SUSPICIOUS` refused before
  any request) and `uam_assign_alert` (S1/alert/assignUser by numeric `userId`, by `email`
  resolved through `GET /users?email=`, or `unassign: true`, which sends `value: null`). These
  and `uam_set_status` send the console's `alertTriggerActions` document verbatim, captured from
  a console HAR: `?opname=AlertTriggerActions`, `scope` = the alert's own account, `viewType:
  ALL`, one action, filter by id. Each reads the alert first, re-reads it afterwards, and fails
  unless the alert shows the requested value; the result has `outcome`
  (`applied`/`already_set`/`scheduled`), `verified`, `before` and `after`. Optional
  `scopeIds`/`scopeType` override the scope.
- `MISSING_PERMISSION` names the RBAC permission for the alert type ("Unified Alerts > STAR /
  Endpoint / Identity / Mobile / Generic Alerts: Manage", plus the legacy STAR Rule Alerts
  permissions for STAR), the console path to grant it, and, when the token can read its own
  role (`GET /user`, `GET /rbac/role/{id}`), which Manage permissions that role lacks. It also
  re-reads the alert and reports that it is unchanged. Live: STAR alert writes succeeded and an
  ingested alert's writes failed with a role that has no Unified Alerts Manage permission;
  the request shape (with or without `scope` / `viewType`) did not change either outcome.

### Fixed

- Ids beyond 2^53 returned as JSON numbers (SDL shareResource dashboard ids) were rounded,
  so a follow-up get or delete missed the dashboard. Responses are now parsed with exact
  integers (`lib/json.js`), and `sdl_share_dashboard` returns the id it was given.
- `powerquery_run` results are parsed the same way: ids and nanosecond timestamps beyond 2^53
  come back as exact strings instead of rounded numbers, and sliced merges add and compare
  them exactly (BigInt). Float literals such as `1e21` stay numbers.
- LRQ launch retries 429/502/503/504 (not a plain 500, which SDL returns for some invalid
  queries).
- `edrStrict: true` no longer fails with "Unknown EDR field 'tag'": the metering filter is not
  added to strict EDR queries.
- `uam_list_alerts` `searchText` matched nothing (`fieldId '*'` is rejected); it now matches
  `alertName`.
- `s1_api_post` reports a GraphQL `errors[]` response with no data as an error.
- LRQ: a poll answered 404 "Requested token=... not found" (seen in three A/B runs; a rerun
  always succeeded) relaunches the query once instead of failing it. A second 404 is fatal.
- `uam_set_status` now verifies by re-reading the alert, and an invalid status is refused before
  any request.
- `uam_get_alert` returns `assignee.userId` and `ticketId`.
- `uam_available_actions` no longer offers `scopeType: GLOBAL` (the API rejects it);
  `uam_list_alerts` accepts `viewType: DLP`.
- `uam_post_alert`: the `alert` parameter description no longer tells callers to reference a
  previously posted indicator by uid (that endpoint is gone); it describes the inline
  `related_events[]` shape, the single `resources[]` entry and the Fingerprint-array hashes.

## 1.4.0

From the S-26.2.x / S-26.3.x release-note review, each verified on a live S-26.3.4 tenant on
2026-10-05. Tool count stays 32.

### `powerquery_run`: optional `edrStrict`

`edrStrict: true` sends the LRQ launch with a top-level `scheme: "edr"`. An unknown or wrongly
cased EDR field (for example `Endpoint.name`) then fails with HTTP 400 `Unknown EDR field: ...`
instead of returning 0 rows with no error; correct fields return the same rows (6,709 with or without
it on the test query). Without it, and with an `i.scheme="edr"` filter inside the query, a typo
still returns 0 rows. The parameter must be top level: inside `pq` the API answers 400
`Invalid JSON`. Default off, so existing calls are unchanged.

### `engines.node` is `>=24`

Node 18 and 20 are end of life. CI and the image already run Node 24.

## 1.3.10

Fixes from a field smoke test (2026-10-02), each reproduced and verified on a live
tenant on 2026-10-03. Tool count stays 32.

### SDL ingest-metering rows are excluded by default

Every ingest writes receive-time accounting rows under the source's own
`dataSource.name`: `tag='logVolume'`, with `metric` / `value` / `path1`, and they also
carry `sca:bytesToCharge` and `sca:ingestTime`. They inflated per-source counts and
made a silent source look live. Over a fixed 12h window they were 7,390 of 383,044 rows.

- `powerquery_run` and `powerquery_enumerate_sources` add `tag != 'logVolume'` to the
  initial filter (new `lib/metering.js`), where dropping rows costs least, and return
  `effectiveQuery`. `!=` keeps rows that have no `tag`; the older
  `(tag != 'logVolume' OR !(tag = *))` form returned the same 375,654 rows. The filter
  is not added when the query mentions `logVolume` or starts with `| datasource`,
  `| dataset`, `| join` or `| union`. `includeMetering: true` opts out.
- `powerquery_schema_discover` over-fetches and drops metering rows client-side, and
  reports `excludedMeteringRows`. Before this, a sample could be partly or entirely
  metering (42 to 64% of rows on 4 sources), so the reported schema included fields
  the source doesn't have.

### `sdl_create_dashboard`: tab label key is `tabName`

A tab labelled with `name` was refused by the API as "one of the tabs in dashboard
has a blank name", which doesn't say which key it wanted. The tool now catches this
before sending and names the key. The description shows the `tabName` shape and the
60-column panel grid.

### `sdl_save_dashboard_layout` only moves and resizes panels

Tested live on four dashboards: titles, markdown and queries in the payload were
not saved, and only the layouts were applied, matched by position in the array. A
shorter payload changed nothing, and a longer one was refused ("Index 4 out of bounds
for length 4"). The tool now reads the tab first and refuses a payload whose panel
count differs. It also warns when content changes would be dropped. The description
no longer says the tool can add or remove panels.

## 1.3.9

Three defects from a field smoke test, plus the delivery-channel fault that kept
the last two releases from reaching the person who reported them. Tool count
stays 32.

### Image tags are strictly increasing and never reused

The image version stays its own counter, independent of the MCP versions inside
it. What changes is the discipline around it: an image tag now strictly
increases and is never republished. Rationale and the incident behind it:
[docker/README.md](../docker/README.md).

The documented Docker config moves to `:latest` with **`--pull=always`**. Version
tags remain available and are now genuinely immutable, for reproducible demos and
support. Because the image number does not encode what is inside it, verify
rather than infer:

    docker run --rm --entrypoint npm <image> ls -g --depth=0

The CI bump guard had two holes and both are closed. It tested that the
`IMAGE_VERSION` line *changed* rather than that the version *increased*, which
is how the backwards move passed; it now requires a strict semver increase. And
it permitted a publish whenever the tag was absent from the registry, which made
"delete the tag, republish different bytes" a supported route; that escape hatch
is gone. A tag someone already pulled does not become safe to reuse by being
deleted.

### Fixed

- **`ha_import_workflow` double-wrapped the payload.** The endpoint's body is
  `{"data": {...}}`, the hyperautomation skill's smoke-test example showed that
  correctly, and this tool adds the envelope itself, so pasting the documented
  example sent `{"data":{"data":{...}}}` and the API answered
  `422 body.data.name Field required`, which points at the workflow rather
  than at one extra level of nesting. Both artifacts were right in isolation and
  nothing ever executed one against the other.

  The tool now unwraps a wrapped payload when it is unambiguous, a `data` object
  present and no top-level `name`, and says so in the response rather than
  silently accepting both shapes. A workflow that legitimately owns a `data` key
  keeps it. The skill now prints both forms, labelled: Form A the raw API body,
  Form B the bare object this tool wants.

- **`sdl_list_dashboards` had no limit.** Measured on an MSSP account it returned
  442,581 characters across 17,111 lines, past any usable context budget. It now
  takes `limit` (default 100, clamped to 1000), `offset` and `namesOnly`, and
  reports `totalCount`, `hasMore` and `nextOffset`. `namesOnly` returns `{id,
  name}` and is about four times smaller, measured, which covers the common case
  of resolving a name to an id. `sdl_list_files` gets the same treatment,
  default 500, with `count` still reporting the full post-filter total so
  existing callers read the number they expect.

- **`ha_export_workflow` could not be scoped.** It sent no scope parameter, while
  `ha_import_workflow` already documents that an unscoped call on a scoped tenant
  returns `403 Insufficient permissions`. It now accepts
  `accountIds` / `siteIds`, and an unscoped 403 names scope as a possible cause
  instead of leaving the reader to conclude "missing role" and stop.

### Documented, not fixed here

**Omitted parameters that declare a default are rejected by the client.** Calling
`powerquery_run`, `uam_list_alerts`, `ha_list_workflows` and four others without
passing every argument fails with `expected nonoptional, received undefined`
before the request reaches this server. That is not this package: it has no
dependencies and does not use zod, those are Zod v4 codes from the host, and the
error arrives pre-dispatch. The host maps a JSON-Schema property carrying
`default` to a non-optional field, validating against the schema's output type
rather than its input type. 7 of 32 tools and 16 parameters are affected, listed
in the README with the pass-every-parameter workaround. Reported upstream.

**A dashboard `id` is often null, and that is its age, not a fault.** Only
dashboards created through the `dashboardsV2` surface carry a udoId; ones created
the older name-addressed way do not. On an established account most predate it,
measured 397 of 1,555 with an id, and `sdl_list_files` reports exactly the same
397. Address a legacy dashboard by its `/dashboards/<name>` path. Recorded in the
`sdl_list_dashboards` description, along with the fact that results are ordered by
name and that order is stable across calls, so page on `name` and not on `id`.

The `limit`, `offset` and `namesOnly` parameters added above deliberately carry
no `default` keyword for this reason; their defaults live in the handler and are
stated in the descriptions. A new test pins the set of default-bearing
properties so the blast radius cannot grow by accident.

### Tests

132 JS (+14). The 1.3.8 suite asserted structure, tool count, names, description
keywords, with the HTTP layer mocked, and all four defects lived in the space
that left uncovered. Four new classes:

- **Executable doc examples.** Both JSON blocks in the hyperautomation skill's
  smoke-test section are parsed out of the markdown and run through
  `ha_import_workflow`, asserting the outbound body carries exactly one `data`
  envelope. A documented payload that cannot survive the tool beside it now fails
  the build.
- **Outbound wire shape.** Assert the body that is sent, not merely that a call
  was made.
- **Client-parity schema lint.** Every tool must be callable with only its
  `required` fields; no property may be both required and defaulted; and the set
  of default-bearing properties is frozen against the known list.
- **Response budget.** List tools are driven with MSSP-scale fixtures, 1,200
  dashboards and 2,000 config files, and must stay under 200,000 characters.
  Cardinality is a property of the tenant, so only a fixture can supply it.

### Docker

Bundle image **1.3.6**, pinning npm 1.3.9.

1.3.4 shipped first with the same npm pin. Two bumps followed, both for the same
reason and neither for an MCP change: `CLAUDE.md` is COPY'd into the image, so
editing it changes the image bytes. 1.3.5 came from one such edit, and 1.3.6 from
a second, a blockquote that was rendering as two stacked quotes because a blank
line had split it. CI refused to republish over either, which is the guard doing
exactly its job. The image number tracks image content, not the MCP version, and
a published tag is never reused.

The npm package, the plugin and the image are three independent streams. Image
1.3.6 bundles npm 1.3.9 and ships alongside plugin 1.3.7; none of those numbers
predicts another.

## 1.3.7

Minor, not patch: a tool is gone and the log-ingest credential changed. Both
break an existing caller, so the version says so.

### Log ingest needs an SDL Log Write Key

`hec_ingest` now authenticates with **`S1_HEC_TOKEN`**, an SDL Log Write Key,
and no longer sends an `S1-Scope` header. The Management Console API token is
refused by the event collector. Measured on a live tenant, same request, same
endpoint:

    write key      -> HTTP 200 {"text":"Success","code":0}
    console token  -> HTTP 400 {"text":"Missing S1-Scope header","code":5}

The key is minted per account or site and writes only there, so it fixes the
destination and there is nothing for a scope header to override. Mint it at
Console > Singularity Data Lake > API Keys > Log Write Key; no API creates one.
`S1_HEC_TOKEN` is optional, because only raw log ingest needs it, and it is named
to match the deployer repos so one value covers both.

UAM alert ingest and IOCs are NOT affected. They still use
`S1_CONSOLE_API_TOKEN`, and `/v1/alerts` still requires `S1-Scope`.

### Indicators ride inside the alert

**`uam_post_indicators` is removed** (32 tools -> 31). Indicators can no longer
be ingested on their own: `/v1/indicators` refuses the console user token and the
Log Write Key alike, so no credential can drive it. They now travel inline in
`finding_info.related_events[]` on a single `POST /v1/alerts`, which is also what
the console Indicators tab reads.

`uam_ingest_alert` posts once, inline. The `inline` parameter is still accepted
so existing callers do not crash, but it is forced to true and a false value
comes back with a note saying it was ignored, rather than quietly doing something
different. The old two-call flow, its ~3s sleep and its ordering contract are
deleted rather than left throwing: a code path that can only fail invites callers
to keep it alive.

Verified end to end on a live tenant: one alert carrying four indicators inline
in a single POST surfaced in UAM with all four rendered and every uid matching.

### Also

- `Indicator` in the UAM GraphQL schema has fields `type, uid, title,
  description, message, severity`. There is no `name` and no `category`;
  querying either returns `FieldUndefined`. Examples across the docs used them.
- `sdlToken`'s missing-credential test now runs in a child process. It deleted an
  env var, but credentials are resolved once at import and fall back to a file,
  so the exception it asserted could only be thrown on a machine with no
  credentials at all. It passed in CI for exactly that reason.

## 1.3.6 - 2026-08-17

Behaviour change, found by deploying to a real site and not being able to see the
result.

### Changed

- **`isPublic` / `public` now defaults to TRUE on dashboard creation** in both
  clients, where the raw `createDashboardV2` API defaults it to false.

  `access.owner` is set to the calling identity. With an API service-account
  token that is `serviceuser-<uuid>@mgmt-<n>.sentinelone.net`, not a person, so a
  private dashboard is readable through the API and **invisible in the console to
  the human operator at any scope**. That is indistinguishable from a failed
  deploy: the tool reports success, the object exists, and the user sees nothing.

  Verified live: the identical config at the identical site scope went from
  invisible to visible purely by recreating it with `public: true`, and every
  pre-existing dashboard at that site carried `public: true`.

  Pass `isPublic: false` / `public=False` deliberately for a dashboard that
  should stay private to the service account. `shareResource` to a scope does not
  flip `public`; the two are independent.

### Documented

- **Dashboard names reject punctuation, with only `Invalid name` as the error.**
  Probed one character class at a time against a live tenant:

  | Accepted | Rejected |
  |---|---|
  | letters, digits, space, `-`, `_`, `.`, `/` | `(` `)` `[` `]` `{` `}` `:` `,` `&` `'` `%` `#` |

  So `My Dashboard (prod)` fails with no indication of which character offended.
  Recorded in the tool description, both client docstrings,
  `sdl-api/references/config-file-graphql.md` and
  `sdl-dashboard/references/deployment.md`.

### Tests

115 JS (+1), 61 Python client (+2), 19 panel-safety. The two default-value
assertions were updated and paired with explicit-false cases, so an accidental
revert of the default fails the suite.

### Docker

Bundle image stays **1.3.2**; its npm pin moves to 1.3.6.

## 1.3.5 - 2026-08-17

Completes the scope work in 1.3.4. **Upgrade from 1.3.4 is recommended.**

### Fixed

- **Query methods ignored `scope`.** 1.3.4 added the `scope` argument to the
  config-file and dashboard operations but not to the query paths, even though
  log reads are filtered by the same `S1-Scope` header. A hunt or a
  panel-validation query run without the intended scope silently answered for
  the token default, which is the worst shape of this bug: a plausible number
  for the wrong boundary, with no error.

  Scope now threads through `lrqRun` (launch **and** poll, so the forward-tagged
  follow-ups stay on the same scope) and through all five Python query methods:
  `query`, `power_query`, `facet_query`, `numeric_query`, `timeseries_query`.
  Exposed on the `powerquery_run`, `powerquery_enumerate_sources` and
  `powerquery_schema_discover` tools.

  Found by using the shipped 1.3.4 client to discover schema at a site scope and
  getting `power_query() got an unexpected keyword argument 'scope'`.

- **`scopeHeaders` is now exported from `lib/sdl.js`** and imported by the LRQ
  path in `lib/s1.js`, rather than each surface resolving scope its own way. A
  second implementation would drift, and the validation rules (numeric ids,
  `null` suppresses the default) have to be identical on both.

### Tests

- 4 new JS cases: `v1Query` header presence and absence, malformed-scope
  rejection before any request, and a direct contract test on the exported
  `scopeHeaders`.
- 8 new Python cases covering all five query methods, unscoped omission,
  malformed-scope rejection, and `scope=None` suppression.
- Totals: 114 JS, 59 Python client, 19 panel-safety. No regressions.

### Docker

Bundle image stays **1.3.2**; its npm pin moves to 1.3.5.

## 1.3.4 - 2026-08-17

Adds site-level dashboard lifecycle. Two gaps closed: SDL GraphQL calls never
sent an `S1-Scope` header, and the dashboard operations the console itself uses
were not wrapped at all. **26 tools → 32.**

### Added

- **`S1-Scope` on every SDL GraphQL and V1-query call.** Optional `scope`
  argument on `configFiles`, `configFile`, `putConfigFile`, `deleteConfigFile`
  and `v1Query`, and on the four `sdl_*_file` tools. Falls back to a new
  `S1_SCOPE` credential; `scope: null` suppresses that default and sends no
  header. Format `"<accountId>"` or `"<accountId>:<siteId>"`, validated before
  the request so a typo cannot silently widen the read.
- **Six dashboard-lifecycle tools** on the `dashboardsV2` surface:
  `sdl_list_dashboards`, `sdl_get_dashboard`, `sdl_create_dashboard`,
  `sdl_share_dashboard`, `sdl_save_dashboard_layout`, `sdl_delete_dashboard`.
- **`sdl_create_dashboard`** takes the whole dashboard document as one `config`
  string, the path the console uses. It parses the JSON first, so the UI
  stub-append failure (`{graphs: []}{...}` → "Content is invalid json /
  Additional text after JSON object", leaving an empty dashboard behind) is
  reported as a caller error instead of filing a broken shell.
- **`sdl_share_dashboard`** wraps `shareResource`, the only SDL operation that
  takes an explicit scope target. This is how an account-scoped dashboard is
  pushed to a site without recreating it. Scope targets are validated up front,
  because the server accepts a malformed entry, shares nothing, and reports
  success.
- **`S1_SCOPE`** added to `getCreds()`. It was absent, so any credentials-file
  default would have been read and then dropped.

### Fixed

- **Scope-sensitive call sites now scope consistently.** Absence
  disambiguation re-lists at the scope of the failed lookup, the `/dashboards/`
  duplicate guard lists at the scope of the write, and delete verification
  re-reads at the scope of the delete. Mixing scopes across these steps reports
  a live site-scoped file as deleted, which is the same false-negative class
  1.3.3 fixed for error text.

### Corrected documentation

- `sdl-api/references/config-file-graphql.md` claimed the `s1-scope` header was
  "ignored, not rejected" on `/sdl/v2/graphql`. **That was wrong.** Measured on
  `<console>`, same token and query: `configFiles` returned 113 files at
  account scope and 4 at a site scope. Config listings and dashboard reads are
  scope-FILTERED, so a dropped header changes which objects appear to exist.
  `auth_and_limits.md` corrected to match.

### Dashboard skill

- **`site.id`, not `site.name`, is the scoping predicate.** For one site over
  24h, `site.id='<id>'` matched 60,410 events of which 510 carried the site id
  with a null `site.name`: `ActivityFeed` 172, `asset` 111, unattributed 99,
  `SentinelOne` 70, `Windows Event Logs` 48, `alert` 10. A `site.name` filter
  misses those alert and asset records. `site.id` is also the same value as
  the `S1-Scope` `siteId` and survives a site rename.
- **New scope doctrine in `sdl-dashboard/SKILL.md`:** deployment scope and query
  scope are separate decisions, and a site-deployed dashboard scopes its panels
  to that site unless the user explicitly asks for account-wide queries.
- **`panel_safety_check.py --site-id <id>`** adds rule **S01** (query panel with
  no, or wrong, `site.id` predicate on a site-targeted dashboard; opt out with
  `--allow-account-scope-queries`) and rule **S02** (`site.name` used as a
  scoping filter; never suppressed, the substitution is wrong at any scope).
- Recorded that the console's XDR selector injects
  `preFilter: "dataSource.category = 'security'"` into every panel query.

### Python client (`sdl-api/scripts/sdl_client.py`)

- Per-call `scope` on `config_files`, `config_file`, `put_config_file`,
  `delete_config_file`, with the same `_UNSET`-vs-`None` distinction.
- Six new methods mirroring the JS layer: `list_dashboards`, `get_dashboard`,
  `create_dashboard`, `share_dashboard`, `save_dashboard_layout`,
  `delete_dashboard`.
- `get_dashboard` treats both a null result and a GraphQL error as absence,
  disambiguated against the listing. Assuming only the null form is what broke
  every delete in 1.3.2; the confirming re-read threw on the success path.

### Tests

- 24 new cases in `tests/sdl-graphql.test.mjs`: header presence and absence,
  credentials fallback, `scope: null` suppression, malformed-scope rejection
  before any request, scope consistency across the guard / disambiguation /
  delete-verify paths, the six dashboard operations, stub-append rejection, and
  the `getDashboard` absence matrix.
- New `sdl-dashboard/tests/test_panel_safety_check.py`: 19 cases over S01 and
  S02 including the wrong-site case, the opt-out flag, exempt panel types, and
  a regression guard that existing rules still fire.
- Tool-count assertions updated 26 → 32 across the smoke, stdio, HTTP and
  origin-guard suites.

## 1.3.3 - 2026-08-07

Fixes a user-facing regression in 1.3.2 found by running the live MCP tools
against a tenant for the first time. **Upgrade from 1.3.2 is recommended.**

### Fixed

- **Every successful `sdl_delete_file` reported an error in 1.3.2.** The delete
  verification added in 1.3.2 re-reads the file to confirm removal, but the server
  reports absence as a GraphQL error rather than a null result, so the confirming
  read threw on exactly the success path. The delete itself always worked; only the
  reported outcome was wrong. Verified live: three deletes across `/dashboards/`,
  `/datatables/` and `/logParsers/` all removed their file and all three surfaced
  as errors.
- **`sdl_get_file` on a missing path returned a raw GraphQL error** instead of the
  actionable "this may be udoId-addressed, list it and retry" hint. The hint branch
  was unreachable because the library threw before returning.
- **Absence is now detected reliably on both address forms.** The error text differs:
  a missing name gives "Config file with name X not found.", a missing `udoId` gives
  the generic "Something went wrong. Please try again...", which is also what a
  version conflict returns. `configFile` normalises the explicit form and
  disambiguates the generic one against the file listing, so a deleted dashboard
  reads as absent while a genuine server error still propagates.
- **An out-of-range numeric `udoId` is no longer swallowed by the absence path.**
  Validation now runs before the lookup, so a caller bug surfaces as a caller bug.
- **A transport error is never read as "file absent".** Absence detection now requires a
  GraphQL-layer error, so a 404 page or WAF block whose body contains the words "not found"
  no longer satisfies it. Without this a delete could confirm itself against a file it
  never checked.
- **A failing listing during absence disambiguation keeps the original error** instead of
  replacing it with the listing failure.
- **The duplicate guard is no longer bypassed by case.** Its namespace test was
  case-sensitive while its name comparison was not, so `/Dashboards/AI Usage` skipped the
  guard entirely. Both now share one normaliser.
- **`v1Query` keeps its backoff.** Restricting status retry to idempotent methods removed it
  from this read-only POST, which schema discovery iterates once per data source.

### Python client (`sdl-api/scripts/sdl_client.py`)

Brought to parity with the JS client:

- Status retry is restricted to idempotent methods. The Python client was retrying POST
  mutations, which is the mechanism that duplicates a dashboard on a re-sent write.
- `Retry-After` is capped at 30s; an unbounded value parked the process.
- The duplicate guard fails closed on an empty listing.
- Absence detection, name normalisation and delete verification match the JS behaviour.

### Tests

- `tests/sdl-graphql.test.mjs`: 86 cases, adding the transport-error-is-not-absence case,
  listing-failure error preservation, the case-variant guard bypass, and `v1Query` retry.
- `sdl-api/tests/test_client.py`: new. 19 cases over a stubbed session, so the Python client
  is no longer invisible to CI. Runs in ~0.01s with no network.
- Live regression through the real MCP stdio protocol: handshake, 26 tools, and full
  create/read/update/stale-reject/delete/confirm-absent cycles for `/datatables/` and
  `/dashboards/`, plus the duplicate guard, the notFound hint, and `/automaticLookups`.

## 1.3.2 - 2026-08-07

Config-file operations move from the legacy REST endpoints to GraphQL. Tool count unchanged at
26, and all four tool names are unchanged, so no caller needs to change.

### Fixed

- **`sdl_list_files` no longer returns an incomplete listing.** The REST `/sdl/api/listFiles`
  endpoint omits every udoId-addressed dashboard. Measured live on `<console>`: REST returned
  1,914 paths against `configFiles`' 2,264, a 350-file gap consisting entirely of `/dashboards/`
  files that carry a `udoId`. REST `getFile` on any of them returns `success/noSuchFile`. The
  practical impact was a false negative: a dashboard that existed in the console was reported as
  not found. All four config-file tools now run on `POST /sdl/v2/graphql`.
- **`sdl_list_files` description no longer claims to return "all" files.** It did not, and the
  claim was load-bearing: an agent reading it had no reason to look further after an empty result.
- **`sdl_get_file` / `sdl_put_file` / `sdl_delete_file` can now address dashboards.** New `udoId`
  parameter. The console's Configuration Files grid displays a dashboard as
  `/dashboards/id/<udoId>/<name>`; that string is not a path, and reading it as one returns
  `no file exists at path`.

### Added

- **`lib/sdl.js`: `configFiles`, `configFile`, `putConfigFile`, `deleteConfigFile`** over
  `POST /sdl/v2/graphql`. GraphQL reports failure as HTTP 200 with an `errors` array, so the
  wrapper raises on that array rather than trusting the status code.
- **Duplicate guardrail on dashboard writes.** `addConfigFile(name:)` updates in place for a
  name-addressed file but creates a duplicate for a dashboard (both verified live). `sdl_put_file`
  now refuses a name-addressed write to an *existing* dashboard and names the `udoId`s already
  holding it, while still allowing the initial create, which has no `udoId` yet. The tenant this
  was found on already carries 256 surplus dashboard copies from this behaviour, including 152 of
  `/dashboards/AI Usage`.
- **`pathPrefix` filter on `sdl_list_files`**, so callers can scope to `/dashboards/` or
  `/logParsers/` without pulling the full listing into context.

### Notes

- `udoId` is assigned by namespace, verified live: only `/dashboards/` files get one. `/lookups/`,
  `/datatables/`, `/logParsers/` and `/automaticLookups` are name-addressed with `udoId` null.
- `expectedVersion` is enforced on both address forms. A stale value is rejected with
  "There are conflicting changes in the file." and the stored content is left untouched.
- A `deleteConfigFile` returning `null` with no `errors` array is success, not failure.
- The scoped SDL keys (`SDL_CONFIG_READ_KEY` and friends) are retired; the console API token
  covers every SDL operation.

## 1.2.4 - 2026-07-31

Hardening release from the 2026-07-31 code review. Tool count unchanged at 26.

### Fixed

- **Missing `Retry-After` header no longer sleeps 0ms before retrying.** `Number(null)` is 0, so `lib/s1.js`, `lib/hec.js`, and `lib/uam-ingest.js` treated an absent header as "wait 0ms" and hammered the backend. All three now use the validated pattern from `lib/sdl.js`: honor the header only when present and parseable as a finite number of seconds (capped at 30s), otherwise fall back to the exponential delay. Numeric headers behave exactly as before.
- **`uam_set_status` no longer reports silent success.** The `alertTriggerActions` mutation selected only `__typename`, so a skipped or failed action still returned as if it worked (observed live: status unchanged after a "successful" call). The selection now mirrors the full `actions { success failure skip }` shape and the client throws when the backend reports a failure entry, skips the action without a success, or returns an empty actions list (nothing applied, e.g. the filter matched no alert). `uam_add_note` was audited for the same pattern; it already verifies via the returned note list.
- **LRQ polling tolerates transient poll errors.** A single 429/5xx poll response used to throw and cancel the running query. Transient statuses now keep polling (interval doubles up to 5s) until the existing 5-minute deadline; other 4xx responses remain fatal.
- **`hasSdlCreds()` recognizes read-only key deployments.** It required `SDL_CONFIG_WRITE_KEY` or the console token; tenants configured with only `SDL_LOG_READ_KEY` / `SDL_CONFIG_READ_KEY` were reported as unconfigured. All chain keys now count.
- **HTTP transport: oversized bodies get their 413.** The request was destroyed before the response was written, so clients saw a connection reset instead of the 413 JSON error. The server now stops reading, sends the 413, then drops the connection after the response is flushed.
- **HTTP transport exits nonzero on any listen-time server error** (EACCES, EADDRNOTAVAIL, ...), not only EADDRINUSE, so systemd/Docker restart policies see the failure.
- **`powerquery_schema_discover` escapes backslashes before quotes** in the data-source name; quote-only escaping let a trailing backslash re-open the V1 filter string.
- **`s1_api_get` honors an inline `?isLegacy=` already present in the path** instead of appending a conflicting `isLegacy=false` query param, matching `_maybe_inject_islegacy` in the Python twin.
- **SDL `config_read` key chain reordered to least-privilege first** (config_read, config_write, console JWT), matching the Python `SDLClient` the header claims to mirror.

### Changed

- **Removed dead exports `purpleAiQuery` and `purpleAiInvestigate`** from `lib/s1.js`; their MCP tools were removed 2026-05-03 (browser-session teamToken requirement) and nothing referenced the library functions. Corrected stale doc text that pointed at a nonexistent `uam_set_analyst_verdict` tool: the analyst verdict is set via a raw `alertTriggerActions` mutation with the `analystVerdictUpdate` action through `s1_api_post`.
- **Deploy docs: credentials.json changes require `systemctl restart`.** SIGHUP reload only re-reads bearer tokens; the installer output and systemd unit comment said reload was enough. `deploy/install.sh` also sets `umask 077` so token/credential files are never world-readable at creation (the explicit `chmod 600` lines remain).
- **Claude Desktop bridge hardening:** 120s fetch timeout (`AbortSignal.timeout`), notification responses are drained so keep-alive sockets are released, and the URL constant no longer shadows the global `URL` constructor.
- **Docker entrypoint passes extra args through** to the selected server binary (e.g. `s1-secops-mcp --transport http`); no-args behavior is unchanged.
- **`const status = response.error ? 200 : 200`** simplified; JSON-RPC errors still return HTTP 200 with an error envelope.

### Tests

- New `tests/regressions-2026-07-31.test.mjs` (mocked fetch, no network): missing `Retry-After` uses the exponential delay, `uamSetStatus` throws on failure/skip results, inline `?isLegacy=` is honored. Both regression suites are now part of `npm test`.
- Transport and smoke tests read the expected version from `package.json` instead of a hardcoded string.

## 1.2.3 - 2026-07-29

Correctness release from the 2026-07-29 defect review. Fixes two bugs that produced plausible-but-wrong query results, hardens the SDL auth chain and HTTP retry paths, corrects the HEC `/event` content type, and adds a regression suite. Tool count unchanged at 26. (The Docker bundle image moved to 1.2.4 pinning `S1_MCP_VERSION=1.2.3`; the image tag stays ahead of the npm tag as it has since the split.)

### Fixed

- **`powerquery_run` no longer collapses a caller-supplied time window.** The old code overwrote BOTH `startTime` and `endTime` with the last-`hours` default whenever either was missing, so a startTime-only call silently ran over the last 24 hours. Each bound now defaults independently. Live A/B: a startTime-only 7.4-day query returned 73,755 events on the fixed server vs 12,911 (the 24h control) on the old one.
- **`powerquery_run` now reports `matchCount`.** It was read from the top level of the LRQ response and came back `null` on every call; it lives inside the `data` block on current engines.
- **SDL auth chain falls through on 401/403.** `lib/sdl.js` treated an auth failure on the first configured key as fatal even when a later key (e.g. the console JWT) would work. It now advances through the chain and raises only when exhausted.
- **HEC `/event` ingestion uses `application/json`,** so per-event `time` backdating is honored instead of the envelope being indexed as opaque text at receive time.

### Changed

- **Write requests no longer auto-retry on 5xx.** Retry is restricted to idempotent methods (GET/HEAD); read-only POSTs (GraphQL queries, Purple AI launches) opt back in via `allowRetry`. HEC raw ingest no longer retries 5xx (no idempotency key); UAM ingest still retries because `metadata.uid` dedupes.
- **`Retry-After` parsing hardened:** an HTTP-date value no longer collapses to `sleep(NaN)`; waits are validated and capped at 30s.
- **`uam_add_note` returns the correct note** (matches by text, tiebreaks on newest `createdAt`) instead of assuming newest-last ordering.
- **`uam_post_alert` schema help corrected** to require `class_uid 99602001` (the S1 Security Alert extension class); the stitcher does not process generic OCSF `2002`.
- **`ha_export_workflow` no longer implies it returns the archive** (metadata only).
- **`powerquery_schema_discover` escapes single quotes** in the data-source name before building the V1 filter.

### Tests

- New `tests/regressions-2026-07-29.test.mjs` (mocked fetch, no network): independent time-bound defaults, `matchCount` extraction, SDL 401/403 fall-through, HEC per-endpoint content type, write-vs-read retry semantics.

## 1.2.2 - 2026-06-13

### Changed

- **Renamed `ha_archive_workflow` to `ha_delete_workflow`.** The old tool hit `POST /hyper-automate/api/v1/workflows/archive`, which returns HTTP 500 on this tenant. The replacement uses the validated `DELETE /hyper-automate/api/v1/workflows/{id}` endpoint (a soft, recoverable delete equivalent to clicking Delete in the Hyperautomation UI). Scope the call with `accountIds` or `siteIds`; a 404 "Object not found" means the id is not under that scope or is already deleted. Updated `README.md`, the tools-table regenerator, and the smoke test in lockstep.
- **`powerquery_run` description now documents the `datasource` and `savelookup` capabilities** (querying SentinelOne-managed inventory such as assets/alerts/vulnerabilities/misconfigurations, and persisting a result as a reusable lookup table), pointing at the new `powerquery/references/datasource-command.md`.

### Notes

- Tool count unchanged at 26 (the Hyperautomation tool was renamed, not added or removed).
- `SERVER_INFO.version` bumped in lockstep with `package.json` (the drift that forced the 1.2.0 -> 1.2.1 re-release).

## 1.2.1 - 2026-06-11

Supersedes 1.2.0, which was deprecated on npm. The 1.2.0 build shipped with a stale internal `SERVER_INFO.version` of `1.1.0` despite a `1.2.0` package version, so the server announced the wrong version on `initialize`. 1.2.1 is identical in features and corrects the reported runtime version. The content below is unchanged from the 1.2.0 work.

### Added

- **`hec_ingest` tool**: raw-log/event ingestion into the Singularity Data Lake via the HEC (HTTP Event Collector) endpoint (`/services/collector/raw` and `/services/collector/event`). Supports `parser` (-> `?sourcetype=`), custom `fields` (query params), **required** `scope` (S1-Scope header), gzip compression, and `isParsed` (-> `?isParsed=true`, indexes already-structured JSON with no SDL parser). Replaces the removed `sdl_upload_logs`. Validated live across the full HEC matrix (both endpoints, gzip on/off, parser field extraction, multi-line, batched, reserved-field handling, scope enforcement, isParsed). Grounded in the S-26.1 HEC docs (p.4723-4726).

### Removed

- **`sdl_upload_logs` tool** plus the underlying SDL `uploadLogs`/`addEvents` library functions and `SDL_LOG_WRITE_KEY` plumbing. SDL raw-log ingestion moves to the HEC path (`hec_ingest`). The `sdl-api` skill is now query + configuration only; the `sdl-log-parser` validation loop uses HEC ingest.

### Changed

- Tool count unchanged at 26 (removed `sdl_upload_logs`, added `hec_ingest`).
- Skill docs corrected: scheduled detection rules bind the Target Asset via `entityMappings` ("Entity column mapping"); the full scheduled-rule option set (UI <-> API) is catalogued in `powerquery/references/detection-rules.md`.

## 1.1.0 - 2026-05-28 (rebuilt 2026-05-31)

### Fixed (rebuild)

- **`s1_api_get` now auto-injects `isLegacy=false` for `/cloud-detection/rules` listings.** Without `isLegacy=false` the S1 API returns legacy rules only, so `queryType="scheduled"` PowerQuery rules are not in the response. The handler now adds the parameter when the caller leaves it out, and the tool description states the requirement. This eliminates the "I see zero scheduled detections" failure mode that was producing wrong verdicts when listing Custom Detection rules. Same `1.1.0` version per the rebuild request.

### Added

- **Streamable HTTP transport.** New `--transport http` mode (default stays `stdio`). Single-endpoint POST `/mcp` per the MCP 2024-11-05 spec, plus `/healthz` for load balancer probes. Implementation is pure `node:http`, no new dependencies.
- **Per-user bearer token auth.** New `MCP_BEARER_TOKENS_FILE` env var pointing at a `{ "<name>": "<token>" }` JSON file gives each team member a stable name in audit logs and supports rotation. SIGHUP reloads tokens without dropping connections. `MCP_BEARER_TOKENS` env var (comma-separated raw tokens) is a fallback for small or quick-test setups.
- **Audit logging.** Every authenticated HTTP request emits `[audit] <ts> | <name> | <method> | <param-summary> | <status>` to stderr; systemd captures it via journald.
- **`S1_CREDS_FILE` credential resolver.** Highest-priority explicit path for credentials, useful for VM deployments and secret-store integrations (Vault, Doppler, 1Password Connect, sealed-secrets).
- **Deploy artifacts** under `deploy/`:
  - `install.sh`: one-shot installer for Mac and Linux. `--user` mode for individuals, `--server` mode for Linux VMs (creates `mcp` system user, generates an initial bearer token, installs systemd unit, starts the service).
  - `systemd/s1-secops-mcp.service`: hardened unit with `NoNewPrivileges`, `ProtectSystem=strict`, `MemoryDenyWriteExecute`, SIGHUP-as-reload.
  - `caddy/Caddyfile.example`: TLS reverse proxy template with bearer header gate and streaming-friendly flush.
  - `README.md`: full topology guide (single-user local, single-user HTTP, team VM-hosted) with day-2 operations.
- **Test suite.** Three new files under `tests/`, runnable via `npm test`:
  - `smoke.test.mjs`: source-of-truth tool inventory (26 tools by name).
  - `stdio-transport.test.mjs`: JSON-RPC round trip via spawned stdio process.
  - `http-transport.test.mjs`: HTTP transport end-to-end, bearer auth happy/sad paths.
- **README auto-regenerator** at `scripts/regen-readme-tools-table.mjs`. `npm run regen:readme` keeps the README table in sync with `ALL_TOOLS`. `npm run regen:readme -- --check` fails when stale (suitable for CI).

### Fixed

- **README tool table.** Previous count was 19; actual is 26. Auto-generated now.
- **Header comment in `index.js`.** Previously said 21; updated to 26.
- **`purple_ai_query`** removed from the documentation. The tool itself was removed 2026-05-03 because the underlying API requires a browser-session `teamToken` that service-account API tokens never obtain. The README, `index.js`, and `docs/mcp-tools.md` no longer reference it.
- **`uam_set_status` documentation.** Doc previously said valid status values include `CLOSED`. The source enum is `NEW`, `IN_PROGRESS`, `RESOLVED`; doc now matches.

### Changed

- **Refactored** dispatch out of `index.js` into `lib/server-core.js` so both transports use one code path. `lib/stdio-transport.js` is the extracted stdio loop; `lib/http-transport.js` is new.
- **package.json**:
  - `version` 1.0.0 → 1.1.0
  - new scripts: `start:http`, `test`, `regen:readme`
  - new files included in the npm tarball: `deploy/`, `scripts/`, `CHANGELOG.md`

### Compatibility

- Default invocation is unchanged: `npx -y @pmoses-s1/s1-secops-mcp` still produces a stdio MCP server with identical behaviour to 1.0.0.
- Existing `claude_desktop_config.json` and `.mcp.json` configs work without modification.
- The 26 tools, 2 resources, and 2 prompts are unchanged from the late-1.0.0 line; only the documentation now matches reality.

## 1.0.0 - 2026-05-07

Initial public release.

- 19 tools across PowerQuery, S1 Mgmt REST, UAM, SDL API, Hyperautomation.
- stdio transport only.
- Credentials via env vars or auto-discovered `credentials.json`.
