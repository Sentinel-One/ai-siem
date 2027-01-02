# Changelog

All notable changes to the AI-SIEM repository will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added - s1-secops-mcp 1.7.11 and s1-secops-skills plugin 1.4.19: sign-in and access by group, ChatGPT, Grok and Google Gemini, alert indicators, and log collection with the agent

- Brings s1-secops-skills from MCP 1.7.8 and plugin 1.4.17 to MCP 1.7.11 and plugin 1.4.19.
- One image, `sentinelone/secops-mcps:1.7.11` for linux/amd64 and linux/arm64.
- The shared service signs people in with Okta as well as Microsoft Entra ID or an access key. One group can read and another can also make changes: see [identity-providers.md](plugins/s1-secops-skills/docs/identity-providers.md).
- The AWS, Azure and Google Cloud kits set up Okta with `--auth okta`, and limit writes to an Entra ID role with `--entra-write-roles`.
- The audit trail records the caller's Okta or Entra ID user id, including people refused at sign-in, and comes with a ready-made dashboard: see [audit-trail.md](plugins/s1-secops-skills/docs/audit-trail.md).
- `uam_get_alert` returns the indicators behind an alert, and says when the alert marks one of them as its trigger.
- The skills set up log collection through the SentinelOne agent on Windows, Linux, macOS and containers: they create the rule, attach a parser and check that events arrive.
- Automatic alert action rules can be created, changed and removed, with a daily limit on how many endpoints or file hashes a rule can act on.
- Hunts for the AI agent activity that the SentinelOne agent records, the Kubernetes API server audit log, the AI Hulud worm, the ARTEX SerDia updater attack and the BountyForge framework, and spot checks that look for one threat across every log source: see [threat-hunter.md](plugins/s1-secops-skills/docs/threat-hunter.md).
- The First Seen rule guide and linter cover how tracked fields combine, what resets the baseline, and command lines in the filter.
- A skills package and guides for Google Gemini: see [gemini.md](plugins/s1-secops-skills/docs/gemini.md) and [gemini-user-guide.md](plugins/s1-secops-skills/docs/gemini-user-guide.md).
- ChatGPT, Codex and Grok: the installer sets up Codex and Grok Build with `--codex` and `--grok`, and a skills package covers ChatGPT on the web. Guides: [chatgpt.md](plugins/s1-secops-skills/docs/chatgpt.md), [chatgpt-user-guide.md](plugins/s1-secops-skills/docs/chatgpt-user-guide.md), [grok.md](plugins/s1-secops-skills/docs/grok.md) and [grok-user-guide.md](plugins/s1-secops-skills/docs/grok-user-guide.md).
- Step-by-step sign-in guides with screenshots for Claude, Claude Code, VS Code, GitHub Copilot CLI, Copilot Studio, AWS Quick, Gemini and Gemini CLI, and [prompts that check an install](plugins/s1-secops-skills/docs/validation-prompts.md) in any client.
- Server 1.7.11 supports the version of the MCP standard that ChatGPT uses, so each ChatGPT tool call is one message. It also tells people in no allowed group to ask the administrator for access.
- ChatGPT package: one ZIP to upload as a plugin, one for an admin to publish to a workspace.
- `studio-tunnel` passes the public address to the server on new and existing Copilot Studio tunnels.
- The shared service answers malformed requests with an error and keeps running. Upgrade any server that others can reach.
- Hyperautomation workflows are laid out the way the console draws them, and the threat response template acts on external destination addresses.
- Release notes: [1.7.9](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.7.9.md), [1.7.10](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.7.10.md), [1.7.11](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.7.11.md).

### Fixed - community detection: Windows Attrib Setting System and Hidden Attributes on a User-Writable Path (DarkComet-Style)

- `detections/community/win_attrib_system_hidden_on_user_writable_path-latest/`: the listed folders, such as `C:\Windows\Temp`, now match as targets themselves, quoted or not, and so do paths with forward slashes. The `desktop.ini` filter only leaves out a target with exactly that name, so `desktop.ini.exe` matches. Relative targets are described under what is not covered. The testing note describes the maintainer's lab run.

### Fixed - community detection: Windows PowerShell Started Hidden With Its Script Read From Standard Input

- `detections/community/win_powershell_hidden_window_script_from_stdin-latest/`: a lone `-` without `-Command`, a quoted `"-"`, `-File -` with arguments, switches written with Unicode dashes or two dashes, and shortened or numeric values for a hidden window now match. `-Command - foo` no longer matches, because PowerShell refuses other arguments after `-Command -`. `-wd` and `-wo`, which set the working directory, no longer count as the window style. PowerShell with no `-` on its command line is named as not covered. The testing note describes the maintainer's lab run.

### Fixed - community detection: Windows AsyncRAT-Style Logon Scheduled Task to a User Folder or Temp Batch Relaunch

- `detections/community/win_asyncrat_style_logon_task_or_temp_batch_relaunch-latest/`: quoted options and values (`/sc "onlogon"`) and a colon before the value (`/sc:onlogon`) now match. The en dash, em dash and horizontal bar before `create` are gone, because `schtasks` refuses them. The description names more of what is not covered, and the testing note describes the maintainer's lab run.

### Added - community detection: Windows Attrib Setting System and Hidden Attributes on a User-Writable Path (DarkComet-Style)

- `detections/community/win_attrib_system_hidden_on_user_writable_path-latest/`: STAR rule for SentinelOne EDR process events (T1564.001, T1059.003). Converted from a Sigma rule that is tested against recorded attack and benign data.

### Added - community detection: Windows PowerShell Started Hidden With Its Script Read From Standard Input

- `detections/community/win_powershell_hidden_window_script_from_stdin-latest/`: STAR rule for SentinelOne EDR process events (T1059.001, T1564.003). Converted from a Sigma rule that is tested against recorded attack and benign data.

### Added - community detection: Windows AsyncRAT-Style Logon Scheduled Task to a User Folder or Temp Batch Relaunch

- `detections/community/win_asyncrat_style_logon_task_or_temp_batch_relaunch-latest/`: STAR rule for SentinelOne EDR process events (T1053.005, T1059.003). Converted from a Sigma rule that is tested against recorded attack and benign data.

### Fixed - community detection: Linux VMware ESXi Version Check Through a Shell (Akira-Style Host Discovery)

- `detections/community/linux_shell_vmware_esxi_version_check-latest/`: the shell branch also finds `vmware -v` inside `$(...)`, backticks or quotes, next to a pipe, `&&` or a redirect, and with more than one space. VMware Workstation is named as a false positive.

### Fixed - community detection: SELinux Context Change or Relabel Applied to a File in a Temporary Directory

- `detections/community/linux_selinux_context_change_on_temp_path-latest/`: text only, the query is unchanged. The description no longer says that the Rekoobe report shows these commands, and names relative paths and BusyBox applets as not covered. ATT&CK is now T1222.002 and T1685 (the successor of T1562.001).

### Added - s1-secops-mcp 1.7.8 and s1-secops-skills plugin 1.4.17: one image for local and remote clients, checks before a save, GitHub Copilot and AWS Quick

- Brings s1-secops-skills from MCP 1.7.3 and plugin 1.4.13 to MCP 1.7.8 and plugin 1.4.17, rolling up releases 1.7.4 to 1.7.8.
- One image, `sentinelone/secops-mcps:1.7.8` for linux/amd64 and linux/arm64: it runs on a desktop by default and as a shared service with `serve`, for assistants that connect over the network such as Microsoft Copilot Studio and VS Code. Both list the same 81 tools.
- The shared service signs callers in with an access key or Microsoft Entra ID, is read-only until write is turned on for the callers you name, and records every request in a tamper-evident audit trail in the Data Lake.
- A disconnect or a shutdown cancels the task in progress and cleans up after it. Helper scripts read only the skills, one caller cannot hold every script slot, and stored secrets are never sent back in a result.
- Kits to run it on AWS, Azure or Google Cloud, installers for macOS, Linux and Windows, and a reverse proxy guide.
- The Google Cloud kit redeploys under the same name after a teardown. The Windows installer works from deep folders and directly under a drive root, and a failed download leaves no temporary folder behind.
- Detection rules, dashboards and parsers are checked before they are saved, and anything that would not work comes back with the fix. New tools check a query or parser, test a dashboard, and prove a detection raises a real alert.
- The skills install into GitHub Copilot, VS Code and AWS Quick as well as Claude: see [clients.md](plugins/s1-secops-skills/docs/clients.md).
- Release notes: [1.7.4](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.7.4.md), [1.7.5](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.7.5.md), [1.7.6](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.7.6.md), [1.7.7](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.7.7.md), [1.7.8](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.7.8.md).

### Added - community detection: SELinux Context Change or Relabel Applied to a File in a Temporary Directory

- `detections/community/linux_selinux_context_change_on_temp_path-latest/`: STAR rule for SentinelOne EDR process events (T1222.002, T1562.001). Converted from a Sigma rule that is tested against recorded attack and benign data.

### Added - community detection: Linux VMware ESXi Version Check Through a Shell (Akira-Style Host Discovery)

- `detections/community/linux_shell_vmware_esxi_version_check-latest/`: STAR rule for SentinelOne EDR process events (T1082). Converted from a Sigma rule that is tested against recorded attack and benign data.

### Added - grades and a Suricata flow sample for the Zeek and Suricata OCSF transforms

- pipelines/community/transform_ocsf: `grade` blocks for `zeek_conn`, `zeek_dns` and `suricata_eve` (in `<transform>.json` and `metadata.yaml`), from the Purple-Pipeline-Parser-Eater harness (no parser config; Orion review not run), and their rows in `GRADES.md`. `suricata_eve/sample_flow.json` adds a flow event next to the alert in `sample.json`.

### Fixed - Corelight conn parser: VLAN tags

- parsers/sentinelone/marketplace-corelight-conn-latest: the outer VLAN tag (`vlan`) now goes to both `src_endpoint.vlan_uid` and `dst_endpoint.vlan_uid`, since it describes the link rather than one endpoint. This matches the `zeek_conn` transform in `pipelines/community/transform_ocsf/`. `inner_vlan` (the inner Q-in-Q tag) moves to `unmapped.inner_vlan`; it was mapped to `src_endpoint.vlan_uid`.

### Added - community OCSF transforms for Zeek and Suricata

- pipelines/community/transform_ocsf: `zeek_conn` (Network Activity 4001), `zeek_dns` (DNS Activity 4003) and `suricata_eve` (alert to Detection Finding 2004, flow to Network Activity 4001) Lua serializers, OCSF 1.3.0.

### Fixed - community detection: Competing Cryptominer Purge on Linux

- `detections/community/linux_competing_cryptominer_purge-latest/`: also matches a BusyBox `killall` applet (`busybox` image with a `killall ...` command line). The testing note says this came after the lab tenant test.

### Added - community detection: Windows XMRig-Style Miner Execution

- `detections/community/win_xmrig_style_miner_execution-latest/`: STAR rule for SentinelOne EDR process events (T1496.001). Converted from a Sigma rule that is tested against recorded attack and benign data.

### Added - community detection: Linux XMRig-Style Miner Execution

- `detections/community/linux_xmrig_style_miner_execution-latest/`: STAR rule for SentinelOne EDR process events (T1496.001). Converted from a Sigma rule that is tested against recorded attack and benign data.

### Added - community detection: Python Running an Extensionless Hidden Script From a Home Directory

- `detections/community/linux_python_hidden_extensionless_script-latest/`: STAR rule for SentinelOne EDR process events (T1059.006). Converted from a Sigma rule that is tested against recorded attack and benign data.

### Added - community detection: Competing Cryptominer Purge on Linux

- `detections/community/linux_competing_cryptominer_purge-latest/`: STAR rule for SentinelOne EDR process events (T1496.001, T1489). Converted from a Sigma rule that is tested against recorded attack and benign data.

### Fixed - Corelight conn parser: responder MAC field name

- parsers/sentinelone/marketplace-corelight-conn-latest: `resp_l2_addr` now maps to `dst_endpoint.mac` (was misspelled `dst_endpiont.mac`).

### Added - s1-secops-mcp 1.7.3 and s1-secops-skills plugin 1.4.13: detection-lab skill, sharper PowerQuery lint

- detection-lab (new skill, by Maxie Chubb, Kolin Giuliano and Prithvi Moses): builds one custom detection from the tenant's real fields, proves it fires with a real UAM alert on a test scope, places and tunes it on evidence, and brings in detections.ai detections, hunt packages and indicators, with IOC store pushes proven by a canary match. Guides: [Detection lab](plugins/s1-secops-skills/docs/detection-lab.md) and [detections.ai to SentinelOne](plugins/s1-secops-skills/docs/detections-ai.md).
- powerquery and s1-secops-mcp: lint refuses a quoted field name inside `any()` or `all()` and no longer warns about escaped quotes, comment text, Windows variables such as `%TEMP%` or literal `%` text.
- threat-hunter: LLMjacking and model-server behaviour hunts.
- Docs: Mermaid diagrams across the guides, ten skills listed throughout.
- Image: base unchanged; no critical, high or medium finding in Docker Scout.
- Release notes: [s1-secops-skills 1.7.3](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.7.3.md).

### Added - s1-secops-mcp 1.7.2 and s1-secops-skills plugin 1.4.13: PowerQuery lint tested on more than 4,000 PowerQueries, SentinelOne MDR cases and alerts, writes sent once

- s1-secops-mcp: `powerquery_run` lints every PQ query before sending it. A query that would be rejected, or that would return rows that do not answer the question, is refused with the rule and the fix; warnings come back in `lint.findings`; `skipLint: true` sends the query as written. The linter runs in linear time, so very long queries are checked in well under a second.
- powerquery: `scripts/pq_lint.py` runs the same rules offline for hunts, Custom Detection rule bodies and dashboard panels, and the query workflow, the dashboard checker and the evals use it. Tested on more than 4,000 PowerQueries written for real hunts, detections and dashboards; each rule is measured on a live tenant and has a regression case.
- s1-secops-mcp: SentinelOne MDR cases are marked `mdr: true` and recognised by their assignee or GLOBAL case level. The case tools, and `uam_set_status`, `uam_set_verdict` and `uam_assign_alert` for alerts in an MDR case, leave them to MDR unless the user confirms with `allowMdrCase: true`.
- s1-secops-mcp: a write interrupted by a network error is sent again only if it never reached the server; `uam_list_alerts` refuses a time window it cannot honour; a sliced `powerquery_run` refuses `| sort` after `| limit`.
- s1-secops-mcp: a `|` inside a `//` comment stays in the comment when the metering or site filter is added; `sdl_datatable_get_content` reads CSV-uploaded tables like row-created ones, including empty tables.
- soc-investigator, hyperautomation, mgmt-console-api, sdl-api, powerquery, sdl-solutions: working alongside MDR, correlation and First Seen rule behaviour measured on a live tenant, what a Windows Remote Shell session looks like, platform detection rules, Data Lake table content formats, and the scheduled-rule limit.
- Image: base unchanged; no critical, high or medium finding in Docker Scout, and no fixable finding at any severity.
- Release notes: [s1-secops-skills 1.7.2](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.7.2.md).

### Added - s1-secops-mcp 1.7.0 and s1-secops-skills plugin 1.4.12: scope guard, lifecycle tests, API reference additions

- s1-secops-mcp: scope guard. On a token that reaches more than one account, a query, alert listing, inventory call or other guarded tool names the account or site it is for; an unscoped call is refused with `scope_required` (listing the reachable accounts) or `tenant_wide_blocked` above `S1_MAX_TENANT_ACCOUNTS`. `scope: "all"` asks for every account explicitly, `S1_SCOPE` sets a default, and results report what ran in `scopeApplied`. Account- and site-level tokens are unchanged. Guide: [scope](plugins/s1-secops-skills/docs/scope.md).
- s1-secops-mcp: the `s1_api_*` tools send `Authorization: Bearer` on `/web/api/v2.1/saved-filters/` (saved table filters); saving a Graph Explorer query counts as a write in read-only mode; `ha_get_workflow` returns an error when a workflow is not found.
- Skills: `pq.py`, `lrq_sliced.py`, `inspect_source.py` and the SDL client apply the same scope rules; CLAUDE.md and every skill start with a token scope step and ask which account or site to use on a multi-account token.
- mgmt-console-api: the bundled specification adds the saved table filter and Hyperautomation connection routes, the scope field on saved endpoint filters and the Tag Manager type value (843 operations); new reversible lifecycle tests for threat triage, blocklist, asset tags and dynamic tag rules, groups, saved filters, Hyperautomation connections and runs, platform detection rules and RemoteOps scripts.
- hyperautomation: editing a connection (`PATCH`) and deleting one.
- Image: base unchanged; no critical, high or medium finding, and no fixable finding at any severity.
- Release notes: [s1-secops-skills 1.7.0](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.7.0.md).

### Added - s1-secops-mcp 1.6.9 and s1-secops-skills plugin 1.4.12: Case Management, Data Lake tables, S-26.4.2 API references

- s1-secops-mcp: Case Management end to end. New `case_files` (upload, list, download, update and delete evidence files), `case_watchers` and `case_assets` tools; `case_create` opens an empty case or an account-level case that holds alerts from several sites; tasks, notes, mentions and the collaboration space (edit, delete, pin, reactions, threads, search); `case_for_alert` looks up the cases of up to 100 alerts at once.
- s1-secops-mcp: eight `sdl_datatable_*` tools list, read, create, replace, update and delete Data Lake tables from rows or a CSV or JSON file; PowerQuery reads them with `| dataset` and `| lookup`.
- s1-secops-mcp: the `s1_api_*` tools accept `/sdl/v2/api/` paths, and `dac_export` takes the console's export filters. Read-only mode runs the read actions of `case_files`, `case_watchers` and `case_post_message` and refuses the rest. Files read for upload are refused in application data folders.
- mgmt-console-api: references rebuilt from the S-26.4.2 specification (834 operations in 120 tags), `describe_endpoint.py`, and a fuller Case Management reference.
- soc-investigator: reads a case's pinned messages and files before the verdict, handles account-level cases across sites, and opens the report with a Case block.
- hyperautomation: a workflow can trigger when a case is created.
- sdl-solutions: Case Management onboarding offers account-level cases and a default assignee.
- threat-hunter: CVE ranking can run through the SentinelOne hosted MCP server.
- Docs: the plugin README leads with what it does and the value, with the quick start and disclaimers up front; example prompts and the solution index have their own pages.
- Image: base unchanged; no critical or high finding, and no fixable finding at any severity.
- Release notes: [s1-secops-skills 1.6.9](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.6.9.md).

### Fixed - s1-secops-mcp 1.6.8 and s1-secops-skills plugin 1.4.11: PowerQuery retries, Threat Hunter user field

- s1-secops-mcp: `powerquery_run` retries a launch 500 that names backend throttling and an empty launch 403 once; a plain 500 is still returned at once. A query that expires while polled is relaunched up to four times with backoff.
- threat-hunter: the registry counts the distinct values of each user, host and IP field per source. A field with one value, or far fewer values than another field for the same role, is not a hunt's grouping key; the user role gains fallback paths (`actor.user.uid`, `unmapped.userIdentity.arn`) used only when every primary field is collapsed.
- CLAUDE.md: a launch 500 that reads `Throughput exceeds the current capacity` is throttling, retried like a 429; check an identity field's distinct count across a source before reading a cross-hunt overlap as a chain.
- Image: base unchanged; no fixable finding at any severity.
- Release notes: [s1-secops-skills 1.6.8](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.6.8.md).

### Added - s1-secops-mcp 1.6.7 and s1-secops-skills plugin 1.4.11: Threat Hunter skill

- threat-hunter (new skill): alert-free hunting across every connected source and ATT&CK tactic. 402 role-based hunts compiled against each source's real fields, a baseline pass, targeted hunts and 83 DFIR queries, run state with baselines and suppressions, per-tenant tuning and private hunt packs. Scoring lowers hits from hunts that fire on many entities and raises hosts with a KEV or critical CVE. Threat-led hunting ranks the tenant's open vulnerability findings (KEV, exploited in the wild, EPSS, exploit maturity, risk score) and hunts the affected assets. Reports through the incident post-mortem engine as report type `hunt`. Guide: [skills](plugins/s1-secops-skills/docs/skills.md#threat-hunter).
- threat-hunter: 272 hunts for AI agent attack frameworks such as ARTEX, 215 over 82 named frameworks and 57 for attacking-agent behaviour, plus the frameworks' published indicators for the IOC sweep; adapted from agentic-attack-detections (MIT). New roles `user_agent` and `error_code`; the `url` role also reads URL path and query string fields.
- query execution (threat-hunter, `lrq_sliced.py`, `pq.py`): transient failures retry with backoff before a split; a 400 fails at once and a launch 500 with no detail is retried once.
- threat-hunter: indicator sweeps from outside intel (detections.ai optional, VirusTotal and Shodan enrichment), one-day query slices for any window over two days (windows over 15 days run in parts and recombine exactly), automatic re-splitting of queries that time out, hit a 429 or 5xx, or are dropped by the server, and a completeness check so every run reaches its report.
- threat-hunter: an error that is neither a timeout nor a request error is split and rerun once, then reported; a second run on the same case stops instead of overwriting the first.
- threat-hunter: short windows split and heal, `resplit --slices 1` for busy tenants, partial results counted and disclosed in the report, query and signal budgets shared across targets and hunts, a one-day registry probe with sibling fields and per-type discriminator values, typed IOC lines and control batches, and `--inline` plans for an MCP with no shared output folder.
- s1-secops-mcp: `s1_api_post` accepts `outputFile` and `overwrite`; the response goes to disk and the tool returns a summary (total count, paging cursor, rows on the page, bytes, SHA-256).
- mgmt-console-api: a reference for the vulnerability and misconfiguration findings GraphQL.
- sdl-solutions: report type `hunt` in the incident post-mortem report.
- soc-investigator, powerquery, sdl-dashboard: pointers to Threat Hunter and the findings GraphQL.
- Image: base unchanged (the current distroless Node 24 build); no fixable finding at any severity.
- Release notes: [s1-secops-skills 1.6.7](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.6.7.md).

### Added - s1-secops-mcp 1.6.6 and s1-secops-skills plugin 1.4.11: incident post-mortem report, named User-Agent, launcher exit

- sdl-solutions: the incident post-mortem report (solution 16). A customer-owned, offline HTML report (plus Markdown) built read-only from the console and the Data Lake, in three shapes (intrusion, single alert, non-endpoint), with secrets masked at ingest and every executed query in an annex. Guide: [incident post-mortem report](plugins/s1-secops-skills/docs/solutions/incident-postmortem.md).
- s1-secops-mcp: every request (console, SDL, HEC, VirusTotal, Shodan) carries `User-Agent: s1-secops-mcp/1.6.6`, and Purple AI requests carry the same string. The skills' Python clients send `User-Agent: s1-secops-skills/1.4.11`.
- Launcher (macOS, Linux): exits as soon as the container exits, so the client sees the server disconnect and can reconnect it; a signal during startup leaves no container behind.
- mgmt-console-api, soc-investigator and sdl-solutions: Remote Shell. Who can open a session and who turned it on, the session activities and transcript, the session in EDR telemetry, checks before reading an alert on a session as hands-on-keyboard activity, and no exclusion for the session itself.
- soc-investigator: investigation queries use verified EDR field names and run with strict EDR field checking.
- Docs: every solution guide is linked from the plugin README.
- Image: base updated to the current distroless Node 24 build (Node v24.24.0, glibc 2.41-12+deb13u6).
- Plugin bundle rebuilt at 1.4.11.
- Contributors: Pier-Luc Charbonneau (the incident post-mortem report solution and the SOC Investigator EDR field corrections).
- Release notes: [s1-secops-skills 1.6.6](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.6.6.md).

### Added - s1-secops-mcp 1.6.5 and s1-secops-skills plugin 1.4.10: PowerQuery timing, exports and diagnostics

- s1-secops-mcp: `powerquery_run` reports `elapsedMs` and SDL's completeness flags (`partialResultsDueToTimeLimit`, `omittedEvents`, `discardedArrayItems`, `warnings`) per result and per slice.
- s1-secops-mcp: `previewRows` for `outputFile` receipts, `logRowFormat: "event"` for LOG rows, and the time range a LOG export holds.
- s1-secops-mcp: `startTime` and `endTime` on `powerquery_enumerate_sources` and `powerquery_schema_discover`.
- s1-secops-mcp: typed joins (including `| sql join`) run as written; short queries return from the launch response; LRQ failures name their cause; a failed slice cancels the others; a sliced `| savelookup` is refused; `outputFile` writes the whole result or leaves no file.
- powerquery: a cost table in the entry point, one slicing decision matrix shared with sdl-api and mgmt-console-api, Summary Service rules, detection rule guidance (backslashes in rule text, scheduled interval and lookback limits, MITRE per scope), and a three-tier query linter with new evals.
- powerquery: correlation rules with custom grouping across data sources (each source's field in one entity group), validated with alerts as the proof, and when an ordered rule fires.
- sdl-dashboard: Summary Service rules for panels, and corrected panel examples.
- sdl-solutions: detection testing proves single-event, correlation, First Seen and scheduled rules.
- mgmt-console-api: raising an alert from a hunt finding (Event Search marks and `dv-mark-as-threat`); Detection Library created and updated times, release notification, sorting and paging; corrected PowerQuery recipes and custom detection rule lifecycle details.
- soc-investigator and sdl-solutions: alerts raised by hand from Event Search are recognised and kept out of noise tuning.
- Image: base updated to the current distroless Node 24 build (Node v24.23.0).
- Plugin bundle rebuilt at 1.4.10.
- Contributors: Pier-Luc Charbonneau (PowerQuery timing, completeness, export and diagnostics changes, and the PowerQuery skill rework).

### Added - s1-secops-skills plugin 1.4.9 (s1-secops-mcp unchanged at 1.6.4): First Seen rules, the alert Export API and LLM actions

- mgmt-console-api: First Seen rules (`queryType: "uebafirstseen"`): create body, listing filter, validation rules, lifecycle, the alert they raise and current limits. Detection Library API: rule types, required scope, cursor paging.
- mgmt-console-api: the UAM alert Export API (`GET /unifiedalerts/export`, S-26.4.2+) for bulk and incremental export, with paging, the indexing-time window, checkpoint cycle, limits and error codes.
- mgmt-console-api: Lateral Movement alerts (source asset, target user and exclusion hash fields), AI investigation eligibility by alert type, and Cloud Funnel notes.
- powerquery: the rule types side by side, First Seen, and Threat Intelligence Indicator events with a join back to the matched event.
- sdl-solutions: First Seen or UEBA NEW-BEHAVIOR, First Seen in Detection as Code and exclusions, event collection filters, the exclusion hit-count review, and choosing an ingest path for a new source.
- hyperautomation: MDR response action and escalation workflows.
- hyperautomation: the native LLM step (tiers, response formats, strict schemas, output, credits, limits, enablement), LLM Cookbook template routing, six `llm` validation checks, reading a run's output, and a build, run and check loop. The autonomous SOC Response Decision uses a strict enum.
- soc-investigator: Threat Intelligence Indicator matches in hunts, and alert severity on Windows Agent 26.3.
- Tests: a First Seen round trip in the STAR rule lifecycle test, and a read-only alert Export API test.
- Plugin bundle rebuilt at 1.4.9.

### Added - s1-secops-skills plugin 1.4.8 (s1-secops-mcp unchanged at 1.6.4): PQC readiness and RemoteOps results to SDL

- sdl-solutions: PQC readiness. Cryptography exposure from EDR runtime signals and a RemoteOps crypto inventory from the built-in Crypto Inventory scripts, with landing and coverage queries, the inventory schema, detection drafts and migration guidance (CNSA 2.0, NIST IR 8547 draft).
- sdl-solutions: RemoteOps results to SDL. Run a Data Collection script on explicit endpoints into the Data Lake: Data Export Profile, execute body, guardrails and approval, the landed fields (`task.parentId`, `agent.uuid`, console output as `stdout` / `stderr` events), and delivery checks.
- sdl-dashboard: Summary Service guidance for dashboard panels, including re-bucketing with `timebucket(bucket, '<unit>')`.
- powerquery: predicate cost, shortcut fields in the initial filter only, RemoteOps result fields, and cryptography hunts.
- powerquery and mgmt-console-api: scheduled rule asset binding through `entityMappings` on `| group` output columns.
- powerquery and sdl-solutions: lookup table limits as documented (`savelookup` / `/datatables/` 100,000 rows and 1.5 MB, Custom Data Tables 150 MB, automatic lookups 100 rows, 5 MB and 50 columns combined), with measured results alongside, across the references, guides and savelookup templates.
- hyperautomation: B15, a RemoteOps Data Collection run into the Data Lake.
- Plugin bundle rebuilt at 1.4.8.

### Added - s1-secops-skills plugin 1.4.7 (s1-secops-mcp unchanged at 1.6.4): Hyperautomation action library

- hyperautomation: the action library ships with the skill, 3,690 packaged actions across 226 integrations, searched locally with `scripts/find_action.py`. Each result gives the `public_action_id`, `integration_id`, method, path, and `url` and `payload` templates. The integration catalog documents the action library API and shows which actions workflows use most.
- hyperautomation: the 156 marketplace templates are indexed, and the skill points to a matching template before building a workflow from scratch.
- hyperautomation: the autonomous SOC template and the building-blocks catalog carry library action ids, checked by a test.
- sdl-dashboard: `panel_safety_check.py` treats a `|` or a character range inside a quoted regex as part of the string (rules P01 and P02).
- Plugin bundle rebuilt at 1.4.7.

### Added - s1-secops-skills plugin 1.4.6 (s1-secops-mcp unchanged at 1.6.4): Detection testing

- sdl-solutions: Detection testing. Platform coverage, real-data validation, synthetic query proof, alert proof, real-telemetry proof on test endpoints, native versus custom, A/B, and evidence labelled simulated, real telemetry or real data. Onboarding field checks for common third-party sources, a regression check before deploying a suppression, and evidence reporting in solution summaries.
- powerquery: EDR DNS, registry and process field facts, operator facts (`matches`, `!` on a variable, case-sensitive `=`), a Sigma and KQL conversion reference, and detection rule guidance (enable after create, test timing per rule type, scheduled-rule restrictions, lookup limits, `queryLang`).
- mgmt-console-api: detection rule activation and `queryLang` guidance, and the RemoteOps script recipe.
- soc-investigator: corroboration counts telemetry only; TTP sweeps report events with no `agent.uuid` as test data.
- sdl-log-parser: OCSF mapping checklist for the fields detections read.
- Plugin bundle rebuilt at 1.4.6.

### Added - s1-secops-mcp 1.6.4 and s1-secops-skills plugin 1.4.5: Case Management

- s1-secops-mcp 1.6.4 (image `sentinelone/secops-mcps:1.6.4`): 15 Case Management tools. The reads are `case_list`, `case_get`, `case_for_alert`, `case_metadata` and `case_rules`. The writes are `case_create`, `case_update`, `case_triage`, `case_add_note`, `case_task`, `case_iocs`, `case_post_message`, `case_alerts`, `case_rule_apply` and `case_rules_scope`, and each one is verified by re-reading what it changed. Case and alert state stay separate unless `case_triage` is asked to update the alerts too.
- soc-investigator: triage starts from the alert's case, investigates every alert in it as one incident, and writes the findings back to the case when the analyst agrees.
- mgmt-console-api: a Case Management reference (`references/CASE_MANAGEMENT.md`) and the payloads for opening a case from an alert.
- hyperautomation: case write-backs from workflows (note, message, IOCs, status, opening a case) with typed GraphQL variables. Also: condition rules for string inputs and non-empty tests, scalar variables, and the agent move endpoints.
- sdl-solutions: Case Management onboarding, with six starter creation rules mapped to MITRE ATT&CK tactics and an end-to-end test.
- Docs: release notes 1.6.4, an upgrade section from 1.6.3 to 1.6.4, a Case Management onboarding guide, and tool references for 62 tools.

### Changed - hyperautomation skill

- Condition rules: non-empty tests use a sentinel, numeric/boolean-looking literals are coerced, `exists` and empty values are rejected by the UI, `simple` is no longer listed as valid; `not_contains` verified.
- Added agent group/site move endpoints; documented the body-marker pitfall and empty variable values.

### Changed - s1-secops-skills plugin 1.4.4 (s1-secops-mcp unchanged at 1.6.3)

- sdl-solutions, Unprotected endpoints dashboard template 1.0.1: a Missing EPP by subnet panel (active devices, missing EPP, deploy candidates and percentage missing per account, site and subnet); the device list shows each device's own IP and subnet with the site's public IP in its own column, returns every device up to 10,000, and labels sites with their account. Queries checked against the Asset Inventory GraphQL API on nine consoles.
- Unprotected endpoints report: device lists use the device's own IP and add public IP and account; the subnet breakdown adds deploy-ready and percentage missing.
- powerquery, sdl-dashboard and mgmt-console-api: `| datasource assets` list queries start with `| sort id | let …` before `columns`; Network Discovery `internalIps` is the device address and `ipAddress` the site's public IP; dashboard deploys read and diff again when a write is refused.
- Upgrade: [plugin 1.4.3 to 1.4.4](plugins/s1-secops-skills/docs/upgrading.md#plugin-143-to-144).

### Changed - s1-secops-skills plugin 1.4.4 (s1-secops-mcp unchanged at 1.6.3)

- sdl-solutions, Unprotected endpoints dashboard template 1.0.1: a Missing EPP by subnet panel (active devices, missing EPP, deploy candidates and percentage missing per account, site and subnet); the device list shows each device's own IP and subnet with the site's public IP in its own column, returns every device up to 10,000, and labels sites with their account. Queries checked against the Asset Inventory GraphQL API on nine consoles.
- Unprotected endpoints report: device lists use the device's own IP and add public IP and account; the subnet breakdown adds deploy-ready and percentage missing.
- Upgrade: [plugin 1.4.3 to 1.4.4](plugins/s1-secops-skills/docs/upgrading.md#plugin-143-to-144).

### Changed - s1-secops-skills plugin 1.4.3, s1-secops-mcp 1.6.3

- `uam_get_alert` and `uam_list_alerts` return the alert's account and site; `uam_get_alert` adds `detectionScope` when the alert was detected elsewhere, and returns the alert's history.
- sdl-solutions, Unprotected endpoints report: every Network Discovery device with Missing EPP is checked against every agent (live and decommissioned, every site) by MAC, by IP on the same gateway MAC and by hostname, and classed as a likely false positive, a review item or unprotected. The report adds AD, Entra and cloud gap lists, a Network Discovery settings check and the options that close what no single source sees. The dashboard template runs the same check in PowerQuery.
- Alert triage uses the alert's account and site as the scope of follow-up queries and actions.
- Release notes: [s1-secops-skills 1.6.3](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.6.3.md).

### Changed - s1-secops-skills plugin 1.4.2, s1-secops-mcp 1.6.2

- New Detection as Code tools: `dac_export`, `dac_diff`, `dac_apply`. `dac_apply` requires the reviewed bundle's `expectedZipSha256` and `expectedSummary`, and reports when an apply may have been committed.
- New Asset Inventory tools: `asset_inventory_counts`, `asset_inventory_search`, `asset_inventory_get`, `asset_inventory_filter_values`.
- `powerquery_run` handles a subquery in the initial filter with metering exclusion and with a site scope.
- `s1_api_get` adds `isLegacy=false` only to the rule listing and single-rule paths.
- sdl-solutions: Detection as Code uses the native engine only; Unprotected endpoints report with an optional dashboard template and a user guide.
- mgmt-console-api: Asset Inventory GraphQL reference; Detection as Code endpoints; verify-and-repeat rule delete.
- powerquery and mgmt-console-api: custom correlation entity rules and limits.
- sdl-dashboard: use `| filter`, not `where (...)`, on the `assets` datasource.
- soc-investigator: asset context in triage from `asset_inventory_get`.

### Changed - s1-secops-skills plugin 1.4.1 (image and MCP unchanged at 1.6.0)

- PowerQuery skill:
  - corrections from live testing (lazy quantifiers, lookaheads and named groups work; `* contains` works after a pipe; `first()`/`last()` need a `sort`; `| columns *` is rejected);
  - more banned names with replacements, and 12 new live regression cases;
  - documents the s1-secops-mcp 1.6.0 subquery metering issue and its workaround;
  - the skill's Python client inserts the metering filter at the first top-level pipe.
- Hyperautomation skill:
  - `data_formation` (never GA) replaced by a Variable action;
  - activity triggers must be automatic;
  - the Switch action (26.3.6) is documented;
  - the catalog gains Switch, LLM and Agentic Investigation entries.

### Changed - s1-secops-skills: MCP 1.6.0, image 1.6.0, plugin 1.4.0

- `s1-secops-mcp` adds built-in `purple_ai_query` (Purple AI questions with the console token) and read-only threat-intel tools: `ti_vt_lookup` and `ti_vt_relationship` (VirusTotal), `ti_shodan_host` and `ti_shodan_dns` (Shodan). The threat-intel tools are listed once the user stores that service's key.
- Image `sentinelone/secops-mcps:1.6.0` runs `s1-secops-mcp` only, on a distroless Node 24 base with no shell, package manager or npm. The bundled purple-mcp, VirusTotal and Shodan servers are removed. Docker Scout reports 0 critical, high or medium findings.
- The launchers write a single `s1-secops-mcp` entry and remove the older entries they created. `--with-shodan` is accepted and has no effect.
- New `plugins/s1-secops-skills/docs/connect-optional-tools.md`. Skills, CLAUDE.md and docs use the built-in tools. `docs/upgrading.md` covers 1.5.7 to 1.6.0, including the tool renames.
- `plugins/s1-secops-skills/.upstream.json` records the source commit of each sync.
- Release notes: [s1-secops-skills 1.6.0](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.6.0.md).

### Fixed - launcher connects under Claude Code on Linux and WSL (image and MCP unchanged at 1.5.7)

- `mcp/docker/s1-secops-mcp-launch.sh` forwards stdin with `dd` instead of `cat`. Claude Code connects stdio servers over a Unix socket, and the uutils `cat` in recent Ubuntu releases does not forward socket input, so servers timed out on connect.
- `install --claude-code` registers the servers with Claude Code (`claude mcp add-json --scope user`) and sets `MCP_TIMEOUT` to at least 120 s in `~/.claude/settings.json` (applies to all MCP servers; a symlinked settings file is preserved). Older entry names are removed only when they run this launcher. Chosen automatically when run inside Claude Code, with a message that the Claude Desktop config is unchanged.
- On WSL without a Linux Secret Service, credentials use Windows Credential Manager through `powershell.exe`, shared with the Windows launcher and Cowork. Reads have a wall-clock timeout (`S1_KEYCHAIN_TIMEOUT`).
- Clearer guidance when no terminal is available for prompts or Docker WSL integration is off; optional `S1_LAUNCH_TRACE` stage timing.
- `launcher-test.sh` covers stdio over a Unix socket, `--claude-code` against a stub `claude`, and (Linux) the WSL credential path against a stand-in `powershell.exe`. New workflow `.github/workflows/launcher-tests.yml` runs shellcheck and the launcher tests.
- Docs: `upgrading.md`, `docker.md` (options and troubleshooting), README, `credentials.md`, `installation.md` and `testing.md`.

### Fixed - Windows launcher configures Claude-Data installs (image and MCP unchanged at 1.5.7)

- `s1-secops-mcp-launch.ps1 install` also writes the Claude Desktop config in `%LOCALAPPDATA%\Claude-Data\<package id>\`, used by some Claude Desktop builds in place of the MSIX package copy, so the MCP servers appear on those installs.
- `install` warns when it finds no existing Claude Desktop config and explains how to point it at the right file with `-ConfigPath`. Folder discovery works on Windows PowerShell 5.1.
- README and `docs/installation.md` describe the three Windows config locations and the `-ConfigPath` fallback.

### Security - dependency and base-image updates (image and MCP 1.5.7)

- Updated the Node base image to v24.22.1, the bundled VirusTotal and Shodan MCP dependencies (zod 4, patched transitive packages) and the purple-mcp Python dependencies. Debian packages are fetched over HTTPS during the image build. No tool, configuration or behaviour changes. Plugin unchanged at 1.3.17.
- Release notes: [secops-mcps 1.5.7](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.5.7.md).

### Security - monitors/ Python dependencies

- Recompiled `monitors/requirements.txt` to clear 15 Snyk vulnerabilities (1 Critical, 7 High, 7 Medium) in aiohttp, certifi, multidict, requests and urllib3. Only the certifi MPL-2.0 license notice remains.
- Cleaned `monitors/requirements.in`: removed duplicate and conflicting pins and aligned it with the lockfile. The lockfile now also includes `typing-extensions`, which was missing. numpy 2.5.4 requires Python 3.12 or later.

### Changed - CODEOWNERS uses a team

- `.github/CODEOWNERS` now assigns `*` to `@Sentinel-One/ai-siem-team` instead of three individual handles, so reviewer membership is managed in GitHub.

### Changed - docs and scanner config cleanup

- Removed `.trufflehogignore`: no workflow referenced it, so it had no effect, and its patterns (`*.md`, `tests/`, `fixtures/`) would have hidden exactly the places credentials leak if it were ever wired in. CI scans every path.
- Secret scan now reports unverified findings as well (removed `--only-verified`) and excludes exactly two paths via `.github/trufflehog-exclude.txt`: the packaged `plugins/s1-secops-skills/dist/` bundles (archives of already-scanned source) and `hyperautomation/references/integration-catalog.md` (public action-pack UUIDs that match a detector shape).
- Plugin README: added a read-only-by-default and support banner at the top.
- `mcp/docker/README.md`: verify examples now use image 1.5.6.

### Security - read-only checks follow the request URL (image and MCP 1.5.6)

- `s1_api_post` now decides read or write from the exact path the request is sent to. Paths whose written and resolved forms could differ (`#` fragments, `;` parameters, backslashes, encoded separators, dot segments) are treated as writes and refused in read-only mode. All Management API tools reject `#` and `\` in a path. Plugin unchanged at 1.3.16.
- Release notes: [secops-mcps 1.5.6](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.5.6.md).

### Changed - read-only by default and third-party notices (image and MCP 1.5.5, s1-secops-skills v1.3.16)

- **Read-only by default:** `s1-secops-mcp` starts in read-only mode (`S1_READ_ONLY`). Tools that change the tenant return a clear message with the steps to enable write; investigation, hunting and reporting are unchanged. Enable write with the launcher's `install --read-write` (Windows `-ReadWrite`), the `.mcpb` setting, or `"S1_READ_ONLY": "false"`. Each write is recorded in the server audit log. Details: [read-only.md](plugins/s1-secops-skills/docs/read-only.md).
- **Third-party notices:** [THIRD_PARTY_NOTICES.md](plugins/s1-secops-skills/THIRD_PARTY_NOTICES.md) covers every bundled component, its license, and the VirusTotal and Shodan service terms. It ships in the image with the `s1-secops-mcp` license and a new `notices` command.
- **Supply-chain attestations:** images are published with SLSA provenance and an SPDX SBOM.
- **Skills (plugin 1.3.16):** read-only mode support in all eight skills, plus PowerQuery, dashboard and onboarding guidance.
- Release notes: [secops-mcps 1.5.5](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.5.5.md).

### Added - optional Shodan MCP and outputFile fix (image and MCP 1.5.4, s1-secops-skills v1.3.15)

- **Optional Shodan MCP** in `sentinelone/secops-mcps:1.5.4`: exposure intelligence for external IPs and domains (ports, services, banners, TLS/JARM, host CVEs) and Shodan CVEDB lookups. 11 read-only tools, stdio only, key isolated to that server. The launcher's `install` adds it only when `SHODAN_API_KEY` is stored (or with `--with-shodan` / `-WithShodan`).
- **`outputFile` under Docker:** the server in the image refuses a path that is not inside the folder shared with `install --output-dir`, and says so, instead of reporting success for a file that is lost when the container exits.
- **Image hardening:** base image pinned by digest (Node 24), `libexpat1` 2.9.0-1, and unused Debian packages with unfixed HIGH CVEs removed. 0 fixable HIGH or CRITICAL findings. VEX statements in `mcp/docker/vex/`.
- **Skills (plugin 1.3.15):** `mgmt-console-api` and `powerquery` give the `install --output-dir` advice. Plugin 1.3.14 added the offline `sdl-log-parser` lint.
- Release notes: [secops-mcps 1.5.4](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.5.4.md).

### Security - credentials move to the OS keychain (s1-secops-skills v1.3.12, MCP and image 1.5.2)

- **No more plaintext credentials.** Console, ingest and VirusTotal keys are stored in the OS keychain (macOS Keychain, Linux Secret Service, Windows Credential Manager) and never written to disk in clear text.
- **`credentials.json` is no longer read.** The MCP server, the Python clients and the plugin's session hook used to search several folders for a plaintext credentials file. That loading code is removed, so a stray copy can no longer be picked up. Existing files can be imported once with `s1-secops-mcp setup --import-json` and then deleted.
- **No tokens in client configs or Docker metadata.** A host launcher reads the keychain and passes values to the container over stdin, so they do not appear in the Claude Desktop config, `docker inspect` or the process list.
- The HTTP transport and shared VM deployment are removed; each user runs the server over stdio with their own credentials.
- The bundled VirusTotal MCP picks up fixes for CVE-2026-90711 (`proxy-addr`, critical) and CVE-2026-104850 (`@modelcontextprotocol/sdk`, high).
- Also in this release: verified UAM alert status, verdict and assignee updates; PowerQuery raw-log queries, parallel time slicing and file output; a smaller plugin package; docs re-synced with the code. Licence metadata is AGPL-3.0, matching this repository.
- Upgrading from 1.4.x is a breaking change: see `plugins/s1-secops-skills/docs/upgrading.md` and the [1.5.2 release notes](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.5.2.md).

### Added - site-level dashboard lifecycle and scope-aware SDL calls (s1-secops-skills v1.3.2, MCP 1.3.6)

- **`s1-secops-mcp` gains six dashboard-lifecycle tools** on the `dashboardsV2` GraphQL surface, the one the console itself drives: `sdl_list_dashboards`, `sdl_get_dashboard`, `sdl_create_dashboard`, `sdl_share_dashboard`, `sdl_save_dashboard_layout`, `sdl_delete_dashboard`. Tool count 26 to 32.
- **`S1-Scope` is now sent on every SDL GraphQL, LRQ and V1-query call.** An optional `scope` argument (`"<accountId>"` or `"<accountId>:<siteId>"`) on the config-file, dashboard and query tools, defaulting to a new `S1_SCOPE` credential and validated before the request. Previously these calls carried no scope header at all, so every read and write landed at the token default.
- **Corrected a wrong claim in `sdl-api`:** the `s1-scope` header is NOT ignored on `/sdl/v2/graphql`. Config listings and dashboard reads are scope-FILTERED. Measured live, same token and query: 1,515 dashboards at account scope versus 7 at one site scope. A dashboard created at site scope is invisible to an account-scoped listing, so every "not found" is scope-relative. Absence disambiguation, the `/dashboards/` duplicate guard and delete verification all now scope consistently; mixing scopes across those steps reports a live file as deleted.
- **`sdl-dashboard` scope doctrine:** deployment scope (where the object is filed) and query scope (what the panels read) are separate decisions. A site-deployed dashboard scopes its panels with `site.id='<siteId>'` unless account-wide queries are explicitly requested. `site.name` is not a safe substitute: for one site over 24h, `site.id` matched 60,410 events of which 510 carried the site id with a null `site.name`, including 10 `alert` and 111 `asset` records. On HEC-ingested data `site.name` was absent on all 40 events while `site.id` was present on all 40.
- **`panel_safety_check.py --site-id <id>`** adds rule **S01** (query panel with no, or a different site's, `site.id` predicate; opt out with `--allow-account-scope-queries`) and rule **S02** (`site.name` used as a scoping filter, never suppressed). New test suite, 19 cases.
- **`sdl_create_dashboard` defaults `isPublic` to true**, diverging from the raw API's false. `access.owner` is the calling identity, so with a service-account token a private dashboard is readable via API but invisible in the console to a human at any scope, which is indistinguishable from a failed deploy.
- **Documented two `createDashboardV2` traps:** the stub-append failure (`{graphs: []}{...}` yields "Content is invalid json"), and dashboard names rejecting `( ) [ ] { } : , & ' % #` with only `Invalid name` as the error (accepted: letters, digits, space, `-`, `_`, `.`, `/`).
- Also recorded: the console's XDR data-source selector injects `preFilter: "dataSource.category = 'security'"` into every panel query.
- Plugin version bumped to **1.3.2**, vendored MCP to **1.3.6**, and bundles rebuilt in `dist/`.
- Tests: 115 JavaScript, 61 Python SDL-client, 19 panel-safety. Validated live end to end against a tenant: full create, read, share, layout, delete and confirm-absent cycles at both site and account scope, scope isolation in both directions, and HEC ingest at site scope followed by scoped queries.

### Added - detection-as-code learnings across skills (s1-secops-skills v1.2.8)

- `mgmt-console-api`: operational learnings for custom detection rules and alerts, 1.0 operators (`ContainsCIS`) do not evaluate under `queryLang 2.0` and silently never fire (use `contains:anycase`); alerts inherit the rule `description`; events/correlation alerts are in `/cloud-detection/alerts` while scheduled alerts surface only in UAM; scheduled-rule activation latency and PUT re-activation.
- `sdl-api`: HEC ingestion notes for detection testing, use flat dotted keys (nested OCSF drops reserved namespaces), and HEC data drives all three custom-rule types on an AI-SIEM tenant.
- `powerquery`: 1.0-vs-2.0 operator note in the operator reference.
- `sdl-solutions`: Detection-as-Code playbook gains the metadata-into-`description` footer pattern and an end-to-end HEC validation recipe; the scaffold engine folds `[metadata]` (mitre/tactics/tags/owner) into a `[DaC]` footer, and the events example uses `contains:anycase`.
- Plugin version bumped to **1.2.8** and rebuilt bundles in `dist/`.

### Added - soc-investigator skill + sdl-solutions: Alert noise reduction (s1-secops-skills v1.2.6)

- New **soc-investigator** skill: autonomous, staged DFIR investigation of SentinelOne alerts (SHORT/MEDIUM/LONG modes) with tool discovery, interactive intake, IOC enrichment, per-endpoint PowerQuery forensics, and optional third-party correlation and anomaly detection. Carries the evidence-discipline and verdict gates from the SOC Analyst standard and the SDL threat-hunt-and-correlation method (`references/evidence-and-verdict-discipline.md`, `references/correlation-and-hunt-methodology.md`). Authored by Joel Mora.
- New `sdl-solutions` solution **Alert noise reduction**: find the sources and signatures flooding the alert queue, separate ingested and already-actioned noise from real detections, recommend an ingestion-severity filter, auto-resolve already-mitigated alerts with a note, and ship a noise-vs-signal dashboard. Adds `references/alert-noise-reduction.md`, `assets/alertnoise_dashboard.template.json`, `assets/alertnoise_autoresolve_ha.template.json`, and `docs/solutions/alert-noise-reduction.md`.
- Plugin version bumped to **1.2.6** (`.claude-plugin/plugin.json`, marketplace entry) and rebuilt bundles in `dist/`.

### Added - sdl-solutions: Detection as Code (s1-secops-skills v1.2.5)

- New `sdl-solutions` solution **Detection as Code (DaC)**: stand up a Git + CI pipeline where detection engineers author rules as TOML, a pull request triggers validation and four-eyes review, and a merge syncs the changed rules to the SentinelOne Custom Detection Rule API. Supports all three rule types (single-event `events`, multi-event `correlation`, and scheduled PowerQuery). Adds `references/detection-as-code.md`, the `assets/detection-as-code-starter/` repo scaffold (a zero-dependency `dac_sync.py` TOML-to-API validate/convert/idempotent-sync engine, `dac_lint.py`, `rule.schema.json`, working TOML examples per rule type, `.github/workflows/{lint,sync}.yml`, `CODEOWNERS`, and GitLab/Azure CI equivalents), and `docs/solutions/detection-as-code.md`.
- `mgmt-console-api`: corrected the Custom Detection Rule type table, `queryType: "correlation"` requires `queryLang: "2.0"` (confirmed live; without it the POST returns HTTP 400 `query lang must be 2.0`). Only single-event `events` rules use 1.0.
- Plugin version bumped to **1.2.5** (`.claude-plugin/plugin.json`, marketplace entry) and rebuilt bundles in `dist/`.

### Added - sdl-solutions: scheduled detection exclusions (s1-secops-skills v1.2.2)

- New `sdl-solutions` solution **scheduled detection exclusions**: suppress known-good noise in a scheduled detection over a third-party source by keying it against a CSV exclusion list (assets by IP/CIDR/host, or custom domains/users/values) loaded as an SDL lookup and applied with a lookup anti-join, plus an exclusion-effectiveness dashboard. CIDR/wildcard matches (which the STAR rule validator rejects) run via a Hyperautomation flow that posts a self-contained OCSF S1 SecurityAlert (`class_uid 99602001`) to UAM. Adds `references/scheduled-detection-exclusions.md`, six `assets/exclusion_*` templates, and `docs/solutions/scheduled-detection-exclusions.md`.
- All `sdl-solutions` playbooks now end with a standardized **Deployed artifacts** table (template, deploy target, purpose) in place of the old per-deployment "Reference deployment" notes.
- Plugin version bumped to **1.2.2** (`.claude-plugin/plugin.json`, marketplace entry) and rebuilt bundles in `dist/`.

### Added - plugins/ and mcp/ (SentinelOne SecOps skills + MCP server)

- `plugins/s1-secops-skills/` - a Claude plugin bundling seven SentinelOne SecOps skills (powerquery, mgmt-console-api, sdl-api, sdl-dashboard, sdl-log-parser, sdl-solutions, hyperautomation), with built `.plugin`/`.skill` bundles in `dist/` for one-step install.
- `mcp/sentinelone-mcp/` - the SentinelOne MCP server (Node.js) plus `mcp/docker/` container build.
- Root `.claude-plugin/marketplace.json` registers the repo as an installable plugin marketplace.
- Contributed content is licensed under the repository's AGPL-3.0.

### Changed - pipelines/ reorganization

The `pipelines/` directory has been restructured around ingestion mode rather
than contributor provenance. New layout:

- `pipelines/push/syslog/<vendor>/<product>/`
- `pipelines/push/hec/<vendor>/<product>/`
- `pipelines/pull/api/<vendor>/<product>/`
- `pipelines/pull/object_store/<vendor>/<product>/`
- `pipelines/community/transform_ocsf/<vendor>/<product>/`

`metadata.yaml` for pipelines now includes `ingest_mode` and `auth_type` fields.
The new schema applies to new pipelines added after this release; existing
entries in `transform_ocsf/` will be backfilled in a follow-up. See
`pipelines/community/README.md` for the full schema and naming conventions.

### Removed - orphan PAN-OS serializer

`pipelines/community/serializers/Palo Alto Networks/serializer.lua` has been
removed. It is functionally subsumed by
`pipelines/community/transform_ocsf/paloalto_logs/`, which is signed off with
100% required-field coverage and produces the same OCSF class (Network
Activity, `class_uid=4001`) for a broader range of log types. The now-empty
`pipelines/community/serializers/` umbrella has been removed alongside it.

### Removed - F-graded `palo_alto_networks_firewall` transform

`pipelines/community/transform_ocsf/palo_alto_networks_firewall/` has been
removed. It was graded F (`analyzer_limit`, 0% required-field coverage), used
a non-standard `class_uid=99602001` (SentinelOne Security Alert Extended) that
diverged from the rest of the PAN-OS cluster (`class_uid=4001` Network
Activity), and had no matching upstream parser in `parsers/community/` (its
`source_name` lacked the `-latest` versioning suffix used by every other
PAN-OS entry). The three remaining PAN-OS transforms (`paloalto_logs/`,
`paloalto_alternate_logs/`, `paloalto_vpn_logs/`) are unaffected.

### Documented - PAN-OS transform variant binding

The three remaining PAN-OS OCSF transforms in
`pipelines/community/transform_ocsf/` now declare in their `metadata.yaml`
`purpose` field which upstream parser in `parsers/community/` they bind to
and the field-name convention each expects, so users can choose between them
without reading the Lua. No serializer logic changes.

### Changed - migrated 91 community pipelines into push/pull/ taxonomy

The empty scaffolding under `pipelines/push/{syslog,hec}/` and
`pipelines/pull/{api,object_store}/` introduced in this release is now
populated. 91 community pipelines have moved out of
`pipelines/community/transform_ocsf/` and into ingest-mode-first paths:

- 57 entries → `pipelines/push/syslog/<vendor>/<product>/`
- 29 entries → `pipelines/pull/api/<vendor>/<product>/`
- 5 entries → `pipelines/pull/object_store/<vendor>/<product>/`

The bucket is determined by each entry's `ingest_mode` field. Git history is
preserved on every entry (`git mv`). No serializer logic, metadata content,
or pipeline JSON content changed; every change is a directory rename.

15 entries remain in `pipelines/community/transform_ocsf/` as platform-
agnostic OCSF overlays for generic / template / unknown-vendor data
(`agent_metrics_logs`, `generic_access_logs`, `json_generic_logs`,
`sample_test_logs`, etc.).
### Removed - 16 `transform_ocsf/` entries with first-party ingestion paths

Removed 16 directories from `pipelines/community/transform_ocsf/` for vendors
whose log streams are typically delivered to AI SIEM via first-party or
vendor-native ingestion paths in supported deployments, rather than via
community-contributed Data Pipelines transforms:

- `aws_guardduty_logs/`, `aws_waf/`
- `azure_ad/`, `azure_platform/`
- `cisco_duo/`
- `darktrace_darktrace_logs/`
- `microsoft_defender_for_cloud/`, `microsoft_entra_logs/`,
  `microsoft_eventhub_azure_signin_logs/`,
  `microsoft_eventhub_defender_email_logs/`,
  `microsoft_eventhub_defender_emailforcloud_logs/`
- `netskope/`
- `proofpoint/`
- `snyk/`
- `tenable_vulnerability_management_audit_logging/`
- `wiz_cloud_security_logs/`

Each removed entry was previously signed_off and functional; this is a scope
refinement, not a quality fix. The community pipelines directory is intended
for vendors that require contributor-authored parsing and OCSF mapping; users
who specifically need a community transform for one of these vendors can
recover it from git history.
### Removed - 7 broken-legacy `transform_ocsf/` entries

The following directories have been removed from
`pipelines/community/transform_ocsf/`:

- `aws_cloudtrail/`
- `aws_guardduty/`
- `darktrace/`
- `gcp_audit_logs/`
- `microsoft_365/`
- `okta/`
- `wiz_issue/`

Each shares the broken-legacy fingerprint already established by
`palo_alto_networks_firewall/` in the previous release: sub-passing grade
(D or F), `verdict: analyzer_limit`, `class_uid: null`, 0% required-field
coverage, no matching upstream parser in `parsers/community/`, `source_name`
without the `-latest` versioning suffix used by every working entry, and
long-form Python-port style code (632–1720 lines). Each removed entry has
at least one working alternative covering the same vendor cluster
(e.g. `aws_guardduty_logs/`, `darktrace_darktrace_logs/`, `okta_logs/`,
`microsoft_365_mgmt_api_logs/`, `wiz_cloud_security_logs/`).

## [1.3.0] - 2025-10-28

### Added
- Added metadata.yaml files for all workflow components
  - AI SIEM workflows for detection enrichment (by Patryk Kostek)
  - Abnormal Security audit log ingestion workflow (by Patryk Kostek)
- Added comprehensive metadata.yaml for monitors directory
- Added `search_type` field to all detection metadata files (powerquery | star_rule | watchlist_alert)
- Added Monitors Installation Guide section to main README

### Changed
- Updated all 8 detection metadata.yaml files with accurate descriptions based on actual detection logic
  - AzureAD-Entra: Impossible travel, MFA disabled logins, account changes
  - O365: File access rates and excessive logons
  - Fortinet FortiGate: Virus detection in firewall logs
  - Hello World: HTTP 5xx error rate monitoring
  - SQL Security: SQL Server Event ID monitoring
  - Volume Alerts: Log volume drop detection
  - XSOAR Trigger: Lateral movement detection
  - Zscaler: DLP engine threat detection
- Consolidated monitors README content into main README
- Updated repository layout descriptions with accurate component counts

### Removed
- Removed duplicate monitors/README.md file

## [1.2.0] - 2025-10-27

### Added
- Three new AI SIEM workflow components (by Patryk Kostek)
  - [AI SIEM] Add Event Data to Detection Note
  - [AI SIEM] Get Data Source Resources
  - Abnormal Security - Audit Log Ingestor

## [1.1.0] - 2025-10-22

### Changed
- Fixed Fortigate typo in directory names and metadata (was: Fortigagte)

### Added
- Pipelines section to README documentation

## [1.0.2] - 2025-10-08

### Added
- AWS CloudTrail dashboard examples
  - aws-cloudTrail-trends.conf
  - aws-cloudTrail-services-breakdown.conf

## [1.0.1] - 2025-09-14

### Added
- Pipelines directory structure for Data Pipelines Transformations
- Updated main branch as default branch

## [1.0.0] - 2025-09-12

### Added
- SECURITY.md file with security policy and vulnerability reporting guidelines
- CHANGELOG.md initial file
- .gitignore configuration
- Monitor files restored:
  - log_gen.py - Log generation for testing
  - maxmind.py - GeoIP enrichment
  - powerquerymonitor.py - PowerQuery monitoring

### Changed
- Set main branch as default (previously master)
- Updated README with repository structure

### Removed
- Removed updated_parsers.zip from parsers/community
- Removed .DS_Store files

## [0.9.0] - 2025-08-26

### Initial Release
- Initial repository structure with 255+ components
- 79 dashboards with metadata
- 8 detection rules with configurations
- 165 parsers (148 community, 17 SentinelOne official)
- 3 Python monitoring scripts
- Workflow templates for automated responses
- Complete metadata.yaml requirements for all component types
- GNU AGPL-3.0 License
