# Skills Reference

Each skill is a folder containing a `SKILL.md` that Claude reads when a relevant request triggers it. The SKILL.md encodes confirmed API schemas, field requirements, and procedural knowledge. All nine skills are bundled in the `s1-secops-skills` plugin.

Every skill reaches the tenant through the `s1-secops-mcp` MCP tools first. They run on the user's machine and read credentials from environment variables or the OS keychain, so they work from Cowork, whose sandbox cannot reach `*.sentinelone.net`. The Python scripts listed below are host-only: they run from Claude Code or a terminal and read the same environment variables or keychain entries. No skill reads or writes a credentials file, and when a value is missing the skills ask the user to run `s1-secops-mcp setup` rather than ask for a token in chat.

---

## mgmt-console-api

**Triggers on:** S1 console operations: agents, threats, alerts, sites, groups, policies, IOCs, detection rules, exclusions, RemoteOps, Deep Visibility, Hyperautomation, UAM, cases, Purple AI.

**What it provides:**

- Generic REST wrapper (`s1_api_get/post/put/patch/delete`, plus `s1_api_download` for binary responses) over 834 Management Console operations across 120 API tags. Endpoints that refuse a multi-account token (IOC writes, error 4030010) need a token minted at a single account or site, run from a second MCP entry with `S1_PROFILE=<name>`
- Unified Alert Management (UAM): GraphQL-based multi-source alert inbox with filter, triage, note, status, and verdict mutations
- Purple AI: natural-language questions with `purple_ai_query` (a written answer, or a suggested PowerQuery that Claude reviews and runs with `powerquery_run`), and alert summaries with `purple_ai_alert_summary`
- Hyperautomation: workflow list/get/import/export/delete
- Case Management: the `case_*` tools list, read, open and triage cases (site or account level, with or without alerts), add notes, tasks, IOCs and collaboration messages, attach files, manage watchers and assets, move alerts in and out, and manage creation rules and their inheritance (reference: `references/CASE_MANAGEMENT.md`). Case state and alert state are independent.
- Asset Inventory: GraphQL reads with `asset_inventory_counts`, `asset_inventory_search`, `asset_inventory_get` and `asset_inventory_filter_values` (reference: `references/ASSET_INVENTORY_GRAPHQL.md`)
- UAM Alert Interface: OCSF-format alert ingest via `POST /v1/alerts`, with indicators carried inline in `finding_info.related_events[]`. There is no separate indicator endpoint
- Behavioural baselining + anomaly detection pipeline (`baseline_anomaly.py`): source-agnostic, auto-discovers principal/action fields, day-of-week stratification, three anomaly classes (spike, drop, silent pair, new behaviour)

**Key scripts (host-only):**

| Script | Purpose |
|---|---|
| `scripts/s1_client.py` | REST client: auth from env or keychain, pooled HTTP, retries, cursor pagination, parallel `get_many()` |
| `scripts/smoke_test_queries.py` | Non-destructive sweep of all GETs; outputs `tenant_capabilities.md` |
| `scripts/search_endpoints.py` | Ranked keyword search over endpoint index (`--only-works` filter); local, no network, runs anywhere |
| `scripts/unified_alerts.py` | UAM GraphQL wrapper (queries, mutations, triage helpers) |
| `scripts/purple_ai.py` | Purple AI GraphQL wrapper |
| `scripts/baseline_anomaly.py` | Behavioural baselining + anomaly detection |

**Test coverage:** 15 lifecycle test scripts covering IOCs, UAM alerts, exclusions, detection rules (scheduled + events / STAR), Hyperautomation import, XDR graph queries, and more. See [testing.md](./testing.md).

**API field requirements validated through live testing (examples):**

- `queryType=scheduled` detection rules require `isLegacy=false` on GET (`s1_api_get` and `s1_client.py` add it to `/cloud-detection/rules` and `/cloud-detection/rules/<id>` only)
- Unified Exclusions POST requires 7 fields including `modeType`, `type`, `engines`, `scopeLevel`, `scopeLevelId`, `value`, and `recommendation`; returns `data` as a list
- Hyperautomation: list response uses nested `workflow.id`, `nextCursor` returns string `"null"` (truthy in Python)
- UAM `addAlertNote` returns `mgmt_note_id` required for `deleteAlertNote`

Full field reference: `mgmt-console-api/SKILL.md`

---

## powerquery

**Triggers on:** PowerQuery authoring, debugging, optimization, STAR/Custom Detection rule bodies, SDL dashboard panels, behavioural baseline building, threat hunting queries.

**What it provides:**

- PowerQuery syntax reference and best practices for SDL/Deep Visibility queries
- STAR rule body authoring (streaming detection, `queryType=events`)
- PowerQuery Alert rule bodies (scheduled detection, `queryType=scheduled`)
- SDL dashboard panel query authoring
- Behavioural baseline building blocks using `| savelookup` + `| lookup` pattern
- Schema-safe patterns: `number()` cast for type-locked columns, `array_agg_distinct` for enumeration

**Key examples:** `powerquery/examples/behavioral-baselines.md`: full PQ building blocks for the baseline + anomaly detection rule body pattern.

---

## sdl-api

**Triggers on:** SDL API operations: log ingest, configuration file management (parsers, dashboards, lookups, datatables), SDL query via API.

**What it provides:**

- SDL log ingest via the event collector (`hec_ingest`), posted to `S1_HEC_INGEST_URL` with an SDL Log Write Key (`S1_HEC_TOKEN`). The console API token is not a reliable substitute there (`400 Missing S1-Scope header` without a scope header, `403 "User token not allowed for this endpoint"` on some consoles either way; use the write key in both cases), and the key's own account or site scope fixes where the data lands
- SDL config file CRUD over `POST <console>/sdl/v2/graphql` (`sdl_list_files`, `sdl_get_file`, `sdl_put_file`, `sdl_delete_file`; host-only Python client `config_files`, `config_file`, `put_config_file`, `delete_config_file`). Dashboards are addressed by `udoId`, every other namespace by name
- Datatables (lookup tables) over the SDL REST API `/sdl/v2/api/datatables` with the `sdl_datatable_*` tools (list, get, quota, get content, create, replace content, update, delete); PowerQuery reads one with `| dataset 'config://datatables/<id>'`
- Queries through LRQ with `powerquery_run`, and schema discovery with `powerquery_schema_discover` (full-event JSON per source); the deprecated V1 query methods remain on the host-only Python client until 2027-02-15

---

## sdl-dashboard

**Triggers on:** SDL dashboard creation, editing, deployment, debugging.

**What it provides:**

- Complete SDL dashboard JSON schema: tabs, panels, parameters, time range controls
- Panel type reference: timeseries, count, table, honeycomb, pie, bar, single value
- PowerQuery integration: panel query validation against tenant sources before deployment
- Dashboard deployment: create once with `sdl_create_dashboard {name, config, isPublic: true, scope}` (the default, and the only way to deploy to a site), then update by `udoId` forever after with `sdl_get_file` and `sdl_put_file {udoId, content, expectedVersion}`, since a name-addressed write to an existing dashboard creates a duplicate

**Workflow:** Author dashboard JSON → validate queries against live tenant sources → create with `sdl_create_dashboard` and record the returned `udoId` → update by `udoId` with `expectedVersion` → confirm via `sdl_get_file` by `udoId`.

---

## sdl-log-parser

**Triggers on:** SDL log parser authoring, editing, validation, testing.

**What it provides:**

- SDL parser JSON schema (`formats`, `patterns`, `lineGroupers`, `rewrites`, `discardAttributes`)
- OCSF field mapping guidance by log format (CEF, syslog, JSON key=value, multi-line, CSV)
- Timestamp normalization patterns
- Offline lint: `scripts/lint_parser.py` checks a parser file for 22 live-validated traps before deploy, with no tenant and no dependencies (`--new` when authoring, `--csv` / `--json` to audit a directory)
- End-to-end validation: `sdl_put_file` → `hec_ingest` (ingest test event) → `powerquery_run` (confirm fields appear)

**Workflow:** Parse raw log sample → generate parser JSON → lint offline → deploy to SDL → ingest test event → confirm field extraction in query results.

---

## hyperautomation

**Triggers on:** Hyperautomation workflow creation, design, generation, import, export.

**What it provides:**

- Hyperautomation workflow JSON schema: triggers, actions, connections, conditions, loops
- Trigger types: manual, scheduled, HTTP/webhook, email, S1 alert, Singularity response
- Action types: HTTP request, S1 isolate/remediate, send email, Slack/Teams, condition branch, loop, wait
- Workflow import via `ha_import_workflow` (requires `Hyper Automate.write` permission)

**Token note:** Workflows imported with a service user token are invisible to human users in the console UI. Use a personal console user token if the workflow needs to be visible and editable in the UI; store it under its own keychain profile (`s1-secops-mcp setup --profile personal`) and run the server with `S1_PROFILE=personal`. `ha_export_workflow` takes `outputFile` to save the ZIP.

---

## sdl-solutions

**Triggers on:** deploying a packaged, repeatable SDL solution into a specific customer environment from one short prompt, rather than authoring a single query, parser, or workflow. Onboarding: "onboard cisco_meraki logs", "bring our FortiGate source into AI SIEM and build detections", "set up detections and a dashboard for <source>". Asset enrichment: "deploy the asset enrichment solution", "enrich logs with device/user info for <customer>", "set up SDL asset enrichment on <site>". UEBA: "run a behavioural baseline on <source>", "deploy UEBA anomaly detection for <source>", "flag users whose activity is off their 30-day normal". Ingest health: "deploy ingest health monitoring", "monitor ingest per device/firewall/endpoint", "alert me when a source or device stops sending logs", "detect ingest spikes/drops/lag", "find parser drift". Detection exclusions: "add a detection exclusion for <source> logs", "exclude these assets/domains from a detection", "stop my detection alerting on our scanner subnets/corporate domains, here's the list", "allowlist these hosts". Risk-Based Alerting: "deploy RBA", "score noisy observations and alert when a user crosses a risk threshold". Detection as Code: "set up detection as code", "put our existing custom rules under Git", "show me what this rules branch would change in the console". Alert noise reduction: "reduce alert noise", "my alert queue is flooded", "tune alert ingestion", "auto-close already-blocked firewall alerts", "alert optimization". Custom detections with MITRE mapping: "map my custom detection to MITRE", "custom alerts have no MITRE". Query slicing: "this query is slow", "run this over 30 days". Unprotected endpoints: "find our unprotected endpoints", "which devices are missing the SentinelOne agent". Case Management onboarding: "set up case creation rules", "onboard our site to Case Management". Detection testing: "test this detection", "prove these rules before go-live", "A/B the tuned rule", "convert these Sigma rules and prove them". PQC readiness: "show me our post-quantum exposure", "which hosts still load OpenSSL 1.x", "run the crypto inventory". RemoteOps to SDL: "send these RemoteOps results to the Data Lake", "why are my RemoteOps results not in Event Search". Incident post-mortem report: "build an incident post-mortem for these hosts as an HTML report", "turn this investigation report into a customer-owned HTML report".

**What it provides:**

- An orchestration layer that deploys whole solutions, rather than authoring a single query, parser, or workflow. It collects environment parameters, renders templates, previews, deploys through the primitive skills, and validates.
- **Solution catalog:**
  - **Data source onboarding**: take a raw log stream already reaching the tenant and operationalise it end to end: locate the source by its `parser` attribute, normalise it to OCSF, enrich with device/user asset context, then build a dashboard, MITRE-mapped STAR detections (with entity/asset mapping and severity-tuned cool-offs), and a SOC threat-response Hyperautomation playbook (alert to VirusTotal-gated containment).
  - **Asset enrichment of raw logs**: enrich ingested events with device and user context (OS, IP, agent UUID, AD groups, SID, criticality, risk factors) from the Asset Inventory via `savelookup` tables, in parser (ingest-time), query-time, and automatic-lookup modes, plus a Hyperautomation refresh flow.
  - **UEBA behavioural anomaly detection**: baseline ANY signal (security or not) per (action, principal), score the live 24h window with a z-score, and surface SPIKE/DROP/SILENT/NEW deviations; deploy as a persisted baseline lookup, a scheduled PowerQuery detection rule, a nightly refresh, and a dashboard.
  - **Ingest health monitoring (per device)**: per-firewall/endpoint/server anomaly detection on a 7-day hour-of-day seasonal baseline rebuilt daily: volume spike/drop (z-score), ingest lag (p95 over SLA), ingest loss (a device went silent), and parser drift; deploys per-device baseline lookups, scheduled PowerQuery detections, an ingest-loss watchdog flow, a dashboard, and an email-notification flow for every failure.
  - **Custom detection exclusions**: suppress known-good noise in a STAR Custom Detection rule for all three rule types. Single-event (`events`) and correlation (`correlation`) rules carry the exclusion as an inline `AND NOT (<field> in:anycase (...))` negative list in the boolean S1QL body (correlation appends it to each sub-query in `correlationParams`). Scheduled (`scheduled`) rules key against a CSV exclusion list (assets by IP/CIDR/host, or custom domains/users/values) loaded as an SDL lookup and applied with a lookup anti-join (`| lookup ... | filter excl = null`); the scheduled path deploys the lookup table, the rule, an exclusion-effectiveness dashboard, and (for `=:cidr`/`=:wildcard`, which the STAR validator rejects) a Hyperautomation detection flow that posts a UAM alert, plus an optional source-of-truth refresh.
  - **Risk-Based Alerting (RBA)**: publish noisy-but-interesting observations as low-noise risk events into a `risk` index, accumulate risk per user/host object (amplified by asset risk factors), and fire one high-fidelity alert only when a 24h cumulative-score or 7d multi-MITRE-tactic threshold is crossed; deploys contributors, a risk-factor table, a scheduled collector flow, four incident rules, and a dashboard.
  - **Detection as Code (DaC)**: Manage Custom Detection rules from Git with the console's native Detection as Code engine: YAML rules plus a manifest per console, adopt existing rules with `dac_export`, review with `dac_diff` on pull request, apply on merge through the official SentinelOne `detection-as-code` reference workflow (GitHub Actions; CLI mode for GitLab and Azure).
  - **Alert noise reduction**: find the (source, signature) pairs dominating the alert queue and classify each as ingested-vs-S1-native, already-actioned (block/drop/sinkhole/reset), by severity, and signal-worth-keeping; then recommend an ingestion-severity filter (a console setting on the connector), deploy an auto-resolve Hyperautomation flow that closes already-mitigated alerts with a note, optionally preserve signal-worthy categories (e.g. C2/DGA) as one correlation rule, and ship a noise-vs-signal dashboard. Every product/source/signature/action value is discovered live; nothing is hardcoded.
  - **Custom detections with MITRE mapping**: a STAR rule has no MITRE field and its UAM alerts arrive without ATT&CK. A small JSON rule spec (name, severity, PowerQuery, lookback, interval, tactic/technique list) renders into a scheduled Hyperautomation watchdog that runs the query and posts the UAM alert with `attacks[]` on each `finding_info.related_events[]` entry, so the alert carries `mitreTactics` / `mitreTechniques`. Converts an existing scheduled STAR rule with `--from-rule`.
  - **Query slicing**: run a long-window PowerQuery as parallel time slices through the LRQ API and merge the results client-side with explicit sum / min / max rules that refuse non-additive columns. Primary path: `powerquery_run` with `slices` and `merge`; `scripts/lrq_sliced.py` is the host-only runner.
  - **Unprotected endpoints report**: read-only report of Active Network Discovery devices missing EPP, from the asset_inventory_* GraphQL tools. Each device is checked against every agent (by MAC, IP with the same gateway, and hostname) to separate false positives from real gaps. AD, Entra and cloud gap lists are added, with an optional PowerQuery telemetry check and an optional dashboard template.
  - **Case Management onboarding**: checks whether the account or site inherits its case creation rules (unlinking only on the user's yes), deploys six starter rules mapped to MITRE ATT&CK tactics with grouping and default tasks (`assets/case_creation_rules.json`), and proves them with a test alert that must open a case.
  - **Detection testing**: proves a detection before it goes live (platform coverage, real-data validation with field coverage, synthetic query proof, alert proof, real-telemetry proof with harmless lookalikes, native versus custom, A/B), with every result labelled simulated, real telemetry or real data.
  - **PQC readiness**: shows where quantum-vulnerable cryptography sits and how far post-quantum migration has gone, from native EDR runtime signals (no collector) and a read-only RemoteOps crypto inventory delivered to the Data Lake, with a three-tab dashboard, coverage checks and optional detection drafts.
  - **RemoteOps results to SDL**: runs a Data Collection script on explicit endpoints and lands its results as structured, queryable events with no parser, judging delivery by the records rather than the task status.
  - **Incident post-mortem report**: turns an incident on one or more hosts into a customer-owned, self-contained HTML report that prints to PDF, plus guarded Markdown, built read-only from the console and the Data Lake with the Python standard library (`scripts/postmortem/`). Collection is planned for the community `s1-secops-mcp` and recorded in a coverage manifest, each host is analysed in isolation, and every executed query is printed verbatim in Annex Q. Guards refuse vendor branding and unfinished placeholders. Nothing is deployed to the tenant.
- Parameterized templates under `assets/` (savelookup queries, enrichment parser, dashboard skeleton, STAR detection envelope, threat-response and refresh workflows, native Detection as Code repository templates in `assets/dac-native/`) driven by tokens such as `{{PREFIX}}`, `{{DATASOURCE_NAME}}`, `{{PARSER_NAME}}`, `{{SITE_ID}}`, `{{ACCOUNT_ID}}`.

**Depends on:** `sdl-log-parser` (parser/OCSF), `powerquery` (datasource + savelookup), `sdl-dashboard` (dashboard), `mgmt-console-api` (STAR rules, site/scope), `sdl-api` (deploy config, ingest), `hyperautomation` (response/refresh flows).

**Playbooks:** `references/data-source-onboarding.md`, `references/asset-enrichment.md`, `references/ueba-anomaly-detection.md`, `references/ingest-health-monitoring.md`, `references/custom-detection-exclusions.md`, `references/risk-based-alerting.md`, `references/detection-as-code.md`, `references/alert-noise-reduction.md`, `references/custom-detection-mitre-mapping.md`, `references/query-slicing.md` (long-window queries with `powerquery_run` `slices` + `merge`), `references/unprotected-endpoints.md`, `references/case-management-onboarding.md`, `references/detection-testing.md`, `references/pqc-readiness.md`, `references/remoteops-to-sdl.md`, `references/incident-postmortem.md`. Add new solutions as `references/<solution>.md` plus templates, and name them in the skill description so they trigger.

Full reference: `sdl-solutions/SKILL.md`

---

## soc-investigator

**Triggers on:** running an autonomous, staged DFIR investigation of SentinelOne alerts, rather than a one-off query or hunt. "investigate these alerts", "run a SOC investigation", "triage alert <id>", "short/medium/long investigation", "dig into third-party sources for this incident", "correlate this alert across M365/Entra/SharePoint".

**What it provides:**

- An investigation orchestrator with tool discovery, an interactive intake, and a previewed plan, then three depth modes: SHORT (alert data + entity extraction), MEDIUM (adds IOC enrichment and one PowerQuery per endpoint), and LONG (adds four deep forensic PowerQueries per endpoint plus SDL threat-intel correlation); with an optional opt-in expansion into third-party data sources (M365, Entra, SharePoint, etc.) for entity correlation and anomaly detection.
- Non-negotiable evidence discipline and verdict gates inherited from the Purple SOC Analyst standard and the SDL threat-hunt-and-correlation method: reconcile to ground truth, enrich every external IOC before a verdict, no CRITICAL / TRUE POSITIVE without threat-intel or MDR confirmation, calibrated confidence, and MITRE mapping. Detail in `references/evidence-and-verdict-discipline.md` and `references/correlation-and-hunt-methodology.md`.
- Case-aware triage: `case_for_alert` first, the whole case investigated as one incident, its notes and verdict read before the verdict, and findings written back to the case (note, IOCs, tasks, message, verdict) only on the user's yes.
- Structured, file-based outputs per investigation (entities, timelines, threat intel, enriched and forensic timelines, and reports).

**Depends on:** `mgmt-console-api`, `powerquery`, `sdl-api`, `sdl-log-parser`, `sdl-dashboard`, `hyperautomation`, and threat intelligence: the built-in `ti_vt_*` and `ti_shodan_*` tools, or any provider MCP you connect. Authored by Joel Mora (<joelm@sentinelone.com>).

Full reference: `soc-investigator/SKILL.md`

---

## threat-hunter

How a principal SOC analyst and incident-response hunter works, passed on as a skill: assume breach, hunt behaviour across every source, hunt the threats that matter this week, go deep only where the evidence earns it, and leave a report a SOC leader can act on.

**Triggers on:** proactive hunting with no alert to start from. "hunt across all our logs", "run a threat hunt", "hunt every ATT&CK tactic", "are we exposed to the latest critical CVEs", "hunt for exploitation of our KEV findings", "hunt for <named threat or campaign>", "run the hunter every day", "hunt for AI agent attack frameworks", "we have a red team exercise next week".

**What it provides:**

- A library of 402 role-based hunts across 14 ATT&CK tactics, 272 of them for agentic attack frameworks (ARTEX and 81 others) and the behaviour of attacking AI agents, with a sweep of those frameworks' published indicators. Each hunt names field roles (process command line, source IP, user) that are compiled against every connected source's real fields, so one hunt runs on every source that carries those roles. Sources with no matching roles are reported as blind spots.
- Three tiers: a Tier 0 baseline over every source, Tier 1 targeted hunts where Tier 0 found signal, and Tier 2 DFIR packs (83 queries) for the hosts, users and IPs a hit names.
- Threat-led hunting from the tenant's own vulnerability findings (KEV-listed, exploited in the wild, EPSS, exploit maturity, risk score), read through the XSPM findings GraphQL and ranked, then matched to CVE playbooks that select the hunts and DFIR queries for that kind of exposure.
- Continuous operation: run state with EWMA baselines, first-seen tracking and suppressions, per-tenant threshold overrides, and private hunt packs that add or replace hunts without changing the public library.
- A report through the sdl-solutions incident post-mortem engine as report type `hunt`, with coverage, findings, CVE and query annexes. Hunt hits are hypotheses: confirmed findings go to soc-investigator for verdicts.

**Depends on:** `powerquery`, `mgmt-console-api` (XSPM findings), `sdl-solutions` (post-mortem report engine), `soc-investigator` (hand-off), and threat intelligence for every IOC.

How it works, how comprehensive it is, and why it holds up for new CVEs and threats: [threat-hunter.md](threat-hunter.md). Full reference: `threat-hunter/SKILL.md`

---

## CLAUDE.md: SOC Analyst persona

`CLAUDE.md` is not a skill in the plugin sense; it is the operating persona loaded at session start.

It defines:

- **Mandatory session init:** enumerate SDL sources, triage open alerts in parallel, discover schemas per-source before writing any query
- **Evidence rules:** no fabrication, cite every fact to its tool call, mark every assumption explicitly
- **Anomaly checklist:** frequency, timing, geolocation, baseline deviation, new entity, privilege, chain
- **Classification gate:** no CRITICAL or TRUE POSITIVE verdict without independent threat intelligence confirmation
- **Optional exposure intel:** when `SHODAN_API_KEY` is stored, external IPs can also be checked with `ti_shodan_host` for open ports, services, CVEs, owner and tags; this complements the VirusTotal verdict and never replaces it ([mcp-tools.md](./mcp-tools.md))
- **Confidence language:** "confirmed" / "consistent with" / "suggests" / "possible", calibrated to evidence weight
- **Investigation workflow:** triage → enrichment → infrastructure pivot → cross-source correlation → MITRE mapping → composite risk score → report
- **SOC report:** on request, a `.docx` with an executive summary, incident timeline, affected assets, IOC table with threat-intel verdicts, threat actor profile, MITRE ATT&CK mapping, root cause, threat-intel summary, actions taken and recommendations

`s1-secops-mcp` exposes it as an MCP resource (`sentinelone://soc-context`) and prompt (`soc_analyst`). Edit `s1-secops-skills/CLAUDE.md` and restart the MCP server to change Claude's operating behaviour.
