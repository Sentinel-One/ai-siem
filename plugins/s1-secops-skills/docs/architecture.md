# Architecture

This document explains how the layers of the SentinelOne AI analyst stack fit together, top-down: the CLAUDE.md operating instructions that drive every session, the four orchestrator skills (`sdl-solutions`, `soc-investigator`, `threat-hunter` and `detection-lab`), the primitive skills, and the MCP server that reaches the live APIs.

---

## The layers

The stack runs top-down: CLAUDE.md decides what to do and invokes skills. Four orchestrator
skills drive the primitive skills: `sdl-solutions` for whole solutions, `soc-investigator` for one
alert or case, `threat-hunter` for hunting with no alert, and `detection-lab` for building and
proving one detection. The skills reach the live APIs through
the MCP server.

```mermaid
flowchart TD
    CLAUDE["<b>CLAUDE.md</b><br/>Main instruction layer: SOC Analyst persona, session protocol,<br/>evidence rules, investigation workflow, classification gates.<br/>Loaded as a resource via s1-secops-mcp at session start.<br/>Decides what to do and invokes skills as needed."]

    subgraph ORCH["Orchestrator skills (SKILL.md)"]
        SOL["<b>sdl-solutions</b><br/>Packaged solutions. On a #quot;deploy / onboard / monitor<br/>a whole solution#quot; request it runs first, collects parameters,<br/>previews, then drives the primitive skills below in dependency order.<br/>Skipped when the ask is a single query, parser, or workflow."]
        INV["<b>soc-investigator</b><br/>Investigation: staged triage of one alert or case to a verdict,<br/>or an alert-agnostic sweep of a time window for MITRE-mapped TTPs."]
        HUNT["<b>threat-hunter</b><br/>Hunting: every ATT&CK tactic across every source with no alert,<br/>plus hunts from the tenant's own exploitable CVEs."]
        LAB["<b>detection-lab</b><br/>Detection engineering: one rule designed from the tenant's fields,<br/>proven to fire with a real alert, and tuned on evidence.<br/>Brings in detections.ai rules and indicators."]
        HUNT -->|hands what it confirms| INV
        HUNT -->|a proven hunt becomes a rule| LAB
    end

    subgraph PRIM["Primitive skills (SKILL.md): procedural knowledge the assistant reads when a request triggers them"]
        PQ["<b>powerquery</b><br/>PowerQuery authoring and execution"]
        DASH["<b>sdl-dashboard</b><br/>Dashboard JSON authoring and deployment"]
        PARSER["<b>sdl-log-parser</b><br/>Parser authoring and validation"]
        HA["<b>hyperautomation</b><br/>Workflow JSON authoring and import"]
        SDLAPI["<b>sdl-api</b><br/>SDL log ingest and config file ops"]
        MGMT["<b>mgmt-console-api</b><br/>Mgmt Console REST, UAM, Purple AI, HA"]
        PQ ~~~ HA
        DASH ~~~ SDLAPI
        PARSER ~~~ MGMT
    end

    subgraph MCP["MCP Server: live API access, outside the Cowork sandbox proxy"]
        S1MCP["<b>s1-secops-mcp</b><br/>PowerQuery, SDL API, Hyperautomation, Mgmt REST, UAM, UAM ingest,<br/>Case Management, Detection as Code, Asset Inventory, Purple AI questions,<br/>built-in VirusTotal and Shodan lookups, skill reference and sandboxed scripts"]
        OPT["<b>optional (your choice)</b><br/>other MCP servers from their official sources, e.g. another<br/>threat-intel provider (see connect-optional-tools.md)"]
    end

    CLAUDE -->|invokes skills| ORCH
    ORCH -->|orchestrates| PRIM
    PRIM -->|call MCP tools, which reach the APIs| MCP
```

---

## How the layers interact

### CLAUDE.md

`CLAUDE.md` defines the operating persona for every session: Principal SOC Analyst. It contains:

- Mandatory session initialization protocol (enumerate SDL sources, triage alerts in parallel)
- Evidence discipline rules (no fabrication, cite sources inline, mark assumptions explicitly)
- Investigation workflow (triage, enrichment, correlation, MITRE mapping, risk scoring)
- Alert classification rules (no CRITICAL verdict without independent threat intel confirmation)
- Anomaly detection checklist (frequency, timing, geolocation, privilege, chain anomalies)

`s1-secops-mcp` exposes `CLAUDE.md` as an MCP resource (`sentinelone://soc-context`) and prompt (`soc_analyst`). The assistant reads it at session start. The file lives in `s1-secops-skills/CLAUDE.md`; editing it and restarting the MCP server immediately changes the assistant's operating behaviour.

### s1-secops-mcp

A local Node.js process (or the Docker image, started by the host launcher) that runs on the user's machine, outside the Cowork sandbox, over stdio. Because the Cowork sandbox proxy blocks outbound HTTPS to `*.sentinelone.net` by default, all API calls go through this server. It reads credentials from environment variables, then the OS keychain, and masks token values in every tool response and log line. Each user runs their own instance with their own credentials. The remote edition (`mcp/s1-secops-mcp/http/`) serves the same tools over authenticated HTTP to clients that connect over the network, such as Copilot Studio and the Gemini, ChatGPT and Grok web apps ([remote-server.md](remote-server.md)).

Every request the server sends, to the console, SDL, HEC, VirusTotal and Shodan, carries `User-Agent: s1-secops-mcp/<version>`, and Purple AI requests carry the same string as their `userAgent`. The skills' host-side Python clients send `User-Agent: s1-secops-skills/<plugin version>`. Use these labels to find or filter this traffic in proxy and audit logs.

Bulk results do not have to pass through the model's context: `powerquery_run`, `s1_api_get`, `s1_api_post`, `s1_api_download` and `ha_export_workflow` take an `outputFile` (an absolute path inside `S1_OUTPUT_DIRS`, default home and temp; files are created mode 0600 and never overwritten unless `overwrite` is true) and return a summary instead.

It registers 81 MCP tools across eleven groups. The four VirusTotal and Shodan tools are listed only when their API key is stored, so a client sees 77 tools with no threat-intel keys, 79 with VirusTotal only, and 81 with both (one fewer where Python 3.10 or later is missing, because `skill_script_run` needs it):

| Group | Tools | API surface |
|---|---|---|
| PowerQuery | `powerquery_enumerate_sources`, `powerquery_run` (PQ or LOG, `slices` + `merge`, `outputFile`, `summary`), `powerquery_schema_discover`, `powerquery_lint` | SDL LRQ API |
| Mgmt Console | `s1_api_get`, `s1_api_post`, `s1_api_put`, `s1_api_patch`, `s1_api_delete`, `s1_api_download`, `uam_list_alerts`, `uam_get_alert`, `uam_add_note`, `uam_set_status`, `uam_set_verdict`, `uam_assign_alert`, `uam_available_actions`, `purple_ai_alert_summary`, `purple_ai_query` | S1 REST API v2.1 + UAM GraphQL + Purple AI GraphQL |
| Threat intelligence | `ti_vt_lookup`, `ti_vt_relationship` (with `VIRUSTOTAL_API_KEY`), `ti_shodan_host`, `ti_shodan_dns` (with `SHODAN_API_KEY`) | VirusTotal API v3, Shodan API |
| SDL | `sdl_list_files`, `sdl_get_file`, `sdl_parser_lint`, `sdl_dashboard_validate`, `sdl_put_file`, `sdl_delete_file`, `sdl_list_dashboards`, `sdl_get_dashboard`, `sdl_create_dashboard`, `sdl_share_dashboard`, `sdl_save_dashboard_layout`, `sdl_delete_dashboard`, `sdl_datatable_list`, `sdl_datatable_get`, `sdl_datatable_quota`, `sdl_datatable_get_content`, `sdl_datatable_create`, `sdl_datatable_put_content`, `sdl_datatable_update`, `sdl_datatable_delete`, `hec_ingest` | SDL config, dashboards, datatables (`/sdl/v2/api/datatables`, Bearer) and event collector |
| Hyperautomation | `ha_list_workflows`, `ha_get_workflow`, `ha_import_workflow`, `ha_export_workflow`, `ha_delete_workflow` | HA public + v1 API |
| UAM Ingest | `uam_ingest_alert`, `uam_post_alert` | UAM Alert Interface (`/v1/alerts`) |
| Detection as Code | `dac_export`, `dac_diff`, `dac_apply` | Custom detection rules `export-vcs` and `parse-vcs` (REST v2.1) |
| Detection Lab | `detection_prove` | Custom detection rules (REST v2.1), HEC, UAM GraphQL |
| Skill reference and scripts | `s1_api_search_endpoints`, `s1_api_describe_endpoint`, `ha_find_action`, `skill_script_run` | None: the bundled API reference, the Hyperautomation action library and the audited offline skill scripts, run in a sandbox |
| Asset Inventory | `asset_inventory_counts`, `asset_inventory_search`, `asset_inventory_get`, `asset_inventory_filter_values` | Asset Inventory GraphQL (`/web/api/v2.1/graphql`) |
| Case Management | `case_list`, `case_get`, `case_for_alert`, `case_metadata`, `case_rules`, `case_create`, `case_update`, `case_triage`, `case_add_note`, `case_task`, `case_iocs`, `case_post_message`, `case_alerts`, `case_files`, `case_watchers`, `case_assets`, `case_rule_apply`, `case_rules_scope` | Case Management GraphQL (`/web/api/v2.1/cases/graphql`) |

Two credentials split the ingest surface: `hec_ingest` uses the SDL Log Write Key (`S1_HEC_TOKEN`), and the UAM Ingest tools use the console API token (see [credentials.md](./credentials.md)). Indicators have no separate ingest path: they ride inside the alert, in `finding_info.related_events[]`.

**Read-only by default.** One gate in the server (`lib/access.js`) classifies every tool as Read (42), Write (34) or Conditional (5). Unless `S1_READ_ONLY=false` is set, any call that would change the tenant is refused before a network request is made; read and query calls always run. When write is enabled, a write is still refused if no console token is configured (except `hec_ingest`) or the token is a JWT that has expired, and each allowed write logs one stderr audit line with no bodies or tokens. The console role of the token's user remains the authoritative control. Details and the per-tool lists: [read-only.md](./read-only.md).

Full tool reference: [mcp-tools.md](./mcp-tools.md)

### Purple AI and built-in threat intelligence

These tools are part of s1-secops-mcp, written in this repo with Node's built-in `fetch` and no dependencies. All of them are read-only.

- **`purple_ai_query`** sends a natural-language question to Purple AI (`purpleLaunchQuery` on `/web/api/v2.1/graphql`) with the console API token, so it needs no extra key and is listed whenever the console is configured. It returns `MESSAGE` (a written answer) or `POWER_QUERY` (a PowerQuery plus time range). Purple AI does not run the query: Claude reviews it and runs it with `powerquery_run`. Each call is a new conversation and takes about 5 to 15 s.
- **`ti_vt_lookup` and `ti_vt_relationship`** call the VirusTotal API with `VIRUSTOTAL_API_KEY`: a report for a hash, IP, domain or URL (defanged input accepted), and one page of a relationship such as contacted domains, resolutions or related threat actors. `found:false` means VirusTotal has no record, not that the indicator is benign. A free key allows 4 lookups a minute and 500 a day, and some relationships need a premium key.
- **`ti_shodan_host` and `ti_shodan_dns`** call the Shodan API with `SHODAN_API_KEY`: open ports, services, CVEs, owner and tags for an external IP, and forward or reverse DNS for up to 25 names or IPs. Neither spends Shodan query credits. Shodan applies only to external (non-RFC1918) addresses.

At startup the server logs which of these are on, for example `Threat intel: Purple AI on, VirusTotal on, Shodan off (no SHODAN_API_KEY)`.

### Optional MCP servers

Any other MCP server runs next to s1-secops-mcp as its own entry in the client, installed by the user from its official source and supported by its own maintainers: the VirusTotal hosted MCP for VT Intelligence search and sandbox behaviour, SentinelOne's open-source purple-mcp, or another threat-intel provider. The skills are written provider-agnostic, so they use whichever threat-intel tools are connected. s1-secops-mcp's read-only setting does not apply to those servers. Setup per client: [connect-optional-tools.md](./connect-optional-tools.md).

### Skills (SKILL.md files)

Each skill folder contains a `SKILL.md` that the assistant reads when a relevant request triggers the skill. SKILL.md files encode:

- API endpoint paths and required field schemas (confirmed against live API, not just swagger)
- Non-obvious requirements and exact field names, confirmed by testing
- MCP tool guidance (which tool to use for which operation); the MCP tools are the primary path
- Host-only Python script reference for Claude Code or terminal use, where the scripts read the same environment variables or keychain entries

The skills are read-only procedural knowledge. They do not execute API calls directly when loaded: they instruct the assistant on *how* to use the MCP tools (and, on the host, the scripts) to execute operations correctly.

`sdl-solutions` is the umbrella skill in this layer: for a request to deploy one of the 16 packaged solutions ([list](./solutions/README.md)) it runs first, collects parameters, previews, and orchestrates the primitive skills in dependency order, instead of each skill being invoked independently.

---

## Authentication flow

Two credentials cover the API surfaces. The console service-user token (`S1_CONSOLE_API_TOKEN`) authorises the management, SDL and UAM surfaces. Raw log ingest to the event collector is the exception: it authorises with the SDL Log Write Key (`S1_HEC_TOKEN`).

```mermaid
flowchart LR
    CT["S1_CONSOLE_API_TOKEN"]
    HEC["S1_HEC_TOKEN"]
    VTK["VIRUSTOTAL_API_KEY"]
    SHK["SHODAN_API_KEY"]

    CT -->|"Authorization: ApiToken #lt;jwt#gt;"| MGMT["S1 Mgmt REST API"]
    CT -->|"Authorization: Bearer #lt;jwt#gt;"| SDLCFG["SDL config ops"]
    CT -->|"Authorization: ApiToken #lt;jwt#gt;"| UAMGQL["UAM GraphQL"]
    CT -->|"Authorization: ApiToken #lt;jwt#gt;"| PURPLE["Purple AI GraphQL"]
    CT -->|"Authorization: Bearer #lt;jwt#gt;"| LRQ["LRQ PowerQuery"]
    CT -->|"Authorization: Bearer #lt;jwt#gt;,<br/>POST /v1/alerts, S1-Scope required"| UAMING["UAM alert ingest"]

    HEC -->|"Authorization: Bearer #lt;write-key#gt;,<br/>host S1_HEC_INGEST_URL, no S1-Scope"| HECING["HEC log ingest"]

    VTK -->|"optional, ti_vt_* tools"| VT["VirusTotal API v3"]
    SHK -->|"optional, ti_shodan_* tools"| SH["Shodan API"]
```

`S1_CONSOLE_API_TOKEN` authorises every SDL config read, config write and log read, plus UAM alert ingest on `/v1/alerts` (which also needs an `S1-Scope` header) and the IOC endpoints. Raw log ingest to the event collector uses the SDL Log Write Key (`S1_HEC_TOKEN`) instead; [credentials.md](./credentials.md) explains why the two are not interchangeable.

Credential resolution, per value (highest priority first):

1. Environment variables (`S1_CONSOLE_URL`, `S1_CONSOLE_API_TOKEN`, `S1_HEC_INGEST_URL`, `S1_HEC_TOKEN`, `S1_SCOPE`, `VIRUSTOTAL_API_KEY`, `SHODAN_API_KEY`)
2. The OS keychain: service `sentinelone-mcp`, account `<profile>:<NAME>`, profile from `S1_PROFILE` (default `default`). macOS login keychain, Linux Secret Service, Windows Credential Manager.

There is no file fallback. Values are stored with `s1-secops-mcp setup` (or the Docker launcher's `setup` mode). Under Docker, the host launcher reads the keychain and passes the values to the container over stdin, so the MCP client config carries no secrets. The optional `VIRUSTOTAL_API_KEY` and `SHODAN_API_KEY` are stored by `setup` under the same service (`<profile>:<NAME>`). Details, the migration from `credentials.json`, and the limits of keychain protection: [credentials.md](./credentials.md).

---

## Sandbox proxy and why MCP is needed

The Cowork sandbox runs API calls through a proxy that blocks outbound HTTPS to arbitrary domains including `*.sentinelone.net`. The supported path is the **s1-secops-mcp local server**: it runs on your machine, outside the sandbox, so API calls go directly from your machine to SentinelOne with no allowlist change. Every skill is written to use it.

> **Note (allowlist):** an administrator can add `*.sentinelone.net` to the Claude Desktop network allowlist, which lets the skills' Python scripts reach the API from inside the sandbox. Those scripts read credentials from environment variables or the OS keychain, neither of which exists inside the sandbox, so this route still needs credentials supplied another way and is not a documented setup. Prefer the MCP server.

---

## Data flow in a typical investigation

```mermaid
sequenceDiagram
    actor User
    participant AI as AI assistant
    participant MCP as s1-secops-mcp

    User->>AI: "Investigate alert abc-123"
    Note over AI: reads CLAUDE.md instructions for investigation protocol
    AI->>MCP: uam_get_alert(abc-123)
    MCP-->>AI: alert details, indicators, notes, history
    AI->>MCP: s1_api_get(/agents, uuid)
    MCP-->>AI: asset context
    AI->>MCP: s1_api_get(/threats, filter=alert)
    MCP-->>AI: threat context

    Note over AI: reads powerquery SKILL.md, writes hunt query
    AI->>MCP: powerquery_enumerate_sources
    MCP-->>AI: confirm data sources present
    AI->>MCP: purple_ai_query(question) (optional)
    MCP-->>AI: suggested PowerQuery
    AI->>MCP: powerquery_run(hunt_query)
    MCP-->>AI: corroborating telemetry

    Note over AI: IOC extracted from telemetry
    AI->>MCP: ti_vt_lookup(hash)
    MCP-->>AI: multi-engine verdict
    AI->>MCP: ti_vt_relationship(ip, related_threat_actors)
    MCP-->>AI: attribution
    AI->>MCP: ti_shodan_host(ip)
    MCP-->>AI: exposed ports, services, host CVEs
    Note over MCP: or your org's approved threat-intel MCP,<br/>connected next to s1-secops-mcp

    Note over AI: generates SOC report (.docx) with verdict,<br/>MITRE mapping, IOC table, and recommendations
```

---

## Directory layout

The SecOps skills and their MCP server live in two folders of the ai-siem repo:

```text
ai-siem/
  .claude-plugin/marketplace.json   Plugin marketplace entry
  plugins/s1-secops-skills/
    CLAUDE.md                       SOC Analyst persona and operating instructions
    README.md                       Overview, install and upgrade
    THIRD_PARTY_NOTICES.md          Third-party components, licenses and service terms
    plugins/s1-secops-skills/docs/                           Detailed documentation (this folder)
      architecture.md               How all layers fit together (this file)
      installation.md               Install with Docker or Node
      docker.md                     The image and the host launchers
      credentials.md                Credential values, env + keychain resolution, setup, security model
      mcp-tools.md                  All MCP tool schemas and usage notes
      connect-optional-tools.md     Adding other MCP servers from their official sources
      read-only.md                  Read-only default and turning write on
      skills.md                     Per-skill capability reference
      testing.md                    Test coverage: what was validated, gotchas per surface
      upgrading.md                  Version-to-version upgrade steps
      detection-lab.md              Detection lab: design, prove and tune one detection
      detections-ai.md              detections.ai content to SentinelOne rules, hunts and IOCs
      solutions/                    SDL solution guides
      release-notes/                Release notes per version
    skills/
      mgmt-console-api/             Management Console REST + SDL + UAM + Purple AI
      powerquery/                   PowerQuery authoring and execution
      sdl-api/                      SDL log ingest and config file operations
      sdl-dashboard/                SDL dashboard authoring and deployment
      sdl-log-parser/               SDL log parser authoring and validation
      hyperautomation/              Hyperautomation workflow authoring and import
      sdl-solutions/                Repeatable SDL solution deployment (onboarding, enrichment)
      soc-investigator/             Autonomous DFIR alert investigation and correlation
      threat-hunter/                Proactive threat and CVE hunting across all sources
      detection-lab/                Design, prove and tune one custom detection; detections.ai intake
    scripts/build.sh                Builds the plugin and the per-skill .skill files
    dist/                           The .plugin bundle, the ten .skill files, and the GitHub Copilot and AWS Quick packages
  mcp/
    mcp/s1-secops-mcp/                  MCP server (Node.js): 81 tools, stdio; the remote HTTP edition in http/
    mcp/docker/                         One image for stdio and `serve` (HTTP), dispatcher, and the host keychain launchers
    mcp/deploy/                         Self-hosting kits for the remote edition on AWS, Azure and Google Cloud
    mcp/remote/                         Local installers for the remote edition on macOS and Windows
```
