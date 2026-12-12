# Zero to Hero: Claude Skills for SentinelOne

A practical onboarding guide for customers and partners new to Claude Skills. Read this start to finish (~20 minutes) and you'll understand what skills are, why they matter, and how to get a working SentinelOne AI analyst running in a Cowork project.

This guide assumes no prior exposure to Claude Skills, MCP, or Cowork. It covers concepts, installation, and day-to-day use.

- [1. What are Claude Skills?](#1-what-are-claude-skills)
- [2. How to use the skills](#2-how-to-use-the-skills)
- [3. Install in 30 minutes](#3-install-in-30-minutes)
- [4. Your first session](#4-your-first-session)
- [5. Walkthroughs by use case](#5-walkthroughs-by-use-case)
- [6. When things don't work](#6-when-things-dont-work)
- [7. Going deeper](#7-going-deeper)

---

## 1. What are Claude Skills?

### The 30-second version

A **skill** is a folder containing a `SKILL.md` file that teaches Claude how to do a specific job correctly. The SKILL.md encodes confirmed API field names, validated procedures, gotchas, and the right tool to call for each operation. When your request matches a skill's trigger description, Claude loads that skill on demand and follows it.

You don't pick skills manually. You describe the outcome you want in plain English, and Claude routes to the right skill (or several) automatically.

### Why skills matter

Without a skill, Claude has to guess at the things every API has too many of: field names, endpoint paths, required parameters, output shapes, version-specific behaviour. Guessing produces plausible-looking but broken code, wrong field references, and hallucinated fields. Skills replace guesswork with knowledge that has been validated against a live tenant.

For SentinelOne specifically: the Management Console exposes 781 operations across 111 tags. The SDL API has its own auth model, log ingest format, and configuration filesystem. PowerQuery has reserved-field rewrites, type-locked columns, and a per-call deadline that aggregates can blow through. STAR rules have one schema; PowerQuery Alerts have another. Skills capture all of this so Claude doesn't have to rediscover it on every request.

### The three-layer mental model

Three pieces work together in every session:

```text
CLAUDE.md            SOC Analyst persona, evidence rules, session protocol
       |
       v
MCP Server           Live API access from your machine, credentials from the OS keychain
  s1-secops-mcp      Up to 62 tools: PowerQuery, SDL, Mgmt REST, UAM, cases, UAM Ingest,
                     Hyperautomation, Purple AI questions, Detection as Code, Asset
                     Inventory, and built-in VirusTotal and Shodan lookups (listed
                     when their API keys are stored)
  optional           Other MCP servers you add from their official sources
       |
       v
Skills (SKILL.md)    Procedural knowledge: confirmed schemas, field requirements,
                     usage patterns, validated against live tenants
```

A useful analogy: **MCP servers are hands** (they touch the API), **skills are training manuals** (they say how to use the hands), and **CLAUDE.md is the job description** (it says what kind of work to do, in what order, with what discipline).

### How Claude decides which skill to load

Every skill's frontmatter has a `description` field listing trigger phrases and example requests. When you send a message, Claude scans your text against every available skill description and loads the matching ones. Triggers are deliberately broad: "hunt for PowerShell", "show me open alerts", "write a parser for this log", "build a dashboard panel" all map cleanly.

You can also be explicit. "Use the SDL log parser skill to..." or "switch to PowerQuery and..." both work, but you almost never need to. Describing the outcome is enough.

### What ships in this repo

| Skill | What it does |
|---|---|
| mgmt-console-api | Query and act on the Management Console: threats, alerts, agents, sites, RemoteOps, Deep Visibility, Hyperautomation, Purple AI, UAM. Includes the source-agnostic behavioural baselining + anomaly detection pipeline. |
| powerquery | Write, debug, and run PowerQuery for threat hunting, STAR detection rules, SDL dashboards, and statistical baseline / anomaly detection rule bodies. |
| sdl-api | Ingest events, run queries, and manage configuration files (parsers, dashboards, lookups) via the Singularity Data Lake API. |
| sdl-dashboard | Design, author, and deploy SDL dashboards: panels, tabs, parameters, and full dashboard JSON. |
| sdl-log-parser | Author and validate SDL log parsers for any log format, with OCSF field mapping by default. |
| hyperautomation | Design and generate Hyperautomation workflow JSON, with optional live console import. |
| sdl-solutions | Deploy packaged, repeatable SDL solutions from one short prompt. Sixteen solutions: data source onboarding (raw stream to OCSF, enrichment, dashboard, MITRE detections, threat-response flow), asset enrichment, UEBA anomaly detection, per-device ingest health, detection exclusions, Risk-Based Alerting, Detection as Code, alert noise reduction, custom detections with MITRE mapping, query slicing, and an unprotected endpoints report, Case Management onboarding, detection testing, PQC readiness, RemoteOps results to SDL, incident post-mortem report. Orchestrates the primitive skills above. |
| soc-investigator | Autonomous DFIR investigation of SentinelOne alerts (SHORT, MEDIUM, LONG) and alert-agnostic SWEEP hunts for MITRE-mapped TTPs, with IOC enrichment, strict verdict gates and a report with a query appendix. |
| threat-hunter | How a principal SOC analyst and IR hunter works, passed on as a skill: alert-free hunting of every ATT&CK tactic across every source, CVE-led hunts from the tenant's own exposure, continuous runs that report what is new, and a hunt report. |

Plus `CLAUDE.md` at the repo root, which transforms Claude into a **Principal SOC Analyst**: a structured investigator that runs the same enrichment, correlation, and reasoning process a senior analyst would, on every alert, every time.

### What this gets you (the outcomes)

| Outcome | How |
|---|---|
| Reduce L1 SOC workload by 70%+ | Automated triage, mandatory threat-intel enrichment, and verdict generation eliminate repetitive alert investigation. |
| Elevate every analyst to principal grade | Junior analysts get the same structured investigation framework as seniors. |
| External threat intelligence on every IOC | Mandatory enrichment on every IP, domain, hash, and URL before any verdict. |
| Mean investigation time under 5 minutes | 45-60 minute manual investigations compress to under 5 minutes. |
| Full data estate coverage | Queries OCSF-normalised logs, non-OCSF vendor logs, and raw syslog. Discovers field schemas dynamically per session. |
| Federated search across the data estate | Search and correlate across endpoint, network, identity, and cloud sources in a single session. |
| Every alert arrives with business context | Asset and identity enrichment auto-prioritises the queue by device criticality and account context. |
| New detections the same day a threat emerges | Emerging TTPs become validated, MITRE-mapped detections in hours, not weeks. |
| Onboard any new data source in minutes | Raw stream to OCSF-parsed, dashboarded, and detection-covered in one session. |
| Find threats hiding in app and business logs | Reaches beyond security telemetry into custom app logs, surfacing fraud no SIEM was watching. |
| Proactive anomaly detection at machine speed | Source-agnostic baselining flags signatureless deviations between analyst shifts. |
| Lower cost than the legacy SIEM model | Flat-rate, all-hot data lake economics plus negligible bring-your-own-AI run cost. |

---

## 2. How to use the skills

Your goal: ask Claude about your SentinelOne tenant in plain English and get correct, evidence-backed answers, dashboards, parsers, and workflows. You don't write any code, edit any SKILL.md files, or pick skills manually. You describe what you want and Claude routes the request.

Time to first value: about 30 minutes for the install, plus 5 minutes for your first real query.

There are three ways to interact with the skills once they're installed:

**1. Inside the Cowork project (the main path).** Open the `PrincipalSOCAnalyst` project in Claude Desktop and start a new chat. `CLAUDE.md` loads automatically, the session protocol runs (data source enumeration, alert triage in parallel), and every skill is one prompt away. This is where you'll spend almost all your time.

**2. From the terminal via Claude Code.** `cd` into the `s1-secops-skills` folder and run `claude`. The CLI reads `CLAUDE.md` on startup and the same skills are available. Useful for scripting, batch jobs, and CI hooks.

**3. From any Claude session with the plugin installed.** Copy the contents of `CLAUDE.md` into Settings, Custom Instructions (or the equivalent system prompt field) of any Claude session that has the `s1-secops-skills` plugin installed. Useful when you want the SOC Analyst persona somewhere outside Cowork.

Continue to [Section 3: Install](#3-install-in-30-minutes) to set this up.

---

## 3. Install in 30 minutes

The install is a Docker quick start: one image runs the `s1-secops-mcp` server, so the host needs Docker plus a small launcher script that reads your OS keychain. Rather than repeat it here, follow the steps in the **[README Quick start (Docker)](../README.md#1-quick-start-docker)**:

1. **Run the one install command** for your OS. It installs the launcher, adds the `s1-secops-mcp` entry to `claude_desktop_config.json` with your real path (the config holds no secrets), pulls the image, and asks for your credentials, which go into the OS keychain, never a file; the full reference is [`docs/credentials.md`](./credentials.md). The VirusTotal and Shodan API keys are optional: press Enter to skip either. Each one you store turns on the matching built-in lookup tools.
2. **Quit and reopen Claude Desktop.** It starts the MCP server itself; there is nothing to start in Docker Desktop.
3. **Install the plugin** (the latest `s1-secops-skills-v*.plugin` in the `dist/` folder) via Cowork → Customize → Browse plugins.

Then create a Cowork project named `PrincipalSOCAnalyst`, select a folder for it, and (optionally) drop your own [`CLAUDE.md`](https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/plugins/s1-secops-skills/CLAUDE.md) into the folder to customise the persona; the Docker image ships a default, so this is optional (to override it, set `S1_CLAUDE_MD_PATH`, see [`docs/docker.md`](./docker.md#claudemd-customization)). Never put tokens in the project folder.

For the same steps at full length, with project creation and the upgrade path, see [`docs/installation.md`](./installation.md). Every credential value is documented in [`docs/credentials.md`](./credentials.md). To add other MCP servers, such as your organisation's threat-intel provider, see [`docs/connect-optional-tools.md`](./connect-optional-tools.md).

**Read-only by default.** From release 1.5.5, s1-secops-mcp refuses any tool call that would change your tenant. Hunting, investigation and reporting need nothing more. Deploying dashboards, parsers, detections or workflows, ingesting data, and changing alert status, verdicts or notes need write access: run `install` again with `--read-write` (Windows: `-ReadWrite`) and restart Claude Desktop. Until then, Claude tells you what was refused and can hand you the deliverable as a file. See [`docs/read-only.md`](./read-only.md).

### Verify

Open the **PrincipalSOCAnalyst** project, start a new session, and run:

```text
smoke test s1 secops skills
```

Claude verifies connectivity to `s1-secops-mcp` and any other MCP you added, confirms each skill is loaded, and reports missing credentials or unreachable endpoints. To check the version, ask: `which version of s1-secops-skills is installed?`

If anything fails, jump to [Section 6: When things don't work](#6-when-things-dont-work).

---

## 4. Your first session

### What happens when you open the project

The moment you start a chat in `PrincipalSOCAnalyst`, Claude reads `CLAUDE.md` and runs the mandatory session protocol:

1. **Enumerates live `dataSource.name` values in your SDL.** This tells Claude exactly which sources are present (S1 internal, SentinelOne EDR, plus any third-party connectors like Okta, FortiGate, CloudTrail, Mimecast).
2. **Pulls open alerts in parallel** while enumeration runs.
3. **For any non-OCSF source it discovers, runs schema discovery** before authoring any query against it.

This isn't filler. It's why the answers you get later are correct: Claude never reuses cached field names from a previous session because parsers, reserved-field rewrites, and ingestion changes can drift between sessions.

### Three first prompts to try

Pick whichever feels most useful and run it:

**Triage**

```text
Triage today's open alerts and flag anything requiring immediate action.
```

Expect a ranked list with verdicts, IOCs, threat-intel enrichment, MITRE mapping, and recommended response actions.

**Hunt**

```text
Hunt for any process that opened a connection to a non-RFC1918 IP in the last 7 days, show me the top endpoints by hit count.
```

Expect a PowerQuery, validated against your data sources, executed, and a ranked endpoint table summarised in chat.

**Build**

```text
Build me a SOC overview dashboard with a threat timeline by confidence,
top 10 noisiest endpoints, failed logins over time, and an outbound
connection breakdown by direction. Deploy it to /dashboards/soc-overview.
```

Expect dashboard JSON authored, queries validated against your tenant, the dashboard deployed to SDL, and a confirmation back.

### How to read what Claude is doing

A few signals tell you which skill is running and what API surface is being used:

- **Tool calls named `mcp__s1-secops-mcp__*`** are the local MCP server. Names like `powerquery_run`, `s1_api_get`, `sdl_put_file`, `uam_list_alerts`, `ha_import_workflow` map cleanly to the skill they belong to.
- **`purple_ai_query`** asks Purple AI a question. It returns a written answer, or a PowerQuery that Claude then runs with `powerquery_run`.
- **`ti_vt_lookup` and `ti_vt_relationship`** are external threat intel from VirusTotal; **`ti_shodan_host` and `ti_shodan_dns`** are exposure and DNS lookups from Shodan. Shodan complements the threat-intel verdict, never replaces it. Tools from another provider's MCP, if you added one, appear under that server's name.
- **Skill load indicators** appear inline: Claude will mention "loading powerquery" or similar before it starts authoring a query.
- **Citations** appear in Claude's prose. Every fact ties back to a specific tool call, with no fabrication.

### What good output looks like

A correct response has three properties:

1. **Evidence-backed.** Numbers, IOCs, and verdicts cite the tool call that produced them.
2. **Calibrated language.** Claude uses "confirmed" / "consistent with" / "suggests" / "possible" deliberately, scaled to the strength of the evidence.
3. **No CRITICAL verdict without independent threat intel.** This is enforced by `CLAUDE.md`. If you see a CRITICAL classification, you'll see VirusTotal (or equivalent) corroboration alongside it.

If a response is missing any of these, push back. Claude will recheck and recalibrate.

---

## 5. Walkthroughs by use case

Each subsection has a sample prompt and what to expect. Run them in your `PrincipalSOCAnalyst` project.

### Threat hunting

Skill: `powerquery` (plus `mgmt-console-api` for execution).

```text
Find PowerShell scripts that encoded a Base64 command, group by endpoint,
and rank by hit count over the last 7 days.
```

What you'll get: a PowerQuery using `event.type`, `src.process.cmdline`, and `array_agg_distinct`, validated against your sources, run, and the top-N endpoints summarised. You can ask Claude to convert it to a STAR detection rule if it looks useful.

### Alert triage

Skills: `mgmt-console-api` (UAM tools) and `soc-investigator`.

```text
Triage alert ID abc123: get full details, check notes and history, enrich
any IOCs through threat intelligence, and give me a verdict.
```

What you'll get: the full alert payload, prior analyst notes, MDR verdict, asset criticality lookup, every external IOC enriched through threat intelligence (the built-in VirusTotal tools, or your provider's MCP), MITRE mapping, and a calibrated verdict. If the verdict is CRITICAL or TRUE POSITIVE, you'll see the threat intel evidence inline.

### Behavioural baselining and anomaly detection

Skill: `mgmt-console-api` (the `baseline_anomaly.py` pipeline) plus `powerquery` for the rule body.

```text
Build a 30-day behavioural baseline for Okta and show me anomalies for today.
Use day-of-week stratification.
```

What you'll get: schema auto-discovery to pick the right `principal_field` (e.g. `actor.user.email_addr` for Okta) and `action_field`, 30 daily slices run in parallel, a 24-hour live slice, and three anomaly classes returned: matched z-score deviations (spike or drop), silent pairs (active in baseline, zero today), and new-behaviour pairs (active today, no baseline at all).

For a recurring detection, ask Claude to productionise it as a PowerQuery Alert rule with a `| savelookup` baseline and `| lookup` join.

### Dashboard authoring

Skill: `sdl-dashboard` (plus `sdl-api` for deploy and `powerquery` for panel queries).

```text
Create a Purple AI usage dashboard showing queries by analyst over time
and a timeline of usage. Deploy it to /dashboards/purple-ai-usage.
```

What you'll get: dashboard JSON with the right panel types (timeseries, table, single value), every panel query validated against your tenant before deploy, and a confirmation that the dashboard is live in SDL.

### Log parser authoring

Skill: `sdl-log-parser` (plus `sdl-api` for end-to-end validation).

```text
Write an SDL parser for this Palo Alto syslog sample, with OCSF field
mapping:

  <paste raw log here>
```

What you'll get: a complete parser definition (`formats`, `patterns`, `lineGroupers`, `rewrites`, `discardAttributes`), OCSF field mapping, deploy to `/logParsers/<name>`, ingest of a test event, and a query confirming the fields appear correctly in SDL.

### Hyperautomation workflows

Skill: `hyperautomation`.

```text
Build a workflow that, when a Ransomware indicator fires, isolates the
affected endpoint, creates an IOC for the SHA1 hash, and sends a Slack
notification to #soc-alerts.
```

What you'll get: workflow JSON ready to import. If you ask Claude to import it, it does so via `ha_import_workflow`. Important note: workflows imported with a service user token are invisible to human users in the console UI. To surface one quickly, ask Claude to enable then deactivate it; for a permanent fix, use a personal console user token.

### SOC reporting

```text
Write a SOC Leader report for this investigation as a Word document:
executive summary, incident timeline, IOC table with VT verdicts, MITRE
mapping, root cause, and recommendations.
```

What you'll get: a structured `.docx` saved to your project folder, ready to share. If you keep a `reports/` subfolder in your project, Claude saves there by default and the report persists across sessions.

---

## 6. When things don't work

### "Skill didn't trigger"

Be more specific in your prompt. "Make a thing" is ambiguous; "build a Hyperautomation workflow that..." is unmissable. You can also be explicit: "Use the sdl-dashboard skill to..."

If a skill should have triggered and didn't, ask Claude `which skills are loaded for this session?` to confirm the plugin is wired up.

### MCP server not connecting (red dot in Cowork)

Most first-run failures are Docker not running, a value missing from the keychain, or (on macOS) a launcher stored under `~/Documents`, `~/Desktop` or `~/Downloads`, which Claude Desktop is not permitted to run (`Operation not permitted` in the MCP log; run the launcher's `install` again, which moves it to `~/.local/bin/`). Work through the troubleshooting table in the [README Quick start (Docker)](../README.md#1-quick-start-docker) first (Docker running, Docker Hub reachable, values present in the keychain per `s1-secops-mcp status`, restart Claude Desktop). A red `purple-mcp`, `virustotal` or `shodan` entry after an upgrade is left over from before 1.6.0: run the launcher's `install` again to remove it. For the full flowchart, MCP log tailing, and hand-testing the container with credentials, see [`docs/docker.md`](./docker.md#troubleshooting).

### "s1-secops-mcp is in read-only mode"

Expected: the server is read-only by default. If you intend to change the tenant, enable write as described in [`docs/read-only.md`](./read-only.md) and restart Claude Desktop.

### 401 / 403 errors

- **Token scope too low.** Read operations need Viewer or higher; response actions need IR Team or higher.

### Plugin upload failed

Fall back to per-skill `.skill` files in [the ai-siem `dist/` folder](../dist/). Double-click each `.skill` file to install, or upload one at a time via Browse plugins. The nine files are: `mgmt-console-api.skill`, `powerquery.skill`, `sdl-api.skill`, `sdl-dashboard.skill`, `sdl-log-parser.skill`, `hyperautomation.skill`, `sdl-solutions.skill`, `soc-investigator.skill`, `threat-hunter.skill`.

### "I imported a workflow but I can't see it in the console UI"

Workflows imported with a service user token are invisible to human users. Two ways to fix it:

- **Quickest, no token change:** ask Claude to enable the workflow and then deactivate it. That toggle surfaces it in the console UI without touching your config.
- **Permanent:** generate a personal console user token, store it under its own keychain profile (`s1-secops-mcp setup --profile personal`), run the server with `S1_PROFILE=personal`, and re-import.

### "Claude said something I don't believe"

Push back. Tell Claude you don't believe a specific claim and ask it to recheck the underlying tool call. The session protocol forbids fabrication; if Claude can't cite the evidence, it has to retract or recalibrate. This is by design.

### Need a deeper look

Ask Claude:

```text
smoke test s1 secops skills
```

It runs through the MCP server and every skill, reports what's healthy, and gives a precise error for anything that isn't.

---

## 7. Going deeper

### Read the full reference docs

| Doc | When to read it |
|---|---|
| [`docs/docker.md`](./docker.md) | Full Docker install reference: image tags, troubleshooting, upgrade, CLAUDE.md mount |
| [`docs/installation.md`](./installation.md) | Full install walkthrough: keychain setup, launcher config, plugin, verify, upgrade |
| [`docs/architecture.md`](./architecture.md) | Data flow, auth model, sandbox proxy explanation |
| [`docs/skills.md`](./skills.md) | Per-skill capability reference |
| [`docs/mcp-tools.md`](./mcp-tools.md) | Every MCP tool with usage notes |
| [`docs/credentials.md`](./credentials.md) | Every credential value, keychain setup, migration, and the security model |
| [`docs/connect-optional-tools.md`](./connect-optional-tools.md) | Add other MCP servers from their official sources: VirusTotal hosted MCP, SentinelOne purple-mcp, other threat-intel providers |
| [`docs/sdl-dashboard.md`](./sdl-dashboard.md) | Every supported panel type with confirmed JSON examples |
| [`docs/testing.md`](./testing.md) | Test coverage matrix and confirmed API field requirements |
| [`mgmt-console-api/SKILL.md`](../skills/mgmt-console-api/SKILL.md) | Confirmed field schemas and required parameters per endpoint |

### Operate at scale

Once you're past first-run, the next leverage points are:

- **Schedule recurring tasks** with `coworkScheduledTasksEnabled: true` (it's already in the config snippet above). Examples: nightly behavioural baseline refresh, hourly alert digest to Slack, weekly threat summary as a `.docx`.
- **Productionise hunts as detection rules.** Anything you find useful in chat can be promoted to a recurring detection.
- **Add custom data sources.** Author a parser, deploy it, and the skills handle every other source the same way (auto-discovery means no per-source hardcoding).

### Get help

- Re-run `smoke test s1 secops skills` whenever something feels off.
- File issues against the repo with the smoke test output attached.
- For SentinelOne API questions, the Community articles linked throughout this guide are the canonical references.

---

You're ready. Open the `PrincipalSOCAnalyst` project, start a new chat, and ask it to triage today's alerts. Everything else builds from there.
