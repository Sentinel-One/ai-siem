# Zero to Hero: SentinelOne SecOps Skills

A practical onboarding guide for customers and partners new to AI skills. Read this start to finish (~20 minutes) and you'll understand what skills are, why they matter, and how to get a working SentinelOne AI analyst running in Claude, Microsoft Copilot, AWS Quick, Gemini, ChatGPT or Grok.

This guide assumes no prior exposure to skills or MCP. It covers concepts, installation, and day-to-day use.

- [1. What are skills?](#1-what-are-skills)
- [2. How to use the skills](#2-how-to-use-the-skills)
- [3. Install in 30 minutes](#3-install-in-30-minutes)
- [4. Your first session](#4-your-first-session)
- [5. Walkthroughs by use case](#5-walkthroughs-by-use-case)
- [6. When things don't work](#6-when-things-dont-work)
- [7. Going deeper](#7-going-deeper)

---

<a id="1-what-are-claude-skills"></a>

## 1. What are skills?

### The 30-second version

A **skill** is a folder containing a `SKILL.md` file that teaches your AI assistant how to do a specific job correctly. Skills follow the open Agent Skills format, so Claude, GitHub Copilot, VS Code, Copilot Studio, AWS Quick, Gemini, ChatGPT, Codex and Grok all use the same skills (Copilot Studio, AWS Quick, and the ChatGPT, Gemini and Grok web apps as ZIP files). The SKILL.md encodes confirmed API field names, validated procedures, constraints, and the right tool to call for each operation. When your request matches a skill's trigger description, the assistant loads that skill on demand and follows it.

You don't pick skills manually. You describe the outcome you want in plain English, and the assistant routes to the right skill (or several) automatically. In the Gemini web app, pick the skill and the connector with `@` in each prompt.

### Why skills matter

Without a skill, an AI assistant has to guess at the things every API has too many of: field names, endpoint paths, required parameters, output shapes, version-specific behaviour. Guessing produces plausible-looking but broken code, wrong field references, and hallucinated fields. Skills replace guesswork with knowledge that has been validated against a live tenant.

For SentinelOne specifically: the Management Console exposes 843 operations across 120 tags. The SDL API has its own auth model, log ingest format, and configuration filesystem. PowerQuery has reserved-field rewrites, type-locked columns, and a per-call deadline that long aggregates can exceed. STAR rules have one schema; PowerQuery Alerts have another. Skills capture all of this so the assistant doesn't have to rediscover it on every request.

### The three-layer mental model

Three pieces work together in every session:

```mermaid
flowchart TD
    CLAUDE["<b>CLAUDE.md</b><br/>SOC Analyst persona, evidence rules, session protocol"]

    subgraph MCP["MCP Server: live API access from your machine, credentials from the OS keychain"]
        S1MCP["<b>s1-secops-mcp</b><br/>Up to 81 tools (77 with no threat-intelligence key): PowerQuery, SDL, Mgmt REST,<br/>UAM, cases, UAM Ingest, Hyperautomation, Purple AI questions, Detection as Code,<br/>Asset Inventory, and built-in VirusTotal and Shodan lookups"]
        OPT["<b>optional</b><br/>Other MCP servers you add from their official sources"]
    end

    SKILLS["<b>Skills (SKILL.md)</b><br/>Procedural knowledge: confirmed schemas, field requirements,<br/>usage patterns, validated against live tenants"]

    CLAUDE --> MCP
    MCP --> SKILLS
```

A useful analogy: **MCP servers are hands** (they touch the API), **skills are training manuals** (they say how to use the hands), and **CLAUDE.md is the job description** (it says what kind of work to do, in what order, with what discipline).

### How the assistant decides which skill to load

Every skill's frontmatter has a `description` field listing trigger phrases and example requests. When you send a message, the assistant matches your text against every available skill description and loads the matching ones. Triggers are deliberately broad: "hunt for PowerShell", "show me open alerts", "write a parser for this log", "build a dashboard panel" all map cleanly.

You can also be explicit. "Use the SDL log parser skill to..." or "switch to PowerQuery and..." both work, but you almost never need to. Describing the outcome is enough.

### What ships in this repo

Ten skills, one MCP server (`s1-secops-mcp`) and a persona (`CLAUDE.md` at the repo root, with a matching agent file for Copilot and operating guide for AWS Quick), which turns your assistant into a **Principal SOC Analyst** that runs a senior analyst's enrichment, correlation and reasoning on every alert. What each skill does: [skills.md](./skills.md). What it does and the value it brings: the [README](../README.md).

---

## 2. How to use the skills

Your goal: ask your AI assistant about your SentinelOne tenant in plain English and get correct, evidence-backed answers, dashboards, parsers, and workflows. You don't write any code, edit any SKILL.md files, or pick skills manually. You describe what you want and the assistant routes the request.

Time to first value: about 30 minutes for the install, plus 5 minutes for your first real query.

The ways to work with the skills once they're installed:

**1. Claude: the Cowork project.** Open the `PrincipalSOCAnalyst` project in Claude Desktop and start a new chat. `CLAUDE.md` loads automatically, the session protocol runs (data source enumeration, alert triage in parallel), and every skill is one prompt away. In Claude, this is where you'll spend almost all your time.

**2. Claude Code in the terminal.** `cd` into the `s1-secops-skills` folder and run `claude`. The CLI reads `CLAUDE.md` on startup and the same skills are available. Useful for scripting, batch jobs, and CI hooks.

**3. Any Claude session with the plugin installed.** Copy the contents of `CLAUDE.md` into Settings, Custom Instructions (or the equivalent system prompt field) of any Claude session that has the `s1-secops-skills` plugin installed. Useful when you want the SOC Analyst persona somewhere outside Cowork.

**4. GitHub Copilot CLI and VS Code.** Pick the `sentinelone-soc` agent, which carries the persona; the skills load the same way.

**5. Copilot Studio and AWS Quick.** The agent you build carries the persona as instructions or a reference document, and the skills are uploaded to it.

**6. Gemini web app.** Turn on **Task** mode, then type `@` to pick a skill and `@` again to pick the connector. See the [Gemini user guide](./gemini-user-guide.md).

**7. ChatGPT and Codex.** In ChatGPT, open your SecOps project and pick the server with `@`. In Codex, start in the folder that holds `AGENTS.md`. See the [ChatGPT user guide](./chatgpt-user-guide.md).

**8. Grok.** In Grok Build, start `grok` in the folder that holds `AGENTS.md`. On the web, start a new chat and name the skill you want. See the [Grok user guide](./grok-user-guide.md).

Continue to [Section 3: Install](#3-install-in-30-minutes) to set this up.

---

## 3. Install in 30 minutes

The install is a Docker quick start: one image runs the `s1-secops-mcp` server, and a small launcher script reads your OS keychain. Follow the quick start for your client on **[Supported clients](./clients.md)**, or the full **[installation guide](./installation.md)**. Either way you install the MCP server and the skills, and your credentials go to the OS keychain ([credentials.md](./credentials.md)). Copilot Studio and the Gemini, ChatGPT and Grok web apps use the [remote edition](./remote-server.md) instead, which reads credentials from the server's secret store.

In Claude Desktop, create a Cowork project named `PrincipalSOCAnalyst` and select a folder for it. The image ships a default [`CLAUDE.md`](../CLAUDE.md); to use your own, see [CLAUDE.md customization](./docker.md#claudemd-customization). Never put tokens in the project folder.

**Read-only by default.** Hunting, investigation and reporting work out of the box. Deploying, ingesting and changing alerts need write access: see [read-only.md](./read-only.md).

### Verify

Open the **PrincipalSOCAnalyst** project (Claude) or a session with your SOC agent (Copilot, AWS Quick), and run:

```text
smoke test s1 secops skills
```

The assistant verifies connectivity to `s1-secops-mcp` and any other MCP you added, confirms each skill is loaded, and reports missing credentials or unreachable endpoints. To check the version, ask: `which version of s1-secops-skills is installed?`

If anything fails, jump to [Section 6: When things don't work](#6-when-things-dont-work).

---

## 4. Your first session

### What happens when you open the project

In Claude, the moment you start a chat in `PrincipalSOCAnalyst`, Claude reads `CLAUDE.md`; in other clients the `sentinelone-soc` agent or your Quick agent carries the same protocol. Either way the assistant runs the mandatory session protocol:

1. **Enumerates live `dataSource.name` values in your SDL.** This tells the assistant exactly which sources are present (S1 internal, SentinelOne EDR, plus any third-party connectors like Okta, FortiGate, CloudTrail, Mimecast).
2. **Pulls open alerts in parallel** while enumeration runs.
3. **For any non-OCSF source it discovers, runs schema discovery** before authoring any query against it.

This isn't filler. It's why the answers you get later are correct: the assistant never guesses field names. It reads them from a per-project schema cache that expires and is refreshed per source, because parsers, reserved-field rewrites, and ingestion changes drift over time.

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

### How to read what the assistant is doing

A few signals tell you which skill is running and what API surface is being used:

- **Tool calls named `mcp__s1-secops-mcp__*`** are the local MCP server. Names like `powerquery_run`, `s1_api_get`, `sdl_put_file`, `uam_list_alerts`, `ha_import_workflow` map cleanly to the skill they belong to.
- **`purple_ai_query`** asks Purple AI a question. It returns a written answer, or a PowerQuery that the assistant then runs with `powerquery_run`.
- **`ti_vt_lookup` and `ti_vt_relationship`** are external threat intel from VirusTotal; **`ti_shodan_host` and `ti_shodan_dns`** are exposure and DNS lookups from Shodan. Shodan complements the threat-intel verdict, never replaces it. Tools from another provider's MCP, if you added one, appear under that server's name.
- **Skill load indicators** appear inline: the assistant will mention "loading powerquery" or similar before it starts authoring a query.
- **Citations** appear in the assistant's prose. Every fact ties back to a specific tool call, with no fabrication.

### What good output looks like

A correct response has three properties:

1. **Evidence-backed.** Numbers, IOCs, and verdicts cite the tool call that produced them.
2. **Calibrated language.** The assistant uses "confirmed" / "consistent with" / "suggests" / "possible" deliberately, scaled to the strength of the evidence.
3. **No CRITICAL verdict without independent threat intel.** This is enforced by `CLAUDE.md`. If you see a CRITICAL classification, you'll see VirusTotal (or equivalent) corroboration alongside it.

If a response is missing any of these, push back. The assistant will recheck and recalibrate.

---

## 5. Walkthroughs by use case

Each subsection links to a prompt in [Example prompts](./example-prompts.md) and says what to expect. Run them in your `PrincipalSOCAnalyst` project.

### Ad hoc PowerQuery hunt

Skill: `powerquery`. For a proactive hunt across every source and ATT&CK tactic, use `threat-hunter` ([threat-hunter.md](./threat-hunter.md)).

Prompt: the Base64 PowerShell hunt in [Threat hunting](./example-prompts.md#threat-hunting).

What you'll get: a PowerQuery using `event.type`, `src.process.cmdline`, and `array_agg_distinct`, validated against your sources, run, and the top-N endpoints summarised. You can ask the assistant to turn it into a detection and prove it fires (`detection-lab`, [detection-lab.md](./detection-lab.md)) if it looks useful.

### Alert triage

Skills: `mgmt-console-api` (UAM tools) and `soc-investigator`.

Prompt: any triage prompt in [Investigation](./example-prompts.md#investigation).

What you'll get: the full alert payload, prior analyst notes, MDR verdict, asset criticality lookup, every external IOC enriched through threat intelligence (the built-in VirusTotal tools, or your provider's MCP), MITRE mapping, and a calibrated verdict. If the verdict is CRITICAL or TRUE POSITIVE, you'll see the threat intel evidence inline.

### Behavioural baselining and anomaly detection

Skill: `mgmt-console-api` (the `baseline_anomaly.py` pipeline) plus `powerquery` for the rule body.

Prompt: the 30-day Okta baseline in [Baselines and anomalies](./example-prompts.md#baselines-and-anomalies).

What you'll get: schema auto-discovery to pick the right `principal_field` (e.g. `actor.user.email_addr` for Okta) and `action_field`, 30 daily slices run in parallel, a 24-hour live slice, and three anomaly classes returned: matched z-score deviations (spike or drop), silent pairs (active in baseline, zero today), and new-behaviour pairs (active today, no baseline at all).

The packaged UEBA solution goes further: robust percentile scoring by default and ten behavioural detections, deployed as rules and a dashboard. See [UEBA anomaly detection](./solutions/ueba-anomaly-detection.md).

For a recurring detection, ask the assistant to productionise it as a PowerQuery Alert rule with a `| savelookup` baseline and `| lookup` join.

### Dashboard authoring

Skill: `sdl-dashboard` (plus `sdl-api` for deploy and `powerquery` for panel queries).

Prompt: the Purple AI usage dashboard in [Dashboards](./example-prompts.md#dashboards).

What you'll get: dashboard JSON with the right panel types (timeseries, table, single value), every panel query validated against your tenant before deploy, and a confirmation that the dashboard is live in SDL.

### Log parser authoring

Skill: `sdl-log-parser` (plus `sdl-api` for end-to-end validation).

Prompt: the Palo Alto parser in [Log parsers](./example-prompts.md#log-parsers).

What you'll get: a complete parser definition (`formats`, `patterns`, `lineGroupers`, `rewrites`, `discardAttributes`), OCSF field mapping, deploy to `/logParsers/<name>`, ingest of a test event, and a query confirming the fields appear correctly in SDL.

### Hyperautomation workflows

Skill: `hyperautomation`.

Prompt: the endpoint isolation workflow in [Workflows](./example-prompts.md#workflows).

What you'll get: workflow JSON ready to import. If you ask the assistant to import it, it does so via `ha_import_workflow`. Important note: workflows imported with a service user token are hidden from people in the console UI until they are published. Ask the assistant to publish the workflow after the import, or use a personal console user token.

### SOC reporting

Prompt: the SOC Leader report in [Reports](./example-prompts.md#reports).

What you'll get: a structured `.docx` saved to your project folder, ready to share. If you keep a `reports/` subfolder in your project, the assistant saves there by default and the report persists across sessions.

---

## 6. When things don't work

### "Skill didn't trigger"

Be more specific in your prompt. "Make a thing" is ambiguous; "build a Hyperautomation workflow that..." is unmissable. You can also be explicit: "Use the sdl-dashboard skill to..."

If a skill should have triggered and didn't, ask the assistant `which skills are loaded for this session?` to confirm the plugin is wired up.

### MCP server not connecting (red dot in Cowork)

Most first-run failures are Docker not running, a value missing from the keychain, or (on macOS) a launcher stored under `~/Documents`, `~/Desktop` or `~/Downloads`, which Claude Desktop is not permitted to run (`Operation not permitted` in the MCP log; run the launcher's `install` again, which moves it to `~/.local/bin/`). Work through the [Docker troubleshooting table](./docker.md#2-tail-the-mcp-log-file) first (Docker running, Docker Hub reachable, values present in the keychain per `s1-secops-mcp status`, restart Claude Desktop). A red `purple-mcp`, `virustotal` or `shodan` entry after an upgrade is left over from an older release: run the launcher's `install` again to remove it. For the full flowchart, MCP log tailing, and hand-testing the container with credentials, see [`plugins/s1-secops-skills/docs/docker.md`](./docker.md#troubleshooting).

### "s1-secops-mcp is in read-only mode"

Expected: the server is read-only by default. If you intend to change the tenant, enable write as described in [`plugins/s1-secops-skills/docs/read-only.md`](./read-only.md) and restart Claude Desktop.

### 401 / 403 errors

- **Token scope too low.** Read operations need Viewer or higher; response actions need IR Team or higher.

### Plugin upload failed

Fall back to per-skill `.skill` files in [the ai-siem `dist/` folder](../dist/). Double-click each `.skill` file to install, or upload one at a time via Browse plugins. The ten files are: `mgmt-console-api.skill`, `powerquery.skill`, `sdl-api.skill`, `sdl-dashboard.skill`, `sdl-log-parser.skill`, `hyperautomation.skill`, `sdl-solutions.skill`, `soc-investigator.skill`, `threat-hunter.skill`, `detection-lab.skill`.

### "I imported a workflow but I can't see it in the console UI"

Workflows imported with a service user token are hidden from people until they are published. Two ways to fix it:

- **Quickest, no token change:** ask the assistant to publish the workflow. It then shows in the console UI as a shared draft that is not running.
- **Permanent:** generate a personal console user token, store it under its own keychain profile (`s1-secops-mcp setup --profile personal`), run the server with `S1_PROFILE=personal`, and re-import.

### "The assistant said something I don't believe"

Push back. Tell the assistant you don't believe a specific claim and ask it to recheck the underlying tool call. The session protocol forbids fabrication; if the assistant can't cite the evidence, it has to retract or recalibrate. This is by design.

### Need a deeper look

Ask the assistant:

```text
smoke test s1 secops skills
```

It runs through the MCP server and every skill, reports what's healthy, and gives a precise error for anything that isn't.

---

## 7. Going deeper

### Read the full reference docs

| Doc | When to read it |
|---|---|
| [`plugins/s1-secops-skills/docs/docker.md`](./docker.md) | Full Docker install reference: image tags, troubleshooting, upgrade, CLAUDE.md mount |
| [`plugins/s1-secops-skills/docs/installation.md`](./installation.md) | Full install walkthrough: keychain setup, launcher config, plugin, verify, upgrade |
| [`plugins/s1-secops-skills/docs/architecture.md`](./architecture.md) | Data flow, auth model, sandbox proxy explanation |
| [`plugins/s1-secops-skills/docs/skills.md`](./skills.md) | Per-skill capability reference |
| [`plugins/s1-secops-skills/docs/mcp-tools.md`](./mcp-tools.md) | Every MCP tool with usage notes |
| [`plugins/s1-secops-skills/docs/credentials.md`](./credentials.md) | Every credential value, keychain setup, migration, and the security model |
| [`plugins/s1-secops-skills/docs/connect-optional-tools.md`](./connect-optional-tools.md) | Add other MCP servers from their official sources: VirusTotal hosted MCP, SentinelOne purple-mcp, other threat-intel providers |
| [`plugins/s1-secops-skills/docs/sdl-dashboard.md`](./sdl-dashboard.md) | Every supported panel type with confirmed JSON examples |
| [`plugins/s1-secops-skills/docs/testing.md`](./testing.md) | Test coverage matrix and confirmed API field requirements |
| [`plugins/s1-secops-skills/docs/threat-hunter.md`](./threat-hunter.md) | What the threat hunter does and how far it reaches |
| [`plugins/s1-secops-skills/docs/detection-lab.md`](./detection-lab.md) | Building one detection and proving it fires |
| [`plugins/s1-secops-skills/docs/detections-ai.md`](./detections-ai.md) | detections.ai rules, hunt packages and indicators into SentinelOne |
| [`plugins/s1-secops-skills/docs/read-only.md`](./read-only.md) | Read-only mode, and how to turn on write access |
| [`plugins/s1-secops-skills/docs/solutions/README.md`](./solutions/README.md) | The packaged solutions, one guide each |
| [`plugins/s1-secops-skills/docs/example-prompts.md`](./example-prompts.md) | Example prompts by task |
| [`mgmt-console-api/SKILL.md`](../skills/mgmt-console-api/SKILL.md) | Confirmed field schemas and required parameters per endpoint |

### Operate at scale

Once you're past first-run, the next leverage points are:

- **Schedule recurring tasks** in Cowork. Examples: nightly behavioural baseline refresh, hourly alert digest to Slack, weekly threat summary as a `.docx`.
- **Productionise hunts as detection rules.** Anything you find useful in chat can be promoted to a recurring detection.
- **Add custom data sources.** Author a parser, deploy it, and the skills handle every other source the same way (auto-discovery means no per-source hardcoding).

### Get help

- Re-run `smoke test s1 secops skills` whenever something feels off.
- File issues against the repo with the smoke test output attached.
- For SentinelOne API questions, the Community articles linked throughout this guide are the canonical references.

---

You're ready. Open the `PrincipalSOCAnalyst` project, start a new chat, and ask it to triage today's alerts. Everything else builds from there.
