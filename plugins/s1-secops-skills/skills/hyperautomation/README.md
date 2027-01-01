# hyperautomation (agent skill)

An agent skill for designing and generating SentinelOne Hyperautomation workflow JSON, with optional live console import via API.

## What it does

- Generates valid Hyperautomation workflow JSON from a plain-language description
- Covers all workflow trigger types: alert, schedule, webhook, manual, email
- Supports core actions (conditions, loops, variables, HTTP requests, delays, approvals, and the native LLM action) and integration-backed actions across 226 integrations with packaged actions (SentinelOne, M365, Slack, VirusTotal, Okta, Jira, ServiceNow, AWS, and more)
- Picks the right pre-built integration action from the action library of 3,690 packaged actions, searched locally with `scripts/find_action.py`, instead of hand-rolling API calls
- Points to a matching marketplace template (156 ready-made workflows) before building one from scratch
- Validates the generated JSON against schema rules before presenting it
- Optionally imports, activates, and triggers workflows on a live console via the Hyperautomation API
- Warns about integrations that require pre-configuration in the console before import

## Install

This skill ships as part of the `s1-secops-skills` plugin. Install the plugin and it is included automatically.

To install individually, copy this folder into your user skills directory:

```bash
cp -r hyperautomation ~/.claude/skills/
```

This path is for Claude. For GitHub Copilot (CLI and VS Code) and AWS Quick, follow the installation guide (`docs/installation.md` in the s1-secops-skills source repo, `plugins/s1-secops-skills/docs/installation.md` in ai-siem).

## Configure

Live import, export and activation run through the `s1-secops-mcp` MCP server (`ha_*` and `s1_api_*` tools; see the s1-secops-mcp README: `s1-secops-mcp/README.md` in the s1-secops-skills source repo, `mcp/s1-secops-mcp/README.md` in ai-siem; not shipped in the plugin). It runs on your machine, so it works from a client sandbox too.

Credentials live in environment variables or the OS keychain, not in a file and not in an MCP client config `env` block (that is plaintext). Store them once:

```bash
s1-secops-mcp setup      # S1_CONSOLE_URL, S1_CONSOLE_API_TOKEN, ... prompted without echo
s1-secops-mcp status     # shows the source of each value, masked
```

Use a **Console User (personal) API token**, not a Service User token. Workflows imported with a Service User token are owned by that service account and invisible to human users in the console UI. If you also keep a service-user token, store the personal one under its own profile (`s1-secops-mcp setup --profile personal`) and start the MCP server with `S1_PROFILE=personal` for Hyperautomation work.

## Usage

Just describe the workflow in plain language:

- "Build a workflow that isolates an endpoint when a critical threat alert fires"
- "Create a scheduled workflow that runs a PowerQuery every morning and posts results to Slack"
- "Generate a Hyperautomation workflow that enriches alerts with VirusTotal lookups"
- "Suspend the user in Okta and open a Jira ticket when an identity alert fires"

The agent asks clarifying questions if needed, warn about any integrations that require pre-configuration, generate the workflow JSON, and optionally push it directly to your console.

### Autonomous SOC (auto-investigate and respond)

Describe an end-to-end auto-response flow and the agent builds the canonical alert to investigate to triage to decide to respond shape, with reusable response snippets and dynamic dispatch:

- "Build an autonomous SOC workflow that investigates and responds to alerts on its own"
- "Auto-triage every high/critical alert, add a verdict note, open a ticket, and remediate"
- "On a ransomware alert, isolate the device and notify the SOC; auto-close false positives"
- "Let an LLM pick isolate vs quarantine vs close-as-false-positive per alert"

Full pattern and the reusable-snippet library: [`references/autonomous-soc-template.md`](references/autonomous-soc-template.md).

## Layout

- `SKILL.md`: instructions the agent reads when the skill triggers
- `references/workflow-schema.md`: envelope and action structure
- `references/building-blocks.md`: exact shape of every action type
- `references/building-blocks-catalog.md`: which block to use for a given step, composite idioms, end-to-end recipes, and anti-patterns, mined from 1,205 production workflows
- `references/action-library-index.md`: every integration with a packaged action pack, with its `integration_id` and action count
- `references/marketplace-templates.md`: the 156 marketplace templates, with the integrations each one uses
- `references/integration-catalog.md`: which integrations and actions workflows use most, packaged vs ad-hoc actions, and the action library API
- `assets/action-library.json`, `assets/marketplace-templates.json`: the action library and templates, searched with `scripts/find_action.py`
- `scripts/find_action.py`: local search over the action library and templates (standard library only)
- `references/functions-reference.md`: `{{Function.X()}}` syntax and PowerQuery patterns
- `references/validation-rules.md`: pre-output checklist
- `references/api-integration.md`: Hyperautomation API reference (import, activate, trigger, list)
- `references/snippets.md`: authoring and calling reusable snippets (`snippet_20` dispatch, lifecycle API)
- `references/autonomous-soc-template.md`: the autonomous SOC pattern (investigate to decide to respond), response-snippet library, and a branded SOC-email snippet
- `references/connections.md`: creating an integration connection via API and cloning it across sites

## Coverage and known gaps

The action library and the marketplace templates come from the Hyperautomation API
(`/public-actions`, `/integrations/all`, `/templates`) and are the same on every console. They
are rebuilt with `tools/ha_action_library.py` in the s1-secops-skills source repo. The usage
statistics and the action-type catalog come from 1,205 workflows / 17,899 action steps, plus 39
workflows across 6 further consoles as a cross-check.

Known gap: the S-26.2 docs describe an **SQL action** (PostgreSQL, MySQL, MSSQL) that appears in
no sampled workflow, so its JSON shape is unverified and the skill will not generate one. Every
other action documented in S-26.2 is covered. To see how workflows on your own console use
actions, export them via
`GET /hyper-automate/api/public/workflow-import-export/export/{id}/{version_id}` and group the
`http_request` steps by `integration_id` and `public_action_id`.

## Credit

Originally authored by **Marco Rottigni**. Integrated into the s1-secops-skills plugin with credential-resolver updates and API reference additions.
