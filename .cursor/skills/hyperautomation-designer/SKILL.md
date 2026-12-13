---
name: hyperautomation-designer
description: >-
  Design a SentinelOne Hyperautomation workflow from a plain-language request,
  talk the user through the console setup, and write import-ready JSON they can
  drop into their S1 tenant. Use when the user describes an automation, SOAR
  playbook, alert response, scheduled workflow, webhook workflow, or asks to
  build, design, or explain a Hyperautomation workflow. Design and validate
  locally. Do not call the SentinelOne console, import, publish, activate, or
  run a workflow.
---

# Hyperautomation designer

Turn a described automation into a walkthrough and an import-ready workflow JSON. The user imports that file into their SentinelOne tenant and tests it there.

This skill is design-only. Do not call `*.sentinelone.net`, do not read or write credentials, and do not import, publish, activate, deactivate, delete, or run a workflow.

## Source of truth

Read these before generating JSON. Paths are from the repository root.

| When | Read |
|---|---|
| Every design | `plugins/s1-secops-skills/skills/hyperautomation/SKILL.md` |
| Choosing a pattern | `plugins/s1-secops-skills/skills/hyperautomation/references/building-blocks-catalog.md` |
| Envelope and action shape | `plugins/s1-secops-skills/skills/hyperautomation/references/workflow-schema.md` |
| Exact action payloads | `plugins/s1-secops-skills/skills/hyperautomation/references/building-blocks.md` |
| `{{Function.X()}}` syntax | `plugins/s1-secops-skills/skills/hyperautomation/references/functions-reference.md` |
| Before writing the file | `plugins/s1-secops-skills/skills/hyperautomation/references/validation-rules.md` |
| Named third-party product | `plugins/s1-secops-skills/skills/hyperautomation/references/integration-catalog.md` |
| Reusable sub-workflow | `plugins/s1-secops-skills/skills/hyperautomation/references/snippets.md` |
| Mid-run form | `plugins/s1-secops-skills/skills/hyperautomation/references/interaction-forms.md` |
| Investigate, decide, respond | `plugins/s1-secops-skills/skills/hyperautomation/references/autonomous-soc-template.md` |
| JQ, time windows, deliberate failure | `plugins/s1-secops-skills/skills/hyperautomation/references/expressions-gotchas.md` |
| LRQ poll or UAM alert post | `plugins/s1-secops-skills/skills/hyperautomation/references/ha-flow-recipes.md` |
| Workflow embeds PowerQuery | `plugins/s1-secops-skills/skills/powerquery/SKILL.md` |
| Alert note, verdict, or status write-back | `plugins/s1-secops-skills/skills/mgmt-console-api/SKILL.md` |

Start from a shipped template or a community workflow and change the query, payload text, and connection binding. Do not hand-assemble an `http_request` action.

Templates:

- `plugins/s1-secops-skills/skills/sdl-solutions/assets/ha_watchdog.workflow.template.json`
- `plugins/s1-secops-skills/skills/sdl-solutions/assets/ingesthealth_watchdog.workflow.template.json`
- `plugins/s1-secops-skills/skills/sdl-solutions/assets/ingesthealth_baseline_builder.workflow.template.json`
- `plugins/s1-secops-skills/skills/sdl-solutions/assets/rba_collector.workflow.template.json`
- `plugins/s1-secops-skills/skills/sdl-solutions/assets/ingesthealth_alert_notifier.workflow.template.json`
- `plugins/s1-secops-skills/skills/sdl-solutions/assets/threat_response_workflow.template.json`

Community examples live under `workflows/community/` and `workflows/vendor/`. Console UI import expects the bare workflow object: top-level `name`, `description`, and `actions`. Do not wrap the file in `{"data": ...}`. That envelope is only for the raw import API.

When adapting a template, change variable values freely and leave variable `name` values unchanged. Every `{{local_var.<name>}}` reference depends on those names.

## Talk through the setup

The user wants the design conversation, then a file they can import. Walk through the setup in the reply. Ask only for details that change the workflow, and infer the rest when the request already says it.

Cover, in this order:

1. **Intent.** What should happen, and what "done" looks like.
2. **Trigger.** Alert (`singularity_response_trigger`), schedule, webhook (`http_trigger`), manual, or email. Say whether it runs automatically or on demand. For an alert trigger, name the event type, subtypes, and filters, and set `run_automatically` to match the request.
3. **Scope.** Account or site import. Do not invent site IDs. If the flow needs a site, take it from a Variable, a manual-trigger parameter, or `singularity-response-trigger.data.scopeId`.
4. **Steps.** Describe the flow in plain language: each action, the branch conditions, and any loop. Name destructive steps (isolate, disable, block, quarantine) and the approval gate in front of them.
5. **Integrations.** List each integration the JSON uses, and say it must already have a connection under Hyperautomation → Integrations before the imported workflow can run. Connections are configured in the console. Leave `connection_id` null, `connection_name` `""`, and `integration_id` null on import-ready JSON, unless a template already binds the built-in integration id. Do not bind a connection-instance id.
6. **Console prerequisites.** Site or account where they will import, required connections, and any secret or key the connection needs. Do not ask them to paste tokens into chat or into the repository.
7. **Import and test.** After the JSON is written, give the console steps below and what to check on the first run.

If a required choice is missing and the safe default would change the outcome, ask that one question before writing the file. Otherwise state the assumption and continue.

## Generate and check

1. Choose the catalog pattern or template that matches the trigger and outcome.
2. Build the bare workflow object. Keep action names free of hyphens and punctuation when later steps reference them. Spaces become hyphens in the slug; other punctuation is dropped.
3. Lay out the canvas. Top-level nodes step down the y-axis. Loop children sit inside the loop container. Do not leave every `client_data.position` at `{x: 0, y: 0}` when the workflow has more than one action.
4. Keep `parent_action` null on every node that is not inside a loop. Flow order is `connected_to.target` only.
5. Approval gates that guard a destructive action fail closed: test for the explicit approval value and route the action off the true branch.
6. Write the JSON to `hyperautomation-output/<short-name>.json`. Create the directory if needed. Do not commit generated workflows unless the user asks.
7. Run:

```bash
python3 .cursor/skills/hyperautomation-designer/scripts/validate_workflow.py hyperautomation-output/<short-name>.json
```

Fix every error the checker reports, then run it again. A passing check is structural. It does not prove the tenant will accept the import or that a connection exists.

## What to tell the user

After a clean check, reply with:

- The setup walkthrough: trigger, steps, assumptions, and integrations to configure first.
- The JSON path.
- Import steps: open the target site or account, go to Hyperautomation → Workflows, choose Actions → Import, upload the JSON file, and import it. Bind any integration connections the walkthrough named. Leave the workflow inactive until they have reviewed it, then test with a manual run or a controlled trigger.
- What the checker confirmed, and what still has to be proven in the tenant: import acceptance, connection binding, and a completed run.

If the checker fails, say what failed and do not present the file as ready to import.

## Rules carried from the Hyperautomation skill

- Prefer a packaged integration action when the catalog lists one.
- One Variable action per variable when a value references another `local_var`.
- Branch HTTP results on `status_code`, not on the `status` field.
- Wrap alert-note text in `Function.HTML_ENCODE` when writing back through UAM GraphQL.
- Guard every optional interaction-form field with `Function.DEFAULT`.
- SDL query actions need the SentinelOne SDL connection (Bearer). The Management Console connection signs as `ApiToken` and the query endpoints reject it.
- HEC event-collector actions need their own connection and an SDL Log Write Key. Do not put that key in the workflow JSON or in the repository.
- Do not emit an action `type` outside the observed list in the Hyperautomation `SKILL.md` unless the user exported that action from their console.
