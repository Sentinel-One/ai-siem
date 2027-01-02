# Gemini user guide

The SentinelOne SecOps skills work your SentinelOne tenant from the Gemini web app. They hunt with PowerQuery, triage alerts, read cases and assets and enrich indicators. When write access is on, they also build detections, dashboards and Hyperautomation workflows and deploy them to the console.

Two parts work together:

- **The connector** gives Gemini the tools of your `s1-secops-mcp` server: PowerQuery, alerts, cases, assets, the console API, the Data Lake, Hyperautomation and threat intelligence ([mcp-tools.md](mcp-tools.md)).
- **The ten skills** give it the know-how: which fields to check, which query shapes work, how to prove a detection, and how to build a dashboard or a workflow.

This guide assumes that the connector and the skills are installed. If they are not, start with [gemini.md](gemini.md). The connector is called `SentinelOne SecOps` here; use the name you gave yours.

- [Start a chat](#start-a-chat)
- [The ten skills](#the-ten-skills)
- [Read-only and write](#read-only-and-write)
- [Approvals](#approvals)
- [What to ask](#what-to-ask)
- [Worked examples](#worked-examples)
- [Skill scripts](#skill-scripts)
- [Tips](#tips)
- [Troubleshooting](#troubleshooting)
- [License and support](#license-and-support)

---

## Start a chat

1. Start a new chat and turn on **Task** mode with the switch under the prompt box. Skill scripts run only in Task mode. In Chat mode, Gemini may refuse a skill that has scripts, or answer without it. Gemini goes back to Chat mode in each new chat, so check the switch every time.
2. Type `@` and pick the skill. The list also matches words in descriptions, so check the name before you choose.
3. Type `@` again and pick the connector. This guide calls it `SentinelOne SecOps`. Yours can have another name, such as **S1 Secops MCP**.
4. Write your request in plain language and send it.

![The Gemini prompt box in Task mode, with a skill and the SentinelOne SecOps connector picked with @](images/gemini/07-task-mode.png)

Gemini shows tool names as words. When this guide names `uam_list_alerts`, look for **Uam list alerts** in Gemini.

Pick the skill and the connector in **every** prompt, follow-ups included. Otherwise Gemini can answer without the skill or without your tenant's data.

The answer is built from the tool results. Verdicts, queries and changes come from an AI model and can be wrong, so review them before you act on them.

---

## The ten skills

| Skill | Use it for | Companions |
|---|---|---|
| `soc-investigator` | Triage or investigate an alert or a case, with a verdict and the evidence behind it | None |
| `threat-hunter` | Proactive hunts across ATT&CK tactics and log sources, and hunts led by vulnerability data | None |
| `powerquery` | Write, fix, explain or speed up a PowerQuery | None |
| `detection-lab` | Design, prove and tune a custom detection rule | `detection-lab-planning-and-diff` |
| `hyperautomation` | Build and check Hyperautomation workflows | `hyperautomation-actions-part-1`, `hyperautomation-actions-part-2` |
| `mgmt-console-api` | Console API work: agents, sites, alerts, cases, exclusions, RemoteOps | `mgmt-console-api-reference-part-1`, `mgmt-console-api-reference-part-2` |
| `sdl-api` | Data Lake files, lookups and ingest | None |
| `sdl-dashboard` | Data Lake dashboards | None |
| `sdl-log-parser` | Data Lake log parsers | None |
| `sdl-solutions` | Onboard a data source end to end, and the other packaged solutions | None |

A companion holds reference data or scripts for its skill. When a step needs one, pick it with `@` in the same chat. If an API operation or a packaged action is not in one part, look in the other.

The Gemini package of `threat-hunter` carries 399 of the 434 hunts. The skill reports the others as not covered. See [Hunts in the Gemini build](gemini.md#hunts-in-the-gemini-build).

---

## Read-only and write

The server decides what you can do, from the group you are in. You cannot give yourself write access in Gemini. What you can set there is when Gemini asks you first: see [Approvals](#approvals).

| Your access | What you can do |
|---|---|
| Read-only | Query, hunt, investigate, and draft rules, dashboards and workflows in the chat. The tools that only make changes are not listed |
| Read-write | All of that, and create, change and delete in the tenant, as far as the role of the server's console token allows |

If you ask for a change with read-only access, nothing changes in the tenant. A few tools can both read and write, so they are listed, and the server refuses their write forms. If Gemini says that the server is read-only, ask the person who runs the server which group you are in. You may only need to join the read-write group.

Ask Gemini for the finished content instead, and give it to someone who has write access.

![Gemini explains that it cannot make the requested change with read-only access](images/gemini/11-read-only-refused.png)

With read-write access, follow [Ask for a change](example-prompts.md#ask-for-a-change): name one object, ask for a draft, and have it read back.

Changes run as the service user that owns the server's console token. To get write access, see [Write access](gemini.md#write-access) in the install guide.

---

## Approvals

You choose which tools Gemini asks about:

1. Open **Customize**, then **Connectors**, and open the SentinelOne SecOps connector.
2. Under **Available actions**, set each tool, or a whole group such as **Read only**, to **Allow** or **Always ask**. With **Allow**, Gemini runs the tool without asking.
3. Set every tool that can change your tenant to **Always ask**. **Allow** is fine for tools that only read.

![The connector's Available actions in Gemini, with a permission setting for each tool](images/gemini/04-connector-connected.png)

When Gemini asks, expand the tool name to see the target and the values it will send. Read them, then choose:

| Choice | When to use it |
|---|---|
| **Don't allow** | The target or the values are not what you asked for |
| **Allow once** | Anything that changes your tenant. You check each change before it happens |
| **Always allow** | Read-only tools that you use often, such as `uam_list_alerts` and `powerquery_schema_discover` |

With read-write access, set `s1_api_post` and `powerquery_run` to **Always ask** as well. Both can read or write, depending on what they are sent: a query that contains `| savelookup` creates or overwrites a lookup table.

---

## What to ask

The prompts are in [Example prompts](example-prompts.md), by task. Before you send one, pick the skill for that task and the connector:

| Section in Example prompts | Skill to pick | Also |
|---|---|---|
| [Start of the day](example-prompts.md#start-of-the-day), [Alerts, cases and threats](example-prompts.md#alerts-cases-and-threats) | `mgmt-console-api` | |
| [Investigation](example-prompts.md#investigation), [Reports](example-prompts.md#reports) | `soc-investigator` | |
| [Threat hunting](example-prompts.md#threat-hunting) | `threat-hunter`, or `powerquery` for one question | For an indicator sweep, paste the indicators. The Gemini package has no indicator list of its own |
| [PowerQuery](example-prompts.md#powerquery) | `powerquery` | Paste the query you want fixed |
| [Detection rules](example-prompts.md#detection-rules) | `detection-lab` | Paste the Sigma rule or the query |
| [Baselines and anomalies](example-prompts.md#baselines-and-anomalies) | `mgmt-console-api` | |
| [Dashboards](example-prompts.md#dashboards) | `sdl-dashboard` | Paste the panel JSON you want fixed |
| [Log parsers](example-prompts.md#log-parsers) | `sdl-log-parser` | Paste the parser and sample lines |
| [Data Lake files and events](example-prompts.md#data-lake-files-and-events) | `sdl-api` | |
| [Console API](example-prompts.md#console-api) | `mgmt-console-api` | Add the companion `mgmt-console-api-reference-part-1` |
| [Workflows](example-prompts.md#workflows) | `hyperautomation` | To use a packaged Slack action, add the companion `hyperautomation-actions-part-2` |
| [Packaged solutions](example-prompts.md#packaged-solutions) | `sdl-solutions` | |

---

## Worked examples

For each example, turn on **Task** mode, pick the entries in the **Pick with @** line, then paste the prompt. The wording of the answer in your chat will differ.

Examples 1 to 3 only read. Examples 4 to 6 need read-write access.

### 1. Count events with a query

Pick with @: `powerquery`, then `SentinelOne SecOps`

Prompt: R5 in [Read checks](validation-prompts.md#read-checks).

The skill writes the query and the connector runs it. You get the query and a table of endpoints, so you can run the same query in the console.

![A PowerQuery and a table of the five endpoints with the most process creation events, in a Gemini answer](images/gemini/08-answer-query.png)

### 2. Triage an alert

Pick with @: `soc-investigator`, then `SentinelOne SecOps`

Prompt: the first one in [Investigation](example-prompts.md#investigation).

Expect a verdict first, then the evidence and the next steps. If an analyst has already recorded a verdict on the alert, the answer should take it into account.

Threat intelligence lookups need a VirusTotal or Shodan key on the server. Without one, the answer rests on your tenant's data.

### 3. Hunt for persistence

Pick with @: `threat-hunter`, then `SentinelOne SecOps`

Prompt: the persistence hunt in [Threat hunting](example-prompts.md#threat-hunting).

A long time range can return large results. If the answer is cut short, ask for one host or a shorter range.

### 4. Create a detection rule as a draft

Pick with @: `detection-lab`, then `SentinelOne SecOps`

Prompt: W1 in [Write checks](validation-prompts.md#write-checks). It creates a draft rule, reads it back and deletes it. To keep the rule, leave out the parts about deleting.

If the tool is set to **Always ask**, Gemini asks before it creates the rule. Check the name, the query, the severity and the scope, then choose **Allow once**.

![Gemini reports that a draft detection rule was created, read back and deleted, with the checks it made](images/gemini/10-write-done.png)

If you keep the rule, review the draft in the console before you turn it on.

### 5. Create a dashboard

Pick with @: `sdl-dashboard`, then `SentinelOne SecOps`

Prompt: W3 in [Write checks](validation-prompts.md#write-checks). It also deletes the dashboard. To keep it, leave out the parts about deleting.

When you open the dashboard in the console, set the data selector to **All Data**. Alert panels are empty with the **XDR** selection.

### 6. Import a workflow, inactive

Pick with @: `hyperautomation`, then `hyperautomation-actions-part-2`, then `SentinelOne SecOps`

```text
Build a workflow named "Post a test message" with a manual trigger and one action
that posts a message to Slack. Use the packaged action. Validate it, import it
inactive, publish it as a Shared Draft and read it back. Do not activate it.
I approve importing and publishing this one workflow.
```

A Shared Draft is visible to others in the console. Open it in the Hyperautomation editor, choose the Slack connection, and review it before you activate it.

---

## Skill scripts

Several skills ship scripts for offline work: PowerQuery and parser linters, detection planners, hunt compilers, and lookups in the console API reference and the action library. They run in Task mode.

- Scripts have no internet access. Calls to your tenant go through the connector.
- Ask Gemini to show the output when you want to see the check itself. For example, with `powerquery` picked: *"Run `scripts/pq_lint.py` on this query and show its output."*
- If a script says that a file is missing, ask Gemini to load that folder from the skill and run the script again.

---

## Tips

- **Ask for evidence.** *"Show me the query"* lets you run it yourself.
- **Keep results small.** Ask for fewer rows, a shorter time range, or a grouped count first.
- **Ask for a plan first** when the work has many steps, then approve the plan and continue.
- **Name the account or site** when the server's token reaches more than one.
- **Start a new chat for a new subject**, and pick the skill that fits it.
- **Mind what you paste.** Prompts and tool results, including tenant data, go to Gemini. Your organisation's AI policy applies.

---

## Troubleshooting

| Symptom | What to do |
|---|---|
| Gemini says that it cannot run the skill | Turn on **Task** mode and send the prompt again |
| Gemini answers without the skill or without tenant data | Pick the skill and the connector with `@` in that prompt, even in a follow-up |
| The wrong skill is used | Pick the exact skill name in the `@` list. Companions have longer names that start with the skill's name |
| A script says that a file is missing | Ask Gemini to load that folder from the skill and run the script again |
| An API operation or a packaged action is not found | Pick the other companion with `@` and look there |
| A hunt is reported as not covered | It may be one of the hunts that the Gemini package leaves out. Give Gemini the indicators, or ask for a query with `powerquery` |
| The write tools are missing | You have read-only access, or your access changed after you signed in. See [Write access](gemini.md#write-access) |
| Gemini makes a change without asking | Set that tool to **Always ask**. See [Approvals](#approvals) |
| A rule is still listed after Gemini says that it was deleted | Ask Gemini to read the rule back, and to delete it again if it is still there. The console can disable a rule first and remove it on the next delete |
| A tool returns `scope_required` | Name the account or site in the prompt. See [scope.md](scope.md) |
| A query returns no rows | Ask Gemini to check the source's fields with `powerquery_schema_discover`. Field names differ by tenant and parser |
| A new dashboard shows no data in the console | Set the data selector to **All Data** |
| A 401 error part way through a chat | Send the prompt again. If the error comes back, sign in to the connector again |

For the connector, sign-in and skill uploads, see [Troubleshooting](gemini.md#troubleshooting) in the install guide.

---

## License and support

The skills, the server and this guide are open source under AGPL-3.0 ([LICENSE](../../../LICENSE)), as is and without warranty. This is a community project and not a formal SentinelOne product.

Google and Gemini are trademarks of Google LLC. They are used only to identify the products these tools work with; no affiliation with or endorsement by the owner is implied.
