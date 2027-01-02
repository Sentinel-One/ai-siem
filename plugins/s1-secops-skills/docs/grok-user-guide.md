# Grok user guide

With the `s1-secops-mcp` server, Grok works your SentinelOne tenant in plain language. It hunts with PowerQuery, triages alerts, reads cases and assets and enriches indicators. When write access is on, it also builds detections, dashboards, parsers and Hyperautomation workflows, and takes response actions.

Two parts work together:

- **The server** gives Grok the tools that reach your tenant ([mcp-tools.md](mcp-tools.md)).
- **The ten skills** give it the know-how: which fields to check, which queries work, and how to prove a detection.

This guide assumes that the install is done: see [grok.md](grok.md). "Grok Build" is the terminal app. Both apps can use the ten skills: Grok Build installs them as a plugin, and on the web you upload them.

Tool results, including tenant data, go to xAI. Your organisation's AI policy applies. The model can be wrong, so check a verdict, a query or a change before you act on it.

- [Start a session](#start-a-session)
- [The ten skills](#the-ten-skills)
- [Read-only and write](#read-only-and-write)
- [Approvals](#approvals)
- [What to ask](#what-to-ask)
- [Worked examples](#worked-examples)
- [Skill scripts](#skill-scripts)
- [Run without a chat](#run-without-a-chat)
- [Tips](#tips)
- [Troubleshooting](#troubleshooting)
- [License and support](#license-and-support)

---

## Start a session

### In Grok Build

1. Open a terminal in the folder you use for this work, where you copied `AGENTS.md`. Grok saves the files it makes there.
2. Start `grok`, type `/mcps` and check that the server is connected. In that panel, `r` refreshes the list and `i` signs in to a team server.
3. Write your request in plain language.

To go back to earlier work, run `grok -c` for the last session in that folder, or `grok --resume` to choose one.

### In Grok on the web

Start a new chat and write your request in plain language. For long work, such as building a workflow, choose **Expert** mode. Say that you want data from your SentinelOne tenant, and name the tool if you know it: *"Use powerquery_run to..."*.

If you uploaded the skills, name the one you want in your request. They carry the field names and query shapes that work. When you work without them, ask Grok to check a source's fields with `powerquery_schema_discover` first, and a query with `powerquery_lint`.

---

## The ten skills

Grok loads a skill when your request matches it. In Grok Build, you can also start your message with the skill's command, such as `/powerquery`, followed by your request. If another skill has the same name, use the long form: `/s1-secops-skills:powerquery`. `/skills` shows them all.

| Skill | Use it for |
|---|---|
| `soc-investigator` | Investigate an alert or case, with a verdict and the evidence behind it |
| `threat-hunter` | Hunt across ATT&CK tactics and log sources, or from your own vulnerability data |
| `powerquery` | Write, fix, explain or speed up a PowerQuery |
| `detection-lab` | Design, prove and tune a custom detection rule |
| `hyperautomation` | Build and check Hyperautomation workflows |
| `mgmt-console-api` | Console work: agents, sites, alerts, cases, Purple AI, exclusions, RemoteOps |
| `sdl-api` | Data Lake files, dashboards, lookups and ingest |
| `sdl-dashboard` | Data Lake dashboards |
| `sdl-log-parser` | Data Lake log parsers |
| `sdl-solutions` | Onboard a data source from start to finish, and the other packaged solutions |

More about each one: [skills.md](skills.md).

---

## Read-only and write

The server starts read-only. It refuses any call that would change your tenant before the call leaves the server. Hunting, investigation and reporting need nothing more. You cannot give yourself write access from a chat.

| Server | How to turn on write | How it looks when write is off |
|---|---|---|
| On your computer (Grok Build) | Run the [installer](grok.md#step-1-install-the-server) again with `--read-write` (Windows `-ReadWrite`), then start a new session | The write tools are still listed, but the server refuses them |
| Team server | The person who runs it turns on write and adds you to the group, or gives you the key, that may write. Then sign in again | You do not see the tools that only make changes |

Read [read-only.md](read-only.md) before you turn on write. Then follow [Ask for a change](example-prompts.md#ask-for-a-change): name one object, ask for a draft, and have it read back. Go back to read-only when the work is done.

Without write access, ask for the finished rule, dashboard or workflow in the chat instead, and give it to someone who has it.

Changes run as the user that owns the server's console API token, so that user's role is the outer limit.

---

## Approvals

In Grok Build, a permission mode decides when Grok asks you. `Shift+Tab` changes the mode.

**A terminal session starts in auto-review mode.** In that mode Grok can run a change without asking you. Before you turn write on, set `permission_mode = "ask"` under `[ui]` in `~/.grok/config.toml`: see [Write access](grok.md#write-access).

| Mode | What happens | Use it for |
|---|---|---|
| Normal (ask) | Grok asks before it runs a tool that you have not already allowed | Any work with write on |
| Plan | Grok plans the work and waits for you to approve the plan | Work with many steps |
| Auto-review | A check reviews each action, and you are asked less often or not at all | Read-only work |
| Always-approve | Grok never asks | Do not use it when write is on |

The prompt shows the tool and its values. Check the target, such as the alert, rule or site, before you answer. `Ctrl+f` shows the full text:

![Grok Build asks before it adds a note to an alert, and shows the alert id and the text](images/grok/03-approval.png)

| Answer | When to choose it |
|---|---|
| **Yes** | The target and the values are right. For a tool that changes your tenant, always choose this one |
| **Always allow** | Tools that only read, and that you use often |
| **No, reject** | Something is wrong. Type what Grok should change |
| **Never allow** | A tool that Grok must not use |
| **Yes, and don't ask again for anything** | Never with write on. It turns on always-approve mode |

Do not choose **Always allow** for `s1_api_post` or `powerquery_run` when write is on. Both can read or write, depending on what they are sent: a query that contains `| savelookup` creates or overwrites a lookup table.

### Set rules once

You can put rules in `~/.grok/config.toml`. This example lets three read tools run without asking, asks before a console API write, and blocks console API deletes:

```toml
[permission]
allow = [
  "MCPTool(s1-secops-mcp__uam_list_alerts)",
  "MCPTool(s1-secops-mcp__uam_get_alert)",
  "MCPTool(s1-secops-mcp__powerquery_schema_discover)",
]
ask = ["MCPTool(s1-secops-mcp__s1_api_post)"]
deny = ["MCPTool(s1-secops-mcp__s1_api_delete)"]
```

A `deny` rule holds in every mode. An `ask` rule does not stop a tool in always-approve mode.

A rule names the server as it is called in Grok. For a team server called `s1-secops`, write `MCPTool(s1-secops__uam_list_alerts)`. The full list of write tools is in [read-only.md](read-only.md#3-what-read-only-mode-refuses).

**Grok on the web can make a change without asking you first.** The access key in the connector decides what it can do. Keep a read key there, and use a write key only while you have changes to make. To change the key, disconnect the connector and [add it again](grok.md#step-2-add-the-connector): Grok reads the list of tools only when you add it. In that time, ask for one change, name its target, and ask Grok to show you the draft and wait. On Business and Enterprise, a team admin also decides which of the connector's tools the team may use: allow read-only tools unless the team needs more.

A separate write key needs a server on your own host. On a cloud kit, turning write on lets every key make changes: see [Write access](grok.md#write-access).

---

## What to ask

The prompts are in [Example prompts](example-prompts.md), by task. This table shows what each area can read and, with write access, what it can change.

| Area | Read | With write access | Prompts |
|---|---|---|---|
| Queries | Run a PowerQuery, check one, list sources and their fields | Save a result as a lookup | [PowerQuery](example-prompts.md#powerquery) |
| Alerts and threats | List, read, count, and see notes and history | Add a note, set the status or the verdict, assign | [Alerts, cases and threats](example-prompts.md#alerts-cases-and-threats) |
| Cases | List, read, and see the alerts, assets and indicators | Create, update, add notes and tasks | [Alerts, cases and threats](example-prompts.md#alerts-cases-and-threats) |
| Investigation and hunting | Investigate an alert, sweep for indicators, hunt by tactic or by CVE | | [Investigation](example-prompts.md#investigation), [Threat hunting](example-prompts.md#threat-hunting) |
| Assets and exposure | Look up assets, vulnerabilities and misconfigurations | | [Start of the day](example-prompts.md#start-of-the-day), [Investigation](example-prompts.md#investigation) |
| Detections | Design a rule, test its query, compare rules with your files | Create, change, prove and delete a rule | [Detection rules](example-prompts.md#detection-rules) |
| Dashboards | Read one, check its panels, draft a new one | Create, change, share and delete | [Dashboards](example-prompts.md#dashboards) |
| Log parsers | Read one, check it, draft a new one | Save a parser and test it with sample lines | [Log parsers](example-prompts.md#log-parsers) |
| Lookups and Data Lake files | List and read | Create, change and delete | [Data Lake files and events](example-prompts.md#data-lake-files-and-events) |
| Log collection | See which sources send data, plan an onboarding | Send events, and onboard a source with its parser, dashboard and detections | [Packaged solutions](example-prompts.md#packaged-solutions) |
| Workflows | List, read, export, and draft and check a new one | Import, publish and delete | [Workflows](example-prompts.md#workflows) |
| Response actions | Find the agent, the operation and its fields | Isolate an endpoint, run a RemoteOps script, add an exclusion or an indicator | [Alerts, cases and threats](example-prompts.md#alerts-cases-and-threats), [Console API](example-prompts.md#console-api) |

Every tool, and what it does, is in [mcp-tools.md](mcp-tools.md).

In Grok on the web, the prompts that name a skill need that skill [uploaded](grok.md#step-3-upload-the-skills).

---

## Worked examples

Each example links to its prompt, in [Example prompts](example-prompts.md) or [Check prompts](validation-prompts.md). The wording of your answer will differ. Examples 1 to 3 only read. Examples 4 to 7 need write access, so run them on a test account or site first.

### 1. Count events with a query

Prompt: R5 in [Read checks](validation-prompts.md#read-checks).

Grok writes the query, runs it and shows the five busiest endpoints with their counts. It also shows the query, so you can run the same one in the console.

![The five busiest endpoints with their event counts, and the query](images/grok/02-query-answer.png)

### 2. Triage an alert

Prompt: the first one in [Investigation](example-prompts.md#investigation).

Expect a verdict first, then the evidence and the next steps. If an analyst has already recorded a verdict on the alert, the answer should take it into account. VirusTotal and Shodan lookups need their keys on the server.

![The answer starts with the verdict, then a summary of the alert](images/grok/13-alert-verdict.png)

### 3. Hunt for persistence

Prompt: the persistence hunt in [Threat hunting](example-prompts.md#threat-hunting).

A long time range can return large results. If the answer is cut short, ask for one host or a shorter range.

### 4. Create a detection rule as a draft

Prompt: W1 in [Write checks](validation-prompts.md#write-checks). It creates a draft rule, reads it back and deletes it, so it is a safe way to check that write works. To keep the rule, leave out the parts about deleting.

In ask mode, Grok asks before it creates the rule. Check the name, the query, the severity and the scope before you allow it. Review a rule you keep in the console before you turn it on.

![The steps of the check, from coverage to the read after the delete](images/grok/04-write-done.png)

### 5. Create a dashboard

Prompt: W3 in [Write checks](validation-prompts.md#write-checks). It also deletes the dashboard. To keep it, leave out the parts about deleting.

When you open the dashboard in the console, set the data selector to **All Data**. Alert panels are empty with the **XDR** selection.

### 6. Import a workflow, inactive

Prompt: [Import a workflow, inactive](example-prompts.md#import-a-workflow-inactive).

Open it in the Hyperautomation editor, choose the Slack connection, and review it before you activate it.

### 7. Isolate an endpoint

Prompts: [Isolate an endpoint](example-prompts.md#isolate-an-endpoint). The first asks for the facts. Approve the action only when they match.

To undo it, ask to reconnect the same agent. Isolation cuts the endpoint off from everything except SentinelOne, so check the host name and the site before you approve.

---

## Skill scripts

Several skills ship scripts for offline work: PowerQuery and parser linters, detection planners, hunt compilers, and lookups in the console API reference and the action library. Grok Build runs them on your computer with Python 3, and can ask you first. They need no network access: calls to your tenant go through the server.

The server has the most used checks as tools too: `powerquery_lint`, `sdl_parser_lint`, `sdl_dashboard_validate`, `ha_find_action` and `s1_api_describe_endpoint`. Use these in Grok on the web.

---

## Run without a chat

In Grok Build, `grok -p` answers one prompt and exits, so you can use it in a script or a scheduled job. Nobody is there to approve a tool, so name the tools it may use with `--allow`. If Grok needs anything else, the run stops there, without an answer. That includes shell commands for a skill's scripts, and deleting its own temporary files. List read tools only:

```bash
grok -p "Use the s1-secops-mcp tools. Count the alerts from the last 24 hours by severity. Then list the five newest critical alerts with their status." \
  --permission-mode dontAsk \
  --allow 'MCPTool(s1-secops-mcp__uam_list_alerts)' \
  --allow 'MCPTool(s1-secops-mcp__uam_get_alert)'
```

- **Keep the server read-only for unattended runs.** The prompt is only guidance. The server's read-only mode is the control.
- **Never use always-approve mode** with a server that has write on.
- **Sign in first.** For a team server with sign-in, run `grok mcp login s1-secops` before the job runs.
- **For a script to read,** add `--output-format json`.

---

## Tips

- **Ask for evidence.** *"Show me the query"* lets you run it yourself.
- **Start small.** Ask for a count, fewer rows or a shorter time range first, then widen it.
- **Name the account or site** when the server's token reaches more than one.
- **Ask for a plan first** when the work has many steps. Approve the plan, then continue.
- **Start a new chat for a new subject**, so that an earlier investigation does not affect the next one.
- **Save the work.** In Grok Build, *"Write this up as a report in this folder"* keeps the result after the session ends.

---

## Troubleshooting

| Symptom | What to do |
|---|---|
| Grok answers without using your tenant | In Grok Build, type `/mcps` and check that the server is connected. On the web, check that the connector is connected, and name the tool in your prompt |
| Grok does not use a skill | Start your message with its command, such as `/powerquery` |
| A skill or a tool is listed twice | See [If you also use Claude Code](grok.md#if-you-also-use-claude-code) |
| A result is cut short | Ask for fewer rows, a shorter time range or a count. See also `max_output_bytes` in [Step 1](grok.md#step-1-install-the-server) |
| A change is refused as read-only | This is the default. See [Read-only and write](#read-only-and-write) |
| The write tools are missing | You have read-only access on a team server, or your group changed after you signed in. Sign in again. On the web, the connector may have a read key, or an admin may have limited the tools |
| Grok does not ask before a tool runs | You are in auto-review or always-approve mode, or a rule allows the tool. Press `Shift+Tab` until the mode is Normal, set [ask mode](#approvals) as the start mode, and check your rules |
| A tool returns `scope_required` | Name the account or site in the prompt. See [scope.md](scope.md) |
| A query returns no rows | Ask Grok to check the source's fields with `powerquery_schema_discover`. Field names differ by tenant and parser |
| `outputFile` is refused | No folder is shared with the server on your computer. Run the installer again with `--output-dir <folder>`. A team server cannot save files on your computer |
| A new dashboard shows no data in the console | Set the data selector to **All Data** |
| A rule is still listed after a delete | Ask Grok to read the rule back, and to delete it again if it is still there. The console can disable a rule first and remove it on the next delete |
| You are asked to sign in again | Run `grok mcp login s1-secops`. On the web, check the access key in the connector |

If the server does not connect at all, see [Troubleshooting](grok.md#troubleshooting) in the install guide.

---

## License and support

The skills, the server and this guide are open source under AGPL-3.0 ([LICENSE](../../../LICENSE)), as is and without warranty. This is a community project and not a formal SentinelOne product.

xAI and Grok are trademarks of their respective owner. They are used only to identify the products these tools work with; no affiliation with or endorsement by the owner is implied.
