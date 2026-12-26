# Copilot user guide

The SentinelOne SecOps agent works your SentinelOne tenant from Microsoft Copilot. It hunts with PowerQuery, triages alerts, reads cases and assets, enriches indicators, and, when write access is on, builds detections, dashboards and Hyperautomation workflows and deploys them to the console.

It has two parts that work together:

- **The MCP server** gives Copilot its tools: PowerQuery, alerts, cases, assets, the console API, the Data Lake, Hyperautomation, threat intelligence, and the skills' offline scripts ([mcp-tools.md](mcp-tools.md)).
- **The 10 skills** give it the know-how: which fields to check, which query shapes work, how to prove a detection, how a dashboard or workflow must be built.

How many tools you see depends on the server and on your access:

| Server | Tools listed, with no VirusTotal or Shodan key |
|---|---|
| On your computer, in VS Code or Copilot CLI | 77 |
| Shared (remote) server, with write access | 76 |
| Shared (remote) server, read-only | 42 |

A VirusTotal or Shodan key on the server adds two tools each.

This guide assumes the install is done: see [copilot.md](copilot.md) for the routes.

## The 10 skills

Copilot loads a skill when your request matches it. You can also name one: *"Use the powerquery skill to..."*.

| Skill | Use it for |
|---|---|
| `soc-investigator` | Triage or investigate an alert or case, with a verdict and the evidence behind it |
| `threat-hunter` | Proactive hunts across ATT&CK tactics and log sources, and hunts led by vulnerability data |
| `powerquery` | Write, fix, explain or speed up a PowerQuery |
| `detection-lab` | Design, prove and tune a custom detection rule |
| `hyperautomation` | Build and validate Hyperautomation workflows |
| `mgmt-console-api` | Console API work: agents, sites, alerts, cases, Purple AI, exclusions, RemoteOps |
| `sdl-api` | Data Lake files, dashboards, lookups and ingest |
| `sdl-dashboard` | Data Lake dashboard JSON |
| `sdl-log-parser` | Data Lake log parsers |
| `sdl-solutions` | Onboard a data source end to end, and the other packaged solutions |

## Using it in VS Code

1. Open Copilot Chat and choose **sentinelone-soc** in the agent picker.
2. Ask in plain language. The first chat also starts the `s1-secops` server.
3. Copilot asks before each tool call and shows the tool and its input. Read it, then choose **Allow Once**. Choosing to allow a tool for the session or always skips the question for that tool from then on.

   ![Copilot asks to run uam_list_alerts from s1-secops](images/vscode/01-tool-confirm.png)

4. The answer is built from the tool results, with the numbers it found.

   ![Alert counts by severity from the sentinelone-soc agent](images/vscode/02-answer.png)

Skills live in `~/.copilot/skills`, outside your workspace, so Copilot asks before it reads a skill file. Allow it.

![The agent writes a PowerQuery after reading the powerquery skill](images/vscode/03-skill.png)

If your team shares a server that uses Okta, sign in to it first: see [Sign-in with Okta](identity-providers.md#claude-code-vs-code-github-copilot-cli-gemini-cli-and-aws-quick).

## Using it in Copilot CLI

1. Start `copilot` in a terminal and ask in plain language.
2. Copilot asks before each tool call and shows the tool and its input. Read it, then choose **Yes**. The second choice stops the question for that tool in the current folder.

   ![Copilot CLI asks to use purple_ai_query](images/copilot-cli/02-permission.png)

3. The answer comes back in the terminal. Ask for the query if you want to check it in the console.

   ![Copilot CLI answers with a table and the query it used](images/copilot-cli/03-answer.png)

## Using it in Copilot Studio

Open the agent and use **Preview** to chat with it while you build. Publish the agent to let others use it in the channels you choose.

- With write access, a change can run as soon as your prompt asks for it. Copilot Studio may not show an approval card, so say exactly what the agent may change. To see the plan first, add *"Show me the plan and wait for my go-ahead"*.
- For a long piece of work, the Preview pane can keep showing *Thinking* after the agent has finished. Open **History** at the top of the Preview pane: the run shows as Completed, with the full answer.
- Preview chats use Copilot Studio credits, shown at the top of the Preview pane. Work that runs many tools uses more. As a guide, a chat that creates a detection rule, a dashboard or a workflow can use 100 credits or more.

## Read-only and write

The server starts read-only. In read-only mode Copilot sees only the tools that read the tenant, and any change is refused before a request is sent. Turning on write is a separate step, taken by whoever runs the server (see [Write access](remote-security.md#write-access), or [read-only.md](read-only.md) for the stdio server).

With write on:

- Say in the prompt what the agent may change, and ask it to read the result back. For example: *"Create it as a Draft... Read it back and give me its id."*
- Create new content disabled or as a draft, then review and enable it in the console yourself.
- Approve one object at a time. *"I approve creating this one rule"* is clearer than a general approval.
- Everything it does runs as the service user that owns the console token, so the token's role limits what it can change.

## What to ask

**Start of a session**

- *"List the data sources in my tenant."*
- *"Show me the newest untriaged alerts."*
- *"Count the alerts in the last 24 hours grouped by severity."*

**Triage and investigation**

- *"Triage the newest critical alert. Read its notes and history first."*
- *"Investigate alert `<alert id>`: build the process tree, enrich the hashes and IPs, and give me a verdict with the evidence."*
- *"Is this alert part of a case? Summarise the case."*

**Hunting**

- *"Hunt for encoded PowerShell in the last 24 hours."*
- *"Which hosts talked to `<domain>` this week?"*
- *"Hunt for persistence created in the last 7 days: scheduled tasks, services and Run keys."*

**PowerQuery**

- *"Write a PowerQuery for failed logons by host."*
- *"Why does this query return no rows?"* with the query pasted in.
- *"Make this query faster."*

**Building content (write on)**

- *"Create a scheduled PowerQuery detection for... Run the query first, then create the rule disabled."*
- *"Create a Data Lake dashboard for... Run every panel query first, then create it and read it back."*
- *"Build a Hyperautomation workflow that... Validate it and import it inactive."*
- *"Write a parser for these log lines"* with sample lines pasted in.

**Console API**

- *"Which console API endpoint disconnects an agent from the network?"* (searched offline, no tenant call)
- *"List the agents on site `<site>` that have not checked in for 7 days."*

When your token reaches more than one account, name the account or site in the prompt.

## Worked examples

The three examples below ran with write on. Each starts with a prompt; the agent's wording in your run will differ.

### A detection rule

*"Create a scheduled PowerQuery detection named 'COPILOT-TEST unsigned task registration' for scheduled tasks registered by unsigned binaries or from user-writable paths. Severity Low, every 60 minutes. Run the query first, then create the rule disabled."*

The agent checks the fields, runs the query, creates the rule as a draft, reads it back and says what it would have alerted on:

![The agent's answer after creating a detection rule](images/copilot-studio/10-chat-detection.png)

The rule in the console, as a draft:

![The rule in the console](images/copilot-studio/12-console-rule.png)

The same works in VS Code with the detection-lab skill:

![The sentinelone-soc agent in VS Code after creating a draft detection rule](images/vscode/04-rule.png)

### A dashboard

*"Create an SDL dashboard named 'COPILOT-TEST alert overview' for the last 7 days: total alerts, alerts by severity, alerts over time by severity and the top 10 alert titles. Run every panel query first, then create the dashboard and read it back."*

The agent loads the `sdl-dashboard` skill, runs each panel query, creates the dashboard and reads it back:

![The agent's answer after creating a dashboard](images/copilot-studio/14-chat-dashboard.png)

In the console, set the data selector to **All Data**, as the agent notes:

![The dashboard in the console](images/copilot-studio/15-console-dashboard.png)

### A Hyperautomation workflow

*"Build a Hyperautomation workflow that resolves alerts from that rule when the binary is signed by an approved publisher and VirusTotal shows 0 detections. Validate it and import it inactive."*

The agent loads the `hyperautomation` skill, builds the workflow, validates it offline, imports it inactive and reads its state back:

![The agent's answer after importing a workflow](images/copilot-studio/11-chat-workflow.png)

Review it in the console's Hyperautomation editor, and test it on an alert, before you activate it. The branch lines under **Should Resolve** overlap in the picture: **True** leads to **Resolve Alert** and **False** to **Note Kept Open**.

![The workflow in the Hyperautomation editor](images/copilot-studio/13-console-workflow.png)

## Skill scripts

The skills ship Python scripts for offline work: PowerQuery and parser linters, detection planners, hunt compilers, the console API endpoint search and dashboard checks. The remote edition runs them in a sandbox with no network and no credentials, so you need no Python on your machine. Ask *"Which skill scripts can you run?"* for the list.

The report builders (Word, PowerPoint, PDF and charts) do not run on the remote server; run them on your own machine.

## Tips

- **Ask for evidence.** The agent cites the queries and tools behind each claim. Ask *"Show me the query"* to rerun it yourself.
- **Keep results small.** Large results are cut to fit the model's context. Ask for fewer rows, a narrower time window, or a grouped count first.
- **Check new content in the console** before you enable it.
- **Name the scope** (account or site) when your token reaches more than one.

## Keep it current

- **Upgrades** keep your settings and tell you what to update in Copilot Studio: see [upgrading.md](upgrading.md#remote-edition).
- **After turning write on or off**, restart VS Code. In Copilot Studio, give the tool a new connection to see the new tool list at once: [Refresh the tool list](copilot-studio.md#refresh-the-tool-list).

## Troubleshooting

| Symptom | What to do |
|---|---|
| Every tool call fails with 401 in VS Code | VS Code started before the access key was set. Quit VS Code completely and open it again |
| The write tools are missing | Write is off, or the tool list is older than the change. Turn write on, then restart VS Code or refresh the tool list in Copilot Studio |
| A tool says a scope is needed | The token reaches several accounts. Name the account or site in the prompt |
| More than 128 tools selected (VS Code) | Copilot sends at most 128 tools per request. Open **Configure Tools** in the chat view and turn off servers you do not need |
| A query returns no rows | Ask the agent to check the source's fields with `powerquery_schema_discover`. Field names differ by tenant and parser |
| The dashboard shows no data in the console | Set the data selector to **All Data** |
| Copilot Studio keeps showing *Thinking* | Open **History** in the Preview pane: the finished run is there |

To see what the server did, read its log: `docker logs s1-secops-mcp` on your machine, or the cloud's log service for a cloud kit. Each tool call is logged with its name, status and duration. Tokens and keys are never logged.
