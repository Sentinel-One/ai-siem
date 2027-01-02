# ChatGPT user guide

With the `s1-secops-mcp` server and the ten SecOps skills, ChatGPT and Codex work your SentinelOne tenant in plain language. They hunt with PowerQuery, triage alerts, read cases and assets and enrich indicators. When write access is on, they also build detections, dashboards, parsers and Hyperautomation workflows, and take response actions.

Two parts work together:

- **The server** gives the app the tools that reach your tenant ([mcp-tools.md](mcp-tools.md)).
- **The skills** give it the know-how: which fields to check, which queries work, and how to prove a detection.

This guide assumes that the install is done: see [chatgpt.md](chatgpt.md). "Codex" here means the CLI, the desktop app and the IDE extension. "ChatGPT" means ChatGPT on the web.

Tool results, including tenant data, go to OpenAI. Your organisation's AI policy applies. The model can be wrong, so check a verdict, a query or a change before you act on it.

- [Start a session](#start-a-session)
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

## Start a session

### In ChatGPT

1. Open your SecOps project, so that the operating instructions apply, and start a new chat.
2. Type `@` and pick the server by the name you gave it, such as **SentinelOne SecOps**.

   ![The server picked with @ in a new chat](images/chatgpt/09-pick-server.png)

3. Write your request in plain language. To be sure that a skill is used, name it: *"Use the powerquery skill to..."*.

If an answer does not use your tenant's data, pick the server with `@` again in that message.

### In Codex

1. Open a terminal in the folder you use for this work, where you copied `AGENTS.md`. Codex saves the files it makes there.
2. Start `codex`, type `/mcp` and check that the server is listed with its tools.
3. Write your request in plain language.

To go back to earlier work, run `codex resume` and choose a session, or `codex resume --last` for the latest one.

---

## The ten skills

The app loads a skill when your request matches it. You can also name one in your message. In Codex, type `$` and pick it from the list, where the names start with `s1-secops-skills:`. `/skills` shows them all.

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
| On your computer (Codex) | Run the [installer](chatgpt.md#step-1-install-the-server) again with `--read-write` (Windows `-ReadWrite`), then start a new session | The write tools are still listed, but the server refuses them |
| Team server | The person who runs it turns on write and adds you to the group, or gives you the key, that may write. Then sign in again | You do not see the tools that only make changes |

Read [read-only.md](read-only.md) before you turn on write. Then follow [Ask for a change](example-prompts.md#ask-for-a-change): name one object, ask for a draft, and have it read back. Go back to read-only when the work is done.

Without write access, ask for the finished rule, dashboard or workflow in the chat instead, and give it to someone who has it.

Changes run as the user that owns the server's console API token, so that user's role is the outer limit.

---

## Approvals

### In ChatGPT

ChatGPT asks you before it runs a tool that can change something. Read the target and the values, then confirm. ChatGPT can remember your choice for the rest of that conversation. Do not let it remember a tool that changes your tenant.

![ChatGPT asks before it deletes a dashboard: Always allow, Deny and Allow once](images/chatgpt/13-approval.png)

The plugin's **Settings** page has a **Permission** setting that decides when ChatGPT asks. With **Allow low-risk**, ChatGPT can make a change that it sees as low risk without asking. Read the setting before you turn on write.

### In Codex

The installer sets Codex to ask before every tool that is not marked as read-only. The prompt shows the tool and its values:

| Answer | When to choose it |
|---|---|
| **Allow** | The target and the values are right. For a tool that changes your tenant, always choose this one |
| **Allow for this session**, **Always allow** | Tools that only read, and that you use often |
| **Cancel** | Something is wrong. Tell Codex what to change |

### Tools that can read or write

Five tools do both, so they count as tools that can change something: `powerquery_run`, `s1_api_post`, `case_post_message`, `case_files` and `case_watchers`. The app can ask about a plain query for this reason. A query changes something only when it contains `| savelookup`, which creates or overwrites a lookup table.

In Codex, you can stop the question for queries **when the server is read-only**, because the server then refuses `| savelookup`. Add this to `~/.codex/config.toml`:

```toml
[mcp_servers.s1-secops-mcp.tools.powerquery_run]
approval_mode = "approve"
```

For a team server, write its name, such as `s1-secops`, in place of `s1-secops-mcp`. Remove these lines before you turn on write.

Never start Codex with `--dangerously-bypass-approvals-and-sandbox` when write is on. It turns off every approval.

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

---

## Worked examples

Each example links to its prompt, in [Example prompts](example-prompts.md) or [Check prompts](validation-prompts.md). The wording of your answer will differ. Examples 1 to 3 only read. Examples 4 to 7 need write access, so run them on a test account or site first.

### 1. Count events with a query

Prompt: R5 in [Read checks](validation-prompts.md#read-checks).

The app writes the query, runs it and shows the five busiest endpoints with their counts. It also shows the query, so you can run the same one in the console.

![The five busiest endpoints with their event counts, and the query](images/chatgpt/10-query-answer.png)

### 2. Triage an alert

Prompt: the first one in [Investigation](example-prompts.md#investigation).

Expect a verdict first, then the evidence and the next steps. If an analyst has already recorded a verdict on the alert, the answer should take it into account. VirusTotal and Shodan lookups need their keys on the server.

The skill shows its plan first and waits for you. Answer *"Proceed, read only"*, or say in your first message that it can go ahead.

![The plan is confirmed, then the answer starts with the verdict](images/chatgpt/11-alert-verdict.png)

### 3. Hunt for persistence

Prompt: the persistence hunt in [Threat hunting](example-prompts.md#threat-hunting).

A long time range can return large results. If the answer is cut short, ask for one host or a shorter range.

For a quick check of one threat, ask for a spot check. The answer names each hunt in the library and its count. A match is a lead to follow up, not proof.

![A spot check for the AI Hulud worm: each hunt id, what it checked and its matches](images/chatgpt/12-hunt-answer.png)

### 4. Create a detection rule as a draft

Prompt: W1 in [Write checks](validation-prompts.md#write-checks). It creates a draft rule, reads it back and deletes it, so it is a safe way to check that write works. To keep the rule, leave out the parts about deleting.

ChatGPT or Codex asks before it creates the rule. Check the name, the query, the severity and the scope before you allow it. Review a rule you keep in the console before you turn it on.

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

Several skills ship scripts for offline work: PowerQuery and parser linters, detection planners, hunt compilers, and lookups in the console API reference and the action library.

Codex runs them on your computer with Python 3, inside its own sandbox. They need no network access: calls to your tenant go through the server.

The server has the most used checks as tools too: `powerquery_lint`, `sdl_parser_lint`, `sdl_dashboard_validate`, `ha_find_action` and `s1_api_describe_endpoint`. If a script does not run, ask for the tool by name.

---

## Tips

- **Ask for evidence.** *"Show me the query"* lets you run it yourself.
- **Start small.** Ask for a count, fewer rows or a shorter time range first, then widen it.
- **Name the account or site** when the server's token reaches more than one.
- **Ask for a plan first** when the work has many steps. Approve the plan, then continue.
- **Start a new chat for a new subject**, so that an earlier investigation does not affect the next one.
- **In Codex, save the work.** *"Write this up as a report in this folder"* keeps the result after the session ends.

---

## Troubleshooting

| Symptom | What to do |
|---|---|
| The answer does not use your tenant | In ChatGPT, pick the server with `@` in that message. In Codex, type `/mcp` and check that the server is listed |
| The answer does not use a skill | Name the skill in your message. In ChatGPT, check that it is installed under **Plugins**, **Skills** |
| The app asks before every query | `powerquery_run` can also write a lookup. See [Tools that can read or write](#tools-that-can-read-or-write) |
| A change is refused as read-only | This is the default. See [Read-only and write](#read-only-and-write) |
| The write tools are missing | You have read-only access on a team server, or your group changed after you signed in. Sign in again |
| A tool returns `scope_required` | Name the account or site in the prompt. See [scope.md](scope.md) |
| A query returns no rows | Ask the app to check the source's fields with `powerquery_schema_discover`. Field names differ by tenant and parser |
| A result is too long for the chat | Ask for fewer rows, a shorter time range or a count |
| `outputFile` is refused | No folder is shared with the server on your computer. Run the installer again with `--output-dir <folder>`. A team server cannot save files on your computer |
| A new dashboard shows no data in the console | Set the data selector to **All Data** |
| A rule is still listed after a delete | Ask the app to read the rule back, and to delete it again if it is still there. The console can disable a rule first and remove it on the next delete |
| You are asked to sign in again | In ChatGPT, sign in to the server again. In Codex, run `codex mcp login s1-secops` |
| ChatGPT shows `No response from ChatGPT` during long work | Open the chat again from **Recents** after a few minutes. The answer is often there |

For the server, sign-in and skill uploads, see [Troubleshooting](chatgpt.md#troubleshooting) in the install guide.

---

## License and support

The skills, the server and this guide are open source under AGPL-3.0 ([LICENSE](../../../LICENSE)), as is and without warranty. This is a community project and not a formal SentinelOne product.

OpenAI, ChatGPT and Codex are trademarks of OpenAI. They are used only to identify the products these tools work with; no affiliation with or endorsement by the owner is implied.
