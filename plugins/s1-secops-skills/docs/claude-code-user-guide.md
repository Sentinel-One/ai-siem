# Claude Code user guide

With the `s1-secops-mcp` server and the ten SecOps skills, Claude Code works your SentinelOne tenant from the terminal. It hunts with PowerQuery, triages alerts, reads cases and assets, and enriches indicators. When write access is on, it also builds detections, dashboards and Hyperautomation workflows.

Two parts work together:

- **The MCP server** gives Claude the tools that reach your tenant ([mcp-tools.md](mcp-tools.md)).
- **The skills** give it the know-how: which fields to check, which queries work, and how to prove a detection.

This guide assumes that the install is done: see [claude-code.md](claude-code.md).

Tool results, including tenant data, go to the Claude model you use. Your company's AI policy applies. Claude can be wrong, so check a verdict, a query or a change before you act on it.

- [The ten skills](#the-ten-skills)
- [Start a session](#start-a-session)
- [Read-only and write](#read-only-and-write)
- [What to ask](#what-to-ask)
- [Worked examples](#worked-examples)
- [Permission prompts](#permission-prompts)
- [Run without a chat](#run-without-a-chat)
- [Tips](#tips)
- [Troubleshooting](#troubleshooting)

## The ten skills

Claude loads a skill when your request matches it. You can also name one: *"Use the powerquery skill to..."*. Or start your message with its command, for example `/s1-secops-skills:powerquery`, followed by your request.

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

## Start a session

1. Open a terminal in a folder you use for this work. Claude Code saves the files it makes there.
2. Start Claude Code:

   ```bash
   claude
   ```

3. Type `/mcp` and check that the server is connected.

   ![The /mcp panel in Claude Code shows s1-secops connected, with its number of tools](images/claude-code/01-mcp-list.png)

4. Ask your question in plain language.

To work the way a senior SOC analyst does, load the analyst instructions first. The server carries them as a command. Use the line that matches your server's name:

```text
/mcp__s1-secops-mcp__soc_analyst
```

```text
/mcp__s1-secops__soc_analyst
```

There is also `session_init`, with the same start. It lists your data sources and the newest untriaged alerts, which is a good way to begin the day.

To go back to earlier work, run `claude --continue` for the last conversation in that folder, or `claude --resume` to choose one.

## Read-only and write

The server starts read-only. It refuses any call that would change your tenant before the call leaves the server. Hunting, investigation and reporting need nothing more.

| Server | How to turn on write | How it looks when write is off |
|---|---|---|
| On your computer | Run the [installer](claude-code.md#run-the-installer) again with `--read-write`, then restart Claude Code | The write tools are listed, but they are refused |
| Team server | The person who runs it turns on write and adds you to the group, or gives you the key, that may write. Then sign in again from `/mcp` | You do not see the write tools |

Read [read-only.md](read-only.md) before you turn on write. Then follow these rules:

- **Say what Claude may change.** Name the object and the action: *"I approve creating this one rule."*
- **Ask for a draft.** Have rules created as a draft and workflows imported inactive. Review them in the console, then turn them on yourself.
- **Ask it to read the result back.** That proves the change was made.
- **Approve writes one at a time.** See [Permission prompts](#permission-prompts).
- **Go back to read-only** when the work is done.

Changes run as the user that owns the console API token on the server, so that user's role is the outer limit.

## What to ask

**Start of the day**

- *"List the data sources in my tenant."*
- *"Show me the newest untriaged alerts."*
- *"Count the alerts from the last 24 hours by severity."*

**Alerts and cases**

- *"Triage the newest critical alert. Read its notes and history first."*
- *"Investigate alert `<alert id>`. Build the process tree, enrich the hashes and IP addresses, and give me a verdict with the evidence."*
- *"Is this alert part of a case? Summarise the case."*

**Hunting**

- *"Hunt for encoded PowerShell in the last 24 hours."*
- *"Which hosts talked to `<domain>` this week?"*
- *"Which of our open CVEs are in the KEV catalog, and is there any sign of exploitation on those hosts?"*

**PowerQuery**

- *"Write a PowerQuery for failed logons by host."*
- *"Why does this query return no rows?"* with the query pasted in.
- *"Make this query faster."*

**Building (write on)**

- *"Write a detection for... Run the query first, then create the rule as a draft."*
- *"Build a dashboard for... Check every panel query first, then create it and read it back."*
- *"Build a workflow that... Validate it and import it inactive."*

More prompts by topic: [example-prompts.md](example-prompts.md).

## Worked examples

Each example has a prompt you can copy. Claude's wording will differ in your session. The first four only read. The last two need write access.

### 1. Count process creation by endpoint

```text
Use the powerquery skill. Count process creation events by endpoint for the last 24 hours, top 5. Show the query.
```

Claude writes the query, runs it and shows the five busiest endpoints with their counts. It also shows the query, so you can run it yourself in the console. To share the answer without endpoint names, ask Claude to label them Host 1 to Host 5, as in this picture.

![Claude Code answers with the five endpoints that created the most processes, their counts, and the query it ran](images/claude-code/03-query-answer.png)

### 2. Check a query before you run it

```text
Use powerquery_lint to check this query and give me the fixed one: event.type='Process Creation' | head 10
```

The check finds that `head` is not a PowerQuery command, and Claude gives you the query with `limit` instead. The check makes no call to your tenant, so run the fixed query to confirm its results.

![Claude Code reports that head is not a PowerQuery command and gives the fixed query with limit 10](images/claude-code/04-lint.png)

### 3. Triage an alert

```text
Use the soc-investigator skill. Triage the newest critical alert. Read its notes and history first. Enrich every hash, IP address and domain. Give me a verdict, how confident you are, and the evidence for it. Do not change the alert.
```

Claude reads the alert and what other analysts wrote, looks at the affected endpoint, enriches the indicators and gives a verdict. VirusTotal and Shodan lookups need their keys on the server. When the verdict matters, ask *"Show me the queries behind this"* and run one yourself.

### 4. Find a console API operation

```text
Use s1_api_describe_endpoint to describe the operation POST web/api/v2.1/agents/actions/disconnect, typed exactly like that, without a leading slash. Do not call the operation. Tell me its body fields.
```

Claude reads the description from the server's own copy of the API reference. Nothing is sent to your tenant. Use this before you write a script or a workflow that calls the API.

### 5. Create a detection rule as a draft (write)

This example creates a rule, reads it back and deletes it. It is a safe way to check that write works.

```text
Use the detection-lab skill. Create a scheduled PowerQuery detection named 'SECOPS-CHECK rule' for more than 20 failed Windows logons (event 4625) on one host in 15 minutes. Low severity, no response actions, leave it as a Draft. I approve creating and then deleting this one rule. Read it back with s1_api_get and its id in the ids parameter, then delete it and confirm that it is gone.
```

In Manual mode, Claude Code asks before each tool runs. Read the values, then approve. The prompt in the picture is worded slightly differently.

![Claude Code reports that the draft rule was created, read back and deleted](images/claude-code/06-write-done.png)

To keep the rule, leave out the part about deleting it. Review the draft in the console before you turn it on.

### 6. Create a dashboard (write)

```text
Use the sdl-dashboard skill. Create a dashboard named 'Alert overview' with two panels for the last 24 hours: total alerts, and alerts by severity. Validate it first, then create it, read it back and give me its id. I approve creating this one dashboard. Do not change any other dashboard.
```

Claude checks the panels, creates the dashboard and reads it back. Open it in the console and check the numbers. If the panels are empty, set the data selector to **All Data**.

## Permission prompts

Claude Code has permission modes that decide when it asks you. The bottom of the screen shows the current one, and `Shift+Tab` changes it.

| Mode | What happens | Use it for |
|---|---|---|
| Manual | Claude Code asks before it uses a server tool or runs a script that you have not already allowed | Any work with write on |
| Auto | A safety check reviews most actions, and you are rarely asked | Read-only work |

A session can start in auto mode. **When write is on, start in Manual mode**, so that you see each change before it happens:

```bash
claude --permission-mode manual
```

### Answer a prompt

The prompt shows the tool and the values it will send. Check the target, such as the alert, rule or site, before you answer. Here Claude wants to add a note to an alert:

![Claude Code asks for permission to run the add note tool, shows the alert id and the note text, and offers Yes, Yes and don't ask again, and No](images/claude-code/05-permission.png)

| Answer | When to choose it |
|---|---|
| **Yes** | The target and values are right. For a write tool, always choose this one |
| **Yes, and don't ask again** | A tool that only reads, and that you use often |
| **No** | Something is wrong. Tell Claude what to change |

Approve writes one at a time. Do not choose "don't ask again" for a write tool, or for `s1_api_post`, which can both read and write.

### Set rules once

Type `/permissions` to see your rules and change them. You can also put rules in `~/.claude/settings.json`. This example lets three read tools run without asking, and always asks before some common writes, in auto mode too:

```json
{
  "permissions": {
    "allow": [
      "mcp__s1-secops-mcp__uam_list_alerts",
      "mcp__s1-secops-mcp__uam_get_alert",
      "mcp__s1-secops-mcp__powerquery_schema_discover"
    ],
    "ask": [
      "mcp__s1-secops-mcp__s1_api_post",
      "mcp__s1-secops-mcp__s1_api_put",
      "mcp__s1-secops-mcp__s1_api_patch",
      "mcp__s1-secops-mcp__s1_api_delete",
      "mcp__s1-secops-mcp__uam_set_status",
      "mcp__s1-secops-mcp__uam_set_verdict",
      "mcp__s1-secops-mcp__sdl_put_file",
      "mcp__s1-secops-mcp__ha_import_workflow"
    ]
  }
}
```

A rule names the server as it is called in Claude Code. For a team server called `s1-secops`, write `mcp__s1-secops__uam_list_alerts`. The full list of write tools is in [read-only.md](read-only.md#3-what-read-only-mode-refuses).

## Run without a chat

`claude -p` answers one prompt and exits, so you can use it in a script or a scheduled job. Nobody is there to approve a tool, so name the tools it may use with `--allowedTools`. List read tools only. Name the server in the prompt as well, so that Claude does not pick another connected server.

```bash
claude -p "Use the s1-secops-mcp tools. Count the alerts from the last 24 hours by severity. Then list the five newest critical alerts with their status." \
  --permission-mode dontAsk \
  --allowedTools "mcp__s1-secops-mcp__uam_list_alerts,mcp__s1-secops-mcp__uam_get_alert"
```

`dontAsk` refuses any tool that needs approval and is not on your list.

A scheduled query, with the answer saved to a file:

```bash
claude -p "Use the s1-secops-mcp tools. Count process creation events by endpoint for the last 24 hours, top 5. Show the query." \
  --permission-mode dontAsk \
  --allowedTools "mcp__s1-secops-mcp__powerquery_run,mcp__s1-secops-mcp__powerquery_lint,mcp__s1-secops-mcp__powerquery_schema_discover" \
  > process-count.txt
```

Good to know:

- **Keep the server read-only for unattended runs.** `powerquery_run` can write a lookup table when write is on, and the prompt is only guidance. The server's read-only mode is the control.
- **Never use** `--dangerously-skip-permissions` with a server that has write on. It turns off the permission checks.
- **Use your server's name.** For a team server, the tools start with `mcp__s1-secops__`.
- **Sign in first.** For a team server with sign-in, run `claude mcp login s1-secops` before the job runs.
- **For a script to read,** add `--output-format json`. The answer is in the `result` field.
- **To run a skill,** start the prompt with its command, such as `/s1-secops-skills:powerquery`. A skill can need more tools than you listed. If the answer says that a tool was refused, add that tool only if it reads.

## Tips

- **Ask for the evidence.** *"Show me the query"* lets you run it again yourself.
- **Start small.** Ask for a count or a short time window first, then widen it.
- **Name the account or site** when the server's token reaches more than one.
- **Plan before you build.** Press `Shift+Tab` until you see plan mode, or start your message with `/plan`. Claude proposes the steps before it starts the work.
- **Start fresh for a new topic.** Type `/clear`, so that an earlier investigation does not affect the next one.
- **Save the work.** *"Write this up as a report in this folder"* keeps the result after the session ends.

## Troubleshooting

| Symptom | What to do |
|---|---|
| Claude answers without using your tenant | Type `/mcp` and check that the server is connected. Then name the skill in your prompt |
| `s1-secops-mcp is in read-only mode` | This is the default. Turn on write only if you need it: see [Read-only and write](#read-only-and-write) |
| The write tools are missing on a team server | Your sign-in or key may only read. After a change of group, choose **Clear authentication** for the server in `/mcp`, then sign in again |
| Claude Code does not ask before a tool runs | You are in auto mode, or a rule allows the tool. Press `Shift+Tab` for Manual mode, and check `/permissions` |
| A tool returns `scope_required` | The token reaches more than one account. Name the account or site in the prompt: see [scope.md](scope.md) |
| A query returns no rows | Ask Claude to check the source's fields with `powerquery_schema_discover`. Field names differ by tenant and parser |
| A result is too long for the chat | Claude Code saves it to a file and reads the part it needs. Ask for fewer rows, a shorter time window or a count |
| `outputFile` is refused | No folder is shared with the server on your computer. Run the installer again with `--output-dir <folder>`. A team server cannot save files on your computer |
| `claude -p` says that a tool was refused | Add the tool to `--allowedTools`, if it only reads. Check that the server name in the rule matches `claude mcp list` |
| Claude Code asks you to sign in again | Type `/mcp` and sign in, or run `claude mcp login s1-secops` |

If the server does not connect at all, see [Troubleshooting in the install guide](claude-code.md#troubleshooting).
