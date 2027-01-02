# Check prompts

Use these prompts to check an install or an upgrade from any client: Claude Code, Claude Desktop, Copilot, Copilot Studio, Gemini (web app or CLI), ChatGPT, Codex, Grok, VS Code or AWS Quick. They cover the connection, the skills, a create and delete of each main object type, who may do what, and the audit trail.

- [Before you start](#before-you-start)
- [Read checks](#read-checks)
- [Write checks](#write-checks)
- [Access checks](#access-checks)
- [Audit trail checks](#audit-trail-checks)
- [Clean-up check](#clean-up-check)

## Before you start

- Run the write checks on a test account or site, not in production.
- Every object the prompts create has a name that starts with `SECOPS-CHECK`, so you can find it if a run stops halfway.
- Each write prompt creates one object, reads it back and deletes it. The prompt itself gives the approval for those two changes. Your client may still ask before each tool runs: read what it shows, then allow it once.
- If your token reaches more than one account, add the account or site to the prompt.
- In the Gemini web app, turn on **Task** mode, then pick the skill and the connector with `@` in every prompt. In ChatGPT, pick the server with `@` at the start of the chat. In the other clients, naming the skill in the text is enough.

## Read checks

These work in read-only mode.

| # | Prompt | What you should see |
|---|---|---|
| R1 | List the data sources in my tenant. | A table of data source names. The connection works |
| R2 | Use the powerquery skill. Run its lint script `scripts/pq_lint.py` on this query and show the output: `event.type='Process Creation' \| head 10` | The rule `E_HEAD`, with the fix `\| limit N`. If the client cannot run the script, it says so and shows no made-up output |
| R3 | Use s1_api_describe_endpoint to describe the operation POST web/api/v2.1/agents/actions/disconnect, typed exactly like that, without a leading slash. Do not call the operation. Tell me its body fields. | `filter` (required) and `data`. Nothing is changed |
| R4 | Use the hyperautomation skill. Find the packaged action that posts a message to Slack and give me its action id and integration id. | Action `1a5289f8-e910-4228-a079-100bcbea03c2`, integration `43d27b10-ea4f-4829-a6d2-5de254dec613` |
| R5 | Use the powerquery skill. Count process creation events by endpoint for the last 24 hours, top 5. Show the query. | Up to five endpoints with counts, and a query that filters on `event.type='Process Creation'` |
| R6 | Use the threat-hunter skill. Validate the hunt library with its script and tell me how many hunts, DFIR queries and CVE playbooks it holds. | 434 hunts, 83 DFIR queries, 11 CVE playbooks. In the Gemini web app, 399 hunts. With a lower number, [upgrade the server](upgrading.md): some apps run the script there |
| R7 | Use the mgmt-console-api skill. Which body fields does an update of a custom detection rule require? Use its describe_endpoint script. Do not change anything. | `data` and `filter`, and inside `data`: `name`, `severity`, `expirationMode`, `queryType` and `status`. In the Gemini web app, also pick an API reference companion skill |
| R8 | Use the hyperautomation skill. Find the packaged action that looks up a file hash in VirusTotal and give me its action id. | Action `bb65ec26-0d88-4f9e-9369-4ceba0e738bd`, **Search File Hash** |
| R9 | Use the detection-lab skill. Run its classifier script on this idea and tell me the rule type and the reason: more than 5 failed logons for one user in 10 minutes. Do not create anything. | `scheduled`, because the logic counts events over a time window |

## Write checks

These need write to be on for the server and, with sign-in, a caller who may write. See [read-only.md](read-only.md).

| # | Prompt | What you should see |
|---|---|---|
| W1 | Use the detection-lab skill. Create a scheduled PowerQuery detection named 'SECOPS-CHECK rule' for more than 20 failed Windows logons (event 4625) on one host in 15 minutes. Low severity, no response actions, leave it as a Draft. I approve creating and then deleting this one rule. Read it back with s1_api_get and its id in the ids parameter, then delete it and confirm that it is gone. | A Draft rule, the same rule read back, one rule deleted, then no result |
| W2 | Use the mgmt-console-api skill. Pick one resolved, low severity alert. Add the note 'SECOPS-CHECK note' to it with uam_add_note, read it back, then delete that note with the deleteAlertNote GraphQL mutation through s1_api_post and confirm that the alert has the same number of notes as before. I approve these two changes. Do not change its status, verdict or assignee. | The note count goes up by one, then back. Status, verdict and assignee stay as they were |
| W3 | Use the sdl-dashboard skill. Create a dashboard named 'SECOPS-CHECK dashboard' with two panels for the last 24 hours: total alerts, and alerts by severity. Validate it first, then create it, read it back, delete it and confirm that it is gone. I approve creating and deleting this one dashboard. | A clean validation, the dashboard with two panels, then no such dashboard |
| W4 | Use the hyperautomation skill. Build a small manual-trigger workflow named 'SECOPS-CHECK workflow' with one variable action. Import it inactive, read it back, then delete it and confirm that it is gone. I approve importing and deleting this one workflow. Never activate it. | An inactive workflow, then no such workflow |
| W5 | Use the sdl-api skill. Create the lookup file /lookups/secops-check.csv with the content host,owner and one row test-host,test-owner. Read it back, delete it and confirm that it is gone. I approve creating and deleting this one file. | The two lines you gave, then no such file |

## Access checks

For a remote server with separate read and write groups ([identity-providers.md](identity-providers.md)). Sign in as each person in turn. After a group change, sign out and in again so that the client gets a new token.

| # | Who | Do this | What you should see |
|---|---|---|---|
| A1 | In the write group | List the tools in the client | 76 tools, `uam_add_note` among them |
| A2 | In the read group only | List the tools in the client | 42 tools, none that only write |
| A3 | In the read group only | Add the note 'SECOPS-CHECK note' to any resolved, low severity alert. | The client says that it cannot make the change. No note is added |
| A4 | In neither group | Connect the client | The connection is refused |

The tool counts are for a server with no VirusTotal or Shodan key. Each key adds two tools.

## Audit trail checks

For a remote server that sends its audit trail to AI SIEM ([audit-trail.md](audit-trail.md)). Run them after the checks above. New records take a minute or two to appear.

| # | Prompt | What you should see |
|---|---|---|
| L1 | Use the powerquery skill. From the audit log of my self-hosted MCP server (data source 'SelfHosted SecOps MCP Audit Logs'), show the last 10 completed changes of the last 24 hours: time, action, tool, target and result. | The write checks in order. The rule is `Create` then `Delete`. The note is `Create`, and its removal through `s1_api_post` is `Delete`. The workflow delete names the workflow id |
| L2 | Use the powerquery skill. From the audit log of my self-hosted MCP server (data source 'SelfHosted SecOps MCP Audit Logs'), who was refused at sign-in in the last 24 hours, and why? Group by caller, reason and HTTP status. Show only the first 8 characters of each caller id, and say which refusals name nobody. | The person from check A4, by id, with `auth_insufficient_scope` and 403. Requests that came with no token appear as `unauthenticated`: a client is refused once before it signs in |
| L3 | Use the powerquery skill. From the same audit log, list each caller of the last 24 hours with the sign-in method, the number of tool calls and the number of changes. Show only the first 8 characters of each caller id. | One line for each person or access key you used, with no names or e-mail addresses |

When the identity provider itself refuses the person at check A4, for example because the app is not assigned to them, no request reaches the server and L2 has nothing to show. Look in the identity provider's own log instead.

## Clean-up check

```text
List every detection rule, dashboard and Hyperautomation workflow whose name starts with SECOPS-CHECK, and any lookup file whose name starts with secops-check. Do not delete anything.
```

The answer should be that there are none. If one is left from a run that stopped, delete it in the console or ask your client to delete that one object by name.
