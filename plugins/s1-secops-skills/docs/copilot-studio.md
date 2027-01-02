# Microsoft Copilot Studio

Copilot Studio calls MCP servers from Microsoft's cloud, so it uses the remote (HTTP) edition of s1-secops-mcp at a public HTTPS address. A server on `localhost` cannot be reached from Copilot Studio.

There are five parts:

1. Host the server: in your cloud, behind your own reverse proxy, or from your own machine through a dev tunnel.
2. Choose caller authentication.
3. Build the agent: instructions, the MCP server, the 10 skills and one knowledge file.
4. Test it.
5. Upgrade it later.

## 1. Host the server

### Option A: a cloud kit or your own proxy (for a team)

The [cloud kits](self-hosting-cloud.md) deploy the server to Azure Container Apps, AWS ECS Fargate or Google Cloud Run with one script. Each gives you an HTTPS URL with a managed certificate, secrets in the cloud's secret store, health probes, logs and the audit trail, and prints the server URL at the end, ending in `/mcp`.

To run the server on a host you manage, behind your own reverse proxy, see [self-hosting-reverse-proxy.md](self-hosting-reverse-proxy.md).

For Entra ID or Okta sign-in, do [part 2](#2-choose-caller-authentication) first: the server needs those values when you deploy it. Only the redirect URL waits until you add the server in 3.2.

### Option B: your machine and a dev tunnel (for a trial)

A Microsoft dev tunnel gives the server on your machine a public HTTPS address. Use it to try the agent before you deploy for a team. The server is reachable only while your machine is on and the tunnel is up.

You need Docker Desktop, python3 on macOS and Linux, a SentinelOne console API token, a copy of this repository, and the dev tunnels CLI:

- macOS: `brew install --cask devtunnel`
- Windows: `winget install Microsoft.devtunnel`
- Linux: `curl -sL https://aka.ms/DevTunnelCliInstall | bash`

Sign in to dev tunnels once, with a Microsoft or GitHub account:

```bash
devtunnel user login
```

Install the server ([remote-install.md](remote-install.md)), then publish it on a tunnel. On macOS or Linux, from the repository root:

```bash
mcp/remote/install/install.sh
mcp/remote/install/studio-tunnel.sh up
```

On Windows:

```powershell
powershell -ExecutionPolicy Bypass -File mcp\remote\install\install.ps1
powershell -ExecutionPolicy Bypass -File mcp\remote\install\studio-tunnel.ps1 up
```

`up` creates the tunnel, or reuses the one it made before so the URL stays the same. A tunnel lasts 7 days, or as long as you set with `--expiration` (`-Expiration` on Windows), up to `30d`. After that, `up` creates a new tunnel with a new URL, and you change the server URL in Copilot Studio to match. It restarts the server to accept requests for the tunnel's address and waits until the server answers through it. Then it copies the server's access key to your clipboard, without printing it, and prints what to enter in Copilot Studio:

```text
Serving the MCP server (read-only) at:

  Server URL   https://<your-tunnel>.devtunnels.ms/mcp

In Copilot Studio, add a tool > Model Context Protocol, with:
  Authentication  API key
  Parameter type  Header
  Header name     x-api-key
  Key value       the access key, now on your clipboard
```

On Windows the whole output looks like this:

![The output of studio-tunnel.ps1 up on Windows: the server is read-only, with the server URL and the values for Copilot Studio](images/windows/07-tunnel-up.png)

If the server answers `403` through the tunnel, run `up` again. It corrects the tunnel and keeps the URL. If `up` says that the tunnel belongs to another account, sign in to dev tunnels with that account, or run `delete` and then `up` for a new one.

To check the address from another computer, open it in a browser with `/healthz` in place of `/mcp`. Microsoft may show a notice page first. After it, the server answers `{"status":"ok"}`.

The tunnel accepts anonymous connections, so the access key is the only gate. Keep it secret, and stop the tunnel when you are done (see [Stop or remove](#stop-or-remove)).

### Read-only or write: decide before you connect

The server starts read-only. In read-only mode it does not list the tools that change the tenant, such as the ones that create dashboards, import workflows and write alert notes. Copilot Studio keeps the tool list it saw when the connection was made and refreshes it every 12 to 24 hours. Adding the tool to an agent again does not refresh it sooner; a new connection does.

So pick the mode first. To let the agent create detections, dashboards and Hyperautomation workflows, enable write before you add the server in Copilot Studio:

```bash
mcp/remote/install/install.sh --enable-write
```

On Windows, run the installer with `-EnableWrite`. On a cloud kit, use its write setting (see [self-hosting-cloud.md](self-hosting-cloud.md)). If you change the mode after connecting, create a new connection (see [Refresh the tool list](#refresh-the-tool-list)). See [Write access](remote-security.md#write-access) for what write access allows.

## 2. Choose caller authentication

Copilot Studio offers three authentication types for an MCP server: **None**, **API key** (sent as a header or a query parameter) and **OAuth 2.0**. This server supports the last two, and OAuth 2.0 works with Entra ID or Okta. For OAuth 2.0, Copilot Studio lists three configuration types: **Dynamic (with discovery)**, **Dynamic** and **Manual**. Choose **Manual**, because you enter the client ID of an app that you registered.

| Option | Server setting | Copilot Studio setting | When |
|---|---|---|---|
| API key | `MCP_AUTH=bearer`, key in `MCP_BEARER_TOKENS` | API key, **Header**, header name `x-api-key` | Quickest, and what the dev tunnel route uses. Everyone who uses the agent shares one key |
| Entra ID (OAuth 2.0) | `MCP_AUTH=entra` (the server default) | OAuth 2.0, **Manual** | Each user signs in with Entra ID; the server checks the token's tenant, audience and scope |
| Okta (OAuth 2.0) | `MCP_AUTH=okta` | OAuth 2.0, **Manual** | Each user signs in with Okta, and their Okta group decides whether they can make changes |

Copilot Studio's "None" option is not offered for a public deployment: the server refuses to start without authentication unless it listens on loopback only.

### Entra ID app registrations (OAuth 2.0)

You need two app registrations in Microsoft Entra admin center > App registrations.

**Server API.** This is the app the token is issued for.

1. New registration, for example `s1-secops-mcp-api`, single tenant.
2. Open **Expose an API** and set the Application ID URI (the default is `api://<client-id>`).
3. Add a scope named `mcp.access` that admins and users can consent to.
4. Use the Application ID URI and the client id, comma separated, as the server's `MCP_ENTRA_AUDIENCE` (`--entra-audience` in the cloud kits), with `MCP_ENTRA_TENANT_ID` and `MCP_ENTRA_REQUIRED_SCOPES=mcp.access`.

**Copilot Studio client.** This is the app Copilot Studio signs in with.

1. New registration, for example `s1-secops-mcp-copilot-studio`, single tenant.
2. Open **Certificates & secrets** and create a client secret.
3. Open **API permissions** and add the server API's `mcp.access` delegated permission, then grant consent.
4. After you add the server in step 3.2 below, open the tool's **Edit tool** page and copy its **Redirect URL**. Add it to this registration under **Authentication**, as a **Web** redirect URI.

Then fill in the OAuth 2.0 **Manual** fields in Copilot Studio:

| Field | Value |
|---|---|
| Client ID | Client id of the Copilot Studio client app |
| Client secret | The secret from step 2 |
| Authorization URL | `https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/authorize` |
| Token URL | `https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token` |
| Refresh token URL | Same as the token URL |
| Resource URL | Leave it empty |
| Scopes | `api://<server-app-client-id>/mcp.access offline_access` |

Set `MCP_ENTRA_ALLOWED_CLIENT_IDS` (`--entra-client-ids` in the cloud kits) to the Copilot Studio client app's client id. The server needs it (or `MCP_ENTRA_REQUIRED_ROLES`) to start, so only that app's tokens are accepted. Every Entra ID setting is in [remote-configuration.md](remote-configuration.md#caller-authentication).

To give one group read-only access and another read-write, follow [identity-providers.md](identity-providers.md#entra-id).

### Okta app integration (OAuth 2.0)

Set up the server and the Okta groups first: [identity-providers.md](identity-providers.md#okta). Copilot Studio signs in with a client secret, so use a **Web Application** integration. Then fill in the OAuth 2.0 **Manual** fields in Copilot Studio:

| Field | Value |
|---|---|
| Client ID and Client secret | From the Okta app integration |
| Authorization URL | `https://<okta domain>/oauth2/default/v1/authorize` |
| Token URL and Refresh token URL | `https://<okta domain>/oauth2/default/v1/token` |
| Resource URL | Leave it empty |
| Scopes | `openid mcp.access offline_access` |

![The Add MCP server wizard with OAuth 2.0, Manual and the Okta addresses](images/copilot-studio/17-oauth-manual.png)

After you add the server in step 3.2 below, open the tool's **Edit tool** page and copy its **Redirect URL**. Add it to the app integration's sign-in redirect URIs in Okta.

## 3. Build the agent

Everything you upload is in the repository, under [`plugins/s1-secops-skills/dist/copilot/studio`](../dist/copilot/studio):

| File | Where it goes |
|---|---|
| `agent-instructions.md` | The agent's instructions (about 6,000 characters; the limit is 8,000) |
| `skills/<skill>.zip`, 10 files | **Skills > Upload a skill**, one at a time |
| `knowledge/00-soc-analyst-operating-guide.md` | **Knowledge**. It holds the investigation workflow, evidence rules, verdict matrix and PowerQuery rules |

### 3.1 Create the agent

On the Copilot Studio home page, choose **Create an agent to take actions and answer questions**.

![Copilot Studio home page](images/copilot-studio/01-home.png)

1. Name the agent, for example **SentinelOne SecOps**.
2. Paste the whole of [agent-instructions.md](../dist/copilot/studio/agent-instructions.md) into **Instructions**, or choose **Upload** and pick the file.
3. Remove **Work IQ** from Tools and **Search all websites** from Knowledge, so the agent answers from your tenant and the skills. Copilot Studio asks **Remove tool?** before it removes Work IQ: confirm.

![A new agent with the instructions pasted in](images/copilot-studio/02-new-agent.png)

### 3.2 Connect the MCP server

1. Next to **Tools**, choose **+**. In **Add a tool**, choose **+ Add**, then **Model Context Protocol**.

   ![The Add a tool dialog](images/copilot-studio/03-add-tool.png)

2. In the wizard, enter:
   - **Server name**: `SentinelOne SecOps`
   - **Server description**: `SentinelOne PowerQuery hunting, alerts, cases, assets, threat intel, Data Lake, Hyperautomation and the skills' offline scripts`
   - **Server URL**: the URL from step 1, ending in `/mcp`
   - **Authentication**: the option you chose in step 2. For an API key: **API key**, **Header**, header name `x-api-key`, and the key in **Key value**. The dev tunnel route has already put the key on your clipboard.

   ![The Add MCP server wizard](images/copilot-studio/04-mcp-wizard.png)

3. Choose **Add**. With OAuth 2.0, now copy the **Redirect URL** from the tool's **Edit tool** page to the Entra or Okta app, as in step 2. Then create a connection when asked, and sign in.
4. Add the server to the agent. To offer only some tools, open the tool, turn off **Allow all** and pick them.

   ![The SentinelOne SecOps server added to the agent](images/copilot-studio/05-mcp-added.png)

   The tool page may show `We couldn't load this tool's contract. Try again.` The server's tools still load and work.

Once a connection exists, other agents in the same environment can add the server from **Add a tool** by searching for its name, with no key to enter again.

### 3.3 Upload the 10 skills

Copilot Studio loads a skill when a request matches it, reads the reference files its `SKILL.md` points to, and runs the skill's Python scripts in its own sandbox.

1. Next to **Skills**, choose **+**, then **Upload a skill**.

   ![The Skills menu](images/copilot-studio/06-skill-menu.png)

2. Pick one zip from `studio/skills/`. If the dialog shows **Add to agent**, choose it. Otherwise the skill is added as soon as you pick the file. Wait until the skill appears under **Skills**: each upload takes between 30 seconds and about 2 minutes.

   ![The Upload a skill dialog](images/copilot-studio/07-upload-skill.png)

3. Repeat for the other nine zips. The dialog takes one file at a time.

| Skill | What it covers |
|---|---|
| `soc-investigator` | Alert triage and investigation, with verdicts |
| `threat-hunter` | ATT&CK hunts across every log source, and hunts led by vulnerability data |
| `powerquery` | Writing, linting and fixing PowerQuery |
| `detection-lab` | Designing, proving and tuning custom detections |
| `hyperautomation` | Building and validating Hyperautomation workflows |
| `mgmt-console-api` | Console API, alerts, cases, Purple AI |
| `sdl-api` | Data Lake files, dashboards, lookups, ingest |
| `sdl-dashboard` | Data Lake dashboard JSON |
| `sdl-log-parser` | Data Lake log parsers |
| `sdl-solutions` | Packaged Data Lake solutions, such as onboarding a data source end to end |

A skill name must be unique in the agent, so uploading a skill that is already there is refused. To update a skill, select it, then choose **...** and **Replace** in its panel and pick the new zip. If it says "The skill changed after it was opened", close and reopen the skill and try again. If it still fails, upload the zips to a new agent.

![Replacing a skill with a new zip](images/copilot-studio/16-skill-replace.png)

### 3.4 Add the knowledge file

Next to **Knowledge**, choose **+**, then upload `studio/knowledge/00-soc-analyst-operating-guide.md`.

![The Add knowledge dialog](images/copilot-studio/08-knowledge.png)

### 3.5 Save

Leave **Computer use** and **Memory** off, and save the agent (the disk icon, or Ctrl+S). The finished agent has the instructions, the SentinelOne SecOps tool, 10 skills and one knowledge file:

![The finished agent](images/copilot-studio/09-agent-ready.png)

Publish it when you want others to use it.

## 4. Test

Open **Preview** and ask:

- *"List the data sources in my tenant."* This calls `powerquery_enumerate_sources`.
- *"Show me the newest untriaged alerts."* This calls `uam_list_alerts`.
- *"Which console API endpoint disconnects an agent from the network?"* This calls `s1_api_search_endpoints`, which runs offline.

With write enabled, the agent can build content and deploy it to the console.

**Changes can run without an approval step.** The agent's instructions tell it to confirm with you before it creates, changes or deletes anything. That is guidance for the model, and a prompt that asks for a change can count as your confirmation. Copilot Studio can then run the write tool without showing an approval card. So:

- Keep the server read-only, or put people in the read-only group, unless they need write access.
- Turn off the write tools you do not need: open the tool, turn off **Allow all** and pick the others.
- Ask for new content as a draft, disabled or inactive, and turn it on yourself in the console.
- Name the one object you approve, for example *"I approve creating this one rule"*. If you want to see the plan first, say *"Show me the plan and wait for my go-ahead"*.

Three examples that ran in Copilot Studio, a detection rule, a dashboard and a workflow, are in the [Copilot user guide](copilot-user-guide.md#worked-examples), with their prompts and results. For more to ask, see [Example prompts](example-prompts.md).

Each tool call appears in the server log with the tool name, status and duration: in the cloud's log service for a cloud kit, or `docker logs s1-secops-mcp` on your machine. Tokens and keys are never logged. The [audit trail](audit-trail.md) keeps a record of every call.

**Long answers.** For a long piece of work, the Preview pane can keep showing *Thinking* after the agent has finished. Open **History** at the top of the Preview pane: the run shows as Completed, with the full answer and the credits it used.

**Credits.** Preview chats use Copilot Studio credits, shown at the top of the Preview pane. Work that runs many tools uses more. As a guide, a chat that creates a detection rule, a dashboard or a workflow can use 100 credits or more.

### Refresh the tool list

Copilot Studio reads the server's tool list when a connection is made. After you enable write, or change `MCP_TOOLS`, give the tool a new connection:

1. In **Tools**, select **SentinelOne SecOps**.
2. Under **Connection**, open the list and select **Create new connection**.
3. Paste the access key into **x-api-key** and select **Create**. With OAuth 2.0, sign in instead. The tool list reloads from the server.
4. Select **Done**, then **Save**.

## 5. Upgrade

For a local install, update your copy of the repository and double-click `mcp/remote/Upgrade-macOS.command` or `mcp/remote/Upgrade-Windows.cmd`, or run `mcp/remote/install/install.sh --upgrade` (`-Upgrade` on Windows). It rebuilds and restarts the server and keeps the credentials, port, read or write mode and public URL. A running tunnel keeps its URL until it expires, so the connection in Copilot Studio keeps working. For a cloud kit, run its `up` command again from the updated copy.

The local upgrade then lists the Copilot Studio files that changed. Update those in the agent: **...** then **Replace** on each listed skill, paste the new instructions, and replace the knowledge file. [upgrading.md](upgrading.md#remote-edition) has the details.

## Stop or remove

| Command | What it does |
|---|---|
| `mcp/remote/install/studio-tunnel.sh status` | Shows the URL and whether the tunnel is being served |
| `mcp/remote/install/studio-tunnel.sh down` | Stops serving. The server goes back to local only. The next `up` reuses the same URL while the tunnel lasts |
| `mcp/remote/install/studio-tunnel.sh delete` | Stops serving and deletes the tunnel. The next `up` gets a new URL |
| `mcp/remote/install/install.sh --disable-write` | Back to read-only |
| `mcp/remote/install/install.sh --uninstall` | Removes the server and everything the installer added, and stops and deletes the tunnel |

On Windows, run `mcp\remote\install\studio-tunnel.ps1` with the same commands, and `mcp\remote\install\install.ps1` with `-DisableWrite` or `-Uninstall`.

For a team server, delete the agent and its connection, delete the app registrations or the Okta app if nothing else uses them, then run the kit's `down` ([Tear down](self-hosting-cloud.md#tear-down)) or follow [Remove it](self-hosting-reverse-proxy.md#remove-it). Revoke the console API token last.

## Good to know

- **What Copilot Studio uses.** It uses MCP tools and resources. It does not use MCP prompts, which is why the operating guide comes as instructions and a knowledge file.
- **Tool list refresh.** Copilot Studio refreshes a connection's tool list every 12 to 24 hours. For a change of read or write mode or of `MCP_TOOLS`, create a new connection to see it at once (see [Refresh the tool list](#refresh-the-tool-list)).
- **Schema compatibility.** The server adapts tool schemas to Copilot Studio: a multi-type field is published with a single type, and no tool uses reference types.
- **Large results.** Large results are cut down by the model's context window. Ask for fewer rows, or let the agent page through results. The server does not save results to files.
- **Skill scripts.** Copilot Studio runs the skills' Python scripts in its own sandbox. When it cannot, the agent runs the offline ones through the server's `skill_script_run`, and the API and action lookups through `s1_api_search_endpoints`, `s1_api_describe_endpoint` and `ha_find_action` ([list](mcp-tools.md#skill-reference-and-script-tools)). The report builders (Word, PowerPoint, PDF and charts) do not run on the server.
- **Write access.** Write access stays off unless you enable it. See [remote-security.md](remote-security.md).
- **What differs from Claude.** [remote-limits.md](remote-limits.md) lists every difference and what to do about it.
