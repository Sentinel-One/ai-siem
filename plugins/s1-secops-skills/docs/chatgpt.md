# ChatGPT and Codex

This guide connects the `s1-secops-mcp` server and the ten SecOps skills to OpenAI's apps. There are two parts. Follow the one for the app you use:

| App | Where the server runs | Skills | Follow |
|---|---|---|---|
| Codex CLI, Codex desktop app and Codex IDE extension | On your own computer, or a team server | One plugin | [Codex](#codex) |
| ChatGPT on the web | A server at a public HTTPS address, with sign-in | One plugin that you upload, or that an admin publishes | [ChatGPT on the web](#chatgpt-on-the-web) |

The server is read-only until someone turns on write access. When the install is done, the [ChatGPT user guide](chatgpt-user-guide.md) shows what to ask and how approvals work.

- [Codex](#codex)
  - [Before you start](#before-you-start)
  - [Step 1: Install the server](#step-1-install-the-server)
  - [Step 2: Add the skills](#step-2-add-the-skills)
  - [Step 3: Add the operating guide](#step-3-add-the-operating-guide)
  - [Step 4: Check the install](#step-4-check-the-install)
  - [Use a team server instead](#use-a-team-server-instead)
- [ChatGPT on the web](#chatgpt-on-the-web)
  - [What you need](#what-you-need)
  - [Step 1: Set up Okta](#step-1-set-up-okta)
  - [Step 2: Run the server](#step-2-run-the-server)
  - [Step 3: Connect the server](#step-3-connect-the-server)
  - [Step 4: Add the skills](#step-4-add-the-skills)
  - [Step 5: Add the instructions](#step-5-add-the-instructions)
  - [Step 6: Check the setup](#step-6-check-the-setup)
- [Write access](#write-access)
- [Troubleshooting](#troubleshooting)
- [Upgrading](#upgrading)
- [Uninstall](#uninstall)
- [License and support](#license-and-support)

Prompts and tool results, including tenant data, are sent to OpenAI. Your organisation's AI policy applies.

---

## Codex

The Codex CLI, desktop app and IDE extension share one settings file, `~/.codex/config.toml` (`$CODEX_HOME/config.toml` when that variable is set). Set up the server once and all three can use it.

### Before you start

- Install [Codex](https://learn.chatgpt.com/docs/codex/cli) and sign in with `codex login`.
- Install [Docker](https://docs.docker.com/get-docker/) and start it.
- On Linux, install `secret-tool` (`libsecret-tools` on Debian and Ubuntu, `libsecret` on Fedora and Arch) and unlock your keyring.
- Have your console URL and an API token ready. A service user with a read-only role is enough to investigate and hunt. [Credentials](credentials.md#the-values) lists each value and where to find it.

### Step 1: Install the server

Run this in your own terminal, not inside Codex. The installer asks for your API token, and a token must never be typed into a chat.

macOS or Linux:

```bash
mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install --codex
```

Windows (PowerShell):

```powershell
$f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install -Codex
```

The installer:

1. Copies the launcher to your home folder.
2. Adds `s1-secops-mcp` to the Codex settings file, and keeps a backup of the earlier file. Your other settings stay as they are. An entry with the same name that does not run this launcher is left alone, and the installer tells you.
3. Downloads the server image.
4. Asks for your console URL, API token and the other values, if no token is stored yet. They go to your operating system's keychain. The Codex settings hold no secrets.

On Windows the end of the installer's output looks like this. Your own paths are shown in place of `<you>`, and the image version is the one you install:

![The installer's output on Windows: the backup, the updated settings file and the server image](images/windows/01-install-codex.png)

The entry also sets three limits that suit this server:

| Setting | Value | Why |
|---|---|---|
| `startup_timeout_sec` | 60 | Docker can take longer to start than the 10 seconds that Codex allows |
| `tool_timeout_sec` | 300 | Long queries can run past the 60 seconds that Codex allows |
| `default_tools_approval_mode` | `writes` | Codex asks you before it runs a tool that can change something |

Options to add after `--codex`:

| macOS and Linux | Windows | What it does |
|---|---|---|
| `--read-write` | `-ReadWrite` | Lets the tools change your tenant. See [Write access](#write-access) |
| `--output-dir <folder>` | `-OutputDir <folder>` | Shares a folder with the server, so that it can save large results as files |
| `--profile <name>` | `-Profile <name>` | Uses a separate set of stored credentials, for example for a second tenant |

Each run sets read-only or write access, and the image, from the options you give. Repeat the options you want to keep. Other settings that you changed in the entry are kept, and the installer names them. Tool approvals that Codex remembered are kept too, without a message: before you turn on write, remove any `[mcp_servers.s1-secops-mcp.tools.<tool>]` section that approves a tool.

Codex starts a server with only a few of your environment variables. The installer therefore lists the ones that Docker and the Linux keyring need, in `env_vars`. If you write the entry by hand on Linux, add them yourself:

```toml
env_vars = ["DOCKER_HOST", "DOCKER_CONTEXT", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"]
```

### Step 2: Add the skills

```bash
codex plugin marketplace add Sentinel-One/ai-siem
codex plugin add s1-secops-skills@sentinelone
```

Start a new Codex session. If the desktop app or your editor is open, quit it and open it again.

### Step 3: Add the operating guide

`AGENTS.md` gives Codex the analyst's method: how to investigate, what counts as evidence and when to ask you. It is in [ai-siem `plugins/s1-secops-skills/dist/chatgpt/`](https://github.com/Sentinel-One/ai-siem/tree/main/plugins/s1-secops-skills/dist/chatgpt).

- **For SecOps work in one folder (recommended):** copy it into that folder, and start Codex there.
- **For every folder:** copy it to `~/.codex/AGENTS.md`. If you already have that file, add the text to it.

### Step 4: Check the install

1. Run `codex mcp list`. `s1-secops-mcp` is listed as enabled. To see only this entry, run `codex mcp get s1-secops-mcp`. Values are hidden in the result.
2. Run `codex plugin list`. `s1-secops-skills@sentinelone` is installed and enabled.
3. Start `codex` and type `/mcp`. The server is listed with its tools. Type `/skills` to see the ten skills. Their names start with `s1-secops-skills:`.
4. Ask a question that only reads:

   ```text
   List the data sources in my tenant.
   ```

5. For a fuller check, run the [read checks](validation-prompts.md#read-checks).

| Server | Tools |
|---|---|
| On your computer | 77, or up to 81 with VirusTotal and Shodan keys. The write tools are listed in read-only mode too, but the server refuses them |
| Team server, read access | 42, or up to 46 with the same keys |
| Team server, write access | 76, or up to 80 with the same keys |

### Use a team server instead

Use this when your team already hosts the [remote edition](remote-server.md). Set up the local server or the team server, not both: with two, Codex has two copies of each tool.

Ask the person who runs the server for its address, which ends in `/mcp`, and how you sign in.

#### Sign in with Okta

**The administrator does this once.**

1. In Okta, create a **Native Application** with the authorization code and refresh token grants and PKCE, as in [the Okta steps](identity-providers.md#codex-and-grok-build). Assign both groups to it, and include it in the access policy.
2. Add its client ID to `MCP_OKTA_ALLOWED_CLIENT_IDS` on the server.
3. Add the server to your own `~/.codex/config.toml`:

   ```toml
   [mcp_servers.s1-secops]
   url = "https://mcp.example.com/mcp"
   startup_timeout_sec = 60
   tool_timeout_sec = 300
   default_tools_approval_mode = "writes"

   [mcp_servers.s1-secops.oauth]
   client_id = "<client id>"
   callback_port = 8799
   ```

4. Find the redirect address. Run this, and look for `redirect_uri=` in the address it prints:

   ```bash
   codex mcp login s1-secops --no-browser
   ```

   In that address, `%3A` is `:` and `%2F` is `/`, so the redirect address reads `http://127.0.0.1:8799/callback/<id>`. Press Ctrl+C to stop.
5. Add that exact address to the Okta app's sign-in redirect URIs. Codex makes the last part from the server's address, so everyone who uses the same server address and port has the same redirect address.
6. Give your users the settings from step 3.

**Each user does this.** Add the settings to `~/.codex/config.toml`, then sign in:

```bash
codex mcp login s1-secops
```

Codex opens Okta in your browser. Over SSH, or on a computer with no browser, add `--no-browser`. Open the printed address on another computer, sign in, then paste the full address your browser ends on into the terminal.

#### Use an access key

Put the key in the `S1_SECOPS_MCP_KEY` environment variable from your secret manager. Then add the server. The settings file holds the variable's name, not the key:

```bash
codex mcp add s1-secops --url https://mcp.example.com/mcp --bearer-token-env-var S1_SECOPS_MCP_KEY
```

Add the three limits from [Step 1](#step-1-install-the-server) under `[mcp_servers.s1-secops]` in `~/.codex/config.toml`.

An access key is shared by whoever holds it, so the audit trail records the key and not the person. For access per person, use sign-in.

---

## ChatGPT on the web

ChatGPT connects to your server from the internet, so it cannot use the local launcher. It does not accept access keys either: each person signs in.

### What you need

| Requirement | Notes |
|---|---|
| A ChatGPT account that can add custom MCP servers and upload plugins | A personal Plus account works. In a company workspace (Business, Enterprise or Edu), what you can add depends on your role |
| In a workspace: permission to add a custom MCP server | In a Business workspace, admins and owners add and publish them. In Enterprise and Edu, an admin can give other people the right to create them. The workspace setting is **Create plugins with MCPs** |
| In a workspace: skill uploads turned on | In Enterprise and Edu, an admin sets **Enable skills** and **Enable skill uploading** under **Permissions & roles** |
| The remote edition of `s1-secops-mcp` at a public HTTPS address | See [Step 2](#step-2-run-the-server) |
| An Okta custom authorization server and rights to add an app | See [Step 1](#step-1-set-up-okta) |
| A SentinelOne console API token for the server | A service user with a read-only role is enough to investigate and hunt. The token stays on the server. ChatGPT never receives it |

If the server cannot have a public address, OpenAI's [Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) connects ChatGPT to a private one. It needs an OpenAI platform account.

### Step 1: Set up Okta

Follow [Okta](identity-providers.md#okta) in the sign-in guide. In short:

1. Create a read-only group and a read-write group, and add people.
2. Create an app integration for ChatGPT: **OIDC - OpenID Connect**, **Web Application**, with the authorization code and refresh token grants. Assign both groups to it.
3. On the custom authorization server, add the `mcp.access` scope, the `groups` claim and an access policy that covers the app and allows the `email` and `offline_access` scopes. ChatGPT asks for `email` at sign-in, and needs `offline_access` to renew it.
4. Copy the app's **Client ID** and **client secret** for Step 3.

Keep the issuer, the audience, the client ID and the two group names: the server needs them in Step 2. The redirect address comes in Step 3.

### Step 2: Run the server

Deploy the remote edition where ChatGPT can reach it over HTTPS. It starts read-only.

- **AWS, Azure or Google Cloud:** one script per cloud, with `--auth okta` ([self-hosting-cloud.md](self-hosting-cloud.md)).
- **Your own host:** behind your reverse proxy, with Option B and its [Okta settings](self-hosting-reverse-proxy.md#authentication).

If other clients use the same server, keep their client IDs in `MCP_OKTA_ALLOWED_CLIENT_IDS`, separated by commas.

ChatGPT sends one message for each tool call, and the default limit is 120 messages a minute for each person. On your own host, raise `MCP_RATE_LIMIT_PER_MIN` if people work in several chats at once and get `429` ([settings](remote-configuration.md)). The cloud kits have no option for this.

Keep the server URL. It ends in `/mcp`, for example `https://mcp.example.com/mcp`.

### Step 3: Connect the server

1. Open [chatgpt.com/plugins](https://chatgpt.com/plugins), choose **+**, then **Add custom MCP server**. Some accounts show **Add** in place of **+**.

   ![The Add menu on the Plugins page: Create plugin, Upload plugin archive and Add custom MCP server](images/chatgpt/01-add-menu.png)

2. Enter a name, such as `SentinelOne SecOps`, and a description.
3. Under **Connection**, choose **Server URL** and enter the URL from Step 2.

   ![The Add custom MCP server form, with a name, the server URL and OAuth](images/chatgpt/02-server-url.png)

4. For authentication, choose **OAuth**. Open **Advanced OAuth settings**, set **Registration method** to **User-Defined OAuth Client**, and enter the client ID and client secret from the Okta app. Leave **Default scopes** as it is.

   ![Advanced OAuth settings: the registration method, the callback URL, the client ID and the client secret](images/chatgpt/03-oauth-client.png)

5. Add ChatGPT's redirect address to the Okta app's sign-in redirect URIs. It is the **Callback URL** in the same settings, and it starts with `https://chatgpt.com/`. Copy it and keep it exactly as it is. If ChatGPT does not show it, sign in once: the address of the Okta error page holds it as `redirect_uri` (`%3A` is `:` and `%2F` is `/`).
6. Read the notice, accept it, and create the plugin.
7. Choose **Connect** and sign in with an Okta user who is in the read-only or the read-write group. The plugin's page then shows **Settings** and **Try in chat**.

   ![The server's plugin page after sign-in, with Settings and Try in chat](images/chatgpt/04-server-plugin.png)

To let other people in the workspace use it, an admin or owner publishes the plugin. Each person then signs in with their own Okta account, so access follows their group and the audit trail records who made each call.

### Step 4: Add the skills

The ChatGPT package is in [ai-siem `plugins/s1-secops-skills/dist/chatgpt/`](https://github.com/Sentinel-One/ai-siem/tree/main/plugins/s1-secops-skills/dist/chatgpt). Choose one way.

**Upload the plugin (recommended).** One file holds all ten skills:

1. Download `s1-secops-skills-chatgpt-plugin.zip`. Do not unpack or change it.
2. In ChatGPT, open **Plugins** from the sidebar, choose **Add**, then **Upload plugin archive**, and pick the file. Some accounts show **Add ZIP file** or **Upload plugin** instead.

   ![The New Plugin window, where you drop the ZIP file](images/chatgpt/06-upload-plugin.png)

3. Wait for the scan to finish, and check that the **Skills** tab lists all ten. If a skill is marked **Needs Review**, read the details before you use it.

   ![The plugin's page lists ten skills and version 1.4.19](images/chatgpt/07-ten-skills.png)

If ChatGPT says `Expected a single plugin archive`, check the file name. `s1-secops-skills-chatgpt-workspace.zip` is for publishing to a workspace, and ChatGPT does not accept it as an upload.

**Upload single skills.** Use this if you want only some of them, or if **Upload plugin archive** is not there. On the **Skills** tab, choose **Add**, then **Upload from your computer**, and pick one ZIP from `dist/chatgpt/skills/`. Repeat for each skill.

**Publish them for the workspace.** An admin can publish all ten as one plugin. This needs the ChatGPT desktop app and the Codex CLI:

1. Download and unzip `s1-secops-skills-chatgpt-workspace.zip`. It makes one folder, `s1-secops-skills`.
2. From the folder that holds it, run:

   ```bash
   codex plugin marketplace add ./s1-secops-skills
   ```

3. Restart the desktop app, open the plugins directory, choose **SentinelOne SecOps** and install the plugin.
4. Open [chatgpt.com/plugins](https://chatgpt.com/plugins), select **Personal**, open the plugin's three-dot menu and choose **Publish**. Pick the workspace roles that may use it.

This plugin holds the skills only. The server from Step 3 stays a separate plugin, because its address is your own.

What each skill does is in [skills.md](skills.md).

### Step 5: Add the instructions

Create a ChatGPT project for SecOps work and paste the text of `dist/chatgpt/instructions.md` into its instructions. They give ChatGPT the analyst's method: how to investigate, what counts as evidence and when to ask you.

### Step 6: Check the setup

1. Start a new chat in the project. Type `@` and pick the server.
2. Ask a question that only reads:

   ```text
   List the data sources in my tenant.
   ```

3. For a fuller check, run the [read checks](validation-prompts.md#read-checks).

With read access the server lists 42 tools, or up to 46 with VirusTotal and Shodan keys. With write access it lists 76, or up to 80.

---

## Write access

The server decides who can make changes. Read [read-only.md](read-only.md) before you turn it on.

| Server | How to turn write on |
|---|---|
| On your computer, with Codex | Run the [installer](#step-1-install-the-server) again with `--read-write` (Windows `-ReadWrite`), then start a new session. To go back to read-only, run it again without that option |
| Team server, with Codex or ChatGPT on the web | The person who runs it turns write on ([Write access](remote-security.md#write-access)) and adds you to the read-write group. Then sign in again, so that you get a token with the new group |

Keep approvals on. In `~/.codex/config.toml`, before you turn on write, remove any `[mcp_servers.s1-secops-mcp.tools.<tool>]` section that approves a tool. The installer sets Codex to ask before a tool that can change something, and ChatGPT asks before a write by default: see [Approvals](chatgpt-user-guide.md#approvals).

The role of the console API token on the server is still the outer limit.

---

## Troubleshooting

### Codex

| Symptom | What to do |
|---|---|
| The server does not start, or `/mcp` shows an error | Start Docker, then start a new session. More steps are in [docker.md](docker.md#troubleshooting) |
| The server cannot reach the keyring on Linux | The entry needs `env_vars`. Run the installer again, or add the line from [Step 1](#step-1-install-the-server) |
| The first start times out | Check that `startup_timeout_sec = 60` is under `[mcp_servers.s1-secops-mcp]`. If the line is missing, running the installer again adds it. If it has another value, change it yourself |
| A long query stops after 60 seconds | Check that `tool_timeout_sec = 300` is under the server's entry |
| The installer says that an entry with this name already exists | That entry does not run this launcher. Rename or remove it, then run the installer again |
| The installer did not ask for your token | It ran without a terminal. Run `~/.local/bin/s1-secops-mcp-launch.sh setup` in your own terminal (Windows: see [Step 1](installation.md#step-1-install-the-launcher-and-store-credentials)) |
| Every tool fails with an authentication error | Run `~/.local/bin/s1-secops-mcp-launch.sh status` to see what is stored, without the secrets. Run `setup` to replace a value |
| `Dynamic client registration not supported` at sign-in | The entry has no client ID. Add `client_id` under `[mcp_servers.s1-secops.oauth]` |
| Okta refuses the redirect URI | Run `codex mcp login s1-secops --no-browser` and compare `redirect_uri` with the Okta app, character by character. A change of server address or port changes it |
| The skills are not listed | Run `codex plugin list`. If the plugin is there, start a new session |
| Codex uses another version of the skills than the one you installed | Codex also loads the plugin that you uploaded to the same ChatGPT account. Upload the same version in ChatGPT, then start a new session |
| The desktop app uses the server you connected in ChatGPT, not the one on your computer | Disconnect that server plugin in ChatGPT, then start a new session. An expired connection can also be picked, so disconnect those too |

### ChatGPT on the web

| Symptom | What to do |
|---|---|
| **Add custom MCP server** is not there | Your plan or your role does not include it. Ask a workspace admin to check **Create plugins with MCPs** |
| You cannot upload a skill | A workspace admin turns on **Enable skill uploading** |
| `Expected a single plugin archive` when you upload the plugin | You picked the workspace ZIP. Upload `s1-secops-skills-chatgpt-plugin.zip` from the current release |
| `A plugin named 's1-secops-skills' already exists` when you upload the plugin | Delete the copy that is there, then upload again. Disconnecting it is not enough. To keep it, use **Upload new version** instead: see [Upgrading](#upgrading) |
| A skill is marked **Blocked** | A blocked skill cannot be used. Check that you uploaded the ZIP unchanged, and upload it again |
| ChatGPT cannot reach the server | The address must be public, use HTTPS and end in `/mcp`. Check it with `https://<your server>/healthz` |
| Okta refuses the redirect URI | Copy the `redirect_uri` value from the address of the Okta error page (`%3A` is `:` and `%2F` is `/`), add it to the Okta app, and sign in again |
| `Your connection has expired`, right after you signed in | ChatGPT also shows this when the server refuses the person who signed in. Check that you are in a read or write group, that the group names match exactly, and that the app's client ID is in `MCP_OKTA_ALLOWED_CLIENT_IDS`. The [audit trail](audit-trail.md) gives the reason for each refusal |
| Okta shows an error about scopes at sign-in | The rule in the Okta access policy must allow `email`, as well as `openid`, `mcp.access` and `offline_access` |
| Calls fail with 429 or `rate limited` | Wait a minute, or work in fewer chats at once. On your own host, raise the limit: see [Step 2](#step-2-run-the-server) |
| You have to sign in again often | The Okta access policy must allow `offline_access` |
| New tools do not appear, or calls fail, after the server was upgraded or moved to an earlier version | Open the plugin's **Settings** and choose **Refresh tools**. ChatGPT remembers what the server supported before. For a published plugin, an admin does this |
| `Couldn't update the app. Try again` or `We couldn't confirm the connection`, after the Okta client secret was replaced | The connection keeps the earlier secret, and signing in again does not change it. Add the server again with the new secret ([Step 3](#step-3-connect-the-server)), then remove the earlier connection |
| A new workflow does not appear for your team | It is still a private draft, which only the owner of the server's API token can see. Ask ChatGPT to publish it as a shared draft, and approve the step if it asks. If ChatGPT does not run that step, publish the workflow from another client |

### Both

| Symptom | What to do |
|---|---|
| Write tools are missing, or a change is refused as read-only | You have read-only access. See [Write access](#write-access) |
| A tool returns `scope_required` | The server's token reaches more than one account. Name the account or site in the prompt. See [scope.md](scope.md) |

For problems while you work, see [the user guide](chatgpt-user-guide.md#troubleshooting).

---

## Upgrading

**Codex.**

1. Run the [installer](#step-1-install-the-server) again, with the options you use. It gets the current launcher and image and keeps your stored credentials.
2. Update the skills:

   ```bash
   codex plugin marketplace upgrade sentinelone
   codex plugin add s1-secops-skills@sentinelone
   ```

3. Copy the new `AGENTS.md` if you use it, then start a new session.

**ChatGPT on the web.**

1. The person who runs the server upgrades it: see [upgrading.md](upgrading.md#remote-edition). The address and the sign-in stay the same. Then open the server plugin's **Settings** and choose **Refresh tools**.

   ![Manage app in the plugin's settings, with Refresh tools](images/chatgpt/05-refresh-tools.png)

2. Replace the skills. Open the skills plugin, choose its three-dot menu, then **Edit**. On that page choose the three-dot menu, then **Upload new version**, and pick the later `s1-secops-skills-chatgpt-plugin.zip`. If you uploaded single skills, remove them and upload the later ones.

   ![The Edit page's three-dot menu, with Upload new version](images/chatgpt/08-upload-new-version.png)

   If an admin published the plugin, the admin publishes the new one.
3. Replace the project instructions with the new `instructions.md`, then start a new chat.

---

## Uninstall

**Codex.** Remove the skills and the server:

```bash
codex plugin remove s1-secops-skills@sentinelone
codex plugin marketplace remove sentinelone
codex mcp remove s1-secops-mcp
```

Delete `AGENTS.md` where you copied it. For a team server, run `codex mcp logout s1-secops`, then `codex mcp remove s1-secops`.

The launcher, the image and your stored credentials stay. To remove them too, follow [Uninstall](installation.md#uninstall).

**ChatGPT on the web.**

1. In ChatGPT, remove the skills and the server's plugin. If they were published, an admin removes them from the workspace.
2. In Okta, remove the app integration, and take its client ID out of `MCP_OKTA_ALLOWED_CLIENT_IDS`.
3. If nothing else uses the server, remove it: `down` for a [cloud kit](self-hosting-cloud.md), or [Remove it](self-hosting-reverse-proxy.md#remove-it) for your own host. Then revoke its console API token.

---

## License and support

The skills, the server and this guide are open source under AGPL-3.0 ([LICENSE](../../../LICENSE)), as is and without warranty. This is a community project and not a formal SentinelOne product.

OpenAI's own pages: [custom MCP servers in ChatGPT](https://help.openai.com/en/articles/12584461-developer-mode-and-full-mcp-connectors-in-chatgpt), [skills in ChatGPT](https://help.openai.com/en/articles/20001066-skills-in-chatgpt) and [MCP in Codex](https://learn.chatgpt.com/docs/extend/mcp?surface=cli).

OpenAI, ChatGPT and Codex are trademarks of OpenAI. Okta is a trademark of Okta, Inc. They are used only to identify the products these tools work with; no affiliation with or endorsement by those owners is implied.
