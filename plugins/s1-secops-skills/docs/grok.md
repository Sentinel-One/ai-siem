# Grok Build and Grok on the web

This guide connects the `s1-secops-mcp` server to xAI's apps. There are two parts. Follow the one for the app you use:

| App | Where the server runs | What you get | Follow |
|---|---|---|---|
| Grok Build, in a terminal | On your own computer, or a team server | The server's tools and the ten skills | [Grok Build](#grok-build) |
| Grok on the web | A server at a public HTTPS address, with an access key | The server's tools and the ten skills, which you upload | [Grok on the web](#grok-on-the-web) |

The server is read-only until someone turns on write access. When the install is done, the [Grok user guide](grok-user-guide.md) shows what to ask and how approvals work.

- [Grok Build](#grok-build)
  - [Before you start](#before-you-start)
  - [Step 1: Install the server](#step-1-install-the-server)
  - [Step 2: Add the skills](#step-2-add-the-skills)
  - [Step 3: Add the operating guide](#step-3-add-the-operating-guide)
  - [Step 4: Check the install](#step-4-check-the-install)
  - [If you also use Claude Code](#if-you-also-use-claude-code)
  - [Use a team server instead](#use-a-team-server-instead)
- [Grok on the web](#grok-on-the-web)
  - [What you need](#what-you-need)
  - [Step 1: Run the server](#step-1-run-the-server)
  - [Step 2: Add the connector](#step-2-add-the-connector)
  - [Step 3: Upload the skills](#step-3-upload-the-skills)
  - [Step 4: Check the connector](#step-4-check-the-connector)
- [Write access](#write-access)
- [Troubleshooting](#troubleshooting)
- [Upgrading](#upgrading)
- [Uninstall](#uninstall)
- [License and support](#license-and-support)

Prompts and tool results, including tenant data, are sent to xAI. Your organisation's AI policy applies.

---

## Grok Build

### Before you start

- Install [Grok Build](https://docs.grok.com/build/overview) and sign in with `grok login`, or set `XAI_API_KEY` from your secret manager.
- Install [Docker](https://docs.docker.com/get-docker/) and start it.
- On Linux, install `secret-tool` (`libsecret-tools` on Debian and Ubuntu, `libsecret` on Fedora and Arch) and unlock your keyring.
- When Grok offers **Help improve Grok**, leave it off for this work. It lets xAI keep coding data from your sessions.
- Have your console URL and an API token ready. A service user with a read-only role is enough to investigate and hunt. [Credentials](credentials.md#the-values) lists each value and where to find it.

### Step 1: Install the server

Run this in your own terminal, not inside Grok. The installer asks for your API token, and a token must never be typed into a chat.

macOS or Linux:

```bash
mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install --grok
```

Windows (PowerShell):

```powershell
$f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install -Grok
```

The installer:

1. Copies the launcher to your home folder.
2. Adds `s1-secops-mcp` to `~/.grok/config.toml` (`$GROK_HOME/config.toml` when that variable is set), and keeps a backup of the earlier file. Your other settings stay as they are. An entry with the same name that does not run this launcher is left alone, and the installer tells you.
3. Downloads the server image.
4. Asks for your console URL, API token and the other values, if no token is stored yet. They go to your operating system's keychain. The Grok settings hold no secrets.

On Windows the end of the installer's output looks like this. Your own paths are shown in place of `<you>`, and the image version is the one you install:

![The installer's output on Windows: the backup, the updated settings file and the server image](images/windows/02-install-grok.png)

It also sets two limits that suit this server:

| Setting | Value | Why |
|---|---|---|
| `startup_timeout_sec`, for this server | 60 | Docker can take longer to start than the 30 seconds that Grok allows |
| `max_output_bytes`, under `[mcp]` | 100000 | Grok shortens tool results over 20,000 bytes, and query results are often larger. This applies to every MCP server in Grok. A value you set yourself is kept |

Options to add after `--grok`:

| macOS and Linux | Windows | What it does |
|---|---|---|
| `--read-write` | `-ReadWrite` | Lets the tools change your tenant. See [Write access](#write-access) |
| `--output-dir <folder>` | `-OutputDir <folder>` | Shares a folder with the server, so that it can save large results as files |
| `--profile <name>` | `-Profile <name>` | Uses a separate set of stored credentials, for example for a second tenant |

Each run sets read-only or write access, and the image, from the options you give. Repeat the options you want to keep. Other settings that you changed in the entry are kept, and the installer names them.

### Step 2: Add the skills

```bash
grok plugin marketplace add Sentinel-One/ai-siem
grok plugin install s1-secops-skills@ai-siem --trust
grok plugin enable s1-secops-skills
```

`@ai-siem` names the marketplace to install from. Grok also reads the marketplaces you added to Claude Code, and it does not install by name alone if one of those cannot be reached.

`--trust` lets Grok load what the plugin contains. This plugin holds skills only: no hooks and no servers. Without `--trust`, Grok shows the source and stops.

Start a new Grok session.

### Step 3: Add the operating guide

`AGENTS.md` gives Grok the analyst's method: how to investigate, what counts as evidence and when to ask you. It is in [ai-siem `plugins/s1-secops-skills/dist/chatgpt/`](https://github.com/Sentinel-One/ai-siem/tree/main/plugins/s1-secops-skills/dist/chatgpt), and Codex uses the same file.

- **For SecOps work in one folder (recommended):** copy it into that folder, and start Grok there.
- **For every folder:** copy it to `~/.grok/AGENTS.md`. If you already have that file, add the text to it.

### Step 4: Check the install

1. Check the server. The result names `s1-secops-mcp` as healthy and counts its tools:

   ```bash
   grok mcp doctor s1-secops-mcp
   ```

   ![The result of grok mcp doctor: s1-secops-mcp is healthy and has 81 tools](images/grok/01-doctor.png)

2. Run `grok inspect`. The ten skills are listed with the source `plugin: s1-secops-skills`.
3. Start `grok` and ask a question that only reads:

   ```text
   List the data sources in my tenant.
   ```

4. For a fuller check, run the [read checks](validation-prompts.md#read-checks).

| Server | Tools |
|---|---|
| On your computer | 77, or up to 81 with VirusTotal and Shodan keys. The write tools are listed in read-only mode too, but the server refuses them |
| Team server, read access | 42, or up to 46 with the same keys |
| Team server, write access | 76, or up to 80 with the same keys |

### Grok Build desktop app

The steps above set up Grok Build in the terminal. The desktop app does not read `~/.grok/config.toml`, so the server needs its own entry. These steps are for a Mac, with version 3.37.16 of the app.

1. Do [Step 1](#step-1-install-the-server) first. It installs the launcher and stores your credentials.
2. Open `~/.cursor/mcp.json`, or create it. The desktop app reads its servers from there. Add this entry, with your own user name in the path. If the file already has servers, add only the `s1-secops-mcp` part:

   ```json
   {
     "mcpServers": {
       "s1-secops-mcp": {
         "command": "/Users/<you>/.local/bin/s1-secops-mcp-launch.sh",
         "args": ["s1-secops-mcp"],
         "env": { "S1_READ_ONLY": "true" }
       }
     }
   }
   ```

3. Restart the app. Open **Customize** and check that `s1-secops-mcp` is connected and that the ten skills are listed. The app also uses skills from the Claude Code plugin, if you have it.
4. Choose **New Chat**. Above the text box, set the chat to run on **This Mac**. New chats start on **Cloud**, and a cloud chat cannot reach a server on your computer:

   ![The menu above the text box, with This Mac under Workspaces](images/grok/14-desktop-this-mac.png)

5. Ask a question that only reads. This is the answer to the script check, which asks for the size of the hunt library:

   ![The app's answer: 434 hunts, 83 DFIR queries and 11 CVE playbooks](images/grok/15-desktop-answer.png)

**The desktop app can change your tenant without asking you.** It can import or delete a workflow without an approval prompt. Keep `S1_READ_ONLY` at `true`, and change it only while you have changes to make.

### If you also use Claude Code

Grok Build reads Claude Code's skills, MCP servers and hooks as well as its own.

**Check this before your first prompt.** Grok sends the name and description of every skill it finds in `~/.claude/skills` to xAI with each session. If you keep private or work skills there, and a description names customers, people or projects, turn this off first with the setting below.

If this server is also in Claude Code under another name, or the skills are in `~/.claude/skills`, Grok lists them twice. `grok inspect` shows where each one comes from.

To stop Grok reading them, add this to `~/.grok/config.toml`. It turns off everything Grok takes from Claude Code, not only these skills and this server. Cursor has the same setting under `[compat.cursor]`:

```toml
[compat.claude]
skills = false
rules = false
agents = false
mcps = false
hooks = false
```

Run `grok inspect` again. Skills from Claude Code now show as `[disabled]`.

Each of the ten skills must also be listed with the source `plugin: s1-secops-skills`, and not as `[disabled]`. If it is not, run `grok plugin enable s1-secops-skills` and start a new session.

If they stay disabled and you use a team server, start Grok with a home folder of its own. It then has its own settings, sign-in and plugins, so repeat the setup there:

```bash
mkdir -p ~/grok-home && HOME=~/grok-home grok
```

Do not do this with the server on your own computer: its launcher finds your stored credentials through your usual home folder.

### Use a team server instead

Use this when your team already hosts the [remote edition](remote-server.md). Set up the local server or the team server, not both: with two, Grok has two copies of each tool.

Ask the person who runs the server for its address, which ends in `/mcp`, and how you sign in.

#### Sign in with Okta

**The administrator does this once.**

1. In Okta, create a **Native Application** with the authorization code and refresh token grants and PKCE, as in [the Okta steps](identity-providers.md#codex-and-grok-build). Assign both groups to it, and include it in the access policy.
2. Add this sign-in redirect URI, exactly as shown:

   ```text
   http://127.0.0.1:8800/callback
   ```

3. Add the app's client ID to `MCP_OKTA_ALLOWED_CLIENT_IDS` on the server.

**Each user does this.**

1. Add the server to `~/.grok/config.toml`, with your own address and client ID:

   ```toml
   [mcp_servers.s1-secops]
   url = "https://mcp.example.com/mcp"
   oauth = { clientId = "<client id>", callbackPort = 8800, scopes = ["mcp.access", "offline_access"] }

   [mcp]
   max_output_bytes = 100000
   ```

   If the file already has an `[mcp]` section, add the line to that section.
2. Sign in. Grok opens Okta in your browser:

   ```bash
   grok mcp login s1-secops
   ```

Over SSH, Grok prints the sign-in address instead. The sign-in returns to port 8800 on the computer that runs Grok, so forward that port to the computer with the browser.

#### Use an access key

Put the key in the `S1_SECOPS_MCP_KEY` environment variable from your secret manager. Then add the server. Keep the single quotes, so that the settings file holds the variable's name and not the key:

```bash
grok mcp add --transport http s1-secops https://mcp.example.com/mcp --header 'Authorization: Bearer ${S1_SECOPS_MCP_KEY}'
```

An access key is shared by whoever holds it, so the audit trail records the key and not the person. For access per person, use sign-in.

---

## Grok on the web

Grok connects to your server from the internet, so it cannot use the local launcher. It refuses addresses on your own computer or a private network.

### What you need

| Requirement | Notes |
|---|---|
| A Grok account that can add a custom connector | An X Premium account works. On Grok Business and Enterprise, a team admin adds the connector for the team first |
| The remote edition of `s1-secops-mcp` at a public HTTPS address, with access keys | See [Step 1](#step-1-run-the-server). Grok has no field for a client ID, so it cannot use a server that signs people in with Okta or Entra ID |
| A SentinelOne console API token for the server | A service user with a read-only role is enough to investigate and hunt. The token stays on the server. Grok never receives it |

### Step 1: Run the server

1. Deploy the remote edition with access keys, in [AWS, Azure or Google Cloud](self-hosting-cloud.md) (`--auth bearer`, the default) or behind [your own reverse proxy](self-hosting-reverse-proxy.md). It starts read-only. A server uses one kind of sign-in, so if your team's server uses Okta or Entra ID, run a second one for Grok.
2. Keep the server URL. It ends in `/mcp`, for example `https://mcp.example.com/mcp`.
3. Get the access key. In the cloud, the `key` command prints it. On your own host you can give Grok a key of its own, so that the audit trail shows which calls came from Grok ([Tell AI apps apart](audit-trail.md#tell-ai-apps-apart)).

### Step 2: Add the connector

1. In Grok, open **Settings**, then **Connect Apps**, and choose **Add a custom connector**, at the end of the list.

   ![The end of the Connect Apps list, with Add a custom connector](images/grok/05-add-custom-connector.png)

2. Enter a name and the server URL.
3. Under **Headers**, add `Authorization` with the value `Bearer <access key>`, and choose **Add MCP**.

   ![The connector form: the name, the server URL and the Authorization header](images/grok/06-connector-form.png)

4. Choose the count of connected apps at the top right of **Connect Apps**. The connector is listed as **Connected**.

   ![Manage apps, with the connector connected](images/grok/07-connected.png)

Grok stores the key, and whoever holds a key has its access. Use a read key, and replace it if it is exposed.

On Grok Business and Enterprise, an admin adds the connector and decides which tools the team may use: all of them, read-only tools or chosen ones. Start with read-only. See [connector management](https://docs.grok.com/grok/connector-management).

### Step 3: Upload the skills

1. Get the ZIP files from these two folders. Do not unpack them.

   | From | Files |
   |---|---|
   | [`dist/chatgpt/skills/`](https://github.com/Sentinel-One/ai-siem/tree/main/plugins/s1-secops-skills/dist/chatgpt/skills) | All of them except `mgmt-console-api.zip`: nine skills |
   | [`dist/gemini/`](https://github.com/Sentinel-One/ai-siem/tree/main/plugins/s1-secops-skills/dist/gemini) | `mgmt-console-api.zip`, `mgmt-console-api-reference-part-1.zip` and `mgmt-console-api-reference-part-2.zip` |

   Grok accepts files of up to 5 MB inside a skill. The API description in `mgmt-console-api` is larger, so this skill comes from the package that splits it into three.
2. In Grok, open **Settings**, then **Skills**, and choose **New Skill** (**New**, when you have skills already), then **Upload skill file**.

   ![The New menu, with Upload skill file](images/grok/08-new-skill-menu.png)

   ![The Upload Skill window](images/grok/09-upload-dialog.png)

   For skills that you do not have yet, you can select several files at once. To replace skills, upload one file at a time: see [Upgrading](#upgrading).

3. Check that all twelve are listed.

   ![The Skills page with the uploaded skills](images/grok/11-skills-listed.png)

### Step 4: Check the connector

Start a new chat and ask a question that only reads:

```text
List the data sources in my tenant.
```

To check the skills too, ask for a script result. Grok runs the script itself, in its own workspace:

```text
Use the threat-hunter skill. Validate the hunt library with its script and tell me how many hunts, DFIR queries and CVE playbooks it holds.
```

Version 1.4.19 of the skills holds 434 hunts, 83 DFIR queries and 11 CVE playbooks.

![Grok answers with the counts and the result of the script](images/grok/12-library-answer.png)

With read access the server lists 42 tools, or up to 46 with VirusTotal and Shodan keys. With write access it lists 76, or up to 80.

---

## Write access

The server decides who can make changes. Read [read-only.md](read-only.md) before you turn it on.

| Server | How to turn write on |
|---|---|
| On your computer, with Grok Build | Run the [installer](#step-1-install-the-server) again with `--read-write` (Windows `-ReadWrite`), then start a new session. To go back to read-only, run it again without that option |
| Team server, with Grok Build | The person who runs it turns write on ([Write access](remote-security.md#write-access)) and adds you to the read-write group. Then sign in again, so that you get a token with the new group. With access keys, that person gives you a write key |
| Team server, with Grok on the web | On your own host, the person who runs it turns write on and gives you a write key. Choose **Disconnect** on the connector in Grok, then [add it again](#step-2-add-the-connector) with the write key. Grok reads the list of tools only when you add a connector, so a connector that was added with a read key does not get the write tools. A team admin may also have to allow the write tools for the connector |

**Before you turn write on in Grok Build, make Grok ask you first.** A session in the terminal starts in auto-review mode, which can run a change without asking. Set this in `~/.grok/config.toml`. If the file already has a `[ui]` section, add the line to that section:

```toml
[ui]
permission_mode = "ask"
```

The modes and the prompt are described in [Approvals](grok-user-guide.md#approvals). Do not use always-approve mode with write on.

**Grok on the web can make a change without asking you first.** Keep the read key in the connector, and use a write key only while you have changes to make.

**Separate read and write keys need your own host ([Option B](self-hosting-reverse-proxy.md)), with `MCP_BEARER_TOKENS` and `MCP_WRITE_BEARER_TOKENS`.** On a cloud kit with access keys, or with the local installer, turning write on lets every key make changes, the one in Grok included. There, keep the server that Grok uses read-only.

The role of the console API token on the server is still the outer limit.

---

## Troubleshooting

### Grok Build

Start with `grok mcp doctor`. It checks each server and says what failed.

| Symptom | What to do |
|---|---|
| The server does not start | Start Docker, then run `grok mcp doctor s1-secops-mcp`. What the server printed is in `~/.grok/logs/mcp/s1-secops-mcp.stderr.log`. More steps are in [docker.md](docker.md#troubleshooting) |
| The installer says that an entry with this name already exists | That entry does not run this launcher. Rename or remove it, then run the installer again |
| The installer did not ask for your token | It ran without a terminal. Run `~/.local/bin/s1-secops-mcp-launch.sh setup` in your own terminal (Windows: see [Step 1](installation.md#step-1-install-the-launcher-and-store-credentials)) |
| Every tool fails with an authentication error | Run `~/.local/bin/s1-secops-mcp-launch.sh status` to see what is stored, without the secrets. Run `setup` to replace a value |
| An answer says that a result was cut short | Ask for fewer rows or a shorter time range. Check that `max_output_bytes = 100000` is under `[mcp]` in `~/.grok/config.toml` |
| `grok inspect` warns that `[mcp]` is an unrecognized config key | Ignore it. Grok uses `max_output_bytes` all the same |
| Grok asks for a paid plan after you upgraded | Run `grok login` again |
| The desktop app does not show the server, or a chat there cannot reach it | See [Grok Build desktop app](#grok-build-desktop-app). Check `~/.cursor/mcp.json`, and that the chat runs on **This Mac** |
| A chat in the desktop app stops at **Reading resource** | It waits for an approval that it does not show. Choose **Stop** and send the prompt again |
| The skills are not listed | Run `grok plugin list`, then `grok plugin enable s1-secops-skills`, and start a new session |
| Skills or servers are listed twice, or the ten skills show as `[disabled]` | See [If you also use Claude Code](#if-you-also-use-claude-code) |
| `blocked by organization policy`, or the server is missing | Your company manages which MCP servers Grok may use. `grok inspect` shows the lists. Ask your administrator |
| `needs sign-in` for a team server | Run `grok mcp login s1-secops` |
| Okta refuses the redirect URI | The app must hold `http://127.0.0.1:8800/callback`, and the entry must have `callbackPort = 8800` |
| Sign-in fails because the port is in use | Close the program that uses port 8800, or choose another port and change it in Okta too |

### Grok on the web

| Symptom | What to do |
|---|---|
| Grok refuses the address | It must be public, use HTTPS and end in `/mcp`. Check it with `https://<your server>/healthz` |
| You cannot add a connector | On Business and Enterprise, a team admin adds it first |
| The connector fails, or asks you to sign in | Check that the server uses access keys (`MCP_AUTH=bearer`), and that the header is `Authorization` with `Bearer`, a space and the key |
| Grok refuses the `mgmt-console-api` ZIP | Upload the three files from `dist/gemini/`: see [Step 3](#step-3-upload-the-skills) |
| Grok does not finish a long task, such as building a workflow | Choose **Expert** mode for that chat |
| Some tools are missing | An admin may have limited the connector's tools, or the connector has a read key. Grok reads the list of tools only when you add a connector: after a change of access, choose **Disconnect** and add it again |
| The connector is not listed after you choose **Add MCP**, and the count stays at 0 | The server refused the connection. Check that the **Value** box holds `Bearer `, a space and the key, in the same row as `Authorization` |

### Both

| Symptom | What to do |
|---|---|
| Write tools are missing, or a change is refused as read-only | You have read-only access. See [Write access](#write-access) |
| A tool returns `scope_required` | The server's token reaches more than one account. Name the account or site in the prompt. See [scope.md](scope.md) |

For problems while you work, see [the user guide](grok-user-guide.md#troubleshooting).

---

## Upgrading

**Grok Build.**

1. Run the [installer](#step-1-install-the-server) again, with the options you use. It gets the current launcher and image and keeps your stored credentials.
2. Update the skills:

   ```bash
   grok plugin marketplace update ai-siem
   grok plugin update s1-secops-skills
   ```

3. Copy the new `AGENTS.md` if you use it, then start a new session.

**Grok on the web.** The person who runs the server upgrades it: see [upgrading.md](upgrading.md#remote-edition). The address and the sign-in stay the same. Replace the skills with the new ZIP files, **one file at a time**: when you select several, Grok replaces only the first. You do not need to delete the old ones. Choose **Confirm** when Grok says that it will overwrite the skill, and wait for **Skill uploaded**. Then start a new chat.

![Grok asks before it overwrites a skill of the same name](images/grok/10-overwrite.png)

---

## Uninstall

**Grok Build.** Remove the skills and the server:

```bash
grok plugin uninstall s1-secops-skills
grok plugin marketplace remove https://github.com/Sentinel-One/ai-siem.git
grok mcp remove s1-secops-mcp
```

Delete `AGENTS.md` where you copied it. For a team server, the last command is `grok mcp remove s1-secops`.

The launcher, the image and your stored credentials stay. To remove them too, follow [Uninstall](installation.md#uninstall).

**Grok on the web.**

1. Open the connector in Grok and choose **Disconnect**, and delete the skills under **Settings**, **Skills**. On Business and Enterprise, an admin removes it for the team.
2. Replace the access key on the server, or take Grok's key out of its list.
3. If nothing else uses the server, remove it: `down` for a [cloud kit](self-hosting-cloud.md), or [Remove it](self-hosting-reverse-proxy.md#remove-it) for your own host. Then revoke its console API token.

---

## License and support

The skills, the server and this guide are open source under AGPL-3.0 ([LICENSE](../../../LICENSE)), as is and without warranty. This is a community project and not a formal SentinelOne product.

xAI's own pages: [Grok Build](https://docs.grok.com/build/overview), its [user guide](https://github.com/xai-org/grok-build/tree/main/crates/codegen/xai-grok-pager/docs/user-guide) and [connectors](https://docs.grok.com/grok/connectors).

xAI and Grok are trademarks of their respective owner. Okta is a trademark of Okta, Inc. They are used only to identify the products these tools work with; no affiliation with or endorsement by those owners is implied.
