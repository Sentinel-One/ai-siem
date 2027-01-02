# Supported clients

The ten SecOps skills and the `s1-secops-mcp` server work in every client below. Pick
yours, follow its quick start, then use its full guide for options, write access and
troubleshooting.

| Client | Quick start | Full guide |
|---|---|---|
| Claude Desktop and Cowork | [Claude Desktop](#claude-desktop-and-cowork) | [Installation](installation.md) |
| Claude Code | [Claude Code](#claude-code) | [Claude Code](claude-code.md), [user guide](claude-code-user-guide.md) |
| GitHub Copilot CLI | [Copilot CLI](#github-copilot-cli) | [Installation: Copilot CLI](installation.md#github-copilot-cli) |
| VS Code with GitHub Copilot | [VS Code](#vs-code-with-github-copilot) | [Installation: VS Code](installation.md#vs-code-github-copilot) |
| Microsoft Copilot Studio | [Copilot Studio](#microsoft-copilot-studio) | [Copilot Studio](copilot-studio.md), [user guide](copilot-user-guide.md) |
| AWS Quick | [AWS Quick](#aws-quick) | [AWS Quick](aws-quick.md) |
| Gemini web app | [Gemini web app](#gemini-web-app) | [Gemini web app](gemini.md), [user guide](gemini-user-guide.md) |
| Codex (CLI, desktop app, IDE extension) | [Codex](#codex) | [ChatGPT and Codex](chatgpt.md#codex), [user guide](chatgpt-user-guide.md) |
| ChatGPT on the web | [ChatGPT](#chatgpt-on-the-web) | [ChatGPT and Codex](chatgpt.md#chatgpt-on-the-web), [user guide](chatgpt-user-guide.md) |
| Grok Build | [Grok Build](#grok-build) | [Grok](grok.md#grok-build), [user guide](grok-user-guide.md) |
| Grok on the web | [Grok](#grok-on-the-web) | [Grok](grok.md#grok-on-the-web), [user guide](grok-user-guide.md) |
| Gemini CLI, with the remote edition | [Remote edition](#remote-edition-for-network-clients) | [Sign-in with Okta](identity-providers.md#claude-code-vs-code-github-copilot-cli-gemini-cli-and-aws-quick) |
| Any client over the network | [Remote edition](#remote-edition-for-network-clients) | [Remote edition](remote-server.md) |

To check any client after an install or an upgrade, run the [check prompts](validation-prompts.md).

Not sure which Microsoft client fits? [Microsoft Copilot](copilot.md) compares them.

## Before you start

Every local client uses the same launcher. It runs the server in Docker, keeps your credentials in
the OS keychain and writes the client's MCP entry, so the client config holds no secrets. Install
[Docker](https://docs.docker.com/get-docker/), then run the installer below with your client's
flag. It prompts once for your console URL, API token and the other values in
[Credentials](credentials.md#the-values).

macOS or Linux:

```bash
mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install
```

Windows (PowerShell):

```powershell
$f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install
```

The server is read-only by default. Add `--read-write` (Windows `-ReadWrite`) to the install
command to let it change your tenant, after reading [read-only.md](read-only.md).

## Claude Desktop and Cowork

1. Run the installer above with no flag. It adds `s1-secops-mcp` to Claude Desktop.
2. Quit Claude Desktop completely and open it again.
3. Upload the plugin and create the `PrincipalSOCAnalyst` project
   ([Steps 3 and 4](installation.md#step-3-install-the-plugin)).
4. Run the smoke test ([Step 5](installation.md#step-5-verify-the-install)).

If your team shares a server that uses Okta, add it as a connector instead of step 1:
[Claude and Claude Desktop](identity-providers.md#claude-and-claude-desktop).

## Claude Code

macOS, Linux and WSL.

1. In your own terminal, run the macOS or Linux installer with `install --claude-code`. It
   registers the server with `claude mcp add-json --scope user`.
2. Add the skills:

   ```text
   /plugin marketplace add Sentinel-One/ai-siem
   /plugin install s1-secops-skills@sentinelone
   ```

3. Restart Claude Code. `/mcp` lists `s1-secops-mcp`.

Full guide, with the team server and sign-in: [Claude Code](claude-code.md).

## GitHub Copilot CLI

1. Run the installer with `install --copilot` (Windows `install -Copilot`). It adds the server to
   `~/.copilot/mcp-config.json`.
2. Add the skills:

   ```bash
   copilot plugin marketplace add Sentinel-One/ai-siem
   copilot plugin install s1-secops-skills@sentinelone
   ```

3. Add the `sentinelone-soc` agent: copy the plugin's `dist/copilot/agents/sentinelone-soc.agent.md`
   to `~/.copilot/agents/`.
4. Start a new Copilot session and pick the `sentinelone-soc` agent.

## VS Code with GitHub Copilot

1. Run the installer with `install --vscode` (Windows `install -VSCode`). It adds the server to your
   VS Code user `mcp.json`.
2. Add the skills and the `sentinelone-soc` agent: copy the folders in the plugin's
   `dist/copilot/skills/` to `~/.copilot/skills/` and `dist/copilot/agents/sentinelone-soc.agent.md`
   to `~/.copilot/agents/`. Or register the plugin folder with `chat.pluginLocations` for the
   skills, and still copy the agent file ([details](installation.md#vs-code-github-copilot)).
3. Reload the window and pick the `sentinelone-soc` agent in Copilot Chat.

The agent window in VS Code uses the Copilot CLI settings. If you work there, also run the installer with
`install --copilot` (Windows `install -Copilot`) ([details](installation.md#vs-code-github-copilot)).

## Microsoft Copilot Studio

Copilot Studio reaches MCP servers only over HTTPS, so it uses the
[remote edition](#remote-edition-for-network-clients) instead of the launcher.

1. Run the remote edition where Copilot Studio can reach it: in AWS, Azure or Google Cloud with
   one command ([cloud self-hosting](self-hosting-cloud.md)), behind your own reverse proxy
   ([reverse proxy](self-hosting-reverse-proxy.md)), or on your machine through a dev tunnel for a
   trial ([local install](remote-install.md)).
2. Create the agent and paste `dist/copilot/studio/agent-instructions.md` as its instructions.
3. Next to **Tools**, choose **+**, then **+ Add** and **Model Context Protocol**, and connect the
   server.
4. Next to **Skills**, choose **+**, then **Upload a skill**, for each ZIP in
   `dist/copilot/studio/skills/`. Add `dist/copilot/studio/knowledge/00-soc-analyst-operating-guide.md`
   under **Knowledge**.

Step-by-step with screenshots: [Copilot Studio](copilot-studio.md).

## AWS Quick

1. Run the installer with `install --quick` (Windows `install -Quick`). It writes an `mcp.json` and
   prints its path.
2. In the AWS Quick desktop app, open **Customize**, choose **Connectors**, then **Create**,
   **Local connector** and **Import**, and enter that path.
3. Open **Customize**, choose the **Skills** tab, then **Create** and **From file**, and upload each
   ZIP from the plugin's `dist/quick/`.
4. Attach `dist/quick/soc-analyst-operating-guide.md` to your agent as a reference document.

AWS Quick's cloud connectors (web, mobile and shared use) need the
[remote edition](#remote-edition-for-network-clients) over HTTPS. Full guide: [AWS Quick](aws-quick.md).

## Gemini web app

Gemini connects only to MCP servers over HTTPS, so it uses the
[remote edition](#remote-edition-for-network-clients) instead of the launcher.

1. Run the remote edition with Okta sign-in, in AWS, Azure or Google Cloud
   ([cloud self-hosting](self-hosting-cloud.md)) or behind your own reverse proxy
   ([reverse proxy](self-hosting-reverse-proxy.md)).
2. In Gemini, choose **+ Custom** under **Connectors** and enter the server URL. Register the redirect
   URI that the form shows under **Show more** in your Okta app, and enter the app's client ID and client secret.
3. Open **Customize**, then **Skills**, choose **Create** and **Upload**, and upload each ZIP from
   the plugin's `dist/gemini/`, companion skills included.
4. Turn on **Task** mode. In every prompt, type `@` to pick the skill, then `@` to pick the
   connector.

Full guide: [Gemini web app](gemini.md). What to ask: [Gemini user guide](gemini-user-guide.md).

## Codex

The Codex CLI, desktop app and IDE extension share one settings file.

1. Run the installer with `install --codex` (Windows `install -Codex`). It adds the server to
   `~/.codex/config.toml`.
2. Add the skills:

   ```bash
   codex plugin marketplace add Sentinel-One/ai-siem
   codex plugin add s1-secops-skills@sentinelone
   ```

3. Copy the plugin's `dist/chatgpt/AGENTS.md` into the folder where you do SecOps work.
4. Start a new Codex session. `/mcp` lists `s1-secops-mcp`.

Full guide, with the team server and sign-in: [ChatGPT and Codex](chatgpt.md#codex).

## ChatGPT on the web

ChatGPT connects only to MCP servers over HTTPS, so it uses the
[remote edition](#remote-edition-for-network-clients) instead of the launcher. A personal
Plus account works. In a company workspace, your role decides what you can add.

1. Run the remote edition with Okta sign-in, in AWS, Azure or Google Cloud
   ([cloud self-hosting](self-hosting-cloud.md)) or behind your own reverse proxy
   ([reverse proxy](self-hosting-reverse-proxy.md)).
2. In [ChatGPT Plugins](https://chatgpt.com/plugins), choose **+**, then **Add custom MCP server**,
   and connect the server URL with OAuth.
3. Under **Plugins**, choose **Add**, **Upload plugin archive**, and pick
   `dist/chatgpt/s1-secops-skills-chatgpt-plugin.zip`. It holds all ten skills. Or have an admin publish it
   to the workspace.
4. Create a project and paste `dist/chatgpt/instructions.md` into its instructions.
5. In a new chat, type `@` and pick the server.

Full guide: [ChatGPT and Codex](chatgpt.md#chatgpt-on-the-web). What to ask:
[ChatGPT user guide](chatgpt-user-guide.md).

## Grok Build

1. Run the installer with `install --grok` (Windows `install -Grok`). It adds the server to
   `~/.grok/config.toml`.
2. Add the skills:

   ```bash
   grok plugin marketplace add Sentinel-One/ai-siem
   grok plugin install s1-secops-skills@ai-siem --trust
   grok plugin enable s1-secops-skills
   ```

3. Copy the plugin's `dist/chatgpt/AGENTS.md` into the folder where you do SecOps work. Codex and
   Grok Build use the same file.
4. Start a new Grok session. `/mcps` lists `s1-secops-mcp`.

Full guide, with the team server and sign-in: [Grok](grok.md#grok-build).

## Grok on the web

Grok connects only to MCP servers at a public HTTPS address, so it uses the
[remote edition](#remote-edition-for-network-clients) instead of the launcher.

1. Run the remote edition with access keys, the default in the cloud kits. Grok cannot sign in with Okta.
2. In Grok, open **Settings**, **Connect Apps**, and choose **Add a custom connector**. Enter the server
   URL, and a header `Authorization` with `Bearer <access key>`. Use a read key.
3. Upload the skills under **Settings**, **Skills**: nine from `dist/chatgpt/skills/`, and
   `mgmt-console-api` as three ZIPs from `dist/gemini/` ([why](grok.md#step-3-upload-the-skills)).

Full guide: [Grok](grok.md#grok-on-the-web). What to ask:
[Grok user guide](grok-user-guide.md).

## Remote edition for network clients

Clients that connect over the network get the same tools from the remote edition: access keys,
Microsoft Entra ID or Okta sign-in, read-only by default, and an audit record for every call.

| Where | How | Guide |
|---|---|---|
| AWS, Azure or Google Cloud | `mcp/deploy/<cloud>/deploy.sh up` | [Cloud self-hosting](self-hosting-cloud.md) |
| Your own reverse proxy | `sentinelone/secops-mcps:1.7.11` with `serve`, behind TLS | [Reverse proxy](self-hosting-reverse-proxy.md) |
| Your machine (macOS, Linux, Windows) | One-line or double-click installer | [Local install](remote-install.md) |

Overview, configuration and security: [Remote edition](remote-server.md).

## Uninstall and moving from earlier packages

| What you installed | How to remove it |
|---|---|
| The local launcher (Claude, Copilot CLI, VS Code, AWS Quick, Codex, Grok Build) | [Installation: Uninstall](installation.md#uninstall) |
| The server and skills in Codex or ChatGPT | [ChatGPT and Codex: Uninstall](chatgpt.md#uninstall) |
| The server and skills in Grok | [Grok: Uninstall](grok.md#uninstall) |
| The Gemini web app connector and skills | [Gemini web app: Uninstall](gemini.md#uninstall) |
| The remote edition on your machine | [Local install: Uninstall](remote-install.md#uninstall) |
| A cloud kit | `down`, in [Cloud self-hosting](self-hosting-cloud.md) |
| The remote edition behind your own reverse proxy | [Reverse proxy: Remove it](self-hosting-reverse-proxy.md#remove-it) |

If you installed the earlier separate Copilot or Quick package, see [Moving from the earlier Copilot or AWS Quick packages](upgrading.md#moving-from-the-earlier-copilot-or-aws-quick-packages).

## Where the skills come from

The plugin's `dist/` folder carries a build for each client
([ai-siem `plugins/s1-secops-skills/dist/`](https://github.com/Sentinel-One/ai-siem/tree/main/plugins/s1-secops-skills/dist)):
the Claude `.plugin` and `.skill` files, `dist/copilot/` for GitHub Copilot and Copilot Studio,
`dist/quick/` for AWS Quick, `dist/gemini/` for the Gemini web app, and `dist/chatgpt/` for ChatGPT and
Grok on the web. Codex and Grok Build install the plugin itself, as Claude Code does. Every skill is self-contained,
so each one installs on its own. In the Gemini build, three skills also have companion skills to
upload with them ([what the Gemini build contains](gemini.md#what-the-gemini-build-contains)).

## Trademarks

Microsoft, Azure, Copilot, AWS, Amazon, Google Cloud, Gemini, OpenAI, ChatGPT, Codex, xAI, Grok, Okta, GitHub and the names of the clients on this
page are trademarks of their respective owners. They are used only to identify the clients these
tools work with; no affiliation with or endorsement by those owners is implied.
