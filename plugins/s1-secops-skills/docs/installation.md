# Installation and Upgrade Guide

The full install for every client. Start with your client:

| Client | Follow |
|---|---|
| Claude Desktop and Cowork | Steps 1 to 5 |
| Claude Code | The [Claude Code guide](claude-code.md), or Step 1 with `--claude-code` and then [Claude Code](#claude-code) |
| Codex, Grok Build | The [ChatGPT and Codex guide](chatgpt.md#codex) or the [Grok guide](grok.md#grok-build), or Step 1 with `--codex` or `--grok` and then [Codex](#codex) or [Grok Build](#grok-build) |
| GitHub Copilot CLI, VS Code, AWS Quick desktop app | Step 1 with the option for your client, then [Other clients](#other-clients) |
| Copilot Studio, Gemini web app and CLI, ChatGPT and Grok on the web, AWS Quick on the web or mobile | A server they can reach over HTTPS. Skip Step 1 and go to [Other clients](#other-clients) |

Steps 1 to 5 install the server on your own computer. To host one server for a team, use [AWS, Azure or Google Cloud](self-hosting-cloud.md) or behind [your own reverse proxy](self-hosting-reverse-proxy.md).

Want the short version? [Supported clients](./clients.md) has a quick start for each client.

The `s1-secops-mcp` server ships in one Docker image, `sentinelone/secops-mcps`. Besides PowerQuery, SDL, Mgmt Console, UAM and Hyperautomation tools, it carries Purple AI questions (`purple_ai_query`) and built-in VirusTotal and Shodan lookups (`ti_vt_*`, `ti_shodan_*`), which are listed when their API keys are stored. On the host you need Docker plus the small launcher script that reads your keychain and starts the container. The MCP client config holds no secrets.

Other MCP servers (the VirusTotal hosted MCP, SentinelOne's open-source purple-mcp, another threat-intel provider) are optional and install from their official sources: [connect-optional-tools.md](./connect-optional-tools.md).

The full Docker reference (tags, troubleshooting flowchart, CLAUDE.md override, building from source) is [`docker.md`](./docker.md). Every credential, the resolution order and the security model are in [`credentials.md`](./credentials.md).

- [Prerequisites](#prerequisites)
- [Step 1: Install the launcher and store credentials](#step-1-install-the-launcher-and-store-credentials)
- [Step 2: Configure MCP servers](#step-2-configure-mcp-servers)
- [Step 3: Install the plugin](#step-3-install-the-plugin)
- [Step 4: Create the Cowork project](#step-4-create-the-cowork-project)
- [Step 5: Verify the install](#step-5-verify-the-install)
- [Upgrading](#upgrading)
- [Uninstall](#uninstall)
- [Other clients](#other-clients)
- [Windsurf](#windsurf)
- [Configuration reference](#configuration-reference)
- [Building from source](#building-from-source)

---

## Prerequisites

| Requirement | Check | Install |
|---|---|---|
| Docker (Desktop on macOS/Windows, Engine on Linux), running | `docker --version` | [docker.com/get-started](https://www.docker.com/get-started/) |
| An OS keychain | macOS: built in. Linux: `secret-tool --version` plus an unlocked Secret Service (GNOME Keyring or KeePassXC). Windows: Credential Manager, built in. | Linux: `libsecret-tools` (Debian, Ubuntu) or `libsecret` (Fedora, Arch) |
| SentinelOne API token | Settings → Users → Service Users | Use a service user with a read-only role, such as Viewer, limited to the accounts or sites you need. [Community guide](https://community.sentinelone.com/s/article/000005291) |
| SDL Log Write Key (only for raw log ingest) | Singularity Data Lake → API Keys | [Community guide](https://community.sentinelone.com/s/article/000006763) |
| VirusTotal API key (optional, built-in `ti_vt_*` tools) | [virustotal.com/gui/my-apikey](https://www.virustotal.com/gui/my-apikey) | A free key allows 4 lookups a minute and 500 a day. Some relationships (`related_threat_actors`, `similar_files`) need a premium key |
| Shodan API key (optional, built-in `ti_shodan_*` tools) | [account.shodan.io](https://account.shodan.io), Account page, API key | The two tools spend no query credits. A free key may get "Requires membership or higher" for some hosts; a membership or higher key gives dependable results |
| The launcher script | `mcp/docker/s1-secops-mcp-launch.sh` (macOS, Linux) or `mcp/docker/s1-secops-mcp-launch.ps1` (Windows) | Nothing to do: Step 1 downloads and installs it |

A headless Linux host with no D-Bus session has no keychain, and the launcher reads only the keychain. Run the [Node server](../../../mcp/s1-secops-mcp/README.md#b-node) there, with the values in environment variables from your secret manager, or use the [remote edition](remote-server.md).

The image is multi-arch (`linux/amd64` + `linux/arm64`), so Apple Silicon runs natively without qemu. Step 1 pulls it for you.

---

<a id="step-1-store-credentials-in-the-keychain"></a>

## Step 1: Install the launcher and store credentials

One command, in a terminal on your machine. With no option it sets up Claude Desktop. For another client, add its option after `install`, and run the command once for each client you use:

| Client | macOS, Linux, WSL | Windows |
|---|---|---|
| Claude Desktop | none | none |
| Claude Code | `--claude-code` | Run it inside WSL |
| GitHub Copilot CLI | `--copilot` | `-Copilot` |
| VS Code | `--vscode` | `-VSCode` |
| AWS Quick | `--quick` | `-Quick` |
| Codex (CLI, desktop app, IDE extension) | `--codex` | `-Codex` |
| Grok Build | `--grok` | `-Grok` |

macOS or Linux:

```bash
mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install
```

Windows (PowerShell):

```powershell
$f = "$env:TEMP\s1-secops-mcp-launch.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.ps1 -OutFile $f -UseBasicParsing; powershell -NoProfile -ExecutionPolicy Bypass -File $f install
```

From a clone of this repo, `sh mcp/docker/s1-secops-mcp-launch.sh install` (Windows: `powershell -NoProfile -ExecutionPolicy Bypass -File mcp\docker\s1-secops-mcp-launch.ps1 install`) does the same.

What `install` does, in order (safe to re-run):

1. Copies the launcher to `~/.local/bin/s1-secops-mcp-launch.sh` (Windows: `%USERPROFILE%\bin\s1-secops-mcp-launch.ps1`) and clears the download quarantine flag. On macOS this keeps it out of `~/Documents`, `~/Desktop` and `~/Downloads`, where privacy protection stops Claude Desktop's `/bin/sh` from running it (`Operation not permitted` in the MCP log).
2. Adds the `s1-secops-mcp` entry to your client's config. For Claude Desktop, that is `claude_desktop_config.json` (Step 2): it writes the entry with the launcher's real path, keeps every other server and setting, removes older `purple-mcp`, `virustotal` and `shodan` entries that ran this launcher (servers you added yourself with other commands are kept), and saves the previous file as `claude_desktop_config.json.bak-<date>`. A config that is not valid JSON is left untouched and reported.
3. Pulls `sentinelone/secops-mcps:1.7.11`, or warns that Docker is not running.
4. If no console token is stored for the profile, runs `setup`: it prompts for each value without echo and stores it in the OS keychain under service `sentinelone-mcp`, account `default:<NAME>`.
5. Prints whether s1-secops-mcp is configured read-only (the default) or with write enabled, and which built-in tools are on, for example `Built-in tools: Purple AI on, VirusTotal on, Shodan off (no SHODAN_API_KEY)`.

> **Read-only by default.** s1-secops-mcp refuses every tool call that would change your tenant (alert status, verdicts and notes, dashboards, parsers, lookup tables, Hyperautomation workflows, ingest) until you opt in. Investigation, hunting and reporting need nothing more. To deploy content or triage alerts from your assistant, run `install` again with `--read-write` (Windows: `-ReadWrite`) and restart your client. Read [read-only.md](./read-only.md) before you enable write.

Values: `S1_CONSOLE_URL`, `S1_CONSOLE_API_TOKEN`, `S1_HEC_INGEST_URL`, `S1_HEC_TOKEN` (SDL Log Write Key) and `S1_SCOPE`, plus the optional `VIRUSTOTAL_API_KEY` and `SHODAN_API_KEY` for the built-in threat-intel tools (press Enter to skip either). What each one is for: [credentials.md → The values](./credentials.md#the-values).

To change values later, run `~/.local/bin/s1-secops-mcp-launch.sh setup` (Windows: `powershell -NoProfile -ExecutionPolicy Bypass -File $HOME\bin\s1-secops-mcp-launch.ps1 setup`, which stores them in Credential Manager). For a non-default profile, add `--profile P` (Windows: `-Profile P`) to `install` or `setup`. If you have Node and the `s1-secops-mcp` CLI, `s1-secops-mcp setup` does the same and also verifies each value by reading it back; `s1-secops-mcp status` shows where every value resolves from, masked.

Skipped a VirusTotal or Shodan key and want it later? Run the launcher's `setup` to store it, then restart your client. No second `install` is needed: the tools are listed as soon as the server starts with the key.

Upgrading from a `credentials.json` setup? Run `s1-secops-mcp setup --import-json /path/to/credentials.json`, check `s1-secops-mcp status`, then delete the file. See [credentials.md → Migrating](./credentials.md#migrating-from-a-credentials-file).

---

## Step 2: Configure MCP servers

<a id="claude-code"></a>

### Claude Code (CLI), macOS, Linux and WSL

Run the installer in your own terminal, not through a `!` command in Claude Code, so it can prompt for the keys:

```bash
mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install --claude-code
```

`--claude-code` registers `s1-secops-mcp` with `claude mcp add-json --scope user` instead of editing the Claude Desktop config, removes older `purple-mcp`, `virustotal` and `shodan` entries only when they run this launcher (a server of that name you installed yourself is kept), and sets `MCP_TIMEOUT` to 120 s in `~/.claude/settings.json` (a larger value is kept; the setting applies to every MCP server in Claude Code). It is chosen automatically when `install` runs inside Claude Code, in which case the Claude Desktop config is left unchanged. Add `--read-write` for write access. Then add the skills:

```text
/plugin marketplace add Sentinel-One/ai-siem
/plugin install s1-secops-skills@sentinelone
```

Restart Claude Code; `/mcp` lists `s1-secops-mcp`.

- **WSL:** without a Linux Secret Service, the launcher stores and reads keys in Windows Credential Manager through `powershell.exe`, the same items the Windows launcher and Cowork use. Turn on **Docker Desktop → Settings → Resources → WSL integration** for your distro, and add yourself to the `docker` group (`sudo usermod -aG docker $USER`, then `wsl --shutdown`).
- **Slow starts:** set `S1_LAUNCH_TRACE=/tmp/s1.trace` to log each launcher stage with timestamps (no values are logged).

### Claude Desktop

Step 1 already did this. Quit Claude Desktop completely (macOS: Cmd+Q; Windows: also quit it from the system tray) and open it again: Claude Desktop starts the MCP server itself through the launcher, in one container, and removes it when it quits. Docker Desktop only needs to be running; do not start the image from Docker Desktop, because a container started there has no credentials and no connection to Claude.

The config lives at `~/Library/Application Support/Claude/claude_desktop_config.json` on macOS and `%APPDATA%\Claude\claude_desktop_config.json` on Windows. A fresh Windows install from the claude.ai installer is an MSIX package that reads its own copy under `%LOCALAPPDATA%\Packages\Claude_<id>\LocalCache\Roaming\Claude\` instead, while **Settings → Developer → Edit config** still opens the `%APPDATA%` file. Some builds keep user data outside the package in `%LOCALAPPDATA%\Claude-Data\<package id>\claude_desktop_config.json`. `install` writes all three locations, so any of these installs picks up the server, and it warns when it finds no existing config. If the server still does not appear after a restart, open **Edit config**, note the path of the file it opens, and run `install -ConfigPath "<that path>"`. If you would rather have one file that **Edit config** also opens, uninstall the MSIX build and install with the classic `Claude Setup.exe`, which reads `%APPDATA%\Claude\`; re-run `install` afterwards (tested on Windows 11). To see what `install` wrote, or to configure another MCP client by hand, print the entry for this machine:

```bash
~/.local/bin/s1-secops-mcp-launch.sh config
```

On macOS the output looks like this, with your own home folder in place of `<home>`:

```json
{
  "mcpServers": {
    "s1-secops-mcp": {
      "command": "<home>/.local/bin/s1-secops-mcp-launch.sh",
      "args": ["--image", "sentinelone/secops-mcps:1.7.11", "s1-secops-mcp"]
    }
  }
}
```

With `--read-write` (Windows: `-ReadWrite`), the `s1-secops-mcp` entry also carries `"env": {"S1_READ_ONLY": "false"}`; see [read-only.md](./read-only.md).

Copy what the command prints, not this sample. The config is JSON, which does not expand `~`, `$HOME` or `%USERPROFILE%`, so the path has to be the exact one for your account; a hand-typed `/Users/you/...` is the most common reason a server stays red.

On Windows the entry uses the PowerShell launcher (`powershell -NoProfile -ExecutionPolicy Bypass -File $HOME\bin\s1-secops-mcp-launch.ps1 config` prints it):

```json
"s1-secops-mcp": {
  "command": "powershell.exe",
  "args": ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
           "<home>\\bin\\s1-secops-mcp-launch.ps1",
           "-Image", "sentinelone/secops-mcps:1.7.11", "s1-secops-mcp"]
}
```

In a hand-written entry, launcher options (`--image`, `--profile`; on Windows `-Image`, `-Profile`) go before the server name: everything after the server name is passed to the server inside the container, which rejects an unknown argument.

The launcher reads the keychain on the host and passes the values to the container over stdin, so they never appear in this file, in `docker inspect`, or in the process list. Do not add an `env` block with tokens and do not switch to `docker run -e`: both store secrets in plaintext. Background: [credentials.md → Docker](./credentials.md#docker-the-launcher-not--e).

Optional: to get `outputFile` results (bulk query exports, binary downloads, workflow ZIPs) somewhere you can open them, run `install` again with `--output-dir ~/Documents/s1-output` (Windows: `-OutputDir $HOME\Documents\s1-output`). It creates the folder and adds `S1_OUTPUT_DIR` to the `s1-secops-mcp` entry. That is a directory path, not a secret; the macOS/Linux launcher mounts it into the container at the same path, and the Windows launcher mounts it at `/output` (pass `outputFile` paths under `/output/` there).

**Notes:**

- `purple_ai_query` uses the stored console URL and token; it needs no extra key. It returns either a written answer or a PowerQuery that Purple AI suggests but does not run (run it with `powerquery_run`).
- The built-in VirusTotal tools (`ti_vt_lookup`, `ti_vt_relationship`) use the stored `VIRUSTOTAL_API_KEY`, and the Shodan tools (`ti_shodan_host`, `ti_shodan_dns`) use `SHODAN_API_KEY`. Each pair is listed only when its key is stored. Tool details: [mcp-tools.md](./mcp-tools.md).
- Region URLs vary. Look up your region in the [SentinelOne Endpoint URLs by Region](https://community.sentinelone.com/s/article/000004961) article.
- Your organisation uses a different threat-intel provider? Add that provider's MCP from its official source next to `s1-secops-mcp`: [connect-optional-tools.md](./connect-optional-tools.md). The skills are written provider-agnostic.
- Every install is pinned. There is no `:latest`, and the repository has immutable tags enabled, so `1.7.11` always means the same bytes.
- s1-secops-mcp is read-only by default. `purple_ai_query` and the built-in threat-intel tools are read-only, so they always run. Details: [read-only.md](./read-only.md).
- Third-party components, licenses and service terms: [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md), or `docker run --rm sentinelone/secops-mcps:1.7.11 notices`.

---

## Step 3: Install the plugin

The plugin bundles all ten skills in a single file. Download `s1-secops-skills-vX.Y.Z.plugin` from [ai-siem `plugins/s1-secops-skills/dist/`](../dist/).

In the Claude desktop app:

1. Open the **Cowork** tab
2. Click **Customize** in the left sidebar
3. Click **Browse plugins**
4. Upload the `.plugin` file

All ten skills install in one step. No individual skill configuration needed.

If the plugin upload fails, install individual `.skill` files from the same `dist/` folder. The ten are: `mgmt-console-api.skill`, `powerquery.skill`, `sdl-api.skill`, `sdl-dashboard.skill`, `sdl-log-parser.skill`, `hyperautomation.skill`, `sdl-solutions.skill`, `soc-investigator.skill`, `threat-hunter.skill`, `detection-lab.skill`.

---

## Step 4: Create the Cowork project

> Create this project in Cowork, not Claude.ai chat. Open the Claude desktop app and navigate to Cowork from the sidebar.

1. Open **Cowork** and click **New Project**
2. Name it `PrincipalSOCAnalyst`
3. Click **Select Folder** and choose any folder on your machine (this becomes the project workspace)
4. Optionally drop a copy of [`CLAUDE.md`](../CLAUDE.md) from this repo into the project folder. The image ships a default persona at `/app/soc-context.md`, so this step is only needed when you want to customise it. To point the container at your own copy, re-run `install --claude-md <path to your CLAUDE.md>` (Windows: `-ClaudeMd`), which sets `S1_CLAUDE_MD_PATH` in the `s1-secops-mcp` entry with the full path (the launchers mount it read-only), see [docker.md → CLAUDE.md customization](./docker.md#claudemd-customization).
5. Confirm `s1-secops-skills` appears under **Personal plugins**, and that `s1-secops-mcp` (plus any optional server you added) appears under **MCP Servers**

Do not put tokens in the project folder. The skills reach the tenant only through the MCP servers, which read the keychain; the Cowork sandbox itself cannot reach `*.sentinelone.net`.

Keep a `reports/` subfolder in the project folder, and save the SOC reports Claude writes there so they persist across sessions.

---

## Step 5: Verify the install

Open the **PrincipalSOCAnalyst** project and start a new session. Claude will automatically:

- Enumerate all live `dataSource.name` values in your SDL
- Pull open alerts in parallel

Run a smoke test to confirm everything is wired up:

```text
smoke test s1 secops skills
```

Claude verifies connectivity to `s1-secops-mcp` and its built-in tools (and any optional MCP you added), confirms each skill is loaded, and reports any missing credentials or unreachable endpoints.

You can also test the image straight from a terminal, with no Claude Desktop involved:

```bash
docker run --rm sentinelone/secops-mcps:1.7.11 versions   # what is inside the image
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"smoke","version":"0.1"}}}' \
  | docker run -i --rm sentinelone/secops-mcps:1.7.11 s1-secops-mcp
```

The second command needs no credentials. It returns one JSON line with `serverInfo.name = "s1-secops-mcp-server"`, and stderr shows a `Threat intel:` line, a `Tools:` line (77 listed of 81 registered with no threat-intel keys; 79 with a VirusTotal key, 81 with both) and a `Mode:` line (`READ-ONLY` by default). The `version` it reports is the bundled MCP's own version, not the image tag.

If anything is red, check:

- `s1-secops-mcp` is listed and green under MCP Servers in the Cowork session panel. A red `purple-mcp`, `virustotal` or `shodan` entry is left over from an older release: run the [Step 1](#step-1-install-the-launcher-and-store-credentials) command again to remove it
- Docker is running: `docker info --format '{{.ServerVersion}}'` prints a version
- On macOS, the MCP log (`~/Library/Logs/Claude/mcp-server-<name>.log`) does not show `/bin/sh: .../s1-secops-mcp-launch.sh: Operation not permitted`. If it does, the config points at a launcher under `~/Documents`, `~/Desktop` or `~/Downloads`; run the [Step 1](#step-1-install-the-launcher-and-store-credentials) command again, which installs it to `~/.local/bin/` and rewrites the config
- The MCP log does not show `ENOENT` or `No such file or directory` for the launcher. If it does, the `command` path was typed by hand and does not exist; run the Step 1 command again, which writes your real path
- The keychain holds the values: `~/.local/bin/s1-secops-mcp-launch.sh status` (or `s1-secops-mcp status`), which shows secrets as a length only
- The API token has the right scope (Viewer or higher for read; IR Team or higher for response actions)
- A tool reply that starts `s1-secops-mcp is in read-only mode (S1_READ_ONLY)` is the expected default, not a fault. Enable write only if you need it: [read-only.md](./read-only.md)

Full troubleshooting flowchart and MCP log tailing: [docker.md → Troubleshooting](./docker.md#troubleshooting).

To confirm the active plugin version: `which version of s1-secops-skills is installed?`

---

## Upgrading

**MCP server** (`s1-secops-mcp`): the config pins `1.7.11`, so restarting Claude Desktop keeps that exact image. To upgrade, run the [Step 1](#step-1-install-the-launcher-and-store-credentials) command again: it downloads the current launcher, whose default image is the current release, rewrites the entry with that tag, removes entries from older releases that ran this launcher, pulls the image and keeps your stored credentials. Each run rewrites the entry of one client from the options you give, so:

- Repeat every option you use: your client's option, `--output-dir`, `--claude-md` and `--profile`. Pass `--read-write` (Windows: `-ReadWrite`) again if you use write access; without it the rewritten entry is read-only.
- Run it once for each client you set up. A client you skip stays on its old image.
- To move to a specific tag instead, add `--image sentinelone/secops-mcps:<tag>` (Windows: `-Image`).

Then restart the client.

**Plugin**: download the new `.plugin` from [the ai-siem `dist/` folder](../dist/), open Cowork → Customize → Browse plugins, upload, click **Replace** when prompted.

**CLAUDE.md**: if you customised it, your project-folder copy stays as-is. To pick up upstream improvements, diff against the latest [`CLAUDE.md`](../CLAUDE.md) in this repo.

If you are several releases behind, [upgrading.md](./upgrading.md) lists what changed in each release and what to remove from an older config.

---

## Uninstall

The launcher has no uninstall command, so remove what `install` set up by hand. Skip any step for a client you did not set up. The remote edition has its own `--uninstall`: see [remote-install.md](remote-install.md#uninstall).

**1. The MCP entry in each client.** Close the client first.

| Client | Remove |
|---|---|
| Claude Desktop | The `s1-secops-mcp` entry under `mcpServers` in `claude_desktop_config.json`: `~/Library/Application Support/Claude/` (macOS), `~/.config/Claude/` (Linux), `%APPDATA%\Claude\` (Windows), and on the Windows MSIX build also the copies under `%LOCALAPPDATA%\Packages\Claude_<id>\LocalCache\Roaming\Claude\` and `%LOCALAPPDATA%\Claude-Data\<package id>\` |
| Claude Code | `claude mcp remove --scope user s1-secops-mcp`. Then remove `MCP_TIMEOUT` from `env` in `~/.claude/settings.json` if no other server needs it |
| GitHub Copilot CLI | The `s1-secops-mcp` entry in `~/.copilot/mcp-config.json` (or `$COPILOT_HOME/mcp-config.json`) |
| VS Code | The `s1-secops-mcp` entry under `servers` in the file **MCP: Open User Configuration** opens |
| AWS Quick | The local connector, in **Customize** > **Connectors**. Then delete the folder `~/s1-secops-mcp/aws-quick/` (Windows: `$HOME\s1-secops-mcp\aws-quick\`) |

`install` kept a backup of each config it changed, named `<file>.bak-<date>`, next to the file. Delete those too if you do not need them.

**2. The skills.**

- Claude Desktop and Cowork: remove the s1-secops-skills plugin under **Customize**.
- Claude Code: `claude plugin uninstall s1-secops-skills@sentinelone`, then `claude plugin marketplace remove sentinelone` if nothing else uses that marketplace.
- GitHub Copilot CLI and VS Code: delete the ten skill folders you copied into `~/.copilot/skills/`, remove the `chat.pluginLocations` entry, or remove the plugin you installed with `copilot plugin install`.
- AWS Quick: delete the ten skills in **Customize** > **Skills**, and remove the persona file from your agent.
- Codex and ChatGPT: see [Uninstall](chatgpt.md#uninstall) in that guide.
- Grok: see [Uninstall](grok.md#uninstall) in that guide.

**3. The launcher.** Run its `status` command first and note which values are stored. Step 5 needs the list.

```bash
rm ~/.local/bin/s1-secops-mcp-launch.sh
```

```powershell
Remove-Item $HOME\bin\s1-secops-mcp-launch.ps1
```

**4. The Docker image.** List the tags you pulled, then remove each one:

```bash
docker image ls sentinelone/secops-mcps
docker image rm sentinelone/secops-mcps:<tag>
```

**5. The stored credentials.** The values live in the OS keychain under service `sentinelone-mcp`, account `<profile>:<NAME>`. The Node server (`s1-secops-mcp setup`) uses the same items, so remove them only when no other install needs them. With the Node CLI, `s1-secops-mcp forget --profile default` removes every value in a profile. Without it, remove each value with the OS tools; the full table is in [credentials.md](./credentials.md#using-the-operating-systems-own-tools):

```bash
# macOS
security delete-generic-password -s sentinelone-mcp -a default:S1_CONSOLE_API_TOKEN
# Linux
secret-tool clear service sentinelone-mcp username default:S1_CONSOLE_API_TOKEN
```

```powershell
# Windows, and WSL without a Linux Secret Service
cmdkey /delete:default:S1_CONSOLE_API_TOKEN.sentinelone-mcp
```

Repeat for `S1_CONSOLE_URL`, `S1_HEC_INGEST_URL`, `S1_HEC_TOKEN`, `S1_SCOPE`, `VIRUSTOTAL_API_KEY` and `SHODAN_API_KEY`, and for every other profile you stored. The `status` output from step 3 lists what is stored.

**6. Saved output.** With `--default-output-dir`, files the tools wrote are in `~/s1-secops-mcp/output/`. Keep or delete them.

Finally, revoke the console API token in the SentinelOne console (the service user's API token) if nothing else uses it.

---

<a id="other-clients-github-copilot-and-aws-quick"></a>
<a id="microsoft-copilot-and-aws-quick"></a>
<a id="microsoft-copilot-aws-quick-and-gemini"></a>

## Other clients

The skills are plain Agent Skills folders and the MCP server is a standard stdio server, so the same skills and the same launcher work in GitHub Copilot CLI, VS Code, the AWS Quick desktop app, Codex and Grok Build. Copilot Studio and the Gemini, ChatGPT and Grok web apps use the remote edition (below). Each launcher client needs two things: the ten skills, and an `s1-secops-mcp` entry that runs the launcher. You store credentials once: a second run of [Step 1](#step-1-install-the-launcher-and-store-credentials) for another client keeps them.

Client builds of the skills live in the plugin's `dist/` folder ([ai-siem `plugins/s1-secops-skills/dist/`](https://github.com/Sentinel-One/ai-siem/tree/main/plugins/s1-secops-skills/dist)): `dist/copilot/` for GitHub Copilot, `dist/quick/` for AWS Quick, `dist/gemini/` for the Gemini web app and `dist/chatgpt/` for ChatGPT, each with a short README.

### GitHub Copilot CLI

Skills, from the ai-siem plugin marketplace (the marketplace is named `sentinelone`):

```bash
copilot plugin marketplace add Sentinel-One/ai-siem
copilot plugin install s1-secops-skills@sentinelone
```

Or copy the ten folders from `dist/copilot/skills/` into `~/.copilot/skills/`, Copilot's personal skills folder (`$COPILOT_HOME/skills/` when that variable is set).

MCP server: run the Step 1 command with `install --copilot` (Windows `install -Copilot`) instead of `install`. It adds the same stdio launcher entry to `~/.copilot/mcp-config.json` and leaves an `s1-secops-mcp` entry it did not write untouched. Add `--read-write` for write access, then start a new Copilot session.

The agent: copy `dist/copilot/agents/sentinelone-soc.agent.md` to `~/.copilot/agents/`.

With `copilot -p`, Copilot refuses any script or tool you have not allowed. Add `--allow-tool='shell(python3:*)'` for the skills' scripts and `--allow-tool='s1-secops-mcp(<tool>)'` for each MCP tool the prompt needs.

If a query over several days ends with `MCP error -32001: Request timed out`, ask for a shorter time range, or ask Copilot to run the query one day at a time.

To connect the Copilot CLI to a shared server over HTTP instead, see [the remote edition](remote-server.md) and [Microsoft Copilot](copilot.md).

### VS Code (GitHub Copilot)

Skills, either way:

- Clone ai-siem and register the plugin folder with the `chat.pluginLocations` setting, which maps a plugin folder to `true`. VS Code reads the Claude plugin format as it is. The setting is marked experimental, and agent plugins need `chat.plugins.enabled` set to `true`.

  ```json
  {
    "chat.pluginLocations": {
      "/absolute/path/to/ai-siem/plugins/s1-secops-skills": true
    }
  }
  ```

- Or copy the ten folders from `dist/copilot/skills/` into `~/.copilot/skills/`.

The agent: copy `dist/copilot/agents/sentinelone-soc.agent.md` to `~/.copilot/agents/`.

MCP server: run the Step 1 command with `install --vscode` (Windows `install -VSCode`). It adds the launcher entry to your VS Code user `mcp.json` (the file **MCP: Open User Configuration** opens) and leaves an entry it did not write untouched. Add `--read-write` for write access, then reload the VS Code window.

**If you use the agent window in VS Code** (**New Session**): it reads its servers from the Copilot settings in `~/.copilot/mcp-config.json`, not from your VS Code `mcp.json`. Run the Step 1 command a second time with `install --copilot` (Windows `install -Copilot`) and the same options, including `--read-write` (Windows `-ReadWrite`) if you want write access. Then close VS Code, open it again and start a new session. A session that was already open keeps the settings it started with.

VS Code can also use the remote edition of s1-secops-mcp, locally or on a shared server: see [GitHub Copilot in VS Code: the remote edition](copilot-vscode.md).

### Microsoft Copilot Studio

Copilot Studio connects only to MCP servers over Streamable HTTP at a remote HTTPS URL, so it cannot start the stdio server this guide installs. It uses the remote edition of s1-secops-mcp, the same tools behind caller authentication, with an audit trail, run [in AWS, Azure or Google Cloud with one script](self-hosting-cloud.md), [behind your own reverse proxy](self-hosting-reverse-proxy.md), or on your machine through a dev tunnel for a trial. The agent instructions, skill zips and knowledge file are in `dist/copilot/studio/`.

Full guides: [Microsoft Copilot](copilot.md) to choose a route, [Copilot Studio](copilot-studio.md) to build the agent, and [the remote edition](remote-server.md).

### AWS Quick

1. **Skills.** In AWS Quick, open **Customize**, choose the **Skills** tab, then **Create** and **From file**, and upload each ZIP from `dist/quick/` (one per skill, with `SKILL.md` at the root).
2. **MCP server (desktop app).** Run the Step 1 command with `install --quick` (Windows `install -Quick`). It writes an `mcp.json` that runs the launcher and prints its path. In the Quick desktop app, open **Customize**, choose the **Connectors** tab, choose **Create**, then **Local connector**, choose **Import**, and enter that path.
3. **Persona.** Attach the persona file from `dist/quick/` to your agent as a reference document. It is over the 50,000-character limit for agent instructions, so it does not fit in the instructions field.

The desktop local connector serves only your own machine. Quick's cloud connectors (web, mobile and shared use) accept only remote MCP servers over HTTPS, so they need the remote edition of s1-secops-mcp ([hosting options](remote-server.md#where-to-run-it)), reachable from the internet or through a Quick VPC connection to a privately hosted server.

Full guide: [AWS Quick](aws-quick.md).

### Gemini web app

Gemini connects only to MCP servers at a remote HTTPS URL, so it cannot start the stdio server this guide installs.

1. **MCP server.** Run the remote edition of s1-secops-mcp ([hosting options](remote-server.md#where-to-run-it)) with sign-in through an identity provider such as Okta, then add it in Gemini as a custom connector. The connector form shows a redirect URL to register in the Okta app, and takes the app's client ID and client secret.
2. **Skills.** Open **Customize**, then **Skills**, choose **Create** and **Upload**, and upload each ZIP from `dist/gemini/`. Three skills have companion skills: upload those too.
3. **Use.** Turn on **Task** mode, and pick the skill and the connector with `@` in every prompt.

Full guides: [Gemini web app](gemini.md) for the setup, and the [Gemini user guide](gemini-user-guide.md) for what to ask.

### Gemini CLI

1. **MCP server.** Add the remote edition to `.gemini/settings.json` in your project folder, and sign in with Okta from `/mcp auth s1-secops`.
2. **Skills.** Install the ten skill folders with `gemini skills install <path to the skill folder>`.

A free Gemini API key allows a limited number of input tokens a minute, and every request carries the definitions of all the server's tools. If you see `Quota exceeded ... input_token_count`, use a paid key, or list only the tools you need in `includeTools` under the server entry in `settings.json`.

Settings, steps and screenshots: [Gemini CLI with Okta sign-in](identity-providers.md#claude-code-vs-code-github-copilot-cli-gemini-cli-and-aws-quick).

### Codex

One setup serves the Codex CLI, desktop app and IDE extension.

1. **MCP server.** Run the Step 1 command with `install --codex` (Windows `install -Codex`). It adds the launcher entry to `~/.codex/config.toml` and leaves an entry it did not write untouched. Add `--read-write` for write access, then start a new Codex session.
2. **Skills.**

   ```bash
   codex plugin marketplace add Sentinel-One/ai-siem
   codex plugin add s1-secops-skills@sentinelone
   ```

3. **Operating guide.** Copy `dist/chatgpt/AGENTS.md` into the folder where you do SecOps work.

Full guides: [ChatGPT and Codex](chatgpt.md#codex) for the options and the team server, and the [ChatGPT user guide](chatgpt-user-guide.md) for what to ask.

### ChatGPT on the web

ChatGPT connects only to MCP servers at a remote HTTPS URL, and each person signs in.

1. **MCP server.** Run the remote edition of s1-secops-mcp ([hosting options](remote-server.md#where-to-run-it)) with Okta sign-in, then add it in ChatGPT as a custom MCP server.
2. **Skills.** Under **Plugins**, choose **Add**, **Upload plugin archive**, and pick `dist/chatgpt/s1-secops-skills-chatgpt-plugin.zip`. It holds all ten skills. Or have a workspace admin publish it.
3. **Instructions.** Paste `dist/chatgpt/instructions.md` into a ChatGPT project.

Full guide: [ChatGPT and Codex](chatgpt.md#chatgpt-on-the-web).

### Grok Build

1. **MCP server.** Run the Step 1 command with `install --grok` (Windows `install -Grok`). It adds the launcher entry to `~/.grok/config.toml` and leaves an entry it did not write untouched. Add `--read-write` for write access, then start a new Grok session.
2. **Skills.**

   ```bash
   grok plugin marketplace add Sentinel-One/ai-siem
   grok plugin install s1-secops-skills@ai-siem --trust
   grok plugin enable s1-secops-skills
   ```

3. **Operating guide.** Copy `dist/chatgpt/AGENTS.md` into the folder where you do SecOps work.

Full guides: [Grok](grok.md#grok-build) for the options and the team server, and the [Grok user guide](grok-user-guide.md) for what to ask.

### Grok on the web

1. **MCP server.** Run the remote edition with access keys (`MCP_AUTH=bearer`, the default in the cloud kits). In Grok, open **Settings**, **Connect Apps**, and add it with the header `Authorization` and the value `Bearer <access key>`. Use a read key.
2. **Skills.** Upload them under **Settings**, **Skills**: nine from `dist/chatgpt/skills/`, and `mgmt-console-api` as three ZIPs from `dist/gemini/` ([why](grok.md#step-3-upload-the-skills)).

Full guide: [Grok](grok.md#grok-on-the-web).

---

## Windsurf

Windsurf reads workflows from `.windsurf/workflows/` in your workspace; this repo does not ship that folder. To add one, create a Markdown file there that directs Cascade to read a skill's `SKILL.md` and reference docs under `plugins/s1-secops-skills/skills/<skill>/`, so nothing is duplicated. Four suggested workflows:

- `s1-api.md`: Management Console API (agents, threats, alerts, sites, Purple AI, UAM).
- `powerquery.md`: PowerQuery authoring, debugging, and detection rules.
- `sdl-api.md`: Singularity Data Lake API (ingest, query, config files).
- `sdl-log-parser.md`: SDL log parser authoring with OCSF mapping.

---

## Configuration reference

- **Credentials:** environment variables, then the OS keychain (service `sentinelone-mcp`, account `<profile>:<NAME>`). No file. Full reference: **[credentials.md](./credentials.md)**.
- **`S1_PROFILE`:** selects a keychain profile (default `default`), for example one per tenant.
- **`S1_KEYCHAIN=off`:** disables the keychain lookup (CI, containers, tests).
- **`S1_OUTPUT_DIR`** (Docker launcher) / **`S1_OUTPUT_DIRS`** (server): where `outputFile` may write. The server default is your home and temp directories. Under Docker set it with `install --output-dir`; `S1_OUTPUT_DIRS` in the client config does not reach the container. Without it, files the server writes stay inside the container and are lost when it exits, so the server in the image refuses `outputFile` and says to run `install --output-dir`.
- **`S1_CLAUDE_MD_PATH`:** points the server at a custom CLAUDE.md (both the macOS/Linux and the Windows launcher mount the host file read-only into the container).
- **`S1_KEYCHAIN_TIMEOUT`** (sh launcher, seconds, default 15) / **`S1_KEYCHAIN_TIMEOUT_MS`** (native server and Python clients, milliseconds, default 15000): how long a keychain read may wait before it is treated as unavailable.
- **`S1_MCP_IMAGE`:** the launcher's default image when no `--image` is passed (`sentinelone/secops-mcps:1.7.11`).
- **`S1_READ_ONLY`:** read-only mode for s1-secops-mcp. Unset or `true` (the default) refuses every call that changes the tenant; `false` enables write. It lives in the client config, not the keychain. How to set it for each install type: [read-only.md](./read-only.md#2-enabling-write-access).

The two values you always need are `S1_CONSOLE_URL` and `S1_CONSOLE_API_TOKEN`, which between them authorise parser and dashboard deployment and every other SDL operation; add `S1_HEC_INGEST_URL` for alert ingest and `S1_HEC_TOKEN` for raw log ingest. `VIRUSTOTAL_API_KEY` and `SHODAN_API_KEY` are optional and turn on the built-in threat-intel tools.

---

## Building from source

Only needed when changing the skills. End users do not need this.

```bash
git clone https://github.com/Sentinel-One/ai-siem.git
cd ai-siem/plugins/s1-secops-skills

# Rebuild the plugin and the per-skill .skill files into dist/
bash scripts/build.sh         # incremental
bash scripts/build.sh --clean # clean
```

The Docker image is built and published by the maintainers; see [docker.md → Building from source](./docker.md#building-from-source) for how to review and verify it.
