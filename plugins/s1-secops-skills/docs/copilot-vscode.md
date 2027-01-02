# GitHub Copilot in VS Code: the remote edition

This guide connects GitHub Copilot in VS Code (and the Copilot CLI, which reads the same configuration) to the remote (HTTP) edition of s1-secops-mcp running in Docker on your own machine. Nothing is exposed beyond `127.0.0.1`.

Copilot in VS Code also works with the stdio server through the Docker launcher, with no HTTP server at all: see [VS Code (GitHub Copilot)](installation.md#vs-code-github-copilot) in the installation guide. [copilot.md](copilot.md) explains when to pick which.

To share one server with a team, host it on [AWS, Azure or Google Cloud](self-hosting-cloud.md) or behind [your own reverse proxy](self-hosting-reverse-proxy.md), then go to [A shared server](#a-shared-server).

## Before you start

- **Docker Desktop**, installed. The double-click installers start it if it is not running.
- **python3** (macOS and Linux). The installer uses it to create the access key and edit the Copilot config. On macOS, typing `python3` in Terminal offers to install it with the Command Line Tools when it is missing.
- **VS Code** with GitHub Copilot, signed in. Recent VS Code releases include Copilot Chat; older ones need the GitHub Copilot extension.
- **A SentinelOne console API token.** Create a service user with a read-only role in the console and generate its API token. The server is read-only either way, but the token's role is the control that counts.

## Install

There are three routes to the same result. Pick one.

### Route 1: double-click

In the `mcp/remote/` folder of your copy of this repository, double-click the installer for your system:

| macOS | Windows |
|---|---|
| `Install-macOS.command` | `Install-Windows.cmd` |

A terminal window opens. It starts Docker Desktop if needed, asks for the console URL and the API token, and installs everything read-only. On macOS it also offers to add the line that loads the access key to your shell profile; answer **Y**. The window stays open at the end so you can read the result. Press Return (macOS) or any key (Windows) to close it.

The first time macOS opens a downloaded `.command` file, it may say it cannot verify the developer. Close the message, open **System Settings** > **Privacy & Security**, select **Open Anyway** next to the file's name under **Security**, and confirm. The button shows for about an hour after the blocked attempt. On Windows, if SmartScreen stops the `.cmd` file, choose **More info**, then **Run anyway**.

### Route 2: one command

The bootstrap script downloads the public Sentinel-One/ai-siem repository (or updates the copy it downloaded before) and runs the installer from it.

macOS or Linux:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/remote/install/bootstrap.sh)
```

Windows (PowerShell):

```powershell
& ([scriptblock]::Create((Invoke-RestMethod https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/remote/install/bootstrap.ps1)))
```

| | macOS / Linux | Windows |
|---|---|---|
| Where the copy goes | `~/.local/share/sentinelone-ai-siem` (under `$XDG_DATA_HOME` when set) | `%LOCALAPPDATA%\sentinelone-ai-siem` |
| Choose another folder | `S1_AI_SIEM_DIR=/path` | `$env:S1_AI_SIEM_DIR = 'C:\path'` |
| Pass installer options | after the command: `... --read-write` | after the command: `... -ReadWrite` |

With git the copy is a shallow clone that `--upgrade` can update; without git the repository zip is downloaded. Run the same command again to update the copy and reinstall.

### Route 3: run the installer yourself

From the root of a clone of this repository:

```bash
mcp/remote/install/install.sh
```

```powershell
powershell -ExecutionPolicy Bypass -File mcp\remote\install\install.ps1
```

### After any route

On macOS and Linux, VS Code reads the access key from your shell profile. The installer offers to add the line for you when it runs in a terminal. If you said no, or it could not tell your shell, add the line it prints (`source ".../mcp-key.env"`) to your shell profile yourself: `~/.zshrc` for zsh, for bash on macOS the first of `~/.bash_profile`, `~/.bash_login` and `~/.profile` that exists, and `~/.bashrc` for bash on Linux. On Windows the installer sets the key as a user environment variable.

### What the installer does

1. Builds the image `s1-secops-mcp-http:local` from [`mcp/docker/Dockerfile`](../../../mcp/docker/Dockerfile), unless `--image` names a published image, and runs it with the `serve` command.
2. Asks for the console URL and the API token, without echoing the token. It also generates a random access key for the server.
3. Stores all three in a file only your user can read:
   - Windows: `%LOCALAPPDATA%\s1-secops-mcp-http\secrets.env`
   - macOS and Linux: `~/.config/s1-secops-mcp-http/secrets.env`

   The file is mounted read-only into the container, so the values never appear in `docker inspect`.
4. Starts the container `s1-secops-mcp` on `127.0.0.1:8080` as a read-only, non-root container with all capabilities dropped and a small private `/tmp` for skill script runs, then waits until `/readyz` reports ready.
5. Registers the server as `s1-secops` in `~/.copilot/mcp-config.json`. The access key is not written there: the entry sends `Authorization: Bearer ${S1_SECOPS_MCP_KEY}`, an environment variable the installer sets for your user.
6. Copies the 10 skills to `~/.copilot/skills/` and the `sentinelone-soc` agent to `~/.copilot/agents/`, from the Copilot build of the skills in `plugins/s1-secops-skills/dist/copilot/`.

Every installer option is listed in [remote-install.md](remote-install.md#installer-options). If you used the one-command install, run that same command again with the option at the end, for example `--enable-write` or `--uninstall` (Windows: `-EnableWrite`, `-Uninstall`).

## Read-only first, write when you choose

The server installs **read-only**. Copilot sees only the tools that read the tenant, and any write is refused before a request is sent.

To let Copilot change the tenant (close alerts, add notes, create cases, deploy rules and dashboards), turn on write as a separate step. Double-click `mcp/remote/Enable-Write-macOS.command` or `mcp/remote/Enable-Write-Windows.cmd`, or run:

```bash
mcp/remote/install/install.sh --enable-write
```

```powershell
powershell -ExecutionPolicy Bypass -File mcp\remote\install\install.ps1 -EnableWrite
```

The installer asks you to type WRITE, then restarts the container with write access; nothing else changes. Restart VS Code to refresh the tool list. `--disable-write` / `-DisableWrite` returns to read-only. Re-running the installer and upgrading keep the mode you chose.

Write access acts as the service user that owns the token. Use a token whose role allows only the writes you intend.

## Use it

1. Quit VS Code completely and start it again, so it picks up `S1_SECOPS_MCP_KEY`.
2. Open Copilot Chat. In the agent picker, choose **sentinelone-soc**.
3. Ask *"List the data sources in my tenant."* or *"Count the alerts in the last 24 hours grouped by severity."* The first chat also starts the `s1-secops` server.
4. Copilot asks before each tool call and shows the tool and its input. Choose **Allow Once** to run it.

   ![Copilot asks to run uam_list_alerts from s1-secops](images/vscode/01-tool-confirm.png)

5. The answer comes back in the chat view, built from the tool results.

   ![Alert counts by severity from the sentinelone-soc agent](images/vscode/02-answer.png)

6. Skills load when a question needs them. The skills live in `~/.copilot/skills`, outside your workspace, so Copilot asks before it reads a skill file. Allow it.

   ![The sentinelone-soc agent writes a PowerQuery after reading the powerquery skill](images/vscode/03-skill.png)

More to ask, by task: [Example prompts](example-prompts.md).

**Changing the tenant.** With write on, Copilot asks before each tool call that changes something, as for reads. Say in the prompt what it may change. For example: *"Use the detection-lab skill to create a custom detection rule named 'COPILOT-TEST vscode failed logon burst' that fires when one host has more than 20 Windows failed logons (event 4625) in 15 minutes. Confirm the fields on the tenant first. Create it as a Draft, low severity, scheduled every 15 minutes, with no response actions. Read it back and give me its id. Write is enabled and I approve creating this one rule only; change nothing else."*

The agent reads the skill, checks the fields on the tenant, creates the rule as a draft and reads it back:

![The sentinelone-soc agent after creating a draft detection rule](images/vscode/04-rule.png)

The skill scripts run inside the container, so Copilot needs no Python on your machine. Ask *"Which skill scripts can you run?"* for the list. [copilot-user-guide.md](copilot-user-guide.md) has more to ask.

## Troubleshooting

| Symptom | Fix |
|---|---|
| The server shows an error such as `Cannot start an MCP server before the session runtime has been created` | Copilot starts MCP servers with the first chat. Sign in to GitHub Copilot, send any message in the chat view, then start the server again from the MCP servers list |
| Copilot shows the server but every call fails with 401 | VS Code started before `S1_SECOPS_MCP_KEY` was set. Quit VS Code completely and start it again |
| More than 128 tools selected | Copilot sends at most 128 tools per request. Open **Configure Tools** in the chat view and turn off servers you do not need |
| `docker logs s1-secops-mcp` shows `S1 credentials: MISSING` | Run the installer with `-Reconfigure` / `--reconfigure` |
| A tool says a scope is needed | The token reaches several accounts. Tell Copilot which account or site, or set `S1_SCOPE` and reconfigure |

Threat-intelligence tools: set `VIRUSTOTAL_API_KEY` and/or `SHODAN_API_KEY`, and optionally `S1_SCOPE` (`<accountId>` or `<accountId>:<siteId>`), in your environment before running the installer with `-Reconfigure` / `--reconfigure`. That rewrites the stored settings, so set every one you use: any you leave out are removed.

## A shared server

To connect VS Code to a server your team hosts in [a cloud](self-hosting-cloud.md) or behind [a reverse proxy](self-hosting-reverse-proxy.md), add its URL and key to `~/.copilot/mcp-config.json` or `.vscode/mcp.json`, as [Connect the clients](self-hosting-reverse-proxy.md#connect-the-clients) shows. For VS Code, prefer sign-in or `.vscode/mcp.json` with a prompt for the key, because VS Code can save a plain-text copy of a key it reads from `~/.copilot/mcp-config.json`. The skills and the agent still come from the local installer, or copy them yourself from `plugins/s1-secops-skills/dist/copilot/`: the `skills/` folders into `~/.copilot/skills/`, and `agents-remote/sentinelone-soc.agent.md` into `~/.copilot/agents/`.

## Update

See [the remote edition in upgrading.md](upgrading.md#remote-edition).

## Uninstall

From the root of your copy of the repository, run `mcp/remote/install/install.sh --uninstall` (Windows: `powershell -ExecutionPolicy Bypass -File mcp\remote\install\install.ps1 -Uninstall`). It removes the server container, the Copilot registration, the skills, the agent, the stored credentials and the access key line in your shell profile. The Docker image and the repository copy stay. Details: [remote-install.md](remote-install.md#uninstall).

If you set up VS Code with the local launcher instead (`install --vscode`), follow [Uninstall](installation.md#uninstall) in the installation guide.
