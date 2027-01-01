# Remote edition: local install

This guide installs the remote (HTTP) edition of s1-secops-mcp and the 10 SentinelOne SecOps skills on your own machine, for Microsoft Copilot:

- **GitHub Copilot in VS Code (or the Copilot CLI).** The server runs in Docker on your machine and Copilot connects to it locally.
- **Microsoft Copilot Studio.** The same server, published over HTTPS through a dev tunnel for a trial, plus an agent you build in Copilot Studio. For a team, host it behind a [reverse proxy](self-hosting-reverse-proxy.md) or in a [cloud](self-hosting-cloud.md) instead.

The server installs **read-only**. Turning on write access is a separate, optional step.

**On Linux,** use the [one command](#one-command-instead): the double-click installers are for macOS and Windows.

If you only want Copilot in VS Code or the Copilot CLI on one machine, the stdio launcher is simpler: see [copilot.md](copilot.md) for the choice.

## What you need from the repository

Use a clone of this repository, or the repository zip (**Code** > **Download ZIP**). The one-command install below downloads it for you.

| Item | What it is |
|---|---|
| `mcp/remote/Install-macOS.command`, `mcp/remote/Install-Windows.cmd` | Double-click installers (read-only) |
| `mcp/remote/Enable-Write-macOS.command`, `mcp/remote/Enable-Write-Windows.cmd` | Optional second step: turn on write access |
| `mcp/remote/Upgrade-macOS.command`, `mcp/remote/Upgrade-Windows.cmd` | Upgrade to a newer copy, keeping your settings |
| `mcp/remote/install/` | The installers behind those files, and the dev tunnel scripts for Copilot Studio |
| `mcp/s1-secops-mcp/`, `mcp/docker/Dockerfile` | The MCP server and its container build (one image; the installers run it with `serve`) |
| `plugins/s1-secops-skills/dist/copilot/` | The Copilot build of the skills: the skills and the `sentinelone-soc` agent for VS Code, and under `studio/` the agent instructions, the 10 skill zips and the knowledge file for Copilot Studio |
| `mcp/deploy/azure/`, `mcp/deploy/aws/`, `mcp/deploy/gcp/` | The cloud kits; see [self-hosting-cloud.md](self-hosting-cloud.md) |

## Before you start

- **Docker Desktop.** Install it from docker.com. The installers start it when it is not running.
- **python3** on macOS and Linux. The installer uses it to create the access key and edit the Copilot config. On macOS, typing `python3` in Terminal offers to install it with the Command Line Tools when it is missing.
- **A SentinelOne console API token.** In the console, create a service user with a read-only role and generate its API token. The role is the control that counts, so give it only what you want Copilot to do.
- **The console URL**, `https://<console>.sentinelone.net`.
- **For VS Code:** VS Code with GitHub Copilot, signed in.
- **For Copilot Studio:** access to Copilot Studio in a Power Platform environment, and for the trial route the dev tunnels CLI (see [copilot-studio.md](copilot-studio.md)).

## Install in three steps

1. **Open the `mcp/remote/` folder** of your copy of the repository.
2. **Double-click** the installer for your system:

   | macOS | Windows |
   |---|---|
   | `Install-macOS.command` | `Install-Windows.cmd` |

   The first time macOS opens a downloaded `.command` file, it may say it cannot verify the developer. Close the message, open **System Settings** > **Privacy & Security**, select **Open Anyway** next to the file's name under **Security**, and confirm. The button shows for about an hour after the blocked attempt. On Windows, if SmartScreen stops the `.cmd` file, choose **More info**, then **Run anyway**.

3. **Answer the questions** in the window that opens:
   - the console URL;
   - the API token (it is not shown as you type);
   - on macOS, whether to add the line that loads the access key to your shell profile. Answer **Y**.

The installer builds the server image (the first build takes a few minutes), starts the server on `http://127.0.0.1:8080/mcp`, registers it with GitHub Copilot as `s1-secops`, and copies the skills and the `sentinelone-soc` agent into `~/.copilot`. It ends with the version it installed and what to do next. Press Return (macOS) or any key (Windows) to close the window.

The token and a generated access key are stored in a file only your user can read, in the `s1-secops-mcp-http` folder under `~/.config` (macOS, Linux) or `%LOCALAPPDATA%` (Windows), outside the repository. The access key is never written into the Copilot configuration.

### One command instead

The bootstrap script downloads the public repository (or updates the copy it downloaded before) and runs the installer from it, with the same options:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/remote/install/bootstrap.sh)
```

```powershell
& ([scriptblock]::Create((Invoke-RestMethod https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/remote/install/bootstrap.ps1)))
```

With git the copy is a shallow clone that `--upgrade` can update; without it the repository zip is downloaded. `S1_AI_SIEM_DIR` changes where the copy goes.

### Installer options

If you used the one-command install, run that same command again with the option at the end. Otherwise, run `mcp/remote/install/install.sh` (macOS, Linux) or `powershell -ExecutionPolicy Bypass -File mcp\remote\install\install.ps1` (Windows) from the repository root. The Windows options have the same names in PowerShell form (`-Port`, `-Image`, `-EnableWrite` and so on).

| Option | Effect |
|---|---|
| `--port N` | Serve on this local port (default 8080) |
| `--image NAME` | Run this image. A name with a registry path, such as `sentinelone/secops-mcps:1.7.10`, is pulled and used as it is, not built. The installer starts it with `serve` |
| `--skip-build` | Run the local image already built |
| `--read-write` | Install with write access in one step |
| `--enable-write`, `--disable-write` | Restart the server with write access, or back to read-only |
| `--public-url URL`, `--no-public-url` | Serve behind a tunnel or reverse proxy at this `https` URL (for Copilot Studio), or back to local only |
| `--reconfigure` | Ask for the console URL and token again, and make a new access key. Set `VIRUSTOTAL_API_KEY`, `SHODAN_API_KEY`, `S1_SCOPE` and the `MCP_AUDIT_*` values again first if you use them: any you leave out are removed. Then restart VS Code |
| `--upgrade` | Update the copy (`git pull`), rebuild, restart, and refresh the skills and agent. `--no-pull` skips the pull. If you installed with `--image sentinelone/secops-mcps:<version>`, pass `--image` with the new version too |
| `--uninstall` | Remove everything the installer added |
| `--yes` | Answer the confirmations |

A re-run keeps the port, image, read or write mode and public URL chosen before. For a non-interactive install, set `S1_CONSOLE_URL` and `S1_CONSOLE_API_TOKEN` in the environment; `VIRUSTOTAL_API_KEY`, `SHODAN_API_KEY`, `S1_SCOPE` and the audit settings `MCP_AUDIT_HEC_URL`, `MCP_AUDIT_HEC_TOKEN` and `MCP_AUDIT_SIEM` are stored too when set.

The container runs as `s1-secops-mcp`, on `127.0.0.1` only, with a read-only root filesystem, all capabilities dropped, `no-new-privileges` and a 256 MB in-memory `/tmp`.

## Start using it in VS Code

1. Quit VS Code completely and open it again, so it picks up the access key.
2. Open Copilot Chat and pick the **sentinelone-soc** agent.
3. Ask *"List the data sources in my tenant."* Copilot asks before each tool call: choose **Allow Once**.

[copilot-vscode.md](copilot-vscode.md) covers VS Code in detail, and [copilot-user-guide.md](copilot-user-guide.md) covers what to ask.

## Optional: turn on write access

Read-only lets Copilot hunt, triage and explain. To let it also change the tenant (alert notes and status, cases, detection rules, dashboards, Hyperautomation workflows), double-click:

| macOS | Windows |
|---|---|
| `mcp/remote/Enable-Write-macOS.command` | `mcp/remote/Enable-Write-Windows.cmd` |

Type **WRITE** when asked. The server restarts with write access and nothing else changes. The installer serves one user with one access key, so it sets `MCP_ALLOW_ALL_CALLERS_WRITE=true` to let that key write. Write access acts as the service user that owns the token, so use a token whose role allows only the writes you intend.

To go back to read-only, run `mcp/remote/install/install.sh --disable-write` (macOS, Linux) or `powershell -ExecutionPolicy Bypass -File mcp\remote\install\install.ps1 -DisableWrite` (Windows).

For Copilot Studio, decide on write before you connect the server, or refresh the tool list afterwards (see [Refresh the tool list](copilot-studio.md#refresh-the-tool-list)).

## Copilot Studio

Copilot Studio calls the server from Microsoft's cloud, so it needs an HTTPS address. For a trial, publish the server you just installed on a dev tunnel:

```bash
mcp/remote/install/studio-tunnel.sh up
```

```powershell
powershell -ExecutionPolicy Bypass -File mcp\remote\install\studio-tunnel.ps1 up
```

It prints the server URL and puts the access key on your clipboard. `down` stops serving, `status` shows the URL, and `delete` removes the tunnel; `--expiration` sets its lifetime (7 days by default, at most 30). The tunnel allows anonymous connections, so the access key is the only gate: keep it secret and stop the tunnel when you are done.

Then build the agent: paste the instructions, connect the server, upload the 10 skill zips and the knowledge file. [copilot-studio.md](copilot-studio.md) walks through every screen.

## Upgrade

Update your copy of the repository and double-click `mcp/remote/Upgrade-macOS.command` or `mcp/remote/Upgrade-Windows.cmd`, or run the installer with `--upgrade`. It keeps every setting, including a published image you named with `--image`: pass the new version to move it. It tells you which Copilot Studio files changed. See [upgrading.md](upgrading.md#remote-edition).

## Troubleshooting

See [Troubleshooting in the VS Code guide](copilot-vscode.md#troubleshooting).

## Uninstall

From the repository root:

```bash
mcp/remote/install/install.sh --uninstall
```

```powershell
powershell -ExecutionPolicy Bypass -File mcp\remote\install\install.ps1 -Uninstall
```

This removes the server container, the Copilot registration, the skills, the agent, the stored credentials and the access key line in your shell profile, and it stops and deletes a Copilot Studio dev tunnel. The Docker image and the repository copy stay; delete them yourself if you no longer need them. For Copilot Studio, also delete the agent.
