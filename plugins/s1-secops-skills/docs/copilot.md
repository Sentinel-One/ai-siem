# Microsoft Copilot

The ten SentinelOne SecOps skills and s1-secops-mcp work in Microsoft's Copilot clients the same way as in Claude and AWS Quick. This page helps you pick the client and the way the client reaches the server, then points to the guide for each.

## Which Copilot

| Client | Where it runs | Skills | How it reaches s1-secops-mcp |
|---|---|---|---|
| **GitHub Copilot in VS Code** | The user's machine | Native Agent Skills in `~/.copilot/skills/`, or the plugin folder | The stdio launcher, or the remote edition over HTTP |
| **GitHub Copilot CLI** | The user's machine | The plugin marketplace, or `~/.copilot/skills/` | The stdio launcher, or the remote edition over HTTP |
| **Microsoft Copilot Studio** | Microsoft's cloud | Uploaded as 10 zips, plus instructions and a knowledge file | The remote edition at a public HTTPS URL only |

The Copilot builds of the skills, the `sentinelone-soc` agent and the Copilot Studio package are in `plugins/s1-secops-skills/dist/copilot/`.

## Which server route

| Route | What it is | Fits |
|---|---|---|
| **stdio launcher** | The Docker launcher starts the stdio server for the client, as it does for Claude. Credentials stay in the OS keychain | One user in VS Code or the Copilot CLI. The simplest route, with nothing listening on the network |
| **Remote edition, local** | The HTTP server in Docker on the user's machine, on `127.0.0.1`, installed by the double-click installers | One user who wants an audit trail of every call, or a Copilot Studio trial through a dev tunnel |
| **Remote edition, behind your reverse proxy** | The HTTP server on a host you manage, with your TLS certificate in front | A team, or Copilot Studio, on your own infrastructure |
| **Remote edition, in a cloud** | The HTTP server on Azure Container Apps, AWS ECS Fargate or Google Cloud Run, deployed by one script | A team, or Copilot Studio in production, with the cloud's secret store and logs |

Every route runs the same image and server code, including `skill_script_run`, which runs the skills' offline scripts inside the container, so the user's machine needs no Python. The remote edition adds caller authentication (Entra ID, Okta or access keys) and an audit trail of every call. It leaves out `s1_api_download`, and lists write tools only to callers who may write. [remote-server.md](remote-server.md) explains it.

## Decide

| You want | Use | Guide |
|---|---|---|
| Copilot CLI on your machine | stdio launcher, `install --copilot` | [GitHub Copilot CLI](installation.md#github-copilot-cli) |
| VS Code on your machine, simplest setup | stdio launcher, `install --vscode` | [VS Code (GitHub Copilot)](installation.md#vs-code-github-copilot) |
| VS Code on your machine, with an audit trail of every call | Remote edition, local | [copilot-vscode.md](copilot-vscode.md) |
| Try Copilot Studio | Remote edition, local, plus a dev tunnel | [remote-install.md](remote-install.md), then [copilot-studio.md](copilot-studio.md) |
| Copilot Studio for a team | Remote edition in a cloud or behind your proxy | [self-hosting-cloud.md](self-hosting-cloud.md) or [self-hosting-reverse-proxy.md](self-hosting-reverse-proxy.md), then [copilot-studio.md](copilot-studio.md) |
| One shared server for a team's VS Code and CLI users | Remote edition in a cloud or behind your proxy | [self-hosting-cloud.md](self-hosting-cloud.md) or [self-hosting-reverse-proxy.md](self-hosting-reverse-proxy.md), then [Connect the clients](self-hosting-reverse-proxy.md#connect-the-clients) |

Every route starts **read-only**. Write access is a separate, deliberate step, and it always acts as the service user that owns the console API token, so give that user a role that allows only what you intend.

## After the install

- [copilot-user-guide.md](copilot-user-guide.md): what to ask, worked examples and troubleshooting.
- [remote-limits.md](remote-limits.md): where Copilot works differently from Claude, and what to do about it.
- [upgrading.md](upgrading.md#remote-edition): keeping the server, the skills and the Copilot Studio agent current.
- [Moving from the earlier Copilot package](upgrading.md#moving-from-the-earlier-copilot-or-aws-quick-packages): if you installed the earlier separate Copilot package.
- Uninstall: [remote-install.md](remote-install.md#uninstall) for the local remote edition, [installation.md](installation.md#uninstall) for the local launcher.
