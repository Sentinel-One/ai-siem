## secops-mcps image 1.7.5

Image **1.7.5** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.7.5, with plugin `s1-secops-skills` 1.4.14. This release adds the remote
edition: the same tools over Streamable HTTP for MCP clients that connect over the network, such
as Microsoft Copilot Studio and VS Code, with kits to self-host it on AWS, Azure, Google Cloud or
behind your own reverse proxy. The local (stdio) server is unchanged.

### Images

| Tag | What it runs |
|---|---|
| `1.7.5` | The local server over stdio, for Claude, GitHub Copilot CLI, VS Code and AWS Quick |
| `1.7.5-http` | The remote edition, with the skills' offline Python scripts |
| `1.7.5-http-reports` | The remote edition plus the document libraries the report scripts use |

### Remote edition

- **Sign-in.** Clients authenticate with a bearer access key or a Microsoft Entra ID token. TLS
  terminates in front of the container: a cloud load balancer, an ingress, a reverse proxy or a
  dev tunnel.
- **Read-only by default.** Write needs `S1_READ_ONLY=false`. With write on,
  `MCP_WRITE_BEARER_TOKENS` or `MCP_ENTRA_WRITE_ROLES` limits changes to the callers you name;
  everyone else keeps read access, does not see the write tools, and a write call is refused and
  audited as `write_refused`.
- **Results come back in the response.** Tools that read or write the server's own disk are
  refused for remote callers, so a client never writes files on the server.
- **Skill scripts for remote clients.** `skill_script_run` runs any of the 50 allowlisted offline
  skill scripts in a Python sandbox, and `s1_api_search_endpoints`, `s1_api_describe_endpoint`,
  `ha_find_action` and `sdl_dashboard_check` call one script each with typed arguments. A remote
  caller with write access sees 81 tools.
- **Audit trail.** Every tool call is an OCSF record on standard output and, with a HEC key, in the
  Singularity Data Lake as `dataSource.name='SelfHosted SecOps MCP Audit Logs'`. Records are
  hash-chained, and `http/tools/audit-verify.mjs` checks the chain against the Data Lake copy
  ([audit-trail.md](../audit-trail.md)).
- **Load limits.** `MCP_MAX_CONCURRENT_REQUESTS` (default 32) and an optional
  `MCP_MAX_CONNECTIONS` per replica. An oversized upload is answered `413` and its connection
  closed, and a caller can cancel only its own calls.

Guide: [remote-server.md](../remote-server.md), with configuration, security, install and limits
pages linked from it.

### Self-hosting

- **Cloud kits.** `deploy/aws`, `deploy/azure` and `deploy/gcp` each deploy the remote edition
  behind TLS with secrets in the cloud's secret store, check the deployment, and remove everything
  they created with `down`; `leftovers` lists anything still billed
  ([self-hosting-cloud.md](../self-hosting-cloud.md)). The Azure kit recovers a Key Vault that an
  earlier `down` left soft-deleted, secrets included, when `up` runs again with the same `--name`,
  and builds the image on your machine when the subscription does not allow ACR Tasks.
- **Local installers.** `remote/` runs the remote edition in a hardened container on macOS, Linux or
  Windows, with an access key, optional write, upgrade and uninstall
  ([remote-install.md](../remote-install.md)).
- **Reverse proxy.** TLS termination, streaming and the headers the server expects
  ([self-hosting-reverse-proxy.md](../self-hosting-reverse-proxy.md)).

### Clients

[Supported clients](../clients.md) has a quick start for each client: Claude Desktop and Cowork,
Claude Code, GitHub Copilot CLI, VS Code, Microsoft Copilot Studio and AWS Quick, plus the remote
edition for network clients. The README and guides now describe the skills for every client.
Full guides for Copilot Studio, VS Code, GitHub Copilot and AWS Quick:
[copilot.md](../copilot.md), [copilot-studio.md](../copilot-studio.md),
[copilot-vscode.md](../copilot-vscode.md), [copilot-user-guide.md](../copilot-user-guide.md) and
[aws-quick.md](../aws-quick.md). The plugin's `dist/copilot` folder adds an agent file for the
remote server and an example `mcp.json`.

### Skills (plugin 1.4.14)

No change to how the skills behave. One example screenshot was removed from the sdl-solutions ingest health reference.

### Security

- **Local image:** the same distroless Node 24 base as 1.7.4. Docker Scout: 12 packages, 0
  critical, 0 high, 0 medium and 7 low (older disputed glibc entries with no fix).
- **Remote images:** Chainguard Python 3.15 with the Node 24 runtime, both pinned by digest, no
  shell or package manager, non-root. Trivy finds no critical or high finding in either; the
  reports image has one medium in Pillow with no fixed version yet.
- Every image passes the release gate: no fixable HIGH or CRITICAL.

### Upgrade

Install the 1.7.5 image into your client config with the launcher you already have:

```bash
sh ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.7.5   # add --read-write if you use write access
```

Plugin 1.4.14 stays as it is. Quit and reopen your MCP client. Details, including the remote
edition: [upgrading.md](../upgrading.md#174-to-175-plugin-1414).
