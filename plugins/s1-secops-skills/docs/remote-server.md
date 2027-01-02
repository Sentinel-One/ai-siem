# Remote edition of s1-secops-mcp

The remote edition is s1-secops-mcp served over the network, as an MCP Streamable HTTP server, instead of as a local stdio process. It exists for clients that cannot start a local process, such as Microsoft Copilot Studio and the Gemini, ChatGPT and Grok web apps, and for teams that want one shared, audited server rather than one per laptop.

It is the same server code, the same tools and the same image, with an HTTP front end ([`mcp/s1-secops-mcp/http/`](../../../mcp/s1-secops-mcp/http)) that adds caller authentication, transport checks and an audit trail. The image runs it with the `serve` command.

## How it differs from the stdio server

| | stdio server | Remote edition |
|---|---|---|
| How a client reaches it | The client starts it as a local process ([installation.md](installation.md)) | The client calls `https://<host>/mcp` (or `http://127.0.0.1:8080/mcp` locally) |
| Who it serves | One user, on that user's machine | Any authenticated caller: one user locally, or a team |
| Caller authentication | None needed: only the local user can start it | Entra ID or Okta tokens, or access keys, checked on every request |
| Credentials | Environment variables or the OS keychain | Environment variables, a mounted secrets file, or the cloud's secret store. No keychain |
| Tools | 77 with no threat-intelligence keys, 79 with VirusTotal, 81 with both ([mcp-tools.md](mcp-tools.md)) | The same tools except `s1_api_download`, with no file-path arguments, because a remote server has no folder of the caller's to write to: a write key lists 76, 78 or 80; a read key lists 42, 44 or 46 ([what changes](mcp-tools.md#what-the-remote-edition-changes)) |
| Skill scripts | `skill_script_run` runs the 46 audited offline scripts in a sandbox where Python 3.10 or later is available | The same: the image carries Python, so the client needs none |
| Audit trail | Not built in | One OCSF record per MCP message, on standard output and in AI SIEM, hash-chained ([audit-trail.md](audit-trail.md)) |
| Image | `sentinelone/secops-mcps:1.7.11` | `sentinelone/secops-mcps:1.7.11` with the `serve` command |
| Read-only by default | Yes | Yes |

Both editions talk to the tenant through the same guardrails: the read-only gate, the scope guard for tokens that reach several accounts, the PowerQuery lint, the exclusion of ingest-metering rows and redaction of secrets.

## Security model in brief

- **Two identities.** The caller proves who they are to the server. The server reaches the tenant as the service user that owns its console API token, whoever the caller is. The token's role is therefore the real limit: give it a read-only role, scoped to the accounts or sites the agent should see.
- **Read-only first.** Write tools are not listed and write calls are refused until an operator sets `S1_READ_ONLY=false`. With write on, the server refuses to start unless write keys, write roles or write groups name the callers that may make changes, or `MCP_ALLOW_ALL_CALLERS_WRITE=true` says every caller may.
- **No unauthenticated network listener.** The server refuses to start without caller authentication unless it listens on loopback only. Entra ID mode also requires an allowed client id or app role, so tokens from other apps in the directory are refused. Okta mode requires an allowed client id or a read group. Groups for read-only and read-write access: [identity-providers.md](identity-providers.md).
- **Hardened transport and container.** `Host` and `Origin` allowlists, body and batch limits, a per-caller rate limit; a minimal, non-root image with no shell or package manager, pinned by digest.
- **Sandboxed scripts.** Only audited offline scripts run, with no network, no credentials and a fresh work folder per run.
- **Tamper-evident audit.** Records carry no names, e-mail addresses or IP addresses by default, and a hash chain shows a changed, missing or reordered record.

The full model, with its known limits: [remote-security.md](remote-security.md).

## Where to run it

| Route | Use it for | Guide |
|---|---|---|
| Local install | One person, with VS Code or the Copilot CLI on the same machine; or a Copilot Studio trial through a dev tunnel | [remote-install.md](remote-install.md) |
| Behind your own reverse proxy | A VM or host you manage, with your own TLS certificate | [self-hosting-reverse-proxy.md](self-hosting-reverse-proxy.md) |
| A cloud kit | A team, Copilot Studio in production, or the Gemini, ChatGPT or Grok web app, on Azure Container Apps, AWS ECS Fargate or Google Cloud Run, with one script | [self-hosting-cloud.md](self-hosting-cloud.md) |

Which Copilot client fits which route: [copilot.md](copilot.md). For the other web apps: [Gemini](gemini.md), [ChatGPT](chatgpt.md#chatgpt-on-the-web) and [Grok](grok.md#grok-on-the-web).

## Run it directly

For development, or under your own process manager:

```bash
cd mcp/s1-secops-mcp
npm ci
export S1_CONSOLE_URL=https://<console>.sentinelone.net MCP_AUTH=none
read -rs S1_CONSOLE_API_TOKEN && export S1_CONSOLE_API_TOKEN   # paste the token; it is not shown
node http/index.js --check                  # validate the configuration and exit
npm run start:http                          # http://127.0.0.1:8080/mcp, loopback only
```

Or the image with `serve`, which listens on `0.0.0.0:8080`:

```bash
docker run --rm -p 127.0.0.1:8080:8080 --env-file secrets.env \
  -e MCP_AUTH=bearer sentinelone/secops-mcps:1.7.11 serve
curl -s http://127.0.0.1:8080/healthz
```

Here `secrets.env` holds `S1_CONSOLE_URL`, `S1_CONSOLE_API_TOKEN` and `MCP_BEARER_TOKENS` (a key of at least 32 characters). To build the image yourself, run [`mcp/docker/build.sh`](../../../mcp/docker/build.sh) from a clone. It sets the version and the other build arguments that the Dockerfile needs.

## License and support

The remote edition, its installers and the cloud kits are provided under the license in [LICENSE](../../../LICENSE) (AGPL-3.0), as is and without warranty. Review the code and the configuration against your own security and operational requirements before you run it in production.

## Reference

| Page | What it covers |
|---|---|
| [remote-configuration.md](remote-configuration.md) | Every environment variable, the image and its build arguments, and the endpoints |
| [identity-providers.md](identity-providers.md) | Sign-in with Entra ID or Okta, with read-only and read-write groups |
| [remote-security.md](remote-security.md) | The security layers, the script sandbox, logging, write access and known limits |
| [audit-trail.md](audit-trail.md) | What each audit record holds, how it reaches AI SIEM, queries, and the hash-chain verifier |
| [remote-limits.md](remote-limits.md) | Where Copilot through the remote edition works differently from Claude, and what to do about it |
| [mcp-tools.md](mcp-tools.md#skill-reference-and-script-tools) | The skill reference and script tools and their inputs |
| [upgrading.md](upgrading.md#remote-edition) | Upgrading a local install, a cloud deployment and the Copilot Studio agent |
| [testing.md](testing.md#remote-edition) | Tests, the script allowlist and local HTTPS for development |
