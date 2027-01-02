# Remote edition: security model

This page covers the remote (HTTP) edition of s1-secops-mcp. For the stdio server, see [read-only.md](read-only.md) and [credentials.md](credentials.md).

The remote edition is provided under the license in [LICENSE](../../../LICENSE) (AGPL-3.0), as is and without warranty. Review the code and the configuration against your own security and operational requirements before you run it in production.

## Who is who

Two identities are involved, and they are never the same.

- **The caller** is the person or agent using Copilot. The server checks the caller on every request, with an Entra ID or Okta access token, or an access key.
- **The SentinelOne identity** is the service user that owns the console API token on the server. Every call reaches the tenant as that service user, whoever the caller is.

So the token's role is the real limit on what any caller can do. Give the service user a read-only role, and scope it to the accounts or sites the agent should see.

## Layers

| Layer | What it does |
|---|---|
| Caller authentication | `MCP_AUTH=entra` validates the token on every request: RS256 signature against the directory's published keys, issuer, tenant, audience, expiry, not-before, required scope or app role (a user token needs the scope, plus the roles when both are set), and the calling client id or app role. The server does not start unless `MCP_ENTRA_ALLOWED_CLIENT_IDS` or `MCP_ENTRA_REQUIRED_ROLES` is set, because a scope alone admits any app in the directory that a user consents to ([details](remote-configuration.md#caller-authentication)). If the identity provider cannot be reached, callers get a 503 and keys already fetched stay in use. `MCP_AUTH=okta` makes the same checks on a token from an Okta custom authorization server: signature, issuer, audience, expiry, required scope, and the calling client id or the caller's groups. `MCP_AUTH=bearer` compares the key in constant time. With no authentication configured, the server refuses to start unless it listens on loopback only |
| Read-only gate | On by default. Every tool is classified as read, write or argument-dependent in one place. While read-only, write tools are not listed, and write calls are refused before any request is sent. With write on, the server refuses to start unless write keys, write roles or write groups name the callers that may write, or `MCP_ALLOW_ALL_CALLERS_WRITE=true` |
| Scope guard | A call that would span every account the token can reach needs an explicit account or site scope |
| PowerQuery lint | Queries with known silent-failure patterns are refused with the fix |
| Metering exclusion | SDL ingest-metering rows are left out of PowerQuery results by default, so counts and samples are not inflated |
| Redaction | Configured secrets are removed from every tool result. Authorization-style values are also masked in errors and logs |
| No server files | Arguments that name a file on the server (`outputFile`, `outputDir`, `inputFile`, `repoDir`, `deploymentsFile`, the `case_files` upload path) are removed from the published schemas and refused. The image has no writable output folder. `s1_api_download`, which only saves to the server's disk, is not offered |
| Transport | Request body limit (1 MiB by default); an oversized upload is answered `413` and the connection closed. A cap on requests worked on at once (`MCP_MAX_CONCURRENT_REQUESTS`), and an optional cap on open connections (`MCP_MAX_CONNECTIONS`); limit connections per client at the proxy or ingress. Cancellation is per caller: a caller can cancel only its own calls. A per-caller rate limit that counts every message in a batch; batches hold at most 10 messages. `Host` checked against an allowlist (the public URL's host, plus the loopback names on a loopback listener). `Origin` checked (browser origins must be allowlisted), and CORS only for allowlisted origins. `no-store` and `nosniff` headers |
| Skill script sandbox | Only the 46 audited offline scripts run, each in a fresh work folder with no network, no credentials, and time, size and memory limits. See below |
| Server details | The `sentinelone://credentials-status` resource is not offered to remote callers, and `/readyz` reports only whether the server is ready |
| Container | Chainguard Python 3.15 base with the Node 24 runtime, both pinned by digest (deploy your own image by digest too), no shell or package manager, non-root user 65532. The local installers also run it with a read-only root filesystem, all capabilities dropped, `no-new-privileges` and at most 512 processes, with a 256 MB in-memory `/tmp` for skill script runs |
| Audit trail | One OCSF record per MCP message, refused request, start and stop, on standard output and by default in AI SIEM over HEC. No names, e-mail addresses or IP addresses by default (callers appear as pseudonymous ids), and hash-chained so that a changed, missing or reordered record shows up. Optional write-once copy in the cloud's storage. See [audit-trail.md](audit-trail.md) |
| Secrets at rest | Azure: Key Vault, read by a managed identity. AWS: Secrets Manager, read by the task execution role, which can read only the kit's own secrets. Google Cloud: Secret Manager, read by the runtime service account, which can read only the deployment's own secrets, pinned to exact versions. Local: a user-only file mounted read-only, never in the image or in `docker inspect` |

## Skill script sandbox

`skill_script_run` (see [mcp-tools.md](mcp-tools.md#skill-reference-and-script-tools)) runs Python scripts that ship with the skills. The caller chooses the script, its arguments and its input files, and nothing else.

**Which scripts.** [`mcp/s1-secops-mcp/scripts/audit_scripts.py`](../../../mcp/s1-secops-mcp/scripts/audit_scripts.py) reads every skill script's imports and calls, and allows a script only when it has a command-line entry point and no network, native-code, dynamic-import, document-library or third-party use. The resulting list, [`mcp/s1-secops-mcp/script-allowlist.json`](../../../mcp/s1-secops-mcp/script-allowlist.json), is part of the image, and a test fails when it drifts from the skills. Scripts that call the tenant are left out; the MCP tools do that work with the server's guardrails. The threat-hunter scripts that run a sibling script are allowed, and that child runs in the same sandbox.

**How each run is contained:**

| Control | Effect |
|---|---|
| Work folder | A new folder under `/tmp` for every run. Input files are written there, the script runs there, changed and new files are returned, and the folder is deleted afterwards |
| Environment | The script gets a minimal environment: no console URL, token, threat-intelligence keys or access keys |
| Process | A separate Python process in isolated mode (`-I`), killed with its process group on timeout. At most `MCP_SCRIPT_CONCURRENCY` runs at once |
| Runtime hooks | Python audit hooks ([`sandbox_boot.py`](../../../mcp/s1-secops-mcp/python/sandbox_boot.py)) refuse sockets and name lookups, starting any program other than an allowlisted script, loading native libraries outside the Python installation, calling native functions directly, writing outside the work folder, and reading outside the work folder, the skill folders and the Python installation |
| Limits | CPU time (the run's time limit, 60 seconds by default and at most 300), 64 MB per file written, and 2 GB of address space on Linux. At most 100 arguments, 20 input files, 20 returned files and 8 MiB of returned output |
| Tenant | Scripts cannot reach the tenant, so the read-only gate is not involved. The tool is listed in read-only mode |

The scripts are vetted code from the skills, so the hooks are a second line of defence against a script being misused through its arguments, not a boundary for untrusted code. The container settings (non-root, read-only root filesystem, no capabilities) are the outer boundary. Set `MCP_SKILL_SCRIPTS=false` to remove the tool.

## Logging

The server keeps two logs.

**The operational log** is on stderr. Each HTTP request writes one JSON line with the request id, method, path, status, duration and the caller as a 12-character hash of the caller id (the Entra object id or Okta user id, or for an access key the `key:` fingerprint the audit trail records). Each JSON-RPC message in it writes one more line with the JSON-RPC method and tool name (each cut to 64 characters), whether it failed, and its duration. Tokens, keys, headers and request bodies are never logged. When write is enabled, each allowed write also logs which tool ran and where it was aimed, never bodies or credentials.

**The audit trail** is on stdout, one OCSF API Activity record per line, and by default also in AI SIEM, sent over HEC with a Log Write Key. It covers every MCP message, every refused request on the MCP path, and each start and stop. Callers appear as opaque ids (Entra object, tenant and app ids, Okta user and app ids, or the access key fingerprint) and tool arguments as names, size and a keyed HMAC fingerprint, so the records hold no names, e-mail addresses, IP addresses, bodies or tool output unless you opt in. Each record carries a sequence number and the SHA-256 of the record before it, which [`mcp/s1-secops-mcp/http/tools/audit-verify.mjs`](../../../mcp/s1-secops-mcp/http/tools/audit-verify.mjs) checks on any copy. The cloud kits can add a write-once copy in the cloud's storage. Details, queries and limits: [audit-trail.md](audit-trail.md).

## Write access

Write access is an operator decision. To allow it:

1. Set `S1_READ_ONLY=false`. With the local installers that is the optional second step (`Enable-Write-*`, `--enable-write` or `-EnableWrite`); with the cloud kits, `--read-only false` (AWS, Azure) or `--read-write` (Google Cloud).
2. Use a token whose role allows exactly the writes you intend.
3. Decide which callers may write. With an access key, put the keys that may write in `MCP_WRITE_BEARER_TOKENS` and the read-only keys in `MCP_BEARER_TOKENS`. With Entra ID, create an app role for writers (for example `MCP.Write`), assign it to the people and apps that may make changes, and set `MCP_ENTRA_WRITE_ROLES`. With Okta, set `MCP_OKTA_WRITE_GROUPS` to the groups that may make changes. Callers without the role or group stay read-only. Step by step: [identity-providers.md](identity-providers.md). With write on and none of these set, the server refuses to start, so a deployment cannot open write to every caller by accident. When every accepted caller should be able to write, set `MCP_ALLOW_ALL_CALLERS_WRITE=true`: the server then starts with a warning that says so. The cloud kits set it when write is on with an access key, or with Entra ID and no `--entra-write-roles`. The local installers' write mode sets it too, because it serves one user with one key. `MCP_AUTH=none` (loopback only) does not need it.

Write tools then appear in the tool list for callers who may write, and the server's instructions tell the model to confirm with the user before any create, change or delete. A write call from any other caller is refused before any request is sent and recorded in the audit trail as `write_refused`. Copilot Studio and VS Code also ask the user before running tools, depending on their settings.

## Known limits

- **The local access key is in your user environment.** The installer keeps the key out of Copilot's config file by putting it in a per-user environment variable (Windows) or a mode-600 file you source from your shell profile (macOS, Linux). Any process running as your user can read it. Without a public URL the server listens on `127.0.0.1` only, so the key is useful only on this machine. With a public URL (a tunnel or a reverse proxy), the key works from anywhere that reaches it: treat it like a password and rotate it with `--reconfigure`, which also asks for the console token again.
- **Signing keys and identity provider outages.** While the Entra ID or Okta key endpoint cannot be reached, keys already fetched keep working for up to 24 hours after the last good fetch; then tokens are refused with `503` until a fetch succeeds.
- **The rate limit is per replica.** With several replicas, a caller's effective limit is the per-minute value times the replica count.
- **Python audit hooks are not an isolation boundary.** They stop the scripts from reaching the network, credentials or other files by mistake or through crafted arguments. Arbitrary Python code could get around them, which is why only audited scripts run and callers cannot supply code.
- **Script runs share the server's capacity.** At most `MCP_SCRIPT_CONCURRENCY` runs at once for all callers together, and at most `MCP_SCRIPT_PER_CALLER` (default 1) per caller. A run keeps its slot until it ends, reaches its time limit, or its caller disconnects, which stops it. The work folders share `/tmp`: the local installers cap it at 256 MB; on Azure Container Apps it is the container's own disk. Set `MCP_SKILL_SCRIPTS=false` where that matters.
- **The audit chain is per process and unsigned.** It shows a changed, missing or reordered record within one replica's records, but not who wrote them, and not records cut from the end of a crashed instance or from the start of a copy. Anyone who can write into the audit site could add a made-up instance with a valid chain, so mint the audit Log Write Key in a site of its own and never reuse it as `S1_HEC_TOKEN`: with write enabled, the `hec_ingest` tool posts whatever a caller gives it with that key. The server warns at start when the two keys are the same.
- **The audit trail fails open by default.** While AI SIEM cannot be reached, calls go ahead and records wait in a bounded queue; what does not fit goes to stdout only, and a `sink_gap` record names it once the queue drains. A gap still open when the server shuts down is named after the `stop` record, or not at all if the queue does not drain in time; those records are on stdout. `MCP_AUDIT_FAIL_MODE=closed-write` or `closed-all` refuses calls instead.
- **AI SIEM keeps audit records for the site's retention.** That is 14 days unless the site that owns the Log Write Key has a Data Retention Add-on. Records are stored read-only and leave when retention ends; records sent while testing stay that long too.
- **Base image findings.** Scanners can report findings in base image packages before their maintainers publish a fix. The bases are pinned by digest: rebuild on the latest digests when fixes are published.

## Reporting

Report security issues privately to the maintainers rather than in a public issue.
