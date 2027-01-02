# Remote edition: configuration reference

Every setting of the remote (HTTP) edition of s1-secops-mcp is an environment variable. Invalid values stop the server at start, with the variable named in the error. To check a configuration without starting the server, run `node mcp/s1-secops-mcp/http/index.js --check`. Scope settings shared with the local edition, such as `S1_MAX_TENANT_ACCOUNTS`, are in [scope.md](scope.md).

For what the server is and how to run it, see [remote-server.md](remote-server.md).

## SentinelOne credentials

| Variable | Meaning |
|---|---|
| `S1_CONSOLE_URL` | Console URL, `https://<console>.sentinelone.net` (required) |
| `S1_CONSOLE_API_TOKEN` | Console API token (required) |
| `S1_SCOPE` | Default scope for SDL requests: `<accountId>` or `<accountId>:<siteId>` |
| `VIRUSTOTAL_API_KEY`, `SHODAN_API_KEY` | Optional. Each turns on its threat-intelligence tools |
| `S1_HEC_INGEST_URL`, `S1_HEC_TOKEN` | Only for the ingest tools, which are write tools. The audit trail falls back to these when `MCP_AUDIT_HEC_URL` and `MCP_AUDIT_HEC_TOKEN` are unset; give it a separate key (see [Setting up AI SIEM](audit-trail.md#setting-up-ai-siem)) |
| `S1_SECRETS_FILE` | Path to a file of `NAME=value` lines for the variables above, `MCP_BEARER_TOKENS`, `MCP_WRITE_BEARER_TOKENS`, `MCP_AUDIT_HEC_TOKEN`, `MCP_AUDIT_ARGS_KEY`, `MCP_AUDIT_HEC_URL` and `MCP_AUDIT_SIEM`. Any other name in the file stops the server at start. A file other users can write to prints a warning: keep it readable by its owner only. Values already in the environment win. The local installers mount this file read-only |
| `S1_READ_ONLY` | `true` (default) or `false`. With `false`, name the callers that may write (`MCP_WRITE_BEARER_TOKENS`, `MCP_ENTRA_WRITE_ROLES` or `MCP_OKTA_WRITE_GROUPS`) or set `MCP_ALLOW_ALL_CALLERS_WRITE=true`, or the server does not start ([Caller authentication](#caller-authentication)) |

## Server

| Variable | Default | Meaning |
|---|---|---|
| `MCP_HOST` | `127.0.0.1` (`0.0.0.0` in the image) | Listen address |
| `MCP_PORT` | `8080` | Listen port |
| `MCP_PATH` | `/mcp` | MCP endpoint path |
| `MCP_TLS_CERT`, `MCP_TLS_KEY` | empty | PEM files to serve HTTPS directly. Leave empty when a proxy, load balancer or managed ingress terminates TLS |
| `MCP_PUBLIC_URL` | empty | Public base URL, `https://host[:port]` with no path. Its host is accepted in the `Host` header, and it builds the OAuth metadata URLs. Without it, those URLs come from the request. Any other form stops the server at start (plain `http://` only for a loopback host) |
| `MCP_TRUST_PROXY` | `false` | Trust `X-Forwarded-Proto` and `X-Forwarded-Host` when building URLs (the `Host` check always uses the `Host` header), and, with `MCP_AUDIT_CLIENT_IP` on, take the audit record's client address from the last `X-Forwarded-For` entry. Set it only behind a proxy that sets that header: without one, the client chooses the address recorded. The cloud kits set it, and so do the local installers when given a public URL |
| `MCP_ALLOWED_HOSTS` | empty | Host names accepted in the `Host` header, comma separated. The public URL's host is always accepted, and so are `localhost`, `127.0.0.1` and `[::1]` when `MCP_HOST` is loopback. When the list ends up empty, any host is accepted, so set this or `MCP_PUBLIC_URL` on any server another machine can reach. The local installers set `127.0.0.1,localhost`, plus the public URL's host when given one |
| `MCP_MAX_BODY_BYTES` | `1048576` | Largest accepted request body |
| `MCP_RATE_LIMIT_PER_MIN` | `120` | JSON-RPC messages per caller per minute (each message in a batch counts), per replica. `0` for no limit. A client that uses the 2026-07-28 version of the MCP standard, such as ChatGPT, sends one message per tool call. A client on an older version of the standard that starts a new session for each call sends three or four, so set a higher limit if it gets `429`, for example `600`. The cloud kits have no option for it |
| `MCP_REQUEST_TIMEOUT_MS` | `300000` | Longest request, so long PowerQuery runs can finish |
| `MCP_SHUTDOWN_GRACE_MS` | `4000` | On stop (`SIGTERM`), running tool calls are cancelled and get this long to clean up, for example to delete a temporary detection rule, before the server exits. Keep it, plus `MCP_AUDIT_SHUTDOWN_MS` when the audit trail is on, below the platform's shutdown grace period (Cloud Run allows 10 seconds) |
| `MCP_MAX_CONCURRENT_REQUESTS` | `32` | Authenticated requests worked on at once, per replica. Above it a request gets `503` with `Retry-After: 5` |
| `MCP_MAX_CONNECTIONS` | `0` (no cap) | Open connections per replica; further connections are closed at once. It is one cap for all clients, so an unauthenticated client could fill it: limit connections per client at the proxy or ingress, and set this only as a backstop |
| `MCP_ALLOWED_ORIGINS` | empty | Browser origins allowed to call the server (for example the MCP Inspector, `http://localhost:6274`). Requests with any other `Origin` are refused |
| `MCP_TOOLS` | empty | Comma-separated allowlist of tool names |
| `MCP_LIST_WRITE_TOOLS` | `false` | List write tools while read-only (they are refused anyway) |

## Skill scripts

| Variable | Default | Meaning |
|---|---|---|
| `MCP_SKILL_SCRIPTS` | `true` | Offer `skill_script_run` ([details](mcp-tools.md#skill-reference-and-script-tools)). The reference tools (`s1_api_search_endpoints`, `s1_api_describe_endpoint`, `ha_find_action`) need no Python and stay listed. `MCP_TOOLS` can also pick among them |
| `MCP_SCRIPT_CONCURRENCY` | `2` | Script runs at once. Further calls wait in a short queue, then get a "busy" result |
| `MCP_SCRIPT_PER_CALLER` | `1` | Script runs one caller (an access key or a signed-in user) may have running or queued at once, so one caller cannot hold every slot |
| `MCP_SCRIPT_TMPDIR` | the system temp folder (`/tmp`) | Where each run's work folder is made. It must be writable: with a read-only root filesystem, mount a `tmpfs` at `/tmp` (the local installers do) |
| `S1_PYTHON` | `python3` (`/usr/bin/python3` in the image) | Python used to run the scripts. Python 3.10 or later; without it, `skill_script_run` is not listed |
| `S1_SCRIPT_PYTHONPATH` | empty | Extra library folders for the skill scripts, colon separated |
| `S1_SKILLS_DIR` | found from the server's location (`/app` in the image) | Folder that holds the skill folders the scripts come from |

## Image

One image serves both editions. It is built from [`mcp/docker/Dockerfile`](../../../mcp/docker/Dockerfile), and the `serve` command starts the HTTP server:

| Published tag | Local tag the installers build | Contents | Start it with |
|---|---|---|---|
| `sentinelone/secops-mcps:1.7.11` | `s1-secops-mcp-http:local` | The server (stdio and HTTP front ends), the skills and Python, for every offline script except the report builders | `serve`, for example `docker run ... sentinelone/secops-mcps:1.7.11 serve` |

Without a command the image runs the stdio server, which is what the host launcher uses; see [docker.md](docker.md).

Build arguments, for a checkout whose folders are laid out differently:

| Argument | Default | Meaning |
|---|---|---|
| `MCP_DIR` | `s1-secops-mcp` | Folder of the MCP server |
| `SKILLS_DIR` | `.` | Folder that holds the ten skill folders |
| `PLUGIN_DIR` | `.` | Folder of the skills plugin |
| `DOCKER_DIR` | `docker` | Folder of the Docker build files |
| `IMAGE_VERSION` | none | The version the image reports in `versions` and its labels. The cloud kits and `mcp/docker/build.sh` pass it |

## Caller authentication

| Variable | Meaning |
|---|---|
| `MCP_AUTH` | `entra` (default), `okta`, `bearer` or `none`. `none` is accepted only with a loopback `MCP_HOST` |
| `MCP_BEARER_TOKENS` | `bearer`: one or more keys, comma separated, each at least 32 characters |
| `MCP_WRITE_BEARER_TOKENS` | `bearer`: keys that may also make changes when write is on, same rules. They are accepted for reading too. When it is empty and write is on, the server refuses to start unless `MCP_ALLOW_ALL_CALLERS_WRITE=true` |
| `MCP_API_KEY_HEADER` | `bearer`: header that may carry the key instead of `Authorization: Bearer` (default `x-api-key`) |
| `MCP_ENTRA_TENANT_ID` | `entra`: directory id |
| `MCP_ENTRA_AUDIENCE` | `entra`: accepted audiences, comma separated |
| `MCP_ENTRA_REQUIRED_SCOPES` | `entra`: delegated scopes the token must carry, for example `mcp.access` |
| `MCP_ENTRA_REQUIRED_ROLES` | `entra`: app roles the token must carry. An app-only token is accepted on its roles. A user token must carry the scopes, and also these roles when both are set, so roles can narrow which users may call. Set this or the scopes |
| `MCP_ENTRA_WRITE_ROLES` | `entra`: app roles that may make changes when write is on. A caller without one is read-only: write tools are not listed for it and its write calls are refused. When it is empty and write is on, the server refuses to start unless `MCP_ALLOW_ALL_CALLERS_WRITE=true`. Writers still need the required scope or role |
| `MCP_ENTRA_ALLOWED_CLIENT_IDS` | `entra`: only these calling apps (`azp` / `appid`). Set this or `MCP_ENTRA_REQUIRED_ROLES`: the server will not start with neither, because a scope alone admits any app in the directory |
| `MCP_ENTRA_AUTHORITY` | `entra`: default `https://login.microsoftonline.com`; change it for a sovereign cloud |
| `MCP_OKTA_ISSUER` | `okta`: issuer of a custom authorization server, `https://<okta domain>/oauth2/<id>` |
| `MCP_OKTA_AUDIENCE` | `okta`: accepted audiences, comma separated |
| `MCP_OKTA_REQUIRED_SCOPES` | `okta`: scopes the token must carry, for example `mcp.access` |
| `MCP_OKTA_ALLOWED_CLIENT_IDS` | `okta`: only these calling apps (`cid`). Set this or `MCP_OKTA_READ_GROUPS`, or both |
| `MCP_OKTA_READ_GROUPS` | `okta`: groups that may call, comma separated. When set, a caller must be in one of these or in a write group |
| `MCP_OKTA_WRITE_GROUPS` | `okta`: groups that may also make changes when write is on. A caller in none of them is read-only. When it is empty and write is on, the server refuses to start unless `MCP_ALLOW_ALL_CALLERS_WRITE=true` |
| `MCP_OKTA_GROUPS_CLAIM` | `okta`: the token claim that lists the caller's groups (default `groups`) |
| `MCP_ALLOW_ALL_CALLERS_WRITE` | Default `false`. With write on (`S1_READ_ONLY=false`) and no `MCP_WRITE_BEARER_TOKENS` (`bearer`), `MCP_ENTRA_WRITE_ROLES` (`entra`) or `MCP_OKTA_WRITE_GROUPS` (`okta`), the server refuses to start. `true` lets it start anyway, with a warning that every accepted caller can make changes. The local installers' write mode sets it, and so do the cloud kits when write is on with an access key, or with Entra ID and no write roles. `MCP_AUTH=none` (loopback only) does not need it |

With `MCP_AUTH=entra` the server checks two things at start, and refuses to start if either fails:

- The token must prove what it is for: set `MCP_ENTRA_REQUIRED_SCOPES` or `MCP_ENTRA_REQUIRED_ROLES` (or both).
- The calling app must be pinned: set `MCP_ENTRA_ALLOWED_CLIENT_IDS` or `MCP_ENTRA_REQUIRED_ROLES`. Scopes alone are not enough, because any app in the directory that a user consents to can obtain a token with that scope.

So `MCP_ENTRA_REQUIRED_ROLES` on its own satisfies both, and scopes need `MCP_ENTRA_ALLOWED_CLIENT_IDS` alongside them. `MCP_ENTRA_TENANT_ID` (a directory id) and `MCP_ENTRA_AUDIENCE` are always required.

With `MCP_AUTH=okta` the server refuses to start without `MCP_OKTA_ISSUER`, `MCP_OKTA_AUDIENCE` and `MCP_OKTA_REQUIRED_SCOPES`, and without `MCP_OKTA_ALLOWED_CLIENT_IDS` or `MCP_OKTA_READ_GROUPS`.

The Entra ID app registrations are described in [copilot-studio.md](copilot-studio.md#entra-id-app-registrations-oauth-20). Read-only and read-write groups for Entra ID and Okta are in [identity-providers.md](identity-providers.md).

## Audit trail

What the records hold, where they go and how to check them: [audit-trail.md](audit-trail.md). Choices are not case sensitive; true and false also accept `1`, `0`, `yes`, `no`, `on` and `off`.

| Variable | Default | Meaning |
|---|---|---|
| `MCP_AUDIT` | `true` | `false` turns the audit trail off: no records on standard output or in AI SIEM |
| `MCP_AUDIT_SIEM` | `auto` | `auto` sends records to AI SIEM when an ingest URL and a Log Write Key are set. `on` stops the server at start without them (the cloud kits set it). `off` keeps records on standard output only |
| `MCP_AUDIT_HEC_URL` | `S1_HEC_INGEST_URL`, else `S1_UAM_ALERT_INTERFACE_URL` | AI SIEM ingest host, `https://ingest.<region>.sentinelone.net`. Scheme, host and port only: no path, query, user name, password, spaces or trailing dot; plain `http://` only for a loopback host. The value is never echoed in an error. An invalid `MCP_AUDIT_HEC_URL` stops the server; an invalid fallback value only prints a warning and keeps records on standard output, unless `MCP_AUDIT_SIEM=on` |
| `MCP_AUDIT_HEC_TOKEN` | `S1_HEC_TOKEN` | The SDL Log Write Key: at least 16 characters, no spaces. Accepted in `S1_SECRETS_FILE`. An invalid `MCP_AUDIT_HEC_TOKEN` stops the server; an invalid fallback only prints a warning, unless `MCP_AUDIT_SIEM=on`. Use a key of its own, minted in a site of its own. When it equals `S1_HEC_TOKEN` and `S1_READ_ONLY=false`, the server warns at start and records `hec_key_shared=true` |
| `MCP_AUDIT_DATASOURCE_NAME` | `SelfHosted SecOps MCP Audit Logs` | `dataSource.name` of the records in AI SIEM: 1 to 64 letters, digits, spaces, dots, dashes or underscores |
| `MCP_AUDIT_FAIL_MODE` | `open` | `open`, `closed-write` or `closed-all`; see [Fail modes](audit-trail.md#fail-modes). The closed modes need the AI SIEM copy and `MCP_AUDIT=true`, or the server does not start |
| `MCP_AUDIT_DELIVERY` | `async` | `sync` makes each reply wait until AI SIEM acknowledges that request's records (up to `MCP_AUDIT_SYNC_TIMEOUT_MS`); for platforms that throttle CPU between requests |
| `MCP_AUDIT_ARGS` | `summary` | `none`: argument names only. `summary`: names, size, a keyed HMAC fingerprint and, for write calls, the ids of the objects changed. `full`: adds the arguments and error text with secrets masked, which can hold personal data |
| `MCP_AUDIT_ARGS_KEY` | derived from the Log Write Key | Key for the argument fingerprint (and for `MCP_AUDIT_CALLER=hash`), at least 32 characters. Accepted in `S1_SECRETS_FILE`. Without it and without a Log Write Key, no fingerprint is recorded |
| `MCP_AUDIT_CALLER` | `id` | `id` records the Entra object id or Okta user id. `hash` records a keyed HMAC of the object, session and token ids instead; with no key, the server warns and records the ids |
| `MCP_AUDIT_CLIENT_IP` | `off` | `truncate` records the client address cut to /24 (IPv4) or /48 (IPv6); `full` records it whole. With `MCP_TRUST_PROXY=true` the address is the last `X-Forwarded-For` entry, so use that only behind a proxy that sets the header |
| `MCP_AUDIT_CLOUD` | empty | `Azure`, `AWS` or `GCP`, recorded as `cloud.provider`. The cloud kits set it |
| `MCP_AUDIT_FLUSH_MS` | `2000` | 100 to 60000. Longest time a record waits before its batch is sent |
| `MCP_AUDIT_BATCH_MAX` | `100` | 1 to 1000 records per batch. A batch is also cut at 512 KiB |
| `MCP_AUDIT_QUEUE_MAX` | `10000` | 100 to 100000 records waiting for AI SIEM (and at most 16 MiB). Beyond that, records go to standard output only and a `sink_gap` record names them |
| `MCP_AUDIT_CONFIRM_TIMEOUT_MS` | `5000` | 500 to 30000. How long a call waits for its audit record to be acknowledged in a closed fail mode |
| `MCP_AUDIT_SYNC_TIMEOUT_MS` | `1500` | 100 to 10000. How long a reply waits with `MCP_AUDIT_DELIVERY=sync` |
| `MCP_AUDIT_DRAIN_MS` | `3000` | 0 to 60000. At shutdown, how long requests in flight may finish before the `stop` record |
| `MCP_AUDIT_SHUTDOWN_MS` | `5000` | 500 to 60000. At shutdown, how long the server keeps sending queued records. The server exits within 9.5 seconds, or, when this plus the larger of `MCP_AUDIT_DRAIN_MS` and `MCP_SHUTDOWN_GRACE_MS` is more than 9 seconds, within that sum plus half a second; it warns at start when it is, because a platform such as Cloud Run may stop it first |
| `MCP_AUDIT_CHECKPOINT_SEC` | `300` | 0 (off) to 3600. Interval of `checkpoint` records, written only when something was recorded since the last one |
| `MCP_AUDIT_AUTH_FAIL_PER_MIN` | `60` | 1 to 10000. Refusals recorded one by one per minute, for each named caller and for all unnamed ones together; the rest are counted in one `audit_suppressed` record |
| `MCP_AUDIT_RECORD_MAX` | `12288` | 2048 to 65536 bytes per standard output line. The opt-in text fields are shortened to fit |

## Endpoints

| Path | Auth | Purpose |
|---|---|---|
| `POST /mcp` | yes | MCP JSON-RPC (Streamable HTTP, versions of the MCP standard, which are named by date: 2026-07-28, 2025-06-18, 2025-03-26 and 2024-11-05) |
| `GET /healthz` | no | Liveness |
| `GET /readyz` | no | Readiness: `{"ready": <credentials present>}` |
| `GET /.well-known/oauth-protected-resource` | no | OAuth protected resource metadata (RFC 9728), with `MCP_AUTH=entra` or `okta` |
