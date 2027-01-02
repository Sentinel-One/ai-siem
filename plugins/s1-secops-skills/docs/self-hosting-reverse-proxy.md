# Remote edition: self-host behind a reverse proxy

Run the remote (HTTP) edition of s1-secops-mcp in your own environment, with your own reverse proxy in front of it for TLS. Use this on a VM in your data centre or any host you run yourself. To deploy to a managed service instead, where the cloud provides TLS, use a [cloud kit](self-hosting-cloud.md).

```text
Copilot client --HTTPS--> reverse proxy (your certificate) --HTTP--> server container :8080
```

The proxy ends TLS and is the only part other machines can reach. The server answers plain HTTP on a private interface or container network, and still checks every caller.

The server here is the Streamable HTTP server: the image built from [`mcp/docker/Dockerfile`](../../../mcp/docker/Dockerfile), started with the `serve` command. Without `serve` the image runs the stdio server, which has no network listener, so it cannot sit behind a proxy.

## Which clients can reach it

| Client | Where its calls come from | What the URL needs |
|---|---|---|
| Copilot Studio | Microsoft's cloud | Reachable from the internet. [Power Platform virtual network support](https://learn.microsoft.com/power-platform/admin/vnet-support-overview) lets custom connectors reach private endpoints in production, sandbox and developer environments (not trial); check it with MCP connectors in your environment before you rely on it |
| VS Code and Copilot CLI | The user's machine | Reachable from that machine, so a private address over VPN works |

## Before you start

- A host with Docker, and a copy of this repository. For Option A, also python3 (macOS and Linux) or PowerShell (Windows), which the installer needs.
- A DNS name for the server, for example `mcp.example.com`.
- A TLS certificate for that name from a public CA, with the full chain. Power Platform, which runs Copilot Studio, does not accept a private root CA ([virtual network FAQ](https://learn.microsoft.com/power-platform/admin/vnet-support-overview#frequently-asked-questions)). VS Code and the Copilot CLI accept a private CA when the machine trusts it.
- A SentinelOne console API token for a service user. Give it a read-only role and only the accounts or sites the agent should see (see [remote-security.md](remote-security.md)).

## Option A: the proxy on the same host, with the installer

The [local installer](remote-install.md) builds the image, keeps the credentials in a user-only file and publishes the server on `127.0.0.1` only. Give it the public URL:

```bash
mcp/remote/install/install.sh --public-url https://mcp.example.com
```

On Windows: `mcp\remote\install\install.ps1 -PublicUrl https://mcp.example.com`.

With a public URL, the installer sets the server settings below for you: the public URL, `MCP_TRUST_PROXY=true`, the Host allowlist and an access key. The key is the value of `MCP_BEARER_TOKENS` in `secrets.env` in the installer's config folder: `~/.config/s1-secops-mcp-http` on macOS and Linux (under `$XDG_CONFIG_HOME` when that is set), `%LOCALAPPDATA%\s1-secops-mcp-http` on Windows. Point the proxy at `http://127.0.0.1:8080` (or the `--port` you chose). The server listens on the host's loopback only, so run the proxy on the host itself or in a container with host networking.

The installer also sets up Copilot and the skills on that host. That does no harm on a server, and later `--upgrade` runs keep the public URL.

## Option B: the proxy and the server as containers

Pull the published image, or build it from the repository:

```bash
docker pull sentinelone/secops-mcps:1.7.11
# or
REGISTRY=local IMAGE_NAME=s1-secops-mcp-http TAG=local mcp/docker/build.sh
docker tag local/s1-secops-mcp-http:local s1-secops-mcp-http:local
```

The commands below use the local tag; put the published name in its place if you pulled it, and deploy by digest in production.

Create a secrets file only you can read, for example `/etc/s1-secops-mcp/secrets.env`:

```text
S1_CONSOLE_URL=https://<console>.sentinelone.net
S1_CONSOLE_API_TOKEN=<token>
MCP_BEARER_TOKENS=<key>
```

Create the folder as root and give it to the user who runs Docker, for example `sudo install -d -m 700 -o "$(id -u)" -g "$(id -g)" /etc/s1-secops-mcp`, then create the file with mode 600. Make the key with `openssl rand -hex 32`. For one key per client, list several, comma separated. Then run the server on a private network with no published port:

```bash
docker network create s1mcp
docker run -d --name s1-secops-mcp --restart unless-stopped --network s1mcp \
  --user "$(id -u):$(id -g)" \
  -v /etc/s1-secops-mcp/secrets.env:/run/secrets/s1.env:ro \
  -e S1_SECRETS_FILE=/run/secrets/s1.env -e MCP_AUTH=bearer \
  -e MCP_PUBLIC_URL=https://mcp.example.com -e MCP_TRUST_PROXY=true \
  -e MCP_ALLOWED_HOSTS=mcp.example.com \
  --read-only --tmpfs /tmp:rw,size=256m,mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges \
  s1-secops-mcp-http:local serve
```

`serve` starts the HTTP server. `--user` runs the container as the owner of the secrets file, so it can read the user-only file. It is needed on Linux and harmless elsewhere. Run the proxy on the same `s1mcp` network and point it at `http://s1-secops-mcp:8080`.

Option B uses the installer's container name and image tag. Do not use both options on one host, or give Option B its own names.

## Server settings

| Setting | Value | Why |
|---|---|---|
| `MCP_HOST` | `0.0.0.0` (the image default) | The proxy is outside the container. A server listening on `127.0.0.1` inside a container cannot be reached from outside it |
| `MCP_PUBLIC_URL` | `https://<name>[:port]` | Its host is accepted in the `Host` header, and it builds the OAuth metadata URLs. Anything other than `https://host[:port]` stops the server at start |
| `MCP_ALLOWED_HOSTS` | `<name>`, plus any other name the proxy sends as `Host` | Never leave this and `MCP_PUBLIC_URL` both empty: the server then accepts any `Host` |
| `MCP_TRUST_PROXY` | `true` | When `MCP_PUBLIC_URL` is empty, URLs the server builds take the proxy's scheme and host from `X-Forwarded-Proto` and `X-Forwarded-Host`. With `MCP_AUDIT_CLIENT_IP` on, the audit record's client address is the last `X-Forwarded-For` entry, the one the proxy adds. The installer sets it. Keep the server reachable only through the proxy, or a client that bypasses it chooses the address recorded |
| `MCP_AUTH` | `bearer`, `entra` or `okta` | Keep the server's own authentication on, even when the proxy authenticates too. `none` is refused on any address other than loopback |
| `S1_READ_ONLY` | `true` (the image default) | Write access is a separate step: see [Write access](remote-security.md#write-access). With `false`, set `MCP_WRITE_BEARER_TOKENS` (or `MCP_ENTRA_WRITE_ROLES`, or `MCP_OKTA_WRITE_GROUPS`) for the callers that may write, or `MCP_ALLOW_ALL_CALLERS_WRITE=true`, or the server does not start |

Every setting is in [remote-configuration.md](remote-configuration.md).

## Proxy settings

An nginx configuration that works with the settings above:

```nginx
server {
  listen 443 ssl;
  server_name mcp.example.com;
  ssl_certificate     /etc/nginx/tls/fullchain.pem;
  ssl_certificate_key /etc/nginx/tls/privkey.pem;
  ssl_protocols TLSv1.2 TLSv1.3;

  location / {
    proxy_pass http://127.0.0.1:8080;      # Option B: http://s1-secops-mcp:8080
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-Host $http_host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_read_timeout 300s;
    proxy_send_timeout 300s;
    proxy_buffering off;
    client_max_body_size 1m;
  }
}
```

Whatever proxy you use, it needs to:

- **Pass the `Host` header through**, or set it to a name in `MCP_ALLOWED_HOSTS`. By default nginx sends the upstream address as `Host`. For a container upstream such as `s1-secops-mcp:8080`, the server refuses that with 403 `host not allowed`.
- **Set the `X-Forwarded-*` headers itself**, replacing any the client sent.
- **Pass `Authorization` and `x-api-key` through** unchanged, and add no `Origin` header. The server refuses browser origins that are not in `MCP_ALLOWED_ORIGINS`.
- **Wait at least 300 seconds for a response.** Long PowerQuery calls take minutes, and the nginx default of 60 seconds turns them into 504 errors. The server's own limit is `MCP_REQUEST_TIMEOUT_MS`.
- **Accept request bodies of 1 MiB**, the server's `MCP_MAX_BODY_BYTES`.
- **Not buffer responses.**

Health checks: `GET /healthz` (liveness) and `GET /readyz` (readiness). Neither needs authentication.

## Security

How the server protects your tenant, and its known limits, are in [remote-security.md](remote-security.md). Keep the server read-only until you need write: see [Write access](remote-security.md#write-access).

### Authentication

For a team, use Entra ID or Okta, so that access and the audit trail are per person. That needs Option B: the Option A installer sets up access keys only.

- **Access key (`MCP_AUTH=bearer`).** Clients send the key as `Authorization: Bearer <key>` or in the `x-api-key` header; Copilot Studio uses `x-api-key`. The rate limit (`MCP_RATE_LIMIT_PER_MIN`, 120 a minute) counts per key, so clients that share a key share the limit. Give each client its own key, or rate limit at the proxy.
- **Entra ID (`MCP_AUTH=entra`).** Each caller signs in, and the server validates the token on every request. It does not start unless `MCP_ENTRA_ALLOWED_CLIENT_IDS` or `MCP_ENTRA_REQUIRED_ROLES` is set: required scopes alone are not enough. The app registrations are in [copilot-studio.md](copilot-studio.md#entra-id-app-registrations-oauth-20), and the settings in [remote-configuration.md](remote-configuration.md#caller-authentication). Set `MCP_PUBLIC_URL`: clients find the sign-in details from URLs built from it.
- **Okta (`MCP_AUTH=okta`).** The same, with tokens from an Okta custom authorization server and access by Okta group. Set `MCP_PUBLIC_URL` here too. If people use several chats at once and get `429`, raise `MCP_RATE_LIMIT_PER_MIN`, for example to `600`.

When the proxy signs people in and calls the server with one access key, the server sees the key and not the person, so everyone has the same access and the audit trail records the key. The server does not read the caller from a header the proxy adds. For access and audit per person, use Entra ID or Okta: [identity-providers.md](identity-providers.md).

**Entra ID or Okta with Option B.** In the `docker run` command, replace `-e MCP_AUTH=bearer` with the settings below, and leave `MCP_BEARER_TOKENS` out of the secrets file. Pass these with `-e`: the secrets file accepts only secrets. For Okta:

```text
  -e MCP_AUTH=okta -e MCP_OKTA_ISSUER=https://<okta domain>/oauth2/default \
  -e MCP_OKTA_AUDIENCE=<audience> -e MCP_OKTA_REQUIRED_SCOPES=mcp.access \
  -e MCP_OKTA_ALLOWED_CLIENT_IDS=<client id> \
  -e "MCP_OKTA_READ_GROUPS=SecOps MCP Readers" -e "MCP_OKTA_WRITE_GROUPS=SecOps MCP Writers" \
```

### Audit trail

The server writes an audit record of every MCP message and every refused request to its standard output, which you read with `docker logs s1-secops-mcp`. Docker keeps those lines only as long as the container: `docker rm` removes them, and so does an Option B upgrade. To keep the trail, send it to SentinelOne AI SIEM over HEC as well. [audit-trail.md](audit-trail.md) describes the records and how to check them.

First create a Log Write Key in a site set aside for the audit records, and set that site's retention, as [Setting up AI SIEM](audit-trail.md#setting-up-ai-siem) describes. Do not use that key as `S1_HEC_TOKEN`.

**Option B.** Add the key to the secrets file:

```text
MCP_AUDIT_HEC_TOKEN=<log write key>
```

and add the ingest host of your region to the `docker run` command:

```text
  -e MCP_AUDIT_SIEM=on -e MCP_AUDIT_HEC_URL=https://ingest.<region>.sentinelone.net \
```

With `MCP_AUDIT_SIEM=on` the server does not start when the URL or the key is missing or invalid, so a typo cannot quietly leave the AI SIEM copy off.

**Option A.** Add these three lines to `secrets.env` in the installer's config folder, then run `docker restart s1-secops-mcp`:

```text
MCP_AUDIT_SIEM=on
MCP_AUDIT_HEC_URL=https://ingest.<region>.sentinelone.net
MCP_AUDIT_HEC_TOKEN=<log write key>
```

The installer also writes them for you when they are set in the environment on the first install or with `--reconfigure`, as it does for `VIRUSTOTAL_API_KEY`. `--reconfigure` writes the secrets file again from the environment and your answers, so set them again before it; `--upgrade` keeps them.

**Check it.** The server's start-up lines on stderr say where the trail goes, and the first batch that AI SIEM accepts prints `audit sink: healthy`:

```bash
docker logs s1-secops-mcp 2>&1 >/dev/null | grep -i audit
```

`audit sink: unhealthy (<status>/<code>)` means the key or the URL is wrong. Then run the count query from [Finding records](audit-trail.md#finding-records) in the site of the key: that query, not the `healthy` line, shows that the records arrive.

If you turn on `MCP_AUDIT_CLIENT_IP`, the server takes the client address from the last `X-Forwarded-For` entry. The nginx configuration in [Proxy settings](#proxy-settings) sets that header to the client's address.

## Check it

From a machine that reaches the proxy, with the key in `KEY`:

```bash
curl -s https://mcp.example.com/readyz
```

Expect `{"ready":true}`. This check does not go through the `Host` check, so it passes even when the proxy is set up wrong: the next checks prove the proxy.

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://mcp.example.com/mcp \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Expect `401`: no key.

```bash
curl -s -X POST https://mcp.example.com/mcp -H "Authorization: Bearer $KEY" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | head -c 300
```

Expect a JSON result listing the tools.

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://mcp.example.com/mcp \
  -H 'Host: other.example' -H "Authorization: Bearer $KEY" \
  -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Expect `403`, with a proxy that passes `Host` through as above. If this returns `200` from the server, it accepts any `Host`: set `MCP_PUBLIC_URL` or `MCP_ALLOWED_HOSTS`.

## Connect the clients

- **Copilot Studio:** follow [copilot-studio.md](copilot-studio.md) with `https://mcp.example.com/mcp` as the server URL.
- **Gemini web app:** follow [gemini.md](gemini.md) with `https://mcp.example.com/mcp` as the server URL. It needs Option B with `MCP_AUTH=okta`.
- **ChatGPT on the web:** follow [chatgpt.md](chatgpt.md#chatgpt-on-the-web) with the same URL, on a public address. It needs Option B with `MCP_AUTH=okta`.
- **Grok on the web:** follow [grok.md](grok.md#grok-on-the-web) with the same URL, on a public address. It needs `MCP_AUTH=bearer` and sends the access key in a header.
- **Codex and Grok Build:** follow [chatgpt.md](chatgpt.md#use-a-team-server-instead) or [grok.md](grok.md#use-a-team-server-instead), with Okta sign-in or the access key.
- **VS Code and Copilot CLI:** in `~/.copilot/mcp-config.json` on each user's machine, add a server of type `http` with URL `https://mcp.example.com/mcp` and the header `Authorization: Bearer ${S1_SECOPS_MCP_KEY}`, with the key in that user's `S1_SECOPS_MCP_KEY` environment variable. This is the entry the installer writes for a local server (see [What the installer does](copilot-vscode.md#what-the-installer-does)). VS Code can save a plain-text copy of the key in its own profile folder when it reads this entry. For VS Code, use one of these instead: sign-in with [Okta](identity-providers.md#claude-code-vs-code-github-copilot-cli-gemini-cli-and-aws-quick), or the prompt below.
- **`.vscode/mcp.json`:** VS Code can prompt for the key once and keep it in its secret storage:

  ```json
  {
    "inputs": [
      { "type": "promptString", "id": "s1-secops-key", "description": "s1-secops-mcp access key", "password": true }
    ],
    "servers": {
      "s1-secops": {
        "type": "http",
        "url": "https://mcp.example.com/mcp",
        "headers": { "Authorization": "Bearer ${input:s1-secops-key}" }
      }
    }
  }
  ```

## Upgrade

- **Option A:** `mcp/remote/install/install.sh --upgrade` (`mcp\remote\install\install.ps1 -Upgrade` on Windows) keeps the public URL, the credentials and the mode.
- **Option B:** pull the new tag or update the copy and build again, then `docker rm -f s1-secops-mcp` and run the same `docker run` command again.

See [upgrading.md](upgrading.md#remote-edition) for the Copilot Studio, Gemini and ChatGPT files that change with a release.

## Remove it

Take it down in the reverse order of the setup:

1. **Stop the clients.** Remove the server's URL and key from each client config (`~/.copilot/mcp-config.json`, `.vscode/mcp.json`), and delete or disconnect the Copilot Studio tool or agent that uses it.
2. **Remove the proxy site.** Delete the `server` block for the server's name from the proxy configuration, reload the proxy, and delete its TLS certificate and key if nothing else uses them. Remove the DNS record for the name.
3. **Remove the server.**
   - **Option A:** `mcp/remote/install/install.sh --uninstall` (`mcp\remote\install\install.ps1 -Uninstall` on Windows). It removes the container, the stored credentials, the access key and what the installer set up for Copilot on that host ([remote-install.md](remote-install.md#uninstall)).
   - **Option B:** remove the container, the network and the secrets file:

     ```bash
     docker rm -f s1-secops-mcp
     docker network rm s1mcp
     sudo rm -r /etc/s1-secops-mcp
     ```

4. **Remove the image** if you no longer need it: `docker image rm sentinelone/secops-mcps:<tag>`, or `docker image rm s1-secops-mcp-http:local` for a local build.
5. **Revoke the credentials.** Every access key stops working once the server is gone. Revoke the console API token of the service user in the SentinelOne console, and the AI SIEM Log Write Key if the audit trail used one.

## License and support

The server and this setup are provided under the license in [LICENSE](../../../LICENSE) (AGPL-3.0), as is and without warranty. Review them against your own security and operational requirements before you run them in production. Running the server for people outside your organisation means offering them its source (AGPL-3.0 section 13).

## Not recommended

- **A generic stdio-to-HTTP bridge in front of the stdio server.** The server's caller authentication, `Host` and `Origin` checks, body limit and rate limit do not apply through one.
- **The on-premises data gateway for Copilot Studio.** It is not documented for MCP connectors.
