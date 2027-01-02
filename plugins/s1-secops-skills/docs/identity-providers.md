# Sign-in with Entra ID or Okta groups

The remote edition can check each caller's own Microsoft Entra ID or Okta sign-in. You choose one group that may read and one that may also make changes, and manage people in your directory as usual. Every audit record then carries the id of the person who made the call.

This applies to the remote (HTTP) edition only. The local edition serves the one user who starts it.

| | Entra ID | Okta |
|---|---|---|
| Setting | `MCP_AUTH=entra` | `MCP_AUTH=okta` |
| How a group gives access | You assign the group to an app role, and the token carries the role | The token carries the group names |
| Who may call | `MCP_ENTRA_REQUIRED_ROLES` | `MCP_OKTA_READ_GROUPS`. Members of `MCP_OKTA_WRITE_GROUPS` may then call too |
| Who may make changes | `MCP_ENTRA_WRITE_ROLES` | `MCP_OKTA_WRITE_GROUPS` |
| Licence | Assigning groups to an app needs Entra ID P1 or P2 | Production use of a custom authorization server needs Okta API Access Management |

Write also has to be on for the server (`S1_READ_ONLY=false`), and the console token's role is still the outer limit: see [Write access](remote-security.md#write-access). A caller who may only read does not see the write tools, and a write call from them is refused.

A change of group reaches the server with the caller's next access token, not at once. Keep access tokens short-lived if you need removals to take effect quickly.

## Entra ID

First make the two app registrations in [copilot-studio.md](copilot-studio.md#entra-id-app-registrations-oauth-20). Then, on the **server API** registration:

1. Open **App roles** and create two roles for **Users/Groups**: `MCP.Read` and `MCP.Write`.
2. Open **Enterprise applications**, choose the same app, then **Users and groups**.
3. Assign the read-only group to `MCP.Read`.
4. Assign the read-write group to `MCP.Read` and to `MCP.Write`. It needs both, because every caller must hold each required role.

Then set, next to the tenant, audience, scope and client id settings:

```bash
MCP_ENTRA_REQUIRED_ROLES=MCP.Read
MCP_ENTRA_WRITE_ROLES=MCP.Write
```

The server stays read-only. When the read-only sign-in works, turn write on for the write group: see [Write access](remote-security.md#write-access).

In the cloud kits these are `--auth entra` with `--entra-roles MCP.Read --entra-write-roles MCP.Write`. Turn write on with `--read-only false` (AWS and Azure) or `--read-write` (Google Cloud).

Members of a group nested inside an assigned group do not get the role, so assign the group that holds the people. An app that signs in as itself does not get a role through a group: assign the role to the app.

## Okta

The server accepts access tokens from an Okta **custom authorization server**. Its issuer looks like `https://<okta domain>/oauth2/<id>`; the one Okta creates for you is `https://<okta domain>/oauth2/default`. Tokens from the issuer without `/oauth2/<id>` are for Okta's own APIs and are refused.

In the Okta admin console:

1. **Directory > Groups:** create a read-only group and a read-write group, for example `SecOps MCP Readers` and `SecOps MCP Writers`, and add people.
2. **Applications > Applications:** choose **Create App Integration** and create one for the client, for example Copilot Studio: **OIDC - OpenID Connect**, **Web Application**, with the authorization code and refresh token grants. Assign both groups to it. Copy its client id.
3. **Security > API:** open the authorization server. Note its **Issuer** and **Audience**.
4. **Scopes:** add `mcp.access`.
5. **Claims:** add a claim named `groups`, with token type **Access Token** and **Always**, value type **Groups**, with a filter that matches only these groups, for example **Starts with** `SecOps MCP`. Keep the filter narrow: Okta refuses to issue a token when more than 100 groups match.
6. **Access Policies:** without a policy that covers the app, Okta issues no token. If there is none, choose **Add Policy**, assign it to this app, and add a rule that allows the authorization code grant and the scopes `openid`, `email`, `mcp.access` and `offline_access`. ChatGPT asks for `email`, and Okta refuses the sign-in when the rule leaves it out. The rule also sets how long an access token lasts.

Then set:

```bash
MCP_AUTH=okta
MCP_OKTA_ISSUER=https://<okta domain>/oauth2/default
MCP_OKTA_AUDIENCE=<the audience from step 3>
MCP_OKTA_REQUIRED_SCOPES=mcp.access
MCP_OKTA_ALLOWED_CLIENT_IDS=<client id from step 2>
MCP_OKTA_READ_GROUPS=SecOps MCP Readers
MCP_OKTA_WRITE_GROUPS=SecOps MCP Writers
```

The server stays read-only. When the read-only sign-in works, turn write on for the write group: see [Write access](remote-security.md#write-access).

In the cloud kits use `--auth okta` with `--okta-issuer`, `--okta-audience`, `--okta-client-ids`, `--okta-read-groups` and `--okta-write-groups`. Turn write on with `--read-only false` (AWS and Azure) or `--read-write` (Google Cloud).

In a client that asks for OAuth details, such as Copilot Studio with **OAuth 2.0 (Manual)**:

| Field | Value |
|---|---|
| Client ID and secret | From the app integration |
| Authorization URL | `https://<okta domain>/oauth2/default/v1/authorize` |
| Token URL and refresh URL | `https://<okta domain>/oauth2/default/v1/token` |
| Scopes | `openid mcp.access offline_access` |

Add the callback URL the client shows to the app integration's sign-in redirect URIs.

### Gemini web app

The Gemini web app signs in with a client secret, so create a **Web Application** integration for it as in step 2. Assign both groups to it, include it in the access policy, and add its client id to `MCP_OKTA_ALLOWED_CLIENT_IDS`.

1. In Gemini, open **Customize** > **Connectors** and choose **+ Custom**. Enter the server URL, `https://<your server>/mcp`.
2. Open **Show more** and choose **Copy redirect URI**. Add that exact URL to the app integration's sign-in redirect URIs. Each connector has its own redirect URL, so register one for each connector you add.
3. Enter the client ID and client secret from the app integration, save the connector and sign in.

The skills and the rest of the setup are in [gemini.md](gemini.md).

### ChatGPT on the web

ChatGPT signs in from its own cloud, so the server needs an HTTPS address on the internet. Create a **Web Application** integration for it as in step 2. Assign both groups to it, include it in the access policy, and add its client id to `MCP_OKTA_ALLOWED_CLIENT_IDS`.

Add ChatGPT's redirect address to the integration's sign-in redirect URIs. It starts with `https://chatgpt.com/`. If Okta refuses the address, copy the `redirect_uri` value from the address of the Okta error page (`%3A` is `:` and `%2F` is `/`), add it, and sign in again.

The steps in ChatGPT are in [chatgpt.md](chatgpt.md#step-3-connect-the-server).

Grok on the web has no field for a client ID, so it connects with an access key and not with Okta: see [grok.md](grok.md#grok-on-the-web). Grok Build, in a terminal, signs in with Okta.

### Claude and Claude Desktop

A connector on your Claude account works on claude.ai and in Claude Desktop. Claude connects to the server from the cloud, so the server needs an HTTPS address on the internet. In a Team or Enterprise organisation, an owner adds the connector.

Use a **Web Application** integration, as for Gemini, and add `https://claude.ai/api/mcp/auth_callback` to its sign-in redirect URIs.

1. In Claude, open [claude.ai/customize/connectors](https://claude.ai/customize/connectors). The page is titled **Plugins**. Choose **Add**, then **Add custom connector**.
2. In **Server URL**, enter `https://<your server>/mcp`. Read the notice about unverified connectors, then choose **Continue**.
3. On the second page, check these fields, then choose **Add**:

   | Field | Value |
   |---|---|
   | Name | Filled in by the server. You can keep it |
   | Sign-in method | **OAuth**, marked **Detected** |
   | OAuth client | **Your own OAuth client**. The default, **Claude's OAuth client (CIMD)**, does not work with this Okta setup |
   | Client ID and Client secret | From the app integration |

   ![Claude's Add custom connector form with OAuth detected and Your own OAuth client selected](images/claude/01-connector-form.png)

4. Connect, and sign in with Okta.
5. Open the connector's **Permissions** and choose which tools need your approval. In Auto mode, Claude can use a tool set to **Needs approval** without asking. Choose **Always ask** for a tool that must always wait for you.

   ![The connected SentinelOne SecOps connector in Claude, with its tool permissions](images/claude/02-connected.png)

6. Start a new chat and ask a question that only reads, for example *"Count process creation events by endpoint for the last 24 hours, top 5. Show the query."*

   ![Claude answers with the PowerQuery it ran and a table of endpoints](images/claude/03-answer.png)

You cannot edit a saved connector. To change the OAuth client or its secret, remove the connector and add it again. If Okta answers `Invalid value for 'client_id' parameter`, the connector was saved with Claude's own OAuth client.

To add the ten skills to Claude, or to run the server on your own computer instead, see [installation.md](installation.md).

### Claude Code, VS Code, GitHub Copilot CLI, Gemini CLI and AWS Quick

These clients sign in without a client secret. Create a second app integration for them: **OIDC - OpenID Connect**, **Native Application**, with the authorization code and refresh token grants and PKCE. Assign both groups to it, include it in the access policy, and add its client id to `MCP_OKTA_ALLOWED_CLIENT_IDS`.

After sign-in the browser returns to an address on the user's computer or, for AWS Quick, to Quick. Okta compares the whole address, including the port, so add each one to the app's sign-in redirect URIs exactly as shown:

| Client | Redirect URI | Where the client id goes |
|---|---|---|
| Claude Code | `http://localhost:8798/callback` | `--client-id` and `--callback-port 8798` |
| VS Code | `http://127.0.0.1:33418/` | `oauth.clientId` in `mcp.json` |
| GitHub Copilot CLI | `http://127.0.0.1:<port>/`, a different port for each user | `oauthClientId` in `mcp-config.json` |
| Gemini CLI | `http://localhost:7777/oauth/callback` | `oauth.clientId` and `oauth.redirectUri` in `settings.json` |
| AWS Quick cloud connector | `https://quick.aws.com/sn/oauthcallback` | **Client ID**, with **Public OAuth client** ticked. Steps: [aws-quick.md](aws-quick.md#cloud-connector-with-okta) |

**Claude Code.** Run this, then sign in from `/mcp`:

```bash
claude mcp add --transport http --client-id <client id> --callback-port 8798 s1-secops https://<your server>/mcp
```

**VS Code.** Put this in `.vscode/mcp.json`:

```json
{
  "servers": {
    "s1-secops": {
      "type": "http",
      "url": "https://<your server>/mcp",
      "oauth": { "clientId": "<client id>" }
    }
  }
}
```

Sign in before you use the server in chat:

1. Run **MCP: List Servers** from the Command Palette. If the list is titled *Select an MCP Server for this session*, choose **Show locally configured servers...** first.
2. Choose **s1-secops**, then **Start Server**.

   ![The actions for the s1-secops server, with Start Server selected](images/vscode/05-start-server.png)

3. VS Code asks to authenticate. Choose **Allow**, then **Open**, and sign in with Okta in the browser.

   ![VS Code asks to authenticate to SentinelOne SecOps MCP](images/vscode/06-allow-sign-in.png)

4. Run **MCP: List Servers** again. The server shows as **Running**.

   ![The s1-secops server is running](images/vscode/07-running.png)

The first tool call in chat can show **MCP authentication required**. Choose **Authenticate**, then pick your account in the list that opens at the top of the window.

If chat reaches the server before you sign in, VS Code sends its own client id and Okta answers `Invalid value for 'client_id' parameter`. If Okta refuses the redirect URI, another VS Code sign-in is using port 33418: finish or close it and try again.

**GitHub Copilot CLI.** Add this under `mcpServers` in `~/.copilot/mcp-config.json`, then run `/mcp auth s1-secops`:

```json
"s1-secops": {
  "type": "http",
  "url": "https://<your server>/mcp",
  "oauthClientId": "<client id>",
  "tools": ["*"],
  "timeout": 330000
}
```

Copilot CLI picks a port at the first sign-in and keeps it. Okta refuses that first attempt. Copy the `redirect_uri` from the address Copilot shows, add it to the app, and run the command again. In the address, `%3A` is `:` and `%2F` is `/`, so the example below is `http://127.0.0.1:58970/`.

![Copilot CLI waits for the sign-in and shows the address](images/copilot-cli/01-sign-in.png)

When the browser says that you are signed in, press Enter, then Esc to close the server form. Ask your question in the same session. If a later session says that sign-in is required, run `/mcp auth s1-secops` again.

Copilot asks before it runs a tool. Read the input, then choose **Yes**.

![Copilot CLI asks to use purple_ai_query](images/copilot-cli/02-permission.png)

![Copilot CLI answers with a table and the query it used](images/copilot-cli/03-answer.png)

Each user needs their own redirect URI, so for a larger team one of the other clients is easier to manage.

**Gemini CLI.** Google does not accept personal Google accounts for Gemini CLI. Sign in with a Google account that has a Gemini Code Assist Standard or Enterprise licence, or use a Gemini API key. For hunts and investigations, do not use a `flash-lite` model: in tests it reported the number of events checked as the number of matches. When a hunt query has a minimum, such as `filter n >= 20`, a zero means that no group reached it, not that nothing matched.

1. In your project folder, add this to `.gemini/settings.json`:

   ```json
   {
     "mcpServers": {
       "s1-secops": {
         "httpUrl": "https://<your server>/mcp",
         "oauth": {
           "enabled": true,
           "clientId": "<client id>",
           "redirectUri": "http://localhost:7777/oauth/callback",
           "scopes": ["mcp.access", "offline_access"]
         }
       }
     }
   }
   ```

2. Install the skills. The ten skill folders are in [ai-siem `plugins/s1-secops-skills/skills/`](https://github.com/Sentinel-One/ai-siem/tree/main/plugins/s1-secops-skills/skills). Download the repository, then run this once for each folder. `--consent` skips the confirmation question:

   ```bash
   gemini skills install <path to the skill folder> --consent
   ```

3. Start `gemini` in the project folder. When it asks *Do you trust the files in this folder?*, choose **Trust folder**. Gemini CLI does not load the MCP server in a folder you have not trusted. It restarts after your answer, and the status line then shows **1 MCP server** and **10 skills**.
4. Run `/mcp auth s1-secops`. When it asks *Do you want to continue?*, choose **Yes**, then sign in with Okta in the browser.

   ![Gemini CLI asks to continue before it opens the Okta sign-in page](images/gemini-cli/01-sign-in.png)

5. Run `/mcp list` to see the server's tools, and `/skills list` to see the skills.

   ![The s1-secops server and its tools in Gemini CLI](images/gemini-cli/02-tools.png)

Good to know:

- Group names must match exactly, including capitals. Settings separate names with commas: a name that contains a comma is read as two groups, so do not use such a group. The server lists the groups it uses when it starts.
- Set `MCP_OKTA_READ_GROUPS` to limit who may call. With only `MCP_OKTA_WRITE_GROUPS` set, anyone who can get a token for an allowed app can read.
- A member of the write group does not also need the read group.
- A token with no user behind it (client credentials) carries no groups. It is refused when `MCP_OKTA_READ_GROUPS` is set, and cannot write when `MCP_OKTA_WRITE_GROUPS` is set.

### Codex and Grok Build

Both sign in without a client secret. Use the same **Native Application** integration as the clients above, or create one in the same way, and add each redirect address exactly:

| Client | Redirect URI | Where the client id goes |
|---|---|---|
| Codex (CLI, desktop app, IDE extension) | `http://127.0.0.1:8799/callback/<id>` | `client_id` and `callback_port = 8799` in `config.toml` |
| Grok Build | `http://127.0.0.1:8800/callback` | `clientId` and `callbackPort = 8800` in `config.toml` |

**Codex.** Put this in `~/.codex/config.toml`:

```toml
[mcp_servers.s1-secops]
url = "https://<your server>/mcp"

[mcp_servers.s1-secops.oauth]
client_id = "<client id>"
callback_port = 8799
```

Codex makes `<id>` from the server's address, so it is the same for everyone who uses that address. To find it, run `codex mcp login s1-secops --no-browser` and copy the `redirect_uri` value from the address it prints. Register it once, then each user runs `codex mcp login s1-secops`.

**Grok Build.** Put this in `~/.grok/config.toml`, then run `grok mcp login s1-secops`:

```toml
[mcp_servers.s1-secops]
url = "https://<your server>/mcp"
oauth = { clientId = "<client id>", callbackPort = 8800, scopes = ["mcp.access", "offline_access"] }
```

More settings, and sign-in over SSH: [chatgpt.md](chatgpt.md#sign-in-with-okta) and [grok.md](grok.md#sign-in-with-okta).

## Who the audit trail shows

Each record holds the caller's id from the directory: the Entra object id, or the Okta user id. It also holds the calling app's id. Names and e-mail addresses are not recorded. To see who an id belongs to:

- **Entra ID:** search for the object id under **Users** in the Entra admin center.
- **Okta:** open `https://<okta admin domain>/admin/user/profile/view/<user id>`, or search the System Log for the id.

A request refused at sign-in, for example because the person is in neither group, is recorded with its outcome and the person's directory id (the Entra object id or the Okta user id). The reply to the client does not carry the id. See [Who was refused](audit-trail.md#who-was-refused).

A person in no allowed group or role gets a `403` that says they are signed in, have no access, and should ask the server administrator. Some clients show their own text instead, for example that the connection has expired. Signing in again does not help: add the person to a group, and the change applies with their next access token.

Fields and privacy options are in [audit-trail.md](audit-trail.md#what-identifies-a-caller).

## Why not leave sign-in to a reverse proxy

A proxy can sign people in and then call the server with one access key. The server then sees only the key: every person has the same access, and the audit trail records the key, not the person. A proxy can add the user's name in a header, but a header is only as trustworthy as the path it came by, and anyone who reaches the server another way can write one. The server therefore does not take the caller from a header. An Entra ID or Okta token is signed by the directory, so the server can check for itself who is calling and what they may do.

A proxy is still useful for TLS and network rules: see [self-hosting-reverse-proxy.md](self-hosting-reverse-proxy.md).
