## secops-mcps image 1.7.11

Image **1.7.11** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.7.11, with plugin `s1-secops-skills` 1.4.19. This release makes ChatGPT on the web
faster and easier to set up, and brings the whole hunt library to apps that run skill scripts on the
server. The tool list is unchanged.

### ChatGPT on the web

- **More calls before the rate limit.** The remote edition supports MCP version 2026-07-28, which ChatGPT
  asks for first, so each tool call is one message. Clients on earlier versions work as before.
- **One file to upload.** `s1-secops-skills-chatgpt-plugin.zip` adds all ten skills. An admin who
  publishes the skills to a workspace uses `s1-secops-skills-chatgpt-workspace.zip`.
- **Plainer tool description.** The `s1_api_post` description states what the tool does and points to the
  tools that find an endpoint and its fields.

### Hunting

- **The full library on the server.** An app that runs the hunt script on the server gets all 434 hunts.
- **Quick checks for one threat.** Ask whether there is any sign of a threat, and apps that use the
  server's scripts can run the matching hunts too.

### Sign-in

- **A clear answer for people without access.** Someone who signs in with Okta or Entra ID but is in no
  allowed group or role is told that they are signed in, have no access, and should ask the administrator.

### Copilot Studio through a dev tunnel

- **Existing tunnels are corrected.** Run `studio-tunnel` with `up` again, and the tunnel keeps its URL and
  passes the right address to the server.
- **A tunnel from another account** is reported before anything on the server changes.

### Guides

- **ChatGPT and Grok.** Screenshots for each setup step, and how to replace skills and refresh tools
  ([ChatGPT and Codex](../chatgpt.md), [Grok](../grok.md)).
- **Grok Build desktop app.** How to add the server, and why to keep it read-only
  ([steps](../grok.md#grok-build-desktop-app)).
- **Building the image yourself.** One script, `docker/build.sh`, sets everything the image needs.

### Security

- Docker Scout, 2027-01-02: 0 critical, 0 high, 0 medium, 0 low. Trivy finds no vulnerabilities.

To upgrade, see [1.7.10 to 1.7.11](../upgrading.md#1710-to-1711-plugin-1419).
