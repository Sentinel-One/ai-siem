## secops-mcps image 1.7.8

Image **1.7.8** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.7.8, with plugin `s1-secops-skills` 1.4.17. This release tightens the remote
edition: cancelled and interrupted calls clean up after themselves, Entra ID roles can narrow who
may call, and skill scripts, returned content and the audit trail are held to stricter rules. The
tool list is unchanged.

### Cancelled calls clean up

- A client that disconnects cancels its running tool call on the remote edition.
- On `SIGTERM` the server cancels every running call and gives it `MCP_SHUTDOWN_GRACE_MS`
  (default 4000) to clean up before it exits. `detection_prove` ends as `ABORTED` and still
  disables, deletes and reads back its temporary rule, and the client gets that result. A call
  that arrives after the stop begins is refused before it starts.
- Running calls are tracked by a key the server assigns. A cancel that matches more than one
  running call (two clients reusing a request id) is ignored and logged, so it never stops the
  wrong call.

### Remote edition and self-hosting

- **Entra ID roles narrow user tokens.** With both `MCP_ENTRA_REQUIRED_SCOPES` and
  `MCP_ENTRA_REQUIRED_ROLES` set, a user token must carry the roles as well as the scopes. An
  app-only token is accepted on its roles, as before.
- **One caller cannot hold every script slot.** `MCP_SCRIPT_PER_CALLER` (default 1) caps the
  script runs one caller can have running or queued. A queued run leaves the queue when its
  caller cancels or disconnects.
- **Skill scripts read only the skill folders**, the folders that hold a `SKILL.md`, and nothing
  else in the folder that contains them.
- **Returned images and files are checked for secrets.** An image, audio or file blob that a tool
  returns is withheld when it contains a configured secret, alongside the existing redaction of
  text.
- **The audit trail names refused writes.** A write tool called on a read-only server is recorded
  by name with outcome `read_only_refused`. The client sees the same reply as before.
- **Host header checks.** URLs built for the sign-in challenge use the `Host` header only when it
  is a valid host name, and `X-Forwarded-Proto` only when it is `http` or `https`.
- **Installers check the folder they update.** The one-command installers refuse to update a
  folder that is a git copy of another repository.

### Docs

- Uninstall steps for the launcher, VS Code and Copilot, AWS Quick and the reverse proxy setup.
- A guide for moving from the earlier Copilot and AWS Quick packages to this repository
  ([upgrading.md](../upgrading.md#moving-from-the-earlier-copilot-or-aws-quick-packages)).
- The Detection Lab page names the `detection_prove` tool, the Copilot user guide carries the full
  set of Copilot Studio screenshots, and tool counts and kit help text are brought in line with the
  server.
- `MCP_SHUTDOWN_GRACE_MS`, `MCP_SCRIPT_PER_CALLER` and the Entra ID role rule are documented in
  [remote-configuration.md](../remote-configuration.md).

### Security

- Docker Scout, 2026-12-24: 124 packages, 0 critical, 0 high, 0 medium, 0 low. Trivy finds no
  vulnerabilities.
- The image passes the release gate: no fixable HIGH or CRITICAL.

### Upgrade

Install the 1.7.8 image into your client config with the launcher you already have:

```bash
sh ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.7.8   # add --read-write if you use write access
```

For the remote edition, run `sentinelone/secops-mcps:1.7.8 serve`, or run the local installer's
`--upgrade` or the cloud kit's `up` again. If you use Entra ID with both scopes and roles set,
assign the roles to the users who should call first. Install plugin 1.4.17 (Cowork → Customize →
Browse plugins → upload → **Replace**), then quit and reopen your MCP client. Details:
[upgrading.md](../upgrading.md#177-to-178-plugin-1417).
