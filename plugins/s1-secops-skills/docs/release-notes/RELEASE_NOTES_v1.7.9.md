## secops-mcps image 1.7.9

Image **1.7.9** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.7.9, with plugin `s1-secops-skills` 1.4.18. This release adds Okta sign-in to the
remote edition, lets an identity group decide who may read and who may write, brings the skills to
Google Gemini, and identifies people in the audit trail. The tool list is unchanged.

### Sign-in and access by group

- **Okta.** `MCP_AUTH=okta` validates access tokens from an Okta custom authorization server on
  every request. `MCP_OKTA_READ_GROUPS` and `MCP_OKTA_WRITE_GROUPS` give one group read-only access
  and another read-write.
- **Entra ID.** The cloud kits limit writes to an Entra ID app role with `--entra-write-roles`.
- **Cloud kits.** `--auth okta` and the `--okta-*` options set up Okta on AWS, Azure and Google
  Cloud. An option without its matching `--auth` stops the run.
- **Clear answers for read-only users.** A person who may only read is told that their sign-in is
  the reason and to ask the server's administrator.
- **Client compatibility.** The server agrees a protocol version with clients that propose a newer
  one.

### Gemini

- A package for the Gemini web app, `dist/gemini`, with one ZIP per skill, and guides for
  [setup](../gemini.md) and [daily use](../gemini-user-guide.md).
- Gemini CLI steps in [identity-providers.md](../identity-providers.md) and
  [installation.md](../installation.md).

### Audit trail

- Records hold the caller's Okta or Entra ID user id, also for a person refused at sign-in once the
  token is verified. A request with no token or a forged one identifies nobody.
- Writes sent through `s1_api_post` are labelled by what they do, and deleted workflows are listed
  by id.
- A ready-made dashboard shows who used the server, what they did and what was refused
  ([audit-trail.md](../audit-trail.md)).

### Skills

- `hyperautomation` lays out conditions with False on the left and True on the right, the order the
  console draws them in.
- The threat response template looks up external destination addresses and runs its containment
  steps on the result.
- `sdl-dashboard` includes the MCP audit trail dashboard as an example and a guide to contributing
  dashboards.
- Skill ZIPs for Copilot Studio hold at most 100 files each.

### Guides

- Step-by-step guides with screenshots for Okta sign-in from Claude, Claude Code, VS Code, GitHub
  Copilot CLI, Copilot Studio, AWS Quick, Gemini and Gemini CLI.
- [Validation prompts](../validation-prompts.md) that check reads, writes, access and the audit
  trail in any client.

### Security

- The remote edition answers malformed requests with an error and keeps running, counts every
  request against its caller's rate limit, and accepts signing keys only from the identity
  provider's own host. We recommend the upgrade for every remote server.
- Docker Scout, 2026-12-27: 124 packages, 0 critical, 0 high, 0 medium, 0 low. Trivy finds no
  vulnerabilities.
- The image passes the release gate: no fixable HIGH or CRITICAL.

### Packages in this release

Every package is built from the same skill source, and `SHA256SUMS` lists the checksums.

| File | For |
|---|---|
| `s1-secops-skills-v1.4.18.plugin` | Claude Desktop, Cowork and Claude Code |
| `s1-secops-skills-copilot-v1.4.18.zip` | VS Code, GitHub Copilot CLI and Microsoft Copilot Studio |
| `s1-secops-skills-quick-v1.4.18.zip` | AWS Quick |
| `s1-secops-skills-gemini-v1.4.18.zip` | Gemini web app |

Gemini CLI installs the skills from the repository: see [installation.md](../installation.md#gemini-cli).

### Upgrade

Install the 1.7.9 image into your client config with the launcher you already have:

```bash
sh ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.7.9   # add --read-write if you use write access
```

For the remote edition, run `sentinelone/secops-mcps:1.7.9 serve`, or run the local installer's
`--upgrade` or the cloud kit's `up` again. Install plugin 1.4.18 (Cowork → Customize → Browse
plugins → upload → **Replace**), then quit and reopen your MCP client. Details:
[upgrading.md](../upgrading.md#178-to-179-plugin-1418).
