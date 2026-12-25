## secops-mcps image 1.7.7

Image **1.7.7** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.7.7, with plugin `s1-secops-skills` 1.4.16. One image now serves both editions,
both editions list the same tools, and the remote edition refuses to start when write would be
open to every caller by accident.

### One image

| Tag | How to run it |
|---|---|
| `1.7.7` | No command (or `s1-secops-mcp`): the local server over stdio, for Claude, GitHub Copilot CLI, VS Code and AWS Quick |
| `1.7.7` | `serve`: the remote edition over MCP Streamable HTTP, for Copilot Studio, VS Code and teams |

- There is no `1.7.7-http` tag. Remote deployments run `sentinelone/secops-mcps:1.7.7 serve`; older
  `X.Y.Z-http` tags stay published.
- Built from `docker/Dockerfile` on Chainguard Python with the Node 24 runtime copied in, both
  pinned by digest: no shell, no package manager, non-root. Python runs the skills' audited
  offline scripts in a sandbox, on stdio and over HTTP alike.
- The local installers, the AWS, Azure and Google Cloud kits and the reverse proxy guide start the
  container with `serve`. The Azure registry repository keeps its name, `s1-secops-mcp-http`.
- `docker/smoke-test.sh <image> --expect-version 1.7.7` tests both modes: 33 stdio checks and 15
  HTTP checks.

### One tool list

- **81 tools** are registered, and both editions list the same ones.
- `s1_api_search_endpoints`, `s1_api_describe_endpoint` and `ha_find_action` answer from the
  bundled Management Console API reference and Hyperautomation action library, with no tenant call
  and no Python.
- `skill_script_run` runs one of 46 audited offline skill scripts in a sandbox with no network and
  no credentials. It needs Python 3.10 or later (the image has it), is not offered on Windows, and
  `MCP_SKILL_SCRIPTS=false` turns it off.
- The stdio server lists 77 tools with no threat-intelligence keys, 79 with VirusTotal and 81 with
  VirusTotal and Shodan (one fewer without Python 3.10 or later).
- The remote edition lists the same tools except `s1_api_download`, with no file-path arguments: a
  write key lists 76, 78 or 80, and a read key 42, 44 or 46.
- The Claude Desktop extension (`.mcpb`) carries the API reference and action library and lists
  80 tools: every tool except `skill_script_run`, whose skill scripts it does not bundle. Its build
  includes the data files the server reads at start and checks the tool list from the packed copy.
- `sdl_dashboard_check` is removed. `sdl_dashboard_validate` with `replay: false` runs the same
  checks with no tenant call.

### Remote edition and self-hosting

- **Write needs named writers.** With write on (`S1_READ_ONLY=false`) and no
  `MCP_WRITE_BEARER_TOKENS` (access keys) or `MCP_ENTRA_WRITE_ROLES` (Entra ID), the server refuses
  to start. `MCP_ALLOW_ALL_CALLERS_WRITE=true` (default `false`) lets it start, with a warning that
  every accepted caller can make changes. `MCP_AUTH=none`, which serves loopback only, is unaffected.
- The cloud kits' write switch and the local installers' write mode give every accepted caller
  write, so they set `MCP_ALLOW_ALL_CALLERS_WRITE=true` when write is on.
- The kits build `docker/Dockerfile` with the build arguments `MCP_DIR`, `SKILLS_DIR`, `PLUGIN_DIR`,
  `DOCKER_DIR` and `IMAGE_VERSION`, and upload only the paths it copies.

### Skills (plugin 1.4.16)

- The Copilot Studio agent instructions point to `sdl_dashboard_validate` with `replay: false` for
  the static dashboard check.

### Docs

- The Docker, remote server, configuration, security, testing and kit pages describe the one image
  and the `serve` command.
- `MCP_ALLOW_ALL_CALLERS_WRITE` is documented, and so is what Entra ID mode requires at start:
  `MCP_ENTRA_ALLOWED_CLIENT_IDS` or `MCP_ENTRA_REQUIRED_ROLES`, because scopes alone admit any app
  in the directory.
- `detection_prove` carries a note to run it only on a test account or site, because it creates a
  temporary custom detection rule and raises real alerts.

### Security

- Docker Scout, 2026-12-24: 124 packages, 0 critical, 0 high, 0 medium, 0 low. Trivy finds no
  vulnerabilities.
- The image passes the release gate: no fixable HIGH or CRITICAL.

### Upgrade

Install the 1.7.7 image into your client config with the launcher you already have:

```bash
sh ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.7.7   # add --read-write if you use write access
```

For the remote edition, run `sentinelone/secops-mcps:1.7.7 serve`, or run the local installer's
`--upgrade` or the cloud kit's `up` again. Install plugin 1.4.16 (Cowork → Customize → Browse
plugins → upload → **Replace**), then quit and reopen your MCP client. Details:
[upgrading.md](../upgrading.md#176-to-177-plugin-1416).
