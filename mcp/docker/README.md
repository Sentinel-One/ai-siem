# Docker image: SentinelOne SecOps MCP

One image, one MCP server: `s1-secops-mcp`, on Chainguard Python with the Node 24 runtime copied in. It runs the server on stdio by default, for MCP clients on the user's machine, and the same server over MCP Streamable HTTP with the `serve` command, for remote clients ([`plugins/s1-secops-skills/docs/remote-server.md`](../../plugins/s1-secops-skills/docs/remote-server.md)). Purple AI questions (`purple_ai_query`), VirusTotal lookups (`ti_vt_lookup`, `ti_vt_relationship`) and Shodan lookups (`ti_shodan_host`, `ti_shodan_dns`) are built-in tools of that server, written in this repo and calling each service with the user's own keys. End users need only Docker: no Node, no Python, no `uv`, no `npm install`. This is the documented install path; see [`plugins/s1-secops-skills/docs/installation.md`](../../plugins/s1-secops-skills/docs/installation.md).

End-user reference: [`plugins/s1-secops-skills/docs/docker.md`](../../plugins/s1-secops-skills/docs/docker.md). This file is for image maintainers. Other MCP servers are never shipped in this image; users add them from their official sources ([`plugins/s1-secops-skills/docs/connect-optional-tools.md`](../../plugins/s1-secops-skills/docs/connect-optional-tools.md)).

## What is in the image

The base is `cgr.dev/chainguard/python`, pinned by digest, with the Node 24 runtime copied in from `gcr.io/distroless/nodejs24-debian13`, also pinned by digest. Python runs the skills' audited offline scripts in a sandbox (`skill_script_run`); Node runs the server.

- **No shell, no package manager, no npm, no init.** A future `RUN npm install ...` or shell-form `RUN` fails at build time. Every `RUN` in the Dockerfile uses the exec form.
- **No registry resolution.** `s1-secops-mcp` declares no runtime dependencies (its one optional dependency, the Windows keychain binding, is unused in a container), so the `COPY`'d source is the install.
- **Checked at build time.** `__image_setup` writes `versions.json` and asserts Node 24 and the server version; `__image_verify` proves crypto, TLS and zlib work, loads every server module and runs one skill script in the sandbox.
- **Runs as `nonroot`** (uid/gid 65532, home `/home/nonroot`). On stdio the server speaks JSON-RPC and writes nothing inside the container. Over HTTP each script run gets a work folder in `/tmp`, so a read-only root filesystem needs a `tmpfs` at `/tmp` (the local installers mount one). Node handles SIGINT and SIGTERM itself, so no init is needed.

Docker Scout, 2027-01-01 (image 1.7.10): 124 packages, 0 critical, 0 high, 0 medium, 0 low. Trivy finds no vulnerabilities. Image size: about 315 MB unpacked. The remote security model is in [remote-security.md](../../plugins/s1-secops-skills/docs/remote-security.md).

[`mcp/docker/vex/secops-mcps.openvex.json`](vex/secops-mcps.openvex.json) holds the VEX statements for earlier 1.5.x images; pass it with `docker scout cves --vex-location mcp/docker/vex` or `trivy image --vex mcp/docker/vex/secops-mcps.openvex.json` when scanning those tags.

## Layout

```text
mcp/docker/
├── Dockerfile                 # Chainguard Python + Node 24 runtime, both pinned by digest, exec-form RUN only
├── container-entry.mjs        # dispatcher (ENTRYPOINT): s1-secops-mcp | serve | versions | notices | help
├── s1-secops-mcp-launch.sh    # host launcher (macOS, Linux, WSL): keychain -> container stdin
├── s1-secops-mcp-launch.ps1   # host launcher (Windows): Credential Manager -> container stdin
├── launcher-test.sh           # hermetic tests for the launcher's install/config (macOS, Linux)
├── launcher-test.ps1          # the same for the Windows launcher (pwsh or Windows PowerShell)
├── build.sh                   # local + push build wrapper; owns PYTHON_IMAGE, NODE_IMAGE and IMAGE_VERSION
├── smoke-test.sh              # image smoke test: 33 stdio checks (T) and 15 HTTP checks (H)
├── Dockerfile.dockerignore    # build-context exclusions; BuildKit reads <Dockerfile>.dockerignore, patterns are repo-root relative
├── vex/                       # OpenVEX statements for earlier images
└── README.md                  # this file
```

Inside the image:

```text
/app/s1-secops-mcp/                    the server (stdio and HTTP front ends), from this repo
/app/<skill>/                          the skills: scripts and the reference data they read
/app/soc-context.md                    default SOC analyst persona
/usr/local/lib/s1-secops/entry.mjs     dispatcher (mcp/docker/container-entry.mjs)
/etc/sentinelone/versions.json         what is actually inside this image
/usr/share/doc/secops-mcps/            LICENSE and THIRD_PARTY_NOTICES.md
```

The dispatcher accepts `s1-secops-mcp` (alias `s1`, the default command), `serve` (alias `http`), `versions`, `notices` (aliases `licenses`, `license`) and `help`. An unknown command exits 64. Retired server names (`purple-mcp`, `virustotal-mcp`, `shodan-mcp` and their aliases) exit 78 with one line telling the user to run the launcher's `install` again, so an MCP client still configured for an old entry logs a clear instruction.

## Two ways to run it

```bash
# stdio: what the host launcher runs for Claude, Copilot CLI, VS Code and AWS Quick
docker run -i --rm -e S1_SECRETS_STDIN=1 sentinelone/secops-mcps:1.7.10

# Streamable HTTP on port 8080: remote clients, behind TLS
docker run --rm -p 127.0.0.1:8080:8080 --env-file secrets.env \
  -e MCP_AUTH=bearer sentinelone/secops-mcps:1.7.10 serve
```

`serve` reads its settings from environment variables ([`plugins/s1-secops-skills/docs/remote-configuration.md`](../../plugins/s1-secops-skills/docs/remote-configuration.md)). The cloud kits and the local installers start the container with `serve`.

## The stdin secrets contract

When `S1_SECRETS_STDIN=1`, the server itself (`mcp/s1-secops-mcp/lib/stdio-transport.js`) reads `NAME=value` lines up to the first empty line before it handles any JSON-RPC. It accepts only `S1_CONSOLE_URL`, `S1_CONSOLE_API_TOKEN`, `S1_HEC_INGEST_URL`, `S1_HEC_TOKEN`, `S1_SCOPE`, `VIRUSTOTAL_API_KEY` (alias `VT_API_KEY`) and `SHODAN_API_KEY`, and drops any other name with a warning that does not echo it. The empty line is mandatory. A stream that starts with JSON-RPC while the preamble is expected is refused with exit 64. The image sets `S1_KEYCHAIN=off`.

The host launchers write exactly this preamble, so secrets never appear on a command line, in the MCP client config, or in `docker inspect`.

## Launcher install targets

`install` copies the launcher to `~/.local/bin` (Windows: `$HOME\bin`), pulls the image, offers credential setup, and registers one stdio entry, `s1-secops-mcp`, that runs the launcher. The entry carries paths and flags only, never a secret. One target per run; the credential, read-only, profile, image and CLAUDE.md options apply to all of them.

| Target | sh flag | ps1 switch | File written | Shape |
|---|---|---|---|---|
| Claude Desktop (default) | none | none | `claude_desktop_config.json` (every location Claude Desktop reads on Windows) | `mcpServers.<name>`: `command`, `args`, `env` |
| Claude Code | `--claude-code` | not available | `claude mcp add-json --scope user`, plus `MCP_TIMEOUT` in `~/.claude/settings.json` | `type: "stdio"` |
| GitHub Copilot CLI | `--copilot` | `-Copilot` | `$COPILOT_HOME/mcp-config.json`, default `~/.copilot/mcp-config.json` | `mcpServers.<name>` with `type: "local"` and `tools: ["*"]` |
| VS Code agent mode | `--vscode` | `-VSCode` | the default profile's `mcp.json` next to the user `settings.json`: `~/Library/Application Support/Code/User/` (macOS), `$XDG_CONFIG_HOME` or `~/.config/Code/User/` (Linux), `%APPDATA%\Code\User\` (Windows) | `servers.<name>` with `type: "stdio"` |
| AWS Quick desktop app | `--quick` | `-Quick` | `~/s1-secops-mcp/aws-quick/mcp.json`, a file of its own that the user imports | `mcpServers.<name>`: `command`, `args`, `env` |

`--config-path FILE` (`-ConfigPath`) replaces the default file for any file-based target, for example a VS Code Insiders or non-default profile `mcp.json`.

How the merge treats an existing file:

- Every other server and every other top-level key (VS Code `inputs`, Claude Desktop preferences) is kept, and the previous file is copied to `<file>.bak-<timestamp>` before the write.
- Claude Desktop always replaces its `s1-secops-mcp` entry and removes older entries that ran this launcher under the retired server names.
- Copilot, VS Code and Quick replace an `s1-secops-mcp` entry only when it runs this launcher (its JSON contains `s1-secops-mcp-launch`, the same marker the Claude Desktop cleanup uses). Any other entry with that name stops the install with `config not changed` and the file is left as it was. They remove nothing else.
- A file that is not plain JSON, including a VS Code `mcp.json` with comments, is refused and left untouched. `config` prints the entry for adding it by hand.

The macOS launcher merges with `osascript` (JavaScript for Automation), so it needs no Python there; Linux and WSL use `python3`. Without either, the launcher prints the entry instead of editing the file.

Client notes:

- **Copilot CLI** picks the server up in a new session. `tools: ["*"]` exposes every tool, which is also the documented default.
- **VS Code** may also list servers from the Copilot CLI file, so installing both targets can show the server twice. Pick one.
- **AWS Quick** has no file it reads on its own. In the desktop app the user chooses **Customize**, **Connectors**, **Create**, **Local connector**, **Import** and enters the printed path. Quick's documentation describes the Import dialog and gives a Kiro `mcp.json` as its example, but does not publish a schema, so the launcher writes the standard `mcpServers` shape that Kiro and Claude Desktop use. Quick allows 30 seconds for a local server to start by default; a cold Docker start can need more, so raise the connector's Timeout to 120 seconds if the first start fails.

There is no uninstall command for any target. To remove the server, delete the `s1-secops-mcp` entry from the client's file (Claude Code: `claude mcp remove --scope user s1-secops-mcp`; Quick: delete the connector in the app).

## Output folder for `outputFile`

Tools that take `outputFile` write on the machine running the server. Inside the container that is the container's own filesystem, which disappears when it exits, so the server refuses every `outputFile` path unless a host folder is shared with it (`S1_IN_CONTAINER=1` turns off the home and temp defaults; see `mcp/s1-secops-mcp/lib/output.js`).

Sharing is off by default and opt-in at install time:

- `--output-dir DIR` (`-OutputDir DIR`) creates `DIR` and writes `S1_OUTPUT_DIR` into the client entry.
- `--default-output-dir` (`-DefaultOutputDir`) does the same with `~/s1-secops-mcp/output` (Windows: `$HOME\s1-secops-mcp\output`). An explicit `--output-dir` wins when both are given.

At start-up the launcher mounts `S1_OUTPUT_DIR` read-write and sets `S1_OUTPUT_DIRS` inside the container. The sh launcher mounts it at the same path, so an `outputFile` path means the same file on both sides. The Windows launcher mounts it at `/output`, because a Windows path cannot exist inside a Linux container, so `outputFile` paths start with `/output/` there. With no `S1_OUTPUT_DIR`, nothing is mounted.

It stays off by default because a mount gives the server, and any tenant content it downloads, write access to a host folder. The user should choose to grant that. The server's own path rules still apply inside the shared folder: no dot paths, no autostart locations, no overwrite without `overwrite: true`, files created 0600.

The container runs as uid 65532. On Docker Desktop for macOS a folder owned by the host user is writable from the container, and files land owned by the host user. With Docker Engine on native Linux the folder must be writable by uid 65532, or writes fail with a permission error.

## Publishing rules

The image is published to `sentinelone/secops-mcps`. Tags are semver only, one tag per release for both modes. There is deliberately no `:latest`, and the repository has immutable tags enabled, so a published tag can never be repointed at different bytes. Images are built and published by the maintainers' release pipeline. Pushes made with `PUSH=true mcp/docker/build.sh` also attach BuildKit provenance and an SBOM to the image index.

## Verify before you run

- **Pull by digest, not just by tag.** Tags are immutable, but a digest is the strongest pin: `docker pull sentinelone/secops-mcps@sha256:<digest>`. Find the digest with `docker buildx imagetools inspect sentinelone/secops-mcps:1.7.10`.
- **Check where it came from.** The image labels record the source repository and commit: `docker inspect --format '{{json .Config.Labels}}' sentinelone/secops-mcps:1.7.10` (see `org.opencontainers.image.source` and `org.opencontainers.image.revision`).
- **Inspect the provenance and SBOM** attached to the index: `docker buildx imagetools inspect sentinelone/secops-mcps:1.7.10 --format '{{ json .Provenance }}'` and `--format '{{ json .SBOM }}'`.
- **Report a problem privately.** See [SECURITY.md](../../SECURITY.md); do not open a public issue for a vulnerability.

## Pins

The two base images and the image version are pinned in `mcp/docker/build.sh`. The release pipeline that publishes the image is maintained outside this repository and keeps its own copy of these pins, so a change to any of them is made in both places.

| What | Source | Current pin |
|---|---|---|
| Image version (`IMAGE_VERSION`) | this repo | `1.7.10` |
| Runtime base (`PYTHON_IMAGE`) | `cgr.dev/chainguard/python` | pinned by index digest; `build.sh` rejects anything that is not `cgr.dev/chainguard/python*@sha256:...` |
| Node runtime (`NODE_IMAGE`) | `gcr.io/distroless/nodejs24-debian13` | pinned by index digest; `build.sh` rejects anything that is not `gcr.io/distroless/nodejs24-*@sha256:...`, and the setup step asserts Node major 24 |
| `s1-secops-mcp` | local `COPY` from this repo | whatever commit you build |

**`s1-secops-mcp` has no pin** because it is not fetched. Its source is in this repo and the Dockerfile `COPY`s it path by path. `S1_MCP_VERSION` in `build.sh` is a **label** for the image, and the setup step fails the build if it differs from the `version` in `package.json`.

The package directory can also contain a git-ignored `data/` tree that holds only untracked local exports. The Dockerfile never names it, and `mcp/docker/Dockerfile.dockerignore` excludes it from the build context as well. Builds use the repo root as context (`mcp/docker/build.sh` passes `.` with `-f mcp/docker/Dockerfile`), so BuildKit reads `mcp/docker/Dockerfile.dockerignore`, whose patterns are relative to the repo root. Smoke test T09 asserts `data/` never reaches the image.

`IMAGE_VERSION` is the version tag the image is published under. It is its own counter, independent of the server version inside: bump it whenever anything that changes the image bytes changes, which is the server source, the skills, the Dockerfile, the dispatcher, the bundled `CLAUDE.md`, or a base image pin.

**Two rules.** It must strictly increase, and a published value is never reused. A client running `--pull=missing` against a tag it already has keeps that build indefinitely, with nothing to signal a change. Deleting a tag from the registry does not make it reusable, because someone already pulled it.

Because the number does not encode what is inside, verify rather than infer:

```bash
docker run --rm sentinelone/secops-mcps:1.7.10 versions
```

`versions.json` records `image_version`, `node`, `python`, the two `base` images, the one entry under `servers`, the `modes` (stdio and `serve`), the `builtin_tools`, and `shell: false`, `npm: false`.

## Build locally

```bash
# Single-arch (matches your machine), tags sentinelone/secops-mcps:<IMAGE_VERSION>
mcp/docker/build.sh
# or plain Docker from the repo root
docker build -f mcp/docker/Dockerfile -t secops-mcps:local .

# Full smoke suite, both modes; exit code is the failure count. T17 checks the
# registry manifest: it skips on a local reference (no slash) and fails on a
# Docker Hub reference that is not pushed yet. Before the push, test a local tag:
#   docker tag sentinelone/secops-mcps:1.7.10 secops-mcps:1.7.10-local
mcp/docker/smoke-test.sh secops-mcps:1.7.10-local --expect-version 1.7.10   # T17 skipped
# After the push, the registry reference runs T17 too; --platform picks one architecture:
mcp/docker/smoke-test.sh sentinelone/secops-mcps:1.7.10 --expect-version 1.7.10 --platform linux/arm64

# Or spot-check by hand:
docker run -i --rm sentinelone/secops-mcps:1.7.10 help      # the server, its modes and built-in tools
docker run -i --rm sentinelone/secops-mcps:1.7.10 versions
docker run --rm sentinelone/secops-mcps:1.7.10 notices      # third-party notices and licenses
```

There is no shell to debug with. Run Node instead:

```bash
docker run --rm --entrypoint /nodejs/bin/node sentinelone/secops-mcps:1.7.10 \
  -e 'console.log(process.version, require("fs").readdirSync("/app/s1-secops-mcp"))'
```

What the smoke suite asserts, by group. The stdio checks (T):

- T02 to T06: `help` describes the server and its built-in tools; an unknown command exits 64; the image has no shell, no npm, npx or corepack, and no package manager or git, and carries Python.
- T07 to T09: `versions.json` carries the expected `image_version`, one server, no shell or npm, Node 24 and Python; no `data/` tree and no removed server ships.
- T10 and T11: runs as non-root, and every shipped file is readable by that user.
- T12 to T14: `tools/list` returns 77 tools with no threat-intel keys and 81 with both keys, and works with `--network none`.
- T15 and T16: CLAUDE.md ships and is served as an MCP resource.
- T18 to T21: the stdin preamble configures the server and never appears in `docker inspect` or on stdout; JSON-RPC first is refused with exit 64; `--transport http` is refused on the stdio entry point; `S1_KEYCHAIN=off` is baked in.
- T22 and T23: removed server names exit 78 with the update instruction; SIGTERM stops the container promptly.
- T30 to T37: `outputFile` advice and acceptance, the read-only default (a write tool and a `| savelookup` query are refused, `S1_READ_ONLY=false` lifts it), notices and the AGPL LICENSE ship, and an `s1_api_post` path with a fragment is refused in read-only mode. See [`plugins/s1-secops-skills/docs/read-only.md`](../../plugins/s1-secops-skills/docs/read-only.md).
- T38 and T39: `skill_script_run` lists the allowlisted scripts and runs one in the sandbox.
- T17: the registry manifest is readable (remote references only).

The HTTP checks (H), with the container started by `serve` and no tenant:

- H01 and H02: `serve` listens on 8080 and labels the expected version; `/healthz` answers without a key.
- H03 to H05: `/mcp` refuses a missing or wrong key with 401; `initialize` reports the expected version.
- H06 to H09: read-only by default; with write on, a read key lists the read tools and a write key lists every tool except `s1_api_download`, and a write call with the read key is refused. The test stores no threat-intelligence key, so it expects 42 and 76. With a VirusTotal key the counts are 44 and 78, and with both VirusTotal and Shodan keys 46 and 80 ([mcp-tools.md](../../plugins/s1-secops-skills/docs/mcp-tools.md#what-the-remote-edition-changes)).
- H10 to H12: `skill_script_run` lists every allowlisted script, one runs in the sandbox, and `s1_api_search_endpoints` answers from the bundled API reference.
- H13 to H15: a body over 1 MiB gets 413; write on with no write keys refuses to start unless `MCP_ALLOW_ALL_CALLERS_WRITE=true`; SIGTERM stops the container within 10 seconds.

## Licenses and attestations

- [`THIRD_PARTY_NOTICES.md`](../../plugins/s1-secops-skills/THIRD_PARTY_NOTICES.md) and the repo `LICENSE` (AGPL-3.0) are copied into the image at `/usr/share/doc/secops-mcps/`. `notices` prints them, including the terms of the VirusTotal and Shodan services the built-in tools call.
- `mcp/docker/build.sh` and the release pipeline build with `--provenance=mode=max --sbom=true`, so a pushed image carries SLSA provenance and an SPDX SBOM attestation on its index. Docker Hub lists the attestation manifests as an extra `unknown/unknown` platform; pulls ignore it. Build arguments appear in the provenance, which is public, so never pass a secret as a `--build-arg`.

```bash
docker buildx imagetools inspect sentinelone/secops-mcps:1.7.10 --format '{{ json .SBOM }}'
docker buildx imagetools inspect sentinelone/secops-mcps:1.7.10 --format '{{ json .Provenance }}'
```

## Push manually

```bash
# Multi-arch (linux/amd64 + linux/arm64) and push to Docker Hub
PUSH=true mcp/docker/build.sh

# Override registry/tag
PUSH=true REGISTRY=docker.io/your-org TAG=dev mcp/docker/build.sh
```

You need `docker login docker.io` first, with a Docker Hub access token that has read/write/delete.

On a slow or unreliable link, push with `skopeo copy --all --retry-times 20` from an OCI archive rather than `docker push`. Docker Hub expires a blob upload session 30 minutes after it starts, so a large layer on a slow connection fails with `broken pipe` just before finishing. Completed blobs are retained, so re-running resumes rather than restarting.

## Move a base image to a newer build

```bash
docker buildx imagetools inspect cgr.dev/chainguard/python:latest            # copy the index digest
docker buildx imagetools inspect gcr.io/distroless/nodejs24-debian13:latest  # copy the index digest
# Edit mcp/docker/build.sh: PYTHON_IMAGE and NODE_IMAGE defaults
# Make the same change in the release pipeline's copy (maintained outside this repository)
# Bump IMAGE_VERSION in mcp/docker/build.sh
mcp/docker/build.sh                                            # verify locally (setup asserts Node 24)
mcp/docker/smoke-test.sh secops-mcps:<version>-local --expect-version <version>
```

The release pipeline builds and publishes the image. A push to this repository does not build one.

There is no `s1-secops-mcp` pin to bump: edit the source in `mcp/s1-secops-mcp/`, bump the `version` in its `package.json`, and set `S1_MCP_VERSION` to match (the build checks the two agree).

<!-- Anchors kept for links in older release notes: the forks they described are gone. -->
<a id="refresh-the-shodan-fork-against-upstream"></a>
<a id="refresh-the-virustotal-fork-against-upstream"></a>

## Why one server?

One server means one client entry, one container per client session, and one codebase to review, patch and scan. The threat-intel tools need only an HTTPS call with the user's key, which Node's built-in `fetch` covers with no dependencies, so carrying third-party MCP servers and their dependency trees in the image would add a large attack surface for little gain. Users who want a provider's full MCP feature set install that provider's own server, at their choice and under the provider's support ([`plugins/s1-secops-skills/docs/connect-optional-tools.md`](../../plugins/s1-secops-skills/docs/connect-optional-tools.md)).
