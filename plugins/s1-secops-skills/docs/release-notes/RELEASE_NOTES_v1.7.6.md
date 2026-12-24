## secops-mcps image 1.7.6

Image **1.7.6** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.7.6, with plugin `s1-secops-skills` 1.4.15. The parser checks now catch an
undefined pattern name before a save, and the AWS deploy kit handles an audit bucket that was just
deleted. The tool list is unchanged.

### Images

| Tag | What it runs |
|---|---|
| `1.7.6` | The local server over stdio, for Claude, GitHub Copilot CLI, VS Code and AWS Quick |
| `1.7.6-http` | The remote edition, with the skills' offline Python scripts |

### Parser checks

- **Undefined pattern names.** A field matcher such as `$timestamp=timestamp$` must name a
  predefined pattern (`digits`, `number`, `alphanumeric`, `identifier`, `quotable`,
  `quotableNoEscape`, `quoteOrSpace`, `quoteOrSpaceNoEscape`, `json`) or one defined under
  `patterns:`. Rule R23 reports any other name, which the platform refuses on save with
  `Unknown pattern "<name>"`. It runs in `sdl_parser_lint`, in the checks before an
  `sdl_put_file` save to `/logParsers/`, and in the skill's `lint_parser.py`.
- Checked against 167 catalog parsers with 775 field matchers: no false findings.

### Remote edition and self-hosting

- **Tool counts.** 82 tools are registered. A caller is never offered `s1_api_download`. A read key,
  and every key on a read-only server, lists 43 tools with no threat-intelligence key, 45 with
  VirusTotal and 47 with VirusTotal and Shodan. With write on, a write key lists 77, 79 or 81.
- **AWS deploy kit.** `down` and `leftovers` skip a write-once audit bucket that S3 still lists for
  a short while after it was deleted.

### Skills (plugin 1.4.15)

- **sdl-log-parser:** `lint_parser.py` runs rule R23, and the syntax reference states that a
  pattern name must be predefined or defined under `patterns:`.
- **detection-lab:** the `dl_select.py plan` examples match the script: the plan prints to standard
  output.
- **mgmt-console-api:** the `build_source_report.py` examples use `--days`.

### Docs

- The security model, architecture, credentials and tool reference pages describe both editions:
  the local server over stdio and the remote edition over authenticated HTTP.

### Security

- **Local image:** the same distroless Node 24 base as 1.7.5. Docker Scout: 0 critical, 0 high,
  0 medium and 7 low. Trivy reports one high in glibc and 21 medium in the base system libraries,
  none with a fixed version yet.
- **Remote image:** Chainguard Python with the Node 24 runtime, both pinned by digest, no shell or
  package manager, non-root. Docker Scout and Trivy find no finding.
- Every image passes the release gate: no fixable HIGH or CRITICAL.

### Upgrade

Install the 1.7.6 image into your client config with the launcher you already have:

```bash
sh ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.7.6   # add --read-write if you use write access
```

Install plugin 1.4.15 (Cowork → Customize → Browse plugins → upload → **Replace**), then quit and
reopen your MCP client. Details: [upgrading.md](../upgrading.md#175-to-176-plugin-1415).
