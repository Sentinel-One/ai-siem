## secops-mcps image 1.7.4

Image **1.7.4** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.7.4, with plugin `s1-secops-skills` 1.4.14. The server checks detection rule
bodies, dashboard panels and parsers when they are saved, whichever assistant wrote them, and
refuses a save that would break with the fix. The detection-lab alert proof is one tool call with
cleanup enforced in code. The skills and the server install into GitHub Copilot, VS Code and AWS
Quick as well as Claude.

### Checks before a save

- **Detection rules.** Creating or updating a custom detection rule lints its PowerQuery bodies
  (scheduled, events and correlation) and checks the payload: `queryLang` must be `"1.0"` or
  `"2.0"`, scheduled and correlation rules need `"2.0"`, and a scheduled rule needs
  `treatAsThreat: "UNDEFINED"` and `networkQuarantine: false`. A problem refuses the request with
  the fix before the API sees it; nothing is rewritten. `skipLint` and `skipRuleChecks` override
  their own check only.
- **Dashboards.** Saving a dashboard lints every panel query and runs the dashboard checks.
  Problems that stop a panel loading or rendering refuse the save and name the tab and panel;
  missing layout, missing limits, site scoping and bucket sizing come back as warnings.
- **Parsers.** Saving a file under `/logParsers/` runs the parser linter, the same 22 rules as
  `sdl-log-parser/scripts/parser_rules.py`. When the server rejects a config file, the error
  gives its reason, line and column.

### New tools

- **`powerquery_lint`:** checks a query without running it.
- **`sdl_parser_lint`:** checks parser text offline.
- **`sdl_dashboard_validate`:** runs the dashboard checks, then replays every panel query in your
  scope and reports rows, time and a verdict per panel, before or after you deploy.
- **`detection_prove`:** the detection-lab alert proof in one call. It creates a temporary
  `DLTEST-` rule, checks the Log Write Key lands events in the scope you named, sends the negative
  twins, holds the quiet period, sends the positives, waits for the UAM alert, and always disables
  and deletes the rule and reads back that it is gone, including when the run is stopped.
- **`powerquery_run` `summary`:** column statistics and a few sample rows instead of every row, so
  large results stay out of the conversation. The full rows still go to `outputFile`.

### Other clients

- **Launcher:** `install --copilot`, `--vscode` and `--quick` (Windows `-Copilot`, `-VSCode`,
  `-Quick`) write the server entry for GitHub Copilot CLI, VS Code and AWS Quick, keep everything
  else in the file, and refuse a file with comments or an entry they did not write.
  `--default-output-dir` shares `~/s1-secops-mcp/output` so `outputFile` works from the container.
- **Skill builds:** the plugin build makes `dist/copilot` (skills, an agent file, and Copilot
  Studio skill ZIPs and instructions) and `dist/quick` (AWS Quick skill ZIPs and the operating
  guide). Every skill is self-contained, so each one uploads on its own, and its text works in any
  MCP client. Install steps:
  [installation.md](../installation.md#other-clients-github-copilot-and-aws-quick).

### Skills (plugin 1.4.14)

- Client-neutral wording in every skill.
- The Python tenant clients are documented as a host-only fallback; the MCP tools are the
  supported route.

### Security

- **Base image unchanged:** the same distroless Node 24 build as 1.7.3.
- **Scan result:** Docker Scout, 2026-12-24: 12 packages, 0 critical, 0 high, 0 medium and 7 low
  (older disputed glibc entries with no fix). Trivy finds no fixable HIGH or CRITICAL.

### Upgrade

Install the 1.7.4 image into your client config with the launcher you already have:

```bash
sh ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.7.4   # add --read-write if you use write access
```

Install plugin 1.4.14 from this release, then quit and reopen your MCP client. Details, including
Windows and the other clients: [upgrading.md](../upgrading.md#173-to-174-plugin-1414).
