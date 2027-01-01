# SentinelOne SecOps skills for AWS Quick

s1-secops-skills 1.7.10. Built by `s1-secops-skills-plugin/scripts/build.sh`; do not edit these files by hand.

The complete guide (persona agent, write access, sharing, troubleshooting, upgrades and the remote option) is [AWS Quick](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/aws-quick.md).

| File | What it is |
|---|---|
| `<skill>.zip` | One ZIP per skill, `SKILL.md` at the root. Each is under Quick's 6 MB per-skill limit |
| `soc-analyst-operating-guide.md` | The SOC analyst persona, attached as a reference document |
| `mcp.json` | A local connector entry that runs the launcher with image `sentinelone/secops-mcps:1.7.10` |

Store your credentials once with the launcher's `setup` first: [installation guide](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/installation.md#step-1-install-the-launcher-and-store-credentials), Step 1. The launcher must be at `~/.local/bin/s1-secops-mcp-launch.sh`.

## Install

1. **Skills.** In AWS Quick, open **Skills**, choose **Create**, then **From file**, and upload each ZIP.
2. **MCP server (desktop app).** Open **Customize**, choose the **Connectors** tab, choose **Create**, then **Local connector**, choose **Import**, and enter the path to an `mcp.json`. Either run `s1-secops-mcp-launch.sh install --quick`, which writes one with your home folder filled in and prints its path, or import the `mcp.json` here, which finds the launcher through `$HOME` (macOS and Linux). On Windows, use `install -Quick`.
3. **Persona.** Attach `soc-analyst-operating-guide.md` to your agent as a reference document. It is over the 50,000-character limit for agent instructions.

The server is read-only by default. For write access, run `install --quick --read-write`, or add `"env": {"S1_READ_ONLY": "false"}` to the entry.

The desktop local connector serves only your own machine. Quick's cloud connectors accept only remote MCP servers over HTTPS, so they need the remote edition of s1-secops-mcp.
