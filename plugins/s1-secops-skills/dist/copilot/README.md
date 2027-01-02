# SentinelOne SecOps skills for GitHub Copilot

s1-secops-skills 1.7.11. Built by `s1-secops-skills-plugin/scripts/build.sh`; do not edit these files by hand.

| Path | What it is | Used by |
|---|---|---|
| `skills/` | The ten skill folders | Copilot CLI, VS Code |
| `agents/sentinelone-soc.agent.md` | The `sentinelone-soc` custom agent | Copilot CLI, VS Code |
| `studio/skills/<skill>.zip` | One ZIP per skill, `SKILL.md` at the root | Copilot Studio |
| `studio/agent-instructions.md` | The agent instructions (under Studio's 8,000-character limit) | Copilot Studio |
| `studio/knowledge/00-soc-analyst-operating-guide.md` | The full SOC analyst operating guide | Copilot Studio |

Store your credentials once with the launcher's `setup` first: [installation guide](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/installation.md#step-1-install-the-launcher-and-store-credentials), Step 1.

## Copilot CLI

1. Copy the skills and the agent:

   ```bash
   mkdir -p ~/.copilot/skills ~/.copilot/agents
   cp -R skills/* ~/.copilot/skills/
   cp agents/sentinelone-soc.agent.md ~/.copilot/agents/
   ```

2. Register the MCP server: `s1-secops-mcp-launch.sh install --copilot`. It adds the stdio launcher entry to `~/.copilot/mcp-config.json`. Add `--read-write` for write access.
3. Start a new Copilot session.

If `COPILOT_HOME` is set, use that folder in place of `~/.copilot`. To update, delete the ten skill folders first and then copy the new ones, so that no file from the earlier version stays behind.

**Permissions.** In a normal session Copilot asks before it runs a script or calls a tool. With `copilot -p` there is nobody to ask, so it refuses anything you have not allowed. Name what the prompt needs:

```bash
copilot -p "List the data sources in my tenant" --allow-tool='shell(python3:*)' --allow-tool='s1-secops-mcp(powerquery_enumerate_sources)'
```

`shell(python3:*)` allows every Python command, so use it only in a folder you trust. Add one `s1-secops-mcp(<tool>)` rule for each tool.

## VS Code

1. Copy the skills and the agent as for the Copilot CLI. VS Code reads skills from `~/.copilot/skills/`.
2. Register the MCP server: `s1-secops-mcp-launch.sh install --vscode`. It adds the launcher entry to your VS Code user `mcp.json`.
3. Reload the window and pick the `sentinelone-soc` agent in Copilot Chat.

## Copilot Studio

Copilot Studio connects only to MCP servers over HTTPS, so it needs the remote edition of s1-secops-mcp, deployed at an endpoint you control. It cannot start the stdio launcher. To run your own, see [Remote edition](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/remote-server.md) and [Self-hosting in the cloud](https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/self-hosting-cloud.md).

1. Create the agent and paste `studio/agent-instructions.md` as its instructions.
2. Upload each ZIP in `studio/skills/` with **Skills > Upload a skill**.
3. Add `studio/knowledge/00-soc-analyst-operating-guide.md` as knowledge.
4. Connect the remote server under **Tools > Add > Model Context Protocol**.
