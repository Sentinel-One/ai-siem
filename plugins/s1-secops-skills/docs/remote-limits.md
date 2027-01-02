# Remote edition: how Copilot differs from Claude

The skills and the tools are the same content as the Claude release. This page lists where Copilot, through the remote edition of s1-secops-mcp, works differently, and what to do about it. For the Gemini web app, see [Using the skills](gemini.md#using-the-skills). For ChatGPT and Grok, see the [ChatGPT](chatgpt-user-guide.md) and [Grok](grok-user-guide.md) user guides.

## Skills

| | GitHub Copilot in VS Code | Copilot Studio |
|---|---|---|
| Format | Native Agent Skills: `SKILL.md` folders in `~/.copilot/skills/`, loaded on demand, the same format as Claude | Native skills too: each skill is uploaded as a zip with **Skills > Upload a skill** and loaded on demand |
| Links between files | Work: a `SKILL.md` links its references by relative path | Work: the zip keeps the skill's folder, so references, scripts and assets are where `SKILL.md` expects them |
| Loading | The installer copies the skills | One upload per skill, ten in all. To update a skill already in the agent, select it and choose **...** then **Replace** with the new zip |
| Operating guide (`CLAUDE.md`) | The core rules are in the `sentinelone-soc` agent | The core rules are in the agent instructions (8,000-character limit). The full guide is the knowledge file `00-soc-analyst-operating-guide.md` |

Microsoft 365 Copilot declarative agents accept skills too, with limits that do not fit this set: at most eight skills, 350 files and 20,000 characters per `SKILL.md`. The skills are not packaged for them.

## Scripts

The skills include helper scripts, mostly Python. They lint queries, parsers and dashboards, plan and gate detections, rank CVEs, compile hunts, search the console API spec and the Hyperautomation action library, and render reports.

The MCP server runs the offline ones itself, so they work in both surfaces with no Python on the user's machine:

| Tool | What it runs |
|---|---|
| `skill_script_run` | Any of the 46 offline scripts, by id (for example `detection-lab/dl_plan.py`), with arguments and input files. `script: "list"` returns the ids and what each does |
| `s1_api_search_endpoints`, `s1_api_describe_endpoint` | The same answers as `mgmt-console-api` `search_endpoints.py` and `describe_endpoint.py`, over the bundled API spec, with no Python |
| `ha_find_action` | The same answers as `hyperautomation` `find_action.py`, over the bundled action library, with no Python |
| `sdl_dashboard_validate` with `replay: false` | The static rules of `sdl-dashboard` `panel_safety_check.py`, with no Python |

The parser linter, `sdl_parser_lint`, is a built-in tool too. Inputs for each are in [mcp-tools.md](mcp-tools.md#skill-reference-and-script-tools). The scripts run in a sandbox: no network, no credentials, and a private work folder per run. Input files go in with the call, and files the script writes come back in the tool result (images as images, text as text, anything else as a base64 resource). See [remote-security.md](remote-security.md#skill-script-sandbox).

| | GitHub Copilot in VS Code | Copilot Studio |
|---|---|---|
| Offline scripts | Run through the tools above. The agent can also run them in the VS Code terminal | Copilot Studio runs them from the uploaded skill in its own sandbox, and the tools above are there when it cannot |
| Report scripts (`build_docx.py`, `build_pptx.py`, `render_charts.py`, `render_validation_pdf.py`) | Not available; run them on your own machine | Not available; run them on your own machine |
| Files a script writes | Returned in the tool result | Returned in the tool result. Studio shows returned images; check in your environment whether it offers other returned files for download |

Scripts that call the tenant are not run by the server. The MCP tools cover their work, with the server's guardrails:

| Script | MCP tool that covers it |
|---|---|
| `mgmt-console-api/scripts/s1_client.py`, `call_endpoint.py`, `call_purple.py`, `call_unified_alerts.py` | `s1_api_get`, `s1_api_post`, `purple_ai_query`, `uam_*` |
| `sdl-api/scripts/sdl_client.py`, `sdl_cli.py` | `sdl_*` tools |
| `sdl-solutions/scripts/lrq_sliced.py` | `powerquery_run` slices long windows itself |
| `sdl-dashboard/scripts/validate_dashboard.py` | `sdl_dashboard_validate`, which runs the static checks and replays each panel query |
| `mgmt-console-api/scripts/inspect_source.py`, `baseline_anomaly.py`, `build_source_report.py` | `powerquery_schema_discover` and `powerquery_run` |
| `*/scripts/s1_keystore.py`, `*/scripts/scope_guard.py` | The server's credentials and scope guard |

Not run by the server:

- `mgmt-console-api` `bench_5_sources.py` and `smoke_test_queries.py`: tenant benchmarks and smoke tests.
- The `sdl-solutions` RBA console (`assets/rba_console/server.py`): a local web app.
- `detection-lab` `lab_bridge.mjs`: an offline Node script that runs the Detection Intelligence Lab engine for the tuning diff. The sandbox runs Python scripts only.

In VS Code, the agent can run these in the terminal, with credentials in your environment for the first two.

## Server features

| Feature | In Copilot |
|---|---|
| `outputFile` / `outputDir` (write a large result to a local file) | Not offered. A remote server has no folder of yours to write to. Page through results instead |
| `s1_api_download` | Not offered, for the same reason |
| Upload a case file from a local path | Pass the file as base64 `content` instead |
| Detection as Code from a local repository (`repoDir`) | Pass the rule files inline with `files` |
| MCP prompts (`soc_analyst`, `session_init`) | Copilot Studio does not use MCP prompts. The same content is in the agent instructions and the knowledge file. VS Code users get it from the `sentinelone-soc` agent |
| MCP resources | Copilot Studio uses resources only when a tool returns them. The server's resources are informational, so nothing is lost |
| OS keychain | Not used on a server. Credentials come from the environment, a mounted secrets file, or the cloud's secret store |
| Other MCP servers named in the skills (for example detections.ai in detection-lab and threat-hunter) | Not included. Add them to Copilot separately if you use them; the skills work without them |

## Wording

The skills sometimes name Claude or Claude-specific features (Claude Desktop, Cowork, the Docker launcher). That wording is kept so the content stays identical to the released skills. In Copilot, read it as "the assistant" and "this MCP server".
