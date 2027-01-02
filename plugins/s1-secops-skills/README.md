# SentinelOne SecOps Skills

Orchestrate the entire SentinelOne platform in natural language from Claude, Microsoft Copilot,
AWS Quick, Gemini, ChatGPT or Grok. Ten skills and one MCP server (`s1-secops-mcp`) give your AI assistant the console, the
Singularity Data Lake, Hyperautomation, Purple AI and threat intelligence. Ask in plain English and
it investigates alerts, hunts threats, writes detections, builds dashboards and parsers, and
automates response on your tenant. A Principal SOC Analyst persona (`CLAUDE.md` for Claude,
an agent file for Copilot, an operating guide for AWS Quick) brings a senior analyst's method to
every request.

**Get started:** [Quick start](#quick-start) · [Supported clients](./docs/clients.md) ·
[Installation guide](./docs/installation.md) · [Zero to Hero guide](./docs/zero-to-hero.md) ·
[Upgrading](./docs/upgrading.md)

> **Before you start**
>
> - **Community project.** Open source and maintained by SentinelOne. It is not a formal
>   SentinelOne product.
> - **Read-only by default.** Investigation, hunting and reporting work out of the box. Tools that
>   change your tenant are refused until you turn on write access, and then they act with your API
>   token's console permissions. Read [docs/read-only.md](./docs/read-only.md) first.
> - **Check what the assistant tells you.** Verdicts, queries and changes come from an AI model and can be
>   wrong. Review them before you act on them or deploy them.
> - **Your data goes to your AI client.** Tool results, including tenant data, are sent to the
>   AI client and model you use. Your organisation's AI policy applies.
> - **Credentials stay in the OS keychain** with the local launcher, never in a file or an MCP client config. The
>   remote edition on your own machine keeps them in a file that only your user can read, and a cloud-hosted
>   server reads them from the cloud's secret store. See
>   [docs/credentials.md](./docs/credentials.md).
> - **Licence and third-party terms.** AGPL-3.0 ([LICENSE](../../LICENSE)). VirusTotal and Shodan
>   lookups follow those services' terms ([THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)).
>   Report security issues privately ([SECURITY.md](../../SECURITY.md)).

---

## What it does

| Capability | What it does | Learn more |
|---|---|---|
| **Investigate alerts** | Works an alert or case to a verdict: context, threat-intel enrichment of every indicator, cross-source correlation, MITRE ATT&CK mapping, and a report for SOC leaders | [soc-investigator](./docs/skills.md#soc-investigator) |
| **Hunt with no alert** | Hunts every ATT&CK tactic across every connected source, plus the tenant's own exploited and KEV-listed CVEs, and reports only what is new | [docs/threat-hunter.md](./docs/threat-hunter.md) |
| **Write and test detections** | Builds one detection from a behaviour, a hunt or a detections.ai or Sigma rule, proves it fires with a real alert, tunes it on evidence, and manages rule libraries from Git | [Detection lab](./docs/detection-lab.md) · [Detection testing](./docs/solutions/detection-testing.md) · [Detection as Code](./docs/solutions/detection-as-code.md) |
| **Bring in detections.ai content** | Turns detections.ai rules, hunt packages and report indicators into proven rules, hunts and IOC store entries on your tenant | [detections.ai to SentinelOne](./docs/detections-ai.md) |
| **Onboard data sources** | Takes a raw log stream to OCSF-parsed, enriched, dashboarded and detection-covered in one session | [Data source onboarding](./docs/solutions/data-source-onboarding.md) |
| **Spot anomalies** | Baselines any signal per user, host or device and flags spikes, drops, silences and first-seen behaviour | [UEBA anomaly detection](./docs/solutions/ueba-anomaly-detection.md) |
| **Automate response** | Builds Hyperautomation workflows from a sentence, including human approval steps | [hyperautomation](./docs/skills.md#hyperautomation) |
| **Deploy packaged solutions** | Sixteen repeatable solutions from one prompt, such as alert noise reduction, risk-based alerting and Case Management onboarding | [All solutions](./docs/solutions/README.md) |

## The value

| Outcome | How |
|---|---|
| Less L1 workload | Triage, enrichment and verdicts run automatically, so analysts work the exceptions |
| Every analyst works like a principal | The same structured investigation method on every alert, every time |
| Threat intelligence on every indicator | Every IP, domain, hash and URL is enriched before any verdict |
| Faster investigations | Context, enrichment, correlation and the report come together in one conversation |
| The whole data estate | OCSF, vendor and raw logs, searched and correlated in one session |
| Alerts arrive with business context | Device role, criticality and account context rank the queue by impact |
| Detections the day a threat emerges | New behaviour becomes a validated, MITRE-mapped detection in hours |
| New sources in minutes | Onboarding does not wait on an engineering backlog |
| Threats in app and business logs | Reaches custom application logs, where fraud and abuse hide |
| Anomalies at machine speed | Catches novel and insider threats with no known signature |
| Lower cost than a legacy SIEM | Flat-rate, always-hot Data Lake economics and a small AI run cost |

## How it works

The persona sets the analyst method and decides what to do. The skills carry confirmed API
behaviour and field schemas, so the assistant does not guess. The `s1-secops-mcp` server runs on
your machine, reads credentials from the OS keychain and calls the SentinelOne APIs, with built-in
Purple AI, VirusTotal and Shodan tools. The assistant chains them in one conversation, so Purple AI
works alongside enrichment, cross-source correlation and response. Details:
[docs/architecture.md](./docs/architecture.md).

## Quick start

1. **Install Docker**, then run the one-line installer with your client's flag. It adds
   `s1-secops-mcp` to the client, pulls the image and stores your credentials in the OS keychain.
2. **Add the skills and the persona** for your client.
3. **Optional: turn on write access** so the assistant can deploy content and triage alerts. Run
   `install` again with `--read-write` (Windows: `-ReadWrite`) after reading
   [docs/read-only.md](./docs/read-only.md#2-enabling-write-access), then restart your client.

The commands for each client are on **[Supported clients](./docs/clients.md)**:

| Client | Installer flag | Quick start |
|---|---|---|
| Claude Desktop and Cowork | none | [Claude Desktop](./docs/clients.md#claude-desktop-and-cowork) |
| Claude Code | `--claude-code` | [Claude Code](./docs/clients.md#claude-code) |
| GitHub Copilot CLI | `--copilot` (Windows `-Copilot`) | [Copilot CLI](./docs/clients.md#github-copilot-cli) |
| VS Code with GitHub Copilot | `--vscode` (Windows `-VSCode`) | [VS Code](./docs/clients.md#vs-code-with-github-copilot) |
| Microsoft Copilot Studio | remote edition over HTTPS | [Copilot Studio](./docs/clients.md#microsoft-copilot-studio) |
| AWS Quick | `--quick` (Windows `-Quick`) | [AWS Quick](./docs/clients.md#aws-quick) |
| Gemini web app | remote edition over HTTPS | [Gemini web app](./docs/clients.md#gemini-web-app) |
| Codex (CLI, desktop app, IDE extension) | `--codex` (Windows `-Codex`) | [Codex](./docs/clients.md#codex) |
| ChatGPT on the web | remote edition over HTTPS | [ChatGPT](./docs/clients.md#chatgpt-on-the-web) |
| Grok Build | `--grok` (Windows `-Grok`) | [Grok Build](./docs/clients.md#grok-build) |
| Grok on the web | remote edition over HTTPS | [Grok](./docs/clients.md#grok-on-the-web) |

Clients that connect over the network use the remote edition: run it on your machine, behind your
own reverse proxy, or in AWS, Azure or Google Cloud with one command
([docs/remote-server.md](./docs/remote-server.md), [docs/self-hosting-cloud.md](./docs/self-hosting-cloud.md)).
Other ways to install: a single skill, Windsurf or other MCP servers
([docs/installation.md](./docs/installation.md)), or the server on [Node](../../mcp/s1-secops-mcp/README.md#b-node).

## Try it

- *"Triage today's open alerts and flag anything that needs action now"*
- *"Hunt across all our logs for the last 7 days and tell me what no alert caught"*
- *"Onboard our FortiGate logs end to end"*
- *"Write a SOC leader report for this investigation as a Word document"*

More prompts by use case: [docs/example-prompts.md](./docs/example-prompts.md).

## Documentation

| Get started | Your AI client | Use it | Host and secure it |
|---|---|---|---|
| [Zero to Hero](./docs/zero-to-hero.md) | [Supported clients](./docs/clients.md) | [Example prompts](./docs/example-prompts.md) | [Remote edition](./docs/remote-server.md) |
| [Installation](./docs/installation.md) | [Claude Code](./docs/claude-code.md) ([user guide](./docs/claude-code-user-guide.md)) | [Skills](./docs/skills.md) | [On your own machine](./docs/remote-install.md) |
| [Credentials](./docs/credentials.md) | [Microsoft Copilot](./docs/copilot.md) ([user guide](./docs/copilot-user-guide.md)) | [Packaged solutions](./docs/solutions/README.md) | [Behind a reverse proxy](./docs/self-hosting-reverse-proxy.md) |
| [Read-only mode](./docs/read-only.md) | [Copilot Studio](./docs/copilot-studio.md) | [Threat hunter](./docs/threat-hunter.md) | [In the cloud](./docs/self-hosting-cloud.md) |
| [Account and site scope](./docs/scope.md) | [Copilot in VS Code](./docs/copilot-vscode.md) | [Detection lab](./docs/detection-lab.md) | [Sign-in with Entra ID or Okta](./docs/identity-providers.md) |
| [Check prompts](./docs/validation-prompts.md) | [How Copilot differs](./docs/remote-limits.md) | [Detection rule types](./docs/detection-rule-types.md) | [Security model](./docs/remote-security.md) |
| [Optional tools](./docs/connect-optional-tools.md) | [ChatGPT and Codex](./docs/chatgpt.md) ([user guide](./docs/chatgpt-user-guide.md)) | [detections.ai to SentinelOne](./docs/detections-ai.md) | [Audit trail](./docs/audit-trail.md) |
| [Upgrading](./docs/upgrading.md) | [Gemini web app](./docs/gemini.md) ([user guide](./docs/gemini-user-guide.md)) | [Dashboards](./docs/sdl-dashboard.md) | [Remote configuration](./docs/remote-configuration.md) |
| [Architecture](./docs/architecture.md) | [Grok](./docs/grok.md) ([user guide](./docs/grok-user-guide.md)) | [MCP tools](./docs/mcp-tools.md) | [Docker reference](./docs/docker.md) |
| | [AWS Quick](./docs/aws-quick.md) | [Testing](./docs/testing.md) | |

## Contributing

See [CONTRIBUTING.md](../../CONTRIBUTING.md) for how to open issues and pull requests.

## Trademarks

Microsoft, Azure, Copilot, AWS, Amazon, Google Cloud, Gemini, OpenAI, ChatGPT, Codex, xAI, Grok, Okta, GitHub and other product names are
trademarks of their respective owners. They are used here only to identify the platforms these
tools work with; no affiliation with or endorsement by those owners is implied. See
[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
