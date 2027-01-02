## secops-mcps image 1.7.10

Image **1.7.10** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.7.10, with plugin `s1-secops-skills` 1.4.19. This release shows what triggered an
alert, collects logs from machines that already run the agent, hunts for AI agent activity, and adds
ChatGPT, Codex and Grok as clients. The tool list is unchanged.

### ChatGPT, Codex and Grok

- **Codex and Grok Build.** The installer sets up the server with `--codex` or `--grok` (Windows `-Codex`
  or `-Grok`), and both install the same skills plugin as Claude Code.
- **ChatGPT on the web.** One plugin file with all ten skills, to upload yourself or publish to a
  workspace, and project instructions. ChatGPT connects to the remote edition and signs in with Okta.
- **Grok on the web.** Connects to the remote edition as a custom connector with an access key, and takes
  the skills as ZIPs.
- **Guides.** Install and user guides for both: [ChatGPT and Codex](../chatgpt.md),
  [ChatGPT user guide](../chatgpt-user-guide.md), [Grok](../grok.md) and
  [Grok user guide](../grok-user-guide.md).

### GitHub Copilot CLI

- **Long queries finish.** The installer gives the server enough time for a query over a long window to
  complete in Copilot CLI.

### Alerts

- **Indicators and the trigger.** `uam_get_alert` returns what the detection saw: each indicator's
  type, severity, event time and observables, and the filter that finds the event in Event Search.
  `triggerMarked` says whether the alert names one indicator as its trigger.
- **Clearer investigations.** The investigation skill cites the trigger when the alert marks it, and
  builds the order of events from the storyline when it does not.

### Log collection

- **Collect logs with the agent you already have.** Ask for a log file, such as a web server or
  application log, and the skills create the collection rule on Windows, Linux, macOS or containers,
  attach a parser and check that events arrive.
- **Know when a log stops.** The ingest health solution covers logs collected by the agent.

### Detections

- **First Seen rules.** The guide covers how tracked fields combine, what resets the baseline and how
  to attach a Detection Exclusion. A command line can be used in the rule's filter, and the linter
  checks tracked fields before you deploy.
- **Automatic alert actions.** Create, read, update and delete the rules from a prompt, with a daily
  limit on how many endpoints or file hashes a rule can act on.

### Hunting

- **AI agent activity.** Eight hunts cover what AI tools do on an endpoint, such as tool calls, skipped
  approvals, new MCP servers and changed skills.
- **Kubernetes.** Eight hunts read the Kubernetes API server audit log, Amazon EKS included: admin roles
  bound at run time, commands run in pods, privileged pods, secrets read across namespaces or for the whole
  cluster, tokens minted by service accounts, and permission probing.
- **Supply chain attacks and new frameworks.** Hunts for the AI Hulud worm, the ARTEX SerDia updater
  attack and the BountyForge framework, and new markers for ARTEX, CLPZ, Cochise, Guardian, OpenHack,
  PentestCode and Strix. The library holds 434 hunts. An app that runs the hunt script on the server, such
  as ChatGPT on the web, uses the 418 hunts in the 1.7.10 image. Image 1.7.11 holds all 434.
- **Spot checks.** Ask whether there is any sign of one threat, and the skill runs the library's hunts for it
  across every source, then says which sources were checked and which cannot answer.
- **Windows sign-ins.** Sign-in hunts name the account that signed in, not the computer that logged the event.

### Access and audit

- **The server is the only way in.** When the MCP server is not connected, the skills say so and stop.
  They do not go around it with a script, so read-only mode, access control and the audit trail always
  apply.
- **See which AI app did what.** The audit guide shows how to give each AI app its own key or sign-in, and
  how to name the apps in a query or dashboard ([audit-trail.md](../audit-trail.md#tell-ai-apps-apart)).

### Platform guides

- How event collection filters, Application Control and identity response actions work, and what to
  check before you use them.
- How the SentinelOne hosted MCP server and `s1-secops-mcp` work together
  ([connect-optional-tools.md](../connect-optional-tools.md)).

### Security

- Docker Scout, 2027-01-01: 124 packages, 0 critical, 0 high, 0 medium, 0 low. Trivy finds no
  vulnerabilities.
