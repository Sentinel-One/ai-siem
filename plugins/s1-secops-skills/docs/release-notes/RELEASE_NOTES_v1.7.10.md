## secops-mcps image 1.7.10

Image **1.7.10** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.7.10, with plugin `s1-secops-skills` 1.4.19. This release shows what triggered an
alert, collects logs from machines that already run the agent, and hunts for AI agent activity. The
tool list is unchanged.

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
  approvals, new MCP servers and changed skills. The library holds 418 hunts.

### Platform guides

- How event collection filters, Application Control and identity response actions work, and what to
  check before you use them.
- How the SentinelOne hosted MCP server and `s1-secops-mcp` work together
  ([connect-optional-tools.md](../connect-optional-tools.md)).

### Security

- Docker Scout, 2027-01-01: 124 packages, 0 critical, 0 high, 0 medium, 0 low. Trivy finds no
  vulnerabilities.
