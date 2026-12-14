## secops-mcps image 1.6.7

Image **1.6.7** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.6.7. Plugin `s1-secops-skills` 1.4.11 adds a ninth skill, Threat Hunter, which
hunts across every connected source without waiting for an alert and checks whether the tenant is
exposed to the critical CVEs being exploited right now.

### Threat Hunter (new skill)

Ask for a hunt in plain words, for example *"Hunt across all our logs for the last 7 days"* or
*"Are we exposed to any KEV-listed CVEs, and is anyone exploiting them?"*.

- **Every source, every tactic.** 402 hunts cover 14 ATT&CK tactics. Each hunt is written against
  field roles such as process command line, source IP or user, then compiled against the real
  fields of every source connected to the tenant. One hunt runs on every source that carries what
  it needs, and a source that carries nothing usable is listed as a blind spot.
- **Agentic attack frameworks.** 272 of the hunts find AI agent attack frameworks such as ARTEX:
  215 hunts for the markers of 82 frameworks (their processes, files, user agents, console routes
  and cloud traces) and 57 for what an attacking agent does whatever the framework. A sweep of the
  frameworks' published indicators comes with them. A pentest marker labels a hit and never makes
  it benign. Ask for it with *"Hunt for AI agent attack frameworks"*.
- **Wide first, then deep.** A baseline pass runs across every source; targeted hunts follow where
  the baseline found something, and DFIR packs (83 queries) dig into the hosts, users and IPs a hit
  names.
- **Threat-led hunting from your own exposure.** The skill reads the tenant's open vulnerability
  findings, ranks the CVEs (KEV-listed, exploited in the wild, EPSS, exploit maturity, risk score),
  and picks the hunts and DFIR queries that fit each kind of exposure, scoped to the affected
  assets. It can also hunt a named threat or campaign.
- **Runs on a schedule.** Run state keeps baselines, first-seen values and suppressions, so a daily
  run reports what is new rather than repeating itself. Thresholds can be tuned per tenant, and a
  private hunt pack can add or replace hunts without changing the shipped library.
- **A report you can hand over.** Each run produces the same offline HTML and Markdown report as the
  incident post-mortem, as report type `hunt`, with coverage, findings, CVE and query annexes. A
  hunt hit is a lead, not a verdict: findings go to SOC Investigator for confirmation.

Guide: [docs/skills.md](../skills.md#threat-hunter).

### MCP server

- **Large GraphQL reads can go straight to a file.** `s1_api_post` accepts `outputFile` (and
  `overwrite`). The response is written to disk and the tool returns a short summary instead: the
  connection's total count, its paging cursor, the number of rows on the page, the byte count and a
  SHA-256. Use it for vulnerability and misconfiguration pages, which can run to thousands of rows.
  In Docker the path is inside your output folder, the same as for `powerquery_run`.

### Skills (plugin 1.4.11)

- **Mgmt Console API:** a new reference for the vulnerability and misconfiguration findings
  GraphQL: the filters and their field ids, score bands, sorting and paging, and worked requests
  for KEV-listed, exploited and high-EPSS findings.
- **SDL Solutions:** the incident post-mortem report gains the `hunt` report type used by Threat
  Hunter.
- **SOC Investigator, PowerQuery and SDL Dashboard:** point to Threat Hunter for alert-free hunting
  and to the findings GraphQL for vulnerability data.

### Security

- **Base image unchanged:** the distroless Node 24 build already pinned is still the current one
  (Node v24.24.0, glibc 2.41-12+deb13u6).
- **Scan result:** no critical or high findings in Docker Scout or Trivy, and no finding of any
  severity has a fix available.

### Upgrade

Install the 1.6.7 launcher, which writes the 1.6.7 image into your client config:

```bash
mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install   # add --read-write if you use write access
```

Install plugin 1.4.11, then quit and reopen Claude Desktop. Credentials, profiles, output folders
and read-only mode carry over. Details, including Windows:
[upgrading.md](../upgrading.md#166-to-167-plugin-1411).
