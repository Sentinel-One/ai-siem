## secops-mcps image 1.6.6

Image **1.6.6** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.6.6. Every request the server sends now names itself, the macOS and Linux
launcher exits cleanly with its container, and the base image picks up the latest Node 24 and glibc
security fixes. Plugin `s1-secops-skills` 1.4.11 adds a sixteenth SDL solution, the incident
post-mortem report, and Remote Shell guidance across three skills.

### Incident post-mortem report (new SDL solution)

Turn an incident into a report the customer owns: one self-contained HTML file that works offline
and prints cleanly to PDF, plus the same content as Markdown. Everything is collected read-only
from the console and the Data Lake, and the scripts need nothing beyond Python 3.9.

- **Three report shapes:** `intrusion` (one or more hosts, a chapter per host), `single-alert`
  (one alert on one host, six sections) and `non-endpoint` (identity, cloud, network or
  application incidents, with hosts optional).
- **Evidence beyond the endpoint:** list every source that ingested events in the incident window,
  then run bounded queries against identity, firewall, proxy or cloud logs alongside the EDR
  queries.
- **Evidence you can check:** every claim is labelled Observed, Inferred or Unobserved, coverage
  gaps are listed in the report, and an annex holds every query that ran, including empty and
  failed ones.
- **Safe to hand over:** secrets in command lines and events are masked at ingest, and the builder
  will not publish while vendor authorship, vendor branding or an unfinished placeholder remains.
- **Existing reports too:** a Markdown report from the SOC Investigator skill can be published as
  the same neutral HTML.

Ask for it in plain words, for example *"Build an incident post-mortem for the compromise on
`<host-a>` and `<host-b>` over the last 14 days, as an HTML report for the customer"*. Guide:
[docs/solutions/incident-postmortem.md](../solutions/incident-postmortem.md).

### MCP server and image

- **A named User-Agent on every request.** Console, SDL, HEC, VirusTotal and Shodan requests carry
  `User-Agent: s1-secops-mcp/1.6.6`, and Purple AI requests carry the same string. The skills'
  Python clients send `User-Agent: s1-secops-skills/1.4.11`. Use these to find or filter this
  traffic in proxy and audit logs; if a proxy allowlists by User-Agent, add them.
- **The launcher exits with its container.** On macOS and Linux, when the container stops, for
  example because Docker restarted, the launcher exits straight away. Claude then shows the server
  as disconnected and can reconnect it, instead of keeping a server that fails every tool call.

### Skills (plugin 1.4.11)

- **Remote Shell:** who can open a session and who turned the setting on, the four activities
  each session writes, downloading the session transcript, and how a session appears in EDR
  telemetry (Mgmt Console API). Before treating an alert on a Remote Shell session as
  hands-on-keyboard activity, SOC Investigator checks the agent version, the session activities,
  what the session ran and who opened it. Alert noise reduction leaves the session itself without
  an exclusion and points to Live Security Updates instead.
- **SOC Investigator:** the investigation queries use verified EDR field names and run with strict
  EDR field checking, so a mistyped field fails loudly instead of returning no rows.

### Security

- **Base image updated** to the current distroless Node 24 build: Node v24.24.0, a security release
  for TLS, HTTP/2 and crypto, and glibc 2.41-12+deb13u6. The image has 12 packages, runs as a
  non-root user and has no setuid or setgid files.
- **Scan result:** no critical or high findings in Docker Scout or Trivy, and no finding of any
  severity has a fix available. Scout reports 7 low (older disputed glibc entries); Trivy also lists
  6 medium advisories against the GCC 14 runtime libraries (`libgcc-s1`, `libstdc++6`), which
  Debian has not yet fixed.

### Contributors

Thanks to Pier-Luc Charbonneau, who built the incident post-mortem report solution in this release:
the read-only case planner and evidence ingest with secret masking, the verified EDR field schema,
the query annex, the offline HTML report builder and its guards, the three report shapes and Data
Lake collection. He also corrected the SOC Investigator's investigation queries to the verified EDR
field names.

### Upgrade

Install the 1.6.6 launcher, which writes the 1.6.6 image into your client config:

```bash
mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install   # add --read-write if you use write access
```

On macOS and Linux, download the launcher as above rather than passing `--image`: the exit change
is in the launcher itself. Install plugin 1.4.11, then quit and reopen Claude Desktop. Credentials,
profiles, output folders and read-only mode carry over. Details, including Windows:
[upgrading.md](../upgrading.md#165-to-166-plugin-1411).
