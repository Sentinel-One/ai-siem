## secops-mcps image 1.6.5

Image **1.6.5** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.6.5. This release is about PowerQuery: results say how long a query took and
whether SDL returned everything, large exports are easier to work with, historical windows work for
source discovery, and failures explain themselves. Plugin `s1-secops-skills` 1.4.10 brings the
skills in line with it, with a new focus on query cost and on proving detections before go-live.

### PowerQuery results you can trust and size

- **Timing and completeness.** `powerquery_run` reports `elapsedMs` on every result and on each
  slice, and passes through what SDL says about completeness: `partialResultsDueToTimeLimit`,
  `omittedEvents`, `discardedArrayItems` and `warnings`. A sliced result rolls these up, so a
  partial slice is visible on the merged answer.
- **Bigger exports, smaller previews.** With `outputFile`, `previewRows` (0 to 50, default 5) sets
  how many rows come back in the receipt. LOG exports report the earliest and latest event time
  they hold (`observedStart`, `observedEnd`) and how many rows had no time.
- **Event-shaped LOG rows.** `logRowFormat: "event"` returns each LOG row as
  `{timestamp, severity, values}`, with the session fields (account, site, host) merged in, in
  inline results, files and previews alike. The default stays the LRQ shape.
- **Historical windows for discovery.** `powerquery_enumerate_sources` and
  `powerquery_schema_discover` accept `startTime` and `endTime`, so a source that was quiet this
  week can still be discovered from an earlier window. A relative start such as `"24h"` counts back
  from `endTime`.

### Fixes

- A query that opens with a typed join (`| left join`, `| inner join`, `| outer join`, `| sql join`
  and the `sql` typed forms) runs as written, like `| join`.
- Short queries return as soon as the launch response is complete, without waiting for a first
  poll.
- Failures say what happened: an empty response body is named, `Retry-After` is shown when the
  server sends it, a launch HTTP 500 carries a syntax hint, a poll HTTP 403 a scope hint, and a
  timeout reports the window length and how far the query got.
- When one slice of a sliced query fails, the error names the slice and its window, and the other
  slices are cancelled straight away instead of new ones starting.
- A sliced `| savelookup` is refused, because parallel slices would overwrite the same table.
- `outputFile` always writes the whole result, and a write that fails leaves no partial file behind.

### Skills (plugin 1.4.10)

- **PowerQuery:** a shorter entry point with a query performance and cost table up front, one
  slicing decision matrix shared by the PowerQuery, SDL API and Mgmt Console API skills, and
  Summary Service rules for queries that should read pre-aggregated data. Detection rule guidance
  covers how backslashes are read in rule text (double every backslash), scheduled-rule interval
  and lookback limits, and MITRE mapping per scope. A linter in the evals checks saved queries for
  syntax errors, cost and Summary Service eligibility.
- **SDL Solutions, detection testing:** proving a detection now covers single-event, correlation,
  First Seen and scheduled rules, with the timings to expect for each, staged test events (near
  misses, a quiet period, then positives), how to judge each alert, and cleanup that reads back
  until no test rule remains.
- **SDL Dashboard:** Summary Service rules for dashboard panels with before and after examples, and
  corrected panel examples.
- **Correlation rules with custom grouping:** how to correlate data sources that name the same user,
  host or IP differently, by putting each source's field in one entity group, with a second group
  when two values must both match. Tested end to end with alerts as the proof. Caution: an
  ordered rule only fires when the first stage is timestamped first and does not arrive after
  the second, so rules across sources with different ingest delays should match in any order.
- **Mgmt Console API:** a new recipe for raising an alert from a hunt finding without writing a
  rule: what Mark as alert, Mark as suspicious and Mark as threat in Event Search do, and the API
  route for suspicious and threat marks, including how to confirm the mark worked on the endpoint
  (the process must still be running). The Detection Library section covers each rule's created
  and updated times, the release summary notification, and sorting and paging. Also corrected
  recipes (`estimate_distinct` in place of a function that does not exist) and custom detection
  rule lifecycle details.
- **SOC Investigator:** recognises alerts an analyst raised by hand from Event Search, and treats the
  verdict a suspicious mark arrives with as the hunter's escalation, not as a review that closes it.
- **Alert noise reduction:** leaves hand-raised alerts out of the tuning ranking, since no rule
  stands behind them.

### Security

- **Base image updated** to the current distroless Node 24 build (Node 24.23.0). The image has 12
  packages, runs as a non-root user and has no setuid or setgid files.
- **Scan result:** no critical findings in Docker Scout or Trivy. Both report glibc advisories
  against `libc6` 2.41-12+deb13u5 (Scout: 2 high, 4 medium; Trivy: 1 high, 5 medium) that are fixed
  in Debian's 2.41-12+deb13u6, which has not yet reached a distroless build. The image moves to that
  build when it is published.

### Contributors

Thanks to Pier-Luc Charbonneau, who contributed the PowerQuery timing, completeness, export and
diagnostics changes in this release, along with the PowerQuery skill rework: the cost table, the
shared slicing decision matrix, and the query linter and evals.

### Upgrade

Install the 1.6.5 launcher, which writes the 1.6.5 image into your client config:

```bash
mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/Sentinel-One/ai-siem/main/mcp/docker/s1-secops-mcp-launch.sh -o ~/.local/bin/s1-secops-mcp-launch.sh && sh ~/.local/bin/s1-secops-mcp-launch.sh install   # add --read-write if you use write access
```

Or keep your launcher and pin the image:
`~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.6.5`. Install plugin
1.4.10, then quit and reopen Claude Desktop. Credentials, profiles, output folders and read-only mode
carry over. Details, including Windows: [upgrading.md](../upgrading.md#164-to-165-plugin-1410).
