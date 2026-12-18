## secops-mcps image 1.7.2

Image **1.7.2** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.7.2, with plugin `s1-secops-skills` 1.4.13. These notes cover everything since
1.7.0. The headline is PowerQuery lint, tested on more than 4,000 PowerQueries written for real
hunts, detections and dashboards. Every query Claude writes is checked before it runs, so a query
that would be rejected, or one that would answer a different question than the one asked, is fixed
before it reaches the Data Lake. The release also brings SentinelOne MDR cases into the case and
alert tools, so Claude can follow an MDR investigation without stepping on it, sends every write
to the tenant once even when the network drops, and reads every kind of Data Lake table.

### PowerQuery lint

- **Tested on more than 4,000 PowerQueries** written for real hunts, detections and dashboards. The
  Python and MCP engines return identical findings on every one, and the queries it flagged were run
  on a live tenant to check the rules against what SDL does.
- **Why it matters.** Some query mistakes come back as an error. Others are valid queries that mean
  something other than what the author intended: `!field` matches every row, `not x contains 'y'`
  matches none, a number computed by `let` compared with a quoted number (`x > '0'`) matches no
  rows, and a single backslash in a regex changes what the regex matches. In a hunt that reads as
  "no evidence"; in a detection rule it means the rule never fires; on a dashboard it is a panel
  that looks fine and shows the wrong number. Lint catches both kinds before the query runs.
- **Built into `powerquery_run`.** Every PQ query is checked before it is sent. An error is refused
  with the rule that matched and the fix, so Claude corrects the query on the spot instead of
  spending a round trip on it. Warnings come back with the result. `skipLint: true` sends the query
  as written.
- **Offline in the skills.** `powerquery/scripts/pq_lint.py` needs only Python's standard library. It
  checks hunts, Custom Detection rule bodies (`--type scheduled`) and dashboard panels, and the
  query workflow, the dashboard checker and the evals all use it. The MCP server carries the same
  rules and returns identical findings.
- **Fast on any size of query.** The linter runs in linear time, so very long queries are checked in
  well under a second.
- **Measured on a live tenant.** Each rule is a rejection or a wrong result reproduced on a real
  tenant, and each has a live regression case that runs the flagged query next to its fix.

### MCP server

- **MDR cases.** Cases that SentinelOne MDR opens come back with `mdr: true` from `case_list`,
  `case_get` and `case_for_alert`. An MDR case is recognised by its `SentinelOne MDR` assignee or
  by its GLOBAL case level, which stays when the case is reassigned. MDR owns the case's status,
  severity, verdict, assignee and alerts, so the tools that change those leave an MDR case as it
  is and point to the MDR Support case, unless the user confirms the change with
  `allowMdrCase: true`. Notes, tasks and messages work as on any case.
- **MDR alerts stay with MDR.** `uam_set_status`, `uam_set_verdict` and `uam_assign_alert` check
  the alert's case first and leave an alert in an MDR case unchanged unless the user confirms with
  `allowMdrCase: true`. The result carries `mdrCheck`, which says whether the check ran.
- **Who can see MDR cases.** They live at GLOBAL scope. With a token scoped to one account or site,
  `case_for_alert` and the alert tools say so when they find no case, so "no case" is never
  mistaken for "MDR has not looked".
- **Writes are sent once.** When a network error interrupts a POST, PUT, PATCH or DELETE, the
  request is sent again only if it never reached the server (connection refused, DNS failure,
  connect timeout). A change the server already made is not repeated. Reads retry as before.
- **Alert time windows.** `uam_list_alerts` refuses an `endTime` without a `startTime`, a time it
  cannot read, and a start after the end, so the window sent always matches the one asked for.
- **Comments in queries.** A `|` inside a `//` comment stays in the comment when `powerquery_run`
  adds the metering filter or a site filter, and comment lines that open a query are read as
  comments, not as its initial filter.
- **Sliced queries.** A sliced `powerquery_run` refuses `| sort` after `| limit`, which would sort
  different rows than the same query run whole.
- **Data Lake tables.** `sdl_datatable_get_content` returns the same `columnNames` and `rows` for a
  table created from rows and for one uploaded as a `.csv` file, and names the format it read. An
  empty CSV table reads as no columns and no rows, and a one-column table keeps rows whose value is
  empty.

### Skills (plugin 1.4.13)

- **Working alongside MDR:** the investigator reads an MDR case's verdict as MDR's assessment and
  leaves the case to MDR, recognising it by either marker; Hyperautomation case write-backs do the
  same.
- **Correlation rules:** the window is judged on event time, not arrival, and runs a little past
  `windowMinutes`; an alert uses up the events that completed it; the console's Device preset is
  `endpoint` in the API; which fields each built-in entity joins on; how soon a rule goes Active.
- **First Seen rules:** newness is judged on the whole value combination, so a process already
  seen on one host still alerts the first time it runs on another.
- **Remote Shell on Windows:** the session's process chain (`SentinelRemoteShellHost.exe`,
  `conhost.exe`, then the session shell), what the session start raises, and the agent's
  `inRemoteShellSession` flag, so the investigator can tell a console session from
  hands-on-keyboard activity.
- **Platform detection rules:** how to list, filter and enable them, and what a settings change does.
- **Custom scheduled rules:** 50 enabled per account by default, a soft limit the SentinelOne
  account team can raise.
- **Data Lake tables:** the two content formats and the request each call expects.
- **Hyperautomation:** building request bodies that carry arrays, and loops with a hard limit.
- **PowerQuery facts:** the query and dashboard references cover the shapes the linter flags, each
  with its fix.
- **Query runner:** a query that opens with `| sql join` is handled like one that opens with
  `| join`, and a scope of one account id with a trailing comma reads as that account.

### Security

- **Base image unchanged:** the same distroless Node 24 build as 1.7.0.
- **Scan result:** Docker Scout reports no critical, high or medium findings. Trivy reports no
  critical or high findings, and no finding of any severity has a fix available.

### Upgrade

Install the 1.7.2 image into your client config with the launcher you already have:

```bash
sh ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.7.2   # add --read-write if you use write access
```

Install plugin 1.4.13 from this release, then quit and reopen Claude Desktop. If you already have
plugin 1.4.13, install it again: its skills are updated in this release. Details, including
Windows: [upgrading.md](../upgrading.md#170-or-171-to-172-plugin-1413).
