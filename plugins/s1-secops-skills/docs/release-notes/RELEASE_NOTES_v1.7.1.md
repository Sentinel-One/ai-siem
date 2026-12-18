## secops-mcps image 1.7.1

Image **1.7.1** on `docker.io/sentinelone/secops-mcps` (linux/amd64, linux/arm64) runs
`s1-secops-mcp` 1.7.1, with plugin `s1-secops-skills` 1.4.13. The headline is PowerQuery lint,
tested on more than 4,000 PowerQueries written for real hunts, detections and dashboards. Every
query Claude writes is checked before it runs, so a query that would be rejected, or one that would
answer a different question than the one asked, is fixed before it reaches the Data Lake. The
release also brings SentinelOne MDR cases into the case tools, so Claude can follow an MDR
investigation without stepping on it, and reads every kind of Data Lake table.

### PowerQuery lint

- **Tested on more than 4,000 PowerQueries** written for real hunts, detections and dashboards. The
  Python and MCP engines return identical findings on every one, and the queries it flagged were run
  on a live tenant to check the rules against what SDL does.
- **Why it matters.** Some query mistakes come back as an error. Others are valid queries that mean
  something other than what the author intended: `!field` matches every row, `not x contains 'y'`
  matches none, a number computed by `let` compared with a quoted number (`x > '0'`) matches no
  rows, and a single backslash in a regex changes what the regex matches. In a hunt that reads as "no evidence";
  in a detection rule it means the rule never fires; on a dashboard it is a panel that looks fine and
  shows the wrong number. Lint catches both kinds before the query runs.
- **Built into `powerquery_run`.** Every PQ query is checked before it is sent. An error is refused
  with the rule that matched and the fix, so Claude corrects the query on the spot instead of
  spending a round trip on it. Warnings come back with the result. `skipLint: true` sends the query
  as written.
- **Offline in the skills.** `powerquery/scripts/pq_lint.py` needs only Python's standard library. It
  checks hunts, Custom Detection rule bodies (`--type scheduled`) and dashboard panels, and the
  query workflow, the dashboard checker and the evals all use it. The MCP server carries the same
  rules and returns identical findings.
- **Measured on a live tenant.** Each rule is a rejection or a wrong result reproduced on a real
  tenant, and each has a live regression case that runs the flagged query next to its fix.

### MCP server

- **MDR cases.** Cases that SentinelOne MDR opens come back with `mdr: true` from `case_list`,
  `case_get` and `case_for_alert`. MDR owns their status, severity, verdict, assignee and alerts,
  so the tools that change those leave an MDR case as it is and point to the MDR Support case,
  unless the user confirms the change with `allowMdrCase: true`. Notes, tasks and messages work as
  on any case.
- **Who can see MDR cases.** They live at GLOBAL scope. With a token scoped to one account or site,
  `case_for_alert` says so when it finds no case, so "no case" is never mistaken for "MDR has not
  looked".
- **Comments in queries.** A `|` inside a `//` comment stays in the comment when `powerquery_run`
  adds the metering filter or a site filter, and comment lines that open a query are read as
  comments, not as its initial filter.
- **Data Lake tables.** `sdl_datatable_get_content` returns the same `columnNames` and `rows` for a
  table created from rows and for one uploaded as a `.csv` file, and names the format it read.

### Skills (plugin 1.4.13)

- **Working alongside MDR:** the investigator reads an MDR case's verdict as MDR's assessment and
  leaves the case to MDR; Hyperautomation case write-backs do the same.
- **Platform detection rules:** how to list, filter and enable them, and what a settings change does.
- **Custom scheduled rules:** 50 enabled per account by default, a soft limit the SentinelOne
  account team can raise.
- **Data Lake tables:** the two content formats and the request each call expects.
- **Hyperautomation:** building request bodies that carry arrays, and loops with a hard limit.
- **PowerQuery facts:** the query and dashboard references cover the shapes the linter flags, each
  with its fix.

### Security

- **Base image unchanged:** the same distroless Node 24 build as 1.7.0.
- **Scan result:** Docker Scout reports no critical, high or medium findings. Trivy reports no
  critical or high findings, and no finding of any severity has a fix available.

### Upgrade

Install the 1.7.1 image into your client config with the launcher you already have:

```bash
sh ~/.local/bin/s1-secops-mcp-launch.sh install --image sentinelone/secops-mcps:1.7.1   # add --read-write if you use write access
```

Install plugin 1.4.13 again, then quit and reopen Claude Desktop. Details, including Windows:
[upgrading.md](../upgrading.md#170-or-171-to-172-plugin-1413).
