# Solution: Incident post-mortem report

Turn an incident on one or more hosts, or one evidenced only in other Data Lake sources, into a post-mortem the customer can own: one self-contained HTML report that prints cleanly to PDF, plus the same content as guarded Markdown. It is built read-only from the console and the Data Lake, with nothing to install beyond Python 3.9 or newer.

This is part of the `sdl-solutions` skill. Playbook:
[`sdl-solutions/references/incident-postmortem.md`](../../skills/sdl-solutions/references/incident-postmortem.md).
Scripts: `sdl-solutions/scripts/postmortem/` (standard library only). Nothing is deployed to your tenant.

## What you get

- One offline HTML file: cover, document control, executive summary, UTC timeline, a chapter per host and the verbatim query annex. It has a searchable table of contents, copyable query blocks and print styles, and it loads nothing from the network.
- The same content as guarded Markdown.
- Per host, a reconstruction in which every claim is labeled Observed, Inferred or Unobserved and tied to a record.

## How to ask for it

- *"Build an incident post-mortem for the compromise on web-a and web-b over the last 14 days, as an HTML report for the customer"*
- *"Why did rule X fire late on this host? Replay it on the collected events and write it up"*
- *"Turn this investigation report into a customer-owned HTML report"*
- *"Write up the RMM tool alert on fin-ws-01 as a short single-alert report"*
- *"Build a post-mortem for the Okta account takeover from the identity and firewall logs"*

The solution asks for the customer organization and team, the account or site, the hosts and the incident window, and defaults the rest.

## Three report shapes

Pick the shape with `--report-type` when the case is created. Each seeds the report body with its own sections, and you can delete or rename any that do not fit.

| Report type | For | Sections |
|---|---|---|
| `intrusion` (default) | A compromise across one or more hosts | 11, from executive summary to limits, with a chapter per host |
| `single-alert` | One alert on one host, triaged and written up | 6: summary and verdict, alert and scope, what happened, assessment, response, limits |
| `non-endpoint` | Identity, cloud, network or application incidents | 9, organized by identity, application or resource. Hosts are optional |
| `hunt` | A threat hunt run from the threat-hunter skill | 8: executive summary, scope and method, findings, deep dives, threat-led hunting, coverage and blind spots, recommendations, limits. No hosts; annexes for hunt coverage, findings and threat-led hunting |

## Evidence beyond the endpoint

The planner also reads other Data Lake sources. `plan-queries --mode sources` lists every source that ingested events in the window. `plan-queries --mode datalake --source <name>` runs your own query against one source, such as identity, firewall, proxy or cloud logs, bounded by a row limit and checked for write commands. These queries go through the same ingest as the EDR ones, so their secrets are masked, their coverage is recorded and every run appears in the query annex with its source named.

## What it needs

- The community `s1-secops-mcp`, in its default read-only mode, and a console API token with read access to the account or site.
- An account or site to bind every read and query to. `init` refuses to create a case without `--scope`, because an unscoped call runs across every account the token reaches. `--unscoped` is for a token that reaches a single account.
- Python 3.9 or newer on the machine that runs the scripts. No packages, no browser automation, no network resources in the report.
- A private folder for the case, outside git and cloud sync. It holds the raw evidence and is created with mode 0700.
- Optional: a threat-intel provider. Nothing leaves your tenant unless you opt in per indicator.

## What the builder checks

Your data goes into the report as collected: host names, addresses, account names, file paths, command lines and hashes appear as they are. The builder refuses to publish while vendor authorship, the SentinelOne brand palette or an unfinished placeholder remains, and it flags blame wording for review. Secrets such as passwords, tokens and keys are masked when the evidence is ingested, so they never reach the report. Open the HTML offline, check the cover and the query annex, and keep `report.release` off until the owner has reviewed it.

## From a terminal

The case planner and the two report scripts run on any machine with Python. After the evidence is collected and the host analyses are written, run them from inside the case folder or pass `--case-dir`:

```text
python3 sdl-solutions/scripts/postmortem/gen_query_annex.py --case-dir <case folder>
python3 sdl-solutions/scripts/postmortem/build_report.py --case-dir <case folder>
```

To publish an existing Markdown report from the `soc-investigator` skill as the same neutral HTML. Without `--output-dir` the files go to a `deliverables/` folder next to the source report:

```text
python3 sdl-solutions/scripts/postmortem/build_report.py --standalone-md report.md --org "<organization>" --team "<team>" --title "<title>" --output-dir <folder>
```

## Limits

- Coverage is shown, not assumed. A manifest records each host, event group, Data Lake query and time interval, and every cap or gap is listed in the report's Limits.
- It reads and reports. It does not deploy a dashboard, rule or workflow.
- The per-host reconstructions are written by the analyst from local evidence. The report builder itself is deterministic.
