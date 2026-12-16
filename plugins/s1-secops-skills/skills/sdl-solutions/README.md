# sdl-solutions

Deploy packaged, repeatable SentinelOne Singularity Data Lake (SDL) solutions into a specific
customer site from one short prompt. This skill is an orchestration layer: it collects a few
parameters, previews the rendered config, then deploys and validates through the primitive
SentinelOne skills (`powerquery`, `sdl-api`, `sdl-log-parser`,
`sdl-dashboard`, `mgmt-console-api`, `hyperautomation`). It does
not reimplement them.

Use it for whole solutions. For a single query, parser, dashboard, or workflow, use the matching
primitive skill directly.

## Solutions

The 16 solutions, each with its playbook under `references/`, are listed in the router table in
[`SKILL.md`](SKILL.md). Human guides live in `docs/solutions/` in the source repo.

## Outcomes

What the solutions deliver, framed as the result rather than the mechanism:

| Outcome | How |
|---|---|
| Onboard any new data source in minutes | Data source onboarding takes a raw, unreadable stream to OCSF-normalised, parsed, dashboarded, and detection-covered in a single session. Coverage stops being gated by quarters of engineering backlog. |
| Detections and threat response ship with the source | Onboarding deploys MITRE-mapped detections and a SOC threat-response playbook alongside the new source, so a feed is protected the day it goes live, not weeks later. |
| Every alert and log arrives with business context | Asset enrichment attaches device, user, vulnerability, misconfiguration, alert, and cloud context at ingest or query time, so investigations and the alert queue prioritise by business impact with no manual lookup. |
| Catch behavioural anomalies on any signal, no per-source code | UEBA baselines per (action, principal) on any security or non-security source and scores the live window (robust percentile scoring by default, z-score as an option) across ten behavioural classes, from spikes, drops and entities that went silent to first-seen, off-hours and dormant behaviour. Deploys as a persisted baseline, a scheduled rule, a nightly refresh, and a dashboard. |
| Know the moment a device stops sending or misbehaves | Ingest health monitoring baselines every firewall, endpoint, and server and detects per-device volume spikes, drops, ingest lag, silence, and parser drift, emailing on every failure so a broken collector or a drifting parser is caught in minutes, not at the next investigation. |
| Tune out known-good noise without losing real signal | Custom detection exclusions let an analyst suppress an allowlisted set of assets or values from any STAR rule: inline in the rule body for single-event and correlation rules, or, for scheduled rules, with one CSV applied at detection time via a lookup anti-join plus a dashboard that shows exactly what each list is suppressing so an over-broad exclusion that hides a real threat is caught. |
| Alert on connected behaviour, not disconnected events | Risk-Based Alerting publishes noisy observations as risk events into a `risk` index, accumulates risk per user/host (amplified by asset criticality / privilege), and fires one high-fidelity alert only when an object crosses a cumulative-score or multi-MITRE-tactic threshold, so analysts get a contextualised story with far less alert fatigue and a proprietary internal intelligence library of interesting behaviour. |
| Treat detections like software, with review and version control | Detection as Code moves rule authoring into Git: rules are YAML files, every change is a pull request with a console-computed diff, and a merge applies it through the native DaC engine. You get version history, audit, easy rollback, and detections that are readable and reusable across environments. |
| Custom detections that count in MITRE reporting | Custom detections with MITRE mapping gives your own detections the same ATT&CK tactic and technique fields as SentinelOne's library rules, so MITRE dashboards, coverage reports and multi-tactic risk scoring include them instead of silently leaving them out. |
| Month-long questions answered in seconds | Query slicing turns a 30-day aggregate from a 20 to 40 second wait (or a timeout) into about 5 seconds, so long-range hunts, reports and baselines stay interactive. |
| Quiet an alert queue drowning in third-party noise | Alert noise reduction measures how much of the queue one ingested source accounts for, proves the source already blocked or sinkholed each event, and deploys the fixes: an ingestion-severity filter recommendation with the exact volumes attached, an auto-resolve flow that closes already-mitigated alerts with a note, and a noise-vs-signal dashboard, so analysts triage real detections instead of already-handled logs. |
| Know which devices on the network have no protection | The Unprotected endpoints report lists Active Network Discovery devices with no SentinelOne agent, separates the ones that can take an agent from the ones that cannot, and gives Sentinel Deploy remediation for each group, without changing the tenant. |
| Every alert that matters lands in a case | Case Management onboarding deploys creation rules that open one case per affected asset or user for critical, ransomware, credential access, lateral movement, command and control and exfiltration or impact alerts, with default tasks, and proves it with a test alert. |
| Detections that are proven before they alert | Detection testing checks each rule against platform coverage, real data, synthetic positives and near misses, a real UAM alert and real endpoint telemetry, then A/Bs it against the rule it replaces, with every result labelled by the kind of evidence behind it. |
| See how ready you are for post-quantum cryptography | PQC readiness shows where quantum-vulnerable cryptography sits and how far migration has gone, from EDR runtime signals with no collector and a read-only RemoteOps crypto inventory, on one dashboard |
| Script output you can query like any other log | RemoteOps results to SDL lands a Data Collection script's output in the Data Lake as structured events with no parser, and judges delivery by the records that arrived |
| Give the customer a post-mortem they can own | The incident post-mortem report turns an incident across hosts into one offline HTML report with the executed queries printed verbatim, the customer as author and no vendor branding. |

## Run it with one prompt

- *"Onboard the cisco_meraki logs on the Acme site"*
- *"Bring our new FortiGate firewall source into AI SIEM and build detections and a dashboard"*
- *"Deploy the asset enrichment solution for Acme on the Acme site"*
- *"Enrich the firewall logs with device and user info"*
- *"Run a behavioural baseline on Okta and tell me what's anomalous"*
- *"Deploy UEBA anomaly detection for FortiGate on the Acme site"*
- *"Deploy ingest health monitoring per device and email the SOC on any failure"*
- *"Stop my Akamai DNS detection from alerting on our scanner subnets and corporate domains, here's the list"*
- *"Deploy risk-based alerting for users and hosts with asset-criticality risk factors"*
- *"Put our existing custom rules under Git and deploy them on merge"*
- *"My alert queue is flooded, reduce the noise and auto-close the already-blocked firewall alerts"*
- *"Our custom detection alerts have no MITRE, map the encoded PowerShell rule to T1059.001 and T1027"*
- *"Count FortiGate events per source IP over the last 30 days, it keeps timing out"*
- *"Find our unprotected endpoints"*
- *"Set up case creation rules for the Acme account and test them"*
- *"Test these detections before we enable them, and A/B the tuned one against the current rule"*
- *"Show me our post-quantum exposure"*
- *"Run this script on these endpoints and send the results to the Data Lake"*
- *"Build an incident post-mortem for the compromise on web-a and web-b as an HTML report for the customer"*
- *"Turn this investigation report into a customer-owned HTML report"*

Adding an enrichment is a single multi-select question (Device, User/AD, Vulnerabilities,
Misconfigurations, Open alerts, Cloud). Everything else is auto-derived and shown in the preview.

## How it runs

Pick the solution, collect parameters with a short prompt set (sensible defaults), confirm the
target site, preview the rendered config, deploy in dependency order, validate against live data,
and summarise the deployed artifacts. Full loop and conventions are in
[`SKILL.md`](SKILL.md) (the file Claude loads).

## Layout

- `SKILL.md` - what Claude reads: the router, the deployment loop, conventions, dependencies.
- `references/` - one self-contained playbook per solution (execution detail).
- `assets/` - parameterized templates (savelookup queries, parser, dashboard, detection, workflows) with `{{TOKEN}}` placeholders.

## Adding a new solution

Add `references/<solution>.md` (a self-contained playbook), its templates under `assets/`, a row
in the `SKILL.md` router table, and name the solution in the `SKILL.md` frontmatter
description so it triggers. A human guide in the repository docs (one page per solution, listed in the
solutions index), is recommended.
