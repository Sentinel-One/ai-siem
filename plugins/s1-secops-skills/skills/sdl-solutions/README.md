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

| Solution | What it does | Playbook |
|---|---|---|
| Data source onboarding | Take a raw stream already reaching the tenant and operationalise it end to end: OCSF normalisation, device/user enrichment, dashboard, MITRE-mapped detections, and a SOC threat-response playbook | [`references/data-source-onboarding.md`](references/data-source-onboarding.md) |
| Asset enrichment | Enrich raw logs with device, user, vulnerability, misconfiguration, alert, or cloud context from the Asset Inventory, at ingest or at query time | [`references/asset-enrichment.md`](references/asset-enrichment.md) |
| UEBA behavioural anomaly detection | Baseline ANY security or non-security signal per (action, principal) and detect z-score deviations: SPIKE, DROP, SILENT, NEW-BEHAVIOR. Run interactively to investigate, or deploy a baseline lookup, a scheduled PowerQuery rule, a nightly refresh, and a dashboard | [`references/ueba-anomaly-detection.md`](references/ueba-anomaly-detection.md) |
| Ingest health monitoring (per device) | Per-device ingest health (per firewall, endpoint, server) on a 7-day hour-of-day seasonal baseline rebuilt daily: volume spike/drop, ingest lag, ingest loss, and parser drift, with a dashboard and email notifications | [`references/ingest-health-monitoring.md`](references/ingest-health-monitoring.md) |
| Custom detection exclusions | Suppress known-good noise in a STAR Custom Detection rule over a third-party or EDR source, for all three rule types: single-event and correlation rules carry the exclusion as an inline `AND NOT (...)` negative list; scheduled rules key against a CSV exclusion list (assets by IP/CIDR/host, or custom domains/users/values) via a lookup anti-join, with an exclusion-effectiveness dashboard | [`references/custom-detection-exclusions.md`](references/custom-detection-exclusions.md) |
| Risk-Based Alerting (RBA) | Publish noisy-but-interesting observations as low-noise risk events into a `risk` index, accumulate risk per user/host object amplified by asset risk factors, and fire one high-fidelity alert on a 24h cumulative-score or 7d multi-MITRE-tactic threshold. Deploys contributors, a risk-factor table, a scheduled collector flow, four incident rules, and a dashboard | [`references/risk-based-alerting.md`](references/risk-based-alerting.md) |
| Detection as Code (DaC) | Manage Custom Detection rules from Git with the console's native Detection as Code engine: YAML rules plus a manifest per console, adopt existing rules with `dac_export`, review with `dac_diff` on pull request, apply on merge through the official SentinelOne `detection-as-code` reference workflow (GitHub Actions; CLI mode for GitLab and Azure) | [`references/detection-as-code.md`](references/detection-as-code.md) |
| Custom detections with MITRE mapping | Solution for custom detections to carry MITRE mapping. STAR rules have no MITRE field, so their alerts show no ATT&CK tactic or technique. Render a small rule spec into a scheduled Hyperautomation watchdog that runs the detection query and posts the UAM alert with the MITRE mapping attached, so `mitreTactics` / `mitreTechniques` are populated like a library-rule alert | [`references/custom-detection-mitre-mapping.md`](references/custom-detection-mitre-mapping.md) |
| Query slicing | Run long-window PowerQueries as parallel time slices through the LRQ API and merge the results client-side: about 5 s instead of 21 to 40 s for a 30-day aggregate, with identical totals. Ships a zero-dependency runner that scripts and deployers vendor | [`references/query-slicing.md`](references/query-slicing.md) |
| Alert noise reduction | Find the (source, signature) pairs flooding the alert queue, separate ingested and already-actioned noise (block/drop/sinkhole/reset) from real S1 detections, recommend an ingestion-severity filter, auto-resolve already-mitigated alerts with a note, optionally preserve signal-worthy categories as one correlation rule, and ship a noise-vs-signal dashboard. Product/source/signature/action values are discovered live; nothing is hardcoded | [`references/alert-noise-reduction.md`](references/alert-noise-reduction.md) |
| Unprotected endpoints report | Find Network Discovery devices with no SentinelOne agent, split into deploy-ready, agent support unknown and cannot-take-an-agent, with breakdowns and Sentinel Deploy remediation, as a read-only report (optional dashboard template) | [`references/unprotected-endpoints.md`](references/unprotected-endpoints.md) |
| Case Management onboarding | Turn on automatic case creation for an account or site: check whether the scope inherits its creation rules (unlink only on your yes), deploy six starter rules mapped to MITRE ATT&CK tactics with grouping and default tasks, and prove them with a test alert that must open a case | [`references/case-management-onboarding.md`](references/case-management-onboarding.md) |
| Detection testing | Prove a detection before it goes live: platform coverage first, real-data validation with field coverage, query proof with tagged synthetic events, alert proof with a temporary rule, real-telemetry proof with harmless lookalikes on Windows and Linux test endpoints, native versus custom, A/B against the current rule, and evidence labelled simulated or real | [`references/detection-testing.md`](references/detection-testing.md) |
| PQC readiness (cryptographic exposure) | Show where quantum-vulnerable cryptography sits and how far post-quantum migration has gone: runtime signals from native EDR telemetry with no collector, plus a read-only RemoteOps crypto inventory delivered to the Data Lake, a three-tab dashboard (runtime, inventory, migration planning), coverage checks and optional detection drafts | [`references/pqc-readiness.md`](references/pqc-readiness.md) |
| RemoteOps results to SDL | Run a Data Collection script on explicit endpoints and land its results in the Data Lake as structured events with no parser: prerequisites, the execute call, guardrails and approval, the landing schema, judging delivery by records, troubleshooting | [`references/remoteops-to-sdl.md`](references/remoteops-to-sdl.md) |
| Incident post-mortem report (offline HTML) | Turn an incident on one or more hosts into a customer-owned, self-contained HTML post-mortem (prints to PDF) plus guarded Markdown, built read-only from the console and the Data Lake with the Python standard library: tenant and read-only verification, console context, application baseline, per-host telemetry with a coverage manifest, isolated per-host analysis, a verbatim query annex, and a guard against vendor branding | [`references/incident-postmortem.md`](references/incident-postmortem.md) |

## Outcomes

What the solutions deliver, framed as the result rather than the mechanism:

| Outcome | How |
|---|---|
| Onboard any new data source in minutes | Data source onboarding takes a raw, unreadable stream to OCSF-normalised, parsed, dashboarded, and detection-covered in a single session. Coverage stops being gated by quarters of engineering backlog. |
| Detections and threat response ship with the source | Onboarding deploys MITRE-mapped detections and a SOC threat-response playbook alongside the new source, so a feed is protected the day it goes live, not weeks later. |
| Every alert and log arrives with business context | Asset enrichment attaches device, user, vulnerability, misconfiguration, alert, and cloud context at ingest or query time, so investigations and the alert queue prioritise by business impact with no manual lookup. |
| Catch behavioural anomalies on any signal, no per-source code | UEBA baselines per (action, principal) on any security or non-security source and scores the live window with a z-score, surfacing spikes, drops, entities that went silent, and first-seen behaviour. Deploys as a persisted baseline, a scheduled rule, a nightly refresh, and a dashboard. |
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
in the Solutions table above and in `SKILL.md`, and name the solution in the `SKILL.md` frontmatter
description so it triggers. A human guide under `docs/solutions/<solution>.md` linked from the repo
README is recommended.
