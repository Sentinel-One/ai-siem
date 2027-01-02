# Packaged solutions

The `sdl-solutions` skill deploys each of these from one short prompt. It collects a few
parameters, previews what it will build, then deploys and validates. Each guide lists example
prompts under "Run it with one prompt".

| Solution | What it does |
|---|---|
| [Data source onboarding](./data-source-onboarding.md) | Onboard a raw source end to end (OCSF, enrichment, dashboard, detections, threat-response flow) from one prompt |
| [Asset enrichment](./asset-enrichment.md) | Enrich raw logs with device/user/vuln/alert context from the Asset Inventory |
| [UEBA anomaly detection](./ueba-anomaly-detection.md) | Baseline ANY signal per (action, principal) and detect ten classes of behavioural anomaly (robust percentile scoring by default), deployed as a baseline lookup, scheduled rule, nightly refresh, and dashboard |
| [Ingest health monitoring](./ingest-health-monitoring.md) | Per-device ingest health (per firewall/endpoint/server) on a 7-day hour-of-day baseline: volume spike/drop, ingest lag, ingest loss, parser drift, with a dashboard and email notifications |
| [Custom detection exclusions](./custom-detection-exclusions.md) | Suppress known-good noise in a STAR Custom Detection rule, built as a single-event or correlation rule (inline hardcoded exclusion) or a scheduled rule (CSV lookup anti-join + effectiveness dashboard); asks the rule type first |
| [Risk-based alerting](./risk-based-alerting.md) | Risk-Based Alerting in SDL, publish noisy observations as risk events into a `risk` index, accumulate risk per user/host object amplified by asset risk factors, and fire one high-fidelity alert on a 24h cumulative-score or 7d multi-MITRE-tactic threshold; deploys contributors, factor table, collector flow, four incident rules, and a dashboard |
| [Detection as Code](./detection-as-code.md) | Detection as Code. Manage Custom Detection rules from Git with the console's native Detection as Code engine: YAML rules plus a manifest per console, adopt existing rules with `dac_export`, review with `dac_diff` on pull request, apply on merge through the official SentinelOne `detection-as-code` reference workflow (GitHub Actions; CLI mode for GitLab and Azure) |
| [Alert noise reduction](./alert-noise-reduction.md) | Reduce alert-queue noise, find the sources and signatures flooding the queue, separate ingested and already-actioned noise from real detections, recommend an ingestion-severity filter, auto-resolve already-mitigated alerts with a note (an automatic alert action rule or a Hyperautomation flow), and ship a noise-vs-signal dashboard; all product/source/signature/action values discovered live |
| [Unprotected endpoints report](./unprotected-endpoints.md) | Unprotected endpoints report. Network Discovery devices with no SentinelOne agent, split into deploy-ready, agent support unknown and cannot take an agent, with Sentinel Deploy remediation; read-only, with an optional dashboard |
| [Custom detections with MITRE mapping](./custom-detection-mitre-mapping.md) | Custom detections that carry MITRE ATT&CK mapping, through a watchdog alert, where a rule cannot carry it natively |
| [Query slicing](./query-slicing.md) | Run a long-window PowerQuery as parallel time slices and merge the results |
| [Case Management onboarding](./case-management-onboarding.md) | Turn on automatic case creation for an account or site with starter rules |
| [Detection testing](./detection-testing.md) | Prove a detection on real data, synthetic events and an alert before it goes live |
| [PQC readiness](./pqc-readiness.md) | PQC readiness, where quantum-vulnerable cryptography sits, from EDR runtime signals and a RemoteOps inventory |
| [RemoteOps results to SDL](./remoteops-to-sdl.md) | Land RemoteOps Data Collection script output in the Data Lake as structured events |
| [Incident post-mortem report](./incident-postmortem.md) | A customer-owned, offline HTML incident post-mortem built read-only from the console and the Data Lake |
