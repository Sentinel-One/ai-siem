# AI-SIEM Repository – A SentinelOne GitHub Forge Project

> A community‑driven, SentinelOne‑assisted library of **parsers, dashboards, detections & response playbooks** that supercharge the Singularity Platform.

---

## Important Note 

Sentinel-One AI-SIEM repository is a community-driven, open source project designed to streamline the deployment and use of the SentinelOne's AI SIEM. While not a formal SentinelOne product, Sentinel-One AI-SIEM repository is maintained by SentinelOne and supported in partnership with the open source developer community.

## Why this repository exists  
* Unite scattered content and eliminate “hunt‑the‑snippet” time for engineers and customers.  
* Enforce automated quality gates so every artifact is production‑ready.  
* Foster an open ecosystem where field teams, partners, and customers co‑create knowledge objects.

---

## Repository layout
```
ai-siem/                # AI SIEM core structure (400+ components)
  ├── dashboards/      # Visualizations (89 dashboards with metadata)
  │   └── community/   # Community-contributed dashboards
  ├── detections/      # Detection rules (11 detections with metadata)
  │   └── community/   # Community-contributed detection rules
  ├── monitors/        # Python monitoring scripts for Dataset Agent (log_gen, maxmind, powerquery)
  ├── pipelines/       # Data Pipelines templates
  │   ├── push/        # Vendor pushes to us (syslog/CEF/LEEF/KV or direct HEC)
  │   │   ├── syslog/<vendor>/<product>/
  │   │   └── hec/<vendor>/<product>/
  │   ├── pull/        # We fetch from the vendor (REST API or object store)
  │   │   ├── api/<vendor>/<product>/
  │   │   └── object_store/<vendor>/<product>/
  │   └── community/
  │       └── transform_ocsf/<vendor>/<product>/  # OCSF normalization overlays
  ├── parsers/         # Parsing logic and configurations (171 parsers)
  │   ├── community/   # 153 community parsers (*.conf + metadata)
  │   └── sentinelone/ # 18 official marketplace parsers (*.conf + metadata)
  ├── workflows/       # Automated playbooks and responses (25+ workflows with metadata)
  ├── plugins/         # Claude plugins (skills bundled for Cowork / Claude Code)
  │   └── s1-secops-skills/  # 9 SentinelOne SecOps skills + built .plugin/.skill bundles
  └── mcp/             # SentinelOne MCP server (Node.js) + container build
```

---

## Quick start
1. **Clone** the repo and select the folder that matches your use‑case.  
2. **Import** dashboards (`*.conf` or `*.json`) or rules (`*.conf`) into your Singularity console.  
3. **Choose** between community parsers or official SentinelOne marketplace parsers.  
4. **Deploy** parsers using the included metadata.yaml for proper configuration.  


---

## Contribution guide ##
See [CONTRIBUTING.md](CONTRIBUTING.md) for the full guide. In short:

1. Fork the repo and create a feature branch.  
2. Name files `vendor-usecase-vX.Y.<ext>` (e.g., `zscaler_http_access-v1.0.s1ql`) and add a matching `metadata.yaml`.  
3. Include or update sample logs under `tests/fixtures`.  
4. Open a Pull Request. CI runs TruffleHog secret scanning, and any finding, verified or unverified, fails the check. For a false positive, add an inline `trufflehog:ignore` comment on that line, or, for a whole file, an entry with a reason in `.github/trufflehog-exclude.txt`.  
5. At least one owner review is required before merge.

Participation is governed by our [Code of Conduct](CODE_OF_CONDUCT.md). Report security issues privately per [SECURITY.md](SECURITY.md).


---

## Automation & quality gates
| Stage        | What it does |
|--------------|--------------|
| Secret scan  | TruffleHog scans every push and pull request to `main` for secrets, verified or unverified. A hit fails the check, comments on the PR, and on `main` opens a `secret-scan` issue. |
| Review       | At least one code owner (see `.github/CODEOWNERS`) must approve before merge. |
| Dependencies | Dependabot proposes weekly updates for GitHub Actions and the `monitors/` Python requirements. |
| Release      | Each clean push to `main` creates the next `v_1_N_0` git tag and a GitHub Release (`v1.N.0`) with auto-generated notes and a zip of the repository. |

---

## Community recognition
Quarterly awards for **Top Contributor**, **Most Interesting Use‑Case**, and **Best Dashboard** keep momentum high. All merged PRs count toward the public leaderboard—watch the PartnerOne newsletter for shout‑outs!

See everyone who has contributed in [CONTRIBUTORS.md](CONTRIBUTORS.md). Thank you!

---

## Roadmap & KPIs
* **MVP v1.0** public launch at OneCon.  
* ≥ 200 GitHub ⭐ stars, 30 external PRs, and 40 % tenant adoption within the first 12 months.  
* Continuous sprint cadence with KPI reviews every quarter.

---

## License
Released under the **GNU Affero General Public License v3.0 (AGPL-3.0)** – ensuring that all modifications and network use remain open source. See the [LICENSE](LICENSE) file for details.

---

## Monitors Installation Guide

### Dataset Agent Integration
The monitors directory contains Python scripts for use with the Dataset Agent:
- **log_gen.py** - Generate test logs for various vendor formats (Cisco, Windows DNS)
- **maxmind.py** - MaxMind GeoIP enrichment for IP addresses
- **powerquerymonitor.py** - PowerQuery monitoring capabilities

### Installation Steps
1. Install the monitor Python dependencies once, before enabling any monitor.
   The monitors do not install packages at runtime (that would run `pip
   install` as root on every agent restart), so the operator installs them
   out of band into the agent's Python environment:
   ```bash
   pip install --require-hashes -r monitors/requirements.txt
   ```
   `monitors/requirements.txt` is a fully hash-locked resolution (`--require-hashes`
   compatible); regenerate it from `monitors/requirements.in` with
   `pip-compile --generate-hashes` if the pins change.

2. Copy monitor files to Dataset Agent directory:
   ```bash
   cp monitors/*.py /usr/share/scalyr-agent-2/py/scalyr_agent/builtin_monitors/
   ```

3. Configure the agent by editing `/etc/scalyr-agent-2/agent.json`:
   ```json
   monitors: [
     {
       "module": "scalyr_agent.builtin_monitors.log_gen",
       "logs": "/tmp/logs/*",
       "type_array": "['cisco', 'windows_dns']",
       "parser": "json",
       "time_pattern": "(?P<date>(\\d+ \\w+ \\d+|\\d+\\/\\d+\\/\\d+)) (?P<time>(\\d{2}:\\d{2}:\\d{2}\\.\\d{3}|\\d+:\\d+:\\d+ \\w+))",
       "sampling_rate": ".2"
     }
   ]
   ```

4. Start the Dataset Agent:
   ```bash
   scalyr-agent-2 start
   ```

---

## Pipelines

The `pipelines/` directory holds Data Pipelines templates for SentinelOne
AI SIEM, organized by ingest mode:

- `pipelines/push/{syslog,hec}/<vendor>/<product>/` — vendor pushes events to us
- `pipelines/pull/{api,object_store}/<vendor>/<product>/` — we fetch from the vendor
- `pipelines/community/transform_ocsf/<vendor>/<product>/` — OCSF normalization
  overlays that run on top of upstream-ingested data

The full directory taxonomy, required `metadata.yaml` fields, and naming
conventions are documented in [`pipelines/community/README.md`](pipelines/community/README.md).

### Installing a community pipeline

1. Navigate to the relevant `pipelines/{push,pull}/<mode>/<vendor>/<product>/`
   or `pipelines/community/transform_ocsf/<vendor>/<product>/` directory.
2. Import the JSON template into your Data Pipelines instance, or apply the Lua
   serializer to the appropriate transform stage.
3. Update authentication credentials per the `metadata.yaml` `dependencies`
   block.
4. Configure the SentinelOne AI SIEM HEC destination:
   - **HEC token** — replace the placeholder in the import.
   - **Endpoint URL** — verify regional endpoint
     (default `https://ingest.us1.sentinelone.net`).
5. Deploy and activate.

---

## Workflows / Hyperautomation

Community response playbooks and Hyperautomation workflows are located in [`workflows/community/`](workflows/community/).

Workflows follow a standard documentation approach:
- Vendor-first folder structure with per-workflow subfolders
- Consistent `metadata.yaml`
- **Mermaid.js** diagrams for clear visualization of logic, decisions, and orchestration steps

**Credit to Mermaid.js**: All diagrams are powered by the open-source **[mermaid-js/mermaid](https://github.com/mermaid-js/mermaid)** project. Huge thanks to the mermaid-js community and maintainers for making version-controlled, beautiful workflow documentation possible directly in Markdown.

See [`workflows/community/README.md`](workflows/community/README.md) for the full documentation standard and examples.

---

## SentinelOne SecOps skills

Nine Claude skills for SentinelOne SecOps, bundled in `plugins/s1-secops-skills/` for Cowork and Claude Code:

- **powerquery**: author, debug, and run PowerQuery (Deep Visibility / SDL hunts, STAR rule bodies).
- **mgmt-console-api**: query and act on the S1 Management Console API (threats, alerts, cases, agents, IOCs, RemoteOps, UAM).
- **sdl-api**: read data and manage SDL configuration files (parsers, dashboards, lookups) via the SDL API.
- **sdl-dashboard**: create, edit, and deploy SDL dashboard JSON.
- **sdl-log-parser**: author and validate SDL log parsers.
- **sdl-solutions**: deploy packaged SDL solutions from one prompt. Sixteen solutions, each with a guide in [`docs/solutions/`](plugins/s1-secops-skills/docs/solutions/):
  - [Data source onboarding](plugins/s1-secops-skills/docs/solutions/data-source-onboarding.md): raw stream to OCSF, enrichment, dashboard, MITRE detections, threat response.
  - [Asset enrichment](plugins/s1-secops-skills/docs/solutions/asset-enrichment.md): device and user context from the Asset Inventory.
  - [UEBA anomaly detection](plugins/s1-secops-skills/docs/solutions/ueba-anomaly-detection.md): behavioural baselines with SPIKE, DROP, SILENT and NEW-BEHAVIOR detections.
  - [Ingest health monitoring](plugins/s1-secops-skills/docs/solutions/ingest-health-monitoring.md): per-device volume, lag, loss and parser drift.
  - [Custom detection exclusions](plugins/s1-secops-skills/docs/solutions/custom-detection-exclusions.md): suppress known-good noise in all three STAR rule types.
  - [Risk-Based Alerting](plugins/s1-secops-skills/docs/solutions/risk-based-alerting.md): accumulate risk per user or host and alert on thresholds.
  - [Detection as Code](plugins/s1-secops-skills/docs/solutions/detection-as-code.md): Custom Detection rules as YAML in Git, previewed and applied by the console's native Detection as Code engine.
  - [Alert noise reduction](plugins/s1-secops-skills/docs/solutions/alert-noise-reduction.md): find noisy sources, filter ingestion, auto-resolve actioned noise.
  - [Custom detections with MITRE mapping](plugins/s1-secops-skills/docs/solutions/custom-detection-mitre-mapping.md): STAR rules cannot carry ATT&CK, so an HA watchdog raises the alert with tactics and techniques attached.
  - [Query slicing](plugins/s1-secops-skills/docs/solutions/query-slicing.md): run a long-window PowerQuery as parallel time slices (a 30-day aggregate in about 5 s instead of 21 to 40 s).
  - [Unprotected endpoints report](plugins/s1-secops-skills/docs/solutions/unprotected-endpoints.md): Network Discovery devices with no SentinelOne agent, split into deploy-ready, agent support unknown and cannot take an agent, with an optional dashboard.
  - [Case Management onboarding](plugins/s1-secops-skills/docs/solutions/case-management-onboarding.md): starter case creation rules mapped to MITRE ATT&CK tactics, with grouping and default tasks, proven end to end with a test alert.
  - [Detection testing](plugins/s1-secops-skills/docs/solutions/detection-testing.md): prove a detection before it goes live: platform coverage, real-data validation, synthetic and real-telemetry proof, alert proof and A/B against the current rule.
  - [PQC readiness](plugins/s1-secops-skills/docs/solutions/pqc-readiness.md): where quantum-vulnerable cryptography sits, from native EDR runtime signals and a RemoteOps crypto inventory in the Data Lake, with migration guidance.
  - [RemoteOps results to SDL](plugins/s1-secops-skills/docs/solutions/remoteops-to-sdl.md): run a Data Collection script on explicit endpoints and land its results in the Data Lake as structured events, with no parser.
  - [Incident post-mortem report](plugins/s1-secops-skills/docs/solutions/incident-postmortem.md): a customer-owned offline HTML report of an incident, built read-only from the console and the Data Lake.
- **hyperautomation**: build and export Hyperautomation (SOAR) workflow JSON, using the packaged action library (3,690 actions across 226 integrations) and the 156 marketplace templates, searched locally.
- **soc-investigator**: autonomous DFIR investigation over S1 alerts, cases and third-party sources.
- **threat-hunter**: proactive, alert-free hunting across every connected source and ATT&CK tactic, plus threat-led hunting from the tenant's own exploitable CVEs, reported as an offline HTML report.

**Current release:** plugin **1.4.11** (a Threat Hunter skill for proactive and CVE-led hunting, an incident post-mortem report solution, Remote Shell guidance, SOC Investigator EDR field corrections and a named User-Agent on every Python helper; [what changed](plugins/s1-secops-skills/docs/upgrading.md#167-to-168-plugin-1411)), Docker image **`sentinelone/secops-mcps:1.6.8`** (runs `s1-secops-mcp` 1.6.8: PowerQuery runs retry throttling and expired queries, `s1_api_post` can write large responses to a file, a named User-Agent on every request and a launcher that exits with its container, next to the PowerQuery, UAM, Case Management, Detection as Code, Asset Inventory and built-in Purple AI, VirusTotal and Shodan tools). Credentials live in the OS keychain; coming from 1.5.x, re-run `install` and follow the [1.5.7 to 1.6.0 upgrade guide](plugins/s1-secops-skills/docs/upgrading.md#157-to-160). What changed: [release notes 1.6.8](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.6.8.md) and [1.6.7](plugins/s1-secops-skills/docs/release-notes/RELEASE_NOTES_v1.6.7.md). Install and upgrade: [plugin README](plugins/s1-secops-skills/README.md), [docs/installation.md](plugins/s1-secops-skills/docs/installation.md), [docs/upgrading.md](plugins/s1-secops-skills/docs/upgrading.md).

See [`plugins/s1-secops-skills/docs/skills.md`](plugins/s1-secops-skills/docs/skills.md) for details.

## Getting help
Open an issue. Office hours TBD based on requests.


```yaml
## Metadata requirements per configuration type:

# Workflows
# File: metadata.yaml
metadata_details:
  purpose: "Describe the outcome, integrations, and components that need to be preconfigured"
  trigger_type: "alert | manual"
  integration_dependency: "Describe the 3rd party integrations needed to run this activity. Mention if licensing or additional features are required."
  expected_actions_per_run: "Total number of steps in the workflow"
  human_in_the_loop: "yes | no – Does the workflow require human interaction?"
  required_products: "List SentinelOne products required (e.g., EDR, CWS, CNS, Vulnerability Management)"
  tags: "Optional tagging"
  version: "v1.0"

# Dashboards
# File: metadata.yaml
metadata_details:
  data_dependencies: "Specify datasource.name or OCSF field"
  required_fields: "Any additional fields needed beyond the extracted set"
  description: "What is the visualization helping to inform?"
  usecase_type: "Operational | Security | Compliance"
  usecase_action: "Formfill | Dashboard | Report | Trending and Analysis"
  tags: "Optional tagging"
  version: "v1.0"

# Detections
# File: metadata.yaml
metadata_details:
  purpose: "Detects a specific action from a SentinelOne component or third-party integration"
  mitre_tactic_technique: "Provide the MITRE Tactic and Technique (if known)"
  datasource: "Name of the dataSource.name field"
  search_type: "powerquery | star_rule | watchlist_alert"
  usecase_plus: "Explain how combining this data with others enhances detection"
  severity: "Information | Low | Medium | High"
  expected_alert_scenario: "What alert behavior should users expect?"
  performance_impact: "Describe the impact on system performance or security operations"
  tags: "Optional tagging"
  version: "v1.0"

# Parsers
# File: metadata.yaml
metadata_details:
  purpose: "Describe what the parser does and how it processes data"
  datasource_vendor: "AWS | Microsoft | GCP | Azure | other"
  dataSource: "Specify the value for dataSource.name"
  format: "gron | json | xml | raw | syslog"
  ingestion_method: "streaming | syslog | HEC | Agent Ingest"
  sample_record: "Example log or event that the parser handles"
  dependency_summary: "Dependencies required for this parser to function properly"
  performance_impact: "Any performance impact or caveats"
  tags: "Optional tagging"
  version: "v1.0"

# Monitors
# File: metadata.yaml
metadata_details:
  data_dependencies: "Relevant OCSF or custom fields used for triggering"
  monitor_type: "Threshold | Anomaly | Heartbeat | Availability"
  trigger_frequency: "Polling interval or triggering condition"
  expected_behavior: "Describe the action or alert that should result"
  tags: "Optional tagging"
  version: "v1.0"

# Pipelines
# File: metadata.yaml
# Schema applies to new pipelines; existing entries will be backfilled in a follow-up.
# Top-level `grade:` block is produced by the automated grader — do not hand-author.
metadata_details:
  vendor: "<canonical_vendor_key>"      # lowercase, underscored
  product: "<canonical_product_key>"    # lowercase, underscored
  ingest_mode: "HEC | Syslog | API Call | Other - {Explain, e.g. websocket, object store}"
  auth_type: "N/A | HEC Token | OAuth | API Key & Secret | Bearer Token | Basic | mTLS | IAM Role | Other - {Explain}"
  syslog_format: "CEF | LEEF | RFC5424 | RFC3164 | Vendor KV"   # optional, push/syslog/ only
  purpose: "What the pipeline ingests/transforms and into which OCSF classes"
  source_template: "Source template name as it appears in the pipeline manager"
  source_vendor: "Vendor display name"
  destination_template: "SentinelOne AI SIEM"
  destination_type: "SPLUNK_HEC_LOGS"
  transform_templates: "Description of OCSF / Lua serializer logic"
  input_schema: "Expected input record fields"
  output_schema: "Resulting OCSF event shape"
  scheduling: "Polling interval / event-driven / N/A"
  retry_behavior: "Backoff and failure handling"
  dependencies: "Auth credentials, IAM, queues, etc."
  performance_impact: "Throughput and tuning notes"
  tags: "Optional tagging"
  version: "v1.0"
```
