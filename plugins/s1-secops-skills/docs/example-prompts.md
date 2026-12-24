# Example prompts

These are real questions you can ask. The assistant picks the right skill automatically.

**Keep them short.** The skills carry the constraints, so you do not have to. You never need to write "put the predicate in `where (...)`", "`now()` is nanoseconds", "use chained group not `estimate_distinct`", or "validate before deploying". Those are defaults. If you find yourself typing a constraint into a prompt, that is a gap in the skill, not a habit worth keeping, so raise it.

## Threat hunting

- *"Hunt for any process that opened a connection to a non-RFC1918 IP in the last 7 days; show me top endpoints by hit count"*
- *"Write a PowerQuery that finds lsass memory reads by non-system processes"*
- *"Are there any HIFI indicators for Mimikatz or BloodHound on my tenant in the last 30 days?"*
- *"Find PowerShell scripts that encoded a Base64 command, group by endpoint"*
- *"Show me the top 20 destination IPs for outbound connections from Windows servers this week"*
- *"Write a STAR detection rule that fires when a script interpreter spawns a network tool"*
- *"Impossible travel for the last 24 hours"* (geo-velocity in km/h, computed without a `| join`, which would pair arbitrary rows)

## Proactive threat hunting (threat-hunter)

- *"Hunt across all our logs for the last 7 days, every ATT&CK tactic, and tell me what no alert caught"*
- *"Which of our open CVEs are KEV-listed, and is there any sign of exploitation on the affected hosts?"*
- *"Show me our ATT&CK coverage: which techniques our logs can see, and where the blind spots are"*
- *"Hunt for signs of ransomware staging across every source this week"*
- *"Run the hunter every morning and report only new findings"*

How it works, its coverage, and its limits: [docs/threat-hunter.md](./threat-hunter.md).

## Detection engineering (detection-lab)

- *"Write a detection for someone disabling Defender real-time protection with PowerShell, and prove it fires"*
- *"Turn this hunt into an alert and tell me which rule type it should be"*
- *"Alert when Defender is disabled and then the Security log is cleared on the same host"* (a correlation rule)
- *"Create a First Seen rule for a new country per user sign-in"*
- *"Convert this Sigma rule into a SentinelOne detection and prove it fires"*
- *"Convert this Splunk security-content rule to a SentinelOne detection and prove it fires"*
- *"Prove this rule fires before we turn it on"*
- *"This rule is too noisy. Is excluding this service account safe? Show me the evidence"*
- *"Migrate SDL monitor `<monitor label>` to a detection rule and prove it fires on the test account"*
- *"Here are 40 PowerQueries from our hunt library. Dedupe them and tell me which should be detections"*

### detections.ai content

- *"Pull detections for LSASS credential dumping from detections.ai and turn the best one into a SentinelOne rule"*
- *"Which detections.ai detections for `<CVE>` can run on our sources, and which cannot?"*
- *"Put the indicators from the detections.ai hunt pack for `<CVE>` in our IOC store and alert on any match"* (plan on about an hour for the first match)
- *"Hunt for `<campaign>` using the detections.ai hunt package and report the blind spots"*

How it works, with use cases and more prompts: [docs/detection-lab.md](./detection-lab.md) and [docs/detections-ai.md](./detections-ai.md).

## Behavioural baselining and anomaly detection

- *"Build a 30-day behavioural baseline for Okta and show me anomalies for today"*
- *"Run a day-of-week-stratified baseline on FortiGate and surface devices with unusual traffic patterns"*
- *"Which CloudTrail roles are silent today that were active every day last week?"*
- *"Find users in Google Workspace whose activity volume today is more than 3 standard deviations from their typical day"*
- *"Detect anomalies across all my SaaS sources and rank them by composite z-score"*
- *"Establish a baseline for SentinelOne process activity per endpoint and find spikes since this morning"*
- *"Build me a STAR rule body that uses a stored baseline lookup table to detect login spikes"*

## Alert and threat management

- *"List all open threats created in the last 24 hours, sorted by confidence"*
- *"Show me unresolved UAM alerts with severity High or Critical from today"*
- *"Add a note to alert ID `abc123` saying it was reviewed and is a false positive"*
- *"Isolate endpoint `DESKTOP-XYZ` and create an IOC for its SHA1 hash `aabbcc...`"*
- *"How many threats were mitigated vs unresolved this week, broken down by site?"*
- *"Get me the details for alert ID `xyz` including any associated agent and threat info"*

## Dashboards

- *"Build me a SOC overview dashboard with: threat timeline by confidence, top 10 noisiest endpoints, failed logins over time, and outbound connection breakdown by direction"*
- *"Create a Purple AI usage dashboard showing queries by analyst and a timeline of usage"*
- *"Add a honeycomb panel to my dashboard showing file creation activity by endpoint"*
- *"Build an O365 tab for my audit dashboard with login failures by user and country"*
- *"Deploy my dashboard JSON to SDL at `/dashboards/soc-overview`"*

UQL and inventory, on `| datasource` rather than the event stream:

- *"Build a SOC leader alert dashboard"*
- *"Build a vulnerability management dashboard"*
- *"Add an identity tab to `SOC Leader Alert Operations`"*
- *"Fix the broken panels on `<dashboard>`"* (checks the XDR scope rule, the visual's column contract and hyphens in transposed values on its own)
- *"This panel is blank but the query returns rows"*
- *"Show me dashboards in this account that already use `| datasource`"*
- *"Exact distinct count of assets with alerts"*
- *"UQL query for open Critical alerts older than 14 days, grouped by owner"*

## Log parsers

- *"Write an SDL parser for this Palo Alto syslog sample: `<paste log>`"*
- *"I have a CEF log from CrowdStrike: create a parser with OCSF field mapping"*
- *"My FortiGate parser isn't extracting the destination IP correctly, here's the JSON: `<paste parser>`"*
- *"Validate my parser and ingest a test event to confirm the fields look right"*

## Data lake operations

- *"List all configuration files on my SDL tenant under `/dashboards/`"*
- *"Ingest this JSON array of events into SDL with the source name `custom-app`"*
- *"Run this PowerQuery against my tenant and return the results as a table: `<query>`"*
- *"Download the current version of my `/logParsers/fortinet-fortigate` parser"*

## SOC investigation and triage

- *"Start a new investigation session: enumerate live data sources and pull today's open alerts"*
- *"Triage alert ID `abc123`: get the full details, check notes and history, enrich any IOCs through threat intelligence, and give me a verdict"*
- *"Enrich this file hash `aabbccdd...`: detection ratio, behavioural analysis, C2 infrastructure, and threat actor attribution"*
- *"Pivot on IP `1.2.3.4`: what malware communicates with it, what domains resolve to it, and is it associated with any APT group?"*
- *"Cross-correlate this IOC across all connected data sources: check firewall, Okta, Zeek, and CloudTrail for any trace of `1.2.3.4`"*
- *"Check endpoint `DESKTOP-XYZ` for anomalies: run the full anomaly checklist across process, network, and identity data"*
- *"Apply the MITRE ATT&CK framework to what we've found so far: what techniques are mapped and where are the detection gaps?"*
- *"Score the current investigation using the cross-source anomaly framework and tell me if we should escalate to IR"*

No alert ID at all (SWEEP mode, alert-agnostic):

- *"Find the MITRE TTPs in my logs from last week"*
- *"Sweep the last 7 days, no alert ID"*
- *"What techniques are in my telemetry, and which are just our BAS agent?"*

## Reporting

- *"Write a SOC Leader report for this investigation as a Word document: executive summary, incident timeline, IOC table with threat-intel verdicts, MITRE mapping, root cause, and recommendations"*
- *"Generate a weekly threat summary for SOC leadership covering alerts triaged, true positives confirmed, top IOCs, and any active campaigns"*
- *"Produce an IOC table for all indicators found in the last 24 hours, including threat-intel verdict, detection ratio, and threat actor attribution"*
- *"Give me an executive-level summary of the firewall beaconing pattern we found: one paragraph, business risk focus, no jargon"*

## Hyperautomation workflows

- *"Build a workflow that isolates an endpoint and sends a Slack notification when a Ransomware indicator fires"*
- *"Create a scheduled workflow that runs every morning and sends a summary of overnight threats by email"*
- *"Write a webhook workflow that creates an IOC from an incoming threat intel feed payload"*
- *"Design a playbook: on a Critical alert, add a note, escalate the site status, and page the on-call analyst"*

**Human in the loop (interaction forms).** Pause a running workflow, hand a person a structured form, and use their submitted values in later actions. Full reference: [hyperautomation/references/interaction-forms.md](../skills/hyperautomation/references/interaction-forms.md):

- *"Before isolating the host, ask the on-call analyst for a justification and a ticket number, and only isolate if they approve"*
- *"Pause the triage flow and let an analyst classify the alert and paste any extra IOCs they found"*
- *"Email the asset owner a form asking them to confirm they own the device and describe the activity"*
- *"Collect a maintenance window and target scope from the change approver before running the remediation"*

Requires platform S-26.2.6 or later. Field types are text, number, JSON, email, date, time and checkbox; there is no file upload. The respondent needs view permission on the origin workflow, so this is for internal responders rather than arbitrary external recipients.

**Autonomous SOC (auto-investigate and respond).** The canonical investigate-decide-respond pattern, with reusable response snippets and dynamic dispatch, lives in [hyperautomation/references/autonomous-soc-template.md](../skills/hyperautomation/references/autonomous-soc-template.md):

- *"Build an autonomous SOC workflow that investigates and responds to alerts on its own"*
- *"Auto-triage every high/critical alert, add a verdict note, open a ticket, and remediate"*
- *"On a ransomware alert, isolate the device and notify the SOC; auto-close false positives and escalate real threats"*
- *"Let an LLM pick isolate vs quarantine vs close-as-false-positive per alert"*
- *"Auto-investigate every ransomware alert with Purple AI, then email me the findings and let me approve the remediation"*

## Packaged solutions

Each packaged solution's guide has its own prompts under "Run it with one prompt". The guides are
listed in [solutions/README.md](./solutions/README.md).
