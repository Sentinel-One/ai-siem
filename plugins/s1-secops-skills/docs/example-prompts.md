# Example prompts

These are real questions you can ask, in any client. Each section names the skill that does the work.

- **Claude, Copilot, AWS Quick, ChatGPT, Codex and Grok Build** pick the skill for you. **In Gemini** you pick it before you send the prompt: see [What to ask](gemini-user-guide.md#what-to-ask) in the Gemini user guide. **In Grok on the web**, name the skill in your prompt.
- **Replace the values in angle brackets**, such as `<alert id>`, and the sample names and addresses.
- **Name the account or site** when your token reaches more than one.
- **(write)** marks a prompt that changes the tenant as written. Deploying, importing or proving what you build needs write access too: see [Ask for a change](#ask-for-a-change).

To check an install or an upgrade instead, use the [check prompts](validation-prompts.md).

**Keep them short.** The skills carry the constraints, so you do not have to. You never need to write "put the predicate in `where (...)`", "`now()` is nanoseconds", "use chained group not `estimate_distinct`", or "validate before deploying". Those are defaults. If you find yourself typing a constraint into a prompt, that is a gap in the skill, not a habit worth keeping, so raise it.

**Contents:** [Start of the day](#start-of-the-day) | [Alerts, cases and threats](#alerts-cases-and-threats) | [Investigation](#investigation) | [Threat hunting](#threat-hunting) | [PowerQuery](#powerquery) | [Detection rules](#detection-rules) | [Baselines and anomalies](#baselines-and-anomalies) | [Dashboards](#dashboards) | [Log parsers](#log-parsers) | [Data Lake files and events](#data-lake-files-and-events) | [Console API](#console-api) | [Workflows](#workflows) | [Packaged solutions](#packaged-solutions) | [Reports](#reports) | [Ask for a change](#ask-for-a-change)

## Start of the day

Skills: `mgmt-console-api`, `soc-investigator`.

- *"List the data sources in my tenant"*
- *"Show me the newest untriaged alerts"*
- *"Count the alerts from the last 24 hours by severity"*
- *"Triage today's open alerts and flag anything that needs action now"*
- *"Start a new investigation session: enumerate live data sources and pull today's open alerts"*

## Alerts, cases and threats

Skill: `mgmt-console-api`.

- *"List all open threats created in the last 24 hours, sorted by confidence"*
- *"Show me unresolved UAM alerts with severity High or Critical from today"*
- *"Isolate endpoint `DESKTOP-XYZ` and create an IOC for its SHA1 hash `aabbcc...`"* (write)
- *"How many threats were mitigated vs unresolved this week, broken down by site?"*
- *"Get me the details for alert `<alert id>`, including any associated agent and threat info"*
- *"Is alert `<alert id>` part of a case? Summarise the case"*
- *"Add the note `<text>` to alert `<alert id>` and read it back"* (write)
- *"What triggered alert `<alert id>`? Find the event behind it"*
- *"Create a draft automatic action that resolves blocked `<signature>` alerts with a note on `<site>`, and show me what it would match"* (write)

## Investigation

Skill: `soc-investigator`.

- *"Triage the newest critical alert. Read its notes and history first. Enrich every hash, IP address and domain. Give me a verdict, how confident you are, and the evidence for it. Do not change the alert"*
- *"Investigate alert `<alert id>`. Build the process tree, enrich the hashes and IP addresses, and give me a verdict with the evidence"*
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

## Threat hunting

**Across every source and ATT&CK tactic.** Skill: `threat-hunter`.

- *"Hunt across all our logs for the last 7 days, every ATT&CK tactic, and tell me what no alert caught"*
- *"What have AI agents done on our endpoints this week? Look for denied tool calls, skipped approvals and new MCP servers"*
- *"Which of our open CVEs are KEV-listed, and is there any sign of exploitation on the affected hosts?"*
- *"Show me our ATT&CK coverage: which techniques our logs can see, and where the blind spots are"*
- *"Hunt for signs of ransomware staging across every source this week"*
- *"Run the hunter every morning and report only new findings"*
- *"Hunt for persistence created in the last 7 days: scheduled tasks, services and Run keys. For each finding, give me the host, the user, the command line and the query that found it. List what you could not cover"*
- *"Sweep the last 7 days for these indicators: `<paste the indicators>`"*

How it works, its coverage, and its limits: [threat-hunter.md](./threat-hunter.md).

**One question at a time.** Skill: `powerquery`.

- *"Hunt for encoded PowerShell in the last 24 hours"*
- *"Which hosts talked to `<domain>` this week?"*
- *"Hunt for any process that opened a connection to a non-RFC1918 IP in the last 7 days; show me top endpoints by hit count"*
- *"Are there any HIFI indicators for Mimikatz or BloodHound on my tenant in the last 30 days?"*
- *"Find PowerShell scripts that encoded a Base64 command, group by endpoint"*
- *"Show me the top 20 destination IPs for outbound connections from Windows servers this week"*
- *"Impossible travel for the last 24 hours"* (geo-velocity in km/h, computed without a `| join`, which would pair arbitrary rows)

## PowerQuery

Skill: `powerquery`.

- *"Write a PowerQuery for failed logons by host"*
- *"Write a PowerQuery that finds lsass memory reads by non-system processes"*
- *"Why does this query return no rows?"* with the query pasted in
- *"Make this query faster"* with the query pasted in

## Detection rules

Skill: `detection-lab`. Name the test account or site. The skill asks before it writes anything.

**A new detection from a behaviour**

- *"Write a detection for someone disabling Defender real-time protection with PowerShell, and prove it fires"*
- *"Write a STAR detection rule that fires when a script interpreter spawns a network tool"*
- *"Write a detection for rundll32 dumping LSASS through comsvcs.dll and prove it fires on test account `<account id>`"*
- *"Alert when someone deletes shadow copies with vssadmin or wmic"*
- *"I want to know when a service account logs on interactively"*
- *"Alert when Defender is disabled and then the Security log is cleared on the same host"*
- *"Create a First Seen rule for a new country per user sign-in"*
- *"Make a detection for LSASS memory access with MITRE mapping and entities, so an analyst can triage it fast"*

**A hunt that should become an alert**

- *"This PowerQuery finds what I want. Turn it into an alert, and tell me which rule type it should be and why: `<paste the query>`"*
- *"Is a scheduled PowerQuery rule or a single-event rule better for 10 failed MFA pushes in 5 minutes?"*
- *"Lint my rule body before I deploy it"*

**Community and library content**

- *"Convert this Sigma, KQL or Splunk security-content rule into a SentinelOne detection, prove it fires, and tell me what you had to change"* with the rule pasted in

**Migrating SDL monitors**

- *"Review our monitors and tell me which can become detection rules, and what each one needs"*
- *"Migrate SDL monitor `<monitor label>` to a detection rule and prove it fires on the test account"*

**A library or export to rationalize**

- *"Here are 40 PowerQueries from our hunt library. Dedupe them and tell me which should be detections"*
- *"Which of these queries are discovery queries rather than rules?"*

**Sources**

- *"Which sources does this tenant ingest, including any found only by serverHost?"*
- *"Profile the Okta source: attribution coverage, event variants and ingestion latency"*
- *"Our sign-in logs arrive through two feeds. How much do they overlap, and which do our queries select?"*

**Enrichment for alerts and investigations**

- *"What context does a departing-employee investigation need, and which parts are native, set up or missing on our tenant?"*
- *"Show the enrichment matrix: identity, devices, data sensitivity, destinations, baselines and travel"*
- *"Enrich this sensitive Google Workspace download alert with who, which device, how sensitive and where it went"*

**Proving existing rules**

- *"Prove rule `<rule id>` fires on the test account before we turn it on"*
- *"Prove all four golden detections on account `<account id>` and give me the scores"*

**Tuning with evidence**

- *"This rule is too noisy. Is excluding `<service account or app>` safe? Show me the evidence"*
- *"This rule is too noisy. Tune it and show me what the change removes"*
- *"Can we shorten this rule's lookback to 5 minutes?"*
- *"How noisy is the native alert `<alert name>`, and would excluding `<asset>` hide anything real?"*
- *"Too noisy to alert on: where should this logic live to help investigations?"*
- *"Cache 30 days of this rule's source and sweep the threshold from 100 to 500 offline"*

**Review and deploy**

- *"Write up the packet for this detection for the SOC lead"*
- *"Deploy it to site `<site name>`"* (write)

**Without write access**

- *"Build the rule but don't write to the console"* (you get the payload and the packet as local files to import yourself)

### detections.ai content

**Find and choose**

- *"Search detections.ai for impossible-travel rules for Entra ID and tell me which ones our data can support"*
- *"Show me the three best detections.ai rules for Defender tampering, say why you would pick each, and build the best one for our data"*
- *"Pull detections for LSASS credential dumping from detections.ai and turn the best one into a SentinelOne rule"*
- *"Which detections.ai detections for `<CVE>` can run on our sources, and which cannot?"*

**Build and prove**

- *"Take detections.ai rule `<detection id or link>`, adapt it to our fields and prove it fires on test account `<account id>`"*
- *"Build this detections.ai Sigma rule, and tell me if it can ever match as written"*
- *"Build the rule from detections.ai rule `<id>` but don't write to the console"* (you get the payload and packet as files)

**Hunt**

- *"Hunt for `<campaign>` using the detections.ai hunt package and report the blind spots"*
- *"Sweep the indicators from the detections.ai report on `<CVE>` over the last 30 days"*

**Indicators**

- *"Put the indicators from the detections.ai hunt pack for `<CVE or campaign>` in our IOC store on account `<account id>` and alert on any match"* (write)
- *"Push the indicators from the detections.ai intel report on `<campaign>` to the IOC store on account `<account id>`, and prove a match raises an alert on test site `<site id>`"* (write). Plan on about an hour: the first match usually arrives 30 to 45 minutes after the upload
- *"Which detections.ai indicators are already in our IOC store?"*
- *"Refresh the detections.ai indicators we pushed last month before they expire"* (write)
- *"Show me what you dropped or held from the indicator list and why"*
- *"Build detections for `<CVE>` from detections.ai but leave the IOC store alone"*

**All of it at once**

- *"`<CVE>` is in the news. Get the detections.ai hunt package, hunt for it across our data, put its indicators in the IOC store on account `<account id>`, and build and prove its detections on test account `<test account id>`"*

How it works, with worked examples: [detection-lab.md](./detection-lab.md) and [detections-ai.md](./detections-ai.md).

## Baselines and anomalies

Skills: `mgmt-console-api`, `powerquery`. To deploy it as rules and a dashboard, see [UEBA anomaly detection](./solutions/ueba-anomaly-detection.md).

- *"Build a 30-day behavioural baseline for Okta and show me anomalies for today"*
- *"Run a day-of-week-stratified baseline on FortiGate and surface devices with unusual traffic patterns"*
- *"Which CloudTrail roles are silent today that were active every day last week?"*
- *"Find users in Google Workspace whose activity volume today is more than 3 standard deviations from their typical day"*
- *"Detect anomalies across all my SaaS sources and rank them by composite z-score"*
- *"Establish a baseline for SentinelOne process activity per endpoint and find spikes since this morning"*
- *"Build me a STAR rule body that uses a stored baseline lookup table to detect login spikes"*

## Dashboards

Skill: `sdl-dashboard`.

- *"Build me a SOC overview dashboard with: threat timeline by confidence, top 10 noisiest endpoints, failed logins over time, and outbound connection breakdown by direction"*
- *"Create a Purple AI usage dashboard showing queries by analyst and a timeline of usage"*
- *"Add a honeycomb panel to my dashboard showing file creation activity by endpoint"*
- *"Build an O365 tab for my audit dashboard with login failures by user and country"*
- *"Deploy my dashboard JSON to SDL at `/dashboards/soc-overview`"* (write)
- *"Design a dashboard for failed logons in the last 7 days. Run every panel query and show me the results"*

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

Skill: `sdl-log-parser`.

- *"Write an SDL parser for this Palo Alto syslog sample: `<paste log>`"*
- *"My FortiGate parser isn't extracting the destination IP correctly, here's the JSON: `<paste parser>`"*
- *"Validate my parser and ingest a test event to confirm the fields look right"* (write)
- *"Write a parser for these CEF log lines, with OCSF field mapping"* with sample lines pasted in
- *"Lint this parser"* with the parser pasted in

**From a machine that runs the SentinelOne agent.** Skills: `mgmt-console-api`, `sdl-log-parser`.

- *"Collect the IIS logs from `<server>` with the SentinelOne agent and parse them"* (write)
- *"Which log collection rules are on `<site>`, and is each one still sending events?"*

## Data Lake files and events

Skill: `sdl-api`.

- *"List all configuration files on my SDL tenant under `/dashboards/`"*
- *"Ingest this JSON array of events into SDL with the source name `custom-app`"* (write)
- *"Run this PowerQuery against my tenant and return the results as a table: `<query>`"*
- *"Download the current version of my `/logParsers/fortinet-fortigate` parser"*
- *"List the lookup files in my Data Lake"*
- *"Create the lookup file `/lookups/<name>.csv` with this content and read it back"* (write)

## Console API

Skill: `mgmt-console-api`.

- *"Which console API operation disconnects an agent from the network? Do not call it"* (answered from the bundled API reference, with no call to your tenant)
- *"List the agents on site `<site>` that have not checked in for 7 days"*

## Workflows

Skill: `hyperautomation`.

- *"Find the packaged action that posts a message to Slack"*
- *"Build a workflow that sends a summary of overnight alerts by email every morning. Show me the design first"*
- *"Build a workflow that isolates an endpoint and sends a Slack notification when a Ransomware indicator fires"*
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

Skill: `sdl-solutions`.

- *"Onboard our FortiGate logs end to end"* (write)
- *"What do I need to onboard `<source>` logs, from parser to dashboard and detections? Give me the plan first"*

Each solution's guide has its own prompts under "Run it with one prompt". The guides are listed in
[solutions/README.md](./solutions/README.md).

## Reports

Skill: `soc-investigator`.

- *"Write a SOC Leader report for this investigation as a Word document: executive summary, incident timeline, IOC table with threat-intel verdicts, MITRE mapping, root cause, and recommendations"*
- *"Generate a weekly threat summary for SOC leadership covering alerts triaged, true positives confirmed, top IOCs, and any active campaigns"*
- *"Produce an IOC table for all indicators found in the last 24 hours, including threat-intel verdict, detection ratio, and threat actor attribution"*
- *"Give me an executive-level summary of the firewall beaconing pattern we found: one paragraph, business risk focus, no jargon"*

## Ask for a change

These need [write access](./read-only.md). Whichever client you use:

- Say what the assistant may change, and ask it to read the result back: *"Create it as a Draft. Read it back and give me its id."*
- Approve one object at a time: *"I approve creating this one rule."*
- To see the plan first, add *"Show me the plan and wait for my go-ahead."*
- Create new content as a draft or inactive. Review it in the console and turn it on yourself.

Patterns to start from, with your own subject in place of the dots:

- *"Write a detection for... Run the query first, then create the rule as a draft"* (write)
- *"Build a dashboard for... Check every panel query first, then create it and read it back"* (write)
- *"Build a workflow that... Validate it and import it inactive"* (write)

### Import a workflow, inactive

```text
Use the hyperautomation skill. Build a workflow named "Post a test message" with a
manual trigger and one packaged action that posts a message to Slack. Validate it,
import it inactive and read it back. Do not activate it.
I approve importing this one workflow.
```

### Isolate an endpoint

Ask for the facts first, and approve the action only when they match:

```text
Find the endpoint <host name>. Show me its agent id, site, last logged-in user and
network status. Do not change anything.
```

```text
Isolate that one agent from the network. I approve this action for this one agent id.
Then read the agent again and tell me its network status.
```

### Worked examples by client

[Claude Code](claude-code-user-guide.md#worked-examples), [Copilot](copilot-user-guide.md#worked-examples), [Gemini](gemini-user-guide.md#worked-examples), [ChatGPT and Codex](chatgpt-user-guide.md#worked-examples) and [Grok](grok-user-guide.md#worked-examples).
