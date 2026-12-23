# SOC Investigator: Investigation Mode Run Instructions

Phase-by-phase run instructions for the SHORT, MEDIUM, and LONG investigation modes. `SKILL.md` loads this file once the operator has chosen a mode in Stage 1. Run the phases for the selected mode in order. The evidence-discipline, verdict-gate, and query-appendix rules stated in `SKILL.md` apply to every phase here. Each mode is cumulative: MEDIUM includes SHORT, and LONG includes MEDIUM.

SWEEP is a peer, not a fourth cumulative step, and its run instructions are not in this file. It
takes no alert ID and runs none of the phases below; it sweeps a time window for MITRE-mapped TTPs
across every ingesting source. See `references/ttp-sweep.md`. The cumulative rule above applies only
to SHORT, MEDIUM and LONG.
For a multi-host post-mortem with a customer-owned HTML report, use the `sdl-solutions` skill's incident post-mortem report (`sdl-solutions/references/incident-postmortem.md`).

## Workflow: SHORT Mode (5 min)

**Goal**: Fast triage. What happened at a glance.

### Phase 1: Alert Ingest & Entity Extraction (5 min)

#### 1.1 Fetch alerts

```text
Use: s1-secops-mcp uam_list_alerts for the requested account/site and UTC window,
     then uam_get_alert for each in-scope ID. Read notes and history first.
     For a threat ID, use s1_api_get on /web/api/v2.1/threats with its ID filter.
Output: alerts.jsonl
```

Call `case_for_alert` once with all the alert ids (`alertIds`, up to 100). When alerts share a
case, fetch it once with `case_get` (`includeAlerts: true`), add its other alerts to the set, and
record the case id, level, status, verdict, notes, tasks, pinned messages and file list in
`case.json`. Investigate the case as one incident.

#### 1.2 Single-pass entity extraction

```json
{
  "alerts_processed": 42,
  "entities": {
    "users": [{"user": "john.doe", "alert_count": 5, "first_seen": "2025-06-16T10:00:00Z"}],
    "endpoints": [{"agentId": "...", "agentName": "DESKTOP-ABC123", "alert_count": 12}],
    "ips": [{"ip": "192.168.1.100", "type": "src", "alert_count": 5}],
    "iocs": [{"value": "hash_abc123...", "type": "hash", "alert_count": 3}]
  }
}
```

#### 1.2a Asset context per endpoint

```text
Use: s1-secops-mcp asset_inventory_get (Asset Inventory GraphQL, read-only)
For each endpoint with an agent UUID (uam_get_alert assets[].agentUuid):
  asset_inventory_get(agentUuid: "<agentUuid>")
  Record: assetCriticality (critical | high | medium | low | "" = unassigned),
    tags (key/value, e.g. S1_Asset_criticality), infectionStatus,
    riskFactors, alertsCount per severity, agent.operationalState
Not found / errors in an HTTP 200 body = a finding: record it, do not guess criticality
No agentUuid (alert ingested via the UAM Alert Interface): no inventory lookup by UUID;
  mark criticality unknown and say why
```

Store it per endpoint in `entities.json`. Criticality raises priority for further collection; it is
never a verdict gate. Field and error detail: `mgmt-console-api/references/ASSET_INVENTORY_GRAPHQL.md`.

#### 1.3 Draft timeline (alert order, not forensic)

```text
- 2025-06-16 10:00 | HIGH   | DESKTOP-ABC123 | john.doe   | Suspicious Process Execution (powershell)
- 2025-06-16 10:05 | MEDIUM | DESKTOP-ABC123 | john.doe   | Registry Modification (persistence)
- 2025-06-16 10:10 | HIGH   | DESKTOP-XYZ789 | jane.smith | File Download (executable)
```

#### 1.4 Draft MITRE (simple inference from alert type)

```json
{
  "tactics": ["Execution", "Persistence"],
  "techniques": [
    {"id": "T1059", "name": "Command and Scripting Interpreter", "confidence": 0.8},
    {"id": "T1112", "name": "Modify Registry", "confidence": 0.7}
  ]
}
```

**Output files**:

- `entities.json` - extracted entities
- `timeline_draft.csv` - simple chronological alert list
- `mitre_draft.json` - inferred tactics/techniques
- `summary.md` - 1-page overview for quick review

**Approval gate** (if enabled):

```text
✓ SHORT investigation complete.
  - 42 alerts processed
  - 7 unique users, 5 endpoints, 12 IPs, 8 IOCs extracted
  - Draft timeline and MITRE mapping ready
  Ready to proceed? [YES | MODIFY INPUT | CANCEL]
```

---

## Workflow: MEDIUM Mode (15 min)

**Goal**: Contextual investigation. Understand what the IOCs are and what the process chain looked like.

Includes SHORT, plus:

### Phase 2: IOC Enrichment (5 min)

#### 2.1 Batch IOC lookups

Use the external lookup only when the operator opted in. Apply the SKILL.md verdict gate when enrichment is unavailable or declined. Mark internal or RFC1918-only evidence enrichment-N/A.

```text
Use: s1-secops-mcp ti_vt_lookup (VirusTotal) + mgmt-console-api (S1 IOC API)

For each external IOC in entities.json:
  - VirusTotal: ti_vt_lookup(<hash | domain | ip | url>)
    Extract: lastAnalysisStats (detection ratio), detections, threatLabel,
    reputation, lastAnalysisDate; found:false = no record (not benign)
    Free key: 4 lookups/min, 500/day, so enrich the verdict-deciding IOCs first
  - S1 IOC API: GET /web/api/v2.1/threat-intelligence/iocs
    Record the matching value, source and any classification actually returned.
```

#### 2.2 Sample if >20 IOCs

```text
If IOC count > 20:
  Sort by alert_count (descending)
  Lookup only top 20 IOCs
  Note in output: "Sampled 20/52 IOCs by frequency"
```

**Output**: `threat_intel.json`

### Phase 3: Endpoint Process Context (5 min)

#### 3.1 One PowerQuery per unique endpoint

Run A and B once each per endpoint with `powerquery_run`. Set `scope` to the verified account or account:site, `startTime` to four hours before the alert, `endTime` to the agreed investigation cutoff, and `edrStrict: true`. Pass ISO-8601 UTC bounds as tool arguments. Substitute the endpoint's EDR `agent.uuid`. To identify the alert user's rows in the private results, check `src.process.user` and `tgt.process.user` on process creation and `src.process.user` on network events. A known process UID or Storyline ID can narrow a busy host's query without placing a person's name in the verbatim appendix.

**Query A. Process creation around the alert.** The source is the creating process and the target is its child; `src.process.parent.*` adds the generation above the source. Use process UIDs to connect generations across events.

```powerquery
agent.uuid = '<agent_uuid>' AND event.type = 'Process Creation'
| columns event.time, event.id, agent.uuid, src.process.parent.name, src.process.parent.cmdline,
          src.process.uid, src.process.pid, src.process.cmdline,
          src.process.user, tgt.process.uid, tgt.process.pid, tgt.process.cmdline, tgt.process.user,
          src.process.storyline.id, tgt.process.storyline.id
| sort -event.time
| limit 100
```

**Query B. Network and DNS activity.** Match the initiating process to A by host, process UID and user. DNS and IP events populate different columns.

```powerquery
agent.uuid = '<agent_uuid>' AND event.type in ('IP Connect', 'DNS Resolved', 'DNS Unresolved')
| columns event.time, event.id, agent.uuid, event.type, src.process.uid, src.process.cmdline,
          src.process.user, src.process.storyline.id, event.dns.request, dst.ip.address, dst.port.number
| sort -event.time
| limit 100
```

**Store results** in `powerquery_results.jsonl` with the query, source, tenant, UTC bounds, count, status and a redacted evidence excerpt. A result at the query limit is a sample. Narrow the time slice or pivot on the identified process/Storyline and rerun before drawing an absence or timing conclusion.

### Phase 4: Enriched Analysis (3 min)

**4.1 Merge alert + IOC + process context** into `timeline_enriched.json`

**4.2 Refine MITRE with IOC context** - add evidence chains and confidence scores

**Output files**:

- `threat_intel.json` - IOC lookups
- `powerquery_results.jsonl` - process/network queries
- `timeline_enriched.json` - merged context
- `report.md` - formatted investigation report (1-2 pages)
- `timeline.csv` - timeline for import to Excel/Splunk

**Approval gate + Third-Party Option** (if enabled):

```text
✓ MEDIUM investigation complete.
  - 8 IOCs looked up (3 malicious, 2 suspicious, 3 clean)
  - 5 endpoints queried (process trees + network behavior)
  - Enriched timeline with IOC context ready

Next steps:
  [1] Review findings and stop here
  [2] Dig into third-party sources (M365, Entra, Sharepoint, etc.)
  [3] Cancel and refine input

Choose: [1 | 2 | 3]
```

---

## Workflow: LONG Mode (45 min)

**Goal**: Exhaustive investigation. Every lead followed, full forensic timeline, visualizations.

Includes MEDIUM, plus:

### Phase 5: Deep Forensic Queries (25 min, PARALLEL)

#### 5.1 For each endpoint in alerts, run 4 deep PowerQueries

For each template call `powerquery_run` with `edrStrict: true`, the verified `scope`, `startTime` 24 hours before the alert and `endTime` at the agreed UTC cutoff. Use a distinct `outputFile` per host, family and time slice. Resolve `agent.uuid` from the agent record. The numeric console agent ID belongs in REST requests.

**Query A. Process tree.** Join each child's UID to subsequent source UIDs on the same host.

```powerquery
agent.uuid = '<agent_uuid>' AND event.type = 'Process Creation'
| columns event.time, event.id, agent.uuid, src.process.uid, src.process.pid, src.process.cmdline,
          src.process.user, tgt.process.uid, tgt.process.pid, tgt.process.cmdline, tgt.process.user,
          src.process.storyline.id, tgt.process.storyline.id
| sort -event.time
| limit 500
```

**Query B. File operations.** Preserve the old path on a rename and any hash actually captured.

```powerquery
agent.uuid = '<agent_uuid>' AND event.type in ('File Creation', 'File Modification', 'File Rename', 'File Deletion')
| columns event.time, event.id, agent.uuid, event.type, src.process.uid, src.process.cmdline,
          tgt.file.oldPath, tgt.file.path, tgt.file.sha256, tgt.file.size
| sort -event.time
| limit 500
```

**Query C. Windows registry operations.** Look for value creation as well as modification when checking persistence.

```powerquery
agent.uuid = '<agent_uuid>' AND event.type in ('Registry Key Create', 'Registry Key Delete',
    'Registry Value Create', 'Registry Value Modified', 'Registry Value Delete')
| columns event.time, event.id, agent.uuid, event.type, src.process.uid, src.process.cmdline,
          registry.keyPath, registry.value
| sort -event.time
| limit 500
```

**Query D. Network behavior.** IP events document connection or listen activity. DNS and URL records can clarify the destination. A connection alone cannot establish payload transfer.

```powerquery
agent.uuid = '<agent_uuid>' AND (event.type in ('IP Connect', 'IP Listen', 'DNS Resolved', 'DNS Unresolved')
    OR event.category = 'url')
| columns event.time, event.id, agent.uuid, event.type, src.process.uid, src.process.cmdline,
          event.network.direction, event.network.connectionStatus, src.ip.address,
          dst.ip.address, dst.port.number, event.dns.request, event.dns.response, url.address
| sort -event.time
| limit 500
```

Collect independent host slices in parallel within the runner's limits. Record each receipt in `powerquery_results.jsonl`, including timeouts and zero rows. Subdivide capped or partial slices. Describe any uncovered intervals in the report.

### Phase 6: Threat Intelligence Deep-Dive (10 min, PARALLEL)

#### 6.1 SDL threat intelligence correlation

For each IOC, search the authorized fleet scope with `powerquery_run`, `edrStrict: true`, `startTime` seven days before the alert and `endTime` at the agreed UTC cutoff. These EDR events record an IOC-store or feed match, including retrospective matches.

```powerquery
event.type = 'Threat Intelligence Indicators' AND tiIndicator.value in:anycase ('<observed_ioc>')
| columns event.time, event.id, agent.uuid, endpoint.name, src.process.storyline.id,
          tiIndicator.value, tiIndicator.type, tiIndicator.source, tiindicator.originalEvent.id
| sort -event.time
| limit 100
```

`in:anycase` matters: `=` is case-sensitive, so a hash copied in upper case from a report misses the stored value. Pivot on `tiindicator.originalEvent.id` (lowercase prefix) to find the original `event.id` and encounter time. Multiple feed hits on a single original event count as one encounter. `indicator.name` and `indicator.category` describe separate behavioral indicators. An IOC match on a second endpoint is a lead for cross-host analysis.

#### 6.2 Expand IOC lookups (all IOCs, not sampled)

With external enrichment enabled, use `ti_vt_lookup` for external hashes, domains, IPs and URLs and `ti_vt_relationship` for justified pivots. Optional `ti_shodan_host` provides exposure context for external IPs. Record internal console IOC matches separately and retain the same verdict gates as MEDIUM.

**Store results**: `threat_intel_complete.json`

### Phase 7: Forensic Analysis & Synthesis (5 min)

**7.1 Build forensic timeline** - merge raw alerts + PowerQuery results + IOC hits + SDL correlations

**7.2 Refine MITRE with full forensic evidence** - add confidence scores and evidence chains

**Output files**:

- `full_report.md` - comprehensive investigation report
- `timeline_forensic.csv` - full timeline for SIEM/Excel import
- All JSON outputs from earlier phases

**Approval gate + Third-Party Option** (if enabled):

```text
✓ LONG investigation complete.
  - 42 alerts processed
  - 12 endpoints deep-queried (4 queries each = 48 queries)
  - 8 IOCs fully enriched (VirusTotal + SDL correlation)
  - Additional IOC matches reviewed within the authorized scope
  - Full forensic timeline with visualizations ready

Next steps:
  [1] Review findings and stop here
  [2] Deep-dive third-party interrogation (M365, Entra, Sharepoint, etc.)
  [3] Cancel and refine input

Choose: [1 | 2 | 3]
```

---
