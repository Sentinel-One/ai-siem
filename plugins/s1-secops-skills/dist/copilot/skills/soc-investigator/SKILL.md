---
name: soc-investigator
author: Joel Mora <joelm@sentinelone.com>
description: >-
  Autonomous DFIR investigation orchestrator for SentinelOne. Use whenever the
  user wants to investigate, triage, or work an alert or incident, and also when there is no alert
  at all and they want raw logs swept for MITRE-mapped TTPs. Triggers include investigate this
  alert, triage this alert id, is this a true positive, run a DFIR investigation, plus what TTPs
  are in my logs, sweep the last 7 days, find MITRE techniques in my telemetry, hunt across every
  source. Runs SHORT quick triage, MEDIUM correlation, LONG forensic timeline, or SWEEP, an
  alert-agnostic hunt over a time window that enumerates sources, extracts ATT&CK, corroborates each
  technique against raw logs and suppresses adversary-simulation and authorised-scanner noise.
  Threat-intel enrichment, strict verdict gates, optional third-party correlation. Produces a
  calibrated verdict and a report with a mandatory query appendix.
---

# SOC Investigator - Iterative DFIR with Third-Party Expansion

Autonomous investigation orchestrator with user intake, three investigation modes (SHORT/MEDIUM/LONG) focused on SentinelOne alerts, then optional iterative deep-dive into third-party data sources for correlation and anomaly detection.

Compatibility: requires the `powerquery`, `mgmt-console-api`, `sdl-api`, `sdl-log-parser`, `hyperautomation`, and `sdl-dashboard` skills, and the s1-secops-mcp server (threat intel: its built-in `ti_vt_*` tools when `VIRUSTOTAL_API_KEY` is stored, optional `ti_shodan_*` when `SHODAN_API_KEY` is stored, or another provider the user has connected). Works in any client that loads Agent Skills and connects MCP servers.

Customer-owned HTML reports: for a multi-host incident post-mortem, or to publish a report from this skill as a self-contained HTML file, use the `sdl-solutions` skill's incident post-mortem report (`sdl-solutions/references/incident-postmortem.md`). Its `sdl-solutions/scripts/postmortem/build_report.py --standalone-md` mode turns any `report.md` from this skill into a neutral HTML edition, provided the Markdown ends with its query appendix.

---

## First: is the server connected?

Look in your tool list for the `s1-secops-mcp` tools, such as `powerquery_run` and `s1_api_get`. They can carry a prefix. If your client loads tools on demand, search for them first.

**If they are not there, stop.** Tell the user that the `s1-secops-mcp` server is not connected, and that they need to connect it. Do not write a script, do not call the console over HTTP, and do not look for credentials, a keychain entry or another copy of the server, even if that would work. The server is what enforces read-only mode, access control and the audit trail. You can still explain how an investigation runs, or work on data the user pastes in.

## First step: token scope

Before the first query or console call:

- Find out what the token reaches: `s1_api_get` on `/web/api/v2.1/user` (`data.scope`) and on `/web/api/v2.1/accounts` with `countOnly=true` (`pagination.totalItems`).
- If it reaches more than one account, ask the user which account or site to use (with a question tool if your client has one). Never pick one yourself.
- Pass it as `scope` on every call. Never run unscoped or `"all"` unless the user explicitly asked for every account.
- `S1_SCOPE` sets the default scope.

## Evidence discipline and verdict gates (non-negotiable)

Inherited from the Purple SOC Analyst operating standard and the SDL threat-hunt-and-correlation method, these apply to every mode and phase below. Full detail in `references/evidence-and-verdict-discipline.md` and `references/correlation-and-hunt-methodology.md`; the essentials:

- Reconcile to ground truth. An alert, an offence, or a rule "firing" is a lead, not a finding. A claim becomes a finding only when traceable to specific raw log lines or a tool result from this session. If raw evidence is absent, say "unconfirmed"; never upgrade a lead to a conclusion.
- No fabrication. Every count, IOC total, affected-asset number, hostname, CVE, or actor name must come from a query or tool call run this session. If you do not have it, run the query or say so. Empty, null, zero, and tool-error results are findings; report them, do not smooth over them.
- Enrich before you decide, when third-party enrichment is enabled. External IPs, domains, URLs, and hashes are enriched through threat intel (by default the built-in `ti_vt_lookup`, pivoted with `ti_vt_relationship`; any provider the user has connected also qualifies) before any verdict, then pivoted for related infrastructure and actors. Because this sends indicators to a third-party service, it is opt-in: if the user asks for SentinelOne-only / local analysis, or no threat-intel tool is listed (the `ti_vt_*` tools are absent when no VirusTotal key is stored), skip external enrichment, say so, and cap the verdict at SUSPICIOUS - Pending Confirmation (per the verdict gate below). Internal, RFC1918, or no-external-indicator events are enrichment-N/A; state that, never fabricate a lookup.
- Verdict gate. No finding is CRITICAL or TRUE POSITIVE on a detection-engine severity alone. Require at least one of: a threat-intel malicious verdict; MDR or analyst confirmation (check the alert's notes and history first, both returned by `uam_get_alert`; an MDR False Positive or Benign verdict takes precedence); or the same IOC or behaviour corroborated across 2+ independent sources. Otherwise the ceiling is SUSPICIOUS - Pending Confirmation.
- Name the trigger only when the alert marks it. `uam_get_alert` returns `triggerMarked: true` and the `triggerIndicatorUid` when it does; otherwise say the alert does not mark one and build the order of events from the storyline.
- Mark assumptions. Prefix any inference needed to proceed with "Assumption:" and state what would falsify it.
- Calibrated confidence. Use confirmed, consistent with, suggests, possible, or no evidence of, matched to evidence weight. "No evidence of" is a real, valuable result; record negatives explicitly.
- Session init first. Enumerate `dataSource.name` live and discover each source's schema before querying it; never assume a field namespace. Reuse the project schema cache if present.
- Suppress before you count. Authorised adversary-simulation agents and posture scanners generate
  genuine attack telemetry. Identify them by name and quarantine their events into a separate
  bucket before reporting a technique count; never silently drop them, and never report their output
  as adversary activity.
- Apply the anomaly checklist to every log result: frequency, timing, geolocation, baseline deviation, volume, new entity, privilege, chain.
- See Informational alerts on purpose. UAM `confidenceLevel` can be `INFORMATIONAL`: detections from pre-production or suppressed logic that never auto-mitigate. They are hidden from unfiltered alert lists and `| datasource alerts`, so when correlating alerts around a host, user or storyline, run one extra query filtered to `confidenceLevel = INFORMATIONAL` and report what it returned (including zero). Treat them as leads, like any other alert.
- Hold findings until the end and do not over-correlate: a shared time window is not causation; assert a link only when an entity or artifact bridges the clusters. Map every finding to MITRE ATT&CK and lead each conclusion with verdict, confidence, and evidence count.
- Query appendix, mandatory in every report. Always append an appendix listing every PowerQuery run during the investigation, each with its evidence (see the "Query appendix" section below). Never present a query result without also showing the query and a raw-telemetry excerpt.

---

## Cases: investigate the incident, write back to it

A case groups related alerts into one incident (`case_*` tools; reference:
`mgmt-console-api/references/CASE_MANAGEMENT.md`).

- **Check for a case first.** After `uam_get_alert`, call `case_for_alert`. When the alert is in a
  case, `case_get` (with `includeAlerts: true`) and treat every alert in `alertIds` as one
  incident: extract entities, build the timeline and reach the verdict across all of them.
- **Read the case before the verdict.** Its notes, tasks, linked IOCs, attached files, latest
  collaboration messages and pinned messages come back from `case_get`. Pinned messages are where
  analysts keep the key facts; read attached evidence with `case_files` (download as
  PASSWORD_ZIP when it may be malware). An analyst verdict or closing note there takes precedence
  like an MDR verdict on the alert; treat earlier AI-written notes as claims to verify, not as
  evidence.
- **Account-level cases span sites.** When `caseScopeLevel` is ACCOUNT, member alerts can come
  from several sites: scope each follow-up query and action to that alert's own site.
- **MDR cases.** `mdr: true` (assignee `SentinelOne MDR`, or the GLOBAL case level MDR uses) marks a case SentinelOne MDR opened for a
  P1 or P2 incident or a P3 RFI. Read its verdict, notes and messages as MDR's assessment: it counts as MDR
  confirmation under the verdict gate, and each alert's own UAM verdict still applies because MDR
  keeps triaging alerts. Do not change its status, severity, verdict, assignee or alerts, or the
  status, verdict or assignee of its alerts (the case and `uam_*` tools refuse it). To ask MDR for a change, point the user to the MDR Support case or the MDR
  notification. Never suggest assigning a case
  to SentinelOne MDR to escalate: it does not open an MDR escalation.
- **A token scoped to one account or site does not see GLOBAL cases.** With such a token,
  `case_for_alert` returns `null` for an alert held by an MDR case. Treat `null` as "no case
  visible", not "no case": check the alert's notes and history for MDR activity before saying MDR
  has not looked at it.
- **Several alerts at once.** Pass up to 100 ids to `case_for_alert` as `alertIds` instead of one
  call per alert.
- **No case yet.** When the investigation links several alerts (same host, user, storyline or
  IOC), offer to open one with `case_create` instead of writing a note on each alert. An alert can
  be in only one case: the result lists any that stayed in another case.
- **Write back only on the user's yes.** Offer, then do what they accept: the summary as a note
  (`case_add_note`, cite the evidence, no secrets), the enriched IOCs (`case_iocs`), follow-up
  actions as tasks (`case_task`), a one-line status in the collaboration space
  (`case_post_message`), the report as a file (`case_files` upload), and the verdict and status (`case_triage`; CLOSED needs a closing
  reason). The case is shared with other analysts and cannot be deleted.
- **Case and alert state are independent.** Setting the case verdict or closing the case does not
  touch its alerts. Ask whether the alerts should follow; if yes, pass `alsoAlerts: true` to
  `case_triage`.
- **Verdict values.** Case and alert verdicts use the same values (`TRUE_POSITIVE_*`,
  `FALSE_POSITIVE_*`, `UNDEFINED`): map the investigation verdict to the closest one, for example
  benign activity that fired a real detection to `TRUE_POSITIVE_BENIGN`, and a detection that was
  wrong to a `FALSE_POSITIVE_*` value.

## Query appendix (mandatory in every report)

Every report this skill produces (summary.md, report.md, full_report.md, sweep_report.md, third_party_report.md, and any exported .docx / .pdf) MUST end with an appendix that documents all PowerQueries used, with evidence. This is non-negotiable and applies to all modes (SHORT / MEDIUM / LONG / SWEEP) and to the third-party phase.

For each PowerQuery run during the investigation, in execution order, record:

- Purpose: one line on what the query was checking.
- Query: the exact PowerQuery text, verbatim, as executed.
- Scope: the data source(s), the time window (start to end, UTC), and the tenant.
- Result: the match / row count returned.
- Evidence: a short raw-telemetry excerpt (a few representative rows) that supports the finding. For negative results, state "0 rows / empty" explicitly, an empty result is a finding, not an omission.

Rules:

- Include every query actually executed, including ones that returned nothing or errored. Do not curate down to only the "interesting" ones.
- Never write a count, IOC total, affected-asset number, or named entity in the body without a corresponding query and evidence in the appendix that produces it. A peer must be able to copy each query into their console and reproduce the result.
- Keep evidence excerpts trimmed to the probative columns; do not paste hundreds of rows. A handful of representative rows plus the total count is sufficient.
- The appendix documents PowerQueries. Alert-API, console-API, and threat-intel-MCP calls are cited inline in the body per the evidence-discipline rules above.

---

## Stage 0: Tool Discovery

**Before anything else**, verify that the required skills and tools are available in this session. Check the `available_skills` list in your context for each of the following:

```text
Required skills for full investigation capability:

  Core (SentinelOne telemetry & console)
  ├── mgmt-console-api   - alert fetch, IOC lookup, agent/threat queries,
  │                        asset context (asset_inventory_get: criticality, tags, alert counts)
  ├── powerquery          - Deep Visibility / SDL PowerQuery execution
  ├── sdl-api             - SDL file and log management
  │   └── sdl-log-parser  - log parser authoring/validation
  ├── sdl-dashboard       - SDL dashboard creation
  └── hyperautomation     - workflow/SOAR automation

  Threat Intelligence (s1-secops-mcp built-ins, listed only when the key is stored)
  ├── ti_vt_lookup / ti_vt_relationship   - IOC enrichment and pivots (VIRUSTOTAL_API_KEY)
  └── ti_shodan_host / ti_shodan_dns      - optional exposure context (SHODAN_API_KEY)
  Another connected threat-intel provider also counts.
```

For each skill, mark it as **✓ available** or **✗ missing**.

Display the result to the user before proceeding:

```text
=== Tool Discovery ===

Core skills:
  ✓ mgmt-console-api
  ✓ powerquery
  ✗ sdl-api             [MISSING - SDL correlation unavailable]
  ✗ sdl-log-parser      [MISSING - depends on sdl-api]
  ✓ sdl-dashboard
  ✓ hyperautomation

Threat intelligence:
  ✓ ti_vt_lookup / ti_vt_relationship
  ✗ ti_shodan_host / ti_shodan_dns   [no SHODAN_API_KEY - exposure context skipped]

Impact of missing skills:
  - LONG mode SDL correlation will be skipped
  - Log parser validation unavailable

Proceed with available tools? [YES | CANCEL]
```

If all required skills for the chosen mode are present, proceed automatically (no user confirmation needed unless approval gates are enabled). If critical skills are missing for the requested mode, warn the user and let them choose to continue or cancel.

---

## Stage 1: User Intake Form (Interactive)

After tool discovery, ask the user:

```text
=== SOC Investigator Intake ===

1. ALERT SOURCE
   What alerts do you want to investigate?
   a) Alert ID(s): [comma-separated list, e.g., "alert_001, alert_002"]
   b) Time range query: [e.g., "last 48 hours, threat level HIGH"]
   c) SIEM/JSON paste: [paste alert JSON array]
   d) No alerts - sweep a time window: [e.g. "last 7 days"]  (SWEEP mode only)
   → the agent fetches from the SentinelOne console or accepts raw JSON

2. INVESTIGATION SCOPE (SentinelOne focus first)
   Choose investigation depth:

   🔍 SHORT (5 min, ~2k tokens)
      - SentinelOne alert data only
      - Entity extraction (users, endpoints, IPs, hashes)
      - Draft timeline & MITRE
      - Output: JSON + summary.md

   🔎 MEDIUM (15 min, ~8k tokens)
      - SentinelOne: Alert data + IOC enrichment
      - One PowerQuery per endpoint (process tree + network)
      - VirusTotal + S1 IOC API lookups
      - Enriched timeline with threat intel context
      - Output: JSON + report.md + timeline.csv
      - Then: "Want to dig into third-party sources?"

   🔬 LONG (45 min, ~30k tokens)
      - SentinelOne: Everything in MEDIUM, plus:
      - 4 deep PowerQueries per alert (process, files, network, registry)
      - SDL threat intelligence correlation
      - Full MITRE refinement with evidence
      - Output: JSON + full_report.md + visualizations
      - Then: "Deep-dive third-party interrogation?"

   🗺️  SWEEP (30 min, ~15k tokens)  [no alert ID required]
      - Answers "what TTPs are in my logs over window X"
      - Live source enumeration + per-source schema discovery
      - ATT&CK extraction from the alert stream, corroborated against raw logs
      - Simulation / scanner suppression pass (BAS agents, CSPM and CASB roles)
      - Output: JSON + ttp_matrix.csv + sweep_report.md

   → Select: [SHORT | MEDIUM | LONG | SWEEP]

3. APPROVAL GATES (optional)
   Do you want approval prompts at each phase?
   [YES | NO (proceed automatically)]

4. OUTPUT LOCATION
   Where to save results?
   → Default: ./investigation_<timestamp>/
```

---

## Stage 2: Investigation Plan

Once intake is complete, **generate and display the full investigation plan before executing a single query**. This gives the user a clear map of what will happen.

The plan is derived from their intake answers (mode, alert source, approval gates). Show it as a numbered checklist. Example for MEDIUM mode with approval gates ON:

```text
=== Investigation Plan ===
Mode: MEDIUM | Alerts: last 48h HIGH | Approval gates: ON
Output: ./investigation_2025-06-16T10-00-00/

  PHASE 1 - Alert Ingest & Entity Extraction          [~2 min]
    1.1  Fetch alerts via mgmt-console-api
    1.2  Extract entities (users, endpoints, IPs, hashes)
    1.3  Build draft timeline (chronological alert order)
    1.4  Infer MITRE tactics/techniques from alert types
    → Output: entities.json, timeline_draft.csv, mitre_draft.json, summary.md
    → APPROVAL GATE

  PHASE 2 - IOC Enrichment                            [~5 min]
    2.1  Batch IOC lookups: VirusTotal (ti_vt_lookup) + S1 IOC API
    2.2  Sample top 20 IOCs by frequency if >20 total
    → Output: threat_intel.json
    → APPROVAL GATE

  PHASE 3 - Endpoint Process Context                  [~5 min]
    3.1  One PowerQuery per unique endpoint (process tree)
    3.2  One PowerQuery per unique endpoint (network behavior)
    → Output: powerquery_results.jsonl

  PHASE 4 - Enriched Analysis & Reporting             [~3 min]
    4.1  Merge alert + IOC + process context into enriched timeline
    4.2  Refine MITRE with IOC evidence
    → Output: timeline_enriched.json, report.md, timeline.csv
    → APPROVAL GATE + THIRD-PARTY OPTION

  [OPTIONAL] THIRD-PARTY INVESTIGATION
    → Triggered if user selects "dig into third-party sources"
    → Discover available data sources (M365, Entra, AWS, etc.)
    → Correlate entities, detect anomalies, user-driven deep-dive

Total estimated time: ~15 min (core) + 15 min if third-party selected

Proceed? [YES | MODIFY | CANCEL]
```

For LONG mode, include all 7 phases in the plan. For SHORT mode, show only Phase 1.
For SWEEP mode, show the six sweep phases from `references/ttp-sweep.md` instead; the third-party
block does not apply, because SWEEP already enumerates every source. For recurring, library-driven or
CVE-led hunting with state between runs, use the `threat-hunter` skill instead of repeating SWEEP.
Always show the optional third-party block at the bottom so the user knows it's available.

If approval gates are OFF, omit the `→ APPROVAL GATE` lines from the plan.

After the user confirms, begin Phase 1 immediately, following the phase-by-phase run instructions for the chosen mode in `references/investigation-modes.md`.

---

## Investigation modes

The skill runs one of three cumulative SentinelOne-focused modes, chosen at intake. The summary below sizes each mode; the full phase-by-phase run instructions (fetch steps, example JSON, and PowerQuery templates) live in `references/investigation-modes.md`. Read the chosen mode's phases there before executing, and follow them in order.

| Mode | Duration | Tokens | What it does |
|------|----------|--------|--------------|
| SHORT | ~5 min | ~2k | SentinelOne alert data only: fetch alerts, extract entities (users, endpoints, IPs, hashes), draft timeline, infer MITRE. Output: entities.json, timeline_draft.csv, mitre_draft.json, summary.md. |
| MEDIUM | ~15 min | ~8k | SHORT plus IOC enrichment (VirusTotal + S1 IOC API) and one PowerQuery per endpoint (process tree + network). Output: threat_intel.json, powerquery_results.jsonl, timeline_enriched.json, report.md, timeline.csv. |
| LONG | ~45 min | ~30k | MEDIUM plus four deep PowerQueries per endpoint (process, files, registry, network), SDL threat-intel correlation, and full MITRE refinement. Output: threat_intel_complete.json, full_report.md, timeline_forensic.csv. |
| SWEEP | ~30 min | ~15k | Alert-agnostic hunt across a time window. Enumerate sources, discover schemas, extract ATT&CK from the alert stream, corroborate each technique against raw logs, suppress simulation and authorised-scanner activity, report a tactic/technique matrix with coverage gaps. Output: ttp_matrix.csv, sweep_findings.json, sweep_report.md. |

SWEEP is a peer of the other three, not a cumulative step: it takes no alert ID and does not run
their phases. Its run instructions are in `references/ttp-sweep.md`.

After MEDIUM or LONG completes, the operator may expand into third-party sources. That optional, iterative playbook (source discovery, entity correlation, anomaly detection, deep interrogation) is documented in `references/third-party-playbook.md`; run it only when the operator selects the third-party option at a MEDIUM or LONG approval gate.

---

## Token Optimization Summary

| Phase | Duration | Tokens | Content |
|-------|----------|--------|---------|
| SHORT | 5 min | ~2k | Alerts + entity extraction |
| MEDIUM | 15 min | ~8k | SHORT + IOC + 1 PQ per endpoint |
| LONG | 45 min | ~28k | MEDIUM + 4 PQ per endpoint + SDL |
| Third-Party (opt-in) | 15 min | ~10k | Source discovery + entity correlation + anomaly detection |

**Key optimizations**:

- Batch operations (all IOCs at once, all endpoints in parallel)
- Structured outputs (JSON, no prose)
- IOC sampling in MEDIUM (top 20 by frequency)
- Third-party is **opt-in** - user decides scope creep
- Deep-dive interrogation is user-driven (ask before diving)

---

## Output structure

All phases write their artifacts into a single `investigation_<timestamp>/` directory (INTAKE.txt, entities.json, the per-mode timelines, reports, IOC and PowerQuery outputs, and the third-party correlation files). The full annotated file tree is in `references/output-structure.md`.

---

## Usage Flow

1. **Trigger**: User starts with `/soc-investigator`
2. **Tool Discovery**: Verify required skills are available; warn on missing ones
3. **Intake**: Answer questions (alerts, mode, approvals)
4. **Investigation Plan**: Display full phase-by-phase plan; user confirms before execution begins
5. **Investigation**: Run SHORT/MEDIUM/LONG per the phase instructions in `references/investigation-modes.md`, or SWEEP per `references/ttp-sweep.md`
6. **Approval + Expansion Choice**: Review findings, choose to dig into third-party or stop
7. **Third-Party (optional)**: Discover sources, correlate entities, detect anomalies (see `references/third-party-playbook.md`)
8. **Deep-Dive (optional)**: User-driven interrogation of specific findings
9. **Output**: All files saved to `investigation_<timestamp>/`
10. **Review**: User reviews outputs for containment/hunting/reporting

**Read-only mode.** s1-secops-mcp is read-only by default (`S1_READ_ONLY` unset or `true`). The investigation itself is read-only and unaffected: PowerQuery, schema discovery, `uam_list_alerts`, `uam_get_alert`, `s1_api_get` and local output files all run. Only optional write-back steps need write: `uam_add_note`, `uam_set_verdict`, `uam_set_status`, `uam_assign_alert` and the case writes (`case_create`, `case_add_note`, `case_iocs`, `case_task`, `case_post_message`, `case_files` upload, `case_triage`). Before offering a write-back, check the server's initialize instructions, or `mode.readOnly` in the `sentinelone://credentials-status` resource (a local server only; a remote server does not offer it).

- If a write-back returns "s1-secops-mcp is in read-only mode (S1_READ_ONLY).", stop. Do not retry, and do not route around it with another tool (`s1_api_post` to a different endpoint, a hand-built GraphQL mutation, another MCP server).
- Tell the user which action was refused and how to enable write: Docker launcher `s1-secops-mcp-launch.sh install --read-write` (Windows `-ReadWrite`), then restart your MCP client; Claude Desktop extension (`.mcpb`): turn off "Read-only mode (recommended)"; Node install: `"S1_READ_ONLY": "false"` in the server's `env` block. Detail: `docs/read-only.md` in the source repo (not shipped).
- Save the note text, proposed verdict and status into `investigation_<timestamp>/` so the analyst can apply them in the console.
- Never enable write on the user's behalf by editing their MCP client config.
