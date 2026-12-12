---
name: threat-hunter
author: Prithvi Moses <prithvi.moses@sentinelone.com>
description: >-
  Principal threat hunter for SentinelOne. Hunts every MITRE ATT&CK tactic across every log source
  in the Data Lake with a source-agnostic hunt library compiled per tenant, escalates through cheap
  baseline queries, targeted queries and per-entity DFIR packs, and runs threat-led hunts from the
  platform's own vulnerability data (CISA KEV, exploited in the wild, EPSS, exploit maturity) mapped
  to hunts on the exposed assets. Keeps state between runs (baselines, fingerprints, suppressions,
  backoff) for continuous hunting, and writes a customer-owned hunt report with coverage, findings,
  CVE exposure and every query cited. Triggers: hunt my environment, proactive threat hunt, hunt all
  TTPs, what is the adversary doing that no alert caught, ATT&CK coverage of my logs, hunt the latest
  critical CVEs, are we exposed to and exploited by a KEV, continuous or scheduled hunting, hunt
  report. Not for working one alert (use soc-investigator).
---

# Threat Hunter

How a principal SOC analyst and incident-response hunter works, written down: assume breach, hunt behaviour across all sources, hunt the threats
that matter this week, go deep only where the evidence earns it, and leave a report a SOC leader
can act on. Every query is bounded, read-only and recorded.

Compatibility: requires the s1-secops-mcp server (`powerquery_run`, `powerquery_schema_discover`,
`s1_api_post` for the read-only vulnerability GraphQL, `uam_list_alerts`), the `sdl-solutions` skill
installed beside this one (its post-mortem case scripts record queries and build the report), and
Python 3.10+ for the local scripts (standard library only, no network). Threat intel: the built-in
`ti_vt_*` tools when `VIRUSTOTAL_API_KEY` is stored, or another provider the user has connected.

## What it reuses (do not duplicate)

| Need | Reused from |
|---|---|
| Source inventory and field schemas | the project schema cache, `s1_sdl_schema_cache.json` (CLAUDE.md Step 0) |
| Query recording, redaction, truncation status, Annex Q | `sdl-solutions/scripts/postmortem/storyline_case.py ingest-pq`, `gen_query_annex.py` |
| Read-only guard on every query | `edr_fields.check_query` (refuses savelookup, putfile, mutation and similar) |
| Report rendering | `sdl-solutions/scripts/postmortem/build_report.py` (report type `hunt`) |
| One-alert triage and forensic timelines | `soc-investigator` (SHORT, MEDIUM, LONG) |
| Alert-stream technique matrix | `soc-investigator` SWEEP phase 3 (`\| datasource alerts`, `mitreTechniques`) |
| Long windows | `powerquery_run` `slices` (the query slicing solution) |
| Turning a proven hunt into a detection | `powerquery` detection-rules guide, then `sdl-solutions` detection testing and custom detection MITRE mapping |
| Recurring benign hits | `sdl-solutions` detection exclusions (for promoted rules); hunter suppressions (for hunts) |
| Asset criticality, coverage gaps | asset inventory (`asset_inventory_*`), `sdl-solutions` unprotected endpoints report |
| A missing source family | `sdl-solutions` data source onboarding |

## Evidence discipline (non-negotiable)

The CLAUDE.md evidence rules apply to every sentence. In particular:

- A hunt hit is a lead, not a finding. A finding needs the raw events behind it, and a CRITICAL or
  TRUE POSITIVE verdict needs threat-intel confirmation, an analyst verdict, or corroboration in two
  independent sources. Otherwise the ceiling is SUSPICIOUS, Pending Confirmation.
- Read each hit's `noise` note before calling it malicious. Most hits are administrators, backup,
  security tools or deployment systems.
- Every number in the report comes from a run file or a query in Annex Q. `hunt_report.py check`
  refuses a body that cites a CVE or fingerprint this run did not produce.
- A hunt the tenant cannot run is skipped with a reason. Skips are coverage findings: report them,
  never drop them. "No evidence of" (the query ran, nothing matched) and "cannot see" (no source or
  field) are different results; keep them apart.
- Never put tenant names, hostnames or account ids into the hunt library. Tenant values go only into
  the case folder.

## Modes

| Mode | Use when | What runs |
|---|---|---|
| quick | First look, small tenant, no state yet | every compiled hunt once (`--tier full`, `--max-queries 60`), evaluate, report |
| standard | The default, and every continuous run | Tier 0 baseline, Tier 1 targeted, Tier 2 DFIR for entities that earn it, report |
| deep | After an incident, or a quarterly review | `--tier full` over a longer window (sliced), Tier 2 for every qualifying entity, long lookback |
| threat-led | New KEV entries, a vendor advisory, "are we exposed to X" | Loop B: rank the tenant's exploitable CVEs, then hunt the exposed assets with the mapped playbooks |

A standard run normally includes a threat-led pass (Loop B) when vulnerability data is licensed.

## Run layout

Each run is a post-mortem case of report type `hunt`. Hunter state lives outside every case.

```text
<hunter home>/                      local, not cloud-synced
  state.json                        hunt_state.py: baselines, fingerprints, suppressions, KEV seen
  hunt_registry.json                hunt_compile.py registry-build (30-day TTL, like the schema cache)
  runs/<YYYY-MM-DDTHHMM>/           one case per run (storyline_case.py init --report-type hunt)
    case.json                       optional "hunt": {"sourceFamilies", "criticalEntities", "force", "overrides"}
    analysis/hunt/                  plans, signals, hits, targets, dfir_findings, cve_priorities
    raw/pq_log.jsonl                every query, redacted (Annex Q source)
    report/src/                     body.md (you write), generated annexes, then build_report.py
```

Scripts are in `scripts/`; run them with `python3` from anywhere, passing `--case-dir`.
`S` below is this skill's folder and `PM` is `sdl-solutions/scripts/postmortem`.

**Tenant tuning and private packs.** The library's thresholds are starting points, and the library
is public. Tune a hunt for one tenant in `case.json` `hunt.overrides` (numeric shape values, bucket
minutes, severity, or `disabled` with a reason); keep hunts, DFIR queries and playbooks you do not
publish in a private pack named by `S1_HUNT_PACKS_DIR`. Every script applies both, and the coverage
annex lists what was tuned, disabled or loaded. `hunt_compile.py validate --case-dir <run>` checks
them. Detail: `references/continuous-operation.md`.

## Loop A: hunt every TTP across every source

1. **Session init.** Load the schema cache (CLAUDE.md Step 0). Create the run case:
   `python3 PM/storyline_case.py init <run> --org "<customer>" --start <ISO> --end <ISO> --report-type hunt --scope <accountId[:siteId]>`
   (or `--unscoped` on a single-account token). Default window: the last 24 hours, or since the last run.
2. **Registry** (once per 30 days, or when a source is new). `S/scripts/hunt_compile.py registry-plan
   --case-dir <run> --schema-cache s1_sdl_schema_cache.json`, run every planned item with
   `powerquery_run` (pass `arguments` as given, `outputFile` included), `hunt_eval.py ingest`, then
   `hunt_compile.py registry-build --registry <home>/hunt_registry.json`. Classify any source the
   build reports without a family in `case.json` `hunt.sourceFamilies`. Detail: `references/field-roles.md`.
3. **Tier 0.** `hunt_compile.py compile --tier 0 --registry ...`, run the plan, `hunt_eval.py ingest`,
   `hunt_eval.py evaluate --state <home>/state.json`. Signals (new, spike, critical, forced) become
   Tier 1 targets.
4. **Tier 1.** `compile --tier 1 --targets <run>/analysis/hunt/tier1_targets.json`, run, ingest,
   evaluate. Hits are fingerprinted, scored and grouped by entity.
5. **Tier 2.** `dfir_select.py --case-dir <run>` picks entities (score 45+, two or more tactics, a
   critical hit, or `--trigger <entity>`) and DFIR queries; `compile --tier 2 --targets
   .../tier2_targets.json`, run, ingest, evaluate. Detail: `references/tiers-and-budgets.md`,
   `references/dfir-packs.md`.
6. **Enrich and decide.** For each entity group: read the hit rows and noise notes, enrich external
   indicators (`ti_vt_lookup`), check `uam_list_alerts` for alerts already covering the entity, and
   give a calibrated verdict. Run each plan's items in parallel batches; record every failed call in
   an errors file and pass it to `hunt_eval.py ingest --errors` so it is logged, not lost.

## Loop B: threat-led hunting from the platform's vulnerability data

1. `S/scripts/cve_rank.py requests [--since <last run>]` prints the read-only GraphQL bodies. Send
   each with `s1_api_post` to the path it names, with `outputFile` set so the page goes to disk; the
   tool returns `totalCount` and `pageInfo`. Page with `after` until `hasNextPage` is false. GraphQL
   reference: `mgmt-console-api/references/XSPM_FINDINGS_GRAPHQL.md`.
2. `cve_rank.py rank --findings <pages> --kev-findings <kev pages> --state <home>/state.json --out
   <run>/analysis/hunt/cve_priorities.json`. Tiers: P1 KEV or exploited in the wild, P2 EPSS 0.75+
   or exploit maturity HIGH, P3 risk score 9+ or a functional exploit, then a watch list.
3. `cve_rank.py targets --cves ... --registry ... --case-dir <run> --out ...` turns each P1 and P2 CVE's playbook hunts into Tier 1 targets scoped to
   the affected assets; compile `--tier 1 --name cve` (its own plan and hits file, beside Loop A's), run,
   ingest, evaluate. Take any hit deep with Tier 2.
4. Optional, host only: the CISA KEV catalogue JSON (`--kev-catalog`) adds date added and known
   ransomware use. Government advisories (CISA, ASD's ACSC) add indicators to sweep. The platform
   data alone is enough to run this loop. Detail: `references/threat-led-hunting.md`.

## Loop C: investigate what earned it

For a group with a confirmed or consistent-with verdict, hand off with its fingerprints and the
Tier 2 summary: `soc-investigator` LONG for a forensic timeline, or the `sdl-solutions` incident
post-mortem for a multi-host incident. Do not re-run the hunt queries there; cite them.

## Loop D: report and continuity

1. `S/scripts/hunt_report.py annexes --case-dir <run> --registry ...` writes Annex C (coverage), F
   (findings) and V (CVEs). `PM/gen_query_annex.py --case-dir <run>` writes Annex Q.
2. Write `report/src/body.md` (case file, not shipped) from its skeleton: every TODO answered or removed, numbers cited.
   `hunt_report.py check`, then `PM/build_report.py --case-dir <run>`. Detail: `references/reporting.md`.
3. `S/scripts/hunt_state.py update --state <home>/state.json --case-dir <run>` folds the run into
   the baselines and fingerprints and sets the next interval (it backs off while runs are quiet).
4. Offer, never apply: a detection for a hunt that found real activity (powerquery detection-rules
   guide, then detection testing), a suppression for a recurring benign hit (`hunt_state.py
   suppress`), and onboarding for each missing source family. Detail: `references/continuous-operation.md`.

## Read-only mode

From 1.5.5, s1-secops-mcp is read-only by default (`S1_READ_ONLY` unset or `true`). This skill is
read-only end to end: PowerQuery, schema discovery, the vulnerability GraphQL (`query` operations
only), `uam_list_alerts` and local files all run in read-only mode. Only the optional follow-ups need
write: deploying a promoted detection, an alert note or verdict, or a case. Before offering one,
check `mode.readOnly` in the `sentinelone://credentials-status` resource.

- If a call returns "s1-secops-mcp is in read-only mode (S1_READ_ONLY).", stop. Do not retry, and
  do not route around it with another tool (a different endpoint, a hand-built mutation, another MCP server).
- Tell the user what was refused and how to enable write: Docker launcher
  `s1-secops-mcp-launch.sh install --read-write` (Windows `-ReadWrite`), then restart Claude Desktop;
  `.mcpb` extension: turn off "Read-only mode (recommended)"; Node install: `"S1_READ_ONLY": "false"`
  in the server's `env` block. Detail: `docs/read-only.md` in the source repo (not shipped).
- Save the rule body, note text or case content to the run folder so the user can apply it.
- Never enable write on the user's behalf by editing their MCP client config.

## References

| File | Read when |
|---|---|
| `references/hunt-library.md` | Reading or adding a hunt or DFIR query (format, predicates, shapes) |
| `references/field-roles.md` | Building the registry, a source without a family, a hunt skipped for a missing role |
| `references/tiers-and-budgets.md` | Choosing a mode, query budgets, what each tier costs |
| `references/dfir-packs.md` | Tier 2: entry rules, stages, the pivot map |
| `references/threat-led-hunting.md` | Loop B: the GraphQL, prioritisation, playbooks, optional government sources |
| `references/continuous-operation.md` | Scheduling, state, backoff, suppressions, tenant tuning, private packs, promotion to detections |
| `references/reporting.md` | Writing the hunt report and the SOC leader report for a confirmed incident |

Assets: `assets/hunts/*.json` (the hunt library, one file per tactic), `assets/dfir_packs/*.json`
(Tier 2), `assets/roles.json` (roles, kinds, families), `assets/cve_playbooks.json` (CVE class to
hunts), `assets/attack/enterprise-attack.json` (the pinned ATT&CK catalogue, MITRE ATT&CK terms of use).
