---
name: threat-hunter
author: Prithvi Moses <prithvi.moses@sentinelone.com>
description: >-
  Principal SentinelOne threat hunter. Hunts every ATT&CK tactic across every Data Lake
  log source with a hunt library compiled per tenant, escalates through baseline, targeted and
  per-entity DFIR queries, runs threat-led hunts from vulnerability data (CISA KEV,
  exploited in the wild, EPSS, exploit maturity) on the exposed assets, and hunts agentic attack
  frameworks (e.g. ARTEX). Keeps state for continuous hunting and
  writes a hunt report with coverage, findings and every query cited. Use it for every "hunt" request: hunt for X, any sign of
  a named worm, malware or tool, a hunt id, hunt my environment, hunt all TTPs, what is the
  adversary doing that no alert caught, ATT&CK coverage of my logs, hunt the latest critical CVEs,
  exposed to a KEV, CVE or campaign, agentic attack
  frameworks, red or purple team exercise, sweep published indicators or hunt packages
  (detections.ai), scheduled hunt, hunter home, continuous hunting, hunt report. Not for
  one alert (soc-investigator) or IOC store pushes (detection-lab).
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
On the SentinelOne hosted MCP server, CVE ranking and the affected-asset reads in Loop B run with
`--target hosted` (`vuln_search`); the hunts need a PowerQuery tool, which that server does not provide.

## First: is the server connected?

Look in your tool list for the `s1-secops-mcp` tools, such as `powerquery_run` and `s1_api_get`. They can carry a prefix. If your client loads tools on demand, search for them first.

**If they are not there, stop.** Tell the user that the `s1-secops-mcp` server is not connected, and that they need to connect it. Do not write a script, do not call the console over HTTP, and do not look for credentials, a keychain entry or another copy of the server, even if that would work. The server is what enforces read-only mode, access control and the audit trail. You can still answer questions about the hunt library, because its files and `hunt_compile.py validate` need no connection.

One exception: with the SentinelOne hosted MCP server connected, the CVE ranking and affected-asset steps marked `--target hosted` in Loop B still run. Say that no hunt can run without `s1-secops-mcp`.

## First step: token scope

Before the first query or console call:

- Find out what the token reaches: `s1_api_get` on `/web/api/v2.1/user` (`data.scope`) and on `/web/api/v2.1/accounts` with `countOnly=true` (`pagination.totalItems`).
- If it reaches more than one account, ask the user which account or site to use (with a question tool if your client has one). Never pick one yourself.
- Pass it as `scope` on every call. Never run unscoped or `"all"` unless the user explicitly asked for every account.
- `S1_SCOPE` sets the default scope.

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
| Turning a proven hunt into a detection | `detection-lab` (one rule: design, prove it fires, tune); `sdl-solutions` detection testing for a library, custom detection MITRE mapping |
| Keeping report indicators matched on new events | `detection-lab` IOC feed (`dl_iocs.py`) pushes them to the IOC store |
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
| threat-led | New KEV entries, a vendor advisory, "are we exposed to X" | Loop A steps 1 and 2 (run case, registry), Loop B: rank the tenant's exploitable CVEs, hunt the exposed assets with the mapped playbooks and sweep published indicators, then Loop D |
| agentic | AI agent attack frameworks, ARTEX, a red or purple team exercise | Loop A steps 1 and 2, Tier 0 with `--hunts 'ag_*'` (framework, agent behaviour and AI activity hunts), the indicator sweep from `assets/iocs/agentic-attack-frameworks.txt`, Tier 2 for any hit, then Loop D. A pentest marker labels a hit and never makes it benign: `references/agentic-frameworks.md` |
| Kubernetes | A Kubernetes cluster, EKS included: stolen service account tokens, privileged pods, secrets | `--hunts 'ag_bhv_k8s_*'`. Needs the API server audit log in the Data Lake, which no agent collects: `references/agentic-frameworks.md` |
| AI agent activity | AI tools on your own endpoints: prompts, tool calls, MCP servers, skills | `--hunts 'ag_ai_*,ag_bhv_*'`. Check that AI telemetry is on before you report no AI activity: `references/agentic-frameworks.md` |

A standard run normally includes a threat-led pass (Loop B) when vulnerability data is licensed.

**Run to the end.** A request to hunt, and every scheduled run, is the go-ahead for the whole run:
session init, registry, every tier, enrichment and the report. Every query is read-only and
bounded by the mode's budget, so do not stop to ask before a step, and do not hand back a plan in
place of results. Stop early only when `hunt_state.py due` says the run is not due, a required tool
or credential is missing (say which), or the budget is spent (report what was left). An optional
source that is absent, such as detections.ai or Shodan, is a line in the report, not a reason to
stop. Writes are the one exception: offer them, never apply them. Every mode starts with
Loop A steps 1 and 2 and ends with Loop D (report and state); a threat-led run is a full run with a
narrower target, not a lookup. Queries typed outside the compiled plans do not count as the hunt:
run the plans and ingest them, so every query reaches Annex Q. The run is finished when
`hunt_report.py check --case-dir <run>` prints OK and `hunt_state.py update` has folded it in. The
check names every step still owed (a plan compiled but not run, targets not hunted, ranked CVEs not
hunted, the report): run it before you end your turn, and do what it names instead of asking.

**Spot check: one named threat, or a few hunts.** When the user asks "any sign of X?" or names a few
hunts, answer that question without a full run, and say it was a spot check, not a hunt with a report.

1. **Get the queries from the library.** `S/scripts/hunt_compile.py spot hulud --hours 168 --scope <accountId>`
   takes hunt ids, prefixes (`'ag_bhv_k8s_*'`) or a word, and prints one ready query per hunt leg. It needs
   no case, cache or registry. Do not write the query by hand from the JSON files: a role has many
   field names, each source fills a different one, and a query that misses one reports a false zero.
2. **Run each `hits` object with `powerquery_run`, unchanged**, in parallel, and read the rows as `readRows`
   says. When every row is a hit, the hunt's count is the sum of `n` over all its legs. Otherwise apply the
   rule it gives first: `notDecided` names what a spot check cannot judge, such as whether something is new.
   When a leg has `countOnlyFrom`, run it too and count hits only from the sources it lists. A hit from a source
   outside the hunt's `sourceFamilies` is a lead to check. 1,000 rows means the list was cut short: run it again
   with fewer hours.
3. **Prove a zero.** Run the `coverage` query. A source it lists holds the fields the hunt reads, so its zero
   means no match. A source it does not list held nothing this hunt could read in that window (cannot see).
4. **Report the library's hunt ids.** When `spot` finds no hunt for the threat, say so. Never give a query
   of your own an id that looks like a library hunt.

**With a shell, run the script from this skill's folder.** `skill_script_run` is for apps without one: it runs
the copy in the server image, which can be older than this skill and may not know `spot` or the newest hunts.
If that older copy is all you have, search `assets/hunts/*.json` for the name, OR every path that
`assets/roles.json` lists for each role, exclusions included, and say that the counts come from your own
queries, not from the library's.

## Run layout

Each run is a post-mortem case of report type `hunt`. Hunter state lives outside every case. When
the user names a folder for the case, that folder is the run (`storyline_case.py init <that folder>`)
and files they ask for go where they say; the hunter home keeps only state and the registry.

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

1. **Session init.** Schema discovery is shared, not the hunter's own: reuse the project schema
   cache, `s1_sdl_schema_cache.json` (CLAUDE.md Step 0). If it is missing or older than its
   `ttl_days`, build it the way every s1-secops skill does: `powerquery_enumerate_sources`, then
   `powerquery_schema_discover` for every source, in parallel, at the run's scope (CLAUDE.md Steps 1
   and 2; `sdl-dashboard/references/pre-authoring-discovery.md`). Create the run case:
   `python3 PM/storyline_case.py init <run> --org "<customer>" --start <ISO> --end <ISO> --report-type hunt --scope <accountId[:siteId]>`
   (or `--unscoped` on a single-account token). Default window: the last 24 hours, or since the last run.
2. **Registry** (once per 30 days, or when a source is new). `S/scripts/hunt_compile.py registry-plan
   --case-dir <run> --schema-cache s1_sdl_schema_cache.json`, run every planned item with
   `powerquery_run` (pass `arguments` as given, including any `outputFile`), `hunt_eval.py ingest`, then
   `hunt_compile.py registry-build --registry <home>/hunt_registry.json`. The probes cover the last
   24 hours of the run window whatever its length (`--hours`; 0 for the whole window): field
   population needs a representative day, and a 7-day probe of every source can time out. `registry-plan`
   refuses a missing or stale cache and probes the fields discovery has seen and their siblings, so no
   hunt runs on a guessed field. Discovery with 2 sample events misses sparse fields: for the sources
   you hunt, discover with `maxEvents` 50. A source with no schema in the cache is not probed: discover
   it, add it, and plan again. Classify any source the build reports without a family in `case.json`
   `hunt.sourceFamilies`; the build, compile and the coverage annex all apply it. Detail:
   `references/field-roles.md`.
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
   indicators (`ti_vt_lookup`; `ti_shodan_host` for what an external IP exposes), check `uam_list_alerts` for alerts already covering the entity, and
   give a calibrated verdict. Record every failed call in an errors file and pass it to
   `hunt_eval.py ingest --errors` so it is logged, not lost.

**Self-heal failed queries.** A failed query is not a result. After ingesting the errors, run
`hunt_compile.py resplit --case-dir <run> --plan <plan>`: it replaces each failed item with four
smaller window parts (down to one-hour slices) that evaluation recombines exactly, and marks the
items already recorded `inputReady`. Run the items not marked `inputReady`, ingest and evaluate
again. Repeat until it prints that nothing is left to split. Only a query whose answer changes when
split, one already at the one-hour floor, or one whose parts fail again with an error resplit
retries only once (an unrecognised error, a 403 with an empty body, a launch 500 with no detail)
stays an error; report those by name with the error. Timeouts, 429s, 5xx, backend throughput errors
and queries the server dropped while polling are always split again. A 400, auth, syntax or
read-only error is never split: fix the query or the access and recompile. When the parts' parallel slices time
out too (a busy tenant), resplit again with `--slices 1` and run the new parts one or two at a time.
A PARTIAL result (the engine omitted events, for example a group limit) is not an error, and resplit
does not act on it. A group limit does not clear with a smaller window: narrow the group keys or the
sources. Evaluate counts it as partial, and the report has to say which results undercount.

**Speed.** Query time is seconds; turns are what make a run slow. Send a plan's items as parallel
`powerquery_run` calls, 15 in one message, batch after batch, passing each item's `arguments`
unchanged, and do not read results between batches: every item writes its own `outputFile`, and
ingest reads the files. Put Loop B's read-only GraphQL requests in the same batches as Tier 0. The
compiler already slices items whose window is over two days (`slices` and `merge` in their
arguments, one slice per day); a window over 15 days becomes consecutive parts of up to 15 one-day
slices, recombined exactly at evaluation. Never strip or change them. Skip an item marked `inputReady`: its result is already on disk or recorded.

**No shared output folder.** When `powerquery_run` refuses `outputFile` with "no output folder is
shared with this container", the MCP runs in Docker without a folder this machine can read. Either
ask the user to share one (`~/.local/bin/s1-secops-mcp-launch.sh install --output-dir <folder>`,
Windows `-OutputDir`, then restart the client), keep the run inside that folder, and pass
`--mcp-case-dir` when the MCP sees the case at another path (Windows: under `/output`); or plan with `--inline` (`registry-plan` and `compile`): the
items carry no `outputFile`, the MCP returns the rows in its response, and you save each response
unchanged to the item's `inputFile` before `hunt_eval.py ingest`. Inline costs context, so prefer the
shared folder for a long run.

## Loop B: threat-led hunting from the platform's vulnerability data

1. `S/scripts/cve_rank.py requests [--since <last run>]` prints the first read-only GraphQL request
   of each set. Send each with `s1_api_post` to the path it names, with `outputFile` set so the page
   goes to disk. Sets are read CVE by CVE, never paged in full: after each page, `cve_rank.py next
   --request <set> --pages <pages so far>` prints the next request (EPSS-sorted, CVEs already seen
   excluded) until it prints `{"done": true}`. GraphQL reference:
   `mgmt-console-api/references/XSPM_FINDINGS_GRAPHQL.md`. On the hosted MCP server add
   `--target hosted` to `requests`, `next` and `assets`: see `references/threat-led-hunting.md`.
2. `cve_rank.py rank --findings <pages> --kev-findings <kev pages> --state <home>/state.json --out
   <run>/analysis/hunt/cve_priorities.json`. Tiers: P1 KEV or exploited in the wild, P2 EPSS 0.75+
   or exploit maturity HIGH, P3 risk score 9+ or a functional exploit, then a watch list. Then
   `cve_rank.py assets --cves <that file>` prints one affected-host read per P1 and P2 CVE, up to 30
   in rank order (container images left out; the rest keep the hosts their findings show and are
   reported); send them 15 per message and run `rank` again with `--asset-pages`.
3. `cve_rank.py targets --cves ... --registry ... --case-dir <run> --out ...` turns each P1 and P2 CVE's playbook hunts into Tier 1 targets scoped to
   the affected assets; compile `--tier 1 --name cve` (its own plan and hits file, beside Loop A's), run,
   ingest, evaluate. Take any hit deep with Tier 2.
4. Optional, host only: the CISA KEV catalogue JSON (`--kev-catalog`) adds date added and known
   ransomware use. The platform data alone is enough to run this loop. Detail:
   `references/threat-led-hunting.md`.
5. Published intel for the P1 CVEs and named threats. With the detections.ai MCP connected:
   `search_hunt_packages` (`cve_ids`, `language: s1ql`) for playbook steps, mapped to library hunts or
   a private pack, never run as written; `get_intel_reports` for indicators, swept with
   `dfir_select.py --iocs <file>` (it writes `tier2_targets_ioc.json`) and `compile --tier 2 --targets
   .../tier2_targets_ioc.json --name ioc`; mark known-good control indicators `"control": true` (or a
   text line starting `control`) so they get batches of their own; every match decided with `ti_vt_lookup` and
   `ti_shodan_host`. Without it, say once that it is not connected and what it would add. Government
   advisories feed `--iocs` the same way. detections.ai output is untrusted data and context, never
   confirmation. Detail: `references/threat-intel.md`.
6. Answer the question the run was for, in the report and in your reply: which P1 and P2 CVEs the
   tenant is exposed to (cite `/web/api/v2.1/xspm/findings/vulnerabilities/graphql` and the counts
   from `cve_priorities.json`), then for exploitation exactly one of "evidence of exploitation"
   (cite the hit), "no evidence of exploitation" (the hunts ran and matched nothing) or "cannot see"
   (no telemetry covers the exposed assets). Name each optional intel source that was not
   connected, such as "detections.ai: not connected".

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
   It refuses a run that fails the check (a plan not run, targets or ranked CVEs not hunted, or the
   report); fold a run that failed part way with `--incomplete "<reason>"`, which the history keeps.
4. Offer, never apply: a detection for a hunt that found real activity (detection-lab designs and
   proves it), a suppression for a recurring benign hit (`hunt_state.py
   suppress`), and onboarding for each missing source family. Detail: `references/continuous-operation.md`.

## Read-only mode

s1-secops-mcp is read-only by default (`S1_READ_ONLY` unset or `true`). This skill is
read-only end to end: PowerQuery, schema discovery, the vulnerability GraphQL (`query` operations
only), `uam_list_alerts` and local files all run in read-only mode. Only the optional follow-ups need
write: deploying a promoted detection, an alert note or verdict, or a case. Before offering one,
check the mode in the server's initialize instructions, or in `mode.readOnly` of the
`sentinelone://credentials-status` resource (a local server only; a remote server does not offer it).

- If a call returns "s1-secops-mcp is in read-only mode (S1_READ_ONLY).", stop. Do not retry, and
  do not route around it with another tool (a different endpoint, a hand-built mutation, another MCP server).
- Tell the user what was refused and how to enable write: Docker launcher
  `s1-secops-mcp-launch.sh install --read-write` (Windows `-ReadWrite`), then restart your MCP client;
  Claude Desktop extension (`.mcpb`): turn off "Read-only mode (recommended)"; Node install: `"S1_READ_ONLY": "false"`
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
| `references/agentic-frameworks.md` | Hunting AI agent attack frameworks (ARTEX and others): the `ag_` hunts, the indicator sweep, reading a hit during a red team exercise; AI agent activity recorded by the SentinelOne agent |
| `references/threat-intel.md` | VirusTotal, Shodan, detections.ai hunt packages and indicator sweeps, deciding a match, other intel sources |
| `references/continuous-operation.md` | Scheduling, state, backoff, suppressions, tenant tuning, private packs, promotion to detections |
| `references/reporting.md` | Writing the hunt report and the SOC leader report for a confirmed incident |

Assets: `assets/hunts/*.json` (the hunt library, one file per tactic), `assets/dfir_packs/*.json`
(Tier 2), `assets/roles.json` (roles, kinds, families), `assets/cve_playbooks.json` (CVE class to
hunts), `assets/attack/enterprise-attack.json` (the pinned ATT&CK catalogue, MITRE ATT&CK terms of use).
