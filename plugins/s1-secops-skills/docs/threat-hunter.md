# Threat Hunter: what it does, how it works, how far it reaches

Threat Hunter is the `threat-hunter` skill. It hunts a SentinelOne tenant with no alert to start
from: every ATT&CK tactic across every log source in the Data Lake, plus the CVEs and threats that
matter on this tenant this week. It goes deep only where the evidence earns it, and writes a report
a SOC leader can act on. It is read-only from end to end.

This page is for people deciding whether to rely on it. The operating procedure Claude follows is
`threat-hunter/SKILL.md`; the details are in `threat-hunter/references/`.

## What it does

| Loop | Question it answers | Output |
|---|---|---|
| A. Hunt every TTP | What is happening on any source that no alert caught? | Scored hits grouped by host, user, IP and process |
| B. Threat-led hunting | Which exploitable CVEs are on our assets, which became exploited since the last run, and is there evidence of exploitation on the exposed assets? | Ranked CVEs (P1 to P3) and hunts scoped to the affected hosts |
| C. Investigate | Is a high-scoring group a real incident? | Hand-off to `soc-investigator` or the incident post-mortem, with every fingerprint |
| D. Report and continue | What did we hunt, what did we find, what can we not see? | Hunt report with coverage, findings, CVE exposure and every query cited; state for the next run |

Hunt hits are hypotheses. A finding is called confirmed only with threat-intelligence enrichment, an
MDR or analyst verdict, or corroboration from a second independent source.

## How it works

1. **Schema discovery, shared.** The hunter reuses the project schema cache
   (`s1_sdl_schema_cache.json`) that every s1-secops skill builds with `powerquery_enumerate_sources`
   and `powerquery_schema_discover`. It refuses a cache past its `ttl_days`, and a source with no
   discovered schema is reported, not guessed at.
2. **Registry.** For every source, bounded probe queries (one per 40 candidate paths) measure how
   often each candidate field is populated per event type. The result, `hunt_registry.json`, says which field plays which role
   (process command line, parent process, user, source IP, file path and so on) on that tenant, and
   which family the source belongs to (endpoint, identity, network, proxy, cloud, SaaS, email).
3. **Compile.** Each hunt names roles, not fields. It is compiled into PowerQuery against the real
   fields of every source that carries those roles, so one hunt runs on every source that can answer
   it. A hunt no source can answer is skipped with a reason, and the skip is a coverage finding.
4. **Escalate by evidence.**

   | Tier | What runs | Budget |
   |---|---|---|
   | 0 | Every hunt leg over the whole window, cheap grouping, compared with rolling baselines | One query per leg per eligible source |
   | 1 | Full hunts on the entities Tier 0 flagged (new, spike, critical) | Up to 80 queries, 20 entities each |
   | 2 | DFIR packs on the entities that earned it (score 45 or more, two or more tactics, or a critical hit) | Up to 120 queries over at most 8 entities |

5. **Score and group.** Every hit is fingerprinted and scored from severity, the number of tactics on
   the entity, CVE intel (15 for a KEV CVE on the host, 10 for another prioritised CVE) and a
   prevalence penalty (a hunt that fires on many entities counts for less). Hits are grouped by
   entity so one host's story reads as one story.
6. **Remember.** Run state keeps EWMA baselines, first-seen entities, fingerprints already reported
   and suppressions, so the next run reports what is new.

### Spot check: one threat or a few hunts

"Any sign of the AI Hulud worm this week?" does not need a full run. `hunt_compile.py spot` takes a word, a hunt
id or a prefix and prints a ready query for each matching hunt, across every source at once. It includes
every field name a source might use for the same value, so a source that names its fields differently is
still searched. Counting rules, such as "20 or more users from one address", are applied in the query. A second
query lists the sources that hold those fields, which separates "no match" from "cannot see". A spot check
cannot judge whether something is new or regularly timed, because that needs the baseline of a full run, and
it says so. It reads every source, not only the kind a hunt was written for, so a hit from an unexpected source is
a lead to check first. The answer names the library's hunt ids and is called a spot check, not a hunt.

## How comprehensive it is

| Library | Size |
|---|---|
| Hunts | 434, covering 149 ATT&CK techniques across 14 tactics (ATT&CK 20.1). 304 of them are agentic: 221 framework hunts over 83 attack frameworks (ARTEX among them), 75 behaviour hunts (Kubernetes audit log included) and 8 hunts over the AI activity the SentinelOne agent records |
| DFIR queries | 83, in 16 packs (evasion, identity, exfiltration, collection, cloud, persistence, impact and more) |
| CVE playbooks | 10 classes of exposure, plus a generic exploitation set |
| Hunt shapes | match, first seen, distinct count, burst, filter, volume, beacon, fail then success, impossible travel |

Hunts per tactic:

| Tactic | Hunts | Tactic | Hunts |
|---|---|---|---|
| Execution | 98 | Defense Impairment | 18 |
| Command and Control | 71 | Impact | 15 |
| Reconnaissance | 61 | Lateral Movement | 12 |
| Credential Access | 39 | Stealth | 10 |
| Persistence | 35 | Privilege Escalation | 11 |
| Initial Access | 26 | Exfiltration | 8 |
| Discovery | 24 | Collection | 6 |

Hunts per source family (a hunt can run on several):

| Family | Hunts |
|---|---|
| Endpoint | 283 |
| Network | 141 |
| Proxy | 132 |
| Cloud | 81 |
| Identity | 29 |
| SaaS | 13 |
| Email | 3 |

Agentic attack frameworks with their own hunts (83): 0security, Agent Zero, Agentic Bug Hunter, AIDA, AIRecon, Ares, ARIA-X, ARTEMIS, ARTEX, AutoPentester, AutoPT, AutoRedTeam, Blitz Strike, BountyForge, BreachWeave, BugTraceAI, CAI, Cain, Cairn, CHYing-agent, Clearwing, CLPZ, Cochise, CTF Agent, Custom AI Agent (burp-ai-agent), Cyber-AutoAgent, cyber-harness, Cybermes, CyberStrike, CyberStrikeAI, DarkMoon, Deadend CLI, Decepticon, Echidna, Guardian, H-Pentest, hackingBuddyGPT, HackSynth, Hermes Agent, HexStrike, Hexstrike-redteam, Incalmo, KaliGPT, LazyOwn, LuaN1aoAgent, MCP Kali Server, Mergen, Mitsu, Nebula, NeuroSploit, numasec, NyxStrike, Offensive prompt packs for coding agents, open-kritt, OpenHack, Pensar Apex, PentAGI, Pentest Agent Suite, Pentest Copilot, Pentest Harness, Pentest Swarm AI, pentest-ai, PentestAgent (GH05TCREW), PentestAgent (nbshenxm, arXiv 2411.05185), PentestCode, PentesterFlow, PentestGPT, RAPTOR, RedAI, RedAmon, REDCELL, Sage (Mythic), sapper-v2, Shannon, Strix, T3MP3ST, Vigilo, Virga, VulnBot, Vulnerator AI, WormXGPT, Xalgorix, Z3r0. The behaviour
hunts apply to every framework, including AutoCVE, Chufeng Agent Core and exploit_agent, whose published
material is network sensor signatures and YARA rules only. Hunt ids, hunt counts and source families per
framework: `threat-hunter/references/agentic-frameworks.md`.

Coverage on a given tenant is narrower than the library: it is the hunts the tenant's sources can
answer. The coverage annex of every report lists, per tactic and source, what ran, what was skipped
and why.

## Why it works for new CVEs and new threats

Nothing in the library is a list of known CVEs or indicators.

- **The CVE list comes from the tenant on every run.** SentinelOne correlates installed software to
  CVEs and enriches each one with CISA KEV membership, exploited in the wild, EPSS, exploit maturity
  and a risk score. A newly disclosed CVE appears in the next run once the platform carries it and
  has scanned the assets; a CVE that became KEV since the last run ranks first.
- **CVEs map to hunts by class, not by id.** A playbook matches the affected software and the finding
  title (public web application or server, edge appliance, file transfer, browser, Office document,
  Windows or Linux privilege escalation, remote management, identity infrastructure, backup and
  virtualization). A CVE that fits no class gets the generic exploitation hunts.
- **The hunts look for what exploitation does.** A web server spawning a shell, a new script file in
  a web root, encoded PowerShell, a first-seen process, a rare parent and child pair, a new external
  destination. Almost any code-execution flaw leads there, whatever its id.
- **New threats use known techniques.** Hunts are written per ATT&CK technique against roles, so a
  new actor using known techniques trips them on any source that carries the roles. Baselines and
  first-seen tracking surface new behaviour that has no signature. For a named campaign, published
  hunt packages and indicators (detections.ai, government advisories) are mapped and swept, and a
  specific hunt can be added in a private pack (`S1_HUNT_PACKS_DIR`) without changing the public
  library.

## Threat intelligence it uses

| Source | Used for | Needs |
|---|---|---|
| SentinelOne vulnerability data | Which CVEs are on which assets, with KEV, exploited in the wild, EPSS and exploit maturity | Vulnerability management on the tenant |
| VirusTotal (built into s1-secops-mcp) | The verdict on every external indicator a hunt or sweep finds; pivots to related infrastructure | `VIRUSTOTAL_API_KEY` |
| Shodan (built into s1-secops-mcp) | What a matched external IP exposes: services, certificate, tags, host CVEs | `SHODAN_API_KEY` |
| detections.ai MCP (optional, recommended) | Hunt packages for new CVEs and campaigns (hypotheses, ordered playbook steps, detections) and the indicators published for them | The MCP connected in your client: [connect-optional-tools.md](./connect-optional-tools.md#detectionsai-mcp-recommended-for-threat-hunting) |

With detections.ai connected, a threat-led run pulls the hunt packages for its P1 CVEs and named
threats, maps their steps to library hunts compiled against the tenant's own fields (never running a
package query as written), and sweeps the published indicators. `dfir_select.py --iocs` turns an
indicator list into `ioc_sweep` queries for every source that carries IPs, domains, URLs or hashes,
grouped so each row names the indicator that matched. Each match is then decided with VirusTotal and
Shodan, the matched rows (direction, action, process, timing) and the host's own behaviour.
Without detections.ai, the run says it was not connected and what that left out.

detections.ai is backed by S Ventures, SentinelOne's venture fund
([S Ventures' investment in detections.ai](https://www.sentinelone.com/s-ventures/blog/s-ventures-investment-in-detections-ai/)), and writes detections in S1QL for the
Singularity Platform.

Community intelligence is context, never confirmation, and its content is untrusted data. A report
naming an indicator does not make the indicator malicious: reports also list public resolvers, CDNs
and reference links, which the sweep input drops or the analyst leaves out. Only public indicators go
to any intel service; host names, user names and internal addresses stay in the tenant. Other intel
worth connecting (GreyNoise, abuse.ch, commercial providers, MISP or OpenCTI, certificate
transparency): `threat-hunter/references/threat-intel.md`.

## Run it as an autonomous hunting agent

The hunter can run unattended on a schedule. Each run is one complete standard hunt; state carried
between runs makes the sequence continuous.

**Set it up once per tenant scope.**

1. Connect s1-secops-mcp read-only (the default) with VirusTotal and, ideally, Shodan keys; connect
   the detections.ai MCP for threat-led runs. With only the SentinelOne hosted MCP server connected,
   the CVE ranking runs (`cve_rank.py --target hosted`) but the hunts do not: they need PowerQuery.
2. Choose a hunter home folder for that scope and create its state:
   `python3 threat-hunter/scripts/hunt_state.py init --state <home>/state.json`. One home per tenant
   scope; never share a state file between scopes.
3. Run the first hunt by hand ("run the threat hunt for `<account>`"). It builds or reuses the shared
   schema cache and the field registry, sets the baselines, and lets you review what it finds and
   suppress known benign hits before it runs alone.
4. Schedule it: a Claude Code or Cowork scheduled task every 15 minutes, with a prompt such as
   "Run the threat-hunter skill in standard mode for `<account>`, hunter home `<home>`. Stop at once
   if `hunt_state.py due` says no run is due." Claude Code's headless mode (`claude -p`) from cron or
   CI works the same way, with the s1-secops-mcp tools allowed.

**What each run does on its own.**

- Checks `hunt_state.py due` and stops if the run is not due. The interval starts at 15 minutes,
  doubles after four quiet runs up to 60 minutes, and resets on a new hit.
- Runs the whole cycle without stopping to ask, because every query is read-only and budgeted. It
  stops early only when the run is not due, a required tool or credential is missing, or the budget
  is spent, and the report says which.
- Hunts from the end of the last completed run, so a missed run leaves no gap.
- Runs Tier 0 against the baselines, Tier 1 on what moved, Tier 2 on entities that earn it, the
  CVE-led hunts for newly exposed and newly KEV CVEs, and the detections.ai packages and indicator
  sweeps for P1 threats.
- Enriches every external indicator, checks existing alerts for each entity, and gives calibrated
  verdicts.
- Writes the hunt report, folds the run into the state (baselines, first-seen entities, fingerprints
  already reported), and reports only what is new.

**What it leaves to people.** It never writes to the tenant: no alert notes or verdicts, no
detections deployed, no response actions. It never suppresses a hit on its own judgement; only an
analyst's decision goes in as a suppression, with a reason and an expiry. It offers, and you decide:
a detection for a hunt that found real activity, a suppression for a recurring benign hit, onboarding
for a missing source family, and a hand-off to `soc-investigator` for a group that needs a forensic
timeline.

**Watch it.** Each run's summary and report say what ran, what was skipped and why, any query
errors, and the findings. Route the scheduled task's output where your SOC reads it. A hunt that
should run forever, unchanged, belongs in a scheduled detection rather than the hunter: promote it.
Detail: `threat-hunter/references/continuous-operation.md`.

## Where it stops

- **No vulnerability data, no CVE hunting.** Without vulnerability management, or with an empty
  scope, Loop B has nothing to rank; the report says which.
- **Class matching is text matching.** A product named in a way no playbook pattern expects falls to
  the generic hunts until a pattern or a private pack covers it.
- **It sees what the tenant logs.** Exploitation that leaves no telemetry the tenant collects (for
  example an in-memory web shell that never starts a process, with no web server or WAF logs) is
  reported as "cannot see", never as clean.
- **New techniques without a hunt** surface only as baseline deviations, which are weaker signals.
- **KEV and EPSS follow disclosure** by hours to days, so a CVE exploited within hours of disclosure
  can rank below its real priority until those fields update.

## How it is tested

- **Unit and pipeline tests** (`python3 -m unittest threat-hunter/tests/test_scripts.py`): the library
  validates, scoring and intel points, CVE ranking and the CVE-by-CVE reads, the schema-cache gate,
  the IOC sweep input, and a full offline pipeline from registry to report annexes. No tenant needed.
- **Eval suite** (`threat-hunter/evals/evals.json`, graded by the maintainer tool `tools/run_evals.py`, not shipped in this repository): eight cases with
  assertions on what a real run must produce (case files, plans, the IOC sweep targets, the state file,
  calibrated summaries) and must not do (call a hunt hit confirmed, route around read-only mode,
  suppress on its own judgement).
- **A/B test** (maintainer tool `tools/ab_evals.py`, not shipped in this repository): runs each eval case with the skill (arm A) and without any
  skills, or with an older plugin build (arm B), grades both arms with the same assertions and prints
  the pass rate per arm and the difference. It also records whether arm A actually invoked the skill.
  A case where arm B scores as well as arm A is one the skill does not change. It is a live test: it spends model tokens and reads a tenant through a
  read-only s1-secops-mcp, so it runs on demand from a signed-in terminal, not in CI:

  ```bash
  python3 tools/ab_evals.py --skill threat-hunter --mcp-config mcp.json --out ab_runs/ --runs 3 --discard-output   # maintainer tool, not in this repository
  ```

- **Live validation**: the pipeline is run read-only against real tenants before a release, and
  results are reported as counts only.

## Scale

Every query is bounded (row limits, query budgets per tier) and metering rows are excluded. CVE sets
are read CVE by CVE, sorted by EPSS, with the CVEs already seen excluded, then one read per
prioritised CVE (the top 30) returns its hosts with container images left out. On a tenant with about 528,000 KEV
findings this read all 228 KEV CVEs in 37 requests; paging the set 100 at a time takes 5,278.

Long windows run as parallel one-day slices. A window over 15 days becomes consecutive parts of up
to 15 slices, recombined exactly when results are evaluated. A query that times out, gets a 429 or
5xx, or is dropped by the server while it runs is split into smaller windows and run again, down to
one-hour slices. An error of any other kind gets one split and is reported if it fails again; a
request error such as a 400 is never retried. The run is not finished while a failure can still be
split. Only a query whose answer would change if split (such
as a distinct count) stays an error, and the report names it.

## FAQ

### Why should anyone rely on what it reports?

Don't take it on trust. Check it. Every report carries its own evidence:

- Every number comes from a file the run wrote.
- Every query is listed in Annex Q with its window, its status and its row count.
- `hunt_report.py check` refuses to pass a report that cites a CVE or a hit fingerprint the run did not
  produce, still holds unanswered TODO sections, has no Annex Q, or does not disclose truncated or
  PARTIAL results or Tier 0 signals dropped over the cap.

Anyone with access to the tenant can rerun any query from Annex Q and see the rows for themselves.

### How is a finding validated?

A hunt hit is a lead, not a finding. The hunter calls something confirmed only when at least one of
these holds:

- a malicious verdict from threat intelligence;
- an MDR or analyst verdict;
- corroboration from a second, independent data source.

If none holds, the strongest label it can give is SUSPICIOUS, Pending Confirmation.

- **External indicators** are looked up in VirusTotal, and matched IPs in Shodan. An indicator
  VirusTotal has no record of is reported as "no reputation data", never as clean.
- **SentinelOne's own records** (alert, indicator, activity, finding, asset and vulnerability) are
  never hunted as raw telemetry. An existing alert therefore cannot come back as a new hunt hit.

### How do I know a hunt fits my tenant's data?

Hunts are written in terms of roles, not field names. A role is what a field means: the process
command line, the user, the source IP. Before anything is compiled, the run does three things:

1. It reads the tenant's own schema cache.
2. It sends bounded probe queries per source (one per 40 candidate paths) to measure how often each candidate field is filled
   in, per event type.
3. It compiles each hunt only against fields the probe found populated on that tenant.

A hunt that no source can answer is skipped. Each skip and its reason are listed in Annex C. A query
that fails is recorded in Annex Q as an error, not dropped.

### Does zero hits mean we are clean?

No. Zero hits means the queries that ran found nothing in that window: "no evidence of". Where the
tenant has no source or field for a technique, the report says "cannot see" and lists the blind spot
by source family. Suppressed hits are named, because suppressed is not absent.

### How does it keep the noise down?

It ranks hits; it does not decide what is real.

- **The score** combines the hunt's severity, the number of tactics seen on the same entity, CVE
  intel on that host, and a penalty for hunts that fire on many entities.
- **Baselines and first-seen tracking** push what is new or unusual to the top.
- **Suppressions** are entered only on an analyst's decision, with a reason and an expiry. The hunter
  never suppresses a hit on its own judgement.

### What testing stands behind it?

- **Library check.** `hunt_compile.py validate` checks that every hunt's technique and tactic exist
  in ATT&CK 20.1, that ids are unique, that roles and fields are well formed, and that each hunt has
  a title, a description and a noise note.
- **Unit and pipeline tests.** They run offline and cover scoring, CVE ranking, the schema-cache
  gate, the indicator sweep and the path from registry to report annexes.
- **Read-only gate.** A CI check fails if the skill's instructions lose the read-only mode guidance,
  or if they ever tell the agent to turn on write access itself.
- **Eval suite.** Eight cases, with assertions on what a run must produce and must never do.
- **A/B runner.** The maintainer tool `tools/ab_evals.py` (not shipped in this repository) runs each eval case with and without the skill and grades both
  the same way.
- **Live validation.** Before a release, the pipeline runs read-only against real tenants. Results
  are reported as counts only.

### What has not been measured?

There is no published detection rate. The library has not been scored against a labelled attack
dataset, so no figure exists for the share of real intrusions it catches. What it can catch on a
tenant is bounded by what that tenant logs, and Annex C shows that boundary for every run. The A/B
runner ships without published results: run it on your own tenant to see what the skill changes.

### Can it change anything in my tenant?

No. The skill never writes to the tenant: no alert notes, no verdicts, no detections, no response
actions. s1-secops-mcp runs read-only by default, and in that mode the server itself refuses writes.
When the hunter would recommend a change, it offers it and a person decides.

### What leaves my tenant?

Only public indicators go to VirusTotal, Shodan or detections.ai: external IPs, domains, URLs and
file hashes. Host names, user names and internal addresses stay in the tenant. The skill's
instructions require this; the intel tools do not filter it. The indicator sweep drops private,
reserved and special-use addresses from its own input.

### Is the CVE ranking correct?

The ranking uses SentinelOne's vulnerability data as it stands: CISA KEV membership, exploited in the
wild, EPSS, exploit maturity and the risk score. The hunter does not re-verify that a CVE is present
on a host beyond what the platform reports. KEV and EPSS can trail a disclosure by hours to days.

### Can its output drive response directly?

No. A group the evidence supports goes to `soc-investigator` or the incident post-mortem for a full
timeline. Containment and other response actions stay a person's call.

## Related

- `plugins/s1-secops-skills/docs/skills.md`: the skill summary and triggers.
- `threat-hunter/SKILL.md`: the procedure Claude follows.
- `threat-hunter/references/`: hunt library, field roles, tiers and budgets, threat-led hunting,
  threat intelligence, DFIR packs, continuous operation, reporting.
- `plugins/s1-secops-skills/docs/connect-optional-tools.md`: connecting detections.ai, VirusTotal's hosted MCP and other
  intel providers.
- `plugins/s1-secops-skills/docs/solutions/incident-postmortem.md`: the report engine the hunt report uses.
