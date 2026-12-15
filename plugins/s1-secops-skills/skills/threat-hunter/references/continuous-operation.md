# Continuous operation

Continuous hunting is the same standard run repeated, with state carried between runs. Nothing runs
in the background on its own: a scheduler starts the agent, the agent runs one hunt, folds it into
the state and stops.

## Scheduling

| Where | How |
|---|---|
| Claude Code or Cowork scheduled task | a task that runs this skill in standard mode every 15 minutes; it calls `hunt_state.py due` first and stops at once when the run is not due |
| Manual | "run the hunt" in a session; the same steps |

`hunt_state.py due` exits 0 when a run is due. The interval starts at the `init` value (15 minutes by
default). After four runs in a row with no new hit, it doubles, up to 60 minutes; a new hit resets
it. Quiet periods cost little, and activity brings the cadence back.

A missed or failed run leaves no hole: the next run's window starts at the last completed run. A
query that failed or was cut off is recorded as an error in the coverage annex and kept out of the
baselines. It is never reported as "no evidence" or as a blind spot, because the data was not read.

Hyperautomation and scheduled PowerQuery detections are not the hunter: they run one fixed query.
A hunt that should run unattended forever is a detection: promote it (below).

## State

`state.json` (create with `hunt_state.py init --state <home>/state.json`) is mode 0600 and holds no
query rows:

| Key | Holds |
|---|---|
| `baselines` | per hunt, leg and source: run count and per-entity rolling mean (weight 0.3 on the newest run), at most 500 entities each |
| `fingerprints` | per `hf_` fingerprint: hunt, entity, first and last run, run count, best score; forgotten after 90 days unseen |
| `suppressions` | analyst decisions: fingerprint, reason, optional expiry |
| `cve` | KEV CVEs already seen (for "newly KEV"), runs, last query time |
| `interval`, `quietRuns`, `lastRun`, `runs` | cadence and the last 50 run summaries |

Run `hunt_state.py update --state ... --case-dir <run>` once at the end of every run, after the
report. It refuses a run that is not finished: `hunt_report.py check` names what is owed (a plan
compiled but not run, Tier 1 or Tier 2 targets not hunted, P1 or P2 CVEs ranked but not hunted, or
the report). A run that failed half way is still folded in with `--incomplete
"<reason>"`: its signals are real, its errors are in Annex Q, and the reason stays in the run history.

Baselines are per tenant and per scope. Keep one hunter home per tenant scope; never point two scopes
at one state file.

## Suppressions

A recurring benign hit (a backup agent's LSASS read, a scanner's port sweep) is suppressed by its
fingerprint, with the reason, so it stops consuming attention but stays visible:

```bash
python3 scripts/hunt_state.py suppress --state <home>/state.json --fingerprint hf_<16 hex> --reason "backup agent, change ticket on file" --days 90
```

Suppressed hits are still evaluated and listed with status `suppressed`; they are left out of scores,
groups and Tier 2. Suppress a whole entity group with its `hg_` fingerprint. Prefer an expiry: a
suppression that never expires is a blind spot. Record only what the analyst decided; never suppress
on the agent's own judgement.

## Tenant tuning

The library ships with default thresholds. They are a starting point: an attacker who reads them can
stay just under a fixed number, and one tenant's normal is another's anomaly. Tune per tenant in the
run's `case.json`, never by editing the library:

```json
{"hunt": {"overrides": {
  "net_beaconing": {"shape": {"maxCv": 0.3, "minBuckets": 8}, "bucketMinutes": 30, "reason": "updater polls every 30 min"},
  "id_password_spray": {"shape": {"min": 3}, "severity": "critical", "reason": "small user base, lower the bar"},
  "ep_first_seen_process": {"disabled": true, "reason": "VDI golden image rebuilt nightly"}}}}
```

- `shape` takes numeric tuning keys only: `minCount`, `minPerBucket`, `minSum`, `min`, `maxCount`,
  `minDistinct`, `minBuckets`, `minTotal`, `maxCv`, `withinMinutes`, `minFailures`, `baselineDays`,
  `noveltyKeys`. The shape kind, roles and predicates are not tunable here; change those in a private
  pack.
- `bucketMinutes` (1 to 1440) replaces the bucket on legs that have one, and on beacon legs.
- `severity` changes scoring; `disabled: true` needs a `reason`.
- Copy the overrides into each run's `case.json` (the hunter home is a good place for the master copy).
  `hunt_compile.py validate --case-dir <run>` names every mistake; compile refuses an invalid override.
- The plan records the effective values (`tuned`), a disabled hunt appears in `skipped` with its reason,
  and the coverage annex lists both, so tuning cannot hide activity without the report saying so.

Set a threshold with the baselines in front of you: `state.json` `baselines` keeps a running mean
(EWMA) per Tier 0 signal and entity, and a threshold just above the busiest benign entity is a better
default than the shipped one.

## Private hunt packs

The library is public. Hunts that should not be (detection logic from your own incident work, canary
accounts, decoy files or hostnames that only exist to be touched, customer-specific crown-jewel
checks) go in a private pack: a folder outside the skill with the same layout.

```text
<pack>/hunts/*.json         same format as assets/hunts; a public id replaces that hunt
<pack>/dfir_packs/*.json    same format as assets/dfir_packs; a public id replaces that query
<pack>/cve_playbooks.json   extra or replacement playbooks
<pack>/roles.json           extra roles, kinds and sourceOverrides; extra paths for existing roles
```

Point `S1_HUNT_PACKS_DIR` at it (several folders separated by `:`, or `;` on Windows) in the shell
that runs the scripts. Every script loads it, `hunt_compile.py validate` checks it with the library,
and a missing folder is an error rather than a silent skip. The plan and the coverage annex record
each pack's name, counts, the ids it replaced and a sha256 of its files, never its contents. The
queries a private hunt ran still appear verbatim in Annex Q (the evidence rule), so a report from a
run with private packs is as confidential as the pack itself.

**Drafting a hunt** for a technique with logs here and no hunt (Annex C), or for a CVE that only
`generic_exploitation` matches: write it in the pack in the library's own language (roles, event
kinds, predicates, a shape), never vendor field names, so it compiles on every source that carries
the roles. Keep values literal and specific: the product's process names, paths and the behaviour
after exploitation (a web worker starting a shell), because an advisory rarely names the exploit's
command line. Then `hunt_compile.py validate` must pass and `compile --hunts <id>` must produce at
least one query on this tenant; a hunt that compiles nowhere is not kept. Run it over the last 7 days
once, read the hits, and only then leave it in the pack for the scheduled runs.

## Promotion to a detection

A hunt that found real activity, or that the SOC wants watched continuously, becomes a detection
through the existing skills, not a copy here:

1. `powerquery` skill, detection-rules guide: turn the compiled query (from Annex Q) into a scheduled
   rule body for the source.
2. `sdl-solutions` detection testing: prove it on synthetic, real-telemetry and real data, with the
   expected alert volume.
3. `sdl-solutions` custom detection MITRE mapping: carry the hunt's technique onto the alert.
4. `sdl-solutions` detection exclusions: encode the hunt's noise note as exclusions.

Deploying a rule needs write (see Read-only mode in `SKILL.md`). Offer it; the user decides.

## Coverage over time

Each run's Annex C states observable and hunted techniques per tactic. Keep the annex from each
month's deep run: a falling count means a source went quiet or a parser changed. A technique that
is observable here and not hunted is a gap to draft into a private pack (above). Pair it with the
`sdl-solutions` per-device ingest health solution, and onboard missing families with the data source
onboarding solution.
