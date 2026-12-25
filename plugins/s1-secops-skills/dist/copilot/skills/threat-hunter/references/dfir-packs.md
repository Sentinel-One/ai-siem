# DFIR packs (Tier 2)

Tier 2 asks the questions an incident responder asks of one entity: what ran, what persisted, what
was touched, where it connected, who logged on. The 83 queries live in `assets/dfir_packs/`, one
file per family; `selection.json` holds the pivot map, core sets, pivot roles, budgets and stages.

| Family | Answers |
|---|---|
| lineage, storylines | process trees and command lines; every storyline on the host |
| persistence | scheduled tasks, services, run keys, startup items, WMI subscriptions |
| evasion | log clearing, security tool tampering, firewall and registry changes, timestomping |
| credential | LSASS access, credential stores, Kerberos ticket requests |
| lateral | admin shares, remote services, lateral-movement ports |
| recon | discovery commands and enumeration |
| network | connections, DNS, unusual ports |
| impact | shadow-copy deletion, ransom notes, mass rename and delete |
| identity | authentication success and failure, MFA events, geography |
| cloud | control-plane operations, resource creation |
| ioc | one sweep of an indicator across every source |
| collection, exfil | archives, large files, uploads, cloud sync tools |
| access | initial access artefacts |
| context | baselining timelines with no technique, for a triggered entity |

## Entry

`dfir_select.py` takes an entity group to Tier 2 when any of these holds, at most `maxEntities` (8)
groups, triggered first, then by score:

- group score 45 or more;
- hits in two or more tactics;
- a critical-severity hit;
- the analyst named the entity with `--trigger`.

Only `host`, `user`, `ip`, `domain` and `hash` entities pivot. A process or command-line entity is
investigated through the host it ran on: trigger the host.

## Stages

For each entity the queries that pivot on its type are ordered by stage:

| Stage | Picks |
|---|---|
| technique | queries sharing a confirmed technique, exact id first, then the same parent technique |
| core | the entity type's core set (`selection.json` `core`) |
| tactic | other queries of a confirmed tactic, broad event-kind queries before narrow artefact queries |
| next | queries of the follow-on tactics in `pivotMap` (where an adversary goes next) |
| trigger | for a triggered entity only, every remaining query, including the context timelines |

`maxQueries` (120) is shared across entities by need (water fill). Within an entity's share,
technique queries take up to `techniqueShare` (40%), technique and core together up to `coreShare`
(70%), then the stages take turns. The registry stands in for a presence query: a pack query compiles
only for sources whose fields and event types the registry saw, so no call is spent on a source that
cannot answer. Queries marked `edr` compile only for sources carrying `agent.uuid`.

## Windows

A query runs from `lookbackHours` (6) before the group's first hit to an hour after its last, inside
the case window. Queries marked `long` reach back `longLookbackDays` (7) from the last hit; run them
with `powerquery_run` `slices` when the window exceeds a day.

## Reading the results

`hunt_eval.py evaluate` on the Tier 2 plan writes `dfir_findings.json` (`dfir_findings_<name>.json`
for a named plan, such as the IOC sweep): per entity, each query's rows,
event count and top five rows. Read them as a responder: build the chain (initial access, execution,
persistence, credential access, movement, impact), mark each stage observed, not observed (the query
ran, nothing matched) or not observable (no source), and cite the labels. A Tier 2 result never
upgrades a verdict alone: it is the evidence the verdict gate weighs.
