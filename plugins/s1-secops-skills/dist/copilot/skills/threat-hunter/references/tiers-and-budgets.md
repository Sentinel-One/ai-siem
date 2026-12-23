# Tiers and budgets

The hunter spends queries where evidence is. Each tier is a plan of bounded `powerquery_run` calls
in `<run>/analysis/hunt/plan_tier<N>.json`. Every item carries the exact `arguments` to pass and a
`label`; `hunt_eval.py ingest` records each result through the post-mortem recorder.

| Tier | Compiles | Scope | Rows per query | Typical count |
|---|---|---|---|---|
| registry | field population per source | each source | 300 | about 5 per source, once per 30 days |
| 0 | every hunt leg, grouped on at most two keys, no time buckets | whole window | 200 | one per hunt leg per eligible source |
| 1 | the full hunt (all keys, optional keys, buckets, sums) | 20 signal entities per query | 200 | up to 80 |
| 2 | DFIR pack queries | one entity, `lookbackHours` before its first hit, or `longLookbackDays` for long queries | 100 | up to 120 |
| full | the full hunt, unscoped | whole window | 200 | one per hunt leg per eligible source |

Every compiled query starts with `tag != 'logVolume' and dataSource.name = '<source>'`, so ingest
metering rows never count, and ends with `| group n=count(), first=min(timestamp), last=max(timestamp) ... | sort -n | limit N`.
A result at its row limit is recorded as TRUNCATED: it is the top N, and the coverage annex says so.
A result the engine returns PARTIAL (it omitted events, for example a group limit)
undercounts. Evaluate counts both, and `hunt_report.py check` fails until body.md says so.
`first_seen` hunts reach back `baselineDays` before the window and sort newest `first` first, so the row limit keeps the entities that appeared most recently.

## Tier 0 signals

`hunt_eval.py evaluate` on a Tier 0 plan compares each primary entity's count with the rolling
baseline in `state.json` (per hunt, leg and source):

| Signal | When |
|---|---|
| `critical` | the hunt's severity is critical: every entity is a signal |
| `new` | the baseline is warm (three runs or more) and the entity was never seen |
| `spike` | the entity's count is at least three times its rolling mean |
| `cold-high` | the baseline is cold and the hunt is high severity (not an anomaly hunt) |
| `forced` | the hunt id is in `case.json` `hunt.force` |

At most 300 signals, highest severity first; within a severity the hunts and sources take turns, so
one noisy hunt cannot fill the cap (a cold first run flags every entity of a high-severity hunt).
Signals over the cap are counted per hunt in `signals.json` `droppedByHunt`, and the report has to
say so. They are grouped into Tier 1 targets of 20 entities per query, at most 80 queries; the rest
are reported as over budget, never silently dropped.

## Tier 1 hits

Rows are tested against the hunt's shape (`references/hunt-library.md`). Each hit gets:

- `fingerprint` `hf_` + 16 hex: hunt, source and key values, no time. The same activity on the next
  run has the same fingerprint, so state can mark it `repeat`.
- `score`: severity (low 10, medium 25, high 45, critical 65), plus 10 if the entity is in
  `case.json` `hunt.criticalEntities`, plus 10 per other hunt hitting the entity (up to 30), plus 10
  per other source family (up to 20), plus intel points for a threat-led hit (15 when the target CVE
  is KEV-listed, 10 for another prioritised CVE, once per entity), minus a prevalence penalty for
  hunts that fired on many entities in the run (3 to 5 entities: 10; 6 to 20: 20; more: 30). A
  pattern across the fleet is usually software, not an intrusion. Every part is kept in `scoreParts`.
- `status`: `new`, `repeat` (fingerprint in state), or `suppressed`.

Hits are grouped by entity (`hg_` + 16 hex). A group is the unit of verdict and of Tier 2 entry.

## Choosing a mode

| Tenant and goal | Mode | Expect |
|---|---|---|
| First run, any size | quick | one query per runnable hunt leg per source, capped at 60 by severity |
| Continuous, every 15 to 60 minutes | standard | Tier 0 is the bulk; Tier 1 and 2 only on signals |
| A 7 to 30 day look back | deep | `--tier full` over the longer window; the compiler slices it (below) |

Cap any plan with `compile --max-queries N`; items beyond the cap are listed as skipped for budget.
In Tier 1 and 2 the targets take turns, one query each, so a few large targets cannot use the whole
budget; Tier 0 and `--tier full` keep severity order. Window parts of one query are kept or skipped together.
Run plan items as parallel calls, 15 per message, and keep each item's `arguments` as given.

**Time slicing.** Any item whose window is over two days is compiled with `slices` (one per day, at
most 15) and a `merge` spec, so `powerquery_run` runs the days in parallel and merges the rows.
Only a query with one `| group` of `count`, `sum`, `min` or `max` on plain keys, followed by nothing
but `| sort` or `| limit`, is sliced; a distinct count, a second group stage, a computed key, `top`,
`join`, `union` or `compare` runs whole, because merging slices would change its answer. Slicing a
30-day aggregate measured about 5 seconds against 21 to 40 unsliced, with identical totals. Truncation
in any slice is recorded (`anySlicePartial`), like a whole query's.

## Failures

Record every failed call: write `{"<label>": "<error text>"}` to a file and pass it to
`hunt_eval.py ingest --errors`. An unrecorded failure would read as "no evidence of".

A 400, 401, a 403 with an error body, a request 404, a syntax or unknown-field error and a read-only
refusal are never split: fix the library, registry or access and recompile. A timeout, 429, 5xx, a
backend throughput error (`RequestLimitExceededException`) or a query the server dropped while
polling (`LRQ poll failed (404)`, `Requested token=... not found`: the query expired, it is not a bad
query) heals by splitting, as often as needed. A 403 with an empty body, a launch 500 whose body
names no cause, and any other error are split once: their parts carry `retriedUnknown`, and if a
part fails again with such an error, it is reported with that error instead of being split again. Splitting: `hunt_compile.py resplit --case-dir <run> --plan <plan>` reads the logged errors and
replaces each failed item with four window parts (`--factor`), each sliced down to one-hour slices
at most. The parts share a `partOf` label (`<label>~N`, nested on a second split) and evaluation
recombines them: group rows by sum, min and max per key, event rows by concatenation, then the
query's trailing sort and limit over the whole window. The parts run without that limit (up to 5000
rows each, 1000 with `--inline`), so the top N is exact. A result with some parts still failed is `PARTIAL`: its rows are an
undercount and never feed a baseline. Two failures cannot heal by splitting: a query whose answer
changes when split (a distinct count, `top`, `join`, a second group stage) and a part already at the
one-hour floor. Narrow those by source or window, or report them by name. `hunt_report.py check`
does not pass while a failure can still be split. A group query over two days or less runs unsliced
and still splits: resplit derives its merge from the query. Resplit marks items already recorded
`inputReady`: run the items not marked `inputReady`. When the parts' parallel slices time out too, resplit with
`--slices 1` and run the parts one or two at a time. A group limit (PARTIAL) is not cleared by
splitting the window: narrow the group keys or the sources.

One run writes a case at a time. `hunt_compile.py`, `hunt_eval.py`, `dfir_select.py` and
`hunt_state.py update` hold `analysis/hunt/.run.lock` while they work; a second one started on the
same case stops at once and names the process holding it. Wait for that run to finish rather than
starting another: two runs on one case overwrite each other's plans and results.

Windows over 15 days are split at compile time the same way: one call takes at most 15 slices, so a
mergeable query becomes consecutive parts of up to 15 one-day slices instead of stretching each slice
past a day.
