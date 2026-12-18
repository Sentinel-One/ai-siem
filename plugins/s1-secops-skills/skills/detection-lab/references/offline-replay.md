# Offline replay

`scripts/dl_replay.py` tests a rule body on cached events or synthetic events
on your own machine. The tenant is queried once per day of history. After that,
every threshold change, schedule change and logic change replays locally.
The evaluator behind it is `scripts/dl_pqeval.py`.

Offline results are a pre-filter. The backtest of record (L6) and the alert
proof (L9) still run on the tenant. Trust an offline number only after
`parity` passes for that query.

## The loop

1. `plan`: one projection query per UTC day. It keeps the rule's initial
   filter, adds `!(dtest_run = *)`, and returns only the fields the rule reads
   (`| columns timestamp, ...`). A day already in the cache is never pulled
   again, because a past UTC day does not change.
2. Run each planned pull with `powerquery_run`, passing its `startTime`,
   `endTime`, `query` and `outputFile` (a `.jsonl` path). The rows go to a file,
   not through the conversation.
   Under the Docker launcher, `outputFile` works only inside the folder set
   with `s1-secops-mcp-launch.sh install --output-dir <folder>`: put the cache
   there. Without one, the pull is refused; pull smaller windows inline and save
   the rows yourself, or ask the user to set the folder.
3. `ingest`: file each day's output into the cache. It refuses rows that fall
   outside that UTC day and records a sha256 per day. A day that reaches the row
   cap (100,000) is marked incomplete: replay lists it, and parity is withheld.
4. `parity`: run the full query on the tenant once, over the same window, and
   compare. PASS (exit 0) means the offline evaluator returns the same rows.
   Anything else is WITHHELD (exit 4) with a sample of the differing rows.
5. `replay`, `sweep`, `run`: iterate locally.
6. `fixtures`: labelled positive and negative cases, no tenant needed.

```bash
S=<this skill's folder>/scripts
C=~/dl-replay-cache            # outside every git repository
python3 $S/dl_replay.py plan   --spec spec.json --cache $C --days 30
python3 $S/dl_replay.py ingest --cache $C --day 2027-01-15 --file $C/incoming/<key>-2027-01-15.jsonl
python3 $S/dl_replay.py parity --spec spec.json --cache $C --tenant tenant.json --from 2027-01-15 --to 2027-01-15
python3 $S/dl_replay.py replay --spec spec.json --cache $C
python3 $S/dl_replay.py sweep  --spec spec.json --cache $C --literal 250 --values 100..500:50
python3 $S/dl_replay.py run    --spec spec.json --cache $C --id-field <event id> --out cand.json
python3 $S/dl_replay.py fixtures --spec spec.json --fixtures cases.json
```

`--query '<pq>'` can replace `--spec` for `plan`, `run` and `parity`.

## Exit status

| Exit | Meaning |
|---|---|
| 0 | Done, or PASS |
| 2 | Bad input |
| 3 | BLOCK: the tenant rejects the query, or returns 0 rows for it with no error (both measured), or a fixture positive was missed or a negative fired |
| 4 | WITHHELD: parity rows differ, a cached day is incomplete, or a fixture set lacks a positive or a negative |
| 5 | UNSUPPORTED: the evaluator does not model part of the query. Run it on the tenant |

## What replay models

Each line says where it comes from. `platform-facts.md` holds the measurements.

- The scheduler runs the body every `runIntervalMinutes` over the previous
  `lookbackWindowMinutes`. The tenant staggers rule runs, so the minute a run
  starts is not known in advance. `replay` reports its headline numbers with
  runs on the interval grid, and `alertsByRunOffset` gives the lowest and
  highest alert count over up to 12 start offsets. A burst that straddles a run
  boundary can fire at one offset and not at another.
- The threshold compares the result row count. A body with no `| group`
  returns one row per matching event. Only the `Greater` operator has been
  probed on the tenant; replay flags any other operator.
- One alert per firing run, or one per result row with `alertPerRow`. Measured:
  with deduplication on, scheduled rules alerted on each of their first two
  runs.
- Deduplication (`disableStreaksLogic: false`, the default) can suppress an
  alert when the same result repeats on the next run. Replay does not model it:
  it counts every firing run, so its count is an upper bound, and it says so.
- When the lookback is longer than the interval, one burst can fire on several
  runs in a row. Count unique entities (the spec's `entities` columns) for
  analyst load, not alerts.
- A single-event rule (`type: events`) counts one alert per matching event.
  This is a model, not a measurement: confirm volume with the tenant backtest.

## Correlation and First Seen rules

These rules run in real time, not on a schedule, so `replay` models them
separately. The tenant does the filter matching during the pull: `plan` emits
one projection per sub-query (correlation) or one for the First Seen filter,
each with its own cache key. The model then applies the sequence or newness
logic to the cached rows. A correlation sub-query with a pipe is refused, as
the tenant refuses it. `parity` returns NOT_APPLICABLE (exit 0): there is no
single query to compare. `sweep` and `run` return UNSUPPORTED.

```bash
python3 $S/dl_replay.py plan   --spec corr.json --cache $C --days 30   # one pull per leg per day
python3 $S/dl_replay.py replay --spec corr.json --cache $C --from 2027-01-01 --to 2027-01-30
```

Each line says where it comes from (measured 2026-12-17 unless dated).

- **Correlation sequence.** An alert needs every leg's `matchesRequired`
  events for one entity inside `windowMinutes`. Measured.
- **Lead-in.** Replay reads cached days before `--from`, so a sequence can
  start there; only alerts from `--from` on are counted. A sequence completed
  before `--from` fired then, and its events are used up.
- **An alert uses up its events.** After an alert, another matching event
  inside the window with the same earlier legs did not fire again. Replay
  counts one alert per completed sequence. Measured.
- **The window is judged on event time, and is wider than set.** Legs 1
  minute apart by event time fired although they arrived 12 minutes apart;
  legs 26 minutes apart did not fire although they arrived together. On a
  10-minute rule, gaps of 11 and 13 minutes fired, so the effective window is
  wider than `windowMinutes`; the exact edge is not measured. The headline
  count uses `windowMinutes`, and `alertsRange.max` allows 3 more minutes.
  Measured. `matchInOrder` follows arrival order (2026-12-09); replay orders
  by event time, which agrees when the source delivers in order.
- **Built-in entities.** `endpoint` joined on `agent.uuid` and on `device.uid`,
  not on `endpoint.name`. `user` joined on `actor.user.name` and on
  `src.process.user`, not on `user.name`. Measured, one field per probe:
  whether two different fields with the same value join is not measured.
  `ip`, `process` and `storyline` are not measured: replay names the fields it
  tried in `entityAssumption`, and `correlation.entityFields` in the spec
  overrides them. `custom` uses `entitiesAndFields` exactly.
- **First Seen baseline.** Values already in the data when the rule is
  activated are learned and do not alert (2026-12-09 and 2026-12-17). Replay
  learns from `[--from minus windowMinutes, --from)`, so cache that much history
  before `--from`; it reports `baselineIncomplete` when it is missing.
- **First Seen newness is per tuple.** A value known on one entity alerted on
  another, once; the same tuple minutes later did not alert again. Measured.
- **First Seen expiry is not measured.** Whether a value unseen for
  `windowMinutes` becomes new again is open, so replay reports `alertsRange`:
  `min` if learned values never expire, `max` if they expire.
- **Spikes.** Ten or more new values for one entity in one day are listed in
  `spikes`: a likely tuning target. The tenant keeps at most 25,000 tracked
  entries per rule; replay reports `stateCap` when the model passes it.

### Asset binding

Every `replay` reports how its alerts would bind to an asset:

- Single event, correlation and First Seen: an alert binds the real endpoint
  when its event carries `device.uid` (the console agent id) and `class_uid`.
  Otherwise it shows "Unknown Device". Replay counts both from the cached rows,
  so the projection pulls those two fields. Measured 2026-12-09.
- Scheduled: alerts bind through the spec's `entities` (the rule's
  `entityMappings`). Replay counts the result rows that carry each mapped
  column and gives the measured outcome for its identifier type: `binds`
  (`agent.uuid`, `serial_number`), `asset-dependent` (hostname and identity
  types, which bind only when the asset record holds the value) or
  `placeholder` (`mac_addresses`). The detail is in `entity-context.md`.

## What the evaluator models

Every behaviour below was measured on a live tenant.

- `=` is case-sensitive. `contains`, `starts_with`, `ends_with` and `matches`
  are case-insensitive unless `:matchcase`. `in` is case-sensitive, `in:anycase`
  is not.
- A number compared with quoted text depends on where the comparison sits:
  - In the initial filter, and in a `| filter` before the first `| group`, an
    event field is compared as a number: `pid = '8652'`, `pid = '8652.0'`,
    `pid != '8652'`, `pid > '8000'` and `pid in ('8652')` all behave as if
    unquoted. A field copied with `let p = pid` behaves the same.
  - A value computed by `| let` (`let x = 5`) never equals quoted text.
  - Inside an aggregate of the first `| group`, and anywhere after a group,
    nothing is converted: `count(pid = '8652')` is 0 and `count(pid != '8652')`
    counts every event. `count(pid in ('8652'))` still converts.
  - Other positions, such as a comparison inside a `let`, are UNSUPPORTED.
- In a regex literal a single backslash is dropped, so `\.` means any character.
  Write `\\.` for a literal dot.
- A bare word in the initial filter, and a whole `| filter x` or `| filter !x`,
  is a case-insensitive substring search of `message`, and of no other field.
  Events with no `message` (EDR events) never match it. If the cached events do
  not carry `message`, the query is UNSUPPORTED.
- `field == null` in a filter that runs before `| limit` or `| group` is
  rejected. In a `let`, an aggregate or a later filter it is accepted.
- `!(field = *)` is the absent-field test. `field != *` is rejected.
- Wrong result with no error, so BLOCK: `x not in (...)` with one value, `NOT x contains`,
  `NOT x = ...`, `!x contains` and `!x = ...` without parentheses all return 0
  rows with no error. Write `!(x in (...))` and `!(x contains ...)`.
- Rejected, so BLOCK: `x not in (...)` with two or more values, a duplicate
  `let` name in one pipeline, `sort f desc`, `| head`, `| columns *`, an
  indexed array (`a[0].b`), a bracket key (`a['k']`), a backtick-quoted name,
  `count(distinct x)`, `count(x = *)`, an unclosed quote or a trailing backslash
  before a closing quote, and the functions `round`, `bin`, `coalesce`,
  `ifnull`, `isnotempty`, `count_distinct`, `count_if` and `countif`.
- Accepted by the tenant but not modelled, so UNSUPPORTED: the wildcard
  accessor `a[*].b` and `isempty()`.
- `//` comments run to the end of the line.
- `a-b` with no spaces is a subtraction when either side was used earlier in the query, and one field name otherwise. The evaluator does not track that, so it returns UNSUPPORTED.
- Quoted names in `let` and in aggregates (`"c d" = count()`) are accepted.
- `estimate_distinct` is exact offline and approximate on the tenant, so a
  threshold close to the edge can differ. Replay says so.

Checked against the tenant: 11 queries (number and quoted-text comparisons,
`in`, `in:anycase`, `matches`, `contains`, `starts_with`, `ends_with`,
`lower`, `len`, a ternary, `count`, `sum`, `max`, `estimate_distinct`,
`timebucket`, a filter after a group) returned the same rows offline and on
the tenant over the same window of real events.

`join`, `union`, `lookup`, `parse`, `transpose`, `dataset`, the all-field `*`
search, `first` / `last` and percentiles are UNSUPPORTED. Any text the evaluator
cannot parse is UNSUPPORTED too, never a rejection: only measured rejections
return BLOCK. `dl_lint.py` names the known traps.

## Data handling

The cache holds real telemetry. `dl_replay.py` refuses a cache folder inside
any git work tree. Keep it in a working folder on the analyst's machine, and
delete it when the tuning work ends. Fixtures in this repository are synthetic.

## Feeding the Detection Diff

`run --id-field <event id> --out cand.json` writes event-level rows for
`lab_bridge.mjs diff` (`tuning-and-diff.md`). It refuses rows without the id. A
body that ends in `| group` has no event ids: use `dl_compare.py aggregate`.
