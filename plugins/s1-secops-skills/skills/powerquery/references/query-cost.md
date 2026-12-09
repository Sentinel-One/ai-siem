# Query cost

Where PowerQuery time actually goes, and how to spend less of it. Every figure below is measured on
a live tenant, not inferred. Volumes are given as orders of magnitude because they are
tenant-specific; the ratios are the transferable part.

---

## 1. The cost hierarchy

Same 24-hour window, same tenant, same day:

| What you query | Rows scanned | Typical wall |
|---|---:|---:|
| A datatable, `dataset 'config://datatables/<name>'` | 10^2 | effectively 0 |
| An entity datasource with `count_by` pushdown | 10^1 pre-aggregated | ~1.3 s |
| `datasource metering` | 10^2 | ~6 s |
| Raw event lake, one day | ~9x10^8 | 5-18 s |
| Raw event lake, 15-30 days, one query | ~10^10 (documented, high-volume tenant) | documented as not completing; not reproduced |
| Raw event lake, 90 days, `\| group count()`, 15 slices | ~4.4x10^7 (measured) | 12 s (one query: 18 s) |

The 15-30 day row was inferred from row counts on a high-volume tenant and never measured end to end. Re-measured 2026-10-05 on S-26.3.4 with a broad count and no source filter: 15, 30 and 90 days all completed, 3 to 12 s as 15 parallel slices and 5 to 18 s as one query. Long windows are a cost to warn about, not a hard limit; scan cost grows with tenant volume. Choose parallel vs. sequential slicing from [`lrq-api.md#slicing-decision-matrix`](lrq-api.md#slicing-decision-matrix); never slice a `savelookup`.

**Before optimising a lake query, check whether the answer already exists pre-aggregated.** A real
example: a dashboard was scanning ~9x10^8 events five times per tab load to compute numbers that
were already sitting in a 13-row datatable written by its own nightly job.

See the sdl-dashboard skill's [`references/query-performance.md`](../../sdl-dashboard/references/query-performance.md) for the entity-datasource and `count_by` patterns.

---

## 2. Aggregation placement can invert the usual advice

"Filter early" is not always cheaper. A `lookup` before a `group` is evaluated **per event**; after
the `group` it is evaluated per group. Byte-identical 15-row output. The runs were not on the same window (the 40 s run scanned more
events, see below), so treat the gap as indicative and re-run under the A/B protocol in section 9 before
relying on the exact ratio:

| Shape | Wall |
|---|---:|
| `lookup` before `group`, plus `\| nolimit` | 118 s |
| `lookup` after `group`, no `\| nolimit` | 40 s |
| no `lookup` at all | 29 s |

The post-`group` form (40 s) was faster than the lookup-before-`group` form (118 s) **while scanning
4.8x more events**, because the join it avoided
cost more than the volume that join removed.

Two things to know before applying this:

- **After `group`, the source field no longer exists.** The join must key on the grouped alias
  (`entity_v`, not `dataSource.name`) or PQ returns `400 undefined field '<name>'`.
- **Only equivalent when the join key survives the `group` unchanged.** If the grouped alias is
  derived, a namespaced `"source / device"`, a `let` expression, the rewrite changes semantics and
  is not a mechanical substitution.

---

## 3. Window width is not a free parameter

`timebucket('1d')` is aligned to absolute UTC midnight. A window expressed as "the last N hours from
now" is not. A rolling window therefore only contains a **complete** day bucket if it reaches back
`run_hour + 24h`.

The consequence bites scheduled work: the width needed tracks the schedule. 26 h at 01:00, 39 h at
14:00. **Changing when a scheduled query runs silently changes how much it scans**, and can leave it
scanning no complete bucket at all.

Use absolute bounds instead. In Hyperautomation:

```text
startTime  {{Function.FORMATTED_DATE(Function.DELTA_NOW(24), "%Y-%m-%dT00:00:00Z")}}
endTime    {{Function.FORMATTED_DATE(Function.DATETIME_NOW(), "%Y-%m-%dT00:00:00Z")}}
```

Exactly 24 h of scan at any run hour.

---

## 4. Slice width, and why parallel can be slower

A baseline window too wide to complete has to be sliced. Measured sequentially, three sampled slices
per width, 15-day target window:

| Slice width | Slices needed | Completed | Mean per slice |
|---|---:|---:|---:|
| 1 day | 15 | 3/3 | 46 s |
| 2 day | 8 | first slice unfinished after ~20 min | n/a |

Narrower was both more reliable **and** faster overall, despite needing nearly twice the slices.

And the counter-intuitive part: **running slices concurrently made things worse.** Three concurrent
1-day slices took 334 s and two of them failed, against 213 s for a single 3-day query.

> Not a contradiction of the console dashboards, which fan many queries out in parallel very
> effectively. Those are ~1-2 s pre-aggregated entity queries. This finding is specific to
> concurrent multi-hundred-million-row scans of the event lake.

Guidance: for multi-hundred-million-row raw scans on saturated tenants, slice narrow, run sequential (`slices: 1` per call or Python `--workers 1`), retry per slice, and give each slice a wall-clock deadline. For moderate-volume mergeable aggregates (tens of millions of events over 7-90 d), 7-15 parallel slices via `powerquery_run` remain 4x-8x faster. See the unified matrix in [`lrq-api.md#slicing-decision-matrix`](lrq-api.md#slicing-decision-matrix).

---

## 5. `savelookup` has its own budget

A query whose read half finishes can still die in the write:

```text
500 {"code":"internal_server_error",
     "message":"timeout prevented savelookup from completing"}
```

Re-polling never recovers this, the query is already dead server-side. **Retry means relaunch, not
re-poll.** A flow that retries the poll on 5xx will burn its whole budget achieving nothing.

---

## 6. Abandoned queries keep running

Killing a client does not stop an LRQ. It continues consuming backend capacity and starves later
queries on the same tenant. Always `DELETE /sdl/v2/api/queries/{id}` on any exit path that is not a
completion. The console does the same thing via `removeQuery`, roughly 0.9 calls per launch.

Related: **a poll-count budget is not a time budget.** Each poll can itself block for the client
timeout, so `max_polls x sleep` understates worst-case wall time badly. Scheduled work needs an
explicit wall-clock deadline.

---

## 7. Measuring honestly

These are not style points. Each one changed a conclusion that had already been drawn and written
down during the work that produced this file.

1. **Result caching will fake a speedup.** Running old-then-new once each produced an apparent 3.2x
   win. Re-measured over a fixed window, the same rewrite was **2.5x slower**. Use cold windows,
   alternate the order, take a median of at least three.
2. **A poll interval sets a measurement floor.** A 3 s first-poll sleep floors every result near 6 s.
   A 13-row datatable read and a 9x10^8-row scan both measured ~6 s until the interval dropped to
   0.4 s, at which point they separated to 3.5 s and 10.5 s.
3. **Tenant load variance can exceed the effect being measured.** The identical query measured 6.8 s
   and 18.0 s in different repetitions on the same day. A single sample is not evidence.
4. **`estimate_distinct` error is material at scale.** Measured 45,622 against a true 46,668 distinct
   (zero duplicates, verified exactly with `group count() by <key> | filter count > 1`), a 2.2 %
   undercount. Use it for magnitude only. Never to prove uniqueness or reconcile a row count.

---

## 8. Predicate cost

The query engine's guidance ranks predicates from cheapest to dearest: `=` (and `in (...)`), then
`starts_with` / `ends_with`, then `contains`, then `matches`. Pick the cheapest one that states the
intent.

- **Exact values use `in`, not `contains`.** `src.process.name in:anycase ('certutil.exe', 'openssl')`
  rather than a chain of `contains`.
- **Match on the narrowest field.** `module.path contains 'libssl-1_1'` scans one column; `message contains` scans the raw message text blob, while `* contains` scans all indexed fields (use `* contains` only for deliberate cross-field discovery, and avoid placing `*` inside one branch of an `OR` when other branches are selective).
- **Drop redundant predicates.** A filter on `account.name` inside a query already scoped to that
  account costs time and changes nothing.
- **Parse late.** `| parse` runs on every row it sees; put it after the most selective filter.
- **Format late.** `format()` runs per surviving row; apply display formatting after `group`, numeric `sort`, and `limit`.
- **Style.** Single quotes for strings; numbers unquoted (`dst.port.number = 443`, not `'443'`). Use `in:anycase ('val')` even for a single case-insensitive match (never `=:anycase`, which silently searches `message`).

Dashboard panels have one more constraint: the Summary Service decides from everything before the
first `group` whether a panel can be pre-aggregated. Use static selective predicates, composable aggregates (`count`, `sum`, `min`, `max`), and, if the first `group` has a
`timebucket`, a fixed one no finer than 30 s (it is optional: a count by host is eligible too).
Re-bucket the named first bucket in a second `group`:

```pq
dataSource.name='SentinelOne' event.type='Process Creation'
| group n=count() by bucket=timebucket('1m'), endpoint.name
| group n=sum(n) by bucket=timebucket(bucket, '1h'), endpoint.name
```

See the sdl-dashboard skill's [`references/query-performance.md`](../../sdl-dashboard/references/query-performance.md),
"Summary Service".

---

## 9. Repeatable A/B benchmarking protocol

Use this procedure whenever validating a PowerQuery optimization so cache warming, poll floors, and
load variance cannot invert the conclusion:

1. **Prove answer equivalence first** on a separate closed holdout window (normalize row order; check
   counts, keys, nulls, scope, and cap flags).
2. **Run at least 3 cold runs per arm** over disjoint, completed weekday windows at the same UTC hour,
   alternating order (`ABBAABBA`). Tag each trial with a trailing `//pqid:<arm>-<n>-<date>` comment
   and record `queryId`, `elapsedMs`, and row counts from `powerquery_run`.
3. **Join server-side audit telemetry** after a short ingest delay using `lrqToken` (for a `v2.`
   `queryId`, decode its base64url JSON payload and read `token`):

```pq
serverHost='scalyr-metalog' tag='queryOutcome' lrqToken in ('<token-A>', '<token-B>')
| columns lrqToken, elapsedTimeMs, cpuUsageMs, coverBytes, matchCount, outcome
```

4. **Report medians and spread** separately for client `elapsedMs` and server `elapsedTimeMs` /
   `cpuUsageMs` / `coverBytes`, plus any failures or missing joins. Never infer Summary Service use
   from a warm repeat alone.
