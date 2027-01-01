# Source discovery and profiling (L2)

`scripts/dl_sources.py` finds every source on a tenant and measures whether one
can carry a rule: how many events it has, which fields are populated, whether it
says who acted, which event variants it mixes, and how late its events arrive.
It works offline. It generates PowerQueries for `powerquery_run`, and analyses
their saved results. It complements `source-readiness.md`, which lists the
questions; this script measures the answers.

## Find every source, both ways

A source is anchored by `dataSource.name` OR by `serverHost`. Some sources
carry no `dataSource.name` and are found only by `serverHost` (an S3 or HEC
feed, for example; `serverHost` set on a HEC `/event` JSON event matches
`serverHost='x'`). A discovery that groups by `dataSource.name` alone misses
them.

```bash
dl_sources.py discover-queries [--days 7]
dl_sources.py reconcile names.json hosts.json [--cross cross.json]
```

`discover-queries` returns three queries: `byDataSourceName`,
`byServerHostOnly` (rows with `!(dataSource.name = *)`) and `nameHostPairs`
(`serverHost` per `dataSource.name`). Save each result and run `reconcile`. Its
output, `dl-source-list/1`, lists every source with `anchorField`, `anchor`,
`anchorQuery` and `events`, and flags `hostOnly: true` for sources found only
by `serverHost`. A host that also carries a `dataSource.name` on some events is
listed with `alsoNamedAs`: profile both anchors. A result of 1,000 rows is
capped, and the output says so.

A source missing from the window is not proof it is absent: widen the window
before concluding.

## Profile one source

```bash
dl_sources.py profile-queries --anchor-field serverHost --anchor example-audit-bucket \
    --fields action,repo.name --attribution actor.user.name,src.ip.address \
    --discriminator event.type --event-time event.created [--time-format '%Y-%m-%dT%H:%M:%SZ'] \
    [--top-values] [--days 7]
dl_sources.py profile results.json [--min-attribution 80]
```

The queries count, for the anchor over the window:

| Query | Measures |
|---|---|
| `events`, `eventsPerDay` | Volume, per day with `timebucket('1d')` |
| `field:<name>` | One population count per field (`field = *`) |
| `attribution` | Events with every attribution field present together |
| `variants`, `variantMissing` | Events per discriminator value, and events with none |
| `topValues:<name>` (with `--top-values`) | The ten most common values: a raw blob means the field is unparsed |
| `latency` | Ingestion lag in minutes: `samples`, p50, p95, max, min, average |

Latency compares the vendor's own event time with the receive time. The event
time is a source field, parsed with `strptime` and `--time-format` (or an
epoch number with `--event-time-unit`). The receive time defaults to SDL's
`timestamp`, which is the receive time only when the parser does not set event
time from the log. When it does, the lag reads about 0 and is not a
measurement: the profile then reports latency as not measured and asks for a
receive-time field (`--ingest-time` with `--ingest-time-unit`). Without
`--event-time` there is no latency query.

Every generated query is marked `UNTESTED` until it runs, and each excludes
proof events (`!(dtest_run = *)`) and ingest-metering rows
(`tag != 'logVolume'`) in its initial filter.

`profile-queries` returns a `resultsTemplate`. Fill each result in (a number, a
row object, a list of rows, or the `powerquery_run` result as returned), set
`measuredAt`, and run `profile`.

## The profile (`dl-source-profile/1`)

```json
{"schema": "dl-source-profile/1",
 "anchor": {"field": "serverHost", "value": "example-audit-bucket", "query": "serverHost = 'example-audit-bucket'"},
 "measuredAt": "2026-12-01T00:00:00Z", "window": {"days": 7}, "events": 4644,
 "fields": {"actor.user.name": {"populated": 300, "of": 4644, "sharePct": 6.5, "display": "6.5% (300 of 4,644)"}},
 "attribution": {"fields": ["actor.user.name", "src.ip.address"], "populated": 227, "of": 4644,
                 "sharePct": 4.9, "display": "4.9% (227 of 4,644)", "minPct": 80, "ok": false},
 "variants": [{"value": "ReportExport", "events": 4000}, {"value": "ReportExported", "events": 644}],
 "latency": {"p50Minutes": 159, "p95Minutes": 300, "maxMinutes": 900, "minMinutes": 2, "avgMinutes": 170,
             "samples": 4644, "basis": "p95"},
 "notes": ["..."]}
```

- Every share shows its numerator and denominator.
- `attribution.ok` is true when the share is at least `--min-attribution`
  (default 80%). Below it, a rule on this source cannot name the actor.
- More than one variant is noted: their schemas are not proven equivalent.
- A negative lag (clock skew or a future-dated event) is reported as measured,
  never clamped.
- `latency` is `null` when it was not measured; no window may be sized from it.
- A field that is populated but holds an unparsed blob is still unusable: run
  `--top-values` and read the note.

## Compare two variants

```bash
dl_sources.py variants a.json b.json --name-a ReportExport --name-b ReportExported [--proven-by CITATION]
```

The inputs are the `confirmedFields` lists from `powerquery_schema_discover`
(or a JSON list of names). The output, `dl-source-variants/1`, lists
`onlyInA`, `onlyInB` and `shared`. `equivalent` is true only when the field
sets match AND `--proven-by` cites what shows the fields mean the same thing (a
controlled event, vendor documentation). Matching names alone are "not proven
equivalent", and a citation never overrides a field difference.

## Two feeds, one source: overlap and selector audit

A source often arrives twice: a raw copy and a parsed copy, two pipelines, or
two spellings of the same host. Before a rule or a count selects them, measure
whether they carry the same events.

```bash
dl_sources.py overlap-queries --a-field serverHost --a <raw host> --a-key <id field> \
        --b-field dataSource.name --b <source> --b-key metadata.uid --minutes 5 > plan.json
# run both queries over the plan's window; save each full result as a.json and b.json
dl_sources.py overlap a.json b.json --name-a raw --name-b parsed --plan plan.json > overlap.json
dl_sources.py audit-selectors overlaps.json queries.json   # exit 1 when a query is flagged
```

Each feed's key can have a different name (the parsed copy's `metadata.uid`
can equal the raw copy's event id): name both. The result,
`dl-source-overlap/1`, counts the shared keys, the keys only one feed holds,
and keys repeated within a feed, and gives a verdict:

| Verdict | Meaning | What to do |
|---|---|---|
| `EXACT_DUPLICATE` | Every key is in both | One feed per rule, or dedupe on the key |
| `SUPERSET` | One feed holds every key of the other, and more (`completeFeed` says which) | Select the complete feed alone; confirm on a second window that the extra keys are not window edges |
| `MOSTLY_SHARED` | At least 90% of keys shared | Check the one-sided keys (window edges or a real gap) before choosing one feed |
| `PARTIAL_OVERLAP` | Some keys shared | Neither is complete: select both and dedupe on the key |
| `DISJOINT` | No key shared | Complementary feeds, or the key differs between them: confirm the key first |
| `INCONCLUSIVE` | A result was row-capped, cut short, missing rows (`rowCount` below `totalRows`) or empty | Shorten the window or raise `maxRows`; never quote a share from it |

Each feed stamps its own receive time, so a few keys near the window edges can
land on one side only. Keep the window short (minutes): a wide window hits the
row cap.

`audit-selectors` reads a list of overlap results (each run with `--plan`, so
it names its two feeds) and any query list in the `dl_bulk.py` input format.
It flags `E_DOUBLE_COUNT` (both copies of a duplicated feed),
`W_OVERLAP_COUNTED_TWICE` (both of two overlapping feeds) and
`W_INCOMPLETE_FEED` (one feed when the other holds events it lacks; selecting
the complete feed of a `SUPERSET` is not flagged).
Only `=` and `in` anchors are matched. An overlap result holds for its window:
measure again after a pipeline change.

## Exit codes

0 success, 1 a query flagged by `audit-selectors`, 2 bad input (a file that is not JSON, a bad field name, a missing
unit, an anchor with quotes).

## Rules

- Anchor every query on the field that finds the source: a `dataSource.name`
  filter never matches a host-only source.
- Never size a window or a lookback from a guess: measure latency first.
- A field present on 5% of events is not a field the rule can rely on.
- Treat two event variants as two sources until they are proven equivalent, or
  scope the rule to one.
- Keep the profile with its `measuredAt`; store it in the evidence store
  (`evidence-reuse.md`) so a later session reuses it while it is fresh.
