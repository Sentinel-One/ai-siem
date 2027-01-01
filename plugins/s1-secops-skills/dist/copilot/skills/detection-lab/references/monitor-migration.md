# Migrating SDL monitors to detection rules

An SDL PowerQuery monitor is a third entry point at L0, beside detections.ai
records and Sigma rules. The monitor's query is already PowerQuery, so the
work is not translation: it is checking that the config says what the rule
needs, carrying the window and threshold across without changing their
meaning, and then proving the rule like any other.

## Intake

Read the monitors file with `sdl_get_file` (path `/monitors`), save the result,
and convert it:

```bash
dl_intake.py monitors monitors.json     # the sdl_get_file envelope, the raw HJSON file, or a JSON list
```

- Each monitor of type `powerquery` becomes one draft per query. Collector
  monitors (`I_SKIPPED_COLLECTOR`), lookup monitors (`pqLookup`) and queries that
  write a lookup with `savelookup` (`I_SKIPPED_LOOKUP`) are skipped and reported.
- The draft's `query` and `source.originalQuery` are the monitor query verbatim,
  with `source.originalQuerySha256`. Never edit `originalQuery`; adapt `query`.
  The rule description credits the source as `SDL monitor <label>`, licence
  tenant-owned.
- `source.monitor` records what the config states, as written: output class
  (`pqAlert` or `pqEvent`) and its label, interval, `startTime`, `endTime`, the
  window length, severity, `category`, `dlpCategory`, the pipe stages and the
  filters after the last `| group` (the emission threshold).
- Nothing the config leaves out is defaulted. A missing interval or start time
  goes to `unresolved` for a decision.

Save the file you read as evidence, so a later session can reassess the
monitors when `/monitors` cannot be read (another scope, a token without config
read, or a file that has moved):

```bash
dl_evidence.py --dir <working folder>/detection-evidence monitor-snapshot monitors.json \
    --subject monitor=<label> --citation "sdl_get_file /monitors <date> <scope>"
dl_evidence.py --dir <working folder>/detection-evidence find --kind monitor --subject monitor=<label>
dl_intake.py monitors <the stored file path from find>
```

A snapshot is the config as it was when read: say so in the packet, with its
age. A stale snapshot (over 90 days) is shown but never used as the current
config. See `evidence-reuse.md`.

## What the converter checks

| Code | Meaning |
|---|---|
| `W_WINDOW_SHIFT` | The monitor reads from `run - startTime` to `run - endTime`; a scheduled rule's window ends at the run. The draft keeps a lookback of `startTime`, which reads the same events and the newest ones too, so the rule can alert sooner and on events the monitor deliberately waited for. Decide in `unresolved` |
| `W_COVERAGE_GAP` | The window is shorter than the interval: events between runs were never read. A design risk, not a measured miss |
| `W_INTERVAL`, `W_LOOKBACK_CAP` | The interval does not divide a day, or the lookback is over the measured cap for that interval (`platform-facts.md`); `dl_payload.py` would refuse it |
| `W_NO_OUTPUT_CLASS` | `logAttributes` names no `pqAlert` or `pqEvent`: whether the monitor alerted is unknown |
| `E_MONITORS_NOT_FOUND` | `sdl_get_file` returned `notFound`: there is no `/monitors` file at that scope. Monitors are filed per scope, so read it again at the account or site that owns them |

Rule type follows the query's shape. A query with a `| group` and no
`join`, `union`, `sql`, `dataset`, `datasource` or `savelookup` stage is drafted
as scheduled, with threshold `Greater 0`: the post-group `| filter` in the body
is the emission threshold, so keep it in the body. A query with no
post-group filter alerts on every group row, which the draft flags. A query with
no pipes is a candidate single-event rule, and one with pipes but no group needs
a group by an entity; run `dl_classify.py` for both. Severity from a number (0 to
2 Low, 3 Medium, 4 and 5 High, 6 Critical) or a word is a starting point,
always marked for review.

## Before you build

1. Read the whole query, not a truncated preview. Re-read anything known only
   from memory or a summary.
2. Take a threshold only from the monitor whose own text holds it, never from a
   sibling monitor of another tier.
3. Run the discovery gate: `dl_intake.py probe`, then `coverage --write`. The
   draft carries no `fieldCheck`, so the payload and the proof plan refuse it
   until the fields are discovered and populated on this tenant.
4. Size proof cases against the post-aggregation threshold at the monitor's own
   grain and window, never against a pre-filter. The benign twin sits at the
   threshold (for `n > 3`, three events); each of its events matches the
   initial filter on its own, so mark them `_expectMatch: true` or the seed
   reports them as failed checks.

## What the config does not prove

A config file proves the monitor exists. It does not prove that it runs,
emits, routes or reaches an analyst, and finding no emissions does not prove it
is not running. Keep the monitor until the migrated rule is proven
(`PROVEN`) and its owner agrees to retire the monitor. A coverage gap stays a
design risk until a known positive is missed.
