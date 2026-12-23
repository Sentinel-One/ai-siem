# Aggregate comparison

`scripts/dl_compare.py aggregate` compares grouped counts from a baseline query
and a candidate query. It shows how much each group shrank or grew. It never
shows which events were kept, so it never passes a tuning change.

## When to use it instead of the Detection Diff

The event-level Detection Diff (`lab_bridge.mjs diff`, `tuning-and-diff.md`)
needs a stable event id on both sides and a labeled set. It refuses rows that
carry no event id. Use the aggregate comparison when the candidate can only
return grouped counts, for example a scheduled rule body that ends in
`| group ... by`, or a dashboard panel. Whenever the queries can return an
event id, use the Detection Diff: it is the only comparison that can show a
required positive was kept.

## Inputs

```bash
python3 scripts/dl_compare.py aggregate --baseline b.json --candidate c.json \
        --key app_name[,host] --count hits [--protect protect.json] [--window-days 7]
```

- `b.json` and `c.json`: `powerquery_run` results with one row per group. Both
  shapes are read: `{"rows": [{...}]}` and the 2-D `{"columns": [...],
  "values": [[...]]}`. A bare list of row objects also works.
- `--key`: the group-by column or columns. `--count`: the count column.
- Both queries run over the same window, with the same initial filter and the
  same grouping. Exclude proof events with `!(dtest_run = *)` and ingest-metering
  rows with `tag != 'logVolume'` in both. The script cannot check any of this.
- `--window-days`: adds per-day rates for both sides.

Rows with the same key in one input are summed, and a note says so. A row with
a count that is not a number, or is negative, is rejected with a note. A key or
count column absent from every row of an input is bad input (exit 2): such a
file is not grouped counts.

## Protected keys

`protect.json` names the groups that carry required positives or true-positive
alerts:

```json
{"keys": ["<group value>"], "why": "<which required positives these groups carry>"}
```

With two key columns, give each key as a list in `--key` order or as an object
keyed by column. Without protected keys the comparison cannot say anything
about coverage, so the verdict is withheld.

## Verdicts and exit codes

| Verdict | When | Exit |
|---|---|---|
| BLOCK | A protected key drops to 0 in the candidate | 3 |
| WITHHELD | A protected key decreases, a protected key is absent from the baseline, no protected keys were given ("coverage of required positives not shown: aggregate only"), or input rows were rejected | 4 |
| AGGREGATE_ONLY | Every protected key kept its count: the output carries the reduction figures | 0 |
| (bad input) | Key or count column absent from every row, unreadable file, bad arguments | 2 |

Precedence is BLOCK, then WITHHELD, then AGGREGATE_ONLY.

## Output (`dl-aggregate-compare/1`)

- `level: "aggregate"`, `eventLevel: false`, and the banner: "Aggregate
  comparison: counts per group, not event-level. It cannot show which events or
  required positives were kept." Quote the banner wherever the figures are
  reported.
- `rows`: per key `{key, baseline, candidate, delta, sharePct}`. `sharePct` is
  the key's baseline count as a percentage of `totals.baseline`.
- `totals`: `{baseline, candidate, removed, removedPct, text}`, plus `perDay`
  with `--window-days`.
- `removedKeys` (candidate 0 or absent), `newKeys` (baseline 0 or absent),
  `unchanged`, `protected` (each with its status), `notes`, `next`.

## Why it never passes

A count per group says how many events a group had, not which ones. A protected
group can keep its count while losing its required positive and gaining a
benign event. AGGREGATE_ONLY is therefore the best outcome: it reports the
reduction and states that event-level coverage was not shown. To certify a
tuning change, return an event id from both queries and run the Detection Diff.
