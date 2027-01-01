# Native-alert noise

`scripts/dl_alerts.py` measures noise in alerts the platform already raises
(for example a Behavioral AI rule that fires on many hosts). It establishes the
alert population, counts unique alerts, evaluates a proposed exclusion against
analyst verdicts, and compares rates before and after a change.

**A reduction claim needs a denominator and pre/post rates.** "Cut 70% of the
alerts" is a claim only when it states how many alerts over how many days
before the change, how many over how many days after, and that both sides have
enough data. Every share the script prints carries its numerator and
denominator, for example "62 of 400 alerts (15.5%)".

## 1. Pull the population

```bash
python3 scripts/dl_alerts.py queries [--rule-title "<rule title>"] [--days 30]
```

The default source is the alerts inventory, `| datasource alerts`: one row per
alert with `alertName`, `id`, `assetName`, `analystVerdict`, `status` and
`detectedAt` (epoch milliseconds). The queries filter the window with
`detectedAt >= querystart() / 1000000`, bucket days with
`timebucket(detectedAt * 1000000, '1d')`, and drop proof alerts whose title
carries `DLTEST-`. Other inventory columns worth grouping or excluding on:
`alertType`, `detectionProduct`, `analyticsUid`, `assetTypeClassifier`,
`classification` and the `detectionKubernetes*` fields. `--entity-field`,
`--verdict-field`, `--title-field`, `--uid-field` and `--status-field` name
other columns.

`--source stream` reads `dataSource.name='alert'` instead. Its field names vary
per tenant, and it may carry no verdict column and keep the entity only inside
a JSON array, so discover the fields first (`powerquery_schema_discover` on
source `alert`) and pass `--entity-field` and `--verdict-field`; they have no
default there. Proof events and ingest-metering rows are excluded in its
initial filter. Indexed or wildcard array fields (`resources[0].name`,
`resources[*].name`) are refused on either source: use a flat field.

The output (`dl-alerts-queries/1`) holds UNTESTED queries: population (the
denominator), per rule, per entity, per UTC day, per status, per verdict, a
unique-alert count by rule + entity + day, the daily spread (min, max, avg,
p50, p95 over active days), and `alertRows`, one row per alert for the steps
below. Run each with `powerquery_run` over the same window. `alertRows` stops
at 10000 rows: compare its row count with the population count, because a
capped export is a sample.

## 2. Analyze the population

```bash
python3 scripts/dl_alerts.py analyze alerts.json --dedupe-keys title,entity \
        [--window-minutes 60] [--days 30]
```

Output (`dl-alerts-analysis/1`): total alerts, unique alerts by the dedupe key,
duplicates and the duplication ratio, top dedupe keys, top rules and entities,
the verdict mix and verdict classes (true positive, benign, unreviewed), the
status mix, and the rate per day.

- Without `--window-minutes`, a unique alert is a distinct dedupe key across
  the file. With it, alerts are read in time order, and an alert within the
  window of the last counted alert with the same key is a duplicate.
- `--days` sets the rate denominator to the queried window. Without it the
  denominator is the observed span from the first to the last alert, and the
  output says so.

## 3. Evaluate a proposed exclusion

```bash
python3 scripts/dl_alerts.py exclusion alerts.json --field app --values <v1>,<v2> \
        [--match equals|contains]
```

`equals` is exact and case-sensitive; `contains` is a case-insensitive
substring. The output (`dl-alerts-exclusion/1`) lists what the exclusion
removes, its share of the population, a breakdown by verdict and by the other
columns present (title, entity, status), each with the removed count over that
value's total.

| Verdict | When | Exit |
|---|---|---|
| BLOCK | It removes an alert with a true-positive verdict (`TRUE_POSITIVE*` other than the benign forms below, or `MALICIOUS`, case-insensitive) | 3 |
| WITHHELD | It removes an alert with no verdict, `UNDEFINED`, an unknown verdict, or `TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS` (listed in `needsReview`), or it removes nothing | 4 |
| ALLOW_WITH_EVIDENCE | Every removed alert is `FALSE_POSITIVE*`, `BENIGN` or `TRUE_POSITIVE_BENIGN` | 0 |

A warning marks a broad exclusion: one excluded value that covers more than
one value of another column, for example one application name across several
hosts or rules. Check each is the same benign activity, or scope the exclusion
with a second field. ALLOW_WITH_EVIDENCE covers the alerts in the file; the
exclusion also suppresses future alerts that match it.

## 4. Compare before and after a change

```bash
python3 scripts/dl_alerts.py prepost before.json after.json --change-date 2026-01-15T00:00:00Z \
        [--before-start ISO] [--after-end ISO]
```

The output (`dl-alerts-prepost/1`) states each side's alerts, window and rate
per day, the per-day series, and per-rule rates. A reduction percentage is
given only when both sides have at least 7 full days and at least 30 alerts.
Otherwise the status is INSUFFICIENT_DATA (exit 4), `reductionPct` is null, and
the claim says which side lacks the denominator. Without `--before-start` and
`--after-end` the windows are inferred from the first and last alert times, so
the denominators are guesses and no percentage is given (INSUFFICIENT_DATA):
pass both with the queried window. A rate change after the change date is
consistent with the change, not proof of it.

## Hand-offs

- A standing exclusion across rules is sdl-solutions work: "detection
  exclusions".
- Noise reduction across many rules is sdl-solutions work: "alert noise
  reduction".
- Tuning one custom rule with labeled events is the Detection Diff
  (`tuning-and-diff.md`); grouped counts only is the aggregate comparison
  (`aggregate-compare.md`).
