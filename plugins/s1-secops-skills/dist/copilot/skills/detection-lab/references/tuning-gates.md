# Tuning gates (L7)

`scripts/dl_tune_gate.py` checks a proposed change before it is made: an
exclusion, a lookback or schedule change, a threshold, or a promotion (a
monitor to an alerting rule, or an SDL monitor to a native rule). Each gate
names the figure that decided it. It works offline and reads only the files it
is given. It complements `tuning-and-diff.md`, which measures a change with the
Detection Diff; this gate decides whether the change may go ahead.

```bash
dl_tune_gate.py check change.json [--profile p.json] [--diff d.json] [--aggregate a.json] [--evidence-dir DIR]
```

- `--profile`: `dl_sources.py profile` output (`dl-source-profile/1`).
- `--diff`: `lab_bridge.mjs diff` output, or a bare `detection-diff/1`.
- `--aggregate`: an aggregate comparison (`{verdict, totals, removedKeys}`).
- `--evidence-dir`: the evidence store (`evidence-reuse.md`).

## The change (`dl-change/1`)

```json
{"schema": "dl-change/1", "kind": "exclusion", "rule": "<rule id>", "rationale": "<observed noise driver>",
 "field": "app.name", "values": ["backup-agent"],
 "benignEvidence": {"backup-agent": ["alert <id> FALSE_POSITIVE"]},
 "removedBreakdown": {"client.type": {"web": 95}}}
```

| Kind | Fields |
|---|---|
| `exclusion` | `field`, `values`, `benignEvidence` {value: [citations]}, `removedBreakdown` {dimension: {value: rows removed}} (optional) |
| `lookback`, `schedule` | `lookbackMinutes` and `intervalMinutes`, before and after: `{"lookbackMinutes": {"before": 60, "after": 45}}` or `{"after": {"lookbackMinutes": 45, "intervalMinutes": 5}}`; `dedupe` (optional) |
| `threshold` | `field`, and `unitVerified: true` or `unitCitation` |
| `promotion` | `after` {lookbackMinutes, intervalMinutes}, `backtest` {events, emissions, days}, and for a multi-variant source `variantScope` or `variantEquivalence` (the `dl_sources.py variants` output) |

Every change names its `rule` or `monitor`.

## Gates

**Exclusion**

- Every excluded value needs at least one benign citation: an alert verdict
  id, a query id or an analyst disposition. Otherwise WITHHELD: "not verified
  benign: <values>". A citation naming a stale or superseded evidence record
  does not count.
- A `removedBreakdown` in which the exclusion removes rows across several
  values of another dimension (client type desktop, ios and web; or several
  event subtypes) is WITHHELD: "broad exclusion: removes <dimension> values
  a, b, c; scope it to the benign variant". The excluded field itself is
  expected to vary and is not judged.
- A Detection Diff that loses a required positive (`requiredMissed`), or a
  bridge gate of BLOCK, is BLOCKED. A withheld diff is WITHHELD.
- With only an aggregate comparison, coverage is aggregate-only and the output
  says so: counts per group cannot show which events the change keeps.
- With neither, coverage is WITHHELD: a removed row is not proven noise.

**Lookback and schedule**

- A profile with measured latency is required. Without one: WITHHELD,
  "ingestion latency not measured".
- The new lookback must be at least latency p95 (the maximum when p95 is not
  measured) plus the interval. Otherwise BLOCKED, with the numbers: a lookback
  of 45 minutes on a 5-minute interval against p95 300 minutes needs 305.
- Overlap is reported. With the lookback over the interval, each event is read
  by up to ceil(lookback / interval) runs: a 120-minute lookback on a
  10-minute schedule reads each event up to 12 times, so expect up to 12
  emissions per event (`expectedMaxEmissionsPerEvent`). Fix duplicates with
  dedupe (suppression or a unique key per event), never with a lookback below
  latency.

**Promotion**

- Attribution ok in the profile. Otherwise WITHHELD with the share, for
  example "attribution 4.9% (227 of 4,644)".
- Latency measured, and the window at least p95 plus the interval (BLOCKED
  below it).
- For a source with more than one variant: the rule scoped to one variant, or
  equivalence proven (`variantEquivalence.equivalent` true with `provenBy`).
- A backtest with emissions. Zero emissions over 1,000 or more source events is
  WITHHELD: "zero emissions: check variant and latency before promotion".

**Threshold**

- The field's unit is recorded (`unitVerified: true` or a `unitCitation`).
  Otherwise WITHHELD.

## Verdicts and exit codes

Precedence BLOCKED > WITHHELD > ALLOWED.

| Verdict | Exit | Meaning |
|---|---|---|
| ALLOWED | 0 | Every check passed |
| BLOCKED | 3 | A check failed on a measured figure: the change would lose detections or late events |
| WITHHELD | 4 | Evidence is missing: supply it and rerun |
| (bad input) | 2 | The change, profile or diff could not be read |

Output (`dl-tune-gate/1`):

```json
{"schema": "dl-tune-gate/1", "kind": "lookback", "subject": {"monitor": "<id>"}, "verdict": "BLOCKED",
 "checks": [{"name": "latency", "status": "blocked", "reason": "...", "figures": {"requiredMinutes": 305}}],
 "notes": ["..."], "expectedMaxEmissionsPerEvent": 12, "priorEvidence": [...]}
```

With `--evidence-dir`, `priorEvidence` lists the stored records for the same
rule or monitor with their age and status. Stale ones are flagged in the notes;
current ones are a prompt to review before redoing the work.

## Rules

- Never shrink a lookback below measured latency plus the interval.
- Never exclude a value without benign evidence for that value.
- Fewer matches is not a better detection: a removed row counts as noise only
  when it is labeled benign.
- Scope an exclusion to the benign variant, not the whole application or
  integration.
- Never set a threshold on a field whose unit is unverified.
- A change the gate allows is a new rule: rerun the alert proof
  (`prove-it-fires.md`).
