# Tuning with Detection Diff (L7)

Tuning is a change to a rule that should remove noise without losing a real
detection. The skill measures that change with the Detection Intelligence Lab's
own Detection Diff engine, through `scripts/lab_bridge.mjs`. It does not
reimplement the engine.

## Inputs

The Diff is event-level: it compares which events each version matches. Both
results must carry one row per event with a stable id. The bridge refuses
anything else (exit 2): rows without the id, a result that reports matches but
returns no rows, or counts per group. When only aggregates exist, compare them
with `dl_compare.py aggregate` (`aggregate-compare.md`), which never claims
event-level coverage.

1. **The labeled set.** The analyst marks real positives as required and known benign rows as benign (for example from closed alerts with verdicts). Labels are the analyst's; the skill never infers them.
2. **Baseline matches.** Run the current rule body over the labeled window with `powerquery_run`, returning a stable row identity (an event id, or a key built from time, host and user). Quote that query verbatim in the packet, exactly as it ran or as the analyst supplied it.
3. **Candidate matches.** Run the tuned body over the same window. Until it has run, label the candidate query UNTESTED.

Exclude proof events from both runs with `!(dtest_run = *)` so a past proof does not count as a match.

```bash
node scripts/lab_bridge.mjs diff --baseline baseline.json --candidate candidate.json \
     --labels labels.json --id-field event_id
```

`labels.json`:

```json
{"required": ["<ids>"], "benign": ["<ids>"], "complete": true, "expected": 412}
```

## The gate and exit status

The bridge adds a `gate` to the Lab's diff and sets the exit status from it.
Automation reads the exit status or `gate.verdict`; a change is promoted only on
PASS.

| Verdict | Exit | When |
| --- | --- | --- |
| BLOCK | 3 | A required positive is lost (`coverage.requiredMissed` is not empty) |
| WITHHELD | 4 | The labeled set is not complete, or no required positive is labeled |
| PASS | 0 | The set is complete and every required positive is kept |
| REFUSED | 2 | Input is not event-level or not readable |

## Reading the result (the Lab's `detection-diff/1`)

- `partition`: both, originalOnly, candidateOnly, neither.
- `coverage.requiredMissed` must be empty. A tuning change that loses a required event fails, whatever it removes.
- `noise.benignRemoved` is the win. `noise.benignNewlyMatched` is new noise.
- Gate precedence is **block > withheld > pass**. If the labeled set is not marked complete, or the count read does not match `expected`, the verdict is withheld.

## Rules

- A removed match is not automatically a false positive. Only a row labeled benign counts as noise removed.
- Hold out part of the labeled set. Tune on one part, then run the Diff on the holdout before you claim the gain.
- Name the noise driver you observed in the backtest before proposing a change. No observed driver, no tuning.
- Keep the baseline query verbatim and show each change beside it, one at a time, smallest first: a predicate, then a threshold, then grouping, then suppression.
- Make the smallest scoped change: an exclusion on the benign twin's distinguishing field, never a host or user allow-list. An allow-list needs a written policy source and a named owner.
- Never set a numeric threshold on a field whose unit is unverified (`references/source-readiness.md`).
- Keep count units apart: events, result rows, entities, alerts and cases an analyst reviews. A drop in matches measures workload, not detection quality. Report peak volume from complete days only; a day that hit a query cap is a floor.
- Run `dl_tune_gate.py check` on every proposed exclusion, lookback, threshold or promotion before recommending it (`tuning-gates.md`). It checks benign evidence, ingestion latency, attribution and coverage.
- If the change removes an entity that carries an alert verdict of `TRUE_POSITIVE_*` (other than `TRUE_POSITIVE_BENIGN`), it is blocked: that entity has had a real detection.
- A standing exclusion across rules, or noise reduction across many rules, is sdl-solutions work (detection exclusions, alert noise reduction). Hand it over.
- A rule with `source: "DAC"` is managed in Git: deliver the change as a Git change, not a PUT.
- After tuning, rerun the alert proof (`prove-it-fires.md`). A tuned rule is a new rule.
