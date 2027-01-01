# Where the logic lives (placement)

A query can be right and still too noisy to alert on. Noisy logic still has
value: an analyst triaging a related alert wants to know whether the same
entity did this too. `scripts/dl_placement.py` reads the backtest (L6) against
the SOC's alert budget and names a home for the logic: an alert, a tuned alert,
part of a correlation, or an investigation aid.

The advice comes from measured figures only. A figure that was not measured is
listed in `notes`. The advice does not fill it in.

## Steps

1. Run the backtest (L6) and bucket it to the rule's cadence:
   `historicalMatches`, `projectedNotificationsPerDay`, `sourceEvents`, `days`.
2. Measure the distribution: `dl_placement.py queries spec.json` prints three
   queries. Run each with `powerquery_run` over the backtest window and record
   the results in `backtest.json`:

   | Query | Records |
   |---|---|
   | `entityMatches` | the `dl_n` column, largest first (top 10) |
   | `distinctEntities` | `distinctEntities` and `entityTotal` |
   | `activeDays` | `activeDays` |

   The queries read the rule's initial filter with proof events excluded. For
   a single-event rule that is the rule itself. For a piped body it is the
   rule's input, which stands in for its result rows: grouped output has no
   timestamp to bucket by day, and it has one row per entity to count. A
   correlation is measured one sub-query at a time. The script declines a body
   with no initial filter (it would scan the whole tenant) and an entity column
   the body defines itself: measure those from the backtest rows.
3. `dl_placement.py advise spec.json --backtest backtest.json [--budget N]`.
4. `dl_packet.py ... --backtest backtest.json` carries the same advice in a
   Placement section. For any tier other than ALERT it adds a caveat beside
   the certification (UNMEASURED has the noise caveat already). Readiness is
   AUTO only for an ALERT placement: a measured backtest within the budget.

## The budget

The budget is the number of notifications one rule may raise per day. Set
`spec.alertBudgetPerDay` to the SOC's figure, or pass `--budget`. Without
either, the default is 2 and the output says it is the default. A spec value
that is not a number greater than 0 is noted and replaced by the default;
`--budget` must be a finite number greater than 0.

## Tiers

| Tier | When | Home |
|---|---|---|
| UNMEASURED | No backtest, fewer than 100 source events, or no cadence-bucketed rate | None until L6 runs |
| ALERT | Projected notifications per day fit the budget | The rule as designed |
| ALERT_AFTER_TUNING | Over budget, the top 3 entities carry at least 80% of `entityTotal`, and the remaining rate fits the budget. Needs `entityTotal`, top counts no larger than it, and for a piped body the entity column as a group-by key | Tune (L7, `tuning-and-diff.md`), then rerun the backtest; the residual rate is an estimate until then |
| CORRELATION_SIGNAL | Over budget by up to 10 times, and the rule is not already a correlation | A sub-query of a correlation rule with a second, independent signal on the same entity (`rule-types.md` row 4), plus the investigation pivot |
| INVESTIGATION_AID | Over budget by more than 10 times, or already a correlation | No alert. An investigation pivot, plus a context lookup when the population is stable |

## Homes for an investigation aid

- **Investigation pivot.** The rule body narrowed to one entity. A source
  field goes into the initial filter as `<entity column> = '<entity value>'`,
  so the pivot reads only that entity's events and any later group, sort or
  limit sees only them. A column the body defines itself (`let`, or a named
  `group` output) gets `| filter` right after the stage that defines it. A body
  with no initial filter gets no pivot, and a note says so. Put the pivot
  in an SDL dashboard panel with an entity parameter (sdl-dashboard skill,
  parameters and filters). Also put it in the description of the alerting rules
  whose alerts carry the same entity, so triage can run it for the alert's
  entity and time.
- **Context lookup.** Suggested when the matches come from no more than 50
  entities, active on at least 80% of the backtest days. Keep those entities in
  a baseline table so triage can `| lookup` whether an alert's entity normally
  does this. A scheduled rule body refuses `savelookup`, so a scheduled job
  outside the rule refreshes the table, one day per run (powerquery and
  hyperautomation skills).
- **Risk contributor.** When the site runs Risk-Based Alerting, a
  CORRELATION_SIGNAL or INVESTIGATION_AID rule can publish risk events instead
  of alerts, so its matches add to a per-entity score that alerts once a
  threshold is crossed. The sdl-solutions skill deploys and owns that model
  (Risk-Based Alerting); this skill only names the rule as a candidate.

## Notes

- First Seen: a backtest over-counts until the baseline fills, because every
  value is new on the first day. Judge the noise after the learning period.
- Keep count units apart (`tuning-and-diff.md`). The budget is in
  notifications. The top-entity share is entity counts over `entityTotal` from
  the same query, so both sides are in the same unit. Without `entityTotal`, or
  when the figures disagree, tuning is not considered. For a piped body the
  share is measured on the rule's input events, a proxy that counts only when
  the entity is a group-by key, and the reason says so.
- Each reason prints the threshold it was compared against.
