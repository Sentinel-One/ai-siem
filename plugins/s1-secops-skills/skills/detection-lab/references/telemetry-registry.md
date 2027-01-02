# Telemetry registry and source advisors

Use this when a task needs to know *what telemetry exists* before choosing a source: which feeds are real security evidence, which are ops metadata, which overlap, how late each arrives, and which selector is stable. It builds on `source-profiles.md` (one advisor per feed is a `dl-source-profile/1` profile) and `source-readiness.md` (what a source must show beyond its fields). The engine is `scripts/dl_registry.py`; it is stdlib-only, offline and tenant-agnostic.

## What lives where

| Piece | Location | Why |
|---|---|---|
| Engine, validators, advisor generator, tests | this repo (`scripts/dl_registry.py`, `tests/test_registry.py`) | reusable, no tenant names |
| Tenant evidence files (`dl-source-evidence/1`) | private catalog, e.g. `<workspace>/source_evidence/` | source names, field populations and queryIds are tenant data |
| Registry CSV/JSONL, family rollup, priority ranking, overlap matrix | private catalog | derived from evidence plus a census |
| Advisor profiles and Markdown advisors | private catalog (`source_advisors/`) | profiles are tenant observations; the repo keeps only starter templates |

Do not commit tenant evidence, registries or advisors to this repository. Evidence files must contain field names, counts and percentages only: `validate-evidence` rejects values that look like emails, IPv4 addresses or credentials.

## Evidence labels

- `OBSERVED`: a tenant query you ran. It needs `queryId`, `windowStart`, `windowEnd`. A sliced query has no single id; record the slice spec as the reference and say so.
- `INFERRED`: reasoned from observed facts. Exported into profiles as `REPORTED`, never as `OBSERVED`.
- `UNKNOWN`: untested. Keep the verification question.

## Commands

```text
python3 scripts/dl_registry.py validate-evidence source_evidence/salesforce.json
python3 scripts/dl_registry.py advisor source_evidence/salesforce.json --tenant NAME --observed 2026-12-17 \
    --lag lag.tsv --lag-query-id QID --lag-start 2026-12-16T00:00:00Z --lag-end 2026-12-17T00:00:00Z --out source_advisors
python3 scripts/dl_profile.py validate source_advisors/<family>.<feed>.json
```

`advisor` writes one validated `dl-source-profile/1` file per feed plus a Markdown advisor for the family. Library callers use `build_rows(...)` to merge a census, lag table, 7-day totals, evidence, monitor coverage and library counts into registry rows, and pass tenant classification in through a `classify` callback.

## Measurements the registry relies on

1. **Census.** `| group n=count(), last=newest(timestamp) by dataSource.name, serverHost` over 24 h. One row per `serverHost`, else per `dataSource.name`. Ingest-metering rows (`scalyr-metalog`) are not sources.
2. **Ingest lag.** `sca:ingestTime=* | let lag = sca:ingestTime - timestamp/1000000000 | group median(lag), p95(lag), max(lag)`. Filter on `sca:ingestTime=*` first: a null raises "Expected a number". `interpret_lag` classifies the distribution:
   - `TZ_OFFSET_SUSPECT`: median near a whole-hour multiple with a narrow spread. The timestamp probably carries a timezone offset; the feed may be near real time. Do not derive a lookback from it.
   - `RECEIVE_STAMPED_LIKELY`: median at or below zero. The parser used receive time, so lag does not measure source delay.
   - `BATCH_DELAYED` / `DELAYED` / `NEAR_REALTIME`: real delay tiers. `lookbackSeconds` is p95 plus a 5 minute margin from the measured window; a feed measured on a short window carries a note because the multi-day tail is unverified.
3. **Selector stability.** Daily counts by `dataSource.name` and `serverHost` over 7 days. A feed whose `dataSource.name` changes over time is flagged `UNSTABLE`; select it by `serverHost`.
4. **History gaps.** Daily counts per feed. A feed with missing days makes a 7-day or 14-day baseline invalid; the row carries `history_gap` and the trend flag becomes `BASELINE_GAP` instead of SURGE/DROP.
5. **Silent feeds.** A console-listed source with no events in 24 h gets `SILENT_24H` plus its last event day. Stalled versus batch-late is not decidable from counts alone.

## Priority score

`priority = 0.6 * value + 0.4 * quality`, both 0 to 10. *Value* is the best feed's tier plus an alert-suitability adjustment (Y +2, C +1, CTX 0, N -2). *Quality* sums schema evidence, a populated actor identity field, timeliness, liveness, selector stability and volume stability. Heartbeat, ops metadata and SOC-internal datasets are never scored as detection sources by default: suitability `N` or `CTX` keeps them out of the top ranks even when their feeds are healthy.

## Overlaps

Record an overlap only with a verdict from `EXACT_DUPLICATE`, `PARTIAL_OVERLAP`, `COMPLEMENTARY`, `DISTINCT`, `UNKNOWN`. An observed duplicate or partial overlap needs the query ids and a dedup key. Never combine two overlapping feeds in one rule without the key, and prefer one feed per event type over a union.

## Using the registry from a detection candidate

`dl_registry.py consult spec.json --registry DIR` and `dl_intake.py coverage spec.json --registry DIR` resolve every `serverHost` and `dataSource.name` literal in a spec's initial filters to registry rows and return, per source: the recommended selector, field check, lag and lookback, warnings, duplication and overlap risk, enrichment opportunities and existing coverage. `DIR` is the private registry directory (`telemetry_registry_v2.jsonl`, `overlap_matrix_v2.csv`, `source_advisors/profiles/`); it never ships with the skill.

- **Advisory only.** A registry field check is labelled with the profile's own label (OBSERVED, REPORTED) or UNKNOWN, never promoted. `--registry` alone cannot `--write` a field check (`E_REGISTRY_ADVISORY`) and reports `gate.ok: false`. To pass the gate, add `--schema` (fresh discovery) or `--profile` with an observed parser version; the registry then adds warnings and changes nothing else.
- **Warnings** (rows carry `warnings` JSON and `warning_codes`): `INGESTION_GAP`, `TIMESTAMP_OFFSET`, `REPLAYED_EVENTS`, `DUPLICATE_RECORDS`, `BATCH_DELAY`, `SELECTOR_DRIFT`, `SHAPE_DRIFT`, `ROW_CAP`, `HOST_CONTAMINATION`, `SILENT`. Gap, lag, drift and silence are derived from the row's own measurements; the rest are declared hazards (`feeds[].hazards` in evidence, or a builder overlay) with their own label and an optional `dedupeKey`.
- **Dedupe check.** For a duplicate or replay hazard with a `dedupeKey`, `W_DEDUPE_MISSING` fires unless the spec's queries mention every key field. The source warning stays either way: the risk is a property of the source.
- **Group evidence.** A feed whose selector is `serverHost in (...)` documents every listed host; an explicit feed for one host wins.
- **Unknown stays unknown.** A source or field absent from the registry yields `W_SOURCE_NOT_IN_REGISTRY` or `W_FIELD_UNVERIFIED`, not a pass.

## Discovering hazards from measurements

`dl_registry.py discover-hazards probes.json` derives hazards from recorded measurements by fixed rules (`dl-hazard-probes/1`). Every probe must carry a `queryId` (or the exact `query` text for a sliced query) and a window; a probe without them is rejected with `E_NO_EVIDENCE` and produces nothing. Each hazard records the measurement and the threshold that produced it, so a reviewer can disagree with the policy rather than the arithmetic.

| Probe `kind` | Input | Rule | Hazard |
|---|---|---|---|
| `duplicate_ratio` | `rows`, `distinct`, `dedupeKey`, optional `staleShare`, `approximate` | rows/distinct >= 1.05; with ratio >= 2 and >= 50% of rows a day or more behind ingest it is a replay | `DUPLICATE_RECORDS` or `REPLAYED_EVENTS` (OBSERVED) |
| `daily_counts` | `counts` by date, optional `trailingGraceDays` | a day under 20% of the median day (days absent inside the window count as zero; needs 5+ days) | `INGESTION_GAP` (OBSERVED) |
| `daily_counts` | same | 5+ consecutive days of an identical count of 1,000 or more | `ROW_CAP` (INFERRED: a pattern, not a cause) |
| `field_presence` | `field`, series of `{bucket, presentPct}` | adjacent buckets differ by 50+ points | `SHAPE_DRIFT` (OBSERVED) |
| `producer_mix` | `shares` by producer | a second producer holds 10%+ | `HOST_CONTAMINATION` (INFERRED) |

Use `trailingGraceDays` for daily batch feeds whose newest day has not landed yet, or the last day reads as a gap. `estimate_distinct` is approximate (about 2% error); mark the probe `approximate`. A rule firing is a reading of the measurement, not proof of cause: the cause stays UNKNOWN unless a separate observation shows it. Hazards a person declares by hand use the same shape and are merged with discovered ones; a measured hazard of the same code enriches the derived warning instead of repeating it. A hazard with `withFeeds` (cross-feed duplication) is reported only when the candidate also reads one of those feeds.

## Source health

Rows carry `health_score` (0 to 100), `health_status` (HEALTHY 85+, DEGRADED 50 to 84, UNRELIABLE below 50), `alert_fit` and `health_reasons`. The score ranks; the reasons decide. Penalties per warning code (a code counts once): SILENT 60, TIMESTAMP_OFFSET 25, BATCH_DELAY 15, REPLAYED_EVENTS 15, ROW_CAP 15, INGESTION_GAP 10, DUPLICATE_RECORDS 10, SELECTOR_DRIFT, SHAPE_DRIFT and HOST_CONTAMINATION 5 each, unmeasured latency 10, unverified schema 10, no events for 3 h on a non-batch feed 30.

`alert_fit`: `REALTIME_OK`; `SCHEDULED_ONLY` (batch or stale: use a scheduled rule and look back by the measured tail); `RETROSPECTIVE_ONLY` (offset timestamps: usable only after the time is corrected); `NOT_FIT` (silent, or an operational or heartbeat source). `consult` warns `W_NOT_FIT_FOR_REALTIME` when a spec's `ruleType.type` is `events` and the source is not `REALTIME_OK`. Duplicates, gaps and drift are caveats, not blocks: they change how a rule counts, not whether it can fire.

## Enrichment links

`consult` returns `enrichmentLinks` for each source: a pointer to the enrichment spec whose join inputs the source's registered field groups provide (actor fields to `ENR-IDENTITY` and `ENR-BASELINE`, device to `ENR-DEVICE`, file to `ENR-DATA-SENSITIVITY`, destination to `ENR-DESTINATION` and `ENR-THREAT-INTEL`). It reads `assets/enrichment-specs.json` read-only and copies none of it. Field definitions, controls, binding and readiness belong to `dl_enrich.py`; a link is never a readiness claim. HR and investigation-context specs are never suggested by the registry.

## Limits

- Lag from a 20 minute window on a very large feed is a snapshot, not a distribution over days.
- A generated profile uses `parserVersion: unversioned` when the feed exposes no parser version. The `parser_version` claim stays UNKNOWN, so `dl_profile.py schema` and `dl_intake.py coverage --profile` refuse a generated profile (`E_DISCOVERY`): that is deliberate. Observe a parser version (and its evidence) to promote a profile; until then use the advisory path below. Re-probe at expiry (30 days for fields, 14 days for latency).
- Discovery rules read the measurements they are given; they do not run queries. A rule that does not fire is not proof of absence over a window the probe did not cover.
- Advisors summarise evidence; they do not prove a detection works. Proof still comes from `prove-it-fires.md`.
