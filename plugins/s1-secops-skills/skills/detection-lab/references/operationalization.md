# Operationalization planner and capability map

Offline layers on top of the canonical query library. They add a destination, a validation rung and a capability link to each query. They never edit the library, never run a tenant query and never change a monitor.

## dl_plan.py

`python3 $S/dl_plan.py plan library.json --ledger <dl_library work> --work <folder> --out-dir <folder> [--latency ref.json] [--liveness f.json] [--reviews r.json] [--monitors idx.json] [--monitors-file /scalyr/monitors text]`
Also `explain <canonical id>` and `freshness`.

- One primary destination per query, plus others, each with an evidence level (TENANT_EVIDENCED, ENGINEERING_REVIEWED, STRUCTURAL_FACT, INFERRED), a confidence, prerequisites and a validation status. Only the first three count as evidence-backed.
- A reviewer's coverage class wins over the text rules. A monitor-definition comparison that finds the same predicates and threshold makes the primary EXISTING_DETECTION_REUSE (INFERRED).
- Ingestion-aware: `assets/operationalization-policy.json` holds the rules; lag figures come from a dated reference file (`dl-ingest-latency/1`) and are never constants. A window below the measured lag is flagged, never rewritten. Whether SDL applies a monitor window to event time is UNVERIFIED and stated on every assessment.
- The validation ladder stops at SYNTAX_VALIDATED and HISTORICALLY_TESTED until a tenant run is approved; those counts are 0.
- Concrete optimized queries need every field DISCOVERED_IN_SAMPLE. Otherwise the backlog holds a proposal with its blockers.
- The plan ledger and cache are keyed on the planner source, policy, latency reference and monitor definitions, so a change to any of them invalidates the cache. Read plans with `read_plans` (last record wins).
- Outputs: `ops_summary.json`, `capability_catalog.json`, `ops_destinations.csv`, `optimization_backlog.csv`, `new_detection_shortlist.csv`, `dashboard_consolidation.json`, `existing_detection_improvements.json`, `optimization_drafts.json`.

## dl_capmap.py

`build` joins four registries that stay authoritative: the canonical library and plan ledger, the SDL monitor file, the departure-risk module registry and bindings, and reviewer records. Capability ids are `CAP-<module id>` (stable) or the planner's `family.intent` (derived, heuristic). A link is OBSERVED only when a key or a reviewer record names it; an alias or shared source family and intent is INFERRED.

- `trace <id>`: from a capability, module, monitor or canonical id to everything linked.
- `compare`: one query against one monitor (structural text comparison; a reviewer decides equivalence).
- `episodes`: merges monitor-output rows into actor episodes by activity gap and counts avoidable notifications. Actor presence is never human attribution.
- `probes --monitor TAG=ACTOR_FIELD` (repeatable) or `probes --capmap capability_map.json`: prints identity-free aggregate probes over the named monitors' own output as PENDING_APPROVAL. Monitor tags and actor fields come only from these inputs; a monitor without an actor field, or no input at all, is listed under `missingInputs` and the command exits 1. Nothing runs.

Tests: `tests/test_plan.py`.

## Capability registry (`dl_capmap.py registry`)

`python3 $S/dl_capmap.py registry library.json --ledger <work> --plan-work <work> --catalog capability_catalog.json --capmap capability_map.json --review capability_review.json --liveness feed_liveness.json --mobile-pilot mobile_pilot.json --as-of YYYY-MM-DD --out capability_registry.json`

- A planner capability (`family.intent`) is a **domain**, chosen by keyword rules. It is not one interchangeable query. The unit that can be reused is the **behaviour cell**: same source selectors, action literals, shape, group-by keys and sensitivity terms. Cell id = `bucketId#sha256(key)[:8]`, stable while `signatureVersion` is unchanged.
- A capability can reference many implementations. Nothing is merged because of a shared name, source or text. Literal lists (apps, event names, labels, process names) stay named presets; Highly Confidential and Confidential stay separate values of a `label_set` parameter.
- Three tiers, kept apart: exact masked-skeleton groups (structural fact), cohesive cells (INFERRED), reviewed interchangeable cells (ENGINEERING_REVIEWED, only for buckets in `capability_review.json`). Mixed and heterogeneous cells stay individual queries.
- Every canonical id is accounted for: registered queries plus the filter-expression fragments. The registry stores ids, never query text. A stale review (cell id no longer present) makes the command exit 1.
- Each capability carries kinds (PROACTIVE, INVESTIGATIVE, OPERATIONAL) with an alerting guard: ordinary investigation context stays INVESTIGATION_CONTEXT_ONLY and is never promoted to an alert.
- `candidateImprovements` records the mobile data-loss overlap candidates from the `--mobile-pilot` record (`{monitors: [{monitor, actorField, decision: DEDUP|REUSE, rows, actors, episodes, linkedCapabilities}]}`): a deduplication is CANDIDATE_NOT_DEPLOYED, a reuse is DECISION_RECORDED, and nothing is deployed. A pilot entry without a monitor or actor field lists it as unresolved; device-management attribution and alert routing stay unresolved.

## Selector (`dl_select.py`)

`python3 $S/dl_select.py plan registry.json context.json [--evidence evidence.json] --out plan.json` and `demo registry.json fixture.json --out demo.json`.

- Offline and deterministic: it executes nothing and opens no connection. Output is a plan: selected variants with canonical id, run form, parameters, stage and order, cost, reasons; skipped variants with a reason; required approvals; a coverage assessment by (intent, source family).
- Stages: CONTEXT, TRIAGE, EXPANSION, TIMELINE, FINDINGS. Only collected evidence opens an expansion. An existing alert is a lead that raises priority; it never expands by itself.
- It blocks on a missing, expired or out-of-scope case authorization for a monitored-user subject. Tier B is never assumed.
- Skips are explicit: CONTEXT_FAMILY, OPERATIONAL_ONLY, NEEDS_SPLIT, HETEROGENEOUS, EVIDENCE_ALREADY_COLLECTED, IDENTITY_UNMAPPED, FEED_DARK, SOURCE_UNRESOLVED, OVERLAPS_SELECTED, DEFERRED_STAGE_CAP, BUDGET. Incomplete evidence (row cap, ingestion lag) re-runs a narrowed variant.
- The findings record keeps sensitivity labels apart, separates OBSERVED/INFERRED/UNKNOWN/BLOCKED and confidence from severity, never states exfiltration, and ends PENDING_ANALYST_DISPOSITION.

Tests: `tests/test_select.py`, `tests/test_plan.py`. Fixture: `tests/fixtures/select_departing_employee.json` (synthetic).

## Intent and skeleton fixes (planner)

`detect_intent` matches keywords at a word start and ignores `sca:ingestTime`; `skeleton()` keeps selector values. Intent-bucket ids can change when the keyword rules change, so re-run `registry` and re-check any review file.

## Investigation-aware selection and evidence-driven expansion (phase 4)

`dl_select.py` now plans by investigation type and behaviour, not by intent alone. Context schema `dl-investigation-context/2` selects `select2`; schema 1 still runs the earlier selector (`select_v1`, unchanged) so before and after can be compared in one file.

- `assets/investigation-types.json` (data only, `dl-investigation-types/1`): 23 behaviours, 11 investigation types (departing employee, monitored user, suspicious data download, external sharing, suspected data exfiltration, Salesforce export, GitHub repository collection, Slack file collection, endpoint archive staging, identity compromise, DLP alert investigation) and 14 expansion rules (`EXP-*`). A type lists required context, authorization, context/initial/pivot/timeline behaviours, required sources, source freshness limits, expansion rules and a budget. It is kept apart from `operationalization-policy.json` so planner caches keyed on the policy hash stay valid.
- Narrowing before planning: a variant must pass, in a fixed order, source resolved, source matched, at most 3 feeds, action literal, sensitivity (a variant filtered to sensitivity labels cannot stand for the general behaviour), subject-listing shape, investigative, not NEEDS_SPLIT, reviewed if heterogeneous, subject scope. Subject scope is BOUND (text carries the subject filter), FILTERABLE (org-wide text with a per-user field; needs a reviewed adaptation) or ORG_WIDE (never used for a person subject). The funnel (registered, intent-relevant, source-matched, behaviour-matched, subject-scoped) and a per-query disposition ledger that adds up to the registered total are in every plan.
- Expansion: `dl_expand.py` evaluates each rule on executed evidence only (rows, labels, observations, completeness). Thresholds above 1 are policy parameters, not validated against a baseline, and are labelled so. Incomplete evidence (row cap, ingestion lag, partial window) can trigger a rule only as a lower bound; an incomplete variant is re-run narrowed, never swapped. An alert alone is a lead; alert-assist needs executed rows and no dark evidence source. Each triggered rule records the evidence that fired it, the behaviours it opened and its claim (what it does not show). The corroborating timeline stage opens only after a rule has triggered.
- Evidence record `dl-evidence-record/1` and plan ledger: why selected, parameters, source and field verification, authorization, expected evidence, execution status (EXECUTED, FAILED, TIMEOUT, NOT_RUN), completeness, original event time, ingestion lag, event ids, finding, gaps, confidence kept apart from severity. Planned is not executed: only EXECUTED counts as checked. A failed query is retried once, then blocked as `REPEATED_FAILURE`.
- Behaviour statuses: PLANNED, COVERED_BY_PLANNED, COLLECTED, BLOCKED (IDENTITY_UNMAPPED, IDENTITY_UNVERIFIED, FEED_DARK, HR_NOT_AUTHORIZED, REPEATED_FAILURE), GAP:NO_ELIGIBLE_VARIANT, DEFERRED:BUDGET. Endpoint behaviours need a verified endpoint; missing EDR data is never read as an unmanaged device.
- Console: `dl_console.py` and `console-contract.md`.

```bash
python scripts/dl_select.py plan registry.json context2.json --out plan.json
python scripts/dl_select.py demo registry.json tests/fixtures/investigations/02_sensitive_drive_download.json
python scripts/dl_console.py registry.json console_request.json --out console_response.json
```

Tests: `tests/test_investigations.py` (54) with a synthetic registry (`tests/inv_registry.py`) and 18 synthetic fixtures under `tests/fixtures/investigations/`. The twelve acceptance scenarios are departing employee, sensitive Drive download, Salesforce export, GitHub collection with unresolved identity, Slack file collection, missing telemetry, delayed telemetry, capped result, duplicate avoidance, unauthorized monitored user, evidence-triggered expansion and no expansion on insufficient evidence.
