# SOC console contract (`dl-console-contract/1`)

The console asks the Lab selector for an investigation plan. The Lab never runs the plan, and the console never runs queries either: collection happens outside both, from an approved exact-query manifest, and the console imports the recorded result. The contract keeps that split.

Code: `scripts/dl_console.py`. Tests: `tests/test_investigations.py` (`ConsoleContract`). The console itself was only read; none of its files was changed.

```powershell
python3 scripts\dl_console.py capability_registry.json request.json --out response.json
```

## What the console already has, and what this uses

| Console | Contract |
|---|---|
| `core.plan()` item keys: `id, title, selected, reasons, excluded, validation, evidence, source, required_sources, required_fields` | every response query keeps these keys, with `id` = the canonical query id |
| `normalization.FIELDS` (16 event fields) | imported events may carry only those fields; any other field rejects the request. The response carries no events |
| profiles (Departing Employee, Insider Threat / DLP, SaaS / Cloud, Endpoint DFIR, Identity / Account Compromise, Location Compliance, Detection Validation) | `profile` maps to a Lab investigation type; where one profile could mean several, the caller must pass `investigationType` (`NEEDS_TYPE` with candidates). Location Compliance and Detection Validation are `UNSUPPORTED_PROFILE` |
| coverage statuses AVAILABLE, STALE, UNKNOWN, UNAVAILABLE | LIVE, DELAYED, UNKNOWN, DARK. STALE is a delay, UNAVAILABLE is a dark feed |
| outcome statuses MOCK_COMPLETE, TIMEOUT, FAILED | EXECUTED, TIMEOUT, FAILED. Mock results are accepted only when the request says `synthetic: true` |
| Console query ids | not joined to canonical ids (the join is untested, UNKNOWN). Pass `queryAliases` to map them; an unknown console id is rejected, never guessed |

## Request `dl-console-plan-request/1`

Required: `contract`, `requestId`, `subject` (`email` or `endpoint`, `monitoredUser` true/false/absent), `start`, `end`.
Optional: `profile`, `investigationType`, `aliases` (`system`, `value`, `verified`), `authorization` (`caseId`, `hrAuthorized`, `monitoredUserAuthorized`, `scope`, `expires`), `coverage` (source to console status), `alerts`, `outcomes` (`query_id`, `status`, `provenance`, `row_limit`, `truncated`), `events` (console normalized events), `queryAliases`, `synthetic`, `asOf`.

## Response `dl-console-plan-response/1`

`status`: OK, NEEDS_CONTEXT, NEEDS_TYPE, BLOCKED, UNSUPPORTED_PROFILE, INVALID_REQUEST, INVALID_EVIDENCE. Always `tenantQueriesExecuted: 0`.

- `queries[]`: the console plan-item shape plus `capability_id`, `variant_id`, `canonical_id`, `behaviors`, `stage`, `order`, `run_form`, `parameters`, `cost_points`, `approvals_required`, `warnings`, `alternates`, `re_run`, `execution_status` (PLANNED, or EXECUTED / FAILED / TIMEOUT from an imported outcome). Planned is never reported as checked.
- `expansion[]`: every rule, TRIGGERED or NOT_TRIGGERED, with `basis`, `why`, the `selects` it opened, its `claim` (what it does not show) and the `evidence` that triggered it (variant, canonical id, rows, labels, event ids seen).
- `ledger`: what was checked, planned, blocked or left as a gap, per behaviour.
- `telemetry`, `poolFunnel`, `availablePivots`, `unattributedEvidence`, `approvals`, `blocked`, `needs`, `notesForConsole`, `planId`.

A stable `planId` (hash of request and plan) lets the console tell whether a re-plan changed anything.

## Round trip

1. Console sends the request with no events. Lab answers with the initial plan.
2. An analyst runs approved queries outside both systems. The console imports the results as normalized events, with `query_id` set to the canonical id.
3. Console sends the request again with `events` and `outcomes`. Lab groups events by `query_id` into evidence (rows, original event time, ingestion lag, labels from `classification`, event ids from `evidence_reference`, row cap), evaluates the expansion rules, and answers with the next plan.

Alert presence alone never triggers an expansion. An alert without executed evidence is a lead; see `operationalization.md`.

## Limits

- Console to canonical id join: UNKNOWN until tested; use `queryAliases`.
- Which console monitor alerts map to which Lab intent: UNKNOWN; the request may carry `alerts[].intent`.
- Monitored-user status is read from the request. No lookup is connected; an absent value is UNKNOWN and adds a `MONITORED_USER_STATUS_CHECK` approval.
- The response is a plan, not evidence. Findings stay `PENDING_ANALYST_DISPOSITION`.
