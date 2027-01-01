# Unified Alert Management (UAM) GraphQL API

**Endpoint:** `POST /web/api/v2.1/unifiedalerts/graphql`
**Schema endpoint:** `POST /web/api/v2.1/unifiedalerts/graphql/schema`
**Auth:** same `Authorization: ApiToken <token>` header as REST; no extra permission grant required beyond the RBAC entries under "Unified Alerts".
**Primary entry points:** the `s1-secops-mcp` tools `uam_list_alerts`, `uam_get_alert`, `uam_add_note`, `uam_set_status`, `uam_set_verdict`, `uam_assign_alert`, `uam_available_actions`, `uam_post_alert` and `uam_ingest_alert`. They run on the user's machine, so they work from Cowork. The three write tools send the console's exact request and verify the change by re-reading the alert; see "What the console sends" below.
**Global or multi-account token:** an unscoped `uam_list_alerts` lists every account's alerts. Pass `scopeIds: ["<accountId>"]` (or a site id with `scopeType: "SITE"`) for the account or site the user named; each listed alert carries `accountId` and `siteId`. The write tools and `uam_available_actions` act in the alert's own account without a scope (s1-secops-mcp 1.5.3+).
**Host-only Python entry points:** `scripts/unified_alerts.py` (module) and `scripts/call_unified_alerts.py` (CLI), for a local shell on the user's machine, with credentials from environment variables or the OS keychain.
**Upstream docs:** <https://community.sentinelone.com/s/article/000010170>

---

## When to use this vs REST threats / alerts

Use UAM for any work on the Unified Alerts product: multi-source alert triage (EDR, XDR, Identity, STAR, Cloud, NGFW, Mimecast, Proofpoint, etc.), facet-style filtering, bulk actions, and alert notes. The v2.1 REST `/threats` endpoints cover the older "threats" surface only, for everything else that shows in the modern Alerts inbox, start here.

**Bulk and incremental export to another system** (SIEM, data lake, ticketing, SOAR): use the
REST Export API below, not paged GraphQL. It is built for a scheduled pull of every alert that
changed since a checkpoint.

UAM is a single GraphQL surface (17 queries + 4 mutations). Every query and mutation is built around the same `ScopeSelectorInput`, `OrFilterSelectionInput`, and `FilterInput` types, once you have those right, the rest is just picking fields.

---

## Getting started in Python (host only)

```python
import sys
sys.path.insert(0, "scripts")
from s1_client import S1Client
import unified_alerts as uam

c = S1Client()

# 1. discover what you can query
cols = uam.column_metadata(c)          # fieldIds, enum values, filter types
avail = uam.view_data_availability(c)  # which views have data for this tenant

# 2. list alerts (flat filter list is AND; use `alerts` for this)
page = uam.list_alerts(
    c,
    filters=[
        uam.build_filter(fieldId="detectionProduct", stringEqual={"value": "EDR"}),
        uam.build_filter(fieldId="status", stringIn={"values": ["NEW", "IN_PROGRESS"]}),
    ],
    first=20,
)

# 3. paginate
for alert in uam.paginate_alerts(c, page_size=200, max_alerts=1000):
    ...

# 4. act on a set of alerts (mutations use or/and nested filter)
account = uam.scope(["<account_id>"])
uam.set_alert_status(
    c, scope_input=account, alert_ids=["<alert1>", "<alert2>"],
    status="RESOLVED", note="Closed: false positive",
)
```

---

## CLI quick reference

```bash
# list / get / notes
python3 call_unified_alerts.py list --filter detectionProduct=EDR --first 10
python3 call_unified_alerts.py list --filter 'status=NEW,IN_PROGRESS' --first 50
python3 call_unified_alerts.py get <alert-id>
python3 call_unified_alerts.py notes <alert-id>

# facets / groups
python3 call_unified_alerts.py facets status severity detectionProduct
python3 call_unified_alerts.py groups detectionProduct --first 10
python3 call_unified_alerts.py group-by severity --filter status=NEW

# mutations (blast radius scoped to explicit alert ids)
python3 call_unified_alerts.py add-note    <alert-id> "Investigating"
python3 call_unified_alerts.py update-note <note-id>  "Updated"
python3 call_unified_alerts.py delete-note <note-id>
python3 call_unified_alerts.py set-status RESOLVED --scope <account-id> --alert-id <id1> <id2> --note "..."

# exports
python3 call_unified_alerts.py csv-export --filter detectionProduct=EDR -o edr.csv
python3 call_unified_alerts.py history-csv <alert-id> -o alert_history.csv
```

Filter syntax: `fieldId=value` (stringEqual), `fieldId=v1,v2` (stringIn), `fieldId~=prefix` (stringStartsWith), `fieldId:fullText=text` (FULLTEXT).

---

## Operation surface (all tested on live tenant)

### Queries

| Name | Purpose | Wrapper | Notes |
|---|---|---|---|
| `alerts` | Primary alert list | `list_alerts`, `paginate_alerts` | Connection (edges/pageInfo/totalCount). `filters:` is `[FilterInput!]` (AND-joined). |
| `alert(id)` | Fetch one alert | `get_alert` | Returns `Alert` with all enrichment fields. |
| `alert(id) { indicators }` | The alert's rendered indicators | `get_alert_indicators` | This is what the inline `POST /v1/alerts` path populates and what the console Indicators tab renders, so it is what an ingest round-trip must be validated against. `Indicator` has `type`, `uid`, `title`, `description`, `message`, `severity`, `primary`, `eventTime`, plus the `eventSearchParams { startTime endTime filter type }` and `observables { name value type }` sub-selections. No `name`, no `category`: either fails the whole query with `FieldUndefined`. See "From an alert to the event that triggered it". |
| `alertWithRawIndicators` | Alert + raw indicator JSON | `get_alert_with_raw_indicators` | Nested shape: `{ alert { ... }, rawIndicators }`. `rawIndicators` is a SCALAR (a JSON list): sub-selecting it returns `SubselectionNotAllowed`, so request it bare. Only `POST /v1/indicators` fills it, and that endpoint accepts neither the console API token nor the Log Write Key, so on ingested alerts it is `[]`. Read `alert.indicators` via `get_alert_indicators` instead. |
| `alertColumnMetadata` | Discover fields/enums | `column_metadata` | Tells you what you can filter, sort, group on; enum values per field. |
| `alertAvailableActions` | What can be triggered | `available_actions` | Needs `filter` (OrFilter); no filter ⇒ returns 0. `scope` is optional but changes the answer: an unscoped call can return fewer actions than the alert's own ACCOUNT scope (15 against 17 on one console). Pass the alert's account as `scope: {scopeIds, scopeType}`, as the console does; it also passes `viewType: ALL`. |
| `alertNotes` | List notes on an alert | `alert_notes` | `AlertNotesListResponse` wraps a bare `data` list. |
| `alertHistory` | Audit history | `alert_history` | Connection; items are `AlertHistoryItem` with `eventType`/`eventText`/`createdAt` (no id). |
| `alertTimeline` | Timeline view | `alert_timeline` | Same shape as alertHistory. |
| `alertMitigationActionResults` | Mitigation outcomes | `alert_mitigation_action_results` | `data` list wrapper. |
| `alertGroupByCount` | Facet counts | `group_by_count` | Schema marks deprecated (use alertGroups). `AlertGroupByResponse { data[] }` → `{fieldId, hasNextPage, values[{value,label,count}]}`. |
| `alertFiltersCount` | Facet counts for UI sidebar | `filters_count` | Similar `data` wrapper; `values[{value,label,count}]`. |
| `alertGroups` | Paginated group-by | `alert_groups` | Connection; node has `value`/`label`/`count`. |
| `autocompleteOptions` | Suggest values for a field | `autocomplete` | Needs `searchText` length ≥ 3; not every field supports it (e.g. `externalId` refuses). Option has `{value, count}`; no `label`. |
| `alertsViewDataAvailability` | Which views have data | `view_data_availability` | Nested: `viewDataAvailability[{viewType, dataAvailable}]`. |
| `aiInvestigations` | AI investigation status | `ai_investigations` | Returns `[AiInvestigation!]` **directly** (no `data` wrapper). |
| `alertsCsvExport` | Bulk alerts CSV | `export_alerts_csv` | `CsvResponse { data }`; returns a CSV string. |
| `alertHistoryCsvExport` | Single-alert history CSV | `export_alert_history_csv` | Same shape. |

### Mutations

| Name | Purpose | Wrapper | Notes |
|---|---|---|---|
| `addAlertNote` | Create note | `add_alert_note` | Returns the full note list for the alert (find the new one by matching text or by diffing ids before/after). |
| `updateAlertNote` | Edit note | `update_alert_note` | Fails for ~30-90s after creation with `mgmt_note_id not set`. Wrapper retries automatically. |
| `deleteAlertNote` | Remove note | `delete_alert_note` | Same eventual-consistency behaviour; wrapper retries. |
| `alertTriggerActions` | Bulk actions against a filter | `trigger_actions` + convenience wrappers (`set_alert_status`, `set_analyst_verdict`, `assign_alerts`) | Filter is `OrFilterSelectionInput` (use `or_filter(...)`). Result is a union of `ActionsTriggered \| TriggerActionsError \| TriggerActionsScheduled`. `ActionsTriggered` is not success, see below. |

### `ActionsTriggered` is an acknowledgement, not a result

A refused write returns `__typename: "ActionsTriggered"` with the alert id under
`actions[].failure[]`, identical in shape to an accepted one apart from which
sub-list the id lands in. Code that checks for an exception, or checks only the
`__typename`, reads a refusal as a success.

The reason is in `actions[].failure[].errorMessage`, so `trigger_actions`
selects `failure { id errorMessage __typename }`. Reduce the payload with
`action_outcome(resp)`:

```python
oc = ua.action_outcome(ua.set_alert_status(
    client, scope_input=sc, alert_ids=[alert_id], status="RESOLVED"))
if not oc["applied"]:
    raise RuntimeError("; ".join(oc["errors"]))
```

`applied` is True only when every action reported a success and no failures. A
`TriggerActionsScheduled` payload gives `applied=False`, because a bulk job has
not written anything yet and the caller has to poll.

### A refused action: ask `alertAvailableActions` for the cause

`failure[].errorMessage` names the failure, not the cause. Query
`alertAvailableActions` with a narrow filter and read `isDisabled` /
`disabledReason`. `trigger_actions(diagnose_failures=True)` (the default) does
this on any failure and attaches the result under `resp["diagnosis"]`, which
`action_outcome` folds into its error strings.

`explain_action_failure()` returns three states:

| State | Meaning |
|---|---|
| `not_offered` | This caller may not trigger it on this alert. Check the service user's UAM permissions. |
| `disabled` | Offered but disabled, with the API's own `disabledReason`. |
| `offered` | Available here, so the mutation error is the real cause. Escalate. |

**Availability is filtered by the caller's permissions AND the alert type.** One
service-user token is offered `statusUpdate` on a native STAR alert and not on
an alert ingested via `/v1/alerts`; a console user session performs the
identical mutation on either. So `not_offered` means "this identity lacks what
this alert needs", never "impossible".

The alert's case is on the alert itself: `alert(id) { case { id } }`. Read the case with `case_get` (see `CASE_MANAGEMENT.md`); case state and alert state are independent.

Availability is also scope-sensitive: `S1/incident/*` reports
`INCIDENT_ACTIONS_ONLY_AVAILABLE_FROM_SITE_VIEW` under `ACCOUNT` scope and is
enabled under `SITE`. Re-check per scope.

The enum is not a hidden cause: an invalid value is rejected outright (`CLOSED`
raises `Invalid input for enum 'Status'`). Live enum:
`NEW | IN_PROGRESS | RESOLVED`.

### `MISSING_PERMISSION` is per alert type

`failure[].errorType: "MISSING_PERMISSION"` with `errorMessage: "Missing UAM
manage permissions"` means the calling role lacks the **Unified Alerts >
*type* Alerts: Manage** permission for that alert's type. The role editor
groups them as STAR Alerts, Mobile Alerts, Identity Alerts, Generic Alerts
and Endpoint Alerts, each with View and Manage. A custom role can hold View
without Manage, so check both. `GET /web/api/v2.1/user`
gives the caller's `scopeRoles[].roleId`, and `GET /web/api/v2.1/rbac/role/{roleId}`
lists the `unifiedAlerts` page with each permission's `value` (unset means not
granted).

Results with a service user whose custom role had every Unified
Alerts View permission and no Manage permission, but did have the legacy
**STAR Rule Alerts > Update Incident Status / Update Analyst Verdict**:

| Alert | status, verdict, assign, unassign | Note (`addAlertNote`) | Request shapes tried |
|---|---|---|---|
| Native STAR alert | success, each change visible on re-read | success | status and verdict with and without `scope` and `viewType` (4 shapes); all four writes in the console shape |
| Alert ingested via `/v1/alerts` (`detectionSource.product` = a custom value) | `MISSING_PERMISSION`, alert unchanged on re-read | success | status in the same 4 shapes; all four writes in the console shape |

So the request shape does not decide it; the alert type and the role do. Notes
are not gated by the Manage permissions. The
STAR result is consistent with the legacy STAR Rule Alerts permissions being
honoured; the ingested alert most likely needs **Generic Alerts: Manage**
(Generic covers alerts ingested via Singularity Marketplace and the Alert
Interface). Grant it at *Policies and settings > User management > Console
users > Roles > (role) > Unified Alerts*. `alertAvailableActions` agrees with
the gate: for the ingested alert it offered only `addNote`, `eventSearch` and
the incident actions.

### What the console sends (HAR capture)

Captured from the console while a user changed one STAR alert's status
(New, In progress, Resolved), assignee and analyst verdict. Every write is one
`alertTriggerActions` call with one action:

```text
POST /web/api/v2.1/unifiedalerts/graphql?opname=AlertTriggerActions
{ "operationName": "AlertTriggerActions",
  "variables": {
    "scope":   { "scopeIds": ["<the alert's account id>"], "scopeType": "ACCOUNT" },
    "filter":  { "or": [ { "and": [ { "fieldId": "id", "stringEqual": { "value": "<alertId>" } } ] } ] },
    "viewType": "ALL",
    "actions": [ { "id": "<action id>", "payload": { ... } } ] },
  "query": "mutation AlertTriggerActions($scope: ScopeSelectorInput, $filter: OrFilterSelectionInput, $actions: [TriggerActionInput!]!, $viewType: ViewType) { ... }" }
```

| Change | Action id | Payload |
|---|---|---|
| Status | `S1/alert/statusUpdate` | `{"status": {"value": "IN_PROGRESS"}}` (or `NEW`, `RESOLVED`) |
| Analyst verdict | `S1/alert/analystVerdictUpdate` | `{"analystVerdict": {"value": "TRUE_POSITIVE_MALWARE"}}` |
| Assignee | `S1/alert/assignUser` | `{"assignUser": {"value": "<numeric user id, as a string>"}}` |
| Unassign | `S1/alert/assignUser` | `{"assignUser": {"value": null}}` (schema: "If `null` user will be unassigned") |

The response is `ActionsTriggered { actions [{ actionId, skip [{id}], failure
[{id, errorMessage, errorType}], success [{id}] }] }`. The selection also
spreads `TriggerActionsError { errors { errorMessage errorPayload { limit } } }`
and `TriggerActionsScheduled { bulkActionTriggerId }`. After each write the
console re-reads `GetAlert`, `GetAlertNotes`, `GetAlertMitigationActionResults`
and `AlertTimeline` (filter `itemTypes: [ACTIVITY, ASSET_OPERATION, ENRICHMENT,
NOTE, MITIGATION, HYPERAUTOMATION]`); the timeline records each change as an
`ACTIVITY` item with `activityType` `STATUS`, `USER_ASSIGNMENT` or
`ANALYST_VERDICT`. The verdict picker comes from `alertAvailableActions`
(`TreeLikeActionData` under `S1/alert/analystVerdictUpdate`). The capture held
no note write and no mitigation result.

`AssignUserInput` has one field, `value: Long`. A `{assignUser: {userEmail}}`
payload is a ValidationError: "field name 'userEmail' that is not defined for
input object type 'AssignUserInput'". Resolve an email to an id with
`GET /web/api/v2.1/users?email=<email>` first, as `uam_assign_alert` does.
`assign_alerts` does the same: pass `user_id`, `user_email` (exactly one
matching user) or `unassign=True`.

**AnalystVerdict enum** (introspected, 20 values): `UNDEFINED`;
`TRUE_POSITIVE_MALWARE`, `_UNAUTHORIZED_ACCESS`, `_DATA_EXFILTRATION`,
`_INSIDER_THREAT`, `_PHISHING_ATTACK`, `_ADVANCED_PERSISTENT_THREAT`,
`_DENIAL_OF_SERVICE`, `_RANSOMWARE`, `_POLICY_VIOLATION`,
`_BENIGN_BUT_SUSPICIOUS`, `_BENIGN`, `_UNDEFINED`, `_EXPLOITATION_TOOLS`,
`_PUA_ADWARE` (all prefixed `TRUE_POSITIVE`); `FALSE_POSITIVE_BENIGN`,
`_BENIGN_BUT_SUSPICIOUS`, `_SYSTEM_ERROR`, `_USER_ERROR`, `_UNDEFINED` (all
prefixed `FALSE_POSITIVE`). `TRUE_POSITIVE` and `FALSE_POSITIVE` are group
headers in the console picker, not values, and there is no `SUSPICIOUS`.

**Our tools against the capture.** `uam_set_status`, `uam_set_verdict` and
`uam_assign_alert` send this document verbatim with the same variables in the
same key order and `?opname=`, so a captured request and ours can be compared
field for field. As the table above shows, sending or omitting `scope` and
`viewType` does not change the outcome.

### Hyperautomation native actions

`hyperautomation/references/integration-catalog.md` lists native write-back
actions with their `public_action_id`: `Set Alert Status to Resolved`,
`Resolve Alert as False Positive Benign`, `Resolve Alert as True Positive
Malware` (all against `/web/api/v2.0/threats`, the EDR **threat** family, which
is a different object from a UAM alert and decommissioned for note / verdict /
status), plus `Verdict False Positive Benign` and `Status In Progress` (against
`/web/api/v2.1/unifiedalerts/graphql`, the same endpoint and ids as above).

---

## Schema details you need to know

The wrapper handles these; they matter when you write GraphQL by hand.

**`OrFilterSelectionInput` vs flat `[FilterInput!]`.**
The `alerts` query takes `filters: [FilterInput!]`, a flat AND-joined list. Mutations and `alertAvailableActions` take `filter: OrFilterSelectionInput`, shaped as `{ or: [ { and: [FilterInput,...] }, ... ] }`. Passing a flat list to a mutation is a validation error; passing an or/and wrapper to `alerts` is also an error.

**`FilterInput` comparators.** One field plus one comparator per filter object. Common: `stringEqual {value}`, `stringIn {values[]}`, `stringStartsWith {value}`, `stringEndsWith {value}`, `fullText {value}`, `boolEqual {value}`, `intEqual {value}`, `intIn {values[]}`, `dateRange {from,to}`. Check `alertColumnMetadata.filterTypes` for a field before picking one, not every comparator is supported on every field.

**Connection vs `data` wrapper.** Some types use the GraphQL connection pattern (`edges { node } pageInfo totalCount`): `alerts`, `alertHistory`, `alertTimeline`, `alertGroups`. Others wrap their list under `data`: `alertNotes`, `alertMitigationActionResults`, `alertGroupByCount`, `alertFiltersCount`, `alertAvailableActions`, CSV exports. A handful return bare list/scalar: `aiInvestigations`, `alertColumnMetadata`.

**Facet value shapes.** `alertGroupByCount.data[*].values[*]` uses `{value, label, count}`. `alertFiltersCount.data[*].values[*]` uses the same. `alertGroups` nodes use `{value, label, count}` (NOT `groupValue`). `autocompleteOptions.values[*]` uses `{value, count}`; no `label`.

**`alertAvailableActions.errors` is `[ActionsError!]`.** You have to subselect at least `{ errorMessage }` on it, even if you don't care about the errors.

**`alertsViewDataAvailability` is doubly nested.** The query returns `ViewDataAvailabilityResponse` which contains `viewDataAvailability: [ViewDataAvailability!]!`. So the full path is `alertsViewDataAvailability.viewDataAvailability[*].{viewType, dataAvailable}`.

**`aiInvestigations` has no `data` wrapper.** It returns `[AiInvestigation!]` directly on the root.

**`alertHistoryItem` / `alertTimelineItem` have no `id`.** Use `createdAt + eventType + eventText` for display / dedup.

**`SortOrderType`, not `SortOrder`.** The enum name has the `Type` suffix.

**Filter by name and sort on `alerts`.** Signature: `alerts(first, after, last, before, scope, viewType, sort, filters, sorts, orFilter)`. Filter by alert name server-side with `filters: [{fieldId: "alertName", match: {value: [...]}}]`; `fieldId: "name"` errors ("Field name does not exist or not supported for FILTER API call"). There is no `sortBy`/`sortOrder` argument (Validation error `UnknownArgument`); sort with `sort: {by: "<field>", order: ASC|DESC}` (`SortInput` has `by` and `order`). Mutation signature: `alertTriggerActions(filter, scope, viewType, actions: [TriggerActionInput {id: ID!, payload: TriggerPayloadInput}])`.

**Introspection works here, not on SDL GraphQL.** `__schema` / `__type` answer on the UAM endpoint. On the SDL GraphQL endpoint (`/sdl/v2/graphql`) every introspection form is rejected (`__schema{queryType}`, `__schema{types}`, `__type{fields}`, `__type{name}`); only `__typename` answers.

**`alertGroupByCount` takes `limit`, not `first`.** The rest of the group-by / connection family uses `first` / `after`. This one is an outlier (and the schema marks it deprecated in favour of `alertGroups`).

**`ConfidenceLevel` has three values: `INFORMATIONAL`, `MALICIOUS`, `SUSPICIOUS`.** `INFORMATIONAL` covers detections from pre-production or suppressed logic (never auto-mitigated, 4 per agent per day by default). **Informational alerts are hidden from an unfiltered `alerts` query and from `| datasource alerts`.** A `detectedAt` window holding one alert of each level returns 2 unfiltered, and the Informational one appears only with `{fieldId:"confidenceLevel", stringEqual:{value:"INFORMATIONAL"}}` (or a `stringIn` that names it). A triage sweep that must see everything has to ask for Informational explicitly. Many alerts have no confidence level at all (`---` in PowerQuery, `null` in GraphQL), so a `confidenceLevel` filter also drops those.

**Bulk actions: up to 10,000 alerts per selection.** A filter-based `alertTriggerActions` over a large set returns `TriggerActionsScheduled { bulkActionTriggerId }`, not `ActionsTriggered`: the work runs asynchronously. For example, `S1/alert/addNote` over 3,657 STAR alerts was scheduled, and every alert sampled afterwards had `noteExists: true`. Re-read the alerts to confirm. The console's Action Logs view (last 30 days) records the batch; this reference documents no API for that view. Automatic alert actions (rules that act on matching alerts) are also console-only: neither the UAM GraphQL schema nor the REST spec exposes them.

---

## Scope and view

`ScopeSelectorInput` is `{ scopeIds: [ID!]!, scopeType: ScopeType }` where `scopeType ∈ { ACCOUNT, SITE, GROUP }`. `GLOBAL` is rejected: "Invalid input for enum 'ScopeType'. No value found for name 'GLOBAL'". Use `uam.scope(["<id>"])` to build one.

`ViewType` (used by `alerts`, `alertsCsvExport`, `alertTriggerActions`, `alertAvailableActions`): introspection lists `ALL`, `CLOUD`, `CUSTOM_ALERTS`, `DLP`, `ENDPOINT`, `IDENTITY`, `THIRD_PARTY`. `STAR` is not listed but is accepted (an `alerts` query with `viewType: STAR` returns STAR alerts); treat it as deprecated. `ALL` is the default and what the console sends.

---

## Action catalogue

From live `alertAvailableActions` on a Singularity Platform tenant with EDR, Identity, CWS, STAR, Mimecast, Proofpoint, Vectra, Palo Alto, Netskope, Singularity Mobile, and several marketplace apps enabled. Your tenant's list will differ; always call `available_actions(...)` with a narrow filter to see what's actually live before you trigger anything.

| Action ID | Type | What it does |
|---|---|---|
| `S1/alert/analystVerdictUpdate` | ALERT | Set analystVerdict, payload `{analystVerdict:{value}}` (TRUE_POSITIVE_MALWARE, FALSE_POSITIVE_USER_ERROR, etc.; see the enum above) |
| `S1/alert/statusUpdate` | ALERT | Set status, payload `{status:{value}}` (NEW, IN_PROGRESS, RESOLVED) |
| `S1/alert/assignUser` | ALERT | Assign to user, payload `{assignUser:{value:"<user id>"}}`; `value: null` unassigns |
| `S1/alert/setTicketId` | ALERT | Attach external ticket id |
| `S1/alert/addNote` | ALERT | Add a free-text note |
| `S1/incident/create` | CASE | Open a case from the alert(s), payload `{createIncident:{name, severity, description}}` (`name` required; an empty payload fails with `SERVICE_ERROR`). SITE scope. The case tools (`case_create`) are the simpler route |
| `S1/incident/addToExisting` | CASE | Add the alert(s) to a case, payload `{addToIncident:{id:"<caseId>"}}`. SITE scope. Same as `case_alerts` add |
| `S1/alert/eventSearch` | REFERENCE | Pivot to Event Search |
| `S1/kill` | MITIGATION | Kill matched process |
| `S1/quarantine` | MITIGATION | Quarantine |
| `S1/remediate` | MITIGATION | Remediate |
| `S1/rollback` | MITIGATION | Rollback |
| `S1/disconnectFromNetwork` | ASSET | Network-isolate host |
| `S1/addToBlocklist` | MITIGATION | Add hash to blocklist |
| `S1/addToExclusions` | MITIGATION | Add to exclusions |
| `S1/runScript` | ASSET | Run RemoteOps script |
| `S1/forensicsCollection` | ASSET | Trigger forensics collection |
| `S1/downloadDetectedFile` | DOWNLOAD | Download detected file |
| `S1/aiInvestigation/run` | AI_INVESTIGATION | Kick off AI investigation |
| `MARKETPLACE/<uuid>` | varies | Marketplace-installed apps (Virustotal, Carbon Black, etc.) |

**Identity response actions** (Okta suspend, unsuspend and reset password; Entra block and unblock) are offered per alert. Call `uam_available_actions` at SITE scope and offer only what is enabled. Alerts posted through the ingest API are not offered them. Prerequisites: [platform-controls.md](platform-controls.md#identity-response-actions).

**AI Investigation availability is per alert type, not severity.** `S1/aiInvestigation/run` is enabled on third-party platform alerts from Low to Critical, and disabled with `disabledReason: "This alert type is not supported by AI investigations"` on Info-severity platform alerts and on scheduled custom-rule alerts. Read `isDisabled` per alert from `alertAvailableActions`; do not infer it from severity.

---

## Common recipes

**Status roll-up for an account**

```python
facets = uam.filters_count(c, ["status", "severity", "detectionProduct"])
```

**EDR alerts from the last hour**

```python
import time
cutoff_ms = int((time.time() - 3600) * 1000)
edr = uam.list_alerts(c, filters=[
    uam.build_filter(fieldId="detectionProduct", stringEqual={"value": "EDR"}),
    uam.build_filter(fieldId="detectedAt", dateRange={"from": cutoff_ms}),
], first=100)
```

**Bulk resolve all `NEW` STAR alerts (mirrors the upstream docs example)**

```python
filt = uam.or_filter([
    uam.build_filter(fieldId="detectionProduct", stringEqual={"value": "STAR"}),
    uam.build_filter(fieldId="status", stringEqual={"value": "NEW"}),
])
uam.trigger_actions(
    c, scope_input=uam.scope(["<account_id>"]),
    filter_input=filt,
    actions=[
        {"id": "S1/alert/statusUpdate",
         "payload": {"status": {"value": "RESOLVED"}}},
        {"id": "S1/alert/analystVerdictUpdate",
         "payload": {"analystVerdict": {"value": "FALSE_POSITIVE_USER_ERROR"}}},
        {"id": "S1/alert/addNote",
         "payload": {"note": {"value": "auto-closed"}}},
    ],
)
```

**Add → update → delete note with eventual consistency handled**

```python
notes_before = {n["id"] for n in uam.alert_notes(c, alert_id)}
uam.add_alert_note(c, alert_id, "Investigating")
notes_after = uam.alert_notes(c, alert_id)
new_id = next(n["id"] for n in notes_after if n["id"] not in notes_before)

# These will retry for up to 120s until mgmt_note_id settles
uam.update_alert_note(c, new_id, "Contained on host-123")
uam.delete_alert_note(c, new_id)
```

**CSV for an executive one-pager**

```python
csv = uam.export_alerts_csv(c, filters=[
    uam.build_filter(fieldId="severity", stringIn={"values": ["CRITICAL", "HIGH"]}),
    uam.build_filter(fieldId="status", stringEqual={"value": "NEW"}),
], view_type="ALL")
```

---

## Known error patterns

| Error message fragment | Cause | Fix |
|---|---|---|
| `Unknown type 'SortOrder'` | Used `SortOrder`, schema is `SortOrderType`. | Use `SortOrderType`. |
| `Unknown field argument 'first'` on `alertGroupByCount` | `alertGroupByCount` takes `limit`, not `first`. | Switch to `alertGroups` or use `limit`. |
| `Subselection required for type '[ActionsError!]' of field 'errors'` | Asked for `alertAvailableActions.errors` as a scalar. | Subselect `{ errorMessage }`. |
| `Subselection required for type 'CsvResponse!'` | Requested CSV export without picking `{ data }`. | Add `{ data }`. |
| `Field doesn't support auto-complete.` | `autocompleteOptions` on unsupported field (e.g. `externalId`). | Pick a supported field (`alertName`, `assetName`, `processName`, ...) or use `autocomplete` via alert list filter. |
| `Autocomplete requires minimum 3 characters` | `searchText` too short. | Send ≥ 3 chars. |
| `Alert Note with ID ... does not have mgmt_note_id set, unable to [edit\|delete], try again later!` | Note freshly created; management-side id hasn't propagated. | Retry after 30-120s. The wrapper does this automatically. |
| No actions returned from `alertAvailableActions` | Called it with no filter, or with a filter that matches no alert this token can see (an unknown id returns `{"data": [], "errors": null}`, no error). | Pass a non-empty `or_filter(...)` by a real alert id, and the alert's account as `scope`. |
| **0 results with no error** when filtering `status="OPEN"` | `"OPEN"` is not a valid UAM status enum value. Returns 0 results and raises no GraphQL error. | Use `"NEW"` instead. Valid status values are `NEW`, `IN_PROGRESS`, `RESOLVED` only. |
| `Validation error (FieldUndefined@[alert/indicators/name]) : Field 'name' in type 'Indicator' is undefined` | Selecting `name` or `category` on `Indicator`. Neither field exists, and either one fails the whole query before it executes. | Select from `type`, `uid`, `title`, `description`, `message`, `severity`, `primary`, `eventTime`, plus the `eventSearchParams` and `observables` sub-selections. `indicator.name` / `indicator.category` are SDL PowerQuery fields on EDR behavioural-indicator events, an unrelated schema. |
| **0 results with no error** when filtering `status="FALSE_POSITIVE"` | `"FALSE_POSITIVE"` is an `analystVerdict` value, not a `status` value. Returns 0 results without an error. | To filter by analyst verdict, use `fieldId="analystVerdict"` with `stringEqual {value: "FALSE_POSITIVE_USER_ERROR"}` (or whichever verdict value). Status and analystVerdict are separate fields. |

---

## From an alert to the event that triggered it

An alert's indicators say what the detection saw, which one triggered the alert when the alert marks
it, and how to find the event in Event Search. `uam_get_alert` returns them in `indicators`, with
`triggerMarked` and `triggerIndicatorUid`. When `indicators` is `null`, `indicatorsError` says why the
console did not return them, and the rest of the alert is still complete.

To read the same fields yourself, send this query with `s1_api_post` to
`/web/api/v2.1/unifiedalerts/graphql`:

```graphql
query($id: ID!) {
  alert(id: $id) {
    detectedAt storylineId detectionSource { product }
    indicators { type severity primary eventTime message uid
                 eventSearchParams { startTime endTime filter type } }
  }
}
```

`eventSearchParams` needs its sub-selection. Its `filter` covers five minutes either side of
`eventTime` and runs unchanged in Event Search and as the first line of a PowerQuery.

**Decide whether the trigger is marked:**

| What the alert holds | Read it as |
|---|---|
| Exactly one indicator with `primary: true` (`triggerMarked` is `true`) | That indicator is the trigger |
| Indicators, none with `primary: true` | The trigger is not marked. Say so; do not pick the first, the only or the most severe one |
| No indicators | Work from the alert's file, process and storyline |

Treat `eventTime` as the time of the event only when it differs from `detectedAt` by more than about
a second. When they match, it is the detection time, and the real time comes from the steps below.

**Alerts from rules** carry the product `STAR`, and the rule type decides what they mark:

- **Single-event and First Seen rules** have one indicator and mark it as primary. Its `eventTime` is
  the detection time, which can be a minute after the event. The two queries below reach the original
  event.
- **Scheduled rules** can have several indicators and mark none, because the result of a query
  triggered the alert and not one event. Run the rule's own query over its lookback window.

1. Run the indicator's `filter` in its window and keep three columns:

   ```text
   <filter> | columns s1_orig_event_search.query_string, s1_orig_event_search.start_time, s1_orig_event_search.end_time
   ```

2. Run `query_string`, in parentheses, as the filter of a second query. Use `start_time` and
   `end_time` (epoch milliseconds) as the window, widened by a second on each side. `start_time` is
   the time of the event.

**Alerts from the agent** (`EDR` for workstations, `CWS` for servers and Linux): when the trigger is
not marked, run each indicator's `filter`. A behavioural indicator returns its `Behavioral Indicators`
event, and that event's `event.time` is the real time. An indicator from a file scan can return
nothing. For the order of events, query the storyline and sort by `event.time`:

```text
agent.uuid = "<uuid>" src.process.storyline.id = "<storylineId>" | columns event.time, event.type, indicator.name, src.process.cmdline | sort event.time | limit 200
```

Agent alerts from Windows Server and Linux carry the product `CWS`, so a filter on
`detectionProduct = EDR` alone leaves them out. Use both values to list agent alerts.

---

## Where the schema lives

The wrapper can fetch the SDL directly:

```python
from unified_alerts import fetch_schema
raw = fetch_schema(c)        # dict; the full SDL is under raw["_raw"]
Path("uam_schema.graphql").write_text(raw["_raw"])
```

The SDL is ~225 KB and self-describing, if a field shape ever changes, grep the latest dump before guessing.

---

## Export API: `GET /web/api/v2.1/unifiedalerts/export` (S-26.4.2 and later)

A REST endpoint that pulls every alert changed since a checkpoint, in pages, for a SIEM, data
lake, ticketing system or custom pipeline. Through the MCP use `s1_api_get` with the parameters
below; the API token is the same one used for GraphQL. Tested with
`tests/test_uam_export.py`.

```text
s1_api_get /web/api/v2.1/unifiedalerts/export
  params: {"updatedAt__gte": "<checkpoint, ISO-8601 Z>", "limit": 100}
  then the same params plus "cursor": "<pagination.nextCursor>" until nextCursor is null
```

- **Required:** a lower bound, `updatedAt__gte` or `updatedAt__gt`. The window is at most 90
  days; for older history, split it into consecutive 90-day windows with `updatedAt__lt` and
  run them one at a time. The upper bound defaults to the time of the first page and stays fixed
  for the whole export.
- **Optional filters (AND):** `limit` (default 50, maximum 100), `sortOrder` (`ASC` default or
  `DESC`), `id__in`, `groupId__in`, `status__in` / `status__nin`, `severity__in` /
  `severity__nin`, `accountId__in`, `siteId__in`. The endpoint does not reject unknown parameter
  names, so a misspelled filter gives an unfiltered export.
- **No default filters:** resolved and benign alerts are included. The response is
  `{data: [...], pagination: {nextCursor}}` with no total count; each alert carries identity,
  classification, verdict, severity, status, timestamps, product, assets, scope, indicators,
  evidences, mitigation and detection-time assets.
- **Paging:** pass `nextCursor` back as `cursor` with every other parameter unchanged (only
  `limit` may change). A page can be short or empty while `nextCursor` is still set; follow the
  cursor, not the item count.
- **The window is indexing time.** `updatedAt__*` selects by when a change became visible to the
  export, so an alert's own `updatedAt` can fall slightly outside the window. Delivery is
  at-least-once: de-duplicate by `id` and keep the newest `updatedAt`.
- **Cycle:** on a fixed schedule (every 5 minutes is typical), send the checkpoint as
  `updatedAt__gte`, page to the end, then set the checkpoint to the time this cycle started. The
  server already overlaps cycles by a one-minute lookback, so subtract nothing.
- **Multi-account tokens:** a token whose permissions span several accounts (or sites) sends
  exactly one `accountId__in` (or `siteId__in`) per request and runs one export per account.
- **Limits:** 2 new exports per minute per service user (4291001), 5 exports in progress per
  scope (4291002), 2 in progress per service user and scope (4291003); a 429 carries
  `Retry-After`. Read every export to the last page without pausing: an export idle for 5
  minutes is abandoned but holds its slot until then. Requests rejected with 400 do not use the
  budget; a 403 does.
- **Errors (code in `errors[].code`):** 4001001 no lower bound, 4001005 window over 90 days or
  reversed, 4001002 `limit` out of range, 4001003 cursor altered, 4001004 a parameter changed
  under a cursor, 4001006 non-numeric id, 4001007 several accounts or sites without exactly one
  scope filter, 4001008 a value of the wrong type, 4031001 no View permission.
- **Schema:** the OpenAPI document is at `/web/api/v2.1/unifiedalerts/api-docs/public` (JSON) and
  `/web/api/v2.1/unifiedalerts/api-docs.yaml/public` (YAML), behind the same token, and matches
  the connected platform version.

## Lateral Movement alerts: where the source and the exclusion hash live

On consoles at S-26.3.5 or later, Lateral Movement engine alerts raised by Windows agents carry
the attack's source and the exclusion hash in dedicated fields. Linux Lateral Movement alerts do
not use these fields, and macOS agents do not raise Lateral Movement alerts. An alert name gives the source IP and user,
then the indicator, and ends with "in lateral movement activity".

| What you need | Read from (GraphQL `alert(id)` / `alerts`) | Raw OCSF JSON | Do not read |
|---|---|---|---|
| Source IP and host | `detectionTime { attacker { ip host } }` | the alert's source asset | `process.file.name` / `path` (null) |
| Target user | `detectionTime { targetUser { name domain displayName emailAddress } }` | target asset details | `process.user` |
| Exclusion hash | `exclusionHashes { sha1 sha256 }` (`exclusionHash` is the deprecated SHA-1-only form) | `related_analytics[]` entries named `LM Exclusion Signature`, value in `uid` | `process.file.sha1` / `sha256` / `md5` |

```graphql
query { alert(id: "<alertId>") {
  id name
  exclusionHashes { sha1 sha256 }
  detectionTime { attacker { ip host } targetUser { name domain } }
} }
```

- The exclusion hash is a hash of the source IP and username, **not a file hash**. Use it for
  exclusions, and never send it to threat intel as a file IOC. MD5 is not provided. Older agents
  may report only the SHA-1, so `sha256` can be null.
- When the alert involves no file, the raw JSON has no `process` object at all. Integrations
  should treat `process` and `process.file` as optional.
- `detectionTime.attacker` is a general field: other alert types fill it too (a STAR alert
  carries the endpoint's host there), so key Lateral Movement logic on the detection engine, not
  on the field being present.
- Response from the alert: the console offers Block IP address (opens a prefilled firewall rule
  that blocks inbound traffic from the source IP; needs Firewall Control, which the Core licence
  does not include) and Disconnect / Reconnect for a managed source endpoint and for the target.
  Through the API, resolve the endpoint from `attacker.ip` / `attacker.host`, then use
  `POST /web/api/v2.1/agents/actions/disconnect` or `/connect`, and `POST
  /web/api/v2.1/firewall-control` for a blocking rule.
- Related but separate: SMB Ransomware Mitigation (Windows Agent 26.1 or later, a policy option
  under Network Quarantine) blocks the offending user SID and IP pair on the agent and raises the
  indicator `LateralMovementOverSmbBlocked`. An exclusion for it uses the SHA-256 of the username
  (not the SID) combined with the IP address.

## Asset / entity binding on detection-rule alerts

Findings from a live events-vs-scheduled reproduction.

- Scheduled (PowerQuery) custom rules populate the Target Asset ONLY when `data.entityMappings: [{"columnName": "<output col>"}]` is configured (UI: "Entity column mapping") referencing column(s) the query projects. Without it the alert is "Unknown Device" (`agentUuid: null`). Projecting the column is necessary but not sufficient; the `entityMappings` declaration is what binds it. Confirmed live.
- Events-type rules bind the entity from the matched event. The entity TYPE is driven by the event's OCSF `class_uid`: authentication/identity classes (e.g. `3002`) bind an **Identity** (user); endpoint classes (e.g. `1008`) bind a **Device**, reconciled via `device.agent.uuid` against agent inventory. The class is the switch, not the presence of agent fields (a real `device.agent.uuid` on an auth-class event still bound an Identity).
- **UAM ingest** (`uam_ingest_alert`) builds the asset from the event's `device` object with `agentUuid: null` and `storylineId: null`, so neither agent reconciliation nor a storyline is needed. UAM alert ingest is distinct from raw log ingest though it shares the ingest host URL.
- `storylineId` is NOT required for asset binding (a device-bound alert had `storylineId: null`).

## Ingestion paths (event collector vs UAM)

Two distinct ingest APIs share the ingest host URL. They are not connected, and they take different credentials.

- **Raw log ingest** (event collector, `/services/collector/raw` and `/event`): raw logs/events + a named `parser`; feeds Event Search, PowerQuery, and detection rules. This is the log-ingestion path (SDL has no `uploadLogs` endpoint). It authenticates with an **SDL Log Write Key** (`S1_HEC_TOKEN`, `Splunk` or `Bearer` prefix), which returns `HTTP 200 {"text":"Success","code":0}`. The console API token is not a reliable substitute: on some consoles it returns `HTTP 400 {"text":"Missing S1-Scope header","code":5}` without an `S1-Scope` header and is accepted with one, on others it returns `HTTP 403 {"text":"User token not allowed for this endpoint","code":4}` either way. Use the write key in both cases. The key is minted for one account or site at Console > Singularity Data Lake > API Keys > Log Write Key, and that fixes the ingest destination; no `S1-Scope` header is sent, and sending one does not change where the key's events land. For pre-structured / OCSF JSON ingested with `?isParsed=true` (no parser), each event MUST include `dataSource.name`, `dataSource.vendor`, `dataSource.category` (set to `security` for custom OCSF sources), `event.type` (as a FLAT dotted key, a nested `event:{...}` object is dropped since `event` is reserved), and `site_id`. OCSF omits these, and without them events land with a null source (no attribution; `dataSource.name`-based filters/detections miss).
- **UAM alert ingest** (`uam_ingest_alert` / `uam_post_alert`, `POST /v1/alerts`): creates UAM alerts directly and builds the alert asset from the event `device` object. Uses the console API token (`S1_CONSOLE_API_TOKEN`), with site routing via `scope = accountId:siteId`. Indicators have no separate endpoint: `/v1/indicators` refuses the console user token and the Log Write Key alike, so carry them inline in `finding_info.related_events[]`, which is also what feeds `alert.indicators` and the console Indicators tab.
