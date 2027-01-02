"""Unified Alert Management (UAM) GraphQL wrapper.

SentinelOne exposes a documented GraphQL endpoint at
`POST /web/api/v2.1/unifiedalerts/graphql` for alert CRUD, enrichment,
and action triggering. This module is a thin layer on top that exposes
the common read and write operations as plain Python functions, so the
skill can list/filter/mutate alerts without each caller having to
memorise GraphQL and the UAM schema's sharp edges.

Auth is identical to the REST API, `Authorization: ApiToken <token>`,
so this reuses S1Client for transport, same as `purple_ai.py`.

Schema quirks this wrapper hides (learned from discovery):
  * OrFilterSelectionInput requires `or: [{ and: [filter,...] }]` nesting.
    Plain `{fieldId, stringEqual}` at the top works ONLY for the `alerts`
    query's `filters:` argument (which takes `[FilterInput!]` directly),
    not for mutations or `alertAvailableActions` which use OrFilter.
  * `alertNotes`, `alertMitigationActionResults`, `alertGroupByCount`,
    `alertFiltersCount`, `alertAvailableActions` wrap results in `data`.
  * `alertHistory`, `alertTimeline`, `alertGroups`, `alerts` use a
    connection pattern with `edges { node { ... } }`, `totalCount`,
    `pageInfo { hasNextPage endCursor }`.
  * `AlertHistoryItem` and `AlertTimelineItem` have no `id`: use
    `createdAt`, `eventType`, `eventText` instead.
  * `AlertGroup` fields are `value`, `label`, `count` (not `groupValue`).
  * `AutocompleteOption` has `{value, count}` only: no `label`.
    Autocomplete also rejects fields that don't support it (e.g.
    `externalId`) and requires `searchText` length ≥ 3.
  * `alertsViewDataAvailability` needs nested subselection:
    `{ viewDataAvailability { viewType dataAvailable } }`.
  * `CsvResponse` needs `{ data }` subselection.
  * `aiInvestigations` returns `[AiInvestigation!]` directly: no wrapper.
  * `alertAvailableActions.errors` is `[ActionsError!]` and needs
    `{ errorMessage }` subselection if you ask for it.

Mutation eventual consistency (important):
  `updateAlertNote` and `deleteAlertNote` fail for roughly 30-90 seconds
  after a note is freshly created with
    "Alert Note with ID ... does not have mgmt_note_id set, unable to
     [edit|delete], try again later!"
  This is a backend propagation window; the UAM-facing ID is minted
  before the management-console-side mgmt_note_id. Callers that chain
  create→edit or create→delete should retry with backoff. The wrapper's
  `update_alert_note` and `delete_alert_note` expose a `wait_for_ready`
  retry helper for this.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Iterable, List, Optional

from s1_client import S1Client, S1APIError  # noqa: F401

UAM_PATH = "/web/api/v2.1/unifiedalerts/graphql"
SCHEMA_PATH = "/web/api/v2.1/unifiedalerts/graphql/schema"

# Scope types accepted by ScopeSelectorInput.
SCOPE_TYPES = ("ACCOUNT", "SITE", "GROUP", "GLOBAL")

# ViewType enum values used by alerts(), alertsCsvExport(),
# alertsViewDataAvailability(), alertTriggerActions().
VIEW_TYPES = ("ALL", "ENDPOINT", "IDENTITY", "STAR", "CUSTOM_ALERTS", "CLOUD", "THIRD_PARTY")


# --------------------------------------------------------------------------- errors

class UAMError(RuntimeError):
    """Raised when the UAM endpoint returns GraphQL errors in a 200 response."""

    def __init__(self, message: str, errors: Optional[List[Dict[str, Any]]] = None):
        super().__init__(message)
        self.errors = errors or []


# --------------------------------------------------------------------------- core

def _gql(
    client: S1Client,
    query: str,
    variables: Optional[Dict[str, Any]] = None,
    *,
    raise_on_error: bool = True,
    allow_retry: bool = False,
) -> Dict[str, Any]:
    """POST a GraphQL query and return the parsed response.

    If `raise_on_error` is True (default), non-empty `errors` turn into
    UAMError. Set to False if the caller wants to inspect errors itself
    (e.g. to tolerate the mgmt_note_id eventual-consistency window).

    `allow_retry` defaults to False so mutations are NEVER auto-retried:
    a 5xx returned after the backend committed would duplicate notes or
    re-fire bulk actions. Read-only query callers pass allow_retry=True
    to keep the client's 429/5xx retry, which is safe for idempotent
    GraphQL reads over POST.
    """
    body: Dict[str, Any] = {"query": query}
    if variables:
        body["variables"] = variables
    resp = client.post(UAM_PATH, json_body=body, allow_retry=allow_retry)
    if raise_on_error and resp.get("errors"):
        first = resp["errors"][0].get("message", "UAM GraphQL error")
        raise UAMError(first, resp["errors"])
    return resp


def fetch_schema(client: S1Client) -> Dict[str, Any]:
    """Fetch the full UAM SDL schema. The response includes a `_raw` key
    with the complete SDL text, plus parsed type info in the other keys."""
    # allow_retry=True: schema introspection is a read-only, idempotent POST.
    return client.post(SCHEMA_PATH, json_body={}, allow_retry=True)


# --------------------------------------------------------------------------- filter helpers

def build_filter(**kwargs: Any) -> Dict[str, Any]:
    """Convenience for building a single `FilterInput`.

    Example:
        build_filter(fieldId="detectionProduct", stringEqual={"value": "EDR"})
        build_filter(fieldId="status", stringIn={"values": ["NEW", "IN_PROGRESS"]})
    """
    if "fieldId" not in kwargs:
        raise ValueError("fieldId is required")
    return dict(kwargs)


def or_filter(*groups: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Build an `OrFilterSelectionInput` from one or more AND groups.

    Each arg is a list of FilterInput dicts representing an AND group;
    the groups are OR'd together. Mutations + alertAvailableActions need
    this shape.

    Example:
        or_filter(
            [build_filter(fieldId="status", stringEqual={"value": "NEW"})],
            [build_filter(fieldId="severity", stringEqual={"value": "HIGH"})],
        )
    """
    ands = [{"and": list(g)} for g in groups]
    return {"or": ands}


def scope(account_ids: List[str], scope_type: str = "ACCOUNT") -> Dict[str, Any]:
    """Build a `ScopeSelectorInput`."""
    if scope_type not in SCOPE_TYPES:
        raise ValueError(f"scope_type must be one of {SCOPE_TYPES}")
    return {"scopeIds": list(account_ids), "scopeType": scope_type}


# --------------------------------------------------------------------------- queries

_ALERT_CORE_FIELDS = (
    "id detectedAt createdAt updatedAt name status severity analystVerdict "
    "externalId storylineId attackSurfaces confidenceLevel classification "
    "detectionSource { product vendor } assignee { fullName email }"
)

# Expanded selection for single-alert lookups (`get_alert`). Includes the
# `assets` block so callers can see whether an alert is bound to a real
# S1 agent (agentUuid populated) or to a synthesized/ingested asset
# (agentUuid null, category driven by metadata.product on ingest). Not
# used as the list-alerts default because pulling assets for every edge
# in a large paginated page is wasteful. See references/ASSET_LINKAGE.md
# for the empirics on what ingest payloads populate which asset fields.
_ALERT_DETAIL_FIELDS = _ALERT_CORE_FIELDS + (
    " assets { id name agentUuid category subcategory osType osVersion "
    "primary accessible decommissioned deleted status agentVersion "
    "lastLoggedInUser } "
    # `dataSources` is a LEAF type, [String!]!, not an object. Sub-selecting it
    # fails the WHOLE query with
    #   Validation error (SubselectionNotAllowed@[alert/dataSources])
    # which reads as an auth or id problem rather than a schema one. Request it
    # bare. Same shape as `rawIndicators`, which is also a scalar list here.
    "dataSources"
)


def list_alerts(
    client: S1Client,
    *,
    filters: Optional[List[Dict[str, Any]]] = None,
    sort_by: str = "detectedAt",
    sort_order: str = "DESC",
    first: Optional[int] = None,
    after: Optional[str] = None,
    fields: str = _ALERT_CORE_FIELDS,
    view_type: Optional[str] = None,
    scope_input: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run the `alerts` query. Returns `{totalCount, edges, pageInfo}`.

    `filters` is a list of FilterInput dicts (use build_filter); they are
    AND'd together. For OR semantics use `or_filter` with the mutation
    family instead (alerts query takes flat list only).
    """
    args = ["filters: $filters", "sort: {by: $sortBy, order: $sortOrder}"]
    var_defs = [
        "$filters: [FilterInput!]",
        "$sortBy: String!",
        "$sortOrder: SortOrderType!",
    ]
    variables: Dict[str, Any] = {
        "filters": filters or [],
        "sortBy": sort_by,
        "sortOrder": sort_order,
    }
    if first is not None:
        args.append("first: $first")
        var_defs.append("$first: Int")
        variables["first"] = first
    if after is not None:
        args.append("after: $after")
        var_defs.append("$after: String")
        variables["after"] = after
    if view_type is not None:
        args.append("viewType: $viewType")
        var_defs.append("$viewType: ViewType")
        variables["viewType"] = view_type
    if scope_input is not None:
        args.append("scope: $scope")
        var_defs.append("$scope: ScopeSelectorInput")
        variables["scope"] = scope_input

    query = f"""
    query listAlerts({', '.join(var_defs)}) {{
      alerts({', '.join(args)}) {{
        edges {{ node {{ {fields} }} cursor }}
        pageInfo {{ hasNextPage endCursor }}
        totalCount
      }}
    }}
    """
    r = _gql(client, query, variables, allow_retry=True)
    return (r.get("data") or {}).get("alerts") or {}


def paginate_alerts(
    client: S1Client,
    *,
    filters: Optional[List[Dict[str, Any]]] = None,
    sort_by: str = "detectedAt",
    sort_order: str = "DESC",
    page_size: int = 100,
    max_alerts: Optional[int] = None,
    fields: str = _ALERT_CORE_FIELDS,
    view_type: Optional[str] = None,
) -> Iterable[Dict[str, Any]]:
    """Yield alert nodes one at a time using cursor pagination."""
    after: Optional[str] = None
    yielded = 0
    while True:
        page = list_alerts(
            client,
            filters=filters,
            sort_by=sort_by,
            sort_order=sort_order,
            first=page_size,
            after=after,
            fields=fields,
            view_type=view_type,
        )
        for e in page.get("edges") or []:
            node = e.get("node") or {}
            yield node
            yielded += 1
            if max_alerts and yielded >= max_alerts:
                return
        pi = page.get("pageInfo") or {}
        if not pi.get("hasNextPage"):
            return
        after = pi.get("endCursor")


def get_alert(
    client: S1Client,
    alert_id: str,
    *,
    fields: str = _ALERT_DETAIL_FIELDS,
) -> Dict[str, Any]:
    """Fetch a single alert by id.

    Default selection (`_ALERT_DETAIL_FIELDS`) includes the `assets`
    block so callers can immediately tell whether an alert is bound to
    real S1 agent inventory (`agentUuid` populated) or to an ingested
    synthetic asset (`agentUuid` null, category driven by the ingest
    payload's `metadata.product/vendor_name`). Pass `fields=_ALERT_CORE_FIELDS`
    to skip the asset join on latency-sensitive calls.
    """
    query = f"""
    query alertOne($id: ID!) {{
      alert(id: $id) {{ {fields} }}
    }}
    """
    r = _gql(client, query, {"id": alert_id}, allow_retry=True)
    return (r.get("data") or {}).get("alert") or {}


# Every field the `Indicator` type actually has. `type`, `uid`, `title`,
# `description`, `message`, `severity`, `primary` and `eventTime` are scalars;
# `eventSearchParams` and `observables` are sub-selections. There is NO `name` and NO `category`: asking for
# either returns
#   Validation error (FieldUndefined@[alert/indicators/name])
# and fails the whole query before it executes. (`indicator.name` and
# `indicator.category` do exist, but they are SDL PowerQuery fields on EDR
# behavioural-indicator events, an unrelated schema.)
_INDICATOR_FIELDS = (
    "type uid title description message severity primary eventTime "
    "eventSearchParams { startTime endTime filter type } "
    "observables { name value type }"
)
_INDICATOR_FIELDS_OLDER = (
    "type uid title description message severity observables { name value type }"
)


def get_alert_indicators(
    client: S1Client,
    alert_id: str,
    *,
    fields: str = _INDICATOR_FIELDS,
) -> List[Dict[str, Any]]:
    """`alert(id) { indicators { ... } }`: the alert's rendered indicators.

    This is the field the inline ingest path populates and the field the
    console Indicators tab renders, so it is what a `POST /v1/alerts`
    round-trip must be validated against. Each `finding_info.related_events[]`
    entry in the posted alert becomes one entry here.

    Do NOT validate that path with `get_alert_with_raw_indicators`:
    `rawIndicators` was the store `POST /v1/indicators` fed, no credential
    can drive that endpoint any more, and on an inline-ingested alert it
    stays `[]`. Two teams have chased that empty array as if it were a bug.

    A console that does not know `primary`, `eventTime` or `eventSearchParams`
    refuses the default selection, so it is asked again for the older fields.
    An explicit `fields` is sent as it is.

    See `_INDICATOR_FIELDS` for the exact selection set, and
    `references/querying-logs.md` for the `related_events[]` -> `Indicator`
    field mapping.
    """
    def ask(selection: str) -> Dict[str, Any]:
        query = f"""
        query alertIndicators($id: ID!) {{
          alert(id: $id) {{ id indicators {{ {selection} }} }}
        }}
        """
        return _gql(client, query, {"id": alert_id}, allow_retry=True)

    try:
        r = ask(fields)
    except Exception as err:
        if fields != _INDICATOR_FIELDS or "FieldUndefined" not in str(err):
            raise
        r = ask(_INDICATOR_FIELDS_OLDER)
    alert = (r.get("data") or {}).get("alert") or {}
    return alert.get("indicators") or []


def get_alert_with_raw_indicators(client: S1Client, alert_id: str) -> Dict[str, Any]:
    """`alertWithRawIndicators`: alert plus its raw indicator payload.

    `rawIndicators` is a SCALAR (a JSON list), not a selectable object:
    sub-selecting it returns
      Validation error (SubselectionNotAllowed@[alertWithRawIndicators/rawIndicators])
    so it must be requested bare, as below.

    It is `[]` on any alert ingested through `POST /v1/alerts` with its
    indicators inline. Use `get_alert_indicators` to validate that path.
    """
    query = """
    query ri($id: ID!) {
      alertWithRawIndicators(id: $id) {
        alert { id name detectedAt status severity }
        rawIndicators
      }
    }
    """
    r = _gql(client, query, {"id": alert_id}, allow_retry=True)
    return (r.get("data") or {}).get("alertWithRawIndicators") or {}


def column_metadata(client: S1Client) -> List[Dict[str, Any]]:
    """`alertColumnMetadata`: the list of queryable fields, their
    filterTypes, sortable/groupable flags, and allowed enum values."""
    query = """
    query { alertColumnMetadata { fieldId filterTypes sortable groupable enumValues } }
    """
    r = _gql(client, query, allow_retry=True)
    return (r.get("data") or {}).get("alertColumnMetadata") or []


def available_actions(
    client: S1Client,
    *,
    scope_input: Dict[str, Any],
    filter_input: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """`alertAvailableActions`: list actions a caller can trigger.

    `scope_input` is required (use `scope(...)`). `filter_input` is an
    OrFilterSelectionInput (use `or_filter(...)`); pass None for "all
    alerts in scope". Returns `{data: [...], errors: [...]}`.
    """
    query = """
    query actions($filter: OrFilterSelectionInput, $scope: ScopeSelectorInput!) {
      alertAvailableActions(filter: $filter, scope: $scope) {
        data { id title type isDisabled disabledReason }
        errors { errorMessage }
      }
    }
    """
    variables = {"scope": scope_input, "filter": filter_input or {"or": []}}
    r = _gql(client, query, variables, allow_retry=True)
    return (r.get("data") or {}).get("alertAvailableActions") or {}


def alert_notes(client: S1Client, alert_id: str) -> List[Dict[str, Any]]:
    """`alertNotes`: list notes on an alert. Returns list of note dicts."""
    query = """
    query n($id: ID!) {
      alertNotes(alertId: $id) {
        data { id alertId text createdAt type author { fullName email } }
      }
    }
    """
    r = _gql(client, query, {"id": alert_id}, allow_retry=True)
    return ((r.get("data") or {}).get("alertNotes") or {}).get("data") or []


def alert_history(
    client: S1Client, alert_id: str, *, first: int = 50, after: Optional[str] = None
) -> Dict[str, Any]:
    """`alertHistory`: audit log. Connection shape."""
    query = """
    query h($id: ID!, $first: Int, $after: String) {
      alertHistory(alertId: $id, first: $first, after: $after) {
        edges { node { createdAt eventType eventText } cursor }
        pageInfo { hasNextPage endCursor }
        totalCount
      }
    }
    """
    r = _gql(client, query, {"id": alert_id, "first": first, "after": after}, allow_retry=True)
    return (r.get("data") or {}).get("alertHistory") or {}


def alert_timeline(
    client: S1Client, alert_id: str, *, first: int = 50, after: Optional[str] = None
) -> Dict[str, Any]:
    """`alertTimeline`: timeline view. Connection shape."""
    query = """
    query t($id: ID!, $first: Int, $after: String) {
      alertTimeline(alertId: $id, first: $first, after: $after) {
        edges { node { createdAt eventType eventText } cursor }
        pageInfo { hasNextPage endCursor }
        totalCount
      }
    }
    """
    r = _gql(client, query, {"id": alert_id, "first": first, "after": after}, allow_retry=True)
    return (r.get("data") or {}).get("alertTimeline") or {}


def alert_mitigation_action_results(client: S1Client, alert_id: str) -> List[Dict[str, Any]]:
    """`alertMitigationActionResults`: per-alert action outcomes."""
    query = """
    query m($id: ID!) {
      alertMitigationActionResults(alertId: $id) {
        data { id status mitigationActionType createdAt }
      }
    }
    """
    r = _gql(client, query, {"id": alert_id}, allow_retry=True)
    return ((r.get("data") or {}).get("alertMitigationActionResults") or {}).get("data") or []


def group_by_count(
    client: S1Client,
    field_ids: List[str],
    *,
    filters: Optional[List[Dict[str, Any]]] = None,
    limit: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """`alertGroupByCount`: faceted counts by one or more fields.

    Note: the backend marks this as deprecated in favour of `alertGroups`,
    but both are still live. Use `alert_groups()` for paginated output.
    """
    query = """
    query g($fieldIds: [String!]!, $filters: [FilterInput!], $limit: Int) {
      alertGroupByCount(fieldIds: $fieldIds, filters: $filters, limit: $limit) {
        data { fieldId hasNextPage values { value label count } }
      }
    }
    """
    variables = {"fieldIds": field_ids, "filters": filters or [], "limit": limit}
    r = _gql(client, query, variables, allow_retry=True)
    return ((r.get("data") or {}).get("alertGroupByCount") or {}).get("data") or []


def filters_count(
    client: S1Client,
    field_ids: List[str],
    *,
    filters: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """`alertFiltersCount`: facet value counts (used by UI sidebars)."""
    query = """
    query f($fieldIds: [String!]!, $filters: [FilterInput!]) {
      alertFiltersCount(fieldIds: $fieldIds, filters: $filters) {
        data { fieldId values { value label count } }
      }
    }
    """
    variables = {"fieldIds": field_ids, "filters": filters or []}
    r = _gql(client, query, variables, allow_retry=True)
    return ((r.get("data") or {}).get("alertFiltersCount") or {}).get("data") or []


def alert_groups(
    client: S1Client,
    group_by_field_id: str,
    *,
    filters: Optional[List[Dict[str, Any]]] = None,
    first: int = 20,
    after: Optional[str] = None,
) -> Dict[str, Any]:
    """`alertGroups`: group-by listing, connection shape."""
    query = """
    query ag($fid: String!, $filters: [FilterInput!], $first: Int, $after: String) {
      alertGroups(groupByFieldId: $fid, filters: $filters, first: $first, after: $after) {
        edges { node { value label count } cursor }
        pageInfo { hasNextPage endCursor }
        totalCount
      }
    }
    """
    variables = {
        "fid": group_by_field_id,
        "filters": filters or [],
        "first": first,
        "after": after,
    }
    r = _gql(client, query, variables, allow_retry=True)
    return (r.get("data") or {}).get("alertGroups") or {}


def autocomplete(
    client: S1Client, field_id: str, search_text: str, *, scope_input: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """`autocompleteOptions`: value suggestions for a field.

    Not every field supports autocomplete (the backend will refuse with
    "Field doesn't support auto-complete"); `search_text` must be ≥ 3 chars.
    """
    query = """
    query ac($fid: String!, $q: String!, $scope: ScopeSelectorInput) {
      autocompleteOptions(fieldId: $fid, searchText: $q, scope: $scope) {
        fieldId values { value count }
      }
    }
    """
    variables = {"fid": field_id, "q": search_text, "scope": scope_input}
    r = _gql(client, query, variables, allow_retry=True)
    return (r.get("data") or {}).get("autocompleteOptions") or {}


def view_data_availability(client: S1Client) -> List[Dict[str, Any]]:
    """`alertsViewDataAvailability`: which views have data."""
    query = """
    query { alertsViewDataAvailability { viewDataAvailability { viewType dataAvailable } } }
    """
    r = _gql(client, query, allow_retry=True)
    return ((r.get("data") or {}).get("alertsViewDataAvailability") or {}).get(
        "viewDataAvailability"
    ) or []


def ai_investigations(client: S1Client, alert_ids: List[str]) -> List[Dict[str, Any]]:
    """`aiInvestigations`: AI investigation status for the given alerts."""
    query = """
    query ai($ids: [ID!]!) {
      aiInvestigations(alertIds: $ids) {
        alertId status verdict timestamp purpleAiStatus
      }
    }
    """
    r = _gql(client, query, {"ids": alert_ids}, allow_retry=True)
    return (r.get("data") or {}).get("aiInvestigations") or []


def export_alerts_csv(
    client: S1Client,
    *,
    filters: Optional[List[Dict[str, Any]]] = None,
    view_type: str = "ALL",
) -> str:
    """`alertsCsvExport`: returns a CSV string."""
    query = """
    query ($filters: [FilterInput!], $viewType: ViewType!) {
      alertsCsvExport(filters: $filters, viewType: $viewType) { data }
    }
    """
    variables = {"filters": filters or [], "viewType": view_type}
    r = _gql(client, query, variables, allow_retry=True)
    return ((r.get("data") or {}).get("alertsCsvExport") or {}).get("data") or ""


def export_alert_history_csv(client: S1Client, alert_id: str) -> str:
    """`alertHistoryCsvExport`: CSV of audit events for one alert."""
    query = "query ($id: ID!) { alertHistoryCsvExport(alertId: $id) { data } }"
    r = _gql(client, query, {"id": alert_id}, allow_retry=True)
    return ((r.get("data") or {}).get("alertHistoryCsvExport") or {}).get("data") or ""


# --------------------------------------------------------------------------- mutations

def add_alert_note(
    client: S1Client,
    alert_id: str,
    text: str,
    *,
    plain_text: Optional[str] = None,
    content_type: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Create a note on an alert.

    Returns the full list of notes on the alert after the add (that's how
    AlertNotesListResponse works). Find your new note by matching the
    text, or by capturing the ids of notes before/after.
    """
    query = """
    mutation add($id: ID!, $text: String!, $plain: String, $type: ContentType) {
      addAlertNote(alertId: $id, text: $text, plainText: $plain, type: $type) {
        data { id alertId text createdAt type author { fullName } }
      }
    }
    """
    variables = {"id": alert_id, "text": text, "plain": plain_text, "type": content_type}
    r = _gql(client, query, variables)
    return ((r.get("data") or {}).get("addAlertNote") or {}).get("data") or []


def update_alert_note(
    client: S1Client,
    note_id: str,
    text: str,
    *,
    plain_text: Optional[str] = None,
    content_type: Optional[str] = None,
    wait_for_ready: bool = True,
    max_wait_seconds: int = 120,
) -> List[Dict[str, Any]]:
    """Edit an existing alert note.

    If `wait_for_ready` is True (default), retry on the
    "mgmt_note_id not set" error for up to `max_wait_seconds`, since
    freshly-created notes take ~30-90s before they can be edited.
    """
    query = """
    mutation upd($nid: ID!, $text: String!, $plain: String, $type: ContentType) {
      updateAlertNote(alertNoteId: $nid, text: $text, plainText: $plain, type: $type) {
        data { id alertId text createdAt }
      }
    }
    """
    variables = {"nid": note_id, "text": text, "plain": plain_text, "type": content_type}
    return _mutate_note_with_retry(
        client, query, variables, "updateAlertNote",
        wait_for_ready=wait_for_ready, max_wait_seconds=max_wait_seconds,
    )


def delete_alert_note(
    client: S1Client,
    note_id: str,
    *,
    wait_for_ready: bool = True,
    max_wait_seconds: int = 120,
) -> List[Dict[str, Any]]:
    """Delete an alert note (with the same eventual-consistency retry
    behaviour as `update_alert_note`)."""
    query = """
    mutation del($nid: ID!) {
      deleteAlertNote(alertNoteId: $nid) { data { id } }
    }
    """
    return _mutate_note_with_retry(
        client, query, {"nid": note_id}, "deleteAlertNote",
        wait_for_ready=wait_for_ready, max_wait_seconds=max_wait_seconds,
    )


def _mutate_note_with_retry(
    client: S1Client,
    query: str,
    variables: Dict[str, Any],
    root: str,
    *,
    wait_for_ready: bool,
    max_wait_seconds: int,
) -> List[Dict[str, Any]]:
    deadline = time.time() + max_wait_seconds
    backoff = 5
    while True:
        r = _gql(client, query, variables, raise_on_error=False)
        errors = r.get("errors") or []
        if not errors:
            return ((r.get("data") or {}).get(root) or {}).get("data") or []
        msg = errors[0].get("message") or ""
        if wait_for_ready and "mgmt_note_id" in msg and time.time() < deadline:
            time.sleep(backoff)
            backoff = min(backoff * 1.5, 30)
            continue
        raise UAMError(msg, errors)


def trigger_actions(
    client: S1Client,
    *,
    scope_input: Dict[str, Any],
    actions: List[Dict[str, Any]],
    filter_input: Optional[Dict[str, Any]] = None,
    view_type: str = "ALL",
    diagnose_failures: bool = True,
) -> Dict[str, Any]:
    """`alertTriggerActions`: run one or more actions against a filter.

    `actions` is a list of `TriggerActionInput` dicts. Example:
        [
          {"id": "S1/alert/statusUpdate",
           "payload": {"status": {"value": "RESOLVED"}}},
          {"id": "S1/alert/addNote",
           "payload": {"note": {"value": "Closed by automation"}}},
        ]

    `filter_input` is an OrFilterSelectionInput (use `or_filter(...)`).
    Passing `None` means "all alerts in scope"; USE WITH CAUTION.

    Returns the raw union payload, inspect `__typename`:
      * ActionsTriggered: `actions[]` with success/skip/failure lists.
      * TriggerActionsScheduled: `bulkActionTriggerId` for long jobs.
      * TriggerActionsError: `errors[]` with `errorMessage`.

    `ActionsTriggered` is NOT a success signal. It means the mutation was
    accepted; the per-alert outcome is in `success` / `skip` / `failure`. A
    refused write comes back as `ActionsTriggered` with the alert id under
    `failure`, so a caller that only watches for an exception reads a refusal
    as success. Pass the payload through `action_outcome()` instead of
    eyeballing it.

    With `diagnose_failures=True` (the default) any failure is annotated from
    `alertAvailableActions` under `resp["diagnosis"]`, which distinguishes
    "this caller may not trigger it here" from a state problem. See
    `explain_action_failure`.
    """
    query = """
    mutation trigger(
      $scope: ScopeSelectorInput!,
      $filter: OrFilterSelectionInput,
      $actions: [TriggerActionInput!]!,
      $viewType: ViewType!
    ) {
      alertTriggerActions(
        scope: $scope, filter: $filter, actions: $actions, viewType: $viewType
      ) {
        __typename
        ... on ActionsTriggered {
          actions {
            actionId
            success { id __typename }
            skip    { id __typename }
            failure { id errorMessage errorType __typename }
          }
        }
        ... on TriggerActionsError { errors { errorMessage } }
        ... on TriggerActionsScheduled { bulkActionTriggerId }
      }
    }
    """
    variables = {
        "scope": scope_input,
        "filter": filter_input,
        "actions": actions,
        "viewType": view_type,
    }
    r = _gql(client, query, variables)
    resp = (r.get("data") or {}).get("alertTriggerActions") or {}

    # Auto-diagnose refusals. The mutation's own errorMessage is not a reliable
    # statement of cause: a `statusUpdate` that is simply NOT OFFERED for this
    # alert type comes back as "Missing UAM manage permissions", which reads as
    # a token-scope problem and is not one. The same token, same scope, same
    # code path applies that action to a native alert. So on any failure, ask
    # `alertAvailableActions` (the authoritative capability query) and attach
    # what it says, rather than letting the caller quote the misleading string.
    if diagnose_failures and _has_failures(resp):
        # Diagnose the alerts that ACTUALLY failed, not the whole filter.
        # `alertAvailableActions` is filtered by alert type as well as by the
        # caller's permissions, so over a filter matching heterogeneous alerts a
        # single broad capability map would explain one alert's refusal with
        # another alert's capabilities, confidently and wrongly. The mutation
        # already hands back the failing ids in `actions[].failure[].id`; narrow
        # to those. Fall back to the original scope only when the response
        # carried no ids, which keeps a partial answer better than none.
        failed_ids = _failed_alert_ids(resp)
        diag_filter = (or_filter([build_filter(fieldId="id",
                                               stringIn={"values": failed_ids})])
                       if failed_ids else filter_input)
        try:
            resp["diagnosis"] = explain_action_failure(
                client, scope_input=scope_input, filter_input=diag_filter,
                action_ids=[a.get("id") for a in actions])
            if failed_ids:
                resp["diagnosis"]["diagnosed_alert_ids"] = failed_ids
        except Exception as e:                                  # never mask the
            resp["diagnosis"] = {"error": f"could not query "  # original result
                                          f"alertAvailableActions: {e}"}
    return resp


def _has_failures(resp: Dict[str, Any]) -> bool:
    if resp.get("__typename") != "ActionsTriggered":
        return False
    return any(a.get("failure") for a in (resp.get("actions") or []))


def _failed_alert_ids(resp: Dict[str, Any]) -> List[str]:
    """The alert ids the mutation reported as failed, de-duplicated, in order."""
    seen, out = set(), []
    for a in (resp.get("actions") or []):
        for f in (a.get("failure") or []):
            i = f.get("id")
            if i and i not in seen:
                seen.add(i)
                out.append(i)
    return out


def explain_action_failure(
    client: S1Client,
    *,
    scope_input: Dict[str, Any],
    filter_input: Optional[Dict[str, Any]] = None,
    action_ids: List[Optional[str]],
) -> Dict[str, Any]:
    """Say why an action was refused, from `alertAvailableActions`.

    Three distinct outcomes, which the mutation's error string conflates:

    * `not_offered`  this caller cannot trigger it on this alert. The list is
      filtered by the caller's permissions AND the alert type: a token can be
      offered `statusUpdate` on a native STAR alert and not on one ingested via
      `/v1/alerts`, while a console user session performs it on either. Check
      the service user's UAM permissions; it does not mean "impossible".
    * `disabled`     offered but disabled, with the API's own
      `disabledReason` (measured: `INCIDENT_ACTIONS_ONLY_AVAILABLE_FROM_SITE_VIEW`
      for the incident actions under ACCOUNT scope, enabled under SITE).
    * `offered`      the action IS available here, so the refusal is something
      else, and a genuine permission or state problem is worth escalating.

    Returns `{"<action id>": {"state": ..., "reason": ...}, ...}` plus
    `available` listing everything the API offered, which is the fastest way to
    see what this alert can actually do.
    """
    r = available_actions(client, scope_input=scope_input,
                          filter_input=filter_input)
    offered = {a.get("id"): a for a in (r.get("data") or [])}
    out: Dict[str, Any] = {"available": sorted(k for k in offered if k)}
    for aid in action_ids:
        if aid not in offered:
            out[aid] = {
                "state": "not_offered",
                "reason": ("this caller cannot trigger it on this alert. The "
                           "list is filtered by the caller's permissions as "
                           "well as the alert type, so check the service "
                           "user's UAM permissions; a console user session may "
                           "still be able to perform it"),
            }
        elif offered[aid].get("isDisabled"):
            out[aid] = {"state": "disabled",
                        "reason": offered[aid].get("disabledReason")}
        else:
            out[aid] = {"state": "offered",
                        "reason": ("available here, so the refusal is not "
                                   "availability; treat the mutation error as "
                                   "the real cause")}
    return out


# --------------------------------------------------------------------------- convenience wrappers

def action_outcome(resp: Dict[str, Any]) -> Dict[str, Any]:
    """Reduce an `alertTriggerActions` payload to per-action pass/fail.

    Exists because the payload's shape invites a false positive: the mutation
    returns `ActionsTriggered` whether or not the write applied, and the
    refusal is buried in `actions[].failure[]`. Callers that treated "no
    exception" as success reported a resolved alert that was still NEW.

    Returns::

        {"applied": bool,
         "typename": "ActionsTriggered",
         "actions": [{"actionId": ..., "ok": [ids], "skipped": [ids],
                      "failed": [{"id": ..., "errorMessage": ...}]}],
         "errors": ["..."]}

    `applied` is True only when every action reported at least one success and
    no failures. A `TriggerActionsScheduled` payload (long bulk job) yields
    `applied=False` with the trigger id in `errors`, because the write has not
    happened yet and the caller must poll.
    """
    tn = resp.get("__typename")
    out: Dict[str, Any] = {"applied": False, "typename": tn,
                           "actions": [], "errors": []}

    if tn == "TriggerActionsError":
        out["errors"] = [e.get("errorMessage") for e in (resp.get("errors") or [])]
        return out
    if tn == "TriggerActionsScheduled":
        out["errors"] = [f"scheduled as bulk job "
                         f"{resp.get('bulkActionTriggerId')}, outcome unknown "
                         f"until polled"]
        return out

    acts = resp.get("actions") or []
    for a in acts:
        ok = [d.get("id") for d in (a.get("success") or [])]
        skipped = [d.get("id") for d in (a.get("skip") or [])]
        # errorType is the fallback the MCP's uamSetStatus already uses: some
        # failures carry a type and no message.
        failed = [{"id": d.get("id"),
                   "errorMessage": (d.get("errorMessage") or d.get("errorType")
                                    or "unknown error"),
                   "errorType": d.get("errorType")}
                  for d in (a.get("failure") or [])]
        out["actions"].append({"actionId": a.get("actionId"), "ok": ok,
                               "skipped": skipped, "failed": failed})
        # Append the availability diagnosis when trigger_actions attached one,
        # so the caller's log line carries the real cause instead of only the
        # mutation's misleading errorMessage.
        diag = (resp.get("diagnosis") or {}).get(a.get("actionId")) or {}
        suffix = ""
        if diag.get("state") in ("not_offered", "disabled"):
            suffix = (f" [alertAvailableActions: {diag['state']}"
                      + (f", {diag['reason']}" if diag.get("reason") else "")
                      + "]")
        for f in failed:
            out["errors"].append(f"{a.get('actionId')}: {f['errorMessage']} "
                                 f"(id={f['id']}){suffix}")
    out["applied"] = bool(acts) and all(
        a["ok"] and not a["failed"] for a in out["actions"])
    return out


def set_alert_status(
    client: S1Client,
    *,
    scope_input: Dict[str, Any],
    alert_ids: List[str],
    status: str,
    note: Optional[str] = None,
) -> Dict[str, Any]:
    """Convenience wrapper: status update (+ optional note) on a specific
    set of alerts. Builds the or/and filter for the caller.

    `status` must be a valid enum value for the alert status field, see
    `column_metadata()` for the enum list. Common: NEW, IN_PROGRESS,
    RESOLVED.
    """
    filt = or_filter([build_filter(fieldId="id", stringIn={"values": alert_ids})])
    actions: List[Dict[str, Any]] = [
        {"id": "S1/alert/statusUpdate", "payload": {"status": {"value": status}}}
    ]
    if note:
        actions.append({"id": "S1/alert/addNote", "payload": {"note": {"value": note}}})
    return trigger_actions(
        client, scope_input=scope_input, actions=actions, filter_input=filt
    )


# The `AnalystVerdict` enum, introspected (20 values; see
# references/UNIFIED_ALERTS.md). TRUE_POSITIVE and FALSE_POSITIVE are group
# headers in the console's verdict picker, not values, and there is no
# SUSPICIOUS.
ANALYST_VERDICTS = (
    "UNDEFINED",
    "TRUE_POSITIVE_MALWARE",
    "TRUE_POSITIVE_UNAUTHORIZED_ACCESS",
    "TRUE_POSITIVE_DATA_EXFILTRATION",
    "TRUE_POSITIVE_INSIDER_THREAT",
    "TRUE_POSITIVE_PHISHING_ATTACK",
    "TRUE_POSITIVE_ADVANCED_PERSISTENT_THREAT",
    "TRUE_POSITIVE_DENIAL_OF_SERVICE",
    "TRUE_POSITIVE_RANSOMWARE",
    "TRUE_POSITIVE_POLICY_VIOLATION",
    "TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS",
    "TRUE_POSITIVE_BENIGN",
    "TRUE_POSITIVE_UNDEFINED",
    "TRUE_POSITIVE_EXPLOITATION_TOOLS",
    "TRUE_POSITIVE_PUA_ADWARE",
    "FALSE_POSITIVE_BENIGN",
    "FALSE_POSITIVE_BENIGN_BUT_SUSPICIOUS",
    "FALSE_POSITIVE_SYSTEM_ERROR",
    "FALSE_POSITIVE_USER_ERROR",
    "FALSE_POSITIVE_UNDEFINED",
)


def set_analyst_verdict(
    client: S1Client,
    *,
    scope_input: Dict[str, Any],
    alert_ids: List[str],
    verdict: str,
    note: Optional[str] = None,
) -> Dict[str, Any]:
    """Convenience wrapper: analyst-verdict update on specific alerts.

    `verdict` must be one of the 20 `AnalystVerdict` values in
    `ANALYST_VERDICTS`:

      * `UNDEFINED` (clears the verdict);
      * `TRUE_POSITIVE_` + MALWARE, UNAUTHORIZED_ACCESS, DATA_EXFILTRATION,
        INSIDER_THREAT, PHISHING_ATTACK, ADVANCED_PERSISTENT_THREAT,
        DENIAL_OF_SERVICE, RANSOMWARE, POLICY_VIOLATION,
        BENIGN_BUT_SUSPICIOUS, BENIGN, UNDEFINED, EXPLOITATION_TOOLS,
        PUA_ADWARE;
      * `FALSE_POSITIVE_` + BENIGN, BENIGN_BUT_SUSPICIOUS, SYSTEM_ERROR,
        USER_ERROR, UNDEFINED.

    `TRUE_POSITIVE` and `FALSE_POSITIVE` alone are console group headers, not
    values, and there is no `SUSPICIOUS`. Anything outside the enum raises
    ValueError before a request is sent.
    """
    if verdict not in ANALYST_VERDICTS:
        raise ValueError(
            f"verdict {verdict!r} is not an AnalystVerdict value. Use one of: "
            + ", ".join(ANALYST_VERDICTS)
        )
    filt = or_filter([build_filter(fieldId="id", stringIn={"values": alert_ids})])
    actions: List[Dict[str, Any]] = [
        {"id": "S1/alert/analystVerdictUpdate", "payload": {"analystVerdict": {"value": verdict}}}
    ]
    if note:
        actions.append({"id": "S1/alert/addNote", "payload": {"note": {"value": note}}})
    return trigger_actions(
        client, scope_input=scope_input, actions=actions, filter_input=filt
    )


def resolve_user_id(
    client: S1Client,
    *,
    user_id: Optional[Any] = None,
    user_email: Optional[str] = None,
) -> str:
    """Return the numeric console user id to send in `S1/alert/assignUser`.

    `AssignUserInput` has one field, `value: Long`; the console sends the id as
    a string. A `user_id` is validated and returned as a string. A
    `user_email` is looked up with `GET /web/api/v2.1/users?email=<email>`
    and must match exactly one user (case-insensitive), the same rule the
    MCP's `uam_assign_alert` applies.
    """
    if user_id is not None and str(user_id).strip() != "":
        uid = str(user_id).strip()
        if not uid.isdigit() or len(uid) > 20:
            raise ValueError(
                f"user_id must be a numeric console user id (got {user_id!r})"
            )
        return uid
    email = (user_email or "").strip()
    if "@" not in email:
        raise ValueError("Pass user_id (numeric console user id) or user_email.")
    res = client.get("/web/api/v2.1/users", params={"email": email, "limit": 10})
    matches = [
        u for u in (res.get("data") or [])
        if str(u.get("email") or "").lower() == email.lower()
    ]
    if len(matches) != 1:
        raise ValueError(
            f"No unique console user with email {email} is visible to this token "
            f"(found {len(matches)}). Pass user_id instead "
            "(GET /web/api/v2.1/users lists ids)."
        )
    return str(matches[0].get("id"))


def assign_alerts(
    client: S1Client,
    *,
    scope_input: Dict[str, Any],
    alert_ids: List[str],
    user_id: Optional[Any] = None,
    user_email: Optional[str] = None,
    unassign: bool = False,
) -> Dict[str, Any]:
    """Convenience wrapper: assign a set of alerts to a user, or unassign.

    Sends what the console sends: action `S1/alert/assignUser` with payload
    `{"assignUser": {"value": "<numeric user id as a string>"}}`, or
    `{"assignUser": {"value": None}}` to unassign. Pass exactly one of
    `user_id`, `user_email` (resolved with `resolve_user_id`) or
    `unassign=True`. The older `{"assignUser": {"userEmail": ...}}` payload is
    a GraphQL ValidationError (`AssignUserInput` has no `userEmail` field).
    """
    given = sum([
        user_id is not None and str(user_id).strip() != "",
        bool(user_email),
        unassign is True,
    ])
    if given != 1:
        raise ValueError(
            "assign_alerts: pass exactly one of user_id, user_email, or unassign=True."
        )
    value = None if unassign else resolve_user_id(
        client, user_id=user_id, user_email=user_email)
    filt = or_filter([build_filter(fieldId="id", stringIn={"values": alert_ids})])
    actions = [
        {"id": "S1/alert/assignUser", "payload": {"assignUser": {"value": value}}}
    ]
    return trigger_actions(
        client, scope_input=scope_input, actions=actions, filter_input=filt
    )
