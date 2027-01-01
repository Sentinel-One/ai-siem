"""
Graph Explorer saved-query lifecycle round-trip test, REVERSIBLE.

The console saves Graph Explorer queries through the console GraphQL endpoint,
and so does this test:

    COUNT   query    entityDbTypeCounts(scope)
    CREATE  mutation createEntityDbSavedQuery(type: SAVED, input, scope)
    LIST    query    entityDbSavedQueries(type: SAVED, search, scope)
    UPDATE  mutation updateEntityDbSavedQuery(type: SAVED, queryId, input)
    DELETE  mutation deleteEntityDbSavedQuery(queryId)
    VERIFY  LIST again, expect the query gone

All on POST /web/api/v2.1/graphql. `input.query` is a JSON string in the Graph
Explorer format, for example
`{"nodeType":"finding","where":{"property":"resource_type","operator":"equals","value":"Vulnerability"}}`.
Saved queries belong to the user that saved them: an API token sees its own
service user's queries, not the ones a console user saved.

It also checks the REST listing, GET /web/api/v2.1/xdr/graph-explorer/query/management/query,
which needs `accountIds`: without it the console returns 403 4030010.

Saved queries do not affect agents, threats or detection logic.

Scope
-----
Pass --site-id (preferred) or --account-id. With neither, the token must reach
exactly one account, which is then used.

Usage
-----
    python tests/test_xdr_graph_query_lifecycle.py --site-id <siteId>
    python tests/test_xdr_graph_query_lifecycle.py --account-id <accountId>
    python tests/test_xdr_graph_query_lifecycle.py --site-id <siteId> --keep

Exit code 0 on success, non-zero on any step failure.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from s1_client import S1Client, S1APIError  # noqa: E402

RUN_TAG = f"smoke-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
QUERY_NAME = f"{RUN_TAG}-gq"
QUERY_NAME_UPDATED = f"{RUN_TAG}-gq-upd"

GQL = "/web/api/v2.1/graphql"
REST_LIST = "/web/api/v2.1/xdr/graph-explorer/query/management/query"
QUERY_STR = json.dumps(
    {"nodeType": "finding",
     "where": {"property": "resource_type", "operator": "equals", "value": "Vulnerability"}},
    separators=(",", ":"))

NODE_FIELDS = "id name query type scopePath nodeTypes"
ERR = "... on EntityDbGraphqlErrorResponse { message errorCode }"

M_CREATE = f"""mutation CreateSavedQuery($type: EntityDbSavedGraphQueryType!,
  $input: EntityDbSavedGraphQueryInput!, $scope: EntityDbScopeSelectorInput!) {{
  createEntityDbSavedQuery(type: $type, input: $input, scope: $scope) {{
    __typename ... on EntityDbSavedGraphQuery {{ {NODE_FIELDS} }} {ERR} }} }}"""
M_UPDATE = f"""mutation UpdateSavedQuery($type: EntityDbSavedGraphQueryType!, $queryId: ID!,
  $input: EntityDbSavedGraphQueryInput!) {{
  updateEntityDbSavedQuery(type: $type, queryId: $queryId, input: $input) {{
    __typename ... on EntityDbSavedGraphQuery {{ {NODE_FIELDS} }} {ERR} }} }}"""
M_DELETE = f"""mutation DeleteSavedQuery($queryId: ID!) {{
  deleteEntityDbSavedQuery(queryId: $queryId) {{
    __typename ... on EntityDbDeleteSavedGraphQueryResponse {{ queryId }} {ERR} }} }}"""
Q_LIST = f"""query GetSavedQueries($type: EntityDbSavedGraphQueryType!, $search: String,
  $scope: EntityDbScopeSelectorInput!, $first: Int) {{
  entityDbSavedQueries(type: $type, search: $search, scope: $scope, first: $first) {{
    __typename ... on EntityDbSavedGraphQueriesResponse {{ edges {{ node {{ {NODE_FIELDS} }} }} }}
    {ERR} }} }}"""
Q_COUNTS = f"""query GetTypeCounts($scope: EntityDbScopeSelectorInput!) {{
  entityDbTypeCounts(scope: $scope) {{
    __typename ... on EntityDbTypeCountsResponse {{ recent saved shared }} {ERR} }} }}"""


class StepError(RuntimeError):
    pass


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def resolve_scope(client: S1Client, account_id: Optional[str],
                  site_id: Optional[str]) -> Dict[str, str]:
    """Return {"scopeType", "scopeId", "accountId"}; the account id feeds the REST check."""
    if site_id:
        resp = client.get("/web/api/v2.1/sites", params={"siteIds": site_id, "limit": 1})
        sites = (resp.get("data") or {}).get("sites") or []
        if not sites:
            raise SystemExit(f"--site-id {site_id} is not visible to this token")
        return {"scopeType": "SITE", "scopeId": site_id, "accountId": str(sites[0]["accountId"])}
    if account_id:
        return {"scopeType": "ACCOUNT", "scopeId": account_id, "accountId": account_id}
    resp = client.get("/web/api/v2.1/accounts", params={"limit": 2})
    total = (resp.get("pagination") or {}).get("totalItems")
    accounts = resp.get("data") or []
    if total != 1 or len(accounts) != 1:
        raise SystemExit("this token reaches more than one account (or none): "
                         "pass --site-id or --account-id")
    aid = str(accounts[0]["id"])
    return {"scopeType": "ACCOUNT", "scopeId": aid, "accountId": aid}


def gql(client: S1Client, query: str, variables: Dict[str, Any], field: str) -> Dict[str, Any]:
    """Run one operation and return data[field]; raise StepError on any error shape."""
    resp = client.post(GQL, json_body={"query": query, "variables": variables})
    if resp.get("errors"):
        raise StepError(f"GraphQL errors: {resp['errors']}")
    out = (resp.get("data") or {}).get(field)
    if not isinstance(out, dict):
        raise StepError(f"no data.{field} in response")
    if out.get("__typename") == "EntityDbGraphqlErrorResponse":
        raise StepError(f"{field}: {out.get('errorCode')} {out.get('message')}")
    return out


def scope_var(scope: Dict[str, str]) -> Dict[str, str]:
    return {"scopeId": scope["scopeId"], "scopeType": scope["scopeType"]}


def list_saved(client: S1Client, scope: Dict[str, str], search: str) -> List[Dict[str, Any]]:
    out = gql(client, Q_LIST, {"type": "SAVED", "search": search, "first": 50,
                               "scope": scope_var(scope)}, "entityDbSavedQueries")
    return [e["node"] for e in out.get("edges") or []]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", help="run at this account")
    ap.add_argument("--site-id", help="run at this site (wins over --account-id)")
    ap.add_argument("--keep", action="store_true", help="skip delete after run")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"run_tag={RUN_TAG}  scope={scope['scopeType']}")

    query_id: Optional[str] = None
    try:
        # --- 0. REST listing needs accountIds ---
        _log(f"REST LIST: GET {REST_LIST}?accountIds=...")
        client.get(REST_LIST, params={"accountIds": scope["accountId"], "limit": 1})
        _log("REST LIST ok")

        # --- 1. COUNT ---
        before = gql(client, Q_COUNTS, {"scope": scope_var(scope)}, "entityDbTypeCounts")
        _log(f"COUNT ok: saved={before.get('saved')}")

        # --- 2. CREATE ---
        created = gql(client, M_CREATE, {"type": "SAVED",
                                         "input": {"name": QUERY_NAME, "query": QUERY_STR},
                                         "scope": scope_var(scope)}, "createEntityDbSavedQuery")
        query_id = created.get("id")
        if not query_id or created.get("name") != QUERY_NAME or created.get("type") != "SAVED":
            raise StepError(f"CREATE returned an unexpected object: {sorted(created)}")
        _log(f"CREATE ok: id={query_id}  nodeTypes={created.get('nodeTypes')}")

        # --- 3. LIST ---
        hits = list_saved(client, scope, RUN_TAG)
        if not any(q.get("id") == query_id for q in hits):
            raise StepError(f"LIST did not return the created query ({len(hits)} hit(s))")
        after = gql(client, Q_COUNTS, {"scope": scope_var(scope)}, "entityDbTypeCounts")
        if (after.get("saved") or 0) != (before.get("saved") or 0) + 1:
            raise StepError(f"COUNT saved went {before.get('saved')} -> {after.get('saved')}, "
                            "expected +1")
        _log(f"LIST ok: created query present; saved count +1")

        # --- 4. UPDATE (rename) ---
        updated = gql(client, M_UPDATE, {"type": "SAVED", "queryId": query_id,
                                         "input": {"name": QUERY_NAME_UPDATED, "query": QUERY_STR}},
                      "updateEntityDbSavedQuery")
        if updated.get("name") != QUERY_NAME_UPDATED:
            raise StepError("UPDATE did not return the new name")
        names = {q.get("id"): q.get("name") for q in list_saved(client, scope, RUN_TAG)}
        if names.get(query_id) != QUERY_NAME_UPDATED:
            raise StepError("UPDATE not visible on read-back")
        _log("UPDATE ok: rename visible on read-back")

        if args.keep:
            _log(f"KEEP flag set. Leaving query id={query_id}")
            query_id = None
            return 0

        # --- 5. DELETE ---
        deleted = gql(client, M_DELETE, {"queryId": query_id}, "deleteEntityDbSavedQuery")
        if deleted.get("queryId") != query_id:
            raise StepError("DELETE returned a different queryId")
        _log("DELETE ok")
        gone_id, query_id = query_id, None

        # --- 6. VERIFY ---
        if any(q.get("id") == gone_id for q in list_saved(client, scope, RUN_TAG)):
            raise StepError("VERIFY failed: query still listed after delete")
        _log("VERIFY ok: query removed")
    except (S1APIError, StepError) as e:
        status = getattr(e, "status", "")
        _log(f"FAILED: {status} {e}")
        return 1
    finally:
        if query_id:
            try:
                gql(client, M_DELETE, {"queryId": query_id}, "deleteEntityDbSavedQuery")
                _log(f"cleanup: deleted query id={query_id}")
            except (S1APIError, StepError) as e:
                _log(f"cleanup FAILED, delete query id={query_id} by hand: {e}")

    _log("Graph saved query lifecycle: COUNT, CREATE, LIST, UPDATE, DELETE, VERIFY, ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
