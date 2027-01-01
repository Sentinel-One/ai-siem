# Graph Query Management

6 endpoints.

**Scope.** Every call here needs `accountIds`. Without it the console answers 403 code 4030010 "No permissions for requested scope found", which reads like a permission problem. On an account-level token, `siteIds` (alone or with `accountIds`) also returned 403 4030010; use `accountIds`.

**Saving a Graph Explorer query.** The console saves, lists, renames and deletes Graph Explorer queries through the console GraphQL endpoint, `POST /web/api/v2.1/graphql`, and an API token can do the same:

| Step | Operation |
|---|---|
| Create | `createEntityDbSavedQuery(type: SAVED, input: {name, query}, scope: {scopeId, scopeType: SITE or ACCOUNT})` |
| List | `entityDbSavedQueries(type: SAVED, search, scope, first)`, nodes under `edges[].node` |
| Rename or edit | `updateEntityDbSavedQuery(type: SAVED, queryId, input: {name, query})` |
| Delete | `deleteEntityDbSavedQuery(queryId)` |
| Counts | `entityDbTypeCounts(scope)` returns `recent`, `saved`, `shared` |

`input.query` is a JSON string in the Graph Explorer format, for example `{"nodeType":"finding","where":{"property":"resource_type","operator":"equals","value":"Vulnerability"}}`. Errors come back as `EntityDbGraphqlErrorResponse` (`message`, `errorCode`) with HTTP 200, so check `__typename`. Saved queries belong to the user that saved them: a service user's token lists its own queries, not those a console user saved. Introspection is disabled on this endpoint. `mgmt-console-api/tests/test_xdr_graph_query_lifecycle.py` runs the round trip.

The REST `POST` below stores queries in a separate format: its `query` string must be a legacy query with a root value, which the spec does not describe, and queries saved through GraphQL do not appear in its `GET` listing. Prefer the GraphQL operations for new work.

## `GET /web/api/v2.1/xdr/graph-explorer/query/management/query`

**Get graph query list**
`operationId`: `_web_api_xdr_graph-explorer_query_management_query_get`

Get graph query list

Required permissions: `XDR Inventory.view`

Parameters:

- `skip` [query, integer]: Skip first number of items (0-1000). To iterate over more than 1000 items,  use "cursor".
- `groupIds` [query, array]: List of Group IDs to filter by
- `sortOrder` [query, string] (enum: asc, desc): Sort direction
- `accountIds` [query, array]: List of Account IDs to filter by
- `limit` [query, integer]: Limit number of returned items (1-1000)
- `version` [query, string]: Version
- `countOnly` [query, boolean]: If true, only total number of items will be returned, without any of the actual objects.
- `queryType` [query, string] (enum: saved, shared, suggested): Query type
- `name__contains` [query, string]: Free-text search filter by query name
- `siteIds` [query, array]: List of Site IDs to filter by
- `cursor` [query, string]: Cursor position returned by the last request. Use to iterate over more than 1000 items.
- `skipCount` [query, boolean]: If true, total number of items will not be calculated, which speeds up execution time.
- `sortBy` [query, string] (enum: name): The column to sort the results by.

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `POST /web/api/v2.1/xdr/graph-explorer/query/management/query`

**Save graph query**
`operationId`: `_web_api_xdr_graph-explorer_query_management_query_post`

Save graph query

Required permissions: `XDR Inventory.view`

Parameters:

- `accountIds` [query, array]: List of Account IDs to filter by
- `siteIds` [query, array]: List of Site IDs to filter by
- `groupIds` [query, array]: List of Group IDs to filter by
- `body` [body, v2_1.graph.query.schemas_QueryManagementUpdateSchema]:
  Body fields: `shared` required; `query` required; `queryDescription` required; `name` required.

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/xdr/graph-explorer/query/management/query/type-counts`

**Get graph query counts by type**
`operationId`: `_web_api_xdr_graph-explorer_query_management_query_type-counts_get`

Get graph query counts by type

Required permissions: `XDR Inventory.view`

Parameters:

- `accountIds` [query, array]: List of Account IDs to filter by
- `siteIds` [query, array]: List of Site IDs to filter by
- `groupIds` [query, array]: List of Group IDs to filter by

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `DELETE /web/api/v2.1/xdr/graph-explorer/query/management/query/{query_id}`

**Delete graph query**
`operationId`: `_web_api_xdr_graph-explorer_query_management_query_{query_id}_delete`

Delete graph query

Required permissions: `XDR Inventory.view`

Parameters:

- `accountIds` [query, array]: List of Account IDs to filter by
- `siteIds` [query, array]: List of Site IDs to filter by
- `groupIds` [query, array]: List of Group IDs to filter by
- `query_id` [path, string] **required**: Query ID

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `PUT /web/api/v2.1/xdr/graph-explorer/query/management/query/{query_id}`

**Update graph query**
`operationId`: `_web_api_xdr_graph-explorer_query_management_query_{query_id}_put`

Update graph query

Required permissions: `XDR Inventory.view`

Parameters:

- `accountIds` [query, array]: List of Account IDs to filter by
- `siteIds` [query, array]: List of Site IDs to filter by
- `groupIds` [query, array]: List of Group IDs to filter by
- `query_id` [path, string] **required**: Query ID
- `body` [body, v2_1.graph.query.schemas_QueryManagementUpdateSchema]:
  Body fields: `shared` required; `query` required; `queryDescription` required; `name` required.

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/xdr/graph-explorer/query/management/recent-queries`

**Get graph recent query list**
`operationId`: `_web_api_xdr_graph-explorer_query_management_recent-queries_get`

Get graph recent query list

Required permissions: `XDR Inventory.view`

Parameters:

- `accountIds` [query, array]: List of Account IDs to filter by
- `siteIds` [query, array]: List of Site IDs to filter by
- `limit` [query, integer]: Limit number of returned items
- `groupIds` [query, array]: List of Group IDs to filter by

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.
