# Exclusion Hits

2 endpoints.

## `GET /web/api/v2.1/exclusion-hits`

**Get agent exclusion hit details**
`operationId`: `_web_api_exclusion-hits_get`

Returns a paginated list of agent exclusion hit details scoped to the caller's RBAC permissions. Grouping strategy is implicit: one row per (agent, exclusion) pair when fewer than two exclusionIds are supplied; one row per agent (with all matched exclusions listed) when two or more exclusionIds are supplied.

Parameters:

- `accountIds` [query, array]:
- `siteIds` [query, array]:
- `groupIds` [query, array]:
- `agentId` [query, string]: Deprecated: use uuid
- `uuid` [query, string]: Agent UUID filter; takes precedence over agentId
- `exclusionIds` [query, array]:
- `fromDate` [query, string]:
- `toDate` [query, string]:
- `skip` [query, integer]:
- `limit` [query, integer]:
- `sortBy` [query, string] (enum: lastHitTime, totalHitCount, agentId, uuid):
- `sortOrder` [query, string] (enum: asc, desc):

Responses: 400 Invalid or out-of-range query parameters, 401 Unauthorized, 403 Caller lacks permission to the requested scope, 404 Not Found, 405 Method Not Allowed, 409 Conflict, 415 Unsupported Media Type, 422 Unprocessable Content, 429 Too Many Requests, 500 Unexpected server error, 200 Successful query, 503 Too many concurrent queries in flight; retry shortly, 504 Timed out waiting for an identical in-flight query; retry sh

## `GET /web/api/v2.1/exclusion-hits/summary`

**Get aggregated exclusion hit summary**
`operationId`: `_web_api_exclusion-hits_summary_get`

Parameters:

- `accountIds` [query, array]:
- `siteIds` [query, array]:
- `groupIds` [query, array]:
- `agentId` [query, string]:
- `exclusionIds` [query, array] **required**: At least one required
- `fromDate` [query, string]:
- `toDate` [query, string]:
- `skip` [query, integer]:
- `limit` [query, integer]:
- `sortBy` [query, string] (enum: lastHitTime, totalHitCount, agentId, uuid):
- `sortOrder` [query, string] (enum: asc, desc):

Responses: 400 Bad Request, 401 Unauthorized, 403 Forbidden, 404 Not Found, 405 Method Not Allowed, 409 Conflict, 415 Unsupported Media Type, 422 Unprocessable Content, 429 Too Many Requests, 500 Internal Server Error, 200 Successful query, 503 Too many concurrent queries in flight; retry shortly, 504 Timed out waiting for an identical in-flight query; retry sh
