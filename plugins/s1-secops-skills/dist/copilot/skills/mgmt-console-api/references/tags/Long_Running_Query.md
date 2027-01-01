# Long Running Query

3 endpoints.

**Use this API for programmatic queries.** It replaces the Deep Visibility query endpoints (`/dv/init-query`, `/dv/query-status`, `/dv/events`, `/dv/events/pq`, `/dv/events/pq-ping`), which stop working on or after 2027-02-15 on standard SaaS consoles (KB 000012014). LRQ is asynchronous: launch, poll, then cancel. It runs on the console host and takes `Authorization: Bearer <token>`, the same token the Mgmt API sends as `ApiToken`; a launch with the `ApiToken` scheme returns HTTP 500. Echo the `X-Dataset-Query-Forward-Tag` header from the launch response on every later GET and DELETE. The body needs `queryType` (`"PQ"` or `"LOG"`), a scope (`tenant: false` with `accountIds` for one account or a list; `tenant: true` only on a single-account token or when the user asked for every account), `startTime`/`endTime`, and `pq.query` plus `pq.resultType` for PQ. One token sustains about 30 calls per second; above that, launches get 429, so retry them with backoff. See the `powerquery` skill's `references/lrq-api.md` for slicing and the measured rate table.

## `POST /sdl/v2/api/queries`

**Launch a query**
`operationId`: `_sdl_v2_api_queries_post`

Returns a `QueryResult` containing the query identifier, status, and, if the query completes immediately, the full result set in the `data` field. If the query is still processing, the `data` field will be null. Use the returned query id to poll the query via GET `/v2/api/queries/{id}` until results are available. Log queries have a default limit of 1000 events but by paginating can be used to return essentially unlimited results. Power query results are subject to the standard power query limits on row count and memory consumption. A successful response will also include a `X-Dataset-Query-Forward-Tag` header that must be applied to the subsequent Poll and Delete requests for routing. Authorization is accomplished via a Bearer service token in the request header. Service user tokens are not tied to a specific physical user. Learn more about service users here: <https://community.sentinelone.com/s/article/000005290>. Due to limitations, clicking "Run on console" may not work as expected, and the "Body Sample" may not be accurate because of polymorphism in the body. Refer to the "Body Schema" instead. Only one set of attributes like `log` or `pq` should be supplied, depending on the specified `queryType`.

Required permissions: `Skylight Query API.view`

Parameters:

- `body` [body, object]:
  Body fields: `accountIds`; `distribution` (facet, filter); `endTime`; `facetValues` (determineNumeric, filter, maxValues, name); `log` (ascending, cursor, filter, limit, exclusive); `plot` (autoAggregate, autoAlign, breakdownFacet, expression, filter, frequency, sliceWidth, slices); `pq` (frequency, query, resultType); `queryPriority`; `queryType` required; `scheme`; `startTime`; `tenant`; `topFacets` (determineNumeric, filter, numFacetsToReturn, numValuesToReturnPerFacet).

Responses: 200 Query launched successfully., 400 Bad Request. The request body is malformed or contains inval, 401 Unauthorized. Authentication is required or the provided cre, 403 Forbidden. The authenticated user does not have permission t, 429 Too Many Requests. Rate limit exceeded for this user, accoun, 500 Internal Server Error. An unexpected error occurred while pr

## `DELETE /sdl/v2/api/queries/{id}`

**Delete query**
`operationId`: `_sdl_v2_api_queries_{id}_delete`

Remove query from the list of launched queries. Clients are required to call this after their query is complete. Subsequent polls using specified token will return not found response. The `X-Dataset-Query-Forward-Tag` header value from the launch query response must be applied for routing. Authorization is accomplished via a Bearer service token in the request header. Service tokens are not tied to a specific user. Learn more about service users here: <https://community.sentinelone.com/s/article/000005290>. Due to limitations, clicking "Run on console" may not work as expected

Required permissions: `Skylight Query API.view`

Parameters:

- `id` [path, string] **required**: The unique query identifier
- `X-Dataset-Query-Forward-Tag` [header, string] **required**: routing header

Responses: 204 Query has been removed successfully, 400 Bad Request. Invalid query parameters., 401 Unauthorized. Authentication is required or the provided cre, 403 Forbidden. The authenticated user does not have permission t, 404 Not Found. No launched query found for the specified query i, 429 Too Many Requests. Rate limit exceeded for this user, accoun, 500 Internal Server Error. An unexpected error occurred while pr

## `GET /sdl/v2/api/queries/{id}`

**Poll query**
`operationId`: `_sdl_v2_api_queries_{id}_get`

Poll a previously launched query by its unique identifier. Responses will return a `QueryResult`. If the query has not yet completed, the `data` field will be null. Once the query completes, `data` will contain the full result set (up to configured limits). It is recommended to poll every second; queries expire after the configured TTL (default 30 seconds). The `X-Dataset-Query-Forward-Tag` header value from the launch query response must be applied for routing. Authorization is accomplished via a Bearer service token in the request header. Service tokens are not tied to a specific user. Learn more about service users here: <https://community.sentinelone.com/s/article/000005290>. Due to limitations, clicking "Run on console" may not work as expected

Required permissions: `Skylight Query API.view`

Parameters:

- `id` [path, string] **required**: The unique query identifier
- `lastStepSeen` [query, integer] **required**: The step to start return result from
- `X-Dataset-Query-Forward-Tag` [header, string] **required**: routing header

Responses: 200 Results retrieved successfully., 400 Bad Request. Invalid query parameters., 401 Unauthorized. Authentication is required or the provided cre, 403 Forbidden. The authenticated user does not have permission t, 404 Not Found. No launched query found for the combination of qu, 429 Too Many Requests. Rate limit exceeded for this user, accoun, 500 Internal Server Error. An unexpected error occurred while pr
