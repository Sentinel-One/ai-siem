# Deep Visibility

9 endpoints.

**The query endpoints in this tag are deprecated.** They stop working on or after 2027-02-15 on standard SaaS consoles and 2027-04-26 on GovCloud; self-hosted consoles are not affected (KB 000012014). Use the Long Running Query (LRQ) tag instead: `POST /sdl/v2/api/queries` with `queryType="LOG"` (S1QL) or `queryType="PQ"` (PowerQuery), poll `GET /sdl/v2/api/queries/{id}` echoing the `X-Dataset-Query-Forward-Tag` response header, and DELETE when done. LRQ takes Bearer auth, not ApiToken. See `Long_Running_Query.md` and the `powerquery` skill for the runner. `GET /dv/fetch-file` (file download) is the one endpoint in this tag that is not deprecated.

## `POST /web/api/v2.1/dv/cancel-query`

**[DEPRECATED] Cancel Running Query**
`operationId`: `_web_api_dv_cancel-query_post`

Stop a Deep Visibility Query by queryId. The body is {"queryID":"string_ID"}. Get the ID of the Deep Visibility query or Power Query from "init-query". See "Create Query and get QueryId".<br> Deep Visibility requires Complete SKU.

Required permissions: `SDL Data.viewEdr`

Parameters:

- `body` [body, deep_visibility.deep_visibility_v2_schemas_DeepVisibilityQueryIdRequestSchema]:
  Body fields: `queryId` required.

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/dv/events`

**[DEPRECATED] Get Events**
`operationId`: `_web_api_dv_events_get`

Get all Deep Visibility events from a queryId. You can use this command to send a sub-query, a new query to run on these events. Get the ID from "init-query". See "Create Query and get QueryId". <br>For complete documentation, see Query Syntax in the Knowledge Base (support.sentinelone.com) or the Console Help.

Required permissions: `SDL Data.viewEdr`

Parameters:

- `skip` [query, integer]: Skip first number of items (0-1000). To iterate over more than 1000 items,  use "cursor". Example: "150".
- `limit` [query, integer]: Limit number of returned items (1-1000). Example: "10".
- `cursor` [query, string]: Cursor position returned by the last request. Should be used instead of skip. cursor currently supports sort by with createdAt, pid, processStartTime
- `subQuery` [query, string]: Create a sub query to run on the data that was already pulled
- `queryId` [query, string] **required**: QueryId obtained when creating a query under Create Query. Example: "q1xx2xx3".
- `sortBy` [query, string]: Events sorted by field. Example: "createdAt".
- `sortOrder` [query, string] (enum: asc, desc): Event sorting order. Example: "asc".

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `POST /web/api/v2.1/dv/events/pq`

**[DEPRECATED] Create a Power Query and Get QueryId**
`operationId`: `_web_api_dv_events_pq_post`

Start a Deep Visibility Power Query, get back status and potential results (ping afterwards using the queryId if query has not finished)

Required permissions: `SDL Data.viewEdr`

Parameters:

- `body` [body, deep_visibility.deep_visibility_v2_schemas_DeepVisibilityPQRequestSchema]:
  Body fields: `accountIds`; `siteIds`; `query` required; `fromDate` required; `toDate` required; `limit`.

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/dv/events/pq-ping`

**[DEPRECATED] Ping a Power Query if results haven't been retrieved**
`operationId`: `_web_api_dv_events_pq-ping_get`

Ping a Deep Visibility Power Query using the queryId if results have not returned from an initial Power Query or a previous ping.<br>Use pq-ping soon after initiating a Power Query via the /web/api/v2.1/dv/events/pq endpoint. <br>It is recommended to create a script that initiates the Power Query and then pings the query every few seconds to check the status and retrieve results when they are ready. <br>If the ping is run after a significant delay, it may result in a 503 Service Unavailable response. This indicates that the results are no longer available due to cache eviction.

Required permissions: `SDL Data.viewEdr`

Parameters:

- `queryId` [query, string]: QueryId query param

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/dv/events/{event_type}`

**[DEPRECATED] Get Events By Type**
`operationId`: `_web_api_dv_events_{event_type}_get`

Get Deep Visibility results from the query that matches the given event type. Valid event_type values below shown as "event_type - (objectTypes)":<br> process - (Process Exit, Process Modification, Process Creation, Duplicate Process Handle, Duplicate Thread Handle, Open Remote Process Handle, Remote Thread Creation, Remote Process Termination, Command Script)<br> ip - (IP Connect, IP Listen)<br> file - (File Modification, File Creation, File Scan, File Deletion, File Rename, Pre Execution Detection)<br> logins - (Login, Logout)<br> url - (GET, OPTIONS, POST, PUT, DELETE, CONNECT, HEAD)<br> dns - (DNS Resolved, DNS Unresolved)<br> scheduled_task - (Task Register, Task Update, Task Start, Task Trigger, Task Delete)<br> registry - (Registry Key Create, Registry Key Rename, Registry Key Delete, Registry Key Export, Registry Key Security Changed, Registry Key Import, Registry Value Modified, Registry Value Create, Registry Value Delete)<br> indicators - (Behavioral Indicators)<br> module - (Module Load)

Required permissions: `SDL Data.viewEdr`

Parameters:

- `event_type` [path, string] **required**: Event type for Autocomplete
- `skip` [query, integer]: Skip first number of items (0-1000). To iterate over more than 1000 items,  use "cursor". Example: "150".
- `limit` [query, integer]: Limit number of returned items (1-1000). Example: "10".
- `cursor` [query, string]: Cursor position returned by the last request. Should be used instead of skip. cursor currently supports sort by with createdAt, pid, processStartTime
- `subQuery` [query, string]: Create a sub query to run on the data that was already pulled
- `queryId` [query, string] **required**: QueryId obtained when creating a query under Create Query. Example: "q1xx2xx3".
- `sortBy` [query, string]: Events sorted by field. Example: "createdAt".
- `sortOrder` [query, string] (enum: asc, desc): Event sorting order. Example: "asc".

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/dv/fetch-file`

**Download source process file**
`operationId`: `_web_api_dv_fetch-file_get`

Download the source process file associated with a Deep Visibility event.

Required permissions: `Deep Visibility.fileFetch`

Parameters:

- `downloadToken` [query, string] **required**: Download token

Responses: 404 File not found, 400 Invalid user input received. See error details for further i, 200 Success, 401 Unauthorized access - please sign in and retry.

## `POST /web/api/v2.1/dv/init-query`

**[DEPRECATED] Create Query and Get QueryId**
`operationId`: `_web_api_dv_init-query_post`

Start a Deep Visibility Query and get the queryId. You can use the queryId for other commands, such as Get Events and Get Query Status. For complete query syntax, see Query Syntax in the Knowledge Base (community.sentinelone.com) or the Console Help. Only SentinelOne Deep Visibility Query Language (S1QL 1.0) syntax is supported. SentinelOne Deep Visibility extends the ActiveEDR capabilities, with full visibility into endpoint data and threat hunting.  Its kernel-based monitoring searches across endpoints for all indicators of compromise (IOC). <br>Note: From Management version Rio (February 2022) the default of "isVerbose" is "false" instead of "true".<br>Deep Visibility requires Complete SKU.

Required permissions: `SDL Data.viewEdr`

Parameters:

- `body` [body, deep_visibility.deep_visibility_v2_schemas_DeepVisibilityApiRequestSchema]:
  Body fields: `accountIds`; `siteIds`; `query` required; `queryType`; `fromDate` required; `toDate` required; `timeFrame`; `limit`; `isVerbose`.

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/dv/process-state`

**[DEPRECATED] Get Process State**
`operationId`: `_web_api_dv_process-state_get`

Get details of all Deep Visibility processes from a queryId.To get the ID from "init-query". See "Create Query and get QueryId".

Required permissions: `SDL Data.viewEdr`

Parameters:

- `skip` [query, integer]: Skip first number of items (0-1000). To iterate over more than 1000 items,  use "cursor". Example: "150".
- `limit` [query, integer]: Limit number of returned items (1-1000). Example: "10".
- `cursor` [query, string]: Cursor position returned by the last request. Use to iterate over more than 1000 items. Example: "YWdlbnRfaWQ6NTgwMjkzODE=".
- `queryId` [query, string] **required**: QueryId obtained when creating a query under Create Query. Example: "q1xx2xx3".
- `sortBy` [query, string]: Events sorted by field. Example: "SrcProcStartTime".
- `sortOrder` [query, string] (enum: asc, desc): Event sorting order. Example: "asc".

Responses: 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/dv/query-status`

**[DEPRECATED] Get Query Status**
`operationId`: `_web_api_dv_query-status_get`

Get that status of a Deep Visibility Query. When the status is FINISHED, you can get the results with the queryId in "Get Events".<br>Deep Visibility requires Complete SKU.<br>Rate limit: 1 call per second for each different user token. <br>responseState can return these values: EMPTY_RESULTS, EVENTS_RUNNING, FAILED, FAILED_CLIENT, FINISHED, PLANNING, PROCESS_RUNNING, QUERY_CANCEL, QUERY_EXPIRED, QUERY_NOT_FOUND, QUERY_RUNNING, RUNNING, TIMED_OUT.

Required permissions: `SDL Data.viewEdr`

Parameters:

- `queryId` [query, string] **required**: QueryId obtained when creating a query under Create Query. Example: "q1xx2xx3".

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.
