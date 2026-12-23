# Filters

18 endpoints.

## `GET /web/api/v2.1/filters`

**Get Filters**
`operationId`: `_web_api_filters_get`

Get the list of saved filters. See Save Filter. The response includes the ID of the filter, which you can use in other commands.

Required permissions: `Endpoints.view`

Parameters:

- `skip` [query, integer]: Skip first number of items (0-1000). To iterate over more than 1000 items,  use "cursor". Example: "150".
- `limit` [query, integer]: Limit number of returned items (1-1000). Example: "10".
- `cursor` [query, string]: Cursor position returned by the last request. Use to iterate over more than 1000 items. Example: "YWdlbnRfaWQ6NTgwMjkzODE=".
- `countOnly` [query, boolean]: If true, only total number of items will be returned, without any of the actual objects.
- `skipCount` [query, boolean]: If true, total number of items will not be calculated, which speeds up execution time.
- `sortBy` [query, string] (enum: id, name, createdAt, updatedAt): The column to sort the results by. Example: "id".
- `sortOrder` [query, string] (enum: asc, desc): Sort direction. Example: "asc".
- `siteIds` [query, array]: List of Site IDs to filter by. Example: "225494730938493804,225494730938493915".
- `accountIds` [query, array]: List of Account IDs to filter by. Example: "225494730938493804,225494730938493915".
- `query` [query, string]: Text query for filter's name. Example: "MyFilter".
- `includeGlobal` [query, boolean]: [DEPRECATED] Return global filters even when specific sites are selected
- `includeParents` [query, boolean]: Return filters from parent scope levels (Default: false)
- `includeChildren` [query, boolean]: Return filters from children scope levels (Default: false)
- `ids` [query, array]: A list of Filter IDs. Example: "225494730938493804,225494730938493915".

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `POST /web/api/v2.1/filters`

**Save Filter**
`operationId`: `_web_api_filters_post`

Save a new filter to get a list of matching endpoints. When you save a filter, you can run actions on the Agents as a set of objects or create a dynamic group (automatically adds new Agents that match the filter and drops Agents if they change to not match). For example, you can save a filter with {"data":{"filterFields":{"infected":true}}} to run kill and quarantine commands on all the Agents at once, or to create a group that holds currently infected endpoints. Best Practice: Set a scope for the new Saved Filter. Run "accounts", "sites", or "groups" to get the IDs for the scope.

**Name the scope in the body.** Send a top-level `filter` with the account or site the saved filter belongs to, as the console does: `{"data": {"name": "...", "filterFields": {...}}, "filter": {"siteIds": ["<siteId>"]}}` (or `accountIds`). Without it the request applies at global scope, which needs a global-level token; a site or account token gets 403 code 4030020. Read saved filters back with `GET /web/api/v2.1/filters?ids=<id>&siteIds=<siteId>` (or `accountIds`), and delete with `DELETE /web/api/v2.1/filters/{filter_id}?siteIds=<siteId>`. `mgmt-console-api/tests/test_saved_filter_lifecycle.py` runs the round trip.

Required permissions: `Endpoints.edit`

Parameters:

- `body` [body, filters.filters_NewFilterSchema]:
  Body fields: `data` required (name, filterFields, scopeLevel, siteId); `filter` (siteIds, accountIds).

Responses: 403 User is not allowed to perform this operation., 200 Filter successfully saved. Returns created object., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `POST /web/api/v2.1/filters/csv-filter`

**Upload CSV file**
`operationId`: `_web_api_filters_csv-filter_post`

Upload CSV file

Required permissions: `Endpoints.view`

Parameters:

- `agentFilterField` [formData, string] **required**: The property of the endpoint to filter by
- `excludeHeader` [formData, boolean] **required**: Set to True to exclude the column header
- `file` [formData, file] **required**: File

Responses: 400 Invalid user input received. See error details for further i, 200 Success, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/filters/dv`

**[DEPRECATED] Get Deep Visibility Filters**
`operationId`: `_web_api_filters_dv_get`

Get saved Deep Visibility queries with full data. See Save Deep Visibility Filters.The response includes the ID of the filter, which you can use in other commands.

Required permissions: `Deep Visibility.view`

Parameters:

- `skip` [query, integer]: Skip first number of items (0-1000). To iterate over more than 1000 items,  use "cursor". Example: "150".
- `limit` [query, integer]: Limit number of returned items (1-1000). Example: "10".
- `cursor` [query, string]: Cursor position returned by the last request. Use to iterate over more than 1000 items. Example: "YWdlbnRfaWQ6NTgwMjkzODE=".
- `countOnly` [query, boolean]: If true, only total number of items will be returned, without any of the actual objects.
- `skipCount` [query, boolean]: If true, total number of items will not be calculated, which speeds up execution time.
- `sortBy` [query, string] (enum: id, name, createdAt, updatedAt): The column to sort the results by. Example: "id".
- `sortOrder` [query, string] (enum: asc, desc): Sort direction. Example: "asc".
- `siteIds` [query, array]: List of Site IDs to filter by. Example: "225494730938493804,225494730938493915".
- `accountIds` [query, array]: List of Account IDs to filter by. Example: "225494730938493804,225494730938493915".
- `groupIds` [query, array]: List of Group IDs to filter by. Example: "225494730938493804,225494730938493915".
- `query` [query, string]: Text query for filter's name. Example: "MyFilter".
- `includeGlobal` [query, boolean]: [DEPRECATED] Return global filters even when specific sites are selected
- `includeParents` [query, boolean]: Return filters from parent scope levels (Default: false)
- `includeChildren` [query, boolean]: Return filters from children scope levels (Default: false)
- `ids` [query, array]: A list of Filter IDs. Example: "225494730938493804,225494730938493915".

Responses: 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `POST /web/api/v2.1/filters/dv`

**[DEPRECATED] Save Deep Visibility Filter**
`operationId`: `_web_api_filters_dv_post`

Save a Deep Visibility query with data as a filter, to get notifications of specific events sent to named recipients on a given frequency. The recipients must be Console users with permissions on the scope of the query. Notifications are sent through email: you must have an SMTP server configured in the SentinelOne solution (/settings/smtp see Set SMTP Settings). Deep Visibility requires a Complete SKU.

Required permissions: `Deep Visibility.create`

Parameters:

- `body` [body, filters.filters_NewDeepVisibilityFilterSchema]:
  Body fields: `data` required (name, filterFields, recipients, frequency, notifications); `filter` required (siteIds, accountIds, groupIds, scope_level).

Responses: 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `DELETE /web/api/v2.1/filters/dv/{filter_id}`

**[DEPRECATED] Delete Deep Visibility Filter**
`operationId`: `_web_api_filters_dv_{filter_id}_delete`

Delete a saved Deep Visibility query.

Required permissions: `Deep Visibility.delete`

Parameters:

- `filter_id` [path, string] **required**: Filter ID. Example: "225494730938493804".

Responses: 404 Filter not found, 403 User is not allowed to perform this operation., 200 Filter successfully deleted., 401 Unauthorized access - please sign in and retry.

## `PUT /web/api/v2.1/filters/dv/{filter_id}`

**[DEPRECATED] Update Deep Visibility Filter**
`operationId`: `_web_api_filters_dv_{filter_id}_put`

Change a saved Deep Visibility filter. To get the ID and fields to change, run Get Deep Visibility Filters.

Required permissions: `Deep Visibility.edit`

Parameters:

- `filter_id` [path, string] **required**: Filter ID. Example: "225494730938493804".
- `body` [body, filters.filters_NewDeepVisibilityFilterSchema]:
  Body fields: `data` required (name, filterFields, recipients, frequency, notifications); `filter` required (siteIds, accountIds, groupIds, scope_level).

Responses: 404 Filter not found, 403 User is not allowed to perform this operation., 200 Filter successfully updated. Returns updated object., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `DELETE /web/api/v2.1/filters/{filter_id}`

**Delete Filter**
`operationId`: `_web_api_filters_{filter_id}_delete`

Delete a saved filter.

Required permissions: `Endpoints.edit`

Parameters:

- `filter_id` [path, string] **required**: Filter ID. Example: "225494730938493804".

Responses: 404 Filter not found, 403 User is not allowed to perform this operation., 200 Filter successfully deleted., 401 Unauthorized access - please sign in and retry.

## `PUT /web/api/v2.1/filters/{filter_id}`

**Update Filter**
`operationId`: `_web_api_filters_{filter_id}_put`

Update an existing filter

Required permissions: `Endpoints.edit`

Parameters:

- `filter_id` [path, string] **required**: Filter ID. Example: "225494730938493804".
- `body` [body, filters.filters_UpdateFilterSchema]:
  Body fields: `data` required (name, filterFields).

Responses: 404 Filter not found, 403 User is not allowed to perform this operation., 200 Filter successfully updated. Returns updated object., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/saved-filters/filters`

**List saved table filters**
`operationId`: `_web_api_saved-filters_filters_get`

List the saved filters of a console table, such as Inventory or Alerts, at a site or account. This route accepts the API token only as `Authorization: Bearer <token>`; `ApiToken <token>` returns 401.

Parameters:

- `resourceType` [query, string] **required** (enum: inventoryinventoryTable, assets-surface-endpoint, alertsTable, alertsTable-endpointView, alertsTable-customAlertsView): Table the filters belong to, for example `inventoryinventoryTable` (Inventory) or `alertsTable` (Alerts).
- `siteIds` [query, string]: Site id to list filters for.
- `accountIds` [query, string]: Account id to list filters for.
- `includeParent` [query, boolean]: Also return filters saved at the parent scope.
- `limit` [query, integer]: Maximum number of filters to return.

Responses: 200 List of saved filters., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry., 403 User is not allowed to perform this operation.

## `POST /web/api/v2.1/saved-filters/filters`

**Save a table filter**
`operationId`: `_web_api_saved-filters_filters_post`

Save a filter for a console table, such as Inventory or Alerts, at a site or account. The response is the saved filter with its `id`. This route accepts the API token only as `Authorization: Bearer <token>`; `ApiToken <token>` returns 401.

Parameters:

- `body` [body, savedFilters.SavedFilterSchema] **required**:
  Body fields: `name` required; `fields` required; `scopeId` required; `scopeName` required; `resourceType` required; `isPrivate`.

Responses: 200 The saved filter., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry., 403 User is not allowed to perform this operation.

## `DELETE /web/api/v2.1/saved-filters/filters/{filter_id}`

**Delete a saved table filter**
`operationId`: `_web_api_saved-filters_filters_{filter_id}_delete`

Delete a saved table filter. Send an empty JSON object `{}` as the body. This route accepts the API token only as `Authorization: Bearer <token>`; `ApiToken <token>` returns 401.

Parameters:

- `filter_id` [path, string] **required**: Saved filter id.
- `body` [body, savedFilters.EmptyBody] **required**:

Responses: 200 The filter is deleted., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry., 403 User is not allowed to perform this operation.

## `PUT /web/api/v2.1/saved-filters/filters/{filter_id}`

**Rename a saved table filter**
`operationId`: `_web_api_saved-filters_filters_{filter_id}_put`

Rename a saved table filter. This route accepts the API token only as `Authorization: Bearer <token>`; `ApiToken <token>` returns 401.

Parameters:

- `filter_id` [path, string] **required**: Saved filter id.
- `body` [body, savedFilters.RenameSchema] **required**:
  Body fields: `name` required.

Responses: 200 The updated filter., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry., 403 User is not allowed to perform this operation.

## `GET /web/api/v2.1/xdr/filters`

**Get Filters**
`operationId`: `_web_api_xdr_filters_get`

Get the list of saved filters. See Save Filter. The response includes the ID of the filter, which you can use in other commands. The Inventory page in the Operations Center saves its filters through `/web/api/v2.1/saved-filters/filters` with `resourceType=inventoryinventoryTable`.

**Inventory saved filters use `/web/api/v2.1/saved-filters/filters`.** The Inventory page's Save filter, Load filter, Rename and Delete call that route. Create: `POST /web/api/v2.1/saved-filters/filters` with `{"name", "fields": {"name__FULLTEXT__exactMatch": {"name": "Asset Name", "selectedValues": [...], "displayValues": [...], "isNegated": false}}, "scopeId": "<siteId|accountId>", "scopeName": "site"|"account", "resourceType": "inventoryinventoryTable", "isPrivate": false}`. List: `GET ...?resourceType=inventoryinventoryTable&siteIds=<id>` (or `accountIds`). Rename: `PUT .../filters/{id}` with `{"name": "..."}`. Delete: `DELETE .../filters/{id}` with a `{}` body. The route takes the token as `Authorization: Bearer <token>` (the MCP tools and `S1Client` send it that way). Alert-table views use the same route with their own `resourceType` (`alertsTable`, `alertsTable-endpointView`). `mgmt-console-api/tests/test_dv_inventory_filter_lifecycle.py` runs the round trip.

Required permissions: `XDR Inventory.view`

Parameters:

- `skip` [query, integer]: Skip first number of items (0-1000). To iterate over more than 1000 items,  use "cursor".
- `sortOrder` [query, string] (enum: asc, desc): Sort direction
- `accountIds` [query, array]: List of Account IDs to filter by
- `query` [query, string]: Text query for filter's name
- `limit` [query, integer]: Limit number of returned items (1-1000)
- `includeChildren` [query, boolean]: Return filters from children scope levels (Default: false)
- `ids` [query, array]: A list of Filter IDs
- `includeParents` [query, boolean]: Return filters from parent scope levels (Default: false)
- `countOnly` [query, boolean]: If true, only total number of items will be returned, without any of the actual objects.
- `siteIds` [query, array]: List of Site IDs to filter by
- `cursor` [query, string]: Cursor position returned by the last request. Use to iterate over more than 1000 items.
- `skipCount` [query, boolean]: If true, total number of items will not be calculated, which speeds up execution time.
- `sortBy` [query, string] (enum: id, name, createdAt, updatedAt): The column to sort the results by.

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `POST /web/api/v2.1/xdr/filters`

**Save Filter**
`operationId`: `_web_api_xdr_filters_post`

Save a new filter to get a list of matching endpoints. When you save a filter, you can run actions on the Agents as a set of objects or create a dynamic group (automatically adds new Agents that match the filter and drops Agents if they change to not match). For example, you can save a filter with {"data":{"filterFields":{"infected":true}}} to run kill and quarantine commands on all the Agents at once, or to create a group that holds currently infected endpoints. Best Practice: Set a scope for the new Saved Filter. Run "accounts", "sites", or "groups" to get the IDs for the scope. The Inventory page in the Operations Center saves its filters through `/web/api/v2.1/saved-filters/filters` with `resourceType=inventoryinventoryTable`.

Required permissions: `XDR Inventory.edit`

Parameters:

- `body` [body, v2_1.config.schemas_NewFilterSchema]:
  Body fields: `data` required (filter, filterFields, name, scopeId, visibility, scopeLevel); `filter`.

Responses: 403 User is not allowed to perform this operation., 200 Filter successfully saved. Returns created object., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `DELETE /web/api/v2.1/xdr/filters/{filter_id}`

**Delete Filter**
`operationId`: `_web_api_xdr_filters_{filter_id}_delete`

Delete a saved filter. The Inventory page in the Operations Center saves its filters through `/web/api/v2.1/saved-filters/filters` with `resourceType=inventoryinventoryTable`.

Required permissions: `XDR Inventory.edit`

Parameters:

- `filter_id` [path, string] **required**: Filter ID

Responses: 404 Filter not found, 403 User is not allowed to perform this operation., 200 Filter successfully deleted., 401 Unauthorized access - please sign in and retry.

## `PUT /web/api/v2.1/xdr/filters/{filter_id}`

**Update Filter**
`operationId`: `_web_api_xdr_filters_{filter_id}_put`

Update an existing filter The Inventory page in the Operations Center saves its filters through `/web/api/v2.1/saved-filters/filters` with `resourceType=inventoryinventoryTable`.

Required permissions: `XDR Inventory.edit`

Parameters:

- `filter_id` [path, string] **required**: Filter ID
- `body` [body, v2_1.config.schemas_UpdateFilterSchema]:
  Body fields: `data` required (filterFields, name); `filter`.

Responses: 404 Filter not found, 403 User is not allowed to perform this operation., 200 Filter successfully updated. Returns updated object., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/xdr/private/filters/enriched`

**Filters with Metadata**
`operationId`: `_web_api_xdr_private_filters_enriched_get`

Get a list of saved endpoint filters, with enriched data. One of the fields in the response is the ID of each filter, which you will need in other commands.

Required permissions: `XDR Inventory.view`

Parameters:

- `skip` [query, integer]: Skip first number of items (0-1000). To iterate over more than 1000 items,  use "cursor".
- `sortOrder` [query, string] (enum: asc, desc): Sort direction
- `accountIds` [query, array]: List of Account IDs to filter by
- `query` [query, string]: Text query for filter's name
- `limit` [query, integer]: Limit number of returned items (1-1000)
- `includeChildren` [query, boolean]: Return filters from children scope levels (Default: false)
- `ids` [query, array]: A list of Filter IDs
- `includeParents` [query, boolean]: Return filters from parent scope levels (Default: false)
- `countOnly` [query, boolean]: If true, only total number of items will be returned, without any of the actual objects.
- `siteIds` [query, array]: List of Site IDs to filter by
- `cursor` [query, string]: Cursor position returned by the last request. Use to iterate over more than 1000 items.
- `skipCount` [query, boolean]: If true, total number of items will not be calculated, which speeds up execution time.
- `sortBy` [query, string] (enum: id, name, createdAt, updatedAt): The column to sort the results by.

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.
