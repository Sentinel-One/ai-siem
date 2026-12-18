# Datatables

8 endpoints.

**Auth.** These endpoints take `Authorization: Bearer <token>`, the same token the Mgmt API sends as `ApiToken`. The `ApiToken` scheme returns HTTP 500 "Header must start with Bearer". `s1_api_get` and `S1Client.request` pick the scheme from the path.

**Content format.** `GET .../datatables/{id}/content` takes `Accept: application/octet-stream` or `*/*`; `Accept: application/json` (the `S1Client` session default) returns 406. A table created from columns and rows returns the JSON document `{columnNames, rows}`; a table whose id ends in `.csv` is a CSV config file and returns CSV text, header row first. Readers must accept both. Create and put-content accept only the JSON document: CSV text gets 400 "request is not valid JSON".

## `GET /sdl/v2/api/datatables`

**List datatables**
`operationId`: `_sdl_v2_api_datatables_get`

Lists metadata for all datatables visible to the current user and given scope.

Required permissions: `Datatables.view`

Parameters:

- `x-request-id` [header, string]: Optional caller-supplied trace id. When present, it is used as the request's correlation id and is always included in the logged event attributes for this request.
- `S1-Scope` [header, string]: Optional scope override, of the form `<accountScopeId>:<siteScopeId>` or just `<accountScopeId>`. Determines whether the operation applies at global, account, or site scope.

Responses: 200 List of datatable metadata retrieved successfully., 401 Unauthorized. Authentication is required or the provided cre, 403 Forbidden. Either the user does not have the View Datatables, 500 Internal Server Error. An unexpected error occurred while pr

## `POST /sdl/v2/api/datatables`

**Create datatable**
`operationId`: `_sdl_v2_api_datatables_post`

Creates a new datatable with the given `id` and content.

Required permissions: `Datatables.manage`

Parameters:

- `id` [query, string] **required**: Unique identifier for the new datatable, for example `my-table.csv` or `my-table.json`. The `.csv`/`.json` suffix determines how the content is interpreted; it is not inferred from a `Content-Type` header. Must match `^[a-zA-Z0-9._-]{1,255}$` and must not already be in use.
- `description` [query, string]: Optional description of the datatable.
- `body` [body, string] **required**: Raw datatable content. CSV content is sanitized for security reasons.
- `x-request-id` [header, string]: Optional caller-supplied trace id. When present, it is used as the request's correlation id and is always included in the logged event attributes for this request.
- `S1-Scope` [header, string]: Optional scope override, of the form `<accountScopeId>:<siteScopeId>` or just `<accountScopeId>`. Determines whether the operation applies at global, account, or site scope.

Responses: 201 Datatable created successfully., 400 Bad Request. The `id` query parameter is missing, or `id` do, 401 Unauthorized. Authentication is required or the provided cre, 403 Forbidden. Either the user does not have the Manage Datatabl, 409 Conflict. A datatable with the specified `id` already exists, 500 Internal Server Error. An unexpected error occurred while pr

## `DELETE /sdl/v2/api/datatables/{id}`

**Delete datatable**
`operationId`: `_sdl_v2_api_datatables_{id}_delete`

Permanently deletes a datatable and its content.

Required permissions: `Datatables.manage`

Parameters:

- `id` [path, string] **required**: Unique identifier of the datatable.
- `x-request-id` [header, string]: Optional caller-supplied trace id. When present, it is used as the request's correlation id and is always included in the logged event attributes for this request.
- `S1-Scope` [header, string]: Optional scope override, of the form `<accountScopeId>:<siteScopeId>` or just `<accountScopeId>`. Determines whether the operation applies at global, account, or site scope.

Responses: 204 Datatable deleted successfully., 401 Unauthorized. Authentication is required or the provided cre, 403 Forbidden. Either the user does not have the Manage Datatabl, 404 Not Found. No datatable exists with the specified `id`., 500 Internal Server Error. An unexpected error occurred while pr

## `GET /sdl/v2/api/datatables/{id}`

**Get datatable**
`operationId`: `_sdl_v2_api_datatables_{id}_get`

Returns the metadata of a lookup table.

Required permissions: `Datatables.view`

Parameters:

- `id` [path, string] **required**: Unique identifier of the datatable.
- `x-request-id` [header, string]: Optional caller-supplied trace id. When present, it is used as the request's correlation id and is always included in the logged event attributes for this request.
- `S1-Scope` [header, string]: Optional scope override, of the form `<accountScopeId>:<siteScopeId>` or just `<accountScopeId>`. Determines whether the operation applies at global, account, or site scope.

Responses: 200 Datatable metadata retrieved successfully., 401 Unauthorized. Authentication is required or the provided cre, 403 Forbidden. Either the user does not have the View Datatables, 404 Not Found. No datatable exists with the specified `id`., 500 Internal Server Error. An unexpected error occurred while pr

## `PATCH /sdl/v2/api/datatables/{id}`

**Update datatable description**
`operationId`: `_sdl_v2_api_datatables_{id}_patch`

Updates the description of an existing datatable. Does not modify content.

Required permissions: `Datatables.manage`

Parameters:

- `id` [path, string] **required**: Unique identifier of the datatable.
- `body` [body, v2_1.datatables.schemas_DatatableUpdateRequest] **required**:
  Body fields: `description`.
- `x-request-id` [header, string]: Optional caller-supplied trace id. When present, it is used as the request's correlation id and is always included in the logged event attributes for this request.
- `S1-Scope` [header, string]: Optional scope override, of the form `<accountScopeId>:<siteScopeId>` or just `<accountScopeId>`. Determines whether the operation applies at global, account, or site scope.

Responses: 200 Datatable description updated successfully., 400 Bad Request. The `description` field exceeds the maximum all, 401 Unauthorized. Authentication is required or the provided cre, 403 Forbidden. Either the user does not have the Manage Datatabl, 404 Not Found. No datatable exists with the specified `id`., 500 Internal Server Error. An unexpected error occurred while pr

## `GET /sdl/v2/api/datatables/{id}/content`

**Download datatable content**
`operationId`: `_sdl_v2_api_datatables_{id}_content_get`

Download your datatable.

Required permissions: `Datatables.view`

Parameters:

- `id` [path, string] **required**: Unique identifier of the datatable.
- `x-request-id` [header, string]: Optional caller-supplied trace id. When present, it is used as the request's correlation id and is always included in the logged event attributes for this request.
- `S1-Scope` [header, string]: Optional scope override, of the form `<accountScopeId>:<siteScopeId>` or just `<accountScopeId>`. Determines whether the operation applies at global, account, or site scope.

Responses: 200 Datatable content streamed successfully. Storage location (i, 401 Unauthorized. Authentication is required or the provided cre, 403 Forbidden. Either the user does not have the View Datatables, 404 Not Found. No datatable exists with the specified `id`., 500 Internal Server Error. An unexpected error occurred while pr

## `PUT /sdl/v2/api/datatables/{id}/content`

**Update datatable content**
`operationId`: `_sdl_v2_api_datatables_{id}_content_put`

Replaces the entire content of an existing datatable.

Required permissions: `Datatables.manage`

Parameters:

- `id` [path, string] **required**: Unique identifier of the datatable.
- `body` [body, string] **required**: Raw content that replaces the datatable's existing content in full. The same CSV sanitization rules as datatable creation apply.
- `x-request-id` [header, string]: Optional caller-supplied trace id. When present, it is used as the request's correlation id and is always included in the logged event attributes for this request.
- `S1-Scope` [header, string]: Optional scope override, of the form `<accountScopeId>:<siteScopeId>` or just `<accountScopeId>`. Determines whether the operation applies at global, account, or site scope.

Responses: 200 Datatable content updated successfully., 400 Bad Request. The content is invalid or exceeds the maximum a, 401 Unauthorized. Authentication is required or the provided cre, 403 Forbidden. Either the user does not have the Manage Datatabl, 404 Not Found. No datatable exists with the specified `id`., 500 Internal Server Error. An unexpected error occurred while pr

## `GET /sdl/v2/api/datatables:account-quota`

**Get datatables account quota**
`operationId`: `_sdl_v2_api_datatables:account-quota_get`

Returns the account's datatable storage, count quota, and the maximum file upload size. Results reflects account-level limits rather than per-datatable visibility.

Required permissions: `Datatables.manage`

Parameters:

- `x-request-id` [header, string]: Optional caller-supplied trace id. When present, it is used as the request's correlation id and is always included in the logged event attributes for this request.
- `S1-Scope` [header, string]: Optional scope override, of the form `<accountScopeId>:<siteScopeId>` or just `<accountScopeId>`. Determines whether the operation applies at global, account, or site scope.

Responses: 200 Account quota retrieved successfully., 401 Unauthorized. Authentication is required or the provided cre, 403 Forbidden. Either the user does not have the Manage Datatabl, 500 Internal Server Error. An unexpected error occurred while pr
