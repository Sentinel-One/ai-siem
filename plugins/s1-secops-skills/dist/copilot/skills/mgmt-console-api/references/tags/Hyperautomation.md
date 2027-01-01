# Hyperautomation

24 endpoints.

## `GET /web/api/v2.1/hyper-automate/api/public/custom-integration-import-export/export`

**Batch export custom custom integrations**
`operationId`: `_web_api_hyper-automate_api_public_custom-integration-import-export_export_get`

Required permissions: `Hyper Automate.customIntegrationsEdit`

Parameters:

- `custom_integration_ids` [query, string] **required**:
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:

Responses: 200 Successful Response, 422 Validation Error

## `GET /web/api/v2.1/hyper-automate/api/public/custom-integration-import-export/export/{custom_integration_id}`

**Export custom integration**
`operationId`: `_web_api_hyper-automate_api_public_custom-integration-import-export_export_{custom_integration_id}_get`

Export a specific custom integration with its actions.

Required permissions: `Hyper Automate.customIntegrationsEdit`

Parameters:

- `custom_integration_id` [path, string] **required**:
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:

Responses: 200 Successful Response, 422 Validation Error

## `POST /web/api/v2.1/hyper-automate/api/public/custom-integration-import-export/import`

**Import custom integration**
`operationId`: `_web_api_hyper-automate_api_public_custom-integration-import-export_import_post`

Import a custom integration that has been previously exported.

Required permissions: `Hyper Automate.customIntegrationsCreate`

Parameters:

- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:
- `body` [body, S1ApiBody_CustomIntegrationImportExport_] **required**:
  Body fields: `data` (vendor_name, product_name, description, logo, vendor_logo, default_connection_data, auth_form_metadata, state, vendor_key, product_key, actions); `filter` (type, value).

Responses: 200 Successful Response, 422 Validation Error

## `POST /web/api/v2.1/hyper-automate/api/public/custom-integration-import-export/import/batch`

**Batch import custom integrations**
`operationId`: `_web_api_hyper-automate_api_public_custom-integration-import-export_import_batch_post`

Import custom integrations that have been previously exported.

Required permissions: `Hyper Automate.customIntegrationsCreate`

Parameters:

- `cicdschema` [header, string]:
- `body` [body, Body_import_custom_integration_batch_web_api_v2_1_hyper_automate_api_public_custom_integration_import_export_import_batch_post] **required**:
  Body fields: `file` required; `filter` required.

Responses: 201 Successful Response, 422 Validation Error

## `POST /web/api/v2.1/hyper-automate/api/public/custom-integration-import-export/import/openapi/file`

**Import custom integration from OpenAPI/Swagger spec file**
`operationId`: `_web_api_hyper-automate_api_public_custom-integration-import-export_import_openapi_file_post`

Required permissions: `Hyper Automate.customIntegrationsCreate`

Parameters:

- `cicdschema` [header, string]:
- `body` [body, Body_import_openapi_spec_file_web_api_v2_1_hyper_automate_api_public_custom_integration_import_export_import_openapi_file_post] **required**:
  Body fields: `file` required; `filter` required; `data`.

Responses: 200 Successful Response, 422 Validation Error

## `POST /web/api/v2.1/hyper-automate/api/public/workflow-action-expressions/{base_action_id}/evaluate-expression`

**Evaluate Expression**
`operationId`: `_web_api_hyper-automate_api_public_workflow-action-expressions_{base_action_id}_evaluate-expression_post`

Parameters:

- `base_action_id` [path, string] **required**:
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:
- `body` [body, S1ApiBody_ExpressionEvaluationInput_] **required**:
  Body fields: `data` (loop_context, expression); `filter` (type, value).

Responses: 200 Successful Response, 422 Validation Error

## `POST /web/api/v2.1/hyper-automate/api/public/workflow-action-expressions/{base_action_id}/expression-breakdown`

**Expression Breakdown**
`operationId`: `_web_api_hyper-automate_api_public_workflow-action-expressions_{base_action_id}_expression-breakdown_post`

Parameters:

- `base_action_id` [path, string] **required**:
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:
- `body` [body, S1ApiBody_ExpressionEvaluationInput_] **required**:
  Body fields: `data` (loop_context, expression); `filter` (type, value).

Responses: 200 Successful Response, 422 Validation Error

## `GET /web/api/v2.1/hyper-automate/api/public/workflow-execution`

**List all workflow executions**
`operationId`: `_web_api_hyper-automate_api_public_workflow-execution_get`

Required permissions: `Hyper Automate.view`

Parameters:

- `trigger_types` [query, string]:
- `states` [query, string]:
- `scope_ids` [query, string]:
- `versions_count` [query, string]:
- `created_at__gte` [query, string]:
- `created_at__lt` [query, string]:
- `limit` [query, integer]:
- `skip` [query, integer]:
- `workflow_name__contains` [query, string]:
- `integrations` [query, string]:
- `workflow_id` [query, string]:
- `is_snippet` [query, boolean]:
- `tags` [query, string]:
- `sortBy` [query, string]:
- `sortOrder` [query, any]:
- `cursor` [query, string]: Base64-url-encoded cursor for cursor-based pagination. Omit on the first request or pass the literal string `"null"`; on subsequent requests, pass the `pagination.nextCursor` value returned by the previous response. When `nextCursor` is the literal string `"null"`, the end of the result set has been reached. Requires `sortBy` to be set; `sortBy` and `sortOrder` (default `ASC`) must match the values used when the cursor was issued, otherwise the request fails with HTTP 400. A malformed cursor returns HTTP 400 `invalid cursor`. The query filters must be preserved across multiple requests fetching subsequent pages.
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:

Responses: 200 Successful Response, 422 Validation Error

## `POST /web/api/v2.1/hyper-automate/api/public/workflow-execution/manual/{workflow_id}/{version_id}`

**Trigger a workflow that uses a manual trigger or a scheduled trigger**
`operationId`: `_web_api_hyper-automate_api_public_workflow-execution_manual_{workflow_id}_{version_id}_post`

Required permissions: `Hyper Automate.workflowsRun`

Parameters:

- `workflow_id` [path, string] **required**:
- `version_id` [path, string] **required**:
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:
- `body` [body, S1ApiBody_WorkflowExecutionCreate_] **required**:
  Body fields: `data` (payload, singularity_response_event_id, singularity_response_event_type, is_downstream_execution, parent_execution_id, is_snippet_execution, singularity_response_execution_source, singularity_response_event_dedup_id); `filter` (type, value).

Responses: 201 Successful Response, 422 Validation Error

## `GET /web/api/v2.1/hyper-automate/api/public/workflow-execution/output/{execution_id}/raw`

**Get workflow execution output**
`operationId`: `_web_api_hyper-automate_api_public_workflow-execution_output_{execution_id}_raw_get`

Required permissions: `Hyper Automate.view`

Parameters:

- `execution_id` [path, string] **required**:
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:

Responses: 200 Successful Response, 422 Validation Error

## `GET /web/api/v2.1/hyper-automate/api/public/workflow-execution/{workflow_execution_id}`

**Get a workflow execution by its ID**
`operationId`: `_web_api_hyper-automate_api_public_workflow-execution_{workflow_execution_id}_get`

Required permissions: `Hyper Automate.view`

Parameters:

- `workflow_execution_id` [path, string] **required**:
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:

Responses: 200 Successful Response, 422 Validation Error

## `GET /web/api/v2.1/hyper-automate/api/public/workflow-import-export/export`

**Batch export workflows**
`operationId`: `_web_api_hyper-automate_api_public_workflow-import-export_export_get`

Required permissions: `Hyper Automate.workflowsExport`

Parameters:

- `workflow_ids` [query, string]:
- `integrations` [query, string]:
- `trigger_types` [query, string]:
- `core_actions` [query, string]:
- `states` [query, string]:
- `scope_ids` [query, string]:
- `name__contains` [query, string]:
- `description__contains` [query, string]:
- `name__eq` [query, string]:
- `oversight` [query, boolean]:
- `tags` [query, string]:
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:

Responses: 200 Successful Response, 422 Validation Error

## `GET /web/api/v2.1/hyper-automate/api/public/workflow-import-export/export/{workflow_id}/{version_id}`

**Export workflow**
`operationId`: `_web_api_hyper-automate_api_public_workflow-import-export_export_{workflow_id}_{version_id}_get`

Export a specific workflow version.

Required permissions: `Hyper Automate.workflowsExport`

Parameters:

- `workflow_id` [path, string] **required**:
- `version_id` [path, string] **required**:
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:

Responses: 200 Successful Response, 422 Validation Error

## `POST /web/api/v2.1/hyper-automate/api/public/workflow-import-export/import`

**Import workflow**
`operationId`: `_web_api_hyper-automate_api_public_workflow-import-export_import_post`

Import workflows that have been previously exported from Hyperautomation.

Required permissions: `Hyper Automate.workflowsCreateEdit`

Parameters:

- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:
- `body` [body, S1ApiBody_WorkflowImportExport_] **required**:
  Body fields: `data` (name, description, actions, notes); `filter` (type, value).

Responses: 200 Successful Response, 422 Validation Error

## `POST /web/api/v2.1/hyper-automate/api/public/workflow-import-export/import/batch`

**Batch import workflows**
`operationId`: `_web_api_hyper-automate_api_public_workflow-import-export_import_batch_post`

Import workflows that have been previously exported from Hyperautomation.

Required permissions: `Hyper Automate.workflowsCreateEdit`

Parameters:

- `cicdschema` [header, string]:
- `body` [body, Body_import_workflow_batch_web_api_v2_1_hyper_automate_api_public_workflow_import_export_import_batch_post] **required**:
  Body fields: `file` required; `filter` required.

Responses: 201 Successful Response, 422 Validation Error

## `GET /web/api/v2.1/hyper-automate/api/public/workflows`

**List all workflows**
`operationId`: `_web_api_hyper-automate_api_public_workflows_get`

Required permissions: `Hyper Automate.view`

Parameters:

- `integrations` [query, string]:
- `trigger_types` [query, string]:
- `core_actions` [query, string]:
- `states` [query, string]:
- `scope_ids` [query, string]:
- `limit` [query, integer]:
- `skip` [query, integer]:
- `is_snippet` [query, boolean]:
- `name__contains` [query, string]:
- `description__contains` [query, string]:
- `action_name__contains` [query, string]:
- `name__eq` [query, string]:
- `tags` [query, string]:
- `sortBy` [query, string]:
- `sortOrder` [query, any]:
- `cursor` [query, string]: Base64-url-encoded cursor for cursor-based pagination. Omit on the first request or pass the literal string `"null"`; on subsequent requests, pass the `pagination.nextCursor` value returned by the previous response. When `nextCursor` is the literal string `"null"`, the end of the result set has been reached. Requires `sortBy` to be set; `sortBy` and `sortOrder` (default `ASC`) must match the values used when the cursor was issued, otherwise the request fails with HTTP 400. A malformed cursor returns HTTP 400 `invalid cursor`. The query filters must be preserved across multiple requests fetching subsequent pages.
- `oversight` [query, boolean]:
- `workflow_ids` [query, string]:
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:

Responses: 200 Successful Response, 422 Validation Error

## `GET /web/api/v2.1/hyper-automate/api/public/workflows/versions/list/{workflow_id}`

**List workflow versions**
`operationId`: `_web_api_hyper-automate_api_public_workflows_versions_list_{workflow_id}_get`

Required permissions: `Hyper Automate.view`

Parameters:

- `workflow_id` [path, string] **required**:
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:

Responses: 200 Successful Response, 422 Validation Error

## `POST /web/api/v2.1/hyper-automate/api/public/workflows/{workflow_id}/deactivate`

**Deactivate The active workflow**
`operationId`: `_web_api_hyper-automate_api_public_workflows_{workflow_id}_deactivate_post`

Required permissions: `Hyper Automate.workflowsActivateDeactivate`

Parameters:

- `workflow_id` [path, string] **required**:
- `version_id` [query, string]:
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:
- `body` [body, S1ApiBody]:
  Body fields: `data`; `filter` (type, value).

Responses: 204 Successful Response, 422 Validation Error

## `POST /web/api/v2.1/hyper-automate/api/public/workflows/{workflow_id}/{version_id}/activation`

**Activate a workflow version**
`operationId`: `_web_api_hyper-automate_api_public_workflows_{workflow_id}_{version_id}_activation_post`

Required permissions: `Hyper Automate.workflowsActivateDeactivate`

Parameters:

- `workflow_id` [path, string] **required**:
- `version_id` [path, string] **required**:
- `groupIds` [query, string]:
- `siteIds` [query, string]:
- `accountIds` [query, string]:
- `cicdschema` [header, string]:
- `body` [body, S1ApiBody_WorkflowPatch_]:
  Body fields: `data` (version_description, timeout, daily_max_executions, max_concurrency, notify_to, time_saved, time_saved_unit, is_snippet, dimensions); `filter` (type, value).

Responses: 204 Successful Response, 422 Validation Error

## `POST /web/api/v2.1/hyper-automate/api/v1/connections`

**Create a connection**
`operationId`: `_web_api_hyper-automate_api_v1_connections_post`

Create a connection for an integration at a site or account. The response carries the connection `id`.

Parameters:

- `siteIds` [query, string]: Site id (name a site or an account).
- `accountIds` [query, string]: Account id (name a site or an account).
- `body` [body, hyperautomation.ConnectionSchema] **required**:
  Body fields: `data` (name, description, integration_id, scope_id, scope_level, is_default, is_pna, protocol, url, port, authentication_type, authentication_data).

Responses: 200 The new connection., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry., 403 User is not allowed to perform this operation.

## `GET /web/api/v2.1/hyper-automate/api/v1/connections/scope`

**List connections at a scope**
`operationId`: `_web_api_hyper-automate_api_v1_connections_scope_get`

List the connections at a site or account. Returns a JSON array.

Parameters:

- `siteIds` [query, string]: Site id (name a site or an account).
- `accountIds` [query, string]: Account id (name a site or an account).

Responses: 200 Array of connections., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry., 403 User is not allowed to perform this operation.

## `DELETE /web/api/v2.1/hyper-automate/api/v1/connections/{connection_id}`

**Delete a connection**
`operationId`: `_web_api_hyper-automate_api_v1_connections_{connection_id}_delete`

Delete a connection. It leaves the scope's connection list and reads back with a state other than `active`.

Parameters:

- `connection_id` [path, string] **required**: Connection id.
- `siteIds` [query, string]: Site id (name a site or an account).
- `accountIds` [query, string]: Account id (name a site or an account).

Responses: 200 The connection is deleted., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry., 403 User is not allowed to perform this operation.

## `GET /web/api/v2.1/hyper-automate/api/v1/connections/{connection_id}`

**Get a connection**
`operationId`: `_web_api_hyper-automate_api_v1_connections_{connection_id}_get`

Read one connection.

Parameters:

- `connection_id` [path, string] **required**: Connection id.
- `siteIds` [query, string]: Site id (name a site or an account).
- `accountIds` [query, string]: Account id (name a site or an account).

Responses: 200 The connection., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry., 403 User is not allowed to perform this operation.

## `PATCH /web/api/v2.1/hyper-automate/api/v1/connections/{connection_id}`

**Update a connection**
`operationId`: `_web_api_hyper-automate_api_v1_connections_{connection_id}_patch`

Update a connection, as Edit Connection in the console does: send the editable fields (`id`, `integration_id`, `name`, `is_default`, `url`, `protocol`, `port`, `authentication_type`, `authentication_data`, `is_pna`) in `data`.

Parameters:

- `connection_id` [path, string] **required**: Connection id.
- `siteIds` [query, string]: Site id (name a site or an account).
- `accountIds` [query, string]: Account id (name a site or an account).
- `body` [body, hyperautomation.ConnectionSchema] **required**:
  Body fields: `data` (name, description, integration_id, scope_id, scope_level, is_default, is_pna, protocol, url, port, authentication_type, authentication_data).

Responses: 200 The updated connection., 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry., 403 User is not allowed to perform this operation.
