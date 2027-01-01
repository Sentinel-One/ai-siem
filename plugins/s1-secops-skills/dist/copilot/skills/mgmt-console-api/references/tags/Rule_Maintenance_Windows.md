# Rule Maintenance Windows

4 endpoints.

## `POST /web/api/v2.1/tasks-configuration/flexible/maintenance-windows`

**Create Rule Maintenance Window**
`operationId`: `_web_api_tasks-configuration_flexible_maintenance-windows_post`

Create a rule-level maintenance window owned by the given scope. Created when the rule wizard opens; the window is referenced by id from the policy on save.

Required permissions: `Upgrade Policy.edit`

Parameters:

- `body` [body, tasks.schemas_RuleMaintenanceWindowBodySchema]:
  Body fields: `kind`; `data` required (timezone, frequency, interval, startsOn, end, active, rules); `filter` required (accountIds, siteIds, groupIds, tenant, taskType).

Responses: 403 User is not allowed in this scope, 400 Invalid user input received. See error details for further i, 200 Success, 401 Unauthorized access - please sign in and retry.

## `DELETE /web/api/v2.1/tasks-configuration/flexible/maintenance-windows/{window_id}`

**Delete Rule Maintenance Window**
`operationId`: `_web_api_tasks-configuration_flexible_maintenance-windows_{window_id}_delete`

Delete a rule-level maintenance window (abandoned wizard drafts, or after the referencing policy was deleted or switched away from a custom window).

Required permissions: `Upgrade Policy.edit`

Parameters:

- `window_id` [path, string] **required**: Rule maintenance window ID. Example: "['225494730938493804']".
- `accountIds` [query, array]: List of Account IDs to filter by. Example: "225494730938493804,225494730938493915".
- `siteIds` [query, array]: List of Site IDs to filter by. Example: "225494730938493804,225494730938493915".
- `groupIds` [query, array]: List of Group IDs to filter by. Example: "225494730938493804,225494730938493915".
- `tenant` [query, boolean]: Indicates a tenant scope request
- `taskType` [query, string] **required** (enum: agents_upgrade, agent_version_change, auto_deploy, script_execution, cis_scan, gad, forensics_collection): Task type. Example: "agents_upgrade".

Responses: 400 Invalid user input received. See error details for further i, 404 Window not found in the requested scope, 200 Success, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/tasks-configuration/flexible/maintenance-windows/{window_id}`

**Get Rule Maintenance Window**
`operationId`: `_web_api_tasks-configuration_flexible_maintenance-windows_{window_id}_get`

Get a rule-level maintenance window by id. Scope-level windows are rejected.

Required permissions: `Upgrade Policy.view`

Parameters:

- `window_id` [path, string] **required**: Rule maintenance window ID. Example: "['225494730938493804']".
- `accountIds` [query, array]: List of Account IDs to filter by. Example: "225494730938493804,225494730938493915".
- `siteIds` [query, array]: List of Site IDs to filter by. Example: "225494730938493804,225494730938493915".
- `groupIds` [query, array]: List of Group IDs to filter by. Example: "225494730938493804,225494730938493915".
- `tenant` [query, boolean]: Indicates a tenant scope request
- `taskType` [query, string] **required** (enum: agents_upgrade, agent_version_change, auto_deploy, script_execution, cis_scan, gad, forensics_collection): Task type. Example: "agents_upgrade".

Responses: 400 Invalid user input received. See error details for further i, 404 Window not found in the requested scope, 200 Success, 401 Unauthorized access - please sign in and retry.

## `PUT /web/api/v2.1/tasks-configuration/flexible/maintenance-windows/{window_id}`

**Update Rule Maintenance Window**
`operationId`: `_web_api_tasks-configuration_flexible_maintenance-windows_{window_id}_put`

Update a rule-level maintenance window's schedule.

Required permissions: `Upgrade Policy.edit`

Parameters:

- `window_id` [path, string] **required**: Rule maintenance window ID. Example: "['225494730938493804']".
- `body` [body, tasks.schemas_RuleMaintenanceWindowBodySchema]:
  Body fields: `kind`; `data` required (timezone, frequency, interval, startsOn, end, active, rules); `filter` required (accountIds, siteIds, groupIds, tenant, taskType).

Responses: 400 Invalid user input received. See error details for further i, 404 Window not found in the requested scope, 200 Success, 401 Unauthorized access - please sign in and retry.
