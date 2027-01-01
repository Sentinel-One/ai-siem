# Identity Policy Service

12 endpoints.

## `POST /web/api/v2.1/identity/identity-policy-service/api/activatingPolicy`

**Activate Policy**
`operationId`: `_web_api_identity_identity-policy-service_api_activatingPolicy_post`

Activates one or more policies for the current scope.

Parameters:

- `body` [body, ActivatePolicyRequest] **required**:
  Body fields: `filter` required (accountIds, siteIds, groupIds); `input` required (policyIds, loggedInUser, override).

Responses: 200 Activation status, 400 Bad request - invalid policy IDs, 401 Unauthorized, 500 Internal server error

## `POST /web/api/v2.1/identity/identity-policy-service/api/createPolicy`

**Create Policy**
`operationId`: `_web_api_identity_identity-policy-service_api_createPolicy_post`

Creates a new identity policy for the current scope.

Parameters:

- `body` [body, CreatePolicyRequest] **required**:
  Body fields: `filter` required (accountIds, siteIds, groupIds); `input` required (policyId, name, description, policyType, deployedOnServer, engineConfigurationInput, loggedInUser, rootDomainList, scopeId, scopeLevel, mgmtId, tenantId, ednInstanceId, policyStatus, createdBy, lastModifiedBy, createdTimestamp, lastModifiedTimestamp).

Responses: 200 Created policy response, 400 Bad request - validation failed (name: 3-30 chars, descripti, 401 Unauthorized, 500 Internal server error

## `POST /web/api/v2.1/identity/identity-policy-service/api/deactivatingPolicy`

**Deactivate Policies**
`operationId`: `_web_api_identity_identity-policy-service_api_deactivatingPolicy_post`

Deactivates one or more active policies for the current scope.

Parameters:

- `body` [body, DeactivatePolicyRequest] **required**:
  Body fields: `filter` required (accountIds, siteIds, groupIds); `input` required (policyIds).

Responses: 200 Deactivation status, 400 Bad request - invalid policy IDs, 401 Unauthorized, 500 Internal server error

## `POST /web/api/v2.1/identity/identity-policy-service/api/deletePolicy`

**Delete Policies**
`operationId`: `_web_api_identity_identity-policy-service_api_deletePolicy_post`

Deletes one or more non-active policies belonging to the current scope.

Parameters:

- `body` [body, DeletePolicyRequest] **required**:
  Body fields: `filter` required (accountIds, siteIds, groupIds); `input` required (policyIds).

Responses: 200 Deletion result, 400 Bad request - invalid policy IDs, 401 Unauthorized, 500 Internal server error

## `POST /web/api/v2.1/identity/identity-policy-service/api/detachInheritance`

**Detach Policy Inheritance**
`operationId`: `_web_api_identity_identity-policy-service_api_detachInheritance_post`

Breaks the policy inheritance link for the current scope.

Parameters:

- `body` [body, BreakInheritanceRequest] **required**:
  Body fields: `filter` required (accountIds, siteIds, groupIds); `input` required (loggedInUser).

Responses: 200 Detach inheritance status, 401 Unauthorized, 500 Internal server error

## `POST /web/api/v2.1/identity/identity-policy-service/api/duplicatePolicy`

**Duplicate Policy**
`operationId`: `_web_api_identity_identity-policy-service_api_duplicatePolicy_post`

Creates a copy of an existing identity policy with a new name.

Parameters:

- `body` [body, DuplicatePolicyRequest] **required**:
  Body fields: `filter` required (accountIds, siteIds, groupIds); `input` required (policyId, name).

Responses: 200 Duplicated policy response, 401 Unauthorized, 500 Internal server error

## `GET /web/api/v2.1/identity/identity-policy-service/api/getIdentityPolicyDetails`

**Get Identity Policy Details**
`operationId`: `_web_api_identity_identity-policy-service_api_getIdentityPolicyDetails_get`

Returns full details for a specific policy by ID.

Parameters:

- `accountIds` [query, string]: Account-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `siteIds` [query, string]: Site-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `groupIds` [query, string]: Group-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `policyId` [query, string] **required**: UUID of the policy

Responses: 200 Policy details, 400 Bad request - policyId missing or invalid, 401 Unauthorized, 500 Internal server error

## `GET /web/api/v2.1/identity/identity-policy-service/api/getInheritanceStatus`

**Get Inheritance Status**
`operationId`: `_web_api_identity_identity-policy-service_api_getInheritanceStatus_get`

Returns the current policy inheritance status for the authenticated scope

Parameters:

- `accountIds` [query, string]: Account-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `siteIds` [query, string]: Site-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `groupIds` [query, string]: Group-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.

Responses: 200 Inheritance status, 401 Unauthorized, 500 Internal server error

## `GET /web/api/v2.1/identity/identity-policy-service/api/getPolicy`

**Get Policy List**
`operationId`: `_web_api_identity_identity-policy-service_api_getPolicy_get`

Fetches paginated policy list for a given scope and descendant scopes.

Parameters:

- `accountIds` [query, string]: Account-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `siteIds` [query, string]: Site-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `groupIds` [query, string]: Group-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `cursor` [query, string]: Pagination cursor from previous response.
- `limit` [query, integer] **required**: Number of items per page. Must be 1 or greater.
- `sortBy` [query, string] (enum: NAME, POLICY_STATUS, APPLY_ON_CURRENT_SCOPE, SCOPE_LEVEL, SERVER_DEPLOYMENT_TYPE, CREATE_TIMESTAMP, CREATED_BY, LAST_MODIFIED_BY, LAST_TIMESTAMP, POLICY_TYPE, DOMAIN, MFA_CONNECTOR_TYPE): Field to sort by.
- `sortOrder` [query, string] (enum: ASC, DESC): Sort direction.
- `query` [query, string]: Free-text search query.
- `status` [query, string] (enum: ACTIVE, INACTIVE): Filter by policy status.
- `apply_on_windows_server` [query, string] (enum: YES, NO): Filter by Windows server deployment.
- `scope` [query, array]: Filter by scope type(s).
- `policyType` [query, string] (enum: CAPOLICY, DC, CLIENTPOLICY): Filter by policy type.

Responses: 200 Paginated policy list with cursor, 401 Unauthorized, 500 Internal server error

## `GET /web/api/v2.1/identity/identity-policy-service/api/policy-info`

**Get Policy Info for Agent**
`operationId`: `_web_api_identity_identity-policy-service_api_policy-info_get`

Returns the active DC and Conditional Access policy configuration for the scope of a given agent UUID.

Parameters:

- `accountIds` [query, string]: Account-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `siteIds` [query, string]: Site-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `groupIds` [query, string]: Group-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `uuid` [query, string] **required**: Agent UUID

Responses: 200 Policy config info, 400 Bad request - uuid missing, 401 Unauthorized, 500 Internal server error

## `POST /web/api/v2.1/identity/identity-policy-service/api/revertInheritance`

**Revert Policy Inheritance**
`operationId`: `_web_api_identity_identity-policy-service_api_revertInheritance_post`

Reverts a previously detached policy inheritance for the current scope.

Parameters:

- `body` [body, object] **required**:
  Body fields: `filter` required (accountIds, siteIds, groupIds).

Responses: 200 Revert inheritance status, 401 Unauthorized, 500 Internal server error

## `POST /web/api/v2.1/identity/identity-policy-service/api/updatePolicy`

**Update Policy**
`operationId`: `_web_api_identity_identity-policy-service_api_updatePolicy_post`

Updates an existing identity policy.

Parameters:

- `body` [body, UpdatePolicyRequest] **required**:
  Body fields: `filter` required (accountIds, siteIds, groupIds); `input` required (policyId, name, description, policyType, deployedOnServer, engineConfigurationInput, loggedInUser, rootDomainList, scopeId, scopeLevel, mgmtId, tenantId, ednInstanceId, policyStatus, createdBy, lastModifiedBy, createdTimestamp, lastModifiedTimestamp).

Responses: 200 Updated policy response, 401 Unauthorized, 500 Internal server error
