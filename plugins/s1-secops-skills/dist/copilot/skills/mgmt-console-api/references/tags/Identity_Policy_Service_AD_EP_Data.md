# Identity Policy Service - AD EP Data

4 endpoints.

## `GET /web/api/v2.1/identity/identity-policy-service/api/adDelegatedAdmins`

**Get Delegated Admins**
`operationId`: `_web_api_identity_identity-policy-service_api_adDelegatedAdmins_get`

Returns the list of delegated admin objects for the given domains.

Parameters:

- `accountIds` [query, string]: Account-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `siteIds` [query, string]: Site-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `groupIds` [query, string]: Group-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `domains` [query, array] **required**: List of AD domain names

Responses: 200 List of delegated admin objects, 401 Unauthorized, 500 Internal server error

## `GET /web/api/v2.1/identity/identity-policy-service/api/adDomainControllers`

**Get Domain Controllers**
`operationId`: `_web_api_identity_identity-policy-service_api_adDomainControllers_get`

Returns the list of domain controller objects for the given domains.

Parameters:

- `accountIds` [query, string]: Account-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `siteIds` [query, string]: Site-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `groupIds` [query, string]: Group-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `domains` [query, array] **required**: List of AD domain names

Responses: 200 List of domain controller objects, 401 Unauthorized, 500 Internal server error

## `GET /web/api/v2.1/identity/identity-policy-service/api/adPrivilegeAdmins`

**Get Privileged Admins**
`operationId`: `_web_api_identity_identity-policy-service_api_adPrivilegeAdmins_get`

Returns the list of privileged admin AD objects for the given domains.

Parameters:

- `accountIds` [query, string]: Account-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `siteIds` [query, string]: Site-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `groupIds` [query, string]: Group-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `domains` [query, array] **required**: List of AD domain names

Responses: 200 List of privileged admin AD objects, 401 Unauthorized, 500 Internal server error

## `GET /web/api/v2.1/identity/identity-policy-service/api/adServiceAccounts`

**Get Service Accounts**
`operationId`: `_web_api_identity_identity-policy-service_api_adServiceAccounts_get`

Returns the list of service account AD objects for the given domains.

Parameters:

- `accountIds` [query, string]: Account-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `siteIds` [query, string]: Site-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `groupIds` [query, string]: Group-level scope. Provide exactly one of: accountIds, siteIds, or groupIds.
- `domains` [query, array] **required**: List of AD domain names

Responses: 200 List of service account AD objects, 401 Unauthorized, 500 Internal server error
