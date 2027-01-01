# Identity AD Service - Actions

2 endpoints.

## `POST /web/api/v2.1/identity/adservice/api/actions/fetch`

**Fetch unified actions**
`operationId`: `_web_api_identity_adservice_api_actions_fetch_post`

Fetch available unified actions for the specified action type

Parameters:

- `accountIds` [query, string]: List of account IDs separated by comma
- `siteIds` [query, string]: List of site IDs separated by comma
- `actionType` [query, string] **required**: Type of action
- `body` [body, string] **required**:

Responses: 200 Successfully fetched actions, 500 Internal server error

## `POST /web/api/v2.1/identity/adservice/api/actions/perform`

**Perform unified action**
`operationId`: `_web_api_identity_adservice_api_actions_perform_post`

Perform a unified action for the specified action type

Parameters:

- `accountIds` [query, string]: List of account IDs separated by comma
- `siteIds` [query, string]: List of site IDs separated by comma
- `actionType` [query, string] **required**: Type of action
- `body` [body, string] **required**:

Responses: 200 Successfully performed action, 500 Internal server error
