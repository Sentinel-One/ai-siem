# Identity AD Service - Connector

5 endpoints.

## `POST /web/api/v2.1/identity/adservice/api/addAdConnector`

**Add AD Connector**
`operationId`: `_web_api_identity_adservice_api_addAdConnector_post`

Register a Windows unified agent as an AD connector (creates a new cloudlink)

Parameters:

- `body` [body, RequestBodyWrapperAddAdConnectorInput] **required**:
  Body fields: `filter` required (accountIds, siteIds, groupIds); `input` required (agentUuid).

Responses: 200 Successfully added AD Connector, 401 Unauthorized, 403 Forbidden, 500 Internal server error

## `POST /web/api/v2.1/identity/adservice/api/enableWebsocketOnAgent`

**Enable websocket on agent**
`operationId`: `_web_api_identity_adservice_api_enableWebsocketOnAgent_post`

Enable websocket on a Windows unified agent

Parameters:

- `body` [body, RequestBodyWrapperEnableWebsocketInput] **required**:
  Body fields: `filter` required (accountIds, siteIds, groupIds); `input` required (agentUuid).

Responses: 200 Successfully enabled websocket on agent, 401 Unauthorized, 403 Forbidden, 500 Internal server error

## `GET /web/api/v2.1/identity/adservice/api/getCloudlinkConfigurations`

**Get Cloudlink Configurations**
`operationId`: `_web_api_identity_adservice_api_getCloudlinkConfigurations_get`

Retrieve all Cloudlink configurations

Parameters:

- `accountIds` [query, string]: List of account IDs separated by comma
- `siteIds` [query, string]: List of site IDs separated by comma

Responses: 200 Successfully retrieved Cloudlink Configurations, 401 Unauthorized, 403 Forbidden, 500 Internal server error

## `GET /web/api/v2.1/identity/adservice/api/getWindowsUnifiedAgents`

**Get Windows Unified Agents**
`operationId`: `_web_api_identity_adservice_api_getWindowsUnifiedAgents_get`

Retrieve Windows unified agents based on filter criteria

Parameters:

- `accountIds` [query, string]: List of account IDs separated by comma
- `siteIds` [query, string]: List of site IDs separated by comma
- `filterInput` [query, string] **required**: Filter input for agents
- `requestId` [query, string]: Request ID

Responses: 200 Successfully retrieved Windows Unified Agents, 401 Unauthorized, 403 Forbidden, 500 Internal server error

## `POST /web/api/v2.1/identity/adservice/api/isIDREnabledOnEndpoint`

**Check if IDR is enabled on endpoint**
`operationId`: `_web_api_identity_adservice_api_isIDREnabledOnEndpoint_post`

Check if Incident Detection and Response is enabled on the specified endpoint

Parameters:

- `body` [body, RequestBodyWrapperAgentIDRStatusInput] **required**:
  Body fields: `filter` required (accountIds, siteIds, groupIds); `input` required (agentUuid, requestId).

Responses: 200 Successfully checked IDR status, 401 Unauthorized, 403 Forbidden, 500 Internal server error
