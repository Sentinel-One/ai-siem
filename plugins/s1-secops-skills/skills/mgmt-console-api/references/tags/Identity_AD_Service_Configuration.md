# Identity AD Service - Configuration

7 endpoints.

## `GET /web/api/v2.1/identity/adservice/api/adConfigurationFeatures`

**Get AD configuration features**
`operationId`: `_web_api_identity_adservice_api_adConfigurationFeatures_get`

Retrieve list of AD configuration features

Parameters:

- `accountIds` [query, string]: List of account IDs separated by comma
- `siteIds` [query, string]: List of site IDs separated by comma

Responses: 200 Successfully retrieved AD configuration features, 401 Unauthorized, 403 Forbidden, 500 Internal server error

## `GET /web/api/v2.1/identity/adservice/api/adConfigurations`

**Get AD configurations**
`operationId`: `_web_api_identity_adservice_api_adConfigurations_get`

Retrieve all AD configurations

Parameters:

- `accountIds` [query, string]: List of account IDs separated by comma
- `siteIds` [query, string]: List of site IDs separated by comma

Responses: 200 Successfully retrieved AD configurations, 401 Unauthorized, 403 Forbidden, 500 Internal server error

## `POST /web/api/v2.1/identity/adservice/api/addCompleteAdConfiguration`

**Add complete AD configuration**
`operationId`: `_web_api_identity_adservice_api_addCompleteAdConfiguration_post`

Add a new AD configuration together with its refresh schedule configuration

Parameters:

- `body` [body, RequestBodyWrapperAdConfigurationCompleteInput] **required**:
  Body fields: `filter` required (accountIds, siteIds, groupIds); `input` required (adConfigurationInput, adRefreshScheduleConfigurationInput).

Responses: 200 Successfully added complete AD configuration, 401 Unauthorized, 403 Forbidden, 500 Internal server error

## `GET /web/api/v2.1/identity/adservice/api/availableFeatures`

**Get available features**
`operationId`: `_web_api_identity_adservice_api_availableFeatures_get`

Retrieve list of available AD features

Parameters:

- `accountIds` [query, string]: List of account IDs separated by comma
- `siteIds` [query, string]: List of site IDs separated by comma

Responses: 200 Successfully retrieved available features, 401 Unauthorized, 403 Forbidden, 500 Internal server error

## `POST /web/api/v2.1/identity/adservice/api/deleteAdConfiguration`

**Delete AD configuration**
`operationId`: `_web_api_identity_adservice_api_deleteAdConfiguration_post`

Delete one or more AD configurations

Parameters:

- `body` [body, RequestBodyWrapperListLong] **required**:
  Body fields: `filter` required (accountIds, siteIds, groupIds); `input` required.

Responses: 200 Successfully deleted AD configurations, 401 Unauthorized, 403 Forbidden, 500 Internal server error

## `GET /web/api/v2.1/identity/adservice/api/netBios-data`

**Fetch NetBIOS data**
`operationId`: `_web_api_identity_adservice_api_netBios-data_get`

Fetch NetBIOS data for specified AD IDs

Parameters:

- `accountIds` [query, string]: List of account IDs separated by comma
- `siteIds` [query, string]: List of site IDs separated by comma
- `body` [body, array of string] **required**:

Responses: 200 Successfully fetched NetBIOS data, 500 Internal server error

## `GET /web/api/v2.1/identity/adservice/api/timezones`

**Get timezones**
`operationId`: `_web_api_identity_adservice_api_timezones_get`

Retrieve list of available timezone pairs

Parameters:

- `accountIds` [query, string]: List of account IDs separated by comma
- `siteIds` [query, string]: List of site IDs separated by comma

Responses: 200 Successfully retrieved timezones, 401 Unauthorized, 403 Forbidden, 500 Internal server error
