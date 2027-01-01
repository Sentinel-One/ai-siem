# Identity AD Service - Onboarding

1 endpoints.

## `GET /web/api/v2.1/identity/adservice/api/getOnboardingStatus`

**Get onboarding status**
`operationId`: `_web_api_identity_adservice_api_getOnboardingStatus_get`

Retrieve the current onboarding status for the AD service

Parameters:

- `accountIds` [query, string]: List of account IDs separated by comma
- `siteIds` [query, string]: List of site IDs separated by comma

Responses: 200 Successfully retrieved onboarding status, 401 Unauthorized, 403 Forbidden, 500 Internal server error
