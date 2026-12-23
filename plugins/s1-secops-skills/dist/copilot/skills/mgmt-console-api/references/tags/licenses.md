# licenses

1 endpoints.

## `PUT /web/api/v2.1/licenses/update-sites-modules`

**Update sites add-ons**
`operationId`: `_web_api_licenses_update-sites-modules_put`

Change the add-ons of the sites by a given filter

Required permissions: `Sites.edit`

Parameters:

- `body` [body, licenses.schemas_SiteBulkModulesSchema]:
  Body fields: `data` required (operation, modules); `filter` required (siteIds, accountIds, query, name, isDefault, healthStatus, siteType, expiration, totalLicenses, activeLicenses, externalId, description, createdAt, updatedAt, state, states, statesNin, suite, features, sku, module, accountId, adminOnly, availableMoveSites, registrationToken, +3 more).

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.
