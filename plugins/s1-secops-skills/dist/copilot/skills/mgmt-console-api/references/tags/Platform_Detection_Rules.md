# Platform Detection Rules

12 endpoints.

## Working notes: enabling platform (managed, out-of-the-box) rules

Platform rules are SentinelOne-managed detections (`createdBy: "SentinelOne"`, over 2,000 in the catalog). They are separate from custom STAR rules: custom rules live at `/web/api/v2.1/cloud-detection/rules`, platform rules only under `/detection-library/*`. Listing `cloud-detection/rules` does not return platform rules.

Reading:

- List with `GET /detection-library/platform-rules`, scoped with `scopeId` and `scopeLevel` (`global|group|account|site`). For `global`, leave out `scopeId` (otherwise 400 "a tenant scope request should not include scope id"). `scopeLevel` is required: without it the listing returns 400 "Missing data for required field".
- The facet endpoints `GET /detection-library/data-sources`, `surfaces`, `severities` and `statuses` accept either `siteIds` or `scopeLevel` plus `scopeId`.
- `hideQuery=Shown` includes each rule's query: `s1ql` for an events rule, `correlationParams` for a correlation rule and `scheduledParams` for a scheduled rule. The values are `Shown` and `Hidden`; `true` returns 400. Some platform rules return no query even with `hideQuery=Shown`: compare those by name, data source and ATT&CK technique, and say the comparison was by metadata.
- Posture in one call: `GET /detection-library/platform-rules/settings?scopeLevel=<account|site>&scopeId=<id>` returns `disableInheritance`, `inheritanceAvailable`, `core`/`coreCount`, `autoDefault`/`autoDefaultCount`, `emergingThreat`/`emergingThreatCount`, `smartDefault`, `combinedLabelCount` and `combinedTagCount`.
- Paging limits: `limit` max 1000 (`limit=1001` returns 400); `skip` max 1000 (above it, 400 code 4000080); the returned `nextCursor` is rejected on the next call (400 code 4000010), so cursor paging does not work; `sortBy` is refused (400 "Unknown field"). The general library listing `GET /detection-library/rules` differs: scope it with `accountIds` or `siteIds` (not `scopeLevel`/`scopeId`, which return 400 "Unknown field"); it accepts `sortBy`/`sortOrder`, and its cursor pages (`../detection-rules.md`, "Detection Library").
- Full-catalog recipe: loop `severities` over `Info`, `Low`, `Medium`, `High` and `Critical`, each with `limit=1000` at `skip=0` and `skip=1000`, and check that the per-severity totals add up to the unfiltered `pagination.totalItems`. Filtering by `sources` also works: a comma list (also URL-encoded as `%2C`) returns the union of those sources. Source names are vendor-specific, for example `Mimecast`, `Palo Alto Networks Firewall`, `Zscaler Internet Access`, `Okta`. Not every ingested source has platform rules.
- Labels: only SentinelOne-source rules carry `core`, alone or with `emergingThreat`, and their count equals `coreCount` in the settings read. A filter on label `core` hides every third-party rule.

Enabling and disabling:

- `PUT /detection-library/platform-rules/enable` with a FLAT body `{ "platformRuleIds": [<ids>], "scopeId": "<id>", "scopeLevel": "site" }`. Ids may be strings or integers, but send strings. The ids are 19 digits, and clients that hold JSON numbers as doubles (jq, JavaScript, Hyperautomation expressions) round them; a rounded id returns 400 "error getting GDL rule by ID: pg: no rows". The response carries `data.affected`. Enable creates a scoped active copy of the rule. `disable` takes the same body.
- Always send `platformRuleIds`. The spec also lists the listing filters (`severities`, `sources`, `labels` and others) on the enable body; do not rely on them to pick rules.
- The body is FLAT, not wrapped in `{"data": ...}`; a wrapped body returns 400.
- The enable body also takes `treatAsThreat` (`UNDEFINED`, `Suspicious`, `Malicious`) and `networkQuarantine`; the enabled rule carries the values sent.
- An account-scoped API user cannot enable at `global` scope (400 "can not create rule with higher scope ... tenant"). Enable at `account` or `site`.
- A freshly enabled rule reads `Activating` and reaches `Active` within about a minute. Poll for `Active`; `Activating` is not a failure.
- Platform event rules evaluate only data ingested after the rule is `Active`. An event ingested before enabling never alerts; events ingested after `Active` alert, including one whose `ts` is back-dated. The alert's `detectedAt`/`createdAt` is the ingest time, not the event time.
- Asset on the alert: with no agent identity the asset comes from the event's own fields, per source (a Zscaler rule turned `device.hostname` and the user email into two "Device / Other Device" assets with `agentUuid: null`; a Windows Event Logs rule gave "Unknown Device" even with `device.hostname` set). `agent.uuid` of a real agent links the alert to that endpoint and moves it to the agent's site. Details in `../ASSET_LINKAGE.md`.
- Audit or revert enables with activity type 3776, "Platform Rules - Platform Library Rule Enabled": `GET /web/api/v2.1/activities?activityTypes=3776`.

Site-scope enable needs inheritance turned off first:

- Enable at a site that still inherits returns HTTP 500 code 5000010. Send `PUT /detection-library/platform-rules/settings` with the FLAT body `{ "scopeId": "<site>", "scopeLevel": "site", "disableInheritance": true }`, then the same enable returns 200 `{"data":{"affected":1}}`.
- Send only `disableInheritance` plus scope in that call. Adding `core` or `autoDefault` returns 400.
- Turning inheritance off gives the site its own copy of every rule it inherited as Active. They show `Activating`, then `Active`, and the activity log records one 3776 entry per rule. After that the scopes are independent: a rule enabled at the site stays `Disabled` at the account. Setting `disableInheritance: false` again returns the site to the inherited rule set.
- Settings category toggles are `core`, `autoDefault`, `emergingThreat` and `smartDefault` (each `On`/`Off`). Send at most one of `core` and `autoDefault` in a call: both together return 400 "either core or autoDefault should be provided". `core`, `autoDefault` and `emergingThreat` are each accepted on their own. Values are `On` and `Off`, case-sensitive (lowercase returns 400 "not a valid choice"). Leave them out when you only flip inheritance. Every accepted settings PUT makes SentinelOne re-apply its managed rules, even when no value changes: expect hundreds of activity 3776 entries ("activated by GDL manager" or auto-enabled-rules) while the Active rule count stays the same.

Permissions: reads need `Custom Rules.view`; enable, disable and settings need `Custom Rules.manage`.

## `GET /web/api/v2.1/detection-library/data-sources`

**Get Data Sources**
`operationId`: `_web_api_detection-library_data-sources_get`

Get Data Sources valid for Managed Detection Rules

Required permissions: `Custom Rules.view`

Responses: 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/detection-library/platform-rules`

**Get Managed Detection Rules**
`operationId`: `_web_api_detection-library_platform-rules_get`

Return Managed Detection Rules for the given scope

Required permissions: `Custom Rules.view`

Parameters:

- `skip` [query, integer]: Skip first number of items (0-1000). To iterate over more than 1000 items,  use "cursor". Example: "150".
- `limit` [query, integer]: Limit number of returned items (1-1000). Example: "10".
- `cursor` [query, string]: Cursor position returned by the last request. Use to iterate over more than 1000 items. Example: "YWdlbnRfaWQ6NTgwMjkzODE=".
- `countOnly` [query, boolean]: If true, only total number of items will be returned, without any of the actual objects.
- `skipCount` [query, boolean]: If true, total number of items will not be calculated, which speeds up execution time.
- `platformRuleIds` [query, array]: platform rule ids. Example: "225494730938493804,225494730938493915".
- `excludeIds` [query, array]: List of entity ids to exclude from select_all. Example: "225494730938493804,225494730938493915".
- `scopeId` [query, string]: The Account, Site, or Group ID, depending on the scope. Null if the scope is Global. Example: "225494730938493804".
- `scopeLevel` [query, string] (enum: site, account, group, global): To filter by scope, enter one or more scopes, separated by commas. Example: "site".
- `severities` [query, array]: Severities. Example: "Info".
- `attackSurfaces` [query, array]: To filter by attack surfaces associated with the rule.
- `sources` [query, array]: To filter by sources associated with the rule.
- `statuses` [query, array]: Statuses. Example: "Activating".
- `statusReasons` [query, array]: To filter by the rule status reason (matches rules whose status reason is any of the given values).
- `mitreTactics` [query, array]: To filter by sources associated with the rule.
- `s1ql__contains` [query, string]: To filter by a substring of the query content
- `description__contains` [query, string]: To filter by a substring of the rule description
- `ruleNameSubstring` [query, string]: To filter by a substring of the rule name
- `tags` [query, array]: To filter by tags associated with the rule.
- `categories` [query, array]: Categories. Example: "Events".
- `hideQuery` [query, string] (enum: Shown, Hidden): To filter by hideQuery of the rule params. Example: "Shown".
- `labels` [query, array]: To filter by labels.
- `activeResponse` [query, boolean]: The active response status for the rule.
- `mdrCoverage` [query, array]: To filter by MDR coverage labels associated with the rule.

Responses: 404 Managed Detection Rules not found, 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `PUT /web/api/v2.1/detection-library/platform-rules/disable`

**Disable a Managed Detection Rule**
`operationId`: `_web_api_detection-library_platform-rules_disable_put`

Required permissions: `Custom Rules.manage`

Parameters:

- `body` [body, v2_1.gdl.schemas_PlatformRuleSchemaWithValidation]:
  Body fields: `platformRuleIds`; `excludeIds`; `scopeId`; `scopeLevel`; `severities`; `attackSurfaces`; `sources`; `statuses`; `statusReasons`; `mitreTactics`; `s1ql__contains`; `description__contains`; `ruleNameSubstring`; `tags`; `categories`; `hideQuery`; `labels`; `activeResponse`; `mdrCoverage`; `name__contains`; `query`; `networkQuarantine`; `treatAsThreat`.

Responses: 404 Managed Detection Rule not found, 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `PUT /web/api/v2.1/detection-library/platform-rules/enable`

**Enable a Managed Detection Rule**
`operationId`: `_web_api_detection-library_platform-rules_enable_put`

Enable a Managed Detection Rule creates a new rule and activates it.

Required permissions: `Custom Rules.manage`
Optional permissions: `Threats.markSuspicious, Threats.markThreat, Endpoints.disconnectFromNetwork`

Parameters:

- `body` [body, v2_1.gdl.schemas_PlatformRuleEnableSchema]:
  Body fields: `platformRuleIds`; `excludeIds`; `scopeId`; `scopeLevel`; `severities`; `attackSurfaces`; `sources`; `statuses`; `statusReasons`; `mitreTactics`; `s1ql__contains`; `description__contains`; `ruleNameSubstring`; `tags`; `categories`; `hideQuery`; `labels`; `activeResponse`; `mdrCoverage`; `name__contains`; `query`; `networkQuarantine`; `treatAsThreat`; `exclusionIds`.

Responses: 404 Managed Detection Rule not found, 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/detection-library/platform-rules/settings`

**Get settings for Managed Detection Rules**
`operationId`: `_web_api_detection-library_platform-rules_settings_get`

Get settings for Managed Detection Rules for the given scope

Required permissions: `Custom Rules.view`

Parameters:

- `scopeId` [query, string]: The Account or Site ID, depending on the scope. Null if the scope is Global. Example: "225494730938493804".
- `scopeLevel` [query, string] **required** (enum: site, account, group, global): Scope level. Example: "site".

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `PUT /web/api/v2.1/detection-library/platform-rules/settings`

**Update settings for Managed Detection Rules**
`operationId`: `_web_api_detection-library_platform-rules_settings_put`

Update settings for Managed Detection Rules

Required permissions: `Custom Rules.manage`

Parameters:

- `body` [body, v2_1.gdl.schemas_PlatformSettingsSchema]:
  Body fields: `scopeId`; `scopeLevel` required; `disableInheritance`; `smartDefault`; `emergingThreat`; `autoDefault`; `core`.

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/detection-library/rules`

**Get Managed Detection Rules**
`operationId`: `_web_api_detection-library_rules_get`

Return Catalog Rules for the given scope

Required permissions: `Custom Rules.view`

Parameters:

- `skip` [query, integer]: Skip first number of items (0-1000). To iterate over more than 1000 items,  use "cursor". Example: "150".
- `limit` [query, integer]: Limit number of returned items (1-1000). Example: "10".
- `cursor` [query, string]: Cursor position returned by the last request. Use to iterate over more than 1000 items. Example: "YWdlbnRfaWQ6NTgwMjkzODE=".
- `countOnly` [query, boolean]: If true, only total number of items will be returned, without any of the actual objects.
- `skipCount` [query, boolean]: If true, total number of items will not be calculated, which speeds up execution time.
- `sortBy` [query, string] (enum: name, status, statusReason, severity, description, category, generatedAlerts, raisedIssues, lastAlertTime, attackSurfaces, labels, activeResponse, createdAt, updatedAt, mdrCoverage): The column to sort the results by. Example: "id".
- `sortOrder` [query, string] (enum: asc, desc): Sort direction. Example: "asc".
- `accountIds` [query, string]: account scope level id. Example: "225494730938493804".
- `siteIds` [query, string]: site scope level id. Example: "225494730938493804".
- `platformRuleIds` [query, array]: platform rule ids. Example: "225494730938493804,225494730938493915".
- `customRuleIds` [query, array]: custom rule ids. Example: "225494730938493804,225494730938493915".
- `severities` [query, array]: Severities. Example: "Info".
- `attackSurfaces` [query, array]: To filter by attack surfaces associated with the rule.
- `sources` [query, array]: To filter by sources associated with the rule.
- `statuses` [query, array]: Statuses. Example: "Activating".
- `statusReasons` [query, array]: To filter by the rule status reason (matches rules whose status reason is any of the given values).
- `mitreTactics` [query, array]: To filter by sources associated with the rule.
- `description__contains` [query, string]: To filter by a substring of the rule description
- `s1ql__contains` [query, string]: To filter by a substring of the query content
- `name__contains` [query, string]: To filter by a substring of the rule name
- `hideQuery` [query, string] (enum: Shown, Hidden): To filter by hideQuery of the rule params. Example: "Shown".
- `categories` [query, array]: Categories. Example: "Events".
- `tags` [query, array]: To filter by tags.
- `labels` [query, array]: To filter by labels.
- `createdAt__gte` [query, string]: To filter by created-at greater than or equal to a datetime. Example: "2018-02-27T04:49:26.257525Z".
- `createdAt__lte` [query, string]: To filter by created-at less than or equal to a datetime. Example: "2018-02-27T04:49:26.257525Z".
- `updatedAt__gte` [query, string]: To filter by updated-at greater than or equal to a datetime. Example: "2018-02-27T04:49:26.257525Z".
- `updatedAt__lte` [query, string]: To filter by updated-at less than or equal to a datetime. Example: "2018-02-27T04:49:26.257525Z".
- `activeResponse` [query, boolean]: The active response status for the rule.
- `mdrCoverage` [query, array]: To filter by MDR coverage labels.
- `query` [query, array]: Free-text filter by All fields(name, description, query content). You can enter multiple values, separated by commas. Example: "Service Pack 1".
- `useLabels` [query, boolean]: If True, use Labels naming instead of Tags (e.g., "Labels" instead of "Tags", "core" instead of "autoDefault").

Responses: 404 Managed Detection Rules not found, 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/detection-library/rules/free-text-filters`

**Free-Text Filters**
`operationId`: `_web_api_detection-library_rules_free-text-filters_get`

Get a metadata list of the available free-text filters

Required permissions: `Custom Rules.view`

Responses: 200 Success, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/detection-library/severities`

**Get Severities**
`operationId`: `_web_api_detection-library_severities_get`

Get Severities valid for Managed Detection Rules

Required permissions: `Custom Rules.view`

Responses: 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/detection-library/statuses`

**Get Statuses**
`operationId`: `_web_api_detection-library_statuses_get`

Get all rule statuses valid for Managed Detection Rules

Required permissions: `Custom Rules.view`

Responses: 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/detection-library/surfaces`

**Get Surfaces**
`operationId`: `_web_api_detection-library_surfaces_get`

Get all Surfaces valid for Managed Detection Rules

Required permissions: `Custom Rules.view`

Responses: 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/detection-library/template-rules`

**Get Template Detection Rules**
`operationId`: `_web_api_detection-library_template-rules_get`

Return Template Detection Rules for the given scope

Required permissions: `Custom Rules.view`

Parameters:

- `skip` [query, integer]: Skip first number of items (0-1000). To iterate over more than 1000 items,  use "cursor". Example: "150".
- `limit` [query, integer]: Limit number of returned items (1-1000). Example: "10".
- `cursor` [query, string]: Cursor position returned by the last request. Use to iterate over more than 1000 items. Example: "YWdlbnRfaWQ6NTgwMjkzODE=".
- `countOnly` [query, boolean]: If true, only total number of items will be returned, without any of the actual objects.
- `skipCount` [query, boolean]: If true, total number of items will not be calculated, which speeds up execution time.
- `platformRuleIds` [query, array]: platform rule ids. Example: "225494730938493804,225494730938493915".
- `excludeIds` [query, array]: List of entity ids to exclude from select_all. Example: "225494730938493804,225494730938493915".
- `scopeId` [query, string]: The Account, Site, or Group ID, depending on the scope. Null if the scope is Global. Example: "225494730938493804".
- `scopeLevel` [query, string] (enum: site, account, group, global): To filter by scope, enter one or more scopes, separated by commas. Example: "site".
- `severities` [query, array]: Severities. Example: "Info".
- `attackSurfaces` [query, array]: To filter by attack surfaces associated with the rule.
- `sources` [query, array]: To filter by sources associated with the rule.
- `statuses` [query, array]: Statuses. Example: "Activating".
- `statusReasons` [query, array]: To filter by the rule status reason (matches rules whose status reason is any of the given values).
- `mitreTactics` [query, array]: To filter by sources associated with the rule.
- `s1ql__contains` [query, string]: To filter by a substring of the query content
- `description__contains` [query, string]: To filter by a substring of the rule description
- `ruleNameSubstring` [query, string]: To filter by a substring of the rule name
- `tags` [query, array]: To filter by tags associated with the rule.
- `categories` [query, array]: Categories. Example: "Events".
- `hideQuery` [query, string] (enum: Shown, Hidden): To filter by hideQuery of the rule params. Example: "Shown".
- `labels` [query, array]: To filter by labels.
- `activeResponse` [query, boolean]: The active response status for the rule.
- `mdrCoverage` [query, array]: To filter by MDR coverage labels associated with the rule.

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.
