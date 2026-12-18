# Custom Detection Rule

9 endpoints.

## `DELETE /web/api/v2.1/cloud-detection/rules`

**Delete Rules**
`operationId`: `_web_api_cloud-detection_rules_delete`

Deletes Custom Detection Rules that match a filter.

Required permissions: `Custom Rules.manage`

Parameters:

- `body` [body, v2_1.rules.schemas_RuleDeleteSchema]:
  Body fields: `filter` required (siteIds, accountIds, groupIds, platformRuleIds, excludeIds, scopeId, scopeLevel, severities, attackSurfaces, sources, statuses, mitreTactics, s1qlSubstring, descriptionSubstring, nameSubstring, tags, categories, hideQuery, labels, activeResponse, ids, scopes, status, severity, expirationMode, +19 more).

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/cloud-detection/rules`

**Get Rules**
`operationId`: `_web_api_cloud-detection_rules_get`

Get a list of Custom Detection Rules for a given scope. <br>Note:  You can create and see rules only for your highest available scope. For example, if your username has an access level of scope Account, you cannot see rules created for the Global scope or rules created for a specific Site.

> **Pass `isLegacy=false` to see scheduled rules.** Without it the list leaves out every
> `queryType=scheduled` rule, with no error or warning. Before you say a tenant has no scheduled
> detections, list with `isLegacy=false`.
>
> - All rules: `GET /cloud-detection/rules?isLegacy=false&limit=200`
> - Scheduled only: `GET /cloud-detection/rules?isLegacy=false&queryType=scheduled&limit=200`
> - Events only: `GET /cloud-detection/rules?queryType=events&limit=200`
> - Name search: `GET /cloud-detection/rules?isLegacy=false&name__contains=<text>`
>
> `includeScheduledRules=true` also needs `isLegacy=false` (400 without it). Search names with
> `name__contains`: it takes at least 2 characters and works with `queryType`. Do not use
> `nameSubstring`: it returns HTTP 500, alone or with other filters.

Required permissions: `Custom Rules.view`

Parameters:

- `skip` [query, integer]: Skip first number of items (0-1000). To iterate over more than 1000 items,  use "cursor". Example: "150".
- `limit` [query, integer]: Limit number of returned items (1-1000). Example: "10".
- `cursor` [query, string]: Cursor position returned by the last request. Use to iterate over more than 1000 items. Example: "YWdlbnRfaWQ6NTgwMjkzODE=".
- `countOnly` [query, boolean]: If true, only total number of items will be returned, without any of the actual objects.
- `skipCount` [query, boolean]: If true, total number of items will not be calculated, which speeds up execution time.
- `sortBy` [query, string] (enum: id, name, status, expirationMode, expired, queryType, reachedLimit, statusReason, severity, expiration, createdAt, updatedAt, generatedAlerts, description, scopeHierarchy, scope, activeResponse, lastAlertTime, queryLang): The column to sort the results by. Example: "id".
- `sortOrder` [query, string] (enum: asc, desc): Sort direction. Example: "asc".
- `siteIds` [query, array]: List of Site IDs to filter by. Example: "225494730938493804,225494730938493915".
- `accountIds` [query, array]: List of Account IDs to filter by. Example: "225494730938493804,225494730938493915".
- `groupIds` [query, array]: List of Group IDs to filter by. Example: "225494730938493804,225494730938493915".
- `platformRuleIds` [query, array]: platform rule ids. Example: "225494730938493804,225494730938493915".
- `excludeIds` [query, array]: List of entity ids to exclude from select_all. Example: "225494730938493804,225494730938493915".
- `scopeId` [query, string]: The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release. Example: "225494730938493804".
- `scopeLevel` [query, string] (enum: site, account, group, global): To filter by scope, enter one or more scopes, separated by commas. Example: "site".
- `severities` [query, array]: The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release. Example: "Info".
- `attackSurfaces` [query, array]: The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release.
- `sources` [query, array]: The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release.
- `statuses` [query, array]: The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release. Example: "Activating".
- `mitreTactics` [query, array]: The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release.
- `s1qlSubstring` [query, string]: The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release.
- `descriptionSubstring` [query, string]: The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release.
- `nameSubstring` [query, string]: The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release.
- `tags` [query, array]: The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release.
- `categories` [query, array]: The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release. Example: "Events".
- `hideQuery` [query, string] (enum: Shown, Hidden): The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release. Example: "Shown".
- `labels` [query, array]: The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release.
- `activeResponse` [query, boolean]: The active response status for the rule.
- `ids` [query, array]: To filter by Rule ID, enter one or more Rule IDs, separated by commas. Example: "225494730938493804,225494730938493915".
- `scopes` [query, array]: To filter by scope, enter one or more scopes, separated by commas. Example: "site".
- `status` [query, array]: To filter by status, enter one or more statuses, separated by commas. Example: "Draft".
- `severity` [query, array]: To filter by severity, enter one or more severities, separated by commas. Example: "Info".
- `expirationMode` [query, string] (enum: Permanent, Temporary): The expiration mode. Example: "Permanent".
- `expired` [query, boolean]: Rule expired or not.
- `reachedLimit` [query, boolean]: Rule reached limit or not.
- `queryType` [query, array]: Enter a list of query types. Example: "events".
- `queryLang` [query, array]: To filter by query language, enter one or more values (e.g. 1.0, 2.0), separated by commas. Example: "1.0".
- `exclusionIds` [query, array]: Filter by attached Detection Exclusion IDs. Returns rules attached to any of the specified exclusions. Example: "225494730938493804,225494730938493915".
- `name__contains` [query, array]: Free-text filter by rule name. You can enter multiple values, separated by commas. Example: "Service Pack 1".
- `description__contains` [query, array]: Free-text filter by rule description. You can enter multiple values, separated by commas. Example: "Service Pack 1".
- `creator__contains` [query, array]: Free-text filter by rule creator. You can enter multiple values, separated by commas. Example: "Service Pack 1".
- `updater__contains` [query, array]: Free-text filter by last modifier. You can enter multiple values, separated by commas. Example: "<john@example.com>".
- `scopeName__contains` [query, array]: Free-text filter by scope name. You can enter multiple values, separated by commas. Example: "my-account".
- `s1ql__contains` [query, array]: Free-text filter by S1 query. You can enter multiple values, separated by commas. Example: "Service Pack 1".
- `query` [query, array]: Free-text filter by S1 query. You can enter multiple values, separated by commas. Example: "Service Pack 1".
- `createdAt__gte` [query, string]: Filter by created-at greater than or equal to a datetime. Example: "2018-02-27T04:49:26.257525Z".
- `createdAt__lte` [query, string]: Filter by created-at less than or equal to a datetime. Example: "2018-02-27T04:49:26.257525Z".
- `updatedAt__gte` [query, string]: Filter by last-modified greater than or equal to a datetime. Example: "2018-02-27T04:49:26.257525Z".
- `updatedAt__lte` [query, string]: Filter by last-modified less than or equal to a datetime. Example: "2018-02-27T04:49:26.257525Z".
- `filterBy` [query, string] (enum: Template, Platform): The API ignores this field. It's kept for backward compatibility only, and will be removed in a future release. Example: "Template".
- `disablePagination` [query, boolean]: If True, all rules for the requested scope will be returned.
- `isLegacy` [query, boolean]: If True, alertsCount will be retrieved from Star and not from UAM.
- `includeHiddenLogicRules` [query, boolean]: If True and isLegacy is True, include rules whose logic is hidden. The query content will still be masked for non-privileged users.
- `platformRuleId` [query, array]: To filter by the platform rule the rules were created from, enter one or more platform rule IDs, separated by commas. Example: "225494730938493804,225494730938493915".
- `ruleOrigin` [query, string] (enum: custom, platform): The origin of the rules: "custom" for rules created by the user, "platform" for rules created from a Detection Library (platform) rule. When omitted, only custom rules are returned. Example: "custom".
- `scopeInclusion` [query, string] (enum: all, selfAndDescendants): Which scopes to return rules from, relative to the requested scope: "all" returns the requested scope and everything above and below it, "selfAndDescendants" returns the requested scope and every level below it. When omitted, behaves as "all". Example: "all".
- `includeScheduledRules` [query, boolean]: If True, includes scheduled rules. Requires isLegacy=false.

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `POST /web/api/v2.1/cloud-detection/rules`

**Create Rule**
`operationId`: `_web_api_cloud-detection_rules_post`

Create a Custom Detection Rule for a scope specified by ID. To get the ID, run "accounts", "sites", "groups", or set "tenant" to "true" for Global.

Required permissions: `Custom Rules.manage`
Optional permissions: `Threats.markSuspicious, Threats.markThreat, Endpoints.disconnectFromNetwork`

Parameters:

- `body` [body, v2_1.rules.schemas_PostRuleSchema]:
  Body fields: `data` required (name, description, severity, expirationMode, expiration, queryType, s1ql, status, networkQuarantine, treatAsThreat, queryLang, correlationParams, scheduledParams, uebaParams, coolOffSettings, hideLogic, entityMappings, id, templateRuleId, exclusionIds); `filter` required (accountIds, siteIds, groupIds, tenant).

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `PUT /web/api/v2.1/cloud-detection/rules/disable`

**Disable Rules**
`operationId`: `_web_api_cloud-detection_rules_disable_put`

Disable Custom Detection Rules based on a filter.

Required permissions: `Custom Rules.manage`

Parameters:

- `body` [body, v2_1.rules.schemas_FilterRuleSchema]:
  Body fields: `filter` required (siteIds, accountIds, groupIds, platformRuleIds, excludeIds, scopeId, scopeLevel, severities, attackSurfaces, sources, statuses, mitreTactics, s1qlSubstring, descriptionSubstring, nameSubstring, tags, categories, hideQuery, labels, activeResponse, ids, scopes, status, severity, expirationMode, +19 more).

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `PUT /web/api/v2.1/cloud-detection/rules/enable`

**Activate Rules**
`operationId`: `_web_api_cloud-detection_rules_enable_put`

Activate Custom Detection Rules based on a filter.

Required permissions: `Custom Rules.manage`

Parameters:

- `body` [body, v2_1.rules.schemas_FilterRuleSchema]:
  Body fields: `filter` required (siteIds, accountIds, groupIds, platformRuleIds, excludeIds, scopeId, scopeLevel, severities, attackSurfaces, sources, statuses, mitreTactics, s1qlSubstring, descriptionSubstring, nameSubstring, tags, categories, hideQuery, labels, activeResponse, ids, scopes, status, severity, expirationMode, +19 more).

Responses: 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/cloud-detection/rules/entity-mapping-options`

**Get Entity Mapping Options**
`operationId`: `_web_api_cloud-detection_rules_entity-mapping-options_get`

Get available entity mapping options. Returns valid identifier types for asset lookup routing.

Required permissions: `Custom Rules.view`

Responses: 200 Success, 401 Unauthorized access - please sign in and retry.

## `GET /web/api/v2.1/cloud-detection/rules/export-vcs`

**Export Rules as DAC YAML**
`operationId`: `_web_api_cloud-detection_rules_export-vcs_get`

Export custom detection rules to a ZIP file that contains YAML files. Commit these YAML files in a version control system (VCS) repository and manage them as Detection-as-Code (DAC) rules.<br>Without filters, the API exports all the custom rules except rules managed as DAC. The API omits the queries for rules with hidden query logic.<br>The response is a ZIP file with one YAML file per rule, grouped in folders by scope under "rules/", and an "export-summary.json" file.

> **Returns a ZIP, not JSON:** read it with `dac_export` or `s1_api_download`. A page holds up to
> 500 rules, and `limit` above 500 returns 400. `export-summary.json` carries `exported`, `limit`,
> `nextCursor` and `totalItems`; rules are under
> `rules/<scopeLevel>-<scopeId>/exported-rule-<ruleId>.yaml`. Pass the previous `nextCursor` as
> `cursor`. Do not pass `isLegacy`: it returns HTTP 400 "Unknown field".

Required permissions: `Custom Rules.view`

Parameters:

- `skip` [query, integer]: Skip first number of items (0-1000). To iterate over more than 1000 items,  use "cursor". Example: "150".
- `limit` [query, integer]: Limit number of returned items (1-500). Example: "10".
- `cursor` [query, string]: Cursor position returned by the last request. Use to iterate over more than 1000 items. Example: "YWdlbnRfaWQ6NTgwMjkzODE=".
- `countOnly` [query, boolean]: If true, only total number of items will be returned, without any of the actual objects.
- `skipCount` [query, boolean]: If true, total number of items will not be calculated, which speeds up execution time.
- `siteIds` [query, array]: List of Site IDs to filter by. Example: "225494730938493804,225494730938493915".
- `accountIds` [query, array]: List of Account IDs to filter by. Example: "225494730938493804,225494730938493915".
- `groupIds` [query, array]: List of Group IDs to filter by. Example: "225494730938493804,225494730938493915".
- `ids` [query, array]: To filter by Rule ID, enter one or more Rule IDs, separated by commas. Example: "225494730938493804,225494730938493915".
- `scopes` [query, array]: To filter by scope, enter one or more scopes, separated by commas. Example: "site".
- `status` [query, array]: To filter by status, enter one or more statuses, separated by commas. Example: "Draft".
- `severity` [query, array]: To filter by severity, enter one or more severities, separated by commas. Example: "Info".
- `expirationMode` [query, string] (enum: Permanent, Temporary): The expiration mode. Example: "Permanent".
- `expired` [query, boolean]: Rule expired or not.
- `reachedLimit` [query, boolean]: Rule reached limit or not.
- `queryType` [query, array]: Enter a list of query types. Example: "events".
- `queryLang` [query, array]: To filter by query language, enter one or more values (e.g. 1.0, 2.0), separated by commas. Example: "1.0".
- `exclusionIds` [query, array]: Filter by attached Detection Exclusion IDs. Returns rules attached to any of the specified exclusions. Example: "225494730938493804,225494730938493915".
- `name__contains` [query, array]: Free-text filter by rule name. You can enter multiple values, separated by commas. Example: "Service Pack 1".
- `description__contains` [query, array]: Free-text filter by rule description. You can enter multiple values, separated by commas. Example: "Service Pack 1".
- `creator__contains` [query, array]: Free-text filter by rule creator. You can enter multiple values, separated by commas. Example: "Service Pack 1".
- `updater__contains` [query, array]: Free-text filter by last modifier. You can enter multiple values, separated by commas. Example: "<john@example.com>".
- `scopeName__contains` [query, array]: Free-text filter by scope name. You can enter multiple values, separated by commas. Example: "my-account".
- `s1ql__contains` [query, array]: Free-text filter by S1 query. You can enter multiple values, separated by commas. Example: "Service Pack 1".
- `query` [query, array]: Free-text filter by S1 query. You can enter multiple values, separated by commas. Example: "Service Pack 1".
- `createdAt__gte` [query, string]: Filter by created-at greater than or equal to a datetime. Example: "2018-02-27T04:49:26.257525Z".
- `createdAt__lte` [query, string]: Filter by created-at less than or equal to a datetime. Example: "2018-02-27T04:49:26.257525Z".
- `updatedAt__gte` [query, string]: Filter by last-modified greater than or equal to a datetime. Example: "2018-02-27T04:49:26.257525Z".
- `updatedAt__lte` [query, string]: Filter by last-modified less than or equal to a datetime. Example: "2018-02-27T04:49:26.257525Z".

Responses: 200 Zip archive of rule YAML files, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.

## `POST /web/api/v2.1/cloud-detection/rules/parse-vcs`

**Parse VCS Rules and Calculate Diff**
`operationId`: `_web_api_cloud-detection_rules_parse-vcs_post`

Parse a ZIP file from your repository and compare it with the current Detection-as-Code (DAC) rules in the database.<br>Send a multipart/form-data request with a file field that contains the ZIP file, and the vcsRepoId, vcsRepoName, and vcsCommitId fields.<br>Set mode query parameter for the required operation. In the diff mode (default), the API returns the sync plan that shows the rules to create, update, delete, retain, and import. In the apply mode, the API writes the changes to the database.<br>If a rule has deletePolicy: Retain, and the rule is deleted from the repository, DAC stops managing the rule but doesn't delete it in the database.<br>A rule with importCustomRuleId fails to import with HTTP 400 if the rule's YAML file doesn't match the existing rule. This prevents unintended changes to a DAC rule.

> **Detection as Code.** Prefer the s1-secops-mcp tools `dac_diff` and `dac_apply`. `mode=diff` writes
> nothing. `file` is a ZIP holding `deployments.yaml` (`targets`, `deploy`) and the rule YAML files;
> keep `vcsRepoId` stable, because it keys rule ownership. `hideLogic: true` also needs Perform Advanced
> Actions. Responses: 200 `{data: {creates, updates, deletes, imports, retains, summary, vcsRepoId}}`;
> 400 is either `errors[]` with code 4000010 (parse or schema problem) or
> `{data: {validationErrors: {global, rules}}}` (semantic problem); back-to-back calls return 429 as
> nginx HTML with no `Retry-After`, so retry with backoff. Full contract: `../detection-rules.md`, "Detection as Code endpoints".

Required permissions: `Custom Rules.manage`

Parameters:

- `mode` [query, string] (enum: diff, apply): Mode of operation: diff (default) compares with current state, apply persists the changes
- `vcsRepoId` [formData, string] **required**: VCS repository identifier
- `vcsRepoName` [formData, string] **required**: VCS repository name
- `vcsCommitId` [formData, string] **required**: VCS commit ID
- `file` [formData, file] **required**: Zip archive with deployments.yaml and the rule YAML files

Responses: 200 Success, 400 Validation errors found, 401 Unauthorized access - please sign in and retry.

## `PUT /web/api/v2.1/cloud-detection/rules/{rule_id}`

**Update Rule**
`operationId`: `_web_api_cloud-detection_rules_{rule_id}_put`

Change a Custom Detection rule. <br>This command requires the rule ID. (See Get Rules).

> **Update a scheduled PowerQuery rule in place.** Send the full `data` block (the create shape,
> with `status: "Active"`, `queryType: "scheduled"`, `queryLang: "2.0"` and `scheduledParams`) and
> the scope envelope `filter: {accountIds: [...]}` or `siteIds`. The query changes in place and the
> rule goes back to `Activating`, then `Active`. You do not need to delete and recreate it. To
> remove a rule, `DELETE /cloud-detection/rules` with body `{"filter": {"ids": ["<rule_id>"]}}`
> (returns `{data: {affected: N}}`). `affected` also counts a rule the call only disabled, so list
> again and repeat the DELETE for any id still listed (see `../detection-rules.md`). A rule managed by Detection as Code refuses this PUT; change it in its
> Git repository.

---

Required permissions: `Custom Rules.manage`
Optional permissions: `Threats.markSuspicious, Threats.markThreat, Endpoints.disconnectFromNetwork`

Parameters:

- `rule_id` [path, string] **required**: The Rule ID in the URL path. Example: "225494730938493804".
- `body` [body, v2_1.rules.schemas_PostRuleSchema]:
  Body fields: `data` required (name, description, severity, expirationMode, expiration, queryType, s1ql, status, networkQuarantine, treatAsThreat, queryLang, correlationParams, scheduledParams, uebaParams, coolOffSettings, hideLogic, entityMappings, id, templateRuleId, exclusionIds); `filter` required (accountIds, siteIds, groupIds, tenant).

Responses: 404 Custom Detection rule not found, 200 Success, 400 Invalid user input received. See error details for further i, 401 Unauthorized access - please sign in and retry.
