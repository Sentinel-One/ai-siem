<!-- op: GET /web/api/v2.1/cloud-detection/rules -->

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

<!-- op: PUT /web/api/v2.1/cloud-detection/rules/{rule_id} -->

> **Update a scheduled PowerQuery rule in place.** Send the full `data` block (the create shape,
> with `status: "Active"`, `queryType: "scheduled"`, `queryLang: "2.0"` and `scheduledParams`) and
> the scope envelope `filter: {accountIds: [...]}` or `siteIds`. The query changes in place and the
> rule goes back to `Activating`, then `Active`. You do not need to delete and recreate it. To
> remove a rule, `DELETE /cloud-detection/rules` with body `{"filter": {"ids": ["<rule_id>"]}}`
> (returns `{data: {affected: N}}`). `affected` also counts a rule the call only disabled, so list
> again and repeat the DELETE for any id still listed (see `../detection-rules.md`). A rule managed by Detection as Code refuses this PUT; change it in its
> Git repository.

---

<!-- op: POST /web/api/v2.1/cloud-detection/rules/parse-vcs -->

> **Detection as Code.** Prefer the s1-secops-mcp tools `dac_diff` and `dac_apply`. `mode=diff` writes
> nothing. `file` is a ZIP holding `deployments.yaml` (`targets`, `deploy`) and the rule YAML files;
> keep `vcsRepoId` stable, because it keys rule ownership. `hideLogic: true` also needs Perform Advanced
> Actions. Responses: 200 `{data: {creates, updates, deletes, imports, retains, summary, vcsRepoId}}`;
> 400 is either `errors[]` with code 4000010 (parse or schema problem) or
> `{data: {validationErrors: {global, rules}}}` (semantic problem); back-to-back calls return 429 as
> nginx HTML with no `Retry-After`, so retry with backoff. Full contract: `../detection-rules.md`, "Detection as Code endpoints".

<!-- op: GET /web/api/v2.1/cloud-detection/rules/export-vcs -->

> **Returns a ZIP, not JSON:** read it with `dac_export` or `s1_api_download`. A page holds up to
> 500 rules, and `limit` above 500 returns 400. `export-summary.json` carries `exported`, `limit`,
> `nextCursor` and `totalItems`; rules are under
> `rules/<scopeLevel>-<scopeId>/exported-rule-<ruleId>.yaml`. Pass the previous `nextCursor` as
> `cursor`. Do not pass `isLegacy`: it returns HTTP 400 "Unknown field".
