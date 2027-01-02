# Automatic actions, Event control, Application Control and identity response

Four platform features that act on alerts, endpoint events, applications and identity accounts. For
each one: what it does, whether the API can drive it, and how to check the result.

| Feature | With an API token | In the console |
|---|---|---|
| [Automatic alert actions](#automatic-alert-actions) | Create, read, update, disable, delete (GraphQL) | Alerts > Automatic actions, or Policies and settings > General > Automatic actions |
| [Event control](#event-control) | Not available | Policies and settings > Event control |
| [Application Control](#application-control) | Not available | Yes, with the add-on |
| [Identity response actions](#identity-response-actions) | Read what an alert offers with `uam_available_actions` | Mitigate, on an identity alert |

## Automatic alert actions

A rule runs actions on each new alert that matches its conditions. Rules belong to a site, an account
or the whole console.

**Endpoint:** `POST /web/api/v2.1/automation-rules/graphql`, through `s1_api_post` or `S1Client.post`.
It is the endpoint behind the console page and is not in the published API specification, so check a
saved rule by reading it back. Write operations change the tenant: confirm the scope, conditions and
actions with the user first.

### How rules run

- **Ranked** (`independent: false`): only the highest-ranked matching rule runs. It can use every
  action.
- **Independent** (`independent: true`): every matching rule runs. Endpoint actions come back
  disabled with `DISABLED_REASON_NOT_RANKED`; note, status, verdict and assignment are available.
- A ranked and an independent rule can both run on one alert. The first rule to set a field wins: a
  later rule still adds its note, but its status change is skipped.
- Site rules are evaluated before account rules, and account rules before global rules.
- Rules do not run on a site that has an MDR add-on. Check the site's licences first.
- The alert history names the rule, its id and its version for each change. Notes added by a rule
  have no author.

### Read

```graphql
query($s: ScopeSelectorInput) {
  userPermissions { canCreateRules }
  rules(scope: $s, first: 50, includeAncestors: true) {
    totalCount
    edges { node { id name status independent rank expressionQuery actions
                   alertsActioned lastMatchedAt expiresAt endpointCap hashCap } }
  }
}
```

Variables: `{"s": {"scopeType": "SITE", "scopeIds": ["<siteId>"]}}`. `scopeType` is `SITE` or
`ACCOUNT`.

`ruleAvailableActions(independent: <bool>, scope: <RuleScopeInput>)` lists the action ids for a scope,
with a `disabledReason` when one cannot be used. Rule action ids carry a `uam/` prefix that alert
actions do not: `uam/S1/alert/addNote`, `uam/S1/alert/statusUpdate`,
`uam/S1/alert/analystVerdictUpdate`, `uam/S1/alert/assignUser`.

### Create

```graphql
mutation($name: String!, $scope: RuleScopeInput!, $expr: RuleExpressionInput, $text: String,
         $status: RuleStatus, $actions: [RuleActionInput], $independent: Boolean!,
         $expires: OffsetDateTime) {
  createRule(name: $name, scope: $scope, ruleExpression: $expr, ruleExpressionQuery: $text,
             status: $status, actions: $actions, independent: $independent, expiresAt: $expires) {
    id name status rank version
  }
}
```

```json
{
  "name": "Note on blocked signature X",
  "scope": {"scopeLevel": "SITE", "accountId": "<accountId>", "siteId": "<siteId>"},
  "expr": {"type": "GROUP", "condition": "OR", "expressions": [
    {"type": "GROUP", "condition": "AND", "expressions": [
      {"type": "ITEM", "propertyName": "alertName", "propertyPath": "name",
       "operation": "FULLTEXT", "value": "<text in the alert name>"}]}]},
  "text": "Alert Name contains \"<text in the alert name>\"",
  "status": "DRAFT",
  "independent": true,
  "expires": "<ISO-8601 UTC, or null for never>",
  "actions": [
    {"id": "uam/S1/alert/addNote", "params": {"formattedNote":
      {"type": "PLAIN_TEXT", "text": "<note>", "plainText": "<note>"}}},
    {"id": "uam/S1/alert/statusUpdate", "params": {"status": {"value": "RESOLVED"}}}]
}
```

- A site rule needs both `accountId` and `siteId`.
- Send `ruleExpressionQuery`. Without it, or with an action id that has no `uam/` prefix, the call
  returns `Internal Server Error` and creates nothing.
- `ruleExpressionQuery` is display text. The rule runs on `ruleExpression`, and the two are not
  compared, so keep them in step.
- Property names and paths are not checked on save. A rule with a path that does not exist still
  saves without an error. Take both values from the alerts API (`POST
  /web/api/v2.1/unifiedalerts/graphql`), which lists every alert field:
  `{ alertColumnMetadata { fieldId filterTypes path { detailsApi } } }`. Use `fieldId` as
  `propertyName` and `path.detailsApi` as `propertyPath`. Examples: `assetAgentUuid` is
  `asset.agentUuid`, and `fileSha256` is `process.file.sha256`. For the operation of each field type,
  save a draft in the console and read its `expression` back.

### Action limits

A limit caps what one rule may act on in a day. Which limit applies depends on the action:

| Field | The API describes it as | Accepted on a rule with |
|---|---|---|
| `endpointCap` | Distinct endpoints the rule may affect per day | An endpoint or file action, such as `uam/S1/quarantine` |
| `hashCap` | Distinct hashes the rule may exclude per day | Add to Exclusions or Add to Blocklist only |

- Each takes 1 to 1000. Leave it out for no limit. Any other value is refused, and the saved value stays
  as it was: `Endpoint cap must be between 1 and 1000`.
- `updateRule` replaces the whole rule. Leaving the limit out of an update **removes** it, so send it
  every time.
- On a note or status rule a limit is refused: `Endpoint cap can only be set for a rule with high
  impact actions`.
- The endpoint limit is a count of endpoints, so several files on one endpoint use one. Do not rely on
  it to cap the number of files acted on.
- `endpointUsage` and `hashUsage` on the rule are the day's usage. They are null when no limit is set.

Set a limit on every rule that contains, blocks or excludes, and watch the usage in the first days.
Add the limit to `createRule`, or set it
on an existing rule with `updateRule`, which takes the same arguments plus the rule id:

```graphql
mutation($id: UUID!, $name: String!, $scope: RuleScopeInput!, $expr: RuleExpressionInput, $text: String,
         $status: RuleStatus, $actions: [RuleActionInput], $independent: Boolean!,
         $expires: OffsetDateTime, $endpointCap: Int, $hashCap: Int) {
  updateRule(id: $id, name: $name, scope: $scope, ruleExpression: $expr, ruleExpressionQuery: $text,
             status: $status, actions: $actions, independent: $independent, expiresAt: $expires,
             endpointCap: $endpointCap, hashCap: $hashCap) {
    id version endpointCap hashCap
  }
}
```

Leave out the limit that does not apply to the rule's actions. For `createRule`, declare
`$endpointCap: Int` and `$hashCap: Int` and pass them the same way.

### Check what a file action would hit

Before a rule quarantines, blocks or excludes a file, check which file the alert is about. A custom
detection that treats a match as a threat can raise the threat on the **parent** process: a detection
on process creation, started from PowerShell, raised the threat on `powershell.exe` while the alert
listed the new program as its file. A file action on that alert could reach a Windows system file.

- Run the detection on its own first, and compare the file on the alert with the linked threat.
- Add a condition on the file's hash, or on its exact name, to the action rule.
- Enable the action only when both point at the file you mean.

### Roll out

1. Create the rule as `DRAFT`. In the console, its Results preview lists recent alerts that match.
2. Set an expiry date for a first run.
3. Enable it with `updateRule` (send the whole rule, not only the changed field) or
   `updateRulesStatus(scope, filters, status)`.
4. Prove it: post one matching and one non-matching test alert with `uam_ingest_alert`, then read both
   with `uam_get_alert`. Expect the note and status on the first alert within seconds, and nothing on
   the second.
5. Remove a rule with `deleteRules(scope, filters)` and read the list back.

`updateRulesStatus` and `deleteRules` act on **every rule the filter matches**. Always pass explicit
ids: `filters: [{"fieldId": "id", "stringIn": {"values": ["<ruleId>"]}}]`.

## Event control

An event collection filter stops matching EDR events at the agent, before they reach the Data Lake.
It applies to Linux and Container agents 24.3 and later, and needs Cloud Workload Security Complete or
Endpoint Complete. Create and manage filters in the console: an API token cannot read or change them.

**Filtered events cannot be recovered.** They are not searchable and no custom detection fires on
them. Agent detection engines keep working. Before you recommend a filter, check that no detection,
hunt, dashboard or compliance report reads the events it removes.

**Filter syntax.** A filter is a short condition, not a full PowerQuery:

| Filter | Result |
|---|---|
| `event.type = 'Process Creation' and tgt.process.image.path = '/opt/app/healthcheck'` | Accepted |
| `tgt.process.image.path contains '/opt/app/'` | Accepted, but broader |
| `event.type = 'Process Creation'` alone | Refused: `There is no rule condition in the query.` |
| `event.type = *` | Refused: unsupported operator |
| `in (...)` on `tgt.process.name` | Refused: unsupported operator |
| `matches '<regex>'` | Refused: generic match is not supported |
| Any pipe, such as `\| group count()` | Refused: `Full PowerQuery syntax is not supported` |

**Steps.**

1. Measure the events first with `powerquery_run`, using the same condition.
2. In the console at the site or account, choose Create event collection filter, enter the condition
   and run **Simulate**. It returns the number of matching events in the last 7 days and their
   approximate size.
3. Create the filter. Allow about 5 minutes for agents to apply it.
4. Query the filtered events and a similar set that should still arrive. The first count stops rising
   and the second carries on.
5. To undo it, disable or delete the filter. New events return; the filtered ones do not.

## Application Control

Application Control allows or blocks applications on Windows and macOS endpoints. It needs Endpoint
Complete with the Application Control add-on, console S-26.2.6 or later, and agents 26.2 or later. It
has its own View and Edit permissions.

There is no published API for it, so manage rules in the console. To help the user prepare:

1. Check the site's licences for the add-on ([licences.md](licences.md)).
2. Build the candidate list from telemetry: with `powerquery_run`, group process events by path,
   publisher and hash, and use those exact values in the rules.
3. Start with rules that allow and monitor. Review what they report, then move to block.
4. Keep the default action off Block until the review is complete. An offline endpoint keeps the last
   policy it received.

## Identity response actions

On an identity alert, the console's Mitigate window can act on the account in the identity provider:

- **Okta:** Suspend, Unsuspend, Reset Password.
- **Microsoft Entra ID:** Block, Unblock.

It needs console S-26.4.2, Windows agent 25.2.3 or later, an Endpoint licence with Identity for IdPs or
Identity Security, and a connected identity provider. The connector needs `okta.users.manage` for Okta,
or `User.ReadWrite.All` or `Directory.ReadWrite.All` for Entra ID. Acting on a privileged Entra account
also needs the Privileged Authentication Administrator role. One request covers up to 100 alerts and
fails if it has not finished in 15 minutes. The result is in the alert's Timeline and Mitigation tab.

**Check before you recommend one.** Call `uam_available_actions` on the alert at **site** scope. Only
offer what it lists as enabled, and quote `disabledReason` for the rest. An alert that reached UAM
through the ingest API is offered triage actions (note, status, verdict, assignment, case) and no
identity response action, even when its product is Identity.

Suspending, blocking or resetting an account affects a real person. Name the account and the action,
and get a clear yes from the user for each one.
