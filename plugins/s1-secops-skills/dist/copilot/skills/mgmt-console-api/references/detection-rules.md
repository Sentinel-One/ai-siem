## Detection rules and saved filters: request-body schema rules

### Custom Detection Rules and STAR Rules: POST /cloud-detection/rules

Before deploying or replacing a rule, prove it: one rule end to end with the `detection-lab` skill, a library or batch with the detection testing playbook (`sdl-solutions/references/detection-testing.md`: platform coverage, real-data validation, alert proof and A/B).

**STAR rules** ("streaming threat assessment rules") are the product name for real-time
detection rules that evaluate every matching event as it arrives. There is no separate
`/star-rules` API path; that path returns 404. STAR rules are `cloud-detection/rules`
with `queryType=events`, the same endpoint as all other Custom Detection Rules.

`queryType` enum (from swagger): `events`, `scheduled`, `correlation`, `uebafirstseen`.

---

#### ⚠️ LISTING DETECTION RULES: read this BEFORE calling GET /cloud-detection/rules

The list endpoint hides `queryType: "scheduled"` rules by default. **Without `isLegacy=false` in the query string, scheduled rules return 0 results even though they exist and are visible in the console UI.** This is the most common difference between API output and what the console shows. The response omits scheduled rules with no error and no warning.

**Always pass `isLegacy=false` when listing.** The only time you can omit it is if you are 100% sure you only care about events-type STAR rules and want to filter scheduled rules out.

To read one rule, list with `ids=<rule id>`: `GET /cloud-detection/rules/<id>` returns HTTP 405.

`s1_api_get` on `/cloud-detection/rules` (the listing, with any filter) adds `isLegacy=false` unless you set `isLegacy` yourself, in `params` or in the path's query string; your value is then sent unchanged. The host-only Python client (`scripts/s1_client.py`) does the same. Other sub-paths such as `/rules/export-vcs` are left alone, because they reject the parameter. Any other client must send it explicitly.

| Goal | Correct query | Anti-pattern (wrong, no error) |
|---|---|---|
| List all detection rules | `GET /cloud-detection/rules?isLegacy=false&limit=200` | `GET /cloud-detection/rules?limit=200`: drops scheduled |
| List only scheduled detections | `GET /cloud-detection/rules?isLegacy=false&queryType=scheduled&limit=200` | `GET /cloud-detection/rules?queryType=scheduled`: returns 0 |
| List only events (STAR) rules | `GET /cloud-detection/rules?queryType=events&limit=200` | (this one is safe; events rules are not gated by `isLegacy`) |
| Search by name across all types | `GET /cloud-detection/rules?isLegacy=false&name__contains=Foo` | `GET /cloud-detection/rules?name__contains=Foo`: drops scheduled |

**Verdict-language note for analysts:** if you query without `isLegacy=false` and the response is empty, the correct statement is "no events rules came back; I haven't yet checked scheduled rules", not "this tenant has zero scheduled detections". Promoting the absence of evidence to "confirmed zero" is the mistake this rule prevents.

`queryType` accepts a single value or an array (comma-separated): `queryType=scheduled` or `queryType=events,scheduled` both work. Search names with `name__contains` (2 or more characters), which works with `queryType`; `nameSubstring` returns HTTP 500, alone or combined.

---

**⚠️ Pick the right `queryType` for your rule body BEFORE composing the POST. Mismatches return HTTP 400.**

| Rule body language | Correct `queryType` | Correct `queryLang` | Field carrying the query |
|---|---|---|---|
| **PowerQuery (pipe syntax `\|`)** | **`scheduled`** | **`"2.0"`** | `data.scheduledParams.query` |
| S1QL log-search / event search | `events` | `"1.0"` if omitted; set `"2.0"` when the filter uses 2.0 operators | `data.s1ql` |
| First Seen (UEBA) | `uebafirstseen` | **`"2.0"`** | `data.s1ql` (single-event filter) plus `data.uebaParams`; see **First Seen rules** below |
| Correlation | `correlation` | **`"2.0"`** | `data.correlationParams` (`entity`, `matchInOrder`, `subQueries[]`) |

**Any time the rule body has the pipe character `\|` (i.e. PowerQuery), the only working path is `queryType: "scheduled"` + `queryLang: "2.0"`.** `queryType: "events"` rejects pipe syntax (HTTP 400 `Don't understand [|]`), and `queryLang: "2.1"` is not in the enum (HTTP 400 `queryLang: "2.1" is not a valid choice`). Confirmed against the live API.

**Correlation rules also require `queryLang: "2.0"`.** A `queryType: "correlation"` POST without `queryLang` (or with `"1.0"`) returns HTTP 400 `query lang must be 2.0`, even though the subquery bodies themselves can be boolean S1QL (e.g. `EventType = "Logon" AND LogonResult = "Fail"`). So only single-event `events` rules can run at 1.0 (set 2.0 when the filter uses 2.0 operators); both `scheduled` and `correlation` require 2.0. `correlationParams` requires `entity` (`user`/`process`/`ip`/`endpoint`/`storyline`/`custom`/`none`) and `matchInOrder`, with 1 to 10 `subQueries[]` (each `{subQuery, matchesRequired}`); `timeWindow.windowMinutes` is one of {1,5,10,30,60,240,480,720}.

**Checks on save.** `s1_api_post` (create, `/cloud-detection/rules`) and `s1_api_put` (update, `/cloud-detection/rules/<id>`) check the rule before anything is sent:

- **Payload checks:** `queryLang` must be `"1.0"` or `"2.0"`; a `scheduled` or `correlation` rule (or any body with `scheduledParams`) needs `"2.0"`; a `scheduled` rule must set `treatAsThreat: "UNDEFINED"` and `networkQuarantine: false`.
- **Lint:** with `queryLang: "2.0"`, `data.scheduledParams.query`, `data.s1ql` (events and First Seen rules) and every `data.correlationParams.subQueries[].subQuery` get the same PowerQuery lint as `powerquery_run`.

A problem refuses the request with the field, the rule and the fix. The body is never rewritten: fix it and send it again. `skipRuleChecks: true` sends past the payload checks only, and `skipLint: true` past the lint only, so skipping one never skips the other. Findings that did not block come back under `ruleChecks` in the response. Check a body before saving with `powerquery_lint`. A body sent from any other client is not checked, so build it to the same rules (the tables in this file).

**Operational notes for custom detection rules and alerts, validated live:**

- **1.0 operators do not evaluate under `queryLang 2.0`.** An events rule whose body used the S1QL-1.0 operator `ContainsCIS` was accepted at create time but never fired; rewriting it to the 2.0 operator `contains:anycase` fired immediately. `scheduled` and `correlation` rules are always 2.0, so their bodies must use 2.0 operators (`contains:anycase`, `in:anycase`, etc.), not 1.0 forms (`ContainsCIS`, `In`). For `events` rules, omitting `queryLang` stores `"1.0"` (a POST without `queryLang` comes back `queryLang: "1.0"`), while most deployed events rules set `"2.0"` explicitly to get the 2.0 operator set (99 of 100 in one audit). Decide deliberately: leave it defaulted to 1.0 and write 1.0 operators, OR set `queryLang: "2.0"` explicitly and write 2.0 operators. Mixing (2.0 rule, 1.0 operator, or vice versa) is stored without an error and matches nothing. The lint on save refuses a 1.0 operator such as `ContainsCIS` in a `queryLang: "2.0"` body; `powerquery_lint` reports the same finding before you send.
- **Alerts inherit the rule's `description`.** The generated alert carries the rule description verbatim (`ruleInfo.description` on `GET /cloud-detection/alerts`, and `description` on UAM alerts). Because native MITRE is a per-scope capability (a console without it returns HTTP 400 `Unknown field` for `mitre` and `mitreTechniques`; a console with it accepts `[{"id": "T..."}]` items only where MITRE mapping is enabled for the scope, see `powerquery/references/detection-rules.md`) and the schema has no tag or custom-attribute field, embedding metadata in the description (e.g. a `[DaC] MITRE: ... | Tags: ... | Owner: ...` footer) surfaces it as text for a human reader. It does **not** populate the alert's `mitreTactics` / `mitreTechniques` (empty on every STAR alert measured), so MITRE dashboards, filters and multi-tactic scoring do not see it. For a real, queryable mapping use the sdl-solutions "Custom detections with MITRE mapping" solution (`sdl-solutions/references/custom-detection-mitre-mapping.md`): a Hyperautomation watchdog runs the query and posts the alert with `attacks[]` on each `finding_info.related_events[]` entry.
- **Alert-surface split by rule type.** `events` and `correlation` alerts appear in `GET /cloud-detection/alerts`; **scheduled** (PowerQuery) detection alerts do NOT surface there, they appear only in **UAM** (`unifiedalerts` / `uam_list_alerts`). Look for scheduled-rule alerts in UAM, not the REST alerts path. Also `sortBy=createdAt` on `/cloud-detection/alerts` returns `400 "not a valid choice"`, and a free-text `searchText` on `uam_list_alerts` can throw `Field * does not exist or not supported` (use structured filters / `viewType` instead).
- **Scheduled-rule activation latency, and PUT resets it.** After enable, a scheduled rule shows `Activating` ("will become Active within an hour") and then runs on `runIntervalMinutes`. Its first run can come before the status reads `Active` (one first run detected about 5 minutes after enable, Active was first seen at 10 minutes), so poll for alerts from the enable time. Every PUT/update re-enters `Activating`, so repeated re-syncs delay firing. Enable once and avoid churn when waiting for a scheduled rule to fire.

See the **PowerQuery Scheduled Detections** subsection below for the full scheduled-rule body, requirements, and the feature-flag fallback path if the tenant has not enabled Scheduled Detections.

<a id="rule-body-required-fields"></a>**The body every rule needs, whatever its type, on create and on update:** `data` with `name`, `queryType`, `severity`, `expirationMode` and `status`, and `filter` with the scope. A body without one of them returns HTTP 400. The query goes in the part for the type: `s1ql`, `scheduledParams`, `correlationParams` or `uebaParams`.

`expirationMode` valid values: `"Permanent"` or `"Temporary"`. `"Never"` is not valid and returns 400.

**Events (STAR) rule, confirmed CREATE body (live API):**

```json
{
  "data": {
    "name": "my-star-rule",
    "description": "optional",
    "severity": "Low",
    "expirationMode": "Permanent",
    "queryType": "events",
    "status": "Draft",
    "s1ql": "EventType = \"Process Creation\" AND ProcessName = \"suspicious.exe\"",
    "treatAsThreat": "UNDEFINED",
    "networkQuarantine": false
  },
  "filter": {"siteIds": ["<siteId>"]}
}
```

Events rule requirements confirmed against the live API:

- `"activeResponse"` in the body returns HTTP 400 "Unknown field": omit it.
- Set `queryLang: "2.0"` on `events` rules whose filter uses 2.0 operators (`in:anycase`, `contains:anycase`, `starts_with`, `ends_with`, `matches:matchcase`); an omitted `queryLang` is stored as `1.0` and a 2.0 operator then matches nothing. Scheduled and correlation rules always use `"2.0"`.
- `treatAsThreat="UNDEFINED"` is accepted on input but stored as `null` in the response.
- `status="Draft"` creates a rule that never fires even if live telemetry matches.
- GET `nameSubstring` returns HTTP 500: search names with `name__contains`.
- DELETE body is top-level `{filter: {ids: [...], siteIds: [...]}}` with no `"data"` wrapper.
- `isLegacy=false` is NOT needed for events rules (only required for scheduled rules).

`status` valid values: `"Draft"`, `"Activating"`, `"Active"`, `"Disabling"`, `"Disabled"`. Use `"Disabled"` to create a non-firing rule; the API returns `"Draft"` in the response for a rule that has never been activated.

**PUT /cloud-detection/rules/{id}**, `status` is required in the PUT body even though it is read-only in practice. Omitting it returns 400 "Missing data for required field."

### First Seen rules: `queryType: "uebafirstseen"`

A First Seen rule alerts the first time a combination of tracked field values appears, measured
against a baseline lookback window. Use it for "first time / never seen before" detections: a new
process on a host, a new parent and child pair, a new destination for a host, a new admin tool for
a user. The rule keeps its own state, so no lookup table or scheduled query is needed.

The tenant needs custom First Seen rules enabled (platform S-26.3.6 or later). The detection
library also ships First Seen rules, which list with `GET /web/api/v2.1/detection-library/rules?categories=UEBAFirstSeen`.
Their queries are readable and `canDuplicate` is `true`: read one to see a working
`uebaParams` shape, or duplicate it as a starting point.

**CREATE: `POST /web/api/v2.1/cloud-detection/rules`**

```json
{
  "data": {
    "name": "First seen: process per endpoint",
    "description": "New process name on an endpoint, 7-day baseline",
    "severity": "Low",
    "status": "Draft",
    "expirationMode": "Permanent",
    "queryType": "uebafirstseen",
    "queryLang": "2.0",
    "s1ql": "event.type = 'Process Creation' AND endpoint.os = 'linux'",
    "uebaParams": {
      "entitiesAndFields": [["endpoint.name"], ["tgt.process.name"]],
      "windowMinutes": 10080
    }
  },
  "filter": {"siteIds": ["<siteId>"]}
}
```

- `s1ql` is a single-event filter: no pipes, no aggregation.
- `uebaParams.entitiesAndFields` lists groups of tracked fields. Each group supplies one value, and
  the combination of values across the groups is what must be new.
- Use one field per group, as the console does. To track two fields together ("this user on this
  host"), put them in two groups.
- Two fields in one group are fallback names for the same value, in order. See "Two fields in one
  group" below before you use them.
- `uebaParams.windowMinutes` is the baseline lookback, from 1440 (1 day) to 43200 (30 days). The
  console offers 1, 7, 14 and 30 days.
- Enable with `PUT /web/api/v2.1/cloud-detection/rules/enable` `{"filter": {"ids": ["<ruleId>"]}}`,
  and delete with `DELETE /web/api/v2.1/cloud-detection/rules` `{"filter": {"ids": ["<ruleId>"]}}`.

**Listing:** filter with lowercase `queryType=uebafirstseen` (and `isLegacy=false`, as for every
listing). `queryType=UEBAFirstSeen` returns HTTP 400 "not a valid choice". The library endpoint
is the opposite: it takes `categories=UEBAFirstSeen`.

**Validation (each case measured against the live API):**

| Request | Response |
|---|---|
| `windowMinutes` outside 1440 to 43200 | 400 `windowMinutes must be between 1440 and 43200` |
| A pipe in `s1ql` (`... \| group ...`) | 400 `Don't understand [\|]` |
| A command-line field tracked (`tgt.process.cmdline`, `src.process.cmdline`) | 400 `rejected by denylist rule terminal_token='cmdline'` |
| A command-line field in the filter only (`s1ql`) | 200: the rule goes Active and alerts on a matching command line |
| `event.time`, `event.id` or `message` tracked | 400, rejected by the same denylist (`exact_aliases`) |
| A tracked field name that does not exist | 200: the API does not check that the field exists, so read the name off a real event first |
| `networkQuarantine: true` | 400 `networkQuarantine is not supported for First seen rules` |
| More than 5 tracked fields in total (for example 6 single-field groups) | 400 `produces 6 component(s); must not exceed 5` |
| Alias groups whose sizes multiply past 4 (for example 3 + 3) | 400 `can map one event to 9 entities; maximum product of entities is 4` |
| 4 single-field groups, or groups of 2 + 2 + 1 | 200 |

So the budget is at most 5 tracked fields in total, and the product of the group sizes is at
most 4.

**Two fields in one group:** the first listed field that is present on the event supplies the value.
Measured with `["actor.user.name", "src.process.user"]`:

| Live event | Result |
|---|---|
| First field known, second field new | No alert: only the first field is read |
| First field new, second field known | Alert |
| Only the second field present, value not learned | Alert |
| Only the first field present, with a value already learned live through the second | No alert: the group keeps one set of values |
| Only the second field present, with a value that was in the baseline period only under the second field | Alert: the baseline is built from the first listed field |

So it is not "both must be new" and not "either may be new". The last row matters most: each value
that history holds only under the second field alerts once after the rule goes Active. One rule per
field avoids this.

**Lifecycle:**

- Enabling moves the rule to `Activating`, then to `Active` (2.5 to 11 minutes when measured; allow up to 30).
- Values seen during the lookback window form the baseline and do not alert. A new combination
  alerts once; repeats of the same combination do not alert again.
- Newness is per combination, not per value: with `[["endpoint.name"], ["tgt.process.name"]]`, a
  process name already learned on one endpoint alerted the first time it ran on another. Whether a
  learned combination expires after `windowMinutes` without being seen is not measured.
- Changing the query moves an Active rule back to `Activating` and rebuilds its baseline. So does
  attaching, changing or detaching a Detection Exclusion. Changing only the description or the
  severity leaves the rule Active.
- Wait two minutes after `Active` before you send a test event. One test event sent 52 seconds after
  a rule went Active again did not alert; the same test later did.
- An event missing a tracked field is not evaluated. A rule whose tracked field is missing from every
  matching event still goes Active and never alerts, so check that the field is populated first:
  `<filter> | group total=count(), with_field=count(<field> != null)`.
- At most 10 custom First Seen rules can be active per scope, with a state
  limit of 25,000 entries.
- The console estimates the baseline before you save, and the wizard stops you when a tracked field
  is missing or the rule is over the limit. The service allows the estimate up to 90 seconds; the
  console shows what it has after about 25. The API creates a rule without an estimate, so run the
  count above, plus `| group count() by <tracked fields>`, yourself.

**The alert** reaches UAM about a minute after the event, as detection source STAR
("Custom Rule"), bound to the endpoint in `resources[]`. `finding_info.first_seen_time` holds the
first occurrence of the new combination. Like other custom rules, the alert carries no MITRE
mapping; use the "Custom detections with MITRE mapping" solution when one is needed.

**Not supported on First Seen rules:**

- Detection as Code create, update and import. Export includes First Seen rules, but a First Seen
  file in a `parse-vcs` bundle fails with `First seen rules are not supported through
  Detection-as-Code. Create them in the console.`
- Entity mapping.
- Shortcut fields such as `#cmdline` and `#dns` in the query; a rule that uses one is disabled
  with `Don't understand [#]`.

**Detection Exclusions** can be attached to a First Seen rule. The request is in the `sdl-solutions`
skill's `references/custom-detection-exclusions.md`, "First Seen rules".

When a detection needs Detection as Code, entity mapping, a pipe, the command line itself as the new
value, or more than 5 tracked fields, build it as a baseline lookup plus a scheduled rule instead (see the `powerquery` skill's
`references/detection-rules.md`, rule-type choice).

### Detection Library: GET /detection-library/rules

The library holds ready-made rules of every type: single-event (`events`), `correlation`,
First Seen (`uebafirstseen`) and scheduled PowerQuery (`scheduled`) rules, told apart by
`queryType` (some entries carry none). Each entry has its MITRE mapping, severity and
`canDuplicate`. Pass a scope (`accountIds` or `siteIds`): an unscoped call from an account-level
token returns HTTP 400 (`can not create rule with higher scope`). To adapt a library rule,
duplicate it into a custom rule when `canDuplicate` is `true`.

Paging and sorting:

- `limit` is 1 to 1000 (`limit=1001` returns 400). The default sort (name, ascending) pages with
  `pagination.nextCursor`, and the returned cursor is accepted on the next call.
- `sortBy` and `sortOrder` (`asc`/`desc`) are accepted here, unlike on
  `/detection-library/platform-rules`, which refuses them. `sortBy=generatedAlerts` with
  `sortOrder=desc` returned a rule with 1,281 alerts first (a rule that has alerted also carries
  `lastAlertTime`) and an empty `nextCursor`, so take one page of up to 1000 rules.
  `sortBy=severity` was accepted, but the cursor it returned was keyed on `id`. Check the order of
  the returned rows before relying on any sort.

What changed in the library. Every entry carries `createdAt` and `updatedAt` (measured). Per the
product documentation, Created at is when SentinelOne added the rule and Updated at its last
content update, and enabling or disabling a rule in your scope does not change Updated at, so a
newer `updatedAt` than your last review means the rule content changed. Filter client-side: the
endpoint has no date filter parameters (spec). Also per the product documentation: the console
setting Policy and Settings > Notifications > Platform Detection Rules > "New Platform Detection
Rules Release summary" sends a summary of each library release, and a rule's change history is
a console view (shown for scopes that do not inherit library rules, exportable as CSV). Through
the API, enable events are readable as activity type 3776 (`tags/Platform_Detection_Rules.md`).

### Saved Filters: POST /filters

The body field for filter criteria is `filterFields`, not `filters`:

```json
{
  "data": {
    "name": "my-filter",
    "filterFields": {"infected": true, "networkStatuses": ["connected"]}
  },
  "filter": {"accountIds": ["<accountId>"]}
}
```

**PUT /filters/{id}**, does NOT accept a top-level `filter` scope wrapper. Pass only `{"data": {...}}`:

```json
{"data": {"name": "updated-name", "filterFields": {"infected": false}}}
```

### PowerQuery Scheduled Detections: POST/PUT/GET/DELETE /cloud-detection/rules

`queryType: "scheduled"` rules are PowerQuery-based detections. **This is the only path that accepts pipe-syntax PowerQuery in a detection rule body.** Events rules reject pipe syntax even with `queryLang: "2.0"`. They use a different schema from `events` and `correlation` rules and have several non-obvious requirements confirmed against the live API.

**If the POST fails with a feature-not-enabled / not-licensed / unauthorized response on a tenant where the schema is otherwise correct, stop and tell the user to enable the Scheduled Detections feature on the tenant before retrying.** Do not silently downgrade the rule body to S1QL or re-attempt with `queryType: "events"`. The console path is typically *Settings → Account → Detection / SDL Add-Ons → Scheduled Detections* but varies by platform version, so phrase the ask in terms of capability ("please enable Scheduled Detections on this account") rather than the exact click path.

**Code `4000010` on create or enable has three forms; read the `detail`:**

| `detail` | Meaning | What to do |
|---|---|---|
| `scheduled rules toggle not enabled for scope site <id>` (or `scope account <id>`) | Scheduled Detections is off for that console scope: a setting, not a body error | Stop; ask the user to enable Scheduled Detections (above). Do not retry |
| `Reached the limit of <N> enabled scheduled rules for this account. To raise it, contact support to request a higher limit.` | The account has reached its limit of enabled scheduled rules (`<N>`): 50 by default, a soft limit that the SentinelOne account team can raise for an account. A create past the limit returns HTTP 400, and so does enabling an existing rule | Do not retry. Free headroom (disable or delete rules the user agrees to), or ask the user to request a higher limit from their SentinelOne account team |
| `Failed to parse rule files: <path>: ...` | Detection as Code bundle parse or schema error (see "Detection as Code endpoints") | Fix the file |

**Count headroom before a bulk deploy.** Before creating or enabling more than a few scheduled rules, count the enabled scheduled rules under the account: `GET /web/api/v2.1/cloud-detection/rules?isLegacy=false&queryType=scheduled&accountIds=<accountId>&limit=200`, paged, counting rules whose `status` is `Active` or still activating, at account and site scope. Headroom is the account's limit (50 by default, or the higher limit the account team set) minus that count. Deploy only up to the headroom and report the rest as not deployed, or ask the user to have their SentinelOne account team raise the limit first.

**Test rules in batches under the headroom.** Anything that creates test rules in bulk (Detection as Code test runs, rule packs, test harnesses) works in batches no larger than the headroom: create a batch, prove each rule's alert, delete the batch (verify the deletion, see DELETE below), then the next batch. A later batch re-sends its test events with timestamps moved to the current time, so they fall inside the rule lookback.

#### CREATE: POST /web/api/v2.1/cloud-detection/rules

All five `data` fields are required. `queryLang: "2.0"` is mandatory; omitting it returns HTTP 400 "query lang must be 2.0". `filter` accepts `accountIds` or `siteIds` (account-level rules cover all sites under that account):

```json
{
  "data": {
    "name": "My Scheduled Detection",
    "queryType": "scheduled",
    "queryLang": "2.0",
    "severity": "Medium",
    "expirationMode": "Permanent",
    "status": "Disabled",
    "treatAsThreat": "UNDEFINED",
    "networkQuarantine": false,
    "scheduledParams": {
      "query": "dataSource.name='Proofpoint' event.type='Click' unmapped.classification='malware' | group hits=count(), first_seen=oldest(timestamp), last_seen=newest(timestamp) by clickIP | filter hits >= 1 | sort -hits | limit 100",
      "runIntervalMinutes": 60,
      "lookbackWindowMinutes": 60,
      "threshold": {"value": 0, "operator": "Greater"}
    }
  },
  "filter": {"accountIds": ["<accountId>"]}
}
```

**Scheduled-rule requirements confirmed against the live API:**

- `disableAgentMitigation` is **not** part of the scheduled schema. Including it returns HTTP 400 `Unknown field`. Cloud-source PQ rules do not need it; mitigation actions are not supported on scheduled rules anyway.
- `treatAsThreat: "Malicious"` is for events rules with EDR telemetry. Scheduled rules take `treatAsThreat: "UNDEFINED"` and `networkQuarantine: false`. The API also accepts both omitted, but `s1_api_post` / `s1_api_put` refuse a scheduled rule without them, so always send them. The verdict surfaces via the rule's `severity`, not via mitigation.
- **Enable after create.** A new rule can be stored as `Draft` whatever `status` the POST sent. Always follow the create with `PUT /web/api/v2.1/cloud-detection/rules/enable` (`{"filter": {"ids": [...]}}`); it is harmless on a rule that is already activating. Then poll `status` (and `statusReason`) until `Active`, which can take up to an hour.
- **When test events must arrive.** An `events` or `correlation` rule evaluates only events that arrive after it is `Active`. A `scheduled` rule reads its lookback window on each run, so events sent earlier count if they are still inside the lookback at the first run after activation; keep the lookback long enough, or send the events again while the rule activates.
- The PowerQuery in `scheduledParams.query` must not use `nolimit`, and the restrictions on the part before the first `| group` apply (the measured table is in the `powerquery` skill, `references/detection-rules.md`, "Scheduled-rule limits"), as does the 1,000-row intermediate cap.

**GET requires `isLegacy=false`**, without this query parameter, the list endpoint returns 0 results for scheduled rules even though they exist and are visible in the console UI. Always include it (`s1_api_get` adds it when you leave `isLegacy` unset). **When listing all rules regardless of type (e.g. searching by name), always pass `isLegacy=false`; without it the response holds only events-type rules and omits every scheduled rule, with no error:**

```text
GET /web/api/v2.1/cloud-detection/rules?isLegacy=false&limit=100
GET /web/api/v2.1/cloud-detection/rules?siteIds=<id>&queryType=scheduled&isLegacy=false
GET /web/api/v2.1/cloud-detection/rules?ids=<ruleId>&siteIds=<id>&isLegacy=false
```

Note: a `name__contains` filter returns 0 scheduled rules, with no error, when `isLegacy=false` is omitted. Always pair name searches with `isLegacy=false`.

**PUT needs the same parts as a create:** `filter` with `siteIds` (or `accountIds` for an account rule), and the five required `data` fields listed under [the body every rule needs](#rule-body-required-fields). Other PUT requirements:

- `activeResponse` in the PUT body returns HTTP 400 "Unknown field": omit it (same as POST).
- `treatAsThreat: null` in the PUT body returns HTTP 400 "Field may not be null": use `"UNDEFINED"` even though the GET response shows `null`. The API stores it as `null` but rejects `null` as input.
- `status` must be included (e.g. `"Active"`) even though it is effectively read-only on PUT.

```json
{
  "data": {
    "name": "...", "queryType": "scheduled", "queryLang": "2.0",
    "severity": "High", "expirationMode": "Permanent", "status": "Active",
    "networkQuarantine": false, "treatAsThreat": "UNDEFINED",
    "scheduledParams": {...}
  },
  "filter": {"siteIds": ["<siteId>"]}
}
```

**ENABLE/DISABLE**, dedicated PUT endpoints. The filter takes `ids` plus an optional scope (`siteIds` or `accountIds`); `ids` alone works because rule IDs are globally unique. Do NOT include `isLegacy` in the body, it returns `400 filter: isLegacy: Unknown field` (`isLegacy` is a GET-listing param only). `{"filter": {"ids": [...]}}` returns `{"affected": N}`.

```text
PUT /web/api/v2.1/cloud-detection/rules/enable   body: {"filter": {"ids": ["<ruleId>"], "siteIds": ["<siteId>"]}}
PUT /web/api/v2.1/cloud-detection/rules/disable  body: {"filter": {"ids": ["<ruleId>"], "siteIds": ["<siteId>"]}}
```

**DELETE body; use `json_body=` keyword arg in s1_client.py.** The method signature is `delete(path, params=None, json_body=None)`. Passing the filter dict positionally sends it as query params and returns HTTP 400:

```python
# Correct
client.delete("/web/api/v2.1/cloud-detection/rules",
    json_body={"filter": {"ids": [rule_id], "accountIds": [acct_id]}})

# Wrong: sends filter as query string
client.delete("/web/api/v2.1/cloud-detection/rules",
    {"filter": {"ids": [rule_id], "accountIds": [acct_id]}})
```

**Verify deletion with GET (expect 0 hits), then repeat the DELETE for what remains.** The bulk DELETE reports every id in `filter.ids` as `affected`, but some rules are only **disabled**, not deleted: rules still activating, and Active rules too (a delete of 9 Active rules left 2 listed as Disabled). Delete is therefore a loop:

1. `DELETE /web/api/v2.1/cloud-detection/rules` with `{"filter": {"ids": [...]}}`.
2. Re-list those ids with `GET /cloud-detection/rules?isLegacy=false&ids=<id1>,<id2>,...`.
3. Repeat the DELETE for the ids still listed, until none remain. A few passes can be needed.

Send each repeat with only the ids that are still listed: a DELETE naming an id that no longer exists returns HTTP 400 "Could not find rule with id: ..." rather than `affected: 0`. Do not report a cleanup as done from the `affected` count alone.

### Detection as Code endpoints

The console's native Detection as Code (DaC) API. Both endpoints are in the bundled swagger:
`scripts/describe_endpoint.py GET /web/api/v2.1/cloud-detection/rules/export-vcs` lists the
parameters. Prefer the s1-secops-mcp tools (1.6.1 or later):
`dac_export` (export), `dac_diff` (diff, read-only) and `dac_apply` (apply, write; it requires the
reviewed bundle's `expectedZipSha256` and `expectedSummary`, and re-runs the diff). The workflow (bootstrap, manifest, PR gate,
delete flow) is the sdl-solutions playbook `sdl-solutions/references/detection-as-code.md`.

**`POST /web/api/v2.1/cloud-detection/rules/parse-vcs?mode=diff|apply`**

- Auth: `ApiToken <token>` (the reference CI script sends `Bearer <token>`).
- Body: `multipart/form-data` with
  - `file`: a ZIP holding `deployments.yaml` (the console manifest: `targets` and `deploy`) plus
    the rule YAML files at the paths the deploy globs match;
  - `vcsRepoId`, `vcsRepoName`, `vcsCommitId`: the owning repository's stable id, its name, and
    the commit SHA.
- `mode=diff` writes nothing. `mode=apply` creates, updates, imports, retains and deletes rules.
- Success (HTTP 200):

  ```json
  {"data": {
    "creates": [{"externalId": "<rule-id>", "scopeLevel": "site", "scopeId": 1234567890123456789, "ruleData": {}}],
    "updates": [], "deletes": [], "imports": [], "retains": [],
    "summary": {"totalChanges": 1, "totalCreates": 1, "totalUpdates": 0,
                "totalDeletes": 0, "totalImports": 0, "totalRetains": 0},
    "vcsRepoId": "<vcsRepoId>"}}
  ```

  `ruleData` is the normalised rule (for example `entity: Custom` comes back `custom`).
  `scopeId` is a JSON number above 2^53: parse it with a 64-bit-safe parser or compare scopes
  against the manifest.
- Failure (HTTP 400) comes in two shapes:
  - parse and schema problems: `errors[]` with `code` 4000010 and a detail starting
    `Failed to parse rule files: <path>: ...` (for example an `entityMappings.identifierType`
    outside `agent.uuid`, `cloud_resource_id`, `distinguished_name`, `hostname`,
    `mac_addresses`, `object_guid`, `object_sid`, `serial_number`, `user_principal_name`, or a
    denylisted entity field such as `account.id`);
  - semantic problems: `{"data": {"validationErrors": {"global": ["..."], "rules":
    [{"externalId", "filePath", "scopeLevel", "scopeId", "errors": ["..."]}]}}}`. Messages seen:
    `Only SYQL (queryLang 2.0) rules are supported`, `Duplicate external_id '<id>' found in 2
    files: ...`, `importCustomRuleId '<ruleId>': imported YAML does not match the live rule
    (drifted fields: <field>)`, `importCustomRuleId '<ruleId>' does not reference an active
    rule`, `network_quarantine requires entity key with singleton group [agent.uuid]`,
    `External ID '<id>' is already claimed by another repository for scope site (id: ...)`.
- Ownership is keyed on `vcsRepoId`: the same files under a different `vcsRepoId` fail with the
  "already claimed" error above; an empty bundle under a different `vcsRepoId` returns all-zero
  totals and leaves the owning repository's rules alone.
- Back-to-back calls get HTTP 429 with an nginx HTML body and no `Retry-After` header; retry with
  backoff (the `dac_*` tools start at 2 s).

**`GET /web/api/v2.1/cloud-detection/rules/export-vcs`**

- Returns a ZIP, not JSON: `export-summary.json` (`exported`, `limit` 500, `nextCursor`, and
  `totalItems` on the first page only) plus
  `rules/<scopeLevel>-<scopeId>/exported-rule-<ruleId>.yaml`. Pass `cursor` (the previous page's
  `nextCursor`, which is percent-encoded: decode it first) for the next page. It exports every scope the token can see,
  `queryLang: "2.0"` rules only.
- Each file carries `id: exported-rule-<ruleId>` and `importCustomRuleId: <ruleId>`: committed
  unchanged, it imports the live rule on the next apply.
- Do not send `isLegacy`: the endpoint rejects it with HTTP 400 `isLegacy: Unknown field`.
  `s1_api_get` on 1.6.1 or later leaves this path alone; on any version use `dac_export` or
  `s1_api_download` (binary to `outputFile`).

**DaC-managed rules** list with `"source": "DAC"` and `"editable": false`. They cannot be edited
on the Detections page, and `PUT /cloud-detection/rules/{id}` returns HTTP 400
`Detection-as-Code managed rules cannot be edited.`; change them in Git. A rule removed from the
repository with the default `deletePolicy: Retain` returns to normal management (no `source`,
`editable: true`). Deleting one takes two applies: `deletePolicy: Delete` (an update), then the
file removed (a delete).

### Correlation rules with a custom entity (limits)

Summary only; the full treatment (examples, error strings, multi-valued fan-out) is in the
`powerquery` skill's `references/detection-rules.md`.

- `correlationParams.entity: custom` with `entitiesAndFields: [[...], [...]]`: fields inside a
  group are OR'ed, groups are AND'ed. To correlate sources that name one identity differently,
  put each source's field in the same group (`[["actor.user.name", "user.name"]]`, one sub-query
  per source); validated end to end.
- `matchInOrder: true` needs stage 1 timestamped before stage 2, and stage 1 must not arrive in
  a later request than stage 2 (within one batch only event time counts). Use `false` across
  sources with different ingest delays.
- Built-in entity field sets, for comparison:

  | Entity | Fields |
  |---|---|
  | Process | `src.process.uid` AND `agent.uuid` |
  | Device | `agent.uuid` OR `device.uid` |
  | IP | `src_endpoint.ip` OR `dst_endpoint.ip` OR `device.ip` OR `dst.ip.address` OR `src.ip.address` |
  | Storyline | `src.process.storyline.id` AND `agent.uuid` |
  | User | `actor.user.name` OR `src.process.user` OR `tgt.process.user` OR `event.login.userName` |
  | None | no entity |

  API `entity` values accepted: `user`, `ip`, `process`, `storyline`, `custom` (`Custom` is
  normalised to `custom`). `device` is rejected as "not a valid choice"; the Device preset's API
  value is `endpoint`.

- `timeWindow.windowMinutes` must be one of `10`, `30`, `60`, `240`, `480`, `720`. Always send it:
  a rule created without it stores 480. Use 60 for new rules. The window is judged on event time,
  not arrival, and an alert uses up the events that completed it (measured; details under
  "Sizing `windowMinutes`" in the `powerquery` reference).
- Measured on synthetic events: the built-in `endpoint` entity joined on `agent.uuid` and on
  `device.uid` but not on `endpoint.name`; `user` joined on `actor.user.name` and on
  `src.process.user` but not on `user.name`. Key events by the fields in the table, not by a
  display name.
- At least 2 sub-queries (or 1 with `matchesRequired` of 2 or more); at most 10.
- More than 2,000,000 tracked entities deactivates the rule.
- At most 8,192 characters per sub-query. Avoid starting a sub-query with `!` and avoid
  `os = "windows"` (the API accepts a leading `!`; both are product guidance for performance).
- Field names must match `^[a-zA-Z][a-zA-Z0-9_]*(\[[0-9]+\])?(\.[a-zA-Z][a-zA-Z0-9_]*(\[[0-9]+\])?)*$`.
  Reserved names (rejected, case-insensitive): `account.id`, `account.name`, `accountid`,
  `filterpurpose`, `ruleid`, `rule.id`, `filterid`. `oempurpose` is also reserved; the validator
  accepts it, so never rely on a rejection. Avoid per-event ids, timestamps, free text, counters and
  high-entropy values as entity fields.
- `networkQuarantine` on a non-process preset is refused (`entity: "user"`: "can`t network
  quarantine a non-process entity").
- Active Response: Network Quarantine needs `agent.uuid` as its own (singleton) group; Treat as
  Threat also needs `src.process.storyline.id` or `src.process.uid` as its own group. The caller
  needs **Endpoints: Disconnect from network** and **Endpoint Threats: Mark suspicious / Mark
  threat**, else HTTP 403. Mitigation is not applied to alerts suppressed by cool-off.
