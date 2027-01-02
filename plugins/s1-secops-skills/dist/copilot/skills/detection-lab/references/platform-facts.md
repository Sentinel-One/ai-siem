# Platform facts for custom detections

Every row is tagged **Measured (date)**, meaning a live rule-create probe on a
test account settled it, **Plugin (skill)**, meaning the s1-secops-skills
plugin records it as tenant-measured and this skill relies on that, or
**Doc (source)**, meaning it comes from product documentation and has not been
probed. Probe rules were created as drafts and
deleted with a read-back. `scripts/dl_common.py` holds the same values as code;
change both together.

Endpoint for all rule types: `POST /web/api/v2.1/cloud-detection/rules` with
`{"data": {...}, "filter": {"accountIds": [...]}}` (or `siteIds`). List with
`GET` and always `isLegacy=false`. Enable with `PUT .../rules/enable`
`{"filter": {"ids": [...], "accountIds": [...]}}`. Delete with `DELETE .../rules`
`{"filter": {"ids": [...], "accountIds": [...]}}`.
A rule created at a site (`"filter": {"siteIds": [...]}`) is reached by the account filter too: enable, `GET` and delete with `accountIds` acted on site-scoped rules (measured 2026-12-09).
Deleting an Active scheduled rule in a batch returned `affected` for it but only disabled it; a second delete by id removed it (measured 2026-12-09). Always read back after a delete and delete again while anything remains, sending only the ids still listed: an id that is already gone makes the delete return 400 (Plugin, sdl-solutions detection testing).
Rules managed as code carry `source: "DAC"` and `editable: false`; a PUT to one returns 400. Change them through Git (Plugin, sdl-solutions Detection as Code).

## Lifecycle

Enable to Active, measured 2026-12-09 across several proof runs (the range is what one rule type took on different rules):

| Rule type | Enable to Active | Plan cap (`wait_active`) |
|---|---|---|
| events | 1.8 to 9.9 min (9.8 and 9.9 min on two rules) | 20 min |
| correlation | 45 s to 7.8 min | 20 min |
| First Seen | 2.5 to 11 min (10.97 and 10.99 min on two rules) | 30 min |
| scheduled | 14.6 to 60 min | 60 min |

A real-time alert reached UAM about 5 s after the last event was sent. A scheduled rule's first run can detect while its status still reads Activating: one first run detected about 5 minutes after enable, and Active was first observed 10 minutes after enable. Poll alerts from the enable time, not from the observed Active time (measured 2026-12-09).

The alert timings in this file measure different things, so read each one with its rule type and where it was read: a real-time rule's UAM alert follows the completing event within seconds (about 5 s for events rules, about 15 s for correlation rules), a scheduled rule's alert follows its next run (45 to 50 s on interval 1), and a scheduled rule's later alerts reach the alert stream about 8 minutes after detection (the late pass in `prove-it-fires.md`).

| Fact | Status |
|---|---|
| A create with `status: "Disabled"` is stored as **Draft**. A rule fires only after an explicit enable and a read-back showing `Active`. | Measured (2026-12-09) |
| `PUT /rules/enable` returns `affected: n`; the status passes through Activating before Active. | Measured (2026-12-09) |
| `isLegacy` is a listing parameter only; on enable or disable it returns 400 `Unknown field`. | Measured |
| Rule tuning limits come from `GET /web/api/v2.1/private/cloud-detection/rules/config`; the public `/rules/config` returns 405. | Measured (2026-12-09) |

## Single event (`queryType: "events"`)

| Fact | Status |
|---|---|
| The body is `s1ql` (one filter expression, no pipes). | Measured |
| Omitting `queryLang` stores `"1.0"`. Always send `"queryLang": "2.0"`. | Measured (2026-12-09) |
| Only events that arrive after the rule is Active can fire it (no backfill). | Doc and repeated field observation |
| Mitigation (`treatAsThreat`, `networkQuarantine`) is supported on events and correlation rules; scheduled rules require `UNDEFINED` and `false`, and First Seen rejects quarantine. | Measured (events, scheduled, First Seen, 2026-12-09); Plugin, powerquery (correlation) |
| A real-time create (events, correlation sub-queries) unescapes `\\` to `\`, and a single `\` escapes the next character: `'\appdata\'` returns 400 "Start quote with no matching end quote", and the regex `'(?i)\\appdata\\'` returns 400 "Unescaped trailing backslash". A body with every literal backslash doubled creates the rule and matches events whose paths hold single backslashes. PowerQuery reads a doubled backslash as one too, so the same doubled body runs unchanged as a hunt. These are the counts in the rule text; JSON doubles each one again on the wire. | Measured (2026-12-09) |
| Regex backslashes read the same in the real-time engine and in PowerQuery: a single backslash before any character other than a backslash or a quote is dropped, so `\s` matches the letter s, `\d` the letter d and `\W` the letter W. A doubled backslash (`\\s`, `\\d`, `\\W`) works in both, and so do POSIX bracket classes (`[[:space:]]`) and backslash-free classes (`[ ]`, `[0-9]`, `[^A-Za-z0-9_]`). Thirteen events rules, one per form, alerted on the cases the PowerQuery run of each body returned: the single-backslash forms on a probe event holding the letters, every other form on the positive. `dl_lint.py` raises `E_REGEX_BACKSLASH` where a single backslash changes the regex (a letter, a digit, an operator, `-` inside `[...]`) and `W_REGEX_BACKSLASH` before a dot or other punctuation. | Measured (2026-12-09) |
| A 1.0 operator (`ContainsCIS`, `In`, `RegExp`) in a 2.0 body is accepted at create and then matches nothing. | Plugin (powerquery) |
| A correlation rule with `matchInOrder` fires only when stage 1 is timestamped before stage 2 and arrives no later than it; within one ingest batch, event time alone decides. A wrong-order case whose legs are listed out of order but timestamped in order fires. With the legs sent 15 s apart in event-time order, only the in-order case fired (one alert, from four cases). | Plugin (powerquery `detection-rules.md`), Measured (2026-12-09) |
| First Seen learns values already in the data when the rule activates: a value ingested and indexed before enable did not alert when it repeated after Active, while a value on a host never baselined did. | Measured (2026-12-09) |

## Scheduled PowerQuery (`queryType: "scheduled"`)

| Fact | Status |
|---|---|
| Body in `scheduledParams{query, lookbackWindowMinutes, runIntervalMinutes, threshold{operator, value}, alertPerRow, disableStreaksLogic}`; `s1ql` empty. | Measured |
| `treatAsThreat: "UNDEFINED"` and `networkQuarantine: false` are required. | Measured |
| `runIntervalMinutes` must divide 1440: 14 is rejected ("should fill whole day without remainder"). Minimum 1. | Measured (2026-12-09) |
| Lookback caps by interval: interval 1 allows at most 60; intervals 5 and 10 allow at most 360; interval 15 accepted 1441, 30 accepted 2881, 60 accepted 10081, and 60, 120 and 1440 accepted 43200. Rejection text: "the time window plus offset can be at most N minutes with the given evaluationFrequencyMinutes of M". | Measured (2026-12-09) |
| An older measurement rejected a lookback/interval ratio above 96 with "Validation Error". The 2026-12-09 probe accepted higher ratios (43200 at interval 60), so the cap may differ by console version: `dl_payload.py` warns above 96 and the create response decides. | Plugin, powerquery (2026-08-09); disagrees with the row above |
| A bare filter with no pipes is a valid body; the threshold then counts matching events. A body with pipes and no `\| group` is rejected. | Plugin (powerquery) |
| Before the first `\| group`, `now()`, `querystart()`, `queryend()`, `queryspan()`, `=:cidr` and `=:wildcard` lookups and an exact lookup over 10,000 rows are rejected; so are `timebucket` under 30 s and `\| nolimit`. Every side of a join or union needs its own `\| group`. | Plugin (powerquery) |
| Dedup: with `disableStreaksLogic: false` (the default) a result row that persists alerts once; with `true` it alerts on every run. Re-notify after a cool-off with `coolOffSettings.renotifyMinutes`. | Plugin (sdl-solutions) |
| A join or union whose sides each carry `\| group` fires end to end. | Plugin (powerquery) |
| With dedup on, a scheduled proof whose events were sent 3 times (twice while Activating, once after Active) raised 1 alert, and no second alert in the 4 minutes after it. Activation took 24 minutes on one rule and 60 on another. | Measured (2026-12-09) |
| A chained aggregate (`group ... by a, b \| group n=count() by a \| filter n >= 5`) is accepted at create. | Measured (2026-12-09) |
| `maxScheduledQueryLength` 32768. | Measured (config, 2026-12-09) |
| `entityMappings` take at most 3 rows. A row is `{columnName}` with an optional `identifierType`; the API accepts only these `identifierType` values: `agent.uuid`, `cloud_resource_id`, `distinguished_name`, `hostname`, `mac_addresses`, `object_guid`, `object_sid`, `serial_number`, `user_principal_name` (any other value returns 400 `invalid_identifier_type` with that list). Rules were created and read back with `hostname`, `user_principal_name`, `agent.uuid`, `serial_number` and `mac_addresses`; a row with no `identifierType` is accepted too. Adding `role` returned "Entity mappings feature is not enabled for this scope" on the probe account. | Measured (2026-12-09) |
| The console rule editor offers these identifier types for a mapped column: Endpoint (Agent UUID, Hostnames, MAC Address, Serial Number), Identity (Object SID, Object GUID, User Principal Name, LDAP Distinguished Name), Cloud (Cloud Resource ID). "Hostnames" saved `{"columnName": "endpoint.name", "identifierType": "hostname"}`, the same row an API create sends. Unchecking "Deduplication logic" saved `disableStreaksLogic: true`. | Measured (2026-12-09, console and API read-back) |
| Every mapped column that has a value becomes one alert resource, in mapping order: a device id first and a user second gave the real endpoint as Target asset and the user under Additional target assets. | Measured (2026-12-09, API and console) |
| A bulk `DELETE /cloud-detection/rules` of 9 active rules returned `affected: 9`, but 2 of them were still listed afterwards, now `Disabled`. A second delete removed them. Read back by name after every delete and repeat until none remain. | Measured (2026-12-09) |
| With deduplication on (`disableStreaksLogic: false`), four 5-minute scheduled rules each raised an alert on each of their first two runs, both carrying the mapped entity. | Measured (2026-12-09) |
| Threshold operator `Greater` is the only value probed. | Measured |
| `runIntervalMinutes` 1 is accepted at create and the rule runs every minute: two rules with lookback 10 went Active 14.1 minutes after enable, and each alert was created 45 to 50 s after its positives were sent. A scheduled alert's `detectedAt` is the run's minute (21:33:00 for events sent at 21:33:39), so compare alert times by `createdAt`. | Measured (2026-12-09) |

## Correlation (`queryType: "correlation"`)

| Fact | Status |
|---|---|
| Body in `correlationParams{entity, matchInOrder, subQueries[{matchesRequired, subQuery}], timeWindow{windowMinutes}}`. | Measured |
| `windowMinutes` must be one of 10, 30, 60, 240, 480, 720. | Measured (2026-12-09) |
| `entity` accepted: `user`, `endpoint`, `custom`. Rejected: `device`. | Measured (2026-12-09) |
| `entity` also accepted: `ip`, `process`, `storyline`, `none`. | Plugin (powerquery) |
| `custom` takes `entitiesAndFields` as a list of groups: OR within a group, AND across groups. 5 groups accepted, 6 rejected; at most 4 aliases per group (config). | Measured (2026-12-09) |
| AND across groups means every matching event must carry a field from each group: one group per sub-query never fires. The same path in two groups is rejected, and so are the reserved fields `account.id`, `account.name`, `accountid`, `filterpurpose`, `ruleid`, `rule.id`, `filterid`, `oempurpose`. | Plugin (powerquery) |
| 1 to 10 sub-queries (11 is 400), each at most 8,192 characters; `matchesRequired` 1 to 1000. One sub-query with `matchesRequired` above 1 is a valid threshold rule. No pipes, and open each sub-query with a positive predicate, not `!`. | Plugin (powerquery) |
| An alert uses up the events that completed it: after an alert, one more second-leg event inside the window with the same first-leg event did not fire again. A second full sequence did fire. | Measured (2026-12-17) |
| Built-in `endpoint` joined on `agent.uuid` and on `device.uid`, and not on `endpoint.name`. Built-in `user` joined on `actor.user.name` and on `src.process.user`, and not on `user.name`. Each probe shared one field. `ip`, `process` and `storyline` are not measured. | Measured (2026-12-17) |
| The window is judged on event time, not arrival: legs 1 minute apart by event time fired although they arrived 12 minutes apart, and legs 26 minutes apart did not fire although they arrived together (both after activation). On a 10-minute rule, legs 11 and 13 minutes apart by event time fired: the effective window is wider than `windowMinutes`, and the exact edge is not measured. | Measured (2026-12-17) |
| Lifecycle: correlation rules went Active about 1.5 minutes after enable; alerts reached UAM about 15 s after the completing event was ingested. | Measured (2026-12-17) |

## First Seen (`queryType: "uebafirstseen"`)

| Fact | Status |
|---|---|
| The enum is lowercase `uebafirstseen`. `UEBAFirstSeen` is rejected as "not a valid choice". | Measured (2026-12-09) |
| The filter goes in `s1ql`; parameters in `uebaParams{entitiesAndFields, windowMinutes}`. | Measured (2026-12-09) |
| `entitiesAndFields` is a list of lists (`[["endpoint.name"], ["tgt.process.name"]]`); a flat list is rejected. | Measured (2026-12-09) |
| `windowMinutes` must be between 1440 and 43200. | Measured (2026-12-09) |
| A field whose last token is `cmdline` is rejected by a denylist ("terminal_token='cmdline'"). Other denylisted tokens are server-side and unknown. | Measured (2026-12-09) |
| `event.time`, `event.id` and `message` are refused as tracked fields too. A field name that does not exist is accepted, so read the name off a real event. | Measured (2027-01-01) |
| A `cmdline` field is accepted in the filter: the rule went Active, alerted on a matching command line and stayed silent on another. Only tracking it is refused. | Measured (2027-01-01) |
| Two fields in one group are fallback names, not AND and not "either is new": the first listed field present on the event supplies the value. The baseline is built from the first listed field only, so a value that history holds only under the second field alerts once. Use one field per group. | Measured (2027-01-01, 12 seeded cases on 4 rules) |
| A rule whose tracked field is missing from every matching event goes Active and never alerts. | Measured (2027-01-01) |
| A Detection Exclusion can be attached (`ruleIds` on `/cloud-detection/exclusions`): the excluded event stayed silent and a control alerted, both for a Draft rule and for an Active one. Attaching to or detaching from an Active rule moves it back to Activating. | Measured (2027-01-01) |
| First Seen is not supported in Detection as Code. | Plugin (sdl-solutions) |
| At most 10 First Seen (UEBA custom) rules per scope; state cap 25,000 entries; baseline estimate timeout 90 s. The console shows the estimate it has after about 25 s. | Measured (config, 2027-01-01); console behaviour: Doc |
| Changing the query moves an Active rule back to Activating and resets its baseline. Changing only the description or the severity leaves it Active. | Measured (status, 2027-01-01); baseline reset: Doc |
| A test event sent 52 s after a rule went Active again did not alert; the same test later did. Wait two minutes after Active before sending cases. | Measured (2027-01-01) |
| The query is a single-event filter: a pipe returns 400 "Don't understand [\|]". | Measured (2026-12-09) |
| Tracked fields: at most 5 components in total ("produces 6 component(s); must not exceed 5"), and the alias counts across groups multiply to at most 4 (2+2+1 accepted, 3+3 rejected). | Measured (2026-12-09) |
| `networkQuarantine: true` returns 400 "not supported for First seen rules". | Measured (2026-12-09) |
| Newness is per tracked tuple: with `[["endpoint.name"], ["tgt.process.name"]]`, a process name already learned on one endpoint alerted when it first appeared on another. The same new tuple again about 1.5 minutes later did not alert. A value present at activation did not alert. | Measured (2026-12-17) |
| Whether a learned value expires after `windowMinutes` unseen is not measured. | Open |
| Lifecycle: Activating to Active in 2.5 to 11 minutes (see Lifecycle); the alert reached UAM about 71 s after the event, once per new value (a repeat did not re-alert, a value seen before activation did not alert). The alert carries no MITRE. | Measured (2026-12-09) |
| The library holds 51 First Seen templates: `GET /web/api/v2.1/detection-library/rules?categories=UEBAFirstSeen&accountIds=<id>` (queries visible, duplicable). Without `accountIds` it returns 400 "can not create rule with higher scope None:tenant". | Measured (2026-12-09) |
| Shortcut fields such as `#dns` and `#cmdline` are not supported in rule bodies: a rule using one is auto-disabled with "Don't understand [#]". | Measured (2026-12-09) |

## MITRE and entity capability flags

| Fact | Status |
|---|---|
| Native `mitre` items need an `id` key (`[{"id": "T1059.001"}]`); `tacticId` is an unknown field; more than 5 items is rejected. | Measured (2026-12-09) |
| On the probe account the native field returned "MITRE mapping is not enabled for scope account ...". Treat native MITRE as a per-scope capability: probe it, never assume it. | Measured (2026-12-09) |
| An older console returned 400 `Unknown field` for `mitre` and UAM alerts from custom rules arrived with no ATT&CK. | Plugin, mgmt-console-api (S-26.3.4) |
| When native MITRE is off, put `ATT&CK: T#### (TA####)` in the description and use the MITRE watchdog (sdl-solutions) when the alert itself must carry ATT&CK. | Design rule |
| `maxMitreMappings` 5, `maxEntityMappings` 3. | Measured (config, 2026-12-09) |
| Field names in entity and correlation settings must match `^[a-zA-Z][a-zA-Z0-9_]*(\[[0-9]+\])?(\.[a-zA-Z][a-zA-Z0-9_]*(\[[0-9]+\])?)*$`. | Measured (config, 2026-12-09) |

## Threat Intelligence IOC store

| Fact | Status |
|---|---|
| `POST /web/api/v2.1/threat-intelligence/iocs` with an account filter works on a token minted at that account. A re-post of the same type, value and source returns `updatedCount: 1` and leaves one entry. `GET` filters by `source=`, `value__contains=` and the scope; an entry reads `effectiveState: Enabled`. | Measured (2026-12-14) |
| A DNS indicator first matched an agent DNS lookup 28 to 34 minutes after upload (a lookup at 27m42s did not match, one at 33m42s did; the console guide says up to 25 minutes). Each later lookup matched 39 seconds after its DNS event. On 2026-12-18 a third-party OCSF canary first matched 42.7 minutes after upload; of three events sent 1, 25 and 33 minutes after upload, two matched, and the match copies do not say which. | Measured (2026-12-14, 2026-12-18) |
| An agent match writes `event.type = 'Threat Intelligence Indicators'` (`dataSource.name` SentinelOne) with `tiIndicator.value`, `.source`, `.type` (`DNS`, `Sha256`), `.name`, `.externalId`, `.uid`, `.comparisonMethod` and `src.process.*`. An events rule on `event.type` and `tiIndicator.source` alerted 5 seconds after the match event. | Measured (2026-12-14) |
| A third-party match needs an OCSF event: `dataSource.category = 'security'`, a `metadata.version` value, a `dataSource.name` other than the platform's own streams. An HEC OCSF DNS Activity event with the indicator in `query.hostname` and `dst_endpoint.hostname` matched 5 to 11 minutes after ingest (two runs), and the logs rule alerted 6 seconds after the match copy. The match is a copy of the event, `dataSource.name` Threat Intelligence, `metadata.labels` holding `s1_threat_intelligence_indicator`, and one `osint[]` entry per matched field (`value`, `vendor_name` = the IOC source, `external_uid`, `name` = the field). | Measured (2026-12-14) |
| `DELETE /web/api/v2.1/threat-intelligence/iocs` with `{"filter": {"accountIds": [...], "value": ..., "source": ...}}` honours both: a source that does not hold the value returned `affected: 0`, the right one `affected: 1`. | Measured (2026-12-14) |
| A match raises no alert by itself; an events rule does. An events rule body refuses a wildcard field (400 "Cannot have a field with wildcard"); the escaped index form `metadata.labels\[0\]`, `osint\[0\].vendor_name` is accepted, and PowerQuery returns the same rows with it in the initial filter and as a group key (2026-12-18: 3 rows for both the escaped and the `[*]` form on Threat Intelligence). Both forms need the field to be flattened: on a stream whose records do not carry the array, both return empty, so probe with a small group-by before relying on either. | Measured (2026-12-14, 2026-12-18) |

## Ingest for proofs

| Fact | Status |
|---|---|
| A Log Write Key minted for an account lands HEC events with `site.id` null. A site-scoped events rule alerted only when the events carried `site.id` in the event body (`site.name` is optional): with no `site.id` it stayed silent for 60 minutes, and with `site.id` alone it alerted. `dl_seed.py --site` stamps it. Correlation, scheduled and First Seen rules at site scope are unmeasured. | Measured (events, 2026-12-09) |
| HEC returns `{"code": 0}` on success; check the code, not only the HTTP status. | Measured |
| Ingest-metering rows (`tag='logVolume'`) share the source's `dataSource.name`; `tag != 'logVolume'` excludes them and keeps untagged rows. | Measured |
| Seeded HEC events had every field indexed without `isParsed`: three proof runs queried each seeded field. | Measured (2026-12-09) |
| HEC `/event` places an event by a top-level `time` in epoch seconds (a float is accepted): an event sent with `time` two hours back landed two hours back. A `timestamp` field is ignored in every form tried (nanoseconds as a string or an integer, ISO 8601, and with `isParsed=true`): the event lands at ingest time. `dl_seed.py` writes `time`, so `_offsetSeconds` takes effect. | Measured (2026-12-09) |
| Proof events carry `dtest_run=<tag>`, the field the sdl-solutions detection-testing solution uses; real-data queries exclude them with `!(dtest_run = *)`. EDR-shaped synthetic events are visible to every rule, dashboard and automation in the scope, so proofs run on a test scope only. | Plugin (sdl-solutions) |

## PowerQuery and shell for proofs

| Fact | Status |
|---|---|
| `let x = field = *` is rejected with 400. Measure how often a field is filled with `\| filter field = * \| group n=count()` against the total instead. | Measured (2026-12-09) |
| The platform-rules list at site scope (`scopeLevel=site`) returned the same rules as at account scope. | Measured (2026-12-09) |
| The platform-rules list (`GET /web/api/v2.1/detection-library/platform-rules`) filters with `severities=`; `severity` returns 400. Page with `limit=1000` per severity: past 1000 rules the cursor returns 400 "Invalid cursor value" and `skip=1000` works; `sortBy` and `sortOrder` return 400; `severities` with `attackSurfaces` works. Each rule carries `sources` (a list of data source names), `status` (`Active` or `Disabled`), `queryType` and its query. | Measured (2026-12-09) |
| The shell snippets in this skill assume bash. | Design rule |

## Open questions (do not state either way until probed)

- Do scheduled rules window on event time or ingest time?
- Where exactly a correlation window ends (between 13 and 26 minutes for a 10-minute rule), and whether the extra time scales with `windowMinutes`.
- Active-rule caps for events and correlation rules. The config exposes the First Seen cap only, and enabled scheduled rules have an account limit (50 by default; see the powerquery skill's detection-rules guide).
