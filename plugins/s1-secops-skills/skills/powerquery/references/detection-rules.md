# Detection rules: STAR / Custom Detection / PowerQuery Alerts

PowerQuery Alerts (and STAR / Custom Detection rules that use a PowerQuery body) have tighter limits than ad-hoc hunts. This file covers how to write detection rule bodies that are correct, cheap, and reliably fire.

## The five ways to build a detection

Four are Custom Detection (STAR) rule types, created at `POST /web/api/v2.1/cloud-detection/rules` with `queryLang: "2.0"` and listed with `isLegacy=false`. Each `queryType` puts its logic in a different field and uses a different language. The fifth, the HA watchdog, is not a rule at all: it is a Hyperautomation workflow that runs the query and raises the alert itself, and it exists for the PowerQuery a scheduled rule will not accept. Pick by what the detection needs to express.

| Type | `queryType` | Body lives in | Body language | Fires | Asset binding | Mitigation (Active Response) | Use for |
|---|---|---|---|---|---|---|---|
| **STAR single-event** | `events` | `data.s1ql` | boolean S1QL, NO pipes | per matching event, streaming at ingest | automatic, from the matched event | inline Active Response (`treatAsThreat` Suspicious/Malicious, `networkQuarantine`) or HA flow | deterministic single-event signatures (a process + cmdline, a registry write, one log line) |
| **STAR multi-event (correlation)** | `correlation` | `data.correlationParams` (`s1ql` stays `""`) | each sub-query is boolean S1QL, NO pipes | when sub-query match thresholds are met inside a time window, grouped by an entity | automatic, from the matched events; `entityMappings` optional | inline Active Response (`treatAsThreat`) or HA flow | thresholds (N of X), multi-stage chains, ordered sequences (A then B) |
| **Scheduled (PowerQuery)** | `scheduled` | `data.scheduledParams.query` (`s1ql` stays `""`) | PowerQuery, pipes allowed | on a schedule (`runIntervalMinutes`) over a lookback window | NOT automatic, set `entityMappings` on the projected columns | via HA flow off the alert (`treatAsThreat` must be `UNDEFINED`, `networkQuarantine` false; no inline Active Response) | aggregation, statistics/baselines, cross-field grouping, lookup/anti-join exclusions |
| **First Seen (UEBA)** | `uebafirstseen` | `data.s1ql` plus `data.uebaParams` (`entitiesAndFields`, `windowMinutes`) | boolean filter, NO pipes; tracked fields chosen in `entitiesAndFields` | streaming, the first time a combination of tracked values appears after the baseline window | automatic, from the matched event | none (`networkQuarantine` is refused) | "first time / never seen before": a new process on a host, a new parent and child pair, a new destination for a host, a new admin tool for a user |
| **HA watchdog** | not a rule | a Hyperautomation workflow | full PowerQuery via the LRQ API, no evaluator restrictions | on the workflow's own `scheduled_trigger` | you compose the alert, so any field can carry the asset | any HTTP call the flow can make | a query the scheduled evaluator rejects (`dataset` or `datasource` as the source, `savelookup`, or the pre-`group` restrictions under "Scheduled-rule limits"), results past the 1,000-row cap, or an alert whose title and description must come from the result |

Decision guide:

- The signal is one event you can describe with a boolean filter, **single-event**.
- The signal is "N occurrences" or "A then B" across several events, correlated by a user/host/IP, **correlation**.
- The signal is "this value combination has never been seen before" (new process on a host, new destination for a host), **First Seen**. Fall back to a baseline lookup plus a scheduled rule when the detection needs a pipe, the command line itself as the new value, more than 5 tracked fields, or Detection as Code management (see pattern 6).
- The signal needs `group`, `estimate_distinct`, `sum`, a `lookup` / anti-join, or any pipe, **scheduled**.
- The scheduled evaluator rejects the query, or the alert body has to be built from the result, **HA watchdog**.

Framed by intent rather than by mechanics:

| Intent | Type |
|---|---|
| A deterministic signature: this event, these fields | single-event |
| The same entity does several things close together in time | correlation |
| Something new for this entity, against its own history | First Seen |
| Retrospective, query-shaped detection over history: low-and-slow, multi-stage, patterns that only appear once aggregated | scheduled |
| The query the detection needs is valid PowerQuery but the scheduled rule refuses it | HA watchdog |

Correlation is a streaming, per-entity state machine: it groups events by an
entity, waits for the configured behaviours to accumulate, and fires. Scheduled
is a query run on a timer over a lookback window. That difference decides which
one can see your pattern at all, before any question of convenience.

**MITRE mapping.** Native MITRE on a custom rule is a per-scope capability: probe it, never assume it. Where the console supports it, `data.mitre` takes items with an `id` key (`[{"id": "T1059.001"}]`, at most 5; `tacticId` is an unknown field), and a scope without it returns "MITRE mapping is not enabled for scope". Consoles without the capability reject `mitre` and `mitreTechniques` with HTTP 400 `Unknown field`, and their STAR alerts reach UAM with `mitreTactics` / `mitreTechniques` empty (MITRE IDs written into the description stay text). Library (platform) rules do carry `mitre[]`. When a custom detection must carry a queryable mapping, build it as an HA watchdog and put `attacks[]` on each `finding_info.related_events[]` entry of the alert it posts (UAM does not read `finding_info.attacks`). The packaged, tested version is the sdl-solutions "Custom detections with MITRE mapping" solution: `sdl-solutions/references/custom-detection-mitre-mapping.md`.

The "Hard limits" below and the "Scheduled detection rule, full option set" section apply to the scheduled (PowerQuery-body) type. Single-event and correlation bodies are boolean S1QL and are not bound by the 1,000-row / 1 MB PowerQuery limits.

### Single-event (`queryType: "events"`)

Body is one boolean S1QL expression with NO pipes, in `data.s1ql`. Operators match a PowerQuery initial filter (`=`, `in`, `in:anycase`, `contains`, `matches`, `AND`/`OR`/`NOT`). The Target Asset binds automatically from the matched event.

```json
{
  "data": {
    "name": "...", "description": "... (include MITRE IDs)",
    "queryType": "events", "queryLang": "2.0",
    "severity": "High", "status": "Active", "expirationMode": "Permanent",
    "treatAsThreat": "UNDEFINED", "networkQuarantine": false,
    "s1ql": "dataSource.name = 'SentinelOne' AND event.type = 'Process Creation' AND src.process.name in ('powershell.exe','pwsh.exe') AND src.process.cmdline matches '(?i)\\\\s-(e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\\\\b'"
  },
  "filter": {"accountIds": ["<accountId>"]}
}
```

There is no `lookup` in a single-event body (no pipes). To exclude known-good accounts/hosts, hardcode an inline negative list: `AND NOT (src.process.user in:anycase ('domain\\user1','domain\\user2'))`.

### Correlation (`queryType: "correlation"`)

`s1ql` stays empty; the logic lives in `data.correlationParams`:

- `entity`: the correlation key. Built-in API values `user`, `endpoint` (the console's Device preset), `ip`, `process` and `storyline` are accepted (the field sets behind each preset are in "Custom correlation key" below); `device` is HTTP 400 `"device" is not a valid choice`. Set `custom` to key on field paths of your choosing. The field is required: omitting it, `""` and `null` are all HTTP 400. `entity: "none"` correlates across the whole rule scope with no key, so N matching events from unrelated hosts or users still fire (two events with different hosts fire one alert).
- `matchInOrder`: `false` = sub-queries may match in any order; `true` = ordered sequence (sub-query 1, then 2, and so on). An ordered rule fires only when stage 1 is timestamped before stage 2 **and** reaches the engine no later than stage 2: a stage-1 event that arrives in a later request than its stage-2 event does not complete the sequence even when its event time is earlier, and one that arrives first but is timestamped later does not either. Within one ingest batch, event time alone decides (table under "Custom correlation key"). An ordered rule does not fire on back-filled or lagging sources, and nothing reports it; use `matchInOrder: false` for them.
- `timeWindow.windowMinutes`: the correlation window, one of `10`, `30`, `60`, `240`, `480`, `720` (10 minutes to 12 hours). Any other value is HTTP 400 `The window minutes size must be one of: 10, 30, 60, 240, 480, 720.` The console default is 60. Always send it: a rule created through the API without `timeWindow` stored 480.
- `subQueries[]`: each `{ "matchesRequired": N, "subQuery": "<boolean S1QL, no pipes>" }`. A rule needs at least two sub-queries, or one with `matchesRequired` above 1: a single sub-query with `matchesRequired: 1` is HTTP 400 `must have at least 2 subqueries or 1 subquery with matches required > 1`, for any `entity` (use an events rule for a single-event match). At most 10 sub-queries: 11 is HTTP 400 `You must provide between 1 and 10 queries.` Each sub-query is at most 8,192 characters (HTTP 400 `sub_query exceeds maximum length of 8192 characters`; the cap is per sub-query, not on their sum). `matchesRequired` must be 1 to 1000; 1001 is HTTP 400 `The number of matches must be between 1 and 1000`. For larger thresholds use a scheduled rule (`| group n=count() by <key> | filter n > N`). One sub-query with `matchesRequired: N` is a threshold detection (N of the same event by entity in the window). Multiple sub-queries form a multi-stage / sequence detection.
- Do not start a sub-query with `!`: open with a positive predicate and put the negation after it. The API accepts a leading `!`, so nothing catches the mistake at save time. Avoid `os = "windows"` in a sub-query.

```json
{
  "data": {
    "name": "...", "description": "... (include MITRE IDs)",
    "queryType": "correlation", "queryLang": "2.0",
    "severity": "High", "status": "Active", "expirationMode": "Permanent",
    "s1ql": "",
    "correlationParams": {
      "entity": "user",
      "matchInOrder": false,
      "timeWindow": {"windowMinutes": 60},
      "subQueries": [
        {"matchesRequired": 2, "subQuery": "event.type = 'Process Creation' and src.process.name in ('powershell.exe','pwsh.exe') and src.process.cmdline matches '(?i)\\\\s-enc'"}
      ]
    }
  },
  "filter": {"accountIds": ["<accountId>"]}
}
```

A single-subQuery correlation (`entity:"user"`, `matchInOrder:false`, `windowMinutes:60`, `matchesRequired:2`) is accepted. The existing "Abnormal Spike in SSH Login Failures" rule uses two sub-queries with `matchesRequired:500` each over a 60-minute window.

#### Sizing `windowMinutes`: default to 60, sized on event time

**The window is judged on event time, not arrival time.** Measured on a 10-minute
rule with synthetic events: two legs 1 minute apart by event time fired although
they arrived 12 minutes apart, and two legs 26 minutes apart by event time did not
fire although they arrived together. So size the window on how far apart the
behaviours really happen, not on how late they arrive. Arrival gaps longer than
12 minutes were not measured, and `matchInOrder: true` adds its own arrival-order
condition (below).

**The effective window is a little wider than `windowMinutes`.** On the same
10-minute rule, legs 11 and 13 minutes apart by event time fired and 26 did not.
Where the edge falls, and whether the extra time grows with the window, is not
measured, so never rely on it: a rule that must catch a 12-minute gap needs a
30-minute window.

**Use 60 minutes as the default.** Match the window to the threat's real tempo:
brute force unfolds in minutes, lateral movement in hours, slow exfiltration up to
the 12 hour maximum (beyond that, use a scheduled rule). Too short and the second
behaviour falls outside the window, and the rule does not fire; nothing reports
this, so it looks identical to "no such activity". Too long is its own failure,
unrelated activity drifting into one alert.

This is the first thing to check when a correlation rule does not fire, ahead of
the query itself.

**An alert uses up the events that completed it.** After an alert, one more
second-leg event inside the window, paired with the same first-leg event, did not
fire again; a second full sequence did. To test a rule twice, send a whole new
sequence each time.

A window also does not deduplicate. On the platform rule
"Okta Repeated MFA Push Notifications Denied" (`entity: ip`, `matchesRequired: 10`,
`windowMinutes: 60`): two seeds of 10 matching events for the same IP, 4 minutes
apart, raised two alerts. Space repeated test seeds more than one window apart, or
expect one alert per seed.

#### Custom correlation key (`entity: "custom"`)

When no built-in entity fits, correlate on field paths of your choosing.

**Availability.** Custom grouping ships with Platform Detections; the console
offers it as Entity type **Custom**. If the API refuses `entity: "custom"` as
unavailable (rather than with one of the shape errors below), the feature is not
enabled on that console; there is nothing to fix in the rule body.

**Built-in entities and the fields behind them.** Prefer a preset when one fits;
reach for `custom` only when none does.

| Entity | Fields |
|---|---|
| Process | `src.process.uid` AND `agent.uuid` |
| Device | `agent.uuid` OR `device.uid` |
| IP | `src_endpoint.ip` OR `dst_endpoint.ip` OR `device.ip` OR `dst.ip.address` OR `src.ip.address` |
| Storyline | `src.process.storyline.id` AND `agent.uuid` |
| User | `actor.user.name` OR `src.process.user` OR `tgt.process.user` OR `event.login.userName` |
| None | no key: the whole rule scope is one entity |

**The group model.** `entitiesAndFields` is a **list of entity groups**, not one
list per sub-query:

- **Fields inside one group are OR'd.** Use a group when the same identity value
  appears under different field names, across sources or across sub-queries.
- **Groups are AND'd.** The entity is the combination of one value from each
  group, so every event that counts toward the rule must carry a value for every
  group.
- **The number of groups is independent of the number of sub-queries.** One group
  with two sub-queries and two groups with one sub-query are both accepted.
- **A field path may appear in only one group**, because a path in two groups
  would be AND'd with itself.

Join two sub-queries that name the same identity differently (one group, two
alternative fields):

```json
"correlationParams": {
  "entity": "custom",
  "entitiesAndFields": [ ["src.process.parent.storyline.id", "tgt.process.storyline.id"] ],
  "matchInOrder": false,
  "timeWindow": {"windowMinutes": 60},
  "subQueries": [
    {"matchesRequired": 1, "subQuery": "event.type='Process Creation'"},
    {"matchesRequired": 1, "subQuery": "event.type='IP Connect'"}
  ]
}
```

Key on a compound identity, for example a process on an endpoint (two groups, AND):

```json
"entitiesAndFields": [ ["agent.uuid"], ["src.process.uid"] ]
```

Results from creating each rule, ingesting synthetic events over HEC and reading
the resulting alerts and their raw indicators:

| Rule shape | Events | Alert |
|---|---|---|
| `[["ua","ub"]]`, one sub-query, `matchesRequired: 2` | one event with `ua=K`, one with `ub=K` | fired (OR within a group) |
| `[["user"],["host"]]`, one sub-query, `matchesRequired: 2` | same user, same host | fired |
| same rule | same user, two different hosts | no alert (AND across groups) |
| `[["actor"],["target"]]`, two sub-queries | stage a has only `actor=K`, stage b has only `target=K` | **no alert** |
| same rule | both stages carry `actor=K2` and `target=T2` | fired |

**Across data sources (the custom grouping use case).** Each source names the
same identity its own way, so list every name in one group. Read the field names
from each source's schema (`powerquery_schema_discover`), never assume them:

```json
"correlationParams": {
  "entity": "custom",
  "entitiesAndFields": [ ["<source_a_user_field>", "<source_b_user_field>"] ],
  "matchInOrder": false,
  "timeWindow": {"windowMinutes": 60},
  "subQueries": [
    {"matchesRequired": 1, "subQuery": "dataSource.name = '<source_a>' and <stage_a_filter>"},
    {"matchesRequired": 1, "subQuery": "dataSource.name = '<source_b>' and <stage_b_filter>"}
  ]
}
```

Add a second group to require a second shared value as well, for example
`[["<source_a_user_field>", "<source_b_user_field>"], ["<host_field>"]]` for
"same user on the same host". The console builds the same structure: Entity type
**Custom**, then one or more groups of entity fields.

Results with two synthetic HEC sources, one carrying
`actor.user.name` and the other `user.name` (the alert is the proof, a fresh key
per case):

| Rule shape | Events | Alert |
|---|---|---|
| `[["actor.user.name","user.name"]]`, a sub-query per source, unordered | source A `actor.user.name=K`, source B `user.name=K` | fired |
| same rule | the two sources carry different values | no alert |
| same, plus a group `["device.hostname"]` | same user value, same host | fired |
| same rule | same user value, different hosts | no alert |
| `[["actor.user.name","user.name"]]`, unordered | both events back-dated 110 to 120 s | fired |

**`matchInOrder: true` needs stage A timestamped before stage B, and A must not
arrive in a later request than B.** Measured on ordered rules of the same shape,
each case with a fresh key:

| How the two events were sent | A before B by event time | Alert |
|---|---|---|
| one batch, A listed first | yes | fired (twice, two keys) |
| one batch, B listed first | yes | fired |
| one batch, A listed first | no (A 30 s after B) | no alert |
| one batch, B listed first | no | no alert |
| B in one request, A in a later one | yes (A 25 s and 110 s earlier) | no alert |
| A in one request, B in a later one | no (B 25 s and 110 s earlier) | no alert |

Sources reach SDL with different delays, so an ordered rule across sources can miss
a real sequence when the later stage's source is faster. Prefer
`matchInOrder: false` for cross-source rules and let the time window bound the
pair; keep ordered matching for stages that share one ingest path.

**What the alert carries.** A custom-entity correlation alert lists one indicator
per matched event. Each indicator's observables give the key field and value it
matched on (UAM GraphQL `alert(id) { indicators { eventTime observables { name
value } } }`), which ties an alert to its test case. In the measured alerts the
indicator that completed the match carried the detection time as `eventTime`, the
other its event time. The asset comes from the events (two HEC sources with no
agent gave "Unknown Device", even with `device.hostname` set; see the
mgmt-console-api skill's `ASSET_LINKAGE.md`). Events with no `site.id` (written
with an account-level Log Write Key) put the alert in the account's Default site,
not the site you may expect.

**Do not give each sub-query its own group.** `[["actor"],["target"]]` across two
sub-queries is accepted by the API and never fires when each stage carries only
one of the fields, because every event must carry both. To join `actor` in one
sub-query to `target` in another, put both fields in one group (the first
example above).

**In a Detection as Code rule file** the same block is written in YAML:
`correlationParams: { entity: Custom, entitiesAndFields: [[...]] }`. The API
normalises `Custom` to `custom` (validated through the DaC diff and through
`POST /cloud-detection/rules`), so either spelling reads back as `custom`.

**Field names.** Every entry must match
`^[a-zA-Z][a-zA-Z0-9_]*(\[[0-9]+\])?(\.[a-zA-Z][a-zA-Z0-9_]*(\[[0-9]+\])?)*$`:
a dotted identifier path with an optional `[N]` index per segment, no leading
digit or underscore, no colons, hyphens or spaces. A miss is HTTP 400
`entityFields entry '<field>' contains invalid characters; must match <regex>`.
The regex already excludes the reserved prefixes `__`, `:`, `sca:`, `synthetic:`
and `_k8s_`.

**Reserved names.** `account.id`, `account.name`, `accountid`, `filterpurpose`,
`ruleid`, `rule.id` and `filterid` are rejected, case-insensitively, with HTTP 400
`entitiesAndFields[0][0] "<field>" rejected by denylist rule exact_aliases='<field>'`.
`oempurpose` is also reserved; the validator accepted it in testing, so leave it
out of every key rather than rely on a rejection.

**Restricted categories.** Beyond syntax, whole categories cannot work as an
identity:

| Category | Why it can never fire usefully |
|---|---|
| Per-event identifiers (event/request/correlation/transaction/span IDs, per-event UUIDs) | every event is its own entity, so nothing ever accumulates |
| Timestamps (occurred, received, created, updated) | change on every event, identify nothing |
| Free text (message, description, command line, URL, stack trace, raw payload) | enormous entity cardinality, very noisy |
| Measurements and counters (count, duration, size, ratio, score) | describe the event, do not identify its subject |
| High-entropy non-identity values (digests, signatures, tokens, nonces) | unique but name nothing stable |

Good keys are stable identifiers: user id or name, agent UUID, host name, source
IP, or a composite such as agent + process id. Standard identity fields pass even
when they superficially resemble a restricted category. The validator's error
message names the field and the reason, and is authoritative over this table.

**Entity limit.** A rule that tracks more than 2,000,000 entities is deactivated.
High-cardinality keys (and the fan-out below) are what get there.

Rejections, each quoted from the API response that produced it:

| Mistake | Response |
|---|---|
| `customEntityKey` instead of `entitiesAndFields` | `correlationParams: dict_values(['customEntityKey']): Unknown field` |
| `entity: "custom"` with no key | `entities_and_fields: entitiesAndFields is required when entity is Custom` |
| a flat list of strings | `entitiesAndFields: Not a valid list` |
| an object instead of a list, per element | `entitiesAndFields: 0: Not a valid list` |
| the same path in two inner lists | `entityFields contains duplicate alias(es): '<path>'` |
| a reserved name, such as `account.id` | `entitiesAndFields[0][0] "account.id" rejected by denylist rule exact_aliases='account.id'` |
| a field name outside the regex, such as `1abc` | `entityFields entry '1abc' contains invalid characters; must match ...` |
| 11 sub-queries | `subQueries: You must provide between 1 and 10 queries.` |
| `windowMinutes` not in the allowed set | `The window minutes size must be one of: 10, 30, 60, 240, 480, 720.` |
| `networkQuarantine: true` with `agent.uuid` sharing a group | `network_quarantine requires entity key with singleton group [agent.uuid]` |
| `treatAsThreat` with no process group | `treat_as_threat requires entity key with singleton groups [agent.uuid] and ([src.process.storyline.id] or [src.process.uid])` |
| `networkQuarantine: true` with `entity: "user"` | ``can`t network quarantine a non-process entity`` |

Scope note: an account-scoped token creating with `filter.tenant` returns
`User <id>:account can not create rule with higher scope None:tenant`. Pass
`filter.accountIds` instead.

#### Multi-valued fields: one event, many entities, many alerts

A single event can carry several values for a field the entity keys on: several
user contexts, several destination IPs, an array-valued field. The rule then
expands that event into **one entity per combination of values** (a cartesian
product), each accumulating state independently and each able to fire its own
alert.

With entity `(user, host)` and an event carrying `user: alice` and
`host: web-01, web-02, web-03`, the rule tracks three entities, not one, and can
raise three alerts for what was logically a single incident. Two multi-valued
fields holding 3 and 4 values produce 12 entities from one event.

The same thing happens through OR aliases: fields grouped as alternative
spellings of one identity, which in reality hold *different* values on the same
event, each become an entity. `real_user` and `effective_user` are related, not
aliases. Never alias an IP field with a host-name field: they are different
identities that happen to describe the same machine.

There is a per-event cap on how many entities one event may expand into. Above
it the system **skips entity-state updates for that event entirely**, so an
over-broad entity drops the events it was meant to track, with no error.

Avoid it by preferring single-valued fields for the key, keeping composites
shallow (each dimension multiplies the blast radius), and auditing OR groups so
they only contain genuine renames of the same value.

A cool-off period does **not** fix duplicate alerts of this kind: cool-off
suppresses repeats for the *same* entity, and these duplicates arrive under
different entities. The fix belongs in the entity definition.

#### Choosing the key across sources

| Situation | Key |
|---|---|
| One source, and a built-in entity covers it | the preset |
| Several sources, the same identity under different field names | `custom` with one group holding every alias |
| A specific composite (agent and process, user and host) | `custom` with one group per dimension (AND) |
| Every source carries an enriched canonical field (for example from asset enrichment) | `custom` with one group holding that field |
| The sources disagree on the value itself (an ARN in one, an email address in another) | enrich upstream to a common value; aliasing them never matches |

#### Active Response on a correlation rule needs its fields pinned in singleton groups

Inline Active Response runs **on the endpoint**, so the rule can only carry it
out when every matched event is guaranteed to carry the identifiers the agent
needs. With a custom entity that guarantee comes from the group layout: each
required field must sit in a group of its own. Because every event joining the
entity must supply a value for every group, a singleton group forces that field
to be present on every match, including the event that triggers the action.

| Action | Required singleton groups |
|---|---|
| Network Quarantine | `agent.uuid` alone in its own group |
| Treat as Threat | `agent.uuid` **and** a process id (`src.process.storyline.id` or `src.process.uid`), each alone |

The moment `agent.uuid` shares a group with anything else (say
`[agent.uuid, device.uid]`), an event supplying only `device.uid` could match with
no agent UUID, the guarantee is lost, and the API rejects both actions (errors in
the rejection table above). A pure cross-source identity such as user + host with
no agent field supports neither: those are the XDR-style rules where mitigation
cannot run deterministically, and the response belongs in a Hyperautomation flow
instead. Accepted with both `treatAsThreat` and `networkQuarantine` set:
`[["agent.uuid"], ["src.process.storyline.id"]]` and
`[["agent.uuid"], ["src.process.uid"]]`. The built-in Storyline and Process
presets support both actions (Storyline with both enabled is accepted); the
User preset is refused for Network Quarantine. The same rejections come back from
the API whether the rule is posted directly or submitted as a Detection as Code
rule file.

- **RBAC.** Saving a rule with Active Response needs `Endpoints: Disconnect from
  network` for Network Quarantine and `Endpoint Threats: Mark suspicious` /
  `Endpoint Threats: Mark threat` for Treat as Threat. Without them the save is
  HTTP 403.
- **Cool-off.** An alert suppressed by the rule's cool-off period gets no
  mitigation; only the alert that is raised is acted on.

#### Troubleshooting a correlation rule

- **Not firing.** Check, in order: the window against the real gap between the behaviours by event time (above); the
  rule is `Active`, not Draft; every event carries a value for every AND group
  (an event missing one group's field never joins the entity); `matchInOrder:
  true` with late-arriving events; the per-event expansion cap dropping events;
  the rule was deactivated for tracking more than 2,000,000 entities.
- **Duplicate alerts.** Multi-valued fields or OR aliases that hold different
  values (the fan-out above); repeated seeds inside one window; cool-off does not
  merge alerts raised under different entities.
- **Auto-disabled.** More than 2,000,000 tracked entities. Narrow the key (fewer
  or lower-cardinality fields, no free text or per-event ids) and the sub-query
  filters, then re-enable.
- **Active Response greyed out or refused.** `agent.uuid` (and, for Treat as
  Threat, a process id) is not alone in its own group, the entity is not a process
  entity, or the user lacks the RBAC permissions above (HTTP 403 on save).

### Scheduled (`queryType: "scheduled"`)

PowerQuery body (pipes allowed) in `data.scheduledParams.query`; needs `entityMappings` to bind the asset; no inline Active Response (mitigate via a Hyperautomation flow off the alert instead). Covered in full in "Deploying a rule via the API" and "Scheduled detection rule, full option set" below.

### S1QL string escaping in `events` / `correlation` bodies (validated)

Every backslash in the rule text is doubled, as in PowerQuery. In an `events` body or a correlation sub-query a single `\` escapes the next character: `'corp\jdoe'` is the string `corpjdoe` and `'\s-nop'` is the regex `s-nop`, so neither matches what it appears to. Write `in:anycase ('corp\\jdoe')` and `matches '(?i)\\s-nop'`; a literal backslash in a regex takes four (`matches '(?i)\\\\appdata\\\\'`). A single trailing backslash fails the create with HTTP 400: `contains '\appdata\'` returns "Start quote with no matching end quote" and the regex `'(?i)\\appdata\\'` returns "Unescaped trailing backslash". Real-time alerts and PowerQuery agree case for case: the doubled forms alert on values that hold one backslash, and the single forms alert only on the escaped value (`corpjdoe`, `xs-nop`). The JSON POST body doubles every backslash again (`\\\\s` on the wire for `\\s`). The console shows the rule text, so the doubled form is also what to type there.

## Hard limits

- **1,000 rows maximum** on any intermediate table (including inside `group` and `join`).
- **1 MB RAM** total.
- `nolimit` is not allowed.
- For `scheduled` rules the restrictions apply to the part before the first `| group`; see "Scheduled-rule limits" below for the measured accepted and rejected forms.
- Depending on platform version, `transpose` may not be supported: prefer `group` + explicit columns.
- The rule should return **one row per finding** with stable, well-named columns (the detection engine maps these to alert fields).

If you hit the 1,000-row limit on an intermediate `group`, the alert under-counts without an error. This is dangerous for detections: validate the filter is selective enough before saving as a rule.

## Shape of a good rule

```text
<highly-selective-initial-filter>
| group
    count = count(),
    first_seen = oldest(timestamp),
    last_seen  = newest(timestamp),
    host       = any(endpoint.name),
    cmdline    = any(src.process.cmdline)
  by agent.uuid, src.process.storyline.id
| filter count >= 5            // the actual detection threshold
| sort -count
| limit 100
```

Why this shape:

- `group by agent.uuid, src.process.storyline.id` gives one row per (endpoint, activity cluster). That matches what the detection engine wants.
- `any(endpoint.name)` / `any(src.process.cmdline)` carry human-readable context through the group. Don't use `array_agg` in an alert body, arrays aren't supported by `savelookup` and bloat the 1 MB budget.
- `oldest(timestamp)` / `newest(timestamp)` are the canonical way to surface the detection window. They require *no* preceding `sort` / `group` / `limit` and must appear in the aggregation.
- `filter count >= N` is the threshold. Keeping the threshold inside the query (rather than tuning outside) keeps the rule self-contained.
- A final `limit` caps the emitted alert count per evaluation window: keeps you honest about alert fatigue.

## Patterns

### 1. Rare-event detection

Something that fires once per endpoint per unusual activity. Low threshold, high specificity.

```text
indicator.name = 'EventViewerTampering'
| group
    first_seen = oldest(timestamp),
    last_seen  = newest(timestamp),
    host       = any(endpoint.name),
    count      = count()
  by agent.uuid, src.process.storyline.id
| sort -count
| limit 100
```

### 2. Threshold / rate detection

"More than N of X from one entity in the window."

```text
event.login.loginIsSuccessful = false
| group
    fails     = count(),
    src_ips   = estimate_distinct(src.endpoint.ip.address),
    last_seen = newest(timestamp)
  by agent.uuid, event.login.userName
| filter fails >= 10
| sort -fails
| limit 100
```

### 3. Anomaly via combined signals

Combine filters with `and` in the initial filter, not `and` in a computed column, the initial filter is cheapest and gates what the Summary service scans.

```text
event.type = 'Process Creation'
src.process.parent.name = 'winword.exe'
src.process.name in ('powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'regsvr32.exe', 'rundll32.exe')
| group
    count      = count(),
    first_seen = oldest(timestamp),
    last_seen  = newest(timestamp),
    host       = any(endpoint.name),
    cmdline    = any(src.process.cmdline)
  by agent.uuid, src.process.storyline.id
| sort -count
| limit 100
```

### 4. Allowlist via `lookup`

When a rule would otherwise fire too broadly, exclude known-good via a config-managed data table.

```text
<filters producing candidate rows>
| lookup is_allowed = allowed from allowlist_hosts by endpoint.name
| filter is_allowed = null                   // kept rows had no allowlist entry
| group count = count(), last_seen = newest(timestamp) by agent.uuid, src.process.storyline.id
| sort -count
| limit 100
```

This uses `lookup` with a config data table (`/datatables/allowlist_hosts`). A `/datatables/` table is documented at 100,000 rows and 1.5 MB and measured up to 144.6 MB (see `commands-reference.md`, `lookup`); an exact `lookup` before the first `group` accepts a table of up to 10,000 rows (a larger table works after the first `group`). Prefer an opt-in allowlist, not an opt-out denylist, because the former is bounded.

### 5. Join-based correlation

`inner` / `left` joins work in alerts, bounded by the 1,000-row / 1 MB budget. Put strict filters inside each subquery; don't rely on the outer `filter` to prune.

```text
| inner join
    lsass_access = (
      indicator.name = 'CredentialDumping'
      | group last = newest(timestamp), host = any(endpoint.name)
        by agent.uuid, src.process.storyline.id
      | sort -last
      | limit 500
    ),
    powershell = (
      event.type = 'Process Creation'
      src.process.name contains 'powershell'
      | group ps_cmdline = any(src.process.cmdline)
        by agent.uuid, src.process.storyline.id
      | limit 500
    )
    on agent.uuid, src.process.storyline.id
| columns agent.uuid, host, ps_cmdline, last
| limit 100
```

### 6. First seen: a new value combination for an entity

"The first time this process runs on this host", "the first time this host talks to this
destination". Build it as a native First Seen rule (`queryType: "uebafirstseen"`): the platform
keeps the per-entity state and alerts once per new combination, with no lookup table to refresh.
Newness is judged on the whole combination: a process already learned on one host still alerts
the first time it runs on another.

```text
s1ql:        event.type = 'Process Creation' AND endpoint.os = 'linux'
uebaParams:  {"entitiesAndFields": [["endpoint.name"], ["tgt.process.name"]], "windowMinutes": 10080}
```

The filter is boolean only, and it can test a command line. The tracked fields go in
`entitiesAndFields`, one field per group (at most 5 in total), and `windowMinutes` sets the baseline lookback (1 to 30
days). The full body, validation table and lifecycle are in the `mgmt-console-api` skill's
`references/detection-rules.md`, "First Seen rules".

Use a baseline lookup plus a scheduled rule instead when the detection needs a pipe or an
aggregation, the command line itself as the new value, more than 5 tracked fields or Detection as
Code management. A First Seen rule does accept a Detection Exclusion. The UEBA solution's NEW-BEHAVIOR
and GEO-NEW detections are the tested form of that fallback: a baseline table refreshed on a
schedule, and a rule that keeps live rows with no baseline entry
(`| lookup ... by ... | filter !(baseline_col = *)`). See
`sdl-solutions/references/ueba-anomaly-detection.md`.

## Checklist before saving a rule

- [ ] Initial filter is specific enough that you'd expect far fewer than 1,000 intermediate rows in any realistic window.
- [ ] No `nolimit`, and the part before the first `| group` stays within "Scheduled-rule limits".
- [ ] The alert will bind a Target Asset (not "Unknown Device"): a scheduled rule projects the device identity and sets `entityMappings` on it (e.g. `device_host` / `device_agentid` / `device_agentuuid`); an events rule on a custom source carries `device.uid` (the numeric console agent id) + an endpoint `class_uid`. Projecting `agent.uuid` alone does NOT bind. See "Target Asset / entity binding" below.
- [ ] `group` includes `oldest(timestamp)` and `newest(timestamp)` (or a `last_seen = …` single value), so the alert has a time.
- [ ] Final `| sort -count | limit N` caps alert volume.
- [ ] Threshold (`filter count >= N`) is set to something your team will actually triage, not 1.
- [ ] Tested in Event Search over a realistic 24-hour window and produces a plausible number of rows (0-5 is good for most detections).

## Mapping fields to alert properties

When a detection rule fires, the detection engine looks for these columns to populate the alert row. Use them verbatim.

| Alert field | Column to emit |
|---|---|
| Storyline | `src.process.storyline.id` |
| Timestamp | `timestamp` (or a `.timestamp`-suffixed column like `last_seen.timestamp`) |
| Evidence | `cmdline = any(src.process.cmdline)`, `path = any(tgt.file.path)`, etc. |
| Count / severity driver | `count = count()` |

Renames are fine: the engine resolves by name, so `host = any(endpoint.name)` is fine; it just helps the analyst read the row.

### Target Asset / entity binding (scheduled rules need `entityMappings`)

A scheduled (PowerQuery) rule **binds the Target Asset via an explicit `entityMappings` config; it is not automatic.** Out of the box a scheduled-rule alert shows "Unknown Device" (`agentUuid: null`); projecting `endpoint.name` / `agent.uuid` columns is necessary but **not sufficient on its own**. The rule must also declare which result columns are the entity, via the top-level `entityMappings` array (the **"Entity column mapping"** field in the rule UI):

```json
"entityMappings": [ { "columnName": "endpoint.name" }, { "columnName": "src_ip" } ]
```

Working recipe for a scheduled rule with a mapped asset, two parts that must agree:

1. Output the entity column(s) from a `| group`, e.g. `| group count = count() by endpoint.name = device.hostname, src_ip = src_endpoint.ip`. A body that only projects with `| columns` (no `group`) is rejected at save with `This PowerQuery cannot be used in an alert: must include a 'group' command`; a `| columns` after the `group` is fine.
2. Set `data.entityMappings` to those exact output column names: `[{ "columnName": "endpoint.name" }, { "columnName": "src_ip" }]`.

The same rule shows "Unknown Device" without `entityMappings` and maps the asset once `entityMappings` names its `endpoint.name` / `src_ip` columns.

An `entityMappings` entry can also name what kind of identifier the column holds with `identifierType`, one of `agent.uuid`, `cloud_resource_id`, `distinguished_name`, `hostname`, `mac_addresses`, `object_guid`, `object_sid`, `serial_number`, `user_principal_name`.

Other paths that bind the entity:

- **Events-type rules** (`queryType: "events"`): the entity is taken from the matched event automatically, with no `entityMappings`. The console binds a **Device** by reconciling the event's device identity against inventory. `i.scheme` is NOT required, and `account.id` / `site.id` come from the ingest scope (S1-Scope header), not the event body. Fields like `event.type` / `src.process.*` matter only if the rule's `s1ql` filters on them.
  - **Do NOT trust the cloud-detection REST `agentRealtimeInfo` block as proof of binding.** An event carrying ONLY the top-level `agent.uuid` makes the REST payload's `agentRealtimeInfo` resolve hostname/OS/agent-id for display, but the console alert still shows **Target Asset = "Unknown Device"**. `agentRealtimeInfo` is a uuid lookup for display; it is not the entity binding. Confirm the actual **Target Asset** via `datasource alerts` (`assetName` / `assetAgentUuid`, which matches the console) or the console UI, never the REST `agentRealtimeInfo`.
  - **Minimum to bind the Target Asset (pinned by bisection): two fields, `device.uid` + `class_uid`.** `device.uid` must carry the **numeric console agent id** (the `agentRealtimeInfo.id` / console agent id, a 19-digit number such as `<consoleAgentId>`, NOT the agent UUID), and `class_uid` must be an endpoint class (tested with `1007`). With just those two on a custom `dataSource.name`, the events-rule alert bound the real endpoint (`assetName` corp-ws-01, OS Windows, real `assetId`); the platform resolved `assetAgentUuid` from inventory even though the event carried no uuid.
    - The console agent id must be in **`device.uid`** specifically: the same numeric id placed only in `agent.id` did NOT bind, and `endpoint.uid` was redundant.
    - `class_uid` is required: the same identity fields without any `class_uid` left the asset "Unknown Device".
    - Not needed for binding: `agent.uuid`, `device.agent.uuid`, `agent.id`, `endpoint.name`, `endpoint.uid`, `event.type`. A uuid only populates the REST `agentRealtimeInfo` display, never the Target Asset.
    - Insufficient sets tested (all "Unknown Device"): `agent.uuid`; `device.agent.uuid`; `agent.id`; `agent.uuid`+`class_uid`; `agent.uuid`+`endpoint.name`; the agent/device-id cluster (`agent.uuid`+`agent.id`+`device.agent.uuid`+`device.uid`) WITHOUT `class_uid`; the endpoint/class cluster (`endpoint.name`+`endpoint.uid`+`class_uid`+`event.type`) WITHOUT `device.uid`; `agent.id`+`class_uid`.
    - **Binding requires a REAL inventory match, you cannot fake an asset.** A fabricated, non-existent console id in `device.uid` (e.g. `1234567890123456789`) + `class_uid` 1007 still fired the alert but left Target Asset "Unknown Device" (`assetAgentUuid` null). `device.uid` is reconciled against the live Asset Inventory; an id resolving to no enrolled agent does NOT create a phantom asset, it falls back to Unknown Device. Only a `device.uid` matching a real enrolled agent binds.
  - **Efficient way to test binding permutations:** one broad events rule (`s1ql: dataSource.name='<src>'`) plus `hec_ingest` `endpoint:event, isParsed:true` JSON events, one per attribute combination. The JSON keys land directly as SDL fields (dotted keys like `"device.uid"` work), no parser and no per-test propagation wait. Each distinct event produced its own alert (no dedup collapse observed). Note `src.process.cmdline` did not surface as the alert `cmdLine` column on `isParsed` events, so label/distinguish permutations by the bound entity rather than a carried tag.
  - **Practical guidance for custom / parser-enriched sources:** prefer the **scheduled (PowerQuery) rule path with `entityMappings`** on enriched columns (the validated pattern, e.g. the Cisco Meraki onboarding rules map `device_agentuuid` / `device_host`). Events-rule auto-binding on non-agent data requires emitting the full OCSF endpoint/device identity above and is more fragile.
  - **Non-device assets (Identity, cloud resource) bind too, via the unified asset id.** The events-rule reconciler resolves the Target Asset from a uid field on the event carrying the **unified asset id** (the `id` from `datasource assets`), plus a `class_uid`. Examples: `user.uid` = an AD user's unified id + `class_uid` 3002 resolved `assetName='jdoe'` (Identity / AD User); `device.uid` = a cloud resource's unified id + `class_uid` 6003 resolved `assetName='/aws/ecs/containerinsights/...'` (Governance / AWS CloudWatch Log Group). The matched inventory asset supplies the real name and category. Rules:
    - The **unified asset id is the universal reconciliation key** across device / identity / cloud. The console agent id also resolves endpoints in `device.uid`. A user identifier that is NOT the unified id (objectGUID, SID, `RANGER_AD:` form) only **types** the asset as "AD User", it does not resolve the specific identity.
    - `class_uid` is required (no class → Unknown Device), and the id must match a REAL inventory asset (fabricated → Unknown Device).
    - The legacy `cloud-detection` REST alert view is device-centric and shows these binds as no-device; confirm via `datasource alerts` (`assetName` / `assetCategory` / `assetId`), which matches the console Target Asset.
- **UAM ingest** (indicator/alert posted to `/v1/*`): asset built from the event's `device` object.

`storylineId` is NOT required for binding.

## Scheduled rules: the query shape decides what the threshold counts

The threshold does not have a fixed meaning. **The shape of the PowerQuery
decides what it is compared against**, and getting this wrong is the difference
between a rule that fires on every evaluation and one that never does:

| Query shape | Threshold type | Compared against |
|---|---|---|
| Simple filter, no `group` | `count` | total number of matching **events** |
| Contains `\| group … by …` | `tableRows` | number of **result rows** |

So `threshold > 500` on a non-aggregating filter means 500 events, while the
same threshold on a grouped query means 500 rows, which is usually a wildly
different bar. A grouped query returning one row per offending user typically
wants `tableRows > 0` with the real condition expressed as
`| filter FailureCount >= 100` inside the query.

When the query aggregates, **every sub-query inside a `join` or `union` needs its
own `| group`**.

Starting points, to be tuned rather than copied:

| Detection | Shape | Look-back | Run every |
|---|---|---|---|
| Environment-wide failed-auth volume | `count` > N | 1 hour | 5 min |
| Brute force on one account (low and slow) | `tableRows`, group by user + host | 24 hours | 1 hour |
| Password spraying (one source, many accounts) | `tableRows`, `estimate_distinct` per source IP | 1 hour | 15 min |
| Two behaviours on one host (`join`) | `tableRows`, each side grouped | 1 hour | 15 min |
| Activity absent from an allow-list (anti-join) | `tableRows`, exact-match `lookup` then keep rows where the looked-up column is null | 1 hour | 15 min |

### Scheduled-rule limits that are not obvious from Event Search

Anything expressible in Event Search is **not** automatically valid in a
scheduled rule:

- **The restrictions apply to the part of the body BEFORE the first `| group`.** That part is evaluated on pre-aggregated data; everything after the first `group` runs as ordinary PowerQuery over the grouped rows. Results at create time (reproducible with `tools/pq_detection_rule_probe.py --api-only`):

  | Rejected with HTTP 400 `Trigger expression does not match any supported pattern` | Detail (table-rows mode) |
  |---|---|
  | `\| dataset ...` as the source | `loading lookup table via dataset command is not supported` |
  | `\| datasource ...` as the source | `datasource command is not supported` |
  | `savelookup` anywhere | `'savelookup' is not supported` |
  | `now()`, `querystart()`, `queryend()`, `queryspan()` before the first `group` | `'now' is not supported` (and so on) |
  | `lookup ... =:cidr` / `=:wildcard` before the first `group` | `'###lookup' with lookupType 'CIDR' is not supported` / `'WILDCARD'` |
  | exact `lookup` against a table over 10,000 rows, before the first `group` | `'###lookup' with 10001 rows is not supported` |
  | `timebucket` under 30 seconds | `'timebucket' size must be at least 30 seconds` |
  | pipe commands with no `group` at all (e.g. `<filter> \| let x = ...`) | `must include a 'group' command` |

  Accepted at create: all of the above **after** the first `group` (`now()`, `querystart()`, `=:cidr` and `=:wildcard` lookups, a 10,001-row exact lookup), exact lookups before `group`, `timebucket('30s')` and longer, `top`, a `join` of two grouped sides, `union`, `compare`, and a bare filter with no pipes. Accepted rules also fire: armed at 10 / 10 and fed a probe event, post-group `now()`, `querystart()`, `top`, `join`, `union`, a 10,001-row exact lookup, a `=:wildcard` lookup and a `=:cidr` lookup each raised a real alert, an out-of-range IP raised none from the CIDR rule, and an allow-list anti-join (`| group ... by s | lookup v from <allow> by k = s | filter !(v = *)`) fired for an unlisted value and stayed silent for a listed one (`compare` was checked at create only). The detail of the count mode in the same error (`Expected ")"`, `Can't search for []`) is a side effect and can be ignored.
- **Lookup tables are per-account.** A global rule referencing one fails evaluation in any account missing the table, sits in *Activating* and retries each cycle, recovering once the table appears. Ensure the CSV exists in every targeted account.
- Intermediate result tables are capped (~1,000 rows in optimized mode), so results can be incomplete without an error. Filter as early as possible and `limit` intermediate results.
- Alert title, description and target name **cannot** be set dynamically from the query result. The target asset comes from `entityMappings` only.
- Webhook notifications are not supported directly; route through a Hyperautomation flow.
- A subset of PowerQuery functions is unsupported in scheduled rules.

### The HA watchdog (not a rule)

Every limit above is a limit of the scheduled-rule *evaluator*, not of the
platform. A scheduled Hyperautomation workflow that runs the query itself and
raises the alert itself is bound by none of them. In the deployers this pattern
is called an **HA watchdog**, and it is best treated as a fifth way to build a
detection alongside `events`, `correlation`, `scheduled` and `uebafirstseen`: the
fallback for a PowerQuery a scheduled rule will not accept.

| Scheduled-rule limit | In an HA flow |
|---|---|
| `\| datasource` unsupported | full PowerQuery, it is an ordinary LRQ |
| `savelookup` unsupported | allowed |
| CSV lookups exact-match, per-account | any join the query language supports |
| ~1,000-row intermediate cap | the LRQ's own limits, far higher |
| Alert title/description/target not dynamic | you compose the alert body, so every field is dynamic |
| No direct webhooks | any HTTP call the flow can make |
| Threshold semantics fixed by query shape | any condition you can express |

The cost is that you own the polling, the failure handling and the alert
schema. Reach for it when a limit blocks the detection, not by default: a
scheduled rule that fits within the limits is less code to keep alive.

**The shape:**

1. `scheduled_trigger` on the cadence you want.
2. `http_request` POST `/sdl/v2/api/queries` to launch the LRQ.
3. `variable` to hold the query id and the forward tag, then a `loop`.
4. Inside the loop, `http_request` GET `/sdl/v2/api/queries/{id}`, a `condition`
   on `stepsCompleted >= stepsTotal`, a guard for a backend-terminated query, a
   `delay` before the next attempt, and `break_loop` once complete. There is no
   `status` string to test.
5. `variable` to compute the row count, then a `condition` on it. No match, exit
   quietly.
6. On a match, three actions: a `variable` holding the OCSF alert JSON, a
   `variable` wrapping it as a files-array, and an `http_request` POST to
   `/v1/alerts` on the ingest host. Indicators ride inline in
   `finding_info.related_events[]` (`/v1/indicators` is unreachable, so they
   must be in the same POST). To give the alert a MITRE ATT&CK mapping, add
   `attacks: [{tactic:{uid,name}, technique:{uid,name}, version}]` to each
   related_events entry; UAM reads it into `mitreTactics` / `mitreTechniques`.
   UAM does not read the same array on `finding_info.attacks`.

**Use the template, do not hand-assemble one.** The action envelope has about
twenty-five required `data` keys per `http_request` plus `state`, `client_data`
and `snippet_*` on every action; omitting any of them imports cleanly and then
fails at runtime with no error the API will show you. Ship-ready template:
`sdl-solutions/assets/ha_watchdog.workflow.template.json`. Fill in
`{{PQ_QUERY}}`, `{{ACCOUNT_ID}}`, `{{SITE_ID}}`, `{{SDL_INTEGRATION_ID}}`,
`{{HEC_URL}}`, `{{HEC_TOKEN}}` and `{{PREFIX}}`, then import. For a
watchdog whose alert must carry MITRE, use the MITRE variant instead:
`sdl-solutions/assets/mitre_watchdog.workflow.template.json`, rendered from a
small JSON rule spec by `sdl-solutions/scripts/render_mitre_watchdog.py` (see
`sdl-solutions/references/custom-detection-mitre-mapping.md`). In both templates the
action names "Launch LRQ" and "Poll LRQ" are load-bearing: HA resolves
`{{launch-lrq...}}` and `{{poll-lrq...}}` from them. It is generated by
the SecOps deployer's own `watchdog_workflow` builder, and was validated end to
end on a live tenant: imported, activated, run, `Completed` in 10.5s across 14
actions, with the resulting UAM alert carrying the query's own result rows in
its description.

Deploying it:

| Step | Call |
|---|---|
| Import | `POST /web/api/v2.1/hyper-automate/api/public/workflow-import-export/import?accountIds=<acct>` body `{"data": <workflow>}` |
| Activate | `POST /web/api/v2.1/hyper-automate/api/v1/workflows/{wid}/{vid}/activation?accountIds=<acct>` |
| Run now | `POST /web/api/v2.1/hyper-automate/api/public/workflow-execution/manual/{wid}/{vid}?accountIds=<acct>` |
| Deactivate | `POST /web/api/v2.1/hyper-automate/api/public/workflows/{wid}/deactivate?accountIds=<acct>` |
| Delete | `DELETE /web/api/v2.1/hyper-automate/api/v1/workflows/{wid}?accountIds=<acct>` |

The `?_scopeId=&_scopeLevel=` form of import returns 403. Delete returns 400
until the workflow is deactivated.

Failure modes to pre-empt:

- **There is no per-action error API.** A failed run reports only `state: Error` and `executed_actions: N` from `GET /hyper-automate/api/v1/workflow-execution`. To find the offending action, count into the flow, then reproduce that one HTTP call yourself.
- **`data.totalRows` does not exist** on the LRQ poll response. The fields are `data.matchCount` (events matched) and `data.values` (result rows). A condition on `totalRows` compares against null forever.
- **The alert POST body must be gzipped.** The proven recipe stages the alert into a variable, wraps it as `{"file":[{"name":"Alert.json","data": ...}]}`, then posts `{{Function.BASE64_DECODE_AS_BYTES(Function.COMPRESS(local_var.alertfile.file, "gzip"))}}` with `Content-Encoding: gzip`, `S1-Scope: <account>:<site>` and an explicit `Authorization: Bearer`. Alert ingest requires `S1-Scope`; without it the endpoint returns 400.
- **A fixed `delay` instead of a poll loop** races the query. The LRQ expires roughly 30 seconds after the last poll, so poll steadily and cancel when done rather than sleeping once for a guessed duration.
- **Doubly-escaped backslashes in any template value** break HA's reference validator. The flow still imports and reports success, then fails activation with "Some actions in this workflow have invalid references". Keep template values to simple `\"` escapes.

### What the alert's Indicators tab will contain

Scheduled-rule alerts are shaped differently from single-event and correlation
alerts, which matters for anything parsing them downstream:

- **Grouped query:** N+1 indicators, one generic indicator carrying the full result table plus one per result row.
- **Non-grouped query:** a single indicator carrying the event count.
- The full result is published as-is under the alert's scheduled-rule output; columns need not be renamed to OCSF names.

## Scheduled detection rule: full option set (UI ↔ API)

Every option on the rule's Overview page maps to a field in the `POST/PUT /cloud-detection/rules` body (`data` object unless noted).

| UI label | API field | Notes |
|---|---|---|
| Detection name | `data.name` | |
| Description | `data.description` | |
| Severity | `data.severity` | `Critical` / `High` / `Medium` / `Low` |
| Scope | `filter.siteIds` / `accountIds` / `groupIds` / `tenant:true` | site / account / group / global |
| Expiration date | `data.expirationMode` (`Permanent`/`Temporary`) + `data.expiration` | |
| Rule type | `data.queryType` | `scheduled` for PowerQuery bodies |
| Query language | `data.queryLang` | `2.0` for scheduled PowerQuery |
| Query | `data.scheduledParams.query` | PowerQuery body (S1QL goes in `data.s1ql` for `events` rules) |
| **Entity column mapping** | **`data.entityMappings: [{ "columnName": "..." }]`** | maps result columns to the alert entity/asset; without it the alert is "Unknown Device" |
| Run every | `data.scheduledParams.runIntervalMinutes` | |
| Lookup data from the last | `data.scheduledParams.lookbackWindowMinutes` | e.g. 360 = "6 hours" |
| Threshold criteria | `data.scheduledParams.threshold.operator` | e.g. `Greater` |
| Threshold | `data.scheduledParams.threshold.value` | |
| Generate alert per row | `data.scheduledParams.alertPerRow` | bool |
| Deduplication logic | `data.scheduledParams.disableStreaksLogic` | inverse: dedup ON ⇔ `disableStreaksLogic:false`. Under `scheduledParams` it is accepted and echoed back; as a top-level `data` field it is HTTP 400 `data: dict_values(['disableStreaksLogic']): Unknown field` |
| Cool off period | `data.coolOffSettings.renotifyMinutes` | top level of `data`, not inside `scheduledParams` (there it is HTTP 400 `Unknown field`) |
| Hide logic | `data.hideLogic` | bool |
| Treat as threat (Active Response) | `data.treatAsThreat` | `UNDEFINED` / `Suspicious` / `Malicious`. Scheduled rules must use `UNDEFINED`: no inline active-response on the rule itself. Drive mitigation from a Hyperautomation flow triggered by the alert instead (any alert can trigger an HA flow) |
| Network quarantine | `data.networkQuarantine` | bool; not supported on scheduled rules |

## Deploying a rule via the API

**For any PowerQuery-bodied detection rule, always deploy as `queryType: "scheduled"` with `queryLang: "2.0"`.** This is the supported PowerQuery detection path on the `cloud-detection/rules` endpoint. The other combinations do not work:

| `queryType` | `queryLang` | Result |
|---|---|---|
| `scheduled` | `"2.0"` | Correct path for PowerQuery (pipe) rules. Body goes in `data.scheduledParams.query`; accepts pipe syntax. |
| `correlation` | `"2.0"` | Multi-event correlation rules. `s1ql` stays empty; logic goes in `data.correlationParams` (`entity`, `matchInOrder`, `timeWindow.windowMinutes`, and `subQueries[]` each `{matchesRequired, subQuery}` where `subQuery` is boolean S1QL with NO pipes). |
| `events` | `"2.0"` | Correct path for events rules. Body is a boolean S1QL filter with NO pipes, placed in `data.s1ql` (e.g. `dataSource.name='Okta' and unmapped.legacyEventType contains 'token.detect_reuse'`). The `400 Don't understand [\|]` happens only when the body contains a pipe; events bodies cannot use PowerQuery pipe syntax. Events rules for Okta, Palo Alto, Windows Event Logs and SentinelOne sources use `queryLang:"2.0"`. |
| `events` | `"2.1"` | HTTP 400 `queryLang: "2.1" is not a valid choice`; the 2.1 dialect is not in the enum. |
| `events` | `"1.0"` | Also accepted for events (legacy default), but deployed rules use `"2.0"`. Boolean S1QL only, no pipes. |

The query string goes inside `data.scheduledParams.query`, not in `data.s1ql`. The `s1ql` field is for `queryType: "events"` rules.

**Checks on save.** A rule created or updated through `s1_api_post` / `s1_api_put` is checked before anything is sent. The payload checks refuse an invalid `queryLang`, a scheduled or correlation rule not on `"2.0"`, and a scheduled rule without `treatAsThreat: "UNDEFINED"` and `networkQuarantine: false`. With `queryLang: "2.0"`, the scheduled body, the `s1ql` filter and every correlation sub-query get the same lint as `powerquery_run`, and a lint error refuses the request. The refusal names the field and the fix; nothing is rewritten. `skipRuleChecks: true` overrides only the payload checks and `skipLint: true` only the lint. Details: `mgmt-console-api/references/detection-rules.md`.

### Canonical body for a PowerQuery scheduled detection rule

```json
{
  "data": {
    "name": "Rule name",
    "description": "What it detects (include MITRE technique IDs).",
    "queryType": "scheduled",
    "queryLang": "2.0",
    "severity": "High",
    "status": "Disabled",
    "expirationMode": "Permanent",
    "treatAsThreat": "UNDEFINED",
    "networkQuarantine": false,
    "scheduledParams": {
      "query": "<your PowerQuery here>",
      "runIntervalMinutes": 60,
      "lookbackWindowMinutes": 60,
      "threshold": {"value": 0, "operator": "Greater"}
    }
  },
  "filter": {"accountIds": ["<accountId>"]}
}
```

Notes on the shape:

- **Scope:** `filter` accepts `accountIds` or `siteIds`. Pick the layer the rule should fire at. Account-level rules cover all sites under the account.
- **Threshold:** the trigger threshold is the alert-firing threshold (`scheduledParams.threshold`), not the internal `| filter` inside the PowerQuery. `{value: 0, operator: "Greater"}` means "alert if the PQ returns any rows at all", combined with an internal `| filter hits >= N`, you get N as the effective threshold.
- **Run interval and lookback:** match these (e.g. 60 / 60) for non-overlapping evaluation. The interval is honoured whether or not the body has a `| group`. An ungrouped body (a bare filter, no pipes) at 10 / 10 with one probe event per cycle raised three alerts on three consecutive runs, `detectedAt` exactly 10 minutes apart, each carrying the single "created for the full PowerQuery result table" indicator, and no alert on the next run when nothing was ingested (reproducible with `tools/pq_scheduled_cadence_probe.py`, a source-repo maintainer harness not shipped in the plugin). A grouped body additionally gets one indicator per result row. Each rule keeps its own run phase: two rules created seconds apart evaluated at :x0 and :x6. Setting `lookbackWindowMinutes` higher than `runIntervalMinutes` causes overlap and duplicate alerts.
- **Deduplication (`disableStreaksLogic`) suppresses repeated result rows, so a quiet rule is not proof of quiet data.** With dedup on (`disableStreaksLogic: false`, the default), a run whose result row was already alerted on in an earlier run raises no alert. Results at 10 / 10 with the matching data present in every window (reproducible with `tools/pq_scheduled_cadence_probe.py`):
  - a grouped body returning the same row every run (`| group n=count()` with `n=1`; also a post-group `top`, `union`, `join` or lookup with an unchanged result) alerted on the first run only, then stayed silent;
  - the same row came back after a run with a different result and was still suppressed (`n=1`, then `n=2`, then `n=1`: the third run raised nothing);
  - over 70 minutes with two probe events in every window, the grouped body with dedup on alerted twice (`n=1`, then `n=2`) and then stayed silent for the next five runs, each of which returned `n=2` when its exact window was re-queried through LRQ;
  - the identical body with `disableStreaksLogic: true` alerted on all seven runs;
  - results that change every run alerted every run with dedup on: a new group key per run, a computed column such as `now()`, or an ungrouped body (each run returns different events).

  Turn dedup off for "alert every time this condition holds" (heartbeat, threshold-still-exceeded) rules, and keep it on when one alert per distinct finding is the goal.
- **Interval and lookback limits.** `runIntervalMinutes` must divide 1440 (14 is rejected: "should fill whole day without remainder"). The lookback cap depends on the interval: at most 60 at interval 1 and 360 at intervals 5 and 10; interval 15 accepted 1441, 30 accepted 2881, and 60, 120 and 1440 accepted 43200 (30 days). Some consoles also reject a lookback/interval ratio above 96 with `HTTP 400 "Validation Error"` naming neither field (lookback 1440 accepted interval 15 and rejected 10), while others accept far higher ratios. Pick the interval from the divisors of 1440, treat a ratio above 96 as a warning, and read the create response rather than assuming either limit.
- **The cadence is also the floor on any end-to-end test.** There is no run-now for a scheduled rule, so validating that one fires costs at least one interval (15 min on a daily lookback). No amount of parallelism removes it; budget for it.
- **`status`:** follow every create with an enable call and poll until `Active` (see "Activation and test timing" below). A `status: "Disabled"` create lands as `Draft`.
- **No `disableAgentMitigation` field:** that property is not part of the scheduled-rule schema. Including it returns HTTP 400 `Unknown field`. Cloud-source PQ rules do not need it.
- **No `treatAsThreat: "Malicious"`:** set `treatAsThreat: "UNDEFINED"` and `networkQuarantine: false` on scheduled rules. The API also accepts both omitted, but `s1_api_post` / `s1_api_put` refuse a scheduled rule without them. Inline (on-rule) mitigation is not supported on scheduled rules; drive mitigation from a Hyperautomation flow triggered by the alert instead.

### If creation fails with `feature not enabled` or equivalent

If `POST /web/api/v2.1/cloud-detection/rules` returns an error indicating Scheduled Detections / PowerQuery Alerts are not licensed or not turned on for the tenant, do not retry, and do not downgrade to S1QL without telling the user. The error is HTTP 400 code `4000010` "scheduled rules toggle not enabled for scope site <id>" (or "... scope account <id>"). One console can return it at site and at account scope while another accepts the identical body (created as Draft). It is a per-console setting, not a body error. **Stop and tell the user to enable the Scheduled Detections feature on the tenant before deploying.** Common surface for this in the console: *Settings → Account → Detection / SDL Add-Ons → Scheduled Detections* (exact path varies by platform version). The user needs to enable it (or have their CS/SE enable it) and then the same POST will succeed.

### If creation fails with the enabled scheduled rules limit (50 by default)

The same code `4000010` has a second form on create: HTTP 400 with the detail "Reached the limit of <N> enabled scheduled rules for this account. To raise it, contact support to request a higher limit.", where `<N>` is the account's limit. The account has reached its limit of enabled scheduled rules: 50 by default. It is a soft limit, and the SentinelOne account team can raise it for an account. Enabling an existing rule past the limit returns HTTP 400 too. It is not a body error and a retry returns the same error.

- **Count headroom before a bulk deploy.** List the account's scheduled rules with `GET /web/api/v2.1/cloud-detection/rules?isLegacy=false&queryType=scheduled&accountIds=<accountId>&limit=200` (paged) and count those whose `status` is `Active` or still activating, at account and site scope. Headroom is the account's limit (50 by default, or the higher limit the account team set) minus that count. Deploy only up to the headroom, or ask the user to request a higher limit from their SentinelOne account team before deploying the rest.
- **Test rules in batches.** Anything that creates test rules in bulk (Detection as Code test runs, rule packs, test harnesses) works in batches under the headroom: create a batch, prove each rule's alert, delete the batch and verify the deletion, then the next batch. A later batch re-sends its test events with timestamps moved to the current time, so they fall inside the rule lookback.
- **To raise the limit**, the user contacts their SentinelOne account team. Do not disable or delete existing rules to make room without the user's agreement.

If the feature cannot be enabled, or the query is one the scheduled evaluator rejects, build it as an HA watchdog instead. See "The HA watchdog (not a rule)" below.

### Updating and enabling a rule

```json
PUT /web/api/v2.1/cloud-detection/rules/{id}        # full-replacement update; all 5 data fields required, plus filter
PUT /web/api/v2.1/cloud-detection/rules/enable      # body: {"filter": {"ids": [...], "accountIds": [...]}}
PUT /web/api/v2.1/cloud-detection/rules/disable     # same shape
```

`GET /cloud-detection/rules?ids=...&accountIds=...&isLegacy=false` requires `isLegacy=false` for scheduled rules, without it the list call returns zero results even when the rules exist and the POST response gave you their IDs. `s1_api_get` adds it unless you set `isLegacy` yourself; send it explicitly from any other client.

`isLegacy` is a GET-listing query parameter ONLY. Do NOT put it in the `enable` / `disable` PUT body: `{"filter": {"ids": [...], "isLegacy": false}}` returns `400 filter: isLegacy: Unknown field`. The enable/disable filter accepts `ids` plus an optional scope (`accountIds` / `siteIds`); `ids` alone is sufficient because rule IDs are globally unique. `PUT /cloud-detection/rules/enable` with `{"filter": {"ids": [...]}}` returns `{"affected": N}`.

### Activation and test timing (mandatory)

- **Enable after create.** A new rule can be stored as `Draft` whatever `status` the POST sent. Always follow the create with `PUT /web/api/v2.1/cloud-detection/rules/enable` (`{"filter": {"ids": [...]}}`); it is harmless on a rule that is already activating. Then poll `status` (and `statusReason`) until `Active`, which can take up to an hour. Correlation rules went `Active` 45 seconds to 8 minutes after enable when measured, and their alerts reached UAM about 15 seconds after the completing event was ingested.
- **When test events must arrive.** An `events` or `correlation` rule evaluates only events that arrive after it is `Active`. A `scheduled` rule reads its lookback window on each run, so events sent earlier count if they are still inside the lookback at the first run after activation; keep the lookback long enough, or send the events again while the rule activates.

Poll the rule status before judging a test:

```http
GET /web/api/v2.1/cloud-detection/rules?ids=<id>&accountIds=<acct>&isLegacy=false
# proceed only when data[0].status == "Active"
```

Do not judge a rule "not firing", and do not strip attributes to debug binding, until `status == "Active"`. Scheduled rules also evaluate only on their `runIntervalMinutes` cadence, so allow at least one full interval after activation before judging them. The full proof method is in `sdl-solutions/references/detection-testing.md` (step 4, alert proof).

---

## Testing a rule body before deploying

1. Check it with `powerquery_lint` (and `scripts/pq_lint.py --type scheduled` where Python runs, for the scheduled-rule checks), then run it with `powerquery_run` over the last 24 hours. Confirm it parses and returns 0-N rows (not an error, not thousands).
2. Confirm the threshold (`filter count >= N`) doesn't zero out the result for a known-good example, walk `N` down until you see a row, then set `N` slightly above what a benign environment would produce.
3. Run it over 7 days for baseline volume: expected row count × 7 ≈ what a week of alerting will look like.
4. If the `group`-intermediate ever exceeds 1,000 rows in a 24-hour window, tighten the initial filter.

## Lookup table size and per-device detections (validated)

- `savelookup` / `| lookup` datatables are documented at **100,000 rows and 1.5 MB per table**; measured, `savelookup` wrote and `| lookup` read tables up to 144.6 MB in full (see `commands-reference.md`, `lookup`). Size a baseline or allowlist table with a coarse key, a volume floor, or only the top-K rows.
- A `lookup` used INSIDE a scheduled `cloud-detection` rule is additionally validated for load size (on at least one tenant a ~26,800-row lookup table was rejected with "Maximum number of rows allowed is 10000"). Treat this as a soft, tenant-configurable limit: use a coarser key (hour-of-day = 24 buckets instead of hour-of-week = 168) or a volume floor to keep the rule's lookup small, or request an increase. It is not a reason to abandon a lookup-based detection.
- Name the pipeline join expression differently from the table key: `| lookup col from t by <tableKey> = <expr>` (e.g. `by devkey = dk`), not `by devkey = devkey`, which can fail the rule parser with "Expected ')'".
- Bound per-device / high-cardinality detections by doing the baseline `lookup` + `filter exp_gib > 0` per event BEFORE the `group`, so the intermediate stays within the 1,000-row alert budget.
