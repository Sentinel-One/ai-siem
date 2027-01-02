# STAR / Custom Detection rule types

There are five ways to build a detection. Four are Custom Detection (STAR) rule types, created at
the same endpoint, `POST /web/api/v2.1/cloud-detection/rules`, with `queryLang: "2.0"`, and listed
with `isLegacy=false` (without that param the list holds legacy rules only, with no scheduled or
correlation rules). They differ in where the detection logic lives and what language it uses.

The fifth, the **HA watchdog**, is not a rule. It is a Hyperautomation workflow that runs the query
itself and raises the alert itself, and it exists for the PowerQuery a scheduled rule will not
accept. It is a fully supported option: the UEBA SILENT and DORMANT detections and
ingest-health monitoring all ship as watchdogs.

Everything here is validated on a live tenant. The
authoring reference with full request bodies and error fixes is in the PowerQuery skill:
[`powerquery/references/detection-rules.md`](../skills/powerquery/references/detection-rules.md).
For making the alert bind a real Target Asset, see
[detection-asset-binding.md](./detection-asset-binding.md).

## Asset auto-mapping requires the asset in the raw log

A STAR alert can only show a real Target Asset if the **event the rule matched already carries the
asset's identity**. SentinelOne EDR (native) events carry the agent identity, so single-event and
correlation rules over `dataSource.name='SentinelOne'` bind automatically. **Third-party and custom
SDL sources (firewall, DNS, proxy, cloud, SaaS) do NOT carry the console asset id in their raw logs**,
so a rule over those sources alerts with Target Asset "Unknown Device" unless the asset identity was
enriched into the event first.

This is why the **asset enrichment solution is a prerequisite for asset-mapped STAR alerts on
third-party sources**. Enrichment stamps the device/identity context into the parsed event, supplying
the fields the binding reconciler needs:

- For **single-event** and **correlation** rules: the parser must write `device.uid` (the numeric console agent id, or the unified asset id) plus an endpoint `class_uid` into the event, so the reconciler resolves the asset automatically.
- For **scheduled** rules: project the enriched identity columns (`device_host`, `device_agentid`, `device_agentuuid`, `src_ip`) and map them with `entityMappings`.

Deploy asset enrichment first, then the detection. See the asset enrichment solution
([`plugins/s1-secops-skills/docs/solutions/asset-enrichment.md`](./solutions/asset-enrichment.md)) and the full tested binding
matrix in [detection-asset-binding.md](./detection-asset-binding.md).

## At a glance

| Type | `queryType` | Body lives in | Body language | Fires | Asset binding | Mitigation | Best for |
|---|---|---|---|---|---|---|---|
| STAR single-event | `events` | `data.s1ql` | boolean S1QL, no pipes | per matching event, streaming at ingest | automatic from the matched event | inline Active Response (`treatAsThreat`/`networkQuarantine`) or HA flow | deterministic single-event signatures |
| STAR multi-event (correlation) | `correlation` | `data.correlationParams` | boolean S1QL per sub-query, no pipes | when sub-query thresholds are met in a time window, grouped by an entity | automatic; `entityMappings` optional | inline Active Response (`treatAsThreat`/`networkQuarantine`, needs a process entity) or HA flow | thresholds (N of X) and A-then-B sequences |
| Scheduled (PowerQuery) | `scheduled` | `data.scheduledParams.query` | PowerQuery, pipes allowed | on a schedule over a lookback window | set `entityMappings` on projected columns | via HA flow off the alert (`treatAsThreat` = `UNDEFINED`, no inline Active Response) | aggregation, baselines, lookup/anti-join exclusions |
| First Seen (UEBA) | `uebafirstseen` | `data.s1ql` plus `data.uebaParams` | boolean filter, no pipes; tracked fields in `entitiesAndFields` | streaming, the first time a combination of tracked values appears after the baseline window | automatic from the matched event | none inline (`networkQuarantine` is refused); HA flow off the alert | "first time / never seen before" detections |
| HA watchdog | not a rule | a Hyperautomation workflow | full PowerQuery via the LRQ API, no evaluator restrictions | on the workflow's own `scheduled_trigger` | you compose the alert, so any field can carry the asset | any HTTP call the flow can make | a query the scheduled evaluator rejects, or an alert body built from the result |

**Mitigation is possible for every rule type.** Single-event and correlation rules support inline Active Response on the rule itself (`treatAsThreat` = `Suspicious`/`Malicious`, `networkQuarantine`). Scheduled and First Seen rules have none inline: scheduled rules require `treatAsThreat` = `UNDEFINED`, so they have no inline Active Response, but their alerts, like any alert from any rule type, can trigger a Hyperautomation flow that performs the mitigation (isolate endpoint, block IOC, disable account, and so on). `treatAsThreat` = `UNDEFINED` does not mean mitigation is impossible, only that the rule does not act inline.

Decision guide:

- One event you can describe with a boolean filter, use **single-event**.
- "N occurrences" or "A then B" across several events correlated by a user/host/IP, use **correlation**.
- "This value combination has never been seen before" for an entity (a new process on a host, a new destination for a host), use **First Seen**.
- Anything needing `group`, `estimate_distinct`, `sum`, a `lookup`/anti-join, or any pipe, use **scheduled**.
- The scheduled evaluator rejects the query, or the alert title and description must be built from the result, use an **HA watchdog**.

The scheduled evaluator runs on a pre-aggregated layer. It rejects `datasource` and `dataset` as the
source and `savelookup` anywhere, and before the first `| group` it also rejects `now()`,
`querystart` / `queryend` / `queryspan`, CIDR or wildcard `lookup` and `lookup` over a table above
10,000 rows. `timebucket` must be at least 30 seconds. It
also caps intermediate results near 1,000 rows. A watchdog runs the same query as an ordinary LRQ and
has none of those limits. Template: `sdl-solutions/assets/ha_watchdog.workflow.template.json`.
Full comparison: [`powerquery/references/detection-rules.md`](../skills/powerquery/references/detection-rules.md).

## 1. STAR single-event (`queryType: "events"`)

The body is one boolean S1QL expression with NO pipes, placed in `data.s1ql`. Operators match a
PowerQuery initial filter (`=`, `in`, `in:anycase`, `contains`, `matches`, `AND`/`OR`/`NOT`). The
rule fires on each matching event as it is ingested, and the Target Asset binds automatically from
that event. Mitigation (Active Response) is available.

```json
{
  "data": {
    "name": "Encoded PowerShell by User",
    "description": "powershell with -EncodedCommand. MITRE T1059.001 / T1027.",
    "queryType": "events",
    "queryLang": "2.0",
    "severity": "High",
    "status": "Active",
    "expirationMode": "Permanent",
    "treatAsThreat": "UNDEFINED",
    "networkQuarantine": false,
    "s1ql": "dataSource.name = 'SentinelOne' AND event.type = 'Process Creation' AND src.process.name in ('powershell.exe','pwsh.exe') AND src.process.cmdline matches '(?i)\\\\s-(e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\\\\b'"
  },
  "filter": {"accountIds": ["<accountId>"]}
}
```

There is no `lookup` in a single-event body (no pipes). To exclude known-good accounts or hosts,
hardcode an inline negative list: `AND NOT (src.process.user in:anycase ('domain\\user1','domain\\user2'))`.

## 2. STAR multi-event / correlation (`queryType: "correlation"`)

`s1ql` stays empty; the logic lives in `data.correlationParams`:

- `entity`: the key events are correlated by. Built-in API values `user`, `ip`, `process`, `storyline` and `none` are tenant-confirmed; `custom` keys on field paths you choose (below).
- `matchInOrder`: `false` = sub-queries can match in any order; `true` = ordered sequence (sub-query 1, then 2, and so on).
- `timeWindow.windowMinutes`: the correlation window, one of `10`, `30`, `60`, `240`, `480`, `720`. Use 60 unless the threat's tempo says otherwise, and always send it (a rule created without it stores 480).
- `subQueries[]`: 1 to 10 entries, each `{ "matchesRequired": N, "subQuery": "<boolean S1QL, no pipes>" }`, at most 8,192 characters per sub-query. One sub-query with `matchesRequired: N` (N of 2 or more) is a threshold detection (N of the same event by entity within the window). Multiple sub-queries form a multi-stage or sequence detection.

**Custom correlation entities** (`entity: "custom"`; Entity type **Custom** in the console) take
`entitiesAndFields`, a list of groups: fields inside a group are OR'd (aliases for one identity),
groups are AND'd (a compound key). Example: `[["agent.uuid"], ["src.process.uid"]]` is a process on
an endpoint; `[["src.process.parent.storyline.id", "tgt.process.storyline.id"]]` is one storyline
under either name. Across data sources that name the same identity differently, put each source's
field in one group, for example `[["actor.user.name", "user.name"]]` with one sub-query per source
(validated with the alert as proof). In a Detection as Code rule file the same block is
`correlationParams: { entity: Custom, entitiesAndFields: [[...]] }`. The rules that bite:

- `matchInOrder: true` fires only when stage 1 is timestamped before stage 2 and does not
  arrive after it (events in one batch count as arriving together). Sources reach the Data Lake with different delays, so use `matchInOrder: false` for
  cross-source rules and let the time window bound the pair.

- Field names must match `^[a-zA-Z][a-zA-Z0-9_]*(\[[0-9]+\])?(\.[a-zA-Z][a-zA-Z0-9_]*(\[[0-9]+\])?)*$`;
  `account.id`, `account.name`, `accountid`, `filterpurpose`, `ruleid`, `rule.id`, `filterid` (and
  `oempurpose`) are reserved. Per-event ids, timestamps, free text, counters and high-entropy values
  make useless keys.
- A multi-valued field or an OR alias holding different values fans one event out into several
  entities and several alerts; cool-off does not merge them. A rule tracking more than 2,000,000
  entities is deactivated.
- Inline Active Response needs `agent.uuid` alone in its own group (Network Quarantine), plus
  `src.process.storyline.id` or `src.process.uid` alone in another (Treat as Threat), and the RBAC
  permissions `Endpoints: Disconnect from network` / `Endpoint Threats: Mark suspicious` /
  `Mark threat` (HTTP 403 on save without them).

Built-in entity field sets, the full rejection table and troubleshooting:
[`powerquery/references/detection-rules.md`](../skills/powerquery/references/detection-rules.md), "Custom correlation key".

```json
{
  "data": {
    "name": "Encoded PowerShell burst by user",
    "description": ">=2 encoded PowerShell executions by one user in 60 min. MITRE T1059.001.",
    "queryType": "correlation",
    "queryLang": "2.0",
    "severity": "High",
    "status": "Active",
    "expirationMode": "Permanent",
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

A single-subQuery correlation (`entity:"user"`, `matchInOrder:false`, `windowMinutes:60`,
`matchesRequired:2`) is accepted and created as Draft. Two sub-queries with `matchesRequired:500`
each over a 60-minute window are also valid.

## 3. Scheduled (`queryType: "scheduled"`)

A PowerQuery body (pipes allowed) in `data.scheduledParams.query`, evaluated on a schedule. It is the
only type bound by the PowerQuery alert limits (1,000 rows / 1 MB intermediate, no `nolimit`). It does
NOT auto-bind the asset, set `entityMappings` on the projected columns. It has no inline Active Response (`treatAsThreat` must be `UNDEFINED`), but its alerts can drive mitigation via a Hyperautomation flow.

```json
{
  "data": {
    "name": "Akamai DNS - DGA / NXDOMAIN fan-out",
    "description": "High NXDOMAIN cardinality per client. MITRE T1568.002.",
    "queryType": "scheduled",
    "queryLang": "2.0",
    "severity": "Medium",
    "status": "Active",
    "expirationMode": "Permanent",
    "treatAsThreat": "UNDEFINED",
    "networkQuarantine": false,
    "entityMappings": [{"columnName": "device_host"}, {"columnName": "src_ip"}],
    "scheduledParams": {
      "query": "dataSource.name='Akamai DNS' rcode='NXDOMAIN' | group nxdomains=count(), distinct_domains=estimate_distinct(query.hostname) by src_ip, device_host | filter distinct_domains >= 25 | columns nxdomains, distinct_domains, src_ip, device_host | sort -distinct_domains",
      "runIntervalMinutes": 60,
      "lookbackWindowMinutes": 60,
      "threshold": {"value": 0, "operator": "Greater"}
    }
  },
  "filter": {"accountIds": ["<accountId>"]}
}
```

## 4. First Seen (`queryType: "uebafirstseen"`)

A boolean filter in `data.s1ql` plus `data.uebaParams`: `entitiesAndFields` lists the tracked
fields (OR inside a group, AND across groups) and `windowMinutes` sets the baseline lookback, 1440
to 43200 minutes. Values seen in the lookback form the baseline; a new combination alerts once and
does not alert again on repeats. The platform keeps the state, so there is no lookup table to
refresh, and the alert binds to the endpoint.

```json
{
  "data": {
    "name": "First seen: process per endpoint",
    "queryType": "uebafirstseen",
    "queryLang": "2.0",
    "severity": "Low",
    "status": "Draft",
    "expirationMode": "Permanent",
    "s1ql": "event.type = 'Process Creation' AND endpoint.os = 'linux'",
    "uebaParams": {
      "entitiesAndFields": [["endpoint.name"], ["tgt.process.name"]],
      "windowMinutes": 10080
    }
  },
  "filter": {"siteIds": ["<siteId>"]}
}
```

Limits: no pipes, one tracked field per group and at most 5 in total, no inline Active Response, and
at most 10 active custom First Seen rules per scope. A command line can be used in the filter but not
as a tracked field. Changing the query or an attached exclusion resets the baseline, so expect a burst
of alerts afterwards. A rule whose tracked field is missing from the events goes Active and never
alerts, so check that the field is populated first.

Detection Exclusions can be attached to First Seen rules. Detection as Code and entity mapping do not
apply to them: when a detection needs either, build it as a baseline lookup plus a scheduled rule
(the UEBA solution's NEW-BEHAVIOR). The validation table is in the `mgmt-console-api` skill's
`references/detection-rules.md`.

## S1QL backslash escaping in `events` / `correlation` bodies

Every backslash in the rule text is doubled, as in PowerQuery. In an `events` body or a correlation
sub-query a single `\` escapes the next character: `'corp\jdoe'` is the string `corpjdoe` and
`'\s-nop'` is the regex `s-nop`, so neither matches what it appears to. Write `in:anycase
('corp\\jdoe')` and `matches '(?i)\\s-nop'`; a literal backslash in a regex takes four (`matches
'(?i)\\\\appdata\\\\'`). A single trailing backslash fails the create with HTTP 400: `contains
'\appdata\'` returns "Start quote with no matching end quote" and the regex `'(?i)\\appdata\\'`
returns "Unescaped trailing backslash". Real-time alerts and PowerQuery agree case for case: the
doubled forms alert on values that hold one backslash, and the single forms alert only on the
escaped value (`corpjdoe`, `xs-nop`). The JSON POST body doubles every backslash again (`\\\\s` on
the wire for `\\s`). The console shows the rule text, so the doubled form is also what to type
there.

## Deploy, enable, verify (all types)

1. `POST /web/api/v2.1/cloud-detection/rules` with the body. Scope via `filter.accountIds` (or `siteIds`); tenant scope requires tenant-level permissions.
2. New rules may land `Draft`/`Disabled`. Enable with `PUT /web/api/v2.1/cloud-detection/rules/enable`, body `{"filter": {"ids": ["<id>"]}}`.
3. A rule reports `Activating` then becomes `Active` within about an hour; events/correlation rules then evaluate streaming, scheduled rules on their interval. Confirm with `GET /web/api/v2.1/cloud-detection/rules?ids=<id>&isLegacy=false` until `status == "Active"`.
