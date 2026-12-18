# Seeding

`scripts/dl_seed.py spec.json --tag TAG [--assets assets.json] [--agents agents.json] [--account ID] [--site ID] [--asset-offset N] [--allow-token T] [--allow-unknown]`
turns the spec's `test` block into proof events. It is offline: it reads JSON
and writes JSON, and deploys nothing. A proof run uses one seed command for the
first seed and every resend (the plan's `seedCommand`).

## Event time

Every event carries `time`, in epoch seconds: the run's base time plus the
event's `_offsetSeconds` (a baseline event sits an hour before the live ones).
HEC `/event` places an event by `time` and ignores `timestamp` in every form
(measured 2026-12-09, `platform-facts.md`), so `time` is what makes an offset
take effect. A negative that depends on time separation (a sequence outside the
window, a second step too late) only stays negative when its offsets land. The
`timestamp` field is still written and is harmless.

## Real endpoints per case

- Pass `--assets FILE` with an endpoint table. Two shapes are accepted: the
  datatable shape `{"columnNames": [...], "rows": [[...]]}`, or a list of
  objects.
- Each row needs `device_agentid`, `device_host`, `device_assetid`,
  `device_agentuuid` and `device_ip`. `device_lastuser` and `device_serial`
  are optional. Rows missing a required value are skipped, and a host listed
  twice counts once.
- Every case gets its own endpoint, positives first, in case order. A
  different endpoint per case makes the bound asset name the case that fired.
- When the table has fewer distinct endpoints than the spec has cases, the
  seed fails (`ok` false) and says so. Endpoints are never shared between
  cases.
- Case labels must be unique, because `caseAssets` is keyed by case.
- Choose endpoints with internal IPs. An endpoint whose `device_ip` is not in
  a private or documentation range fails the seed, and the guard also fails
  on any public IP that lands in an event. Endpoint values go through the same
  guard as everything else, so a user value with a real email domain fails it
  too.
- Without `--assets`, each case gets a synthetic principal, host and
  documentation-range IP.
- `--agents FILE` takes the account's agents (`GET /web/api/v2.1/agents`, the
  response or its `data` list). Endpoint rows whose agent is not in it are
  skipped, and `assetSelection.skippedNotInAgents` says how many: the endpoint
  table can name agents from other accounts. With `--account ID` too, only
  agents whose `accountId` is the run's account count, so a list fetched with a
  multi-account token still filters (`assetSelection.skippedOtherAccount`).
  Without `--agents`, `assetSelection.warning` says the rows were not checked
  against the account.
- `--site ID` is for a site-scoped proof rule. It stamps `site.id` on every
  event, baseline and parser route included, because a site-scoped events rule
  alerts only on events that carry it (measured 2026-12-09; `site.name` is not
  needed). With `--agents`, endpoint rows whose agent is in another site are
  skipped too (`assetSelection.skippedOtherSite`). The seed output carries
  `site`, and preflight with `--site ID` blocks a seed whose `site` differs.
- `--asset-offset N` rotates the endpoint list by N before cases take
  endpoints. Space parallel runs on one account by their case counts: a
  4-case run at 0, a 6-case run at 4, the next at 10, so no two runs bind the
  same endpoint. Repeat the same offset on every resend of a run.
- `assetSelection` reports `tableSize` (distinct endpoints in the table),
  `eligible` (left after the account, site and agent filters) and `cases`.
  Parallel runs need `eligible` to be at least the sum of their cases; when it
  is not, run fewer at once or drop cases.

## Placeholders

| Placeholder | With `--assets` | Without |
|---|---|---|
| `{host}` | the endpoint's `device_host` | `dl-<tag>-<case>-host` |
| `{ip}` | the endpoint's `device_ip` | a documentation-range IP |
| `{agent_id}` | `device_agentid` (console agent id) | fails: needs `--assets` |
| `{agent_uuid}` | `device_agentuuid` | fails: needs `--assets` |
| `{asset_id}` | `device_assetid` (unified asset id) | fails: needs `--assets` |
| `{user}` | `device_lastuser`, or `dl-<tag>-<case>-user` | fails: needs `--assets` |
| `{serial}` | `device_serial`; fails when the endpoint has none | fails: needs `--assets` |
| `{principal}` | `dl-<tag>-<case>@example.com` | the same |
| `{tag}` | the run tag | the same |
| `{case_id}` | a random id per case | the same |

With `--assets`, an event field `endpoint.name` is set to the endpoint's host,
and `agent.uuid` (when the template has it) to the endpoint's agent uuid.

## Per-case ids

`{case_id}` is a random 32-character hex id made once per case. Every event of
a case carries the same value; no two cases, and no two runs, share one. Use
it in a field the rule groups or joins on, such as a session or request id,
so each case forms exactly one group.

## Device binding per rule type

- **Events, correlation and First Seen.** With `--assets`, every live and
  baseline event that does not set `device.uid` itself gets `device.uid` (the
  endpoint's agent id) and `class_uid` 1007, unless the template sets its own
  `class_uid`. This is what binds the alert to the real endpoint. Set
  `test.bindDevice: false` to skip it.
- **Scheduled.** No device fields are added. A scheduled rule binds through
  its `entityMappings` (see `entity-context.md`), not through event fields.
- Events on the parser route get no `device.uid` from the seed: the parser
  sets it.

The seed output records the binding for the scorer's E1 check:

- `caseAssets`: `{"<case>": {"name", "agentId", "assetId", "agentUuid", "principal"}}`.
- `expect.caseIds`: `{"<case>": [principal, host, IP, ...]}`, the identifiers
  the score uses to tie each alert to its case (A3, E1).
- `expectDevice`: true when `--assets` was given and either the spec's first
  entity has kind `host` or device binding applied.
- `expect.positivePrincipals` and `expect.negativePrincipals` also list each
  case's agent id and host name.

Copy all three into the evidence.

## The offline predicate check

Before anything is sent, the seed evaluates the rule's initial filter on every
case, as the cases say it should (`_expectMatch` on an event overrides its
case). The evaluator reads `=`, `==`, `!=`, `<`, `>`, `= *`, `contains`, `in`,
`starts_with`, `ends_with` and `matches` (a regex), each with `:anycase` or
`:matchcase`, plus `and`, `or`, `not` and `!`. A string literal is read as the
platform reads it: a doubled backslash is one backslash, and a single
backslash before any other character than a backslash or a quote is dropped
(`\s` becomes `s`). POSIX bracket classes (`[[:space:]]`, `[[:digit:]]`) in a
`matches` pattern are translated; an unknown class name is unknown.

A check the evaluator cannot decide (a group key no event carries, an
operator it does not model) is unknown, and unknown checks fail the seed.
`--allow-unknown` accepts them: use it only after reading each unknown check
and confirming the design accounts for it, record why in the packet, and pass
it on every resend (`dl_prove_plan.py plan --allow-unknown` puts it in
`seedCommand`). It never overrides a failed check.

## The seed guard

The guard fails the seed on a real-looking value in any event: a public IP, an
email or a domain outside the reserved example domains. A dotted token counts
as a domain only when its last label is a two-letter country code or a known
generic TLD, and is not a CamelCase identifier. So `stage2.bin`,
`payload.dmp`, `System.Net.WebClient` and event types such as
`user.authentication.sso` or `system.push.send_factor_verify_push` pass, and
`dl-c2.badhost.io` fails. A value the guard flags wrongly can be allowed with
`--allow-token VALUE` (exact match, repeatable). The seed output lists every
allowed token under `guardOverrides`, so the override is on the record.

## The group-key check

A positive case only fires when all its events fall into one group. The
`K_group_keys` checks (query label `group keys`) test this offline for every
positive case:

- **Scheduled.** The keys are the fields of the first `| group ... by` stage
  that every later group stage keeps. Aliases (`h = endpoint.name`) are
  resolved to the source field, and expression keys such as `timebucket()`
  are skipped. A key a later stage drops, such as the account in a spray, may
  vary.
- **Correlation.** The keys are the groups in
  `correlation.entitiesAndFields`. Within a group, any alias may carry the
  value.
- Every live event of the case (events marked `_expectMatch: false` aside)
  must carry the same non-empty value for each key. Differing or missing
  values fail the check and name the case and field. A key no event of the
  case carries is unknown, which fails the seed unless `--allow-unknown` is
  given.

## The enrichment parser route

Some sources reach the platform through a parser rather than as EDR events.
To seed them realistically, mark the template event `"_route": "parser"`.

- The seed builds `enrichParser` (`path`, `name`, `content`) from
  `assets/enrich-parser.hjson`. The parser flattens the JSON, looks the
  endpoint up by IP in the endpoint table, and sets `device.uid` and
  `class_uid` 1007.
- `test.enrichment` overrides the defaults: `lookupTable`
  (`assetEndpointByIp`), `ipField` (`ipAddress`) and `dataSourceName` (the
  spec's `test.dataSource`, so rule filters on `dataSource.name` still match).
- With `--assets`, the seed sets the event's `ipField` to the case endpoint's
  IP, so the lookup resolves that endpoint.
- Routed events are left out of `logContent` and `batches`. Each phase, and
  the baseline, carries them in `parserContent` instead: one JSON object per
  line, with `dtest_run` and `dl_case` kept so the run can be counted. They
  carry no `timestamp` or `time`: their event time is the ingest time.
- Send `parserContent` with `hec_ingest` on the raw endpoint, with the parser
  set to `enrichParser.name`.
- The parser is deployed before ingest and deleted in the run's cleanup,
  together with the proof rule, even after a failure.
