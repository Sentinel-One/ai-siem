# PowerQuery `datasource` command

The `datasource` command queries SentinelOne-managed data that lives **outside** the data
lake event store: Alerts, Asset Inventory, Misconfigurations, Vulnerabilities, usage Metering,
and SDL retention entitlements. It is the only PowerQuery path to the asset/identity/vuln
inventory, and it is distinct from `| dataset 'config://datatables/<name>'` (which reads a saved
lookup table).

Source: SentinelOne Community article 000012487, plus behaviours validated on `<console>` (2026-06-13).

```text
| datasource <datasource_name>
| datasource <datasource_name> from <dataset>
```

The command is a **generator**: it starts the pipeline with `|` and supplies its own source,
so the usual "a query may not start with a bare `|` and no initial predicate" rule does not
apply here. In the Event Search UI you must select **All Data** for the `datasource` command
to be available. Results are subject to the normal memory limits, so project narrow columns
and add `| limit N`.

## datasource names

| Value | Source |
|---|---|
| `alerts` | Alerts |
| `assets` | Asset inventory |
| `misconfigurations` | Misconfigurations |
| `vulnerabilities` | Vulnerabilities |
| `metering` | Usage metering reports and tenants |
| `sdl-retention` | SDL retention entitlements |

For time-series, use the aggregated-snapshot variants instead of `compare`/`timebucket`
(see "Time series" below): `alert_aggregated_snapshots`, `vulnerability_aggregated_snapshots`,
`misconfiguration_aggregated_snapshots`.

## `from <dataset>`

Only `assets` and `metering` support multiple datasets; other datasources reject `from`.

**assets datasets:** `account`, `application-integration`, `cloud-application`, `container`,
`data-store`, `device`, `function`, `governance`, `identity`, `network`, `server`, `storage`,
`workstation`, `surface/endpoint`, `surface/cloud`, `surface/identity`, `surface/networkDiscovery`.

**metering datasets:** `tenants` (tenants you can see), `reports` (available report names),
and `<report_name>` (raw rows for one report; list names via the `reports` dataset).

## Discovering columns

Columns vary per source and per dataset. Run the command with a small `limit` to see the
available column set, then filter on those columns:

```text
| datasource misconfigurations | limit 5
| datasource misconfigurations | filter environment = 'AWS'
```

## Tenant-validated specifics (read before building asset enrichment)

These cost iteration cycles if you skip them. Validated on `<console>`, 2026-06-13.

- **Slash dataset names MUST be single-quoted.** `from 'surface/identity'` works; bare
  `from surface/identity` returns `400 invalid_argument "Expected a name"`.
- **`from identity` is sparse; `from 'surface/identity'` has the AD attributes.** The plain
  `identity` dataset returns only base inventory metadata (id, name, category, riskFactors,
  assetCriticality, s1Site*, etc.) with **no** directory attributes. To get `objectSid`,
  `principalName`, `samAccountName`, `distinguishedName`, `memberOf`, `member`, `privileged`,
  `adminCount`, `serviceAccount`, `domain`, `forest`, `objectGuid`, `whenChanged`, use
  `from 'surface/identity'`.
- **`from device` is sparse; `from 'surface/endpoint'` has the rich host schema.** Plain
  `device` is mostly "Unknown Device" rows with no hostname. `surface/endpoint` carries `name`
  (hostname), `os`, `osVersion`, `ipAddress`, `internalIps`, `agentUuid`, `agentVersion`,
  `agentLastReportedIp`, `agentLastLoggedInUser`, `domain`, `isDcServer`, `isAdConnector`,
  `lastActiveDt`, `applications`, plus cloud `sourceJson*` columns.
- **`assetCriticality` is null when unset; `riskFactors` is the string `"[]"` when empty.**
  To suppress empties (so downstream enrichment does not write an empty field), use a bare-field
  ternary: `| let rf = (riskFactors == '[]' ? null : riskFactors)`. The `null` literal is valid
  here and yields an unpopulated field.
- **AD objects without a SID exist.** Filter `objectSid = *` on `surface/identity` to keep only
  resolvable user/group objects; objects lacking a SID return null on later lookups.
- **The assets snapshot ignores the query time window.** It reflects current inventory state, so
  LRQ `startTime`/`endTime` (or the Event Search range) do not change the result.
- **`s1ManagementId` typing differs by dataset** (NUMBER in `from device`, STRING in
  `from 'surface/endpoint'`); cast with `number()` before arithmetic if you aggregate on it.

## Building enrichment lookup tables (`datasource` + `savelookup`)

Pipe a `datasource` query into `savelookup '<name>'` to materialise a reusable lookup table.
This is the supported way to turn inventory into an enrichment source that a parser
(`computeFields | lookup`), a dashboard, or an ad hoc hunt can read with
`| lookup ... from <name> by <tableCol> = <eventField>`. See `automatic-lookups.md` for the
query-time/automatic-lookup side, and `commands-reference.md` for `lookup`/`savelookup`.

A saved lookup datatable is documented at **100,000 rows and 1.5 MB** (390 KB compressed;
[savelookup KB](https://community.sentinelone.com/s/article/000010763)). Measured, `savelookup` wrote and `| lookup` read tables of 300,000 rows
and of 144.6 MB in full; above about 1.6 MB the table is stored as a large datatable. A builder
can carry a higher `| limit` than the documented bound; keep only the columns the enrichment
needs. A parser `computeFields | lookup` read a 144 MB large datatable at ingest. Tables
registered as automatic lookups have far smaller limits (see `automatic-lookups.md`). Limits in
full: `commands-reference.md`, `lookup`.

```text
// Identity enrichment table, keyed on samAccountName, empties suppressed
// (starts with | sort id | let ... before columns to bypass single-page adapter truncation)
| datasource assets from 'surface/identity'
| sort id
| let user_riskfactors = (riskFactors == '[]' ? null : riskFactors)
| filter resourceType = 'AD User'
| filter objectSid = *
| columns username=samAccountName, user_principal=principalName, user_sid=objectSid,
          user_domain=domain, user_dn=distinguishedName, user_groups=memberOf,
          user_privileged=privileged, user_criticality=assetCriticality, user_riskfactors
| limit 1000
| savelookup 'assetIdentityLookup'

// Endpoint enrichment table, keyed on hostname
| datasource assets from 'surface/endpoint'
| sort id
| let device_riskfactors = (riskFactors == '[]' ? null : riskFactors)
| filter name = *
| filter agentUuid = *
| columns hostname=name, device_os=os, device_ip=agentLastReportedIp,
          device_agentuuid=agentUuid, device_lastuser=agentLastLoggedInUser,
          device_site=s1SiteName, device_criticality=assetCriticality, device_riskfactors
| limit 2000
| savelookup 'assetEndpointLookup'
```

Reading a saved table back with `| lookup` confirmed the round trip (e.g. hostname `ABRAX`
returned `device_os` "Windows 11 Pro", `device_criticality` "high"; `adm.webb` returned SID
`S-1-5-21-1068759508-3553314729-511895651-1136`, group `Domain Admins`).

> Note: a saved lookup table read via `| dataset 'config://datatables/<name>'` (leading pipe required) worked for
> savelookup-created tables in testing, but `dataset` returned 0 rows for a freshly written raw
> CSV. Prefer `| lookup` to enrich. See `automatic-lookups.md`.

## Time series

Do not use `compare timeshift(queryspan())` or `timebucket(...)` on a raw `datasource` query.
Use the aggregated-snapshot datasources, which carry a `snapshotDate`:

```text
| datasource alert_aggregated_snapshots
| group count=sum(findingCount) by severity, timestamp=snapshotDate
| transpose severity
```

**Daily and weekly alert snapshots (platform S-26.3.4).** `alert_aggregated_snapshots` now keeps
daily rows for the last 30 days and weekly rows for up to 1 year, told apart by `timeRangeType`
(`DAILY` / `WEEKLY`). A weekly row covers `snapshotDate` to `snapshotDateTo`.

- **An unfiltered query returns only the daily rows.** Measured 2026-10-05: `group ... by
  timeRangeType` with no filter returned 970 `DAILY` rows; the same source held 31 `WEEKLY` rows
  that appeared only with an explicit `filter timeRangeType='WEEKLY'` (or `in ('DAILY','WEEKLY')`).
  Filter explicitly whenever you need more than 30 days, and never sum daily and weekly rows
  together (they overlap).
- Fields per row: `snapshotDate`, `snapshotDateTo`, `timeRangeType`, `accountId`, `siteId`,
  `groupId`, `alertType`, `severity`, `status`, `resolutionSloStatus`, `resolutionSumSec`,
  `findingCount`, plus the S-26.3.4 additions `analystVerdict`, `mitigationResult`,
  `confidenceLevel`, `analyticsCategory`, `detectionProduct`, `classification`, `analyticsName`.

One-year weekly trend by severity:

```text
| datasource alert_aggregated_snapshots
| filter timeRangeType = 'WEEKLY'
| group count=sum(findingCount) by severity, timestamp=snapshotDate
| transpose severity
```

## Usage Metering specifics

The `metering` datasource exposes Usage Metering reports for cost, usage, and (for MSSPs) chargeback analytics. It behaves like the other datasources but has its own access rules. Source: SentinelOne Community article 000010750, supported from S-24.2.6.

- **Permission:** `Metering Reports - View` is required. C-Level and Admin roles have it by default; it can be added to custom roles. Without it the call returns no data.
- **Rate limit:** metering datasource calls (`tenants` / `reports` / `report_name`) are capped at **50 requests/second with a 100-request burst**, separate from normal PQ CPU budgets.
- **Datasets:** `tenants` (tenants you can see), `reports` (available report names with metadata), and `<report_name>` for the raw rows of one report (e.g. `server_endpoints`). Always list report names via `from 'reports'` first; the set is tenant- and permission-dependent.
- **Drilldown filter:** append normal PQ after the generator to post-process the rows the metering backend returns, exactly as the UI drilldowns do:

```text
| datasource 'metering' from 'server_endpoints'
| filter endpoint_bundle in ('Core', 'Complete')
```

- **Common response columns** (per `report_name` row): `calculation_time`, `date`, `timestamp`, `Console_id`, `Console_hostname`, `Account_scope_id/name`, `Site_scope_id/name`, `tenant_scope_id/level/name`, `tenant_id`, `tenant_name`, the `organization_level_{0,1,2}_{id,name,type,salesforce_id,scope_id,scope_level}` hierarchy, `environment`, `cloud_region`, `cloud_provider`, plus report-specific fields (e.g. `endpoint_bundle` on `server_endpoints`).

## Example queries

```text
// Total alerts in the current inventory snapshot. (`compare timeshift(...)`
// is not valid on a raw datasource query; for a time series use
// `alert_aggregated_snapshots`, see "Time series" above.)
| datasource alerts | group count=count()

// Assets with the most high/critical alerts
| datasource alerts
| filter severity in ('CRITICAL', 'HIGH')
| group count=count() by assetName
| sort -count | limit 100

// Active endpoints missing a protection surface
| datasource assets
| filter assetStatus = 'Active'
| group count=count() by missingCoverage
| sort -count

// Vulnerability count by severity
| datasource vulnerabilities
| filter product = 'Singularity Vulnerability Management'
| group count=count() by severity
| sort -count

// Available metering reports
| datasource 'metering' from 'reports'
| columns report_name, product_category, product_name, unit, description

// Raw usage rows for one report, filtered (drilldown)
| datasource 'metering' from 'server_endpoints'
| filter endpoint_bundle in ('Core', 'Complete')
```

## Gotchas (quick list)

- Avoid `| top` on `| datasource assets` (much slower: 64 s vs 3.7 s measured on about 20,000 assets); use `| group n=count() by <field> | sort -n, +<field> | limit 20` instead.
- Single-quote any dataset name containing a slash: `from 'surface/identity'`.
- On `| datasource assets`, put predicates after the pipe with `| filter`. `where (<predicate>)` returns
  at most 20 rows whatever the predicate, with no error (measured: Active 20 vs 249 with `| filter`;
  Missing EPP 5 vs 20).
- A list query (one row per asset, no `group`) must start with `| sort id | let …` before `columns`.
  With no `let` before `columns`, the adapter runs `columns`, `sort` and `limit` itself and returns
  one page: 55 of 610 devices on one console, a different size on each run. Without a unique sort
  first, its paging skips assets that share a name: 665 of 675 on another console. With both, the
  list matched Asset Inventory GraphQL asset by asset on nine consoles. Grouped queries aggregate on
  the server and are not affected.
- On Network Discovery assets, `internalIps` is the device's own address (a JSON array as a string,
  such as `["192.168.1.25"]`), and `subnets` is the networks it was found on. `ipAddress` is the public
  address the site's traffic leaves from, usually the same for every device behind one gateway.
  Never show `ipAddress` as the device's IP.
- `from 'surface/networkDiscovery'` includes Inactive devices. Add `| filter assetStatus = 'Active'` to
  match the console Network Discovery page and the GraphQL `surface: NETWORK_DISCOVERY` view.
- At very large inventories, filters on `missingCoverage` are slow (about 3 minutes per query at
  about 95,000 Network Discovery assets, against about 2 s for an `assetStatus` count). Use the
  `asset_inventory_*` tools for counts there.
- `from identity` / `from device` are sparse; use `from 'surface/identity'` / `from 'surface/endpoint'` for full attributes.
- Only `assets` and `metering` accept `from`; other datasources reject it.
- `riskFactors` empty is the string `"[]"`, not null. Suppress with `(field == '[]' ? null : field)`.
- The assets snapshot ignores the time range.
- No `compare`/`timebucket` on raw datasource queries; use the `*_aggregated_snapshots` variants.
- Subject to memory limits: project narrow columns and add `| limit N`.
- **Inventories carry the site in their own column, not `site.id`.** `vulnerabilities` and `misconfigurations` use `siteId`: `| filter siteId='<siteId>'` matched the `S1-Scope` site count exactly (481 = 481, 662 = 662; live 2026-10-09). `alerts` has no site column at all; use UAM with a SITE scope. `assets` exposes `s1OnboardedSiteId` and `s1ScopeId`, not yet validated against a site count.
- `metering` needs the `Metering Reports - View` permission and is rate-limited to 50 rps / 100 burst; list report names via `from 'reports'` before querying `from '<report_name>'`.
