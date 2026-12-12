# XSPM Findings GraphQL: vulnerabilities and misconfigurations

Reference for the GraphQL operations behind the console's Exposure Management findings: vulnerability
findings per asset (CVE, KEV membership, exploited in the wild, EPSS, exploit maturity, risk score,
affected software and fix version) and misconfiguration findings. Every request on this page was run
read-only against live tenants as written.

Use it for:

- "which of our assets carry a CISA KEV CVE" and other exploitability-first questions
- every asset affected by one CVE, or by one vulnerable product
- feeding threat-led hunts (the `threat-hunter` skill builds its CVE requests from this page)

## Endpoints, auth and tools

```text
POST https://<console>/web/api/v2.1/xspm/findings/vulnerabilities/graphql
POST https://<console>/web/api/v2.1/xspm/findings/misconfigurations/graphql
Authorization: ApiToken <token>
Content-Type: application/json
{"query": "<graphql document>", "variables": {...}}
```

In an MCP client use `s1_api_post` with that path and body. A document holding only `query`
operations is a read, so it runs in read-only mode. For pages you will process with a script, pass
`outputFile`: the page is written to disk and the tool returns `totalCount`, the edge count and
`pageInfo`, which is all you need to request the next page.

GraphQL answers HTTP 200 even when the operation failed. `s1_api_post` turns `errors` with no usable
data into a tool error; when `errors` arrive alongside data, read them before trusting the data.

## Vulnerabilities

### Query document

```graphql
query Vulns($filters: [FilterInput!], $first: Int!, $after: String, $sorts: [SortInput!]) {
  vulnerabilities(filters: $filters, first: $first, after: $after, sorts: $sorts) {
    totalCount
    edges { node {
      id name severity status detectedAt lastSeenAt product vendor
      asset { id name type category subcategory }
      cve { id publishedDate epssScore exploitedInTheWild exploitMaturity riskScore nvdBaseScore }
      software { name version fixVersion vendor type }
    } }
    pageInfo { hasNextPage endCursor }
  }
}
```

`kevAvailable` and `epssPercentile` are **not** fields on the `cve` node: asking for either fails
validation. KEV membership is a filter (`cveKevAvailable`), so run a separate request for KEV findings
and treat every node it returns as KEV-listed.

### Filters

`filters` is a list of `FilterInput`; all must match. Each has a flat camelCase `fieldId` (never a
dotted path) and exactly one typed filter. `isNegated: true` inverts it. An unknown field id, or a
filter type the field does not take, fails with `Filter type not supported by given field.` (the
tool reports it as an error), so a request that returns data used valid field ids.

| Filter type | Shape | Field ids |
|---|---|---|
| `stringIn` | `{"values": ["A", "B"]}` (exact, case-sensitive) | `severity`, `status`, `assetCriticality`, `assetType`, `cveExploitMaturity`, `vendor`, `product`, `analystVerdict` |
| `match` | `{"values": ["x"], "operator": "contains"}` (case-insensitive; also `exactMatch`, `startsWith`, `endsWith`) | `cveId`, `name`, `assetName`, `softwareName` |
| `booleanEqual` | `{"value": true}` | `cveKevAvailable`, `cveExploitedInTheWild`, `softwareFixVersionAvailable` |
| `dateTimeRange` | `{"start": <epoch ms>, "end": <epoch ms>}` (either end may be left out) | `detectedAt` |
| score band, as `stringIn` | `cveRiskScore`: `0.0-4.0`, `4.0-7.0`, `7.0-9.0`, `9.0-10.0`; `cveEpssScore`: `0.0-0.35`, `0.35-0.5`, `0.5-0.75`, `0.75-1.0` | `cveRiskScore`, `cveEpssScore` |

Values seen on live tenants:

- `status`: `NEW`, `IN_PROGRESS`, `RISK_ACKED`, `RESOLVED`, `SUPPRESSED`. For open findings negate the
  closed ones rather than listing the open ones, so `RISK_ACKED` (accepted, still exploitable) stays
  in: `{"fieldId": "status", "stringIn": {"values": ["RESOLVED", "SUPPRESSED"]}, "isNegated": true}`.
- `cveExploitMaturity`: `HIGH`, `FUNCTIONAL`, `PROOF_OF_CONCEPT`, `UNPROVEN`, or empty.
- `severity`: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`.

The CVE intelligence fields (`cveKevAvailable`, `cveExploitedInTheWild`, `cveEpssScore`,
`cveExploitMaturity`, `cveRiskScore`) can be empty on a scope, and a filter on an empty field matches
nothing. Before reading "no KEV findings" as a result, check that the unfiltered open `totalCount` is
non-zero and that some findings carry a `cve.epssScore`.

### Sorting and paging

`sorts: [{"by": "cveRiskScore", "order": "DESC"}]` sorts by any field id such as `severity`,
`cveRiskScore`, `cveEpssScore`, `detectedAt` or `assetName`. Page with `first` (keep it at 100 to 500)
and `after` = the previous `pageInfo.endCursor` until `hasNextPage` is false.

Paging a whole set does not scale: a large tenant can hold hundreds of millions of open findings and
hundreds of thousands of KEV findings. To list the distinct CVEs in a set, read it CVE by CVE: sort by
`cveEpssScore` DESC and, on each following request, add a negated filter holding every CVE already
seen, `{"fieldId": "cveId", "match": {"values": ["CVE-...", "..."], "operator": "exactMatch"},
"isNegated": true}`. Each page then brings new CVEs, and an empty page means the set is read. Measured
on a tenant with about 528,000 KEV findings: 228 CVEs in 37 requests, with over 200 values in the
negated filter. Then read the affected assets of each CVE you need with a `cveId` exactMatch.

`assetType` takes `stringIn`, negated too. `Container Image` findings can outnumber host findings many
times over; `{"fieldId": "assetType", "stringIn": {"values": ["Container Image"]}, "isNegated": true}`
keeps a per-CVE read to hosts and cloud instances.

### Worked requests

Open KEV findings:

```json
{"query": "<document above>",
 "variables": {"first": 200, "filters": [
   {"fieldId": "status", "stringIn": {"values": ["RESOLVED", "SUPPRESSED"]}, "isNegated": true},
   {"fieldId": "cveKevAvailable", "booleanEqual": {"value": true}}]}}
```

Every asset affected by one CVE:

```json
{"query": "<document above>",
 "variables": {"first": 500, "filters": [
   {"fieldId": "cveId", "match": {"values": ["CVE-YYYY-NNNNN"], "operator": "exactMatch"}}]}}
```

Exploited in the wild or high EPSS: swap the second filter for
`{"fieldId": "cveExploitedInTheWild", "booleanEqual": {"value": true}}` or
`{"fieldId": "cveEpssScore", "stringIn": {"values": ["0.75-1.0"]}}`. New since a time: add
`{"fieldId": "detectedAt", "dateTimeRange": {"start": <epoch ms>}}`.

There is no group-by in this document. To count findings per CVE, asset or product, page the filtered
set to a file and aggregate it locally (`threat-hunter/scripts/cve_rank.py rank` does this), or use a
connected Purple MCP's `vuln_aggregate` tool if one is available.

## Misconfigurations

```graphql
query Misconfigs($filters: [FilterInput!], $first: Int!, $after: String) {
  misconfigurations(filters: $filters, first: $first, after: $after) {
    totalCount
    edges { node { id name severity status detectedAt } }
    pageInfo { hasNextPage endCursor }
  }
}
```

Same `FilterInput`, paging and error rules as vulnerabilities. Confirm a field id on the tenant with a
small `first` before building a filter on it.

## Choosing a route

| Question | Route |
|---|---|
| Exploitability-first (KEV, exploited, EPSS, maturity), affected assets, fix versions | This GraphQL |
| One application's CVEs by name and vendor | `GET /web/api/v2.1/application-management/risks/cves` with `applicationName` and `applicationVendor` (both required) |
| Findings joined to telemetry in a query | PowerQuery over the `vulnerability` / `misconfiguration` data sources, after confirming their fields with `powerquery_schema_discover` |
