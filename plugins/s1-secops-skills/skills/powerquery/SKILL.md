---
name: powerquery
author: Prithvi Moses <prithvi.moses@sentinelone.com>
description: >-
  Use any time the user wants to author, debug, optimize, explain, or run a SentinelOne PowerQuery (PQ): Deep Visibility / Event Search queries, investigation queries, STAR / Custom Detection rule bodies (including converted Sigma rules), PowerQuery Alerts, or Singularity Data Lake dashboard panels. Trigger on PowerQuery, PQ, pq, query, Event Search, Deep Visibility, S1QL, SDL, STAR rule, Custom Detection rule, PowerQuery Alert; on queries using fields like `event.type`, `src.process.*`, `tgt.file.*`, `indicator.*`, `agent.uuid`; on pipes like `| group`, `| filter`, `| let`, `| join`, `| parse`, `| columns`, `| compare`, `| top`, `| union`, `| lookup`, `| savelookup`, `| dataset`. Also for one query that finds a behaviour or IOC ("find powershell reaching out to the internet", "write a detection for lsass access"). For "hunt for X", signs of a named threat, or a hunt id, use threat-hunter. Not Microsoft Power Query / M / Excel or Splunk SPL. To prove or tune a rule end to end, use detection-lab.
---
# SentinelOne PowerQuery

PowerQuery (PQ) is SentinelOne's pipeline query language for the Singularity Data Lake (`initial-filter | command | command | ...`). Use this skill to author, optimize, debug, and run PowerQueries and raw LOG searches for threat hunting, investigations, dashboards, and detection rule bodies.

> **Tools:** Run queries through the `s1-secops-mcp` tools (`powerquery_run` for PQ/LOG via the LRQ API, `powerquery_enumerate_sources` for active sources, `powerquery_schema_discover` for sample fields). `purple_ai_query` drafts a starting PQ in 5-15 s but does not run it; review its grammar and schema before calling `powerquery_run`. If the tools are missing, do not go around the server with a script or your own HTTP calls: say that it is not connected, and point the user to the `s1-secops-mcp` README (`s1-secops-mcp/README.md` in `s1-secops-skills`, `mcp/s1-secops-mcp/README.md` in `ai-siem`; not shipped inside the plugin) and ask them to run `s1-secops-mcp setup` if credentials are absent. Never ask for a token in chat. For SDL config files (dashboards, parsers, lookups), address dashboards by `udoId` with `expectedVersion` via GraphQL rather than REST (`sdl-api` skill).

**Is it a hunt?** If the user says "hunt", names a threat or asks for hunt ids, load `threat-hunter` first. Its tested queries cover every source's field names. A query written from scratch can miss sources.

## First step: token scope

Before the first query or console call:

- Find out what the token reaches: `s1_api_get` on `/web/api/v2.1/user` (`data.scope`) and on `/web/api/v2.1/accounts` with `countOnly=true` (`pagination.totalItems`).
- If it reaches more than one account, ask the user which account or site to use (with a question tool if your client has one). Never pick one yourself.
- Pass it as `scope` on every call. Never run unscoped or `"all"` unless the user explicitly asked for every account.
- `S1_SCOPE` sets the default scope.

## Workflow

1. **Pin intent, scope, and window.** Ask only when ambiguous. Pass explicit `scope` (`"<accountId>"` or `"<accountId>:<siteId>"`) on multi-account tokens and fixed UTC `startTime`/`endTime` for historical or comparable runs. Call `powerquery_enumerate_sources` and `powerquery_schema_discover` (both accept `startTime`/`endTime` for historical windows) when a source's presence or exact fields are unverified.
2. **Choose the cheapest source and query shape** (see "Query performance and cost" below). Default hunt shape: `selective initial filter | group ... | sort -metric | limit N`.
3. **Lint, then run via `powerquery_run`.** Check the query with the `powerquery_lint` tool first: it needs no Python, works in any MCP client and makes no tenant call. It checks against every rejected or silently wrong shape measured on a live tenant and returns each finding with its fix, plus `wouldRefuse: true` when `powerquery_run` would refuse the query. Where Python runs, `python3 scripts/pq_lint.py --query '<pq>'` is the offline route with the same rules (exit 1 on an error), and it adds the Custom Detection rule-type checks (`--type scheduled`), the opt-in `--perf` and `--summary` tiers, and bulk checks (`--jsonl`). Then run it. `powerquery_run` lints a PQ query before sending it and refuses a query with a lint error, naming the rule and the fix (`skipLint: true` sends it as written); warnings come back in `lint.findings`. For a large result, `summary: true` returns column statistics and sample rows instead of the rows. LRQ (`POST /sdl/v2/api/queries`) is the primary programmatic path (legacy `/api/powerQuery` and `/dv/events/pq` retire Feb 15 2027). If the user's request is clear and read-only, run directly without asking permission.
4. **Diagnose failures and zero results.** Check `elapsedMs`, `scopeApplied`, `effectiveQuery`, and completeness flags (`truncatedByServerCap`, `partialResultsDueToTimeLimit`, `omittedEvents`, `warnings`). Do not blindly loosen a zero-row query: verify scope, source name, exact field spelling (`edrStrict: true` for EDR), and window first. On long-window timeouts, choose parallel vs. sequential slicing from the decision matrix rather than shrinking the requested range.
5. **Explain briefly** and cite the fields, window, and any caveats (e.g., cap hits, approximate counts, or partial-scan warnings).

## Grammar in one screen

```text
initial-filter-expression
| command
| command
```

- **Initial filter (before the first `|`)** is the cheapest stage for predicates and the only stage for `#shortcut` fields (`#cmdline`, `#name`, `#hash`, `#ip`, `#storylineid`, `#username`, `#dns`) and `$"regex"` (`message matches`). Empty initial filter (`| group ...`) scans all events.
- **Commands:** `filter expr` | `columns f1, "Label"=f2` (new record set) | `let f = expr` (adds fields; cannot redefine an existing name) | `group agg(x), name=agg2(y) by k1, alias=fn(k2)` (new record set) | `sort +f1, -f2` | `limit N` (bare `| limit` returns 10; default cap 1,000 without `limit`/`group`) | `parse "...$field$..." from src` | `lookup col from table.csv by tableKey=eventField` | `| dataset 'config://datatables/<name>'` (leading `|` required) | `| datasource <name> [from '<dataset>']` (assets, alerts, vulnerabilities, misconfigurations, metering) | `savelookup '<name>'[, 'merge']` | `| [inner|left|outer|sql inner|sql left|sql outer] join (q1), (q2) on ...` (leading `|` required; up to 10 subqueries, 2 for `sql`) | `| union (q1), (q2)` (up to 10) | `| top K agg(x) by ...` (probabilistic `count`/`sum`, exact `min`/`max`) | `| transpose col on key` (must be LAST) | `| compare [name=]timeshift('-1w')` (must be LAST; max 1) | `| nolimit` (3 GB cap, serialized across tenant; never in Dashboards or Alerts).
- **Operators:** `=` / `==` / `!=`, `< <= > >=`, `&& || !` (`AND OR NOT`), ternary `a ? b : c` (spaces around `:`), `+ - * / %`, single quotes for strings, unquoted numbers (`1_000_000` ok).

| Operator / idiom | Rule |
|---|---|
| `x contains 'sub'` / `x contains ('a','b')` | Case-insensitive substring (multi-arg for OR on one field); `:matchcase` for case-sensitive. |
| `x matches 'regex'` / `x matches ('r1','r2')` | Case-insensitive regex, double-escape (`\\d+`, `\\\\`); `:matchcase` for case-sensitive. |
| `x in ('a','b')` / `x in:anycase ('a','b')` | Exact membership (`in` is case-sensitive; never matches null). Use `in:anycase ('val')` even for a single case-insensitive value; **never write `=:anycase`** (on a populated structured field it returns 0 rows, without an error). |
| `x starts_with 'p'` / `x ends_with 's'` | Case-insensitive prefix/suffix (`:matchcase` available). |
| `any(a, b) contains 'x'` / `all(a, b) = 'x'` | Cross-field filter predicate (filter stage only, not in `let` or `in (subquery)`). |
| `!(x contains 'y')` / `!(x in ('a','b'))` | **Always parenthesise negations.** `NOT x contains 'y'` returns 0 rows without an error; `x not in (...)` returns 0 rows with one value and HTTP 400 with two or more. |
| `x = *` / `!(x = *)` | Presence / absence in filters. `filter x = null` before the first `\| limit`, `\| group` or `\| lookup` (including after `let`) returns HTTP 500 `Illegal value [null]`; after them, or on a field a left `join` produced, it is accepted. Outside a filter `== null` is fine: `count(x == null)`, `let y = x == null ? 1 : 0`. |
| `* contains 'x'` / `* matches 'r'` | All-indexed-fields search (cheapest in initial filter; not valid in Alerts). **`*` alone is NOT a valid initial filter** (HTTP 400 `Don't understand [*]`). |

## Banned functions and common errors

Do not invent function names; if a function is not in `references/functions-reference.md`, it does not exist (`Unknown function`).

| Do NOT write | Write this instead |
|---|---|
| `count(distinct x)` / `count_distinct(x)` | `estimate_distinct(x)` (approximate), or two-stage `group` for exact distinct |
| `percentile(x, N)` | `p50(x)` / `p95(x)` / `p99(x)` or `pct(95, x)` |
| `first(x)` / `last(x)` without prior `sort` | `min_by(x, timestamp)` / `max_by(x, timestamp)` (or `\| sort timestamp` earlier) |
| `date_format` / `formattime` / `formatdate` / `day_of_week` | `strftime(ts, pattern)` / `simpledateformat(ts, pattern)` (e.g. `'%a'`) |
| `bin(...)` / `floor_time(...)` / `date_trunc(...)` | `by bucket = timebucket('1h')` (always alias function group keys) |
| `substring(...)` / `lowercase` / `uppercase` / `replace_all` | `substr(x, start[, len])` / `lower(x)` / `upper(x)` / `replace(x, regex, repl)` |
| `contains_any(...)` / `net_incidr(ip, cidr)` / `f[0]` | `f contains ('a','b')` / `net_ipsubnet(ip, cidr)` / `array_get(f, 0)` |
| `coalesce(a, b)` / `ifnull(a, b)` / `(a = *) ? a : b` | `a ? a : b` (bare-field truthy ternary; `= *` inside `let` returns HTTP 400) |
| `if(cond, 1, 0)` in agg / `count(f=*)` | `count(cond)` / `count(f != null)` (`count(f=*)` returns 400; absent = `count() - count(f != null)`) |
| `round(x)` | `floor(x * 10 + 0.5) / 10` (`round` is unknown) |
| `sort count desc` / `sort f asc` | `sort -count` / `sort +f` (SQL `desc`/`asc` returns HTTP 400; fix Purple AI drafts) |
| `` `field.name` `` / `\| columns *` | Bare `field.name` (backticks return HTTP 400) / `queryType: "LOG"` for all fields |

**Valid date/time functions only:** `strftime`, `simpledateformat`, `strptime`, `simpledateparse`, `timebucket`, `querystart`, `queryend`, `queryspan`.

**Core correctness rules:**

1. **Record-set reset:** After `columns` or `group`, unprojected fields disappear. Carry needed attributes via `any(field)` or group keys.
2. **Duplicate `let` names fail (HTTP 400):** Never assign the same name twice across `let` stages; assign a temp name and rename in `columns`.
3. **Guard division by zero:** `n / 0` returns string `'Infinity'` with no error. Write `(d > 0 ? n / d : 0)`.
4. **Filter `field=*` when sampling a field** (otherwise `| limit N | columns f` returns nulls), **except** when measuring field coverage, where you keep the full denominator and use `count(f != null)` alongside `count()`.
5. **Default projection:** Without `columns` or `group`, PQ returns only `timestamp` and `message`. Use `queryType: "LOG"` for full events.
6. **Subqueries (`field in (inner | group 1 by field)`):** Must precede `group`/`sort`/`limit`, match a single raw field (not `let` or `any(...)`), never match null, and require the inner query to emit the named column. Prefer subquery for single-field inclusion/exclusion, `join` for multi-key correlation or adding columns, and `union` for stacking heterogeneous sources.
7. **Exclude ingest metering (`tag != 'logVolume'`):** `powerquery_run` adds this automatically at the first top-level `|`. For persisted queries (dashboards, scheduled rules) and inside source-ranking subqueries, write `tag != 'logVolume'` yourself unless measuring ingest volume.
8. **Statistical baselining:** Inline joins/subqueries share the parent time range. Compare live vs. 7d/30d baselines with separate LRQs + client-side merge (`examples/behavioral-baselines.md`; pair with `mgmt-console-api` scripts for host-side production baseliners).
9. **Lazy quantifiers (`.*?`, `+?`) work**, but negated character classes (`[^"]*`) are cheaper and clearer.

## Query performance and cost

Apply these rules while drafting (full measurements and benchmarking protocol in `references/query-cost.md`):

| Decision | Rule | Measured basis |
|---|---|---|
| **Choose the source** | For equivalent scope, grain, and freshness: existing `dataset` datatable -> entity `datasource` with `count_by` + `timestamp_field` -> `datasource metering` -> raw event lake. Avoid `\| datasource assets \| top` (much slower, 64 s vs 3.7 s measured on about 20,000 assets); use `\| group n=count() by ... \| sort -n \| limit 20`. | Same day: datatable ~0 s, entity pushdown ~1.3 s, metering ~6 s, raw lake (~9e8 rows/d) 5-18 s. Three panels fell 23.2 s -> 10.9 s. |
| **Choose the predicate** | Narrowest populated field; cheapest operator that fits: `=` / `in` -> `starts_with` / `ends_with` -> `contains` -> `matches`. Use `in:anycase (...)` for exact lists, `f contains ('a','b')` for multi-substring on one field, and `net_rfc1918(ip)` for RFC1918 checks. Avoid `*` inside `OR` branches unless doing broad discovery. | Single-column predicates avoid full-index scans; `message contains` on JSON blobs falls off a cliff past 24 h. |
| **Place transforms** | Put selective source, `event.type`/`class_uid`, identity, and presence filters before the first `\|`. Run `\| parse` after selective filters. Apply display-only `format()` after `group`, numeric `sort`, and `limit`. Cap `array_agg` / `array_agg_distinct` (e.g., `20`) to protect memory. | `parse` and `format()` execute per surviving row; uncapped arrays hit the 1 MB alert / 8 MB array cap. |
| **Place `lookup`** | Put `lookup` **after** `group` (keyed on the grouped alias) whenever the join key survives unchanged and output grain is preserved. Keep `lookup` before `group` only when it prunes rows needed to stay under an intermediate cap or per-event membership changes the answer. | Identical 15-row output: **118 s** with the lookup before `group` vs. **40 s** after it. The runs were on different windows (the 40 s run scanned 4.8x more events), so the ratio is indicative; see `references/query-cost.md`. |
| **Summary Service (dashboards / rollups)** | Keep everything before the first `group` static and selective; a `timebucket` is optional (if the first `group` has one, keep it fixed and >= 30 s), low-cardinality keys, and composable `count`/`sum`/`min`/`max` (re-bucket the named bucket in a second `group`). Avoid `join`, `parse`, `now()`, and scalar `estimate_distinct` inside the reusable stage. | Summary Service decides eligibility strictly from pre-first-`group` commands; warm reload alone does not prove eligibility. |
| **Bound `union` blocks** | Consolidate same-schema branches into one filter + `group`. For heterogeneous unions, keep block count small and inspect `stepsTotal`. | ~15 steps/block on `nolimit`/`savelookup` baselines: 3 blocks finished (139 s), 6 blocks (91 steps) killed at step 58 regardless of window width. |
| **Slice by workload** | Moderate mergeable aggregates (>24 h): `slices` 7-15 in parallel + `merge`. Multi-hundred-million-row raw scans (~10^9/d): narrow **sequential** 1-day slices (`slices: 1`). Never slice `savelookup` or non-additive stats (`estimate_distinct`, `avg`, percentiles, `top`). | 14.1M/30d: 20.9-40 s -> **4.7-5.2 s** (7-15 parallel). Heavy ~9e8/d tenant: 3 parallel 1d slices took 334 s (2 failed) vs. 46 s/slice sequential. Full matrix: `references/lrq-api.md#slicing-decision-matrix`. |
| **Benchmark honestly** | Use fixed completed UTC bounds, cold windows, alternating A/B order, >=3 runs, and compare median `elapsedMs` + `tag='queryOutcome'` (`//pqid:` markers). | Uncontrolled A/B turned a real 2.5x slowdown into an apparent 3.2x win via cache; `estimate_distinct` undercounted by 2.2%. |

Two-stage Summary-Service-friendly rollup:

```pq
dataSource.name='SentinelOne' event.type='Process Creation'
| group n=count() by bucket=timebucket('1m'), endpoint.name
| group n=sum(n) by bucket=timebucket(bucket, '1h'), endpoint.name
```

Worked outbound hunt (narrow filter, `in:anycase`, `net_rfc1918`, capped array):

```pq
dataSource.name='SentinelOne' event.type='IP Connect' event.network.direction='OUTGOING' dst.ip.address=*
src.process.name in:anycase ('powershell.exe', 'powershell', 'pwsh.exe', 'pwsh')
| filter !net_rfc1918(dst.ip.address)
| group hits=count(), ips=array_agg_distinct(dst.ip.address, 20), cmdline=any(src.process.cmdline)
  by endpoint.name, src.process.storyline.id
| sort -hits
| limit 50
```

## Running queries and offline exports (`powerquery_run`)

| Parameter | Use |
|---|---|
| `query` | PQ pipeline, or filter expression only (no pipes) when `queryType: "LOG"`. |
| `hours` or `startTime` / `endTime` | Window (default `24` h). Use ISO-8601 UTC bounds for fixed or historical windows. On `powerquery_enumerate_sources` and `powerquery_schema_discover`, `startTime` / `endTime` need s1-secops-mcp 1.6.5 or later; an older server does not read them and uses `hours`. |
| `scope` | `"<accountId>"` or `"<accountId>:<siteId>"`; narrows global/multi-account tokens and selects lookup-table scope. |
| `queryType` + `logLimit` | `"PQ"` (default) or `"LOG"` (every parsed field per event, server cap `logLimit` max 5,000 per query/slice; inspect `truncatedByServerCap` / `anySliceTruncated` and subdivide capped intervals). |
| `slices` + `merge` | 2-15 parallel time slices. For PQ group-by, pass `merge: {"keys": [...], "sum": [...], "min": [...], "max": [...]}` (`count()` is a sum). The runner validates keys/columns preflight and post-flight, applies trailing `\| sort` / `\| limit` after merging, and refuses non-additive aggregates and any sliced `savelookup`. Without `merge`, slice rows concatenate. |
| `maxRows` | Caps inline rows (default 1,000). With `outputFile`, every row returned by the engine is written. |
| `edrStrict` | Sends top-level `scheme: "edr"` so unknown/miscased EDR fields fail with HTTP 400 instead of returning 0 rows. |
| `outputFile` (+ `overwrite`) | Absolute path on the user's machine; `.csv`, `.jsonl`/`.ndjson`, or JSON. The full result is written there (mode 0600, must be inside `S1_OUTPUT_DIRS`, default home and temp; under the Docker launcher, inside the mounted `S1_OUTPUT_DIR`) and returns a summary with a configurable preview (default 5 rows), `bytesWritten`, `sha256`, and (for LOG) `observedStart`/`observedEnd`/`undatedRows`. If the server refuses the path because no folder is shared with the container, tell the user to run `~/.local/bin/s1-secops-mcp-launch.sh install --output-dir <folder>` (Windows: `-OutputDir`) and restart Claude Desktop; do not ask them to set `S1_OUTPUT_DIRS`, which never reaches the container. |
| `previewRows` | With `outputFile`, 0 to 50 preview rows (default 5). Set `0` for summary-only receipts (`preview: []`). |
| `summary` (+ `summarySampleRows`, `summaryTopN`, `summaryDistinctCap`) | Returns `rowCount`, the column list, per-column stats (type, null count, distinct count, most frequent values with counts, min and max for numbers) and a small sample of rows, instead of the rows. Every row the engine returned is summarised, not only `maxRows`. With `outputFile` the full rows go to the file and the summary replaces the preview (not combined with `previewRows`). Use it to keep large results out of the conversation. |
| `skipLint` | Sends a PQ query that the pre-flight lint would refuse, unchanged. Leave it unset unless you have confirmed the finding does not apply. |
| `logRowFormat` | LOG only. `"lrq"` (default) preserves the raw match. `"event"` returns `{timestamp, severity, values}` with `serverInfo` session fields merged into `values` (event fields win) for offline JSONL readers. |
| `includeMetering` | Keep SDL `tag='logVolume'` ingest-metering rows (excluded by default). The predicate goes in at the first top-level `\|`, outside any subquery in the initial filter, and so does the site term for a site `scope`. See `references/lrq-api.md#ingest-metering-and-site-scope`. |

**Outputs and failure diagnostics:** Successful runs return `elapsedMs` (client-observed LRQ lifecycle time; parallel `sliceSummary[].elapsedMs` entries overlap) plus any backend completeness flags SDL returned (`partialResultsDueToTimeLimit`, `omittedEvents`, `discardedArrayItems`, `warnings`). If any slice fails, the runner identifies the failed slice index and UTC bounds and cancels active/queued sibling slices. A sliced `| savelookup` is refused even without `merge`. A query that opens with a typed join (`| left join`, `| inner join`, `| outer join`) needs s1-secops-mcp 1.6.5 or later: an older server adds the metering filter in front and SDL returns HTTP 400.

**Runner.** `powerquery_run` is the runner (rate limiting, slice runner, aggregate merge). If the `s1-secops-mcp` tools are not in your session, tell the user and stop: a script that goes around the server skips its access control and audit trail. Only when the user asks for a host-only Python runner (a local shell), use `mgmt-console-api/scripts/pq.py` or `sdl-solutions/scripts/lrq_sliced.py` (design in `references/lrq-api.md`). Do not write a new runner from scratch.

**Canonical offline LOG JSONL export** (zero preview bloat, exact nanosecond timestamps, session fields merged):

```json
{
  "queryType": "LOG",
  "scope": "<accountId>:<siteId>",
  "startTime": "2026-11-01T00:00:00Z",
  "endTime": "2026-11-01T06:00:00Z",
  "query": "dataSource.name='Okta' class_uid=3002 user.name in:anycase ('alice@example.com')",
  "logLimit": 5000,
  "logRowFormat": "event",
  "outputFile": "/path/to/case/events.jsonl",
  "previewRows": 0
}
```

**Read-only mode.** s1-secops-mcp is read-only by default (`S1_READ_ONLY` unset or `true`). Every query runs, except that `powerquery_run` refuses a query containing `| savelookup`, because it writes a lookup table. Deploying a detection rule through `s1_api_post` is refused as well. Before a hunt or deployment that builds lookup tables, check the server's initialize instructions, or `mode.readOnly` in the `sentinelone://credentials-status` resource (a local server only; a remote server does not offer it).

- If a call returns "s1-secops-mcp is in read-only mode (S1_READ_ONLY).", stop. Do not retry, and do not route around it with another tool (another MCP server's query tool with `| savelookup`, `s1_api_post` to a different endpoint, a hand-built GraphQL mutation).
- Tell the user which action was refused and how to enable write: Docker launcher `s1-secops-mcp-launch.sh install --read-write` (Windows `-ReadWrite`), then restart your MCP client; Claude Desktop extension (`.mcpb`): turn off "Read-only mode (recommended)"; Node install: `"S1_READ_ONLY": "false"` in the server's `env` block. Detail: `docs/read-only.md` in the source repo (not shipped).
- Offer the query or rule body as a local file via `outputFile` or your client's file-write tool. A read-only alternative often exists: drop the `| savelookup` and return the rows instead.
- Never enable write on the user's behalf by editing their MCP client config.

## Detection rule types and entity binding

Choosing the wrong `queryType` (`POST /web/api/v2.1/cloud-detection/rules`, `queryLang: "2.0"`) deploys a rule that fires without an asset or cannot aggregate.

| Rule type | Real time | Window | Body | Entity binding |
|---|---|---|---|---|
| **Single event** (`events`) | yes | none | One boolean S1QL filter in `data.s1ql` (no pipes) | Automatic from EDR; third-party collector data usually shows `Unknown Device` |
| **Correlation** (`correlation`) | yes | 10-720 min | `data.correlationParams` (`s1ql` empty) | Bound to correlation key (`entityMappings` unused) |
| **Scheduled** (`scheduled`) | no | up to 30 d (interval must divide 1440; cap per interval) | PowerQuery in `data.scheduledParams.query` (pipes allowed) | Project column + name it in `entityMappings` (the only way to name non-EDR assets) |

- **Prefer `scheduled`** for aggregations, lookups, and non-EDR sources where explicit `entityMappings` prevents `Unknown Device`. (For native First Seen rules, one tracked field per group, see `uebafirstseen` in `references/detection-rules.md`.)
- **Custom correlation key:** Set `entity: "custom"` and `entitiesAndFields` (not `customEntityKey`), a **list of lists** where fields inside one group are OR'd and groups are AND'd. A field path cannot appear twice (`duplicate alias`). To join sources that name one identity differently, put each source's field in ONE group; across sources use `matchInOrder: false`, because an ordered rule misses stages that arrive out of order. Custom entities (availability, built-in entity field sets, window values, the 10 sub-query cap, reserved field names, the Active Response singleton-group rule, the DaC YAML form): `references/detection-rules.md`, "Custom correlation key".
- **Scheduled-rule evaluator limits:** Stay under 1,000 intermediate/output rows and 1 MB RAM; no `nolimit`, `dataset`, `datasource`, or `savelookup`; piped bodies require a `group`, and a `timebucket`, if used, must be >= 30 s; before the first `group`, no `now()`/`querystart`/`queryend`/`queryspan`, no CIDR/wildcard lookups, and exact lookups <= 10,000 rows (all work after the first `group`); keep `topK` and time-shifted `timebucket` out of scheduled bodies. If logic needs `dataset`/`left join` anti-joins (e.g., UEBA SILENT/DORMANT) or exceeds limits, use a Hyperautomation watchdog (`hyperautomation` skill).
- **End-to-end reproduction:** `tools/e2e_detection_rules.py` at the root of the s1-secops-skills source repo (a maintainer harness, not shipped in the plugin) deploys, ingests, waits, verifies and cleans up the entity-binding and rule-type claims above. Run `--plan` first.
- **Pre-deploy checklist:** Check platform coverage -> validate field coverage (`count(f != null)`) on real data -> test with synthetic positives + near misses -> verify `entityMappings` column on `scheduled` -> deploy disabled with evidence (`sdl-solutions` `references/detection-testing.md`).

## References and examples (load on demand)

| Need | File |
|---|---|
| Wire LRQ protocol, slicing matrix, LOG subdivision, metering rewrite | `references/lrq-api.md` |
| Cost hierarchy, post-group lookup, heavy-tenant slicing, A/B benchmarking | `references/query-cost.md` |
| Failure catalog, memory/union/timeout fixes, 0-row results without an error | `references/pitfalls.md` |
| Operators, shortcuts, regex dialect, date formats | `references/syntax-and-operators.md` |
| Deep command syntax (`join`, subqueries, `lookup`, `transpose`, `compare`, `top`) | `references/commands-reference.md` |
| Built-in functions (string, numeric, JSON, net/URL, agg, array, geo, time) | `references/functions-reference.md` |
| EDR/OCSF fields, `sca:` billing/lag, HEC `timestamp` vs `event.time` | `references/fields-and-schema.md` |
| AI agent events (`event.category='ai'`); findings are an array, so use `event.ai.findings[*].name` | `threat-hunter/references/agentic-frameworks.md`, in the threat-hunter skill |
| M365 / O365 / Exchange / Teams / SharePoint audit fields | `references/o365-fields.md` |
| `\| datasource` inventory (`assets`, `alerts`, `vulnerabilities`, `metering`) | `references/datasource-command.md` |
| Tenant-wide `/automaticLookups` schema and limits | `references/automatic-lookups.md` |
| Custom Detection API payloads, custom correlation keys, scheduled limits | `references/detection-rules.md` |
| Converting Sigma rules, KQL, or SPL hunts to PowerQuery | `references/sigma-conversion.md` |
| Ready-to-run hunts / detections / baselines / M365 recipes | `examples/investigations.md`, `examples/detection-library.md`, `examples/behavioral-baselines.md`, `examples/o365-email-hunting.md` |
