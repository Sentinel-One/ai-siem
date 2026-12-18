# Pitfalls and fixes

Curated failure modes. When a PowerQuery is misbehaving, check this list before reaching for exotic explanations.

## Syntax / grammar

### `*` alone as a filter returns 400

```text
*                           ← NOT a valid initial filter: HTTP 400 ("Don't understand [*]")
* | limit 5                 ← same
```

There are three distinct `*` idioms in PowerQuery. They look similar but mean different things:

**1. Field presence / attribute wildcard: `field=*`**

Means "field is present and non-null". Use as a query-opener when you want all events that have a given field, or as the starting predicate for aggregations.

```text
dataSource.name=* | group count=count() by dataSource.name | sort -count | limit 10
event.type=* | limit 5
```

This is NOT an all-column text search; it checks whether a specific attribute is present.

**2. All-column text search: `* contains 'value'` or `* matches 'regex'`**

Searches ALL indexed fields across the event. Use when you need to find a specific string anywhere in the event, what users describe as "search all logs for X", "all column search", "find this text anywhere". Cheapest as the **initial filter** (before the first `|`). It also works in `| filter …` on raw events, but runs after the scan there. Not valid in Alerts.

```text
dataSource.name='MySource' * contains 'evil.com'      // string in any field on a source
* contains 'suspicious_domain.com' | limit 50          // all sources, any field
* matches '\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}' | limit 20  // IP pattern anywhere
```

Much faster than `message contains 'value'` because it scans indexed fields, not a raw blob.

**3. Empty initial filter: start with `|`**

Use when you want all events with no initial predicate.

```text
| limit 5                   // "all events, first 5"
| group ct=count() by event.type
```

### A value-anywhere search also finds the platform's own records of it

`* contains`, `#ip` and `#hash` searches match SentinelOne's `alert`, `indicator` and `ActivityFeed`
records, which quote command lines, domains and hashes. For telemetry hunts and third-party rule
bodies add `!(dataSource.name in ('alert', 'indicator', 'ActivityFeed'))`, or group by `dataSource.name` and report those rows separately. A hit in
these streams is not independent corroboration of the telemetry it describes.

### SQL-style `sort` direction keywords cause a parse error (HTTP 400)

PowerQuery uses `-`/`+` prefix for sort direction. `desc` and `asc` are not valid keywords and the LRQ API returns HTTP 400 "Unable to parse the entire query".

```text
| sort count desc          ← HTTP 400, "desc" is not valid PowerQuery syntax
| sort timestamp asc       ← HTTP 400, "asc" is not valid PowerQuery syntax
```

Fix: use `-` for descending, `+` for ascending (ascending is also the default when no prefix is given).

```text
| sort -count
| sort +timestamp
| sort -hits, +endpoint.name
```

**This applies to Purple AI generated queries too.** Purple AI frequently produces `sort field desc`; always correct it to `sort -field` before running via the LRQ API or `powerquery_run`.

### `join` without a leading pipe

```text
join (q1), (q2) on x         ← "join" is interpreted as a search keyword
```

Fix: `| join (q1), (q2) on x`. The same rule applies to `union`.

### `| group` after `| union` sees only what the branches output

```text
| union (event.type='Process Creation'), (event.type='DNS Resolved')
| group n=count() by event.type          ← HTTP 400 "undefined field 'event.type'"
```

A branch with no `group` or `columns` stage hands on only `timestamp` and `message`. End each branch with `| columns` (or `| group`) that outputs every key the later `group` uses:

```text
| union (event.type='Process Creation' | group n=count() by event.type),
        (event.type='DNS Resolved' | group n=count() by event.type)
```

`| union (event.type='Process Creation' | columns event.type, endpoint.name), (... | columns event.type, endpoint.name) | group n=count() by event.type` works too (regression case `union-columns-branch-keeps-key`).

`union` (and `join`) must be the first command of its pipeline, at the top level and inside a subquery alike: `| join a=(| union (...), (...)), b=(...) on k` is valid, while a `union` after another command inside a join branch is HTTP 400 "union can only be used as the first command in a query". Regression cases `union-ungrouped-branch-undefined-field`, `union-first-in-join-subquery-valid`.

### `join` zips the two sides, it does not cross-product them

This one returns rows and reports no error, which is why it survives review.

Measured with a controlled probe: two 20-row sides joined on a **constant** key returned
**20 rows**. A cartesian product would have returned 400. The engine pairs the sides
roughly one-to-one.

Anything built on "pair every row with every other row and take the extreme" is therefore
wrong here, and wrong quietly. The canonical victim is impossible travel: pair every logon
with every other logon for the same principal and take the fastest pair. What you actually
get is the speed of one arbitrary pair reported as the maximum, so a principal seen in
three countries is scored on whichever two happened to be zipped, and can be scored on the
slowest pair. Such a detection still fires correctly on demo data, so a demo run does not
prove it.

Fix: do not pair at all. Compute the extremes inside a single `group` with
`min_by(x, timestamp)` / `max_by(x, timestamp)`, then derive the rate afterwards. Worked
example under "Geo-velocity" in `examples/behavioral-baselines.md`.

### Divide by zero yields the string `'Infinity'`

```text
| let hours = 0
| let kmh = km / hours        # Wrong: 'Infinity' as a STRING, no error raised
```

Not an error, not a number. A string sorts as a string, so `| sort -kmh` misplaces those
rows, and any numeric threshold such as `| filter kmh >= 900` is comparing against
a string. Guard every division whose denominator is computed from data:

```text
| let kmh = (hours > 0 ? km / hours : 0)
```

Related: `max()` over a string column renders `NaN`, which looks like a failed function
call but is not. Inspect string columns with `array_agg_distinct()` or `| columns`.

### `join` placed mid-pipeline

A leading pipe is necessary but not sufficient: `join` must be the FIRST command
in the query, not merely preceded by one.

```text
dataSource.name='X' field=*
| filter ...
| left join ( ... ) on k = field   ← 400 "join can only be used as the first command in a query"
```

Fix: hoist both sides into the join and put it first, filtering afterwards.

```text
| left join a = ( | dataset 'config://datatables/<Table>' | columns k, v ),
            b = ( dataSource.name='X' field=* | group n = count() by k = field )
  on a.k = b.k
| let ...
| filter ...
```

### `compare` or `transpose` not last

```text
| compare last_week = timeshift('1w')
| sort -count                ← too late; compare must be LAST
```

Fix: move `sort` before `compare`. The display ordering is applied to the main results; the shifted column sits alongside. A trailing `//` comment after `transpose` or `compare` is fine (regression case `transpose-comment-tail-valid`).

### Subquery after `group` / `sort` / `limit`

```text
| group count() by user
| filter user in (role='admin' | columns user)     ← invalid
```

The error is HTTP 400 `subqueries can't be used after group, sort, or limit`. The restriction is on the outer pipeline only; the inner query may use `sort`, `limit` and `top`. Fix: move the subquery ahead of the `group`.

```text
user in (role='admin' | columns user)
| group count() by user
```

### Subquery on a `let` field returns 0 rows

A subquery filters the stored field at scan time, wherever it appears in the query. On a field created by `let` it matches nothing and returns 0 rows with HTTP 200; on a field overwritten by `let` it tests the original stored value.

```text
| let p = src.process.name
| filter p in (| limit 1 | columns p='svchost.exe')     ← 0 rows, no error
```

Fix: subquery the raw field (`src.process.name in (...)`), or use a literal list (`| filter p in ('svchost.exe')`) for a computed value. Regression case `sq-on-let-field-silently-empty`.

### An empty allowlist subquery excludes nothing

`!(x in (<inner>))` returns **every** row when the inner returns nothing: a wrong inner filter, a misspelled datatable column, or an empty datatable all turn the exclusion into a no-op, and the result looks like "nothing matched the allowlist". Run the inner on its own (or count it) before trusting a zero-exclusion result. Regression case `sq-empty-inner-negated-returns-everything`.

### Subquery doesn't define the filter column

```text
user in (action='login')                                                     ← fails
user in (action='login' | group count() by ip)                               ← fails ("user" column not produced)
```

The error is HTTP 400 `Explicit column(s) 'user' must be defined for subquery, via columns or group command`. An alias satisfies it, which is also how you match against a differently named field: `user in (... | group 1 by user=actor.user.name)`.

Fix: produce the column.

```text
user in (action='login' | columns user)
user in (action='login' | group 1 by user)
user in (action='login' | top 10 count() by user)
```

### Shortcut fields after a pipe are rejected

```text
dataSource.name = 'SentinelOne' | filter #name = 'svchost.exe'    ← HTTP 400 "Don't understand [#]"
```

`#cmdline`, `#name`, `#hash`, `#ip`, `#storylineid`, `#username` and `#dns` are multi-field shortcuts
for the initial filter. There they expand to every matching field: `#cmdline contains 'powershell'`
returns the same events as the three process command-line fields ORed together. After the first
pipe they are not accepted. Fix: move the predicate before the first pipe, or name the fields.

```text
#cmdline contains 'powershell' | group n = count() | limit 1
(src.process.cmdline contains 'powershell' or tgt.process.cmdline contains 'powershell' or src.process.parent.cmdline contains 'powershell') | group n = count() | limit 1
```

The two return the same count. A shortcut can cover more fields than the obvious ones: `#name`
matches more events than `src.process.name`, `tgt.process.name` and `src.process.parent.name`
together, so when exact coverage matters, list the fields.

Shortcut support can vary by tenant: run one shortcut query once before scripting against it, and
prefer explicit fields in rule bodies and saved panels, where the matched fields should be visible.

### `parse` with the wrong argument order

```text
| parse src.process.cmdline, "$bin$ $args$"       ← 500
```

Fix: the source goes at the end with `from`.

```text
| parse "$bin$ $args$" from src.process.cmdline
```

### `timebucket` in `group by` without an alias: "undefined field 'timebucket'"

```text
| group count=count() by timebucket('1h')     ← 500 "undefined field 'timebucket'"
```

Without an alias, PQ treats the bare name `timebucket` as a field lookup rather than a function call. Fix: always assign an alias in `group by` when using functions as keys.

```text
| group count=count() by bucket=timebucket('1h') | sort +bucket
```

Same rule applies to any function used as a group key, `lower(field)`, `net_url_path(url)`, `strftime(ts, '%Y-%m-%d')`, etc. If no alias is assigned, the function name is interpreted as a field identifier.

### Non-existent functions: `formatdate`, `floor_time`, and similar

These function names do not exist in PowerQuery and return `Unknown function '<name>'`:

| Invalid | Valid replacement |
|---|---|
| `formatdate(ts)` | `strftime(ts)` or `simpledateformat(ts)` |
| `formatdate(ts, pattern)` | `strftime(ts, pattern)` |
| `formattime(ts)` | `strftime(ts)` or `simpledateformat(ts)` |
| `formattime(ts, pattern)` | `strftime(ts, pattern)` |
| `floor_time(ts, unit)` | `bucket=timebucket(unit)` in `group by` |
| `date_trunc(...)` | `timebucket(unit)` |
| `coalesce(a, b)` | bare-field ternary: `a ? a : b` (see coalesce pitfall above) |
| `ifnull(a, b)` | same |
| `if(cond, a, b)` in aggregates | `count(predicate)` or ternary in `let` |
| `percentile(x, N)` | `p50(x)` / `p95(x)` / `p99(x)` |
| `round(x)`, `bin(x, n)`, `substring(x, ...)`, `count_distinct(x)` | `floor(x * 10 + 0.5) / 10`, `timebucket(...)`, `substr(x, ...)`, `estimate_distinct(x)` |

The valid date/time functions are: `strftime`, `simpledateformat`, `strptime`, `simpledateparse`, `timebucket`, `querystart`, `queryend`, `queryspan`. If you need a date function and aren't sure of the name, check `functions-reference.md §9` before writing the query.

### `first(x)` / `last(x)` without a sort, and `percentile(x, N)`

`first(x)` and `last(x)` need a `sort` earlier in the pipeline; without it the query fails with `grouping function "first" requires a previous sort command`. With `| sort timestamp` before the `group` they work (regression cases `first-needs-sort` and `first-after-sort-works`). `percentile(x, N)` does not exist. Use:

- `first(x)` → `min_by(x, timestamp)` (no sort needed, ordering explicit), or `| sort timestamp` first
- `last(x)` → `max_by(x, timestamp)`, or `| sort timestamp` first
- `percentile(x, 0.95)` → `p95(x)` (also `p50`, `p99`, or `pct(95, x)`)

### `a-b` without spaces is a name, not subtraction

A hyphen with no spaces joins its neighbours into one identifier. When either side is a name the query used or defined earlier (in the initial filter, a `| filter`, or a `let`, `group` or `columns` stage), the query is rejected: `| group total=count(), lo=min(x) | columns total-lo` returns HTTP 400 `Identifier "total-lo" is ambiguous`, and so does `src.process.pid=* | let d = src.process.pid-tgt.process.pid`. When neither side was used earlier there is no error: `src.process.pid-tgt.process.pid` is then read as one field name and returns null. A real hyphenated field such as `detail-type` works bare in `columns` and `group by`. Put spaces around every subtraction: `total - lo`. Regression cases `hyphen-arith-ambiguous`, `hyphen-used-field-ambiguous`, `hyphen-raw-fields-one-name`.

### Ternary parsed as an identifier

```text
cond?x:y                     ← ":" may be glued into an identifier
```

Fix: spaces around the `:`.

```text
cond ? x : y
```

### `(field = *) ? a : b` inside `let` returns 400

PQ has no `coalesce()`. A fallback across multiple fields written as a
filter does not work, because `field = *` is a filter operator, not a boolean
expression usable in a computed column.

```text
| let user_id = (actor.user.email_addr = *) ? actor.user.email_addr
                                            : actor.user.name        ← HTTP 400
```

Fix, bare-field truthy test (the field's null-or-truthy value drives the
ternary directly):

```text
| let user_id = actor.user.email_addr
              ? actor.user.email_addr
              : (actor.user.name ? actor.user.name : src.process.user)
```

This is the working coalesce idiom. Chain ternaries to fall back across
N fields. Use the same pattern any time you'd reach for `coalesce` /
`ifnull` / `nvl` in SQL.

### `sum(if(...))` for conditional counts: use `count(predicate)` instead

```text
| group critical = sum(if(severity_ in:anycase ('Critical'), 1, 0)) by host    ← invalid
```

PowerQuery does not accept `if(...)` as an aggregate body. The right idiom is
to pass a predicate directly to `count()`:

```text
| group critical = count(severity_id == 5),
        high     = count(severity_id == 4),
        medium   = count(severity_id == 3),
        total    = count() by host
```

`count(<predicate>)` evaluates the predicate per row and sums the truthy ones.
Works for any boolean expression, including `in:anycase`, `contains`,
`matches`, and arithmetic comparisons.

### `severity_` (and other trailing-underscore fields): SDL reserved-field rewrite

When a parser ingests source data carrying a field name that collides with an
SDL reserved name (`severity`, `status`, `classification`, `category`, etc.),
the field is automatically renamed by appending `_`. The underscored form
`severity_` IS the canonical, queryable field, not a sparse alternate to
`severity`.

There is no non-underscored `severity` field on alert / vulnerability /
misconfiguration / asset / Identity sources. Don't go looking for one. Same
rule applies to `status_`, `classification_`, `category_`, and any other
trailing-underscore field name encountered in raw events. The numeric OCSF
variants (`severity_id` 0-5, `status_id`, `class_uid`) live alongside the
underscored string fields and are usually the better choice for filters.

### `severity_` carries mixed casing: `transpose` produces 8 columns instead of 4

Same source pipeline, different upstream casing, values like `Critical`,
`CRITICAL`, `High`, `HIGH`, `Medium`, `MEDIUM`, `Low`, `LOW` co-exist in the
same `severity_` column.

```text
| group count() by timestamp = timebucket('1h'), severity_
| transpose severity_ on timestamp                 ← produces 8 columns
```

Fix, normalise before grouping:

```text
| let sev = lower(severity_)
| group count() by timestamp = timebucket('1h'), sev
| transpose sev on timestamp                       ← 4 clean columns
```

`lower()` is the working function; `lowercase()` does not exist and returns "Unknown function".

Or skip the string field entirely and use the numeric OCSF `severity_id` for
filters:

```text
severity_id >= 4
| group count() by timestamp = timebucket('1h'), severity_id
| transpose severity_id on timestamp               ← columns are 4, 5
```

### Numeric counters indexed as string, column-type lock, wrap in `number()` as a failsafe

SDL/Scalyr indexes columns at first-write and locks the type. Once a numeric
field has been written as string (because a parser declared `type: "string"` or
the source data has been ingested untyped), the column stays string forever.
Subsequent writes, even from a parser declaring `type: "long"`, get coerced
back to string at index time. Numeric aggregation then returns NaN without an error:

```text
dataSource.name='FortiGate' unmapped.action='close'
| group sessions=count(), bytes_out=sum(traffic.bytes_out)         ← NaN, even though values are populated
| limit 1
```

The values ARE there (you can see them in Event Search), but `sum()` /
`avg()` / `max()` / `>=` predicates can't operate on a string-typed column.

**Failsafe pattern, cast at query time with `number()`:**

```text
dataSource.name='FortiGate' unmapped.action='close'
| let bytes_out_n = number(traffic.bytes_out)
| let bytes_in_n  = number(traffic.bytes_in)
| group sessions=count(),
        bytes_out=sum(bytes_out_n),
        bytes_in=sum(bytes_in_n),
        max_session_bytes_out=max(bytes_out_n) | limit 1
```

`number(x)` returns 0 for null/missing and NaN for unparseable strings, so the
defensive cast is cheap and never breaks already-numeric data. Apply it
preemptively to:

| Field family | Why |
|---|---|
| `severity_id`, `status_id`, `class_uid`, `type_uid`, `category_uid` | OCSF numerics, but column-type can drift between tenants |
| `traffic.bytes_in`, `traffic.bytes_out`, `traffic.packets_in`, `traffic.packets_out`, `unmapped.duration` | The FortiGate marketplace parser declares these as `string`, so the string column lock is common |
| Any vendor field carrying counts or sizes | If a parser ever wrote a non-numeric token (`"-"`, `"unknown"`, blank), the column is locked string |

Same trick works for arithmetic comparisons and sorts:

```text
| let sev = number(severity_id)
| filter sev >= 4
| group n=count() by sev
| sort sev
```

The alternative, `parse "$x{regex=\\d+}$"`, also
works and is slightly more robust against fields like `"42 KB"` (where you
want the digits, not a NaN), but `number()` is shorter and is the
recommended default for OCSF counter fields.

### Bracket array indexing is rejected everywhere: `columns`, `group by` and filters

```text
dataSource.name='alert'
| columns severity_id, resources[0].name, vulnerabilities[0].cve.uid     ← rejected
```

Indexed access (`[0]`) fails in every position with HTTP 400. Do not quote the field name: the parser then treats
`"finding_info.attacks[0].technique.uid"` as a string literal and returns that literal
as the value, so the query appears to succeed and yields one row containing the column
name.

Key access by name is rejected the same way: `obj['key']` (in `let`) and `obj."key"` (in `columns`) return HTTP 400 "Unable to parse the entire query" (regression cases `bracket-key-400`, `dot-quote-columns-400`).

The **wildcard** accessor `[*]` is a different thing and does work as a grouping and
filtering key on the alert stream, as described below.

PowerQuery does not accept `[N]` array indexing in `columns`. The V1 `query`
API (used for schema discovery) flattens nested arrays into display keys like
`resources[0].name`; those flattened keys are NOT valid PowerQuery field
paths.

Fix, for first-element access inside a query, use `array_get` in a `let`:

```text
| let first_resource = array_get(resources, 0)
| let first_resource_name = first_resource.name
```

**On the alert / findings stream, group and filter the entity with the WILDCARD accessor.**
The stream is `dataSource.name='alert' class_uid=99602001` (`finding_info.title` is a flat,
`contains:anycase(...)`-filterable string = the alert name; `metadata.product.name` is one of STAR /
EDR / Identity / CWS / EPP). The alert entity (user or host) is only usable as a `group by` / `filter`
key via the wildcard form `resources[*].name` (and `resources[*].type` for the asset type). The
first-element forms do NOT work as a grouping key here: `resources[0].name` returns HTTP 400 in
`group`/`columns`, `resources.name` returns null, and even `array_get(resources,0).name` cannot be a
group key on this stream. Wildcard values come back JSON-array-wrapped, e.g. `["<user>"]` or
`["<host>"]`, so strip the `[` `]` `"` wrapping when post-processing. The same wildcard form
reads optional MITRE on custom alerts: `finding_info.attacks[*].tactic.uid` / `.name`.

```text
dataSource.name='alert' class_uid=99602001
| filter finding_info.title contains:anycase("SPIKE")
| group hits = count() by entity = resources[*].name, tactic = finding_info.attacks[*].tactic.uid
```

**Probe the shape first: on some tenants `resources` is a JSON string, and then `[*]` returns `[]` without an error.**
Run `| let t = type(resources) | group n=count() by t`. When it says `string`, every
`resources[*].name` is the literal `[]` (one group holding every alert, no error), and
the working accessor is a JSON parse:

```text
dataSource.name='alert' class_uid=99602001
| let entity = json_object_value(array_get(array_from_json(resources), 0), 'name')
| group hits = count() by entity
```

That `let` value is a normal scalar and can be a `group by` key. Regression cases
`alert-resources-string-json-fallback`, `alert-resources-string-wildcard-empty`. The wildcard
accessor also resolves only before the first `group`: after it, `resources[*].name` is
HTTP 400 `undefined field` (regression case `wildcard-accessor-only-before-group`).

For analytics over array fields, prefer top-level scalar fields
(`severity_id`, `finding_info.title`, `metadata.product.name`, `class_name`),
or step out of PowerQuery to the V1 query API which exposes the full event
JSON.

## Escaping

### Regex backslashes eaten

The string literal consumes one level of backslashes before the regex sees it, so a single backslash is dropped without an error: `matches '\s-'` returns the same rows as `matches 's-'`, and `'\bexe\b'` matches nothing (regression case `regex-single-backslash-overmatch`).

```text
src.process.cmdline matches "\d+"         ← reaches the regex as d+
```

Whether a dropped backslash changes the result depends on the next character:

| Single backslash before | Reaches the regex as | Result | `pq_lint` |
|---|---|---|---|
| a letter or digit (`\s`, `\d`, `\b`) | the letter (`s`, `d`, `b`) | wrong rows | `E_REGEX_BACKSLASH` |
| an operator (`\+`, `\(`, `\*`) | the operator | wrong rows (`[a-z]\+[a-z]` matched far more than `\\+`) | `E_REGEX_BACKSLASH` |
| `-` inside `[...]` | a range | wrong rows | `E_REGEX_BACKSLASH` |
| a dot (`\.`) | `.` (any character) | can over-match; often the same rows (regression case `regex-lone-dot-is-any-char`) | `W_REGEX_BACKSLASH` |
| `/`, `:`, `-` outside `[...]` | the same character | same rows (regression case `regex-lone-slash-same`) | none |

Fix: double-escape everywhere except the `$"…"` shorthand, or use a raw string (`r'\s-'`).

```text
src.process.cmdline matches "\\d+"
```

Windows paths, four-ish backslashes for a literal `\`:

```text
tgt.file.path matches '^C:\\\\Windows\\\\Temp\\\\[a-z]{8}\\.tmp$'
```

### Case sensitivity flip

- `contains` and `matches` default to **case-insensitive**. `contains:matchcase`, `matches:matchcase` to make them case-sensitive.
- `in` and `=` (for strings) default to **case-sensitive**. `in:anycase` to make `in` case-insensitive.

If a query "misses" something you can see in the data, check whether case was the issue. `lower(field) contains 'x'` is an alternative when the field isn't suited to `contains:matchcase`.

## Logic

### Null fields

- `field = *` → field is present (non-null).
- `!(field = *)` → field is null / missing.
- `field = null` / `field == null` in a filter that runs before the first `| limit`, `| group` or `| lookup` (the initial filter or an early `| filter` stage), including on a field from `let`, returns HTTP 500 `Illegal value [null]`: use `!(field = *)`. It is accepted in a `| filter` after `| limit`, `| group` or `| lookup`, and on a field a left `join` produced (regression cases `null-eq-filter-500`, `null-eq-after-limit-ok`, `null-eq-after-group-ok`).
- Outside a filter `== null` is accepted: `count(field == null)` counts rows where the field is absent, and `let y = field == null ? 1 : 0` works (regression cases `null-eq-count-valid`, `null-eq-let-ternary-valid`).
- `in (…)` cannot match null. If null should count as a match, use `OR !(field = *)`.

### `NOT f contains 'x'` without parentheses returns 0 rows

The negation applies to the bare field before the comparison, so `NOT src.process.name contains 'svchost.exe'`, `!src.process.name contains '...'`, and `| filter NOT src.process.name = '...'` all return 0 rows with no error. Write `!(src.process.name contains 'svchost.exe')`. Regression cases `not-without-parens-is-silent-zero`, `bang-without-parens-is-silent-zero`.

A related error: a bare field or variable used as the whole predicate (`| filter x`) is read as a text search for that value, not as a truthiness test, and returns 0 rows. Use `| filter bool(x)` (regression case `bare-variable-filter-is-message-contains`).

### `x not in (...)` returns 0 rows or a parse error

With one value `x not in ('a')` returns no error and no rows; with two or more values it is HTTP 400 `Expected ")"` (regression cases `not-in-silent-zero`, `not-in-two-values-400`). In a matched A/B control, `!(x in (...))` returned ~38k rows while the identical predicate written as `x not in (...)` returned 0. Always write the negation as `!(x in (...))`:

```text
event.type = 'Process Creation'
!(src.process.parent.name in ('explorer.exe', 'svchost.exe', 'services.exe'))
```

### `field =:anycase 'val'` returns 0 rows on a structured field

`=:anycase` is not case-insensitive equality on a structured column: on a populated structured field it returns 0 rows, without an error, while `in:anycase` matches. Always use `in:anycase ('val')` even for a single value:

```text
// Wrong: returns 0 rows on the structured field
dataSource.name = 'Okta' user.name =:anycase 'alice@example.com'

// Correct: case-insensitive exact match on the structured field
dataSource.name = 'Okta' user.name in:anycase ('alice@example.com')
```

### `count(x)` counts truthy values (not null, zero, or false)

`count()` counts rows. `count(expr)` counts rows where `expr` is truthy. Zero, `false`, and empty string are falsy; they DON'T count. But null is also falsy, so this matches intuition.

If you want "count of rows where `login_success = false`", write `count(login_success = false)`, not `count(login_success) - count(login_success = true)`.

### `if x = y and z = w` short-circuits, but so does `or`

`||` returns the first truthy *value*, not a boolean. `a || b` with `a = "0"` returns `"0"` (non-empty string, truthy), not a boolean `true`. If you want boolean behaviour, wrap with `bool(…)`.

### `newest()` / `oldest()` after `sort` returns null or wrong results

These functions require the original timestamp ordering of events. If you `sort` (or `group`, or `limit`) before using them, they produce null or wrong results. Use them in the same `group` as the aggregation; don't aggregate in two stages.

## Performance / memory

### "Memory limits" message

```text
213,408 of 37,059,484 matching events (0.576%) were omitted due to memory limits.
```

Intermediate `group` table hit 100,000 rows. Fixes in order of preference:

1. Tighten the initial filter.
2. Group on a lower-cardinality field (group by `host` instead of `(host, cmdline)`, or `net_url_path(url)` instead of full URL).
3. Pre-filter with `| filter … | group 1 by key` as a subquery to prune before the heavy group.
4. Switch to `| top K` (probabilistic).

If all else fails and you need exact numbers over a long range, `| nolimit`, but this is slow and serializes across the tenant.

### Long time range timing out

The query timeout is 5 minutes. If a 30-day query times out:

- Split a LOG export or a moderate-volume mergeable aggregate with `powerquery_run`'s `slices` parameter (up to 15). For a PQ group-by, supply the matching `merge` keys and aggregates; for a LOG file export, `previewRows: 0` and `logRowFormat: "event"` keep the response compact and offline-ready. On saturated ~10^9/day tenants, run narrow sequential 1-day slices instead of parallel ones (see [`lrq-api.md#slicing-decision-matrix`](lrq-api.md#slicing-decision-matrix)).
- Narrow the initial filter (almost always the biggest lever).
- Use `top` instead of `group` on raw event scans (avoid it on `| datasource assets`, where `top` is much slower, 64 s vs 3.7 s measured; use `| group n=count() by ... | sort -n | limit 20`).
- Consider running the query over 7-day chunks sequentially and `savelookup`-ing each into separate tables, then `union`-ing via `dataset`.

Note the chunking suggestion above cannot be spread across separate writers to one table: see
"`savelookup` replaces, it does not append".

### `savelookup` replaces its table, it does not append

Each `| savelookup '<table>'` REPLACES the table's contents: writing
source A then source B to the same table leaves only B's rows. Any design where N flows each
`savelookup` into a shared table keeps only whichever ran last. If you need N producers,
give each its own table and add a merge pass that `| dataset`-unions them into the canonical table
(the merge is cheap, it reads datatables rather than raw events).

`savelookup '<table>', 'merge'` is the in-place alternative:

- **Ungrouped input** is appended: the result holds the new rows first, then the old rows, the columns are the union of both, and a column missing on one side is null. A key present in both appears twice.
- **Input from `group ... by key`** is merged on the group-by columns: existing keys are updated, new keys are added, and keys absent from the new input are kept.

So a table built only by repeated ungrouped merges grows without bound; group the producer's output by its key if you want upsert behaviour.

### A wide `| union` is what gets a query killed, not the time window

Query cost scales with the number of union blocks, roughly 15 execution steps per block, and the
backend terminates long-running queries mid-flight. A per-source union baseline
(`| nolimit` savelookup) on one tenant:

| union blocks | `stepsTotal` | outcome |
| --- | --- | --- |
| 1 | 16 | always completes |
| 3 | 46 | completes (139s) |
| 6 | 91 | **killed at step 58** |

Shortening the window does NOT rescue it: at 6 blocks the same query was killed with a 5-day
window (47s standalone) exactly as with 7 days (86s). Nor is poll interval a factor: fixed 5s, 4s
and 2s polls all completed the same query standalone. **Cap the number of union blocks**, and note
the query completing standalone via the API proves nothing about it surviving inside an HA flow.

When a query IS killed, subsequent polls answer `404 {"code":"not_found"}` on the query token
forever, which is why any HA poll loop needs an explicit 4xx gate (see the hyperautomation skill).

### Reaching for `message contains` on a JSON-blob source

Some data sources (O365 audit, generic webhook ingest, custom HEC sources) keep most fields inside a raw JSON `message` blob rather than as parsed top-level columns. The first instinct is to write `message contains 'value'`, but that forces a substring scan of the entire blob and falls off a performance cliff fast: queries that work at 1 day routinely time out at 7.

Fix: use the multi-field shortcut `* contains 'value'` (or `* matches 'regex'`) in the initial filter. It searches across all indexed fields, including parsed scalars from the source, and is dramatically faster than scanning a single concatenated blob.

```text
// slow: single-column substring scan
dataSource.name='<source>' message contains 'value'

// fast: multi-field index search
dataSource.name='<source>' * contains 'value'
```

Same rule applies to value-anywhere lookups regardless of the source: when a user asks for "all column search", "search all fields", "search all data", or "anywhere in the event", the canonical idiom is `* contains` / `* matches` in the initial filter, not `message contains`.

Three caveats worth remembering:

- `* contains` / `* matches` are cheapest in the **initial** filter: before the first `|`. They are slower in `| filter …` after a pipe, because they run after the scan there. They are not valid in Alerts, and do not use them after a `| group` / `| columns` that has reshaped the row (not tested).
- If the value really only lives inside a JSON blob (e.g., a deeply nested key not exposed as a parsed field), neither `* contains` nor `message contains` will surface it efficiently. Pull rows with a narrower predicate (event type, actor, time slice) and post-process the blob in Python.
- Negation against a JSON blob (e.g., "recipients NOT in `<owned_domain>`") is not expressible inline. Filter by the positive predicate, then post-process to apply the exclusion.

### High-cardinality `by`

Grouping by full URL or full command line yields one row per variant, useless for summaries and likely to hit memory limits. Prefer:

- URL path instead of full URL (`net_url_path(url.address)`).
- `src.process.name` instead of `src.process.cmdline`.
- `src.process.storyline.id` as a "session" key that groups related process lineage.

### `lookup` before `group`

A `lookup` before a `group` is evaluated per-event. When the join key survives the `group` unchanged and output grain is preserved, putting `lookup` after `group` is substantially cheaper (118 s lookup before `group` vs 40 s after, measured on different windows; keep pre-group `lookup` only when a selective lookup must prune rows before an intermediate cap or per-event membership changes the answer):

```text
// ← slower (per-event lookup when key survives grouping)
| lookup os_version from machineinfo by endpoint.name
| group count() by endpoint.name, os_version

// ← faster (per-group lookup)
| group count() by endpoint.name
| lookup os_version from machineinfo by endpoint.name
```

### `lookup` table name and `by` direction

Two ways this returns nothing without an error:

- The table name in `from <table>` is the **literal filename including any extension**. If the file is `/datatables/sid_username.csv`, use `from sid_username.csv`, not `from sid_username`.
- The `by` clause is `lookupColumn = eventField` (lookup-table key column on the left, event field/expression on the right): `by sid = winEventLog.data.event.eventData.subjectUserSid`.

### `| dataset 'config://datatables/...'` requires a leading pipe

`dataset` is a pipeline source command and MUST start with a leading `|`: `| dataset 'config://datatables/<name>'`. Without the leading `|`, `dataset '...'` is parsed as an initial text filter and returns **0 rows**.

### `| dataset` errors: 500 for a bad scheme, 400 for a missing table

Only `config://datatables/<name>` is a valid `dataset` source. Any other scheme, or a bare table name, returns HTTP **500** `No datasets matched the lookup`, which looks like a backend fault but is a query error: do not retry it. A missing table under the right scheme returns HTTP 400 `Lookup table /datatables/<name> does not exist`. Regression cases `dataset-unknown-scheme`, `dataset-missing-table`.

### Automatic lookup deploy fails: "Output value fields are not unique"

When editing `/automaticLookups`, every output value field name must be unique across ALL `lookupSpecs`. Two specs writing the same output field (even keyed on different event fields) returns HTTP 400 `Output value fields are not unique`. Rename the outputs or consolidate to one spec. See `references/automatic-lookups.md`.

## LRQ / engine functions

### `powerquery_run` time parameters: an invalid value falls back to a wider scan

The `powerquery_run` MCP tool exposes two time-scoping parameters:

| Parameter | Valid format | Example |
|---|---|---|
| `hours` | Positive number (decimal ok) | `hours=1`, `hours=0.5` |
| `startTime` / `endTime` | ISO-8601 UTC string | `startTime="2026-05-26T13:00:00Z"` |

**Critical:** the tool does not read an invalid value and does NOT raise an error. It defaults to the last 24 hours or longer. This means:

- `startTime="10 min"`: not ISO-8601, not read → full history scan
- `start_time="10m"`: wrong parameter name, not read → full history scan
- `hours=0.17`: valid (≈ 10 minutes), correctly scoped

When a bare `| group count()` with no `timebucket` dimension runs against an expanded window, it aggregates across ALL SDL history for that source, not just the intended window. The result looks plausible (a single number) but can be off by orders of magnitude.

**Failsafe for time-bounded aggregations:** pass explicit validated UTC `startTime`/`endTime` bounds, and partition by `by bucket = timebucket(timestamp, "10m")`. Then `| sort -bucket | limit 1` returns the most recent bucket (note `timebucket` partitions scanned rows; it does not narrow the scan window on its own):

```text
dataSource.name='MySource'
| group total=count(), field_a=count(some.field != null)
        by bucket=timebucket(timestamp, "10m")
| sort -bucket
| limit 1
```

Run with `hours=1` so the scan window covers at least one complete 10-minute bucket. This enforces the time window at the query level, whatever the time parameters say.

Two annotations on this failsafe:

- The unaliased `timebucket(timestamp, "10m")` group key is accepted by LRQ v2; the output column is named literally (`timebucket(timestamp, "10m")`). An alias (`by bucket=timebucket(timestamp, "10m")`) is still recommended for readability and for other runners.
- `count(some.field)` counts TRUTHY values: rows where the field is 0, `false`, or the empty string are dropped along with nulls. `count(<predicate>)` counts matching rows and is valid, e.g. `count(some.field != null)` for an exact non-null count (`field != null` matches exactly the rows `field=*` matches). `count(field=*)` errors ("Don't understand [*]"), and `count(!(field = *))` is rejected the same way; count absent rows as `count() - count(field != null)`.

### `count_distinct(x)` returns HTTP 400 "Unknown function"

`count_distinct` does not exist on the LRQ/DV engine. Two replacements depending on what you need:

**Approximate (fast):** use `estimate_distinct(x)`. Returns a probabilistic HLL count. Fine for dashboards and thresholds where ±5% error is acceptable.

```text
| group approx_ports = estimate_distinct(dst_endpoint.port) by src_endpoint.ip
| filter approx_ports > 100
```

**Exact (two-stage grouping):** when you need a precise count of distinct values per key, do it in two `group` passes:

```text
// Stage 1: one row per (src, port) pair
dataSource.name='Palo Alto Networks Firewall' dst_endpoint.port=*
| group count=count() by src_endpoint.ip, dst_endpoint.port

// Stage 2: count how many distinct ports each src had
| group distinct_ports=count() by src_endpoint.ip
| filter distinct_ports > 100
| sort -distinct_ports
| limit 1000
```

Stage 1 deduplicates by grouping on the value you want to count; stage 2 counts the resulting rows per key. This gives an exact answer and runs cleanly on the LRQ engine.

---

## Deploying PQ detections

### Choosing between a scheduled rule and an HA watchdog

For a PowerQuery detection the scheduled rule is the usual home: `POST /web/api/v2.1/cloud-detection/rules` with `queryType: "scheduled"` + `queryLang: "2.0"`, the query in `data.scheduledParams.query`.

The scheduled evaluator runs the part of the body before the first `| group` on a pre-aggregated layer and rejects, at create: `dataset` or `datasource` as the source, `savelookup` anywhere, and before the first `group` `now()` / `querystart()` / `queryend()` / `queryspan()`, CIDR and wildcard `lookup`, and an exact `lookup` over a table above 10,000 rows; plus `timebucket` under 30s and a piped body with no `group` at all. The same functions and lookups are accepted after the first `group` (full table and error texts in [detection-rules.md](./detection-rules.md), "Scheduled-rule limits"). It also caps intermediate results near 1,000 rows and cannot build the alert title or description from the result.

When the detection needs any of those, the **HA watchdog** is the supported answer: a scheduled Hyperautomation workflow that runs the query as an ordinary LRQ and posts the alert itself. It carries none of the evaluator's restrictions. The template is `sdl-solutions/assets/ha_watchdog.workflow.template.json`, and the UEBA SILENT / DORMANT detections and ingest-health monitoring are all built this way because the anti-join they need cannot run in a scheduled rule.

See [detection-rules.md](./detection-rules.md) for the full four-way comparison.

### Always use `queryType: "scheduled"` for PowerQuery rule bodies

The combination that works for any PowerQuery (pipe-syntax) rule body is `queryType: "scheduled"` + `queryLang: "2.0"`. The other combinations fail:

| `queryType` | `queryLang` | Result |
|---|---|---|
| `scheduled` | `"2.0"` | **Correct path for PowerQuery rules.** Body goes in `data.scheduledParams.query`. |
| `events` | `"2.0"` | HTTP 400 `Don't understand [\|]`. PowerQuery pipes rejected. |
| `events` | `"2.1"` | HTTP 400 `queryLang: "2.1" is not a valid choice`. |
| `events` | `"1.0"` (default) | S1QL log-search only, no pipes. |

**If `POST /cloud-detection/rules` fails with a feature-not-enabled / unlicensed response on a tenant where the body is otherwise correct, do not retry and do not downgrade to S1QL without telling the user. Tell the user to enable the Scheduled Detections feature on their tenant and try again.** The console path is typically *Settings → Account → Detection / SDL Add-Ons → Scheduled Detections*, and varies by platform version.

### `queryLang` on cloud-detection/rules is NOT the LRQ `queryType`

These are two different fields on two different APIs:

| API | Field | PowerQuery value |
|---|---|---|
| `POST /web/api/v2.1/cloud-detection/rules` | `queryLang` | `"2.0"` (with `queryType: "scheduled"`) |
| `POST /sdl/v2/api/queries` (LRQ) | `queryType` | `"PQ"` |

Do not confuse them. On the LRQ API, `queryType: "2.1"` is invalid. On cloud-detection/rules, the rule is scheduled (`queryType: "scheduled"`), the dialect is PowerQuery (`queryLang: "2.0"`), and the query body lives in `data.scheduledParams.query`, not `data.s1ql`.

---

## Alert-specific issues

### Rule under-counts

The 1,000-row intermediate cap in Alerts means a heavy `group` drops rows without an error. Validate the filter is narrow enough that you'd never exceed 1,000 rows in a reasonable window.

### Rule uses `compare` or a subquery

Scheduled rules do not support subqueries in alert evaluation; `compare` was accepted at create time in probes with firing unverified (see `references/detection-rules.md`). Move correlation logic into a bounded `join` or rewrite as a single-pass `group`.

### Array or very wide string breaks 1 MB

`array_agg(large_string_field)` can blow the 1 MB budget even with < 100 rows. Replace with `any(…)` (one value per group) or cap the array aggressively: `array_agg(…, 20)`.

## Result-quality issues

### Always filter on `field=*` before projecting or inspecting a field

`| limit N | columns field` returns the first N events in the index regardless of whether `field` is populated, most will be null. This makes a field look absent when it isn't.

**Always add `field=*` to the initial filter** to scope to events that actually carry the field:

```text
// Wrong: returns nulls because most events don't have message
dataSource.name='FortiGate' | limit 3 | columns message

// Correct: only events where message is present
dataSource.name='FortiGate' message=* | limit 3 | columns message
```

This rule applies to every field, not just `message`. Whenever you want to inspect, sample, or aggregate a field, include `field=*` in the initial filter. On FortiGate, for example, `message=*` surfaces the raw syslog; without it, every row returns null.

### Empty results from a correct-looking query

Before blaming the query:

1. Time range: are you sure events exist in the window?
2. Data view: `EDR` doesn't have integrated sources; `XDR` does; `All Data` adds Collector.
3. Case: are you using `contains` (ci) or `in` / `=` (cs)?
4. Field name: does the field exist on this schema? Run `dataSource.name='X' field=* | limit 1 | columns field` to confirm it's populated.

Don't keep re-running slightly rephrased versions. If the data isn't there, no rewrite finds it.

### One predicate takes the whole result to zero

A pipeline stage can drop every row while the query still returns HTTP 200, so
the result is indistinguishable from "no such data". Bisect: run the head
predicate alone, then add one pipe at a time, recording the row count at each
step. The stage where the count falls to zero is the cause.

Example: a `matches` regex used to exclude machine accounts took 112,680
matching events to 0 rows, with no error at any point.

```text
<head predicate>                                    → 112,680 events, rows > 0
<head> | group ... by userkey = <field>             → rows > 0
<head> | filter !(<field> matches '\$$') | group... → 0 rows      ← the culprit
```

Prefer `contains:matchcase("x")` over a regex for substring tests. It is easier
to reason about and free of the backslash escaping that Hyperautomation
activation also rejects.

### An age or dormancy threshold longer than the data span can never fire

A "dormant for 30 days" rule against a source holding 23 days of history returns
zero forever, and reads as "no findings" rather than as a misconfiguration.
Measure the span before choosing the threshold:

```text
dataSource.name='X' <field>=*
| group oldest = oldest(timestamp), newest = newest(timestamp), n = count()
| limit 1
```

### Results look plausible but wrong magnitude

Common cause: grouping dropped a field you assumed was still present, or duplicate rows from a `union`. Add `columns` at the end to make the exact shape explicit, then re-inspect.

## Ingest-health validated pitfalls

- `replace_all(...)` returns "Unknown function" on this engine; use `replace(...)`.
- `count(field=*)` and `count(!(field = *))` return "Don't understand [*]"; count non-null rows with a flag: `| let f = (field ? 1 : 0) | group n = sum(f)`. Note the flag idiom is a TRUTHY count: 0, `false`, and the empty string are dropped along with null. For an exact non-null count use a predicate: `count(field != null)` (`field != null` matches exactly the rows `field=*` matches).
- A second `group` cannot reference a field renamed in the first group: after `group ... by source = dataSource.name`, key the next group on `by source`, not `by source = dataSource.name` ("undefined field 'dataSource.name'").
- Do not transpose on `dataSource.name` or a device key (values contain spaces); use honeycomb, single-series time charts, or `grouped_data`.
- `avg()`, `stddev()`, `pct(N, x)` and `p10/p90/p999` all work in `group` (do not treat them as missing).

### A space after a comma in a CSV header becomes part of the column name

A header written `a, b` produces a second column whose name is `b` with a leading space, and its values keep the leading space too. The bare name then returns null or an error depending on where it is used: `| dataset ... | columns a, b` returns `b` as null with no error, while `| lookup b from <table> ...` is HTTP 400 `Column "b" not found in table`. Write CSV headers and values with no padding (`a,b`). Regression cases `lk-csv-header-space-dataset`, `lk-csv-header-space-lookup`.

### A comma in a CSV datatable breaks every query that joins it

`putFile` / `addConfigFile` do **not** validate CSV shape. A free-text column containing a comma
turns a 4-column row into 5, the write returns **200**, and reading the content back shows exactly
what was sent, so neither the write nor a naive verification catches it.

It surfaces later, on unrelated queries:

```text
400 {"code":"invalid_argument",
     "message":"Line 12 has 5 columns instead of 4 columns as defined in the CSV headers"}
```

Every query that `lookup`s the table fails, so one bad row in an exclusion list can disable an
entire detection set at once. The error names the consumer, not the corrupt file, which sends
first-instinct debugging to the wrong place.

Free-text columns (`reason`, `owner`, `notes`) are the usual culprit. Validate the column count
in code before every write, or quote the field: a manual check misses it, because a hand edit can
reintroduce the comma at any time.

### `savelookup` has its own timeout budget

A query whose read half completes can still die in the write:

```text
500 {"code":"internal_server_error",
     "message":"timeout prevented savelookup from completing"}
```

The query is dead server-side, so **re-polling never recovers it**: a retry has to relaunch. A
poll loop that retries on 5xx will burn its whole budget achieving nothing.

### Success does not mean correct

Distinct writes seen returning HTTP success while producing something unusable: a malformed CSV
(200), a duplicate dashboard from a name-addressed write (200), and a workflow that imported
cleanly then failed activation. **HTTP success means "accepted", not "correct".**
Every write needs a semantic read-back: parse the CSV, count the objects, activate the workflow.

### Abandoned queries keep running

Killing a client does not stop an LRQ; it continues consuming backend capacity and starves later
queries on the same tenant. Always `DELETE /sdl/v2/api/queries/{id}` on any exit path that is not a
completion. Related: **a poll-count budget is not a time budget**: each poll can block for the
client timeout, so `max_polls x sleep` badly understates worst-case wall time. Scheduled work needs
an explicit wall-clock deadline.
