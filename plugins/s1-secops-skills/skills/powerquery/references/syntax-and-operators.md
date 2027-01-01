# Syntax and operators

Full reference for PowerQuery expression syntax. Read when the query needs anything beyond straightforward filtering and grouping.

## Table of contents

1. Boolean / arithmetic operators
2. Text operators: `contains`, `matches`, `in`, `=`, wildcards
3. Shortcut fields (`#ip`, `#hash`, etc.)
4. Identifier rules and escaping
5. Regex dialect and escaping levels
6. Date / time expressions
7. Short-circuit OR behaviour
8. Type coercion rules

---

## 1. Boolean and arithmetic operators

| Operator | Form |
|---|---|
| AND | `a b`, `a and b`, `a AND b`, `a && b` |
| OR | `a or b`, `a OR b`, `a \|\| b` |
| NOT | `!(a)`, `NOT (a)`: always parenthesise a negated comparison (see below) |
| Arithmetic | `+ - * / %` (modulo), unary `-x` |
| Comparison | `< <= > >= == != =` (= is synonym for ==) |
| Ternary | `cond ? then : else` (put spaces around the `:`: it can be parsed as an identifier character otherwise) |

Parentheses work as expected: `a AND (b OR c)`.

**Negation binds tighter than the comparison, so a negated predicate needs parentheses.** `NOT src.process.name contains 'svchost.exe'` and `!src.process.name contains 'svchost.exe'` do not mean "name does not contain": the negation applies to the bare field first, and the query returns 0 rows with no error. `!(src.process.name contains 'svchost.exe')` is the correct form. The same applies to `=` and `in` (regression cases `not-without-parens-is-silent-zero`, `bang-without-parens-is-silent-zero`).

**A bare field or variable is not a truthiness test in `filter`.** `| filter x` is read as a text search for the value, not "x is truthy", and returned 0 rows where `| filter bool(x)` returned every row (regression case `bare-variable-filter-is-message-contains`). Use `bool(x)`, `x = *`, or an explicit comparison. The same holds for `!` before a bare field or `let` variable: `| let priv = net_rfc1918(dst.ip.address) | filter !priv` is a text search and keeps every row (regression case `bang-let-variable-keeps-rows`). Write `| filter priv = false`, `| filter !(priv = true)` or `| filter !(bool(priv))`. `!` before a function call (`| filter !net_rfc1918(dst.ip.address)`) and `!` in `let`, `group` and `columns` negate as expected.

---

## 2. Text operators

### `contains`: substring search

```text
src.process.cmdline contains 'powershell'
src.process.cmdline contains ('powershell', 'pwsh', 'cmd')     // OR of multiple
src.process.cmdline contains:matchcase 'PowerShell'            // case-sensitive
```

Case-insensitive by default. Cannot be used on numeric values. The OR form is much faster than chaining `contains … OR contains …`.

> **queryLang 2.0 vs 1.0 operators in Custom Detection rule bodies.** These are the `queryLang 2.0` operators. The S1QL-1.0 forms are different tokens: `contains:anycase` is the 2.0 spelling of 1.0 `ContainsCIS`, and `in:anycase` replaces 1.0 `In`. Scheduled and correlation rules always run at `queryLang 2.0`; an events rule runs at the `queryLang` it was created with. Set `queryLang: "2.0"` on `events` rules whose filter uses 2.0 operators (`in:anycase`, `contains:anycase`, `starts_with`, `ends_with`, `matches:matchcase`); an omitted `queryLang` is stored as `1.0` and a 2.0 operator then matches nothing. A 1.0 operator such as `ContainsCIS` in a 2.0 body is accepted at create and matches nothing, so write bodies with the 2.0 operators. `powerquery_lint` (or `scripts/pq_lint.py` where Python runs) flags the 1.0 operators (`ContainsCIS`, `StartsWithCIS`, `EndsWithCIS` and `RegExp` as errors, `In (` as a warning), and the MCP refuses a `queryLang: "2.0"` rule body with such an error when the rule is created or updated through `s1_api_post` / `s1_api_put`.

### `matches`: regex

```text
src.process.cmdline matches '\\w+\\.exe'
src.process.cmdline matches ('regex1', 'regex2')               // OR of multiple
src.process.cmdline matches:matchcase 'CaseSensitive'
```

Case-insensitive by default, and an unanchored search: `matches 'owershel'` finds `powershell.exe`, exactly like `contains`. Anchor with `^` and `$` for a whole-value match. Regex has a 1,000-byte ceiling. Double-escape special characters (`\\d`, `\\s`, `\\\\` for a literal backslash). See §5 for escaping levels.

### `starts_with` / `ends_with`: prefix and suffix

```text
src.process.name starts_with 'svc'
src.process.name ends_with '.exe'
src.process.name starts_with:matchcase('Svc')                 // case-sensitive
```

Case-insensitive by default; `:matchcase` makes them case-sensitive. Valid in the initial filter and in `filter` / `let`. They return exactly the same rows as the anchored regex (`matches '^svc'`, `matches '\\.exe$'`) and read more clearly (regression cases `starts-with-*`, `ends-with-*`).

### `in`: exact equals any of

```text
event.login.type in ('NETWORK', 'NETWORK_CLEAR_TEXT', 'CACHED_REMOTE_INTERACTIVE')
severity in (3, 4, 5)                    // numbers / booleans unquoted
event.login.type in:anycase ('network')  // case-insensitive variant
```

Default is case-sensitive (opposite of `contains`). Cannot match null. Quote strings; leave numbers and booleans bare.

`any(f1, f2, ...) in (...)` tests several fields against one list and is true when any of them matches: `any(src.process.name, tgt.process.name) in ('svchost.exe')` returns the same rows as the OR of the two single-field tests (regression case `any-in-literal-list`).

The list can also come from a query: `field in (inner query)`. That is a subquery, with its own rules (one field only, raw fields only, null and empty-inner behaviour); see `commands-reference.md` §14.

### Equality and inequality

```text
endpoint.name = 'DC-1'                   // exact equal (case-sensitive for strings)
event.type = 'Process Creation'          // enum-like fields too: 'process creation' returns nothing
indicator.name != 'RawVolumeAccess'
```

`indicator.name != *` returns HTTP 400. To match events where a field is absent, write `!(indicator.name = *)`.

### Wildcards

There are three distinct `*` idioms; they look similar but mean different things:

```text
// 1. FIELD PRESENCE / ATTRIBUTE WILDCARD
dataSource.name = *                      // "field is present/non-null"; use as query opener or filter
indicator.category = *                   // same pattern; works for any field
!(indicator.category = *)               // field is null / missing

// 2. ALL-COLUMN TEXT SEARCH (cheapest in the initial filter)
* contains 'evil.com'                    // find text in ANY indexed field
* matches 'regex'                        // regex across all indexed fields
$"regex"                                 // shorthand for message matches "regex" (initial filter only)

// 3. EMPTY INITIAL FILTER (all events)
| group ct=count() by event.type         // start with |; no initial predicate means all events
```

Key facts about `*`:

- `*` by itself is NOT a valid filter. `*` alone returns HTTP 400 ("Don't understand [*]"). Never use `*` as the only initial token.
- **`field = *`** (attribute wildcard) checks whether a specific field is present/non-null. Use `dataSource.name=*` as a query-opener for aggregations over all events that have that field.
- **`* contains` / `* matches`** (all-column search) searches across ALL indexed fields. Cheapest in the **initial filter** (before the first `|`). It also works in `| filter …` on raw events, but there it runs after the scan (`event.type='Process Creation' | filter * contains 'svchost'` returns the same count as the initial-filter form; regression case `allfield-search-after-pipe`). Not valid in Alerts; use after `| group` / `| columns` and in dashboards was not tested. Much faster than `message contains` on JSON-blob sources. It also matches SentinelOne's own `alert`, `indicator` and `ActivityFeed` records, which quote the same values: add `!(dataSource.name in ('alert', 'indicator', 'ActivityFeed'))` for telemetry hunts, or group by `dataSource.name` (see `references/pitfalls.md`).
- These two idioms are NOT interchangeable: `dataSource.name=*` checks a specific field for null; `* contains 'value'` searches all fields for a substring.

### Phrasebook: natural-language asks to canonical operator

When a user describes the search in English, the phrasing usually maps to one of a few PQ idioms. Reach for the canonical form on the first draft instead of guessing field names or scanning the raw `message` blob.

| User asks for | Canonical PQ |
|---|---|
| "all column search" / "search all fields" / "search everything for X" / "anywhere in the event" / "wherever it appears" | `* contains 'value'` (in the initial filter, where it is cheapest) |
| "regex across every field" / "pattern match anywhere" | `* matches 'regex'` (in the initial filter, where it is cheapest) |
| "query all events for a source" / "aggregate over all logs" / "group by field across everything" | `dataSource.name=* \| group count=count() by dataSource.name`: field presence as opener |
| "is this field set" / "rows where X is populated" | `field = *` |
| "field is missing / null / empty" | `!(field = *)` |
| "field equals one of these values" (case-sensitive) | `field in ('a','b','c')` |
| "field equals one of these values" (case-insensitive) | `field in:anycase ('a','b','c')` |
| "find the substring, case doesn't matter" | `field contains 'value'` |
| "find the substring, exact case" | `field contains:matchcase 'Value'` |
| "OR over several substrings on one field" | `field contains ('a','b','c')` |
| "all events" / "no filter" | start the query with `\|` (empty initial filter); never use `*` alone |

Three common mistakes the phrasebook prevents:

- "Search all data" sounds like a scope instruction (every site, all time) but is almost always a field-coverage instruction (every column). Map to `* contains`, not to a wider time range or `tenant=true` request body.
- Reaching for `message contains 'value'` for value-anywhere lookups is a performance cliff on JSON-blob sources. `* contains 'value'` indexes across parsed fields and is dramatically faster. See `references/pitfalls.md` → "Reaching for `message contains` on a JSON-blob source".
- Confusing `field=*` (attribute wildcard / field-is-present check) with `* contains 'value'` (all-column text search). They are different operators: `dataSource.name=*` is a null check on one field; `* contains 'value'` searches all fields for a substring.

---

### `any()` / `all()`: one predicate across several fields

```text
| filter any(src.process.name, tgt.process.name) = 'svchost.exe'      // true if either field matches
| filter all(src.process.name, tgt.process.name) contains '.exe'      // true only if both match
```

They return the same rows as the explicit OR / AND (regression cases `any-fieldset-predicate`, `all-fieldset-predicate`). Use them in the initial filter or a `filter` before the first `group`. They are not expressions: inside `let` they are read as the `any()` aggregate and fail with HTTP 400 `'any' is a grouping function` (regression case `any-not-allowed-in-let`).

The field list takes bare names. A quoted name, such as `any(actor.email, 'Source User')`, returns HTTP 400 `Expected ")"` (regression case `any-quoted-field`). For a name with a space, leave it unquoted and escape the space: `any(actor.email, Source\ User) contains 'x'` parses (regression case `any-escaped-space-field-runs`).

### Triple-quoted strings

`"""..."""` holds single and double quotes without escaping: `let t = """it's "both" quotes"""` (regression case `triple-quoted-string`). Useful for regexes and command lines full of quotes.

---

## 3. Shortcut fields

Preceded by `#`, these search across multiple related fields at once. Only valid for *field names*, not command names.

| Shortcut | Matches |
|---|---|
| `#cmdline` | All process command-line fields |
| `#dns` | All DNS request/response fields |
| `#filepath` | All file path fields |
| `#hash` | Any MD5, SHA1, or SHA256 field |
| `#ip` | All IP address fields (src / dst / endpoint / etc.) |
| `#md5` | All MD5 fields |
| `#name` | All process name fields |
| `#sha1` | All SHA1 fields |
| `#sha256` | All SHA256 fields |
| `#storylineid` | All storyline ID fields (src, tgt, src.parent, tgt.parent, osSrc, etc.) |
| `#uid` | All UID fields |
| `#username` | All process user fields |

```text
#hash = '44d88612fea8a8f36de82e1278abb02f'         // find an IOC hash anywhere
#ip = '198.51.100.7'                                 // any IP match
#storylineid = 'F5BA787CED1FF38A' | limit 100
```

Shortcuts work in EDR and XDR data views. They are not supported for command names (so `| group … by #name` is invalid).

---

## 4. Identifier rules

- Identifiers can contain `.`, `-`, `_`, and `:`. A hyphen is OK inside a name (`k8s-controller`) but will be read as subtraction if separated by spaces.
- Colons inside a ternary need spaces: `cond ? a : b` (without spaces the `:` can be mistaken for part of an identifier).
- To escape other punctuation in a field name, precede with a backslash: `field\#name`.
- Strings use single or double quotes; escape embedded quotes with backslash: `"with \"nested\" quotes"`.
- Numbers can include underscores for readability: `1_000_000`, `1_048_576`.
- Comments start with `//` and run to end of line: `let x = 1  // this is a comment`.

---

## 5. Regex dialect and escaping levels

The engine uses `java.util.regex` semantics (also compatible with Python `re`):

- **Lookaheads (`(?=…)`, `(?!…)`) and named groups (`(?<name>…)`) are accepted** by `matches` (regression cases `regex-lookahead-accepted`, `regex-lookahead-negative-control` and `regex-named-group-accepted`). Lookbehinds were not tested. They cost more than plain patterns, so keep them out of high-volume initial filters where a simpler pattern works.
- **Lazy quantifiers (`.*?`, `+?`) are accepted and match lazily** (regression case `regex-lazy-is-lazy`). A negated character class (`[^"]*`) is still cheaper and clearer.
- For back-references in replacements use positional groups: `$1`, `$2` in `replace()` and SDL parsers, `\1`, `\2` in agent parsers.
- Default is case-insensitive. Append `:matchcase` for case-sensitive.
- Max regex length: 1,000 bytes.

### Escaping levels

Double-escaping is the norm because the string literal passes through two parsers (one for the PQ string, one for the regex engine).

| Intent | In `$"regex"` shorthand | In `field matches "regex"` |
|---|---|---|
| Digit | `\d` | `\\d` |
| Literal backslash | `\\` | `\\\\` |
| Literal dot | `\.` | `\\.` |
| Windows path `C:\Windows\Temp\xxxx.tmp` | n/a (shorthand is for message field) | `^C:\\\\Windows\\\\Temp\\\\[a-z]{8}\\.tmp$` |

Rule of thumb: *if you're using `matches` against a field, double every backslash*. The only place single-escaping works is the `$"…"` shorthand (which only searches the `message` field).

In some edge cases (parser Redaction Rules, some nested contexts), you'll see four backslashes (`\\\\`). Test escaping in-console before committing to it.

### Character classes, quantifiers, and anchors

Standard PCRE-style: `\d \w \s \D \W \S`, `[a-z] [^a-z]`, `+ * ? {n} {n,m} {n,}`, `^ $`, `|` for alternation, `(…)` for groups.

---

## 6. Date / time expressions (Search view)

When specifying a time range in Event Search (and implicitly for PowerQuery time pickers), these formats are accepted:

- Relative: `4 hours`, `3d`, `1w`, `5m`, `30s`. Abbreviations: `s sec secs second seconds / m min mins minute minutes / h hr hrs hour hours / d day days`.
- Absolute: `10:30 AM`, `14:30`, `March 3`, `4 Mar 2023`, `2022-10-11T10:45:00+0800` (ISO), `Monday UTC`, `1346261004000` (ms since epoch).
- Time-span shortcut: `From=3d To=+16h` means "16-hour window starting 3 days ago".
- Start is inclusive; End is exclusive. Leave End empty to mean "now".

When calling `powerquery_run` with `startTime` / `endTime`, pass ISO-8601 with an explicit offset: `2026-04-19T06:00:00Z` or `2026-04-19T06:00:00-04:00`. For a range relative to now, pass `hours` instead.

---

## 7. Short-circuit OR returns the first truthy value

`||` and `OR` don't return booleans; they return the first truthy operand. Falsy values: `null`, `0`, `false`, `""`, `NaN`. Everything else is truthy (including `"0"` and `"false"`; those are non-empty strings).

```text
| let first_name = preferred_name || legal_name || 'Unknown'
```

This is handy for coalescing. It returns a value, not a boolean, so wrap it in `bool()` when you need a boolean.

---

## 8. Type coercion rules

The engine works with booleans, 64-bit floats, UTF-8 strings, and null.

- **Arithmetic**: yields `NaN` unless both inputs are numbers. Exception: `+` with at least one string argument converts the other to string and concatenates.
- **Comparison**: numbers compare numerically, strings compare lexicographically, booleans compare with `false < true`, two nulls are equal. Mixed types produce undefined results, coerce explicitly with `number(x)` or `string(x)`.
- **Boolean context**: `null`, `0`, `""` → false. Everything else → true. Use `bool()` to be explicit.

In `group` and `let`, a reference to a field not present in an event yields `null` (not an error).

**String-to-number comparison is lenient on raw fields and strict after `group`.** In the initial filter and in `filter` on a raw field, `dst.port.number = '443'` matches the same rows as `dst.port.number = 443` (regression case `scan-phase-coerces-string-number`). After `group` (or on a computed value) the comparison is strict: `| group n=count() by p=dst.port.number | filter p='443'` returns 0 rows with no error while `filter p=443` returns the row (regression case `post-group-comparison-is-strict`). Inside `count()` the comparison is strict too: `count(src.process.pid > '0')` returns 0 while `count(src.process.pid > 0)` counts the rows, and `count(src.process.pid != '8652')` counts every row (regression case `agg-quoted-number-zero`); `in ('8652')` converts. A number computed by `let` is strict as well: after `let x = number(src.process.pid)` (or `len()`, arithmetic, a number literal), `filter x > '0'` returns 0 rows and `filter x != '5'` keeps every row, while a `let` that only copies a field (`let p = src.process.pid`) converts (regression case `let-computed-quoted-number`). Compare with matching types after aggregation, inside `count()` and on computed values: numeric literal, or `number(x)`. `powerquery_lint` and `scripts/pq_lint.py` warn on all three shapes (`W_POST_GROUP_QUOTED_NUMBER`, `W_AGG_QUOTED_NUMBER`, `W_LET_QUOTED_NUMBER`).
