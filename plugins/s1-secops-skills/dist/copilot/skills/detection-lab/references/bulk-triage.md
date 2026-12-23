# Bulk triage of existing queries

A batch of existing PowerQueries (a tracker, a hunt library, an export from
another tool) mixes detections with inventory and exploration queries, and
often holds the same query more than once. `scripts/dl_bulk.py` reads the
batch, groups duplicates, names each query's role, and drafts a `dl-spec/1`
for each detection. It runs offline and never touches a tenant.

Query text is never altered. Each row records the SHA-256 of the text exactly
as given, and a spec draft carries the same text in `query` and
`source.originalQuery`.

## Command

```text
dl_bulk.py triage queries.json [--out-dir DIR]
dl_bulk.py triage queries.csv  [--out-dir DIR]
```

Input is a JSON list of objects, or `{"queries": [...]}`. Each object has
`query`, and optionally `id`, `title`, `source` (free text: where the query
came from), and `schedule`, `window`, `threshold`, `severity` as the owner
stated them. A path ending `.csv` is read as CSV with a header row of `id`,
`title`, `query` (the optional columns above are kept when present).

A `.pq` file, or a folder of them, is read as one query per file. The
leading `//` comment block is the header: its first line can name the id and
title (`DL-APP-001 v2 - Title`), and `lookback N min`, `run every N min`, a
`STATUS:` line and an `ATT&CK:` line are recorded under `source.declared`
(a technique followed by "not applicable" is skipped). The rest of the header
is kept as `provenance.headerNotes`. The body is the query, verbatim. A file
with no body (a note pointing at an existing monitor) is reported as
`needs-review`.

A row without an `id` gets `q<n>` (its position). A repeated `id` gets a
suffix (`dup~2`) and a note.

Exit codes: 0 when every row has a role, 1 when any row is `unknown` (route
`needs-review`), 2 on bad input (unreadable file, invalid JSON, not a list, no
rows, a CSV without a `query` column).

## Duplicates

Nothing is merged without being listed. `duplicateGroups` lists every group with its
representative (the first query in input order) and its members.

| Kind | Rule | Effect |
|---|---|---|
| `exact` | The same text once whitespace outside string literals is collapsed and dropped around operators and punctuation. Whitespace inside a literal counts. | The member row carries `duplicateOf` and gets no spec draft. |
| `near` | The same structure once `//` comments are dropped, string and number literals are blanked, keywords and pipe commands are lowercased, whitespace is collapsed, and `columns` and `group ... by` lists are sorted. Field names keep their case. | The member row carries `nearDuplicateOf` and is triaged on its own. The group lists each literal that differs, by position. |
| `related` | Not a duplicate: the same source anchor (`dataSource.name` or `serverHost` value), the same compared fields and the same aggregation (functions, their arguments and by keys), with different logic. A query without a source anchor is never related: shared generic fields group unrelated queries. | The member row carries `relatedTo` and is triaged on its own. Review whether one rule, with the differing values in a list or a lookup, can replace the group. |

Near duplicates often differ only in a threshold, an event ID or a host name.
One rule with the differing values in a list or a lookup usually replaces
them; the spec draft of a near duplicate says so under `unresolved`.

## Roles and routes

Each query gets one role, a written `reason`, and the `signals` that fired.

| Role | When | Route |
|---|---|---|
| `detection` | A single-event filter with specific predicates and no aggregation; an aggregation followed by a condition on its result (`\| group n=count() by user \| filter n > 5`); a filter on looked-up or joined context (`\| lookup ... \| filter !(role = *)`); a declared threshold other than zero; or a declared schedule (the owner calls it a rule) with specific predicates before an aggregation by an entity, where every group is a finding | `spec-draft` |
| `discovery` | An aggregation with no condition after it (`\| group count() by x`, `\| top`, `\| sort -n \| limit 10`), a condition that feeds a final total with no `by`, a `\| dataset` or `\| datasource` view, or no predicate beyond the source anchor and scope fields (with or without `\| columns ... \| limit`) | `dashboard` for an aggregation or dataset view, `hunt-library` for a listing |
| `baseline` | Writes a lookup table (`\| savelookup`) | `context-lookup` |
| `enrichment` | Joins or looks up context (`\| lookup`, `\| join`, `\| union`) and selects no rows by it | `investigation-pivot` |
| `unknown` | No query, a value that is not text, an empty query, an unclosed string literal, or an empty pipe stage | `needs-review` |

How the predicates are read:

- Scope fields do not single out rows on their own: `dataSource.*`,
  `serverHost`, `tag`, `dtest_run`, `event.type`, `event.category`, `site.*`,
  `account.*`, `i.scheme`. A presence check (`field = *`) in the initial filter
  is scope too.
- Any other compared field is a specific predicate, and so is a free-text
  term (a quoted literal on its own) and a quoted field name.
- After an aggregation, a `| filter` is a condition when it names an aggregate
  output (a `group` output or a later `let`) or compares with a number. A
  filter that reads only group-by keys is an exclusion, not a condition.
- Pipes inside string literals and inside parentheses (join and union
  subqueries) do not split stages.

## Rows

Schema `dl-bulk-triage/1`:

```text
{schema, count, unique, duplicateGroups: [...],
 rows: [{id, title, sha256, role, reason, signals, route,
         ruleType?, ruleReason?, ruleNote?, sources, duplicateOf?,
         nearDuplicateOf?, notes?, draftPath?}],
 summary: {byRole, byRoute, byRuleType},
 written?: [...]}
```

`unique` counts rows that are not exact duplicates. `sources` lists each
source anchor the query uses: `dataSource.name` and `serverHost` with `=`,
`==`, `contains`, `matches` or `in`, not negated. A query with no anchor gets
the note "whole-tenant scan".

For a `detection` row, `ruleType` and `ruleReason` come from `dl_classify.py`
run on the spec draft. When presentation stages (`columns`, `sort`, `limit`)
change the type the classifier chooses, `ruleNote` says which type the body
gets without them: a rule body does not need them, and `| limit` caps the
matches a rule can return.

## Spec drafts

With `--out-dir`, each detection that is not an exact duplicate is written as
one JSON file named from a slug of its id and title. An existing file is never
overwritten: a numeric suffix is added (`a-spray-2.json`). `written` lists the
paths.

A draft is `dl-spec/1` with `status: "draft"` and no `fieldCheck`. It holds
the query verbatim, `provenance` (`source`, `importedFrom`, `sha256`,
`importedId`), and `source.declared` with the owner's schedule, window,
threshold and severity exactly as given. Severity is copied only when it is
Low, Medium, High or Critical. Nothing else is defaulted: `unresolved` lists
what the analyst decides.

## Next steps per route

| Route | Next |
|---|---|
| `spec-draft` | The normal stages, L0 to L12 in `SKILL.md`. Field discovery comes first: discover the source, run `dl_intake.py probe`, then `coverage --write`; the payload and proof plan refuse a draft without a passing field check. L1 checks for a platform or custom rule that already covers it. Nothing is a rule until it is proven to fire. |
| `dashboard` | An SDL dashboard panel (sdl-dashboard skill). To make it a detection, add a condition on an aggregate and triage it again. |
| `hunt-library` | A saved hunt (threat-hunter skill). To make it a detection, add specific predicates and triage it again. |
| `context-lookup` | A lookup table refreshed outside rules, one day per run, by a scheduled job (powerquery and hyperautomation skills): a scheduled rule body refuses `savelookup`. Rules and triage read it with `\| lookup`. |
| `investigation-pivot` | A query triage runs for an alert's entity and time: a dashboard panel with an entity parameter, or the description of the rules whose alerts carry that entity (`placement.md`). |
| `needs-review` | Read the reason, fix or drop the item, and triage the batch again. |
