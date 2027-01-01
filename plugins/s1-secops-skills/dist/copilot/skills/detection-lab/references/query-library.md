# Query library rationalization (`dl_library.py`)

Use this when you hold a large export of dashboard queries (a canonical library
with stable query ids) and need to decide, with evidence, which are detection
candidates, which are reusable investigation queries, and which are duplicates,
overlaps or broken. It does not replace the single-detection stages L0 to L12:
a query it recommends still goes through intake, the field gate, lint, proof and
the write gate one at a time.

The tool is offline and stdlib only. It reads the library and local evidence
files. It never calls the tenant and never edits the library: every result is
written beside it, keyed by canonical id.

## Stages

| Step | Command | Output |
|---|---|---|
| 1. Verify | `verify LIB [--workbook X.xlsx] [--sheet-export master.csv]` | Ids resolve; occurrence hashes match; workbook or Sheet text equals the library; saved searches recomputed against canonical queries. Exit 1 on any difference. |
| 2. Field evidence | `schema-ingest RAW --out-dir DIR` | Keeps only field names from a `powerquery_schema_discover` result. Sample values are tenant data and are dropped. |
| 3. Coverage index | `coverage-index --custom-rules F --platform-index F --workflows F --notes F --out IDX` | Comparison index over STAR rules, platform rules and Hyperautomation workflow names, with the scope gaps stated. |
| 4. Select | `select LIB` | Deterministic pilot: per source family, a Codex detection candidate, an investigation query, a parameter variant and an ambiguous query. |
| 5. Batch | `batch LIB --work DIR [--ids F] [--schema-dir DIR] [--coverage-index IDX] [--stop-after N]` | `DIR/ledger.jsonl` and `DIR/cache/`. Checkpoints per record, resumes after a stop, and reuses cache entries until the query text, analyzer version, a schema file or the coverage index changes. |
| 6. Probes | `probes LIB --ids F` | Population probes marked `PENDING_APPROVAL`. The tool prints them and never runs them. |
| 7. Review | `report LIB --work DIR --reviews R.json [--csv out.csv]` | Validates a reviewer's conclusions against the ledger; writes a CSV with addresses redacted. Exit 1 on any problem. |

## What the batch decides, and what it does not

The batch records facts and leads. A person (or a reviewing agent that read the
query) records conclusions, in a separate file, so Codex's original label and
the reviewed label never overwrite each other.

- **Structure** (`structuralClass`): event listing, aggregate, subject
  investigation, threshold shape, correlation shape, enrichment, filter
  fragment, visualization, or unverified/broken. A threshold shape says the
  query has a `filter` on an aggregate. It does not say the threshold is right.
- **Validity versus fit**: `lint_query(q, None)` findings decide
  UNVERIFIED_OR_BROKEN. Findings that only apply if the query became a
  scheduled rule are kept apart as `ruleFit`, so a dashboard query is not
  called broken for being a dashboard query.
- **Field verification**: matched on the query's own selector.
  `serverHost='okta'` and `dataSource.name='Okta'` are different feeds. A
  schema for another feed of the same product appears as a hint
  (`otherFeedSchemas`), never as verification. A field present in a small
  sample is `DISCOVERED_IN_SAMPLE`, not VERIFIED: population and co-occurrence
  with the event type still need an approved probe (`dl_intake.py coverage`).
- **Existing coverage**: the batch may say only `POSSIBLE_OVERLAP`,
  `NO_LEAD_FOUND` or `UNKNOWN`. It matches rare literals and tokens from the
  query against rule text, with a document-frequency filter so common words do
  not match everything. `PARTIAL_OVERLAP` and `CONFIRMED_EXISTING` need a
  reviewer who read the rule's logic, and the review must name it in
  `comparedRule`. `NO_MATCH_IN_REVIEWED_SCOPE` is likewise a reviewer's
  statement, bounded by `scopeGaps` in the index.

## Review record

Required keys (validated by `report`): `canonicalId`, `behavior`,
`securityRelevance`, `existingCoverage {class, comparedRule?}`,
`implementationType`, `requiredFields`, `expectedFalsePositives`,
`correlation`, `hyperautomation`, `optimization`, `outstandingValidation`,
`classification`.

`classification` is one of STRONG_DETECTION_CANDIDATE, REUSABLE_INVESTIGATION,
CONTEXTUAL_ENRICHMENT, CORRELATION_CANDIDATE, HYPERAUTOMATION_OPPORTUNITY,
EXISTING_DETECTION_OVERLAP, REDUNDANT_OR_OBSOLETE, UNVERIFIED_OR_BROKEN.

## Rules that carry over from the Lab

- A field is never assumed. Dashboard queries often select legacy `serverHost`
  feeds while the live `dataSource.name` feeds are OCSF-shaped; check the
  feed the query actually selects.
- A query that returns rows is not an alert that fires. Rule proof stays in
  L8 and L9.
- A download, export or share is not exfiltration. Separate user-initiated
  from automated activity before a candidate is called strong.
- Tier B (lower thresholds for authorized monitored users) needs the
  authorization source named. The batch never assumes it and never proposes
  enabling it.
- Keep the working folder, ledger, schemas and any rule exports outside Git
  (`proof-runs/`). They hold tenant data. Reports redact hard-coded addresses.
- Dashboard consolidation from this tool is content overlap only. It has no
  usage or ownership data, so it can propose a review, never a retirement.
