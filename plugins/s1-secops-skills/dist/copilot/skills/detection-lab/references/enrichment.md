# Enrichment intelligence (dl-enrichment-specs/1)

An alert or an investigation step needs context the event does not carry: who the person is, whose device, how sensitive the document, where the data went, what is normal, whether the case is authorized. This layer says **what each piece of context is, where it comes from, who owns it, how fresh and reliable it is, who may read it, and who uses it** before anyone builds a table. `scripts/dl_enrich.py` is offline and stdlib-only; it never queries a tenant and never writes one.

Two files, split the same way as source profiles:

| File | Holds | Where |
|---|---|---|
| `assets/enrichment-specs.json` | Nine tenant-free specs for eight domains, the mechanism catalog, platform limits and native gaps | In the skill. Contains no tenant object name, person, case or identifier; the validator rejects an email or a long identifier |
| `dl-enrichment-binding/1` | Which tenant objects satisfy each spec, and what was actually observed about them | Private, outside the skill (for example `proof-runs/enrichment/`, which is gitignored) |

```text
python <this skill's folder>/scripts/dl_enrich.py validate [--binding B.json] [--require-all]
python <this skill's folder>/scripts/dl_enrich.py matrix --format text
python <this skill's folder>/scripts/dl_enrich.py plan --type departing_employee [--binding B.json]
```

## The specs

| Spec | Domain | Audience | Refresh target | Notes |
|---|---|---|---|---|
| `ENR-IDENTITY` | identity | broad SOC | 24 h | Canonical id, aliases with a basis, department, manager id, account type, privileged flag. No HR attributes |
| `ENR-IDENTITY-HR` | identity | case scoped | 24 h | Employment status and departure date only. A separate restricted overlay, never merged into `ENR-IDENTITY` |
| `ENR-DEVICE` | devices | broad SOC | 6 h | Keys, managed status, OS, posture, owner, identity-to-device map with a basis |
| `ENR-DATA-SENSITIVITY` | data sensitivity | broad SOC | 24 h | Label (kept verbatim), owner, customer-data class, repository tier, application class. No titles or content |
| `ENR-DESTINATION` | destinations | broad SOC | 7 d | Domain to class: corporate, approved partner, personal email, personal cloud, AI service, file transfer, approved app |
| `ENR-BASELINE` | behavioral baselines | SOC restricted | 24 h | Typical volume, apps, devices, destination classes, peer group. Aggregates only; minimum history enforced |
| `ENR-INVESTIGATION-CONTEXT` | investigation context | case scoped | 1 h | Enrollment, case reference, approved scope, expiry, related alerts (resolved at query time) |
| `ENR-THREAT-INTEL` | threat intelligence | broad SOC | 24 h | Indicators, vulnerable assets, findings, independent corroboration count |
| `ENR-TRAVEL` | travel context | case scoped | 24 h | Approved country and window only, resolved per case |

Every spec carries the same governance block, and the validator refuses a spec without it: **source** (systems and which is authoritative), **owner** (role plus `UNASSIGNED` or `ASSIGNED` with a name), **refreshInterval** (ISO 8601 target and maximum staleness, and the mechanism), **reliability** (grade, expectation, failure modes, how to measure), **accessControls** (audience, classification, read and write roles, retention, audit), and **consumers** (investigation types, with behaviours, or detection rule classes, each with a role and the exact fields used).

Owners, reliability and refresh are shipped as expectations. Owners are `UNASSIGNED` and reliability is `UNMEASURED` until a person or a measurement says otherwise. The validator will not accept a measured grade without dated evidence, and `readiness` will not report READY without a named owner on record.

## Reuse before build

Each spec has a `reuseOrder`: native mechanisms first, then existing tenant lookups and identity mappings, then a new table. A binding records the decision for each spec: `REUSE_EXISTING`, `EXTEND_EXISTING`, `NATIVE_ONLY`, `BUILD_NEW` or `BLOCKED`. `BUILD_NEW` must list what was considered or say `noExistingFound`. A candidate object is not ready because it exists: `readiness` needs an OBSERVED and current schema, a named owner, a refresh inside the spec's maximum staleness, a recorded reader audience, and every field mapped to a column or covered natively. Otherwise it is a CANDIDATE and the blockers are listed, grouped by cause.

## Which enrichments are native

The catalog has twelve mechanisms. Each says whether the value **originates** there (`SOURCE`), is **computed** from telemetry (`COMPUTE`) or is only **delivered** (`DELIVERY`). A datatable, a parser rewrite or a workflow carries a value; it never makes a field supported. `dl_enrich.py matrix` classifies each field by its most native origin:

| Support | Meaning | Examples |
|---|---|---|
| `NATIVE` | Works with no object to create | EDR event fields, asset inventory, First Seen and UEBA baselines, alert and case records, vulnerability and indicator lookups, fields a source already writes |
| `NATIVE_WITH_SETUP` | Platform feature, but you must create and maintain something | Baseline statistics refreshed by a job outside the rule |
| `SKILL_PATTERN` | Defined by this skill, not a platform data type | The case authorization context |
| `EXTERNAL_FEED` | Depends on a system outside the platform | Employment status, manager, department, MDM posture, approved destinations, travel approvals, monitoring enrollment |
| `NOT_SUPPORTED` | A platform limit; route around it | See `limits` in the catalog: no `savelookup` in a scheduled rule; exact lookups over 10,000 rows and cidr or wildcard lookups rejected before the first group; entity `role` mapping; hostname binding; IP-keyed staleness |

`nativeGaps` in the catalog lists what has no native home: HR attributes, an approved-travel register, a monitoring-enrollment register with case reference and expiry, a destination catalogue, and classification beyond source labels.

## Minimization and the departure rule

- A field in class `CONFIDENTIAL_HR` or `RESTRICTED_INVESTIGATION` may not be in a broadly readable spec or table (`E_SENSITIVE_BROAD`). An employment or departure attribute must be `CONFIDENTIAL_HR` and `contextOnly` wherever it appears (`E_HR_FIELD`), which is why the overlay is its own spec.
- A detection rule class may not read a sensitive field (`E_RULE_SENSITIVE`). Parser-time lookups are the wrong home for HR or case attributes: they would be stamped permanently onto broadly readable events.
- HR fields can be consumed only by investigation types whose `authorization.hrData` is true (today `departing_employee`, not `monitored_user`). Restricted-investigation fields need `authorization.caseId` in the type's required context (`E_GATE`). The check reads `assets/investigation-types.json`.
- **Departure status is context, not evidence of malicious intent.** A `contextOnly` field may only be displayed or used to scope an investigation (`CONTEXT_DISPLAY`, `INVESTIGATION_SCOPING`). As an alert condition, a suppression, a triage priority or a baseline input it fails validation (`E_CONTEXT_ONLY`). Travel context is bound the same way.
- Missing enrichment is unknown, never negative: no EDR record is not an unmanaged device, no travel record is not a compromise, no baseline is not an anomaly, and unlabelled is not non-sensitive.
- Weak joins stay weak. Alias rows in `ENR-IDENTITY` carry a basis from `cross-source-evidence.md`, and a login-based device map is `ASSOCIATED_DEVICE`.

## Binding a tenant

A binding uses the same claim contract as source profiles: `UNKNOWN` has null value and evidence; `REPORTED` and `OBSERVED` carry `ref`, `observedAt` and `expiresAt`; an expired claim is rejected. It also refuses to point a broadly readable spec at an object presumed sensitive (`E_SENSITIVE_IN_BROAD_SPEC`) and a restricted spec at an object known to be readable by every analyst (`E_EXPOSURE`).

To build one: list `/datatables/`, `/lookups/`, `/automaticLookups` and `/logParsers/` with `sdl_list_files`, record name and version as OBSERVED, leave schema, owner, refresh and readers UNKNOWN until read, and decide each spec. Do not read the contents of an HR or enrollment table to fill in a schema: ask the owner for the column list. Listings are scope-filtered, so an object absent at one scope may exist at another. Reading a datatable through `| dataset` did not work in probing (a bare name returned "No datasets matched the lookup"; the path form timed out), so confirm a read path before promising row counts.

Tests: `tests/test_enrichment.py` (synthetic data only).
