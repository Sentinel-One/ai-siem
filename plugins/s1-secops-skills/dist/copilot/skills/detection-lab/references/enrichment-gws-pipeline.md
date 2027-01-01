# Google Workspace download enrichment pipeline

Turns one row of the sensitive browser-retrieval detection (`DL-GWS-007` in `assets/gws-enrichment-mappings.json`) into a `dl-enriched-investigation/1` record that an analyst, Hyperautomation or SOC alerting can consume.

```text
detection row ──► queries (read-only steps) ──► evidence bundle ──► enrich ──► record
                    dl_enrich_gws.py queries      saved by caller    dl_enrich_gws.py enrich
```

Files: `scripts/dl_enrich_gws.py`, `assets/gws-enrichment-mappings.json` (field to support class), `assets/enrichment-risk-policy.json` (weights and thresholds), `assets/gws-binding.example.json` (binding shape). In the source repo, not shipped in the plugin: `tests/fixtures/enrichment-gws/` (26 synthetic cases), `tests/fixtures/enrichment-gws-expected/example-record.json` (synthetic example output), `tests/test_enrich_gws.py`.

## Reuse

| Need | Reused | Not rebuilt |
|---|---|---|
| Detection | the sensitive browser-retrieval detection, unchanged. Rows from the daily (`DL-GWS-003`) and hourly (`DL-GWS-003b`) download tiers are accepted as inputs | no new download rule |
| External-share follow-on | the external share detection, narrowed to one user | |
| Proxy-upload follow-on | the proxy upload hunt, narrowed to one user and to the reference destination list | |
| Identity, workstation, MDM | the tenant's existing directory-derived, workstation and MDM datatables, bound privately | no new table |
| Source profiles, evidence index, investigation types | `dl_select`, `dl_evidence_index`, `investigation-types.json` rules for monitored users | |

## Binding: discovered sources, tables and fields

`queries` reads no source name, table name or field name of its own. Every anchor and field comes from a private binding file built from schema discovery on your tenant (`--binding B.json`). Start from `assets/gws-binding.example.json`; its placeholders are refused until you replace them.

```json
{
  "sources": {
    "drive": {"anchor": "<PowerQuery predicate>", "fields": ["<discovered field>", "..."], "fieldMap": {"<canonical name>": "<tenant name>"}},
    "acl":   {"anchor": "...", "fields": ["..."], "fieldMap": {}},
    "web":   {"anchor": "...", "fields": ["..."], "fieldMap": {}}
  },
  "identity":    {"name": "<datatable>", "columns": ["<discovered column>", "..."], "fieldMap": {}},
  "workstation": {"name": "<datatable>", "columns": ["..."], "fieldMap": {}},
  "mdm":         {"name": "<datatable>", "columns": ["..."], "fieldMap": {}}
}
```

| Step | Reads | Canonical fields (rename with `fieldMap`) |
|---|---|---|
| `identity` | `identity` table | `email_addr`, `ldap_person.employee_type`, `account_status`, `ldap_person.employee_uid`, `ldap_person.manager.email_addr` |
| `device` | `workstation` table | `email`, `agent.uuid`, `endpoint.type`, `endpoint.os` |
| `device_mgmt` | `mdm` table | `owner.email_addr`, `is_managed`, `is_compliant` |
| `classification`, `baseline` | `drive` source | `id.applicationName`, `event.name`, `actor.email`, `actor.applicationInfo.applicationName`, `event.originating_app_id`, `event.doc_id`, `classificationLabel` |
| `external_share` | `acl` source | `event.type`, `event.name`, `actor.email`, `event.target_user`, `event.doc_id` |
| `web_upload` | `web` source | `http_request.http_method`, `actor.user.email_addr`, `dst_endpoint.hostname`, `http_request.length` |

Gate rules:

- A step runs only when its source has an `anchor` (or its table has a `name`) and every field it reads, after `fieldMap`, is in that source's `fields` (or the table's `columns`). Otherwise the step is emitted as skipped, and `why` names the source and the exact missing fields.
- A table bound as a bare string has no discovered columns, so its step is skipped with that reason.
- An anchor is one predicate: it must not contain a pipe, newline, backtick, backslash or comment (`//`, `/*`), its quotes and parentheses must balance, and no `<...>` placeholder may remain. The command wraps it in parentheses, so an `or` inside it cannot widen the step. A table name and a `fieldMap` target must be plain names. Anything else stops the command with an error.
- Vocabulary values of Google Workspace and HTTP (`drive`, `download`, `acl_change`, `change_user_access`, `POST`, `PUT`) are written into the queries as literals. Labels and destination hosts come from the risk policy.
- `drive` and `acl` may share one anchor when both event kinds live in the same source.

## Field support

Full table in `assets/gws-enrichment-mappings.json`. The shipped file carries no tenant evidence: entries are REPORTED or UNKNOWN until you run the population probe on your tenant. Summary:

| Field | Class | Note |
|---|---|---|
| actor, document, owner, label, network, 30-day history | NATIVE | a label value of `unknown` means unlabelled, not low sensitivity |
| Identity, account type | LOOKUP | service and admin rows may have no employee uid |
| Identity to workstation | LOOKUP | coverage varies by tenant; no match is UNKNOWN |
| MDM managed and compliant | LOOKUP | null is UNKNOWN; not enrolled is not "unmanaged by the company" |
| Baseline | COMPUTED | no UEBA baseline table is assumed; peer baseline BLOCKED |
| Share and upload follow-on | NATIVE | tied to user and time only, never to the downloaded documents |
| Device id on the download | BLOCKED | Drive download events carry no device id |
| Alias map, HR status, customer-data class, destination approval | BLOCKED or EXTERNAL | no verified source |
| Monitored-user enrollment | BLOCKED | authorization comes from the case, never from a lookup table |
| Confirmed external transfer | BLOCKED | no receipt-grade source |

## Record rules

- Five evidence categories stay separate: collection, download, external share, transfer attempt, confirmed external transfer. The last is `NOT_ESTABLISHED` unless a verified receipt is supplied.
- Missing evidence is `UNKNOWN`, `UNAVAILABLE`, `STALE` or `INSUFFICIENT_HISTORY`, never zero and never "unmanaged". A skipped step reaches `enrich` as `SKIPPED`, and the section or part it feeds is `UNAVAILABLE`.
- The subject is a hash key. Addresses appear only with `--include-identifiers`. Manager, hire date, location, names and document titles are never selected.
- `risk.priority` orders analyst attention. It is not a finding and `disposition` is always `PENDING_ANALYST_DISPOSITION`. HIGH needs share, upload or receipt evidence; collection and download alone cap at MEDIUM.
- All weights and thresholds are policy parameters, labelled `parametersValidated: false`. Tune them against analyst verdicts before relying on them.
- The off-network signal is not evaluated until the policy lists the corporate proxy ASNs.
- Destination classes are an unreviewed public reference list: an upload to a listed class is a lead. A host that is corporate on your tenant (for example corporate webmail) must not be on that list.

## Departure policy

Departure status is context. It never fires a signal and never creates a finding. The policy carries a `departureModifier` that could raise priority by one step when verified, authorized departure context sits beside real suspicious behaviour. It is **off**. Even with `enabled: true` and a complete approval record it stays blocked with `POLICY_CONFLICT_SPEC_FORBIDS`, because `ENR-IDENTITY-HR` marks departure fields context-only and `dl_enrich.py validate` rejects `TRIAGE_PRIORITY` for them. Enabling it needs, in order: a written approval from the program owner and HR, an amendment of the spec and validator, and a policy change. Fixtures 17, 18 and 19 pin this behaviour.

## Readiness

READY in `dl_enrich.py` terms needs an observed current schema, a named owner, a known refresh time and known readers. Nothing ships as READY: owners and refresh times are set per deployment, and the binding's discovered fields are the schema evidence.

| Domain | Status until proven on your tenant |
|---|---|
| Data sensitivity (label, share) | NATIVE once the `drive` and `acl` fields are discovered; measure label coverage |
| Behavioural baseline (computed) | COMPUTED; needs the policy's minimum active days |
| Identity | CANDIDATE: owner and refresh are set per deployment |
| Devices | CANDIDATE: workstation coverage varies by tenant |
| Destinations | PARTIAL: no approved-destination list |
| Investigation context | BLOCKED until a case authorization source exists |
| Threat intelligence, travel context | NOT STARTED |

## Running it

1. Discover the Drive, access-change and web proxy sources and the three lookup tables on your tenant; write the binding.
2. `dl_enrich_gws.py queries --user EMAIL --start ISO --end ISO --binding B.json` prints the steps. Run the ones that are not skipped through the SentinelOne tools, in parallel; the MDM lookup and the 30-day baseline are the slowest, so run them only for rows that reach the priority queue.
3. Save each step's result as `{status: OK|EMPTY|ERROR|SKIPPED, rows, observedAt, lookupAsOf}` under its step id in a `dl-enrichment-evidence/1` bundle.
4. `dl_enrich_gws.py enrich --event row.json --evidence bundle.json [--auth auth.json]` writes the record; `validate-record` checks it.

A workstation lookup with no match can return one all-null row; the builder ignores it.

## Consumers and integration

- **Sensitive browser-retrieval detection**: run `queries` per row, execute steps, `enrich`, attach the record to the alert or case note.
- **Daily and hourly download tiers**: same, with the window passed by the caller; their rows lack ASN and labels.
- **Hyperautomation**: a workflow that triggers on the alert, calls the steps, runs `enrich`, and posts `risk.priority`, `risk.scenarios` and `gaps` as a note. Deploying it needs approval.
- **Monitored users**: pass a case authorization object (`caseId`, `subjectKey`, `scopes`, `monitoredUser.enrolled`, `expiresAt`). Absent, expired or for another subject means UNKNOWN or not authorized.

## Prerequisites for full coverage

1. Owners and refresh times for the three lookups; without them confidence stays LOW and nothing is READY.
2. A confirmed corporate proxy ASN list to turn on the off-network signal.
3. An approved-destination list; until then uploads are leads.
4. A verified alias map for subjects with several domains.
5. A production monitored-user authorization source.
6. Receipt-grade evidence for confirmed transfer.
7. Approval to deploy any monitor, change routing, or deploy a Hyperautomation workflow.
