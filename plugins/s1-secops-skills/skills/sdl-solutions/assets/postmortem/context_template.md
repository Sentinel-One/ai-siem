# Investigation context

## Incident questions

Record the case ID, requesting role, audience, deadline and decisions the report should support. Cite the record or interview for each reported fact. Give UTC times and retain the original time zone for statements from responders.

## Hosts and authority to collect

| Host and role | Account and site | Console agent ID and EDR UUID | UTC interval | Source |
| --- | --- | --- | --- | --- |
| | | | | |

Record any reinstallation, duplicate hostname or change of group during the incident. Identify the scope approved for a fleet hunt and for the baseline before the incident.

## Collection record

From Claude Cowork or Claude Code, submit each plan item's `tool` and `arguments` to `s1-secops-mcp`. When the case has a different path on the MCP server, pass its absolute path as `--mcp-case-dir`. The local case and the MCP output directory must refer to the same shared files.

Save inline console responses to the plan item's `outputFile`. Run `plan-console` again for subsequent pages and threat IDs. Resolve the complete `console/agent_lookup.json` export with `resolve-agents --input` and cite the sanitized candidates in `console/agents.json` (case file, not shipped). Record the scope, snapshot date and any unavailable pages.

For a completed PowerQuery, pass its `label`, `purpose`, exact query, UTC bounds, scope and local `inputFile` to `ingest-pq`. The full JSON export carries the MCP diagnostics. If only JSONL rows are available, pass the status and match count from the receipt. For an error, record `--status ERROR --error` with the same query and bounds. Record an observed empty result with `--match-count 0`.

When an export identifies a default scope set by the MCP server, use that account or site with `--scope` for subsequent plans. The log records the applied scope. Its `effectiveQuery` field, when supplied, captures server-added filters. If a submitted query contains a credential, the log masks it and sets `query_redacted`.

An `inputReady` plan item already has a private staging export awaiting ingestion. Ingestion removes its managed staging file after writing redacted evidence, the query log and the manifest. An independently supplied input file stays with its owner. For a capped or partial host collection, rerun `plan-queries` with shorter `--slice-hours`, or ingest smaller intervals using the original parent label. Cite the successful evidence paths in `events/manifest.json` (case file, not shipped). Problem samples and open intervals qualify any coverage claim.

## Console and baseline evidence

| Question | Observation and UTC date | Source file, event or record ID |
| --- | --- | --- |
| Which protect/detect settings and inherited exclusions applied? | | |
| How did platform and custom rules, threats, and alert or case history explain the response? | | |
| What did the separately filtered INFORMATIONAL alert read return? | | |
| Which applications, compiles, service accounts and maintenance jobs were routine? | | |
| Which shell sessions, isolation actions or file transfers did responders perform? | | |

Record how each configuration snapshot relates to the settings in force at incident time. Use an activity or change record to date a policy change.

## Candidate storylines

| Host | Storyline ID | First observed UTC | Event ID and artifact | Interpretation | Corroborating or contrary evidence |
| --- | --- | --- | --- | --- | --- |
| | | | | | |

Trace each host separately. For a cross-host claim, identify the shared process, identity, network tuple or artifact and cite both records. Distinguish a connection attempt, an established connection and evidence of data transfer.

## Gaps and outstanding questions

Record the missing source, host and exact UTC interval, how the gap affects the conclusion, and which record could resolve it. Use roles in report material and keep identifying source details in the private case.
