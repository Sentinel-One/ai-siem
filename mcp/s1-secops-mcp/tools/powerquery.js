/**
 * PowerQuery tools: powerquery skill
 *
 * Tools:
 *   powerquery_run            Run a PowerQuery via the LRQ API
 *   powerquery_schema_discover Discover field schema for a data source via V1 query
 *   powerquery_enumerate_sources List all data sources active in SDL (session init)
 *   powerquery_lint           Check a PowerQuery with the pre-flight lint, without running it
 */

import { lrqRun } from '../lib/s1.js';
import { v1Query } from '../lib/sdl.js';
import { slicedRun, MAX_SLICES } from '../lib/slicing.js';
import { writeOutput, serialiseRows, resolveOutputPath } from '../lib/output.js';
import { lintPowerQuery, lintRefusal, PQ_LINT_VERSION } from '../lib/pq-lint.js';
import { summarizeRows, summaryOptions, SUMMARY_DEFAULTS } from '../lib/result-summary.js';

// Issue #111: shared by every LRQ-backed tool so the scope contract is stated once.
const LRQ_SCOPE_DESC = 'Scope: "<accountId>", "<accountId>:<siteId>", a comma-separated list of account ids, or "all". On a token that reaches more than one account a query with no scope (and no S1_SCOPE default) is refused before it runs (scope_required, with the reachable accounts); ask the user which account or site, never pick one yourself. "all" runs across every account and is only for an explicit user request; above S1_MAX_TENANT_ACCOUNTS (default 100) it is refused unless the operator set S1_ALLOW_TENANT_WIDE=true. An account or list is sent as tenant:false + accountIds; a site adds a site.id=\'<siteId>\' term to the initial filter (the LRQ API has no site field), shown in effectiveQuery: for a leading | join or | union the term goes into every subquery, and | datasource vulnerabilities / misconfigurations get | filter siteId=\'<siteId>\'. scopeApplied in the response reports what was applied and how many accounts it covers. Lookup tables (| dataset, | lookup) are per scope, and the S1-Scope header, sent for one account or site, picks that copy. A site scope is refused only for | datasource alerts, which has no site column (use uam_list_alerts with scopeType SITE). Omit to use the configured S1_SCOPE.';

const OUTPUT_FILE_DESC ='Optional absolute path on the machine running this MCP server. When set, the FULL result is written there (.csv, .jsonl/.ndjson, or JSON for any other extension) and the response carries a summary plus a configurable preview (5 rows by default), so bulk results do not pass through the context window. Must be inside S1_OUTPUT_DIRS (default: home and temp directories). Refuses to overwrite unless overwrite is true. Files are created mode 0600. Under the Docker launcher only the folder set with `install --output-dir` is shared with the host (Windows: pass paths under `/output`); if none is set, tell the user to run it rather than writing elsewhere.';

/** schema_discover's startTime ("24h", "7d", "30m" or an ISO date) + optional endTime as an LRQ window. */
export function schemaWindow(startTime = '24h', endTime) {
  let end;
  if (endTime) {
    const et = new Date(endTime);
    if (!Number.isNaN(et.getTime())) end = et.toISOString().replace(/\.\d+Z$/, 'Z');
  }
  const m = /^\s*(\d+(?:\.\d+)?)\s*([mhd])\s*$/i.exec(String(startTime));
  if (m) {
    const n = Number(m[1]);
    const unit = m[2].toLowerCase();
    return { hours: unit === 'd' ? n * 24 : unit === 'h' ? n : n / 60, ...(end ? { endTime: end } : {}) };
  }
  const t = new Date(startTime);
  if (!Number.isNaN(t.getTime())) {
    return { startTime: t.toISOString().replace(/\.\d+Z$/, 'Z'), ...(end ? { endTime: end } : {}) };
  }
  return { hours: 24, ...(end ? { endTime: end } : {}) };
}

const MAX_PREVIEW_ROWS = 50;

function toLogEvent(row) {
  const values = row?.values;
  if (!values || typeof values !== 'object' || Array.isArray(values)) return row;
  const session = row.serverInfo;
  const sessionFields = session && typeof session === 'object' && !Array.isArray(session) ? session : {};
  return { timestamp: row.timestamp, severity: row.severity, values: { ...sessionFields, ...values } };
}

function logClockBounds(rows) {
  let minKey = null;
  let maxKey = null;
  let observedStart = null;
  let observedEnd = null;
  let undatedRows = 0;
  for (const row of rows) {
    const raw = row?.timestamp ?? row?.values?.timestamp ?? row?.values?.['event.time'] ?? row?.values?.time;
    if (raw === null || raw === undefined || raw === '') {
      undatedRows++;
      continue;
    }
    const str = String(raw).trim();
    let key;
    if (/^-?\d+$/.test(str)) {
      key = BigInt(str);
    } else {
      const ms = Date.parse(str);
      if (Number.isNaN(ms)) {
        undatedRows++;
        continue;
      }
      key = BigInt(ms) * 1000000n;
    }
    if (minKey === null || key < minKey) { minKey = key; observedStart = str; }
    if (maxKey === null || key > maxKey) { maxKey = key; observedEnd = str; }
  }
  return { observedStart, observedEnd, undatedRows };
}

/** Rows as flat objects for a column summary: a LOG match becomes {timestamp, ...its fields}. */
function summaryRows(rows, queryType) {
  if (queryType !== 'LOG') return rows;
  return rows.map(r => {
    const e = toLogEvent(r);
    return e && typeof e.values === 'object' && e.values ? { timestamp: e.timestamp, ...e.values } : r;
  });
}

/** Write a result to outputFile and return a compact summary instead of the rows. */
function persist(result, rows, outputFile, overwrite, previewRows) {
  const out = writeOutput(outputFile, serialiseRows(outputFile, rows, result), { overwrite: overwrite === true });
  const { rows: _r, matches: _m, ...rest } = result;
  const clockSummary = result.queryType === 'LOG' ? logClockBounds(rows) : {};
  return {
    ...rest,
    ...clockSummary,
    outputFile: out.path,
    bytesWritten: out.bytes,
    sha256: out.sha256,
    rowsWritten: rows.length,
    ...(previewRows === null ? {} : { preview: rows.slice(0, previewRows) }),
  };
}

export const tools = [
  // ─── powerquery_enumerate_sources ─────────────────────────────────────────
  {
    name: 'powerquery_enumerate_sources',
    description: `MANDATORY SESSION INIT: Run the standard data-source enumeration query to discover every dataSource.name, dataSource.vendor, and dataSource.category active in this SDL tenant. Always call this at the start of every session before writing any hunt queries. Results are environment-specific and can change between sessions as integrations are added or removed. Never assume sources from a prior session.`,
    inputSchema: {
      type: 'object',
      properties: {
        hours: {
          type: 'number',
          description: 'Lookback window in hours when startTime/endTime are not specified (default 24). Increase to 168 (7d) if the last 24h had low volume.',
          default: 24,
        },
        startTime: {
          type: 'string',
          description: 'Optional ISO-8601 UTC start time for a fixed historical window, e.g. "2026-04-20T00:00:00Z".',
        },
        endTime: {
          type: 'string',
          description: 'Optional ISO-8601 UTC end time for a fixed historical window, e.g. "2026-04-21T00:00:00Z".',
        },
        scope: {
          type: 'string',
          description: LRQ_SCOPE_DESC,
        },
      },
      required: [],
    },
    async handler({ hours = 24, startTime, endTime, scope } = {}) {
      const query = `| group UniqueDataSourceNames = array_agg_distinct(dataSource.name),
        UniqueVendors = array_agg_distinct(dataSource.vendor),
        UniqueCategories = array_agg_distinct(dataSource.category)
| limit 1000`;
      const result = await lrqRun(query, { hours, startTime, endTime, scope });
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── powerquery_run ────────────────────────────────────────────────────────
  {
    name: 'powerquery_run',
    description: `Run a SentinelOne PowerQuery against the Singularity Data Lake using the LRQ API. The LRQ API is async; this tool handles the full launch-poll-cancel lifecycle and returns results. Use for threat hunting, telemetry analysis, dashboard panel validation, and STAR rule testing. Auth: Bearer <jwt> (same token as mgmt API). Time range defaults to last 24 hours if startTime/endTime are omitted. SDL INGEST-METERING ROWS ARE EXCLUDED BY DEFAULT: every ingest writes receive-time accounting rows (tag='logVolume', fields metric/value/path1) under the source's own dataSource.name, which inflate per-source counts and make a silent source look live. The tool ANDs \`tag != 'logVolume'\` into the initial filter (rows with no tag are kept) and returns effectiveQuery. It is not added when the query mentions logVolume, or opens with | datasource, | dataset, | join (any type: left, inner, outer, sql) or | union. Set includeMetering true to send the query unchanged, e.g. for ingest-volume or licence analysis. The console's XDR view already hides these rows; All Data does not. NUMBERS: integers beyond 2^53 (17-19 digit ids, nanosecond timestamps) are returned as exact strings, not rounded numbers; aggregates such as sum(), min() and max() come back from SDL as floats and stay numbers. PRE-FLIGHT LINT: a PQ query is checked before it is sent. A query with a known fault (one that SDL rejects, such as sort n desc or | head, or one that returns wrong rows without an error, such as a single backslash in a matches regex or x not in (...)) is refused with each rule, what it does and the fix, and nothing runs. Fix the query, or pass skipLint true to send it unchanged. Warnings (valid queries that are usually not what was meant) come back in lint.findings alongside the result. LOG queries are not linted. SUMMARY: set summary true to keep raw rows out of the response: it returns the row count, the column list, per-column stats (type, null count, distinct count up to summaryDistinctCap, the summaryTopN most frequent values with counts, min and max for numeric columns, where numeric strings count as numbers) and a sample of summarySampleRows rows (default ${SUMMARY_DEFAULTS.sampleRows}, at most ${SUMMARY_DEFAULTS.maxSampleRows}). With outputFile the full rows go to the file and only the summary comes back. Works with slices and merge (the merged rows are summarised) and with LOG (each event's fields are the columns).`,
    inputSchema: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: 'The PowerQuery string. Use pipe-separated commands: | filter | group | sort | limit | columns. Three distinct wildcard idioms; use the right one: (1) FIELD PRESENCE / ATTRIBUTE WILDCARD: field=* means "field is present/non-null", e.g. dataSource.name=* | group count=count() by dataSource.name; use this as a query-opener or whenever you need "all events that have this field". (2) ALL-COLUMN TEXT SEARCH: * contains \'value\' or * matches \'regex\' in the initial filter (before the first |) searches ALL indexed fields; use when the user asks to find text anywhere in the event, e.g. dataSource.name=\'MySource\' * contains \'evil.com\'. Dramatically faster than message contains. (3) EMPTY FILTER (all events): start with | and no initial predicate, e.g. | group ct=count() by event.type. Do NOT use bare * alone as the initial filter; that returns HTTP 400 ("Don\'t understand [*]"). Beyond filtering, | datasource <name> [from <dataset>] reads SentinelOne-managed inventory (assets, alerts, vulnerabilities, misconfigurations, metering; e.g. | datasource assets from \'surface/identity\') and | savelookup \'<name>\' persists the result as a reusable lookup table (see references/datasource-command.md in powerquery).',
        },
        startTime: {
          type: 'string',
          description: 'ISO-8601 UTC start time, e.g. "2026-04-20T00:00:00Z". If omitted, defaults to (now - hours) ago.',
        },
        endTime: {
          type: 'string',
          description: 'ISO-8601 UTC end time, e.g. "2026-04-21T00:00:00Z". If omitted, defaults to now.',
        },
        hours: {
          type: 'number',
          description: 'Lookback window in hours when startTime/endTime are not specified (default 24).',
          default: 24,
        },
        maxRows: {
          type: 'number',
          description: 'Client-side cap on rows returned (default 1000). Not a hard backend limit: the LRQ engine returns as many rows as the query\'s own `| limit N` asks for (live-verified 2026-07-29: a `| limit 20000` query returned 20,000 rows in one response). Raise this to match a large `| limit`; the real ceiling is LRQ response size, not a fixed 5000.',
          default: 1000,
        },
        scope: {
          type: 'string',
          description: LRQ_SCOPE_DESC,
        },
        queryType: {
          type: 'string',
          enum: ['PQ', 'LOG'],
          description: 'PQ (default): a PowerQuery pipeline. LOG: raw event search; `query` is a filter expression only (no pipes), e.g. dataSource.name=\'Okta\' * contains \'jdoe\', and the response carries every parsed field per event in `matches`. Use LOG for evidence-grade exports, full-event forensic timelines and S1QL-style hunts (the Deep Visibility replacement). The server caps LOG at logLimit rows (max 5000); truncatedByServerCap=true means the window held more, so slice it.',
        },
        logLimit: {
          type: 'number',
          description: 'LOG only: server-side row cap per query or slice (default and max 5000).',
        },
        slices: {
          type: 'number',
          description: `Split the window into N equal time slices (2-${MAX_SLICES}) run in parallel, then combine. Use for windows over ~24h, where one query is slow or times out (30 days: ~5 s as 15 slices vs 21-40 s unsliced, identical totals). For PQ group-by results also pass merge; without merge the slice rows are concatenated. Only mergeable aggregates (count, sum, min, max) may be merged; estimate_distinct, avg, percentiles, top and savelookup are refused.`,
        },
        merge: {
          type: 'object',
          description: 'With slices on a PQ aggregate: how to combine rows across slices. keys = group-by columns; sum = columns to add (count() results are sums); min / max = columns to take the min / max of. Example: {"keys":["dataSource.name"],"sum":["count"]}.',
          properties: {
            keys: { type: 'array', items: { type: 'string' } },
            sum: { type: 'array', items: { type: 'string' } },
            min: { type: 'array', items: { type: 'string' } },
            max: { type: 'array', items: { type: 'string' } },
          },
        },
        outputFile: { type: 'string', description: OUTPUT_FILE_DESC },
        overwrite: { type: 'boolean', description: 'Allow outputFile to replace an existing file.' },
        previewRows: {
          type: 'number',
          description: `With outputFile, return this many rows in the preview (default 5). Zero returns only the file summary. Counts are rounded down and limited to 0 to ${MAX_PREVIEW_ROWS}.`,
        },
        logRowFormat: {
          type: 'string', enum: ['lrq', 'event'],
          description: 'LOG only. "lrq" (default) returns the original match. "event" returns timestamp, severity and values for offline readers. Session fields from serverInfo are included in values, with event fields taking precedence. Applies to inline results, files and previews.',
        },
        includeMetering: {
          type: 'boolean',
          description: 'Send the query unchanged, including SDL ingest-metering rows (tag=\'logVolume\'). Omit, or false, to exclude them (the normal case). Set true only for ingest-volume, data-usage or licence questions.',
        },
        skipLint: {
          type: 'boolean',
          description: 'Send a PQ query even when the pre-flight lint finds an error. Leave unset normally: a refusal names the rule and the fix, and every error rule is a measured rejection or wrong result. Use it only when the user wants the query run as written (for example to reproduce an error); the findings are still returned in lint.findings.',
        },
        summary: {
          type: 'boolean',
          description: `Return a column summary instead of the rows: rowCount, columns, columnStats (per column: type number, string, boolean, object, mixed or empty; nullCount, counting null, absent and empty string; distinct, counted up to summaryDistinctCap with distinctCapped true past it; top, the most frequent values with counts; min and max for number columns, exact for integers, with numericStrings true when some values were numeric strings) and sample (the first summarySampleRows rows). Every row the engine returned is summarised, not only maxRows. With outputFile the full rows are written to the file and the response carries the summary in place of the preview. Default false.`,
        },
        summarySampleRows: {
          type: 'number',
          description: `With summary: how many rows to include as a sample. Default ${SUMMARY_DEFAULTS.sampleRows}, 0 to ${SUMMARY_DEFAULTS.maxSampleRows}.`,
        },
        summaryTopN: {
          type: 'number',
          description: `With summary: how many most frequent values to list per column. Default ${SUMMARY_DEFAULTS.topN}, 1 to ${SUMMARY_DEFAULTS.maxTopN}.`,
        },
        summaryDistinctCap: {
          type: 'number',
          description: `With summary: stop counting new distinct values per column at this number (distinctCapped is then true, distinct is a lower bound and top is approximate). Default ${SUMMARY_DEFAULTS.distinctCap}.`,
        },
        edrStrict: {
          type: 'boolean',
          description: 'For SentinelOne EDR queries: send scheme=edr so an unknown or wrongly cased field (e.g. Endpoint.name) fails with HTTP 400 "Unknown EDR field" instead of silently returning 0 rows. Correct fields return the same rows. A 400 here means fix the field name, not retry. Leave unset for non-EDR sources.',
        },
      },
      required: ['query'],
    },
    async handler({ query, startTime, endTime, hours = 24, maxRows = 1000, scope, includeMetering, edrStrict, queryType = 'PQ', logLimit, slices, merge, outputFile, overwrite, previewRows, logRowFormat, skipLint, summary, summarySampleRows, summaryTopN, summaryDistinctCap }) {
      const common = { startTime, endTime, hours, scope, includeMetering: includeMetering === true, edrStrict: edrStrict === true, queryType, logLimit };
      const n = slices === undefined || slices === null ? 1 : Number(slices);
      if (!Number.isInteger(n) || n < 1 || n > MAX_SLICES) throw new Error(`slices must be a whole number between 1 and ${MAX_SLICES}`);
      if (merge && n < 2) throw new Error('merge only applies with slices >= 2');
      if (previewRows != null && !outputFile) throw new Error('previewRows only applies with outputFile');
      if (previewRows != null && !Number.isFinite(previewRows)) throw new Error('previewRows must be a finite number');
      const wantSummary = summary === true;
      if (!wantSummary && (summarySampleRows != null || summaryTopN != null || summaryDistinctCap != null)) {
        throw new Error('summarySampleRows, summaryTopN and summaryDistinctCap only apply with summary: true');
      }
      if (wantSummary && previewRows != null) throw new Error('previewRows does not apply with summary: the summary carries its own sample (summarySampleRows)');
      const sumOpts = wantSummary ? summaryOptions({ sampleRows: summarySampleRows, topN: summaryTopN, distinctCap: summaryDistinctCap }) : null;
      if (logRowFormat != null) {
        if (queryType !== 'LOG') throw new Error('logRowFormat only applies with queryType "LOG"');
        if (!['lrq', 'event'].includes(logRowFormat)) throw new Error('logRowFormat must be "lrq" or "event"');
      }
      // Validate the output path BEFORE running the query, so a refused path costs nothing.
      if (outputFile) resolveOutputPath(outputFile, { overwrite: overwrite === true });

      // Pre-flight lint (PQ only: every rule was measured on PowerQuery, none on LOG filters).
      // Runs on the query as written, before the metering or scope rewrite.
      const findings = queryType === 'PQ' ? lintPowerQuery(query) : [];
      if (skipLint !== true) {
        const refusal = lintRefusal(findings);
        if (refusal) throw new Error(refusal);
      }
      const withLint = out => (findings.length ? { ...out, lint: { skipped: skipLint === true, findings } } : out);

      let result;
      let rows;
      if (n > 1) {
        result = await slicedRun(query, { ...common, slices: n, merge });
        rows = result.rows;
      } else {
        // With outputFile or summary, keep every row the engine returned; maxRows caps the inline response only.
        result = await lrqRun(query, { ...common, maxRows: outputFile || wantSummary ? Number.MAX_SAFE_INTEGER : maxRows });
        rows = queryType === 'LOG' ? result.matches : result.rows;
      }

      // Summary: describe every row with column stats and a small sample; the rows stay out of
      // the response (and go to outputFile when one is given).
      const columnSummary = () => summarizeRows(summaryRows(rows, queryType), { columns: queryType === 'LOG' ? undefined : result.columns, ...sumOpts });

      if (outputFile) {
        if (logRowFormat === 'event') {
          rows = rows.map(toLogEvent);
          result = { ...result, [n > 1 ? 'rows' : 'matches']: rows, logRowFormat };
        }
        if (wantSummary) {
          const sum = columnSummary();
          return JSON.stringify(withLint({ ...persist(result, rows, outputFile, overwrite, null), summary: sum }), null, 2);
        }
        const preview = Math.max(0, Math.min(MAX_PREVIEW_ROWS, Math.floor(previewRows ?? 5)));
        return JSON.stringify(withLint(persist(result, rows, outputFile, overwrite, preview)), null, 2);
      }

      if (wantSummary) {
        const sum = columnSummary();
        const { rows: _r, matches: _m, ...rest } = result;
        return JSON.stringify(withLint({ ...rest, rowCount: rows.length, summary: sum, ...(logRowFormat ? { logRowFormat } : {}) }), null, 2);
      }

      // Inline response: apply the maxRows cap BEFORE event-shaping so sliced runs do not
      // convert thousands of rows that will be discarded from the inline reply.
      if (n > 1 && rows.length > maxRows) {
        const slicedInline = rows.slice(0, maxRows);
        const shaped = logRowFormat === 'event' ? slicedInline.map(toLogEvent) : slicedInline;
        result = {
          ...result,
          rows: shaped,
          rowCount: maxRows,
          rowsTruncatedInline: true,
          ...(logRowFormat === 'event' ? { logRowFormat } : {}),
          note: `${rows.length} rows; showing the first ${maxRows}. Pass outputFile to keep them all.`,
        };
      } else if (logRowFormat === 'event') {
        rows = rows.map(toLogEvent);
        result = { ...result, [n > 1 ? 'rows' : 'matches']: rows, logRowFormat };
      }
      return JSON.stringify(withLint(result), null, 2);
    },
  },

  // ─── powerquery_lint ───────────────────────────────────────────────────────
  {
    name: 'powerquery_lint',
    description: `Check a PowerQuery with the same pre-flight lint that powerquery_run applies, without running it and without any call to the tenant. Returns every finding (rule, severity, message, fix) and wouldRefuse: true when powerquery_run would refuse the query (an error-severity finding: a query SDL rejects, such as sort n desc or | head, or one that returns wrong rows without an error, such as x not in (...) or a single backslash in a matches regex). Other severities (warning, info) are valid queries that are usually not what was meant, or hints; counts gives the number per severity. Use it while writing a hunt, a Custom Detection rule body or a dashboard panel: the same lint runs when a rule is created or updated through s1_api_post / s1_api_put and when a dashboard is saved through sdl_create_dashboard / sdl_put_file. Clean is not proof the query is right: the lint knows only measured faults, so run the query to confirm it returns what you expect. LOG filters are not linted, as on powerquery_run.`,
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'The PowerQuery to check, as you would pass it to powerquery_run.' },
        queryType: {
          type: 'string',
          enum: ['PQ', 'LOG'],
          description: 'PQ (default) lints the query. LOG returns no findings, because powerquery_run does not lint LOG filters.',
        },
      },
      required: ['query'],
    },
    async handler({ query, queryType = 'PQ' } = {}) {
      if (typeof query !== 'string') throw new Error('query must be a string');
      if (!['PQ', 'LOG'].includes(queryType)) throw new Error('queryType must be "PQ" or "LOG"');
      const findings = queryType === 'PQ' ? lintPowerQuery(query) : [];
      const refusal = lintRefusal(findings);
      const counts = {};
      for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
      return JSON.stringify({
        lintVersion: PQ_LINT_VERSION,
        queryType,
        linted: queryType === 'PQ',
        wouldRefuse: refusal !== null,
        counts,
        findings,
        ...(refusal ? { refusal } : {}),
        ...(queryType === 'LOG' ? { note: 'LOG filters are not linted: every lint rule was measured on PowerQuery.' } : {}),
      }, null, 2);
    },
  },

  // ─── powerquery_schema_discover ────────────────────────────────────────────
  {
    name: 'powerquery_schema_discover',
    description: `Discover the field schema for a specific SDL data source by fetching raw event JSON via the V1 query endpoint. PowerQuery's default projection only returns timestamp+message; V1 query returns full event attributes so you can see what field names are actually present. Use this before authoring any hunt query or dashboard panel against a non-OCSF source. The V1 endpoint is deprecated (sunset Feb 2027) but is still the only way to get full event JSON per-source. SDL ingest-metering rows (tag='logVolume', fields metric/path1/value) share the source's dataSource.name and are excluded from the sample; excludedMeteringRows reports how many were dropped. When V1 returns no events (an unscoped V1 query on a global or multi-account token returns none at all), the tool falls back to an LRQ LOG search with the same scope, which also returns every parsed field per event; "via" in the response says which path produced the sample ("v1-query" or "lrq-log").`,
    inputSchema: {
      type: 'object',
      properties: {
        dataSourceName: {
          type: 'string',
          description: 'Exact dataSource.name value (case-sensitive, as returned by powerquery_enumerate_sources).',
        },
        maxEvents: {
          type: 'number',
          description: 'Number of sample events to retrieve (default 5, max 50).',
          default: 5,
        },
        startTime: {
          type: 'string',
          description: 'Lookback string or ISO date, e.g. "24h", "7d", or "2026-04-20T00:00:00Z" (default "24h").',
          default: '24h',
        },
        endTime: {
          type: 'string',
          description: 'Optional ISO-8601 UTC end time for a fixed historical window, e.g. "2026-04-21T00:00:00Z". Passed to both V1 query and the LRQ LOG fallback.',
        },
        scope: {
          type: 'string',
          description: 'Optional scope, "<accountId>" or "<accountId>:<siteId>". Schema discovery is scope-filtered: a source present at one site may be absent at another, so discover at the scope you will query. With a global or multi-account token, pass the account the user named; the LRQ fallback applies it as tenant:false + accountIds plus a site.id term for a site.',
        },
      },
      required: ['dataSourceName'],
    },
    async handler({ dataSourceName, maxEvents = 5, startTime = '24h', endTime, scope }) {
      // Escape backslashes first, then single quotes, to keep tenant-defined
      // source names from breaking (or altering) the V1 filter expression.
      // Quote-only escaping let a trailing backslash neutralise the added
      // escape (e.g. name\' -> \\' which re-opens the string).
      const safeName = String(dataSourceName).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
      const filter = `dataSource.name=='${safeName}'`;
      const wanted = Math.max(1, Math.min(maxEvents, 50));
      // Over-fetch, then drop SDL ingest-metering rows (tag='logVolume': metric,
      // path1, value) client-side. They share the source's dataSource.name, so an
      // unfiltered sample can be partly or wholly metering and report a schema the
      // source does not have. Measured 2026-10-03: 42-64% of rows on 4 sources.
      // Done client-side so no V1 filter syntax is assumed.
      // One window for both paths. V1 reads a relative startTime ("24h") back from
      // NOW, while the LRQ fallback counts it back from endTime, so with an endTime
      // the relative span is resolved here to an absolute start and both get it.
      if (endTime && Number.isNaN(new Date(endTime).getTime())) {
        throw new Error(`endTime "${endTime}" is not a valid ISO-8601 date (e.g. "2026-04-21T00:00:00Z").`);
      }
      const win = schemaWindow(startTime, endTime);
      const v1Window = win.endTime
        ? { startTime: win.startTime ?? new Date(Date.parse(win.endTime) - win.hours * 3600 * 1000).toISOString().replace(/\.\d+Z$/, 'Z'), endTime: win.endTime }
        : { startTime, endTime };
      const result = await v1Query(filter, { maxCount: Math.min(wanted * 10, 500), ...v1Window, scope });

      const all = result.matches || [];
      const isMetering = m => m?.attributes?.tag === 'logVolume';
      let excludedMeteringRows = all.filter(isMetering).length;
      let matches = all.filter(m => !isMetering(m)).slice(0, wanted);
      let via = 'v1-query';
      let scopeApplied;
      let fallbackError;
      if (matches.length === 0) {
        // Issue #111: on a global (multi-account) token an UNSCOPED V1 /api/query
        // returned 0 matches for every source while LRQ held millions of events
        // (with an account scope V1 answered normally). Fall back to an LRQ LOG
        // search, which returns every parsed field per event (127 for SentinelOne,
        // measured) and applies the same scope.
        try {
          const lr = await lrqRun(filter, { ...win, queryType: 'LOG', logLimit: Math.min(wanted * 10, 500), maxRows: wanted, scope });
          // Session-level attributes (account.id, site.id, serverHost ... for addEvents and
          // agent-shipped data) come back under serverInfo, not values; both are queryable.
          const lrMatches = (lr.matches || []).map(m => ({ attributes: { ...(m.serverInfo || {}), ...(m.values || {}) } })).filter(m => Object.keys(m.attributes).length);
          if (lrMatches.length) {
            matches = lrMatches.slice(0, wanted);
            excludedMeteringRows = 0; // LRQ already filtered tag='logVolume'
            via = 'lrq-log';
            scopeApplied = lr.scopeApplied;
          }
        } catch (e) {
          // A refused fallback must not hide the V1 answer; report both.
          fallbackError = String(e?.message || e).slice(0, 400);
        }
      }
      if (matches.length === 0) {
        const message = excludedMeteringRows > 0
          ? `Only ingest-metering rows (tag='logVolume') were found for this source in the window (${excludedMeteringRows} excluded), so no event schema could be sampled. Try a longer startTime like "7d".`
          : 'No events found in the specified time range (V1 query and the LRQ LOG fallback). Try a longer startTime like "7d", or check the scope.';
        return JSON.stringify({ dataSourceName, message, excludedMeteringRows, ...(fallbackError ? { fallbackError } : {}) }, null, 2);
      }

      // Extract field names from first event
      const firstAttrs = matches[0]?.attributes || {};
      const allFields = new Set();
      matches.forEach(m => Object.keys(m?.attributes || {}).forEach(k => allFields.add(k)));

      return JSON.stringify({
        dataSourceName,
        via,
        ...(scopeApplied ? { scopeApplied } : {}),
        sampleEventCount: matches.length,
        excludedMeteringRows,
        confirmedFields: Array.from(allFields).sort(),
        firstEventAttributes: firstAttrs,
        allSampleAttributes: matches.map(m => m.attributes),
      }, null, 2);
    },
  },
];
