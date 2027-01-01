/**
 * Management Console API tools: mgmt-console-api skill
 *
 * Tools:
 *   s1_api_get              Generic GET against S1 Mgmt Console REST API
 *   s1_api_post             Generic POST against S1 Mgmt Console REST API
 *   s1_api_put              Generic PUT against S1 Mgmt Console REST API
 *   s1_api_delete           Generic DELETE against S1 Mgmt Console REST API
 *   s1_api_patch            Generic PATCH against S1 Mgmt Console REST API
 *   purple_ai_alert_summary Get a Purple AI natural-language summary for a specific UAM alert
 *   purple_ai_query         Ask Purple AI a natural-language question (answer and/or PowerQuery)
 *   uam_list_alerts         List/search UAM alerts via GraphQL
 *   uam_get_alert           Get full alert details (indicators, notes, history)
 *   uam_add_note            Add analyst note to an alert
 *   uam_set_status          Update alert status (NEW, IN_PROGRESS, RESOLVED), verified
 *   uam_set_verdict         Set the analyst verdict, verified
 *   uam_assign_alert        Assign an alert to a console user, or unassign it, verified
 *   uam_available_actions   What actions this alert allows (isDisabled + reason)
 *
 * The three write tools send the console's exact alertTriggerActions request
 * (HAR 2026-10-07) and re-read the alert to prove the change.
 *
 * purple_ai_query returned in 1.6.0 with the request shape that works for API tokens (see
 * purpleLaunchQuery in lib/s1.js). purple_ai_investigate (aiInvestigation/run) still needs a
 * browser session and is not exposed.
 */

import { guardAlertsInMdrCases } from '../lib/cases.js';
import { writeOutput, resolveOutputPath } from '../lib/output.js';
import { checkRuleWrite } from '../lib/save-checks.js';
import {
  apiGet, apiGetBinary, apiPost, apiPut, apiDelete, apiPatch, purpleAlertSummary, purpleLaunchQuery,
  uamListAlerts, uamGetAlert, uamAddNote, uamSetStatus, uamSetVerdict, uamAssignAlert, uamAvailableActions, alertScope,
  UAM_STATUSES, UAM_ANALYST_VERDICTS,
} from '../lib/s1.js';

// Optional scope override shared by the UAM write tools. Default: the alert's
// own account, read from the alert, which is what the console sends.
const UAM_WRITE_SCOPE_PROPS = {
  scopeIds: {
    type: 'array',
    items: { type: 'string' },
    description: 'Optional. Scope ids for the write. Default: the alert\'s own account (read from the alert), exactly what the console sends.',
  },
  scopeType: {
    type: 'string',
    enum: ['ACCOUNT', 'SITE', 'GROUP'],
    description: 'Optional. Scope type for scopeIds (default ACCOUNT).',
  },
};
const UAM_WRITE_RESULT_NOTE = 'Sends the same alertTriggerActions request as the console (scope = the alert\'s account, viewType ALL, one action, filter by alert id), then re-reads the alert and fails unless it shows the requested value. Returns {outcome: applied|already_set|scheduled, verified, before, after}. A refusal fails loudly: errorType MISSING_PERMISSION means the role lacks "Unified Alerts > <alert type> Alerts: Manage" (STAR, Endpoint, Identity, Mobile or Generic), and the error names the role and the missing permissions when the token can read its own role. Measured 2026-10-08 with a role lacking every Unified Alerts Manage permission: writes on a native STAR alert succeeded (the role has the legacy STAR Rule Alerts update permissions) and writes on a /v1/alerts-ingested alert failed MISSING_PERMISSION, so ingested alerts most likely need Generic Alerts: Manage.';

// Custom Detection rule create / update checks (lib/save-checks.js), shared by s1_api_post and s1_api_put.
const RULE_CHECKS_NOTE = 'CUSTOM DETECTION RULES: on a rule create (POST /web/api/v2.1/cloud-detection/rules) or update (PUT /web/api/v2.1/cloud-detection/rules/<id>) the body is checked before it is sent. (1) Payload: queryLang must be "1.0" or "2.0" ("powerQuery" is refused by the API), a scheduled or correlation rule needs queryLang "2.0", and a scheduled rule must set treatAsThreat "UNDEFINED" and networkQuarantine false (mitigation is not supported on scheduled rules; null is refused). A problem is refused with the fix; skipRuleChecks true sends it unchanged. (2) Lint: with queryLang "2.0", data.scheduledParams.query, data.s1ql and every correlation sub-query get the same PowerQuery lint as powerquery_run; an error-severity finding is refused naming the field, the rule and the fix, and skipLint true sends it unchanged. Findings that did not block come back under ruleChecks. Check a body first with powerquery_lint.';
const RULE_CHECK_PROPS = {
  skipLint: {
    type: 'boolean',
    description: 'Custom Detection rule create or update only: send the rule even when the PowerQuery lint finds an error in its query. Leave unset normally; the refusal names the field, the rule and the fix. Ignored on every other path.',
  },
  skipRuleChecks: {
    type: 'boolean',
    description: 'Custom Detection rule create or update only: send the body even when the payload checks (queryLang, and treatAsThreat / networkQuarantine on a scheduled rule) find a problem. Separate from skipLint so that skipping a lint finding never skips these. Ignored on every other path.',
  },
};

/**
 * Defensive normalization for GET /cloud-detection/rules calls.
 *
 * Without `isLegacy=false`, the S1 API returns only events-type rules and
 * leaves out queryType="scheduled" PowerQuery rules, with no error. This
 * guard adds the parameter so an empty listing is never read as "the tenant
 * has no scheduled detections". Exported for unit testing.
 *
 * Applies only to the rule listing (`/cloud-detection/rules`) and the
 * single-rule form (`/cloud-detection/rules/<id>`, which the API answers with
 * HTTP 405; read one rule with the listing and `ids=<id>`). Other sub-paths
 * (`/rules/export-vcs`, `/rules/parse-vcs`, `/rules/enable`, `/rules/disable`)
 * are left alone: export-vcs rejects the parameter with HTTP 400
 * `isLegacy: Unknown field`, and the others are action endpoints that do not
 * take it. Same regex as _CLOUD_DETECTION_RULES_RE in
 * mgmt-console-api/scripts/s1_client.py.
 */
export const CLOUD_DETECTION_RULES_RE = /\/cloud-detection\/rules(?:\/\d+)?\/?(?:\?|$)/;
export function normalizeS1ApiGetParams(path, params) {
  const p = { ...(params || {}) };
  if (
    typeof path === 'string' &&
    CLOUD_DETECTION_RULES_RE.test(path) &&
    // Respect an explicit inline override in the path query string, e.g.
    // /cloud-detection/rules?isLegacy=true; do not append a conflicting
    // isLegacy=false. Mirrors _maybe_inject_islegacy in
    // mgmt-console-api/scripts/s1_client.py.
    !/[?&]is_?legacy=/i.test(path) &&
    p.isLegacy === undefined &&
    p.is_legacy === undefined
  ) {
    p.isLegacy = false;
  }
  return p;
}

/**
 * Summary of a GraphQL connection response for an outputFile write: the first
 * `data` field carrying edges or totalCount gives its totalCount, edge count and
 * pageInfo, so the caller can page without reading the file. Errors that came
 * back alongside data are counted, never hidden.
 */
export function connectionSummary(result) {
  const out = {};
  const data = result && typeof result === 'object' ? result.data : null;
  if (data && typeof data === 'object') {
    for (const [field, value] of Object.entries(data)) {
      if (value && typeof value === 'object' && ('edges' in value || 'totalCount' in value)) {
        out.field = field;
        if (value.totalCount !== undefined) out.totalCount = value.totalCount;
        if (Array.isArray(value.edges)) out.items = value.edges.length;
        if (value.pageInfo) out.pageInfo = value.pageInfo;
        break;
      }
    }
  }
  if (result && Array.isArray(result.errors) && result.errors.length) out.errors = result.errors.length;
  return out;
}

/** Add the MDR case check to an alert write result. */
function withMdrCheck(result, mdrCheck) {
  return result && typeof result === 'object' && !Array.isArray(result) ? { ...result, mdrCheck } : { result, mdrCheck };
}

export const tools = [
  // ─── s1_api_get ───────────────────────────────────────────────────────────
  {
    name: 's1_api_get',
    description: `Generic GET request to the SentinelOne Management Console REST API (v2.1). Use for ALL read operations: listing, counting, and exporting. The S1 API uses GET for every read: listing, counting, and exporting are always GET, never POST. The path starts with /web/api/v2.1/. Paths under /sdl/v2/api/ (the SDL REST API: datatables, saved searches) also work: the server sends them with "Bearer" auth, which that API requires, and "ApiToken" everywhere else. Returns raw JSON response. For paginated endpoints, use the cursor or skip/limit params. Count examples: path="/web/api/v2.1/agents/count" returns {"data":{"total":N}}; path="/web/api/v2.1/threats" params={"countOnly":true} returns pagination.totalItems. Export example: path="/web/api/v2.1/threats/export" (no extra params). Get agents by IDs: path="/web/api/v2.1/agents" params={"ids":"<id1>,<id2>"} (comma-separated query param).

CLOUD-DETECTION RULES, isLegacy=false BY DEFAULT: without isLegacy=false the API lists only events-type rules and leaves out queryType="scheduled" PowerQuery rules, with no error, so an empty or small listing is easily misread as "the tenant has no scheduled detections". To read one rule, use the listing with params={"ids":"<rule id>"}: GET /cloud-detection/rules/<id> returns HTTP 405. On a GET to /web/api/v2.1/cloud-detection/rules (the listing, with any ids, name, queryType or scope filter), this tool adds isLegacy=false to the query parameters unless the caller already set isLegacy (in params or in the path query string), in which case the caller's value is sent unchanged. Other sub-paths such as /rules/export-vcs reject the parameter and are left alone. /cloud-detection/rules/export-vcs returns a ZIP: use s1_api_download for it.`,
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          pattern: '^/(web/api/v2\\.1|sdl/v2/api)/',
          description: 'API path starting with /web/api/v2.1/ or /sdl/v2/api/, e.g. "/web/api/v2.1/agents" or "/sdl/v2/api/datatables".',
        },
        params: {
          type: 'object',
          description: 'Query string parameters as key-value pairs, e.g. {"limit": 20, "sortBy": "createdAt"}. For /cloud-detection/rules listings isLegacy=false is added unless you set isLegacy yourself.',
          additionalProperties: true,
        },
        outputFile: {
          type: 'string',
          description: 'Optional absolute path on the machine running this MCP server. The full JSON response is written there and only a summary (path, bytes, sha256, item count, pagination) is returned. Must be inside S1_OUTPUT_DIRS (default: home and temp). For binary responses use s1_api_download. Under the Docker launcher only the folder set with `install --output-dir` is shared with the host (Windows: pass paths under `/output`); if none is set, tell the user to run it rather than writing elsewhere.',
        },
        overwrite: { type: 'boolean', description: 'Allow outputFile to replace an existing file.' },
      },
      required: ['path'],
    },
    async handler({ path, params = {}, outputFile, overwrite }) {
      // Safety net: /cloud-detection/rules silently hides scheduled
      // PowerQuery rules unless isLegacy=false is passed.
      if (outputFile) resolveOutputPath(outputFile, { overwrite: overwrite === true });
      const normalized = normalizeS1ApiGetParams(path, params);
      const result = await apiGet(path, normalized);
      if (outputFile) {
        const out = writeOutput(outputFile, JSON.stringify(result, null, 2), { overwrite: overwrite === true });
        const items = Array.isArray(result?.data) ? result.data.length : undefined;
        return JSON.stringify({ outputFile: out.path, bytesWritten: out.bytes, sha256: out.sha256, items, pagination: result?.pagination }, null, 2);
      }
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── s1_api_post ──────────────────────────────────────────────────────────
  {
    name: 's1_api_post',
    description: `Generic POST request to the SentinelOne Management Console REST API (v2.1). Use ONLY for write and action operations: create IOC, isolate agent, add exclusion, create custom detection rule, trigger RemoteOps, etc. The path starts with /web/api/v2.1/ or /sdl/v2/api/ (Bearer is sent for /sdl/v2/api/; use powerquery_run for LRQ and the sdl_datatable_* tools for datatables). NEVER use POST for listing, counting, or exporting; all reads are GET. POST to a read path returns HTTP 404 because the path does not exist in the API (e.g. POST /agents/ids, POST /threats/summary, POST /export/threats are all wrong). Before calling, find the path with python3 scripts/search_endpoints.py "<keyword>" and read its body fields with python3 scripts/describe_endpoint.py POST <path> (mgmt-console-api skill). The body is NOT auto-wrapped; pass the complete envelope, e.g. {"data": {...}, "filter": {...}}. IOC writes (/threat-intelligence/iocs) refuse a token whose user spans several accounts (HTTP 403, code 4030010): run them from an MCP entry whose token was minted at a single account or site (a separate keychain profile selected with S1_PROFILE). ${RULE_CHECKS_NOTE}`,
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          pattern: '^/(web/api/v2\\.1|sdl/v2/api)/',
          description: 'API path starting with /web/api/v2.1/ or /sdl/v2/api/, e.g. "/web/api/v2.1/threats/analyst-verdict".',
        },
        body: {
          type: 'object',
          description: 'Request body as JSON. For most S1 endpoints use the {"data": {...}, "filter": {...}} envelope. Pass the complete body.',
          additionalProperties: true,
        },
        outputFile: {
          type: 'string',
          description: 'Optional absolute path on the machine running this MCP server, for large query responses such as a GraphQL page of findings. The full JSON response is written there and only a summary (path, bytes, sha256, and for a GraphQL connection its totalCount, edge count and pageInfo) is returned. Must be inside S1_OUTPUT_DIRS (default: home and temp). Under the Docker launcher only the folder set with `install --output-dir` is shared with the host (Windows: pass paths under `/output`); if none is set, tell the user to run it rather than writing elsewhere.',
        },
        overwrite: { type: 'boolean', description: 'Allow outputFile to replace an existing file.' },
        ...RULE_CHECK_PROPS,
      },
      required: ['path', 'body'],
    },
    async handler({ path, body, outputFile, overwrite, skipLint, skipRuleChecks }) {
      if (outputFile) resolveOutputPath(outputFile, { overwrite: overwrite === true });
      const ruleChecks = checkRuleWrite(path, body, { skipLint: skipLint === true, skipRuleChecks: skipRuleChecks === true });
      const withChecks = r => (ruleChecks && r && typeof r === 'object' && !Array.isArray(r) ? { ...r, ruleChecks } : ruleChecks ? { result: r, ruleChecks } : r);
      const result = await apiPost(path, body);
      // GraphQL returns HTTP 200 with errors[] when the operation failed. With no
      // usable data that is a failure, so surface it as one (isError) rather than
      // a success the caller has to inspect.
      if (result && Array.isArray(result.errors) && result.errors.length) {
        const d = result.data;
        const noData = d === null || d === undefined || (typeof d === 'object' && Object.values(d).every(v => v === null));
        if (noData) throw new Error(`GraphQL errors from ${path}: ${JSON.stringify(result.errors).slice(0, 2000)}`);
      }
      if (outputFile) {
        const out = writeOutput(outputFile, JSON.stringify(result, null, 2), { overwrite: overwrite === true });
        return JSON.stringify(withChecks({ outputFile: out.path, bytesWritten: out.bytes, sha256: out.sha256, ...connectionSummary(result) }), null, 2);
      }
      return JSON.stringify(withChecks(result), null, 2);
    },
  },

  // ─── s1_api_put ───────────────────────────────────────────────────────────
  {
    name: 's1_api_put',
    description: `Generic PUT request to the SentinelOne Management Console REST API (v2.1). Use for full-replacement updates: update agent policies, replace exclusion rules, set system configuration, update firewall/device control rules, update group settings, etc. The path starts with /web/api/v2.1/ or /sdl/v2/api/ (Bearer is sent for /sdl/v2/api/). The body replaces the resource in full; include all required fields, not just the changed ones. To see an endpoint's parameters, body fields and permissions before calling, run python3 scripts/describe_endpoint.py <METHOD> <path> in the mgmt-console-api skill. Examples: path="/web/api/v2.1/accounts/{id}/policy" body={"data":{...policy fields...}}, path="/web/api/v2.1/system/configuration" body={"data":{...}}. ${RULE_CHECKS_NOTE}`,
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          pattern: '^/(web/api/v2\\.1|sdl/v2/api)/',
          description: 'API path starting with /web/api/v2.1/ or /sdl/v2/api/, e.g. "/web/api/v2.1/accounts/123/policy".',
        },
        body: {
          type: 'object',
          description: 'Full replacement body as JSON. Most S1 PUT endpoints use {"data": {...}} envelope. Include all required fields for the resource.',
          additionalProperties: true,
        },
        ...RULE_CHECK_PROPS,
      },
      required: ['path', 'body'],
    },
    async handler({ path, body, skipLint, skipRuleChecks }) {
      const ruleChecks = checkRuleWrite(path, body, { skipLint: skipLint === true, skipRuleChecks: skipRuleChecks === true });
      const result = await apiPut(path, body);
      if (ruleChecks) return JSON.stringify(result && typeof result === 'object' && !Array.isArray(result) ? { ...result, ruleChecks } : { result, ruleChecks }, null, 2);
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── s1_api_delete ────────────────────────────────────────────────────────
  {
    name: 's1_api_delete',
    description: `Generic DELETE request to the SentinelOne Management Console REST API (v2.1). Use for delete operations: delete IOCs (DELETE /web/api/v2.1/threat-intelligence/iocs), delete unified exclusions, delete custom detection rules, delete remote scripts, delete firewall/device control rules, delete tags, etc. The path starts with /web/api/v2.1/ or /sdl/v2/api/ (Bearer is sent for /sdl/v2/api/). Many S1 DELETE endpoints accept a filter body (e.g. IOCDeleteSchema uses accountId + one other field); pass it as the body param. Some accept query params only (body can be omitted). Read the exact filter schema with python3 scripts/describe_endpoint.py DELETE <path> (mgmt-console-api skill) before calling. WARNING: deletions are irreversible. Confirm the target ID/filter before executing.`,
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          pattern: '^/(web/api/v2\\.1|sdl/v2/api)/',
          description: 'API path starting with /web/api/v2.1/ or /sdl/v2/api/, e.g. "/web/api/v2.1/threat-intelligence/iocs".',
        },
        body: {
          type: 'object',
          description: 'Optional request body as JSON. Required for filter-based deletes (e.g. IOC delete requires {"filter": {"accountId": "...", "uuids": [...]}}). Omit for ID-in-path deletes.',
          additionalProperties: true,
        },
      },
      required: ['path'],
    },
    async handler({ path, body = {} }) {
      const result = await apiDelete(path, body);
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── s1_api_patch ─────────────────────────────────────────────────────────
  {
    name: 's1_api_patch',
    description: `Generic PATCH request to the SentinelOne Management Console REST API (v2.1). Use for partial updates where only specific fields need to change without replacing the full resource. Rare in this API: most updates are PUT. The path starts with /web/api/v2.1/ or /sdl/v2/api/ (Bearer is sent for /sdl/v2/api/). Pass only the fields to change in the body. Confirm the endpoint takes PATCH with python3 scripts/describe_endpoint.py PATCH <path> (mgmt-console-api skill).`,
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          pattern: '^/(web/api/v2\\.1|sdl/v2/api)/',
          description: 'API path starting with /web/api/v2.1/ or /sdl/v2/api/.',
        },
        body: {
          type: 'object',
          description: 'Partial update body as JSON. Include only the fields to change.',
          additionalProperties: true,
        },
      },
      required: ['path', 'body'],
    },
    async handler({ path, body }) {
      const result = await apiPatch(path, body);
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── s1_api_download ──────────────────────────────────────────────────────
  {
    name: 's1_api_download',
    description: `Download a BINARY response from the Management Console REST API (v2.1) and save it to a file on the machine running this MCP server. Use for anything the JSON tools cannot carry: RemoteOps fetched files (/web/api/v2.1/remote-scripts/fetch-files), threat file fetch (/web/api/v2.1/threats/fetch-file), exports that return CSV or ZIP, download-from-cloud links. Returns path, size, sha256 and content type only; the bytes never enter the context window. GET only, same origin pinning and auth choice as s1_api_get (Bearer for /sdl/v2/api/).`,
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          pattern: '^/(web/api/v2\\.1|sdl/v2/api)/',
          description: 'API path starting with /web/api/v2.1/ or /sdl/v2/api/.',
        },
        params: {
          type: 'object',
          description: 'Query string parameters.',
          additionalProperties: true,
        },
        outputFile: {
          type: 'string',
          description: 'Absolute path to write. Must be inside S1_OUTPUT_DIRS (default: home and temp). Created mode 0600. Under the Docker launcher only the folder set with `install --output-dir` is shared with the host (Windows: pass paths under `/output`); if none is set, tell the user to run it rather than writing elsewhere.',
        },
        overwrite: { type: 'boolean', description: 'Allow replacing an existing file.' },
      },
      required: ['path', 'outputFile'],
    },
    async handler({ path, params = {}, outputFile, overwrite }) {
      resolveOutputPath(outputFile, { overwrite: overwrite === true });
      const r = await apiGetBinary(path, params);
      const out = writeOutput(outputFile, r.buffer, { overwrite: overwrite === true });
      return JSON.stringify({
        outputFile: out.path, bytesWritten: out.bytes, sha256: out.sha256,
        contentType: r.contentType, contentDisposition: r.contentDisposition || undefined,
      }, null, 2);
    },
  },

  // ─── purple_ai_alert_summary ──────────────────────────────────────────────
  {
    name: 'purple_ai_alert_summary',
    description: `Get a Purple AI natural-language summary for a specific UAM alert. Calls purpleAlertSummary (operation AlertSummary) at /web/api/v2.1/graphql with the full OCSF alert JSON. This is what populates the "Purple AI" card in the alert detail panel. Synchronous (no polling required). Returns { token, summary }. Use uam_get_alert first to retrieve the raw alert data, then pass its OCSF JSON here.`,
    inputSchema: {
      type: 'object',
      properties: {
        alertJson: {
          type: 'string',
          description: 'The full alert as a JSON string (OCSF format, as returned by uam_get_alert or the GetAlert GraphQL query). Pass the entire alert object serialised to a string.',
        },
      },
      required: ['alertJson'],
    },
    async handler({ alertJson }) {
      const result = await purpleAlertSummary(alertJson);
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── purple_ai_query ──────────────────────────────────────────────────────
  {
    name: 'purple_ai_query',
    description: `Ask Purple AI a question in natural language (purpleLaunchQuery at /web/api/v2.1/graphql, synchronous, about 5 to 15 s). Uses the console API token; no extra key. Purple answers in one of two ways: resultType MESSAGE (a written answer, e.g. "What is T1059?" or "How do I hunt for Kerberoasting?") or POWER_QUERY (a hunt question such as "Show PowerShell process creation in the last 24 hours" returns a PowerQuery in powerQuery.query, with its time range). Purple does NOT run the query: pass powerQuery.query to powerquery_run, and review it first, since generated queries can AND fields from different data sources. Each call is a new conversation (no memory between calls). Read-only. Returns {resultType, message, summary, powerQuery, starRule, suggestedQuestions}.`,
    inputSchema: {
      type: 'object',
      properties: {
        question: {
          type: 'string',
          description: 'The question for Purple AI, in plain language (max 4000 characters).',
        },
        hours: {
          type: 'number',
          description: 'Time range Purple scopes a generated PowerQuery to, counting back from now. Default 24. Ignored when startTime is given.',
        },
        startTime: {
          type: 'string',
          description: 'Optional start of the time range: ISO 8601 (e.g. 2026-11-01T00:00:00Z) or epoch milliseconds.',
        },
        endTime: {
          type: 'string',
          description: 'Optional end of the time range (default now): ISO 8601 or epoch milliseconds.',
        },
      },
      required: ['question'],
    },
    async handler({ question, hours, startTime, endTime }) {
      const t = v => (v === undefined || v === null || v === '') ? undefined
        : (/^\d{10,}$/.test(String(v)) ? Number(v) : v);
      const h = hours === undefined || hours === null || hours === '' ? 24 : Number(hours);
      if (!Number.isFinite(h) || h <= 0) throw new Error('purple_ai_query: hours must be a positive number.');
      const result = await purpleLaunchQuery(question, { hours: h, startTime: t(startTime), endTime: t(endTime) });
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── uam_list_alerts ──────────────────────────────────────────────────────
  {
    name: 'uam_list_alerts',
    description: `List UAM (Unified Alert Management) alerts via GraphQL. The PRIMARY alert API in S1, covers all alert types (EDR, STAR, cloud, identity, third-party). Uses the correct FilterInput schema: dateTimeRange { start, end } for time windows (epoch ms). For time-scoped searches pass startTime/endTime: this tool sends dateTimeRange, the field the UAM schema actually accepts (date_range or dateRange is rejected).Convenience params (status, severity, startTime, endTime) build FilterInputs automatically. SCOPE: on a token that reaches more than one account pass scopeIds (and scopeType SITE for sites) for the account or site the user named; a listing with none is refused (scope guard), and scopeIds ["all"] lists every account only on an explicit user request. Each alert carries accountId, accountName, siteId and siteName (where the alert is now). For deeper analysis, follow up with uam_get_alert.`,
    inputSchema: {
      type: 'object',
      properties: {
        first: {
          type: 'number',
          description: 'Number of alerts to fetch per page (default 20). Not enforced client-side; the UAM GraphQL backend accepts larger pages (live-verified 2026-07-29: first=500 returned 500 with hasNextPage=true). Use the returned pageInfo.endCursor with `after` to paginate rather than requesting an unbounded page.',
          default: 20,
        },
        after: {
          type: 'string',
          description: 'Pagination cursor from a prior call\'s pageInfo.endCursor. Omit for first page.',
        },
        viewType: {
          type: 'string',
          description: 'Alert view scope.',
          enum: ['ALL', 'ENDPOINT', 'IDENTITY', 'STAR', 'CUSTOM_ALERTS', 'CLOUD', 'THIRD_PARTY', 'DLP'],
          default: 'ALL',
        },
        status: {
          type: 'string',
          description: 'Filter by status. Uses stringEqual FilterInput. Valid values (confirmed against live tenant): "NEW", "IN_PROGRESS", "RESOLVED". "OPEN" is NOT a valid value and silently returns 0 results. "FALSE_POSITIVE" is an analystVerdict field, not a status; uam_set_status cannot set it. Set the analyst verdict with uam_set_verdict.',
        },
        severity: {
          type: 'string',
          description: 'Filter by severity. Uses stringEqual FilterInput. e.g. "CRITICAL", "HIGH", "MEDIUM", "LOW".',
        },
        detectionProduct: {
          type: 'string',
          description: 'Filter by detection product. e.g. "EDR", "STAR", "CLOUD", "CWS" (server and Linux agent alerts).',
        },
        searchText: {
          type: 'string',
          description: 'Match against the alert name (UAM fieldId alertName). The API rejects an all-fields search.',
        },
        startTime: {
          type: 'string',
          description: 'Start of time window. ISO-8601 string ("2026-05-03T07:32:00Z") or epoch milliseconds as string. Builds a dateTimeRange FilterInput on detectedAt using { start, end }, the actual UAM schema fields confirmed by introspection.',
        },
        endTime: {
          type: 'string',
          description: 'End of time window. ISO-8601 string or epoch ms. Needs startTime; defaults to now when only startTime is given. A time that does not parse is refused.',
        },
        scopeIds: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional. Account (or site) ids to list alerts for. Required on a token that reaches more than one account (the scope guard refuses a listing without it); pass the account the user named. ["all"] lists every account, only on an explicit user request. Each alert in the response carries accountId, accountName, siteId and siteName.',
        },
        scopeType: {
          type: 'string',
          enum: ['ACCOUNT', 'SITE'],
          description: 'Optional. Scope type for scopeIds (default ACCOUNT).',
        },
      },
      required: [],
    },
    async handler({ first = 20, after, viewType = 'ALL', status, severity, detectionProduct, searchText, startTime, endTime, scopeIds, scopeType } = {}) {
      // Convert string epoch ms to numbers if needed
      const parseTime = (v) => {
        if (!v) return null;
        const n = Number(v);
        return isNaN(n) ? v : n; // if numeric string, use as epoch ms; otherwise pass as ISO
      };
      const result = await uamListAlerts({
        first, after, viewType,
        status: status || null,
        severity: severity || null,
        detectionProduct: detectionProduct || null,
        searchText: searchText || null,
        startTime: parseTime(startTime),
        endTime: parseTime(endTime),
        scope: scopeIds?.length ? { scopeIds: scopeIds.map(String), scopeType: scopeType || 'ACCOUNT' } : null,
      });
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── uam_get_alert ────────────────────────────────────────────────────────
  {
    name: 'uam_get_alert',
    description: `Get full details for a specific UAM alert including its indicators, analyst notes and history. ALWAYS call this before making a verdict; notes may contain MDR verdicts (False Positive / Benign / Resolved) that take precedence over detection engine severity. Returns alert fields, the alert's accountId, accountName, siteId and siteName (where it is now; use them as the scope for follow-up queries and actions), detectionScope when the alert was detected under a different account or site, plus a notes array from the alertNotes query and a history array from alertHistory (createdAt, eventType such as STATUS, ANALYST_VERDICT or USER_ASSIGNMENT, eventText; up to 500 entries, historyTotalCount gives the full count and historyTruncated is true when more exist). indicators lists what the detection saw: type, uid, title, description, message, severity, primary, eventTime, observables, and eventSearchParams (startTime, endTime, filter) to find the event in Event Search. triggerMarked is true when exactly one indicator is marked as the trigger, and triggerIndicatorUid names it; when it is false (normal for scheduled rules), do not call any indicator the trigger. indicators is null with indicatorsError when the console did not return them; the rest of the alert is still complete.`,
    inputSchema: {
      type: 'object',
      properties: {
        alertId: {
          type: 'string',
          description: 'The UAM alert ID (string UUID, from uam_list_alerts results).',
        },
      },
      required: ['alertId'],
    },
    async handler({ alertId }) {
      const result = await uamGetAlert(alertId);
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── uam_add_note ─────────────────────────────────────────────────────────
  {
    name: 'uam_add_note',
    description: `Add an analyst note to a UAM alert. Use to document investigation findings, intermediate verdicts, IOC enrichment results, or escalation decisions. Notes are visible to all analysts and MDR. Best practice: include a timestamp-like prefix and cite the evidence inline (e.g. "VT: 12/72 malicious on hash abc123; cross-correlated with FortiGate BLOCK events on same dst IP").`,
    inputSchema: {
      type: 'object',
      properties: {
        alertId: {
          type: 'string',
          description: 'The UAM alert ID.',
        },
        note: {
          type: 'string',
          description: 'Note text. Cite evidence inline. Avoid vague statements, be specific about what queries were run, what IOCs were checked, and what the results were.',
        },
      },
      required: ['alertId', 'note'],
    },
    async handler({ alertId, note }) {
      const result = await uamAddNote(alertId, note);
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── uam_set_status ───────────────────────────────────────────────────────
  {
    name: 'uam_set_status',
    description: `Update the status of a UAM alert. Valid values: NEW (reopen), IN_PROGRESS (actively investigating), RESOLVED (closed). FALSE_POSITIVE is NOT a status; it is an analyst verdict, set with uam_set_verdict. Always add a note via uam_add_note before closing an alert. ${UAM_WRITE_RESULT_NOTE}`,
    inputSchema: {
      type: 'object',
      properties: {
        alertId: {
          type: 'string',
          description: 'The UAM alert ID.',
        },
        status: {
          type: 'string',
          description: 'New status. Must be one of the confirmed enum values.',
          enum: [...UAM_STATUSES],
        },
        allowMdrCase: {
          type: 'boolean',
          description: 'Allow this change when the alert is in a SentinelOne MDR case (assignee "SentinelOne MDR" or GLOBAL case level). Refused by default: MDR keeps triaging those alerts. Pass true only when the user has confirmed it.',
        },
        ...UAM_WRITE_SCOPE_PROPS,
      },
      required: ['alertId', 'status'],
    },
    async handler({ alertId, status, scopeIds, scopeType, allowMdrCase }) {
      const mdrCheck = await guardAlertsInMdrCases([alertId], 'uam_set_status', allowMdrCase);
      const result = await uamSetStatus(alertId, status, { scopeIds, scopeType });
      return JSON.stringify(withMdrCheck(result, mdrCheck), null, 2);
    },
  },

  // ─── uam_set_verdict ──────────────────────────────────────────────────────
  {
    name: 'uam_set_verdict',
    description: `Set the analyst verdict of a UAM alert (action S1/alert/analystVerdictUpdate). Values are the console's sub-verdicts, e.g. TRUE_POSITIVE_MALWARE, TRUE_POSITIVE_BENIGN, FALSE_POSITIVE_BENIGN, FALSE_POSITIVE_USER_ERROR, or UNDEFINED to clear. "TRUE_POSITIVE", "FALSE_POSITIVE" and "SUSPICIOUS" alone are NOT valid values and are refused before any request. Status is separate: closing an alert also needs uam_set_status RESOLVED. Record the evidence with uam_add_note first. ${UAM_WRITE_RESULT_NOTE}`,
    inputSchema: {
      type: 'object',
      properties: {
        alertId: {
          type: 'string',
          description: 'The UAM alert ID.',
        },
        verdict: {
          type: 'string',
          description: 'Analyst verdict (enum AnalystVerdict, introspected live).',
          enum: [...UAM_ANALYST_VERDICTS],
        },
        allowMdrCase: {
          type: 'boolean',
          description: 'Allow this change when the alert is in a SentinelOne MDR case (assignee "SentinelOne MDR" or GLOBAL case level). Refused by default: MDR keeps triaging those alerts. Pass true only when the user has confirmed it.',
        },
        ...UAM_WRITE_SCOPE_PROPS,
      },
      required: ['alertId', 'verdict'],
    },
    async handler({ alertId, verdict, scopeIds, scopeType, allowMdrCase }) {
      const mdrCheck = await guardAlertsInMdrCases([alertId], 'uam_set_verdict', allowMdrCase);
      const result = await uamSetVerdict(alertId, verdict, { scopeIds, scopeType });
      return JSON.stringify(withMdrCheck(result, mdrCheck), null, 2);
    },
  },

  // ─── uam_assign_alert ─────────────────────────────────────────────────────
  {
    name: 'uam_assign_alert',
    description: `Assign a UAM alert to a console user, or unassign it (action S1/alert/assignUser). Pass exactly one of: userId (numeric console user id, what the console sends), email (resolved to one user via GET /web/api/v2.1/users?email=), or unassign: true (sends value null). A service-user token can assign the alert to a human console user. ${UAM_WRITE_RESULT_NOTE}`,
    inputSchema: {
      type: 'object',
      properties: {
        alertId: {
          type: 'string',
          description: 'The UAM alert ID.',
        },
        userId: {
          type: 'string',
          pattern: '^[0-9]{1,20}$',
          description: 'Numeric console user id (from GET /web/api/v2.1/users or an alert\'s assignee.userId).',
        },
        email: {
          type: 'string',
          description: 'Email of the console user; must match exactly one user visible to the token.',
        },
        unassign: {
          type: 'boolean',
          description: 'true to remove the current assignee.',
        },
        allowMdrCase: {
          type: 'boolean',
          description: 'Allow this change when the alert is in a SentinelOne MDR case (assignee "SentinelOne MDR" or GLOBAL case level). Refused by default: MDR keeps triaging those alerts. Pass true only when the user has confirmed it.',
        },
        ...UAM_WRITE_SCOPE_PROPS,
      },
      required: ['alertId'],
    },
    async handler({ alertId, userId, email, unassign, scopeIds, scopeType, allowMdrCase }) {
      const mdrCheck = await guardAlertsInMdrCases([alertId], 'uam_assign_alert', allowMdrCase);
      const result = await uamAssignAlert(alertId, { userId, email, unassign: unassign === true, scopeIds, scopeType });
      return JSON.stringify(withMdrCheck(result, mdrCheck), null, 2);
    },
  },

  // ─── uam_available_actions ────────────────────────────────────────────────
  {
    name: 'uam_available_actions',
    description: `Ask the API which actions can be triggered on a UAM alert, with isDisabled and disabledReason per action. This is the authoritative capability answer and the ONLY correct way to explain a refused write. Availability is filtered by the caller's permissions AND the alert type: one service-user token is offered S1/alert/statusUpdate on a native STAR alert and not on an alert ingested via the UAM Alert Interface (/v1/alerts), where only S1/alert/addNote and S1/alert/eventSearch are listed, while a console user session performs the identical mutation on either. So an action missing here means this identity lacks the permission for this alert type, not that it is impossible: check the service user's UAM permissions. Call this before concluding anything about permissions, and before a bulk write you cannot undo. Availability is also scope-sensitive: the S1/incident/* actions report INCIDENT_ACTIONS_ONLY_AVAILABLE_FROM_SITE_VIEW under ACCOUNT scope and are enabled under SITE, so pass scopeIds/scopeType when you care about a site-scoped action. Read-only.`,
    inputSchema: {
      type: 'object',
      properties: {
        alertId: {
          type: 'string',
          description: 'The UAM alert ID to check.',
        },
        scopeIds: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional. Account or site ids for the scope. Defaults to the alert\'s own account (read from the alert, as the writes do), or every account visible to the token when the alert carries none.',
        },
        scopeType: {
          type: 'string',
          description: 'Optional. Scope type for scopeIds. Availability differs between ACCOUNT and SITE for some actions. GLOBAL is not a ScopeType (the API rejects it).',
          enum: ['ACCOUNT', 'SITE', 'GROUP'],
        },
      },
      required: ['alertId'],
    },
    async handler({ alertId, scopeIds, scopeType }) {
      const scope = scopeIds?.length
        ? { scopeIds, scopeType: scopeType || 'ACCOUNT' }
        : await alertScope(alertId);
      const actions = await uamAvailableActions(alertId, scope);
      return JSON.stringify(
        {
          alertId,
          scope: scopeIds?.length ? scope : { ...scope, source: scope.scopeIds.length === 1 ? 'the alert\'s account' : 'every account visible to the token' },
          enabled: actions.filter((a) => !a.isDisabled).map((a) => a.id),
          disabled: actions
            .filter((a) => a.isDisabled)
            .map((a) => ({ id: a.id, reason: a.disabledReason })),
          actions,
        },
        null,
        2
      );
    },
  },
];
