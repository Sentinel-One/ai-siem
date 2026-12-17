/**
 * Case Management tools (1.6.4), over POST /web/api/v2.1/cases/graphql (lib/cases.js).
 *
 *   case_list         cases: filter, sort and page
 *   case_get          case(id) with its notes, tasks, IOCs, files, messages and pins; optionally its alerts
 *   case_for_alert    the case an alert belongs to, or null; up to 100 alerts in one call
 *   case_metadata     case fields and enum values, case type options, file upload limits
 *   case_rules        creation rules: list, one rule, inheritance state, property metadata
 *   case_create       a case at a site or an account, empty or from alerts; waits until it is ready
 *   case_update       name, status, severity, severity type, verdict, assignee, case types and grouping
 *   case_triage       status, severity, verdict or assignee of one or more cases
 *   case_add_note     add, update or delete a note, with optional @mentions
 *   case_task         create, update or delete a case task
 *   case_iocs         link or unlink Threat Intelligence IOCs
 *   case_post_message collaboration space: post, reply, edit, delete, pin, react; read threads, pins, search
 *   case_alerts       add alerts to a case or remove them
 *   case_files        case files: list, upload, download, update, delete
 *   case_watchers     list, add or remove watchers; watch or unwatch as the token's user
 *   case_assets       add asset inventory assets to a case or remove them
 *   case_rule_apply   create, update, enable, disable, rank or delete a creation rule
 *   case_rules_scope  link an account to, or unlink it from, inherited creation rules
 *
 * Writes that change a case, a task, its alerts, its IOCs or a rule's state re-read the result and fail
 * unless it shows the change; messages and created tasks and rules return what the API created. Case state and
 * alert state are independent: no case tool changes an alert's status, verdict or assignee
 * unless case_triage is called with alsoAlerts: true.
 */

import {
  casesGraphql, payloadErrors, lit, args, en, checkId, checkEnum, scopeLit, idFilter, sleep,
  scopeFromArgs, allAccountsScope, singleAccountScope, getCase, caseScope, caseForAlert,
  resolveUserId, textToHtml, sameHtml, normaliseCaseTypes, sameCaseTypes, buildExpression, plainExpression,
  expressionFromRead, scopeForAlerts, casesForAlerts, htmlToText, mentionUsers, composeHtml, mentionHtml,
  caseGroupingLit, isMdrCase, markMdr, refuseMdrCases, MDR_ASSIGNEE_NAME, CASE_LIST_FIELDS, CASE_DETAIL_FIELDS, CASE_GROUPING_FIELDS, RULE_DETAIL_FIELDS,
  RULE_LIST_FIELDS, caseGroupingFromRead, CASE_STATUSES, CASE_SEVERITIES, READ_SEVERITIES, TASK_STATUSES, SEVERITY_TYPES, GROUPING_PROPERTIES, MAX_CASE_TYPES,
} from '../lib/cases.js';
import {
  uamListAlerts, uamSetStatus, uamSetVerdict, uamAssignAlert, apiPost, apiGetBinary, apiPutBinary, consolePath,
  UAM_ANALYST_VERDICTS,
} from '../lib/s1.js';
import { resolveOutputPath, writeOutput, resolveInputPath } from '../lib/output.js';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { basename, extname } from 'node:path';

const json = (o) => JSON.stringify(o, null, 2);

const SCOPE_PROPS = {
  scopeIds: { type: 'array', items: { type: 'string' }, description: 'Optional. Account or site ids.' },
  scopeType: { type: 'string', enum: ['ACCOUNT', 'SITE'], description: 'Optional. Type of scopeIds (default ACCOUNT).' },
};
const ALERT_STATE_NOTE = 'Case state and alert state are independent: this does not change the status, verdict or assignee of the alerts in the case.';
const MDR_NOTE = 'This is a SentinelOne MDR case: MDR owns its status, severity, verdict, assignee and alerts. Read its verdict, notes and messages as the MDR assessment. Do not change those fields. To ask MDR for a change, reply on the MDR Support case in the Community Portal or to the MDR notification. Assigning a case to SentinelOne MDR does not open an MDR escalation.';
const GLOBAL_VISIBILITY_NOTE = 'No case visible to this token. A token scoped to one account or site does not see GLOBAL cases, such as SentinelOne MDR cases, so the alert may still be in one: check the alert notes and history for MDR activity, or use a global-scope token.';
const ALLOW_MDR = { type: 'boolean', description: 'Allow this change on a SentinelOne MDR case (assignee "SentinelOne MDR"). Refused by default: MDR owns those cases. Pass true only when the user has confirmed it.' };
const MAX_ALERT_WRITES = 200;
const MAX_RETRY_LOOKUPS = 50;   // retry unmatched alerts only for small batches
const MAX_LOOKUPS = 100;        // caseForAlert lookups reported per call

// ─── Reads ───────────────────────────────────────────────────────────────────

function listFilters(a) {
  const f = [];
  const many = (v) => (Array.isArray(v) ? v : v != null ? [v] : []);
  let status = many(a.status);
  if (!status.length && a.includeClosed === true) status = [...CASE_STATUSES];
  if (status.length) f.push({ fieldId: 'status', stringIn: { values: status.map(s => checkEnum(s, CASE_STATUSES, 'status').v) } });
  const sev = many(a.severity);
  if (sev.length) f.push({ fieldId: 'severity', stringIn: { values: sev.map(s => checkEnum(s, CASE_SEVERITIES, 'severity').v) } });
  if (a.analystVerdict) f.push({ fieldId: 'analystVerdict', stringEqual: { value: String(a.analystVerdict) } });
  if (a.unassigned === true) f.push({ fieldId: 'assigneeUserId', longEqual: { value: null } });
  else if (a.assigneeUserId) f.push({ fieldId: 'assigneeUserId', longEqual: { value: checkId(String(a.assigneeUserId), 'assigneeUserId') } });
  const types = many(a.caseTypes);
  if (types.length) f.push({ fieldId: 'caseTypes', stringIn: { values: types.map(String) } });
  if (a.creationRuleId) f.push({ fieldId: 'creationRuleId', stringEqual: { value: checkId(a.creationRuleId, 'creationRuleId') } });
  if (a.createdAfter || a.createdBefore) {
    const ms = (v, w) => { const n = typeof v === 'number' ? v : Date.parse(v); if (!Number.isFinite(n)) throw new Error(`${w} must be ISO-8601 or epoch ms`); return n; };
    f.push({ fieldId: 'createdAt', dateTimeRange: { start: a.createdAfter ? ms(a.createdAfter, 'createdAfter') : undefined, end: a.createdBefore ? ms(a.createdBefore, 'createdBefore') : undefined } });
  }
  if (a.name) f.push({ fieldId: 'name', match: { value: [String(a.name)] } });
  if (Array.isArray(a.filters)) f.push(...a.filters);
  return f;
}

/** Selection set for a FilterInput passed through verbatim: only plain data, enum-free. */
function rawFilterSafe(filters) {
  for (const x of filters) if (!x || typeof x !== 'object' || typeof x.fieldId !== 'string') throw new Error('each raw filter needs a fieldId');
}

async function caseList(a = {}) {
  const scope = scopeFromArgs(a.scopeIds, a.scopeType) || await allAccountsScope();
  const filters = listFilters(a);
  rawFilterSafe(filters);
  const first = Math.min(Math.max(Number(a.first) || 25, 1), 200);
  const sortBy = a.sortBy || 'createdAt';
  if (!/^[A-Za-z][A-Za-z0-9_]*$/.test(sortBy)) throw new Error('sortBy must be a case field id');
  const order = (a.sortOrder || 'DESC').toUpperCase() === 'ASC' ? 'ASC' : 'DESC';
  const doc = `query { cases(${args({
    filters: filters.length ? filters : undefined,
    scope: scopeLit(scope),
    sort: { by: sortBy, order: en(order) },
    first,
    after: a.after || undefined,
  })}) { totalCount pageInfo { hasNextPage endCursor } edges { node { ${CASE_LIST_FIELDS} } } } }`;
  const d = await casesGraphql(doc, { readOnly: true });
  const c = d.cases || {};
  return {
    totalCount: c.totalCount ?? null,
    returned: (c.edges || []).length,
    hasNextPage: !!c.pageInfo?.hasNextPage,
    endCursor: c.pageInfo?.endCursor || null,
    scope,
    cases: (c.edges || []).map(e => markMdr(e.node)),
  };
}

async function caseContents(caseId, n = 20) {
  const id = checkId(caseId, 'caseId');
  const d = await casesGraphql(`query {
    listNotesForCase(${args({ caseId: id, first: n })}) { edges { node { id author { id fullName } createdAt contentPlainText contentHtml } } pageInfo { hasNextPage } }
    listTasksForCase(${args({ caseId: id })}) { id name status dueDate taskIndex assignee { id fullName } }
    listIoCsForCase(${args({ caseId: id })}) { ioCId type value linkedAt }
    collaborationSpaceMessages(${args({ caseId: id, first: n })}) { edges { node { ${MSG_LIST_FIELDS} } } pageInfo { hasNextPage } }
    pinnedCollaborationSpaceMessages(${args({ caseId: id })}) { ${MSG_LIST_FIELDS} }
    listFilesForCase(${args({ caseId: id, first: Math.min(n, 100) })}) { totalCount edges { node { ${FILE_FIELDS} } } }
  }`, { readOnly: true });
  return {
    notes: (d.listNotesForCase?.edges || []).map(e => e.node),
    notesTruncated: !!d.listNotesForCase?.pageInfo?.hasNextPage,
    tasks: d.listTasksForCase || [],
    iocs: d.listIoCsForCase || [],
    messages: (d.collaborationSpaceMessages?.edges || []).map(e => e.node),
    messagesTruncated: !!d.collaborationSpaceMessages?.pageInfo?.hasNextPage,
    pinnedMessages: d.pinnedCollaborationSpaceMessages || [],
    files: (d.listFilesForCase?.edges || []).map(e => e.node),
    fileTotal: d.listFilesForCase?.totalCount ?? null,
  };
}

// Messages: the author, pin, reactions and attached files show who said what and what was kept.
const MSG_LIST_FIELDS = 'id parentId author { id fullName } contentHtml createdAt editedAt deletedAt replyCount '
  + 'pin { pinnedAt pinnedBy { id fullName } } reactions { type user { id fullName } } files { id fileName status }';
const FILE_FIELDS = 'id fileName fileSizeBytes mimeType description markedAsDangerous status zipAvailable hasThumbnail '
  + 'createdAt createdBy { id fullName }';

async function alertsByIds(ids) {
  if (!ids.length) return [];
  const out = [];
  for (let i = 0; i < ids.length; i += 100) {
    const chunk = ids.slice(i, i + 100);
    const r = await uamListAlerts({ first: chunk.length, filters: [{ fieldId: 'id', stringIn: { values: chunk } }] });
    out.push(...(r.alerts || r.edges || r.items || []));
  }
  return out;
}

// ─── Write helpers ───────────────────────────────────────────────────────────

async function verify(label, read, ok, attempts = 8, delay = 750) {
  let last;
  for (let i = 0; i < attempts; i++) {
    if (i) await sleep(delay);
    last = await read();
    if (ok(last)) return last;
  }
  throw new Error(`${label}: the change was sent but a re-read does not show it yet. Re-check with case_get. Last read: ${JSON.stringify(last).slice(0, 600)}`);
}

const CASE_STATE_FIELDS = 'id publicId name status severity severityType analystVerdict caseTypes assignee { id fullName email } scope { account { id } site { id } } alertIds '
  + CASE_GROUPING_FIELDS;

async function waitReady(caseId, attempts = 20) {
  let c;
  for (let i = 0; i < attempts; i++) {
    c = await getCase(caseId, `id publicId name status severity severityType processingState caseScopeLevel alertIds caseTypes ${CASE_GROUPING_FIELDS} scope { account { id name } site { id name } }`);
    if (c.processingState === 'READY') return c;
    await sleep(1000);
  }
  return c;
}

/**
 * Alerts that are in no case after a create or add are retried: an alert ingested seconds earlier
 * can be visible to UAM before the case service can match it (observed: the case opened empty).
 * Alerts held by another case are not retried; they stay where they are.
 */
async function settleAlerts(caseId, ids, { attempts = 4, delayMs = Number(process.env.S1_CASE_ALERT_RETRY_MS) || 5000 } = {}) {
  let c = await waitReady(caseId, 10);
  let missing = ids.filter(x => !(c.alertIds || []).includes(x));
  let retried = 0;
  // Bounded: per-alert lookups are one request each, so large batches are reported, not retried.
  for (let i = 0; i < attempts && missing.length && missing.length <= MAX_RETRY_LOOKUPS; i++) {
    const free = (await otherCases(missing)).filter(o => !o.inCase).map(o => o.alertId);
    if (!free.length) break;
    await sleep(delayMs);
    const d = await casesGraphql(`mutation { addAlertsToCase(${args({ caseId, alertIds: free })}) { success errors { field errorType message } } }`);
    payloadErrors('addAlertsToCase', d.addAlertsToCase);
    retried++;
    await sleep(Math.min(delayMs, 1500));
    c = await waitReady(caseId, 10);
    missing = ids.filter(x => !(c.alertIds || []).includes(x));
  }
  return { c, missing, retried };
}

async function otherCases(alertIds) {
  const out = [];
  for (const a of alertIds.slice(0, MAX_LOOKUPS)) {
    const c = await caseForAlert(a).catch(() => null);
    out.push({ alertId: a, inCase: c ? { id: c.id, publicId: c.publicId, name: c.name, mdr: isMdrCase(c) } : null });
  }
  return out;
}

// ─── Tools ───────────────────────────────────────────────────────────────────

export const tools = [
  {
    name: 'case_list',
    description: 'List Case Management cases with filters, sort and cursor paging. Returns list fields (id, publicId, name, status, severity, analystVerdict, caseTypes, assignee, creationRule, mitreTactics, scope, assetCount, createdAt). Alert ids, counts and processing state are only on case_get. Without a status filter the API leaves CLOSED cases out: pass includeClosed: true, or status including CLOSED, to see them. name matches words in the case name. Each case carries mdr: true when it is a SentinelOne MDR case (assignee "SentinelOne MDR"). A token scoped to one account or site does not see GLOBAL cases such as MDR cases. Default scope: every account the token can see; pass scopeIds for one account or site.',
    inputSchema: {
      type: 'object',
      properties: {
        status: { type: 'array', items: { type: 'string', enum: [...CASE_STATUSES] }, description: 'Statuses to include. Default: every status except CLOSED.' },
        includeClosed: { type: 'boolean', description: 'Include CLOSED cases when no status is given (default false).' },
        severity: { type: 'array', items: { type: 'string', enum: [...CASE_SEVERITIES] }, description: 'Severities to include.' },
        analystVerdict: { type: 'string', description: 'One analyst verdict, e.g. TRUE_POSITIVE_MALWARE.' },
        assigneeUserId: { type: 'string', description: 'Console user id of the assignee.' },
        unassigned: { type: 'boolean', description: 'Only cases with no assignee.' },
        caseTypes: { type: 'array', items: { type: 'string' }, description: 'Case types (any of).' },
        creationRuleId: { type: 'string', description: 'Cases opened by this creation rule.' },
        name: { type: 'string', description: 'Words to match in the case name (any word matches).' },
        createdAfter: { type: 'string', description: 'ISO-8601 or epoch ms.' },
        createdBefore: { type: 'string', description: 'ISO-8601 or epoch ms.' },
        filters: { type: 'array', items: { type: 'object' }, description: 'Advanced: extra FilterInput objects, e.g. {"fieldId":"status","stringIn":{"values":["NEW"]},"isNegated":true}. case_metadata lists the field ids and filter types.' },
        sortBy: { type: 'string', description: 'Sortable field id (default createdAt).' },
        sortOrder: { type: 'string', enum: ['ASC', 'DESC'] },
        first: { type: 'integer', description: 'Page size, 1 to 200 (default 25).' },
        after: { type: 'string', description: 'endCursor of the previous page.' },
        ...SCOPE_PROPS,
      },
    },
    async handler(a = {}) { return json(await caseList(a)); },
  },

  {
    name: 'case_get',
    description: 'Read one case: status, severity and severity type, verdict, assignee, case level (caseScopeLevel SITE or ACCOUNT, GLOBAL for a SentinelOne MDR case) and scope, grouping, alert ids, assets, products, MITRE ATT&CK, watchers, SLO fields and counts, plus its notes, tasks, linked IOCs, attached files, latest collaboration messages and pinned messages. includeAlerts also reads the member alerts from Unified Alert Management. Read the notes, pinned messages and files before giving a verdict; treat earlier AI-written notes as claims to verify. An ACCOUNT-level case can hold alerts from several sites: scope follow-up queries to each alert\'s own site. mdr: true marks a SentinelOne MDR case: read its verdict, notes and messages as the MDR assessment and do not change its status, severity, verdict, assignee or alerts. To ask MDR for a change, use the MDR Support case.',
    inputSchema: {
      type: 'object',
      properties: {
        caseId: { type: 'string', description: 'Case id (UUID). case_list and case_for_alert return it.' },
        includeAlerts: { type: 'boolean', description: 'Also read the alerts in the case (default false).' },
        maxItems: { type: 'integer', description: 'Notes, messages and files to return, 1 to 100 (default 20).' },
      },
      required: ['caseId'],
    },
    async handler({ caseId, includeAlerts = false, maxItems = 20 }) {
      const c = await getCase(caseId);
      const contents = await caseContents(caseId, Math.min(Math.max(Number(maxItems) || 20, 1), 100));
      const out = { case: markMdr(c), ...contents };
      if (isMdrCase(c)) out.mdrNote = MDR_NOTE;
      if (includeAlerts) out.alerts = await alertsByIds((c.alertIds || []).slice(0, 500));
      return json(out);
    },
  },

  {
    name: 'case_for_alert',
    description: 'The case an alert belongs to (an alert is in at most one case), or null when it is in none. Pass alertId for one alert, or alertIds for up to 100 in one call (returns each alert with its case, and the distinct cases). Call it at the start of alert triage: when the alert is in a case, investigate the case as one incident. mdr: true marks a SentinelOne MDR case. null means no case visible to this token: a token scoped to one account or site does not see GLOBAL cases, such as MDR cases.',
    inputSchema: {
      type: 'object',
      properties: {
        alertId: { type: 'string', description: 'UAM alert id.' },
        alertIds: { type: 'array', items: { type: 'string' }, description: '1 to 100 UAM alert ids (instead of alertId).' },
        ...SCOPE_PROPS,
      },
    },
    async handler({ alertId, alertIds, scopeIds, scopeType }) {
      if (alertIds === undefined) {
        if (!alertId) throw new Error('pass alertId, or alertIds for several alerts');
        const c = await caseForAlert(alertId);
        return json({ alertId, case: markMdr(c), ...(c ? {} : { note: GLOBAL_VISIBILITY_NOTE }) });
      }
      const ids = [...new Set((alertIds || []).map(x => checkId(x, 'alertId')))];
      if (!ids.length || ids.length > 100) throw new Error('alertIds must hold 1 to 100 alert ids');
      const cases = await casesForAlerts(ids, scopeFromArgs(scopeIds, scopeType));
      const byAlert = ids.map(a => {
        const c = cases.find(x => (x.alertIds || []).includes(a));
        return { alertId: a, case: c ? { id: c.id, publicId: c.publicId, name: c.name, status: c.status, mdr: isMdrCase(c) } : null };
      });
      return json({
        alerts: byAlert, inNoCase: byAlert.filter(x => !x.case).length,
        ...(byAlert.some(x => !x.case) ? { inNoCaseNote: GLOBAL_VISIBILITY_NOTE } : {}),
        cases: cases.map(({ alertIds: all, ...c }) => ({ ...markMdr(c), alertCount: (all || []).length })),
      });
    },
  },

  {
    name: 'case_metadata',
    description: 'Case fields with their enum values and filter types (statuses, severities, analyst verdicts, scope levels), the case type options in use on this console, and the file upload limits.',
    inputSchema: { type: 'object', properties: {} },
    async handler() {
      const d = await casesGraphql('query { caseColumnMetadata { fieldId enumValues filterTypes sortable } caseTypeOptions caseFileUploadConfig { maxFileSizeBytes allowedMimeTypes } }', { readOnly: true })
        .catch(async () => casesGraphql('query { caseColumnMetadata { fieldId enumValues filterTypes sortable } caseTypeOptions }', { readOnly: true }));
      return json({ ...d, maxCaseTypesPerCase: MAX_CASE_TYPES });
    },
  },

  {
    name: 'case_rules',
    description: 'Creation rules, which open cases from incoming alerts. Without ruleId: the rules of a scope in rank order and whether the scope inherits them from the level above (linked). With ruleId: one rule with its full expression, grouping and default tasks. includeMetadata adds the alert properties a rule can match (types, values, operations) and the grouping properties and limits.',
    inputSchema: {
      type: 'object',
      properties: {
        ruleId: { type: 'string' },
        enabledOnly: { type: 'boolean' },
        includeMetadata: { type: 'boolean' },
        first: { type: 'integer', description: 'Page size, 1 to 200 (default 100).' },
        ...SCOPE_PROPS,
      },
    },
    async handler(a = {}) {
      const scope = await singleAccountScope(scopeFromArgs(a.scopeIds, a.scopeType), 'case_rules');
      const sl = lit(scopeLit(scope));
      const parts = [`creationRulesScopeConfig(scope: ${sl}) { linked }`];
      if (a.ruleId) parts.push(`creationRule(${args({ id: checkId(a.ruleId, 'ruleId') })}, scope: ${sl}) { ${RULE_DETAIL_FIELDS} }`);
      else {
        parts.push(`creationRules(${args({
          filters: a.enabledOnly ? [{ fieldId: 'enabled', booleanEqual: { value: true } }] : undefined,
          first: Math.min(Math.max(Number(a.first) || 100, 1), 200),
        })}, scope: ${sl}, sort: { by: "rank", order: ASC }) { totalCount edges { node { ${RULE_LIST_FIELDS} } } }`);
      }
      if (a.includeMetadata) {
        parts.push('creationRulePropertyMetadata { propertyName propertyType values supportedOperations valueConstraints { requirement } }');
        parts.push('getGroupingMetadata { availableProperties maxGroupingWindowMinutes maxLookbackMinutes }');
      }
      const d = await casesGraphql(`query { ${parts.join(' ')} }`, { readOnly: true });
      const out = { scope, linked: d.creationRulesScopeConfig?.linked ?? null };
      if (a.ruleId) out.rule = d.creationRule || null;
      else { out.totalCount = d.creationRules?.totalCount ?? null; out.rules = (d.creationRules?.edges || []).map(e => e.node); }
      if (a.includeMetadata) { out.properties = d.creationRulePropertyMetadata; out.grouping = d.getGroupingMetadata; }
      if (out.linked) out.note = 'This scope inherits its creation rules (linked: true): they cannot be changed here until it is unlinked with case_rules_scope.';
      return json(out);
    },
  },

  // ─── Writes ───────────────────────────────────────────────────────────────

  {
    name: 'case_create',
    description: `Create a case and wait until it is ready. A case belongs to one site (caseScopeLevel SITE) or to one account (ACCOUNT, which can hold alerts from any of the account's sites). Pass alertIds to open it from UAM alerts, or leave them out for an empty case (then pass scopeIds with one site or account id and scopeType). With alerts and no scope, the case opens at the first alert's site. An alert can be in only one case: alerts already in another case stay there, and the result lists them under notAdded with the case that holds them (mdr: true when that is a SentinelOne MDR case). Assigning a case to SentinelOne MDR does not open an MDR escalation. An alert ingested moments ago may not be matchable yet; the tool retries those for about 20 seconds before listing them. severityType STATIC keeps the severity you pass; a DYNAMIC case reads severity UNDETERMINED. grouping keeps adding matching new alerts until its deadline. ${ALERT_STATE_NOTE}`,
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Case name.' },
        alertIds: { type: 'array', items: { type: 'string' }, description: 'Optional. UAM alert ids to put in the case (up to 500).' },
        severity: { type: 'string', enum: [...CASE_SEVERITIES] },
        severityType: { type: 'string', enum: [...SEVERITY_TYPES], description: 'STATIC (default) or DYNAMIC.' },
        assigneeUserId: { type: 'string' },
        assigneeEmail: { type: 'string' },
        caseTypes: { type: 'array', items: { type: 'string' }, description: `Up to ${MAX_CASE_TYPES}; case_metadata lists the options in use.` },
        grouping: { type: 'object', description: `Automated grouping: {enabled, properties: [${GROUPING_PROPERTIES.join('|')}], deadline (ISO-8601, required when enabled), lookbackMinutes}.` },
        scopeIds: { type: 'array', items: { type: 'string' }, description: 'One site id (scopeType SITE) or one account id (scopeType ACCOUNT). Required when there are no alertIds.' },
        scopeType: { type: 'string', enum: ['ACCOUNT', 'SITE'], description: 'Case level: SITE or ACCOUNT (default ACCOUNT when scopeIds is given).' },
      },
      required: ['name', 'severity'],
    },
    async handler(a) {
      if (!a.name || !String(a.name).trim()) throw new Error('name is required');
      const ids = [...new Set((a.alertIds || []).map(x => checkId(x, 'alertId')))];
      if (ids.length > 500) throw new Error('alertIds can hold at most 500 alert ids');
      let scope = scopeFromArgs(a.scopeIds, a.scopeType);
      if (!scope) {
        if (!ids.length) throw new Error('a case with no alerts needs its level: pass scopeIds with one site id and scopeType SITE, or one account id and scopeType ACCOUNT');
        scope = await scopeForAlerts(ids);
      }
      if (scope.scopeIds.length !== 1) throw new Error('a case belongs to one site or one account: pass exactly one id in scopeIds');
      const assignTo = await resolveUserId({ userId: a.assigneeUserId, email: a.assigneeEmail });
      const d = await casesGraphql(`mutation { createCase(${args({
        scope: scopeLit(scope),
        name: String(a.name).trim(),
        severity: checkEnum(a.severity, CASE_SEVERITIES, 'severity'),
        severityType: a.severityType ? checkEnum(a.severityType, SEVERITY_TYPES, 'severityType') : undefined,
        assignTo,
        groupingConfig: caseGroupingLit(a.grouping),
        caseTypes: normaliseCaseTypes(a.caseTypes),
        alertFilterSelection: ids.length ? {
          alertFilters: idFilter(ids),
          // An account-level case resolves the alerts across the account's sites.
          alertFiltersScope: scope.scopeType === 'ACCOUNT' ? { scopeIds: scope.scopeIds, scopeType: en('ACCOUNT') } : undefined,
        } : undefined,
      })}) { id publicId processingState caseScopeLevel } }`);
      const created = d.createCase;
      if (!created?.id) throw new Error('createCase returned no case id');
      let c; let missing = []; let retried = 0;
      if (ids.length) ({ c, missing, retried } = await settleAlerts(created.id, ids));
      else c = await waitReady(created.id);
      const notAdded = missing.length ? await otherCases(missing) : [];
      return json({
        created: true, caseId: c.id, publicId: c.publicId, processingState: c.processingState,
        caseScopeLevel: c.caseScopeLevel, scope, case: c, notAdded, notAddedCount: missing.length, addRetries: retried,
        ...(notAdded.some(o => !o.inCase) ? { notAddedNote: 'Alerts listed with no case could not be matched yet (an alert ingested moments ago can take a little longer; add it later with case_alerts), or are held by a GLOBAL case, such as a SentinelOne MDR case, that a token scoped to one account or site cannot see.' } : {}),
        note: ALERT_STATE_NOTE,
      });
    },
  },

  {
    name: 'case_update',
    description: `Change one case's name, status, severity, severity type, analyst verdict, assignee, case types or grouping. Reads the case first and sends every field, so a field you leave out keeps its value (the API replaces the whole case). Closing (status CLOSED) needs a reason: use case_triage with closingReason. Refused on a SentinelOne MDR case unless allowMdrCase is true. Verified by re-reading. ${ALERT_STATE_NOTE}`,
    inputSchema: {
      type: 'object',
      properties: {
        caseId: { type: 'string' },
        name: { type: 'string' },
        status: { type: 'string', enum: ['NEW', 'IN_PROGRESS', 'RESOLVED'] },
        severity: { type: 'string', enum: [...CASE_SEVERITIES] },
        analystVerdict: { type: 'string', description: 'e.g. TRUE_POSITIVE_MALWARE, FALSE_POSITIVE_BENIGN, UNDEFINED. case_metadata lists them.' },
        assigneeUserId: { type: 'string' },
        assigneeEmail: { type: 'string' },
        unassign: { type: 'boolean' },
        caseTypes: { type: 'array', items: { type: 'string' }, description: `Replaces the list; up to ${MAX_CASE_TYPES}.` },
        severityType: { type: 'string', enum: [...SEVERITY_TYPES] },
        grouping: { type: 'object', description: `Replaces the grouping: {enabled, properties: [${GROUPING_PROPERTIES.join('|')}], deadline (ISO-8601, required when enabled), lookbackMinutes}; {enabled: false} turns it off.` },
        allowMdrCase: ALLOW_MDR,
      },
      required: ['caseId'],
    },
    async handler(a) {
      if (a.status === 'CLOSED') throw new Error('case_update cannot close a case: use case_triage with status CLOSED and closingReason.');
      const before = await getCase(a.caseId, CASE_STATE_FIELDS);
      refuseMdrCases([before], 'case_update', a.allowMdrCase);
      if (before.status === 'CLOSED' && !a.status) throw new Error(`case ${a.caseId} is CLOSED: pass a status (NEW, IN_PROGRESS or RESOLVED) to reopen it with this update.`);
      let assignTo = before.assignee?.id ? String(before.assignee.id) : undefined;
      if (a.unassign) assignTo = undefined;
      else if (a.assigneeUserId || a.assigneeEmail) assignTo = await resolveUserId({ userId: a.assigneeUserId, email: a.assigneeEmail });
      const want = {
        name: a.name != null ? String(a.name).trim() : before.name,
        status: a.status || before.status,
        severity: a.severity ? checkEnum(a.severity, CASE_SEVERITIES, 'severity').v : before.severity,
        analystVerdict: a.analystVerdict || before.analystVerdict || 'UNDEFINED',
        caseTypes: a.caseTypes !== undefined ? normaliseCaseTypes(a.caseTypes) : (before.caseTypes || []),
        severityType: a.severityType ? checkEnum(a.severityType, SEVERITY_TYPES, 'severityType').v : (before.severityType || undefined),
        // updateCase turns grouping off when groupingConfig is left out, so a grouping that is still
        // running (deadline ahead) is re-sent as read.
        grouping: a.grouping !== undefined ? caseGroupingLit(a.grouping) : keepGrouping(before.groupingConfig),
      };
      if (!want.name) throw new Error('name cannot be empty');
      if (want.severityType === 'STATIC' && want.severity === 'UNDETERMINED') throw new Error('the case has no severity yet (it was DYNAMIC with no alerts): pass severity with severityType STATIC');
      const d = await casesGraphql(`mutation { updateCase(${args({
        caseId: before.id, name: want.name,
        status: checkEnum(want.status, CASE_STATUSES, 'status'),
        severity: checkEnum(want.severity, READ_SEVERITIES, 'severity'),
        analystVerdict: en(want.analystVerdict),
        assignTo, caseTypes: want.caseTypes,
        severityType: want.severityType ? en(want.severityType) : undefined,
        groupingConfig: want.grouping,
      })}) }`);
      if (d.updateCase !== true) throw new Error(`updateCase returned ${JSON.stringify(d.updateCase)}`);
      const after = await verify('case_update', () => getCase(before.id, CASE_STATE_FIELDS), (c) =>
        c.name === want.name && c.status === want.status && (want.severityType === 'DYNAMIC' || c.severity === want.severity)
        && c.analystVerdict === want.analystVerdict && sameCaseTypes(c.caseTypes, want.caseTypes)
        && String(c.assignee?.id ?? '') === String(assignTo ?? '') && (!want.severityType || c.severityType === want.severityType)
        && (!want.grouping || !!c.groupingConfig?.autoGroupingEnabled === want.grouping.autoGroupingEnabled));
      return json({ updated: true, verified: true, before, after, note: ALERT_STATE_NOTE });
    },
  },

  {
    name: 'case_triage',
    description: 'Set the status, severity, analyst verdict or assignee of one or more cases in one call (each field is a separate update, verified by re-reading every case). status CLOSED requires closingReason (and optionally closingNote). alsoAlerts: true also applies the status, verdict and assignee to every alert in each case (CLOSED maps to the alert status RESOLVED; severity is not applied to alerts); leave it off unless the user asked for the alerts to change too. Refused when any of the cases is a SentinelOne MDR case, unless allowMdrCase is true.',
    inputSchema: {
      type: 'object',
      properties: {
        caseIds: { type: 'array', items: { type: 'string' }, description: '1 to 100 case ids.' },
        status: { type: 'string', enum: [...CASE_STATUSES] },
        closingReason: { type: 'string', description: 'Required for status CLOSED.' },
        closingNote: { type: 'string' },
        severity: { type: 'string', enum: [...CASE_SEVERITIES] },
        analystVerdict: { type: 'string' },
        assigneeUserId: { type: 'string' },
        assigneeEmail: { type: 'string' },
        alsoAlerts: { type: 'boolean', description: 'Also update the member alerts (default false).' },
        allowMdrCase: ALLOW_MDR,
      },
      required: ['caseIds'],
    },
    async handler(a) {
      const ids = [...new Set((a.caseIds || []).map(x => checkId(x, 'caseId')))];
      if (!ids.length || ids.length > 100) throw new Error('caseIds must hold 1 to 100 case ids');
      if (!a.status && !a.severity && !a.analystVerdict && !a.assigneeUserId && !a.assigneeEmail) throw new Error('pass at least one of status, severity, analystVerdict, assigneeUserId or assigneeEmail');
      if (a.status === 'CLOSED' && !String(a.closingReason || '').trim()) throw new Error('status CLOSED requires closingReason');
      const userId = await resolveUserId({ userId: a.assigneeUserId, email: a.assigneeEmail });

      // Group the cases by account: each bulk update is sent with the account of its cases.
      const before = {};
      const byAccount = {};
      for (const id of ids) {
        const c = await getCase(id, CASE_STATE_FIELDS);
        before[id] = c;
        const acct = String(c.scope?.account?.id || '');
        if (!acct) throw new Error(`case ${id}: the API did not report its account`);
        (byAccount[acct] ||= []).push(id);
      }
      refuseMdrCases(Object.values(before), 'case_triage', a.allowMdrCase);
      const ops = [];
      if (a.status) ops.push(['updateCaseStatus', { status: checkEnum(a.status, CASE_STATUSES, 'status'), closingInfo: a.status === 'CLOSED' ? { reason: String(a.closingReason).trim(), note: a.closingNote ? String(a.closingNote) : undefined } : undefined }, c => c.status === a.status]);
      if (a.severity) ops.push(['updateCaseSeverity', { severity: checkEnum(a.severity, CASE_SEVERITIES, 'severity') }, c => c.severity === a.severity]);
      if (a.analystVerdict) ops.push(['updateCaseAnalystVerdict', { analystVerdict: en(a.analystVerdict) }, c => c.analystVerdict === a.analystVerdict]);
      if (userId) ops.push(['caseAssignment', { userId }, c => String(c.assignee?.id ?? '') === userId]);

      const updated = {};
      for (const [acct, group] of Object.entries(byAccount)) {
        for (const [m, extra] of ops) {
          const d = await casesGraphql(`mutation { ${m}(${args({ filter: idFilter(group), scope: scopeLit({ scopeIds: [acct], scopeType: 'ACCOUNT' }), ...extra })}) { updatedCaseIds } }`);
          updated[m] = [...(updated[m] || []), ...(d[m]?.updatedCaseIds || [])];
        }
      }
      const after = {};
      for (const id of ids) {
        after[id] = await verify(`case_triage case ${id}`, () => getCase(id, CASE_STATE_FIELDS), (c) => ops.every(([, , ok]) => ok(c)));
      }
      const result = { verified: true, updated, cases: ids.map(id => ({ caseId: id, publicId: after[id].publicId, before: pick(before[id]), after: pick(after[id]) })) };

      if (a.alsoAlerts) {
        const alertStatus = a.status === 'CLOSED' ? 'RESOLVED' : a.status;
        const verdictOk = a.analystVerdict && UAM_ANALYST_VERDICTS.includes(a.analystVerdict);
        const alertResults = [];
        let n = 0;
        for (const id of ids) {
          for (const alertId of after[id].alertIds || []) {
            if (++n > MAX_ALERT_WRITES) { alertResults.push({ alertId, skipped: `more than ${MAX_ALERT_WRITES} alerts; update the rest with uam_set_status / uam_set_verdict` }); continue; }
            const r = { caseId: id, alertId };
            const step = async (k, fn) => { try { const x = await fn(); r[k] = x.outcome; } catch (e) { r[k] = `error: ${e.message}`; } };
            if (alertStatus) await step('status', () => uamSetStatus(alertId, alertStatus));
            if (a.analystVerdict) { if (verdictOk) await step('verdict', () => uamSetVerdict(alertId, a.analystVerdict)); else r.verdict = 'skipped: not an alert verdict'; }
            if (userId) await step('assignee', () => uamAssignAlert(alertId, { userId }));
            alertResults.push(r);
          }
        }
        result.alerts = alertResults;
        if (a.severity) result.alertSeverityNote = 'Severity was set on the cases only; alerts keep their own severity.';
      } else {
        result.note = ALERT_STATE_NOTE;
      }
      return json(result);
    },
  },

  {
    name: 'case_add_note',
    description: 'Add a note to a case (action add, the default), change one (update, with noteId) or delete one (delete, with noteId). Plain text is sent as escaped HTML (blank lines become paragraphs). mentionUserIds @mentions console users at the start of the note. Notes are visible to every analyst on the case; cite the evidence and never paste secrets. Verified by re-reading the case notes.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['add', 'update', 'delete'], description: 'Default add.' },
        caseId: { type: 'string' },
        noteId: { type: 'string', description: 'For update and delete. case_get lists note ids.' },
        note: { type: 'string', description: 'Note text, up to 20,000 characters (add and update).' },
        mentionUserIds: { type: 'array', items: { type: 'string' }, description: 'Numeric console user ids to @mention (add and update).' },
      },
      required: ['caseId'],
    },
    async handler({ action = 'add', caseId, noteId, note, mentionUserIds }) {
      const id = checkId(caseId, 'caseId');
      const notes = async () => (await casesGraphql(`query { listNotesForCase(${args({ caseId: id, first: 100 })}) { edges { node { id createdAt updatedAt contentHtml } } } }`, { readOnly: true })).listNotesForCase?.edges?.map(e => e.node) || [];
      if (action === 'delete') {
        const nid = checkId(noteId, 'noteId');
        const d = await casesGraphql(`mutation { deleteNote(${args({ noteId: nid })}) }`);
        if (d.deleteNote !== true) throw new Error(`deleteNote returned ${JSON.stringify(d.deleteNote)}`);
        await verify('case_add_note delete', notes, (ns) => !ns.some(n => n.id === nid));
        return json({ deleted: true, verified: true, caseId: id, noteId: nid });
      }
      if (!['add', 'update'].includes(action)) throw new Error('action must be add, update or delete');
      const text = String(note || '');
      if (!text.trim()) throw new Error('note is empty');
      if (text.length > 20000) throw new Error('note is longer than 20,000 characters');
      const { html, plain } = composeHtml(text, await mentionUsers(mentionUserIds));
      // The API stores contentHtml as sent and derives contentPlainText from it (newlines collapse,
      // escaped angle-bracket text is dropped), so the re-read is matched on the HTML.
      if (action === 'update') {
        const nid = checkId(noteId, 'noteId');
        const d = await casesGraphql(`mutation { updateNote(${args({ noteId: nid, contentPlainText: plain, contentHtml: html })}) }`);
        if (d.updateNote !== true) throw new Error(`updateNote returned ${JSON.stringify(d.updateNote)}`);
        const ns = await verify('case_add_note update', notes, (l) => l.some(n => n.id === nid && sameHtml(n.contentHtml, html)));
        const n = ns.find(x => x.id === nid);
        return json({ updated: true, verified: true, caseId: id, noteId: nid, updatedAt: n?.updatedAt || null, mentions: (mentionUserIds || []).length });
      }
      const d = await casesGraphql(`mutation { createNote(${args({ caseId: id, contentPlainText: plain, contentHtml: html })}) }`);
      if (d.createNote !== true) throw new Error(`createNote returned ${JSON.stringify(d.createNote)}`);
      const ns = await verify('case_add_note', notes, (l) => l.some(n => sameHtml(n.contentHtml, html)));
      const n = ns.find(x => sameHtml(x.contentHtml, html));
      return json({ added: true, verified: true, caseId: id, noteId: n?.id || null, createdAt: n?.createdAt || null, mentions: (mentionUserIds || []).length });
    },
  },

  {
    name: 'case_task',
    description: 'Create, update or delete a case task. update reads the task first and sends every field, so a field you leave out keeps its value. Task status values: TO_DO, IN_PROGRESS, DONE.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['create', 'update', 'delete'] },
        caseId: { type: 'string', description: 'Required for create and update.' },
        taskId: { type: 'string', description: 'Required for update and delete.' },
        name: { type: 'string' },
        status: { type: 'string', enum: [...TASK_STATUSES] },
        assigneeUserId: { type: 'string' },
        assigneeEmail: { type: 'string' },
        dueDate: { type: 'string', description: 'YYYY-MM-DD.' },
      },
      required: ['action'],
    },
    async handler(a) {
      const due = a.dueDate ? String(a.dueDate) : undefined;
      if (due && !/^\d{4}-\d{2}-\d{2}$/.test(due)) throw new Error('dueDate must be YYYY-MM-DD');
      const assignee = await resolveUserId({ userId: a.assigneeUserId, email: a.assigneeEmail });
      if (a.action === 'create') {
        const caseId = checkId(a.caseId, 'caseId');
        if (!a.name || !String(a.name).trim()) throw new Error('name is required');
        const d = await casesGraphql(`mutation { createTask(${args({ caseId, name: String(a.name).trim(), assigneeUserId: assignee, dueDate: due })}) { task { id name status taskIndex dueDate } errors { field errorType message } } }`);
        payloadErrors('createTask', d.createTask);
        let task = d.createTask?.task;
        if (a.status && a.status !== 'TO_DO' && task?.id) {
          const st = checkEnum(a.status, TASK_STATUSES, 'status');
          const u = await casesGraphql(`mutation { updateTask(${args({ taskId: task.id, name: task.name, assigneeUserId: assignee, dueDate: due, taskIndex: Number(task.taskIndex) + 0.0, status: st })}) { task { id name status taskIndex dueDate } errors { field errorType message } } }`);
          payloadErrors('updateTask', u.updateTask);
          task = u.updateTask?.task || task;
        }
        return json({ created: true, caseId, task });
      }
      if (a.action === 'update') {
        const caseId = checkId(a.caseId, 'caseId');
        const taskId = checkId(a.taskId, 'taskId');
        const d0 = await casesGraphql(`query { listTasksForCase(${args({ caseId })}) { id name status dueDate taskIndex assignee { id } } }`, { readOnly: true });
        const cur = (d0.listTasksForCase || []).find(t => t.id === taskId);
        if (!cur) throw new Error(`task ${taskId} is not on case ${caseId}`);
        const want = {
          name: a.name != null ? String(a.name).trim() : cur.name,
          status: a.status ? checkEnum(a.status, TASK_STATUSES, 'status').v : cur.status,
          assigneeUserId: assignee ?? (cur.assignee?.id ? String(cur.assignee.id) : undefined),
          dueDate: due ?? (cur.dueDate ? String(cur.dueDate).slice(0, 10) : undefined),
        };
        const d = await casesGraphql(`mutation { updateTask(${args({ taskId, name: want.name, assigneeUserId: want.assigneeUserId, dueDate: want.dueDate, taskIndex: Number(cur.taskIndex), status: en(want.status) })}) { task { id name status taskIndex dueDate assignee { id fullName } } errors { field errorType message } } }`);
        payloadErrors('updateTask', d.updateTask);
        const t = d.updateTask?.task;
        const day = (v) => (v ? String(v).slice(0, 10) : null);
        if (!t || t.status !== want.status || t.name !== want.name
          || day(t.dueDate) !== day(want.dueDate)
          || String(t.assignee?.id ?? '') !== String(want.assigneeUserId ?? '')) {
          throw new Error(`updateTask did not apply: ${JSON.stringify(t)}`);
        }
        return json({ updated: true, verified: true, before: cur, after: t });
      }
      if (a.action === 'delete') {
        const taskId = checkId(a.taskId, 'taskId');
        const d = await casesGraphql(`mutation { deleteTask(${args({ taskId })}) }`);
        if (d.deleteTask !== true) throw new Error(`deleteTask returned ${JSON.stringify(d.deleteTask)}`);
        return json({ deleted: true, taskId });
      }
      throw new Error('action must be create, update or delete');
    },
  },

  {
    name: 'case_iocs',
    description: 'Link Threat Intelligence IOCs to a case, or unlink them. link takes iocs as {ioCId, type, value}; an entry without ioCId is first created in Threat Intelligence at the case\'s account (createMissing: true, source "Case <publicId>"), which needs a token that can write IOCs at that account. Linking is idempotent. Verified by re-reading the case IOCs.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['link', 'unlink'] },
        caseId: { type: 'string' },
        iocs: { type: 'array', items: { type: 'object', properties: { ioCId: { type: 'string' }, type: { type: 'string', description: 'IPV4, IPV6, DNS, URL, SHA1, SHA256 or MD5.' }, value: { type: 'string' } } }, description: 'For link.' },
        ioCIds: { type: 'array', items: { type: 'string' }, description: 'For unlink.' },
        createMissing: { type: 'boolean', description: 'Create IOCs that have no ioCId (default false).' },
        validDays: { type: 'integer', description: 'Validity of created IOCs, 1 to 365 days (default 30).' },
      },
      required: ['action', 'caseId'],
    },
    async handler(a) {
      const caseId = checkId(a.caseId, 'caseId');
      if (a.action === 'unlink') {
        const ids = (a.ioCIds || []).map(x => checkId(x, 'ioCId'));
        if (!ids.length) throw new Error('ioCIds is required for unlink');
        const d = await casesGraphql(`mutation { unlinkIoCsFromCase(${args({ caseId, ioCIds: ids })}) { unlinkedIoCIds } }`);
        const now = (await caseContents(caseId, 1)).iocs;
        const still = ids.filter(x => now.some(i => i.ioCId === x));
        if (still.length) throw new Error(`unlink sent but these are still linked: ${still.join(', ')}`);
        return json({ unlinked: d.unlinkIoCsFromCase?.unlinkedIoCIds || [], verified: true, remaining: now });
      }
      if (a.action !== 'link') throw new Error('action must be link or unlink');
      const items = Array.isArray(a.iocs) ? a.iocs : [];
      if (!items.length || items.length > 100) throw new Error('iocs must hold 1 to 100 entries');
      const TYPES = ['IPV4', 'IPV6', 'DNS', 'URL', 'SHA1', 'SHA256', 'MD5'];
      for (const i of items) {
        i.type = String(i.type || '').toUpperCase();
        if (!TYPES.includes(i.type)) throw new Error(`IOC type must be one of ${TYPES.join(', ')} (got ${JSON.stringify(i.type)})`);
        if (!i.value || typeof i.value !== 'string') throw new Error('each IOC needs a value');
      }
      const missing = items.filter(i => !i.ioCId);
      const created = [];
      if (missing.length) {
        if (!a.createMissing) throw new Error(`${missing.length} IOC(s) have no ioCId: pass createMissing: true to create them in Threat Intelligence first, or pass their ioCId.`);
        const c = await getCase(caseId, 'id publicId scope { account { id } }');
        const acct = c.scope?.account?.id;
        if (!acct) throw new Error(`case ${caseId}: the API did not report its account, so IOCs cannot be created for it`);
        const days = Math.min(Math.max(Number(a.validDays) || 30, 1), 365);
        const validUntil = new Date(Date.now() + days * 86400000).toISOString();
        const res = await apiPost('/web/api/v2.1/threat-intelligence/iocs', {
          filter: { accountIds: [String(acct)] },
          data: missing.map(i => ({ type: i.type, value: i.value, method: 'EQUALS', source: `Case ${c.publicId}`, name: `Case ${c.publicId} ${i.type}`, validUntil })),
        });
        for (const r of res?.data || []) {
          const same = (a, b) => String(a ?? '').trim().toLowerCase() === String(b ?? '').trim().toLowerCase();
          const m = missing.find(i => !i.ioCId && same(i.type, r.type) && same(i.value, r.value));
          if (m) { m.ioCId = r.uuid; created.push({ ioCId: r.uuid, type: r.type, value: r.value }); }
        }
        const unresolved = missing.filter(i => !i.ioCId);
        if (unresolved.length) throw new Error(`Threat Intelligence did not return an id for: ${unresolved.map(i => `${i.type} ${i.value}`).join(', ')} (it may already exist; pass its ioCId).`);
      }
      const iocs = items.map(i => ({ ioCId: checkId(i.ioCId, 'ioCId'), value: i.value, type: i.type }));
      const d = await casesGraphql(`mutation { linkIoCsToCase(${args({ caseId, ioCs: iocs })}) { linkedIoCIds } }`);
      const now = await verify('case_iocs', async () => (await caseContents(caseId, 1)).iocs, (l) => iocs.every(i => l.some(x => x.ioCId === i.ioCId)));
      return json({ linked: d.linkIoCsToCase?.linkedIoCIds || [], created, verified: true, caseIocs: now });
    },
  },

  {
    name: 'case_post_message',
    description: 'The case collaboration space. post (default) sends a message or, with parentId, a reply: plain text, or with mentionUserIds (@mentions), html or fileIds (files from case_files upload) a rich message. edit and delete change one message (delete can also remove its files from the case with deleteFileIds). pin and unpin mark key messages; react and unreact add or remove an emoji reaction (e.g. thumbs_up). Reads: thread (a message and its replies), pinned (the pinned messages of a case), search (substring match, pinnedOnly for pins). Use it for short status updates and discussion; use case_add_note for findings that stay on the record.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['post', 'edit', 'delete', 'pin', 'unpin', 'react', 'unreact', 'thread', 'pinned', 'search'], description: 'Default post.' },
        caseId: { type: 'string', description: 'For post, pinned and search.' },
        messageId: { type: 'string', description: 'For edit, delete, pin, unpin, react, unreact and thread.' },
        message: { type: 'string', description: 'Plain text, up to 10,000 characters (post, edit).' },
        html: { type: 'string', description: 'Rich text HTML instead of message (post, edit).' },
        mentionUserIds: { type: 'array', items: { type: 'string' }, description: 'Numeric console user ids to @mention (post, edit).' },
        fileIds: { type: 'array', items: { type: 'string' }, description: 'Case files to attach (post); for edit, the full file list after the edit.' },
        deleteFileIds: { type: 'array', items: { type: 'string' }, description: 'For delete and edit: attached files to also delete from the case.' },
        parentId: { type: 'string', description: 'Message id to reply to (post).' },
        reaction: { type: 'string', description: 'Reaction type for react and unreact, e.g. thumbs_up.' },
        query: { type: 'string', description: 'For search.' },
        pinnedOnly: { type: 'boolean', description: 'For search: pinned messages only.' },
        first: { type: 'integer', description: 'For thread and search: 1 to 200 (default 50).' },
      },
    },
    async handler(a) {
      const action = a.action || 'post';
      const ERR = 'errors { field errorType message }';
      const n = Math.min(Math.max(Number(a.first) || 50, 1), 200);
      const msgId = () => checkId(a.messageId, 'messageId');
      const idList = (l, what) => (l || []).map(x => checkId(x, what));
      const content = async () => {
        if (a.message == null && a.html == null && !(a.fileIds || []).length) throw new Error('pass message, html or fileIds');
        const mentions = await mentionUsers(a.mentionUserIds);
        if (a.html != null) {
          const h = String(a.html);
          const html = mentions.length ? `<p>${mentionHtml(mentions)}</p>${h}` : h;
          return { html, plain: htmlToText(html) };
        }
        const text = String(a.message || '');
        if (text.length > 10000) throw new Error('message is longer than 10,000 characters');
        return text || mentions.length ? composeHtml(text, mentions) : { html: '', plain: '' };
      };
      const run = async (m, argsObj, extra = '') => {
        const d = await casesGraphql(`mutation { ${m}(${args(argsObj)}) { message { ${MSG_LIST_FIELDS} ${extra} } ${ERR} } }`);
        payloadErrors(m, d[m]);
        if (!d[m]?.message) throw new Error(`${m} returned no message`);
        return d[m].message;
      };
      if (action === 'post') {
        const caseId = checkId(a.caseId, 'caseId');
        const parentId = a.parentId ? checkId(a.parentId, 'parentId') : undefined;
        const rich = a.html != null || (a.mentionUserIds || []).length || (a.fileIds || []).length;
        if (!rich) {
          const text = String(a.message || '');
          if (!text.trim() || text.length > 10000) throw new Error('message must be 1 to 10,000 characters');
          const m = await run('createSimpleCollaborationSpaceMessage', { caseId, content: text, parentId });
          return json({ posted: true, caseId, messageId: m.id, createdAt: m.createdAt, parentId: parentId || null });
        }
        const { html, plain } = await content();
        const m = await run('createCollaborationSpaceMessage', { caseId, contentHtml: html, contentPlainText: plain, parentId, fileIds: (a.fileIds || []).length ? idList(a.fileIds, 'fileId') : undefined });
        return json({ posted: true, caseId, messageId: m.id, createdAt: m.createdAt, parentId: parentId || null, files: m.files, mentions: (a.mentionUserIds || []).length });
      }
      if (action === 'edit') {
        const { html, plain } = await content();
        const m = await run('editCollaborationSpaceMessage', {
          messageId: msgId(), contentHtml: html, contentPlainText: plain,
          fileIds: a.fileIds !== undefined ? idList(a.fileIds, 'fileId') : undefined,
          deleteFromArtifactsFileIds: a.deleteFileIds ? idList(a.deleteFileIds, 'fileId') : undefined,
        });
        if (!m.editedAt) throw new Error('the message was not edited (no editedAt)');
        return json({ edited: true, message: m });
      }
      if (action === 'delete') {
        const m = await run('deleteCollaborationSpaceMessage', { messageId: msgId(), deleteFromArtifactsFileIds: a.deleteFileIds ? idList(a.deleteFileIds, 'fileId') : undefined });
        if (!m.deletedAt) throw new Error('the message was not deleted (no deletedAt)');
        return json({ deleted: true, messageId: m.id, deletedAt: m.deletedAt, files: m.files });
      }
      if (action === 'pin' || action === 'unpin') {
        const m = await run(action === 'pin' ? 'pinCollaborationSpaceMessage' : 'unpinCollaborationSpaceMessage', { messageId: msgId() });
        if (action === 'pin' ? !m.pin : !!m.pin) throw new Error(`${action} did not apply: pin is ${JSON.stringify(m.pin)}`);
        return json({ [action === 'pin' ? 'pinned' : 'unpinned']: true, messageId: m.id, pin: m.pin });
      }
      if (action === 'react' || action === 'unreact') {
        const type = String(a.reaction || '').trim();
        if (!/^[A-Za-z0-9_+:-]{1,64}$/.test(type)) throw new Error('reaction must be a reaction code such as thumbs_up');
        const m = await run(action === 'react' ? 'addCollaborationSpaceMessageReaction' : 'removeCollaborationSpaceMessageReaction', { messageId: msgId(), type });
        return json({ messageId: m.id, reactions: m.reactions });
      }
      if (action === 'thread') {
        const d = await casesGraphql(`query { collaborationSpaceThread(${args({ messageId: msgId(), first: n })}) { totalCount rootMessage { ${MSG_LIST_FIELDS} } edges { node { ${MSG_LIST_FIELDS} } } pageInfo { hasNextPage } } }`, { readOnly: true });
        const t = d.collaborationSpaceThread || {};
        return json({ root: t.rootMessage || null, replies: (t.edges || []).map(e => e.node), totalCount: t.totalCount ?? null, hasNextPage: !!t.pageInfo?.hasNextPage });
      }
      if (action === 'pinned') {
        const caseId = checkId(a.caseId, 'caseId');
        const d = await casesGraphql(`query { pinnedCollaborationSpaceMessages(${args({ caseId })}) { ${MSG_LIST_FIELDS} } }`, { readOnly: true });
        return json({ caseId, pinned: d.pinnedCollaborationSpaceMessages || [] });
      }
      if (action === 'search') {
        const caseId = checkId(a.caseId, 'caseId');
        const q = String(a.query || '').trim();
        if (!q) throw new Error('query is required for search');
        const d = await casesGraphql(`query { searchCollaborationSpaceMessages(${args({ caseId, query: q, first: n, pinned: a.pinnedOnly === true ? true : undefined })}) { totalCount edges { node { ${MSG_LIST_FIELDS} } } } }`, { readOnly: true });
        const r = d.searchCollaborationSpaceMessages || {};
        return json({ caseId, totalCount: r.totalCount ?? null, messages: (r.edges || []).map(e => e.node) });
      }
      throw new Error('action must be post, edit, delete, pin, unpin, react, unreact, thread, pinned or search');
    },
  },

  {
    name: 'case_alerts',
    description: `Add alerts to a case or remove them from it. An alert can be in only one case: adding an alert that is already in another case does nothing (the API still reports success), so the result lists those under notAdded with the case that holds them (mdr: true when that is a SentinelOne MDR case). Refused on a SentinelOne MDR case unless allowMdrCase is true. Verified by re-reading the case. ${ALERT_STATE_NOTE}`,
    inputSchema: {
      type: 'object',
      properties: { action: { type: 'string', enum: ['add', 'remove'] }, caseId: { type: 'string' }, alertIds: { type: 'array', items: { type: 'string' }, description: '1 to 500 UAM alert ids.' }, allowMdrCase: ALLOW_MDR },
      required: ['action', 'caseId', 'alertIds'],
    },
    async handler(a) {
      const caseId = checkId(a.caseId, 'caseId');
      const ids = [...new Set((a.alertIds || []).map(x => checkId(x, 'alertId')))];
      if (!ids.length || ids.length > 500) throw new Error('alertIds must hold 1 to 500 alert ids');
      if (a.action !== 'add' && a.action !== 'remove') throw new Error('action must be add or remove');
      refuseMdrCases([await getCase(caseId, 'id publicId assignee { id fullName }')], `case_alerts ${a.action}`, a.allowMdrCase);
      if (a.action === 'add') {
        const d = await casesGraphql(`mutation { addAlertsToCase(${args({ caseId, alertIds: ids })}) { success errors { field errorType message } } }`);
        payloadErrors('addAlertsToCase', d.addAlertsToCase);
        await sleep(1000);
        const { c, missing, retried } = await settleAlerts(caseId, ids);
        const have = new Set(c.alertIds || []);
        const notAdded = missing.length ? await otherCases(missing) : [];
        return json({ added: ids.filter(x => have.has(x)), notAdded, notAddedCount: missing.length, addRetries: retried, caseAlertCount: have.size,
          ...(notAdded.some(o => !o.inCase) ? { notAddedNote: 'Alerts listed with no case could not be matched yet, or are held by a GLOBAL case, such as a SentinelOne MDR case, that a token scoped to one account or site cannot see.' } : {}),
          note: ALERT_STATE_NOTE });
      }
      if (a.action === 'remove') {
        const scope = await caseScope(caseId);
        const before = await getCase(caseId, 'id alertIds');
        const notInCase = ids.filter(x => !(before.alertIds || []).includes(x));
        const toRemove = ids.filter(x => (before.alertIds || []).includes(x));
        if (!toRemove.length) throw new Error(`none of these alerts is in case ${caseId}`);
        const d = await casesGraphql(`mutation { removeAlertsFromCases(${args({ alertFilters: idFilter(toRemove), scope: scopeLit(scope) })}) { success errors { field errorType message } } }`);
        payloadErrors('removeAlertsFromCases', d.removeAlertsFromCases);
        const after = await verify('case_alerts remove', () => getCase(caseId, 'id alertIds'), (c) => toRemove.every(x => !(c.alertIds || []).includes(x)));
        return json({ removed: toRemove, notInCase, verified: true, caseAlertCount: (after.alertIds || []).length });
      }
      throw new Error('action must be add or remove');
    },
  },

  {
    name: 'case_files',
    description: 'Files attached to a case (evidence, screenshots, exports, samples). list shows them with status. upload sends a local file (path, inside the allowed folders) or base64 content, checked first against the console limits (case_metadata: allowed MIME types, size, files per case), and waits until the file is AVAILABLE. download saves a file to outputFile on this machine: format PASSWORD_ZIP (default, safe for samples) is an AES-encrypted ZIP whose password is sentinel; ORIGINAL is the file as uploaded. update changes the description or the markedAsDangerous flag; delete removes the file from the case. list and download only read the tenant.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['list', 'upload', 'download', 'update', 'delete'] },
        caseId: { type: 'string', description: 'For list and upload.' },
        fileId: { type: 'string', description: 'For download, update and delete.' },
        path: { type: 'string', description: 'For upload: absolute path of a local file, inside S1_OUTPUT_DIRS (default home and temp; hidden folders refused).' },
        content: { type: 'string', description: 'For upload instead of path: the file bytes as base64. Needs fileName.' },
        fileName: { type: 'string', description: 'For upload: the name to show (default: the base name of path).' },
        mimeType: { type: 'string', description: 'For upload: one of the allowed MIME types (default: from the file extension).' },
        description: { type: 'string', description: 'For upload and update.' },
        markedAsDangerous: { type: 'boolean', description: 'For upload and update: flag a known or suspected malicious file.' },
        format: { type: 'string', enum: ['PASSWORD_ZIP', 'ORIGINAL'], description: 'For download (default PASSWORD_ZIP).' },
        outputFile: { type: 'string', description: 'For download: absolute path to write, inside S1_OUTPUT_DIRS (default home and temp). Created mode 0600.' },
        overwrite: { type: 'boolean', description: 'For download: replace an existing file.' },
        searchTerm: { type: 'string', description: 'For list: match the file name or description.' },
        first: { type: 'integer', description: 'For list: 1 to 100 (default 50).' },
        after: { type: 'string', description: 'For list: endCursor of the previous page.' },
      },
      required: ['action'],
    },
    async handler(a) {
      const listFiles = async (caseId, extra = {}) => (await casesGraphql(`query { listFilesForCase(${args({ caseId, ...extra })}) { totalCount pageInfo { hasNextPage endCursor } edges { node { ${FILE_FIELDS} } } } }`, { readOnly: true })).listFilesForCase || {};
      if (a.action === 'list') {
        const caseId = checkId(a.caseId, 'caseId');
        const r = await listFiles(caseId, { first: Math.min(Math.max(Number(a.first) || 50, 1), 100), searchTerm: a.searchTerm ? String(a.searchTerm) : undefined, after: a.after || undefined });
        return json({ caseId, totalCount: r.totalCount ?? null, hasNextPage: !!r.pageInfo?.hasNextPage, endCursor: r.pageInfo?.endCursor || null, files: (r.edges || []).map(e => e.node) });
      }
      if (a.action === 'upload') {
        const caseId = checkId(a.caseId, 'caseId');
        const cfg = (await casesGraphql('query { caseFileUploadConfig { allowedMimeTypes maxFileSizeBytes maxFileNameLength maxDescriptionLength maxFilesPerCase } }', { readOnly: true })).caseFileUploadConfig;
        if (!cfg || !Array.isArray(cfg.allowedMimeTypes) || !cfg.maxFileSizeBytes) throw new Error('the console returned no file upload settings (caseFileUploadConfig); case files may not be available on this console');
        let buf; let name;
        if (a.path) {
          if (a.content) throw new Error('pass path or content, not both');
          const f = resolveInputPath(a.path, { maxBytes: cfg.maxFileSizeBytes });
          buf = readFileSync(f.path); name = a.fileName || basename(f.path);
        } else if (a.content) {
          if (!a.fileName) throw new Error('content needs fileName');
          buf = Buffer.from(String(a.content), 'base64'); name = String(a.fileName);
        } else throw new Error('upload needs path or content');
        if (!buf.length) throw new Error('the file is empty');
        if (buf.length > cfg.maxFileSizeBytes) throw new Error(`the file is ${buf.length} bytes; the console accepts at most ${cfg.maxFileSizeBytes}`);
        if (!name.trim() || name.length > cfg.maxFileNameLength) throw new Error(`fileName must be 1 to ${cfg.maxFileNameLength} characters`);
        if (a.description && String(a.description).length > cfg.maxDescriptionLength) throw new Error(`description is longer than ${cfg.maxDescriptionLength} characters`);
        const mime = String(a.mimeType || mimeFor(name) || '').toLowerCase();
        if (!cfg.allowedMimeTypes.includes(mime)) throw new Error(`MIME type ${JSON.stringify(mime || '(unknown extension)')} is not accepted; pass mimeType, one of: ${cfg.allowedMimeTypes.join(', ')}`);
        const d = await casesGraphql(`mutation { initiateFileUpload(${args({
          caseId, fileName: name, fileSizeBytes: buf.length, mimeType: mime,
          description: a.description ? String(a.description) : undefined, markedAsDangerous: a.markedAsDangerous === true ? true : undefined,
        })}) { fileId uploadUrl errors { field errorType message } } }`);
        payloadErrors('initiateFileUpload', d.initiateFileUpload);
        const { fileId, uploadUrl } = d.initiateFileUpload || {};
        if (!fileId || !uploadUrl) throw new Error('initiateFileUpload returned no file id or upload link');
        try {
          await apiPutBinary(consolePath(uploadUrl), buf, mime);
        } catch (e) {
          await casesGraphql(`mutation { deleteFile(${args({ fileId })}) }`).catch(() => {});
          throw new Error(`the upload failed and the file entry was removed: ${e.message}`);
        }
        let file;
        try {
          file = await verify('case_files upload', async () => ((await listFiles(caseId, { first: 100 })).edges || []).map(e => e.node).find(x => x.id === fileId),
            (f) => f && f.status !== 'INITIATED', 20, 1500);
        } catch (e) {
          await casesGraphql(`mutation { deleteFile(${args({ fileId })}) }`).catch(() => {});
          throw new Error(`the file did not become available and its entry was removed (fileId ${fileId}): ${e.message}`);
        }
        if (file.status !== 'AVAILABLE') {
          await casesGraphql(`mutation { deleteFile(${args({ fileId })}) }`).catch(() => {});
          throw new Error(`the file ended in status ${file.status} and its entry was removed (fileId ${fileId})`);
        }
        return json({ uploaded: true, verified: true, caseId, file, sha256: createHash('sha256').update(buf).digest('hex') });
      }
      if (a.action === 'download') {
        const fileId = checkId(a.fileId, 'fileId');
        if (!a.outputFile) throw new Error('download needs outputFile');
        const format = checkEnum(a.format || 'PASSWORD_ZIP', ['PASSWORD_ZIP', 'ORIGINAL'], 'format');
        resolveOutputPath(a.outputFile, { overwrite: a.overwrite === true });
        const link = (await casesGraphql(`query { getFileLink(${args({ fileId, format })}) { url expiresAt } }`, { readOnly: true })).getFileLink;
        if (!link?.url) throw new Error('getFileLink returned no link');
        const r = await apiGetBinary(consolePath(link.url));
        const out = writeOutput(a.outputFile, r.buffer, { overwrite: a.overwrite === true });
        return json({
          outputFile: out.path, bytesWritten: out.bytes, sha256: out.sha256, contentType: r.contentType, format: format.v,
          ...(format.v === 'PASSWORD_ZIP' ? { note: 'AES-encrypted ZIP (WinZip AES). The password is sentinel. Open it with 7-Zip or bsdtar; Python zipfile cannot.' } : {}),
        });
      }
      if (a.action === 'update') {
        const fileId = checkId(a.fileId, 'fileId');
        if (a.description === undefined && a.markedAsDangerous === undefined) throw new Error('pass description or markedAsDangerous');
        const d = await casesGraphql(`mutation { updateFile(${args({ fileId, description: a.description != null ? String(a.description) : undefined, markedAsDangerous: typeof a.markedAsDangerous === 'boolean' ? a.markedAsDangerous : undefined })}) { file { ${FILE_FIELDS} } errors { field errorType message } } }`);
        payloadErrors('updateFile', d.updateFile);
        const f = d.updateFile?.file;
        if (!f || (a.description != null && (f.description ?? '') !== String(a.description)) || (typeof a.markedAsDangerous === 'boolean' && f.markedAsDangerous !== a.markedAsDangerous)) {
          throw new Error(`updateFile did not apply: ${JSON.stringify(f)}`);
        }
        return json({ updated: true, verified: true, file: f });
      }
      if (a.action === 'delete') {
        const fileId = checkId(a.fileId, 'fileId');
        const d = await casesGraphql(`mutation { deleteFile(${args({ fileId })}) }`);
        if (d.deleteFile !== true) throw new Error(`deleteFile returned ${JSON.stringify(d.deleteFile)}`);
        return json({ deleted: true, fileId });
      }
      throw new Error('action must be list, upload, download, update or delete');
    },
  },

  {
    name: 'case_watchers',
    description: 'Watchers of a case get its notifications. list shows them; add and remove change them (userIds or emails); watch and unwatch add or remove the token\'s own user. A case\'s assignee is added as a watcher automatically, and removing a watcher does not change the assignee.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['list', 'add', 'remove', 'watch', 'unwatch'] },
        caseId: { type: 'string' },
        userIds: { type: 'array', items: { type: 'string' }, description: 'Numeric console user ids (add, remove).' },
        emails: { type: 'array', items: { type: 'string' }, description: 'Console user emails, looked up to ids (add, remove).' },
      },
      required: ['action', 'caseId'],
    },
    async handler(a) {
      const caseId = checkId(a.caseId, 'caseId');
      const W = 'user { id fullName email } addedBy { id fullName } addedAt';
      const list = async () => (await getCase(caseId, `id watchers { ${W} }`)).watchers || [];
      if (a.action === 'list') return json({ caseId, watchers: await list() });
      if (a.action === 'watch' || a.action === 'unwatch') {
        const before = await list();
        const m = a.action === 'watch' ? 'watchCase' : 'unwatchCase';
        const d = await casesGraphql(`mutation { ${m}(${args({ caseId })}) { ${W} } }`);
        const after = d[m] || [];
        return json({ caseId, [a.action === 'watch' ? 'watching' : 'unwatched']: true, before: before.length, after: after.length, watchers: after });
      }
      if (a.action === 'add' || a.action === 'remove') {
        const ids = (a.userIds || []).map(x => String(x).trim());
        for (const e of a.emails || []) ids.push(await resolveUserId({ email: e }));
        for (const id of ids) if (!/^\d{1,20}$/.test(id)) throw new Error(`userIds must be numeric console user ids (got ${JSON.stringify(id)})`);
        const uniq = [...new Set(ids)];
        if (!uniq.length || uniq.length > 50) throw new Error('pass 1 to 50 users in userIds or emails');
        const m = a.action === 'add' ? 'addCaseWatchers' : 'removeCaseWatchers';
        const d = await casesGraphql(`mutation { ${m}(${args({ caseId, userIds: uniq })}) { ${W} } }`);
        const after = d[m] || [];
        const has = new Set(after.map(w => String(w.user?.id)));
        const wrong = uniq.filter(id => (a.action === 'add' ? !has.has(id) : has.has(id)));
        if (wrong.length) throw new Error(`${m} did not apply for ${wrong.join(', ')}`);
        return json({ caseId, [a.action === 'add' ? 'added' : 'removed']: uniq, verified: true, watchers: after });
      }
      throw new Error('action must be list, add, remove, watch or unwatch');
    },
  },

  {
    name: 'case_assets',
    description: 'Add assets to a case or remove them, by asset inventory id (the id field of asset_inventory_search and asset_inventory_get, not an agent id). Removing an asset also removes the case\'s security issues tied to it. remove is refused on a SentinelOne MDR case unless allowMdrCase is true. Verified by re-reading the case assets.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['add', 'remove'] },
        caseId: { type: 'string' },
        assetIds: { type: 'array', items: { type: 'string' }, description: '1 to 100 asset inventory ids.' },
        allowMdrCase: ALLOW_MDR,
      },
      required: ['action', 'caseId', 'assetIds'],
    },
    async handler(a) {
      const caseId = checkId(a.caseId, 'caseId');
      const ids = [...new Set((a.assetIds || []).map(x => checkId(x, 'assetId')))];
      if (!ids.length || ids.length > 100) throw new Error('assetIds must hold 1 to 100 asset ids');
      if (a.action !== 'add' && a.action !== 'remove') throw new Error('action must be add or remove');
      if (a.action === 'remove') refuseMdrCases([await getCase(caseId, 'id publicId assignee { id fullName }')], 'case_assets remove', a.allowMdrCase);
      const m = a.action === 'add' ? 'addAssetsToCase' : 'removeAssetFromCase';
      const d = await casesGraphql(`mutation { ${m}(${args({ caseId, assetIds: ids })}) }`);
      if (d[m] !== true) throw new Error(`${m} returned ${JSON.stringify(d[m])}`);
      const after = await verify(`case_assets ${a.action}`, () => getCase(caseId, 'id assets'),
        (c) => ids.every(x => (c.assets || []).includes(x) === (a.action === 'add')), 10, 1500);
      return json({ caseId, [a.action === 'add' ? 'added' : 'removed']: ids, verified: true, assetCount: (after.assets || []).length });
    },
  },

  {
    name: 'case_rule_apply',
    description: 'Create, update, enable, disable, rank or delete a creation rule. A rule matches incoming alerts and opens (or groups them into) a case at the site or account level (caseScopeLevel), with an optional default assignee, case types, severity type, default tasks and grouping. Pass the expression as {match: "all"|"any", conditions: [{property, operation, value}]} (value a string, or an array for a list) or as the API tree; node ids are generated. The expression is validated before it is sent. update reads the rule and sends every field, so grouping and tasks you leave out are kept. Refused while the scope inherits its rules: case_rules shows linked, case_rules_scope unlinks. case_rules includeMetadata lists the properties, values and operations.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['create', 'update', 'enable', 'disable', 'rank', 'delete'] },
        ruleId: { type: 'string', description: 'Required except for create.' },
        name: { type: 'string' },
        description: { type: 'string' },
        expression: { type: 'object', description: 'Rule expression (see the tool description).' },
        severity: { type: 'string', enum: [...CASE_SEVERITIES], description: 'Severity of the cases the rule opens.' },
        enabled: { type: 'boolean', description: 'For create (default false).' },
        caseScopeLevel: { type: 'string', enum: ['SITE', 'ACCOUNT'], description: 'For create: the scope of the cases it opens (default SITE).' },
        grouping: { type: 'object', description: '{enabled, properties: [ASSET|ASSET_NAME|ACTOR_USER|IP_ADDRESS|FILE_HASH|CLOUD_CONTAINER|TICKET_ID], windowMinutes, lookbackMinutes}. lookbackMinutes also groups alerts that arrived that many minutes before the case opened.' },
        severityType: { type: 'string', enum: [...SEVERITY_TYPES], description: 'Severity type of the cases the rule opens (default STATIC).' },
        caseTypes: { type: 'array', items: { type: 'string' }, description: `Case types set on the cases the rule opens, up to ${MAX_CASE_TYPES}; replaces the list on update ([] clears it).` },
        defaultAssigneeUserId: { type: 'string', description: 'Console user the rule\'s cases are assigned to; that user also becomes a watcher.' },
        defaultAssigneeEmail: { type: 'string' },
        clearDefaultAssignee: { type: 'boolean', description: 'For update: remove the default assignee.' },
        defaultTasks: { type: 'array', items: { type: 'string' }, description: 'Task names added to every case the rule opens (replaces the list on update).' },
        rank: { type: 'integer', description: 'For rank (and after create): 1 is evaluated first, -1 moves the rule last. Only enabled rules can be ranked.' },
        ...SCOPE_PROPS,
      },
      required: ['action'],
    },
    async handler(a) {
      const scope = await singleAccountScope(scopeFromArgs(a.scopeIds, a.scopeType), 'case_rule_apply');
      const sl = scopeLit(scope);
      const cfg = await casesGraphql(`query { creationRulesScopeConfig(scope: ${lit(sl)}) { linked } }`, { readOnly: true });
      if (cfg.creationRulesScopeConfig?.linked) {
        throw new Error(`The creation rules of ${scope.scopeType.toLowerCase()} ${scope.scopeIds[0]} are inherited (linked: true) and cannot be changed here. Unlinking copies the inherited rules into this scope so it keeps its own; do it with case_rules_scope (linked: false, confirm: true) only when the user wants this scope to have its own rules.`);
      }
      const groupingLit = (g, prev) => {
        if (g === undefined) return prev ? { autoGroupingEnabled: !!prev.autoGroupingEnabled, autoGroupingProperties: (prev.autoGroupingProperties || []).map(en), groupingWindowMinutes: prev.groupingWindowMinutes ?? undefined, groupingLookbackPeriodMinutes: prev.groupingLookbackPeriodMinutes ?? undefined } : undefined;
        const props = (g.properties || []).map(p => checkEnum(String(p).toUpperCase(), GROUPING_PROPERTIES, 'grouping property'));
        const win = g.windowMinutes != null ? Number(g.windowMinutes) : undefined;
        if (win != null && (!Number.isInteger(win) || win < 1 || win > 20160)) throw new Error('grouping.windowMinutes must be 1 to 20160');
        const lb = g.lookbackMinutes != null ? Number(g.lookbackMinutes) : (prev?.groupingLookbackPeriodMinutes ?? undefined);
        if (lb != null && (!Number.isInteger(lb) || lb < 0)) throw new Error('grouping.lookbackMinutes must be a whole number of minutes');
        return { autoGroupingEnabled: g.enabled !== false && props.length > 0, autoGroupingProperties: props, groupingWindowMinutes: win, groupingLookbackPeriodMinutes: lb };
      };
      const assignee = await resolveUserId({ userId: a.defaultAssigneeUserId, email: a.defaultAssigneeEmail });
      const caseTypes = normaliseCaseTypes(a.caseTypes);
      const severityType = a.severityType ? checkEnum(a.severityType, SEVERITY_TYPES, 'severityType') : undefined;
      const validate = async (expr) => {
        const v = await casesGraphql(`query { validateRuleExpression(ruleExpression: ${lit(expr)}) { validationErrors { field errorType message ... on CreationRuleExpressionError { expId } } } }`, { readOnly: true });
        const errs = v.validateRuleExpression?.validationErrors || [];
        if (errs.length) throw new Error(`rule expression is not valid: ${errs.map(e => `${e.message}${e.expId ? ` (node ${e.expId})` : ''}`).join('; ')}`);
      };
      const ruleId = a.action !== 'create' ? checkId(a.ruleId, 'ruleId') : undefined;
      const readRule = async () => (await casesGraphql(`query { creationRule(${args({ id: ruleId })}, scope: ${lit(sl)}) { ${RULE_DETAIL_FIELDS} } }`, { readOnly: true })).creationRule;

      if (a.action === 'create') {
        if (!a.name || !a.expression || !a.severity) throw new Error('create needs name, expression and severity');
        const { expression, idMap } = buildExpression(a.expression);
        await validate(expression);
        const d = await casesGraphql(`mutation { createCreationRule(${args({
          scope: sl, ruleName: String(a.name).trim(), ruleDescription: a.description ? String(a.description) : '',
          ruleExpression: expression, severity: checkEnum(a.severity, CASE_SEVERITIES, 'severity'),
          status: a.enabled === true, caseScopeLevel: en(a.caseScopeLevel === 'ACCOUNT' ? 'ACCOUNT' : 'SITE'),
          groupingConfig: groupingLit(a.grouping), defaultTasks: (a.defaultTasks || []).map(n => ({ name: String(n) })),
          severityType, defaultAssigneeUserId: assignee, caseTypes,
        })}) { ruleId errors { field errorType message ... on CreationRuleExpressionError { expId } } } }`);
        payloadErrors('createCreationRule', d.createCreationRule);
        const id = d.createCreationRule?.ruleId;
        if (!id) throw new Error('createCreationRule returned no rule id');
        if (a.enabled === true && a.rank != null) await casesGraphql(`mutation { changeRuleRankV2(${args({ ruleId: id, rank: Number(a.rank), scope: sl })}) }`);
        const rule = (await casesGraphql(`query { creationRule(${args({ id })}, scope: ${lit(sl)}) { ${RULE_DETAIL_FIELDS} } }`, { readOnly: true })).creationRule;
        return json({ created: true, ruleId: id, rule, expressionIds: idMap, expressionSent: plainExpression(expression) });
      }
      if (a.action === 'update') {
        const cur = await readRule();
        if ((severityType?.v || cur.severityType) === 'STATIC' && !a.severity && cur.severity === 'UNDETERMINED') throw new Error('the rule has no severity yet (it was DYNAMIC): pass severity with severityType STATIC');
        if (!cur) throw new Error(`rule ${ruleId} was not found in this scope`);
        const { expression } = buildExpression(a.expression || expressionFromRead(cur.ruleExpression));
        await validate(expression);
        const d = await casesGraphql(`mutation { updateRule(${args({
          ruleId, scope: sl,
          ruleName: a.name != null ? String(a.name).trim() : cur.name,
          ruleDescription: a.description != null ? String(a.description) : (cur.description || ''),
          ruleExpression: expression,
          severity: a.severity ? checkEnum(a.severity, CASE_SEVERITIES, 'severity') : checkEnum(cur.severity, READ_SEVERITIES, 'severity'),
          groupingConfig: groupingLit(a.grouping, cur.groupingConfig),
          defaultTasks: a.defaultTasks ? a.defaultTasks.map(n => ({ name: String(n) })) : undefined,
          severityType: severityType || (cur.severityType ? en(cur.severityType) : undefined),
          // The assignee is re-sent so an update that leaves it out keeps it; null clears it.
          defaultAssigneeUserId: a.clearDefaultAssignee ? null : (assignee ?? (cur.defaultAssignee?.id ? String(cur.defaultAssignee.id) : undefined)),
          caseTypes,
        })}) { ruleId errors { field errorType message ... on CreationRuleExpressionError { expId } } } }`);
        payloadErrors('updateRule', d.updateRule);
        const after = await readRule();
        const bad = [];
        if (severityType && after?.severityType !== severityType.v) bad.push('severityType');
        if (caseTypes && !sameCaseTypes(after?.caseTypes, caseTypes)) bad.push('caseTypes');
        if (a.clearDefaultAssignee && after?.defaultAssignee) bad.push('defaultAssignee (clear)');
        if (assignee && String(after?.defaultAssignee?.id ?? '') !== assignee) bad.push('defaultAssignee');
        if (bad.length) throw new Error(`updateRule did not apply: ${bad.join(', ')}. Re-check with case_rules ruleId.`);
        return json({ updated: true, before: cur, after });
      }
      if (a.action === 'enable' || a.action === 'disable') {
        const on = a.action === 'enable';
        await casesGraphql(`mutation { changeRulesStateV2(${args({ filter: idFilter([ruleId]), scope: sl, enabled: on })}) { updatedRuleIds } }`);
        const after = await verify('case_rule_apply', readRule, (r) => r && r.enabled === on);
        if (on && a.rank != null) await casesGraphql(`mutation { changeRuleRankV2(${args({ ruleId, rank: Number(a.rank), scope: sl })}) }`);
        return json({ ruleId, enabled: after.enabled, rank: (await readRule())?.rank, verified: true });
      }
      if (a.action === 'rank') {
        if (!Number.isInteger(Number(a.rank))) throw new Error('rank must be an integer (1 first, -1 last)');
        const d = await casesGraphql(`mutation { changeRuleRankV2(${args({ ruleId, rank: Number(a.rank), scope: sl })}) }`);
        return json({ ruleId, ranked: d.changeRuleRankV2 === true, rank: (await readRule())?.rank });
      }
      if (a.action === 'delete') {
        const d = await casesGraphql(`mutation { deleteCreationRules(${args({ filter: idFilter([ruleId]), scope: sl })}) { deletedRuleIds } }`);
        const gone = d.deleteCreationRules?.deletedRuleIds || [];
        if (!gone.includes(ruleId)) throw new Error(`rule ${ruleId} was not deleted (deletedRuleIds ${JSON.stringify(gone)})`);
        return json({ deleted: true, ruleId });
      }
      throw new Error('action must be create, update, enable, disable, rank or delete');
    },
  },

  {
    name: 'case_rules_scope',
    description: 'Link a scope to the creation rules of the level above it, or unlink it so it keeps its own. Unlinking (linked: false) copies the inherited rules into this scope, after which they can be changed here. Linking (linked: true) makes the scope follow the rules above it again and drops its own rules. Requires confirm: true; returns the state and rule count before and after.',
    inputSchema: {
      type: 'object',
      properties: { linked: { type: 'boolean' }, confirm: { type: 'boolean', description: 'Must be true.' }, ...SCOPE_PROPS },
      required: ['linked', 'confirm'],
    },
    async handler(a) {
      if (a.confirm !== true) throw new Error('case_rules_scope changes how this scope gets its creation rules: pass confirm: true once the user has agreed.');
      if (typeof a.linked !== 'boolean') throw new Error('linked must be true or false');
      const scope = await singleAccountScope(scopeFromArgs(a.scopeIds, a.scopeType), 'case_rules_scope');
      const sl = lit(scopeLit(scope));
      const state = async () => {
        const d = await casesGraphql(`query { creationRulesScopeConfig(scope: ${sl}) { linked } creationRules(scope: ${sl}, first: 1) { totalCount } }`, { readOnly: true });
        return { linked: d.creationRulesScopeConfig?.linked ?? null, ruleCount: d.creationRules?.totalCount ?? null };
      };
      const before = await state();
      if (before.linked === a.linked) return json({ changed: false, scope, before, note: `already ${a.linked ? 'linked' : 'unlinked'}` });
      const d = await casesGraphql(`mutation { changeRulesScopeConfig(linked: ${a.linked ? 'true' : 'false'}, action: INHERIT, scope: ${sl}) { linked } }`);
      const after = await verify('case_rules_scope', state, (s) => s.linked === a.linked);
      return json({ changed: true, scope, before, after, response: d.changeRulesScopeConfig });
    },
  },
];

// Extension to MIME type for uploads; the console's own list (case_metadata) decides what is accepted.
const MIME_BY_EXT = {
  '.pdf': 'application/pdf', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
  '.txt': 'text/plain', '.log': 'text/plain', '.json': 'application/json', '.csv': 'text/csv', '.eml': 'message/rfc822',
  '.zip': 'application/zip', '.exe': 'application/vnd.microsoft.portable-executable', '.dll': 'application/vnd.microsoft.portable-executable',
  '.msi': 'application/x-msi', '.bat': 'application/x-bat', '.cmd': 'application/x-bat', '.ps1': 'application/x-powershell',
};
export function mimeFor(name) { return MIME_BY_EXT[extname(String(name || '')).toLowerCase()] || null; }

/** The case's grouping to re-send on an update that leaves it out: only while its deadline is ahead. */
function keepGrouping(gc) {
  const g = caseGroupingFromRead(gc);
  if (!g) return undefined;
  const t = Date.parse(g.groupingDeadline || '');
  return Number.isFinite(t) && t > Date.now() ? g : undefined;
}

function pick(c) {
  return { status: c.status, severity: c.severity, analystVerdict: c.analystVerdict, assignee: c.assignee?.fullName || c.assignee?.id || null, caseTypes: c.caseTypes };
}
