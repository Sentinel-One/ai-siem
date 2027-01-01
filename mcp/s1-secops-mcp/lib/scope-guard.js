/**
 * Scope guard: a call that would span every account a token reaches needs an explicit scope.
 *
 * A global or multi-account token reaches many accounts, and an unscoped PowerQuery, alert
 * listing or inventory call on such a token runs across all of them. On a large tenant that is
 * one heavy request fanned out to every account. The guard asks the token what it reaches (kept
 * for five minutes), and then:
 *
 *   token reaches one account (account-level or site-level token)   unchanged
 *   token reaches more than one account, call has a scope           runs; scopeApplied reports it
 *   token reaches more than one account, call has no scope          refused before any request:
 *     up to S1_MAX_TENANT_ACCOUNTS accounts (default 100)             scope_required, with the
 *                                                                     reachable accounts listed
 *     more than that                                                  tenant_wide_blocked
 *
 * The scope value "all" asks for every account explicitly. It is allowed up to
 * S1_MAX_TENANT_ACCOUNTS accounts. Above that only the operator can allow it, by setting
 * S1_ALLOW_TENANT_WIDE=true in the server's environment. S1_SCOPE, when set, is the default
 * scope for every guarded tool.
 *
 * Like lib/access.js, every tool is classified here, in one place, and a test proves that no
 * tool is unclassified. The guard runs before the handler's first request.
 */

import { createHash } from 'crypto';
import { apiGet, base, jwt } from './s1.js';
import { resolveScope } from './sdl.js';
import { parseAccountList } from './lrq-scope.js';
import { parseJsonExact } from './json.js';

export { parseAccountList };

export const DOCS = 'docs/scope.md';
export const MAX_ENV = 'S1_MAX_TENANT_ACCOUNTS';
export const OVERRIDE_ENV = 'S1_ALLOW_TENANT_WIDE';
export const DEFAULT_MAX = 100;
export const ALL = 'all';

// ─── Classification ──────────────────────────────────────────────────────────
// Each guarded family names where the scope lives in the tool's arguments.

/** `scope: "<accountId>[:<siteId>]"` or a comma-separated account list (LRQ: tenant:false + accountIds). */
export const LRQ_TOOLS = new Set(['powerquery_run', 'powerquery_enumerate_sources', 'sdl_dashboard_validate']);

/** `scope: "<accountId>[:<siteId>]"`, one account or site (S1-Scope header). */
export const SCOPE_STRING_TOOLS = new Set([
  'powerquery_schema_discover',
  'sdl_list_files', 'sdl_get_file', 'sdl_put_file', 'sdl_delete_file',
  'sdl_list_dashboards', 'sdl_get_dashboard', 'sdl_create_dashboard', 'sdl_share_dashboard',
  'sdl_save_dashboard_layout', 'sdl_delete_dashboard',
  'sdl_datatable_list', 'sdl_datatable_get', 'sdl_datatable_quota', 'sdl_datatable_get_content',
  'sdl_datatable_create', 'sdl_datatable_put_content', 'sdl_datatable_update', 'sdl_datatable_delete',
]);

/** `scopeIds: [...]` + `scopeType` ACCOUNT or SITE. */
export const SCOPE_IDS_TOOLS = new Set(['uam_list_alerts', 'case_list']);

/** `scope: { scopeType, scopeIds }` (Asset Inventory). */
export const ASSET_SCOPE_TOOLS = new Set(['asset_inventory_counts', 'asset_inventory_search', 'asset_inventory_filter_values']);

/** `accountIds` / `siteIds` (Hyperautomation). */
export const HA_TOOLS = new Set(['ha_list_workflows', 'ha_import_workflow', 'ha_export_workflow']);

/** `filters.accountIds` / `filters.siteIds` (Detection as Code export). */
export const DAC_FILTER_TOOLS = new Set(['dac_export']);

/**
 * Tools that cannot fan out across accounts, with the reason. Most address one object by id,
 * or carry their scope in a credential or a bundle.
 */
export const SCOPE_FREE = Object.freeze({
  s1_api_get: 'generic REST; agents, threats and alerts listings that name no account or site get a scopeWarning',
  s1_api_post: 'generic REST; an LRQ launch (/sdl/v2/api/queries) is held to the powerquery_run rule, and agents, threats and alerts requests or console GraphQL queries that name no account or site get a scopeWarning',
  s1_api_put: 'generic REST write to one path',
  s1_api_delete: 'generic REST write to one path',
  s1_api_patch: 'generic REST write to one path',
  s1_api_download: 'one file download',
  purple_ai_alert_summary: 'summarises one alert',
  purple_ai_query: 'drafts a PowerQuery and does not run it',
  powerquery_lint: 'checks query text locally and makes no tenant call',
  sdl_parser_lint: 'checks parser text locally and makes no tenant call',
  s1_api_search_endpoints: 'searches the bundled API reference and makes no tenant call',
  s1_api_describe_endpoint: 'reads the bundled API reference and makes no tenant call',
  ha_find_action: 'searches the bundled Hyperautomation action library and makes no tenant call',
  skill_script_run: 'runs a skill script in a sandbox with no network or tenant access',
  uam_get_alert: 'one alert by id',
  uam_add_note: 'one alert by id',
  uam_set_status: 'one alert by id; its own account is resolved from the alert',
  uam_set_verdict: 'one alert by id; its own account is resolved from the alert',
  uam_assign_alert: 'one alert by id; its own account is resolved from the alert',
  uam_available_actions: 'one alert by id',
  uam_ingest_alert: 'scope is a required argument',
  uam_post_alert: 'scope is a required argument',
  hec_ingest: 'the Log Write Key fixes the destination scope',
  ha_get_workflow: 'one workflow by id',
  ha_delete_workflow: 'workflows by id',
  ti_vt_lookup: 'external threat intelligence',
  ti_vt_relationship: 'external threat intelligence',
  ti_shodan_host: 'external threat intelligence',
  ti_shodan_dns: 'external threat intelligence',
  dac_diff: 'the bundle\'s deployments manifest names each rule\'s scope',
  dac_apply: 'the bundle\'s deployments manifest names each rule\'s scope',
  asset_inventory_get: 'one asset by id',
  case_get: 'one case by id',
  case_for_alert: 'cases of the given alerts',
  case_metadata: 'field metadata, no tenant rows',
  case_rules: 'resolves to one account and refuses otherwise',
  case_create: 'needs alertIds or exactly one scope id',
  case_update: 'one case by id',
  case_triage: 'cases by id',
  case_add_note: 'one case by id',
  case_task: 'one case by id',
  case_iocs: 'one case by id',
  case_post_message: 'one case by id',
  case_alerts: 'one case by id',
  case_files: 'one case by id',
  case_watchers: 'one case by id',
  case_assets: 'one case by id',
  case_rule_apply: 'resolves to one account and refuses otherwise',
  case_rules_scope: 'resolves to one account and refuses otherwise',
  detection_prove: 'accountId is a required argument (one account, optional siteId); "all" and S1_SCOPE are never used',
});

export function familyOf(name) {
  if (LRQ_TOOLS.has(name)) return 'lrq';
  if (SCOPE_STRING_TOOLS.has(name)) return 'scope';
  if (SCOPE_IDS_TOOLS.has(name)) return 'scopeIds';
  if (ASSET_SCOPE_TOOLS.has(name)) return 'asset';
  if (HA_TOOLS.has(name)) return 'ha';
  if (DAC_FILTER_TOOLS.has(name)) return 'dac';
  if (Object.prototype.hasOwnProperty.call(SCOPE_FREE, name)) return 'free';
  return 'unclassified';
}

export function isGuarded(name) {
  const f = familyOf(name);
  return f !== 'free' && f !== 'unclassified';
}

// ─── Settings ────────────────────────────────────────────────────────────────

export function maxTenantAccounts() {
  const raw = process.env[MAX_ENV];
  if (raw === undefined || raw === '') return DEFAULT_MAX;
  const n = Number(String(raw).trim());
  return Number.isInteger(n) && n >= 1 ? n : DEFAULT_MAX;
}

export function tenantWideAllowed() {
  return String(process.env[OVERRIDE_ENV] || '').trim().toLowerCase() === 'true';
}

// ─── What the token reaches ──────────────────────────────────────────────────

let reachCache = null;   // { key, value, at }  successes only; a failure is retried on the next call
export const REACH_TTL_MS = 5 * 60 * 1000;   // accounts added to the token later are seen within this

function cacheKey() {
  return `${base()}|${createHash('sha256').update(String(jwt())).digest('hex').slice(0, 16)}`;
}

/** Test hook: tests set globalThis.__S1_SCOPE_GUARD_TEST_REACH. Not reachable from the environment. */
function testReach() {
  const r = globalThis.__S1_SCOPE_GUARD_TEST_REACH;
  return r && typeof r === 'object' ? r : null;
}

export function resetReachCache() { reachCache = null; }

/**
 * { known, scope, accountCount, error? } for the configured token. GET /web/api/v2.1/user gives
 * the token's scope (tenant, account or site) and its roles; GET /web/api/v2.1/accounts with
 * countOnly gives how many accounts it reaches.
 */
export async function tokenReach() {
  const t = testReach();
  if (t) return { known: true, ...t };
  let key;
  try { key = cacheKey(); } catch (e) { return { known: false, scope: null, accountCount: null, error: e.message }; }
  if (reachCache?.key === key && Date.now() - reachCache.at < REACH_TTL_MS) return reachCache.value;
  const [user, accounts] = await Promise.all([
    apiGet('/web/api/v2.1/user').catch(e => ({ __error: e })),
    apiGet('/web/api/v2.1/accounts', { countOnly: true }).catch(e => ({ __error: e })),
  ]);
  const scope = typeof user?.data?.scope === 'string' ? user.data.scope : null;
  // A count of 0 says nothing about reach (the token can still read data), so it is treated as unread.
  const total = accounts?.pagination?.totalItems;
  let accountCount = Number.isInteger(total) && total >= 1 ? total : null;
  if (accountCount === null) {
    if (scope === 'site') accountCount = 1;
    else if (scope === 'account' && Array.isArray(user?.data?.scopeRoles) && user.data.scopeRoles.length) {
      accountCount = user.data.scopeRoles.length;
    }
  }
  if (accountCount === null) {
    const why = accounts?.__error?.message || user?.__error?.message || 'no account count in the response';
    return { known: false, scope, accountCount: null, error: why };
  }
  const value = { known: true, scope, accountCount };
  reachCache = { key, value, at: Date.now() };
  return value;
}

/** The cached reach without a request, or null. */
export function peekReach() {
  const t = testReach();
  if (t) return { known: true, ...t };
  if (reachCache && Date.now() - reachCache.at < REACH_TTL_MS) return reachCache.value;
  return null;
}

async function reachableAccounts(max) {
  try {
    const page = await apiGet('/web/api/v2.1/accounts', { limit: Math.min(max, 1000), sortBy: 'name' });
    return (page?.data || []).map(a => ({ id: String(a.id), name: a.name ?? null }));
  } catch {
    return null;
  }
}

// ─── Errors ──────────────────────────────────────────────────────────────────

export class ScopeError extends Error {
  constructor(code, message, details = {}) {
    super(`${code}: ${message}\n${JSON.stringify({ error: code, ...details, docs: DOCS }, null, 2)}`);
    this.code = code;
    this.details = details;
  }
}

function howToScope(name) {
  switch (familyOf(name)) {
    case 'lrq': return 'pass scope "<accountId>", "<accountId>:<siteId>" or a comma-separated list of account ids';
    case 'scope': return 'pass scope "<accountId>" or "<accountId>:<siteId>"';
    case 'scopeIds': return 'pass scopeIds with the account ids (or site ids with scopeType "SITE")';
    case 'asset': return 'pass scope {"scopeType": "ACCOUNT" or "SITE", "scopeIds": [...]}';
    case 'ha': return 'pass accountIds or siteIds';
    case 'dac': return 'pass filters.accountIds or filters.siteIds';
    default: return 'pass a scope';
  }
}

function allHint(name) {
  switch (familyOf(name)) {
    case 'scopeIds': return 'scopeIds ["all"]';
    case 'ha': return 'accountIds "all"';
    case 'dac': return 'filters.accountIds "all"';
    default: return 'scope "all"';
  }
}

async function scopeRequired(name, reach, max) {
  const count = reach.accountCount;
  if (!reach.known) {
    return new ScopeError('scope_required',
      `${name} has no scope, and the number of accounts this token reaches could not be read (${reach.error}). ` +
      `Ask the user which account or site to use, then ${howToScope(name)}.`,
      { tool: name, accountCount: null });
  }
  if (count > max) {
    return new ScopeError('tenant_wide_blocked',
      `this token reaches ${count} accounts, more than ${MAX_ENV} (${max}), and ${name} names none. ` +
      `Ask the user which account or site to use, then ${howToScope(name)} (a list may hold up to ${max} accounts). ` +
      (tenantWideAllowed()
        ? `The operator allows every account (${OVERRIDE_ENV}): use ${allHint(name)} only if the user explicitly asked for every account.`
        : `A call across every account is blocked on this token; only the operator can allow it, with ${OVERRIDE_ENV}=true in the server environment.`),
      { tool: name, accountCount: count, maxTenantAccounts: max });
  }
  const accounts = await reachableAccounts(max);
  return new ScopeError('scope_required',
    `this token reaches ${count} accounts and ${name} names none. Ask the user which account or site to use ` +
    `(never pick one yourself), then ${howToScope(name)}, or set S1_SCOPE as the default. ` +
    `Use ${allHint(name)} only if the user explicitly asked for every account.`,
    { tool: name, accountCount: count, maxTenantAccounts: max, accounts: accounts ?? 'could not be listed' });
}

function tenantWideBlocked(name, reach, max) {
  return new ScopeError('tenant_wide_blocked',
    (reach.known
      ? `this token reaches ${reach.accountCount} accounts, more than ${MAX_ENV} (${max}), so "all" is blocked. `
      : `the number of accounts this token reaches could not be read (${reach.error}), so "all" is blocked. `) +
    `${howToScope(name)[0].toUpperCase()}${howToScope(name).slice(1)} (a list may hold up to ${max} accounts). ` +
    `Only the operator can allow every account, with ${OVERRIDE_ENV}=true in the server environment.`,
    { tool: name, accountCount: reach.known ? reach.accountCount : null, maxTenantAccounts: max });
}

// ─── Reading and rewriting the scope in a call ───────────────────────────────

const ID = /^\d+$/;
const isAll = v => (typeof v === 'string' && v.trim().toLowerCase() === ALL)
  || (Array.isArray(v) && v.length === 1 && typeof v[0] === 'string' && v[0].trim().toLowerCase() === ALL);
const listOf = v => (Array.isArray(v) ? v : String(v).split(',')).map(x => String(x).trim()).filter(Boolean);
const present = v => v !== undefined && v !== null && !(Array.isArray(v) && v.length === 0) && !(typeof v === 'string' && v.trim() === '');
const SCOPE_STRING = /^\d+(:\d+)?$/;
const SCOPE_TYPES = new Set(['ACCOUNT', 'SITE']);

/** scopeType for an id list: ACCOUNT (the default) or SITE. Anything else could widen the call. */
function scopeTypeOf(name, v) {
  if (v === undefined || v === null || v === '') return 'ACCOUNT';
  const t = String(v).trim().toUpperCase();
  if (!SCOPE_TYPES.has(t)) throw new Error(`${name}: scopeType must be ACCOUNT or SITE with ids; got ${JSON.stringify(String(v)).slice(0, 40)}.`);
  return t;
}

/**
 * Ids named in a non-LRQ scope argument. Blank values count as none, so a call such as
 * scopeIds: [' '] is treated as unscoped. Ids must be numeric, and "all" cannot be mixed with ids.
 */
function idList(name, v) {
  if (!present(v)) return [];
  const list = listOf(v);
  if (list.length > 1 && list.some(x => x.toLowerCase() === ALL)) {
    throw new Error(`${name}: "all" cannot be combined with account or site ids.`);
  }
  const bad = list.filter(x => !ID.test(x));
  if (bad.length) throw new Error(`${name}: account and site ids are numeric; got ${JSON.stringify(bad.slice(0, 3))}.`);
  return list;
}

/** The default scope from S1_SCOPE as { accountId, siteId }, or null. */
function defaultScope() {
  let s;
  try { s = resolveScope(undefined); } catch { return null; }
  if (!s) return null;
  const [accountId, siteId = null] = s.split(':');
  return { accountId, siteId, raw: s };
}

/**
 * Inspect a call: { kind: 'all' | 'explicit' | 'default' | 'none', args, ids, label }.
 * `args` is the call with the "all" value removed (handlers read an absent scope as every
 * account) or with S1_SCOPE filled in where the handler does not read it itself.
 */
export function inspectCall(name, args = {}, { applyDefault = true } = {}) {
  const a = { ...args };
  const fam = familyOf(name);
  const dflt = applyDefault ? defaultScope() : null;
  switch (fam) {
    case 'lrq':
    case 'scope': {
      // A caller's null is "not given": the handlers read null as every account, so it must
      // never reach them unless the guard put it there for an approved "all".
      if (a.scope === null) delete a.scope;
      if (isAll(a.scope)) { a.scope = null; return { kind: 'all', args: a }; }   // null also skips S1_SCOPE
      if (typeof a.scope === 'string' && a.scope.trim() === '') delete a.scope;   // blank: not given
      if (present(a.scope)) {
        const list = parseAccountList(a.scope);
        if (list && fam !== 'lrq') throw new Error(`${name} takes one account or site in scope, not a list.`);
        if (list) return { kind: 'explicit', args: a, ids: list, label: list.join(',') };
        const one = String(a.scope).trim();
        if (!SCOPE_STRING.test(one)) throw new Error(`${name}: scope is "<accountId>" or "<accountId>:<siteId>" (numeric ids); got ${JSON.stringify(one).slice(0, 40)}.`);
        return { kind: 'explicit', args: a, ids: [one.split(':')[0]], label: one };
      }
      if (dflt) return { kind: 'default', args: a, ids: [dflt.accountId], label: dflt.raw };   // resolveScope applies it
      return { kind: 'none', args: a };
    }
    case 'scopeIds': {
      if (isAll(a.scopeIds)) { delete a.scopeIds; delete a.scopeType; return { kind: 'all', args: a }; }
      const sids = idList(name, a.scopeIds);
      if (!sids.length) { delete a.scopeIds; delete a.scopeType; }
      if (sids.length) {
        const t = scopeTypeOf(name, a.scopeType);
        if (a.scopeType !== undefined && a.scopeType !== null && a.scopeType !== '') a.scopeType = t;
        return { kind: 'explicit', args: a, ids: sids, label: `${t}:${sids.join(',')}` };
      }
      if (dflt) {
        Object.assign(a, dflt.siteId ? { scopeIds: [dflt.siteId], scopeType: 'SITE' } : { scopeIds: [dflt.accountId], scopeType: 'ACCOUNT' });
        return { kind: 'default', args: a, ids: [dflt.accountId], label: dflt.raw };
      }
      return { kind: 'none', args: a };
    }
    case 'asset': {
      if (isAll(a.scope)) { delete a.scope; return { kind: 'all', args: a }; }
      if (a.scope && typeof a.scope === 'object' && !Array.isArray(a.scope)) {
        const t = String(a.scope.scopeType || '').toUpperCase();
        if (t === 'TENANT') { delete a.scope; return { kind: 'all', args: a }; }
        const ids = idList(name, a.scope.scopeIds);
        if (ids.length) {
          const st = scopeTypeOf(name, a.scope.scopeType);
          a.scope = { ...a.scope, scopeType: st };
          return { kind: 'explicit', args: a, ids, label: `${st}:${ids.join(',')}` };
        }
      }
      if (dflt) {
        a.scope = dflt.siteId ? { scopeType: 'SITE', scopeIds: [dflt.siteId] } : { scopeType: 'ACCOUNT', scopeIds: [dflt.accountId] };
        return { kind: 'default', args: a, ids: [dflt.accountId], label: dflt.raw };
      }
      return { kind: 'none', args: a };
    }
    case 'ha': {
      if (isAll(a.accountIds) && idList(name, a.siteIds).length) delete a.accountIds;   // sites named: not "all"
      if (isAll(a.accountIds) && name === 'ha_import_workflow') {
        throw new Error('ha_import_workflow imports into one account or site: pass accountIds or siteIds, not "all".');
      }
      if (isAll(a.accountIds)) { delete a.accountIds; return { kind: 'all', args: a }; }
      const ids = [...new Set([...idList(name, a.accountIds), ...idList(name, a.siteIds)])];
      if (!idList(name, a.accountIds).length) delete a.accountIds;
      if (!idList(name, a.siteIds).length) delete a.siteIds;
      if (ids.length) {
        return { kind: 'explicit', args: a, ids, label: ids.join(',') };
      }
      if (dflt) {
        if (dflt.siteId) a.siteIds = dflt.siteId; else a.accountIds = dflt.accountId;
        return { kind: 'default', args: a, ids: [dflt.accountId], label: dflt.raw };
      }
      return { kind: 'none', args: a };
    }
    case 'dac': {
      const f = a.filters && typeof a.filters === 'object' ? { ...a.filters } : {};
      if (isAll(f.accountIds) && idList(name, f.siteIds).length) delete f.accountIds;   // sites named: not "all"
      if (isAll(f.accountIds)) { delete f.accountIds; a.filters = f; return { kind: 'all', args: a }; }
      const ids = [...new Set([...idList(name, f.accountIds), ...idList(name, f.siteIds)])];
      if (!idList(name, f.accountIds).length) delete f.accountIds;
      if (!idList(name, f.siteIds).length) delete f.siteIds;
      if (a.filters && typeof a.filters === 'object') a.filters = f;
      if (ids.length) {
        return { kind: 'explicit', args: a, ids, label: ids.join(',') };
      }
      // Named rules or groups bound the export without fanning out across accounts.
      if (present(f.ids) || present(f.groupIds)) return { kind: 'narrowed', args: a };
      if (dflt) {
        a.filters = { ...f, ...(dflt.siteId ? { siteIds: [dflt.siteId] } : { accountIds: [dflt.accountId] }) };
        return { kind: 'default', args: a, ids: [dflt.accountId], label: dflt.raw };
      }
      return { kind: 'none', args: a };
    }
    default:
      return { kind: 'free', args: a };
  }
}

// ─── The gate ────────────────────────────────────────────────────────────────

/**
 * Decide a call before it runs. Returns { args, applied } where `args` goes to the handler and
 * `applied`, when set, is merged into the result as scopeApplied. Throws ScopeError to refuse.
 */
export async function scopeGate(name, args = {}) {
  const fam = familyOf(name);
  if (name === 's1_api_post') { await restLrqGate(args); return { args, applied: null }; }
  if (fam === 'free') return { args, applied: null };
  // sdl_dashboard_validate with replay false on a config it was given makes no tenant call.
  if (name === 'sdl_dashboard_validate' && args.replay === false && !args.udoId && !args.path) return { args, applied: null };
  if (fam === 'unclassified') throw new Error(`${name} is not classified in lib/scope-guard.js; refusing to run it.`);
  const call = inspectCall(name, args);
  const max = maxTenantAccounts();

  // A list longer than the cap is refused on any token, unless the operator lifted the cap:
  // it is a tenant-wide call by another name.
  if (call.kind === 'explicit' && call.ids.length > max && !tenantWideAllowed()) {
    throw new ScopeError('tenant_wide_blocked',
      `${name} names ${call.ids.length} accounts or sites, more than ${MAX_ENV} (${max}). Narrow the list; ` +
      `only the operator can lift the cap, with ${OVERRIDE_ENV}=true in the server environment.`,
      { tool: name, requested: call.ids.length, maxTenantAccounts: max });
  }

  if (call.kind === 'narrowed') return { args: call.args, applied: null };

  const reach = await tokenReach();
  // Single account: unchanged. S1_SCOPE is not added here; handlers that read it still do.
  if (reach.known && reach.accountCount <= 1) return { args: inspectCall(name, args, { applyDefault: false }).args, applied: null };

  switch (call.kind) {
    case 'explicit':
    case 'default':
      return {
        args: call.args,
        applied: {
          mode: call.kind === 'default' ? 'default (S1_SCOPE)' : 'scoped',
          scope: call.label,
          ...(fam === 'lrq' || fam === 'scope' ? { accountIds: call.ids } : { ids: call.ids }),
          accountCount: fam === 'lrq' || fam === 'scope' ? call.ids.length : undefined,
          tokenAccountCount: reach.known ? reach.accountCount : null,
        },
      };
    case 'all':
      if (reach.known && (reach.accountCount <= max || tenantWideAllowed())) {
        return { args: call.args, applied: { mode: 'all', accountCount: reach.accountCount, tokenAccountCount: reach.accountCount } };
      }
      if (!reach.known && tenantWideAllowed()) {
        return { args: call.args, applied: { mode: 'all', accountCount: null, tokenAccountCount: null } };
      }
      throw tenantWideBlocked(name, reach, max);
    default:
      throw await scopeRequired(name, reach, max);
  }
}

/** Merge `applied` into a handler result as scopeApplied (objects and JSON object strings). */
export function attachScopeApplied(out, applied) {
  if (!applied) return out;
  const clean = Object.fromEntries(Object.entries(applied).filter(([, v]) => v !== undefined));
  const merge = o => ({ ...o, scopeApplied: { ...(o.scopeApplied && typeof o.scopeApplied === 'object' ? o.scopeApplied : {}), guard: clean } });
  if (out && typeof out === 'object' && !Array.isArray(out)) return merge(out);
  if (typeof out === 'string' && out.trimStart().startsWith('{')) {
    try {
      const o = parseJsonExact(out);
      if (o && typeof o === 'object' && !Array.isArray(o)) return JSON.stringify(merge(o), null, 2);
    } catch { /* not JSON: return unchanged */ }
  }
  return out;
}

// ─── Defence in depth for LRQ ────────────────────────────────────────────────

/**
 * Called by lrqRun before it launches tenant:true without an explicit "all" (scope null).
 * Refuses on a token that reaches more than one account, so an internal caller cannot fan out
 * by omission even if it bypasses the tool gate.
 */
export async function assertUnscopedLrqAllowed() {
  const reach = await tokenReach();
  if (reach.known && reach.accountCount <= 1) return;
  throw await scopeRequired('powerquery_run', reach, maxTenantAccounts());
}

// ─── LRQ launched through s1_api_post ────────────────────────────────────────

const LRQ_LAUNCH_PATH = /^\/sdl\/v2\/api\/queries$/;
const SDL_API = /^\/sdl\/v2\/api(\/|$)/;

/**
 * The path as a server could resolve it: dot segments, tabs, newlines and edge spaces removed,
 * percent-encoding decoded, ";" parameters dropped and repeated slashes collapsed.
 */
export function requestPath(path) {
  let p;
  try { p = new URL(String(path || ''), 'http://x').pathname; } catch { p = String(path || '').split('?')[0].trim(); }
  for (let i = 0; i < 3 && p.includes('%'); i++) {
    try { p = decodeURIComponent(p); } catch { break; }
  }
  return p.split('/').map(seg => seg.split(';')[0]).join('/').replace(/\/{2,}/g, '/').toLowerCase().replace(/\/+$/, '');
}

/** True for the LRQ launch path, and for any odd spelling under /sdl/v2/api that could reach it. */
function isLrqLaunch(path) {
  const p = requestPath(path);
  if (LRQ_LAUNCH_PATH.test(p)) return true;
  return SDL_API.test(p) && /[%;]/.test(String(path || '').split('?')[0]);
}

/**
 * s1_api_post to the LRQ launch path is held to the powerquery_run rule: on a token that
 * reaches more than one account it must name accountIds (up to the cap) and not set tenant:true.
 */
export async function restLrqGate(args = {}) {
  if (!isLrqLaunch(args.path)) return;
  let body = args.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = {}; } }
  body = body && typeof body === 'object' ? body : {};
  const ids = Array.isArray(body.accountIds) ? body.accountIds.map(x => String(x)) : [];
  const numeric = ids.length > 0 && ids.every(x => ID.test(x));   // exact: " 1" is not an id
  const max = maxTenantAccounts();
  if (ids.length > max && !tenantWideAllowed()) {
    throw new ScopeError('tenant_wide_blocked',
      `s1_api_post names ${ids.length} accounts in accountIds, more than ${MAX_ENV} (${max}). Narrow the list.`,
      { tool: 's1_api_post', requested: ids.length, maxTenantAccounts: max });
  }
  if (numeric && body.tenant === false) return;
  const reach = await tokenReach();
  if (reach.known && reach.accountCount <= 1) return;
  const err = await scopeRequired('powerquery_run', reach, max);
  err.message = err.message.replace(/^scope_required: /, 'scope_required: s1_api_post to /sdl/v2/api/queries without accountIds (or with tenant:true): ');
  throw err;
}

// ─── Generic REST warnings ───────────────────────────────────────────────────

const LISTING_PATHS = /^\/web\/api\/v2\.1\/(agents|threats|cloud-detection\/alerts)(\/|$)/;
const GRAPHQL_PATH = /^\/web\/api\/v2\.1\/.+\/graphql$/;
const ONE_OBJECT = /\/\d+(\/|$)/;   // a numeric id segment: one object, not a listing
const SCOPE_KEYS = ['accountIds', 'siteIds', 'groupIds', 'ids', 'uuids', 'agentIds', 'computerName', 'computerName__contains'];
const GRAPHQL_SCOPE = /scope|accountIds|siteIds/i;

function namesScope(obj) {
  return !!obj && typeof obj === 'object' && SCOPE_KEYS.some(k => present(obj[k]));
}

function queryParams(path) {
  const q = String(path || '').split('?')[1];
  if (!q) return {};
  try { return Object.fromEntries(new URLSearchParams(q.split('#')[0])); } catch { return {}; }
}

function bodyObject(body) {
  if (typeof body === 'string') { try { return JSON.parse(body); } catch { return null; } }
  return body && typeof body === 'object' ? body : null;
}

/** True when the request reads every account: a listing or a GraphQL query that names no scope. */
function unscopedRead(name, args) {
  const path = requestPath(args.path);
  if (GRAPHQL_PATH.test(path)) {
    if (name !== 's1_api_post') return false;
    const b = bodyObject(args.body);
    const query = typeof b?.query === 'string' ? b.query.trim() : '';
    if (!query || /^mutation\b/i.test(query)) return false;   // writes address objects by id
    return !GRAPHQL_SCOPE.test(JSON.stringify(b));
  }
  if (!LISTING_PATHS.test(path) || ONE_OBJECT.test(path)) return false;
  if (namesScope(queryParams(args.path))) return false;
  if (name === 's1_api_get') return !namesScope(args.params);
  const b = bodyObject(args.body);
  return !(namesScope(b?.filter) || namesScope(b) || namesScope(args.params));
}

/**
 * A warning for s1_api_get / s1_api_post that would read every account the token reaches
 * (agents, threats or alerts listings, or a console GraphQL query, naming no scope), or null.
 */
export async function restScopeWarning(name, args = {}) {
  if (name !== 's1_api_get' && name !== 's1_api_post') return null;
  if (!unscopedRead(name, args)) return null;
  const reach = peekReach() || await tokenReach().catch(() => null);
  if (!reach || (reach.known && reach.accountCount <= 1)) return null;
  return `This token reaches ${reach.known ? reach.accountCount : 'more than one'} accounts and this request names no account or site, ` +
    'so it covers all of them. Pass the account or site the user named.';
}

/** Add a scopeWarning to a handler result: objects, JSON object strings and plain text. */
export function attachScopeWarning(out, warning) {
  if (!warning) return out;
  if (out && typeof out === 'object' && !Array.isArray(out)) return { ...out, scopeWarning: warning };
  if (typeof out === 'string') {
    if (out.trimStart().startsWith('{')) {
      try {
        const o = parseJsonExact(out);
        if (o && typeof o === 'object' && !Array.isArray(o)) return JSON.stringify({ ...o, scopeWarning: warning }, null, 2);
      } catch { /* not JSON: fall through */ }
    }
    return `${out}\n\nscopeWarning: ${warning}`;
  }
  return out;
}

/** One sentence for the tool description of a guarded tool. */
export function scopeNote(name) {
  if (!isGuarded(name)) return '';
  return ` SCOPE GUARD: on a token that reaches more than one account this tool needs a scope (${howToScope(name)}); ` +
    `without one it is refused with scope_required and the reachable accounts. Ask the user which account or site; never pick one yourself. ` +
    `${allHint(name)} runs across every account and is only for an explicit user request (refused above ${MAX_ENV}, default ${DEFAULT_MAX}). See ${DOCS}.`;
}
