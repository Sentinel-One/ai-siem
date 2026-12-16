/**
 * Scope guard (1.7.0): a call that would span every account a token reaches needs a scope.
 *
 * HTTP is mocked; no network. Ids are placeholders, not a real tenant.
 */

import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';

process.env.S1_CONSOLE_URL ||= 'https://tenant.sentinelone.net';
process.env.S1_CONSOLE_API_TOKEN ||= 'test-token';

const sg = await import('../lib/scope-guard.js');
const { ALL_TOOLS, toolDefs } = await import('../lib/server-core.js');
const { lrqRun } = await import('../lib/s1.js');
const tool = name => ALL_TOOLS.find(x => x.name === name);
const obj = out => (typeof out === 'string' ? JSON.parse(out) : out);

const A = '1000000000000000001';
const B = '1000000000000000002';
const S = '1000000000000000003';

function res(status, body, headers = {}) {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  return { ok: status >= 200 && status < 300, status, headers: new Map(Object.entries(headers)), text: async () => text, json: async () => JSON.parse(text) };
}

/** Records every request. LRQ launches succeed; /accounts lists `accounts`; GraphQL returns an empty page. */
function stub({ accounts = [{ id: A, name: 'Account A' }, { id: B, name: 'Account B' }], user, count, accountsStatus = 200 } = {}) {
  const calls = [];
  const real = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    const u = String(url);
    calls.push({ url: u, method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : null, headers: opts.headers || {} });
    if (u.includes('/web/api/v2.1/user')) return user ? res(200, user) : res(403, '');
    if (u.includes('/web/api/v2.1/accounts')) {
      if (accountsStatus !== 200) return res(accountsStatus, '');
      if (u.includes('countOnly')) return res(200, { data: [], pagination: { totalItems: count ?? accounts.length } });
      return res(200, { data: accounts, pagination: { totalItems: accounts.length, nextCursor: null } });
    }
    if (opts.method === 'POST' && u.endsWith('/sdl/v2/api/queries')) return res(200, { id: 'q1' }, { 'X-Dataset-Query-Forward-Tag': 't' });
    if (opts.method === 'DELETE') return res(200, {});
    if (u.endsWith('/graphql')) return res(200, { data: { alerts: { edges: [], pageInfo: { hasNextPage: false } } } });
    return res(200, { stepsCompleted: 1, stepsTotal: 1, data: { columns: [{ name: 'n' }], values: [[1]], matchCount: 1 } });
  };
  return {
    calls,
    launches: () => calls.filter(c => c.method === 'POST' && c.url.endsWith('/sdl/v2/api/queries')),
    restore: () => { globalThis.fetch = real; },
  };
}

const reach = (accountCount, scope = 'tenant') => { globalThis.__S1_SCOPE_GUARD_TEST_REACH = { scope, accountCount }; };
let saved;
beforeEach(() => {
  saved = globalThis.__S1_SCOPE_GUARD_TEST_REACH;
  delete process.env.S1_SCOPE; delete process.env.SDL_S1_SCOPE;
  delete process.env.S1_MAX_TENANT_ACCOUNTS; delete process.env.S1_ALLOW_TENANT_WIDE;
  sg.resetReachCache();
});
afterEach(() => { globalThis.__S1_SCOPE_GUARD_TEST_REACH = saved; });

// ── Classification ────────────────────────────────────────────────────────────

test('every tool is classified exactly once', () => {
  const sets = [sg.LRQ_TOOLS, sg.SCOPE_STRING_TOOLS, sg.SCOPE_IDS_TOOLS, sg.ASSET_SCOPE_TOOLS, sg.HA_TOOLS, sg.DAC_FILTER_TOOLS, new Set(Object.keys(sg.SCOPE_FREE))];
  for (const t of ALL_TOOLS) {
    const n = sets.filter(s => s.has(t.name)).length;
    assert.equal(n, 1, `${t.name} is in ${n} scope classes`);
    assert.notEqual(sg.familyOf(t.name), 'unclassified');
  }
  for (const s of sets) for (const name of s) assert.ok(tool(name), `${name} is classified but not registered`);
});

test('each guarded tool has the argument its family reads', () => {
  const props = name => tool(name).inputSchema?.properties || {};
  for (const n of [...sg.LRQ_TOOLS, ...sg.SCOPE_STRING_TOOLS, ...sg.ASSET_SCOPE_TOOLS]) assert.ok(props(n).scope, `${n} has no scope property`);
  for (const n of sg.SCOPE_IDS_TOOLS) assert.ok(props(n).scopeIds, `${n} has no scopeIds property`);
  for (const n of sg.HA_TOOLS) assert.ok(props(n).accountIds && props(n).siteIds, `${n} has no accountIds/siteIds`);
  for (const n of sg.DAC_FILTER_TOOLS) assert.ok(props(n).filters, `${n} has no filters`);
});

test('an unclassified tool is refused before any request', async () => {
  await assert.rejects(sg.scopeGate('not_a_tool', {}), /not classified/);
});

test('guarded tools say so in their description; scope-free tools do not', () => {
  const defs = Object.fromEntries(toolDefs().map(d => [d.name, d.description]));
  assert.match(defs.powerquery_run, /SCOPE GUARD/);
  assert.match(defs.uam_list_alerts, /scopeIds \["all"\]/);
  assert.doesNotMatch(defs.uam_get_alert, /SCOPE GUARD/);
});

// ── Single-account tokens: unchanged ──────────────────────────────────────────

test('account token: unscoped runs as before, tenant:true, no guard field', async () => {
  reach(1, 'account');
  const h = stub();
  try {
    const out = obj(await tool('powerquery_run').handler({ query: '| group n=count()', hours: 1 }));
    assert.deepEqual(h.launches()[0].body.tenant, true);
    assert.equal(out.scopeApplied?.guard, undefined);
  } finally { h.restore(); }
});

test('site token: treated as one account', async () => {
  reach(1, 'site');
  const g = await sg.scopeGate('uam_list_alerts', {});
  assert.equal(g.applied, null);
  assert.deepEqual(g.args, {});
});

test('"all" on a one-account token is accepted and removed before the handler', async () => {
  reach(1, 'account');
  const g = await sg.scopeGate('uam_list_alerts', { scopeIds: ['all'] });
  assert.equal('scopeIds' in g.args, false);
});

// ── Multi-account tokens ──────────────────────────────────────────────────────

test('multi-account, 100 or fewer, no scope: scope_required with the accounts, and nothing launched', async () => {
  reach(2);
  const h = stub();
  try {
    await assert.rejects(tool('powerquery_run').handler({ query: '| group n=count()', hours: 1 }), e => {
      assert.match(e.message, /^scope_required: this token reaches 2 accounts/);
      assert.match(e.message, /never pick one yourself/);
      const j = JSON.parse(e.message.slice(e.message.indexOf('\n') + 1));
      assert.equal(j.accountCount, 2);
      assert.equal(j.maxTenantAccounts, 100);
      assert.deepEqual(j.accounts.map(a => a.id), [A, B]);
      return true;
    });
    assert.equal(h.launches().length, 0);
  } finally { h.restore(); }
});

test('the same refusal for every family', async () => {
  reach(2);
  const h = stub();
  try {
    for (const [name, args] of [
      ['uam_list_alerts', {}], ['case_list', {}], ['asset_inventory_counts', {}],
      ['ha_list_workflows', {}], ['dac_export', {}], ['sdl_list_files', {}], ['powerquery_schema_discover', { dataSourceName: 'x' }],
    ]) {
      await assert.rejects(tool(name).handler(args), /^Error|scope_required/, name);
    }
    assert.equal(h.calls.filter(c => !c.url.includes('/web/api/v2.1/accounts')).length, 0, 'only the account listing was requested');
  } finally { h.restore(); }
});

test('exactly 100 accounts: "all" is allowed and runs tenant:true with scopeApplied', async () => {
  reach(100);
  const h = stub();
  try {
    const out = obj(await tool('powerquery_run').handler({ query: '| group n=count()', hours: 1, scope: 'all' }));
    assert.equal(h.launches()[0].body.tenant, true);
    assert.equal(out.scopeApplied.guard.mode, 'all');
    assert.equal(out.scopeApplied.guard.accountCount, 100);
    assert.equal(out.scopeApplied.scope, 'all');
  } finally { h.restore(); }
});

test('101 accounts: unscoped and "all" are both tenant_wide_blocked, nothing launched', async () => {
  reach(101);
  const h = stub();
  try {
    await assert.rejects(tool('powerquery_run').handler({ query: 'x=1', hours: 1 }), /tenant_wide_blocked: this token reaches 101 accounts/);
    await assert.rejects(tool('powerquery_run').handler({ query: 'x=1', hours: 1, scope: 'all' }), /tenant_wide_blocked: .*"all" is blocked/);
    assert.equal(h.launches().length, 0);
    assert.equal(h.calls.length, 0, 'no account listing above the cap');
  } finally { h.restore(); }
});

test('S1_MAX_TENANT_ACCOUNTS moves the cap', async () => {
  reach(5);
  process.env.S1_MAX_TENANT_ACCOUNTS = '4';
  await assert.rejects(sg.scopeGate('powerquery_run', { scope: 'all' }), /tenant_wide_blocked/);
  process.env.S1_MAX_TENANT_ACCOUNTS = '5';
  assert.equal((await sg.scopeGate('powerquery_run', { scope: 'all' })).applied.mode, 'all');
  process.env.S1_MAX_TENANT_ACCOUNTS = 'nonsense';
  assert.equal(sg.maxTenantAccounts(), 100);
});

test('operator override allows "all" above the cap, and still refuses a call with no scope', async () => {
  reach(1135);
  process.env.S1_ALLOW_TENANT_WIDE = 'true';
  assert.equal((await sg.scopeGate('powerquery_run', { scope: 'all' })).applied.mode, 'all');
  await assert.rejects(sg.scopeGate('powerquery_run', {}), /The operator allows every account/);
});

test('an account scope runs tenant:false + accountIds and reports the count', async () => {
  reach(1135);
  const h = stub();
  try {
    const out = obj(await tool('powerquery_run').handler({ query: 'x=1', hours: 1, scope: A }));
    assert.deepEqual(h.launches()[0].body.accountIds, [A]);
    assert.equal(h.launches()[0].body.tenant, false);
    assert.equal(out.scopeApplied.accountCount, 1);
    assert.equal(out.scopeApplied.guard.mode, 'scoped');
    assert.equal(out.scopeApplied.guard.tokenAccountCount, 1135);
  } finally { h.restore(); }
});

test('an account list runs tenant:false + accountIds without an S1-Scope header', async () => {
  reach(1135);
  const h = stub();
  try {
    const out = obj(await tool('powerquery_run').handler({ query: 'x=1', hours: 1, scope: `${A}, ${B},${A}` }));
    const l = h.launches()[0];
    assert.deepEqual(l.body.accountIds, [A, B]);
    assert.equal(l.body.tenant, false);
    assert.equal(Object.keys(l.headers).some(k => k.toLowerCase() === 's1-scope'), false);
    assert.equal(out.scopeApplied.accountCount, 2);
  } finally { h.restore(); }
});

test('a list longer than the cap is refused, on any token', async () => {
  reach(1, 'account');
  process.env.S1_MAX_TENANT_ACCOUNTS = '2';
  await assert.rejects(sg.scopeGate('powerquery_run', { scope: '1,2,3' }), /names 3 accounts or sites, more than/);
  await assert.rejects(sg.scopeGate('uam_list_alerts', { scopeIds: ['1', '2', '3'] }), /tenant_wide_blocked/);
});

test('a list is refused by a tool that takes one account', async () => {
  reach(3);
  await assert.rejects(sg.scopeGate('sdl_list_files', { scope: `${A},${B}` }), /takes one account or site/);
});

test('S1_SCOPE is the default for every family on a multi-account token', async () => {
  reach(3);
  process.env.S1_SCOPE = `${A}:${S}`;
  let g = await sg.scopeGate('uam_list_alerts', {});
  assert.deepEqual([g.args.scopeIds, g.args.scopeType], [[S], 'SITE']);
  assert.equal(g.applied.mode, 'default (S1_SCOPE)');
  g = await sg.scopeGate('ha_list_workflows', {});
  assert.equal(g.args.siteIds, S);
  g = await sg.scopeGate('asset_inventory_search', {});
  assert.deepEqual(g.args.scope, { scopeType: 'SITE', scopeIds: [S] });
  process.env.S1_SCOPE = A;
  g = await sg.scopeGate('dac_export', { filters: { status: 'Active' } });
  assert.deepEqual(g.args.filters, { status: 'Active', accountIds: [A] });
  g = await sg.scopeGate('powerquery_run', {});
  assert.equal(g.applied.scope, A);
  assert.equal(g.args.scope, undefined, 'lrqRun reads S1_SCOPE itself');
});

test('"all" skips S1_SCOPE', async () => {
  reach(3);
  process.env.S1_SCOPE = A;
  const h = stub();
  try {
    await tool('powerquery_run').handler({ query: 'x=1', hours: 1, scope: 'all' });
    assert.equal(h.launches()[0].body.tenant, true);
  } finally { h.restore(); }
});

test('asset scopeType TENANT counts as "all"', async () => {
  reach(500);
  await assert.rejects(sg.scopeGate('asset_inventory_counts', { scope: { scopeType: 'TENANT' } }), /tenant_wide_blocked/);
});

test('lrqRun refuses an unscoped launch on a multi-account token even outside the tool gate', async () => {
  reach(2);
  const h = stub();
  try {
    await assert.rejects(lrqRun('x=1', { hours: 1 }), /scope_required/);
    assert.equal(h.launches().length, 0);
    await lrqRun('x=1', { hours: 1, scope: null });
    assert.equal(h.launches().length, 1, 'scope null is the explicit "all"');
  } finally { h.restore(); }
});

// ── Reading what the token reaches ────────────────────────────────────────────

test('tokenReach reads /user and /accounts countOnly, and caches', async () => {
  delete globalThis.__S1_SCOPE_GUARD_TEST_REACH;
  const h = stub({ user: { data: { scope: 'account', scopeRoles: [{ id: A }] } }, count: 1 });
  try {
    assert.deepEqual(await sg.tokenReach(), { known: true, scope: 'account', accountCount: 1 });
    await sg.tokenReach();
    assert.equal(h.calls.length, 2, 'second call served from cache');
  } finally { h.restore(); }
});

test('tokenReach falls back to the token scope when the account count cannot be read', async () => {
  delete globalThis.__S1_SCOPE_GUARD_TEST_REACH;
  let h = stub({ user: { data: { scope: 'site', scopeRoles: [] } }, accountsStatus: 403 });
  try { assert.equal((await sg.tokenReach()).accountCount, 1); } finally { h.restore(); }
  sg.resetReachCache();
  h = stub({ user: { data: { scope: 'account', scopeRoles: [{ id: A }, { id: B }] } }, accountsStatus: 403 });
  try { assert.equal((await sg.tokenReach()).accountCount, 2); } finally { h.restore(); }
});

test('reach unknown: a call with no scope is refused, a scoped call runs, and the failure is not cached', async () => {
  delete globalThis.__S1_SCOPE_GUARD_TEST_REACH;
  const h = stub({ accountsStatus: 500 });
  try {
    await assert.rejects(sg.scopeGate('uam_list_alerts', {}), /could not be read/);
    const g = await sg.scopeGate('uam_list_alerts', { scopeIds: [A] });
    assert.equal(g.applied.mode, 'scoped');
    const before = h.calls.length;
    await sg.tokenReach();
    assert.ok(h.calls.length > before, 'retried, not cached');
  } finally { h.restore(); }
});

// ── Generic REST warnings ─────────────────────────────────────────────────────

test('s1_api_get on agents with no scope on a multi-account token carries a scopeWarning', async () => {
  reach(40);
  assert.match(await sg.restScopeWarning('s1_api_get', { path: '/web/api/v2.1/agents', params: { limit: 10 } }), /reaches 40 accounts/);
  assert.equal(await sg.restScopeWarning('s1_api_get', { path: '/web/api/v2.1/agents', params: { accountIds: A } }), null);
  assert.equal(await sg.restScopeWarning('s1_api_get', { path: '/web/api/v2.1/sites', params: {} }), null);
  assert.match(await sg.restScopeWarning('s1_api_post', { path: '/web/api/v2.1/threats/mitigate/kill', body: { filter: {} } }), /names no account or site/);
  assert.equal(await sg.restScopeWarning('s1_api_post', { path: '/web/api/v2.1/threats/mitigate/kill', body: { filter: { ids: ['1'] } } }), null);
  reach(1, 'account');
  assert.equal(await sg.restScopeWarning('s1_api_get', { path: '/web/api/v2.1/agents', params: {} }), null);
});

test('attachScopeApplied merges into objects and JSON object strings, and leaves others alone', () => {
  const a = { mode: 'all', accountCount: 3, ids: undefined };
  assert.deepEqual(sg.attachScopeApplied({ x: 1, scopeApplied: { scope: null } }, a), { x: 1, scopeApplied: { scope: null, guard: { mode: 'all', accountCount: 3 } } });
  assert.equal(JSON.parse(sg.attachScopeApplied('{"x":1}', a)).scopeApplied.guard.mode, 'all');
  assert.equal(sg.attachScopeApplied('plain text', a), 'plain text');
  assert.deepEqual(sg.attachScopeApplied([1], a), [1]);
});

// ── Review hardening ──────────────────────────────────────────────────────────

test('blank scope values count as no scope in every non-LRQ family', async () => {
  reach(2);
  const h = stub();
  try {
    for (const [name, args] of [
      ['uam_list_alerts', { scopeIds: [' '] }], ['uam_list_alerts', { scopeIds: ' ' }], ['case_list', { scopeIds: [''] }],
      ['asset_inventory_counts', { scope: { scopeType: 'ACCOUNT', scopeIds: [' '] } }],
      ['ha_list_workflows', { accountIds: ' ' }], ['dac_export', { filters: { accountIds: [''] } }],
    ]) {
      await assert.rejects(sg.scopeGate(name, args), /scope_required/, `${name} ${JSON.stringify(args)}`);
    }
  } finally { h.restore(); }
});

test('non-numeric ids and "all" mixed with ids are refused', async () => {
  reach(2);
  await assert.rejects(sg.scopeGate('uam_list_alerts', { scopeIds: ['abc'] }), /numeric/);
  await assert.rejects(sg.scopeGate('ha_list_workflows', { accountIds: ['all', A] }), /cannot be combined/);
  await assert.rejects(sg.scopeGate('dac_export', { filters: { accountIds: [A, 'ALL '] } }), /cannot be combined/);
  assert.equal((await sg.scopeGate('uam_list_alerts', { scopeIds: ['ALL '] })).applied.mode, 'all');
});

test('s1_api_post LRQ launch: unscoped or tenant:true refused on a multi-account token, accountIds allowed', async () => {
  reach(2);
  const h = stub();
  try {
    const pq = { queryType: 'PQ', pq: { query: '| limit 1' } };
    await assert.rejects(sg.scopeGate('s1_api_post', { path: '/sdl/v2/api/queries', body: { ...pq, tenant: true } }), /scope_required: s1_api_post/);
    await assert.rejects(sg.scopeGate('s1_api_post', { path: '/sdl/v2/api/queries/', body: { ...pq, tenant: false } }), /scope_required/);
    await assert.rejects(sg.scopeGate('s1_api_post', { path: '/sdl/v2/api/queries', body: JSON.stringify({ ...pq, tenant: true }) }), /scope_required/);
    await assert.doesNotReject(sg.scopeGate('s1_api_post', { path: '/sdl/v2/api/queries', body: { ...pq, tenant: false, accountIds: [A] } }));
    await assert.doesNotReject(sg.scopeGate('s1_api_post', { path: '/web/api/v2.1/threats/mitigate/kill', body: { filter: {} } }));
    const many = Array.from({ length: 101 }, (_, i) => String(1000 + i));
    await assert.rejects(sg.scopeGate('s1_api_post', { path: '/sdl/v2/api/queries', body: { ...pq, tenant: false, accountIds: many } }), /tenant_wide_blocked/);
    assert.equal(h.launches().length, 0);
  } finally { h.restore(); }
  reach(1, 'account');
  await assert.doesNotReject(sg.scopeGate('s1_api_post', { path: '/sdl/v2/api/queries', body: { tenant: true } }));
});

test('attachScopeWarning reaches objects, JSON strings and plain text', () => {
  assert.equal(sg.attachScopeWarning({ x: 1 }, 'w').scopeWarning, 'w');
  assert.equal(JSON.parse(sg.attachScopeWarning('{"x":1}', 'w')).scopeWarning, 'w');
  assert.match(sg.attachScopeWarning('plain', 'w'), /plain\n\nscopeWarning: w$/);
  assert.equal(sg.attachScopeWarning('{"x":1}', null), '{"x":1}');
});

test('multi-account: /user answers but /accounts fails, reach falls back to roles and still guards', async () => {
  delete globalThis.__S1_SCOPE_GUARD_TEST_REACH;
  const h = stub({ user: { data: { scope: 'tenant', scopeRoles: [] } }, accountsStatus: 500 });
  try {
    await assert.rejects(sg.scopeGate('uam_list_alerts', {}), /scope_required|could not be read/);
  } finally { h.restore(); }
});

test('the operator override counts only "true", like the skill scripts', () => {
  for (const v of ['1', 'yes', 'on', 'false', '']) { process.env.S1_ALLOW_TENANT_WIDE = v; assert.equal(sg.tenantWideAllowed(), false, v); }
  process.env.S1_ALLOW_TENANT_WIDE = ' TRUE '; assert.equal(sg.tenantWideAllowed(), true);
  delete process.env.S1_ALLOW_TENANT_WIDE;
});

test('blank scope values are removed before the handler on a one-account token', async () => {
  reach(1, 'account');
  assert.equal('scopeIds' in (await sg.scopeGate('uam_list_alerts', { scopeIds: [' '], scopeType: 'ACCOUNT' })).args, false);
  assert.equal('accountIds' in (await sg.scopeGate('ha_list_workflows', { accountIds: ' ' })).args, false);
  assert.equal('accountIds' in (await sg.scopeGate('dac_export', { filters: { accountIds: [''] } })).args.filters, false);
});

// ── Second review ─────────────────────────────────────────────────────────────

test('s1_api_post LRQ path variants that resolve to the launch path are gated', async () => {
  reach(500);
  const body = { queryType: 'PQ', tenant: true, pq: { query: '| limit 1' } };
  for (const path of ['/sdl/v2/api/queries ', '/sdl/v2/api/./queries', '/sdl/v2/api/x/../queries', '/sdl/v2/api/que\tries',
    '/sdl/v2/api/queries\n', '/SDL/v2/api/queries', '/sdl/v2/api/queries/', '/sdl/v2/api/queries?x=1']) {
    await assert.rejects(sg.scopeGate('s1_api_post', { path, body }), /tenant_wide_blocked|scope_required/, JSON.stringify(path));
  }
});

test('s1_api_post LRQ needs tenant:false and numeric accountIds', async () => {
  reach(2);
  const h = stub();
  try {
    for (const body of [{ tenant: 'true', accountIds: [A] }, { accountIds: [A] }, { tenant: false, accountIds: ['all'] }, { tenant: false, accountIds: 'x' }]) {
      await assert.rejects(sg.scopeGate('s1_api_post', { path: '/sdl/v2/api/queries', body }), /scope_required/, JSON.stringify(body));
    }
    await assert.doesNotReject(sg.scopeGate('s1_api_post', { path: '/sdl/v2/api/queries', body: { tenant: false, accountIds: [A] } }));
  } finally { h.restore(); }
});

test('an explicit scope: null is "not given": S1_SCOPE applies and nothing runs tenant-wide', async () => {
  reach(500);
  process.env.S1_SCOPE = A;
  const h = stub();
  try {
    const out = obj(await tool('powerquery_run').handler({ query: '| group n=count()', hours: 1, scope: null }));
    const l = h.launches();
    assert.equal(l.length, 1);
    assert.equal(l[0].body.tenant, false);
    assert.deepEqual(l[0].body.accountIds, [A]);
    assert.equal(out.scopeApplied.guard.mode, 'default (S1_SCOPE)');
  } finally { h.restore(); delete process.env.S1_SCOPE; }
  await assert.rejects(sg.scopeGate('powerquery_run', { query: 'x', scope: null }), /tenant_wide_blocked/);
  await assert.rejects(sg.scopeGate('sdl_list_files', { scope: null }), /tenant_wide_blocked/);
});

test('accountIds "all" with sites named is a site scope, not "all"', async () => {
  reach(500);
  const g = await sg.scopeGate('ha_list_workflows', { accountIds: 'all', siteIds: S });
  assert.equal(g.applied.mode, 'scoped');
  assert.equal('accountIds' in g.args, false);
  const d = await sg.scopeGate('dac_export', { filters: { accountIds: 'all', siteIds: [S] } });
  assert.equal(d.applied.mode, 'scoped');
});

// ─── Third review and security review ────────────────────────────────────────

test('s1_api_post LRQ: encoded, ";" and doubled-slash spellings under /sdl/v2/api are gated', async () => {
  reach(500);
  const body = { tenant: true, queryType: 'PQ', pq: { query: 'x' } };
  for (const path of ['/sdl/v2/api/%71ueries', '/sdl/v2/api/queries;x', '/sdl/v2/api//queries', '/sdl/v2/api/queries%2f', '/sdl/v2/api/%2571ueries']) {
    await assert.rejects(sg.scopeGate('s1_api_post', { path, body }), /tenant_wide_blocked|scope_required/, path);
  }
  assert.equal(sg.requestPath('/sdl/v2/api/%71ueries;a=1/'), '/sdl/v2/api/queries');
  await assert.doesNotReject(sg.scopeGate('s1_api_post', { path: '/sdl/v2/api/queries/q1', body: {} }));
});

test('s1_api_post LRQ: an accountIds entry with spaces is not an id', async () => {
  reach(2);
  await assert.rejects(sg.scopeGate('s1_api_post', { path: '/sdl/v2/api/queries', body: { tenant: false, accountIds: [' '] } }), /scope_required/);
  await assert.rejects(sg.scopeGate('s1_api_post', { path: '/sdl/v2/api/queries', body: { tenant: false, accountIds: [` ${A}`] } }), /scope_required/);
});

test('scopeType must be ACCOUNT or SITE when ids are given', async () => {
  reach(5);
  await assert.rejects(sg.scopeGate('uam_list_alerts', { scopeIds: [A], scopeType: 'TENANT' }), /scopeType must be ACCOUNT or SITE/);
  await assert.rejects(sg.scopeGate('asset_inventory_counts', { scope: { scopeType: 'GLOBAL', scopeIds: [A] } }), /scopeType must be ACCOUNT or SITE/);
  const g = await sg.scopeGate('uam_list_alerts', { scopeIds: [S], scopeType: 'site' });
  assert.equal(g.args.scopeType, 'SITE');
  assert.equal(g.applied.scope, `SITE:${S}`);
});

test('a one-account token does not get S1_SCOPE added to tools that never read it', async () => {
  reach(1, 'account');
  process.env.S1_SCOPE = `${A}:${S}`;
  try {
    for (const [name, args] of [['uam_list_alerts', {}], ['case_list', {}], ['ha_list_workflows', {}], ['dac_export', { outputDir: '/x' }], ['asset_inventory_counts', {}]]) {
      const g = await sg.scopeGate(name, args);
      assert.deepEqual(g.args, args, name);
      assert.equal(g.applied, null);
    }
  } finally { delete process.env.S1_SCOPE; }
});

test('the reach cache expires, and a count of 0 is not read as one account', async () => {
  delete globalThis.__S1_SCOPE_GUARD_TEST_REACH;
  const h = stub({ count: 0, user: { data: { scope: 'tenant' } } });
  try {
    const r = await sg.tokenReach();
    assert.equal(r.known, false);
  } finally { h.restore(); }
  const h2 = stub({ count: 3, user: { data: { scope: 'tenant' } } });
  const realNow = Date.now;
  try {
    assert.equal((await sg.tokenReach()).accountCount, 3);
    const n = h2.calls.length;
    await sg.tokenReach();
    assert.equal(h2.calls.length, n, 'cached');
    Date.now = () => realNow() + sg.REACH_TTL_MS + 1;
    assert.equal(sg.peekReach(), null);
    await sg.tokenReach();
    assert.ok(h2.calls.length > n, 'read again after the TTL');
  } finally { Date.now = realNow; h2.restore(); }
});

test('REST warning: a scope in the path query string counts, and one-object paths are not listings', async () => {
  reach(5);
  assert.equal(await sg.restScopeWarning('s1_api_get', { path: `/web/api/v2.1/agents?siteIds=${S}` }), null);
  assert.equal(await sg.restScopeWarning('s1_api_get', { path: `/web/api/v2.1/threats/${A}/timeline` }), null);
  assert.match(await sg.restScopeWarning('s1_api_get', { path: '/web/api/v2.1/agents?limit=5' }), /names no account or site/);
  assert.match(await sg.restScopeWarning('s1_api_post', { path: '/web/api/v2.1/agents/actions/disconnect', body: { filter: {} } }), /names no account or site/);
});

test('REST warning: a console GraphQL query naming no scope gets one; mutations and scoped queries do not', async () => {
  reach(5);
  const path = '/web/api/v2.1/unifiedalerts/graphql';
  assert.match(await sg.restScopeWarning('s1_api_post', { path, body: { query: '{ alerts(first: 10) { edges { node { id } } } }' } }), /names no account or site/);
  assert.equal(await sg.restScopeWarning('s1_api_post', { path, body: { query: 'query($s: ScopeSelectorInput) { alerts(scope: $s) { totalCount } }', variables: { s: { scopeIds: [A], scopeType: 'ACCOUNT' } } } }), null);
  assert.equal(await sg.restScopeWarning('s1_api_post', { path, body: { query: 'mutation { alertTriggerActions(actions: []) { __typename } }' } }), null);
  reach(1, 'account');
  assert.equal(await sg.restScopeWarning('s1_api_post', { path, body: { query: '{ alerts { totalCount } }' } }), null);
});

test('scope strings: blank is not given, a non-numeric value is refused', async () => {
  reach(5);
  process.env.S1_SCOPE = A;
  try {
    const g = await sg.scopeGate('powerquery_run', { query: 'x', scope: '  ' });
    assert.equal(g.applied.mode, 'default (S1_SCOPE)');
  } finally { delete process.env.S1_SCOPE; }
  await assert.rejects(sg.scopeGate('sdl_list_files', { scope: 'abc' }), /numeric ids/);
  await assert.rejects(sg.scopeGate('powerquery_run', { query: 'x', scope: `${A}:x` }), /numeric ids/);
});

test('unreadable reach: "all" says the count could not be read', async () => {
  globalThis.__S1_SCOPE_GUARD_TEST_REACH = undefined;
  const h = stub({ accountsStatus: 500 });
  try {
    await assert.rejects(sg.scopeGate('powerquery_run', { query: 'x', scope: 'all' }), /could not be read/);
  } finally { h.restore(); }
});

test('large ids survive scopeApplied and scopeWarning without rounding', () => {
  const raw = '{"id": 1234567890123456789, "n": 1}';
  assert.ok(sg.attachScopeApplied(raw, { mode: 'scoped' }).includes('1234567890123456789'));
  assert.ok(sg.attachScopeWarning(raw, 'w').includes('1234567890123456789'));
});

test('ha_import_workflow refuses "all"; dac_export named rules or groups need no account scope', async () => {
  reach(5);
  await assert.rejects(sg.scopeGate('ha_import_workflow', { accountIds: 'all', workflow: {} }), /not "all"/);
  const d = await sg.scopeGate('dac_export', { filters: { ids: ['77'] } });
  assert.equal(d.applied, null);
  const g = await sg.scopeGate('ha_list_workflows', { accountIds: [A, A] });
  assert.deepEqual(g.applied.ids, [A]);
});
