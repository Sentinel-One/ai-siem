/**
 * 1.7.1: SentinelOne MDR cases. MDR opens a case for each P1 and P2 incident, assigned to the
 * "SentinelOne MDR" user, and owns its status, severity, verdict, assignee and alerts.
 *
 *   1. case_list, case_get and case_for_alert mark those cases with mdr: true.
 *   2. case_update, case_triage, case_alerts and case_assets remove refuse an MDR case before any
 *      mutation unless allowMdrCase is true; customer cases are unaffected.
 *   3. Notes stay allowed on an MDR case.
 *   4. A null case_for_alert answer says that GLOBAL cases are invisible to an account- or
 *      site-scoped token, and the refusal points to the MDR Support case.
 *
 * HTTP is mocked; no network.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

process.env.S1_CONSOLE_URL ||= 'https://mgmt.example.invalid';
process.env.S1_CONSOLE_API_TOKEN ||= 'test-token-not-a-jwt';
delete process.env.S1_SCOPE;

const lib = await import('../lib/cases.js');
const { tools } = await import('../tools/cases.js');
const TOOL = Object.fromEntries(tools.map(t => [t.name, t]));

const MDR = { id: 'c-mdr', publicId: 'CASE-1', name: 'P1 incident', status: 'IN_PROGRESS', severity: 'CRITICAL', severityType: 'STATIC',
  analystVerdict: 'UNDEFINED', caseScopeLevel: 'GLOBAL', caseTypes: [], alertIds: ['a-1'], assets: ['as-1'],
  assignee: { id: '9', fullName: 'SentinelOne MDR', email: null }, scope: { account: { id: '100' }, site: null } };
const MINE = { ...MDR, id: 'c-mine', publicId: 'CASE-2', name: 'customer case', caseScopeLevel: 'SITE',
  assignee: { id: '7', fullName: 'Analyst One', email: null }, scope: { account: { id: '100' }, site: { id: '200' } } };
const BY_ID = { 'c-mdr': MDR, 'c-mine': MINE };

async function withMock(router, fn) {
  const calls = [];
  const real = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    let body;
    try { body = opts.body ? JSON.parse(opts.body) : undefined; } catch { body = undefined; }
    calls.push({ url: String(url), body });
    const text = JSON.stringify(router(String(url), body) ?? {});
    return { ok: true, status: 200, headers: new Map([['content-type', 'application/json']]), text: async () => text, arrayBuffer: async () => Buffer.from(text) };
  };
  try { return await fn(calls); } finally { globalThis.fetch = real; }
}
const q = (b) => b?.query || '';
const mutations = (calls) => calls.filter(c => q(c.body).trim().startsWith('mutation'));
const caseRouter = (_url, body) => {
  const m = q(body).match(/case\(id: "([^"]+)"\)/);
  if (m) return { data: { case: BY_ID[m[1]] || null } };
  return { data: {} };
};

test('isMdrCase keys on the SentinelOne MDR assignee, case-insensitively, or the GLOBAL case level', () => {
  assert.equal(lib.MDR_ASSIGNEE_NAME, 'SentinelOne MDR');
  assert.equal(lib.isMdrCase(MDR), true);
  assert.equal(lib.isMdrCase({ assignee: { fullName: '  sentinelone mdr ' } }), true);
  assert.equal(lib.isMdrCase(MINE), false);
  assert.equal(lib.isMdrCase({ caseScopeLevel: 'GLOBAL', assignee: null }), true);
  assert.equal(lib.isMdrCase({ caseScopeLevel: 'ACCOUNT', assignee: null }), false);
  assert.equal(lib.isMdrCase(null), false);
  assert.equal(lib.markMdr(null), null);
  assert.equal(lib.markMdr(MDR).mdr, true);
});

test('case_list and case_get mark MDR cases', async () => {
  await withMock((url, body) => {
    if (q(body).includes('cases(')) return { data: { cases: { totalCount: 2, pageInfo: { hasNextPage: false }, edges: [{ node: MDR }, { node: MINE }] } } };
    if (q(body).includes('listNotesForCase')) return { data: {} };
    return caseRouter(url, body);
  }, async () => {
    const l = JSON.parse(await TOOL.case_list.handler({ scopeIds: ['100'], scopeType: 'ACCOUNT' }));
    assert.deepEqual(l.cases.map(c => c.mdr), [true, false]);
    const g = JSON.parse(await TOOL.case_get.handler({ caseId: 'c-mdr' }));
    assert.equal(g.case.mdr, true);
    assert.match(g.mdrNote, /MDR owns/);
    const g2 = JSON.parse(await TOOL.case_get.handler({ caseId: 'c-mine' }));
    assert.equal(g2.case.mdr, false);
    assert.equal(g2.mdrNote, undefined);
  });
});

test('case_for_alert marks the MDR case, one alert and a batch', async () => {
  await withMock((url, body) => {
    if (q(body).includes('caseForAlert')) return { data: { caseForAlert: MDR } };
    if (q(body).includes('casesForSecurityIssues')) return { data: { casesForSecurityIssues: [MDR, { ...MINE, alertIds: ['a-2'] }] } };
    return {};
  }, async () => {
    const one = JSON.parse(await TOOL.case_for_alert.handler({ alertId: 'a-1' }));
    assert.equal(one.case.mdr, true);
    const many = JSON.parse(await TOOL.case_for_alert.handler({ alertIds: ['a-1', 'a-2'], scopeIds: ['100'], scopeType: 'ACCOUNT' }));
    assert.deepEqual(many.alerts.map(x => x.case.mdr), [true, false]);
    assert.deepEqual(many.cases.map(x => x.mdr), [true, false]);
  });
});

test('writes that change MDR-owned state refuse an MDR case before any mutation', async () => {
  await withMock(caseRouter, async (calls) => {
    const refusals = [
      () => TOOL.case_update.handler({ caseId: 'c-mdr', status: 'RESOLVED' }),
      () => TOOL.case_triage.handler({ caseIds: ['c-mine', 'c-mdr'], analystVerdict: 'FALSE_POSITIVE_BENIGN' }),
      () => TOOL.case_alerts.handler({ action: 'add', caseId: 'c-mdr', alertIds: ['a-9'] }),
      () => TOOL.case_alerts.handler({ action: 'remove', caseId: 'c-mdr', alertIds: ['a-1'] }),
      () => TOOL.case_assets.handler({ action: 'remove', caseId: 'c-mdr', assetIds: ['as-1'] }),
    ];
    for (const r of refusals) await assert.rejects(r, /mdr_case: .*CASE-1.*allowMdrCase: true/s);
    assert.equal(mutations(calls).length, 0, 'no mutation may be sent for a refused MDR case');
  });
});

test('allowMdrCase: true lets the write through; customer cases never need it', async () => {
  let status = 'IN_PROGRESS';
  await withMock((url, body) => {
    if (q(body).includes('updateCase(')) { status = 'RESOLVED'; return { data: { updateCase: true } }; }
    if (q(body).includes('addAssetsToCase')) return { data: { addAssetsToCase: true } };
    const m = q(body).match(/case\(id: "([^"]+)"\)/);
    if (m) return { data: { case: { ...BY_ID[m[1]], status, assets: ['as-1', 'as-2'] } } };
    return { data: {} };
  }, async (calls) => {
    const r = JSON.parse(await TOOL.case_update.handler({ caseId: 'c-mdr', status: 'RESOLVED', allowMdrCase: true }));
    assert.equal(r.updated, true);
    assert.equal(mutations(calls).length, 1);
    // Adding an asset is not MDR-owned state: allowed without the flag.
    const a = JSON.parse(await TOOL.case_assets.handler({ action: 'add', caseId: 'c-mdr', assetIds: ['as-2'] }));
    assert.deepEqual(a.added, ['as-2']);
  });
  for (const t of ['case_update', 'case_triage', 'case_alerts', 'case_assets']) {
    assert.equal(TOOL[t].inputSchema.properties.allowMdrCase.type, 'boolean', t);
    assert.ok(!(TOOL[t].inputSchema.required || []).includes('allowMdrCase'), t);
  }
});

test('notes stay allowed on an MDR case', async () => {
  await withMock((url, body) => {
    if (q(body).includes('createNote')) return { data: { createNote: true } };
    if (q(body).includes('listNotesForCase')) return { data: { listNotesForCase: { edges: [{ node: { id: 'n1', contentPlainText: 'checked by the SOC', contentHtml: '<p>checked by the SOC</p>' } }], pageInfo: { hasNextPage: false } } } };
    return caseRouter(url, body);
  }, async (calls) => {
    await TOOL.case_add_note.handler({ caseId: 'c-mdr', note: 'checked by the SOC' });
    assert.ok(mutations(calls).some(c => q(c.body).includes('createNote')));
  });
});

test('a null case_for_alert answer explains GLOBAL visibility; the refusal points to the Support case', async () => {
  await withMock((url, body) => {
    if (q(body).includes('caseForAlert')) return { data: { caseForAlert: null } };
    if (q(body).includes('casesForSecurityIssues')) return { data: { casesForSecurityIssues: [] } };
    return caseRouter(url, body);
  }, async () => {
    const one = JSON.parse(await TOOL.case_for_alert.handler({ alertId: 'a-5' }));
    assert.equal(one.case, null);
    assert.match(one.note, /does not see GLOBAL cases/);
    const many = JSON.parse(await TOOL.case_for_alert.handler({ alertIds: ['a-5'], scopeIds: ['100'], scopeType: 'ACCOUNT' }));
    assert.match(many.inNoCaseNote, /does not see GLOBAL cases/);
    await assert.rejects(() => TOOL.case_update.handler({ caseId: 'c-mdr', status: 'RESOLVED' }),
      (e) => /MDR Support case/.test(e.message));
  });
  await withMock((url, body) => {
    if (q(body).includes('caseForAlert')) return { data: { caseForAlert: MINE } };
    return {};
  }, async () => {
    const one = JSON.parse(await TOOL.case_for_alert.handler({ alertId: 'a-2' }));
    assert.equal(one.note, undefined, 'no visibility note when a case was found');
  });
});
