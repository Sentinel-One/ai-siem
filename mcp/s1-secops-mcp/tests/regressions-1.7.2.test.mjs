/**
 * 1.7.2 regressions.
 *
 *   1. parseCsv: an empty CSV table reads as no columns and no rows; a one-column row with an
 *      empty value is kept; sdl_datatable_get_content writes that row as "" so it reads back.
 *   2. MDR guard: a GLOBAL case counts as an MDR case after it is reassigned, and uam_set_status,
 *      uam_set_verdict and uam_assign_alert refuse an alert in an MDR case unless allowMdrCase.
 *   3. uam_list_alerts refuses endTime without startTime and a time that does not parse.
 *   4. A network error on a write is not re-sent, except one raised before the request was sent.
 *   5. A merged sliced run refuses | sort after | limit.
 *   6. The PowerQuery linter stays linear on very long dotted names and many field pins.
 *
 * HTTP is mocked; no network.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.S1_CONSOLE_URL ||= 'https://mgmt.example.invalid';
process.env.S1_CONSOLE_API_TOKEN ||= 'test-token-not-a-jwt';
delete process.env.S1_SCOPE;

const sdl = await import('../lib/sdl.js');
const s1 = await import('../lib/s1.js');
const cases = await import('../lib/cases.js');
const { planMergedQuery } = await import('../lib/slicing.js');
const { lintPowerQuery } = await import('../lib/pq-lint.js');
const { ALL_TOOLS } = await import('../lib/server-core.js');
const tool = name => ALL_TOOLS.find(t => t.name === name);

function withFetch(impl) {
  const real = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, opts = {}) => { calls.push({ url: String(url), method: opts.method || 'GET', body: opts.body }); return impl(String(url), opts, calls.length); };
  return { calls, restore: () => { globalThis.fetch = real; } };
}
const json = obj => new Response(JSON.stringify(obj), { status: 200, headers: { 'Content-Type': 'application/json' } });

// 1 ─ CSV
test('parseCsv: empty text is an empty table only with allowEmpty', () => {
  assert.throws(() => sdl.parseCsv(''), /empty/);
  assert.deepEqual(sdl.parseCsv('', { allowEmpty: true }), { columnNames: [], rows: [] });
  assert.deepEqual(sdl.parseCsv('\r\n\n', { allowEmpty: true }), { columnNames: [], rows: [] });
});

test('parseCsv: one-column rows with an empty value are kept; blank lines skipped for wider tables', () => {
  assert.deepEqual(sdl.parseCsv('h\na\n\nb\n'), { columnNames: ['h'], rows: [['a'], [''], ['b']] });
  assert.deepEqual(sdl.parseCsv('h\na\n""\n'), { columnNames: ['h'], rows: [['a'], ['']] });
  assert.deepEqual(sdl.parseCsv('a,b\n1,2\n\n3,4\n'), { columnNames: ['a', 'b'], rows: [['1', '2'], ['3', '4']] });
  assert.deepEqual(sdl.parseCsv('\n\nh\nx'), { columnNames: ['h'], rows: [['x']] });
});

test('sdl_datatable_get_content: an empty CSV table reads back with no columns and no rows', async () => {
  const m = withFetch(() => new Response('', { status: 200, headers: { 'Content-Type': 'application/octet-stream' } }));
  try {
    const r = JSON.parse(await tool('sdl_datatable_get_content').handler({ id: 'empty.csv' }));
    assert.equal(r.format, 'csv');
    assert.deepEqual(r.columnNames, []);
    assert.equal(r.rowCount, 0);
  } finally { m.restore(); }
});

test('sdl_datatable_get_content: a one-column empty value round-trips through a CSV outputFile', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dt172-'));
  process.env.S1_OUTPUT_DIRS = dir;
  const m = withFetch(() => new Response('host\na\n\nb\n', { status: 200, headers: { 'Content-Type': 'application/octet-stream' } }));
  try {
    const out = join(dir, 'one.csv');
    const r = JSON.parse(await tool('sdl_datatable_get_content').handler({ id: 'one.csv', outputFile: out }));
    assert.equal(r.rowCount, 3);
    const text = readFileSync(out, 'utf8');
    assert.equal(text, 'host\na\n""\nb\n');
    assert.deepEqual(sdl.parseCsv(text).rows, [['a'], [''], ['b']]);
  } finally { m.restore(); rmSync(dir, { recursive: true, force: true }); delete process.env.S1_OUTPUT_DIRS; }
});

// 2 ─ MDR guard
const REASSIGNED = { id: 'c-g', publicId: 'CASE-9', caseScopeLevel: 'GLOBAL', assignee: { id: '7', fullName: 'Analyst One' } };
test('a GLOBAL case reassigned to an analyst is still an MDR case, and the refusal says why', () => {
  assert.equal(cases.mdrReason(REASSIGNED), 'global');
  assert.equal(cases.mdrReason({ caseScopeLevel: 'GLOBAL', assignee: { fullName: 'SentinelOne MDR' } }), 'assignee');
  assert.equal(cases.mdrReason({ caseScopeLevel: 'SITE', assignee: { fullName: 'Analyst One' } }), null);
  assert.throws(() => cases.refuseMdrCases([REASSIGNED], 'case_update', false), /mdr_case: .*CASE-9.*GLOBAL case level.*"Analyst One".*case_update did not change anything/s);
  assert.doesNotThrow(() => cases.refuseMdrCases([REASSIGNED], 'case_update', true));
});

const caseForAlertRouter = (caseObj) => (url, opts) => {
  if (url.includes('/cases/graphql')) {
    const q = JSON.parse(opts.body).query;
    assert.match(q, /caseForAlert\(.*caseScopeLevel/s);
    return json({ data: { caseForAlert: caseObj } });
  }
  return json({ data: {} });
};

for (const [name, args] of [['uam_set_status', { status: 'RESOLVED' }], ['uam_set_verdict', { verdict: 'FALSE_POSITIVE_BENIGN' }], ['uam_assign_alert', { userId: '123' }]]) {
  test(`${name} refuses an alert in an MDR case before any alert write`, async () => {
    const m = withFetch(caseForAlertRouter(REASSIGNED));
    try {
      await assert.rejects(tool(name).handler({ alertId: 'a-1', ...args }), /mdr_case: alert a-1 is in a SentinelOne MDR case/);
      assert.equal(m.calls.filter(c => c.url.includes('unifiedalerts')).length, 0);
      assert.equal(m.calls.filter(c => c.url.includes('/users')).length, 0);
    } finally { m.restore(); }
  });
  test(`${name} carries on (and calls UAM) for an alert in a customer case or with allowMdrCase`, async () => {
    for (const [caseObj, allow] of [[{ id: 'c', publicId: 'CASE-2', caseScopeLevel: 'SITE', assignee: { fullName: 'Analyst One' } }, undefined], [REASSIGNED, true]]) {
      const m = withFetch(caseForAlertRouter(caseObj));
      try {
        await tool(name).handler({ alertId: 'a-1', ...args, allowMdrCase: allow }).catch(() => {});
        assert.ok(m.calls.some(c => c.url.includes('unifiedalerts') || c.url.includes('/users')), 'the alert write was attempted');
        if (allow) assert.equal(m.calls.filter(c => c.url.includes('/cases/graphql')).length, 0, 'no case lookup with allowMdrCase');
      } finally { m.restore(); }
    }
  });
}

test('the alert guard does not block a write when the case lookup fails, and says so', async () => {
  const m = withFetch(url => url.includes('/cases/graphql') ? new Response('{"errors":[{"message":"not enabled"}]}', { status: 200, headers: { 'Content-Type': 'application/json' } }) : json({}));
  try {
    const r = await cases.guardAlertsInMdrCases(['a-1'], 'uam_set_status', false);
    assert.equal(r.checked, false);
    assert.match(r.reason, /case lookup failed/);
  } finally { m.restore(); }
});

test('the alert guard says when no case is visible, since scoped tokens cannot see GLOBAL cases', async () => {
  const gql = data => new Response(JSON.stringify({ data }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  let m = withFetch(url => url.includes('/cases/graphql') ? gql({ caseForAlert: null }) : json({}));
  try {
    const r = await cases.guardAlertsInMdrCases(['a-1'], 'uam_set_status', false);
    assert.equal(r.checked, true);
    assert.equal(r.inMdrCase, false);
    assert.deepEqual(r.noCaseVisible, ['a-1']);
    assert.match(r.note, /GLOBAL cases/);
  } finally { m.restore(); }
  m = withFetch(url => url.includes('/cases/graphql')
    ? gql({ caseForAlert: { id: 'c1', caseScopeLevel: 'SITE', assignee: { id: 'u1', fullName: 'Analyst' } } }) : json({}));
  try {
    const r = await cases.guardAlertsInMdrCases(['a-1'], 'uam_set_status', false);
    assert.equal(r.checked, true);
    assert.equal(r.note, undefined);
  } finally { m.restore(); }
});

// 3 ─ uam_list_alerts time filters
test('uam_list_alerts refuses endTime alone and a time that does not parse; sends a valid range', async () => {
  const sent = [];
  const m = withFetch((url, opts) => { sent.push(JSON.parse(opts.body).variables); return json({ data: { alerts: { totalCount: 0, pageInfo: { hasNextPage: false }, edges: [] } } }); });
  try {
    await assert.rejects(s1.uamListAlerts({ endTime: '2026-01-01T00:00:00Z' }), /endTime needs startTime/);
    await assert.rejects(s1.uamListAlerts({ startTime: 'garbage' }), /startTime is not an ISO-8601 time/);
    await assert.rejects(s1.uamListAlerts({ startTime: '2026-01-02T00:00:00Z', endTime: '2026-01-01T00:00:00Z' }), /after endTime/);
    assert.equal(sent.length, 0, 'nothing sent for a bad window');
    await s1.uamListAlerts({ startTime: '2026-01-01T00:00:00Z', endTime: '2026-01-02T00:00:00Z' });
    const f = sent[0].filters.find(x => x.fieldId === 'detectedAt');
    assert.deepEqual(f.dateTimeRange, { start: Date.parse('2026-01-01T00:00:00Z'), end: Date.parse('2026-01-02T00:00:00Z') });
  } finally { m.restore(); }
});

// 4 ─ write retries
test('a reset on a POST is not re-sent; a refused connection is retried; a GET reset is retried', async () => {
  const reset = () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } }); };
  let m = withFetch(reset);
  try { await assert.rejects(s1.apiPost('/web/api/v2.1/cloud-detection/rules', { data: {} })); assert.equal(m.calls.length, 1); } finally { m.restore(); }
  m = withFetch((u, o, n) => { if (n < 2) throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } }); return json({ data: { id: '1' } }); });
  try { await s1.apiPost('/web/api/v2.1/cloud-detection/rules', { data: {} }); assert.equal(m.calls.length, 2); } finally { m.restore(); }
  m = withFetch((u, o, n) => { if (n < 2) reset(); return json({ data: [] }); });
  try { await s1.apiGet('/web/api/v2.1/sites'); assert.equal(m.calls.length, 2); } finally { m.restore(); }
});

// 5 ─ merged slicing
test('planMergedQuery refuses | sort after | limit and keeps the smaller of two limits', () => {
  assert.throws(() => planMergedQuery('a=1 | group n=count() by k | limit 3 | sort -n'), /sort after \| limit/);
  assert.deepEqual(planMergedQuery('a=1 | group n=count() by k | sort -n | limit 3').post, { sort: [{ desc: true, col: 'n' }], limit: 3 });
  assert.equal(planMergedQuery('a=1 | group n=count() by k | limit 5 | limit 3').post.limit, 3);
});

// 6 ─ linter speed
test('the linter stays fast on a 100 KB dotted name and 500 KB of field pins', () => {
  for (const q of ['a=* | filter ' + 'a.'.repeat(50000), 'a=* ' + Array.from({ length: 50000 }, (_, i) => `f${i}='v'`).join(' ')]) {
    const t = Date.now();
    lintPowerQuery(q);
    // A guard against super-linear blowup, not a benchmark: about 0.3 s on a laptop, and over
    // 3 s on a shared CI runner while the other suites run in parallel. Quadratic behaviour on
    // inputs this size takes minutes, so the margin still catches it.
    assert.ok(Date.now() - t < 15000, `lint took ${Date.now() - t} ms on ${q.length} chars`);
  }
});
