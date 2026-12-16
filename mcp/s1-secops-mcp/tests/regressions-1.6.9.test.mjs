/**
 * Regression tests for 1.6.9.
 *
 *   1. s1_api_* accept /sdl/v2/api/ paths in their schema.
 *   2. sdl_datatable_* tools: request shape (Bearer, S1-Scope, octet-stream JSON content),
 *      content validation, CSV and JSON input files, inline truncation, CSV output, verified delete.
 *   3. dac_export filters: sent as query parameters on every page, lists comma-joined,
 *      isLegacy / cursor / unknown keys refused, limit bounds, countOnly stops after one page.
 *   4. Read-only mode: the new reads run, every new write form is refused before any request.
 *
 * HTTP is mocked; no network.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.S1_CONSOLE_URL = 'https://mgmt.example.invalid';
process.env.S1_CONSOLE_API_TOKEN = 'tok-xxxxxxxxxxxxxxxx';
delete process.env.S1_SCOPE;

const { ALL_TOOLS } = await import('../lib/server-core.js');
const dac = await import('../tools/dac.js');
const zip = await import('../lib/zip.js');
const sdl = await import('../lib/sdl.js');
const tool = name => ALL_TOOLS.find(t => t.name === name);

function mock(handler) {
  const calls = [];
  const real = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    const call = { url: new URL(String(url)), method: opts.method || 'GET', headers: opts.headers || {}, body: opts.body };
    calls.push(call);
    return handler(call, calls.length);
  };
  return { calls, restore: () => { globalThis.fetch = real; } };
}
const json = (v, status = 200) => new Response(JSON.stringify(v), { status, headers: { 'Content-Type': 'application/json' } });
const META = { id: 't1', description: 'd', sizeBytes: 10, createdAt: 'x', updatedAt: 'y' };

// ─── 1. s1_api_* path schema ─────────────────────────────────────────────────

test('s1_api_* schemas accept /web/api/v2.1/ and /sdl/v2/api/ and nothing else', () => {
  for (const n of ['s1_api_get', 's1_api_post', 's1_api_put', 's1_api_delete', 's1_api_patch', 's1_api_download']) {
    const rx = new RegExp(tool(n).inputSchema.properties.path.pattern);
    assert.ok(rx.test('/web/api/v2.1/agents'), n);
    assert.ok(rx.test('/sdl/v2/api/datatables'), n);
    assert.ok(!rx.test('/sdl/v2/graphql'), n);
    assert.ok(!rx.test('/web/api/v2.0/agents'), n);
  }
});

// ─── 2. datatables ───────────────────────────────────────────────────────────

test('sdl_datatable_create posts JSON content as octet-stream with Bearer, id and description in the query', async () => {
  const m = mock(() => json(META, 201));
  try {
    const r = JSON.parse(await tool('sdl_datatable_create').handler({
      id: 't1', description: 'd', columnNames: ['a', 'b'], rows: [['1', 2], [true, null]], scope: '123:456',
    }));
    const c = m.calls[0];
    assert.equal(c.method, 'POST');
    assert.equal(c.url.pathname, '/sdl/v2/api/datatables');
    assert.equal(c.url.searchParams.get('id'), 't1');
    assert.equal(c.url.searchParams.get('description'), 'd');
    assert.equal(c.headers.Authorization, 'Bearer tok-xxxxxxxxxxxxxxxx');
    assert.equal(c.headers['Content-Type'], 'application/octet-stream');
    assert.equal(c.headers['S1-Scope'], '123:456');
    assert.deepEqual(JSON.parse(Buffer.from(c.body).toString()), { columnNames: ['a', 'b'], rows: [['1', 2], [true, '']] });
    assert.equal(r.rowCount, 2);
    assert.equal(r.created.id, 't1');
  } finally { m.restore(); }
});

test('datatable content is validated before any request', async () => {
  const m = mock(() => json(META, 201));
  try {
    const create = args => tool('sdl_datatable_create').handler({ id: 't1', ...args });
    await assert.rejects(() => create({ columnNames: ['a', 'a'], rows: [] }), /unique/);
    await assert.rejects(() => create({ columnNames: ['a', 'b'], rows: [['1']] }), /row 0 must be an array of 2/);
    await assert.rejects(() => create({ columnNames: ['a'], rows: [[{}]] }), /strings, numbers or booleans/);
    await assert.rejects(() => create({}), /Give the content/);
    await assert.rejects(() => tool('sdl_datatable_create').handler({ id: 'bad id', columnNames: ['a'], rows: [] }), /Invalid datatable id/);
    await assert.rejects(() => tool('sdl_datatable_get').handler({ id: '../x' }), /Invalid datatable id/);
    await assert.rejects(() => tool('sdl_datatable_get').handler({ id: 'a/b' }), /Invalid datatable id/);
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
});

test('sdl_datatable_put_content reads a CSV inputFile (quoted fields, header row) and PUTs the JSON document', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dt-'));
  const f = join(dir, 'in.csv');
  writeFileSync(f, 'host,note\r\nh1,"a, ""b"""\nh2,\n');
  const saved = process.env.S1_OUTPUT_DIRS;
  process.env.S1_OUTPUT_DIRS = dir;
  const m = mock(() => json(META));
  try {
    const r = JSON.parse(await tool('sdl_datatable_put_content').handler({ id: 't1', inputFile: f }));
    const c = m.calls[0];
    assert.equal(c.method, 'PUT');
    assert.equal(c.url.pathname, '/sdl/v2/api/datatables/t1/content');
    assert.deepEqual(JSON.parse(Buffer.from(c.body).toString()), { columnNames: ['host', 'note'], rows: [['h1', 'a, "b"'], ['h2', '']] });
    assert.equal(r.rowCount, 2);
    await assert.rejects(() => tool('sdl_datatable_put_content').handler({ id: 't1', inputFile: f, columnNames: ['a'], rows: [] }), /not both/);
  } finally {
    m.restore();
    if (saved === undefined) delete process.env.S1_OUTPUT_DIRS; else process.env.S1_OUTPUT_DIRS = saved;
    rmSync(dir, { recursive: true, force: true });
  }
});

test('sdl_datatable_get_content returns columns and capped rows inline, or writes CSV to outputFile', async () => {
  const rows = Array.from({ length: 5 }, (_, i) => [`h${i}`, 'x,y']);
  const m = mock(() => new Response(JSON.stringify({ columnNames: ['host', 'v'], rows }), { status: 200, headers: { 'Content-Type': 'application/octet-stream' } }));
  const dir = mkdtempSync(join(tmpdir(), 'dt-'));
  const saved = process.env.S1_OUTPUT_DIRS;
  process.env.S1_OUTPUT_DIRS = dir;
  try {
    const r = JSON.parse(await tool('sdl_datatable_get_content').handler({ id: 't1', maxRows: 2 }));
    assert.equal(r.rowCount, 5);
    assert.equal(r.rows.length, 2);
    assert.equal(r.truncated, true);
    assert.equal(m.calls[0].url.pathname, '/sdl/v2/api/datatables/t1/content');
    const out = join(dir, 't1.csv');
    const w = JSON.parse(await tool('sdl_datatable_get_content').handler({ id: 't1', outputFile: out }));
    assert.equal(w.rowCount, 5);
    assert.equal(readFileSync(out, 'utf-8').split('\n')[1], 'h0,"x,y"');
  } finally {
    m.restore();
    if (saved === undefined) delete process.env.S1_OUTPUT_DIRS; else process.env.S1_OUTPUT_DIRS = saved;
    rmSync(dir, { recursive: true, force: true });
  }
});

test('sdl_datatable_list and quota use the REST paths; update PATCHes the description', async () => {
  const m = mock(c => c.url.pathname.endsWith(':account-quota')
    ? json({ datatables: { currentCount: 1, maxCount: 10 }, fileUpload: { maxSizeBytes: 5 } })
    : c.method === 'PATCH' ? json(META) : json([META, { ...META, id: 'other' }]));
  try {
    const l = JSON.parse(await tool('sdl_datatable_list').handler({ prefix: 't' }));
    assert.equal(l.count, 1);
    assert.equal(l.total, 2);
    const q = JSON.parse(await tool('sdl_datatable_quota').handler({}));
    assert.equal(q.datatables.maxCount, 10);
    await tool('sdl_datatable_update').handler({ id: 't1', description: 'new' });
    assert.deepEqual(m.calls.map(c => `${c.method} ${c.url.pathname}`), [
      'GET /sdl/v2/api/datatables', 'GET /sdl/v2/api/datatables:account-quota', 'PATCH /sdl/v2/api/datatables/t1',
    ]);
    assert.deepEqual(JSON.parse(m.calls[2].body), { description: 'new' });
    for (const c of m.calls) assert.match(c.headers.Authorization, /^Bearer /);
  } finally { m.restore(); }
});

test('sdl_datatable_delete is verified by a 404 read-back, and fails when the table is still there', async () => {
  let m = mock(c => c.method === 'DELETE' ? new Response(null, { status: 204 })
    : json({ code: 'not_found', message: 'Requested resource not found.', details: [] }, 404));
  try {
    const r = JSON.parse(await tool('sdl_datatable_delete').handler({ id: 't1' }));
    assert.deepEqual(r, { deleted: 't1', verified: true });
  } finally { m.restore(); }
  m = mock(c => c.method === 'DELETE' ? new Response(null, { status: 204 }) : json(META));
  try {
    await assert.rejects(() => tool('sdl_datatable_delete').handler({ id: 't1' }), /still exists/);
  } finally { m.restore(); }
});

test('parseCsv: header required, unterminated quotes refused', () => {
  assert.throws(() => sdl.parseCsv(''), /empty/);
  assert.throws(() => sdl.parseCsv('a\n"x'), /unterminated/);
  assert.deepEqual(sdl.parseCsv('a,b\n1,2'), { columnNames: ['a', 'b'], rows: [['1', '2']] });
});

// ─── 3. dac_export filters ───────────────────────────────────────────────────

function exportZip({ exported, totalItems, nextCursor = null, names = [] }) {
  const entries = [{ name: 'export-summary.json', data: Buffer.from(JSON.stringify({ exported, limit: 500, totalItems, nextCursor })) }];
  for (const n of names) entries.push({ name: n, data: Buffer.from('name: r\nqueryType: scheduled\n') });
  return new Response(zip.writeZip(entries), { status: 200, headers: { 'Content-Type': 'application/zip' } });
}

test('exportFilterParams: lists joined, booleans and integers checked, isLegacy, cursor and unknown keys refused', () => {
  assert.deepEqual(dac.exportFilterParams({ queryType: ['scheduled', 'events'], severity: 'High', countOnly: true, limit: 5 }),
    { queryType: 'scheduled,events', severity: 'High', countOnly: 'true', limit: '5' });
  assert.deepEqual(dac.exportFilterParams(undefined), {});
  assert.throws(() => dac.exportFilterParams({ isLegacy: false }), /isLegacy/);
  assert.throws(() => dac.exportFilterParams({ cursor: 'x' }), /cursor is managed/);
  assert.throws(() => dac.exportFilterParams({ bogus: 1 }), /not an export-vcs filter/);
  assert.throws(() => dac.exportFilterParams({ limit: 501 }), /1 to 500/);
  assert.throws(() => dac.exportFilterParams({ countOnly: 'yes' }), /true or false/);
  assert.throws(() => dac.exportFilterParams({ expirationMode: 'Forever' }), /Permanent or Temporary/);
  assert.throws(() => dac.exportFilterParams({ ids: [] }), /empty/);
});

test('dac_export sends the filters on every page and keeps following nextCursor', async () => {
  const cursor = Buffer.from('page2').toString('base64');
  const m = mock((c, n) => n === 1
    ? exportZip({ exported: 1, totalItems: 2, nextCursor: cursor, names: ['rules/site-1/exported-rule-1.yaml'] })
    : exportZip({ exported: 1, totalItems: 2, names: ['rules/site-1/exported-rule-2.yaml'] }));
  try {
    const r = JSON.parse(await tool('dac_export').handler({ filters: { severity: ['High', 'Critical'], limit: 1 } }));
    assert.equal(m.calls.length, 2);
    for (const c of m.calls) {
      assert.equal(c.url.pathname, '/web/api/v2.1/cloud-detection/rules/export-vcs');
      assert.equal(c.url.searchParams.get('severity'), 'High,Critical');
      assert.equal(c.url.searchParams.get('limit'), '1');
      assert.equal(c.url.searchParams.get('isLegacy'), null);
    }
    assert.ok(m.calls[1].url.searchParams.get('cursor'));
    assert.equal(r.rules, 2);
    assert.deepEqual(r.filters, { severity: 'High,Critical', limit: '1' });
  } finally { m.restore(); }
});

test('dac_export countOnly returns totalItems from one page; a bad filter fails before any request', async () => {
  const m = mock(() => exportZip({ exported: 0, totalItems: 79, nextCursor: Buffer.from('x').toString('base64') }));
  try {
    const r = JSON.parse(await tool('dac_export').handler({ filters: { countOnly: true } }));
    assert.equal(m.calls.length, 1);
    assert.equal(r.totalItems, 79);
    assert.equal(r.rules, 0);
    assert.equal(r.complete, true);
    await assert.rejects(() => tool('dac_export').handler({ filters: { isLegacy: false } }), /isLegacy/);
    assert.equal(m.calls.length, 1);
  } finally { m.restore(); }
});

// ─── 4. read-only mode ───────────────────────────────────────────────────────

test('read-only: datatable and /sdl/v2/api/ reads run; every write form is refused before any request', async () => {
  const saved = process.env.S1_READ_ONLY;
  process.env.S1_READ_ONLY = 'true';
  const m = mock(() => json({ data: [], datatables: { maxCount: 1 }, fileUpload: { maxSizeBytes: 1 } }));
  const refusal = /read-only mode \(S1_READ_ONLY\)/;
  const outcome = async (name, args) => {
    try { await tool(name).handler(args); return 'ran'; } catch (e) { return refusal.test(e.message) ? 'refused' : 'ran'; }
  };
  try {
    const allowed = [
      ['s1_api_get', { path: '/sdl/v2/api/datatables' }],
      ['s1_api_get', { path: '/sdl/v2/api/datatables:account-quota' }],
      ['sdl_datatable_list', {}],
      ['sdl_datatable_get', { id: 't1' }],
      ['sdl_datatable_quota', {}],
      ['sdl_datatable_get_content', { id: 't1' }],
      ['s1_api_post', { path: '/web/api/v2.1/unifiedalerts/graphql', body: { query: 'query { alerts(first: 1) { totalCount } }' } }],
      ['s1_api_post', { path: '/web/api/v2.1/cloud-funnel/validate-query', body: { data: { query: 'x' } } }],
      ['s1_api_post', { path: '/web/api/v2.1/xdr/assets/tags/count', body: {} }],
    ];
    for (const [n, a] of allowed) assert.equal(await outcome(n, a), 'ran', `${n} ${a.path || ''}`);
    m.calls.length = 0;
    const refused = [
      ['sdl_datatable_create', { id: 'x', columnNames: ['a'], rows: [['1']] }],
      ['sdl_datatable_put_content', { id: 'x', columnNames: ['a'], rows: [['1']] }],
      ['sdl_datatable_update', { id: 'x', description: 'x' }],
      ['sdl_datatable_delete', { id: 'x' }],
      ['s1_api_post', { path: '/sdl/v2/api/datatables', body: {} }],
      ['s1_api_post', { path: '/sdl/v2/api/queries', body: {} }],
      ['s1_api_put', { path: '/sdl/v2/api/datatables/x/content', body: {} }],
      ['s1_api_patch', { path: '/sdl/v2/api/datatables/x', body: {} }],
      ['s1_api_delete', { path: '/sdl/v2/api/datatables/x' }],
      ['s1_api_post', { path: '/web/api/v2.1/filters', body: { data: {} } }],
      ['s1_api_post', { path: '/web/api/v2.1/unifiedalerts/graphql', body: { query: 'mutation { x }' } }],
      ['dac_apply', { files: {}, vcsRepoId: 'x', vcsRepoName: 'x', vcsCommitId: 'x', expectedZipSha256: 'x', expectedSummary: {} }],
      ['powerquery_run', { query: "dataSource.name='x' | limit 1 | savelookup 'ro_check'", hours: 1 }],
    ];
    for (const [n, a] of refused) assert.equal(await outcome(n, a), 'refused', `${n} ${a.path || ''}`);
    assert.equal(m.calls.length, 0, 'no request is sent for a refused write');
  } finally {
    m.restore();
    if (saved === undefined) delete process.env.S1_READ_ONLY; else process.env.S1_READ_ONLY = saved;
  }
});
