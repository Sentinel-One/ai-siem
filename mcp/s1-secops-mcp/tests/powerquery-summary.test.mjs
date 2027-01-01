/**
 * 1.7.4 powerquery_run summary: a column summary in place of the rows.
 * LRQ HTTP is mocked; no network. Values are synthetic.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ALL_TOOLS } from '../lib/server-core.js';
import { summarizeRows, summaryOptions, SUMMARY_DEFAULTS } from '../lib/result-summary.js';

process.env.S1_CONSOLE_URL = 'https://lrq.example.invalid';
process.env.S1_CONSOLE_API_TOKEN = 'synthetic-token';
delete process.env.S1_SCOPE;
delete process.env.SDL_S1_SCOPE;

const powerquery = ALL_TOOLS.find(tool => tool.name === 'powerquery_run');
const run = async args => JSON.parse(await powerquery.handler({ query: "dataSource.name='Synthetic' | group n=count() by host", ...args }));

/** Mock LRQ: each launch gets the next table from `tables` (raw JSON text so big integers stay exact). */
function mockTables(t, tables) {
  let i = 0;
  const launches = [];
  t.mock.method(globalThis, 'fetch', async (_url, { method, body }) => {
    if (method === 'POST') {
      launches.push(JSON.parse(body));
      const data = tables[Math.min(i, tables.length - 1)];
      i += 1;
      return new Response(`{"id":"q${i}","stepsCompleted":1,"stepsTotal":1,"data":${data}}`, { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (method === 'DELETE') return new Response(null, { status: 204 });
    return Response.json({ stepsCompleted: 1, stepsTotal: 1, data: { columns: [], values: [] } });
  });
  return launches;
}
const table = (columns, values) => JSON.stringify({ columns: columns.map(name => ({ name })), values });

function outputDirectory(t) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'powerquery-summary-')));
  const original = process.env.S1_OUTPUT_DIRS;
  process.env.S1_OUTPUT_DIRS = dir;
  t.after(() => {
    if (original === undefined) delete process.env.S1_OUTPUT_DIRS;
    else process.env.S1_OUTPUT_DIRS = original;
    rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

// ─── lib/result-summary.js ───────────────────────────────────────────────────

test('summary shape: row count, columns, per-column stats and sample', () => {
  const rows = [
    { host: 'a.example', n: 3, ok: true },
    { host: 'b.example', n: 10, ok: false },
    { host: 'a.example', n: null, ok: true },
    { host: '', n: 7 },
  ];
  const s = summarizeRows(rows, { columns: [{ name: 'host' }, { name: 'n' }, { name: 'ok' }] });
  assert.equal(s.rowCount, 4);
  assert.deepEqual(s.columns, ['host', 'n', 'ok']);
  assert.deepEqual(s.sample, rows);
  const [host, n, ok] = s.columnStats;
  assert.deepEqual(host, { name: 'host', type: 'string', nullCount: 1, distinct: 2, top: [{ value: 'a.example', count: 2 }, { value: 'b.example', count: 1 }] });
  assert.equal(n.type, 'number');
  assert.equal(n.nullCount, 1);
  assert.equal(n.min, 3);
  assert.equal(n.max, 10);
  assert.equal(n.numericStrings, undefined);
  assert.equal(ok.type, 'boolean');
  assert.equal(ok.nullCount, 1, 'absent counts as null');
  assert.deepEqual(ok.top, [{ value: 'true', count: 2 }, { value: 'false', count: 1 }]);
  assert.deepEqual(s.options, { sampleRows: 5, topN: 5, distinctCap: 1000 });
});

test('numeric strings count as numbers, integers past 2^53 keep exact min and max', () => {
  const s = summarizeRows([
    { bytes: '1500', id: '9223372036854775807', score: '0.25', label: '12abc' },
    { bytes: '20', id: '9223372036854775801', score: '1.5e2', label: '7' },
    { bytes: 300, id: '9007199254740993', score: '-3', label: 'x' },
  ]);
  const by = Object.fromEntries(s.columnStats.map(c => [c.name, c]));
  assert.equal(by.bytes.type, 'number');
  assert.equal(by.bytes.min, 20, 'numeric order, not string order');
  assert.equal(by.bytes.max, 1500);
  assert.equal(by.bytes.numericStrings, true);
  assert.equal(by.id.min, '9007199254740993');
  assert.equal(by.id.max, '9223372036854775807');
  assert.equal(by.score.min, -3);
  assert.equal(by.score.max, 150);
  assert.equal(by.label.type, 'mixed');
  assert.equal(by.label.min, undefined);
});

test('distinct cap: distinct is a lower bound and top is marked approximate', () => {
  const rows = Array.from({ length: 50 }, (_, i) => ({ user: `u${i}`, grp: i % 2 ? 'odd' : 'even' }));
  const s = summarizeRows(rows, { distinctCap: 10, topN: 3 });
  const [user, grp] = s.columnStats;
  assert.equal(user.distinct, 10);
  assert.equal(user.distinctCapped, true);
  assert.equal(user.topApproximate, true);
  assert.equal(user.top.length, 3);
  assert.equal(grp.distinct, 2);
  assert.equal(grp.distinctCapped, undefined);
  assert.deepEqual(grp.top, [{ value: 'even', count: 25 }, { value: 'odd', count: 25 }]);
});

test('options are clamped: sample at most 20, topN at least 1', () => {
  assert.deepEqual(summaryOptions({ sampleRows: 500, topN: 0, distinctCap: 5.7 }), { sampleRows: SUMMARY_DEFAULTS.maxSampleRows, topN: 1, distinctCap: 5 });
  assert.equal(summaryOptions({ sampleRows: -3 }).sampleRows, 0);
  assert.throws(() => summaryOptions({ topN: 'many' }), /summaryTopN must be a number/);
  const rows = Array.from({ length: 40 }, (_, i) => ({ i }));
  assert.equal(summarizeRows(rows, { sampleRows: 100 }).sample.length, 20);
  assert.equal(summarizeRows([], {}).rowCount, 0);
});

// ─── powerquery_run ──────────────────────────────────────────────────────────

test('inline summary replaces the rows and summarises every row, not only maxRows', async t => {
  const values = Array.from({ length: 30 }, (_, i) => [`h${i % 4}.example`, String(i * 10)]);
  mockTables(t, [table(['host', 'n'], values)]);
  const r = await run({ summary: true, maxRows: 5, summarySampleRows: 2, summaryTopN: 2 });
  assert.equal(r.rows, undefined);
  assert.equal(r.rowCount, 30);
  assert.equal(r.summary.rowCount, 30);
  assert.deepEqual(r.summary.columns, ['host', 'n']);
  assert.equal(r.summary.sample.length, 2);
  const n = r.summary.columnStats[1];
  assert.equal(n.type, 'number');
  assert.equal(n.min, 0);
  assert.equal(n.max, 290);
  assert.equal(n.numericStrings, true);
  assert.equal(r.summary.columnStats[0].top.length, 2);
  assert.ok(r.effectiveQuery, 'the rest of the result is kept');
});

test('with outputFile the full rows go to the file and only the summary comes back', async t => {
  const dir = outputDirectory(t);
  const values = Array.from({ length: 12 }, (_, i) => [`h${i}.example`, i]);
  mockTables(t, [table(['host', 'n'], values)]);
  const file = join(dir, 'rows.jsonl');
  const r = await run({ summary: true, outputFile: file });
  assert.equal(r.rowsWritten, 12);
  assert.equal(r.preview, undefined, 'the summary replaces the preview');
  assert.equal(r.summary.rowCount, 12);
  assert.equal(r.summary.sample.length, 5);
  assert.equal(readFileSync(file, 'utf8').trim().split('\n').length, 12);
  // Without summary the preview is unchanged.
  mockTables(t, [table(['host', 'n'], values)]);
  const plain = await run({ outputFile: join(dir, 'plain.jsonl') });
  assert.equal(plain.summary, undefined);
  assert.equal(plain.preview.length, 5);
});

test('sliced and merged runs summarise the merged rows', async t => {
  mockTables(t, [
    table(['host', 'n'], [['a.example', 2], ['b.example', 5]]),
    table(['host', 'n'], [['a.example', 3], ['c.example', 1]]),
  ]);
  const r = await run({ summary: true, slices: 2, merge: { keys: ['host'], sum: ['n'] } });
  assert.equal(r.summary.rowCount, 3);
  const n = r.summary.columnStats.find(c => c.name === 'n');
  assert.equal(n.min, 1);
  assert.equal(n.max, 5, 'a.example merged to 5');
  const host = r.summary.columnStats.find(c => c.name === 'host');
  assert.equal(host.distinct, 3);
});

test('LOG summary uses each event\'s fields as the columns', async t => {
  const matches = JSON.stringify({ matches: [
    { timestamp: '1798761600000000000', severity: 3, serverInfo: { serverHost: 'collector-1' }, values: { 'event.type': 'Login', bytes: '42' } },
    { timestamp: '1798761600000000001', severity: 3, serverInfo: { serverHost: 'collector-1' }, values: { 'event.type': 'Logout', bytes: '7' } },
  ] });
  mockTables(t, [matches]);
  const r = await run({ queryType: 'LOG', query: "dataSource.name='Synthetic'", summary: true });
  assert.equal(r.matches, undefined);
  assert.equal(r.summary.rowCount, 2);
  assert.deepEqual(r.summary.columns, ['timestamp', 'serverHost', 'event.type', 'bytes']);
  const bytes = r.summary.columnStats.find(c => c.name === 'bytes');
  assert.equal(bytes.min, 7);
  assert.equal(bytes.max, 42);
  assert.equal(r.summary.columnStats.find(c => c.name === 'timestamp').min, '1798761600000000000');
});

test('invalid summary combinations fail before the first request', async t => {
  const requests = t.mock.method(globalThis, 'fetch', () => assert.fail('unexpected request'));
  await assert.rejects(run({ summaryTopN: 3 }), /only apply with summary: true/);
  await assert.rejects(run({ summary: true, previewRows: 3, outputFile: join(tmpdir(), 'x.jsonl') }), /previewRows does not apply with summary/);
  await assert.rejects(run({ summary: true, summarySampleRows: 'lots' }), /summarySampleRows must be a number/);
  assert.equal(requests.mock.callCount(), 0);
});
