import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ALL_TOOLS } from '../lib/server-core.js';

process.env.S1_CONSOLE_URL = 'https://lrq.example.invalid';
process.env.S1_CONSOLE_API_TOKEN = 'synthetic-token';
delete process.env.S1_SCOPE;
delete process.env.SDL_S1_SCOPE;

const powerquery = ALL_TOOLS.find(tool => tool.name === 'powerquery_run');
const run = async args => JSON.parse(await powerquery.handler({
  query: "dataSource.name='Synthetic'", queryType: 'LOG', ...args,
}));

function match(seq) {
  return {
    cursor: `cursor-${seq}`, sessionId: 'session', threadId: 'thread',
    timestamp: String(1798761600000000000n + BigInt(seq)), severity: 3,
    serverInfo: { serverHost: 'synthetic-host', source: 'session' },
    values: { source: 'event', seq },
  };
}

function event(row) {
  return { timestamp: row.timestamp, severity: 3, values: { serverHost: 'synthetic-host', ...row.values } };
}

function mockLog(t, matches) {
  let queryId = 0;
  t.mock.method(globalThis, 'fetch', async (_url, { method }) => {
    if (method === 'POST') return Response.json({ id: `q${++queryId}` });
    if (method === 'GET') return Response.json({ stepsCompleted: 1, stepsTotal: 1, data: { matches } });
    assert.equal(method, 'DELETE');
    return new Response(null, { status: 204 });
  });
}

function outputDirectory(t) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'powerquery-export-')));
  const original = process.env.S1_OUTPUT_DIRS;
  process.env.S1_OUTPUT_DIRS = dir;
  t.after(() => {
    if (original === undefined) delete process.env.S1_OUTPUT_DIRS;
    else process.env.S1_OUTPUT_DIRS = original;
    rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

test('invalid options fail before the first LRQ request', async t => {
  const requests = t.mock.method(globalThis, 'fetch', () => assert.fail('unexpected request'));
  await assert.rejects(run({ previewRows: 0 }), /previewRows only applies with outputFile/);
  await assert.rejects(run({ previewRows: '5', outputFile: join(tmpdir(), 'invalid.jsonl') }), /finite number/);
  await assert.rejects(run({ queryType: 'PQ', logRowFormat: 'event' }), /only applies with queryType "LOG"/);
  await assert.rejects(run({ logRowFormat: 'other' }), /must be "lrq" or "event"/);
  assert.equal(requests.mock.callCount(), 0);
});

test('preview size changes the summary and preserves the exact file bytes', async t => {
  const dir = outputDirectory(t);
  const matches = Array.from({ length: 60 }, (_, i) => match(i));
  mockLog(t, matches);
  const raw = matches.map(row => JSON.stringify(row)).join('\n') + '\n';
  const sha256 = createHash('sha256').update(raw).digest('hex');
  const cases = [[undefined, 5], [0, 0], [-1, 0], [2.9, 2], [500, 50]];
  await Promise.all(cases.map(async ([previewRows, expected], i) => {
    const outputFile = join(dir, `${i}.jsonl`);
    const result = await run({ outputFile, previewRows, maxRows: 1 });
    assert.deepEqual(result.preview, matches.slice(0, expected));
    assert.equal(result.rowsWritten, 60);
    assert.equal(result.bytesWritten, Buffer.byteLength(raw));
    assert.equal(result.sha256, sha256);
    assert.equal(result.logRowFormat, undefined);
    assert.equal(readFileSync(outputFile, 'utf8'), raw);
  }));
});

test('event formatting preserves timestamps and prefers event values over session fields', async t => {
  const row = match(1);
  const legacy = { message: 'unwrapped legacy row' };
  const malformed = { values: ['legacy'] };
  const noSession = { serverInfo: ['legacy'], values: { seq: 3 } };
  const matches = [row, legacy, malformed, noSession, null];
  mockLog(t, matches);
  const [raw, shaped] = await Promise.all([run({ logRowFormat: 'lrq' }), run({ logRowFormat: 'event' })]);
  assert.deepEqual(raw.matches, matches);
  assert.deepEqual(shaped.matches, [event(row), legacy, malformed, { values: { seq: 3 } }, null]);
  assert.equal(shaped.logRowFormat, 'event');
});

test('event format is consistent in previews, JSONL, whole-result JSON and CSV', async t => {
  const dir = outputDirectory(t);
  const rows = [match(0), match(1)];
  const expected = rows.map(event);
  mockLog(t, rows);
  const [lines, whole, csv] = await Promise.all(['events.ndjson', 'events.json', 'events.csv'].map(name =>
    run({ outputFile: join(dir, name), logRowFormat: 'event' })));
  for (const result of [lines, whole, csv]) {
    assert.deepEqual(result.preview, expected);
    assert.equal(result.rowsWritten, 2);
    assert.equal(result.logRowFormat, 'event');
  }
  assert.deepEqual(readFileSync(lines.outputFile, 'utf8').trimEnd().split('\n').map(s => JSON.parse(s)), expected);
  assert.deepEqual(JSON.parse(readFileSync(whole.outputFile, 'utf8')).matches, expected);
  const csvText = readFileSync(csv.outputFile, 'utf8');
  assert.match(csvText, /^timestamp,severity,values\n/);
  assert.ok(csvText.includes('synthetic-host'));
});

test('sliced LOG files keep all rows and cap flags when the inline result or preview is limited', async t => {
  const dir = outputDirectory(t);
  const rows = [match(0), match(1)];
  mockLog(t, rows);
  const params = { slices: 2, hours: 2, logLimit: 2, maxRows: 1, logRowFormat: 'event' };
  const [inline, file] = await Promise.all([
    run(params), run({ ...params, outputFile: join(dir, 'sliced.json'), previewRows: 0 }),
  ]);
  assert.deepEqual(inline.rows, [event(rows[0])]);
  assert.equal(inline.rowsTruncatedInline, true);
  assert.equal(file.rowsWritten, 4);
  assert.deepEqual(file.preview, []);
  assert.equal(file.anySliceTruncated, true);
  assert.ok(file.sliceSummary.every(slice => slice.truncatedByServerCap));
  assert.deepEqual(JSON.parse(readFileSync(file.outputFile, 'utf8')).rows, [...rows, ...rows].map(event));
});
