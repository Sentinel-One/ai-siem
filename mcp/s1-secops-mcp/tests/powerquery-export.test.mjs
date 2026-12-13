import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ALL_TOOLS } from '../lib/server-core.js';
import { schemaWindow } from '../tools/powerquery.js';

process.env.S1_CONSOLE_URL = 'https://lrq.example.invalid';
process.env.S1_CONSOLE_API_TOKEN = 'synthetic-token';
delete process.env.S1_SCOPE;
delete process.env.SDL_S1_SCOPE;

const powerquery = ALL_TOOLS.find(tool => tool.name === 'powerquery_run');
const enumSources = ALL_TOOLS.find(tool => tool.name === 'powerquery_enumerate_sources');
const schemaDiscover = ALL_TOOLS.find(tool => tool.name === 'powerquery_schema_discover');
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

test('preview size changes the summary, reports LOG clock bounds, and preserves exact file bytes', async t => {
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
    assert.equal(result.observedStart, '1798761600000000000');
    assert.equal(result.observedEnd, '1798761600000000059');
    assert.equal(result.undatedRows, 0);
    assert.equal(result.logRowFormat, undefined);
    assert.equal(readFileSync(outputFile, 'utf8'), raw);
  }));
});

test('LOG file receipt counts undated rows accurately alongside exact nanosecond bounds', async t => {
  const dir = outputDirectory(t);
  const rows = [
    match(10),
    { values: { note: 'missing clock' } },
    match(2),
  ];
  mockLog(t, rows);
  const result = await run({ outputFile: join(dir, 'mixed.jsonl'), previewRows: 0, logRowFormat: 'event' });
  assert.equal(result.rowsWritten, 3);
  assert.equal(result.observedStart, '1798761600000000002');
  assert.equal(result.observedEnd, '1798761600000000010');
  assert.equal(result.undatedRows, 1);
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
  const csvLines = readFileSync(csv.outputFile, 'utf8').trimEnd().split('\n');
  assert.equal(csvLines[0], 'timestamp,severity,values');
  assert.equal(csvLines.length, 3);
  const firstRowMatch = csvLines[1].match(/^([^,]+),([^,]+),"(.*)"$/);
  assert.ok(firstRowMatch, `unexpected CSV row: ${csvLines[1]}`);
  assert.equal(firstRowMatch[1], '1798761600000000000');
  assert.equal(firstRowMatch[2], '3');
  assert.deepEqual(JSON.parse(firstRowMatch[3].replace(/""/g, '"')), {
    serverHost: 'synthetic-host', source: 'event', seq: 0,
  });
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
  assert.equal(inline.logRowFormat, 'event');
  assert.equal(file.rowsWritten, 4);
  assert.deepEqual(file.preview, []);
  assert.equal(file.anySliceTruncated, true);
  assert.ok(file.sliceSummary.every(slice => slice.truncatedByServerCap));
  assert.deepEqual(JSON.parse(readFileSync(file.outputFile, 'utf8')).rows, [...rows, ...rows].map(event));
});

test('historical startTime/endTime reach powerquery_enumerate_sources and powerquery_schema_discover', async t => {
  assert.deepEqual(
    schemaWindow('2026-10-01T00:00:00Z', '2026-10-02T00:00:00Z'),
    { startTime: '2026-10-01T00:00:00Z', endTime: '2026-10-02T00:00:00Z' },
  );
  assert.deepEqual(
    schemaWindow('24h', '2026-10-02T00:00:00Z'),
    { hours: 24, endTime: '2026-10-02T00:00:00Z' },
  );

  const bodies = [];
  t.mock.method(globalThis, 'fetch', async (url, { method, body }) => {
    if (method === 'POST') {
      const parsed = JSON.parse(body);
      bodies.push({ path: new URL(url).pathname, body: parsed });
      if (url.includes('/api/query')) return Response.json({ matches: [] });
      if (parsed.queryType === 'LOG') {
        return Response.json({
          id: 'q-log', stepsCompleted: 1, stepsTotal: 1,
          data: { matches: [{ timestamp: '1798761600000000000', values: { 'dataSource.name': 'Okta', 'user.name': 'alice' } }] },
        });
      }
      return Response.json({
        id: 'q-pq', stepsCompleted: 1, stepsTotal: 1,
        data: { columns: ['UniqueDataSourceNames'], values: [[['Okta']]] },
      });
    }
    return new Response(null, { status: 204 });
  });

  await enumSources.handler({ startTime: '2026-10-01T00:00:00Z', endTime: '2026-10-02T00:00:00Z' });
  const disc = JSON.parse(await schemaDiscover.handler({
    dataSourceName: 'Okta', startTime: '2026-10-01T00:00:00Z', endTime: '2026-10-02T00:00:00Z',
  }));
  assert.equal(disc.via, 'lrq-log');
  assert.ok(disc.confirmedFields.includes('user.name'));
  const enumPost = bodies.find(b => b.path.endsWith('/queries') && b.body.queryType === 'PQ');
  const v1Post = bodies.find(b => b.path.endsWith('/api/query'));
  const logPost = bodies.find(b => b.path.endsWith('/queries') && b.body.queryType === 'LOG');
  assert.equal(enumPost.body.startTime, '2026-10-01T00:00:00Z');
  assert.equal(enumPost.body.endTime, '2026-10-02T00:00:00Z');
  assert.equal(v1Post.body.startTime, '2026-10-01T00:00:00Z');
  assert.equal(v1Post.body.endTime, '2026-10-02T00:00:00Z');
  assert.equal(logPost.body.startTime, '2026-10-01T00:00:00Z');
  assert.equal(logPost.body.endTime, '2026-10-02T00:00:00Z');
});

test('powerquery_schema_discover sends one absolute window to V1 and the LRQ fallback for a relative startTime with an endTime', async t => {
  const bodies = [];
  t.mock.method(globalThis, 'fetch', async (url, { method, body }) => {
    if (method === 'POST') {
      const parsed = JSON.parse(body);
      bodies.push({ path: new URL(url).pathname, body: parsed });
      if (url.includes('/api/query')) return Response.json({ matches: [] });
      return Response.json({
        id: 'q-log', stepsCompleted: 1, stepsTotal: 1,
        data: { matches: [{ timestamp: '1798761600000000000', values: { 'dataSource.name': 'Okta', 'user.name': 'alice' } }] },
      });
    }
    return new Response(null, { status: 204 });
  });

  await schemaDiscover.handler({ dataSourceName: 'Okta', startTime: '24h', endTime: '2026-10-02T00:00:00Z' });
  const v1Post = bodies.find(b => b.path.endsWith('/api/query'));
  const logPost = bodies.find(b => b.path.endsWith('/queries') && b.body.queryType === 'LOG');
  assert.equal(v1Post.body.startTime, '2026-10-01T00:00:00Z');
  assert.equal(v1Post.body.endTime, '2026-10-02T00:00:00Z');
  assert.equal(logPost.body.startTime, '2026-10-01T00:00:00Z');
  assert.equal(logPost.body.endTime, '2026-10-02T00:00:00Z');
});

test('powerquery_schema_discover refuses an endTime that is not a date before sending anything', async t => {
  const requests = t.mock.method(globalThis, 'fetch', () => assert.fail('unexpected request'));
  await assert.rejects(
    schemaDiscover.handler({ dataSourceName: 'Okta', endTime: 'yesterday' }),
    /endTime "yesterday" is not a valid ISO-8601 date/,
  );
  assert.equal(requests.mock.callCount(), 0);
});
