/**
 * Regression tests for 1.7.1.
 *
 *   1. sdl_datatable_get_content reads a CSV config file (an id ending in .csv, returned as CSV
 *      text) into the same {columnNames, rows} shape as a JSON table, inline and to outputFile,
 *      and names the format.
 *   2. Content that is not a table is refused with a clear error: unreadable CSV, HTML or JSON
 *      text on a .csv id, any text on another id, and a document whose rows are not a list.
 *   3. parseCsv ends a row at CRLF, LF or a lone CR, and keeps line breaks inside quotes.
 *   4. Every test file named in the package.json test script exists: node --test skips a
 *      missing file without failing, so a renamed entry would silently drop its tests.
 *
 * HTTP is mocked; no network.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

process.env.S1_CONSOLE_URL = 'https://mgmt.example.invalid';
process.env.S1_CONSOLE_API_TOKEN = 'tok-xxxxxxxxxxxxxxxx';
delete process.env.S1_SCOPE;

const { ALL_TOOLS } = await import('../lib/server-core.js');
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
const octet = text => new Response(text, { status: 200, headers: { 'Content-Type': 'application/octet-stream;charset=UTF-8' } });

test('sdl_datatable_get_content reads a CSV-backed table into columnNames and rows', async () => {
  const m = mock(() => octet('host,role\r\nh1,admin\r\n"h,2","line\nbreak"\r\n'));
  try {
    const r = JSON.parse(await tool('sdl_datatable_get_content').handler({ id: 'hosts.csv' }));
    assert.equal(r.format, 'csv');
    assert.deepEqual(r.columnNames, ['host', 'role']);
    assert.equal(r.rowCount, 2);
    assert.deepEqual(r.rows[1], ['h,2', 'line\nbreak']);
    assert.equal(m.calls[0].url.pathname, '/sdl/v2/api/datatables/hosts.csv/content');
  } finally { m.restore(); }
});

test('sdl_datatable_get_content still reads a JSON table and reports format json', async () => {
  const m = mock(() => octet(JSON.stringify({ columnNames: ['a'], rows: [['1'], ['2']] })));
  try {
    const r = JSON.parse(await tool('sdl_datatable_get_content').handler({ id: 't1' }));
    assert.equal(r.format, 'json');
    assert.equal(r.rowCount, 2);
  } finally { m.restore(); }
});

test('sdl_datatable_get_content writes a CSV-backed table to outputFile', async () => {
  const m = mock(() => octet('k,v\na,"x,y"\n'));
  const dir = mkdtempSync(join(tmpdir(), 'dt171-'));
  const saved = process.env.S1_OUTPUT_DIRS;
  process.env.S1_OUTPUT_DIRS = dir;
  try {
    const csvOut = join(dir, 'out.csv');
    const w = JSON.parse(await tool('sdl_datatable_get_content').handler({ id: 'kv.csv', outputFile: csvOut }));
    assert.equal(w.format, 'csv');
    assert.equal(w.rowCount, 1);
    assert.equal(readFileSync(csvOut, 'utf-8'), 'k,v\na,"x,y"\n');
    const jsonOut = join(dir, 'out.json');
    await tool('sdl_datatable_get_content').handler({ id: 'kv.csv', outputFile: jsonOut });
    assert.deepEqual(JSON.parse(readFileSync(jsonOut, 'utf-8')), { columnNames: ['k', 'v'], rows: [['a', 'x,y']] });
  } finally {
    m.restore();
    if (saved === undefined) delete process.env.S1_OUTPUT_DIRS; else process.env.S1_OUTPUT_DIRS = saved;
    rmSync(dir, { recursive: true, force: true });
  }
});

test('sdl_datatable_get_content refuses content that is not a table', async () => {
  const cases = [
    ['bad.csv', 'a\n"unterminated', /not readable CSV/],
    ['bad.csv', '<html>502 Bad Gateway</html>', /looks like HTML/],
    ['bad.csv', '\uFEFF{"columnNames":["a"],"rows":[["1"]]', /looks like JSON/],
    ['bad.csv', '  [1,2', /looks like JSON/],
    ['plain', 'x,y\n1,2', /only a \.csv table returns CSV/],
    ['plain', JSON.stringify('x,y\n1,2'), /only a \.csv table returns CSV/],
    ['plain', JSON.stringify({ columnNames: ['a'], rows: { 0: ['1'] } }), /rows that are not a list/],
    ['plain', JSON.stringify({ rows: [['1']] }), /not the expected/],
  ];
  for (const [id, body, want] of cases) {
    const m = mock(() => octet(body));
    try {
      await assert.rejects(tool('sdl_datatable_get_content').handler({ id }), want, `${id}: ${JSON.stringify(body)}`);
    } finally { m.restore(); }
  }
});

test('sdl_datatable_get_content reads edge-case CSV: BOM, header only, a numeric header, a quoted header', async () => {
  const cases = [
    ['\uFEFFa,b\n1,2\n', ['a', 'b'], 1],
    ['a,b\n', ['a', 'b'], 0],
    ['2024', ['2024'], 0],
    ['"a,1",b\r\nx,y\r\n', ['a,1', 'b'], 1],
  ];
  for (const [body, cols, n] of cases) {
    const m = mock(() => octet(body));
    try {
      const r = JSON.parse(await tool('sdl_datatable_get_content').handler({ id: 'edge.csv' }));
      assert.equal(r.format, 'csv');
      assert.deepEqual(r.columnNames, cols, JSON.stringify(body));
      assert.equal(r.rowCount, n, JSON.stringify(body));
    } finally { m.restore(); }
  }
});

test('parseCsv ends rows at CRLF, LF or a lone CR and keeps breaks inside quotes', () => {
  const want = { columnNames: ['a', 'b'], rows: [['1', '2'], ['3', '4']] };
  assert.deepEqual(sdl.parseCsv('a,b\r1,2\r3,4'), want);
  assert.deepEqual(sdl.parseCsv('a,b\r\n1,2\r\n3,4\r\n'), want);
  assert.deepEqual(sdl.parseCsv('a,b\n1,2\r3,4\n'), want);
  assert.deepEqual(sdl.parseCsv('a,b\r"x\ry",2\r'), { columnNames: ['a', 'b'], rows: [['x\ry', '2']] });
  assert.deepEqual(sdl.parseCsv('a,b\r\r1,2\r'), { columnNames: ['a', 'b'], rows: [['1', '2']] });
});

test('every test file named in the package.json test script exists', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const script = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).scripts.test;
  const named = script.split(/\s+/).filter(w => /^tests\/[^*]+\.mjs$/.test(w));
  assert.ok(named.length > 20, `expected the explicit test list, found ${named.length}`);
  const missing = named.filter(f => !existsSync(join(root, f)));
  assert.deepEqual(missing, [], `package.json names test files that do not exist: ${missing.join(', ')}`);
});
