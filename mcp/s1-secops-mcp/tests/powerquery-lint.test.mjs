import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SKILLS_DIR } from './skills-dir.mjs';
import { ALL_TOOLS } from '../lib/server-core.js';
import { lintPowerQuery, lintRefusal } from '../lib/pq-lint.js';

process.env.S1_CONSOLE_URL = 'https://lrq.example.invalid';
process.env.S1_CONSOLE_API_TOKEN = 'synthetic-token';
delete process.env.S1_SCOPE;
delete process.env.SDL_S1_SCOPE;

const ENGINE = join(SKILLS_DIR, 'powerquery', 'scripts', 'pq_lint.py');
const SYNC = fileURLToPath(new URL('../scripts/sync_pq_lint_rules.py', import.meta.url));
const python = (() => {
  const r = spawnSync('python3', ['--version'], { encoding: 'utf8' });
  return r.status === 0 && existsSync(ENGINE) ? 'python3' : null;
})();

// Synthetic queries. Each names the rule it is meant to trigger (null = clean), so a
// change in either engine shows up here as well as in the parity test.
const CASES = [
  ["dataSource.name='x' | group n=count() by y | sort n desc", 'E_SORT_DIRECTION'],
  ["dataSource.name='x' | head 5", 'E_HEAD'],
  ['* | group n=count()', 'E_BARE_STAR'],
  ["dataSource.name='x' src.process.cmdline matches '\\s-enc' | limit 5", 'E_REGEX_BACKSLASH'],
  ["dataSource.name='x' src.process.cmdline matches 'cmd\\.exe' | limit 5", 'W_REGEX_BACKSLASH'],
  ["dataSource.name='x' src.process.cmdline matches '\\\\s-enc' | limit 5", null],
  ["dataSource.name='x' src.process.cmdline matches r'\\s-enc' | limit 5", null],
  ["dataSource.name='x' src.process.name not in ('a', 'b') | limit 5", 'E_NOT_IN'],
  ["dataSource.name='x' !(src.process.name in ('a', 'b')) | limit 5", null],
  ["dataSource.name='x' | filter owner == null | limit 5", 'E_NULL_EQ'],
  ["dataSource.name='x' | group missing=count(owner == null) by y", null],
  ["dataSource.name='x' !src.process.name | limit 5", 'E_BARE_NEGATION'],
  ["dataSource.name='x' | group n=count() by y | transpose y | limit 5", 'E_TRANSPOSE_POSITION'],
  ["dataSource.name='x' | group n=count() by y | transpose y // trailing comment", null],
  ["dataSource.name='x' | let a=1 | let a=2 | limit 1", 'E_LET_DUPLICATE'],
  ["dataSource.name='x' | group mx=max(n), mn=min(n) | let d=mx-mn", 'E_HYPHEN_ARITH'],
  ["dataSource.name='x' | columns detail-type", null],
  ["dataSource.name='x' | group n=round(m)", 'E_UNKNOWN_FUNCTION'],
  ["dataSource.name='x' src.process.name =:anycase 'cmd.exe' | limit 5", 'E_ANYCASE_EQ'],
  ["dataSource.name='x' tgt.file.path contains 'C:\\Users\\' | limit 5", 'E_BACKSLASH_QUOTE'],
  ["dataSource.name='x' | columns a[0].b", 'E_INDEXED_ARRAY'],
  ["dataSource.name='x' | let v = src.process.name['k']", 'E_BRACKET_KEY'],
  ["dataSource.name='x' | group n=count() by y | union (a=1 | group n=count() by y)", 'E_UNION_POSITION'],
  ["| union (dataSource.name='a'), (dataSource.name='b') | group n=count() by event.type", 'W_UNION_BRANCH_GROUP'],
  ["| union (dataSource.name='a' | columns event.type), (dataSource.name='b' | columns event.type) | group n=count() by event.type", null],
  ["event.type='Process Creation' event.type='File Creation'", 'E_CONTRADICTION'],
  ["dataSource.name='x' | group n=first(y) by z", 'E_FIRST_LAST_NO_SORT'],
  ["dataSource.name='x' | columns *", 'E_COLUMNS_STAR'],
  ["dataSource.name='x' f != * | limit 5", 'E_NOT_STAR'],
  ["dataSource.name='x' | group n=count(f = *)", 'E_COUNT_PRESENCE'],
  ["dataSource.name='x' | filter `src.process.name` = 'a'", 'E_BACKTICK'],
  // rules the 4,088-query library never triggers
  ["src.process.name ContainsCIS 'x'", 'E_QUERYLANG_1_OPERATOR'],
  ["src.process.name In ('a', 'b')", 'W_QUERYLANG_1_OPERATOR'],
  ["dataSource.name='x' | columns 'finding_info.attacks[0].technique.uid'", 'E_INDEXED_ARRAY_QUOTED'],
  ["| let top = (dataSource.name='x' | group n=count() by y) | limit 1", 'E_NAMED_SUBQUERY'],
  ["dataSource.name='alert' severity='High' | limit 5", 'W_SEVERITY_FIELD'],
  // quoted numbers where SDL does not convert them (warnings), and where it does (clean)
  ["dataSource.name='x' | group n=count(src.process.pid = '8652')", 'W_AGG_QUOTED_NUMBER'],
  ["dataSource.name='x' | group n=count() by p = src.process.pid | filter p != '8652'", 'W_POST_GROUP_QUOTED_NUMBER'],
  ["dataSource.name='x' | let a = 1, x = len(src.process.name) | filter x > '0'", 'W_LET_QUOTED_NUMBER'],
  ["dataSource.name='x' | group n=count(src.process.pid in ('8652'))", null],
  ["dataSource.name='x' src.process.pid = '8652' | group n=count()", null],
  // numeric keys compare as Python's str(float(x)) does
  ['n=1 n=1.0', null],
  ["n=10000000000000000 n='1e+16'", null],
  ['n=-0 n=0', 'E_CONTRADICTION'],
  ['n=0.00001 n=0.0001', 'E_CONTRADICTION'],
  // non-ASCII and astral characters keep string and stage positions aligned
  ["dataSource.name='café' | filter tgt.file.path contains 'naïve' | sort n desc", 'E_SORT_DIRECTION'],
  ["dataSource.name='x' msg contains '🚀' | group n=count() by y | head 3", 'E_HEAD'],
  ["dataSource.name='🚀' | columns a, b", null],
  // valid queries stay clean
  ["dataSource.name='x' cmd contains 'list[1]' | limit 5", null],
  ["dataSource.name='x' cmd in ('a[0]', 'b[1]') | limit 5", null],
  ["dataSource.name='x' | limit 100 | filter owner == null", null],
  ["dataSource.name='x' | group n=count() by owner | filter owner == null", null],
  // a quote inside a comment opens no string, so later stages are still checked
  ["dataSource.name='x' // don't\n| filter msg contains 'y' | head 5", 'E_HEAD'],
  ["dataSource.name='x' | group n=count() by \"a[0].b\"", 'E_INDEXED_ARRAY_QUOTED'],
  ["any(actor.email, 'Source User') contains \"x\" | limit 1", 'E_ANY_QUOTED_FIELD'],
  ["dataSource.name='x' | filter all(endpoint.name, \"Source User\") contains 'x'", 'E_ANY_QUOTED_FIELD'],
  ["any(actor.email, user.name) contains 'x' | limit 1", null],
  // an escaped quote is not a dropped backslash, and a quote inside a comment opens no literal
  ["dataSource.name='x' tgt.process.cmdline contains \"a\\\"b\" | limit 1", null],
  ["// Sage's files under C:\\Windows\\Temp\ndataSource.name='x' | group n=count()", null],
  ["dataSource.name='x' tag != 'logVolume' | group n=count() by dataSource.name | sort -n | limit 10", null],
  ['| group ct=count() by event.type', null],
];

test('escaped quotes and comments are not single backslashes', () => {
  for (const q of [
    "dataSource.name='x' tgt.process.cmdline contains \"a\\\"b\" | limit 1",
    "dataSource.name='x' tgt.process.cmdline contains 'a\\'b' | limit 1",
    "// Sage's files under C:\\Windows\\Temp\ndataSource.name='x' | group n=count()",
  ]) assert.ok(!lintPowerQuery(q).some(x => x.rule === 'W_LITERAL_BACKSLASH'), q);
  assert.ok(lintPowerQuery("dataSource.name='x' tgt.file.path contains 'C:\\Windows' | limit 1").some(x => x.rule === 'W_LITERAL_BACKSLASH'));
});

test('placeholders skip Windows variables and literal percent text', () => {
  const has = v => lintPowerQuery(`dataSource.name='x' tgt.file.path contains '${v}' | limit 1`).some(x => x.rule === 'I_PLACEHOLDER');
  for (const v of ['<APP_NAME>', '%HOSTNAME%', '%USERNAME%', '%AGENT_UUID%']) assert.ok(has(v), v);
  for (const v of ['%TEMP%', '%SystemRoot%', '%AppData%', '%USERDNSDOMAIN%', '%C0%', '%c0%', '%s%', '%dT%']) assert.ok(!has(v), v);
});

test('every synthetic case triggers its rule, and clean cases have no error', () => {
  for (const [q, rule] of CASES) {
    const rules = lintPowerQuery(q).map(x => x.rule);
    if (rule) assert.ok(rules.includes(rule), `${q}\n expected ${rule}, got ${rules.join(', ') || 'nothing'}`);
    else assert.equal(lintPowerQuery(q).filter(x => x.severity === 'error').length, 0, `${q}\n expected no error, got ${rules.join(', ')}`);
  }
});

test('findings are identical to pq_lint.py, field for field and in order', { skip: python ? false : 'python3 or powerquery/scripts/pq_lint.py not available' }, () => {
  const code = [
    'import importlib.util, json, sys',
    `spec = importlib.util.spec_from_file_location("pq_lint", ${JSON.stringify(ENGINE)})`,
    'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)',
    'print(json.dumps([m.lint(q) for q in json.load(sys.stdin)]))',
  ].join('\n');
  const queries = CASES.map(([q]) => q);
  const r = spawnSync(python, ['-c', code], { input: JSON.stringify(queries), encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  const expected = JSON.parse(r.stdout);
  queries.forEach((q, i) => assert.deepEqual(lintPowerQuery(q), expected[i], q));
});

test('pq-lint-rules.json matches the Python engine', { skip: python && existsSync(SYNC) ? false : 'python3 or scripts/sync_pq_lint_rules.py not available' }, () => {
  const r = spawnSync(python, [SYNC, '--check'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr || r.stdout);
});

test('lintRefusal lists each error with its fix and ignores warnings', () => {
  assert.equal(lintRefusal(lintPowerQuery("dataSource.name='alert' severity='High' | limit 5")), null);
  const msg = lintRefusal(lintPowerQuery("dataSource.name='x' | head 5"));
  assert.match(msg, /E_HEAD: \| head is not a command.*Fix: Use \| limit N\./);
  assert.match(msg, /skipLint: true/);
});

const powerquery = ALL_TOOLS.find(tool => tool.name === 'powerquery_run');
const window = { startTime: '2026-11-01T00:00:00Z', endTime: '2026-11-02T00:00:00Z' };

function mockLrq(t) {
  const requests = [];
  t.mock.method(globalThis, 'fetch', async (url, { method, body }) => {
    requests.push({ method, body: body ? JSON.parse(body) : undefined });
    if (method === 'POST') return Response.json({ id: 'q1', stepsCompleted: 1, stepsTotal: 1, data: { columns: ['n'], values: [[7]] } });
    if (method === 'GET') return Response.json({ stepsCompleted: 1, stepsTotal: 1, data: { columns: ['n'], values: [[7]] } });
    return new Response(null, { status: 204 });
  });
  return requests;
}

test('powerquery_run refuses a query with a lint error and sends nothing', async t => {
  const requests = mockLrq(t);
  await assert.rejects(
    powerquery.handler({ query: "dataSource.name='x' | group n=count() by y | sort n desc", ...window }),
    /PowerQuery lint found 1 problem.*E_SORT_DIRECTION/s,
  );
  assert.equal(requests.length, 0);
});

test('skipLint sends the query unchanged and still reports the findings', async t => {
  const requests = mockLrq(t);
  const q = "dataSource.name='x' | group n=count() by y | sort n desc";
  const out = JSON.parse(await powerquery.handler({ query: q, ...window, skipLint: true, includeMetering: true }));
  assert.equal(requests.filter(r => r.method === 'POST').length, 1);
  assert.equal(requests.find(r => r.method === 'POST').body.pq.query, q);
  assert.equal(out.lint.skipped, true);
  assert.deepEqual(out.lint.findings.map(x => x.rule), ['E_SORT_DIRECTION']);
});

test('warnings run the query and come back in lint.findings', async t => {
  const requests = mockLrq(t);
  const out = JSON.parse(await powerquery.handler({ query: "dataSource.name='alert' severity='High' | group n=count()", ...window }));
  assert.equal(requests.filter(r => r.method === 'POST').length, 1);
  assert.equal(out.lint.skipped, false);
  assert.deepEqual(out.lint.findings.map(x => x.rule), ['W_SEVERITY_FIELD']);
});

test('a clean query has no lint key, and LOG queries are not linted', async t => {
  const requests = mockLrq(t);
  const clean = JSON.parse(await powerquery.handler({ query: "dataSource.name='x' | group n=count()", ...window }));
  assert.equal('lint' in clean, false);
  // f != * is an E_NOT_STAR error in PQ; as a LOG filter it is sent, because no rule was measured on LOG.
  await powerquery.handler({ query: "dataSource.name='x' f != *", queryType: 'LOG', ...window }).catch(e => assert.doesNotMatch(e.message, /PowerQuery lint/));
  const posts = requests.filter(r => r.method === 'POST');
  assert.equal(posts.length, 2);
  assert.equal(posts[1].body.queryType, 'LOG');
});
