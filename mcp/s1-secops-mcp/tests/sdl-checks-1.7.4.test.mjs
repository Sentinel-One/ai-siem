/**
 * 1.7.4 SDL save checks and the two SDL check tools.
 *
 *   1. sdl_put_file to a /logParsers/ path runs the parser lint: an error is refused before any
 *      request, skipLint saves, warnings and a lintError are attached, other paths are not linted.
 *   2. Dashboard saves (sdl_create_dashboard, sdl_put_file by path or udoId) run the static
 *      dashboard check after the panel lint: an error is refused naming tab, panel, rule and fix,
 *      skipDashboardChecks saves, warnings are attached, and a fault the panel lint reported is
 *      not reported again.
 *   3. sdl_parser_lint: offline, read tool, callable in read-only mode.
 *   4. sdl_dashboard_validate: read tool; static only with replay false; replay through the LRQ
 *      runner (mocked) with statuses and verdicts; a savelookup panel is never run; udoId fetch
 *      through the SDL GraphQL (mocked); outputFile.
 *
 * HTTP is mocked; no network. Ids are neutral placeholders.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.S1_CONSOLE_URL ||= 'https://mgmt.example.invalid';
process.env.S1_CONSOLE_API_TOKEN ||= 'test-token-not-a-jwt';
delete process.env.S1_SCOPE;
delete process.env.SDL_S1_SCOPE;

const { ALL_TOOLS, dispatch } = await import('../lib/server-core.js');
const access = await import('../lib/access.js');
const tool = name => ALL_TOOLS.find(t => t.name === name);

const ACCOUNT = '1000000000000000001';
const SITE = '2000000000000000002';

function withFetch(impl) {
  const real = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, opts = {}) => {
    const call = { url: String(url), method: opts.method || 'GET', body: opts.body, headers: opts.headers || {} };
    calls.push(call);
    return impl(call, calls.length);
  };
  return { calls, restore: () => { globalThis.fetch = real; } };
}
const json = obj => new Response(JSON.stringify(obj), { status: 200, headers: { 'Content-Type': 'application/json' } });
const noFetch = () => withFetch(() => { throw new Error('no request expected'); });
const sdlOk = payload => withFetch(() => json({ data: payload }));

async function withEnv(vars, fn) {
  const saved = {};
  for (const [k, v] of Object.entries(vars)) { saved[k] = process.env[k]; if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  try { return await fn(); } finally {
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
}

// ─── Fixtures ────────────────────────────────────────────────────────────────

const ATTRS = '"dataSource.name": "X", "dataSource.vendor": "V", "dataSource.category": "security", "metadata.version": "1.0.0"';
const PARSER_R01 = `{ attributes: { ${ATTRS} }, formats: [{ format: "$_=identifier$=$_=quoteOrSpace$", repeat: true }] }`;
const PARSER_GOOD = `{ attributes: { ${ATTRS} }, formats: [{ format: ".*$_=identifier$=$_=quoteOrSpace$", repeat: true }] }`;
const PARSER_WARN = PARSER_GOOD.replace('"security"', '"network"');   // R15: a warning, not an error
const PARSER_LINT_ERROR = '{ attributes: { "dataSource.name": "X" }, formats: 5 }';

const at = (y, h = 10) => ({ layout: { x: 0, y, w: 30, h } });
const NUMBER_PQ = "dataSource.name='x' | group n=count() | limit 1";
const TABLE_PQ = "dataSource.name='x' | group n=count() by endpoint.name | limit 10";
const TRANSPOSE_PQ = "dataSource.name='x' | group n=count() by a | transpose a | limit 10";
const tabbed = graphs => ({ configType: 'TABBED', duration: '24h', tabs: [{ tabName: 'Main', graphs }] });

// ─── 1. Parser lint on sdl_put_file ──────────────────────────────────────────

test('sdl_put_file /logParsers/: a parser lint error is refused naming rule and line, nothing sent', async () => {
  const m = noFetch();
  try {
    for (const path of ['/logParsers/Synthetic', '/logparsers/Synthetic']) {
      await assert.rejects(tool('sdl_put_file').handler({ path, content: PARSER_R01 }),
        e => /^Parser not saved\. Parser lint found 1 error/.test(e.message) && /- R01 \(line 1\) formats\[0\]\.format:/.test(e.message)
          && /skipLint: true/.test(e.message) && /does not prove the parser parses/.test(e.message));
    }
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
});

test('sdl_put_file /logParsers/: skipLint saves and attaches the findings', async () => {
  const m = sdlOk({ addConfigFile: { path: '/logParsers/Synthetic', version: 1, udoId: null } });
  try {
    const r = JSON.parse(await tool('sdl_put_file').handler({ path: '/logParsers/Synthetic', content: PARSER_R01, skipLint: true }));
    assert.equal(m.calls.length, 1);
    assert.equal(r.version, 1);
    assert.equal(r.parserLint.skipLint, true);
    assert.ok(r.parserLint.findings.some(f => f.rule === 'R01' && f.severity === 'error'));
    assert.equal(r.lint, undefined);
    assert.equal(r.dashboardChecks, undefined);
  } finally { m.restore(); }
});

test('sdl_put_file /logParsers/: warnings and a lintError never refuse; both are attached', async () => {
  const m = sdlOk({ addConfigFile: { path: '/logParsers/Synthetic', version: 2, udoId: null } });
  try {
    const w = JSON.parse(await tool('sdl_put_file').handler({ path: '/logParsers/Synthetic', content: PARSER_WARN, expectedVersion: 1 }));
    assert.equal(w.parserLint.counts.error, 0);
    assert.ok(w.parserLint.findings.some(f => f.rule === 'R15' && f.severity === 'warning'));
    assert.match(w.parserLint.disclaimer, /validate the live stream|live stream/);
    const e = JSON.parse(await tool('sdl_put_file').handler({ path: '/logParsers/Synthetic', content: PARSER_LINT_ERROR, expectedVersion: 2 }));
    assert.match(e.parserLint.lintError, /^TypeError: 'int' object is not iterable$/);
    assert.deepEqual(e.parserLint.findings, []);
    const clean = JSON.parse(await tool('sdl_put_file').handler({ path: '/logParsers/Synthetic', content: PARSER_GOOD, expectedVersion: 3 }));
    assert.deepEqual(clean.parserLint.counts, { error: 0, warning: 0, info: 0 });
    assert.equal(m.calls.length, 3);
  } finally { m.restore(); }
});

test('sdl_put_file: a non-parser path is not parser-linted, and a path decides the kind even with a udoId', async () => {
  const m = sdlOk({ addConfigFile: { path: '/lookups/x.json', version: 1, udoId: null } });
  try {
    const r = JSON.parse(await tool('sdl_put_file').handler({ path: '/lookups/x.json', content: PARSER_R01 }));
    assert.equal(r.parserLint, undefined);
    assert.equal(r.lint, undefined);
    assert.equal(r.dashboardChecks, undefined);
    assert.equal(m.calls.length, 1);
  } finally { m.restore(); }
  const n = noFetch();
  try {
    await assert.rejects(tool('sdl_put_file').handler({ udoId: '55', path: '/logParsers/Synthetic', content: PARSER_R01, expectedVersion: 1 }),
      /Parser not saved\. Parser lint found 1 error/);
    assert.equal(n.calls.length, 0);
  } finally { n.restore(); }
});

test('putFileKind: the path decides when given, else the content; mixed or unknown content is unclassified', async () => {
  const { putFileKind, configKindFromContent } = await import('../tools/sdl-api.js');
  assert.deepEqual(putFileKind({ path: '/dashboards/X', udoId: '1', content: PARSER_GOOD }), { kind: 'dashboard', from: 'path' });
  assert.deepEqual(putFileKind({ path: '/logParsers/X', udoId: '1', content: '{"graphs":[]}' }), { kind: 'parser', from: 'path' });
  assert.deepEqual(putFileKind({ path: '/lookups/x.json', content: '{"graphs":[]}' }), { kind: null, from: 'path' });
  assert.deepEqual(putFileKind({ udoId: '1', content: '{"graphs":[]}' }), { kind: 'dashboard', from: 'content' });
  assert.deepEqual(putFileKind({ udoId: '1', content: PARSER_GOOD }), { kind: 'parser', from: 'content' });
  assert.equal(configKindFromContent(JSON.stringify(tabbed([]))), 'dashboard');
  assert.equal(configKindFromContent('{ aliasTo: "json" }'), 'parser');
  assert.equal(configKindFromContent('{ formats: [ broken'), 'parser');
  for (const c of ['not json <<<', '{"a":1}', 'host,owner\nweb01,ops', '{"graphs":[],"patterns":{}}', '', undefined]) {
    assert.equal(configKindFromContent(c), null, String(c));
  }
});

test('sdl_put_file by udoId only: a parser is linted and refused before any request; skipLint saves', async () => {
  const m = noFetch();
  try {
    await assert.rejects(tool('sdl_put_file').handler({ udoId: '55', content: PARSER_R01, expectedVersion: 1 }),
      e => /^Parser not saved\. Parser lint found 1 error/.test(e.message) && /- R01 \(line 1\)/.test(e.message));
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
  const ok = sdlOk({ addConfigFile: { path: '/logParsers/Synthetic', version: 2, udoId: '55' } });
  try {
    const r = JSON.parse(await tool('sdl_put_file').handler({ udoId: '55', content: PARSER_R01, expectedVersion: 1, skipLint: true }));
    assert.equal(ok.calls.length, 1);
    assert.equal(r.parserLint.skipLint, true);
    assert.ok(r.parserLint.findings.some(f => f.rule === 'R01'));
    assert.equal(r.dashboardChecks, undefined);
    assert.equal(r.lint, undefined);
  } finally { ok.restore(); }
});

test('sdl_put_file by udoId only: a dashboard still gets the dashboard checks and their warnings', async () => {
  const content = JSON.stringify({ graphs: [{ title: 'Count', graphStyle: 'number', query: NUMBER_PQ }] });
  const m = sdlOk({ addConfigFile: { path: '/dashboards/Synthetic', version: 2, udoId: '123456' } });
  try {
    const r = JSON.parse(await tool('sdl_put_file').handler({ udoId: '123456', content, expectedVersion: 1 }));
    assert.equal(m.calls.length, 1);
    assert.ok(r.dashboardChecks.findings.some(f => f.rule === 'L01'), JSON.stringify(r.dashboardChecks));
    assert.equal(r.parserLint, undefined);
  } finally { m.restore(); }
});

test('sdl_put_file by udoId only: an unknown config gets no check, and the response says so', async () => {
  const m = sdlOk({ addConfigFile: { path: '/lookups/x.json', version: 2, udoId: '77' } });
  try {
    for (const content of ['{"a":1}', 'host,owner\nweb01,ops', 'not json <<<']) {
      const r = JSON.parse(await tool('sdl_put_file').handler({ udoId: '77', content, expectedVersion: 1 }));
      assert.equal(r.dashboardChecks, undefined);
      assert.equal(r.parserLint, undefined);
      assert.equal(r.lint.checked, false);
      assert.match(r.lint.note, /^Not checked: /);
    }
    assert.equal(m.calls.length, 3);
  } finally { m.restore(); }
});

// ─── 2. Dashboard checks on save ─────────────────────────────────────────────

test('sdl_create_dashboard: a panel that cannot render is refused naming tab, panel, rule and fix', async () => {
  const m = noFetch();
  try {
    const config = tabbed([{ title: 'Trend', graphStyle: 'area', query: NUMBER_PQ, ...at(0) }]);
    await assert.rejects(tool('sdl_create_dashboard').handler({ name: 'Synthetic', config }),
      e => /^Dashboard not saved\. The dashboard check found problems in 1 of 1 panels/.test(e.message)
        && /tab "Main", panel 0 "Trend":\n- Q01: /.test(e.message) && /Switch to graphStyle/.test(e.message)
        && /skipDashboardChecks: true/.test(e.message) && !/PowerQuery lint/.test(e.message));
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
});

test('sdl_create_dashboard: skipDashboardChecks saves and reports the refusing finding as an error', async () => {
  const config = tabbed([{ title: 'Trend', graphStyle: 'area', query: NUMBER_PQ, ...at(0) }]);
  const m = sdlOk({ createDashboardV2: { id: '42', name: 'Synthetic' } });
  try {
    const r = JSON.parse(await tool('sdl_create_dashboard').handler({ name: 'Synthetic', config, skipDashboardChecks: true }));
    assert.equal(m.calls.length, 1);
    assert.equal(r.status, 'created');
    assert.equal(r.dashboardChecks.skipDashboardChecks, true);
    assert.deepEqual(r.dashboardChecks.findings.map(f => [f.rule, f.severity]), [['Q01', 'error']]);
    assert.equal(r.lint, undefined);
  } finally { m.restore(); }
});

test('dashboard save: no layout and a number panel without | limit 1 save, with warnings attached', async () => {
  const m = sdlOk({ createDashboardV2: { id: '46', name: 'Synthetic' } });
  try {
    const config = { graphs: [{ title: 'Count', graphStyle: 'number', query: "dataSource.name='x' | group n=count()" }] };
    const r = JSON.parse(await tool('sdl_create_dashboard').handler({ name: 'Synthetic', config }));
    assert.equal(m.calls.length, 1);
    assert.equal(r.status, 'created');
    assert.deepEqual(r.dashboardChecks.findings.map(f => [f.rule, f.severity, f.ruleSeverity]).sort(), [['L01', 'warning', 'error'], ['N01', 'warning', 'error']]);
    assert.deepEqual(r.dashboardChecks.counts, { error: 0, warning: 2 });
    assert.equal(r.dashboardChecks.findings.find(f => f.rule === 'L01').panel, "(single-tab) :: panel#0 'Count'");
  } finally { m.restore(); }
});

test('dashboard save at a site: a panel with no site.id term is a warning, not a refusal; account scope has no S01', async () => {
  const config = tabbed([{ title: 'Count', graphStyle: 'number', query: NUMBER_PQ, ...at(0) }]);
  let m = sdlOk({ createDashboardV2: { id: '47', name: 'Synthetic' } });
  try {
    const r = JSON.parse(await tool('sdl_create_dashboard').handler({ name: 'Synthetic', config, scope: `${ACCOUNT}:${SITE}` }));
    assert.equal(r.dashboardChecks.siteId, SITE);
    assert.deepEqual(r.dashboardChecks.findings.map(f => [f.rule, f.severity]), [['S01', 'warning']]);
    assert.ok(r.dashboardChecks.findings[0].message.includes(`site.id='${SITE}'`));
  } finally { m.restore(); }
  m = sdlOk({ createDashboardV2: { id: '48', name: 'Synthetic' } });
  try {
    const r = JSON.parse(await tool('sdl_create_dashboard').handler({ name: 'Synthetic', config, scope: ACCOUNT }));
    assert.equal(r.dashboardChecks, undefined);
  } finally { m.restore(); }
});

test('DASHBOARD_SAVE_POLICY names every static rule exactly once', async () => {
  const dv = await import('../lib/dashboard-validate.js');
  const { refuse, warn } = dv.DASHBOARD_SAVE_POLICY;
  const all = ['L01', 'Q01', 'M01', 'P01', 'P02', 'P03', 'P04', 'P05', 'P06', 'P07', 'P08', 'N01', 'N02', 'S01', 'S02', 'T01', 'B01'];
  assert.deepEqual([...refuse, ...warn].sort(), [...all].sort());
  assert.ok(Object.isFrozen(refuse) && Object.isFrozen(warn));
  assert.equal(dv.refusesSave({ rule: 'Q01', severity: 'error' }), true);
  assert.equal(dv.refusesSave({ rule: 'L01', severity: 'error' }), false);
  assert.equal(dv.refusesSave({ rule: 'T01', severity: 'warning' }), false);
});

test('dashboard save: warnings are attached and do not refuse', async () => {
  const m = sdlOk({ createDashboardV2: { id: '44', name: 'Synthetic' } });
  try {
    const config = tabbed([{ title: 'Hosts', graphStyle: 'table', query: TABLE_PQ, ...at(0, 5) }]);
    const r = JSON.parse(await tool('sdl_create_dashboard').handler({ name: 'Synthetic', config }));
    assert.deepEqual(r.dashboardChecks.counts, { error: 0, warning: 1 });
    assert.equal(r.dashboardChecks.findings[0].rule, 'T01');
    assert.equal(r.dashboardChecks.findings[0].severity, 'warning');
  } finally { m.restore(); }
});

test('dashboard save: a fault the panel lint reports is not reported again by the dashboard check', async () => {
  const config = tabbed([{ title: 'Pivot', graphStyle: 'table', query: TRANSPOSE_PQ, ...at(0) }]);
  const m = noFetch();
  try {
    await assert.rejects(tool('sdl_create_dashboard').handler({ name: 'Synthetic', config }),
      e => /PowerQuery lint/.test(e.message) && /E_TRANSPOSE_POSITION/.test(e.message) && !/P01/.test(e.message) && !/dashboard check/.test(e.message));
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
  const ok = sdlOk({ createDashboardV2: { id: '45', name: 'Synthetic' } });
  try {
    const r = JSON.parse(await tool('sdl_create_dashboard').handler({ name: 'Synthetic', config, skipLint: true }));
    assert.ok(r.lint.panels[0].findings.some(f => f.rule === 'E_TRANSPOSE_POSITION'));
    assert.equal(r.dashboardChecks.dedupedAgainstLint, 1);
    assert.deepEqual(r.dashboardChecks.findings, []);
  } finally { ok.restore(); }
});

test('dashboard save: a panel lint error and a dashboard check error come back as one refusal', async () => {
  const config = tabbed([
    { title: 'Pivot', graphStyle: 'table', query: TRANSPOSE_PQ, ...at(0) },
    { title: 'Trend', graphStyle: 'area', query: NUMBER_PQ, ...at(10) },
  ]);
  const m = noFetch();
  try {
    await assert.rejects(tool('sdl_create_dashboard').handler({ name: 'Synthetic', config }),
      e => /^Dashboard not saved\. PowerQuery lint/.test(e.message)
        && /\n\nThe dashboard check also found problems in 1 of 2 panels/.test(e.message)
        && /tab "Main", panel 1 "Trend":\n- Q01: /.test(e.message) && /skipLint/.test(e.message) && /skipDashboardChecks/.test(e.message));
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
});

test('sdl_put_file: dashboard writes by udoId and by path get the dashboard check; skipDashboardChecks saves', async () => {
  const content = JSON.stringify({ graphs: [{ title: 'About', graphStyle: 'markdown', content: 'text', ...at(0) }] });
  const m = noFetch();
  try {
    await assert.rejects(tool('sdl_put_file').handler({ udoId: '123456', content, expectedVersion: 3 }),
      /Dashboard not saved\. The dashboard check found problems in 1 of 1 panels[\s\S]*panel 0 "About":\n- M01: /);
    await assert.rejects(tool('sdl_put_file').handler({ path: '/dashboards/Synthetic', content }), /- M01: /);
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
  const ok = sdlOk({ addConfigFile: { path: '/dashboards/Synthetic', version: 4, udoId: '123456' } });
  try {
    const r = JSON.parse(await tool('sdl_put_file').handler({ udoId: '123456', content, expectedVersion: 3, skipDashboardChecks: true }));
    assert.equal(ok.calls.length, 1);
    assert.equal(r.version, 4);
    assert.equal(r.dashboardChecks.skipDashboardChecks, true);
    assert.deepEqual(r.dashboardChecks.findings.map(f => f.rule), ['M01']);
  } finally { ok.restore(); }
});

// ─── 3 and 4. The read tools ─────────────────────────────────────────────────

test('sdl_parser_lint and sdl_dashboard_validate are read tools, listed and callable in read-only mode', () => withEnv({ S1_READ_ONLY: 'true' }, async () => {
  for (const name of ['sdl_parser_lint', 'sdl_dashboard_validate']) {
    assert.equal(access.accessOf(name), 'read');
    const listed = (await dispatch('tools/list', {}, 1)).result.tools.find(t => t.name === name);
    assert.ok(listed, `${name} is not listed`);
    assert.equal(listed.annotations.readOnlyHint, true);
    assert.equal(listed.annotations.destructiveHint, false);
    assert.ok(!/^\[Disabled/.test(listed.description));
  }
  const m = noFetch();
  try {
    const r = await dispatch('tools/call', { name: 'sdl_parser_lint', arguments: { content: PARSER_R01 } }, 2);
    assert.notEqual(r.result.isError, true, r.result.content?.[0]?.text);
    const v = await dispatch('tools/call', { name: 'sdl_dashboard_validate', arguments: { config: tabbed([{ title: 'Count', graphStyle: 'number', query: NUMBER_PQ, ...at(0) }]), replay: false } }, 3);
    assert.notEqual(v.result.isError, true, v.result.content?.[0]?.text);
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
}));

test('sdl_parser_lint: findings, wouldRefuseSave, authoring mode, only, and no request', async () => {
  const m = noFetch();
  try {
    const bad = JSON.parse(await tool('sdl_parser_lint').handler({ content: PARSER_R01 }));
    assert.equal(bad.wouldRefuseSave, true);
    assert.equal(bad.parsed, true);
    assert.equal(bad.findings[0].rule, 'R01');
    assert.equal(bad.findings[0].line, 1);
    assert.equal(bad.mode, 'inherited');
    const warn = JSON.parse(await tool('sdl_parser_lint').handler({ content: PARSER_WARN }));
    assert.equal(warn.wouldRefuseSave, false);
    const authored = JSON.parse(await tool('sdl_parser_lint').handler({ content: PARSER_WARN, new: true }));
    assert.equal(authored.wouldRefuseSave, true);
    assert.ok(authored.findings.some(f => f.rule === 'R15' && f.severity === 'error'));
    const only = JSON.parse(await tool('sdl_parser_lint').handler({ content: PARSER_R01, only: ['R02'] }));
    assert.deepEqual(only.findings, []);
    const unparsed = JSON.parse(await tool('sdl_parser_lint').handler({ content: '{ formats: [ ' }));
    assert.equal(unparsed.parsed, false);
    assert.equal(unparsed.findings[0].rule, 'R00');
    const le = JSON.parse(await tool('sdl_parser_lint').handler({ content: PARSER_LINT_ERROR }));
    assert.equal(le.wouldRefuseSave, false);
    assert.match(le.lintError, /^TypeError/);
    await assert.rejects(tool('sdl_parser_lint').handler({ content: PARSER_R01, only: ['R99'] }), /Unknown rule id/);
    await assert.rejects(tool('sdl_parser_lint').handler({ content: '  ' }), /non-empty string/);
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
});

test('sdl_dashboard_validate replay false: static checks and the panel lint, no request', async () => {
  const m = noFetch();
  try {
    const config = JSON.stringify(tabbed([
      { title: 'Count', graphStyle: 'number', query: "dataSource.name='x' | group n=count()", ...at(0) },
      { title: 'Pivot', graphStyle: 'table', query: TRANSPOSE_PQ, ...at(10) },
    ]));
    const r = JSON.parse(await tool('sdl_dashboard_validate').handler({ config, replay: false }));
    assert.equal(r.replay, false);
    assert.equal(r.window, null);
    assert.equal(r.wouldRefuseSave, true);
    assert.deepEqual(r.static.findings.map(f => [f.rule, f.severity, f.refusesSave]), [['N01', 'error', false]]);
    assert.equal(r.static.dedupedAgainstLint, 1);
    assert.ok(r.lint.panels.some(p => p.findings.some(f => f.rule === 'E_TRANSPOSE_POSITION')));
    assert.equal(r.lint.skipLint, undefined);
    assert.deepEqual(r.panels.map(p => p.status), ['not_run', 'not_run']);
    assert.equal(m.calls.length, 0);
    await assert.rejects(tool('sdl_dashboard_validate').handler({ replay: false }), /exactly one of config, udoId or path/);
    await assert.rejects(tool('sdl_dashboard_validate').handler({ config, udoId: '1', replay: false }), /exactly one of/);
  } finally { m.restore(); }
});

test('sdl_dashboard_validate: rules keep their own severity; refusesSave and wouldRefuseSave follow the save policy', async () => {
  const m = noFetch();
  try {
    const warnOnly = JSON.parse(await tool('sdl_dashboard_validate').handler({ replay: false, config: { graphs: [{ title: 'Count', graphStyle: 'number', query: "dataSource.name='x' | group n=count()" }] } }));
    assert.deepEqual(warnOnly.static.findings.map(f => [f.rule, f.severity, f.refusesSave]).sort(), [['L01', 'error', false], ['N01', 'error', false]]);
    assert.equal(warnOnly.wouldRefuseSave, false);
    const refusing = JSON.parse(await tool('sdl_dashboard_validate').handler({ replay: false, config: tabbed([{ title: 'Trend', graphStyle: 'area', query: NUMBER_PQ, ...at(0) }]) }));
    assert.deepEqual(refusing.static.findings.map(f => [f.rule, f.severity, f.refusesSave]), [['Q01', 'error', true]]);
    assert.equal(refusing.wouldRefuseSave, true);
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
});

/** LRQ mock: each launch is answered by `answer(query)`, which returns {columns, values} or throws. */
function mockLrq(answer) {
  const launched = [];
  const byId = new Map();
  let n = 0;
  const m = withFetch(async (call) => {
    const u = new URL(call.url);
    if (u.pathname === '/sdl/v2/api/queries' && call.method === 'POST') {
      const body = JSON.parse(call.body);
      const id = `q${++n}`;
      launched.push({ query: body.pq.query, body });
      byId.set(id, body.pq.query);
      return new Response(JSON.stringify({ id }), { status: 200, headers: { 'Content-Type': 'application/json', 'X-Dataset-Query-Forward-Tag': 'tag-1' } });
    }
    const id = u.pathname.split('/').pop();
    if (call.method === 'DELETE') return new Response(null, { status: 204 });
    const q = byId.get(id);
    try {
      const data = answer(q);
      return json({ stepsCompleted: 1, stepsTotal: 1, data: { ...data, matchCount: data.values.length } });
    } catch (e) {
      return new Response(e.message, { status: 400 });
    }
  });
  return { ...m, launched };
}

test('sdl_dashboard_validate replay: per-panel status and verdict, maxRows cap, savelookup never run', async () => {
  const config = tabbed([
    { title: 'Notes', graphStyle: 'markdown', markdown: 'text', ...at(0) },
    { title: 'Count', graphStyle: 'number', query: "dataSource.name='ok' | group n=count() | limit 1", ...at(10) },
    { title: 'Hosts', graphStyle: 'table', query: "dataSource.name='many' | group n=count() by h | limit 50", ...at(20) },
    { title: 'Nothing', graphStyle: 'table', query: "dataSource.name='none' | group n=count() by h | limit 10", ...at(30) },
    { title: 'Broken', graphStyle: 'table', query: "dataSource.name='bad' | group n=count() by h | limit 10", ...at(40) },
    { title: 'Writer', graphStyle: 'table', query: "dataSource.name='w' | group n=count() by h | limit 10 | savelookup 'tbl'", ...at(50) },
  ]);
  const lrq = mockLrq(q => {
    if (q.includes("'ok'")) return { columns: [{ name: 'n' }], values: [[7]] };
    if (q.includes("'many'")) return { columns: [{ name: 'h' }, { name: 'n' }], values: Array.from({ length: 12 }, (_, i) => [`h${i}`, i]) };
    if (q.includes("'none'")) return { columns: [{ name: 'h' }, { name: 'n' }], values: [] };
    throw new Error('Synthetic refusal');
  });
  try {
    const r = JSON.parse(await tool('sdl_dashboard_validate').handler({ config, scope: ACCOUNT, maxRows: 3, startTime: '2026-11-01T00:00:00Z', endTime: '2026-11-02T00:00:00Z' }));
    assert.equal(lrq.launched.length, 4, 'markdown and savelookup panels must not launch');
    assert.ok(lrq.launched.every(l => !/savelookup/.test(l.query)));
    assert.ok(lrq.launched.every(l => l.body.tenant === false && l.body.accountIds[0] === ACCOUNT));
    assert.ok(lrq.launched.every(l => l.body.startTime === '2026-11-01T00:00:00Z' && l.body.endTime === '2026-11-02T00:00:00Z'));
    const p = Object.fromEntries(r.panels.map(x => [x.title, x]));
    assert.equal(p.Notes.status, 'skipped');
    assert.equal(p.Writer.status, 'skipped');
    assert.match(p.Writer.reason, /savelookup/);
    assert.equal(p.Count.verdict, 'PASS');
    assert.equal(p.Count.rows, 1);
    assert.equal(p.Hosts.verdict, 'PASS');
    assert.equal(p.Hosts.rows, 12, 'the row count reports every row, not the maxRows cap');
    assert.ok(p.Hosts.sampleRows.length <= 3);
    assert.equal(p.Nothing.status, 'empty');
    assert.equal(p.Nothing.verdict, 'EMPTY');
    assert.equal(p.Broken.status, 'error');
    assert.equal(p.Broken.verdict, 'FAIL');
    assert.match(p.Broken.error, /Synthetic refusal/);
    assert.equal(r.summary.replayed, 4);
    assert.equal(r.summary.acceptance.failures, 1);
    assert.equal(r.summary.acceptance.pass, false);
    assert.equal(r.window.from, 'startTime');
    assert.equal(r.maxRows, 3);
  } finally { lrq.restore(); }
});

test('sdl_dashboard_validate: the window defaults to the dashboard duration, and a site scope adds the site term', async () => {
  const config = tabbed([{ title: 'Count', graphStyle: 'number', query: `dataSource.name='ok' site.id='${SITE}' | group n=count() | limit 1`, ...at(0) }]);
  const lrq = mockLrq(() => ({ columns: [{ name: 'n' }], values: [[1]] }));
  try {
    const r = JSON.parse(await tool('sdl_dashboard_validate').handler({ config, scope: `${ACCOUNT}:${SITE}` }));
    assert.equal(r.window.from, 'dashboard duration 24h');
    assert.equal(Date.parse(r.window.endTime) - Date.parse(r.window.startTime), 24 * 3600 * 1000);
    assert.equal(r.siteId, SITE);
    assert.deepEqual(r.static.findings, [], 'the panel names the site, so S01 is clean');
    assert.equal(r.wouldRefuseSave, false);
    assert.equal(lrq.launched.length, 1);
  } finally { lrq.restore(); }
});

test('sdl_dashboard_validate udoId: fetched through the SDL GraphQL at the given scope, then checked', async () => {
  const content = `{
    // console-style augmented JSON
    graphs: [ { title: 'Count', graphStyle: 'number', query: "dataSource.name='x' | group n=count()", layout: { x: 0, y: 0, w: 30, h: 10 } }, ],
  }`;
  const m = withFetch(call => {
    assert.match(call.url, /\/sdl\/v2\/graphql(\?|$)/);
    return json({ data: { configFile: { udoId: '3000000000000003', name: '/dashboards/Synthetic', readOnly: false, version: 9, content } } });
  });
  try {
    const r = JSON.parse(await tool('sdl_dashboard_validate').handler({ udoId: '3000000000000003', scope: ACCOUNT, replay: false }));
    assert.equal(m.calls.length, 1);
    const body = JSON.parse(m.calls[0].body);
    assert.equal(body.variables.udoId, '3000000000000003');
    const headers = Object.fromEntries(Object.entries(m.calls[0].headers).map(([k, v]) => [k.toLowerCase(), v]));
    assert.equal(headers['s1-scope'], ACCOUNT);
    assert.deepEqual(r.source, { kind: 'udoId', udoId: '3000000000000003', name: '/dashboards/Synthetic', version: 9 });
    assert.deepEqual(r.static.findings.map(f => [f.rule, f.severity, f.refusesSave]), [['N01', 'error', false]]);
    assert.equal(r.wouldRefuseSave, false, 'N01 is a warning on a save');
  } finally { m.restore(); }
  const none = noFetch();
  try {
    await assert.rejects(tool('sdl_dashboard_validate').handler({ udoId: '3000000000000003', scope: `${ACCOUNT},1000000000000000009` }), /one account or site/);
    assert.equal(none.calls.length, 0);
  } finally { none.restore(); }
});

test('sdl_dashboard_validate outputFile: the full result goes to the file, a compact panel list comes back', () => {
  const root = mkdtempSync(join(tmpdir(), 'dv-out-'));
  return withEnv({ S1_OUTPUT_DIRS: root, S1_IN_CONTAINER: undefined }, async () => {
    const m = noFetch();
    try {
      const out = join(root, 'validate.json');
      const config = tabbed([{ title: 'Count', graphStyle: 'number', query: NUMBER_PQ, ...at(0) }]);
      const r = JSON.parse(await tool('sdl_dashboard_validate').handler({ config, replay: false, outputFile: out }));
      assert.equal(r.outputFile, out);
      assert.ok(r.bytesWritten > 0);
      assert.equal(r.panels[0].query, undefined);
      const full = JSON.parse(readFileSync(out, 'utf-8'));
      assert.equal(full.panels[0].query, NUMBER_PQ);
      await assert.rejects(tool('sdl_dashboard_validate').handler({ config, replay: false, outputFile: out }), /exists|overwrite/i);
      assert.equal(m.calls.length, 0);
    } finally { m.restore(); rmSync(root, { recursive: true, force: true }); }
  });
});
