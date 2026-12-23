/**
 * 1.7.4 enforcement.
 *
 *   1. powerquery_lint: findings and wouldRefuse with no tenant call; available in read-only mode.
 *   2. Custom Detection rule create / update (s1_api_post / s1_api_put): the PowerQuery in the rule
 *      is linted before sending; an error is refused and skipLint sends it unchanged.
 *   3. Rule payload checks: queryLang enum and "2.0" for PowerQuery types; scheduled rules need
 *      treatAsThreat "UNDEFINED" and networkQuarantine false; skipRuleChecks sends it unchanged.
 *   4. Dashboards (sdl_create_dashboard, sdl_put_file to /dashboards/ or by udoId): every panel
 *      query is linted, on tabs too; an error is refused naming the panel; skipLint saves.
 *   5. s1_api_get on /cloud-detection/rules adds isLegacy=false unless the caller set isLegacy.
 *   6. Server instructions and refusal text name no specific MCP client.
 *
 * HTTP is mocked; no network.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

process.env.S1_CONSOLE_URL ||= 'https://mgmt.example.invalid';
process.env.S1_CONSOLE_API_TOKEN ||= 'test-token-not-a-jwt';
delete process.env.S1_SCOPE;

const { ALL_TOOLS, dispatch } = await import('../lib/server-core.js');
const access = await import('../lib/access.js');
const checks = await import('../lib/save-checks.js');
const tool = name => ALL_TOOLS.find(t => t.name === name);

function withFetch(impl) {
  const real = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, opts = {}) => {
    calls.push({ url: String(url), method: opts.method || 'GET', body: opts.body });
    return impl(String(url), opts, calls.length);
  };
  return { calls, restore: () => { globalThis.fetch = real; } };
}
const json = obj => new Response(JSON.stringify(obj), { status: 200, headers: { 'Content-Type': 'application/json' } });
const noFetch = () => withFetch(() => { throw new Error('no request expected'); });

const BAD_PQ = "dataSource.name='x' | group n=count() by y | sort n desc";
const GOOD_PQ = "dataSource.name='x' tag != 'logVolume' | group n=count() by endpoint.name";
const RULES = '/web/api/v2.1/cloud-detection/rules';

const scheduled = (query, extra = {}) => ({
  data: {
    name: 'synthetic rule', severity: 'Medium', status: 'Disabled', expirationMode: 'Permanent',
    queryLang: '2.0', queryType: 'scheduled', s1ql: '',
    scheduledParams: { query, lookbackWindowMinutes: 60, runIntervalMinutes: 60, threshold: { operator: 'Greater', value: 0 } },
    treatAsThreat: 'UNDEFINED', networkQuarantine: false,
    ...extra,
  },
  filter: { accountIds: ['1000000000000000001'] },
});

// 1 ─ powerquery_lint
test('powerquery_lint returns findings and wouldRefuse without any request', async () => {
  const m = noFetch();
  try {
    const bad = JSON.parse(await tool('powerquery_lint').handler({ query: BAD_PQ }));
    assert.equal(bad.wouldRefuse, true);
    assert.equal(bad.linted, true);
    assert.ok(bad.findings.some(f => f.rule === 'E_SORT_DIRECTION' && f.severity === 'error' && f.fix));
    assert.equal(bad.counts.error, 1);
    assert.match(bad.refusal, /E_SORT_DIRECTION/);
    assert.ok(bad.lintVersion);

    const good = JSON.parse(await tool('powerquery_lint').handler({ query: GOOD_PQ }));
    assert.equal(good.wouldRefuse, false);
    assert.equal(good.refusal, undefined);
    assert.ok(!good.findings.some(f => f.severity === 'error'));

    const log = JSON.parse(await tool('powerquery_lint').handler({ query: "dataSource.name='x' | head 5", queryType: 'LOG' }));
    assert.equal(log.linted, false);
    assert.deepEqual(log.findings, []);
    assert.equal(log.wouldRefuse, false);
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
});

test('powerquery_lint agrees with powerquery_run: what the tool refuses, the lint flags', async () => {
  const lint = JSON.parse(await tool('powerquery_lint').handler({ query: BAD_PQ }));
  const m = noFetch();
  try {
    await assert.rejects(tool('powerquery_run').handler({ query: BAD_PQ }), /E_SORT_DIRECTION/);
  } finally { m.restore(); }
  assert.equal(lint.wouldRefuse, true);
});

test('powerquery_lint is a read tool, listed and callable in read-only mode', async () => {
  const saved = process.env.S1_READ_ONLY;
  process.env.S1_READ_ONLY = 'true';
  try {
    assert.equal(access.accessOf('powerquery_lint'), 'read');
    const listed = (await dispatch('tools/list', {}, 1)).result.tools.find(t => t.name === 'powerquery_lint');
    assert.ok(listed);
    assert.equal(listed.annotations.readOnlyHint, true);
    assert.doesNotMatch(listed.description, /Disabled/);
    const r = await dispatch('tools/call', { name: 'powerquery_lint', arguments: { query: BAD_PQ } }, 2);
    assert.equal(r.result.isError, false);
    assert.equal(JSON.parse(r.result.content[0].text).wouldRefuse, true);
  } finally { process.env.S1_READ_ONLY = saved; }
});

// 2 ─ rule lint on create / update
test('s1_api_post rule create: a lint error in scheduledParams.query is refused before sending', async () => {
  const m = noFetch();
  try {
    await assert.rejects(tool('s1_api_post').handler({ path: RULES, body: scheduled(BAD_PQ) }),
      e => /Rule not saved/.test(e.message) && /scheduledParams\.query/.test(e.message) && /E_SORT_DIRECTION/.test(e.message) && /skipLint/.test(e.message));
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
});

test('s1_api_post rule create: skipLint sends it unchanged and returns the findings', async () => {
  const m = withFetch(() => json({ data: { id: '1234' } }));
  try {
    const body = scheduled(BAD_PQ);
    const r = JSON.parse(await tool('s1_api_post').handler({ path: RULES, body, skipLint: true }));
    assert.equal(m.calls.length, 1);
    assert.equal(m.calls[0].method, 'POST');
    assert.deepEqual(JSON.parse(m.calls[0].body), body, 'body sent unchanged, no override flags in it');
    assert.equal(r.data.id, '1234');
    assert.equal(r.ruleChecks.skipLint, true);
    assert.ok(r.ruleChecks.findings.some(f => f.where === 'scheduledParams.query' && f.rule === 'E_SORT_DIRECTION'));
  } finally { m.restore(); }
});

test('s1_api_post rule create: a clean rule is sent with no ruleChecks key', async () => {
  const m = withFetch(() => json({ data: { id: '1' } }));
  try {
    const r = JSON.parse(await tool('s1_api_post').handler({ path: RULES, body: scheduled("dataSource.name='x' | group n=count() by endpoint.name") }));
    assert.equal(m.calls.length, 1);
    assert.equal(r.ruleChecks, undefined);
  } finally { m.restore(); }
});

test('s1_api_put rule update: lint error refused, skipLint sends it', async () => {
  const path = `${RULES}/1234567890`;
  let m = noFetch();
  try {
    await assert.rejects(tool('s1_api_put').handler({ path, body: scheduled(BAD_PQ) }), /Rule not saved[\s\S]*E_SORT_DIRECTION/);
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
  m = withFetch(() => json({ data: { id: '1234567890' } }));
  try {
    const r = JSON.parse(await tool('s1_api_put').handler({ path, body: scheduled(BAD_PQ), skipLint: true }));
    assert.equal(m.calls.length, 1);
    assert.equal(m.calls[0].method, 'PUT');
    assert.equal(r.ruleChecks.skipLint, true);
  } finally { m.restore(); }
});

test('real-time rules: events s1ql and correlation sub-queries are linted with queryLang 2.0, not with 1.0', async () => {
  const m = noFetch();
  try {
    const events = { data: { name: 'r', queryLang: '2.0', queryType: 'events', s1ql: "src.process.name not in ('a','b')", treatAsThreat: 'UNDEFINED', networkQuarantine: false } };
    await assert.rejects(tool('s1_api_post').handler({ path: RULES, body: events }), /Rule not saved[\s\S]*s1ql/);
    const corr = {
      data: {
        name: 'r', queryLang: '2.0', queryType: 'correlation', s1ql: '',
        correlationParams: { entity: 'endpoint', subQueries: [{ matchesRequired: 1, subQuery: "event.type='Process Creation'" }, { matchesRequired: 1, subQuery: "src.process.name not in ('a','b')" }], timeWindow: { windowMinutes: 60 } },
      },
    };
    await assert.rejects(tool('s1_api_post').handler({ path: RULES, body: corr }), /correlationParams\.subQueries\[1\]\.subQuery/);
  } finally { m.restore(); }
  // S1QL 1.0 events rule: not PowerQuery, not linted.
  assert.deepEqual(checks.ruleQueries({ queryLang: '1.0', queryType: 'events', s1ql: "x not in ('a','b')" }), []);
});

test('rule checks apply only to the create and update paths', () => {
  assert.equal(checks.rulesWritePath(RULES), RULES);
  assert.equal(checks.rulesWritePath(`${RULES}/`), RULES);
  assert.equal(checks.rulesWritePath(`${RULES}/123`), `${RULES}/123`);
  assert.equal(checks.rulesWritePath(`${RULES}/enable`), null);
  assert.equal(checks.rulesWritePath(`${RULES}/disable`), null);
  assert.equal(checks.rulesWritePath('/web/api/v2.1/threat-intelligence/iocs'), null);
  // Any other POST with a bad-looking "query" field is untouched.
  assert.equal(checks.checkRuleWrite('/web/api/v2.1/dv/init-query', { query: BAD_PQ }), null);
});

// 3 ─ rule payload checks
test('payload: queryLang "powerQuery" is refused with the enum; skipRuleChecks sends it', async () => {
  let m = noFetch();
  try {
    await assert.rejects(tool('s1_api_post').handler({ path: RULES, body: scheduled(GOOD_PQ, { queryLang: 'powerQuery' }) }),
      e => /payload refused/.test(e.message) && /"powerQuery" is not a valid choice/.test(e.message) && /"2\.0"/.test(e.message) && /skipRuleChecks/.test(e.message));
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
  m = withFetch(() => json({ data: { id: '9' } }));
  try {
    const r = JSON.parse(await tool('s1_api_post').handler({ path: RULES, body: scheduled(GOOD_PQ, { queryLang: 'powerQuery' }), skipRuleChecks: true }));
    assert.equal(m.calls.length, 1);
    assert.equal(r.ruleChecks.skipRuleChecks, true);
    assert.equal(r.ruleChecks.payloadProblems.length, 1);
  } finally { m.restore(); }
});

test('payload: a scheduled rule without queryLang "2.0" is refused', () => {
  const p1 = checks.rulePayloadProblems(scheduled(GOOD_PQ, { queryLang: '1.0' }).data);
  assert.equal(p1.length, 1);
  assert.match(p1[0], /needs "queryLang": "2\.0"/);
  const { queryLang: _q, ...noLang } = scheduled(GOOD_PQ).data;
  assert.match(checks.rulePayloadProblems(noLang)[0], /omitted is stored as "1\.0"/);
  // An events rule may be 1.0 (S1QL).
  assert.deepEqual(checks.rulePayloadProblems({ queryType: 'events', queryLang: '1.0', s1ql: 'x', treatAsThreat: 'Malicious', networkQuarantine: true }), []);
});

test('payload: a scheduled rule with mitigation, null or missing fields is refused', async () => {
  const m = noFetch();
  try {
    await assert.rejects(tool('s1_api_post').handler({ path: RULES, body: scheduled(GOOD_PQ, { treatAsThreat: 'Malicious' }) }), /treatAsThreat": "UNDEFINED"[\s\S]*"Malicious"/);
    await assert.rejects(tool('s1_api_put').handler({ path: `${RULES}/5`, body: scheduled(GOOD_PQ, { treatAsThreat: null }) }), /got null[\s\S]*Field may not be null/);
    await assert.rejects(tool('s1_api_post').handler({ path: RULES, body: scheduled(GOOD_PQ, { networkQuarantine: true }) }), /networkQuarantine": false \(got true\)/);
    const { treatAsThreat: _t, networkQuarantine: _n, ...bare } = scheduled(GOOD_PQ).data;
    await assert.rejects(tool('s1_api_post').handler({ path: RULES, body: { data: bare } }), /2 problem\(s\)/);
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
});

test('payload: skipLint does not skip the payload checks, and skipRuleChecks does not skip the lint', async () => {
  const m = noFetch();
  try {
    await assert.rejects(tool('s1_api_post').handler({ path: RULES, body: scheduled(GOOD_PQ, { treatAsThreat: 'Malicious' }), skipLint: true }), /payload refused/);
    await assert.rejects(tool('s1_api_post').handler({ path: RULES, body: scheduled(BAD_PQ), skipRuleChecks: true }), /Rule not saved/);
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
});

// 4 ─ dashboards
const dashboard = (q1, q2 = GOOD_PQ) => ({
  configType: 'TABBED', duration: '24h',
  tabs: [
    { tabName: 'Overview', graphs: [
      { title: 'Notes', graphStyle: 'markdown', markdown: '| head 5 is not a query here' },
      { title: 'Events', graphStyle: 'number', query: q2 },
    ] },
    { tabName: 'Detail', graphs: [
      { title: 'Trend', graphStyle: 'line', plots: [{ filter: "x='y'", facet: 'count' }] },
      { title: 'Top hosts', graphStyle: 'table', query: q1 },
    ] },
  ],
});
const sdlOk = payload => withFetch(() => json({ data: payload }));

test('sdl_create_dashboard: a panel lint error is refused naming tab and panel, nothing sent', async () => {
  const m = noFetch();
  try {
    await assert.rejects(tool('sdl_create_dashboard').handler({ name: 'Synthetic', config: dashboard(BAD_PQ) }),
      e => /Dashboard not saved/.test(e.message) && /tab "Detail", panel 1 "Top hosts"/.test(e.message) && /E_SORT_DIRECTION/.test(e.message)
        && /1 of 2 panel queries/.test(e.message) && !/Notes/.test(e.message) && /skipLint/.test(e.message));
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
});

test('sdl_create_dashboard: skipLint saves and reports the findings; a clean one has no lint key', async () => {
  let m = sdlOk({ createDashboardV2: { id: '42', name: 'Synthetic' } });
  try {
    const r = JSON.parse(await tool('sdl_create_dashboard').handler({ name: 'Synthetic', config: JSON.stringify(dashboard(BAD_PQ)), skipLint: true }));
    assert.equal(m.calls.length, 1);
    assert.equal(r.status, 'created');
    assert.equal(r.lint.skipLint, true);
    assert.equal(r.lint.panelsChecked, 2);
    assert.ok(r.lint.panels.some(p => /Top hosts/.test(p.panel) && p.findings.some(f => f.rule === 'E_SORT_DIRECTION')));
  } finally { m.restore(); }
  m = sdlOk({ createDashboardV2: { id: '43', name: 'Clean' } });
  try {
    const r = JSON.parse(await tool('sdl_create_dashboard').handler({ name: 'Clean', config: dashboard("dataSource.name='x' | group n=count() by endpoint.name | limit 10", "dataSource.name='x' | group n=count() | limit 1") }));
    assert.equal(r.lint, undefined);
  } finally { m.restore(); }
});

test('sdl_create_dashboard: invalid JSON is still reported by createDashboard, not the lint', async () => {
  const m = noFetch();
  try {
    await assert.rejects(tool('sdl_create_dashboard').handler({ name: 'X', config: '{graphs: [] } trailing' }), /not valid JSON/);
  } finally { m.restore(); }
});

test('sdl_put_file: a /dashboards/ write and a udoId write are linted; skipLint saves', async () => {
  const content = JSON.stringify({ graphs: [{ title: 'Count', graphStyle: 'number', query: BAD_PQ }] });
  const m = noFetch();
  try {
    await assert.rejects(tool('sdl_put_file').handler({ udoId: '123456', content, expectedVersion: 3 }), /Dashboard not saved[\s\S]*panel 0 "Count"/);
    await assert.rejects(tool('sdl_put_file').handler({ path: '/dashboards/Synthetic', content }), /Dashboard not saved/);
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
  const ok = sdlOk({ addConfigFile: { path: '/dashboards/Synthetic', version: 4, udoId: '123456' } });
  try {
    const r = JSON.parse(await tool('sdl_put_file').handler({ udoId: '123456', content, expectedVersion: 3, skipLint: true }));
    assert.equal(ok.calls.length, 1);
    assert.equal(r.version, 4);
    assert.equal(r.lint.skipLint, true);
  } finally { ok.restore(); }
});

test('sdl_put_file: augmented-JSON dashboards are linted; non-dashboard paths and unparseable content are not blocked', async () => {
  const augmented = `{
    // console-style augmented JSON
    graphs: [
      { title: 'Count', graphStyle: 'number', query: "${BAD_PQ}", },
    ],
  }`;
  const m = noFetch();
  try {
    await assert.rejects(tool('sdl_put_file').handler({ udoId: '77', content: augmented, expectedVersion: 1 }), /Dashboard not saved[\s\S]*panel 0 "Count"/);
  } finally { m.restore(); }
  const ok = sdlOk({ addConfigFile: { path: '/lookups/x', version: 1, udoId: null } });
  try {
    // A lookup whose content happens to carry a query-like field is not a dashboard.
    const r = JSON.parse(await tool('sdl_put_file').handler({ path: '/lookups/x', content: JSON.stringify({ graphs: [{ query: BAD_PQ }] }) }));
    assert.equal(r.lint, undefined);
    const u = JSON.parse(await tool('sdl_put_file').handler({ udoId: '78', content: 'not json at all <<<', expectedVersion: 1 }));
    assert.equal(u.lint.checked, false);
    assert.equal(ok.calls.length, 2);
  } finally { ok.restore(); }
});

test('dashboardPanels: graphs as JSON strings (getDashboardV2 shape) are read too', () => {
  const panels = checks.dashboardPanels({ tabs: [{ tabName: 'A', graphs: JSON.stringify([{ title: 'p', query: GOOD_PQ }]) }] });
  assert.equal(panels.length, 1);
  assert.equal(panels[0].tab, 'A');
});

test('augmentedToJson keeps commas and colons inside query strings', () => {
  const doc = checks.parseDashboard(`{graphs: [{query: "x matches '[a,]' | columns a, b", title: 'k: v',},]}`);
  assert.equal(doc.graphs[0].query, "x matches '[a,]' | columns a, b");
  assert.equal(doc.graphs[0].title, 'k: v');
});

// 5 ─ isLegacy default
test('s1_api_get on the rules listing adds isLegacy=false; a caller value is kept', async () => {
  const m = withFetch(() => json({ data: [], pagination: { totalItems: 0 } }));
  try {
    await tool('s1_api_get').handler({ path: RULES, params: { limit: 10 } });
    await tool('s1_api_get').handler({ path: RULES, params: { isLegacy: true } });
    await tool('s1_api_get').handler({ path: `${RULES}?isLegacy=true` });
    await tool('s1_api_get').handler({ path: `${RULES}/export-vcs` }).catch(() => {});
    const q = i => new URL(m.calls[i].url).searchParams;
    assert.equal(q(0).get('isLegacy'), 'false');
    assert.equal(q(0).get('limit'), '10');
    assert.equal(q(1).get('isLegacy'), 'true');
    assert.deepEqual(q(2).getAll('isLegacy'), ['true']);
    assert.equal(q(3).get('isLegacy'), null);
  } finally { m.restore(); }
  assert.match(tool('s1_api_get').description, /adds isLegacy=false/);
});

// 6 ─ client-neutral wording
test('instructions, refusals and tool descriptions name no specific MCP client', async () => {
  const saved = process.env.S1_READ_ONLY;
  try {
    for (const ro of ['true', 'false']) {
      process.env.S1_READ_ONLY = ro;
      const init = await dispatch('initialize', {}, 1);
      assert.doesNotMatch(init.result.instructions, /Claude|AskUserQuestion|Cowork/);
      const tools = (await dispatch('tools/list', {}, 2)).result.tools;
      for (const t of tools) assert.doesNotMatch(`${t.description} ${JSON.stringify(t.inputSchema)}`, /Claude Desktop|AskUserQuestion|Cowork/, t.name);
    }
    assert.doesNotMatch(access.HOW_TO_ENABLE, /Claude/);
    assert.match(access.HOW_TO_ENABLE, /restart the MCP client/);
  } finally { process.env.S1_READ_ONLY = saved; }
});
