// Offline tests for the audit trail (lib/audit.js) and its hooks in the HTTP front end.
// No network beyond 127.0.0.1, no tenant: the shared dispatcher is replaced by a spy.
process.env.S1_KEYCHAIN = 'off';
delete process.env.S1_READ_ONLY;
delete process.env.S1_CONSOLE_URL;
delete process.env.S1_CONSOLE_API_TOKEN;
delete process.env.S1_HEC_TOKEN;
delete process.env.S1_HEC_INGEST_URL;

import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash, createHmac } from 'node:crypto';
import { once } from 'node:events';
import { writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SKILLS_DIR } from '../skills-dir.mjs';
import {
  startStub, deadUrl, fakeStdout, scaledTimers, waitUntil, assertScalarOnly, sign, goodClaims, fetchJwks, innerSpy,
  ENTRA_ENV, TEST_KEY,
} from './audit-helpers.mjs';

const { loadConfig } = await import('../../http/lib/config.js');
const { parseSecrets, loadSecretsFile } = await import('../../http/lib/secrets-file.js');
const { createHandler, classifyCall } = await import('../../http/lib/mcp-http.js');
const { createAudit, REFUSAL_TEXT, activityFor } = await import('../../http/lib/audit.js');
const { canonical, deriveArgsKey, argsKeyId } = await import('../../http/lib/audit-canon.js');
const { verify } = await import('../../http/tools/audit-verify.mjs');

const quiet = () => {};
const REQUIRED = ['activity_id', 'actor', 'api', 'category_uid', 'class_uid', 'metadata', 'severity_id', 'src_endpoint', 'time', 'type_uid'];

function setup(env = {}, deps = {}) {
  const cfg = loadConfig({ MCP_PORT: '1', MCP_AUTH: 'none', ...env });
  const stdout = fakeStdout();
  const errs = [];
  const audit = createAudit(cfg, { stdout, strict: true, stderr: s => errs.push(s), ...deps });
  return { cfg, audit, stdout, errs };
}

async function serve(cfg, audit, deps = {}) {
  const srv = createServer(createHandler(cfg, { audit, ...deps }));
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  const base = `http://127.0.0.1:${srv.address().port}`;
  return { base, close: () => new Promise(r => { srv.closeAllConnections(); srv.close(r); }) };
}

function post(base, body, headers = {}) {
  return fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}
const call = (id, name, args) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } });

/** Runs fn with process.stderr captured. */
async function captureStderr(fn) {
  const orig = process.stderr.write.bind(process.stderr);
  let text = '';
  process.stderr.write = (c, ...rest) => { text += String(c); const cb = rest.find(x => typeof x === 'function'); if (cb) cb(); return true; };
  try { await fn(); } finally { process.stderr.write = orig; }
  return text;
}

async function withWrite(fn) {
  process.env.S1_READ_ONLY = 'false';
  try { return await fn(); } finally { delete process.env.S1_READ_ONLY; }
}

test('schema: OCSF 6003 records for read, write, conditional, list, initialize and notification; no arrays, nulls or floats', async () => {
  await withWrite(async () => {
    const { cfg, audit, stdout } = setup({ MCP_SKILL_SCRIPTS: 'false', MCP_AUDIT_CLOUD: 'azure' });
    const inner = innerSpy();
    const s = await serve(cfg, audit, { inner });
    try {
      audit.start({ read_only: false, tools_listed: 3 });
      await captureStderr(async () => {
        await post(s.base, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } });
        assert.equal((await post(s.base, { jsonrpc: '2.0', method: 'notifications/initialized' })).status, 202);
        await post(s.base, { jsonrpc: '2.0', id: 2, method: 'tools/list' });
        await post(s.base, call(3, 'powerquery_enumerate_sources', { hours: 1 }), { 'mcp-protocol-version': '2025-06-18' });
        await post(s.base, call(4, 'powerquery_run', { query: "dataSource.name='x' | limit 1" }));
        await post(s.base, call(5, 'powerquery_run', { query: "x | savelookup 't'" }));
        await post(s.base, call(6, 'uam_add_note', { alertId: '123', note: 'n' }));
        await post(s.base, call(7, 'sdl_delete_file', { udoId: 'u-1' }));
        await post(s.base, call(8, 'sdl_put_file', { path: '/logParsers/x?y=1', content: 'c' }));
        await post(s.base, call(9, 'powerquery_enumerate_sources', { fail: 'reason' }));
        await post(s.base, call(10, 'no_such_tool', {}));
        await post(s.base, { jsonrpc: '2.0', id: 11, method: 'resources/read', params: { uri: 'sentinelone://soc-context' } });
      });
    } finally { await s.close(); }
    const recs = stdout.records();
    for (const r of recs) {
      for (const k of REQUIRED) assert.ok(k in r, `${r.metadata.event_code} lacks ${k}`);
      assert.equal(r.class_uid, 6003);
      assert.equal(r.category_uid, 6);
      assert.equal(r.type_uid, 600300 + r.activity_id);
      assert.equal(r.metadata.version, '1.10.0');
      assert.equal(r.cloud.provider, 'Azure');
      for (const k of ['severity', 'status', 'message', 'resources']) assert.ok(!(k in r), `${k} present`);
      assertScalarOnly(r);
    }
    const rpc = recs.filter(r => r.metadata.event_code === 'rpc');
    const byId = (id) => rpc.find(r => r.api.request?.uid === String(id));
    assert.equal(recs[0].metadata.event_code, 'start');
    assert.equal(recs[0].unmapped.mcp.config.tools_listed, 3);
    assert.match(recs[0].unmapped.mcp.config.config_sha256, /^[0-9a-f]{64}$/);
    assert.equal(byId(1).activity_id, 99);
    const note = rpc.find(r => r.api.operation === 'notifications/initialized');
    assert.equal(note.http_response.code, 202);
    assert.equal(note.api.request, undefined);
    assert.equal(byId(2).activity_id, 5);
    const read = byId(3);
    assert.deepEqual([read.activity_id, read.severity_id, read.status_id, read.unmapped.mcp.access, read.unmapped.mcp.writes, read.unmapped.mcp.tool], [2, 1, 1, 'read', false, 'powerquery_enumerate_sources']);
    assert.equal(read.api.version, '2025-06-18');
    assert.equal(read.unmapped.mcp.args.names, 'hours');
    assert.equal(byId(4).unmapped.mcp.access, 'conditional');
    assert.equal(byId(4).unmapped.mcp.writes, false);
    assert.deepEqual([byId(5).activity_id, byId(5).severity_id, byId(5).unmapped.mcp.writes], [3, 3, true]);
    assert.deepEqual([byId(6).activity_id, byId(6).severity_id], [1, 3]);
    assert.equal(byId(6).unmapped.mcp.args.targets.alertId, '123');
    assert.equal(byId(7).activity_id, 4);
    assert.equal(byId(8).unmapped.mcp.args.targets.path, '/logParsers/x', 'query string dropped');
    assert.deepEqual([byId(9).unmapped.mcp.outcome, byId(9).severity_id, byId(9).status_id], ['tool_error', 2, 2]);
    assert.deepEqual([byId(10).unmapped.mcp.outcome, byId(10).severity_id, byId(10).api.response.code], ['tool_not_found', 2, -32602]);
    assert.match(byId(10).unmapped.mcp.tool, /^h:[0-9a-f]{16}$/, 'an unknown tool name is caller text: hashed');
    assert.equal(byId(11).unmapped.mcp.target, 'sentinelone://soc-context');
    // Every write records its intent first.
    const intents = recs.filter(r => r.metadata.event_code === 'rpc_intent');
    assert.deepEqual(intents.map(r => r.api.request.uid).sort(), ['5', '6', '7', '8']);
    for (const i of intents) { assert.equal(i.status_id, 0); assert.ok(i.metadata.sequence < byId(i.api.request.uid).metadata.sequence); }
    // Skill-script tools are read tools and never write.
    const sc = loadConfig({ MCP_PORT: '1', MCP_AUTH: 'none' });
    assert.deepEqual(['access', 'writes'].map(k => classifyCall(sc, 'tools/call', { name: 'skill_script_run', arguments: {} })[k]), ['read', false]);
    assert.equal(activityFor('tools/call', { writes: true, tool: 'hec_ingest' }), 1);
    assert.ok(verify(recs).ok);
  });
});

test('s1_api_post writes are labelled by what they do: path for REST, mutation name for GraphQL', () => {
  const act = (path, body) => activityFor('tools/call', { writes: true, tool: 's1_api_post', args: { path, body } });
  const gql = (query) => act('/web/api/v2.1/unifiedalerts/graphql', { query });
  assert.equal(act('/web/api/v2.1/cloud-detection/rules', { data: {} }), 1);
  assert.equal(act('/web/api/v2.1/cloud-detection/rules/?siteIds=1', { data: {} }), 1);
  assert.equal(act('/web/api/v2.1/agents/actions/disconnect', { filter: {} }), 3);
  assert.equal(act('/web/api/v2.1/users/delete-users', {}), 4);
  assert.equal(act('/web/api/v2.1/upgrade-policy/policy/123', {}), 3);
  assert.equal(gql('mutation D($id: ID!) { deleteAlertNote(alertNoteId: $id) { data { id } } }'), 4);
  assert.equal(gql('mutation { x: addAlertNote(text: "delete { this }") { data { deleteMe } } }'), 1);
  assert.equal(gql('mutation A($f: F = {a: 1}) { alertTriggerActions(filter: $f) { createdAt } }'), 3);
  assert.equal(gql('mutation { addAlertNote(a: 1) { id } deleteAlertNote(b: 2) { id } }'), 3, 'mixed');
  assert.equal(gql('mutation X { deleteAlertNote(id: 1) @include(if: true) { id } }'), 4, 'a directive is not a field');
  assert.equal(gql('mutation { ...F } fragment F on Mutation { deleteAlertNote(id: 1) { id } }'), 4, 'a fragment spread');
  assert.equal(gql('fragment F on Mutation { x: deleteAlertNote(id: 1) { addedBy } ...F } mutation { ... on Mutation { ...F } }'), 4, 'inline and recursive fragments');
  assert.equal(gql('mutation { ... @skip(if: false) { addAlertNote(a: 1) { deleted } } }'), 1, 'an inline fragment with no type');
  for (const odd of [undefined, null, '', 'not graphql', 'mutation {', 'mutation { "', 5]) assert.equal(gql(odd), 3);
  assert.equal(act(undefined), 3);
  const cpu0 = process.cpuUsage(); // processor time, so a busy machine cannot fail it
  for (const c of ['(', '{', 'mutation{', 'mutation ', '()']) gql(c.repeat(200_000 / c.length));
  assert.equal(gql(`mutation { ...f0 } ${Array.from({ length: 3000 }, (_, i) => `fragment f${i} on M { ...f${i + 1} }`).join(' ')}`), 3, 'a long chain of fragments');
  const cpu = process.cpuUsage(cpu0);
  assert.ok((cpu.user + cpu.system) / 1000 < 2000, 'a hostile document is labelled in linear time');
  assert.equal(activityFor('tools/call', { writes: true, tool: 's1_api_post' }), 3);
  assert.equal(activityFor('tools/call', { writes: false, tool: 's1_api_post', args: { path: '/web/api/v2.1/cloud-detection/rules' } }), 2);
  // The rule agrees with the summary of every POST in the bundled API reference.
  const index = JSON.parse(readFileSync(join(SKILLS_DIR, 'mgmt-console-api/references/endpoint_index.json'), 'utf8'));
  const posts = index.filter(e => e.method === 'POST');
  assert.ok(posts.length > 250);
  const wrong = posts.filter(({ path, summary }) => {
    const s = String(summary).toLowerCase();
    const want = /^(create|add|upload|import|generate|clone|duplicate|copy)\b/.test(s) ? 1 : /^(bulk )?(delete|remove)\b/.test(s) ? 4 : 3;
    return act(path.replace(/\{[^}]*\}/g, '1234567890123456789'), {}) !== want;
  });
  assert.deepEqual(wrong.map(e => `${e.path}: ${e.summary}`), []);
});

test('no PII: names, UPN, e-mail and IP claims never recorded; argument text only in full mode, with secrets masked', async () => {
  const stub = await startStub();
  const PII = ['sentinel.upn@example.com', 'Sentinel Person Name', 'sentinel.pref@example.com', 'sentinel.mail@example.com', '203.0.113.77'];
  const ARG = 'sentinel.arg@example.com';
  const claims = goodClaims({ upn: PII[0], name: PII[1], preferred_username: PII[2], email: PII[3], ipaddr: PII[4], given_name: 'Sentinelgiven', family_name: 'Sentinelfamily', oid: 'oid-sentinel-0001' });
  try {
    for (const mode of ['none', 'summary', 'full']) {
      const { cfg, audit, stdout, errs } = setup({ ...ENTRA_ENV, MCP_AUDIT_HEC_URL: stub.url, MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_ARGS: mode, MCP_AUDIT_FLUSH_MS: '100' });
      const s = await serve(cfg, audit, { inner: innerSpy(), fetchImpl: fetchJwks });
      const before = stub.requests.length;
      const stderr = await captureStderr(async () => {
        await post(s.base, call(1, 'powerquery_run', { query: `user = "${ARG}" and key = "${TEST_KEY}"`, apiToken: 'sentinel-secret-value-123' }), { authorization: `Bearer ${sign(claims)}` });
        await post(s.base, call(2, 'powerquery_run', { query: ARG, fail: ARG }), { authorization: `Bearer ${sign(claims)}` });
      });
      await audit.close(2000);
      await s.close();
      const hec = stub.requests.slice(before).map(r => r.text).join('\n');
      assert.ok(stub.requests.length > before, 'records reached the stub');
      const all = [stdout.lines.join('\n'), stderr, errs.join(''), hec];
      for (const text of all) {
        for (const p of [...PII, 'Sentinelgiven', 'Sentinelfamily']) assert.ok(!text.includes(p), `${mode}: ${p} leaked`);
        assert.ok(!text.includes(TEST_KEY), `${mode}: key leaked`);
        assert.ok(!text.includes('sentinel-secret-value-123'), `${mode}: secret-named argument leaked`);
      }
      const rec = stdout.records().find(r => r.metadata.event_code === 'rpc');
      assert.equal(rec.actor.user.uid, 'oid-sentinel-0001');
      assert.equal(rec.actor.user.org.uid, claims.tid);
      assert.equal(rec.actor.application.uid, 'client-1');
      assert.equal(rec.actor.user.type_id, 1);
      assert.equal(rec.unmapped.mcp.grants, 'mcp.access');
      if (mode === 'full') {
        assert.ok(stdout.lines.join('\n').includes(ARG) && hec.includes(ARG), 'full mode keeps argument text');
        assert.match(rec.unmapped.mcp.args.full, /\[REDACTED\]/);
        const failed = stdout.records().filter(r => r.metadata.event_code === 'rpc')[1];
        assert.match(failed.api.response.error_message, /upstream said no/);
      } else {
        for (const text of all) assert.ok(!text.includes(ARG), `${mode}: argument text leaked`);
        assert.equal(rec.unmapped.mcp.args.full, undefined);
      }
    }
    // MCP_AUDIT_CALLER=hash: no raw object id, session id or token id anywhere.
    const { cfg, audit, stdout } = setup({ ...ENTRA_ENV, MCP_AUDIT_HEC_URL: stub.url, MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_CALLER: 'hash' });
    const s = await serve(cfg, audit, { inner: innerSpy(), fetchImpl: fetchJwks });
    await captureStderr(() => post(s.base, call(1, 'powerquery_enumerate_sources', {}), { authorization: `Bearer ${sign(claims)}` }));
    await audit.close(2000);
    await s.close();
    const text = stdout.lines.join('\n');
    for (const raw of ['oid-sentinel-0001', 'sid-0001', 'uti-0001']) assert.ok(!text.includes(raw), `${raw} recorded with MCP_AUDIT_CALLER=hash`);
    assert.match(stdout.records().find(r => r.metadata.event_code === 'rpc').actor.user.uid, /^h:[0-9a-f]{16}$/);
  } finally { await stub.close(); }
});

test('HMAC argument fingerprint: keyed, stable, absent without a key, never a plain hash', () => {
  const args = { query: 'alertId = "12345"', hours: 24 };
  const hm = (env) => {
    const { audit, stdout } = setup(env);
    audit.rpc(audit.actor({ mode: 'none' }), { method: 'tools/call', tool: 'powerquery_run', access: 'conditional', writes: false, args, outcome: 'ok', http: 200 });
    audit.rpc(audit.actor({ mode: 'none' }), { method: 'tools/call', tool: 'powerquery_run', access: 'conditional', writes: false, args: { hours: 24, query: args.query }, outcome: 'ok', http: 200 });
    return { recs: stdout.records(), text: stdout.lines.join('\n') };
  };
  const a = hm({ MCP_AUDIT_ARGS_KEY: 'a'.repeat(40) });
  const b = hm({ MCP_AUDIT_ARGS_KEY: 'a'.repeat(40) });
  const c = hm({ MCP_AUDIT_ARGS_KEY: 'b'.repeat(40) });
  const none = hm({});
  const h = (x) => x.recs[0].unmapped.mcp.args;
  assert.match(h(a).hmac, /^[0-9a-f]{64}$/);
  assert.equal(h(a).hmac, h(b).hmac);
  assert.equal(h(a).hmac, a.recs[1].unmapped.mcp.args.hmac, 'key order does not change the fingerprint');
  assert.notEqual(h(a).hmac, h(c).hmac);
  assert.equal(h(a).key_id, h(b).key_id);
  assert.equal(h(a).key_id, argsKeyId(Buffer.from('a'.repeat(40))));
  assert.equal(h(none).hmac, undefined);
  assert.equal(h(none).bytes, Buffer.byteLength(canonical(args)));
  assert.equal(h(none).names, 'hours,query');
  const plain = createHash('sha256').update(canonical(args)).digest('hex');
  for (const x of [a, b, c, none]) assert.ok(!x.text.includes(plain), 'plain SHA-256 of the arguments recorded');
  // With no MCP_AUDIT_ARGS_KEY the key is derived from the Log Write Key.
  const d = hm({ MCP_AUDIT_HEC_URL: 'https://ingest.example.test', MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_SIEM: 'off' });
  assert.equal(h(d).hmac, createHmac('sha256', deriveArgsKey(TEST_KEY)).update(canonical(args)).digest('hex'));
  // MCP_AUDIT_ARGS=none: names only.
  const n = hm({ MCP_AUDIT_ARGS_KEY: 'a'.repeat(40), MCP_AUDIT_ARGS: 'none' });
  assert.deepEqual(Object.keys(h(n)), ['names']);
});

test('bearer callers: a key fingerprint that survives reordering; the key is never recorded', async () => {
  const K1 = 'K'.repeat(40);
  const K2 = 'Q'.repeat(40);
  const uids = [];
  for (const list of [`${K1},${K2}`, `${K2},${K1}`]) {
    const { cfg, audit, stdout } = setup({ MCP_AUTH: 'bearer', MCP_BEARER_TOKENS: list });
    const s = await serve(cfg, audit, { inner: innerSpy() });
    const stderr = await captureStderr(() => post(s.base, { jsonrpc: '2.0', id: 1, method: 'ping' }, { authorization: `Bearer ${K1}` }));
    await s.close();
    const r = stdout.records().find(x => x.metadata.event_code === 'rpc');
    uids.push(r.actor.user.uid);
    assert.equal(r.unmapped.mcp.auth_mode, 'bearer');
    for (const t of [stdout.lines.join('\n'), stderr]) for (const k of [K1, K2]) assert.ok(!t.includes(k));
  }
  assert.match(uids[0], /^key:[0-9a-f]{16}$/);
  assert.equal(uids[0], uids[1]);
});

test('auth refusals: one record each with a fixed outcome; the cap counts the rest in audit_suppressed', async () => {
  const outcomes = [];
  {
    const { cfg, audit, stdout } = setup({ MCP_AUTH: 'bearer', MCP_BEARER_TOKENS: 'K'.repeat(40) });
    const s = await serve(cfg, audit, { inner: innerSpy() });
    await captureStderr(async () => {
      assert.equal((await post(s.base, { jsonrpc: '2.0', id: 1, method: 'ping' })).status, 401);
      assert.equal((await post(s.base, { jsonrpc: '2.0', id: 1, method: 'ping' }, { authorization: `Bearer ${'x'.repeat(40)}` })).status, 401);
    });
    await s.close();
    outcomes.push(...stdout.records().map(r => [r.metadata.event_code, r.unmapped.mcp.outcome, r.http_response.code, r.severity_id, r.actor.user.uid]));
  }
  {
    let up = true;
    const flaky = async () => { if (!up) throw new Error('unreachable'); return fetchJwks(); };
    const { cfg, audit, stdout } = setup(ENTRA_ENV);
    const s = await serve(cfg, audit, { inner: innerSpy(), fetchImpl: flaky });
    await captureStderr(async () => {
      assert.equal((await post(s.base, { jsonrpc: '2.0', id: 1, method: 'ping' }, { authorization: `Bearer ${sign(goodClaims({ scp: 'other' }))}` })).status, 403);
      assert.equal((await post(s.base, { jsonrpc: '2.0', id: 1, method: 'ping' }, { authorization: `Bearer ${sign(goodClaims({ azp: 'client-9' }))}` })).status, 403);
    });
    await s.close();
    up = false;
    const { cfg: cfg2, audit: audit2, stdout: out2 } = setup(ENTRA_ENV);
    const s2 = await serve(cfg2, audit2, { inner: innerSpy(), fetchImpl: flaky });
    await captureStderr(async () => {
      assert.equal((await post(s2.base, { jsonrpc: '2.0', id: 1, method: 'ping' }, { authorization: `Bearer ${sign(goodClaims())}` })).status, 503);
    });
    await s2.close();
    outcomes.push(...stdout.records().concat(out2.records()).map(r => [r.metadata.event_code, r.unmapped.mcp.outcome, r.http_response.code, r.severity_id, r.actor.user.uid]));
  }
  assert.deepEqual(outcomes, [
    ['auth_refused', 'auth_missing', 401, 3, 'unauthenticated'],
    ['auth_refused', 'auth_invalid', 401, 3, 'unauthenticated'],
    ['auth_refused', 'auth_insufficient_scope', 403, 4, 'oid-0001'],
    ['auth_refused', 'auth_insufficient_scope', 403, 4, 'oid-0001'],
    ['auth_refused', 'auth_idp_unavailable', 503, 3, 'unauthenticated'],
  ]);

  // 200 refusals in one minute with a cap of 60: 60 records and one audit_suppressed with count 140.
  let t = 1767000000000;
  const { audit, stdout } = setup({ MCP_AUDIT_AUTH_FAIL_PER_MIN: '60' }, { now: () => t });
  for (let i = 0; i < 200; i++) audit.authRefused({ http: 401, reason: 'invalid key', authMode: 'bearer', correlation: `r${i}` });
  assert.equal(stdout.lines.length, 60);
  t += 61000;
  audit.authRefused({ http: 401, reason: 'invalid key', authMode: 'bearer' });
  const recs = stdout.records();
  assert.equal(recs.length, 62);
  assert.equal(recs[60].metadata.event_code, 'audit_suppressed');
  assert.equal(recs[60].unmapped.mcp.count, 140);
  assert.equal(recs[60].severity_id, 3);
});

// A refused caller is named only when the identity provider vouched for the token: signature,
// issuer and tenant verified. Everything before that point could be anyone's claim.
const refusedEntra = async (tokens, env = {}) => {
  const { cfg, audit, stdout } = setup({ ...ENTRA_ENV, ...env });
  const s = await serve(cfg, audit, { inner: innerSpy(), fetchImpl: fetchJwks });
  const replies = [];
  const stderr = await captureStderr(async () => {
    for (const t of tokens) {
      const r = await post(s.base, { jsonrpc: '2.0', id: 1, method: 'ping' }, { authorization: `Bearer ${t}` });
      const body = await r.text();
      replies.push({ status: r.status, body, text: `${body} ${JSON.stringify([...r.headers])}` });
    }
  });
  await s.close();
  return { recs: stdout.records(), lines: stdout.lines.join('\n'), replies, stderr: String(stderr) };
};

test('Entra: a refusal after signature, issuer and tenant names the caller', async () => {
  const past = Math.floor(Date.now() / 1000) - 7200;
  const { recs, replies, stderr } = await refusedEntra([
    sign(goodClaims({ aud: 'api://another-api' })),
    sign(goodClaims({ exp: past, nbf: past - 600 })),
    sign(goodClaims({ scp: 'other' })),
    sign(goodClaims({ azp: 'client-9' })),
    sign(goodClaims({ nbf: past + 10800, exp: past + 14400 })),
    // Two faults each: the first check that fails decides the answer.
    sign(goodClaims({ aud: 'x', exp: past, scp: 'mcp.access private.scope' })),
    sign(goodClaims({ exp: past, scp: 'other' })),
  ]);
  assert.deepEqual(recs.map(r => [r.http_response.code, r.severity_id, r.unmapped.mcp.outcome, r.actor.user.uid, r.actor.user.type_id, r.unmapped.mcp.auth_mode]), [
    [401, 3, 'auth_invalid', 'oid-0001', 1, 'entra'],
    [401, 3, 'auth_invalid', 'oid-0001', 1, 'entra'],
    [403, 4, 'auth_insufficient_scope', 'oid-0001', 1, 'entra'],
    [403, 4, 'auth_insufficient_scope', 'oid-0001', 1, 'entra'],
    [401, 3, 'auth_invalid', 'oid-0001', 1, 'entra'],
    [401, 3, 'auth_invalid', 'oid-0001', 1, 'entra'],
    [401, 3, 'auth_invalid', 'oid-0001', 1, 'entra'],
  ]);
  assert.match(replies[4].text, /not yet valid/);
  assert.match(replies[5].text, /audience/);
  assert.match(replies[6].text, /expired/);
  assert.equal(recs[2].unmapped.mcp.grants, undefined, 'no grant the token does not hold');
  assert.equal(recs[5].unmapped.mcp.grants, 'mcp.access', 'configured grants only');
  assert.equal(recs[5].unmapped.mcp.token_uti, 'uti-0001');
  assert.equal(recs[5].actor.session.uid, 'sid-0001');
  assert.equal(recs[0].actor.user.org.uid, goodClaims().tid);
  assert.equal(recs[3].actor.application.uid, 'client-9', 'the application that was refused');
  for (const r of recs) assertScalarOnly(r);
  const label = createHash('sha256').update('oid-0001').digest('hex').slice(0, 12);
  for (const r of replies) {
    assert.ok(!/oid-0001|client-9/.test(r.text) && !r.text.includes(label), 'the reply never carries the identity');
    assert.deepEqual(Object.keys(JSON.parse(r.body)).sort(), ['error', 'error_description']);
  }
  assert.ok(stderr.includes(label), 'the operational log carries the short label');
});

test('Entra: a user without the required app role is named', async () => {
  const { recs } = await refusedEntra([sign(goodClaims())], { MCP_ENTRA_REQUIRED_ROLES: 'MCP.Use' });
  assert.deepEqual(recs.map(r => [r.http_response.code, r.unmapped.mcp.outcome, r.actor.user.uid]), [[403, 'auth_insufficient_scope', 'oid-0001']]);
});

test('Entra: a refused token without scopes is an application only when the token says so', async () => {
  const none = { aud: 'client-1', scp: undefined };
  const { recs } = await refusedEntra([
    sign(goodClaims({ ...none, oid: 'oid-0001', sub: 'pairwise-1' })), // a person's ID token
    sign(goodClaims({ ...none, oid: 'sp-1', sub: 'sp-1' })),
    sign(goodClaims({ ...none, oid: 'sp-1', sub: 'x', idtyp: 'app' })),
  ]);
  assert.deepEqual(recs.map(r => [r.actor.user.uid, r.actor.user.type_id]), [['oid-0001', 0], ['sp-1', 4], ['sp-1', 4]]);
});

test('Entra: a refusal never falls back to a sign-in name, and an app id that is an address is dropped', async () => {
  const { recs, lines, stderr } = await refusedEntra([
    sign(goodClaims({ aud: 'x', azp: 'someone@example.com' })),
    sign(goodClaims({ aud: 'x', oid: undefined, sub: undefined, upn: 'someone@example.com' })),
  ]);
  assert.equal(recs[0].actor.application, undefined);
  assert.equal(recs[1].actor.user.uid, 'unauthenticated');
  assert.ok(!(lines + stderr).includes('someone@'));
});

test('Entra: a refusal before the provider is known names nobody, whatever the token claims', async () => {
  const good = sign(goodClaims());
  const [h, , sig] = good.split('.');
  const forged = `${h}.${Buffer.from(JSON.stringify(goodClaims({ oid: 'victim-oid' }))).toString('base64url')}.${sig}`;
  const part = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const { recs, lines } = await refusedEntra([
    `${part({ alg: 'none', kid: 'k1' })}.${part(goodClaims({ oid: 'victim-oid' }))}.${sig}`,
    `${part({ alg: 'RS256' })}.${part(goodClaims({ oid: 'victim-oid' }))}.${sig}`,
    forged,
    'not-a-token',
    sign(goodClaims({ oid: 'victim-oid', iss: 'https://login.microsoftonline.com/00000000-0000-0000-0000-00000000dead/v2.0' })),
    sign(goodClaims({ oid: 'victim-oid', tid: '00000000-0000-0000-0000-00000000dead' })),
  ]);
  assert.equal(recs.length, 6);
  for (const r of recs) assert.deepEqual([r.http_response.code, r.actor.user.uid, r.actor.user.type_id], [401, 'unauthenticated', 0]);
  assert.ok(!lines.includes('victim-oid'));
});

test('a named refusal follows MCP_AUDIT_CALLER=hash and carries no name, e-mail or address', async () => {
  const pii = { upn: 'someone@example.com', preferred_username: 'someone@example.com', email: 'someone@example.com', name: 'Some One', ipaddr: '203.0.113.9', scp: 'other' };
  const { recs, lines, stderr } = await refusedEntra([sign(goodClaims(pii))], { MCP_AUDIT_CALLER: 'hash', MCP_AUDIT_ARGS_KEY: 'k'.repeat(40) });
  assert.equal(recs.length, 1);
  assert.match(recs[0].actor.user.uid, /^h:/);
  assert.ok(!/oid-0001|someone@|Some One|203\.0\.113\.9/.test(lines + stderr));
});

test('refusal cap: a flood of anonymous refusals does not hide a named one, and each caller has its own cap', () => {
  const t = 1767000000000;
  const { audit, stdout } = setup({ ...ENTRA_ENV, MCP_AUDIT_AUTH_FAIL_PER_MIN: '5' }, { now: () => t });
  const who = (subject) => audit.actor({ mode: 'entra', subject, tenant: 't-1', client: 'client-1', grants: '' });
  for (let i = 0; i < 50; i++) audit.authRefused({ http: 401, reason: 'invalid key', authMode: 'entra' });
  for (let i = 0; i < 9; i++) audit.authRefused({ http: 403, reason: 'x', authMode: 'entra', who: who('oid-a') });
  audit.authRefused({ http: 403, reason: 'x', authMode: 'entra', who: who('oid-b') });
  const by = {};
  for (const r of stdout.records()) by[r.actor.user.uid] = (by[r.actor.user.uid] || 0) + 1;
  assert.deepEqual(by, { unauthenticated: 5, 'oid-a': 5, 'oid-b': 1 });
  audit.flushSuppressed();
  assert.equal(stdout.records().filter(r => r.metadata.event_code === 'audit_suppressed').reduce((n, r) => n + r.unmapped.mcp.count, 0), 49);
});

test('refusal cap: refused sign-ins and a signed-in caller\'s records do not hide each other', () => {
  const t = 1767000000000;
  for (const flood of ['auth', 'transport']) {
    const { audit, stdout } = setup({ ...ENTRA_ENV, MCP_AUDIT_AUTH_FAIL_PER_MIN: '3' }, { now: () => t });
    const who = audit.actor({ mode: 'entra', subject: 'oid-a', tenant: 't-1', client: 'client-1', grants: '' });
    const auth = () => audit.authRefused({ http: 401, reason: 'token expired', authMode: 'entra', who });
    const transport = () => audit.transportRefused(who, { outcome: 'bad_content_type', http: 415 });
    const [first, second] = flood === 'auth' ? [auth, transport] : [transport, auth];
    for (let i = 0; i < 6; i++) first();
    second();
    assert.equal(stdout.records().length, 4, flood);
  }
});

test('Origin and Host refusals on the MCP path are recorded; other paths are not', async () => {
  const { cfg, audit, stdout } = setup({ MCP_ALLOWED_ORIGINS: 'http://localhost:6274' });
  const s = await serve(cfg, audit, { inner: innerSpy() });
  try {
    await captureStderr(async () => {
      assert.equal((await post(s.base, { jsonrpc: '2.0', id: 1, method: 'ping' }, { origin: 'https://evil.example' })).status, 403);
      assert.equal((await fetch(`${s.base}/healthz`, { headers: { origin: 'https://evil.example' } })).status, 403);
      assert.equal((await fetch(`${s.base}/healthz`)).status, 200);
      assert.equal((await fetch(`${s.base}/nope`, { method: 'POST' })).status, 404);
    });
  } finally { await s.close(); }
  const recs = stdout.records();
  assert.equal(recs.length, 1);
  assert.deepEqual([recs[0].metadata.event_code, recs[0].unmapped.mcp.outcome, recs[0].severity_id], ['transport_refused', 'origin_refused', 3]);
});

test('rate limit: a 3-message batch over the limit gives one rate_limited record with count 3', async () => {
  const { cfg, audit, stdout } = setup({ MCP_RATE_LIMIT_PER_MIN: '2' });
  const s = await serve(cfg, audit, { inner: innerSpy() });
  try {
    const ping = (id) => ({ jsonrpc: '2.0', id, method: 'ping' });
    await captureStderr(async () => { assert.equal((await post(s.base, [ping(1), ping(2), ping(3)])).status, 429); });
  } finally { await s.close(); }
  const recs = stdout.records();
  assert.equal(recs.length, 1);
  assert.deepEqual([recs[0].metadata.event_code, recs[0].unmapped.mcp.count, recs[0].http_response.code, recs[0].severity_id], ['rate_limited', 3, 429, 3]);
});

test('transport refusals after authentication carry the caller', async () => {
  const { cfg, audit, stdout } = setup({ MCP_MAX_BODY_BYTES: '2048' });
  const s = await serve(cfg, audit, { inner: innerSpy() });
  try {
    await captureStderr(async () => {
      await post(s.base, '{"jsonrpc":"2.0","id":1,"method":"ping"}', { 'content-type': 'text/plain' });
      await post(s.base, 'x'.repeat(5000));
      await post(s.base, '{bad');
      await post(s.base, { jsonrpc: '2.0', id: 1, method: 'ping' }, { 'mcp-protocol-version': '1999-01-01' });
      await post(s.base, [{ jsonrpc: '1.0', id: 1 }]);
    });
  } finally { await s.close(); }
  const recs = stdout.records();
  assert.deepEqual(recs.map(r => r.unmapped.mcp.outcome), ['bad_content_type', 'body_too_large', 'parse_error', 'bad_protocol_version', 'invalid_request']);
  assert.deepEqual(recs.map(r => r.metadata.event_code), ['transport_refused', 'transport_refused', 'transport_refused', 'transport_refused', 'rpc']);
  for (const r of recs) assert.equal(r.actor.user.uid, 'loopback');
});

test('refusals after authentication are capped per caller: one flood cannot hide other records', () => {
  const { audit, stdout } = setup({ MCP_AUDIT_AUTH_FAIL_PER_MIN: '2' });
  const a = { actor: { user: { type_id: 0, uid: 'key:aaaaaaaaaaaaaaaa' } }, mcp: {}, authMode: 'bearer' };
  const b = { actor: { user: { type_id: 0, uid: 'key:bbbbbbbbbbbbbbbb' } }, mcp: {}, authMode: 'bearer' };
  for (let i = 0; i < 10; i++) audit.rateLimited(a, { count: 1 });
  for (let i = 0; i < 5; i++) audit.transportRefused(a, { outcome: 'parse_error', http: 400 });
  audit.rateLimited(b, { count: 1 });
  audit.transportRefused(b, { outcome: 'parse_error', http: 400 });
  audit.authRefused({ http: 401, reason: 'missing bearer token', authMode: 'bearer' });
  audit.flushSuppressed();
  const recs = stdout.records();
  const by = (uid) => recs.filter(r => r.actor.user.uid === uid).length;
  assert.equal(by('key:aaaaaaaaaaaaaaaa'), 2, 'the flooding caller is capped');
  assert.equal(by('key:bbbbbbbbbbbbbbbb'), 2, 'another caller is still recorded');
  assert.equal(recs.filter(r => r.metadata.event_code === 'auth_refused').length, 1, 'auth refusals have their own bucket');
  const sup = recs.filter(r => r.metadata.event_code === 'audit_suppressed');
  assert.deepEqual(sup.map(r => r.unmapped.mcp.count), [13]);
});

test('a tool name that is not a string, or names no classified tool, never reaches the dispatcher or skips a gate', async () => {
  const dead = await deadUrl();
  const timers = scaledTimers(0.01);
  await withWrite(async () => {
    for (const env of [{}, { MCP_AUDIT_HEC_URL: dead, MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_FAIL_MODE: 'closed-write', MCP_AUDIT_CONFIRM_TIMEOUT_MS: '500' }]) {
      const { cfg, audit, stdout } = setup(env, { sinkDeps: { ...timers } });
      const inner = innerSpy();
      const s = await serve(cfg, audit, { inner });
      const names = [['s1_api_delete'], { toString: 's1_api_delete' }, 7, '', 'toString', 'constructor', '__proto__'];
      try {
        await captureStderr(async () => {
          for (const [i, name] of names.entries()) {
            const j = await (await post(s.base, { jsonrpc: '2.0', id: i + 1, method: 'tools/call', params: { name, arguments: { path: '/web/api/v2.1/x/1' } } })).json();
            assert.equal(j.error?.code, -32602, `${JSON.stringify(name)}: ${JSON.stringify(j)}`);
            assert.match(j.error.message, /^Tool not found/);
          }
        });
      } finally { await s.close(); }
      assert.deepEqual(inner.calls.filter(c => c.method === 'tools/call'), [], `${env.MCP_AUDIT_FAIL_MODE || 'open'}: dispatcher called`);
      const rpc = stdout.records().filter(r => r.metadata.event_code === 'rpc');
      assert.equal(rpc.length, names.length);
      for (const r of rpc) assert.deepEqual([r.unmapped.mcp.outcome, r.unmapped.mcp.writes, r.unmapped.mcp.access], ['tool_not_found', false, 'unclassified']);
      assert.equal(stdout.records().filter(r => r.metadata.event_code === 'rpc_intent').length, 0);
    }
  });
});

test('no PII in caller-chosen ids: only numbers, digit strings and UUIDs are kept; other ids, methods and undeclared argument names are hashed', () => {
  for (const env of [{}, { MCP_AUDIT_ARGS_KEY: 'a'.repeat(40) }]) {
    const { audit, stdout } = setup(env);
    const who = audit.actor({ mode: 'none' });
    const uuid = '3f2504e0-4f89-41d3-9a0c-0305e82c3301';
    for (const id of [7, '42', uuid, 'first.last-17', 'first.last@example.com']) audit.rpc(who, { method: 'ping', id, http: 200, outcome: 'ok' });
    audit.rpc(who, { method: 'first.last', id: 1, http: 200, outcome: 'method_not_found' });
    audit.rpc(who, { method: 'tools/call', id: 2, tool: 'powerquery_run', toolKnown: true, access: 'conditional', args: { query: 'q', 'first.last': 1 }, http: 200, outcome: 'ok' });
    const recs = stdout.records();
    assert.deepEqual(recs.slice(0, 3).map(r => r.api.request.uid), ['7', '42', uuid]);
    for (const r of recs.slice(3, 5)) assert.match(r.api.request.uid, /^h:[0-9a-f]{16}$/);
    assert.match(recs[5].api.operation, /^h:[0-9a-f]{16}$/);
    assert.match(recs[5].unmapped.mcp.rpc, /^h:[0-9a-f]{16}$/);
    assert.match(recs[6].unmapped.mcp.args.names, /^h:[0-9a-f]{8},query$/);
    assert.ok(!stdout.lines.join('\n').includes('first.last'), 'no caller-chosen name recorded');
  }
  // With a key the hash cannot be confirmed by guessing without it.
  const ids = [{}, { MCP_AUDIT_ARGS_KEY: 'a'.repeat(40) }].map((env) => {
    const { audit, stdout } = setup(env);
    audit.rpc(audit.actor({ mode: 'none' }), { method: 'ping', id: 'first.last-17', http: 200, outcome: 'ok' });
    return stdout.records()[0].api.request.uid;
  });
  assert.notEqual(ids[0], ids[1]);
});

test('fail-closed: closed-write refuses writes when the AI SIEM cannot confirm; closed-all refuses every call', async () => {
  const dead = await deadUrl();
  const timers = scaledTimers(0.01);
  await withWrite(async () => {
    for (const mode of ['closed-write', 'closed-all']) {
      const { cfg, audit, stdout } = setup({ MCP_AUDIT_HEC_URL: dead, MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_FAIL_MODE: mode, MCP_AUDIT_CONFIRM_TIMEOUT_MS: '500' }, { sinkDeps: { ...timers } });
      const inner = innerSpy();
      const s = await serve(cfg, audit, { inner });
      try {
        await captureStderr(async () => {
          const w = await (await post(s.base, call(1, 'uam_add_note', { alertId: '1', note: 'n' }))).json();
          assert.equal(w.result.isError, true);
          assert.equal(w.result.content[0].text, REFUSAL_TEXT);
          // Under revision 2026-07-28 the refusal is a complete result of that revision.
          const P = 'io.modelcontextprotocol/', V = '2026-07-28';
          const m = call(4, 'uam_add_note', { alertId: '1', note: 'n' });
          m.params._meta = { [`${P}protocolVersion`]: V, [`${P}clientInfo`]: { name: 't', version: '1' }, [`${P}clientCapabilities`]: {} };
          const modern = (await (await post(s.base, m, { 'mcp-protocol-version': V, 'mcp-method': 'tools/call', 'mcp-name': 'uam_add_note' })).json()).result;
          assert.deepEqual([modern.isError, modern.resultType, modern.content[0].text], [true, 'complete', REFUSAL_TEXT]);
          const r = await (await post(s.base, call(2, 'powerquery_enumerate_sources', {}))).json();
          const list = await (await post(s.base, { jsonrpc: '2.0', id: 3, method: 'tools/list' })).json();
          assert.ok(list.result.tools, 'tools/list stays open');
          if (mode === 'closed-write') assert.equal(r.result.isError, false, 'reads keep working');
          else assert.equal(r.result.content[0].text, REFUSAL_TEXT);
        });
      } finally { await s.close(); }
      const calls = inner.calls.filter(c => c.method === 'tools/call').map(c => c.params.name);
      assert.deepEqual(calls, mode === 'closed-write' ? ['powerquery_enumerate_sources'] : [], `${mode}: inner dispatch ran for ${calls}`);
      const refused = stdout.records().filter(r => r.unmapped.mcp.outcome === 'audit_unavailable_refused');
      assert.equal(refused.length, mode === 'closed-write' ? 2 : 3);
      for (const r of refused) assert.equal(r.severity_id, 4);
    }

    // With the collector up, the intent record is acknowledged before the write runs.
    const stub = await startStub();
    try {
      const { cfg, audit, stdout } = setup({ MCP_AUDIT_HEC_URL: stub.url, MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_FAIL_MODE: 'closed-write' });
      const inner = innerSpy();
      const s = await serve(cfg, audit, { inner });
      try {
        await captureStderr(async () => {
          const w = await (await post(s.base, call(1, 'uam_add_note', { alertId: '1', note: 'n' }))).json();
          assert.equal(w.result.isError, false);
        });
      } finally { await s.close(); }
      const intent = stdout.records().find(r => r.metadata.event_code === 'rpc_intent');
      const ran = inner.calls.find(c => c.method === 'tools/call');
      assert.ok(stub.ackedAt.get(intent.metadata.uid) <= ran.at, 'acknowledged before dispatch');
    } finally { await stub.close(); }
  });
});

test('sync delivery: the response waits for the acknowledgement, but never for an unhealthy sink', async () => {
  const stub = await startStub(() => ({ status: 200, body: { code: 0 }, delayMs: 300 }));
  try {
    const { cfg, audit } = setup({ MCP_AUDIT_HEC_URL: stub.url, MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_DELIVERY: 'sync' });
    const s = await serve(cfg, audit, { inner: innerSpy() });
    try {
      await captureStderr(async () => {
        const r = await post(s.base, { jsonrpc: '2.0', id: 1, method: 'ping' });
        const got = Date.now();
        assert.equal(r.status, 200);
        assert.ok(stub.requests[0]?.answeredAt && stub.requests[0].answeredAt <= got, 'answered after the collector acknowledged');
        assert.ok(stub.accepted.some(e => e.event.metadata.event_code === 'rpc'));
      });
    } finally { await s.close(); }
  } finally { await stub.close(); }

  const bad = await startStub(() => ({ status: 401, body: { code: 4 } }));
  try {
    const { cfg, audit } = setup({ MCP_AUDIT_HEC_URL: bad.url, MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_DELIVERY: 'sync', MCP_AUDIT_SYNC_TIMEOUT_MS: '3000' });
    const s = await serve(cfg, audit, { inner: innerSpy() });
    try {
      await captureStderr(async () => {
        await post(s.base, { jsonrpc: '2.0', id: 1, method: 'ping' });
        assert.ok(await waitUntil(() => audit.sink.healthy === false));
        const t0 = Date.now();
        await post(s.base, { jsonrpc: '2.0', id: 2, method: 'ping' });
        assert.ok(Date.now() - t0 < 1000, 'no wait while the sink is unhealthy');
      });
    } finally { await s.close(); }
  } finally { await bad.close(); }
});

test('shutdown: close() sends the queue with stop last; a hung collector cannot hold it past the budget', async () => {
  const stub = await startStub();
  try {
    const { audit } = setup({ MCP_AUDIT_HEC_URL: stub.url, MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_FLUSH_MS: '60000', MCP_AUDIT_BATCH_MAX: '1000' });
    const who = audit.actor({ mode: 'none' });
    for (let i = 0; i < 30; i++) audit.rpc(who, { method: 'ping', id: i, http: 200, outcome: 'ok' });
    await new Promise(r => setTimeout(r, 50));
    assert.equal(stub.requests.length, 0, 'still queued');
    const res = await audit.close(1000);
    assert.equal(res.remaining, 0);
    assert.equal(stub.accepted.length, 31);
    assert.equal(stub.accepted.at(-1).event.metadata.event_code, 'stop');
  } finally { await stub.close(); }

  const hung = await startStub(() => ({ hang: true }));
  try {
    const { audit } = setup({ MCP_AUDIT_HEC_URL: hung.url, MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_FLUSH_MS: '60000' });
    audit.rpc(audit.actor({ mode: 'none' }), { method: 'ping', id: 1, http: 200, outcome: 'ok' });
    const t0 = Date.now();
    const res = await audit.close(500);
    assert.ok(Date.now() - t0 < 1500, `close took ${Date.now() - t0} ms`);
    assert.ok(res.remaining > 0);
  } finally { await hung.close(); }
});

test('shutdown with a gap open: the trail still ends with stop, and every copy verifies', async () => {
  let down = true;
  const stub = await startStub(() => (down ? { status: 503, body: { code: 9 } } : undefined));
  try {
    const { audit, stdout } = setup({ MCP_AUDIT_HEC_URL: stub.url, MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_QUEUE_MAX: '100', MCP_AUDIT_FLUSH_MS: '100' },
      { sinkDeps: { backoffBaseMs: 10, backoffMaxMs: 20 } });
    audit.start({});
    const who = audit.actor({ mode: 'none' });
    for (let i = 0; i < 120; i++) audit.rpc(who, { method: 'ping', id: i, http: 200, outcome: 'ok' });
    await new Promise(r => setTimeout(r, 100));
    down = false;
    // A request that finishes after stop: its record is counted by a second stop.
    audit.stop({ open: 1 });
    audit.rpc(who, { method: 'ping', id: 999, http: 200, outcome: 'ok' });
    const res = await audit.close(3000);
    assert.equal(res.remaining, 0);
    const recs = stdout.records();
    const codes = recs.map(r => r.metadata.event_code);
    assert.equal(codes.at(-1), 'stop', `ends with ${codes.slice(-4)}`);
    assert.ok(codes.includes('sink_gap'));
    assert.ok(recs.at(-1).unmapped.mcp.late_records >= 2, 'the late rpc and the sink_gap are counted');
    const v = verify(recs, { copy: 'platform' });
    assert.ok(v.ok && v.instances[0].hasStop, JSON.stringify(v.instances[0]));
    const siem = verify(stub.accepted.map(e => e.event), { copy: 'siem' });
    assert.ok(siem.ok && siem.instances[0].hasStop, JSON.stringify(siem.instances[0].gaps));
    assert.equal(stub.accepted.at(-1).event.metadata.event_code, 'stop');
  } finally { await stub.close(); }

  // With room in the queue, an open gap is named before stop.
  const { audit, stdout } = setup({}, { sink: {
    enqueue: () => true, takeGap: () => ({ from: 3, to: 4 }), flush: async () => ({ remaining: 0, gap: null }), waitFor: async () => true, healthy: true,
  } });
  audit.start({});
  await audit.close(100);
  assert.deepEqual(stdout.records().map(r => r.metadata.event_code), ['start', 'sink_gap', 'stop']);
});

test('SIGTERM: the entry point records start and stop, delivers the queue and exits 0 within 10 s', async () => {
  const { spawn } = await import('node:child_process');
  const stub = await startStub();
  const probe = createServer(); probe.listen(0, '127.0.0.1'); await once(probe, 'listening');
  const port = String(probe.address().port); await new Promise(r => probe.close(r));
  try {
    const child = spawn(process.execPath, [new URL('../../http/index.js', import.meta.url).pathname], {
      env: {
        PATH: process.env.PATH, MCP_AUTH: 'none', MCP_HOST: '127.0.0.1', MCP_PORT: port, S1_KEYCHAIN: 'off',
        MCP_AUDIT_HEC_URL: stub.url, MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_FLUSH_MS: '60000', MCP_AUDIT_CLOUD: 'GCP',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = ''; let err = '';
    child.stdout.on('data', c => { out += c; });
    child.stderr.on('data', c => { err += c; });
    const exited = new Promise(res => child.on('exit', (code) => res(code)));
    assert.ok(await waitUntil(() => /Audit trail: stdout and AI SIEM/.test(err) && out.includes('"start"'), 10000), err);
    const r = await post(`http://127.0.0.1:${port}`, { jsonrpc: '2.0', id: 1, method: 'ping' });
    assert.equal(r.status, 200);
    const t0 = Date.now();
    child.kill('SIGTERM');
    const code = await exited;
    assert.equal(code, 0);
    assert.ok(Date.now() - t0 < 10000);
    const recs = out.trim().split('\n').map(l => JSON.parse(l).record);
    assert.equal(recs[0].metadata.event_code, 'start');
    assert.equal(recs.at(-1).metadata.event_code, 'stop');
    assert.ok(recs.some(x => x.metadata.event_code === 'rpc'));
    assert.deepEqual(stub.accepted.map(e => e.event.metadata.sequence), recs.map(x => x.metadata.sequence));
    assert.ok(verify(recs).instances[0].hasStop);
    assert.ok(verify(recs).ok);
    assert.ok(!err.includes(TEST_KEY) && !out.includes(TEST_KEY));
  } finally { await stub.close(); }
});

test('config: invalid values stop the server, naming the variable, never echoing a value', () => {
  const base = { MCP_PORT: '1', MCP_AUTH: 'none' };
  const bad = {
    MCP_AUDIT: 'maybe', MCP_AUDIT_SIEM: 'sometimes', MCP_AUDIT_FAIL_MODE: 'closed', MCP_AUDIT_DELIVERY: 'later',
    MCP_AUDIT_ARGS: 'all', MCP_AUDIT_CALLER: 'name', MCP_AUDIT_CLIENT_IP: 'yes', MCP_AUDIT_CLOUD: 'other',
    MCP_AUDIT_FLUSH_MS: '50', MCP_AUDIT_BATCH_MAX: '0', MCP_AUDIT_QUEUE_MAX: '99', MCP_AUDIT_CONFIRM_TIMEOUT_MS: '100',
    MCP_AUDIT_SYNC_TIMEOUT_MS: '99999', MCP_AUDIT_DRAIN_MS: '-1', MCP_AUDIT_SHUTDOWN_MS: '1', MCP_AUDIT_CHECKPOINT_SEC: '4000',
    MCP_AUDIT_AUTH_FAIL_PER_MIN: '0', MCP_AUDIT_RECORD_MAX: '100', MCP_AUDIT_DATASOURCE_NAME: 'bad/name', MCP_AUDIT_ARGS_KEY: 'short',
    MCP_AUDIT_HEC_TOKEN: 'short',
  };
  for (const [k, v] of Object.entries(bad)) assert.throws(() => loadConfig({ ...base, [k]: v }), new RegExp(k), k);
  assert.throws(() => loadConfig({ ...base, MCP_AUDIT_SIEM: 'on' }), /MCP_AUDIT_SIEM=on needs/);
  assert.throws(() => loadConfig({ ...base, MCP_AUDIT_SIEM: 'on', MCP_AUDIT_HEC_URL: 'https://ingest.example.test' }), /MCP_AUDIT_SIEM=on needs/);
  assert.throws(() => loadConfig({ ...base, MCP_AUDIT_FAIL_MODE: 'closed-write' }), /needs the AI SIEM sink/);
  assert.throws(() => loadConfig({ ...base, MCP_AUDIT_HEC_URL: 'http://ingest.example.test' }), /MCP_AUDIT_HEC_URL/);
  assert.throws(() => loadConfig({ ...base, MCP_AUDIT_HEC_URL: 'https://ingest.example.test/services/collector' }), /no path/);
  assert.throws(() => loadConfig({ ...base, MCP_AUDIT_HEC_URL: 'https://ingest.example.test\nx' }), /line breaks/);
  assert.throws(() => loadConfig({ ...base, MCP_AUDIT_HEC_URL: 'https://user:secret-value@ingest.example.test' }), // trufflehog:ignore
    (e) => /MCP_AUDIT_HEC_URL/.test(e.message) && !e.message.includes('secret-value'));
  assert.throws(() => loadConfig({ ...base, MCP_AUDIT_HEC_URL: 'not a url secret-value' }), (e) => !e.message.includes('secret-value'));

  // Defaults, and the AI SIEM is on whenever a URL and key resolve.
  const d = loadConfig(base).audit;
  assert.deepEqual([d.enabled, d.siem, d.failMode, d.delivery, d.argsMode, d.callerMode, d.clientIp, d.dataSourceName], [true, 'off', 'open', 'async', 'summary', 'id', 'off', 'SelfHosted SecOps MCP Audit Logs']);
  const on = loadConfig({ ...base, MCP_AUDIT_HEC_URL: 'https://ingest.example.test/', MCP_AUDIT_HEC_TOKEN: TEST_KEY });
  assert.deepEqual([on.audit.siem, on.audit.hecUrl, on.audit.hecHost, on.audit.hecKeyShared], ['on', 'https://ingest.example.test', 'ingest.example.test', false]);
  assert.ok(!JSON.stringify(on).includes(TEST_KEY), 'the key is not enumerable');
  assert.equal(on.audit.hecToken, TEST_KEY);
  assert.equal(loadConfig({ ...base, MCP_AUDIT_HEC_URL: 'http://127.0.0.1:9', MCP_AUDIT_HEC_TOKEN: TEST_KEY }).audit.siem, 'on');

  // Fallback to S1_HEC_*; a shared key with write enabled is flagged.
  const fb = loadConfig({ ...base, S1_HEC_INGEST_URL: 'https://ingest.example.test', S1_HEC_TOKEN: TEST_KEY });
  assert.deepEqual([fb.audit.siem, fb.audit.hecKeyShared], ['on', false]);
  const shared = loadConfig({ ...base, S1_HEC_INGEST_URL: 'https://ingest.example.test', S1_HEC_TOKEN: TEST_KEY, S1_READ_ONLY: 'false' });
  assert.equal(shared.audit.hecKeyShared, true);
  assert.match(shared.audit.warnings.join(' '), /same Log Write Key as S1_HEC_TOKEN/);
  const own = loadConfig({ ...base, S1_HEC_INGEST_URL: 'https://ingest.example.test', S1_HEC_TOKEN: TEST_KEY, MCP_AUDIT_HEC_TOKEN: `${TEST_KEY}-audit`, S1_READ_ONLY: 'false' });
  assert.equal(own.audit.hecKeyShared, false);
  // A fallback URL only the tools use never stops the server.
  const odd = loadConfig({ ...base, S1_HEC_INGEST_URL: 'https://ingest.example.test/some/path', S1_HEC_TOKEN: TEST_KEY });
  assert.equal(odd.audit.siem, 'off');
  assert.match(odd.audit.warnings.join(' '), /stdout only/);
  assert.equal(loadConfig({ ...base, MCP_AUDIT_SIEM: 'off', MCP_AUDIT_HEC_URL: 'https://ingest.example.test', MCP_AUDIT_HEC_TOKEN: TEST_KEY }).audit.siem, 'off');
  // Shutdown budgets over 9 s move the hard exit past 9.5 s: a warning on every platform.
  assert.equal(loadConfig(base).audit.warnings.length, 0);
  const long = loadConfig({ ...base, MCP_AUDIT_DRAIN_MS: '10000', MCP_AUDIT_SHUTDOWN_MS: '15000' });
  assert.match(long.audit.warnings.join(' '), /up to 25500 ms \(the larger of MCP_AUDIT_DRAIN_MS and MCP_SHUTDOWN_GRACE_MS, plus MCP_AUDIT_SHUTDOWN_MS\)\. Set the platform's shutdown grace period above that\.$/);
  assert.match(loadConfig({ ...base, MCP_AUDIT_DRAIN_MS: '5000', MCP_AUDIT_SHUTDOWN_MS: '5000', K_SERVICE: 'svc' }).audit.warnings.join(' '), /Cloud Run allows 10 seconds/);
  // A key that ends in a newline is trimmed, and gives the same fingerprint key.
  assert.deepEqual(loadConfig({ ...base, MCP_AUDIT_ARGS_KEY: `${'z'.repeat(32)}\n` }).audit.argsKey, Buffer.from('z'.repeat(32)));
  assert.throws(() => loadConfig({ ...base, MCP_AUDIT_ARGS_KEY: ` ${'z'.repeat(30)} ` }), /MCP_AUDIT_ARGS_KEY: expected at least 32 characters/);

  // The secrets file accepts the audit secrets.
  assert.deepEqual(parseSecrets(`MCP_AUDIT_HEC_TOKEN=${TEST_KEY}\nMCP_AUDIT_ARGS_KEY=${'z'.repeat(32)}\n`), { MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_ARGS_KEY: 'z'.repeat(32) });
  assert.deepEqual(parseSecrets('MCP_AUDIT_HEC_URL=https://ingest.example.test\nMCP_AUDIT_SIEM=on\n'), { MCP_AUDIT_HEC_URL: 'https://ingest.example.test', MCP_AUDIT_SIEM: 'on' });
  const dir = mkdtempSync(join(tmpdir(), 'audit-secrets-'));
  try {
    const f = join(dir, 's1.env');
    writeFileSync(f, `MCP_AUDIT_HEC_TOKEN=${TEST_KEY}\n`, { mode: 0o600 });
    const env = { ...base, MCP_AUDIT_HEC_URL: 'https://ingest.example.test' };
    assert.equal(loadSecretsFile(f, env), 1);
    assert.equal(loadConfig(env).audit.siem, 'on');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('size cap: a long argument in full mode is cut so the line fits MCP_AUDIT_RECORD_MAX', () => {
  for (const max of [4096, 12288]) {
    const { audit, stdout } = setup({ MCP_AUDIT_ARGS: 'full', MCP_AUDIT_RECORD_MAX: String(max), MCP_AUDIT_ARGS_KEY: 'a'.repeat(40) });
    audit.rpc(audit.actor({ mode: 'none' }), { method: 'tools/call', tool: 'powerquery_run', access: 'conditional', writes: false, args: { query: 'q'.repeat(20 * 1024) }, outcome: 'ok', http: 200 });
    const line = stdout.lines[0];
    assert.ok(Buffer.byteLength(line) + 1 <= max, `line is ${Buffer.byteLength(line)} bytes for a cap of ${max}`);
    const r = JSON.parse(line).record;
    assert.equal(r.unmapped.mcp.args.truncated, true);
    assert.ok(r.unmapped.mcp.args.full.length > 100);
    assert.ok(verify([r]).instances[0].mismatches.length === 0);
  }
});

test('checkpoint only after activity; client IP is off by default and truncated on request', () => {
  const { audit, stdout } = setup({});
  assert.equal(audit.checkpoint(), null);
  audit.rpc(audit.actor({ mode: 'none' }), { method: 'ping', id: 1, http: 200, outcome: 'ok' });
  assert.ok(audit.checkpoint());
  assert.equal(audit.checkpoint(), null, 'an idle instance writes nothing');
  assert.equal(stdout.records()[1].metadata.event_code, 'checkpoint');
  const req = { headers: {}, socket: { remoteAddress: '::ffff:198.51.100.23' } };
  assert.equal(audit.clientIp(req), '');
  assert.equal(setup({ MCP_AUDIT_CLIENT_IP: 'truncate' }).audit.clientIp(req), '198.51.100.0');
  assert.equal(setup({ MCP_AUDIT_CLIENT_IP: 'truncate' }).audit.clientIp({ headers: {}, socket: { remoteAddress: '2001:db8:1:2::5' } }), '2001:db8:1::');
  assert.equal(setup({ MCP_AUDIT_CLIENT_IP: 'full', MCP_TRUST_PROXY: 'true' }).audit.clientIp({ headers: { 'x-forwarded-for': '192.0.2.1, 198.51.100.9' }, socket: {} }), '198.51.100.9');
});

test('a delete names every workflow it was asked to delete, on the intent and the result', async () => {
  await withWrite(async () => {
    const { cfg, audit, stdout } = setup();
    const inner = async (m, p, id) => ({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: 'ran' }], isError: false } });
    const s = await serve(cfg, audit, { inner });
    const uuid = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
    const many = Array.from({ length: 40 }, (_, i) => uuid(i));
    try {
      await post(s.base, call(1, 'ha_delete_workflow', { workflowIds: [uuid(1), uuid(2)], siteIds: ['5', 6] }));
      await post(s.base, call(2, 'ha_delete_workflow', { workflowIds: many }));
      await post(s.base, call(3, 'ha_delete_workflow', { workflowIds: [] }));
      await post(s.base, call(4, 'ha_delete_workflow', { workflowIds: [{ id: 'x' }] }));
    } finally { await s.close(); }
    await new Promise(r => setTimeout(r, 20));
    const recs = stdout.records();
    for (const code of ['rpc_intent', 'rpc']) {
      const t = (id) => recs.find(r => r.metadata.event_code === code && r.api.request.uid === String(id)).unmapped.mcp.args.targets;
      assert.deepEqual(t(1), { workflowIds: `${uuid(1)},${uuid(2)}`, siteIds: '5,6' });
      const parts = t(2).workflowIds.split(',');
      const rest = Number(parts.pop().slice(1));
      assert.deepEqual(parts, many.slice(0, parts.length), 'only whole ids are kept');
      assert.equal(parts.length + rest, many.length, 'the rest are counted');
      assert.ok(t(2).workflowIds.length <= 1010);
      assert.equal(t(3), undefined);
      assert.equal(t(4), undefined);
    }
  });
});

test('a read caller\'s refused write records no intent and an outcome of write_refused', async () => {
  const before = process.env.S1_READ_ONLY;
  process.env.S1_READ_ONLY = 'false';
  try {
    const K = 'r'.repeat(40), W = 'w'.repeat(40);
    const { cfg, audit, stdout } = setup({ MCP_AUTH: 'bearer', MCP_BEARER_TOKENS: K, MCP_WRITE_BEARER_TOKENS: W });
    const inner = async (m, p, id) => ({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: 'ran' }], isError: false } });
    const s = await serve(cfg, audit, { inner });
    try {
      await post(s.base, call(1, 'sdl_delete_file', { path: '/x' }), { authorization: `Bearer ${K}` });
      await post(s.base, call(2, 'sdl_delete_file', { path: '/x' }), { authorization: `Bearer ${W}` });
    } finally { await s.close(); }
    await new Promise(r => setTimeout(r, 20));
    const recs = stdout.records();
    const intents = recs.filter(r => r.metadata.event_code === 'rpc_intent').map(r => r.api.request.uid);
    assert.deepEqual(intents, ['2'], 'only the writer\'s call records an intent');
    const refused = recs.find(r => r.metadata.event_code === 'rpc' && r.api.request.uid === '1');
    assert.equal(refused.unmapped.mcp.outcome, 'write_refused');
    assert.equal(refused.severity_id, 3);
  } finally { if (before === undefined) delete process.env.S1_READ_ONLY; else process.env.S1_READ_ONLY = before; }
});
