// Offline tests for MCP revision 2026-07-28 on the remote edition (one request per call, no
// handshake), for the reply to a signed-in person without access, and for the dev tunnel scripts.
process.env.S1_KEYCHAIN = 'off';
delete process.env.S1_READ_ONLY;
delete process.env.S1_CONSOLE_URL;
delete process.env.S1_CONSOLE_API_TOKEN;

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { existsSync, readFileSync } from 'node:fs';

const { loadConfig } = await import('../../http/lib/config.js');
const { createHandler, SUPPORTED_PROTOCOL_VERSIONS, NO_ACCESS_TEXT } = await import('../../http/lib/mcp-http.js');
const { AuthError } = await import('../../http/lib/jwt-common.js');
const { safeMethod } = await import('../../http/lib/audit.js');
const { ALL_TOOLS } = await import('../../lib/server-core.js');

const V = '2026-07-28';
const P = 'io.modelcontextprotocol/';
const META = { [`${P}protocolVersion`]: V, [`${P}clientInfo`]: { name: 't', version: '1' }, [`${P}clientCapabilities`]: {} };

async function serve(env = {}, deps = {}) {
  const srv = createServer(createHandler(loadConfig({ MCP_PORT: '1', MCP_AUTH: 'none', ...env }), deps));
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  const url = `http://127.0.0.1:${srv.address().port}/mcp`;
  return {
    raw: (body, headers = {}) => fetch(url, { method: 'POST', body: JSON.stringify(body), headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers } }),
    // A well-formed request; `headers` and `meta` override parts of it, and undefined drops one.
    async call(method, params = {}, { headers = {}, meta = META, id = 1 } = {}) {
      const name = params.name ?? params.uri;
      const h = { 'mcp-protocol-version': V, 'mcp-method': method, ...(name ? { 'mcp-name': name } : {}), ...headers };
      for (const k of Object.keys(h)) if (h[k] === undefined) delete h[k];
      const r = await this.raw({ jsonrpc: '2.0', id, method, params: { ...params, ...(meta ? { _meta: meta } : {}) } }, h);
      return { status: r.status, body: await r.json() };
    },
    close: () => new Promise(res => { srv.closeAllConnections(); srv.close(res); }),
  };
}
const withServer = async (fn, env, deps) => { const s = await serve(env, deps); try { await fn(s); } finally { await s.close(); } };

test('a tool call needs one request: no initialize first', () => withServer(async (s) => {
  const { status, body } = await s.call('tools/call', { name: 's1_api_search_endpoints', arguments: { query: 'agents' } });
  assert.equal(status, 200);
  assert.equal(body.result.resultType, 'complete');
  assert.equal(body.result.isError, false);
  assert.match(body.result.content[0].text, /agents/);
  assert.equal(body.result._meta[`${P}serverInfo`].name, 's1-secops-mcp-server');
  assert.equal(body.result.ttlMs, undefined, 'a tool result is never cacheable');
}));

test('server/discover lists the versions, and list results say how long they stay fresh', () => withServer(async (s) => {
  const d = (await s.call('server/discover')).body.result;
  assert.deepEqual(d.supportedVersions, SUPPORTED_PROTOCOL_VERSIONS);
  assert.equal(d.supportedVersions[0], V);
  assert.deepEqual(Object.keys(d.capabilities).sort(), ['prompts', 'resources', 'tools']);
  assert.match(d.instructions, /read-only/i);
  for (const [m, p] of [['server/discover'], ['tools/list'], ['resources/list'], ['resources/templates/list'], ['prompts/list'], ['resources/read', { uri: 'sentinelone://soc-context' }]]) {
    const { status, body } = await s.call(m, p);
    assert.equal(status, 200, m);
    assert.deepEqual([body.result.resultType, body.result.cacheScope, body.result.ttlMs > 0], ['complete', 'private', true], m);
  }
}));

test('the remote tool policy applies to both kinds of client alike', () => withServer(async (s) => {
  const modern = (await s.call('tools/list')).body.result.tools;
  const legacy = (await (await s.raw({ jsonrpc: '2.0', id: 1, method: 'tools/list' })).json()).result.tools;
  assert.deepEqual(modern, legacy);
  const hidden = await s.call('tools/call', { name: 's1_api_download', arguments: {} });
  assert.equal(hidden.body.error.code, -32602);
  const write = await s.call('tools/call', { name: 's1_api_post', arguments: { path: '/web/api/v2.1/x', body: {} } });
  assert.ok(write.body.error || write.body.result.isError, 'a write on a read-only server is refused');
}));

test('headers that do not match the body are refused with 400 and -32020', () => withServer(async (s) => {
  const tool = { name: 's1_api_search_endpoints', arguments: { query: 'agents' } };
  for (const headers of [
    { 'mcp-protocol-version': undefined }, { 'mcp-protocol-version': '2025-06-18' },
    { 'mcp-method': undefined }, { 'mcp-method': 'tools/list' }, { 'mcp-method': 'TOOLS/CALL' },
    { 'mcp-name': undefined }, { 'mcp-name': 'powerquery_run' }, { 'mcp-name': `=?base64?${Buffer.from('powerquery_run').toString('base64')}?=` },
  ]) {
    const { status, body } = await s.call('tools/call', tool, { headers, id: 9 });
    assert.deepEqual([status, body.error?.code, body.id], [400, -32020, 9], JSON.stringify(headers));
    assert.ok(!JSON.stringify(body).includes('powerquery_run'), 'the header value is not repeated');
  }
  const ok = await s.call('tools/call', tool, { headers: { 'mcp-name': `=?base64?${Buffer.from(tool.name).toString('base64')}?=` } });
  assert.equal(ok.status, 200);
  const metaOther = await s.call('tools/list', {}, { meta: { ...META, [`${P}protocolVersion`]: '2099-01-01' } });
  assert.deepEqual([metaOther.status, metaOther.body.error.code], [400, -32020]);
}));

test('a call without an id is refused and never runs; a notification needs no id', async () => {
  const ran = [];
  const deps = { inner: async (method) => { ran.push(method); return null; } };
  await withServer(async (s) => {
    const headers = { 'mcp-protocol-version': V, 'mcp-method': 'tools/list', 'mcp-name': 'nothing' };
    for (const method of ['tools/call', 'resources/read', 'tools/list']) {
      const r = await s.raw({ jsonrpc: '2.0', method, params: { name: 's1_api_post', arguments: { path: '/web/api/v2.1/x', body: {} }, _meta: META } }, headers);
      assert.deepEqual([r.status, (await r.json()).error.code], [400, -32600], method);
    }
    assert.deepEqual(ran, []);
    assert.equal((await s.raw({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 1 } }, headers)).status, 202);
    assert.deepEqual(ran, ['notifications/cancelled']);
  }, {}, deps);
});

test('the audit trail names server/discover instead of hashing it', () => {
  assert.equal(safeMethod('server/discover'), 'server/discover');
  assert.notEqual(safeMethod('server/made-up'), 'server/made-up');
});

test('a request without the required _meta, with a bad id or in a batch is refused with 400', () => withServer(async (s) => {
  for (const meta of [null, {}, { [`${P}protocolVersion`]: V }, { ...META, [`${P}clientCapabilities`]: 'x' }]) {
    const { status, body } = await s.call('tools/list', {}, { meta });
    assert.deepEqual([status, body.error.code], [400, -32602], JSON.stringify(meta));
  }
  for (const id of [null, 1.5, {}]) assert.equal((await s.call('tools/list', {}, { id })).status, 400, JSON.stringify(id));
  const batch = await s.raw([{ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: META } }], { 'mcp-protocol-version': V, 'mcp-method': 'tools/list' });
  assert.equal(batch.status, 400);
}));

test('a method the revision does not have is 404 with -32601, and a missing resource is -32602', () => withServer(async (s) => {
  for (const m of ['initialize', 'ping', 'logging/setLevel', 'subscriptions/listen', 'toString']) {
    const { status, body } = await s.call(m);
    assert.deepEqual([status, body.error.code], [404, -32601], m);
  }
  for (const uri of ['sentinelone://nope', 'sentinelone://credentials-status']) {
    const { error } = (await s.call('resources/read', { uri })).body;
    assert.deepEqual([error.code, error.data], [-32602, { uri }]);
  }
  const note = await s.raw({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 1 } }, { 'mcp-protocol-version': V });
  assert.equal(note.status, 202);
}));

test('initialize still works for every client, and never offers the revision without a handshake', () => withServer(async (s) => {
  for (const headers of [{}, { 'mcp-protocol-version': V }]) {
    const r = await s.raw({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: V, capabilities: {} } }, headers);
    assert.equal(r.status, 200);
    const { result } = await r.json();
    assert.equal(result.protocolVersion, '2025-06-18');
    assert.equal(result.resultType, undefined);
  }
  const ping = await s.raw({ jsonrpc: '2.0', id: 2, method: 'ping' }, { 'mcp-protocol-version': '2025-06-18' });
  assert.deepEqual(await ping.json(), { jsonrpc: '2.0', id: 2, result: {} });
}));

test('60 calls fit in a limit of 60 messages a minute', () => withServer(async (s) => {
  const codes = [];
  for (let i = 0; i < 61; i++) codes.push((await s.call('tools/call', { name: 's1_api_search_endpoints', arguments: { query: 'agents' } })).status);
  assert.deepEqual([codes.filter(c => c === 200).length, codes[60]], [60, 429]);
}, { MCP_RATE_LIMIT_PER_MIN: '60' }));

test('a signed-in person without access is told what to do; other refusals keep the OAuth body', async () => {
  const refuseWith = (opts) => ({ authenticate: async () => { throw Object.assign(new AuthError('caller is not in an allowed group', opts), { who: { subject: '00uuser1' } }); } });
  await withServer(async (s) => {
    const r = await s.raw({ jsonrpc: '2.0', id: 1, method: 'ping' });
    const body = await r.json();
    assert.equal(r.status, 403);
    assert.equal(body.jsonrpc, '2.0');
    assert.equal(body.error.message, NO_ACCESS_TEXT);
    const challenge = r.headers.get('www-authenticate');
    assert.match(challenge, /^Bearer error="insufficient_scope", error_description="You are signed in, [^"]+"/);
    assert.ok(!`${JSON.stringify(body)} ${challenge}`.includes('00uuser1'));
  }, {}, refuseWith({ status: 403, error: 'insufficient_scope', noAccess: true }));
  await withServer(async (s) => {
    const r = await s.raw({ jsonrpc: '2.0', id: 1, method: 'ping' });
    assert.deepEqual([r.status, (await r.json()).error], [403, 'insufficient_scope']);
  }, {}, refuseWith({ status: 403, error: 'insufficient_scope' }));
});

test('the s1_api_post description states facts instead of giving the client orders', () => {
  const d = ALL_TOOLS.find(t => t.name === 's1_api_post').description;
  assert.ok(!/\b(NEVER|ALWAYS|MUST)\b|python3|Before calling/.test(d), d);
  assert.match(d, /s1_api_search_endpoints/);
  assert.match(d, /s1_api_describe_endpoint/);
});

test('the dev tunnel scripts keep the public Host and Origin on new and existing ports', () => {
  for (const f of ['studio-tunnel.sh', 'studio-tunnel.ps1']) {
    const path = new URL(`../../../remote/install/${f}`, import.meta.url);
    if (!existsSync(path)) continue;
    const lines = readFileSync(path, 'utf8').split('\n').filter(l => /devtunnel port (create|update) /.test(l));
    assert.equal(lines.length, 2, f);
    for (const l of lines) assert.match(l, /--host-header unchanged --origin-header unchanged/, f);
  }
});
