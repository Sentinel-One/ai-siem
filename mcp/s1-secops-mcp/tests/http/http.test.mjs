// Offline tests for the HTTPS front end. No network beyond 127.0.0.1, no tenant.
process.env.S1_KEYCHAIN = 'off';
delete process.env.S1_READ_ONLY;
delete process.env.S1_CONSOLE_URL;
delete process.env.S1_CONSOLE_API_TOKEN;

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { generateKeyPairSync, createSign } from 'node:crypto';
import { once } from 'node:events';

const { loadConfig } = await import('../../http/lib/config.js');
const { createHandler, createRemoteDispatch, SUPPORTED_PROTOCOL_VERSIONS, HANDSHAKE_PROTOCOL_VERSIONS } = await import('../../http/lib/mcp-http.js');
const { createEntraValidator } = await import('../../http/lib/entra-jwt.js');
const { remoteSchema, refusePathArgs, rewriteAdvice, REMOTE_HOW_TO_ENABLE } = await import('../../http/lib/remote-policy.js');
const { HOW_TO_ENABLE, WRITE_TOOLS } = await import('../../lib/access.js');
const { ALL_TOOLS } = await import('../../lib/server-core.js');

const KEY = 'k'.repeat(40);
const TENANT = '00000000-0000-0000-0000-000000000001';

async function serve(cfgEnv, deps) {
  const cfg = loadConfig({ MCP_PORT: '1', ...cfgEnv });
  const srv = createServer(createHandler(cfg, deps));
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  const base = `http://127.0.0.1:${srv.address().port}`;
  return { cfg, base, close: () => new Promise(r => srv.close(r)) };
}

function post(base, body, headers = {}) {
  return fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

const INIT = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } } };

test('config fails closed', () => {
  assert.throws(() => loadConfig({ MCP_AUTH: 'none', MCP_HOST: '0.0.0.0' }), /loopback/);
  assert.throws(() => loadConfig({ MCP_AUTH: 'bearer' }), /MCP_BEARER_TOKENS/);
  assert.throws(() => loadConfig({ MCP_AUTH: 'bearer', MCP_BEARER_TOKENS: 'short' }), /32 characters/);
  assert.throws(() => loadConfig({ MCP_AUTH: 'entra', MCP_ENTRA_TENANT_ID: 'contoso.com' }), /directory id/);
  assert.throws(() => loadConfig({ MCP_AUTH: 'entra', MCP_ENTRA_TENANT_ID: TENANT, MCP_ENTRA_AUDIENCE: 'api://x' }), /SCOPES or MCP_ENTRA_REQUIRED_ROLES/);
  assert.throws(() => loadConfig({ MCP_AUTH: 'magic' }), /entra, okta, bearer or none/);
  // Entra must name which client apps (or app roles) may call: a scope alone admits any app in the tenant.
  assert.throws(() => loadConfig({ MCP_AUTH: 'entra', MCP_ENTRA_TENANT_ID: TENANT, MCP_ENTRA_AUDIENCE: 'api://x', MCP_ENTRA_REQUIRED_SCOPES: 'mcp.access' }), /ALLOWED_CLIENT_IDS.*REQUIRED_ROLES/);
  assert.ok(loadConfig({ MCP_AUTH: 'entra', MCP_ENTRA_TENANT_ID: TENANT, MCP_ENTRA_AUDIENCE: 'api://x', MCP_ENTRA_REQUIRED_ROLES: 'MCP.Use' }));
  // The default is Entra ID, so an unconfigured server refuses to start rather than run open.
  assert.throws(() => loadConfig({}), /MCP_ENTRA_TENANT_ID/);
  assert.equal(loadConfig({ MCP_AUTH: 'none' }).host, '127.0.0.1');
});

test('MCP_PUBLIC_URL must be https://host[:port]', () => {
  const pub = (v) => loadConfig({ MCP_AUTH: 'none', MCP_PUBLIC_URL: v }).publicUrl;
  assert.equal(pub(''), '');
  assert.equal(pub('https://MCP.example.test:8443/'), 'https://mcp.example.test:8443');
  assert.equal(pub('https://mcp.example.test:443'), 'https://mcp.example.test');
  assert.equal(pub('http://127.0.0.1:18080'), 'http://127.0.0.1:18080');
  for (const bad of ['mcp.example.test', 'http://mcp.example.test', 'ftp://mcp.example.test']) {
    assert.throws(() => pub(bad), /MCP_PUBLIC_URL: expected https:\/\/host\[:port\]/);
  }
  for (const bad of ['https://mcp.example.test/mcp', 'https://mcp.example.test/?a=1', 'https://mcp.example.test/#x']) {
    assert.throws(() => pub(bad), /no path or query/);
  }
  // A user name or password is refused without echoing the value.
  assert.throws(() => pub('https://user:secret-value@mcp.example.test'), (e) => /user name or password/.test(e.message) && !e.message.includes('secret-value')); // trufflehog:ignore
  for (const bad of ['https://user:secret-value@bad host', 'user:secret-value@mcp.example.test', 'ftp://user:secret-value@h.test']) { // trufflehog:ignore
    assert.throws(() => pub(bad), (e) => /MCP_PUBLIC_URL/.test(e.message) && !e.message.includes('secret-value'));
  }
  assert.throws(() => pub('https://mcp.example.test.'), /trailing dot/);
});

test('bearer: refuses without key, accepts header and x-api-key, never echoes the key', async () => {
  const s = await serve({ MCP_AUTH: 'bearer', MCP_BEARER_TOKENS: KEY });
  try {
    let r = await post(s.base, INIT);
    assert.equal(r.status, 401);
    assert.match(r.headers.get('www-authenticate'), /^Bearer/);
    r = await post(s.base, INIT, { authorization: `Bearer ${'x'.repeat(40)}` });
    assert.equal(r.status, 401);
    assert.ok(!(await r.text()).includes('x'.repeat(40)));
    r = await post(s.base, INIT, { authorization: `Bearer ${KEY}` });
    assert.equal(r.status, 200);
    r = await post(s.base, INIT, { 'x-api-key': KEY });
    assert.equal(r.status, 200);
  } finally { await s.close(); }
});

test('a client newer than this server negotiates down instead of being refused', async () => {
  const s = await serve({ MCP_AUTH: 'none' });
  try {
    const newer = { 'mcp-protocol-version': '2099-01-01' };
    const init = await post(s.base, { ...INIT, params: { ...INIT.params, protocolVersion: '2099-01-01' } }, newer);
    assert.equal(init.status, 200);
    assert.equal((await init.json()).result.protocolVersion, HANDSHAKE_PROTOCOL_VERSIONS[0]);

    // After initialize the header binds, and the refusal lists what the client can retry with.
    for (const method of ['tools/list', 'server/discover']) {
      const r = await post(s.base, { jsonrpc: '2.0', id: 7, method }, newer);
      assert.equal(r.status, 400);
      assert.deepEqual(await r.json(), {
        jsonrpc: '2.0', id: 7,
        error: { code: -32022, message: 'Unsupported protocol version', data: { supported: SUPPORTED_PROTOCOL_VERSIONS, requested: '2099-01-01' } },
      });
    }
    // An initialize inside a batch does not lift the check, and a junk value is not echoed.
    const batch = await post(s.base, [INIT], { 'mcp-protocol-version': '<b>x</b>' });
    assert.equal(batch.status, 400);
    const body = await batch.json();
    assert.equal(body.id, null);
    assert.equal(body.error.data.requested, 'invalid');
  } finally { await s.close(); }
});

test('initialize negotiates the protocol version and replaces the instructions', async () => {
  const s = await serve({ MCP_AUTH: 'none' });
  try {
    for (const v of HANDSHAKE_PROTOCOL_VERSIONS) {
      const r = await (await post(s.base, { ...INIT, params: { ...INIT.params, protocolVersion: v } })).json();
      assert.equal(r.result.protocolVersion, v);
    }
    const r = await (await post(s.base, { ...INIT, params: { ...INIT.params, protocolVersion: '2099-01-01' } })).json();
    assert.equal(r.result.protocolVersion, HANDSHAKE_PROTOCOL_VERSIONS[0]);
    assert.match(r.result.instructions, /READ-ONLY/);
    assert.match(r.result.instructions, /It is READ-ONLY/);
    assert.doesNotMatch(r.result.instructions, /Claude Desktop|launch\.sh/);
  } finally { await s.close(); }
});

test('transport rules: 202 for notifications, batch, 405, 404, 415, 413, bad version, origin, health', async () => {
  const s = await serve({ MCP_AUTH: 'none', MCP_MAX_BODY_BYTES: '2048', MCP_ALLOWED_ORIGINS: 'http://localhost:6274' });
  try {
    assert.equal((await post(s.base, { jsonrpc: '2.0', method: 'notifications/initialized' })).status, 202);
    const b = await (await post(s.base, [{ jsonrpc: '2.0', id: 1, method: 'ping' }, { jsonrpc: '2.0', id: 2, method: 'ping' }])).json();
    assert.equal(b.length, 2);
    assert.equal((await fetch(`${s.base}/mcp`)).status, 405);
    assert.equal((await fetch(`${s.base}/nope`)).status, 404);
    assert.equal((await post(s.base, INIT, { 'content-type': 'text/plain' })).status, 415);
    assert.equal((await post(s.base, 'x'.repeat(5000))).status, 413);
    assert.equal((await post(s.base, '{bad')).status, 400);
    assert.equal((await post(s.base, { jsonrpc: '2.0', id: 1, method: 'ping' }, { 'mcp-protocol-version': '1999-01-01' })).status, 400);
    assert.equal((await post(s.base, INIT, { origin: 'https://evil.example' })).status, 403);
    const ok = await post(s.base, INIT, { origin: 'http://localhost:6274' });
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get('access-control-allow-origin'), 'http://localhost:6274');
    assert.equal((await fetch(`${s.base}/healthz`)).status, 200);
    const rz = await fetch(`${s.base}/readyz`);
    assert.equal(rz.status, 503);
    assert.deepEqual(Object.keys(await rz.json()), ['ready']);
  } finally { await s.close(); }
});

test('rate limit per caller', async () => {
  const s = await serve({ MCP_AUTH: 'none', MCP_RATE_LIMIT_PER_MIN: '2' });
  try {
    const codes = [];
    for (let i = 0; i < 3; i++) codes.push((await post(s.base, { jsonrpc: '2.0', id: i, method: 'ping' })).status);
    assert.deepEqual(codes, [200, 200, 429]);
  } finally { await s.close(); }
});

test('tools/list: read-only hides write tools, no path arguments, no multi-type arrays', async () => {
  const d = createRemoteDispatch({ toolAllowlist: [], listWriteTools: false });
  const r = await d('tools/list', {}, 1);
  const names = r.result.tools.map(t => t.name);
  for (const w of WRITE_TOOLS) assert.ok(!names.includes(w), `${w} listed in read-only mode`);
  assert.ok(!names.includes('s1_api_download'), 's1_api_download only writes to the server disk');
  for (const t of r.result.tools) {
    const props = Object.keys(t.inputSchema.properties || {});
    for (const p of ['outputFile', 'outputDir', 'inputFile', 'repoDir', 'deploymentsFile']) assert.ok(!props.includes(p), `${t.name}.${p}`);
    assert.ok(!JSON.stringify(t.inputSchema).includes('"type":['), `${t.name} has a type array`);
  }
  const all = await createRemoteDispatch({ toolAllowlist: [], listWriteTools: true })('tools/list', {}, 1);
  assert.ok(all.result.tools.length > r.result.tools.length);
  const only = await createRemoteDispatch({ toolAllowlist: ['powerquery_run'], listWriteTools: false })('tools/list', {}, 1);
  assert.deepEqual(only.result.tools.map(t => t.name), ['powerquery_run']);
});

test('tools/call: path arguments and hidden tools are refused before any request', async () => {
  const d = createRemoteDispatch({ toolAllowlist: [], listWriteTools: false });
  let r = await d('tools/call', { name: 'case_files', arguments: { action: 'upload', caseId: '1', path: '/etc/passwd' } }, 1);
  assert.equal(r.result.isError, true);
  assert.match(r.result.content[0].text, /path refused/);
  r = await d('tools/call', { name: 'sdl_delete_file', arguments: {} }, 2);
  assert.equal(r.error.code, -32602);
  assert.throws(() => refusePathArgs('dac_diff', { repoDir: '/x' }), /repoDir refused/);
  assert.doesNotThrow(() => refusePathArgs('s1_api_get', { path: '/web/api/v2.1/system/info' }));
});

test('schema transform keeps every tool usable', () => {
  for (const t of ALL_TOOLS) {
    const s = remoteSchema(t.name, t.inputSchema);
    for (const req of s.required || []) assert.ok(req in s.properties, `${t.name} requires a removed field ${req}`);
  }
  assert.equal(remoteSchema('x', { type: 'object', properties: { a: { type: ['number', 'string'] } } }).properties.a.type, 'string');
  assert.equal(rewriteAdvice(`no. ${HOW_TO_ENABLE}`), `no. ${REMOTE_HOW_TO_ENABLE}`);
});

// ─── Entra ID token validation with a locally generated key ─────────────────
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig' };
const ENTRA = { tenantId: TENANT, audiences: ['api://s1-mcp'], requiredScopes: ['mcp.access'], requiredRoles: [], allowedClientIds: [], authority: 'https://login.microsoftonline.com' };
const fetchJwks = async () => ({ ok: true, status: 200, json: async () => ({ keys: [jwk] }) });

function sign(claims, { kid = 'k1', alg = 'RS256' } = {}) {
  const h = Buffer.from(JSON.stringify({ alg, kid, typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const s = createSign('RSA-SHA256').update(`${h}.${p}`).sign(privateKey).toString('base64url');
  return `${h}.${p}.${s}`;
}
const now = Math.floor(Date.now() / 1000);
const good = { iss: `https://login.microsoftonline.com/${TENANT}/v2.0`, aud: 'api://s1-mcp', tid: TENANT, exp: now + 600, nbf: now - 10, scp: 'mcp.access', oid: 'user-1', azp: 'client-1' };

test('entra: valid token accepted, every bad claim refused', async () => {
  const v = createEntraValidator(ENTRA, { fetchImpl: fetchJwks });
  assert.equal((await v(sign(good))).subject, 'user-1');
  await assert.rejects(v(sign({ ...good, aud: 'api://other' })), /audience/);
  await assert.rejects(v(sign({ ...good, iss: 'https://login.microsoftonline.com/other/v2.0' })), /issuer/);
  await assert.rejects(v(sign({ ...good, exp: now - 3600 })), /expired/);
  await assert.rejects(v(sign({ ...good, scp: 'other' })), /scope or role/);
  await assert.rejects(v(sign(good, { alg: 'HS256' })), /algorithm/);
  await assert.rejects(v(sign(good, { kid: 'nope' })), /unknown key/);
  const t = sign(good);
  const tampered = t.split('.'); tampered[1] = Buffer.from(JSON.stringify({ ...good, scp: 'mcp.access admin' })).toString('base64url');
  await assert.rejects(v(tampered.join('.')), /signature/);
  const pinned = createEntraValidator({ ...ENTRA, allowedClientIds: ['client-2'] }, { fetchImpl: fetchJwks });
  await assert.rejects(pinned(sign(good)), /not allowed/);
  // Roles with no pinned calling app: a token with the scope but not the role is refused.
  const rolesOnly = createEntraValidator({ ...ENTRA, requiredRoles: ['MCP.Use'] }, { fetchImpl: fetchJwks });
  await assert.rejects(rolesOnly(sign(good)), /required app role/);
  assert.equal((await rolesOnly(sign({ ...good, roles: ['MCP.Use'] }))).subject, 'user-1');
});

test('entra over HTTP: 401 points at protected resource metadata', async () => {
  const s = await serve({ MCP_AUTH: 'entra', MCP_ENTRA_TENANT_ID: TENANT, MCP_ENTRA_AUDIENCE: 'api://s1-mcp', MCP_ENTRA_REQUIRED_SCOPES: 'mcp.access', MCP_ENTRA_ALLOWED_CLIENT_IDS: 'client-1' }, { fetchImpl: fetchJwks });
  try {
    const r = await post(s.base, INIT);
    assert.equal(r.status, 401);
    const m = /resource_metadata="([^"]+)"/.exec(r.headers.get('www-authenticate'));
    assert.ok(m);
    const prm = await (await fetch(m[1])).json();
    assert.equal(prm.resource, `${s.base}/mcp`);
    assert.deepEqual(prm.authorization_servers, [`https://login.microsoftonline.com/${TENANT}/v2.0`]);
    assert.deepEqual(prm.scopes_supported, ['api://s1-mcp/mcp.access']);
    assert.equal((await post(s.base, INIT, { authorization: `Bearer ${sign(good)}` })).status, 200);
    assert.equal((await post(s.base, INIT, { authorization: `Bearer ${sign({ ...good, scp: 'x' })}` })).status, 403);
  } finally { await s.close(); }
});

test('batch messages each count against the rate limit', async () => {
  const s = await serve({ MCP_AUTH: 'none', MCP_RATE_LIMIT_PER_MIN: '3' });
  try {
    const ping = (id) => ({ jsonrpc: '2.0', id, method: 'ping' });
    assert.equal((await post(s.base, [ping(1), ping(2), ping(3), ping(4)])).status, 429);
    assert.equal((await post(s.base, [ping(5)])).status, 429, 'the refused batch used up the quota');
  } finally { await s.close(); }
  const t = await serve({ MCP_AUTH: 'none' });
  try {
    assert.equal((await post(t.base, Array.from({ length: 11 }, (_, i) => ({ jsonrpc: '2.0', id: i, method: 'ping' })))).status, 400, 'a batch over the size cap');
  } finally { await t.close(); }
});

test('Host header must be allowlisted', async () => {
  const s = await serve({ MCP_AUTH: 'none' });
  try {
    assert.equal((await post(s.base, INIT)).status, 200);
    const port = new URL(s.base).port;
    const r = await new Promise((resolve, reject) => {
      const body = JSON.stringify(INIT);
      const req = (require_http()).request({ host: '127.0.0.1', port, path: '/mcp', method: 'POST',
        headers: { host: `attacker.example:${port}`, 'content-type': 'application/json', accept: 'application/json', 'content-length': Buffer.byteLength(body) } }, resolve);
      req.on('error', reject); req.end(body);
    });
    assert.equal(r.statusCode, 403);
  } finally { await s.close(); }
});
import * as http from 'node:http';
function require_http() { return http; }

test('credentials-status resource is not offered remotely', async () => {
  const s = await serve({ MCP_AUTH: 'none' });
  try {
    const list = await (await post(s.base, { jsonrpc: '2.0', id: 1, method: 'resources/list' })).json();
    assert.ok(!(list.result?.resources || []).some(r => r.uri === 'sentinelone://credentials-status'));
    const read = await (await post(s.base, { jsonrpc: '2.0', id: 2, method: 'resources/read', params: { uri: 'sentinelone://credentials-status' } })).json();
    assert.ok(read.error);
  } finally { await s.close(); }
});

test('entra: identity provider outage is 503, never 401, and keys stay cached', async () => {
  let up = false;
  const flaky = async () => { if (!up) throw new Error('getaddrinfo ENOTFOUND internal-detail'); return fetchJwks(); };
  const v = createEntraValidator(ENTRA, { fetchImpl: flaky });
  await assert.rejects(v(sign(good)), (e) => e.status === 503);
  const s = await serve({ MCP_AUTH: 'entra', MCP_ENTRA_TENANT_ID: TENANT, MCP_ENTRA_AUDIENCE: 'api://s1-mcp', MCP_ENTRA_REQUIRED_SCOPES: 'mcp.access', MCP_ENTRA_ALLOWED_CLIENT_IDS: 'client-1' }, { fetchImpl: flaky });
  try {
    const r = await post(s.base, INIT, { authorization: `Bearer ${sign(good)}` });
    assert.equal(r.status, 503);
    assert.doesNotMatch(await r.text(), /internal-detail/);
  } finally { await s.close(); }
});

test('PRM qualifies bare scopes for a client-id audience', async () => {
  const { protectedResourceMetadata } = await import('../../http/lib/auth.js');
  const cfg = loadConfig({ MCP_PORT: '1', MCP_AUTH: 'entra', MCP_ENTRA_TENANT_ID: TENANT, MCP_ENTRA_AUDIENCE: '11111111-2222-3333-4444-555555555555', MCP_ENTRA_REQUIRED_SCOPES: 'mcp.access', MCP_ENTRA_ALLOWED_CLIENT_IDS: 'c' });
  assert.deepEqual(protectedResourceMetadata(cfg, 'https://x').scopes_supported, ['api://11111111-2222-3333-4444-555555555555/mcp.access']);
});

test('remoteSchema recurses into combinators and drops overwrite with outputDir', () => {
  const out = remoteSchema('t', { type: 'object', properties: {
    outputDir: { type: 'string' }, overwrite: { type: 'boolean' },
    q: { anyOf: [{ type: ['string', 'null'] }, { type: 'integer' }] },
  }, oneOf: [{ type: 'object', properties: { outputFile: { type: 'string' }, query: { type: 'string' } } }] }, { top: true });
  assert.ok(!('outputDir' in out.properties) && !('overwrite' in out.properties));
  assert.equal(out.properties.q.anyOf[0].type, 'string');
  assert.deepEqual(Object.keys(out.oneOf[0].properties), ['query']);
});

test('chunked body over the limit gets a 413, not a reset', async () => {
  const s = await serve({ MCP_AUTH: 'none', MCP_MAX_BODY_BYTES: '1024' });
  try {
    const chunk = new TextEncoder().encode('x'.repeat(4096));
    const body = new ReadableStream({ start(c) { c.enqueue(chunk); c.enqueue(chunk); c.close(); } });
    const r = await fetch(`${s.base}/mcp`, { method: 'POST', body, duplex: 'half', headers: { 'content-type': 'application/json', accept: 'application/json' } });
    assert.equal(r.status, 413);
  } finally { await s.close(); }
});

test('the entry point starts and logs its full startup summary', async () => {
  const { spawn } = await import('node:child_process');
  const probe = createServer(); probe.listen(0, '127.0.0.1'); await once(probe, 'listening');
  const port = String(probe.address().port); await new Promise(r => probe.close(r));
  const child = spawn(process.execPath, [new URL('../../http/index.js', import.meta.url).pathname], {
    env: { PATH: process.env.PATH, MCP_AUTH: 'none', MCP_HOST: '127.0.0.1', MCP_PORT: port, S1_KEYCHAIN: 'off' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let log = '';
  child.stderr.on('data', c => { log += c; });
  const done = new Promise(res => child.on('exit', res));
  for (let i = 0; i < 100 && !/S1 credentials:/.test(log); i++) await new Promise(r => setTimeout(r, 100));
  child.kill('SIGTERM');
  await done;
  assert.match(log, new RegExp(`Tools listed: \\d+ of ${ALL_TOOLS.length}\\.`), log);
  assert.match(log, /Skill scripts:/, log);
  assert.doesNotMatch(log, /Error/, log);
});

// ─── Per-caller write tier, cancellation scoping, load limits ─────────────────

const WKEY = 'w'.repeat(40);
const okInner = async (method, params, id) => {
  if (method === 'tools/list') return { jsonrpc: '2.0', id, result: { tools: ALL_TOOLS.map(t => ({ name: t.name, inputSchema: t.inputSchema })) } };
  if (method === 'initialize') return { jsonrpc: '2.0', id, result: {} };
  return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: 'ran' }], isError: false } };
};
async function withWrite(fn) {
  const before = process.env.S1_READ_ONLY;
  process.env.S1_READ_ONLY = 'false';
  try { return await fn(); } finally { if (before === undefined) delete process.env.S1_READ_ONLY; else process.env.S1_READ_ONLY = before; }
}

test('config: write keys are validated, and an open write tier refuses to start unless allowed', () => {
  assert.throws(() => loadConfig({ MCP_AUTH: 'bearer', MCP_BEARER_TOKENS: KEY, MCP_WRITE_BEARER_TOKENS: 'short' }), /MCP_WRITE_BEARER_TOKENS key must be at least 32/);
  assert.ok(loadConfig({ MCP_AUTH: 'bearer', MCP_WRITE_BEARER_TOKENS: WKEY }), 'write keys alone are enough to start');
  assert.deepEqual(loadConfig({ MCP_AUTH: 'bearer', MCP_BEARER_TOKENS: KEY }).warnings, [], 'no warning while read-only');
  assert.throws(() => loadConfig({ MCP_AUTH: 'bearer', MCP_BEARER_TOKENS: KEY, S1_READ_ONLY: 'false' }), /MCP_WRITE_BEARER_TOKENS is not set.*MCP_ALLOW_ALL_CALLERS_WRITE=true/);
  assert.match(loadConfig({ MCP_AUTH: 'bearer', MCP_BEARER_TOKENS: KEY, S1_READ_ONLY: 'false', MCP_ALLOW_ALL_CALLERS_WRITE: 'true' }).warnings[0], /every accepted caller can make changes/);
  assert.ok(loadConfig({ MCP_AUTH: 'none', S1_READ_ONLY: 'false' }), 'loopback-only, no authentication: one local user, nothing to set apart');
  assert.deepEqual(loadConfig({ MCP_AUTH: 'bearer', MCP_BEARER_TOKENS: KEY, MCP_WRITE_BEARER_TOKENS: WKEY, S1_READ_ONLY: 'false' }).warnings, []);
  const entra = { MCP_AUTH: 'entra', MCP_ENTRA_TENANT_ID: TENANT, MCP_ENTRA_AUDIENCE: 'api://x', MCP_ENTRA_REQUIRED_ROLES: 'MCP.Use', S1_READ_ONLY: 'false' };
  assert.throws(() => loadConfig(entra), /MCP_ENTRA_WRITE_ROLES is not set/);
  assert.match(loadConfig({ ...entra, MCP_ALLOW_ALL_CALLERS_WRITE: 'true' }).warnings[0], /MCP_ENTRA_WRITE_ROLES is not set/);
  assert.deepEqual(loadConfig({ ...entra, MCP_ENTRA_WRITE_ROLES: 'MCP.Write' }).entra.writeRoles, ['MCP.Write']);
  assert.deepEqual(loadConfig({ ...entra, MCP_ENTRA_WRITE_ROLES: 'MCP.Write' }).warnings, []);
});

test('bearer write tier: a read key cannot write or see write tools, a write key can', async () => {
  await withWrite(async () => {
    const calls = [];
    const inner = async (m, p, id) => { calls.push(m === 'tools/call' ? p.name : m); return okInner(m, p, id); };
    const s = await serve({ MCP_AUTH: 'bearer', MCP_BEARER_TOKENS: KEY, MCP_WRITE_BEARER_TOKENS: WKEY }, { inner });
    try {
      const del = { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'sdl_delete_file', arguments: { path: '/dashboards/x' } } };
      const list = { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} };
      // Read key
      let r = await (await post(s.base, INIT, { authorization: `Bearer ${KEY}` })).json();
      assert.match(r.result.instructions, /read-only/i);
      assert.match(r.result.instructions, /group, role or access key/);
      assert.match(r.result.instructions, /ask the administrator/);
      assert.doesNotMatch(r.result.instructions, /It is READ-ONLY|WRITE IS ENABLED/);
      const w = await (await post(s.base, INIT, { authorization: `Bearer ${WKEY}` })).json();
      assert.match(w.result.instructions, /WRITE IS ENABLED/);
      r = await (await post(s.base, list, { authorization: `Bearer ${KEY}` })).json();
      const readNames = r.result.tools.map(t => t.name);
      for (const w of WRITE_TOOLS) assert.ok(!readNames.includes(w), `${w} listed for a read key`);
      r = await (await post(s.base, del, { authorization: `Bearer ${KEY}` })).json();
      assert.equal(r.result.isError, true);
      assert.match(r.result.content[0].text, /may read but not make changes/);
      assert.ok(!calls.includes('sdl_delete_file'), 'the refused write never reached the dispatcher');
      // Write key
      r = await (await post(s.base, list, { authorization: `Bearer ${WKEY}` })).json();
      assert.ok(r.result.tools.some(t => t.name === 'sdl_delete_file'));
      r = await (await post(s.base, del, { authorization: `Bearer ${WKEY}` })).json();
      assert.equal(r.result.isError, false);
      assert.equal(r.id, 3);
      assert.ok(calls.includes('sdl_delete_file'));
    } finally { await s.close(); }
  });
});

test('entra write roles: only a token with a write role may write', async () => {
  const v = createEntraValidator({ ...ENTRA, writeRoles: ['MCP.Write'] }, { fetchImpl: fetchJwks });
  assert.equal((await v(sign(good))).canWrite, false);
  assert.equal((await v(sign({ ...good, roles: ['MCP.Write'] }))).canWrite, true);
  const open = createEntraValidator(ENTRA, { fetchImpl: fetchJwks });
  assert.equal((await open(sign(good))).canWrite, true, 'no write roles configured: every accepted caller');
});

test('remote dispatch refuses a write for a read caller with write_refused, reads still run', async () => {
  await withWrite(async () => {
    const d = createRemoteDispatch({ toolAllowlist: [], listWriteTools: false }, { inner: okInner });
    const ctx = { caller: 'key:a', canWrite: false };
    const r = await d('tools/call', { name: 'sdl_delete_file', arguments: { path: '/x' } }, 1, ctx);
    assert.equal(ctx.outcome, 'write_refused');
    assert.equal(r.result.isError, true);
    const ctx2 = { caller: 'key:a', canWrite: false };
    const r2 = await d('tools/call', { name: 's1_api_get', arguments: { path: '/web/api/v2.1/system/info' } }, 2, ctx2);
    assert.equal(r2.result.isError, false);
    assert.equal(ctx2.outcome, undefined);
  });
});

test('cancellation is scoped to the caller that made the call', async () => {
  const { scopedRequestId } = await import('../../http/lib/mcp-http.js');
  const seen = [];
  const inner = async (m, p, id) => { seen.push({ m, id, rid: p?.requestId }); return m.startsWith('notifications/') ? null : okInner(m, p, id); };
  const d = createRemoteDispatch({ toolAllowlist: [], listWriteTools: false }, { inner });
  const r = await d('tools/call', { name: 's1_api_get', arguments: { path: '/x' } }, 7, { caller: 'alice' });
  assert.equal(r.id, 7, 'the reply carries the caller\'s own id');
  assert.equal(seen[0].id, scopedRequestId('alice', 7));
  await d('notifications/cancelled', { requestId: 7 }, undefined, { caller: 'mallory' });
  await d('notifications/cancelled', { requestId: 7 }, undefined, { caller: 'alice' });
  assert.notEqual(seen[1].rid, seen[0].id, 'another caller\'s cancel names a different call');
  assert.equal(seen[2].rid, seen[0].id, 'the same caller\'s cancel names the call');
  assert.notEqual(scopedRequestId('a', 7), scopedRequestId('a', '7'), 'number and string ids stay distinct');
});

test('cancellation end to end: another caller cannot abort a running call', async () => {
  const core = await import('../../lib/server-core.js');
  const { scopedRequestId } = await import('../../http/lib/mcp-http.js');
  // A console that never answers keeps a real tools/call in flight.
  const pending = [];
  const hang = createServer((req, res) => { pending.push(res); });
  hang.listen(0, '127.0.0.1'); await once(hang, 'listening');
  const saved = { url: process.env.S1_CONSOLE_URL, tok: process.env.S1_CONSOLE_API_TOKEN };
  process.env.S1_CONSOLE_URL = `http://127.0.0.1:${hang.address().port}`;
  process.env.S1_CONSOLE_API_TOKEN = 't'.repeat(40);
  try {
    const d = createRemoteDispatch({ toolAllowlist: [], listWriteTools: false });
    const running = d('tools/call', { name: 's1_api_get', arguments: { path: '/web/api/v2.1/system/info' } }, 9, { caller: 'alice', canWrite: false });
    for (let i = 0; i < 100 && pending.length === 0; i++) await new Promise(r => setTimeout(r, 20));
    assert.equal(pending.length, 1, 'the call reached the console and is waiting');
    assert.equal(core.inFlightCount(), 1, 'the call is in flight');
    await d('notifications/cancelled', { requestId: 9 }, undefined, { caller: 'mallory' });
    assert.equal(core.cancelRequest('9'), false, 'a bare id never names a remote call');
    assert.equal(core.cancelRequest(scopedRequestId('mallory', 9)), false, 'mallory\'s id names nothing');
    assert.equal(core.cancelRequest(scopedRequestId('alice', 9)), true, 'the call is keyed by its own caller');
    for (const r of pending) { r.writeHead(200, { 'content-type': 'application/json' }); r.end('{"data":{}}'); }
    const reply = await running;
    assert.equal(reply.id, 9);
  } finally {
    for (const r of pending) if (!r.writableEnded) r.end();
    if (saved.url === undefined) delete process.env.S1_CONSOLE_URL; else process.env.S1_CONSOLE_URL = saved.url;
    if (saved.tok === undefined) delete process.env.S1_CONSOLE_API_TOKEN; else process.env.S1_CONSOLE_API_TOKEN = saved.tok;
    hang.closeAllConnections(); await new Promise(r => hang.close(r));
  }
});

test('concurrency cap: a request over MCP_MAX_CONCURRENT_REQUESTS gets 503 with Retry-After', async () => {
  let release;
  const gate = new Promise(r => { release = r; });
  const inner = async (m, p, id) => { if (m === 'tools/call') await gate; return okInner(m, p, id); };
  const s = await serve({ MCP_AUTH: 'none', MCP_MAX_CONCURRENT_REQUESTS: '1' }, { inner });
  try {
    const call = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 's1_api_get', arguments: { path: '/x' } } };
    const first = post(s.base, call);
    await new Promise(r => setTimeout(r, 100));
    const second = await post(s.base, call);
    assert.equal(second.status, 503);
    assert.equal(second.headers.get('retry-after'), '5');
    release();
    assert.equal((await first).status, 200);
    assert.equal((await post(s.base, INIT)).status, 200, 'the slot is freed afterwards');
  } finally { release(); await s.close(); }
});

test('a declared oversize body is answered 413 with Connection: close', async () => {
  const s = await serve({ MCP_AUTH: 'none', MCP_MAX_BODY_BYTES: '1024' });
  try {
    const { request } = await import('node:http');
    const res = await new Promise((resolve, reject) => {
      const req = request(`${s.base}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', 'content-length': '999999' } }, resolve);
      req.on('error', reject);
      req.write('x'.repeat(100));
    });
    assert.equal(res.statusCode, 413);
    assert.equal(res.headers.connection, 'close');
    res.resume();
  } finally { await s.close(); }
});

test('entra: cached signing keys stop being trusted 24 h after the last good fetch', async () => {
  let clock = Date.now();
  let up = true;
  const fetchImpl = async () => { if (!up) throw new Error('down'); return fetchJwks(); };
  const v = createEntraValidator(ENTRA, { fetchImpl, now: () => clock });
  const longLived = sign({ ...good, exp: Math.floor(clock / 1000) + 3 * 86400 });
  assert.equal((await v(longLived)).subject, 'user-1');
  up = false;
  clock += 2 * 3600 * 1000;
  assert.equal((await v(longLived)).subject, 'user-1', 'a short outage keeps the cached keys');
  clock += 23 * 3600 * 1000;
  await assert.rejects(v(longLived), (e) => e.status === 503, 'after 24 h without a fetch the keys are dropped');
  up = true;
  clock += 61 * 1000;
  assert.equal((await v(longLived)).subject, 'user-1', 'a good fetch restores service');
});

test('S1_SECRETS_FILE may be a symlink, as secret volumes mount it', async () => {
  const { mkdtempSync, writeFileSync, symlinkSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { loadSecretsFile } = await import('../../http/lib/secrets-file.js');
  const dir = mkdtempSync(join(tmpdir(), 's1sec-'));
  try {
    writeFileSync(join(dir, 'real'), 'S1_CONSOLE_URL=https://example.test\n', { mode: 0o600 });
    symlinkSync(join(dir, 'real'), join(dir, 'link'));
    const env = {};
    assert.equal(loadSecretsFile(join(dir, 'link'), env), 1);
    assert.equal(env.S1_CONSOLE_URL, 'https://example.test');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a caller with no explicit write grant is read-only (fail closed)', async () => {
  await withWrite(async () => {
    const calls = [];
    const inner = async (m, p, id) => { calls.push(m === 'tools/call' ? p.name : m); return okInner(m, p, id); };
    const s = await serve({ MCP_AUTH: 'none' }, { inner, authenticate: async () => ({ subject: 'custom' }) });
    try {
      const list = await (await post(s.base, { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })).json();
      assert.ok(!list.result.tools.some(t => t.name === 'sdl_delete_file'));
      const r = await (await post(s.base, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'sdl_delete_file', arguments: { path: '/x' } } })).json();
      assert.match(r.result.content[0].text, /may read but not make changes/);
      assert.ok(!calls.includes('sdl_delete_file'));
    } finally { await s.close(); }
  });
});

test('read key: argument-dependent writes are refused, the read in the same batch runs', async () => {
  await withWrite(async () => {
    const calls = [];
    const inner = async (m, p, id) => { calls.push(m === 'tools/call' ? `${p.name}:${JSON.stringify(p.arguments)}` : m); return okInner(m, p, id); };
    const s = await serve({ MCP_AUTH: 'bearer', MCP_BEARER_TOKENS: KEY, MCP_WRITE_BEARER_TOKENS: WKEY }, { inner });
    try {
      const batch = [
        { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'powerquery_run', arguments: { query: "dataSource.name='x' | group n=count() by a | savelookup 'zz'", hours: 1 } } },
        { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 's1_api_post', arguments: { path: '/web/api/v2.1/threats/mitigate/kill', body: {} } } },
        { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 's1_api_post', arguments: 'not an object' } },
        { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'powerquery_run', arguments: { query: "dataSource.name='x' | group n=count()", hours: 1 } } },
      ];
      const r = await (await post(s.base, batch, { authorization: `Bearer ${KEY}` })).json();
      const byId = Object.fromEntries(r.map(x => [x.id, x]));
      for (const i of [1, 2, 3]) assert.match(byId[i].result.content[0].text, /may read but not make changes/, `message ${i}`);
      assert.equal(byId[4].result.isError, false);
      assert.equal(calls.filter(c => c.startsWith('powerquery_run') || c.startsWith('s1_api_post')).length, 1, 'only the read reached the dispatcher');
    } finally { await s.close(); }
  });
});

test('entra over HTTP: a token without the write role does not see write tools', async () => {
  await withWrite(async () => {
    const env = { MCP_AUTH: 'entra', MCP_ENTRA_TENANT_ID: TENANT, MCP_ENTRA_AUDIENCE: 'api://s1-mcp', MCP_ENTRA_REQUIRED_SCOPES: 'mcp.access', MCP_ENTRA_ALLOWED_CLIENT_IDS: 'client-1', MCP_ENTRA_WRITE_ROLES: 'MCP.Write' };
    const s = await serve(env, { fetchImpl: fetchJwks, inner: okInner });
    try {
      const list = { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} };
      const ro = await (await post(s.base, list, { authorization: `Bearer ${sign(good)}` })).json();
      const rw = await (await post(s.base, list, { authorization: `Bearer ${sign({ ...good, roles: ['MCP.Write'] })}` })).json();
      assert.ok(!ro.result.tools.some(t => t.name === 'sdl_delete_file'));
      assert.ok(rw.result.tools.some(t => t.name === 'sdl_delete_file'));
    } finally { await s.close(); }
  });
});

test('entra: a token with no usable subject is refused', async () => {
  const v = createEntraValidator(ENTRA, { fetchImpl: fetchJwks });
  const { oid, ...noOid } = good;
  await assert.rejects(v(sign({ ...noOid, sub: 'x'.repeat(300) })), /no usable subject/);
  assert.equal((await v(sign({ ...noOid, sub: 'sub-1' }))).subject, 'sub-1');
});

test('entra: callers waiting on a failing refresh keep the cached keys', async () => {
  let clock = Date.now();
  let mode = 'up';
  let release;
  const fetchImpl = async () => {
    if (mode === 'up') return fetchJwks();
    if (mode === 'fail') throw new Error('down');
    await new Promise(r => { release = r; });
    throw new Error('down');
  };
  const v = createEntraValidator(ENTRA, { fetchImpl, now: () => clock });
  const tok = sign({ ...good, exp: Math.floor(clock / 1000) + 3 * 86400 });
  await v(tok);
  const start = clock;
  mode = 'slow';
  clock += 2 * 3600 * 1000;              // past the 1 h TTL: the next call refreshes
  const a = v(tok);
  const b = v(tok);
  const c = v(tok);
  await new Promise(r => setTimeout(r, 20));
  release();
  const out = await Promise.allSettled([a, b, c]);
  assert.deepEqual(out.map(o => o.status), ['fulfilled', 'fulfilled', 'fulfilled'], JSON.stringify(out.map(o => o.reason?.message)));
  // A failed refresh just before the 24 h mark still serves the cached keys ...
  mode = 'fail';
  clock = start + 24 * 3600 * 1000 - 30 * 1000;
  assert.equal((await v(tok)).subject, 'user-1');
  // ... and 45 s later, past 24 h but inside the 60 s refresh back-off, they are no longer trusted.
  clock += 45 * 1000;
  await assert.rejects(v(tok), (e) => e.status === 503);
});

test('the concurrency slot is released when a dispatch throws', async () => {
  const inner = async (m) => { if (m === 'tools/call') throw new Error('boom'); return okInner(m); };
  const s = await serve({ MCP_AUTH: 'none', MCP_MAX_CONCURRENT_REQUESTS: '1' }, { inner });
  try {
    const call = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 's1_api_get', arguments: { path: '/x' } } };
    for (let i = 0; i < 3; i++) {
      const r = await post(s.base, [call, { ...call, id: 2 }]);
      assert.equal(r.status, 200, `round ${i}`);
    }
  } finally { await s.close(); }
});

test('S1_SECRETS_FILE that others can write to is read with a warning', async () => {
  const { mkdtempSync, writeFileSync, chmodSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { loadSecretsFile } = await import('../../http/lib/secrets-file.js');
  const dir = mkdtempSync(join(tmpdir(), 's1sec-'));
  const orig = process.stderr.write.bind(process.stderr);
  let err = '';
  process.stderr.write = (c) => { err += c; return true; };
  try {
    const f = join(dir, 'secrets');
    writeFileSync(f, 'S1_CONSOLE_URL=https://example.test\n');
    chmodSync(f, 0o666);
    assert.equal(loadSecretsFile(f, {}), 1);
    assert.match(err, /group or world writable/);
  } finally { process.stderr.write = orig; rmSync(dir, { recursive: true, force: true }); }
});
