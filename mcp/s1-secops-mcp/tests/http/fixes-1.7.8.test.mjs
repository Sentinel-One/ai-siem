/**
 * 1.7.8 fixes to the remote edition and the shared core:
 *   - SIGTERM, and a client that disconnects, abort a running detection_prove so its cleanup runs
 *     (the real HTTP server, with a local stand-in for the console and HEC);
 *   - two calls with the same request id stay separate, and an ambiguous cancel aborts neither;
 *   - images and file blobs that hold a configured secret are withheld;
 *   - skill scripts read only the skill folders;
 *   - a user token that passes on its scope must also hold the required app roles;
 *   - a write tool refused on a read-only server is named in the audit trail;
 *   - one caller cannot hold every script slot;
 *   - an unsafe Host header is never copied into the sign-in challenge.
 * No network beyond 127.0.0.1, no tenant. Ids are synthetic and hosts use .example.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, createSign } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const MCP = resolve(HERE, '../..');
const ACCOUNT = '1000000000000000010';

// ─── A local console and HEC stand-in for detection_prove ──────────────────────
function startStub() {
  const rules = new Map();
  let nextId = 1000000000000000001n;
  const deletes = [];
  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => { chunks.push(c); });
    req.on('end', () => {
      let raw = Buffer.concat(chunks);
      if (/gzip/.test(req.headers['content-encoding'] || '')) raw = gunzipSync(raw);
      const b = raw.toString('utf8');
      const u = new URL(req.url, 'http://x');
      const J = (o, h = {}) => { res.writeHead(200, { 'content-type': 'application/json', ...h }); res.end(JSON.stringify(o)); };
      let body = {};
      try { body = b ? JSON.parse(b) : {}; } catch { body = {}; }
      if (u.pathname.startsWith('/services/collector')) return J({ text: 'Success', code: 0 });
      if (u.pathname.startsWith('/sdl/v2/api/queries')) {
        if (req.method === 'DELETE') return J({});
        return J({ id: 'q1', stepsCompleted: 1, stepsTotal: 1, data: { columns: [{ name: 'n' }], values: [[1]], matchCount: 1 } }, { 'x-dataset-query-forward-tag': 't' });
      }
      if (u.pathname.startsWith('/web/api/v2.1/cloud-detection/rules')) {
        const ids = body.filter?.ids || [];
        if (req.method === 'POST') { const id = String(nextId++); rules.set(id, { status: 'Draft', name: body.data?.name }); return J({ data: { id, status: 'Draft', name: body.data?.name } }); }
        if (req.method === 'PUT' && u.pathname.endsWith('/enable')) { for (const id of ids) if (rules.has(id)) rules.get(id).status = 'Activating'; return J({ data: { affected: ids.length } }); }
        if (req.method === 'PUT' && u.pathname.endsWith('/disable')) { for (const id of ids) if (rules.has(id)) rules.get(id).status = 'Disabled'; return J({ data: { affected: ids.length } }); }
        if (req.method === 'DELETE') { for (const id of ids) { if (rules.delete(id)) deletes.push(id); } return J({ data: { affected: ids.length } }); }
        if (req.method === 'GET') {
          const want = u.searchParams.get('ids');
          const name = u.searchParams.get('name__contains');
          const list = [...rules].filter(([id, r]) => (want ? id === want : true) && (name ? String(r.name).includes(name) : true))
            .map(([id, r]) => ({ id, status: r.status, name: r.name }));
          return J({ data: list, pagination: { totalItems: list.length } });
        }
      }
      return J({ data: [] });
    });
  });
  return new Promise(r => srv.listen(0, '127.0.0.1', () => r({ srv, port: srv.address().port, rules, deletes })));
}

function freePort() {
  return new Promise(r => { const s = http.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
}

async function startServer(stubPort, extraEnv = {}) {
  const port = await freePort();
  const env = {
    ...process.env, MCP_AUTH: 'none', MCP_HOST: '127.0.0.1', MCP_PORT: String(port), S1_READ_ONLY: 'false', MCP_ALLOW_ALL_CALLERS_WRITE: 'true',
    S1_CONSOLE_URL: `http://127.0.0.1:${stubPort}`, S1_CONSOLE_API_TOKEN: 'x'.repeat(40), S1_HEC_INGEST_URL: `http://127.0.0.1:${stubPort}`, S1_HEC_TOKEN: 'y'.repeat(40),
    S1_KEYCHAIN: 'off', MCP_AUDIT_SIEM: 'off', ...extraEnv,
  };
  delete env.S1_SCOPE;
  const child = spawn(process.execPath, [join(MCP, 'http/index.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', c => { stderr += c; });
  child.stdout.on('data', () => {});
  const exited = new Promise(r => child.on('exit', c => r(c)));
  for (let i = 0; i < 100; i++) {
    const up = await new Promise(r => { const q = http.get({ host: '127.0.0.1', port, path: '/healthz' }, s => { s.resume(); r(s.statusCode === 200); }); q.on('error', () => r(false)); });
    if (up) break;
    await new Promise(r => setTimeout(r, 100));
  }
  return { child, port, exited, stderr: () => stderr };
}

function proveArgs(tag) {
  const now = Date.now() / 1000 - 60;
  const ev = (c, h, p, o) => ({ dtest_run: tag, dl_case: c, 'endpoint.name': h, 'src.process.name': p, time: now + o, timestamp: String(BigInt(Math.round((now + o) * 1000)) * 1000000n) });
  return {
    tag, accountId: ACCOUNT,
    rule: { data: { name: `DLTEST-${tag} test`, queryType: 'events', queryLang: '2.0', s1ql: `dtest_run='${tag}' src.process.name='evil.exe'`, severity: 'High', status: 'Draft', expirationMode: 'Permanent', treatAsThreat: 'UNDEFINED', networkQuarantine: false }, filter: { accountIds: [ACCOUNT] } },
    seed: {
      ok: true, tag,
      phases: { negatives: { events: [ev('negative:benign', 'host-neg.example', 'ok.exe', -5)] }, positives: { events: [ev('positive:evil', 'host-pos.example', 'evil.exe', 0)] } },
      baseline: { events: [] },
      expect: { positivePrincipals: ['host-pos.example'], negativePrincipals: ['host-neg.example'], ruleType: 'events', positiveCases: 1, caseIds: { 'positive:evil': ['host-pos.example'], 'negative:benign': ['host-neg.example'] } },
      caseAssets: {}, expectDevice: false,
    },
  };
}

function post(port, msg) {
  let req;
  const done = new Promise(resolveReply => {
    req = http.request({ host: '127.0.0.1', port, path: '/mcp', method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' } }, res => {
      let d = '';
      res.on('data', c => { d += c; });
      res.on('end', () => resolveReply({ status: res.statusCode, body: d }));
    });
    req.on('error', e => resolveReply({ error: e.code || e.message }));
    req.end(JSON.stringify(msg));
  });
  return { done, req };
}

const callProve = (port, id, tag) => post(port, { jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'detection_prove', arguments: proveArgs(tag) } });

async function until(pred, ms = 20000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (pred()) return true; await new Promise(r => setTimeout(r, 100)); }
  return false;
}

function proofOut(reply) {
  const j = JSON.parse(reply.body);
  return JSON.parse(j.result.content[0].text);
}

test('SIGTERM mid-proof: the server aborts detection_prove, deletes its temporary rule and still answers the client', { timeout: 60000 }, async () => {
  const stub = await startStub();
  const s = await startServer(stub.port);
  try {
    const call = callProve(s.port, 7, 'sigterm01');
    assert.ok(await until(() => [...stub.rules.values()].some(r => r.status === 'Activating')), 'the proof reached an enabled rule');
    s.child.kill('SIGTERM');
    const reply = await call.done;
    assert.equal(reply.error, undefined, `the client got a reply (${reply.error})`);
    const out = proofOut(reply);
    assert.equal(out.outcome, 'ABORTED');
    assert.match(out.aborted.reason, /SIGTERM/);
    assert.equal(out.cleanup.remaining, 0);
    assert.equal(await s.exited, 0);
    assert.equal(stub.rules.size, 0, 'no temporary rule is left behind');
    assert.equal(stub.deletes.length, 1);
  } finally { s.child.kill('SIGKILL'); stub.srv.close(); }
});

test('a client that disconnects mid-proof aborts it, and the temporary rule is deleted while the server keeps running', { timeout: 60000 }, async () => {
  const stub = await startStub();
  const s = await startServer(stub.port);
  try {
    const call = callProve(s.port, 8, 'discon01');
    assert.ok(await until(() => [...stub.rules.values()].some(r => r.status === 'Activating')));
    call.req.destroy();
    assert.ok(await until(() => stub.rules.size === 0 && stub.deletes.length === 1), 'the rule was deleted after the disconnect');
    // The server logs the cleanup after it reads the rule back, a moment after the stub sees the delete.
    assert.ok(await until(() => /deleted temporary rule/.test(s.stderr())), 'the cleanup was logged');
    assert.equal(s.child.exitCode, null, 'the server is still running');
  } finally { s.child.kill('SIGKILL'); stub.srv.close(); }
});

test('two calls with the same request id stay separate: an ambiguous cancel aborts neither, and SIGTERM cleans up both', { timeout: 60000 }, async () => {
  const stub = await startStub();
  const s = await startServer(stub.port);
  try {
    const a = callProve(s.port, 1, 'dupid001');
    const b = callProve(s.port, 1, 'dupid002');
    assert.ok(await until(() => [...stub.rules.values()].filter(r => r.status === 'Activating').length === 2), 'both proofs reached an enabled rule');
    const cancel = await post(s.port, { jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 1, reason: 'which one?' } }).done;
    assert.equal(cancel.status, 202);
    await new Promise(r => setTimeout(r, 1500));
    assert.equal(stub.deletes.length, 0, 'an ambiguous cancel aborts neither call');
    assert.ok(await until(() => /Cancellation ignored: 2 running calls share that request id/.test(s.stderr())), 'the ignored cancel was logged');
    s.child.kill('SIGTERM');
    const [ra, rb] = await Promise.all([a.done, b.done]);
    for (const r of [ra, rb]) assert.equal(proofOut(r).outcome, 'ABORTED');
    assert.equal(stub.rules.size, 0, 'both temporary rules are deleted');
    assert.equal(stub.deletes.length, 2);
  } finally { s.child.kill('SIGKILL'); stub.srv.close(); }
});

// ─── Entra: roles limit user tokens when they are set ───────────────────────────
const TENANT = '00000000-0000-0000-0000-0000000000aa';
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig' };
const fetchJwks = async () => ({ ok: true, status: 200, json: async () => ({ keys: [jwk] }) });
function sign(claims) {
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
  return `${h}.${p}.${createSign('RSA-SHA256').update(`${h}.${p}`).sign(privateKey).toString('base64url')}`;
}

test('entra: with scopes, roles and a pinned client, a user token needs the role as well as the scope; an app token passes on its role', async () => {
  const { createEntraValidator } = await import('../../http/lib/entra-jwt.js');
  const v = createEntraValidator({ tenantId: TENANT, audiences: ['api://s1-mcp'], requiredScopes: ['mcp.access'], requiredRoles: ['MCP.Caller'], allowedClientIds: ['client-a'], authority: 'https://login.microsoftonline.com' }, { fetchImpl: fetchJwks });
  const now = Math.floor(Date.now() / 1000);
  const base = { iss: `https://login.microsoftonline.com/${TENANT}/v2.0`, aud: 'api://s1-mcp', tid: TENANT, exp: now + 600, nbf: now - 10, oid: 'user-1', azp: 'client-a' };
  await assert.rejects(v(sign({ ...base, scp: 'mcp.access' })), /required app role/);
  assert.equal((await v(sign({ ...base, scp: 'mcp.access', roles: ['MCP.Caller'] }))).subject, 'user-1');
  assert.equal((await v(sign({ ...base, roles: ['MCP.Caller'] }))).appOnly, true);
  await assert.rejects(v(sign({ ...base, scp: 'other' })), /scope or role/);
  // Scopes alone with a pinned client: unchanged.
  const scopesOnly = createEntraValidator({ tenantId: TENANT, audiences: ['api://s1-mcp'], requiredScopes: ['mcp.access'], requiredRoles: [], allowedClientIds: ['client-a'], authority: 'https://login.microsoftonline.com' }, { fetchImpl: fetchJwks });
  assert.equal((await scopesOnly(sign({ ...base, scp: 'mcp.access' }))).subject, 'user-1');
});

// ─── Audit: a refused write on a read-only server is named ─────────────────────
test('audit: a write tool called on a read-only server is recorded by name as read_only_refused, and the reply is unchanged', async () => {
  delete process.env.S1_READ_ONLY;
  const { classifyCall, createRemoteDispatch } = await import('../../http/lib/mcp-http.js');
  const cfg = { toolAllowlist: [], listWriteTools: false };
  const c = classifyCall(cfg, 'tools/call', { name: 'sdl_delete_file', arguments: { path: '/x' } });
  assert.deepEqual([c.known, c.access, c.visible], [true, 'write', false]);
  assert.deepEqual([classifyCall(cfg, 'tools/call', { name: 'no_such_tool' }).known, classifyCall(cfg, 'tools/call', { name: 'no_such_tool' }).access], [false, 'unclassified']);
  const d = createRemoteDispatch(cfg, { inner: async () => { throw new Error('must not run'); } });
  const ctx = { caller: 'k1', canWrite: true };
  const r = await d('tools/call', { name: 'sdl_delete_file', arguments: { path: '/x' } }, 3, ctx);
  assert.equal(r.error.code, -32602);
  assert.match(r.error.message, /^Tool not found: sdl_delete_file/);
  assert.equal(ctx.outcome, 'read_only_refused');
  const ctx2 = { caller: 'k1', canWrite: true };
  await d('tools/call', { name: 'no_such_tool' }, 4, ctx2);
  assert.equal(ctx2.outcome, 'tool_not_found');
});

// ─── Host header ───────────────────────────────────────────────────────────────
test('an unsafe Host header is never copied into the WWW-Authenticate challenge', async () => {
  const { createHandler } = await import('../../http/lib/mcp-http.js');
  const { loadConfig } = await import('../../http/lib/config.js');
  const cfg = loadConfig({ MCP_AUTH: 'entra', MCP_HOST: '0.0.0.0', MCP_PORT: '8080', MCP_ENTRA_TENANT_ID: TENANT, MCP_ENTRA_AUDIENCE: 'api://s1-mcp', MCP_ENTRA_REQUIRED_SCOPES: 'mcp.access', MCP_ENTRA_ALLOWED_CLIENT_IDS: 'client-a' });
  const h = createHandler(cfg, { fetchImpl: fetchJwks });
  const srv = http.createServer(h);
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const ask = (host) => new Promise(r => {
    const q = http.request({ host: '127.0.0.1', port: srv.address().port, path: '/mcp', method: 'POST', headers: { host, 'content-type': 'application/json' } }, s => { s.resume(); r(s.headers['www-authenticate']); });
    q.end('{}');
  });
  try {
    const bad = await ask('evil.example"x');
    assert.ok(!bad.includes('evil.example'), bad);
    assert.match(bad, /resource_metadata="http:\/\/0\.0\.0\.0:8080\/\.well-known\/oauth-protected-resource"/);
    assert.match(await ask('mcp.example:8443'), /resource_metadata="http:\/\/mcp\.example:8443\//);
  } finally { srv.close(); }
});

// ─── Passthrough content ───────────────────────────────────────────────────────
test('passthrough: an image or file blob holding a configured secret is withheld; text is redacted; other binaries pass unchanged', async () => {
  const secret = `s1tok-${'q'.repeat(40)}`;
  process.env.S1_CONSOLE_API_TOKEN = secret;
  const { redactPassthrough } = await import('../../lib/server-core.js');
  const b64 = (s) => Buffer.from(s).toString('base64');
  const img = redactPassthrough({ type: 'image', mimeType: 'image/png', data: b64(`PNG..${secret}..`) });
  assert.equal(img.type, 'text');
  assert.match(img.text, /Withheld an image: it contains a configured secret value/);
  const blob = redactPassthrough({ type: 'resource', resource: { uri: 'file:///out/big.json', mimeType: 'application/json', blob: b64(`{"k":"${secret}"}`) } });
  assert.match(blob.text, /Withheld file:\/\/\/out\/big\.json/);
  const clean = { type: 'image', mimeType: 'image/png', data: b64('PNG clean') };
  assert.deepEqual(redactPassthrough(clean), clean);
  assert.equal(redactPassthrough({ type: 'text', text: `a ${secret} b` }).text, 'a [REDACTED] b');
  assert.equal(redactPassthrough({ type: 'resource', resource: { uri: 'u', text: secret } }).resource.text, '[REDACTED]');
});

// ─── Script runner ─────────────────────────────────────────────────────────────
test('skill scripts read the skill folders only, not the rest of the folder that holds them', { timeout: 60000 }, async (t) => {
  const root = mkdtempSync(join(tmpdir(), 's1-roots-'));
  const scripts = mkdtempSync(join(tmpdir(), 's1-script-src-'));
  try {
    mkdirSync(join(root, 'powerquery'));
    writeFileSync(join(root, 'powerquery', 'SKILL.md'), 'skill');
    writeFileSync(join(root, 'powerquery', 'ref.txt'), 'skill-data');
    writeFileSync(join(root, '.env'), 'TOKEN=not-for-scripts');
    const probe = join(scripts, 'probe.py');
    writeFileSync(probe, [
      'import sys',
      'for p in sys.argv[1:]:',
      '    try:',
      '        print(p.rsplit("/", 1)[-1], "READ", open(p).read().strip())',
      '    except Exception as e:',
      '        print(p.rsplit("/", 1)[-1], "DENIED", type(e).__name__)',
    ].join('\n'));
    const env = { ...process.env, S1_SKILLS_DIR: root };
    const res = await new Promise(r => {
      const c = spawn(process.execPath, ['--input-type=module', '-e', `
        const m = await import(${JSON.stringify(join(MCP, 'lib/script-runner.js'))});
        if (!m.pythonSupport().available) { console.log('NOPY'); process.exit(0); }
        const out = await m.runScript({ script: 'probe', args: [${JSON.stringify(join(root, 'powerquery', 'ref.txt'))}, ${JSON.stringify(join(root, '.env'))}] }, { testEntry: { id: 'probe', absolutePath: ${JSON.stringify(probe)} } });
        console.log(out.stdout);`], { env, stdio: ['ignore', 'pipe', 'pipe'] });
      let o = ''; let e = '';
      c.stdout.on('data', d => { o += d; }); c.stderr.on('data', d => { e += d; });
      c.on('exit', () => r({ o, e }));
    });
    if (res.o.includes('NOPY')) return t.skip('Python 3.10 or later is not installed');
    assert.match(res.o, /ref\.txt READ skill-data/, res.e);
    assert.match(res.o, /\.env DENIED/);
    assert.ok(!res.o.includes('not-for-scripts'));
  } finally { rmSync(root, { recursive: true, force: true }); rmSync(scripts, { recursive: true, force: true }); }
});

test('one caller holds at most MCP_SCRIPT_PER_CALLER script runs; other callers are not locked out', { timeout: 60000 }, async (t) => {
  const scripts = mkdtempSync(join(tmpdir(), 's1-script-src-'));
  try {
    const slow = join(scripts, 'slow.py');
    writeFileSync(slow, 'import time\ntime.sleep(2)\nprint("done")\n');
    const res = await new Promise(r => {
      const c = spawn(process.execPath, ['--input-type=module', '-e', `
        const m = await import(${JSON.stringify(join(MCP, 'lib/script-runner.js'))});
        if (!m.pythonSupport().available) { console.log('NOPY'); process.exit(0); }
        const entry = { testEntry: { id: 'slow', absolutePath: ${JSON.stringify(slow)} } };
        const run = (caller) => m.runScript({ script: 'slow' }, { ...entry, caller }).then(x => 'ok:' + x.stdout.trim(), e => 'err:' + e.message);
        const first = run('key-1');
        const second = await run('key-1');
        const other = run('key-2');
        console.log(JSON.stringify({ second, first: await first, other: await other }));`], { env: { ...process.env, MCP_SCRIPT_CONCURRENCY: '2' }, stdio: ['ignore', 'pipe', 'pipe'] });
      let o = ''; let e = '';
      c.stdout.on('data', d => { o += d; }); c.stderr.on('data', d => { e += d; });
      c.on('exit', () => r({ o, e }));
    });
    if (res.o.includes('NOPY')) return t.skip('Python 3.10 or later is not installed');
    const out = JSON.parse(res.o.trim().split('\n').pop());
    assert.match(out.second, /^err:You already have 1 script run in progress/, res.e);
    assert.equal(out.first, 'ok:done');
    assert.equal(out.other, 'ok:done');
  } finally { rmSync(scripts, { recursive: true, force: true }); }
});

// ─── Review follow-ups ─────────────────────────────────────────────────────────
function nodeEval(code, env = {}) {
  return new Promise(r => {
    const c = spawn(process.execPath, ['--input-type=module', '-e', code], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let o = ''; let e = '';
    c.stdout.on('data', d => { o += d; }); c.stderr.on('data', d => { e += d; });
    c.on('exit', () => r({ o, e }));
  });
}

test('once shutdown starts, a new tool call is refused before its handler runs', async () => {
  const res = await nodeEval(`
    const core = await import(${JSON.stringify(join(MCP, 'lib/server-core.js'))});
    core.beginShutdown('the server is stopping (SIGTERM)');
    const r = await core.dispatch('tools/call', { name: 's1_api_search_endpoints', arguments: { query: 'agents' } }, 5);
    console.log(JSON.stringify(r));`, { S1_KEYCHAIN: 'off' });
  const r = JSON.parse(res.o.trim().split('\n').pop());
  assert.equal(r.error?.code, -32000, res.o + res.e);
  assert.match(r.error.message, /^Not started: the server is stopping \(SIGTERM\)/);
});

test('a queued script run that is cancelled leaves the queue and frees its caller slot', { timeout: 60000 }, async (t) => {
  const scripts = mkdtempSync(join(tmpdir(), 's1-script-src-'));
  try {
    const slow = join(scripts, 'slow.py');
    writeFileSync(slow, 'import time\ntime.sleep(2)\nprint("done")\n');
    const res = await nodeEval(`
      const m = await import(${JSON.stringify(join(MCP, 'lib/script-runner.js'))});
      if (!m.pythonSupport().available) { console.log('NOPY'); process.exit(0); }
      const entry = { testEntry: { id: 'slow', absolutePath: ${JSON.stringify(slow)} } };
      const run = (caller, signal) => m.runScript({ script: 'slow' }, { ...entry, caller, signal }).then(x => 'ok:' + x.stdout.trim(), e => 'err:' + e.message);
      const holder = run('key-1');
      const ac = new AbortController();
      const queued = run('key-2', ac.signal);
      await new Promise(r => setTimeout(r, 200));
      ac.abort('client went away');
      const cancelled = await queued;
      const retry = await run('key-2');
      console.log(JSON.stringify({ cancelled, retry, holder: await holder }));`, { MCP_SCRIPT_CONCURRENCY: '1' });
    if (res.o.includes('NOPY')) return t.skip('Python 3.10 or later is not installed');
    const out = JSON.parse(res.o.trim().split('\n').pop());
    assert.equal(out.cancelled, 'err:The script run was cancelled before it started.', res.e);
    assert.equal(out.retry, 'ok:done');
    assert.equal(out.holder, 'ok:done');
  } finally { rmSync(scripts, { recursive: true, force: true }); }
});

test('host names with an underscore or a trailing dot are accepted for the sign-in challenge', async () => {
  const { createHandler } = await import('../../http/lib/mcp-http.js');
  const { loadConfig } = await import('../../http/lib/config.js');
  const cfg = loadConfig({ MCP_AUTH: 'entra', MCP_HOST: '0.0.0.0', MCP_PORT: '8080', MCP_ENTRA_TENANT_ID: TENANT, MCP_ENTRA_AUDIENCE: 'api://s1-mcp', MCP_ENTRA_REQUIRED_SCOPES: 'mcp.access', MCP_ENTRA_ALLOWED_CLIENT_IDS: 'client-a' });
  const srv = http.createServer(createHandler(cfg, { fetchImpl: fetchJwks }));
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const ask = (host) => new Promise(r => {
    const q = http.request({ host: '127.0.0.1', port: srv.address().port, path: '/mcp', method: 'POST', headers: { host, 'content-type': 'application/json' } }, s => { s.resume(); r(s.headers['www-authenticate']); });
    q.end('{}');
  });
  try {
    assert.match(await ask('s1_mcp:8080'), /resource_metadata="http:\/\/s1_mcp:8080\//);
    assert.match(await ask('mcp.example.'), /resource_metadata="http:\/\/mcp\.example\.\//);
  } finally { srv.close(); }
});

test('SIGTERM during the first call of a batch: the next call is refused, and no rule is left behind', { timeout: 60000 }, async () => {
  const stub = await startStub();
  const s = await startServer(stub.port);
  try {
    const mk = (id, tag) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'detection_prove', arguments: proveArgs(tag) } });
    const call = post(s.port, [mk(1, 'batch001'), mk(2, 'batch002')]);
    assert.ok(await until(() => [...stub.rules.values()].some(r => r.status === 'Activating')), 'the first proof reached an enabled rule');
    s.child.kill('SIGTERM');
    const reply = await call.done;
    assert.equal(reply.error, undefined, `the client got a reply (${reply.error})`);
    const [first, second] = JSON.parse(reply.body);
    assert.equal(JSON.parse(first.result.content[0].text).outcome, 'ABORTED');
    assert.match(second.error?.message || '', /^Not started: the server is stopping \(SIGTERM\)/, JSON.stringify(second));
    assert.equal(await s.exited, 0);
    assert.equal(stub.rules.size, 0, 'no temporary rule is left behind');
  } finally { s.child.kill('SIGKILL'); stub.srv.close(); }
});
