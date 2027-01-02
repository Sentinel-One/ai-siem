// A malformed request is answered and never stops the server, and it still costs its caller.
// Runs the real entry point on 127.0.0.1; no tenant, no network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { connect } from 'node:net';
import { once } from 'node:events';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const MCP = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const KEY = 'k'.repeat(40);

async function freePort() {
  const s = createServer().listen(0, '127.0.0.1');
  await once(s, 'listening');
  const { port } = s.address();
  await new Promise(r => s.close(r));
  return port;
}

async function startServer(extra = {}) {
  const port = await freePort();
  const env = { PATH: process.env.PATH, HOME: process.env.HOME, S1_KEYCHAIN: 'off', MCP_AUTH: 'bearer', MCP_BEARER_TOKENS: KEY, MCP_HOST: '127.0.0.1', MCP_PORT: String(port), ...extra };
  const child = spawn(process.execPath, ['http/index.js'], { cwd: MCP, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let err = '';
  child.stdout.resume();
  child.stderr.on('data', d => { err += d; });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 200; i++) {
    if (await fetch(`${base}/healthz`).then(r => r.ok, () => false)) break;
    if (child.exitCode !== null) throw new Error(`server exited: ${err}`);
    await new Promise(r => setTimeout(r, 50));
  }
  return { port, base, child, log: () => err, stop: async () => { if (child.exitCode === null) { child.kill('SIGKILL'); await once(child, 'exit'); } } };
}

const raw = (port, text) => new Promise((ok, no) => {
  const s = connect(port, '127.0.0.1', () => s.write(text));
  let out = '';
  s.on('data', d => { out += d; });
  s.on('close', () => ok(out));
  s.on('error', no);
});
const post = (base, body, headers = {}) => fetch(`${base}/mcp`, {
  method: 'POST',
  headers: { 'content-type': 'application/json', authorization: `Bearer ${KEY}`, ...headers },
  body: typeof body === 'string' ? body : JSON.stringify(body),
});

for (const auditOn of ['true', 'false']) {
  test(`malformed requests are answered and the server keeps running (audit ${auditOn})`, async () => {
    const s = await startServer({ MCP_AUDIT: auditOn });
    try {
      const out = await raw(s.port, 'GET // HTTP/1.1\r\nHost: x\r\n\r\n');
      assert.match(out, /^HTTP\/1\.1 400 /, 'a request target that is not a URL, with no sign-in');
      const alive = async () => assert.equal((await fetch(`${s.base}/healthz`)).status, 200);
      await alive();

      const obj = { toString: 1 };
      let r = await (await post(s.base, { jsonrpc: '2.0', id: 1, method: obj })).json();
      assert.equal(r.error.code, -32600);
      await alive();

      for (const params of [
        { name: 's1_api_post', arguments: { path: obj } },
        { name: 'powerquery_run', arguments: { query: obj } },
        { name: 's1_api_post', arguments: null },
        { name: obj }, null, 'text',
      ]) {
        const res = await post(s.base, { jsonrpc: '2.0', id: 2, method: 'tools/call', params });
        assert.equal(res.status, 200, JSON.stringify(params));
        r = await res.json();
        assert.ok(r.error || r.result?.isError, `refused: ${JSON.stringify(params)}`);
        await alive();
      }
      assert.equal(s.child.exitCode, null);
    } finally { await s.stop(); }
  });
}

test('a request refused for its body or version counts against the caller', async () => {
  const s = await startServer({ MCP_RATE_LIMIT_PER_MIN: '3' });
  try {
    assert.equal((await post(s.base, '{')).status, 400);
    assert.equal((await post(s.base, '{')).status, 400);
    assert.equal((await post(s.base, { jsonrpc: '2.0', id: 1, method: 'ping' }, { 'mcp-protocol-version': '1999-01-01' })).status, 400);
    assert.equal((await post(s.base, '{')).status, 429);
  } finally { await s.stop(); }
});

test('the start-up log lists each group as it was read', async () => {
  const s = await startServer({
    MCP_AUTH: 'okta', MCP_OKTA_ISSUER: 'https://org.example/oauth2/default', MCP_OKTA_AUDIENCE: 'api://mcp',
    MCP_OKTA_ALLOWED_CLIENT_IDS: 'app1', MCP_OKTA_REQUIRED_SCOPES: 'mcp.access', MCP_OKTA_READ_GROUPS: 'SOC Readers', MCP_OKTA_WRITE_GROUPS: 'SOC, Admins',
  });
  try {
    assert.match(s.log(), /Read groups: "SOC Readers"\. Write groups: "SOC", "Admins"\./);
  } finally { await s.stop(); }
});
