// Shared helpers for the audit trail tests. Not a test file itself (the runner picks *.test.mjs).
// Everything here stays on 127.0.0.1; no tenant, no cloud.

import { createServer } from 'node:http';
import { gunzipSync } from 'node:zlib';
import { once } from 'node:events';
import { generateKeyPairSync, createSign } from 'node:crypto';
import { accessOf } from '../../lib/access.js';

export const TEST_KEY = 'test-log-write-key-0123456789abcdef';
export const TENANT = '00000000-0000-0000-0000-000000000001';

/**
 * A stand-in HEC collector. `script(n, request)` decides the answer to the n-th POST:
 * { status, body, headers, delayMs, hang, destroy }. Every request is recorded with its
 * decompressed envelopes; envelopes of requests answered 2xx with code 0 are also in `accepted`.
 */
export async function startStub(script = () => ({ status: 200, body: { text: 'Success', code: 0 } })) {
  const requests = [];
  const accepted = [];
  const ackedAt = new Map();
  let inflight = 0;
  let maxInflight = 0;
  const sockets = new Set();
  const srv = createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', async () => {
      inflight += 1; maxInflight = Math.max(maxInflight, inflight);
      const raw = Buffer.concat(chunks);
      let text = '';
      try { text = req.headers['content-encoding'] === 'gzip' ? gunzipSync(raw).toString('utf8') : raw.toString('utf8'); } catch { text = ''; }
      const envelopes = text.split('\n').filter(Boolean).map(l => JSON.parse(l));
      const u = new URL(req.url, 'http://stub');
      const entry = { path: u.pathname, query: Object.fromEntries(u.searchParams), rawQuery: u.search, headers: req.headers, text, envelopes, at: Date.now() };
      requests.push(entry);
      const a = script(requests.length - 1, entry) || {};
      if (a.delayMs) await new Promise(r => setTimeout(r, a.delayMs));
      if (a.hang) { inflight -= 1; return; }
      if (a.destroy) { inflight -= 1; req.socket.destroy(); return; }
      const status = a.status ?? 200;
      const body = a.body ?? { text: 'Success', code: 0 };
      if (status >= 200 && status < 300 && body.code === 0) {
        const t = Date.now();
        for (const e of envelopes) { accepted.push(e); ackedAt.set(e.event?.metadata?.uid, t); }
      }
      res.writeHead(status, { 'content-type': 'application/json', ...(a.headers || {}) });
      res.end(JSON.stringify(body));
      entry.answeredAt = Date.now();
      inflight -= 1;
    });
  });
  srv.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  return {
    url: `http://127.0.0.1:${srv.address().port}`,
    requests, accepted, ackedAt,
    get maxInflight() { return maxInflight; },
    close: () => new Promise((r) => { for (const s of sockets) s.destroy(); srv.close(() => r()); }),
  };
}

/** A port with nothing listening: connections are refused. */
export async function deadUrl() {
  const s = createServer();
  s.listen(0, '127.0.0.1');
  await once(s, 'listening');
  const port = s.address().port;
  await new Promise(r => s.close(r));
  return `http://127.0.0.1:${port}`;
}

/** stdout stand-in: keeps every line, calls back asynchronously like a pipe. */
export function fakeStdout() {
  const lines = [];
  return {
    lines,
    writableLength: 0,
    write(chunk, cb) { for (const l of String(chunk).split('\n')) if (l) lines.push(l); setImmediate(() => cb?.()); return true; },
    records() { return lines.map(l => JSON.parse(l).record); },
  };
}

/** Timers that record the requested delay and run `scale` times faster. */
export function scaledTimers(scale = 0.01) {
  const delays = [];
  return {
    delays,
    setTimeout: (fn, ms) => { delays.push(ms); const t = setTimeout(fn, Math.max(1, Math.round(ms * scale))); return t; },
    clearTimeout: (t) => clearTimeout(t),
  };
}

export async function waitUntil(pred, ms = 5000, step = 10) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await pred()) return true;
    await new Promise(r => setTimeout(r, step));
  }
  return false;
}

/** Throws when a value anywhere holds null, an array or a non-integer number. */
export function assertScalarOnly(v, path = 'record') {
  if (v === null) throw new Error(`${path} is null`);
  if (Array.isArray(v)) throw new Error(`${path} is an array`);
  if (typeof v === 'number' && !Number.isSafeInteger(v)) throw new Error(`${path} is not an integer`);
  if (typeof v === 'object') for (const [k, x] of Object.entries(v)) assertScalarOnly(x, `${path}.${k}`);
}

// --- Entra ID tokens signed with a local key ---
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig' };
export const fetchJwks = async () => ({ ok: true, status: 200, json: async () => ({ keys: [jwk] }) });

export function sign(claims) {
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const s = createSign('RSA-SHA256').update(`${h}.${p}`).sign(privateKey).toString('base64url');
  return `${h}.${p}.${s}`;
}

export function goodClaims(extra = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: `https://login.microsoftonline.com/${TENANT}/v2.0`, aud: 'api://s1-mcp', tid: TENANT,
    exp: now + 600, nbf: now - 10, scp: 'mcp.access', oid: 'oid-0001', azp: 'client-1', sid: 'sid-0001', uti: 'uti-0001',
    ...extra,
  };
}

export const ENTRA_ENV = {
  MCP_AUTH: 'entra', MCP_ENTRA_TENANT_ID: TENANT, MCP_ENTRA_AUDIENCE: 'api://s1-mcp',
  MCP_ENTRA_REQUIRED_SCOPES: 'mcp.access', MCP_ENTRA_ALLOWED_CLIENT_IDS: 'client-1',
};

/** A stand-in for the shared dispatcher: answers without touching the network, logs every call. */
export function innerSpy(calls = []) {
  const fn = async (method, params, id) => {
    calls.push({ method, params, at: Date.now() });
    if (method === 'initialize') return { jsonrpc: '2.0', id, result: { protocolVersion: '2025-06-18', capabilities: {}, serverInfo: { name: 't', version: '1' } } };
    if (method === 'tools/list') return { jsonrpc: '2.0', id, result: { tools: [] } };
    if (id === undefined) return null;
    if (method === 'tools/call' && accessOf(params?.name) === 'unclassified') return { jsonrpc: '2.0', id, error: { code: -32602, message: `Tool not found: ${params?.name}` } };
    if (method === 'tools/call' && params?.arguments?.fail) {
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: `Error: upstream said no about ${params.arguments.fail}` }], isError: true } };
    }
    if (method === 'resources/read') return { jsonrpc: '2.0', id, result: { contents: [] } };
    return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: 'ok' }], isError: false } };
  };
  fn.calls = calls;
  return fn;
}
