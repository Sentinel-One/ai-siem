/**
 * MCP Streamable HTTP transport (protocol revisions 2026-07-28, 2025-06-18, 2025-03-26 and 2024-11-05)
 * in front of the shared, transport-neutral dispatcher of s1-secops-mcp.
 *
 * Stateless: no Mcp-Session-Id is issued, so any replica can answer any request. Every POST
 * carries one JSON-RPC message (or a batch) and is answered with application/json. The server
 * sends no server-initiated messages, so GET on the endpoint is 405, as the spec allows.
 *
 * Revision 2026-07-28 has no initialize handshake: each request names its version and method in
 * headers that must match the body. A client that sends initialize gets one of the older revisions.
 *
 * Endpoints:
 *   POST   <MCP_PATH>                              JSON-RPC (authenticated)
 *   GET    /healthz                                liveness, no auth, no detail
 *   GET    /readyz                                 readiness: S1 credentials present (booleans only)
 *   GET    /.well-known/oauth-protected-resource   RFC 9728 metadata (MCP_AUTH=entra or okta)
 */

import { randomUUID } from 'node:crypto';
import { dispatch, SERVER_INFO } from '../../lib/server-core.js';
import { accessOf, callWrites, readOnlyMode } from '../../lib/access.js';
import { hasS1Creds } from '../../lib/credentials.js';
import { redact } from '../../lib/redact.js';
import { AuthError, createAuthenticator, protectedResourceMetadata, subjectLabel, usesOAuth } from './auth.js';
import { REFUSAL_TEXT } from './audit.js';
import {
  remoteSchema, refusePathArgs, rewriteAdvice, REMOTE_HIDDEN, REMOTE_INSTRUCTIONS_READONLY, REMOTE_INSTRUCTIONS_READ_CALLER,
  REMOTE_INSTRUCTIONS_WRITE,
} from './remote-policy.js';

// The revision without a handshake, and the ones that initialize can negotiate.
export const MODERN_PROTOCOL_VERSION = '2026-07-28';
export const HANDSHAKE_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
export const SUPPORTED_PROTOCOL_VERSIONS = [MODERN_PROTOCOL_VERSION, ...HANDSHAKE_PROTOCOL_VERSIONS];
// The MCP error a client reads to pick a version from data.supported and try again.
const UNSUPPORTED_PROTOCOL_VERSION = -32022;
const HEADER_MISMATCH = -32020;
const META = 'io.modelcontextprotocol/';
// What 2026-07-28 requests may call. It removed initialize and ping.
const MODERN_METHODS = new Set(['server/discover', 'tools/list', 'tools/call', 'resources/list', 'resources/templates/list', 'resources/read', 'prompts/list', 'prompts/get']);
// Results the client may keep for a while. Private: the tool list depends on who is asking.
const CACHEABLE_METHODS = new Set(['server/discover', 'tools/list', 'resources/list', 'resources/templates/list', 'resources/read', 'prompts/list']);
const CACHE_TTL_MS = 300000;
const PRM_PATH = '/.well-known/oauth-protected-resource';
const MAX_BATCH = 10;
// Resources that describe the server's own configuration: not for remote callers.
const REMOTE_HIDDEN_RESOURCES = new Set(['sentinelone://credentials-status']);

function logLine(fields) {
  process.stderr.write(redact(JSON.stringify({ ts: new Date().toISOString(), ...fields })) + '\n');
}

const WRITE_REFUSED_TEXT = 'Error: this caller may read but not make changes on this server. The group, role or access key used to sign in decides this. '
  + 'Ask the server administrator for write access, then sign in again. Do not look for another way to make the change.';

// A signed-in caller without the group or role this server asks for. The code is this server's own,
// outside the ranges JSON-RPC and MCP reserve.
const NO_ACCESS_CODE = 403;
export const NO_ACCESS_TEXT = 'You are signed in, but your account does not have access to this server. '
  + 'Ask the server administrator to add you to a group or role that may use it. Signing in again will not help.';

/**
 * The request id the shared dispatcher sees for a caller's tools/call. It is keyed by caller so
 * that one caller's notifications/cancelled cannot abort another caller's call with the same id.
 */
export function scopedRequestId(caller, id) {
  return `${String(caller ?? '')}\u0000${typeof id}:${String(id)}`;
}

function rpcError(id, code, message) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message } };
}

const plainObject = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const nameSource = (m) => (m.method === 'tools/call' || m.method === 'prompts/get' ? m.params?.name : m.method === 'resources/read' ? m.params?.uri : undefined);

/** A header value, decoded when it uses the =?base64?...?= form for text a header cannot carry. */
function headerText(value) {
  const m = /^=\?base64\?([A-Za-z0-9+/]*={0,2})\?=$/.exec(value);
  return m ? Buffer.from(m[1], 'base64').toString('utf8') : value;
}

/**
 * True when a message is a 2026-07-28 one: its _meta or its header says so. An initialize with only
 * the header comes from a client that opens with its newest version and then negotiates.
 */
function isModern(headers, msg) {
  if (!plainObject(msg)) return false;
  return msg.params?._meta?.[`${META}protocolVersion`] === MODERN_PROTOCOL_VERSION
    || (headers['mcp-protocol-version'] === MODERN_PROTOCOL_VERSION && msg.method !== 'initialize');
}

/**
 * Checks a 2026-07-28 request: the headers must match the body, so that a proxy that reads only the
 * headers and this server never disagree about what is being called. Returns the JSON-RPC error to
 * answer with (status 400), or null. Header and body values are not repeated in the reply.
 */
export function modernRequestError(headers, msg) {
  const bad = (code, message) => rpcError(['string', 'number'].includes(typeof msg.id) ? msg.id : null, code, message);
  const version = headers['mcp-protocol-version'];
  const meta = msg.params?._meta;
  if (version !== MODERN_PROTOCOL_VERSION) return bad(HEADER_MISMATCH, 'Header mismatch: MCP-Protocol-Version is missing or does not match the request body');
  if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return bad(-32600, 'Invalid Request');
  // The revision sets no header or _meta rules for a notification. Anything else without an id is
  // refused: it would run a call that a proxy reading only the headers sees as something else.
  if (msg.id === undefined) return msg.method.startsWith('notifications/') ? null : bad(-32600, 'Invalid Request: the id is missing');
  if (typeof msg.id !== 'string' && !Number.isInteger(msg.id)) return bad(-32600, 'Invalid Request: the id must be a string or an integer');
  if (!plainObject(meta) || typeof meta[`${META}protocolVersion`] !== 'string' || !plainObject(meta[`${META}clientCapabilities`])) {
    return bad(-32602, `Invalid params: _meta must carry ${META}protocolVersion and ${META}clientCapabilities`);
  }
  if (meta[`${META}protocolVersion`] !== version) return bad(HEADER_MISMATCH, 'Header mismatch: MCP-Protocol-Version does not match the request body');
  if (headers['mcp-method'] !== msg.method) return bad(HEADER_MISMATCH, 'Header mismatch: Mcp-Method is missing or does not match the request body');
  const name = nameSource(msg);
  if (typeof name === 'string' && headerText(String(headers['mcp-name'] ?? '')) !== name) {
    return bad(HEADER_MISMATCH, 'Header mismatch: Mcp-Name is missing or does not match the request body');
  }
  return null;
}

/** Adds what 2026-07-28 expects in every result, and the error code it uses for "not found". */
function modernReply(method, res) {
  if (res?.error?.code === -32002) res.error.code = -32602;
  if (!res?.result) return res;
  res.result = {
    resultType: 'complete',
    ...res.result,
    ...(CACHEABLE_METHODS.has(method) ? { ttlMs: CACHE_TTL_MS, cacheScope: 'private' } : {}),
    _meta: { ...res.result._meta, [`${META}serverInfo`]: SERVER_INFO },
  };
  return res;
}

/** Tool visibility for remote clients. */
export function createToolFilter(cfg) {
  const allow = new Set(cfg.toolAllowlist);
  return (name, { canWrite = false } = {}) => {
    if (REMOTE_HIDDEN.has(name)) return false;
    if (allow.size && !allow.has(name)) return false;
    if (!cfg.listWriteTools && (readOnlyMode() || !canWrite) && accessOf(name) === 'write') return false;
    return true;
  };
}

/**
 * How a JSON-RPC message is recorded in the audit trail: the tool, whether the server offers it,
 * its access class and whether this call writes. Exported for tests.
 */
export function classifyCall(cfg, method, params, env = process.env, { canWrite = false } = {}) {
  if (method !== 'tools/call') {
    return { visible: true, writes: false, target: method === 'resources/read' ? params?.uri : method === 'prompts/get' ? params?.name : undefined };
  }
  const tool = typeof params?.name === 'string' ? params.name : '';
  const args = params?.arguments && typeof params.arguments === 'object' ? params.arguments : {};
  const visible = Boolean(tool) && createToolFilter(cfg)(tool, { canWrite: true }) && accessOf(tool) !== 'unclassified';
  // A tool the server has but hides from this call only because it writes (a read-only server
  // that does not list write tools) is still named in the audit trail, so an attempt to change a
  // read-only server is recorded as that tool, not as an unknown name.
  const known = visible || (Boolean(tool) && hiddenForWrite(cfg, tool));
  // A caller without write is refused before the call runs (write_refused), so no intent to write
  // is recorded for it and it never waits on the audit acknowledgement.
  const writes = visible && callWrites(tool, args) && (readOnlyMode() || canWrite);
  return { tool, visible, known, access: known ? accessOf(tool) : 'unclassified', writes, args: params?.arguments };
}

/** True when a classified tool is hidden only because it writes and the server or caller cannot. */
function hiddenForWrite(cfg, tool) {
  if (REMOTE_HIDDEN.has(tool) || accessOf(tool) !== 'write') return false;
  if (cfg.toolAllowlist?.length && !cfg.toolAllowlist.includes(tool)) return false;
  return !cfg.listWriteTools && readOnlyMode();
}

/**
 * Wraps the shared dispatcher with the remote policy. Exported for tests. `ctx.outcome` is set
 * when a refusal branch here decides the result, so the audit trail never parses error text.
 */
export function createRemoteDispatch(cfg, { inner = dispatch, env = process.env } = {}) {
  const visible = createToolFilter(cfg);
  const instructionsFor = (canWrite) => (readOnlyMode() ? REMOTE_INSTRUCTIONS_READONLY
    : canWrite ? REMOTE_INSTRUCTIONS_WRITE : REMOTE_INSTRUCTIONS_READ_CALLER);

  return async function remoteDispatch(method, params, id, ctx = {}) {
    if (!ctx.modern) return answer(method, params, id, ctx);
    if (id !== undefined && !MODERN_METHODS.has(method)) return rpcError(id, -32601, 'Method not found');
    if (method === 'server/discover') {
      return modernReply(method, { jsonrpc: '2.0', id, result: {
        supportedVersions: SUPPORTED_PROTOCOL_VERSIONS,
        capabilities: { tools: {}, resources: {}, prompts: {} },
        instructions: instructionsFor(ctx.canWrite === true),
      } });
    }
    return modernReply(method, await answer(method, params, id, ctx));
  };

  async function answer(method, params, id, ctx) {
    // A caller the authenticator did not grant write (MCP_WRITE_BEARER_TOKENS, MCP_ENTRA_WRITE_ROLES)
    // is treated as read-only even when the server allows writes.
    // Only an explicit grant counts: a missing canWrite (a custom authenticator) is read-only.
    const canWrite = ctx.canWrite === true;
    if (method === 'initialize') {
      const res = await inner(method, params, id);
      if (res?.result) {
        const asked = params?.protocolVersion;
        res.result.protocolVersion = HANDSHAKE_PROTOCOL_VERSIONS.includes(asked) ? asked : HANDSHAKE_PROTOCOL_VERSIONS[0];
        res.result.instructions = instructionsFor(canWrite);
      }
      return res;
    }
    if (method === 'tools/list') {
      const res = await inner(method, params, id);
      if (res?.result?.tools) {
        res.result.tools = res.result.tools
          .filter(t => visible(t.name, { canWrite }))
          .map(t => ({ ...t, inputSchema: remoteSchema(t.name, t.inputSchema) }));
      }
      return res;
    }
    if (method === 'tools/call') {
      const name = params?.name;
      // Only a string that names a classified tool this server offers reaches the dispatcher, so
      // the audit classification (classifyCall) and what runs always agree. A name of another type
      // (the dispatcher's table lookup would turn ["x"] into "x") or an inherited property name
      // (toString) is refused here, before any gate is skipped.
      if (typeof name !== 'string' || !name) { ctx.outcome = 'tool_not_found'; return rpcError(id, -32602, 'Tool not found: the tool name must be a non-empty string'); }
      if (!visible(name, { canWrite: true }) || accessOf(name) === 'unclassified') {
        // The reply is the same either way; the audit trail tells a refused write from a typo.
        ctx.outcome = hiddenForWrite(cfg, name) ? 'read_only_refused' : 'tool_not_found';
        return rpcError(id, -32602, `Tool not found: ${name.slice(0, 100)}`);
      }
      try {
        refusePathArgs(name, params?.arguments);
      } catch (e) {
        ctx.outcome = 'path_arg_refused';
        return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: `Error: ${e.message}` }], isError: true } };
      }
      const args = params?.arguments && typeof params.arguments === 'object' ? params.arguments : {};
      if (!readOnlyMode() && !canWrite && callWrites(name, args)) {
        ctx.outcome = 'write_refused';
        return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: WRITE_REFUSED_TEXT }], isError: true } };
      }
      const hasId = id !== undefined && id !== null;
      const res = await inner(method, params, hasId ? scopedRequestId(ctx.caller, id) : id, { signal: ctx.signal, caller: ctx.caller });
      if (res && hasId) res.id = id;
      // The shared gate refuses a write in read-only mode with an isError result; the same test
      // tells the audit trail that this was a read-only refusal, not a tool failure.
      if (res?.result?.isError && readOnlyMode() && callWrites(name, params?.arguments && typeof params.arguments === 'object' ? params.arguments : {})) {
        ctx.outcome = 'read_only_refused';
      } else if (res?.error?.code === -32602 && /^Tool not found/.test(res.error.message || '')) {
        ctx.outcome = 'tool_not_found';
      }
      for (const c of res?.result?.content || []) if (c.type === 'text') c.text = rewriteAdvice(c.text);
      return res;
    }
    if (method === 'resources/list') {
      const res = await inner(method, params, id);
      if (res?.result?.resources) res.result.resources = res.result.resources.filter(r => !REMOTE_HIDDEN_RESOURCES.has(r.uri));
      return res;
    }
    if (method === 'resources/read' && REMOTE_HIDDEN_RESOURCES.has(params?.uri)) {
      const res = rpcError(id, -32002, `Resource not found: ${String(params.uri).slice(0, 100)}`);
      res.error.data = { uri: params.uri };
      return res;
    }
    if (method === 'notifications/cancelled') {
      const rid = params?.requestId;
      if (rid === undefined || rid === null) return null;
      return inner(method, { ...params, requestId: scopedRequestId(ctx.caller, rid) }, id);
    }
    return inner(method, params, id);
  }
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers['content-length']);
    // On 413 the rest of the body is not read: the reply carries Connection: close and the socket
    // is closed after it, so an oversized upload cannot keep a connection busy.
    if (Number.isFinite(declared) && declared > limit) { reject(Object.assign(new Error('body too large'), { status: 413 })); return; }
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        req.removeAllListeners('data');
        req.pause();
        reject(Object.assign(new Error('body too large'), { status: 413 }));
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

/** Simple fixed-window limiter per caller. */
function createLimiter(perMinute) {
  const windows = new Map();
  return (key) => {
    if (!perMinute) return true;
    const now = Date.now();
    const w = windows.get(key);
    if (!w || now - w.start >= 60000) { windows.set(key, { start: now, n: 1 }); return true; }
    w.n += 1;
    if (windows.size > 10000) for (const [k, v] of windows) if (now - v.start >= 60000) windows.delete(k);
    return w.n <= perMinute;
  };
}

/** The audit outcome of a dispatched message, from the reply and the dispatcher's ctx. */
function rpcOutcome(r, ctx) {
  if (ctx.outcome) return ctx.outcome;
  if (r?.error) {
    if (r.error.code === -32601) return 'method_not_found';
    if (r.error.code === -32603) return 'dispatch_exception';
    return 'invalid_request';
  }
  if (r?.result?.isError) return 'tool_error';
  return 'ok';
}

function errorText(r) {
  if (r?.error?.message) return String(r.error.message);
  const c = r?.result?.isError ? (r.result.content || []).find(x => x?.type === 'text') : null;
  return c ? String(c.text) : '';
}

export function createHandler(cfg, deps = {}) {
  const authenticate = deps.authenticate || createAuthenticator(cfg, deps);
  const remoteDispatch = deps.remoteDispatch || createRemoteDispatch(cfg, deps);
  // The audit trail (lib/audit.js), or null when MCP_AUDIT=false or in tests that do not pass one.
  const audit = deps.audit || null;
  const failMode = audit ? cfg.audit.failMode : 'open';
  const syncDelivery = Boolean(audit && cfg.audit.delivery === 'sync');
  const allowed = createLimiter(cfg.rateLimitPerMinute);
  // Authenticated requests being worked on at once; above the cap a request gets 503 at once.
  const maxActive = cfg.maxConcurrentRequests || 32;
  let active = 0;
  const origins = new Set(cfg.allowedOrigins);
  // Host allowlist (DNS-rebinding protection for non-browser paths too): the configured hosts,
  // the public URL's host, and the loopback names when the server listens on loopback.
  const hosts = new Set(cfg.allowedHosts);
  if (cfg.publicUrl) { try { hosts.add(new URL(cfg.publicUrl).hostname.toLowerCase()); } catch { /* config.js validates the URL */ } }
  if (['127.0.0.1', '::1', 'localhost'].includes(cfg.host)) for (const h of ['localhost', '127.0.0.1', '[::1]']) hosts.add(h);
  const hostOk = (req) => {
    if (hosts.size === 0) return true;
    // The Host header only: proxies pass it through, and X-Forwarded-Host can be set by the client.
    const raw = String(req.headers.host || '').trim().toLowerCase();
    const name = raw.startsWith('[') ? raw.slice(0, raw.indexOf(']') + 1) : raw.split(':')[0];
    return hosts.has(name);
  };

  // Only a plain host name or address, with an optional port, is copied into a URL the server
  // sends back (the sign-in challenge and the protected-resource metadata).
  const HOST_RE = /^(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?$/;
  const baseUrl = (req) => {
    if (cfg.publicUrl) return cfg.publicUrl;
    const fwdProto = cfg.trustProxy && req.headers['x-forwarded-proto'] ? String(req.headers['x-forwarded-proto']).split(',')[0].trim().toLowerCase() : '';
    const proto = fwdProto === 'https' || fwdProto === 'http' ? fwdProto : (req.socket.encrypted ? 'https' : 'http');
    const given = String((cfg.trustProxy && req.headers['x-forwarded-host']) || req.headers.host || '').split(',')[0].trim();
    const host = HOST_RE.test(given) ? given : `${cfg.host}:${cfg.port}`;
    return `${proto}://${host}`;
  };

  // One bad request must never stop the server: anything a request makes the code below throw is
  // answered here with a 500 that says nothing about the cause.
  return async function handler(req, res) {
    try {
      return await handle(req, res);
    } catch (e) {
      logLine({ event: 'handler_error', method: req.method, error: e?.name || 'Error' });
      if (!res.headersSent) res.writeHead(500, { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', connection: 'close' });
      if (!res.writableEnded) res.end(JSON.stringify({ error: 'internal error' }));
      return undefined;
    }
  };

  async function handle(req, res) {
    const started = Date.now();
    const reqId = randomUUID();
    let path = null;
    try { path = new URL(req.url, 'http://local').pathname; } catch { /* answered with 400 below */ }
    const log = { reqId, method: req.method, path };
    const pvHeader = req.headers['mcp-protocol-version'];
    const info = audit ? {
      correlation: reqId,
      httpMethod: req.method,
      ip: audit.clientIp(req),
      protocolVersion: SUPPORTED_PROTOCOL_VERSIONS.includes(pvHeader) ? pvHeader : undefined,
    } : null;

    const send = (status, body, headers = {}) => {
      const h = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...headers };
      if (body !== undefined && body !== null) {
        const text = typeof body === 'string' ? body : JSON.stringify(body);
        h['content-type'] = h['content-type'] || 'application/json';
        res.writeHead(status, h);
        res.end(text);
      } else {
        res.writeHead(status, h);
        res.end();
      }
      logLine({ ...log, status, ms: Date.now() - started });
    };

    if (path === null) return send(400, { error: 'bad request' }, { connection: 'close' });

    // Origin check (DNS-rebinding protection) and CORS for an allowlisted browser client.
    const origin = req.headers.origin;
    const cors = {};
    if (origin) {
      if (!origins.has(origin)) {
        if (audit && path === cfg.path) audit.refused({ ...info, outcome: 'origin_refused', http: 403 });
        return send(403, { error: 'origin not allowed' });
      }
      Object.assign(cors, {
        'access-control-allow-origin': origin,
        vary: 'Origin',
        'access-control-expose-headers': 'mcp-protocol-version, www-authenticate',
      });
    }
    if (req.method === 'OPTIONS') {
      return send(204, null, {
        ...cors,
        'access-control-allow-methods': 'POST, GET, OPTIONS',
        'access-control-allow-headers': `authorization, content-type, accept, mcp-protocol-version, mcp-method, mcp-name, mcp-session-id, ${cfg.apiKeyHeader}`,
        'access-control-max-age': '600',
      });
    }

    if (req.method === 'GET' && path === '/healthz') return send(200, { status: 'ok' }, cors);
    if (req.method === 'GET' && path === '/readyz') {
      const ready = hasS1Creds();
      return send(ready ? 200 : 503, { ready }, cors);
    }
    if (req.method === 'GET' && usesOAuth(cfg) && (path === PRM_PATH || path === `${PRM_PATH}${cfg.path}`)) {
      return send(200, protectedResourceMetadata(cfg, baseUrl(req)), cors);
    }

    if (path !== cfg.path) return send(404, { error: 'not found' }, cors);
    if (!hostOk(req)) {
      audit?.refused({ ...info, outcome: 'host_refused', http: 403 });
      return send(403, { error: 'host not allowed' }, cors);
    }
    if (req.method !== 'POST') return send(405, { error: 'method not allowed' }, { ...cors, allow: 'POST' });

    // Authenticate before reading the body.
    let who;
    try {
      who = await authenticate(req);
    } catch (e) {
      const known = e instanceof AuthError;
      const status = known ? e.status : 401;
      const err = known ? e.error : 'invalid_token';
      const description = known ? e.message : 'invalid token';
      // Why a signed-in person is refused goes in the challenge and, as a JSON-RPC error, in the
      // body, so a client can show it. Without it, clients tell people to sign in again, which
      // cannot help: an administrator has to give them access.
      const noAccess = known && e.noAccess === true;
      const shown = noAccess ? NO_ACCESS_TEXT : description;
      const challenge = `Bearer error="${err}", error_description="${shown}"`
        + (usesOAuth(cfg) ? `, resource_metadata="${baseUrl(req)}${PRM_PATH}"` : '');
      log.auth = 'refused';
      log.reason = description;
      // Whose token it was, when the identity provider vouched for it: for the logs, never the reply.
      const refused = known && e.who ? { ...e.who, mode: cfg.auth } : null;
      if (refused) log.caller = subjectLabel(refused.subject);
      audit?.authRefused({ ...info, http: status, reason: known ? e.message : '', authMode: cfg.auth, who: refused ? audit.actor(refused) : null });
      return send(status, noAccess ? rpcError(null, NO_ACCESS_CODE, shown) : { error: err, error_description: description }, { ...cors, 'www-authenticate': challenge });
    }
    log.caller = who.mode === 'none' ? 'loopback' : subjectLabel(who.subject);
    const caller = audit ? audit.actor(who) : null;
    const refuse = (outcome, status, body, headers) => {
      audit?.transportRefused(caller, { ...info, outcome, http: status });
      return send(status, body, headers);
    };

    // Every message counts against the caller's limit: the first before its body is read, so a
    // refused body costs the caller too, and the rest of a batch once their number is known.
    const limited = (count) => {
      audit?.rateLimited(caller, { ...info, count });
      return send(429, { error: 'rate limited' }, { ...cors, 'retry-after': '60' });
    };
    if (!allowed(who.subject)) return limited(1);

    const ctype = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (ctype !== 'application/json') return refuse('bad_content_type', 415, rpcError(null, -32700, 'Content-Type must be application/json'), cors);

    let raw;
    try {
      raw = await readBody(req, cfg.maxBodyBytes);
    } catch (e) {
      return refuse(e.status === 413 ? 'body_too_large' : 'parse_error', e.status || 400,
        rpcError(null, -32700, e.status === 413 ? `request body exceeds ${cfg.maxBodyBytes} bytes` : 'could not read body'),
        e.status === 413 ? { ...cors, connection: 'close' } : cors);
    }

    let msg;
    try { msg = JSON.parse(raw); } catch { return refuse('parse_error', 400, rpcError(null, -32700, 'Parse error'), cors); }

    const batch = Array.isArray(msg);
    const messages = batch ? msg : [msg];
    if (messages.length === 0 || messages.length > MAX_BATCH) return refuse('invalid_request', 400, rpcError(null, -32600, `Invalid Request (1 to ${MAX_BATCH} messages)`), cors);
    // The header binds only the requests after initialize. An initialize that proposes a version this
    // server does not know is answered with one it does (createRemoteDispatch), not refused.
    if (pvHeader && !SUPPORTED_PROTOCOL_VERSIONS.includes(pvHeader) && (batch || msg?.method !== 'initialize')) {
      const requested = /^[\w.-]{1,20}$/.test(pvHeader) ? pvHeader : 'invalid';
      log.reason = `unsupported MCP-Protocol-Version ${requested}`;
      return refuse('bad_protocol_version', 400, {
        jsonrpc: '2.0',
        id: !batch && ['string', 'number'].includes(typeof msg?.id) ? msg.id : null,
        error: { code: UNSUPPORTED_PROTOCOL_VERSION, message: 'Unsupported protocol version', data: { supported: SUPPORTED_PROTOCOL_VERSIONS, requested } },
      }, cors);
    }
    const modern = messages.some(m => isModern(req.headers, m));
    if (modern) {
      const problem = batch ? rpcError(null, -32600, `Invalid Request: ${MODERN_PROTOCOL_VERSION} takes one message per request`)
        : modernRequestError(req.headers, msg);
      if (problem) {
        log.reason = problem.error.message;
        return refuse('invalid_request', 400, problem, cors);
      }
    }
    for (let i = 1; i < messages.length; i++) {
      if (!allowed(who.subject)) return limited(messages.length);
    }

    if (active >= maxActive) return refuse('busy', 503, { error: 'server busy' }, { ...cors, 'retry-after': '5' });
    active += 1;
    try {
      return await handleMessages();
    } finally {
      active -= 1;
    }

    async function handleMessages() {
    // A client that disconnects before its reply aborts the calls it started, so a long tool
    // (detection_prove) cleans up instead of running on for nobody.
    const gone = new AbortController();
    res.on('close', () => { if (!res.writableFinished) gone.abort('the client disconnected'); });
    // The HTTP status these messages will be answered with: 202 when none of them gets a reply.
    const willReply = messages.some(m => !m || typeof m !== 'object' || m.jsonrpc !== '2.0' || (m.method !== undefined && m.id !== undefined));
    // 2026-07-28 answers a method this server does not have with 404.
    const httpStatus = !willReply ? 202 : modern && !MODERN_METHODS.has(msg.method) ? 404 : 200;
    const replies = [];
    for (let i = 0; i < messages.length; i++) {
      const m = messages[i];
      const at = { ...info, batchIndex: i, batchSize: messages.length, http: httpStatus };
      if (!m || typeof m !== 'object' || m.jsonrpc !== '2.0' || (m.method !== undefined && typeof m.method !== 'string')) {
        replies.push(rpcError(m?.id, -32600, 'Invalid Request'));
        audit?.rpc(caller, { ...at, method: 'invalid', id: m?.id, outcome: 'invalid_request', rpcCode: -32600 });
        continue;
      }
      if (m.method === undefined) continue;                 // a response from the client: nothing to do
      const isNotification = m.id === undefined;
      const entry = { reqId, event: 'rpc', caller: log.caller, rpc: m.method.slice(0, 64) };
      if (m.method === 'tools/call') entry.tool = typeof m.params?.name === 'string' ? m.params.name.slice(0, 64) : '';
      let call = null;
      try {
        if (audit) call = classifyCall(cfg, m.method, m.params, deps.env, { canWrite: who.canWrite === true });
      } catch {
        // Arguments of the wrong type (an object where text belongs): the call does not run.
        if (!isNotification) replies.push(rpcError(m.id, -32602, 'Invalid params'));
        audit.rpc(caller, { ...at, method: m.method, id: m.id, outcome: 'invalid_request', rpcCode: -32602 });
        logLine({ ...entry, rpcError: -32602 });
        continue;
      }
      const fields = call ? { ...at, method: m.method, id: m.id, tool: call.tool, toolKnown: call.known, access: call.access, writes: call.writes, args: call.args, target: call.target } : null;

      // Writes (and in closed-all every tool call and resource read) record their intent first.
      // In a fail-closed mode the call runs only once the AI SIEM has acknowledged that record.
      const gated = failMode === 'closed-all' ? (m.method === 'tools/call' || m.method === 'resources/read') : call?.writes;
      if (audit && call.visible && (call.writes || (failMode !== 'open' && gated))) {
        const intent = audit.intent(caller, fields);
        if (failMode !== 'open' && gated) {
          const acked = intent.queued && await audit.waitFor(intent.seq, cfg.audit.confirmTimeoutMs);
          if (!acked) {
            const refusal = m.method === 'tools/call'
              ? { jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: REFUSAL_TEXT }], isError: true } }
              : rpcError(m.id, -32000, REFUSAL_TEXT.replace(/^Error: /, ''));
            if (!isNotification) replies.push(modern ? modernReply(m.method, refusal) : refusal);
            audit.rpc(caller, { ...fields, outcome: 'audit_unavailable_refused', rpcCode: refusal.error?.code });
            entry.auditRefused = true;
            logLine(entry);
            continue;
          }
        }
      }

      const t0 = Date.now();
      const ctx = { caller: who.subject, canWrite: who.canWrite === true, signal: gone.signal, modern };
      let r;
      let threw = false;
      try {
        r = await remoteDispatch(m.method, m.params, m.id, ctx);
        if (!isNotification && r) replies.push(r);
        if (r?.error) entry.rpcError = r.error.code;
        if (r?.result?.isError) entry.toolError = true;
      } catch (e) {
        threw = true;
        entry.dispatchError = String(e.message).slice(0, 200);
        if (!isNotification) replies.push(rpcError(m.id, -32603, 'Internal error'));
      }
      entry.ms = Date.now() - t0;
      logLine(entry);
      if (audit) {
        audit.rpc(caller, {
          ...fields,
          duration: entry.ms,
          outcome: threw ? 'dispatch_exception' : rpcOutcome(r, ctx),
          rpcCode: threw ? -32603 : r?.error?.code,
          errorMessage: threw ? '' : errorText(r),
        });
      }
    }

    // sync delivery (Cloud Run with request-based billing): answer only once the AI SIEM has the
    // records, because the CPU may be throttled after the response. Never while the sink is down.
    if (syncDelivery && audit.sinkHealthy() && audit.lastSeq >= 0) await audit.waitFor(audit.lastSeq, cfg.audit.syncTimeoutMs);

    const headers = { ...cors };
    if (replies.length === 0) return send(202, null, headers);
    return send(httpStatus, batch ? replies : replies[0], headers);
    }
  };
}
