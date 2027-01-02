/**
 * MCP audit trail: one OCSF 1.10.0 API Activity record (class 6003) per JSON-RPC message, per
 * refused request, and per lifecycle event (start, stop, checkpoint, sink_gap, audit_suppressed).
 *
 * Every record:
 * - holds only strings, booleans, safe integers and objects (no arrays, nulls or floats), so the
 *   SIEM copy, the cloud log copy and a write-once copy all canonicalise to the same bytes;
 * - carries no personal data by default: opaque caller ids (Entra object id, tenant id, calling
 *   app id, session and token ids; a key fingerprint for bearer callers), argument names, sizes and
 *   a keyed HMAC of the arguments. Names, UPNs, e-mail addresses, IP addresses, User-Agent,
 *   request and response bodies and tool output are never recorded. MCP_AUDIT_ARGS=full and
 *   MCP_AUDIT_CLIENT_IP are opt-ins;
 * - is chained: unmapped.chain.prev is the hash of the previous record of this process and
 *   unmapped.chain.hash is SHA-256 over the canonical JSON of the record without that hash.
 *
 * Each record goes to stdout as {"mcp_audit":"v1","record":{...}} (the cloud log copy) and, when
 * the AI SIEM sink is on, to the HEC queue (lib/audit-hec.js). stderr stays the operational log.
 */

import { createHmac, randomUUID as cryptoUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { hostname as osHostname } from 'node:os';
import { argsHmac, assertAuditValue, canonical, sha256hex, ZERO_HASH } from './audit-canon.js';
import { createHecSink } from './audit-hec.js';
import { redact as vendorRedact } from '../../lib/redact.js';
import { ALL_TOOLS } from '../../lib/server-core.js';
import { resolvedPostPath, stripGraphqlStringsAndComments } from '../../lib/access.js';

export const OCSF_VERSION = '1.10.0';
const STDOUT_CAP = 32 * 1024 * 1024;
const ARGS_FULL_MAX = 4096;
const ERROR_MESSAGE_MAX = 256;
const ACTIVITY_NAMES = { 0: 'Unknown', 1: 'Create', 2: 'Read', 3: 'Update', 4: 'Delete', 5: 'List', 99: 'Other' };
const LIST_METHODS = new Set(['tools/list', 'resources/list', 'resources/templates/list', 'prompts/list']);
const READ_METHODS = new Set(['resources/read', 'prompts/get']);
// resources/read URIs and prompts/get names the server offers; anything else is recorded as a hash.
const KNOWN_TARGETS = new Set(['sentinelone://soc-context', 'sentinelone://credentials-status', 'soc_analyst', 'session_init']);
// Write-call arguments that name the object changed (the shared server's WRITE line, minus free text).
const TARGET_KEYS = ['path', 'udoId', 'id', 'alertId', 'caseId', 'ruleId', 'action', 'workflowId', 'workflowIds', 'scope', 'accountIds', 'siteIds'];
const TARGET_MAX = 200;
const TARGET_LIST_MAX = 1000;
const SECRET_KEY = /token|secret|password|passwd|api[-_]?key|authorization|credential/i;
// JSON-RPC ids kept as sent: numbers, digit strings and UUIDs. Any other id is caller-chosen text
// (it could be a name) and is recorded as a hash.
const PLAIN_ID = /^(?:\d{1,20}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;
// MCP methods (revisions 2024-11-05 to 2026-07-28) and the handler's 'invalid' marker. Any other
// method name is caller-chosen text and is recorded as a hash.
const MCP_METHODS = new Set([
  'initialize', 'server/discover', 'ping', 'tools/list', 'tools/call', 'resources/list', 'resources/templates/list', 'resources/read',
  'resources/subscribe', 'resources/unsubscribe', 'prompts/list', 'prompts/get', 'completion/complete', 'logging/setLevel',
  'roots/list', 'sampling/createMessage', 'elicitation/create', 'notifications/initialized', 'notifications/cancelled',
  'notifications/progress', 'notifications/roots/list_changed', 'notifications/message', 'invalid',
]);
// Authenticated refusals (rate_limited, transport_refused) are capped per caller; past this many
// callers in one minute they share one bucket.
const CAP_CALLERS_MAX = 10000;

let schemaNames = null;
/** The top-level argument names a tool's input schema declares (shared tools and skill-script tools). */
function schemaArgNames(tool) {
  if (!schemaNames) {
    schemaNames = new Map();
    for (const t of ALL_TOOLS) schemaNames.set(t.name, new Set(Object.keys(t.inputSchema?.properties || {})));
  }
  return schemaNames.get(tool) || null;
}

export const OUTCOMES = Object.freeze([
  'ok', 'tool_error', 'read_only_refused', 'write_refused', 'path_arg_refused', 'tool_not_found', 'method_not_found', 'invalid_request',
  'dispatch_exception', 'audit_unavailable_refused', 'auth_missing', 'auth_invalid', 'auth_insufficient_scope',
  'auth_idp_unavailable', 'origin_refused', 'host_refused', 'rate_limited', 'body_too_large', 'bad_content_type',
  'bad_protocol_version', 'parse_error', 'busy',
]);

export const REFUSAL_TEXT = 'Error: refused: the audit log could not be written. No change was made.';

function packageVersion() {
  try { return JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')).version || 'unknown'; } catch { return 'unknown'; }
}

// The last word of a console API path whose POST creates something, for paths with no verb in them.
// tests/http/audit.test.mjs checks this list against every POST in the bundled API reference.
const CREATE_COLLECTIONS = new Set(['accounts', 'bulk', 'collection-profiles', 'config-override', 'connections', 'cred-groups',
  'csv-filter', 'datatables', 'destination-profiles', 'details', 'device-control', 'dv-add-to-blacklist', 'estimator', 'exclusions',
  'file', 'firewall-control', 'groups', 'iocs', 'locations', 'maintenance-windows', 'notes', 'policy', 'remote-scripts',
  'report-tasks', 'restrictions', 'role', 'rules', 'scanner-policy', 'service-users', 'sites', 'software', 'stix', 'tag-manager',
  'tags', 'token', 'unified-exclusions', 'user-config', 'users']);
const NOT_CREATE = /\/ranger\/tags$|\/upgrade-policy\/policy\/[^/]+$/;

/** 4 Delete, 1 Create or 0 for the verb in a name such as deleteAlertNote, copy-rules or delete-users. */
function verbActivity(name) {
  const words = name.replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase().split(/[-_]/);
  if (words[0] === 'batch' || words[0] === 'bulk') words.shift();
  if (words[0] === 'delete' || words[0] === 'remove') return 4;
  return ['create', 'add', 'import', 'upload', 'generate', 'copy', 'clone', 'duplicate'].includes(words[0]) ? 1 : 0;
}

/**
 * Names of the top-level fields of every mutation in a GraphQL document. Aliases, arguments and
 * directives are not fields; a fragment spread stands for the fields of its fragment.
 */
function mutationFields(query) {
  const text = typeof query === 'string' ? stripGraphqlStringsAndComments(query.slice(0, 100_000)) : null;
  if (!text) return [];
  let doc = '';                         // the document without its (arguments)
  let parens = 0;
  for (const c of text) {
    if (c === '(') parens += 1;
    else if (c === ')') parens = Math.max(0, parens - 1);
    else if (!parens) doc += c;
  }
  const tokens = [...doc.replace(/@\s*\w+/g, ' ').matchAll(/\.\.\.|[{}:]|\w+/g)].map(m => m[0]);
  const out = [];
  const fragments = new Map();
  const open = [];                      // one entry per open brace: the list its fields go to, or null
  let head = [];                        // the words before a top-level brace
  let inline = false;                   // the next brace opens an inline fragment
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    const list = open.at(-1);
    if (t === '{') {
      if (open.length) open.push(inline ? list : null);
      else if (head[0] === 'mutation') open.push(out);
      else if (head[0] === 'fragment') { const own = []; fragments.set(head[1], own); open.push(own); } else open.push(null);
      inline = false;
      head = [];
    } else if (t === '}') open.pop();
    else if (t === '...') {
      if (tokens[i + 1] === 'on') { i += 2; inline = true; } else if (tokens[i + 1] === '{') inline = true;
      else { i += 1; list?.push({ spread: tokens[i] }); }
    } else if (!open.length) head.push(t);
    else if (tokens[i + 1] === ':') i += 1;
    else if (t !== ':') list?.push(t);
  }
  const names = [];
  const seen = new Set();
  const todo = [out];                   // a loop, so a long chain of fragments cannot exhaust the stack
  while (todo.length) {
    for (const f of todo.pop()) {
      if (typeof f === 'string') names.push(f);
      else if (!seen.has(f.spread)) { seen.add(f.spread); todo.push(fragments.get(f.spread) || []); }
    }
  }
  return names;
}

/** activity_id for a write sent through s1_api_post, from its path or its GraphQL mutation. */
function postActivity(args) {
  const path = resolvedPostPath(args?.path)?.replace(/\/+$/, '');
  if (!path) return 3;
  if (path.endsWith('/graphql')) {
    const kinds = new Set([args.body].flat().flatMap(b => mutationFields(b?.query)).map(verbActivity));
    return kinds.size === 1 ? ([...kinds][0] || 3) : 3;
  }
  // Ids in a path are not words: /accounts/<id>/uninstall-password/generate is named by its last word.
  const last = path.split('/').filter(x => x && !/^(\d+|\{.*\}|[0-9a-f-]{36})$/i.test(x)).at(-1) || '';
  return verbActivity(last) || (CREATE_COLLECTIONS.has(last) && !NOT_CREATE.test(path) ? 1 : 3);
}

/** OCSF activity_id for a JSON-RPC method (and, for tools/call, whether and how it writes). */
export function activityFor(method, { writes = false, tool = '', args } = {}) {
  if (LIST_METHODS.has(method)) return 5;
  if (READ_METHODS.has(method)) return 2;
  if (method === 'tools/call') {
    if (!writes) return 2;
    if (/_delete|delete_/.test(tool)) return 4;
    if (/_create|create_|_import|_ingest|post_alert|add_note|post_message/.test(tool)) return 1;
    return tool === 's1_api_post' ? postActivity(args) : 3;
  }
  return 99;
}

/** Maps a fixed AuthError message to the audit vocabulary, so no token text can reach a record. */
export function authOutcome(status, message) {
  if (status === 503) return 'auth_idp_unavailable';
  if (status === 403) return 'auth_insufficient_scope';
  if (/^missing /.test(String(message || ''))) return 'auth_missing';
  return 'auth_invalid';
}

/**
 * Short hash of caller-chosen text. Keyed with the argument fingerprint key when there is one, so
 * a short value (a name used as an id) cannot be confirmed by guessing without the key.
 */
function short(text, n, key = null) {
  return createHmac('sha256', key || 'audit-id').update(`id:${String(text)}`).digest('hex').slice(0, n);
}

/** The JSON-RPC id as a safe string: kept when it is a number, a digit string or a UUID, else hashed. */
export function requestUid(id, key = null) {
  if (id === undefined || id === null) return undefined;
  if (typeof id === 'number' && Number.isFinite(id)) return String(id);
  if (typeof id === 'string' && PLAIN_ID.test(id)) return id;
  return `h:${short(JSON.stringify(id), 16, key)}`;
}

/** MCP method names are kept; anything else is caller-chosen text and is hashed. */
export function safeMethod(method, key = null) {
  const m = String(method ?? '');
  return MCP_METHODS.has(m) ? m : `h:${short(m, 16, key)}`;
}

function truncateIp(ip) {
  const v4 = /^(?:::ffff:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/i.exec(ip);
  if (v4) return `${v4[1]}.${v4[2]}.${v4[3]}.0`;
  if (ip.includes(':')) {
    const head = ip.split('::')[0].split(':').filter(Boolean);
    const groups = [...head, '0', '0', '0'].slice(0, 3);
    return `${groups.join(':')}::`;
  }
  return '';
}

/**
 * createAudit(cfg, deps): the audit trail for one process. cfg is the full server config
 * (cfg.audit from config.js). deps lets tests replace the clock, ids, stdout and the sink.
 */
export function createAudit(cfg, deps = {}) {
  const a = cfg.audit;
  const {
    now = () => Date.now(),
    randomUUID = cryptoUUID,
    stdout = process.stdout,
    stderr = (s) => process.stderr.write(s),
    hostname = osHostname(),
    setInterval: setI = globalThis.setInterval,
    clearInterval: clearI = globalThis.clearInterval,
    strict = false,
    serverName = 's1-secops-mcp-server',
    version = packageVersion(),
    sinkDeps = {},
  } = deps;

  const instance = randomUUID();
  let seq = 0;
  let prev = ZERO_HASH;
  let stdoutPending = 0;
  let stdoutDropped = 0;
  let stdoutBroken = false;
  let drainWaiters = [];
  let sinceCheckpoint = 0;
  let checkpointTimer = null;
  let stopped = false;
  let stopSeq = -1;
  let finalStop = false;
  const warned = new Set();
  const refusals = { start: 0, buckets: new Map(), dropped: 0 };
  const product = { name: serverName, vendor_name: 'SentinelOne', version: String(version) };
  const host = String(hostname || 'unknown').slice(0, 128);
  const key = a.argsKey || null;

  // A closed stdout pipe (EPIPE) must not take the server down: count the lost lines instead.
  if (typeof stdout.on === 'function') {
    stdout.on('error', () => {
      stdoutBroken = true;
      stdoutPending = 0;
      const w = drainWaiters; drainWaiters = []; for (const r of w) r();
    });
  }

  const warn = (msg) => {
    if (warned.has(msg)) return;
    warned.add(msg);
    try { stderr(`[s1-secops-mcp-http] audit: ${msg}\n`); } catch { /* ignore */ }
  };

  const sink = deps.sink !== undefined ? deps.sink : (a.siem === 'on'
    ? createHecSink({
      url: a.hecUrl, token: a.hecToken, dataSourceName: a.dataSourceName, host,
      batchMax: a.batchMax, flushMs: a.flushMs, queueMax: a.queueMax,
    }, { stderr, ...sinkDeps, onGap: (from, to) => emitGap(from, to) })
    : null);

  /** Masks configured secrets and secret-named keys. For the opt-in free-text fields only. */
  function redactText(text) {
    let s = vendorRedact(String(text));
    for (const v of a.secrets || []) if (s.includes(v)) s = s.split(v).join('[REDACTED]');
    return s;
  }
  function maskKeys(v, depth = 0) {
    if (depth > 20 || v === null || typeof v !== 'object') return v;
    if (Array.isArray(v)) return v.map(x => maskKeys(x, depth + 1));
    const out = {};
    for (const [k, x] of Object.entries(v)) out[k] = SECRET_KEY.test(k) ? '[REDACTED]' : maskKeys(x, depth + 1);
    return out;
  }

  /** Drops undefined; in strict mode throws on null, arrays and non-integers, else drops them with a warning. */
  function clean(v, path) {
    if (typeof v === 'string') return v.toWellFormed();
    if (v === undefined) return undefined;
    try { assertAuditValue(Array.isArray(v) || v === null || typeof v !== 'object' ? v : {}, path); } catch (e) {
      if (strict) throw e;
      warn(`dropped ${path} (${e.message.replace(/^audit record: /, '')})`);
      return undefined;
    }
    if (typeof v !== 'object') return v;
    const out = {};
    for (const [k, x] of Object.entries(v)) {
      const c = clean(x, `${path}.${k}`);
      if (c !== undefined) out[k] = c;
    }
    return out;
  }

  function finish(record) {
    record.metadata.sequence = seq;
    record.unmapped = record.unmapped || {};
    record.unmapped.chain = { instance, prev, v: 1 };
    const hash = sha256hex(canonical(record));
    record.unmapped.chain.hash = hash;
    return { hash, text: canonical(record) };
  }

  /** Builds, chains, writes and queues one record. Returns { seq, queued, record }. */
  function emit(raw) {
    const record = clean(raw, 'record');
    let out = finish(record);
    // Keep each stdout line under MCP_AUDIT_RECORD_MAX: container log drivers can split long lines.
    const limit = a.recordMax;
    const lineLen = () => Buffer.byteLength(out.text, 'utf8') + 30;
    for (let i = 0; i < 40 && lineLen() > limit; i++) {
      const args = record.unmapped?.mcp?.args;
      const resp = record.api?.response;
      const over = lineLen() - limit;
      if (args?.full) {
        args.full = args.full.slice(0, Math.max(0, args.full.length - over - 16));
        args.truncated = true;
        if (!args.full) delete args.full;
      } else if (resp?.error_message) {
        resp.error_message = resp.error_message.slice(0, Math.max(0, resp.error_message.length - over - 16));
        if (!resp.error_message) delete resp.error_message;
      } else break;
      out = finish(record);
    }
    const mySeq = seq;
    prev = out.hash;
    seq += 1;
    if (record.metadata.event_code !== 'checkpoint') sinceCheckpoint += 1;

    const lineText = `{"mcp_audit":"v1","record":${out.text}}\n`;
    if (stdoutBroken || (stdout.writableLength || 0) > STDOUT_CAP) stdoutDropped += 1;
    else {
      stdoutPending += 1;
      try {
        stdout.write(lineText, () => {
          stdoutPending = Math.max(0, stdoutPending - 1);
          if (stdoutPending === 0) { const w = drainWaiters; drainWaiters = []; for (const r of w) r(); }
        });
      } catch { stdoutPending -= 1; stdoutDropped += 1; }
    }
    const queued = sink ? sink.enqueue(mySeq, out.text, record.time) : false;
    return { seq: mySeq, queued, record };
  }

  // --- Record parts ---

  const SYSTEM_ACTOR = { user: { type_id: 3, uid: 'server' } };
  const UNAUTH_ACTOR = { user: { type_id: 0, uid: 'unauthenticated' } };

  function base(code, p) {
    const act = p.activity_id ?? 99;
    const http = p.http;
    const rec = {
      activity_id: act,
      activity_name: ACTIVITY_NAMES[act],
      actor: p.actor || SYSTEM_ACTOR,
      api: {
        operation: String(p.operation).slice(0, 64),
        request: p.requestUid ? { uid: p.requestUid } : undefined,
        response: p.response,
        service: { name: 'mcp' },
        version: p.protocolVersion || undefined,
      },
      category_uid: 6,
      class_uid: 6003,
      cloud: a.cloud ? { provider: a.cloud } : undefined,
      dst_endpoint: { hostname: host, svc_name: serverName },
      duration: p.duration,
      http_request: http !== undefined ? { http_method: p.httpMethod || 'POST', url: { path: cfg.path } } : undefined,
      http_response: http !== undefined ? { code: http } : undefined,
      metadata: {
        correlation_uid: p.correlation,
        event_code: code,
        log_name: 'mcp_audit',
        product,
        uid: randomUUID(),
        version: OCSF_VERSION,
      },
      severity_id: p.severity_id,
      src_endpoint: p.ip ? { ip: p.ip } : { name: 'not_recorded' },
      status_code: http !== undefined ? String(http) : undefined,
      status_detail: p.status_id === 0 ? undefined : (p.outcome || 'ok'),
      status_id: p.status_id ?? (!p.outcome || p.outcome === 'ok' ? 1 : 2),
      time: now(),
      type_uid: 600300 + act,
      unmapped: { mcp: { ...(p.mcp || {}) } },
    };
    if (p.outcome) rec.unmapped.mcp.outcome = p.outcome;
    if (p.authMode) rec.unmapped.mcp.auth_mode = p.authMode;
    return rec;
  }

  function req(info = {}) {
    return {
      correlation: info.correlation,
      httpMethod: /^[A-Z]{1,16}$/.test(info.httpMethod || '') ? info.httpMethod : 'OTHER',
      ip: info.ip || undefined,
      protocolVersion: info.protocolVersion,
    };
  }

  /** Ids joined with commas, up to TARGET_LIST_MAX characters. No id is cut: the rest are counted as +N. */
  function idList(ids) {
    let out = '';
    for (let i = 0; i < ids.length; i++) {
      const id = String(ids[i]).slice(0, TARGET_MAX);
      if (out.length + id.length + 1 > TARGET_LIST_MAX) return `${out},+${ids.length - i}`;
      out += (i ? ',' : '') + id;
    }
    return out;
  }

  /** Argument summary per MCP_AUDIT_ARGS. */
  function argsSummary(args, writes, tool, toolKnown) {
    const obj = args && typeof args === 'object' && !Array.isArray(args) ? args : {};
    // Names the tool's input schema declares are kept; any other name is caller-chosen text.
    const declared = toolKnown === false ? null : schemaArgNames(tool);
    const names = Object.keys(obj).map(k => (declared?.has(k) ? k : `h:${short(k, 8, key)}`)).sort().join(',').slice(0, 512);
    const out = { names };
    if (a.argsMode === 'none') return out;
    let text;
    try { text = canonical(args === undefined ? {} : args); } catch { text = ''; }
    out.bytes = Buffer.byteLength(text, 'utf8');
    if (key) {
      try { out.hmac = argsHmac(key, args === undefined ? {} : args); out.key_id = a.argsKeyId; } catch { /* not JSON */ }
    }
    if (writes) {
      const t = {};
      for (const k of TARGET_KEYS) {
        const v = obj[k];
        if (v === undefined || v === null) continue;
        if (Array.isArray(v)) {
          if (v.length && v.every(x => ['string', 'number'].includes(typeof x))) t[k] = idList(v);
          continue;
        }
        if (typeof v === 'object') continue;
        let s = String(v);
        if (k === 'path') s = s.split(/[?#]/)[0];
        t[k] = s.slice(0, TARGET_MAX);
      }
      if (Array.isArray(obj.alertIds)) t.alertIds = String(obj.alertIds.length);
      if (Array.isArray(obj.caseIds)) t.caseIds = String(obj.caseIds.length);
      if (Object.keys(t).length) out.targets = t;
    }
    if (a.argsMode === 'full') {
      let full = '';
      try { full = redactText(canonical(maskKeys(args === undefined ? {} : args))); } catch { full = ''; }
      if (full.length > ARGS_FULL_MAX) { full = full.slice(0, ARGS_FULL_MAX); out.truncated = true; }
      if (full) out.full = full;
    }
    return out;
  }

  function hashId(v) {
    return v && key && a.callerMode === 'hash' ? `h:${createHmac('sha256', key).update(`caller:${v}`).digest('hex').slice(0, 16)}` : v;
  }

  /** Fields shared by rpc_intent and rpc. */
  function callFields(p) {
    const m = { rpc: safeMethod(p.method, key), batch_index: p.batchIndex, batch_size: p.batchSize };
    if (p.method === 'tools/call') {
      // A name the server does not offer is caller-chosen text: recorded as a hash.
      const tool = typeof p.tool === 'string' ? p.tool : '';
      m.tool = p.toolKnown === false && tool ? `h:${short(tool, 16, key)}` : tool.slice(0, 64);
      m.access = p.access;
      m.writes = Boolean(p.writes);
      m.args = argsSummary(p.args, p.writes, tool, p.toolKnown);
    } else if (p.method === 'resources/read' || p.method === 'prompts/get') {
      const t = typeof p.target === 'string' ? p.target : (p.target === undefined || p.target === null ? '' : JSON.stringify(p.target));
      if (t) m.target = KNOWN_TARGETS.has(t) ? t : `h:${short(t, 16, key)}`;
    }
    return m;
  }

  // --- Refusal cap ---

  function flushSuppressed() {
    if (refusals.dropped > 0) {
      const count = refusals.dropped;
      refusals.dropped = 0;
      emit(base('audit_suppressed', {
        operation: 'audit/suppressed', severity_id: 3, status_id: 1, outcome: undefined,
        mcp: { count },
      }));
    }
  }
  /**
   * True when this refusal is over MCP_AUDIT_AUTH_FAIL_PER_MIN for its bucket in the current minute
   * (it is then only counted, in one audit_suppressed record per minute). Refusals that name nobody
   * share one bucket; the others (a known caller refused at sign-in, rate limit, transport) have one
   * bucket per caller, so one flood cannot hide another caller's records.
   */
  function capped(bucket = 'unauthenticated') {
    const t = now();
    if (t - refusals.start >= 60000) {
      flushSuppressed();
      refusals.start = t;
      refusals.buckets.clear();
    }
    const b = refusals.buckets.has(bucket) || refusals.buckets.size < CAP_CALLERS_MAX ? bucket : 'overflow';
    const n = refusals.buckets.get(b) || 0;
    if (n < a.authFailPerMin) { refusals.buckets.set(b, n + 1); return false; }
    refusals.dropped += 1;
    return true;
  }
  const callerBucket = (who) => `caller:${who?.actor?.user?.uid || 'unknown'}`;

  function emitGap(from, to) {
    // After the final stop nothing more is recorded: the range stays visible as a missing tail of
    // the AI SIEM copy, and every record is on stdout.
    if (finalStop) return;
    emit(base('sink_gap', {
      operation: 'audit/sink_gap', severity_id: 4, status_id: 1,
      mcp: { gap_from: from, gap_to: to },
    }));
  }
  /** Names a gap the sink still has open (its records are on stdout only). */
  function closeGap() {
    const g = sink?.takeGap?.();
    if (g) emitGap(g.from, g.to);
  }

  function checkpoint() {
    flushSuppressed();
    if (sinceCheckpoint === 0) return null;
    sinceCheckpoint = 0;
    return emit(base('checkpoint', {
      operation: 'audit/checkpoint', severity_id: 1, status_id: 1,
      mcp: { stdout_dropped: stdoutDropped },
    }));
  }

  // --- Public API ---

  const api = {
    instance,
    get lastSeq() { return seq - 1; },
    get sink() { return sink; },
    get stdoutDropped() { return stdoutDropped; },

    /** The caller as recorded, built once per request from the authenticator's result. */
    actor(who) {
      const mode = who?.mode || 'none';
      if (mode === 'entra' || mode === 'okta') {
        const typeId = who.appOnly ? 4 : 1;
        const user = { type_id: who.kindUnknown ? 0 : typeId, uid: hashId(who.subject || 'unknown') };
        if (who.tenant) user.org = { uid: who.tenant };
        const actor = { user };
        if (who.client) actor.application = { uid: who.client };
        if (who.sid) actor.session = { uid: hashId(who.sid) };
        const mcp = {};
        if (who.grants) mcp.grants = who.grants.slice(0, 256);
        if (who.uti) mcp.token_uti = hashId(who.uti);
        return { actor, mcp, authMode: mode };
      }
      if (mode === 'bearer') return { actor: { user: { type_id: 0, uid: who.subject } }, mcp: {}, authMode: 'bearer' };
      return { actor: { user: { type_id: 0, uid: 'loopback' } }, mcp: {}, authMode: 'none' };
    },

    /** The client address per MCP_AUDIT_CLIENT_IP ('' when off). */
    clientIp(request) {
      if (a.clientIp === 'off' || !request) return '';
      let ip = '';
      if (cfg.trustProxy && request.headers?.['x-forwarded-for']) {
        const parts = String(request.headers['x-forwarded-for']).split(',').map(s => s.trim()).filter(Boolean);
        ip = parts[parts.length - 1] || '';
      }
      if (!ip) ip = request.socket?.remoteAddress || '';
      if (!/^[0-9A-Fa-f:.]{2,45}$/.test(ip)) return '';
      return a.clientIp === 'truncate' ? truncateIp(ip) : ip;
    },

    start(summary = {}) {
      const config = {
        args_mode: a.argsMode,
        auth_mode: cfg.auth,
        caller_mode: a.callerMode,
        client_ip: a.clientIp,
        datasource: a.dataSourceName,
        delivery: a.delivery,
        fail_mode: a.failMode,
        hec_host: a.hecHost || undefined,
        hec_key_shared: a.hecKeyShared,
        siem: a.siem,
        ...(cfg.auth === 'entra' && cfg.entra?.tenantId ? { entra_tenant: cfg.entra.tenantId } : {}),
        ...(cfg.auth === 'okta' ? { okta_issuer: cfg.okta.issuer } : {}),
        ...summary,
      };
      const cleaned = clean(config, 'config');
      cleaned.config_sha256 = sha256hex(canonical(cleaned));
      const r = emit(base('start', { operation: 'audit/start', severity_id: 1, status_id: 1, mcp: { config: cleaned } }));
      if (a.checkpointSec > 0 && !checkpointTimer) {
        checkpointTimer = setI(checkpoint, a.checkpointSec * 1000);
        checkpointTimer?.unref?.();
      }
      return r;
    },

    /** Origin or Host refused on the MCP path (before authentication). Rate-capped. */
    refused({ outcome, http = 403, ...info }) {
      if (capped()) return null;
      return emit(base('transport_refused', {
        ...req(info), operation: 'mcp/http', http, outcome, severity_id: 3, actor: UNAUTH_ACTOR,
      }));
    },

    /**
     * Refused at sign-in. who is the caller from actor() when the identity provider vouched for the
     * token and it was then refused (wrong group, scope, app or audience, or expired); without it the
     * record names nobody. Rate-capped: named callers one by one, all others together, and apart from the
     * records a signed-in caller leaves, so neither kind can hide the other.
     */
    authRefused({ http, reason, authMode, who, ...info }) {
      if (who ? capped(`auth:${callerBucket(who)}`) : capped()) return null;
      return emit(base('auth_refused', {
        ...req(info), operation: 'mcp/http', http, outcome: authOutcome(http, reason),
        severity_id: http === 403 ? 4 : 3, actor: who?.actor || UNAUTH_ACTOR, authMode, mcp: { ...(who?.mcp || {}) },
      }));
    },

    /** Refused after authentication (protocol version, content type, body, parse, batch size). Rate-capped per caller. */
    transportRefused(who, { outcome, http, ...info }) {
      if (capped(callerBucket(who))) return null;
      return emit(base('transport_refused', {
        ...req(info), operation: 'mcp/http', http, outcome, severity_id: 2,
        actor: who?.actor, authMode: who?.authMode, mcp: { ...(who?.mcp || {}) },
      }));
    },

    /** A request over MCP_RATE_LIMIT_PER_MIN. Rate-capped per caller. */
    rateLimited(who, { count, http = 429, ...info }) {
      if (capped(callerBucket(who))) return null;
      return emit(base('rate_limited', {
        ...req(info), operation: 'mcp/http', http, outcome: 'rate_limited', severity_id: 3,
        actor: who?.actor, authMode: who?.authMode, mcp: { ...(who?.mcp || {}), count },
      }));
    },

    /** Before a write (and, in closed-all, before every tools/call and resources/read). */
    intent(who, p) {
      const act = activityFor(p.method, p);
      return emit(base('rpc_intent', {
        ...req(p), operation: safeMethod(p.method, key), http: undefined, severity_id: 1, status_id: 0, activity_id: act,
        requestUid: requestUid(p.id, key), actor: who?.actor, authMode: who?.authMode,
        mcp: { ...(who?.mcp || {}), ...callFields(p) },
      }));
    },

    /** One JSON-RPC message, after dispatch (or refused before it). */
    rpc(who, p) {
      const outcome = OUTCOMES.includes(p.outcome) ? p.outcome : 'ok';
      const act = activityFor(p.method, p);
      let sev = 1;
      if (outcome === 'audit_unavailable_refused') sev = 4;
      else if (p.writes || outcome === 'read_only_refused' || outcome === 'write_refused' || outcome === 'path_arg_refused') sev = 3;
      else if (outcome !== 'ok') sev = 2;
      let response;
      if (outcome !== 'ok') {
        response = { error: outcome };
        if (Number.isSafeInteger(p.rpcCode)) response.code = p.rpcCode;
        if (a.argsMode === 'full' && p.errorMessage) response.error_message = redactText(p.errorMessage).slice(0, ERROR_MESSAGE_MAX);
      }
      return emit(base('rpc', {
        ...req(p), operation: safeMethod(p.method, key), http: p.http, outcome, severity_id: sev, activity_id: act,
        duration: Number.isSafeInteger(p.duration) ? p.duration : undefined,
        requestUid: requestUid(p.id, key), response, actor: who?.actor, authMode: who?.authMode,
        mcp: { ...(who?.mcp || {}), ...callFields(p) },
      }));
    },

    /** Resolves true when record `s` is acknowledged by the AI SIEM. False with no sink. */
    waitFor(s, timeoutMs) {
      if (!sink) return Promise.resolve(false);
      return sink.waitFor(s, timeoutMs);
    },

    sinkHealthy() { return sink ? sink.healthy !== false : false; },

    checkpoint,
    flushSuppressed,
    /** The record the sink asks for once a skipped range is known (exposed for the verifier tests). */
    sinkGap: emitGap,

    /** Records stop. A gap still open in the AI SIEM copy is named first, so stop comes after it. */
    stop({ open = 0 } = {}) {
      if (stopped) return null;
      stopped = true;
      if (checkpointTimer) { clearI(checkpointTimer); checkpointTimer = null; }
      flushSuppressed();
      closeGap();
      const r = emit(base('stop', {
        operation: 'audit/stop', severity_id: 1, status_id: 1,
        mcp: { count: open, stdout_dropped: stdoutDropped },
      }));
      stopSeq = r.seq;
      return r;
    },

    /**
     * Emits stop (if not yet), sends the queue, waits for stdout. Resolves within budgetMs. When
     * records follow stop (a gap named during the flush, or a request that outlasted
     * MCP_AUDIT_DRAIN_MS), a second stop counting them ends the trail, so a clean shutdown always
     * ends with stop.
     */
    async close(budgetMs = a.shutdownMs) {
      const deadline = now() + budgetMs;
      api.stop();
      let result = { remaining: 0, gap: null };
      if (sink) result = await sink.flush(Math.max(1, deadline - now()));
      if (!finalStop && seq - 1 > stopSeq) {
        const late = seq - 1 - stopSeq;
        closeGap();
        finalStop = true;
        emit(base('stop', {
          operation: 'audit/stop', severity_id: 1, status_id: 1,
          mcp: { late_records: late, stdout_dropped: stdoutDropped },
        }));
        if (sink) result = await sink.flush(Math.max(1, deadline - now()));
      }
      if (stdoutPending > 0) {
        await new Promise((resolve) => {
          drainWaiters.push(resolve);
          const t = setTimeout(resolve, Math.max(1, deadline - now()));
          t.unref?.();
        });
      }
      return { ...result, stdoutPending };
    },
  };
  return api;
}
