/**
 * Configuration for the HTTPS (Streamable HTTP) front end. Every value comes from the
 * environment so the same image runs locally, in a container and in Azure Container Apps.
 *
 * Fails closed: an unknown auth mode, or no auth on a non-loopback address, stops the server.
 */

import { argsKeyFromSecret, argsKeyId, deriveArgsKey, secretText } from './audit-canon.js';

const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost']);

function bool(v, dflt) {
  if (v === undefined || v === '') return dflt;
  const s = String(v).trim().toLowerCase();
  if (['true', '1', 'yes', 'on'].includes(s)) return true;
  if (['false', '0', 'no', 'off'].includes(s)) return false;
  throw new Error(`expected true or false, got "${String(v).slice(0, 20)}"`);
}

function int(v, dflt, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (v === undefined || v === '') return dflt;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new Error(`expected an integer from ${min} to ${max}, got "${String(v).slice(0, 20)}"`);
  return n;
}

function list(v) {
  return String(v || '').split(',').map(s => s.trim()).filter(Boolean);
}

/**
 * The public base URL: https://host[:port], nothing after it. Its host joins the Host allowlist and
 * it builds the OAuth metadata URLs, so a value that does not parse would silently do neither.
 * Plain http is accepted only for a loopback host, for local testing.
 */
function publicUrl(v) {
  const s = String(v || '').trim().replace(/\/+$/, '');
  if (!s) return '';
  // Never echo a user name or password, even when the value does not parse.
  const shown = s.replace(/^([^/]*\/\/)?[^/@]*@/, '$1***@').slice(0, 60);
  let u;
  try { u = new URL(s); } catch { throw new Error(`expected https://host[:port], got "${shown}"`); }
  if (u.username || u.password) throw new Error('must not contain a user name or password');
  const loopback = LOOPBACK.has(u.hostname) || u.hostname === '[::1]';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) {
    throw new Error(`expected https://host[:port], got "${shown}"`);
  }
  if (u.search || u.hash || u.pathname !== '/') {
    throw new Error(`expected only scheme, host and port (no path or query), got "${shown}"`);
  }
  // A trailing dot would put a name in the Host allowlist that clients never send.
  if (u.hostname.endsWith('.')) throw new Error(`expected a host name without a trailing dot, got "${shown}"`);
  return `${u.protocol}//${u.host}`;
}

function oneOf(choices, dflt) {
  return (v) => {
    if (v === undefined || v === '') return dflt;
    const s = String(v).trim().toLowerCase();
    const hit = choices.find(c => c.toLowerCase() === s);
    if (!hit) throw new Error(`expected ${choices.join(', ')}, got "${String(v).slice(0, 20)}"`);
    return hit;
  };
}

/** The AI SIEM ingest host: https://host[:port], nothing after it. The value is never echoed. */
function ingestUrl(v) {
  const s = String(v || '').trim().replace(/\/+$/, '');
  if (!s) return '';
  if (/[\s\u0000-\u001f]/.test(s)) throw new Error('expected https://host[:port] with no spaces or line breaks');
  let u;
  try { u = new URL(s); } catch { throw new Error('expected https://host[:port]'); }
  if (u.username || u.password) throw new Error('must not contain a user name or password');
  const loopback = LOOPBACK.has(u.hostname) || u.hostname === '[::1]';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) throw new Error('expected https://host[:port] (plain http only for a loopback host)');
  if (u.search || u.hash || u.pathname !== '/') throw new Error('expected only scheme, host and port (no path or query)');
  if (u.hostname.endsWith('.')) throw new Error('expected a host name without a trailing dot');
  return `${u.protocol}//${u.host}`;
}

const WRITE_OFF = ['false', '0', 'no', 'off'];

/**
 * The audit trail block. Audit records always go to stdout (one JSON line each) unless
 * MCP_AUDIT=false; MCP_AUDIT_SIEM decides whether they also go to the AI SIEM over HEC.
 * Secrets (the Log Write Key and the argument fingerprint key) are non-enumerable, so a
 * JSON.stringify of the config never contains them.
 */
function loadAudit(env, read, cfg) {
  const warnings = [];
  const a = {
    enabled: read('MCP_AUDIT', v => bool(v, true)),
    siemSetting: read('MCP_AUDIT_SIEM', oneOf(['auto', 'on', 'off'], 'auto')),
    dataSourceName: read('MCP_AUDIT_DATASOURCE_NAME', (v) => {
      const s = v === undefined || v === '' ? 'SelfHosted SecOps MCP Audit Logs' : String(v).trim();
      if (!/^[A-Za-z0-9 ._-]{1,64}$/.test(s)) throw new Error('expected 1 to 64 letters, digits, spaces, dots, dashes or underscores');
      return s;
    }),
    failMode: read('MCP_AUDIT_FAIL_MODE', oneOf(['open', 'closed-write', 'closed-all'], 'open')),
    delivery: read('MCP_AUDIT_DELIVERY', oneOf(['async', 'sync'], 'async')),
    argsMode: read('MCP_AUDIT_ARGS', oneOf(['none', 'summary', 'full'], 'summary')),
    callerMode: read('MCP_AUDIT_CALLER', oneOf(['id', 'hash'], 'id')),
    clientIp: read('MCP_AUDIT_CLIENT_IP', oneOf(['off', 'truncate', 'full'], 'off')),
    cloud: read('MCP_AUDIT_CLOUD', v => (v === undefined || v === '' ? '' : oneOf(['Azure', 'AWS', 'GCP'], '')(v))),
    flushMs: read('MCP_AUDIT_FLUSH_MS', v => int(v, 2000, { min: 100, max: 60000 })),
    batchMax: read('MCP_AUDIT_BATCH_MAX', v => int(v, 100, { min: 1, max: 1000 })),
    queueMax: read('MCP_AUDIT_QUEUE_MAX', v => int(v, 10000, { min: 100, max: 100000 })),
    confirmTimeoutMs: read('MCP_AUDIT_CONFIRM_TIMEOUT_MS', v => int(v, 5000, { min: 500, max: 30000 })),
    syncTimeoutMs: read('MCP_AUDIT_SYNC_TIMEOUT_MS', v => int(v, 1500, { min: 100, max: 10000 })),
    drainMs: read('MCP_AUDIT_DRAIN_MS', v => int(v, 3000, { min: 0, max: 60000 })),
    shutdownMs: read('MCP_AUDIT_SHUTDOWN_MS', v => int(v, 5000, { min: 500, max: 60000 })),
    checkpointSec: read('MCP_AUDIT_CHECKPOINT_SEC', v => int(v, 300, { min: 0, max: 3600 })),
    authFailPerMin: read('MCP_AUDIT_AUTH_FAIL_PER_MIN', v => int(v, 60, { min: 1, max: 10000 })),
    recordMax: read('MCP_AUDIT_RECORD_MAX', v => int(v, 12288, { min: 2048, max: 65536 })),
    hecUrl: '',
    hecHost: '',
    hecKeyShared: false,
    siem: 'off',
    warnings,
  };

  // Where the ingest URL and key come from. The audit's own variables win; S1_HEC_* (the hec_ingest
  // and uam_* tools' settings) are a fallback for local installs.
  const urlName = env.MCP_AUDIT_HEC_URL ? 'MCP_AUDIT_HEC_URL'
    : env.S1_HEC_INGEST_URL ? 'S1_HEC_INGEST_URL'
      : env.S1_UAM_ALERT_INTERFACE_URL ? 'S1_UAM_ALERT_INTERFACE_URL' : '';
  const tokenName = env.MCP_AUDIT_HEC_TOKEN ? 'MCP_AUDIT_HEC_TOKEN' : env.S1_HEC_TOKEN ? 'S1_HEC_TOKEN' : '';
  let url = '';
  let token = '';
  if (urlName) {
    try { url = ingestUrl(env[urlName]); } catch (e) {
      // An explicit audit setting, or SIEM=on, fails closed. A fallback value that only the
      // tools use must not stop the server: the audit then stays on stdout only.
      if (urlName === 'MCP_AUDIT_HEC_URL' || a.siemSetting === 'on') throw new Error(`${urlName}: ${e.message}`);
      warnings.push(`${urlName} is not a valid ingest URL for the audit trail (${e.message}); audit records go to stdout only.`);
    }
  }
  if (tokenName) {
    const t = secretText(env[tokenName]);
    if (t.length < 16 || /\s/.test(t)) {
      if (tokenName === 'MCP_AUDIT_HEC_TOKEN' || a.siemSetting === 'on') throw new Error(`${tokenName}: expected a Log Write Key of at least 16 characters with no spaces`);
      warnings.push(`${tokenName} does not look like a Log Write Key; audit records go to stdout only.`);
    } else token = t;
  }

  if (a.enabled && a.siemSetting !== 'off' && url && token) a.siem = 'on';
  if (a.enabled && a.siemSetting === 'on' && a.siem !== 'on') {
    throw new Error('MCP_AUDIT_SIEM=on needs MCP_AUDIT_HEC_URL (the ingest URL, https://ingest.<region>.sentinelone.net) and MCP_AUDIT_HEC_TOKEN (an SDL Log Write Key)');
  }
  if (a.enabled && a.failMode !== 'open' && a.siem !== 'on') {
    throw new Error(`MCP_AUDIT_FAIL_MODE=${a.failMode} needs the AI SIEM sink (MCP_AUDIT_HEC_URL and MCP_AUDIT_HEC_TOKEN): nothing else can acknowledge a record`);
  }
  if (!a.enabled && a.failMode !== 'open') throw new Error(`MCP_AUDIT_FAIL_MODE=${a.failMode} needs MCP_AUDIT=true`);
  if (a.siem === 'on') {
    a.hecUrl = url;
    a.hecHost = new URL(url).hostname;
    const writeEnabled = WRITE_OFF.includes(String(env.S1_READ_ONLY ?? '').trim().toLowerCase());
    a.hecKeyShared = Boolean(env.S1_HEC_TOKEN) && token === String(env.S1_HEC_TOKEN).trim() && writeEnabled;
    if (a.hecKeyShared) {
      warnings.push('the audit trail uses the same Log Write Key as S1_HEC_TOKEN while write is enabled, so a caller of hec_ingest could add rows under the audit data source. Set MCP_AUDIT_HEC_TOKEN to a key minted in a separate site.');
    }
  }

  // Argument fingerprint key (HMAC-SHA256): MCP_AUDIT_ARGS_KEY, else derived from the Log Write Key.
  let argsKey = null;
  const argsSecret = secretText(env.MCP_AUDIT_ARGS_KEY);
  if (argsSecret) {
    if (argsSecret.length < 32) throw new Error('MCP_AUDIT_ARGS_KEY: expected at least 32 characters');
    argsKey = argsKeyFromSecret(argsSecret);
  } else if (token) {
    argsKey = deriveArgsKey(token);
  }
  if (a.callerMode === 'hash' && !argsKey) {
    warnings.push('MCP_AUDIT_CALLER=hash needs a key (MCP_AUDIT_ARGS_KEY or a Log Write Key); caller ids are recorded as they are.');
  }
  // The server exits by max(9.5 s, max(drain, tool grace) + shutdown + 0.5 s) after SIGTERM (index.js).
  const stopMs = Math.max(a.drainMs, cfg.shutdownGraceMs || 0) + a.shutdownMs;
  if (stopMs > 9000) {
    warnings.push(`Shutdown can take up to ${stopMs + 500} ms (the larger of MCP_AUDIT_DRAIN_MS and MCP_SHUTDOWN_GRACE_MS, plus MCP_AUDIT_SHUTDOWN_MS). `
      + `Set the platform's shutdown grace period above that${env.K_SERVICE ? '; Cloud Run allows 10 seconds, so lower these settings' : ''}.`);
  }

  Object.defineProperty(a, 'hecToken', { value: a.siem === 'on' ? token : '', enumerable: false });
  Object.defineProperty(a, 'argsKey', { value: argsKey, enumerable: false });
  Object.defineProperty(a, 'argsKeyId', { value: argsKey ? argsKeyId(argsKey) : '', enumerable: false });
  // Values the audit masks in its opt-in free-text fields (vendor redaction does not know them).
  const secrets = [token, argsSecret, ...cfg.bearerTokens].filter(s => s && String(s).length >= 8).map(String);
  Object.defineProperty(a, 'secrets', { value: secrets, enumerable: false });
  return a;
}

/** Reads the environment. Throws with the variable name when a value is invalid. */
export function loadConfig(env = process.env) {
  const read = (name, fn) => {
    try { return fn(env[name]); } catch (e) { throw new Error(`${name}: ${e.message}`); }
  };

  const host = env.MCP_HOST || '127.0.0.1';
  const auth = (env.MCP_AUTH || 'entra').trim().toLowerCase();
  if (!['entra', 'okta', 'bearer', 'none'].includes(auth)) throw new Error(`MCP_AUTH must be entra, okta, bearer or none (got "${auth.slice(0, 20)}")`);
  if (auth === 'none' && !LOOPBACK.has(host)) {
    throw new Error('MCP_AUTH=none is allowed only when MCP_HOST is a loopback address (127.0.0.1, ::1 or localhost)');
  }

  const cfg = {
    host,
    port: read('MCP_PORT', v => int(v, 8080, { min: 1, max: 65535 })),
    path: env.MCP_PATH || '/mcp',
    publicUrl: read('MCP_PUBLIC_URL', publicUrl),
    tlsCert: env.MCP_TLS_CERT || '',
    tlsKey: env.MCP_TLS_KEY || '',
    maxBodyBytes: read('MCP_MAX_BODY_BYTES', v => int(v, 1024 * 1024, { min: 1024, max: 16 * 1024 * 1024 })),
    allowedOrigins: list(env.MCP_ALLOWED_ORIGINS),
    allowedHosts: list(env.MCP_ALLOWED_HOSTS).map(h => h.toLowerCase()),
    rateLimitPerMinute: read('MCP_RATE_LIMIT_PER_MIN', v => int(v, 120, { min: 0, max: 100000 })),
    requestTimeoutMs: read('MCP_REQUEST_TIMEOUT_MS', v => int(v, 300000, { min: 1000, max: 3600000 })),
    // How long running tool calls get to clean up after SIGTERM (detection_prove disables and
    // deletes its temporary rule). The default fits the 10 seconds Cloud Run allows in all.
    shutdownGraceMs: read('MCP_SHUTDOWN_GRACE_MS', v => int(v, 4000, { min: 0, max: 120000 })),
    listWriteTools: read('MCP_LIST_WRITE_TOOLS', v => bool(v, false)),
    toolAllowlist: list(env.MCP_TOOLS),
    trustProxy: read('MCP_TRUST_PROXY', v => bool(v, false)),
    auth,
    bearerTokens: list(env.MCP_BEARER_TOKENS),
    // Keys that may also make changes when write is on (S1_READ_ONLY=false). Empty: every key may.
    writeBearerTokens: list(env.MCP_WRITE_BEARER_TOKENS),
    // 0: no cap. A global cap on open sockets, not per client: per-client limits belong at the proxy.
    maxConnections: read('MCP_MAX_CONNECTIONS', v => int(v, 0, { min: 0, max: 100000 })),
    maxConcurrentRequests: read('MCP_MAX_CONCURRENT_REQUESTS', v => int(v, 32, { min: 1, max: 10000 })),
    apiKeyHeader: (env.MCP_API_KEY_HEADER || 'x-api-key').toLowerCase(),
    entra: {
      tenantId: env.MCP_ENTRA_TENANT_ID || '',
      audiences: list(env.MCP_ENTRA_AUDIENCE),
      requiredScopes: list(env.MCP_ENTRA_REQUIRED_SCOPES),
      requiredRoles: list(env.MCP_ENTRA_REQUIRED_ROLES),
      allowedClientIds: list(env.MCP_ENTRA_ALLOWED_CLIENT_IDS),
      // App roles that may make changes when write is on. Empty: every accepted caller may.
      writeRoles: list(env.MCP_ENTRA_WRITE_ROLES),
      authority: (env.MCP_ENTRA_AUTHORITY || 'https://login.microsoftonline.com').replace(/\/+$/, ''),
    },
    okta: {
      issuer: (env.MCP_OKTA_ISSUER || '').trim().replace(/\/+$/, ''),
      audiences: list(env.MCP_OKTA_AUDIENCE),
      requiredScopes: list(env.MCP_OKTA_REQUIRED_SCOPES),
      allowedClientIds: list(env.MCP_OKTA_ALLOWED_CLIENT_IDS),
      groupsClaim: (env.MCP_OKTA_GROUPS_CLAIM || 'groups').trim(),
      // Callers must be in one of these, or in a write group. Empty: groups do not limit who may call.
      readGroups: list(env.MCP_OKTA_READ_GROUPS),
      // Groups that may make changes when write is on. Empty: every accepted caller may.
      writeGroups: list(env.MCP_OKTA_WRITE_GROUPS),
    },
  };

  if (!cfg.path.startsWith('/')) throw new Error('MCP_PATH must start with /');
  if (Boolean(cfg.tlsCert) !== Boolean(cfg.tlsKey)) throw new Error('set both MCP_TLS_CERT and MCP_TLS_KEY, or neither');
  if (auth === 'bearer') {
    if (cfg.bearerTokens.length === 0 && cfg.writeBearerTokens.length === 0) throw new Error('MCP_AUTH=bearer needs MCP_BEARER_TOKENS (one or more keys, comma separated)');
    if (cfg.bearerTokens.some(t => t.length < 32)) throw new Error('each MCP_BEARER_TOKENS key must be at least 32 characters');
    if (cfg.writeBearerTokens.some(t => t.length < 32)) throw new Error('each MCP_WRITE_BEARER_TOKENS key must be at least 32 characters');
  }
  if (auth === 'entra') {
    if (!/^[0-9a-f-]{36}$/i.test(cfg.entra.tenantId)) throw new Error('MCP_AUTH=entra needs MCP_ENTRA_TENANT_ID (a directory id, not a domain name)');
    if (cfg.entra.audiences.length === 0) throw new Error('MCP_AUTH=entra needs MCP_ENTRA_AUDIENCE (the app id URI and/or client id of the server app registration)');
    if (cfg.entra.requiredScopes.length === 0 && cfg.entra.requiredRoles.length === 0) {
      throw new Error('MCP_AUTH=entra needs MCP_ENTRA_REQUIRED_SCOPES or MCP_ENTRA_REQUIRED_ROLES, so a token for another purpose is not accepted');
    }
    // A scope alone admits any app in the tenant that a user consents to. Pin the calling apps, or
    // require an app role (which only assigned users and apps receive).
    if (cfg.entra.allowedClientIds.length === 0 && cfg.entra.requiredRoles.length === 0) {
      throw new Error('MCP_AUTH=entra needs MCP_ENTRA_ALLOWED_CLIENT_IDS (the calling apps, for example the Copilot Studio client) or MCP_ENTRA_REQUIRED_ROLES');
    }
  }
  if (auth === 'okta') {
    if (!oktaIssuer(cfg.okta.issuer)) {
      throw new Error('MCP_AUTH=okta needs MCP_OKTA_ISSUER, the issuer of a custom authorization server: https://<okta domain>/oauth2/<id>, for example https://example.okta.com/oauth2/default');
    }
    if (cfg.okta.audiences.length === 0) throw new Error('MCP_AUTH=okta needs MCP_OKTA_AUDIENCE (the audience of that authorization server)');
    if (cfg.okta.requiredScopes.length === 0) throw new Error('MCP_AUTH=okta needs MCP_OKTA_REQUIRED_SCOPES, so a token for another purpose is not accepted');
    if (cfg.okta.allowedClientIds.length === 0 && cfg.okta.readGroups.length === 0) {
      throw new Error('MCP_AUTH=okta needs MCP_OKTA_ALLOWED_CLIENT_IDS (the calling apps) or MCP_OKTA_READ_GROUPS (the groups that may call)');
    }
  }
  cfg.allowAllCallersWrite = read('MCP_ALLOW_ALL_CALLERS_WRITE', v => bool(v, false));
  // Write on, but no key or role set apart for it: every accepted caller could make changes. Refuse
  // to start unless the operator says that is intended.
  const open = writeOpenToAll(cfg, env);
  if (open && !cfg.allowAllCallersWrite) {
    throw new Error(`write is on (S1_READ_ONLY=false) and ${open} is not set, so every accepted caller could make changes. `
      + `Set ${open} to the callers that may write, or set MCP_ALLOW_ALL_CALLERS_WRITE=true if every caller should`);
  }
  cfg.audit = loadAudit(env, read, cfg);
  cfg.warnings = open ? [`write is on and ${open} is not set: every accepted caller can make changes (MCP_ALLOW_ALL_CALLERS_WRITE=true)`] : [];
  return cfg;
}

/** An Okta custom authorization server's issuer: https, with no query, fragment or credentials. */
function oktaIssuer(v) {
  let u;
  try { u = new URL(v); } catch { return false; }
  return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash
    && /^\/oauth2\/[A-Za-z0-9_-]+$/.test(u.pathname) && v === `${u.origin}${u.pathname}`;
}

/** True when the server lets callers write (S1_READ_ONLY set to a false value). */
function writeEnabled(env) {
  return WRITE_OFF.includes(String(env.S1_READ_ONLY ?? '').trim().toLowerCase());
}

/**
 * When write is on and no caller is set apart for it, the variable that would do that
 * (MCP_WRITE_BEARER_TOKENS, MCP_ENTRA_WRITE_ROLES or MCP_OKTA_WRITE_GROUPS); otherwise null. MCP_AUTH=none serves
 * loopback only, one local user, so it has nothing to set apart.
 */
function writeOpenToAll(cfg, env) {
  if (!writeEnabled(env)) return null;
  if (cfg.auth === 'bearer' && cfg.writeBearerTokens.length === 0) return 'MCP_WRITE_BEARER_TOKENS';
  if (cfg.auth === 'entra' && cfg.entra.writeRoles.length === 0) return 'MCP_ENTRA_WRITE_ROLES';
  if (cfg.auth === 'okta' && cfg.okta.writeGroups.length === 0) return 'MCP_OKTA_WRITE_GROUPS';
  return null;
}

export function isLoopback(host) {
  return LOOPBACK.has(host);
}
