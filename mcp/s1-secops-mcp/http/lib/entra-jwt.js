/**
 * Microsoft Entra ID access-token validation with Node's crypto only (no dependencies).
 *
 * Checks, in order: JWT shape, alg RS256, signing key from the tenant's JWKS (by kid),
 * signature, issuer (v1 or v2 endpoint of the configured tenant), audience, expiry and
 * not-before (5 minutes of clock skew), then the required scopes (scp) or app roles (roles),
 * and the calling client (azp / appid) when an allowlist is set.
 *
 * The JWKS is cached for an hour and refreshed when a token names an unknown kid. Refreshes are
 * single-flight, at most once a minute, time out after 5 seconds, and keep the keys already held
 * when the endpoint fails, so unauthenticated requests cannot make the server hammer or hang on it.
 */

import { createPublicKey, createVerify } from 'node:crypto';

const SKEW_SECONDS = 300;
const JWKS_TTL_MS = 60 * 60 * 1000;
const JWKS_MIN_REFRESH_MS = 60 * 1000;
const JWKS_TIMEOUT_MS = 5000;
// Keys held after failed refreshes are trusted for at most this long, so a key Entra has
// rotated out (for example after a compromise) stops being accepted even if the JWKS endpoint
// stays unreachable.
const JWKS_MAX_STALE_MS = 24 * 60 * 60 * 1000;

export class AuthError extends Error {
  constructor(message, { status = 401, error = 'invalid_token' } = {}) {
    super(message);
    this.status = status;
    this.error = error;
  }
}

function b64urlJson(part) {
  try {
    return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch {
    throw new AuthError('malformed token');
  }
}

export function createEntraValidator(entra, { fetchImpl = globalThis.fetch, now = () => Date.now() } = {}) {
  const jwksUrl = `${entra.authority}/${entra.tenantId}/discovery/v2.0/keys`;
  const issuers = new Set([
    `${entra.authority}/${entra.tenantId}/v2.0`,
    `https://sts.windows.net/${entra.tenantId}/`,
  ]);
  let keys = new Map();
  let fetchedAt = 0;
  let lastAttempt = 0;
  let inFlight = null;

  const unavailable = () => new AuthError('signing keys unavailable', { status: 503, error: 'temporarily_unavailable' });

  async function fetchKeys() {
    lastAttempt = now();
    let r;
    try {
      r = await fetchImpl(jwksUrl, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(JWKS_TIMEOUT_MS) });
    } catch { throw unavailable(); }
    if (!r.ok) throw unavailable();
    let body;
    try { body = await r.json(); } catch { throw unavailable(); }
    const next = new Map();
    for (const k of body?.keys || []) {
      if (k.kty !== 'RSA' || !k.kid || (k.use && k.use !== 'sig')) continue;
      try { next.set(k.kid, createPublicKey({ key: { kty: k.kty, n: k.n, e: k.e }, format: 'jwk' })); } catch { /* skip a bad key */ }
    }
    if (next.size === 0) throw unavailable();
    keys = next;
    fetchedAt = now();
  }

  /** One fetch at a time, at most once a minute; on failure keep serving the keys already held. */
  async function refresh() {
    if (inFlight) return inFlight;
    const usable = () => keys.size > 0 && now() - fetchedAt <= JWKS_MAX_STALE_MS;
    if (lastAttempt && now() - lastAttempt < JWKS_MIN_REFRESH_MS) {
      if (usable()) return undefined;
      throw unavailable();
    }
    // The tolerance is part of the shared promise, so callers that arrive while a fetch is under
    // way keep using cached keys too when it fails.
    inFlight = fetchKeys().catch((e) => { if (!usable()) throw e; }).finally(() => { inFlight = null; });
    await inFlight;
    return undefined;
  }

  async function keyFor(kid) {
    if (!fetchedAt || now() - fetchedAt > JWKS_TTL_MS) await refresh();
    if (!keys.has(kid)) await refresh();
    if (now() - fetchedAt > JWKS_MAX_STALE_MS) throw unavailable();
    const k = keys.get(kid);
    if (!k) throw new AuthError('token signed with an unknown key');
    return k;
  }

  return async function validate(token) {
    const parts = String(token).split('.');
    if (parts.length !== 3) throw new AuthError('malformed token');
    const header = b64urlJson(parts[0]);
    const claims = b64urlJson(parts[1]);
    if (!header || typeof header !== 'object' || !claims || typeof claims !== 'object') throw new AuthError('malformed token');
    if (header.alg !== 'RS256') throw new AuthError('unsupported token algorithm');
    if (!header.kid) throw new AuthError('token has no key id');

    const key = await keyFor(header.kid);
    const v = createVerify('RSA-SHA256');
    v.update(`${parts[0]}.${parts[1]}`);
    if (!v.verify(key, Buffer.from(parts[2], 'base64url'))) throw new AuthError('bad token signature');

    if (!issuers.has(claims.iss)) throw new AuthError('token issuer is not the configured tenant');
    if (claims.tid && claims.tid !== entra.tenantId) throw new AuthError('token tenant is not the configured tenant');
    const auds = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!auds.some(a => entra.audiences.includes(a))) throw new AuthError('token audience is not this server');
    const t = Math.floor(now() / 1000);
    if (typeof claims.exp !== 'number' || claims.exp + SKEW_SECONDS < t) throw new AuthError('token expired');
    if (typeof claims.nbf === 'number' && claims.nbf - SKEW_SECONDS > t) throw new AuthError('token not yet valid');

    const scopes = typeof claims.scp === 'string' ? claims.scp.split(' ').filter(Boolean) : [];
    const roles = Array.isArray(claims.roles) ? claims.roles : [];
    const scopeOk = entra.requiredScopes.length > 0 && entra.requiredScopes.every(s => scopes.includes(s));
    const roleOk = entra.requiredRoles.length > 0 && entra.requiredRoles.every(r => roles.includes(r));
    if (!scopeOk && !roleOk) throw new AuthError('token lacks the required scope or role', { status: 403, error: 'insufficient_scope' });
    // A user token (it carries scp) that passes on its scope must also hold the required app roles
    // when they are set: a role then limits which users may call, as an administrator expects.
    // An app-only token (no scp) passes on its roles alone.
    if (scopes.length > 0 && scopeOk && entra.requiredRoles.length > 0 && !roleOk) {
      throw new AuthError('token lacks the required app role', { status: 403, error: 'insufficient_scope' });
    }
    // With no pinned calling apps, the app role is what limits callers: a scope alone would admit
    // any app in the directory that a user consents to.
    if (entra.allowedClientIds.length === 0 && entra.requiredRoles.length > 0 && !roleOk) {
      throw new AuthError('token lacks the required app role', { status: 403, error: 'insufficient_scope' });
    }

    const client = claims.azp || claims.appid || '';
    if (entra.allowedClientIds.length > 0 && !entra.allowedClientIds.includes(client)) {
      throw new AuthError('calling application is not allowed', { status: 403, error: 'insufficient_scope' });
    }
    // Identity for the audit trail: opaque ids only. Names, UPNs, e-mail addresses and the
    // caller's IP address (name, upn, preferred_username, email, ipaddr ...) are never returned.
    const id = (v) => (typeof v === 'string' && /^[A-Za-z0-9._:-]{1,128}$/.test(v) ? v : '');
    const grants = [
      ...entra.requiredScopes.filter(s => scopes.includes(s)),
      ...entra.requiredRoles.filter(r => roles.includes(r)),
    ].join(',');
    // Every caller needs an identity of its own: it keys the rate limit, cancellation and the audit.
    const subject = id(claims.oid) || id(claims.sub);
    if (!subject) throw new AuthError('token has no usable subject (oid or sub)');
    return {
      subject,
      client: id(client),
      tenant: id(claims.tid) || entra.tenantId,
      appOnly: typeof claims.scp !== 'string' || claims.scp === '',
      sid: id(claims.sid),
      uti: id(claims.uti),
      grants,
      // With MCP_ENTRA_WRITE_ROLES set, only a token holding one of those app roles may write.
      canWrite: (entra.writeRoles || []).length === 0 || entra.writeRoles.some(r => roles.includes(r)),
    };
  };
}
