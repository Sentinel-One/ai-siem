/**
 * What every identity provider's access tokens need, with Node's crypto only (no dependencies):
 * the signing-key cache, and the checks on shape, algorithm (RS256), key and signature.
 *
 * The JWKS is cached for an hour and refreshed when a token names an unknown kid. Refreshes are
 * single-flight, at most once a minute, time out after 5 seconds, and keep the keys already held
 * when the endpoint fails, so unauthenticated requests cannot make the server hammer or hang on it.
 */

import { createPublicKey, createVerify } from 'node:crypto';

const SKEW_SECONDS = 300;
const JWKS_TTL_MS = 60 * 60 * 1000;
const JWKS_MIN_REFRESH_MS = 60 * 1000;
export const JWKS_TIMEOUT_MS = 5000;
// Keys held after failed refreshes are trusted for at most this long, so a key the provider
// has rotated out (for example after a compromise) stops being accepted even if the JWKS endpoint
// stays unreachable.
const JWKS_MAX_STALE_MS = 24 * 60 * 60 * 1000;

export class AuthError extends Error {
  constructor(message, { status = 401, error = 'invalid_token', noAccess = false } = {}) {
    super(message);
    this.status = status;
    this.error = error;
    // The token is good, but this person is in no group or role that may use the server.
    this.noAccess = noAccess;
  }
}

function b64urlJson(part) {
  try {
    return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch {
    throw new AuthError('malformed token');
  }
}

/** An opaque id fit for the audit trail, or '' (an e-mail address does not pass). */
export const opaqueId = (v) => (typeof v === 'string' && /^[A-Za-z0-9._:-]{1,128}$/.test(v) ? v : '');

/**
 * Runs the checks that come after the signature and the issuer. From there on the identity provider
 * vouches for whose token it is, so a refusal carries that identity (error.who) for the audit trail.
 * It never reaches the reply. A token that fails an earlier check could claim to be anyone, so its
 * refusal names nobody.
 */
export function namingRefusals(who, checks) {
  try {
    return checks();
  } catch (e) {
    if (e instanceof AuthError && who.subject) e.who = who;
    throw e;
  }
}

export const unavailable = () => new AuthError('signing keys unavailable', { status: 503, error: 'temporarily_unavailable' });

/** Expiry and not-before, with the clock skew. */
export function checkTimes(claims, nowMs) {
  const t = Math.floor(nowMs / 1000);
  if (typeof claims.exp !== 'number' || claims.exp + SKEW_SECONDS < t) throw new AuthError('token expired');
  if (typeof claims.nbf === 'number' && claims.nbf - SKEW_SECONDS > t) throw new AuthError('token not yet valid');
}

/**
 * Returns verify(token): the claims of a token whose signature is good. The caller still has to
 * check the issuer, audience, times and permissions.
 * jwksUrl is a string, or an async function that returns one (it may throw unavailable()).
 */
export function createSignatureVerifier(jwksUrl, { fetchImpl = globalThis.fetch, now = () => Date.now() } = {}) {
  let keys = new Map();
  let fetchedAt = 0;
  let lastAttempt = 0;
  let inFlight = null;

  async function fetchKeys() {
    lastAttempt = now();
    const url = typeof jwksUrl === 'function' ? await jwksUrl() : jwksUrl;
    let r;
    try {
      r = await fetchImpl(url, { redirect: 'error', headers: { accept: 'application/json' }, signal: AbortSignal.timeout(JWKS_TIMEOUT_MS) });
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

  return async function verify(token) {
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

    return claims;
  };
}
