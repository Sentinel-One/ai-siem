/**
 * Caller authentication for the HTTPS front end.
 *
 *   entra   Microsoft Entra ID access token (OAuth 2.0), Authorization: Bearer <jwt>
 *   okta    Okta access token from a custom authorization server, Authorization: Bearer <jwt>
 *   bearer  A static key, sent as Authorization: Bearer <key> or in the API key header
 *           (MCP_API_KEY_HEADER, default x-api-key). Compared in constant time.
 *   none    No caller authentication. Only on a loopback address (config.js enforces it).
 *
 * The caller's identity is never the SentinelOne identity: every call reaches the tenant as the
 * service user that owns the console API token on the server.
 */

import { createHash, timingSafeEqual } from 'node:crypto';
import { AuthError } from './jwt-common.js';
import { createEntraValidator } from './entra-jwt.js';
import { createOktaValidator } from './okta-jwt.js';

export { AuthError };

/** Modes where callers sign in with an identity provider and present its access token. */
export const usesOAuth = (cfg) => cfg.auth === 'entra' || cfg.auth === 'okta';

const sha = (s) => createHash('sha256').update(String(s)).digest();

/** Short, non-reversible label for logs: never the token, never the raw object id. */
export function subjectLabel(s) {
  return createHash('sha256').update(String(s)).digest('hex').slice(0, 12);
}

export function createAuthenticator(cfg, deps = {}) {
  if (cfg.auth === 'none') {
    return async () => ({ subject: 'anonymous-loopback', client: '', mode: 'none', canWrite: true });
  }

  if (cfg.auth === 'bearer') {
    // Keys in MCP_WRITE_BEARER_TOKENS are accepted too and are the only ones that may write.
    // With no write keys configured, every key may (config.js warns at startup).
    const writeDigests = (cfg.writeBearerTokens || []).map(sha);
    const digests = [...cfg.bearerTokens.map(sha), ...writeDigests];
    const anyWrite = writeDigests.length === 0;
    return async (req) => {
      const h = req.headers.authorization || '';
      const m = /^Bearer\s+(.+)$/i.exec(h);
      const presented = m ? m[1].trim() : (req.headers[cfg.apiKeyHeader] || '').trim();
      if (!presented) throw new AuthError('missing credentials', { error: 'invalid_request' });
      const d = sha(presented);
      const idx = digests.findIndex(x => timingSafeEqual(x, d));
      if (idx < 0) throw new AuthError('invalid key');
      // A fingerprint of the key, not its position, so reordering MCP_BEARER_TOKENS does not
      // change who a caller is. Keys are at least 32 characters, so it cannot be searched back.
      const canWrite = anyWrite || writeDigests.some(x => timingSafeEqual(x, d));
      return { subject: `key:${digests[idx].toString('hex').slice(0, 16)}`, client: '', mode: 'bearer', canWrite };
    };
  }

  const validate = cfg.auth === 'okta' ? createOktaValidator(cfg.okta, deps) : createEntraValidator(cfg.entra, deps);
  return async (req) => {
    const h = req.headers.authorization || '';
    const m = /^Bearer\s+(.+)$/i.exec(h);
    if (!m) throw new AuthError('missing bearer token', { error: 'invalid_request' });
    const who = await validate(m[1].trim());
    // canWrite comes from the validator (MCP_ENTRA_WRITE_ROLES or MCP_OKTA_WRITE_GROUPS).
    return { ...who, mode: cfg.auth };
  };
}

/** RFC 9728 protected resource metadata, so OAuth clients can find the authorization server. */
export function protectedResourceMetadata(cfg, baseUrl) {
  if (cfg.auth === 'okta') {
    return {
      resource: `${baseUrl}${cfg.path}`,
      authorization_servers: [cfg.okta.issuer],
      scopes_supported: cfg.okta.requiredScopes,
      bearer_methods_supported: ['header'],
      resource_name: 'SentinelOne SecOps MCP',
    };
  }
  // A bare scope is qualified with the server app's identifier URI; a bare client id becomes api://<id>.
  const aud = cfg.entra.audiences.find(a => a.includes('://')) || `api://${cfg.entra.audiences[0]}`;
  const scopes = cfg.entra.requiredScopes.map(s => (s.includes('://') ? s : `${aud}/${s}`));
  return {
    resource: `${baseUrl}${cfg.path}`,
    authorization_servers: [`${cfg.entra.authority}/${cfg.entra.tenantId}/v2.0`],
    scopes_supported: scopes,
    bearer_methods_supported: ['header'],
    resource_name: 'SentinelOne SecOps MCP',
  };
}
