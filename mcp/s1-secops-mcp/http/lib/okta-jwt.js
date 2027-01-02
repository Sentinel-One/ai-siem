/**
 * Okta access-token validation, for tokens from an Okta custom authorization server (issuer
 * https://<domain>/oauth2/<id>). Okta's org authorization server issues tokens only Okta may
 * validate, so config.js refuses its issuer.
 *
 * Checks, in order: JWT shape, alg RS256, signing key (by kid) and signature (jwt-common.js),
 * issuer, audience, expiry, the required scopes (scp), the calling client (cid) when an allowlist
 * is set, then the caller's groups.
 *
 * Groups decide what a caller may do:
 *   read groups set    a caller must be in a read group or a write group
 *   write groups set   only a caller in a write group may make changes
 * Group names match exactly, including case. A token with no user behind it (client credentials)
 * carries no groups, so it is never a writer when write groups are set.
 */

import { AuthError, JWKS_TIMEOUT_MS, checkTimes, createSignatureVerifier, namingRefusals, opaqueId, unavailable } from './jwt-common.js';

const forbidden = (message) => new AuthError(message, { status: 403, error: 'insufficient_scope' });
const strings = (v) => (Array.isArray(v) ? v : typeof v === 'string' ? [v] : []).filter(x => typeof x === 'string' && x);

export function createOktaValidator(okta, { fetchImpl = globalThis.fetch, now = () => Date.now() } = {}) {
  const origin = new URL(okta.issuer).origin;

  // Okta publishes the key location in the discovery document. It is read again on every key
  // refresh, and must name this issuer and stay on its host over https.
  async function jwksUrl() {
    let doc;
    try {
      const r = await fetchImpl(`${okta.issuer}/.well-known/openid-configuration`,
        { redirect: 'error', headers: { accept: 'application/json' }, signal: AbortSignal.timeout(JWKS_TIMEOUT_MS) });
      if (!r.ok) throw unavailable();
      doc = await r.json();
      if (doc.issuer !== okta.issuer || new URL(doc.jwks_uri).origin !== origin) throw unavailable();
    } catch { throw unavailable(); }
    return doc.jwks_uri;
  }

  const verify = createSignatureVerifier(jwksUrl, { fetchImpl, now });
  const inAny = (groups, allowed) => allowed.some(g => groups.includes(g));

  return async function validate(token) {
    const claims = await verify(token);

    if (claims.iss !== okta.issuer) throw new AuthError('token issuer is not the configured authorization server');

    // uid is Okta's opaque user id, absent when no user is behind the token. sub is often the
    // sign-in name (an e-mail address), so it is never used or recorded.
    const uid = opaqueId(claims.uid);
    const client = typeof claims.cid === 'string' ? claims.cid : '';
    const scopes = strings(claims.scp);
    const who = {
      subject: claims.uid === undefined ? opaqueId(client) : uid,
      client: opaqueId(client),
      tenant: new URL(okta.issuer).host,
      appOnly: !uid,
      sid: '',
      uti: opaqueId(claims.jti),
      // Scopes only: group names are the customer's own words, so they stay out of the audit.
      grants: okta.requiredScopes.filter(s => scopes.includes(s)).join(','),
    };

    return namingRefusals(who, () => {
      if (!strings(claims.aud).some(a => okta.audiences.includes(a))) throw new AuthError('token audience is not this server');
      checkTimes(claims, now());
      if (!okta.requiredScopes.every(s => scopes.includes(s))) throw forbidden('token lacks the required scope');
      if (okta.allowedClientIds.length > 0 && !okta.allowedClientIds.includes(client)) throw forbidden('calling application is not allowed');

      if (claims.uid !== undefined && !uid) throw new AuthError('token has no usable subject (uid)');
      if (!who.subject) throw new AuthError('token has no usable subject (uid or cid)');

      const groups = uid ? strings(claims[okta.groupsClaim]) : [];
      const writer = inAny(groups, okta.writeGroups);
      if (okta.readGroups.length > 0 && !writer && !inAny(groups, okta.readGroups)) {
        throw new AuthError('caller is not in an allowed group', { status: 403, error: 'insufficient_scope', noAccess: true });
      }

      return { ...who, canWrite: okta.writeGroups.length === 0 || writer };
    });
  };
}
