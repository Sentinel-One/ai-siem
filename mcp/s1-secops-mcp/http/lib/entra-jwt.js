/**
 * Microsoft Entra ID access-token validation.
 *
 * Checks, in order: JWT shape, alg RS256, signing key from the tenant's JWKS (by kid),
 * signature (jwt-common.js), issuer (v1 or v2 endpoint of the configured tenant), audience,
 * expiry and not-before (5 minutes of clock skew), then the required scopes (scp) or app roles
 * (roles), and the calling client (azp / appid) when an allowlist is set.
 */

import { AuthError, checkTimes, createSignatureVerifier, namingRefusals, opaqueId as id } from './jwt-common.js';

export function createEntraValidator(entra, { fetchImpl = globalThis.fetch, now = () => Date.now() } = {}) {
  const verify = createSignatureVerifier(`${entra.authority}/${entra.tenantId}/discovery/v2.0/keys`, { fetchImpl, now });
  const issuers = new Set([
    `${entra.authority}/${entra.tenantId}/v2.0`,
    `https://sts.windows.net/${entra.tenantId}/`,
  ]);

  return async function validate(token) {
    const claims = await verify(token);

    if (!issuers.has(claims.iss)) throw new AuthError('token issuer is not the configured tenant');
    if (claims.tid && claims.tid !== entra.tenantId) throw new AuthError('token tenant is not the configured tenant');

    const scopes = typeof claims.scp === 'string' ? claims.scp.split(' ').filter(Boolean) : [];
    const roles = Array.isArray(claims.roles) ? claims.roles : [];
    const client = claims.azp || claims.appid || '';
    // Identity for the audit trail: opaque ids only. Names, UPNs, e-mail addresses and the
    // caller's IP address (name, upn, preferred_username, email, ipaddr ...) are never returned.
    const who = {
      subject: id(claims.oid) || id(claims.sub),
      client: id(client),
      tenant: id(claims.tid) || entra.tenantId,
      appOnly: typeof claims.scp !== 'string' || claims.scp === '',
      sid: id(claims.sid),
      uti: id(claims.uti),
      grants: [
        ...entra.requiredScopes.filter(s => scopes.includes(s)),
        ...entra.requiredRoles.filter(r => roles.includes(r)),
      ].join(','),
    };

    // A refused token with no scp can still be a person's (an ID token has none), so a refusal calls
    // the caller an application only when the token itself says so.
    const anApp = claims.idtyp === 'app' || (Boolean(claims.oid) && claims.oid === claims.sub);

    return namingRefusals({ ...who, kindUnknown: who.appOnly && !anApp }, () => {
      const auds = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
      if (!auds.some(a => entra.audiences.includes(a))) throw new AuthError('token audience is not this server');
      checkTimes(claims, now());

      const scopeOk = entra.requiredScopes.length > 0 && entra.requiredScopes.every(s => scopes.includes(s));
      const roleOk = entra.requiredRoles.length > 0 && entra.requiredRoles.every(r => roles.includes(r));
      if (!scopeOk && !roleOk) throw new AuthError('token lacks the required scope or role', { status: 403, error: 'insufficient_scope' });
      // A user token (it carries scp) that passes on its scope must also hold the required app roles
      // when they are set: a role then limits which users may call, as an administrator expects.
      // An app-only token (no scp) passes on its roles alone.
      if (scopes.length > 0 && scopeOk && entra.requiredRoles.length > 0 && !roleOk) {
        throw new AuthError('token lacks the required app role', { status: 403, error: 'insufficient_scope', noAccess: true });
      }
      // With no pinned calling apps, the app role is what limits callers: a scope alone would admit
      // any app in the directory that a user consents to.
      if (entra.allowedClientIds.length === 0 && entra.requiredRoles.length > 0 && !roleOk) {
        throw new AuthError('token lacks the required app role', { status: 403, error: 'insufficient_scope', noAccess: true });
      }
      if (entra.allowedClientIds.length > 0 && !entra.allowedClientIds.includes(client)) {
        throw new AuthError('calling application is not allowed', { status: 403, error: 'insufficient_scope' });
      }
      // Every caller needs an identity of its own: it keys the rate limit, cancellation and the audit.
      if (!who.subject) throw new AuthError('token has no usable subject (oid or sub)');
      // With MCP_ENTRA_WRITE_ROLES set, only a token holding one of those app roles may write.
      return { ...who, canWrite: (entra.writeRoles || []).length === 0 || entra.writeRoles.some(r => roles.includes(r)) };
    });
  };
}
