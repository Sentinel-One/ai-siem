/**
 * Outbound HTTP for s1-secops-mcp. Every request the server makes, to the
 * SentinelOne console, SDL, HEC and the threat-intelligence APIs, goes through
 * this fetch so it carries one identifying header:
 *
 *   User-Agent: s1-secops-mcp/<version>
 *
 * A User-Agent the caller sets explicitly is kept. Headers keep the shape the
 * caller passed (plain object or Headers).
 */
import { VERSION } from './version.js';

export const USER_AGENT = `s1-secops-mcp/${VERSION}`;

export function withUserAgent(headers) {
  if (headers instanceof Headers) {
    const h = new Headers(headers);
    if (!h.has('user-agent')) h.set('user-agent', USER_AGENT);
    return h;
  }
  if (Array.isArray(headers)) {
    return headers.some(([k]) => String(k).toLowerCase() === 'user-agent')
      ? headers
      : [...headers, ['User-Agent', USER_AGENT]];
  }
  const h = { ...(headers || {}) };
  if (!Object.keys(h).some((k) => k.toLowerCase() === 'user-agent')) h['User-Agent'] = USER_AGENT;
  return h;
}

export function fetch(input, init = {}) {
  return globalThis.fetch(input, { ...init, headers: withUserAgent(init.headers) });
}

/**
 * True for a network error raised before the request reached the server (connection refused,
 * DNS failure, connect timeout). Such a request can be retried for any method. Any other
 * network error (reset, socket closed, response timeout) may come after the server committed a
 * write, so a write is not re-sent on it.
 */
const PRE_SEND_CODES = new Set(['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'ENETUNREACH', 'EHOSTUNREACH', 'UND_ERR_CONNECT_TIMEOUT']);
export function isPreSendError(err) {
  return PRE_SEND_CODES.has(err?.cause?.code || err?.code);
}
