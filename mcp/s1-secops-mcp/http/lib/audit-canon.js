/**
 * Canonical JSON and hashing for the MCP audit trail. Shared by the server (lib/audit.js) and the
 * offline verifier (tools/audit-verify.mjs), so both compute the same bytes and the same hashes.
 *
 * canonical() is RFC 8785 (JSON Canonicalization Scheme) for the value types JSON has: object keys
 * sorted by UTF-16 code units (the default Array.prototype.sort order), no whitespace, strings and
 * numbers serialised the way ECMAScript JSON.stringify does. Strings pass through toWellFormed()
 * first, because RFC 8785 rejects lone surrogates. Audit records hold only strings, booleans, safe
 * integers and objects (no arrays, nulls or floats), so a copy that prints 12 as 12.0 or 1.2e1, or
 * reorders keys, canonicalises to the same bytes after JSON.parse.
 */

import { createHash, createHmac, hkdfSync } from 'node:crypto';

export const ZERO_HASH = '0'.repeat(64);
export const ARGS_KEY_INFO = 's1-mcp-audit-args-v1';

export function canonical(value) {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'string': return JSON.stringify(value.toWellFormed());
    case 'boolean': return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) throw new Error('canonical JSON: number is not finite');
      return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) return `[${value.map(v => canonical(v === undefined ? null : v)).join(',')}]`;
      const keys = Object.keys(value).filter(k => value[k] !== undefined).sort();
      return `{${keys.map(k => `${JSON.stringify(k.toWellFormed())}:${canonical(value[k])}`).join(',')}}`;
    }
    default:
      throw new Error(`canonical JSON: unsupported type ${typeof value}`);
  }
}

export function sha256hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * Throws when a record holds a value the audit format does not allow: null, an array, a number
 * that is not a safe integer, or a type JSON cannot carry. `undefined` is allowed (dropped).
 */
export function assertAuditValue(value, path = 'record') {
  if (value === undefined) return;
  if (value === null) throw new Error(`audit record: ${path} is null`);
  if (Array.isArray(value)) throw new Error(`audit record: ${path} is an array`);
  switch (typeof value) {
    case 'string': case 'boolean': return;
    case 'number':
      if (!Number.isSafeInteger(value)) throw new Error(`audit record: ${path} is not a safe integer`);
      return;
    case 'object':
      for (const [k, v] of Object.entries(value)) assertAuditValue(v, `${path}.${k}`);
      return;
    default:
      throw new Error(`audit record: ${path} has type ${typeof value}`);
  }
}

/** The record without unmapped.chain.hash: what the hash covers. */
export function hashedBody(record) {
  const chain = record?.unmapped?.chain;
  if (!chain || typeof chain !== 'object') return record;
  const { hash: _omit, ...rest } = chain;
  return { ...record, unmapped: { ...record.unmapped, chain: rest } };
}

export function recordHash(record) {
  return sha256hex(canonical(hashedBody(record)));
}

/**
 * A secret as the server uses it: surrounding whitespace removed, since values read from secret
 * files and env files often end in a newline. The server and the verifier both go through this,
 * so they derive the same key from the same secret.
 */
export function secretText(value) {
  return String(value ?? '').trim();
}

/** The key for argument fingerprints when MCP_AUDIT_ARGS_KEY is set. */
export function argsKeyFromSecret(value) {
  return Buffer.from(secretText(value), 'utf8');
}

/** The key for argument fingerprints when MCP_AUDIT_ARGS_KEY is not set: HKDF-SHA256 of the Log Write Key. */
export function deriveArgsKey(logWriteKey) {
  return Buffer.from(hkdfSync('sha256', Buffer.from(secretText(logWriteKey), 'utf8'), Buffer.alloc(0), Buffer.from(ARGS_KEY_INFO, 'utf8'), 32));
}

/** Short id of a fingerprint key, so a reader can tell which key produced a value. Not reversible. */
export function argsKeyId(key) {
  return createHash('sha256').update(key).digest('hex').slice(0, 8);
}

/** HMAC-SHA256 over the canonical JSON of the arguments. */
export function argsHmac(key, args) {
  return createHmac('sha256', key).update(canonical(args === undefined ? {} : args), 'utf8').digest('hex');
}
