/**
 * Reads NAME=value lines from a file mounted into the container (for example by the
 * installer, read-only at /run/secrets/s1.env). Only known names are accepted, a value already
 * set in the environment wins, and the file must be a small regular file.
 */

import { statSync, readFileSync } from 'node:fs';

export const SECRET_FILE_NAMES = Object.freeze([
  'S1_CONSOLE_URL', 'S1_CONSOLE_API_TOKEN', 'S1_HEC_INGEST_URL', 'S1_HEC_TOKEN', 'S1_SCOPE',
  'VIRUSTOTAL_API_KEY', 'VT_API_KEY', 'SHODAN_API_KEY', 'MCP_BEARER_TOKENS', 'MCP_WRITE_BEARER_TOKENS',
  'MCP_AUDIT_HEC_TOKEN', 'MCP_AUDIT_ARGS_KEY',
  // Not secrets, but accepted so a local install can turn the AI SIEM audit copy on from one file.
  'MCP_AUDIT_HEC_URL', 'MCP_AUDIT_SIEM',
]);

export function parseSecrets(text) {
  const out = {};
  for (const raw of String(text).replace(/^\uFEFF/, '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const i = line.indexOf('=');
    if (i <= 0) throw new Error('every line must be NAME=value');
    const name = line.slice(0, i).trim();
    if (!SECRET_FILE_NAMES.includes(name)) throw new Error(`unknown name ${name.slice(0, 40)}`);
    out[name] = line.slice(i + 1).trim();
  }
  return out;
}

/** Applies the file to env. Returns how many values were taken from it. */
export function loadSecretsFile(path, env = process.env) {
  // statSync follows links: Kubernetes and Container Apps mount secrets as symlinks into a
  // ..data directory, and the target is what has to be a regular file.
  const st = statSync(path);
  if (!st.isFile()) throw new Error('not a regular file');
  // Anyone who can change the file can point the console URL elsewhere and receive the token.
  // A warning, not a stop: Docker Desktop can show a file bind-mounted from Windows as 0777.
  if (st.mode & 0o022) process.stderr.write('[s1-secops-mcp-http] WARNING: S1_SECRETS_FILE can be changed by other users (group or world writable): restrict it to its owner.\n');
  if (st.size > 64 * 1024) throw new Error('larger than 64 KiB');
  const values = parseSecrets(readFileSync(path, 'utf8'));
  let n = 0;
  for (const [k, v] of Object.entries(values)) {
    if (v && !env[k]) { env[k] = v; n++; }
  }
  if (env.VT_API_KEY && !env.VIRUSTOTAL_API_KEY) env.VIRUSTOTAL_API_KEY = env.VT_API_KEY;
  return n;
}
