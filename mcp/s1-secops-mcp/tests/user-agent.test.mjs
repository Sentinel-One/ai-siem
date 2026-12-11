/**
 * Outbound requests identify the server: every request carries
 * `User-Agent: s1-secops-mcp/<package.json version>`, and the Purple AI request
 * bodies carry the same string as their userAgent.
 *
 * No network: globalThis.fetch is replaced with a recorder.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';

process.env.S1_CONSOLE_URL ||= 'https://tenant.sentinelone.net';
process.env.S1_CONSOLE_API_TOKEN ||= 'test-token';

const PKG_VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url))).version;
const EXPECTED = `s1-secops-mcp/${PKG_VERSION}`;

const { USER_AGENT, fetch: uaFetch, withUserAgent } = await import('../lib/http.js');
const s1 = await import('../lib/s1.js');

function record() {
  const calls = [];
  const real = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    return new Response(JSON.stringify({ data: {} }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  return { calls, restore: () => { globalThis.fetch = real; } };
}

function uaOf(headers) {
  return new Headers(headers).get('user-agent');
}

test('USER_AGENT is s1-secops-mcp/<package.json version>', () => {
  assert.equal(USER_AGENT, EXPECTED);
});

test('fetch adds the User-Agent to plain-object, Headers and array headers', async () => {
  const r = record();
  try {
    await uaFetch('https://example.invalid/a', { headers: { Authorization: 'x' } });
    await uaFetch('https://example.invalid/b', { headers: new Headers({ Authorization: 'x' }) });
    await uaFetch('https://example.invalid/c', { headers: [['Authorization', 'x']] });
    await uaFetch('https://example.invalid/d');
  } finally { r.restore(); }
  for (const c of r.calls) assert.equal(uaOf(c.init.headers), EXPECTED, c.url);
  // The caller's other headers and their shape are kept.
  assert.equal(r.calls[0].init.headers.Authorization, 'x');
});

test('an explicit User-Agent is kept', () => {
  assert.equal(uaOf(withUserAgent({ 'user-agent': 'custom/1' })), 'custom/1');
  assert.equal(uaOf(withUserAgent(new Headers({ 'User-Agent': 'custom/2' }))), 'custom/2');
});

test('a console REST call carries the User-Agent', async () => {
  const r = record();
  try { await s1.apiGet('/web/api/v2.1/system/info'); } finally { r.restore(); }
  assert.ok(r.calls.length >= 1);
  assert.equal(uaOf(r.calls[0].init.headers), EXPECTED);
});

test('no module calls the global fetch directly', () => {
  // Every module that makes requests imports fetch from lib/http.js.
  for (const dir of ['lib', 'tools']) {
    for (const f of readdirSync(new URL(`../${dir}/`, import.meta.url))) {
      if (!f.endsWith('.js') || f === 'http.js') continue;
      const src = readFileSync(new URL(`../${dir}/${f}`, import.meta.url), 'utf8');
      if (!/\bfetch\(/.test(src)) continue;
      assert.match(src, /import \{[^}]*\bfetch\b[^}]*\} from '(\.\/|\.\.\/lib\/)http\.js'/, `${dir}/${f} calls fetch without importing it from lib/http.js`);
      assert.doesNotMatch(src, /globalThis\.fetch\(/, `${dir}/${f} calls globalThis.fetch`);
    }
  }
});

test('Purple AI request bodies carry the same userAgent and no hardcoded console version', () => {
  const src = readFileSync(new URL('../lib/s1.js', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /s1-secops-mcp\/1\.0/);
  assert.doesNotMatch(src, /S-26\.1\.3/);
  assert.match(src, /userAgent: \$\{JSON\.stringify\(USER_AGENT\)\}/);
  assert.match(src, /userAgent:\s+USER_AGENT,/);
});
