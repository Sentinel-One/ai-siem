/**
 * Regression tests for 1.6.7.
 *
 *   1. s1_api_post takes outputFile: the full response goes to the file and the
 *      tool returns a summary with the GraphQL connection's totalCount, edge
 *      count and pageInfo. The path is checked before the API is called.
 *   2. A GraphQL query document (the XSPM vulnerability search) is a read, so
 *      it runs in read-only mode with outputFile.
 *
 * HTTP is mocked; no network.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.S1_CONSOLE_URL ||= 'https://tenant.sentinelone.net';
process.env.S1_CONSOLE_API_TOKEN ||= 'test-token-not-a-jwt';

const mc = await import('../tools/mgmt-console.js');
const access = await import('../lib/access.js');
const { ALL_TOOLS } = await import('../lib/server-core.js');
const tool = name => ALL_TOOLS.find(t => t.name === name);

const PATH = '/web/api/v2.1/xspm/findings/vulnerabilities/graphql';
const QUERY = 'query Hunt($filters: [FilterInput!], $first: Int!, $after: String) { vulnerabilities(filters: $filters, first: $first, after: $after) { totalCount edges { node { id } } pageInfo { hasNextPage endCursor } } }';
const PAGE = { data: { vulnerabilities: { totalCount: 3, edges: [{ node: { id: 'a' } }, { node: { id: 'b' } }], pageInfo: { hasNextPage: true, endCursor: 'c2' } } } };

function mockFetch(body) {
  const calls = [];
  const real = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    calls.push({ url: String(url), method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : undefined });
    const text = JSON.stringify(body);
    return { ok: true, status: 200, headers: new Map(), text: async () => text };
  };
  return { calls, restore: () => { globalThis.fetch = real; } };
}

async function withEnv(vars, fn) {
  const saved = {};
  for (const [k, v] of Object.entries(vars)) { saved[k] = process.env[k]; if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  try { return await fn(); } finally {
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
}

test('connectionSummary reads the first connection field and counts errors', () => {
  assert.deepEqual(mc.connectionSummary(PAGE), { field: 'vulnerabilities', totalCount: 3, items: 2, pageInfo: { hasNextPage: true, endCursor: 'c2' } });
  assert.deepEqual(mc.connectionSummary({ data: { x: { totalCount: 0 } }, errors: [{ message: 'partial' }] }), { field: 'x', totalCount: 0, errors: 1 });
  assert.deepEqual(mc.connectionSummary({ data: { ok: true } }), {});
  assert.deepEqual(mc.connectionSummary(null), {});
});

test('s1_api_post outputFile writes the full response and returns the page summary, in read-only mode', () => withEnv({ S1_READ_ONLY: 'true', S1_IN_CONTAINER: undefined, S1_OUTPUT_DIRS: undefined }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 's1-post-out-'));
  const m = mockFetch(PAGE);
  try {
    const body = { query: QUERY, variables: { first: 2, filters: [] } };
    assert.equal(access.callWrites('s1_api_post', { path: PATH, body }), false, 'a GraphQL query document is a read');
    const file = join(dir, 'page1.json');
    const res = JSON.parse(await tool('s1_api_post').handler({ path: PATH, body, outputFile: file }));
    assert.equal(res.totalCount, 3);
    assert.equal(res.items, 2);
    assert.deepEqual(res.pageInfo, { hasNextPage: true, endCursor: 'c2' });
    assert.match(res.sha256, /^[0-9a-f]{64}$/);
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), PAGE);
    assert.equal(m.calls.length, 1);
    assert.equal(m.calls[0].method, 'POST');
  } finally { m.restore(); rmSync(dir, { recursive: true, force: true }); }
}));

test('s1_api_post outputFile refuses an existing file before calling the API, unless overwrite', () => withEnv({ S1_IN_CONTAINER: undefined, S1_OUTPUT_DIRS: undefined }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 's1-post-out-'));
  const m = mockFetch(PAGE);
  try {
    const file = join(dir, 'exists.json');
    writeFileSync(file, '{}');
    const body = { query: QUERY, variables: { first: 2 } };
    await assert.rejects(() => tool('s1_api_post').handler({ path: PATH, body, outputFile: file }));
    assert.equal(m.calls.length, 0, 'the API was called before the path was validated');
    await tool('s1_api_post').handler({ path: PATH, body, outputFile: file, overwrite: true });
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), PAGE);
  } finally { m.restore(); rmSync(dir, { recursive: true, force: true }); }
}));

test('s1_api_post outputFile outside the allowed folders writes nothing', () => withEnv({ S1_IN_CONTAINER: undefined, S1_OUTPUT_DIRS: undefined }, async () => {
  const m = mockFetch(PAGE);
  try {
    const p = '/definitely-not-a-root-s1post/x.json';
    await assert.rejects(() => tool('s1_api_post').handler({ path: PATH, body: { query: QUERY }, outputFile: p }), /outside the allowed output directories/);
    assert.equal(existsSync(p), false);
    assert.equal(m.calls.length, 0);
  } finally { m.restore(); }
}));
