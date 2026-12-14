/**
 * Regression tests for 1.6.8: powerquery_run launch retries.
 *
 *   1. A launch HTTP 500 whose body names backend throttling (RequestLimitExceededException) is
 *      retried with backoff and the query then runs.
 *   2. A plain launch HTTP 500 (SDL's answer to some invalid queries) fails at once, with no retry.
 *   3. A launch 403 with an empty body is retried once; a 403 with an error body fails at once.
 *
 * HTTP is mocked; no network.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

process.env.S1_CONSOLE_URL = 'https://mgmt.example.invalid';
process.env.S1_CONSOLE_API_TOKEN = 'tok';

const s1 = await import('../lib/s1.js');
const QUERY = "dataSource.name='X' | group n=count()";

function mockLaunches(launchPlan) {
  const log = [];
  let launches = 0;
  const real = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    const method = opts.method || 'GET';
    if (method === 'POST') {
      launches++;
      log.push(`POST ${launches}`);
      const step = launchPlan.shift();
      if (step) return new Response(step.body, { status: step.status });
      return new Response(JSON.stringify({ id: `q${launches}`, stepsCompleted: 1, stepsTotal: 1,
        data: { columns: [{ name: 'n' }], values: [[7]], matchCount: 7 } }), { status: 200 });
    }
    if (method === 'DELETE') return new Response('{}', { status: 200 });
    return new Response('{}', { status: 200 });
  };
  return { log, restore: () => { globalThis.fetch = real; } };
}

test('a launch 500 that names backend throttling is retried and the query runs', { timeout: 30000 }, async () => {
  const throttled = { status: 500, body: JSON.stringify({ message: 'RequestLimitExceededException: Throughput exceeds the current capacity' }) };
  const m = mockLaunches([throttled, throttled]);
  try {
    const r = await s1.lrqRun(QUERY, { includeMetering: true });
    assert.deepEqual(r.rows, [{ n: 7 }]);
    assert.equal(m.log.length, 3, 'two retries, then the launch that ran');
  } finally { m.restore(); }
});

test('a plain launch 500 fails at once without a retry', async () => {
  const m = mockLaunches([{ status: 500, body: JSON.stringify({ message: 'Internal error' }) }]);
  try {
    await assert.rejects(() => s1.lrqRun(QUERY, { includeMetering: true }), /LRQ launch failed \(500\)/);
    assert.equal(m.log.length, 1);
  } finally { m.restore(); }
});

test('a launch 403 with an empty body is retried once', { timeout: 30000 }, async () => {
  const m = mockLaunches([{ status: 403, body: '' }]);
  try {
    const r = await s1.lrqRun(QUERY, { includeMetering: true });
    assert.deepEqual(r.rows, [{ n: 7 }]);
    assert.equal(m.log.length, 2);
  } finally { m.restore(); }

  const twice = mockLaunches([{ status: 403, body: '' }, { status: 403, body: '' }]);
  try {
    await assert.rejects(() => s1.lrqRun(QUERY, { includeMetering: true }), /LRQ launch failed \(403\)/);
    assert.equal(twice.log.length, 2, 'only one retry');
  } finally { twice.restore(); }
});

test('a launch 403 with an error body fails at once', async () => {
  const m = mockLaunches([{ status: 403, body: JSON.stringify({ errors: [{ title: 'Forbidden', detail: 'Insufficient permissions' }] }) }]);
  try {
    await assert.rejects(() => s1.lrqRun(QUERY, { includeMetering: true }), /LRQ launch failed \(403\)/);
    assert.equal(m.log.length, 1);
  } finally { m.restore(); }
});
