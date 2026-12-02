import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { lrqRun } from '../lib/s1.js';
import { slicedRun } from '../lib/slicing.js';

process.env.S1_CONSOLE_URL = 'https://lrq.example.invalid';
process.env.S1_CONSOLE_API_TOKEN = 'synthetic-token';
delete process.env.S1_SCOPE;
delete process.env.SDL_S1_SCOPE;

const query = '| group n=count()';
const window = { startTime: '2026-11-01T00:00:00Z', endTime: '2026-11-02T00:00:00Z' };
const completed = () => Response.json({ stepsCompleted: 1, stepsTotal: 1, data: { columns: ['n'], values: [[7]] } });

function mockQueries(t, { launch, poll = completed, cancel } = {}) {
  const requests = [];
  let count = 0;
  t.mock.method(globalThis, 'fetch', async (url, { method, signal }) => {
    const id = method === 'POST' ? `q${++count}` : new URL(url).pathname.split('/').pop();
    requests.push(`${method} ${id}`);
    if (method === 'POST') return launch ? launch(id) : Response.json({ id });
    if (method === 'GET') return poll(id, signal);
    assert.equal(method, 'DELETE');
    cancel?.(id);
    return new Response(null, { status: 204 });
  });
  return requests;
}

test('an empty poll refusal keeps its status prefix and reports the server delay', async t => {
  const requests = mockQueries(t, { poll: () => new Response('', { status: 403, headers: { 'Retry-After': '120' } }) });
  await assert.rejects(lrqRun(query, window), /^Error: LRQ poll failed \(403\): \(empty response body\) \[Retry-After: 120\]/);
  assert.deepEqual(requests, ['POST q1', 'GET q1', 'DELETE q1']);
});

test('an explicit permission refusal surfaces immediately with scope guidance', async t => {
  const requests = mockQueries(t, { poll: () => new Response('Permission denied', { status: 403 }) });
  await assert.rejects(lrqRun(query, window), /LRQ poll failed \(403\): Permission denied.*scope/);
  assert.equal(requests.filter(r => r.startsWith('GET')).length, 1);
});

test('a launch 500 includes a syntax hint and the original server detail', async t => {
  const requests = mockQueries(t, { launch: () => new Response('Internal error', { status: 500 }) });
  await assert.rejects(lrqRun(query, window), /LRQ launch failed \(500\): Internal error.*invalid query.*pitfalls\.md/);
  assert.deepEqual(requests, ['POST q1']);
});

test('the client deadline reports window length and the last known progress', async t => {
  let now = Date.parse(window.startTime);
  t.mock.method(Date, 'now', () => now);
  const requests = mockQueries(t, { poll: () => {
    now += 6 * 60_000;
    return Response.json({ stepsCompleted: 3, stepsTotal: 10 });
  } });
  await assert.rejects(lrqRun(query, window), /LRQ timed out after 5 minutes on a 24 h window \(3 of 10 steps done\).*slices.*shorten the window/);
  assert.deepEqual(requests, ['POST q1', 'GET q1', 'DELETE q1']);
});

test('a failed slice cancels a pending poll and prevents a queued launch', { timeout: 5000 }, async t => {
  const pending = Promise.withResolvers();
  const cleaned = Promise.withResolvers();
  const requests = mockQueries(t, {
    async poll(id, signal) {
      if (id === 'q1') {
        await pending.promise;
        return new Response('Synthetic refusal', { status: 400 });
      }
      const aborted = once(signal, 'abort');
      pending.resolve();
      await aborted;
      throw signal.reason;
    },
    cancel(id) { if (id === 'q2') cleaned.resolve(); },
  });
  await assert.rejects(slicedRun(query, { ...window, slices: 3, concurrency: 2 }),
    /Slice 1 of 3 \(2026-11-01T00:00:00Z to 2026-11-01T08:00:00Z\): LRQ poll failed \(400\): Synthetic refusal/);
  await cleaned.promise;
  assert.deepEqual(requests.filter(r => r.startsWith('DELETE')).sort(), ['DELETE q1', 'DELETE q2']);
  assert.ok(!requests.includes('POST q3'));
});

test('a sibling that finishes launching after cancellation still releases its id', { timeout: 5000 }, async t => {
  const finishLaunch = Promise.withResolvers();
  const cleaned = Promise.withResolvers();
  const requests = mockQueries(t, {
    async launch(id) {
      if (id === 'q2') await finishLaunch.promise;
      return Response.json({ id });
    },
    poll: () => new Response('Synthetic refusal', { status: 400 }),
    cancel(id) { if (id === 'q2') cleaned.resolve(); },
  });
  try {
    await assert.rejects(slicedRun(query, { ...window, slices: 2 }), /Slice 1 of 2/);
  } finally {
    finishLaunch.resolve();
  }
  await cleaned.promise;
  assert.ok(!requests.includes('GET q2'));
  assert.ok(requests.includes('DELETE q2'));
});

test('successful PQ, LOG and sliced results report elapsed time', async t => {
  mockQueries(t);
  const [pq, log, sliced] = await Promise.all([
    lrqRun(query, window),
    lrqRun("dataSource.name='Synthetic'", { ...window, queryType: 'LOG' }),
    slicedRun(query, { ...window, slices: 2 }),
  ]);
  for (const result of [pq, log, sliced, ...sliced.sliceSummary]) {
    assert.ok(Number.isInteger(result.elapsedMs) && result.elapsedMs >= 0);
  }
  assert.deepEqual(pq.rows, [{ n: 7 }]);
  assert.equal(sliced.rows.length, 2);
});
