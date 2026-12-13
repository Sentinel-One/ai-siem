import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { lrqRun } from '../lib/s1.js';
import { slicedRun, sliceWindow } from '../lib/slicing.js';

process.env.S1_CONSOLE_URL = 'https://lrq.example.invalid';
process.env.S1_CONSOLE_API_TOKEN = 'synthetic-token';
delete process.env.S1_SCOPE;
delete process.env.SDL_S1_SCOPE;

const query = '| group n=count()';
const window = { startTime: '2026-11-01T00:00:00Z', endTime: '2026-11-02T00:00:00Z' };
const completed = () => Response.json({ stepsCompleted: 1, stepsTotal: 1, data: { columns: ['n'], values: [[7]] } });
const completedLog = () => Response.json({
  stepsCompleted: 1, stepsTotal: 1,
  data: { matches: [{ timestamp: '1798761600000000000', severity: 3, values: { ok: true } }] },
});

function mockQueries(t, { launch, poll = completed, cancel } = {}) {
  const requests = [];
  let count = 0;
  t.mock.method(globalThis, 'fetch', async (url, { method, signal, body, headers }) => {
    const id = method === 'POST' ? `q${++count}` : new URL(url).pathname.split('/').pop();
    requests.push(`${method} ${id}`);
    if (method === 'POST') return launch ? launch(id, body, headers) : Response.json({ id });
    if (method === 'GET') return poll(id, signal, headers, url);
    assert.equal(method, 'DELETE');
    await cancel?.(id, headers);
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

test('a delayed DELETE on slice 1 still prevents a sibling worker from launching slice 3', { timeout: 5000 }, async t => {
  const releaseDelete = Promise.withResolvers();
  const q1Deleting = Promise.withResolvers();
  const q2Finished = Promise.withResolvers();
  const requests = mockQueries(t, {
    async poll(id) {
      if (id === 'q1') return new Response('Synthetic refusal', { status: 400 });
      await q1Deleting.promise;
      return completed();
    },
    async cancel(id) {
      if (id === 'q1') {
        q1Deleting.resolve();
        await q2Finished.promise;
        await releaseDelete.promise;
      } else if (id === 'q2') {
        q2Finished.resolve();
        releaseDelete.resolve();
      }
    },
  });
  await assert.rejects(slicedRun(query, { ...window, slices: 3, concurrency: 2 }), /Slice 1 of 3/);
  assert.ok(!requests.includes('POST q3'), `unexpected POST q3 in ${JSON.stringify(requests)}`);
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

test('a pre-aborted caller signal stops slicedRun before any request', async t => {
  const requests = mockQueries(t);
  const caller = new AbortController();
  caller.abort(new Error('caller cancelled'));
  await assert.rejects(slicedRun(query, { ...window, slices: 2, signal: caller.signal }), /caller cancelled/);
  assert.deepEqual(requests, []);
});

test('successful PQ, LOG and sliced results report elapsed time', async t => {
  const modes = new Map();
  mockQueries(t, {
    launch(id, body) {
      modes.set(id, JSON.parse(body).queryType);
      return Response.json({ id });
    },
    poll: (id) => modes.get(id) === 'LOG' ? completedLog() : completed(),
  });
  const [pq, log, sliced] = await Promise.all([
    lrqRun(query, window),
    lrqRun("dataSource.name='Synthetic'", { ...window, queryType: 'LOG' }),
    slicedRun(query, { ...window, slices: 2 }),
  ]);
  for (const result of [pq, log, sliced, ...sliced.sliceSummary]) {
    assert.ok(Number.isInteger(result.elapsedMs) && result.elapsedMs >= 0);
  }
  assert.deepEqual(pq.rows, [{ n: 7 }]);
  assert.equal(log.matches.length, 1);
  assert.equal(sliced.rows.length, 2);
});

test('backend completeness diagnostics survive unsliced and sliced results', async t => {
  let pollCalls = 0;
  mockQueries(t, {
    poll() {
      pollCalls++;
      return Response.json({
        stepsCompleted: 1, stepsTotal: 1,
        data: {
          columns: ['n'], values: [[pollCalls]],
          partialResultsDueToTimeLimit: pollCalls === 2,
          omittedEvents: pollCalls === 2 ? 12 : 0,
          discardedArrayItems: 3,
          warnings: ['partial scan'],
        },
      });
    },
  });
  const sliced = await slicedRun(query, { ...window, slices: 2 });
  assert.equal(sliced.anySlicePartial, true);
  assert.equal(sliced.totalOmittedEvents, 12);
  assert.equal(sliced.totalDiscardedArrayItems, 6);
  assert.deepEqual(sliced.warnings, ['partial scan']);
  assert.equal(sliced.sliceSummary[0].partialResultsDueToTimeLimit, false);
  assert.equal(sliced.sliceSummary[1].partialResultsDueToTimeLimit, true);
  assert.equal(sliced.sliceSummary[1].omittedEvents, 12);
});

test('sliced savelookup is refused even without merge, and subsecond sliceWindow keeps ms', async t => {
  const requests = mockQueries(t);
  await assert.rejects(
    slicedRun("event.type='Process Creation' | savelookup 't'", { ...window, slices: 2 }),
    /savelookup cannot be sliced/,
  );
  assert.deepEqual(requests, []);

  const sub = sliceWindow('2026-11-01T00:00:00.250Z', '2026-11-01T00:00:00.750Z', 2);
  assert.deepEqual(sub, [
    { startTime: '2026-11-01T00:00:00.250Z', endTime: '2026-11-01T00:00:00.500Z' },
    { startTime: '2026-11-01T00:00:00.500Z', endTime: '2026-11-01T00:00:00.750Z' },
  ]);
});

test('POST fast path skips GET on completed PQ response and preserves big integers and forward tag', async t => {
  const cancelHeaders = [];
  const rawBody = '{"id":"q1","stepsCompleted":2,"stepsTotal":2,"data":{"matchCount":9,"columns":[{"name":"id"},{"name":"n"}],"values":[[1798761600000000123,7]]}}';
  const requests = mockQueries(t, {
    launch: () => new Response(rawBody, { status: 200, headers: { 'Content-Type': 'application/json', 'X-Dataset-Query-Forward-Tag': 'tag-1' } }),
    poll: () => assert.fail('unexpected GET on completed POST'),
    cancel: (_id, headers) => cancelHeaders.push(headers),
  });
  const res = await lrqRun(query, window);
  assert.deepEqual(requests, ['POST q1', 'DELETE q1']);
  assert.deepEqual(res.rows, [{ id: '1798761600000000123', n: 7 }]);
  assert.equal(res.matchCount, 9);
  assert.equal(cancelHeaders[0]['X-Dataset-Query-Forward-Tag'], 'tag-1');
  assert.ok(Number.isInteger(res.elapsedMs) && res.elapsedMs < 500);
});

test('POST fast path skips GET on completed LOG response including stepsCompleted > stepsTotal', async t => {
  const match = { timestamp: '1798761600000000000', severity: 3, values: { a: 1 } };
  const requests = mockQueries(t, {
    launch: () => Response.json({ id: 'q1', stepsCompleted: 3, stepsTotal: 2, data: { matches: [match], matchCount: 1 } }),
    poll: () => assert.fail('unexpected GET on completed LOG POST'),
  });
  const res = await lrqRun("dataSource.name='Synthetic'", { ...window, queryType: 'LOG', logLimit: 1 });
  assert.deepEqual(requests, ['POST q1', 'DELETE q1']);
  assert.deepEqual(res.matches, [match]);
  assert.equal(res.truncatedByServerCap, true);
  assert.ok(res.elapsedMs < 500);
});

test('POST fast path falls back to GET on empty, incomplete, or malformed launch payloads', async t => {
  const fallbackPayloads = [
    { id: 'q1', stepsCompleted: 0, stepsTotal: 0, data: { columns: ['n'], values: [[1]] } },
    { id: 'q2', stepsCompleted: 1, stepsTotal: 2, data: { columns: ['n'], values: [[1]] } },
    { id: 'q3', stepsCompleted: 1, stepsTotal: 1, data: { columns: ['n'], values: [] } },
    { id: 'q4', stepsCompleted: 1, stepsTotal: 1, data: { columns: ['n'], values: [[1, 2]] } },
    { id: 'q5', stepsCompleted: 1, stepsTotal: 1, data: { matches: [{ values: { wrong: 'mode' } }] } },
  ];
  let idx = 0;
  const requests = mockQueries(t, {
    launch: () => Response.json(fallbackPayloads[idx++]),
    poll: () => Response.json({ stepsCompleted: 1, stepsTotal: 1, data: { columns: ['n'], values: [[99]] } }),
  });
  const results = await Promise.all(fallbackPayloads.map(() => lrqRun(query, window)));
  for (const r of results) assert.deepEqual(r.rows, [{ n: 99 }]);
  assert.equal(requests.filter(r => r.startsWith('GET ')).length, fallbackPayloads.length);
});

test('POST fast path applies after 404 relaunch and avoids double DELETE if replacement launch fails', async t => {
  const tags = new Map();
  let launches = 0;
  const requests = mockQueries(t, {
    launch(id) {
      launches++;
      if (launches === 1) {
        return new Response(JSON.stringify({ id }), { status: 200, headers: { 'X-Dataset-Query-Forward-Tag': 'tag-q1' } });
      }
      return new Response(JSON.stringify({
        id, stepsCompleted: 1, stepsTotal: 1, data: { columns: ['n'], values: [[42]] },
      }), { status: 200, headers: { 'X-Dataset-Query-Forward-Tag': 'tag-q2' } });
    },
    poll: () => new Response('Requested token=q1 not found', { status: 404 }),
    cancel: (id, headers) => tags.set(id, headers['X-Dataset-Query-Forward-Tag']),
  });
  const res = await lrqRun(query, window);
  assert.deepEqual(requests, ['POST q1', 'GET q1', 'DELETE q1', 'POST q2', 'DELETE q2']);
  assert.equal(res.queryId, 'q2');
  assert.deepEqual(res.rows, [{ n: 42 }]);
  assert.equal(tags.get('q1'), 'tag-q1');
  assert.equal(tags.get('q2'), 'tag-q2');

  let fails = 0;
  const requests2 = mockQueries(t, {
    launch(id) {
      fails++;
      if (fails === 1) return Response.json({ id });
      return new Response('Backend down', { status: 500 });
    },
    poll: () => new Response('Requested token=q1 not found', { status: 404 }),
  });
  await assert.rejects(lrqRun(query, window), /LRQ launch failed \(500\)/);
  assert.deepEqual(requests2.filter(r => r.startsWith('DELETE ')), ['DELETE q1']);
});

test('a sibling aborted while an already-complete POST is pending releases its id with zero GETs', { timeout: 5000 }, async t => {
  const finishLaunch = Promise.withResolvers();
  const cleaned = Promise.withResolvers();
  const requests = mockQueries(t, {
    async launch(id) {
      if (id === 'q2') {
        await finishLaunch.promise;
        return Response.json({ id, stepsCompleted: 1, stepsTotal: 1, data: { columns: ['n'], values: [[7]] } });
      }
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

test('a caller abort between slices rejects with the caller reason, not a gap in the results', async t => {
  const caller = new AbortController();
  const requests = mockQueries(t, { poll: (id) => {
    if (id === 'q1') caller.abort(new Error('caller cancelled'));
    return completed();
  } });
  await assert.rejects(slicedRun(query, { ...window, slices: 2, concurrency: 1, signal: caller.signal }), /caller cancelled/);
  assert.ok(!requests.includes('POST q2'));
});
