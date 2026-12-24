// Offline tests for the audit sink (lib/audit-hec.js) against a stub HEC collector on 127.0.0.1.
process.env.S1_KEYCHAIN = 'off';

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startStub, scaledTimers, waitUntil, fakeStdout, TEST_KEY } from './audit-helpers.mjs';

const { createHecSink, hecEventUrl } = await import('../../http/lib/audit-hec.js');
const { canonical } = await import('../../http/lib/audit-canon.js');
const { createAudit } = await import('../../http/lib/audit.js');
const { loadConfig } = await import('../../http/lib/config.js');

const T0 = 1767000000000;
const rec = (i) => ({ metadata: { sequence: i, uid: `uid-${i}` }, time: T0 + i, unmapped: { chain: { v: 1 } } });
const quiet = () => {};

test('wire: path, key, content type, gzip, envelope, data source, batch by count, one POST in flight, order', async () => {
  const stub = await startStub(() => ({ status: 200, body: { text: 'Success', code: 0 }, delayMs: 20 }));
  try {
    const sink = createHecSink({ url: stub.url, token: TEST_KEY, host: 'replica-1', batchMax: 5, flushMs: 100 }, { stderr: quiet });
    for (let i = 0; i < 12; i++) assert.equal(sink.enqueue(i, canonical(rec(i)), T0 + i), true);
    assert.ok(await waitUntil(() => sink.ackedThrough === 11));
    assert.deepEqual(stub.requests.map(r => r.envelopes.length), [5, 5, 2]);
    assert.equal(stub.maxInflight, 1);
    const r = stub.requests[0];
    assert.equal(r.path, '/services/collector/event');
    assert.deepEqual(r.query, { isParsed: 'true', 'dataSource.name': 'SelfHosted SecOps MCP Audit Logs', 'dataSource.vendor': 'SentinelOne SecOps MCP', 'dataSource.category': 'security' });
    assert.match(r.rawQuery, /dataSource\.name=SelfHosted%20SecOps%20MCP%20Audit%20Logs&/);
    assert.equal(r.headers.authorization, `Bearer ${TEST_KEY}`);
    assert.equal(r.headers['content-type'], 'application/json');
    assert.equal(r.headers['content-encoding'], 'gzip');
    assert.match(r.headers['user-agent'], /^s1-secops-mcp\//);
    assert.equal(r.headers['s1-scope'], undefined);
    assert.match(r.text, /"time":1767000000\.000/);
    assert.deepEqual(Object.keys(r.envelopes[0]).sort(), ['event', 'host', 'source', 'time']);
    assert.equal(r.envelopes[0].host, 'replica-1');
    assert.equal(r.envelopes[0].source, 's1-secops-mcp-audit');
    assert.equal(r.envelopes[0].sourcetype, undefined);
    // Order is kept across batches.
    assert.deepEqual(stub.accepted.map(e => e.event.metadata.sequence), [...Array(12).keys()]);
    assert.equal(hecEventUrl('https://ingest.example.test/', 'A b'), 'https://ingest.example.test/services/collector/event?isParsed=true&dataSource.name=A%20b&dataSource.vendor=SentinelOne%20SecOps%20MCP&dataSource.category=security');
  } finally { await stub.close(); }
});

test('wire: a partial batch is sent after the flush interval', async () => {
  const stub = await startStub();
  try {
    const sink = createHecSink({ url: stub.url, token: TEST_KEY, batchMax: 100, flushMs: 150 }, { stderr: quiet });
    sink.enqueue(0, canonical(rec(0)), T0);
    sink.enqueue(1, canonical(rec(1)), T0 + 1);
    await new Promise(r => setTimeout(r, 60));
    assert.equal(stub.requests.length, 0);
    assert.ok(await waitUntil(() => sink.ackedThrough === 1, 2000));
    assert.equal(stub.requests.length, 1);
    assert.equal(stub.requests[0].envelopes.length, 2);
  } finally { await stub.close(); }
});

test('retry: code 5 and 503 are retried until accepted; duplicates share metadata.uid', async () => {
  const answers = [{ status: 200, body: { text: 'Missing scope', code: 5 } }, { status: 503, body: { code: 9 } }, { status: 200, body: { code: 0 } }];
  const stub = await startStub((n) => answers[Math.min(n, 2)]);
  const timers = scaledTimers(0.01);
  try {
    const sink = createHecSink({ url: stub.url, token: TEST_KEY, batchMax: 3, flushMs: 100 }, { ...timers, random: () => 1, stderr: quiet });
    for (let i = 0; i < 3; i++) sink.enqueue(i, canonical(rec(i)), T0);
    assert.ok(await waitUntil(() => sink.ackedThrough === 2));
    assert.equal(stub.requests.length, 3);
    const uids = stub.requests.map(r => r.envelopes.map(e => e.event.metadata.uid).join(','));
    assert.equal(new Set(uids).size, 1, 'every retry carries the same records');
    assert.ok(timers.delays.includes(1000) && timers.delays.includes(2000), `backoff doubles: ${timers.delays}`);
    assert.equal(sink.healthy, true);
  } finally { await stub.close(); }
});

test('retry: 429 waits for Retry-After, else backs off', async () => {
  const answers = [{ status: 429, headers: { 'retry-after': '2' }, body: {} }, { status: 429, body: {} }, { status: 200, body: { code: 0 } }];
  const stub = await startStub((n) => answers[Math.min(n, 2)]);
  const timers = scaledTimers(0.01);
  try {
    const sink = createHecSink({ url: stub.url, token: TEST_KEY, batchMax: 1, flushMs: 100 }, { ...timers, random: () => 0.5, stderr: quiet });
    sink.enqueue(0, canonical(rec(0)), T0);
    assert.ok(await waitUntil(() => sink.ackedThrough === 0));
    const waits = timers.delays.filter(d => d >= 1000 && d !== 10000);
    assert.deepEqual(waits.slice(0, 2), [2000, 1000]);
  } finally { await stub.close(); }
});

test('retry: Retry-After: 0 waits at least the first backoff step (no tight loop)', async () => {
  const answers = [{ status: 429, headers: { 'retry-after': '0' }, body: {} }, { status: 429, headers: { 'retry-after': '0' }, body: {} }, { status: 200, body: { code: 0 } }];
  const stub = await startStub((n) => answers[Math.min(n, 2)]);
  const timers = scaledTimers(0.01);
  try {
    const sink = createHecSink({ url: stub.url, token: TEST_KEY, batchMax: 1, flushMs: 100 }, { ...timers, random: () => 0.5, stderr: quiet });
    sink.enqueue(0, canonical(rec(0)), T0);
    assert.ok(await waitUntil(() => sink.ackedThrough === 0));
    const backoffs = timers.delays.filter(d => d !== 10000 && d !== 100);
    assert.deepEqual(backoffs.slice(0, 2), [1000, 1000]);
  } finally { await stub.close(); }
});

test('retry: 401 marks the sink unhealthy and retries slowly, never printing the key', async () => {
  const stub = await startStub(() => ({ status: 401, body: { text: 'Unauthorized', code: 4 } }));
  const timers = scaledTimers(0.005);
  const errs = [];
  try {
    const sink = createHecSink({ url: stub.url, token: TEST_KEY, batchMax: 1, flushMs: 100 }, { ...timers, stderr: s => errs.push(s) });
    sink.enqueue(0, canonical(rec(0)), T0);
    assert.ok(await waitUntil(() => sink.healthy === false, 2000));
    await new Promise(r => setTimeout(r, 200));
    assert.equal(stub.requests.length, 1, 'no hot loop');
    assert.ok(timers.delays.includes(60000));
    assert.match(errs.join(''), /audit sink: unhealthy \(401\/4\)/);
    assert.ok(!errs.join('').includes(TEST_KEY));
    assert.equal(await sink.waitFor(0, 1000), false, 'nobody waits on an unhealthy sink');
  } finally { await stub.close(); }
});

test('retry: a hung request is aborted at the timeout, a dropped connection is retried', async () => {
  const answers = [{ hang: true }, { destroy: true }, { status: 200, body: { code: 0 } }];
  const stub = await startStub((n) => answers[Math.min(n, 2)]);
  const timers = scaledTimers(0.01);
  try {
    const t0 = Date.now();
    const sink = createHecSink({ url: stub.url, token: TEST_KEY, batchMax: 1, flushMs: 100 }, { ...timers, requestTimeoutMs: 200, stderr: quiet });
    sink.enqueue(0, canonical(rec(0)), T0);
    assert.ok(await waitUntil(() => sink.ackedThrough === 0, 4000));
    assert.equal(stub.requests.length, 3);
    assert.ok(Date.now() - t0 < 3000);
  } finally { await stub.close(); }
});

test('queue full: records keep their sequence on stdout and a sink_gap names the skipped range', async () => {
  let up = false;
  const stub = await startStub(() => (up ? { status: 200, body: { code: 0 } } : { status: 503, body: { code: 1 } }));
  const timers = scaledTimers(0.01);
  const stdout = fakeStdout();
  try {
    const cfg = loadConfig({ MCP_AUTH: 'none', MCP_PORT: '1', MCP_AUDIT_HEC_URL: stub.url, MCP_AUDIT_HEC_TOKEN: TEST_KEY, MCP_AUDIT_QUEUE_MAX: '100' });
    const audit = createAudit(cfg, { stdout, strict: true, stderr: quiet, sinkDeps: { ...timers } });
    const who = audit.actor({ mode: 'none' });
    for (let i = 0; i < 150; i++) audit.rpc(who, { method: 'ping', id: i, http: 200, batchIndex: 0, batchSize: 1, outcome: 'ok' });
    await new Promise(r => setTimeout(r, 100));
    up = true;
    assert.ok(await waitUntil(() => stub.accepted.length === 101, 8000), `accepted ${stub.accepted.length}`);
    const seqs = stub.accepted.map(e => e.event.metadata.sequence);
    assert.deepEqual(seqs.slice(0, 100), [...Array(100).keys()]);
    const gap = stub.accepted[100].event;
    assert.equal(gap.metadata.event_code, 'sink_gap');
    assert.equal(gap.severity_id, 4);
    assert.equal(gap.unmapped.mcp.gap_from, 100);
    assert.equal(gap.unmapped.mcp.gap_to, 149);
    await waitUntil(() => stdout.lines.length === 151);
    assert.equal(stdout.lines.length, 151, 'stdout has every record and the gap record');
  } finally { await stub.close(); }
});
