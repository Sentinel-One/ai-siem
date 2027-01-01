/**
 * Audit sink: sends audit records to the SentinelOne AI SIEM (Singularity Data Lake) through the
 * HTTP Event Collector /event endpoint, authenticated with an SDL Log Write Key.
 *
 *   POST <url>/services/collector/event?isParsed=true&dataSource.name=...&dataSource.vendor=SentinelOne%20SecOps%20MCP&dataSource.category=security
 *   Authorization: Bearer <key>, Content-Type: application/json, Content-Encoding: gzip
 *   body: one {"event","host","source","time"} envelope per line; the hashed record is sent unchanged.
 *   The Data Lake sets its own `severity` on OCSF events (any event with class_uid), whatever the
 *   sender supplies, so the envelope carries none: severity_id in the record is the one to query.
 *
 * Delivery rules:
 * - One POST in flight, so batches arrive in sequence order. A record leaves the queue only when
 *   the collector answers 2xx with body code 0 (a rejected batch can still answer 200).
 * - Network errors, timeouts, 408, 5xx and code != 0 are retried with backoff (1 s doubling to
 *   30 s, full jitter). A lost audit record is worse than a duplicate: duplicates share
 *   metadata.uid and the verifier drops them. 429 waits for Retry-After (at least 1 s, at most 30 s).
 *   3xx and other 4xx (wrong key, wrong URL) mark the sink unhealthy and retry every 60 s.
 * - The queue is bounded by record count and bytes. When it is full the sink stops queueing,
 *   remembers the range of sequences it skipped, and reports that range through onGap() once the
 *   queue has drained, so a sink_gap record explains the gap.
 * - stderr gets status lines only (HTTP status and body code), never the key, headers or bodies.
 */

import { gzip as gzipCb } from 'node:zlib';
import { promisify } from 'node:util';
import { withUserAgent } from '../../lib/http.js';

const gzipAsync = promisify(gzipCb);

export const HEC_SOURCE = 's1-secops-mcp-audit';
export const HEC_VENDOR = 'SentinelOne SecOps MCP';
const CONFIG_FAULTS = new Set([400, 401, 403, 404]);

export function hecEventUrl(base, dataSourceName) {
  const q = [
    'isParsed=true',
    `dataSource.name=${encodeURIComponent(dataSourceName)}`,
    // Not the bare 'SentinelOne', which the Data Lake keeps for its own sources and rewrites.
    `dataSource.vendor=${encodeURIComponent(HEC_VENDOR)}`,
    'dataSource.category=security',
  ].join('&');
  return `${String(base).replace(/\/+$/, '')}/services/collector/event?${q}`;
}

/** One HEC envelope line. `canonicalRecord` is the record's canonical JSON, sent unchanged. */
export function envelope(canonicalRecord, timeMs, host) {
  return `{"event":${canonicalRecord},"host":${JSON.stringify(host)},"source":"${HEC_SOURCE}","time":${(timeMs / 1000).toFixed(3)}}`;
}

function retryAfterMs(value, nowMs) {
  if (!value) return null;
  const s = String(value).trim();
  if (/^\d+$/.test(s)) return Number(s) * 1000;
  const t = Date.parse(s);
  return Number.isFinite(t) ? Math.max(0, t - nowMs) : null;
}

export function createHecSink(opts, deps = {}) {
  const {
    url, token, dataSourceName = 'SelfHosted SecOps MCP Audit Logs', host = 'unknown',
    batchMax = 100, batchBytesMax = 512 * 1024, flushMs = 2000,
    queueMax = 10000, queueBytesMax = 16 * 1024 * 1024,
  } = opts;
  const {
    fetchImpl = globalThis.fetch,
    setTimeout: setT = globalThis.setTimeout,
    clearTimeout: clearT = globalThis.clearTimeout,
    now = () => Date.now(),
    random = Math.random,
    stderr = (s) => process.stderr.write(s),
    gzip = gzipAsync,
    onGap = () => {},
    requestTimeoutMs = 10000,
    backoffBaseMs = 1000,
    backoffMaxMs = 30000,
    retryAfterMaxMs = 30000,
    slowRetryMs = 60000,
    unhealthyAfter = 3,
  } = deps;
  if (!url || !token) throw new Error('audit sink needs a URL and a key');
  const endpoint = hecEventUrl(url, dataSourceName);
  const headers = withUserAgent({
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
    'Content-Encoding': 'gzip',
  });

  const queue = [];            // { seq, line, bytes, at } in sequence order; the head is in flight
  let queuedBytes = 0;
  let gap = null;              // { from, to } while records are being skipped
  let ackedThrough = -1;
  let waiters = [];            // { seq, resolve, timer }
  let healthy = null;          // null until the first answer
  let failures = 0;
  let attempt = 0;
  let lastStatus = '';
  let lastUnhealthyLine = 0;
  let running = false;
  let urgent = false;
  let closing = false;
  let deadline = 0;
  let sleeping = null;         // { kind: 'batch' | 'backoff', wake }
  let inflight = null;         // AbortController of the POST in flight
  const stats = { posts: 0, delivered: 0 };

  const line = (s) => { try { stderr(`[s1-secops-mcp-http] audit sink: ${s}\n`); } catch { /* never throw from logging */ } };

  function setHealth(ok, status) {
    const changed = healthy !== ok;
    healthy = ok;
    lastStatus = status;
    if (ok && changed) line('healthy');
    if (!ok) {
      if (changed || now() - lastUnhealthyLine >= 60000) { line(`unhealthy (${status})`); lastUnhealthyLine = now(); }
      // Nobody waits on an unhealthy sink: fail-closed callers get their answer now.
      const w = waiters; waiters = [];
      for (const x of w) { clearT(x.timer); x.resolve(false); }
    }
  }

  function sleep(ms, kind) {
    return new Promise((resolve) => {
      const done = () => { if (sleeping?.wake === done) sleeping = null; clearT(t); resolve(); };
      const t = setT(done, Math.max(0, ms));
      t?.unref?.();
      sleeping = { kind, wake: done };
    });
  }
  function wake(kind) { if (sleeping && (!kind || sleeping.kind === kind)) sleeping.wake(); }

  /** Milliseconds until the queue head should be sent (0 = now). */
  function readyIn() {
    if (!queue.length) return Infinity;
    if (closing || urgent || queue.length >= batchMax) return 0;
    let bytes = 0;
    for (let i = 0; i < queue.length && i < batchMax; i++) { bytes += queue[i].bytes; if (bytes >= batchBytesMax) return 0; }
    return Math.max(0, queue[0].at + flushMs - now());
  }

  function takeBatch() {
    let n = 0; let bytes = 0;
    while (n < queue.length && n < batchMax) {
      if (n > 0 && bytes + queue[n].bytes + 1 > batchBytesMax) break;
      bytes += queue[n].bytes + 1;
      n++;
    }
    return n;
  }

  async function post(n) {
    let body;
    try { body = await gzip(Buffer.from(queue.slice(0, n).map(x => x.line).join('\n'), 'utf8')); } catch { return { status: 'gzip', ok: false }; }
    const ctl = new AbortController();
    inflight = ctl;
    const budget = closing ? Math.max(1, Math.min(requestTimeoutMs, deadline - now())) : requestTimeoutMs;
    const signal = AbortSignal.any([ctl.signal, AbortSignal.timeout(budget)]);
    stats.posts++;
    try {
      // redirect: manual, so the key is never re-sent to another host; a 3xx counts as a configuration fault.
      const r = await fetchImpl(endpoint, { method: 'POST', headers, body, signal, redirect: 'manual' });
      let code;
      try { code = JSON.parse(await r.text())?.code; } catch { code = undefined; }
      return { status: r.status, ok: r.status >= 200 && r.status < 300, code, retryAfter: r.headers?.get?.('retry-after') };
    } catch (e) {
      return { status: e?.name === 'TimeoutError' || e?.name === 'AbortError' ? 'timeout' : 'network', ok: false };
    } finally { inflight = null; }
  }

  function ack(n) {
    let last = -1;
    for (const x of queue.splice(0, n)) { queuedBytes -= x.bytes; last = x.seq; }
    if (last > ackedThrough) ackedThrough = last;
    stats.delivered += n;
    const keep = [];
    for (const w of waiters) {
      if (w.seq <= ackedThrough) { clearT(w.timer); w.resolve(true); } else keep.push(w);
    }
    waiters = keep;
    if (!queue.length) urgent = false;
    if (!queue.length && gap) {
      const g = gap; gap = null;
      try { onGap(g.from, g.to); } catch { /* the gap stays visible as a sequence gap */ }
    }
  }

  async function pump() {
    if (running) return;
    running = true;
    try {
      while (queue.length) {
        if (closing && now() >= deadline) break;
        const wait = readyIn();
        if (wait > 0) { await sleep(wait, 'batch'); continue; }
        const n = takeBatch();
        const r = await post(n);
        if (r.ok && r.code === 0) {
          failures = 0; attempt = 0;
          setHealth(true, String(r.status));
          ack(n);
          continue;
        }
        failures++;
        const status = `${r.status}/${r.code === undefined ? '-' : String(r.code).slice(0, 8)}`;
        let delay;
        if (typeof r.status === 'number' && r.status !== 429 && r.status !== 408 && r.status >= 300 && r.status < 500) {
          setHealth(false, status);
          delay = slowRetryMs;
        } else {
          if (failures >= unhealthyAfter) setHealth(false, status);
          const ra = r.status === 429 ? retryAfterMs(r.retryAfter, now()) : null;
          // Never sooner than the first backoff step, so Retry-After: 0 cannot cause a tight loop.
          if (ra !== null) delay = Math.max(backoffBaseMs, Math.min(ra, retryAfterMaxMs));
          else {
            const cap = Math.min(backoffMaxMs, backoffBaseMs * 2 ** Math.min(attempt, 16));
            delay = Math.max(Math.min(100, cap), Math.floor(random() * cap));
          }
          attempt++;
        }
        if (closing) delay = Math.min(250, Math.max(0, deadline - now()));
        await sleep(delay, 'backoff');
      }
    } finally {
      running = false;
    }
    if (queue.length && !(closing && now() >= deadline)) run();
  }

  // pump() is never awaited by callers; nothing it does may become an unhandled rejection.
  function run() { pump().catch((e) => { running = false; line(`internal error (${String(e?.message || e).slice(0, 80)})`); }); }

  return {
    /** Queue one record. Returns false when it was skipped (queue full, or a gap is open). */
    enqueue(seq, canonicalRecord, timeMs) {
      const l = envelope(canonicalRecord, timeMs, host);
      const bytes = Buffer.byteLength(l, 'utf8');
      if (gap) { gap.to = seq; return false; }
      if (queue.length >= queueMax || queuedBytes + bytes > queueBytesMax) { gap = { from: seq, to: seq }; return false; }
      queue.push({ seq, line: l, bytes, at: now() });
      queuedBytes += bytes;
      if (readyIn() === 0) wake('batch');
      run();
      return true;
    },

    /** Resolves true once `seq` is acknowledged, false on timeout, if it was skipped, or if the sink is unhealthy. */
    waitFor(seq, timeoutMs) {
      if (seq <= ackedThrough) return Promise.resolve(true);
      if (healthy === false) return Promise.resolve(false);
      let lo = 0; let hi = queue.length - 1; let found = false;
      while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (queue[mid].seq === seq) { found = true; break; }
        if (queue[mid].seq < seq) lo = mid + 1; else hi = mid - 1;
      }
      if (!found) return Promise.resolve(false);
      urgent = true;
      wake('batch');
      return new Promise((resolve) => {
        const w = { seq, resolve };
        w.timer = setT(() => { waiters = waiters.filter(x => x !== w); resolve(false); }, timeoutMs);
        w.timer?.unref?.();
        waiters.push(w);
      });
    },

    /**
     * At shutdown: ends an open gap now, before the queue has drained, and returns its range, so
     * the caller can name it before stop. Returns null when no gap is open, or when the queue has
     * no room for the record naming it (the gap then stays open and is named once the queue drains).
     */
    takeGap() {
      if (!gap) return null;
      if (queue.length >= queueMax || queuedBytes + 16384 > queueBytesMax) return null;
      const g = gap; gap = null;
      return { ...g };
    },

    /** Sends what is queued on a fast retry schedule. Resolves within budgetMs. */
    async flush(budgetMs) {
      closing = true;
      deadline = now() + budgetMs;
      wake();
      run();
      while (queue.length && now() < deadline) {
        await new Promise(r => { const t = setT(r, Math.min(25, Math.max(1, deadline - now()))); t?.unref?.(); });
      }
      if (queue.length) { inflight?.abort(); wake(); }
      return { remaining: queue.length, gap: gap ? { ...gap } : null };
    },

    get healthy() { return healthy; },
    get lastStatus() { return lastStatus; },
    get queued() { return queue.length; },
    get ackedThrough() { return ackedThrough; },
    get gapOpen() { return Boolean(gap); },
    stats,
  };
}
