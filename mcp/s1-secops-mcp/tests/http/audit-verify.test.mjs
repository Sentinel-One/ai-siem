// Offline tests for the hash chain and the verifier (tools/audit-verify.mjs) across every copy format.
process.env.S1_KEYCHAIN = 'off';

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fakeStdout, TEST_KEY } from './audit-helpers.mjs';

const { loadConfig } = await import('../../http/lib/config.js');
const { createAudit } = await import('../../http/lib/audit.js');
const { canonical, recordHash, argsHmac, deriveArgsKey, argsKeyId } = await import('../../http/lib/audit-canon.js');
const { main, verify, fromSdlRow, parseText, splitConcatenated } = await import('../../http/tools/audit-verify.mjs');

const T = 1767000000000;
const VERIFY = new URL('../../http/tools/audit-verify.mjs', import.meta.url).pathname;

/** 50 records from one instance: start, 48 messages (some writes), stop. */
function makeRun({ gapAt } = {}) {
  const cfg = loadConfig({ MCP_PORT: '1', MCP_AUTH: 'none', MCP_AUDIT_ARGS_KEY: 'k'.repeat(40) });
  const stdout = fakeStdout();
  const audit = createAudit(cfg, { stdout, strict: true, now: () => T, stderr: () => {} });
  audit.start({ read_only: true, tools_listed: 7 });
  const who = audit.actor({ mode: 'entra', subject: 'oid-1', tenant: 'tid-1', client: 'app-1', sid: 'sid-1', uti: 'uti-1', grants: 'mcp.access' });
  for (let i = 1; i <= 48; i++) {
    if (gapAt && i === gapAt.at) audit.sinkGap(gapAt.from, gapAt.to);
    else {
      const write = i % 7 === 0;
      audit.rpc(who, {
        method: 'tools/call', id: i, http: 200, batchIndex: 0, batchSize: 1, outcome: i % 11 === 0 ? 'tool_error' : 'ok',
        tool: write ? 'uam_add_note' : 'powerquery_run', toolKnown: true, access: write ? 'write' : 'conditional', writes: write,
        args: write ? { alertId: String(1000 + i), note: 'n' } : { query: `q ${i}`, hours: 24 }, duration: i,
      });
    }
  }
  audit.stop({ open: 0 });
  return { lines: stdout.lines, records: stdout.records() };
}

function tmp() { return mkdtempSync(join(tmpdir(), 'audit-verify-')); }

function run(argv, env = {}) {
  const out = []; const err = [];
  const code = main(argv, { out: s => out.push(s), err: s => err.push(s), env });
  return { code, out: out.join('\n'), err: err.join('\n') };
}

/** Rewrites an object with its keys in reverse order, all the way down. */
function shuffled(v) {
  if (!v || typeof v !== 'object') return v;
  return Object.fromEntries(Object.keys(v).reverse().map(k => [k, shuffled(v[k])]));
}

/** An SDL export row: dotted keys, some reserved-name renames, numbers as text, SDL's own fields. */
function sdlRow(rec) {
  const row = { timestamp: '2026-12-29T09:20:00Z', serverHost: 'replica-1', 'dataSource.name': 'SelfHosted SecOps MCP Audit Logs', 'dataSource.category': 'security', 'dataSource.vendor': 'SentinelOne SecOps MCP', severity: 3, tag: 'x', message: null };
  const walk = (prefix, v) => {
    for (const [k, x] of Object.entries(v)) {
      const key = prefix ? `${prefix}.${k}` : k;
      if (x && typeof x === 'object') walk(key, x);
      else row[key] = x;
    }
  };
  walk('', rec);
  row.time_ = row.time; delete row.time;
  row['metadata.version_'] = row['metadata.version']; delete row['metadata.version'];
  row['metadata.sequence'] = String(row['metadata.sequence']);
  row.severity_id = String(row.severity_id);
  if ('unmapped.mcp.writes' in row) row['unmapped.mcp.writes'] = String(row['unmapped.mcp.writes']);
  if ('api.request.uid' in row) row['api.request.uid'] = Number(row['api.request.uid']);
  row['unmapped.mcp.unused'] = null;
  return row;
}

test('chain: 50 records verify; an edit, a deletion and a swap are each caught', () => {
  const { lines, records } = makeRun();
  assert.equal(records.length, 50);
  const v = verify(records);
  assert.ok(v.ok);
  assert.deepEqual([v.instances[0].first, v.instances[0].last, v.instances[0].hasStart, v.instances[0].hasStop], [0, 49, true, true]);
  // The stdout line is exactly the canonical JSON that was hashed.
  for (const l of lines) assert.equal(l, `{"mcp_audit":"v1","record":${canonical(JSON.parse(l).record)}}`);

  const edited = structuredClone(records);
  edited[10].unmapped.mcp.outcome = 'ok-edited';
  assert.deepEqual(verify(edited).instances[0].mismatches, [10]);

  const deleted = records.filter(r => r.metadata.sequence !== 20);
  const dv = verify(deleted);
  assert.equal(dv.ok, false);
  assert.deepEqual(dv.instances[0].gaps, [{ from: 20, to: 20, covered: false, explained: false }]);

  const swapped = structuredClone(records);
  [swapped[30].metadata.sequence, swapped[31].metadata.sequence] = [31, 30];
  const sv = verify(swapped).instances[0];
  assert.ok(sv.mismatches.includes(30) && sv.mismatches.includes(31));

  // Rewriting a record and its hash still breaks the link from the next record.
  const forged = structuredClone(records);
  forged[15].unmapped.mcp.tool = 'other';
  forged[15].unmapped.chain.hash = recordHash(forged[15]);
  assert.deepEqual(verify(forged).instances[0].brokenLinks, [16]);
});

test('canonical form: key order and undefined do not change it; a lone surrogate hashes without throwing', () => {
  assert.equal(canonical({ b: 1, a: { d: 2, c: undefined } }), canonical({ a: { d: 2 }, b: 1 }));
  assert.equal(canonical({ a: 12 }), canonical(JSON.parse('{"a":12.0}')));
  assert.equal(canonical({ t: T }), canonical(JSON.parse('{"t":1.767e12}')));
  const cfg = loadConfig({ MCP_PORT: '1', MCP_AUTH: 'none' });
  const stdout = fakeStdout();
  const audit = createAudit(cfg, { stdout, strict: true, stderr: () => {} });
  audit.rpc(audit.actor({ mode: 'none' }), { method: 'tools/call', tool: 'x\uD800y', toolKnown: true, args: {}, outcome: 'ok', http: 200 });
  const r = stdout.records()[0];
  assert.equal(r.unmapped.mcp.tool, 'x\uFFFDy');
  assert.ok(verify([r], { partial: true }).ok, 'a lone record is a time slice');
  assert.equal(verify([r]).ok, false, 'without --partial an instance must begin with start');
  // A float, a null or an array never reaches a record: strict mode (tests) throws, production drops it.
  assert.throws(() => audit.rateLimited(audit.actor({ mode: 'none' }), { count: 1.5 }), /safe integer/);
  assert.throws(() => audit.rateLimited(audit.actor({ mode: 'none' }), { count: null }), /is null/);
  const errs = [];
  const lax = createAudit(cfg, { stdout, stderr: s => errs.push(s) });
  const r2 = lax.rateLimited(lax.actor({ mode: 'none' }), { count: [1, 2] }).record;
  assert.equal(r2.unmapped.mcp.count, undefined);
  assert.match(errs.join(''), /dropped record\.unmapped\.mcp\.count/);
});

test('a gap covered by a sink_gap record is explained', () => {
  const { records } = makeRun({ gapAt: { at: 30, from: 5, to: 7 } });
  const siem = records.filter(r => ![5, 6, 7].includes(r.metadata.sequence));
  const v = verify(siem);
  assert.ok(v.ok, JSON.stringify(v.instances[0].gaps));
  assert.deepEqual(v.instances[0].gaps, [{ from: 5, to: 7, covered: true, explained: true }]);
  const unexplained = records.filter(r => ![8].includes(r.metadata.sequence));
  assert.equal(verify(unexplained).ok, false);
  // Only the AI SIEM copy may lack records: in a stdout, cloud log or write-once copy (records in
  // the mcp_audit wrapper) the same gap is a deletion, sink_gap or not.
  assert.equal(verify(siem, { copy: 'platform' }).ok, false);
  assert.deepEqual(verify(siem, { copy: 'platform' }).instances[0].gaps, [{ from: 5, to: 7, covered: true, explained: false }]);
  const dir = tmp();
  try {
    const { lines } = makeRun({ gapAt: { at: 30, from: 5, to: 7 } });
    writeFileSync(join(dir, 'stdout.jsonl'), lines.filter((_, i) => ![5, 6, 7].includes(i)).join('\n'));
    const r = run([join(dir, 'stdout.jsonl')]);
    assert.equal(r.code, 1, 'a wrapped copy is a complete copy');
    assert.match(r.out, /5-7 \(NOT explained: a sink_gap covers it, but this copy should hold every record\)/);
    assert.equal(run(['--copy', 'siem', join(dir, 'stdout.jsonl')]).code, 0, '--copy siem overrides');
    assert.equal(run(['--copy', 'nope', join(dir, 'stdout.jsonl')]).code, 2);
    // The SDL copy of the same records: gaps covered by sink_gap are explained.
    writeFileSync(join(dir, 'sdl.json'), JSON.stringify(siem.map(sdlRow)));
    assert.equal(run([join(dir, 'sdl.json')]).code, 0);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a copy whose first records were removed fails unless --partial says it is a time slice', () => {
  const { lines, records } = makeRun();
  const v = verify(records.slice(5));
  assert.deepEqual([v.ok, v.instances[0].hasStart], [false, false]);
  assert.equal(verify(records.slice(5), { partial: true }).ok, true);
  // Tail records moved to a new instance id, with every hash recomputed: no start record, so it fails.
  const moved = structuredClone(records.slice(30));
  let prev = '0'.repeat(64);
  moved.forEach((r, i) => {
    r.unmapped.chain.instance = '00000000-0000-4000-8000-000000000000';
    r.metadata.sequence = i;
    r.unmapped.chain.prev = prev;
    r.unmapped.chain.hash = recordHash(r);
    prev = r.unmapped.chain.hash;
  });
  assert.equal(verify(moved).ok, false);
  const dir = tmp();
  try {
    writeFileSync(join(dir, 'head.jsonl'), lines.slice(5).join('\n'));
    const r = run([join(dir, 'head.jsonl')]);
    assert.equal(r.code, 1);
    assert.match(r.out, /starts with start record: NO/);
    const p = run(['--partial', join(dir, 'head.jsonl')]);
    assert.equal(p.code, 0, p.out);
    assert.match(p.out, /--partial: records before the first one held are not checked/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('records written back to back with no newline (a delivery stream with no delimiter) are read', () => {
  const { lines } = makeRun();
  assert.deepEqual(splitConcatenated('{"a":"}{"}{"b":[1,{"c":2}]}'), ['{"a":"}{"}', '{"b":[1,{"c":2}]}']);
  assert.equal(splitConcatenated('{"a":1} x'), null);
  assert.equal(parseText(lines.join('')).length, 50);
  const dir = tmp();
  try {
    writeFileSync(join(dir, 'firehose.gz'), gzipSync(lines.join('')));
    const r = run(['--json', join(dir, 'firehose.gz')]);
    assert.equal(r.code, 0, r.err);
    assert.equal(JSON.parse(r.out).instances[0].records, 50);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('copies: stdout, reprinted numbers and keys, Azure envelope, GCP export, SDL rows and tables all verify', () => {
  const { lines, records } = makeRun();
  const dir = tmp();
  try {
    // stdout / Firehose lines, gzipped, in a nested directory, with one duplicate.
    mkdirSync(join(dir, 'lines', 'a'), { recursive: true });
    writeFileSync(join(dir, 'lines', 'a', 'part.gz'), gzipSync(`${lines.join('\n')}\n${lines[3]}\n`));
    // Keys reordered, 1 printed as 1.0, time as 1.767e12, bare records.
    const reprinted = records.map(r => JSON.stringify(shuffled(r)).replace(/"severity_id":(\d)/, '"severity_id":$1.0').replace(`"time":${T}`, '"time":1.767e12'));
    writeFileSync(join(dir, 'reprinted.jsonl'), reprinted.join('\n'));
    // Azure Monitor resource logs: the console line inside properties.Log.
    writeFileSync(join(dir, 'azure.json'), lines.map(l => JSON.stringify({
      time: '2026-12-29T09:20:00.0000000Z', resourceId: '/SUBSCRIPTIONS/<id>/RESOURCEGROUPS/<rg>', category: 'ContainerAppConsoleLogs',
      properties: { ContainerAppName: 'app', RevisionName: 'app--1', Stream: 'stdout', Log: l },
    })).join('\n'));
    // GCP Cloud Logging export: LogEntry objects in a JSON array, numbers as doubles.
    writeFileSync(join(dir, 'gcp.json'), JSON.stringify(lines.map((l, i) => ({
      insertId: `i${i}`, logName: 'projects/<project>/logs/run.googleapis.com%2Fstdout', resource: { type: 'cloud_run_revision', labels: { service_name: 'svc' } },
      jsonPayload: shuffled(JSON.parse(l)), timestamp: '2026-12-29T09:20:00Z',
    }))).replace(/"sequence":(\d+)/g, '"sequence":$1.0'));
    // SDL export rows (array) and a PowerQuery result table, plus a metering row with no record.
    const rows = records.map(sdlRow);
    writeFileSync(join(dir, 'sdl.json'), JSON.stringify([...rows, { 'dataSource.name': 'SelfHosted SecOps MCP Audit Logs', tag: 'logVolume', 'sca:bytesToCharge': 10 }]));
    const cols = [...new Set(rows.flatMap(r => Object.keys(r)))];
    writeFileSync(join(dir, 'table.json'), JSON.stringify({ data: { columns: cols.map(name => ({ name })), values: rows.map(r => cols.map(c => (c in r ? r[c] : null))) } }));

    for (const [file, format] of [['lines', 'lines'], ['reprinted.jsonl', 'lines'], ['azure.json', 'azure'], ['gcp.json', 'gcp'], ['sdl.json', 'sdl'], ['table.json', 'sdl']]) {
      for (const f of ['auto', format]) {
        const r = run(['--format', f, '--json', join(dir, file)]);
        assert.equal(r.code, 0, `${file} as ${f}: ${r.out}${r.err}`);
        const j = JSON.parse(r.out);
        assert.equal(j.instances.length, 1);
        assert.equal(j.instances[0].records, 50, `${file} as ${f}`);
      }
    }
    assert.equal(JSON.parse(run(['--json', join(dir, 'lines')]).out).duplicates, 1);
    // An SDL row rebuilds the exact record.
    assert.equal(canonical(fromSdlRow(sdlRow(records[7]))), canonical(records[7]));
    // Everything at once: duplicates across copies are dropped by metadata.uid.
    const all = run(['--json', dir]);
    assert.equal(all.code, 0, all.err);
    assert.equal(JSON.parse(all.out).instances[0].records, 50);

    // A tampered SDL copy fails at that sequence; the text report names it.
    const bad = rows.map(r => ({ ...r }));
    bad[12]['unmapped.mcp.outcome'] = 'ok-edited';
    writeFileSync(join(dir, 'bad.json'), JSON.stringify(bad));
    const b = run([join(dir, 'bad.json')]);
    assert.equal(b.code, 1);
    assert.match(b.out, /hash mismatches at sequence: 12/);
    assert.match(b.out, /RESULT: FAILED/);
    assert.ok(!b.out.includes('oid-1'), 'the report holds no record content');

    // --compare: identical copies pass; an edited copy is named.
    assert.equal(run(['--compare', join(dir, 'azure.json'), join(dir, 'sdl.json')]).code, 0);
    const c = run(['--compare', '--json', join(dir, 'gcp.json'), join(dir, 'bad.json')]);
    assert.equal(c.code, 1);
    assert.deepEqual(JSON.parse(c.out).differ.map(x => x.sequence), [12]);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('hash-args reproduces the recorded fingerprint without printing the key', () => {
  const dir = tmp();
  try {
    const args = { query: 'q 3', hours: 24 };
    writeFileSync(join(dir, 'args.json'), JSON.stringify(args));
    const a = run(['hash-args', '--key-env', 'K', join(dir, 'args.json')], { K: 'k'.repeat(40) });
    assert.equal(a.code, 0, a.err);
    const ka = Buffer.from('k'.repeat(40));
    assert.deepEqual(JSON.parse(a.out), { hmac: argsHmac(ka, args), key_id: argsKeyId(ka) });
    const { records } = makeRun();
    assert.equal(records.find(r => r.api.request?.uid === '3').unmapped.mcp.args.hmac, JSON.parse(a.out).hmac);
    const h = run(['hash-args', '--hec-key-env', 'H', join(dir, 'args.json')], { H: TEST_KEY });
    assert.equal(JSON.parse(h.out).hmac, argsHmac(deriveArgsKey(TEST_KEY), args));
    assert.ok(!h.out.includes(TEST_KEY) && !a.out.includes('k'.repeat(40)));
    // A key that ends in a newline (secret and env files) is trimmed exactly as the server trims it.
    const nl = run(['hash-args', '--hec-key-env', 'H', join(dir, 'args.json')], { H: `${TEST_KEY}\n` });
    const served = loadConfig({ MCP_PORT: '1', MCP_AUTH: 'none', MCP_AUDIT_HEC_URL: 'https://ingest.example.test', MCP_AUDIT_HEC_TOKEN: `${TEST_KEY}\n` });
    assert.equal(JSON.parse(nl.out).hmac, argsHmac(served.audit.argsKey, args));
    const nlk = run(['hash-args', '--key-env', 'K', join(dir, 'args.json')], { K: `${'k'.repeat(40)}\n` });
    const servedK = loadConfig({ MCP_PORT: '1', MCP_AUTH: 'none', MCP_AUDIT_ARGS_KEY: `${'k'.repeat(40)}\n` });
    assert.equal(JSON.parse(nlk.out).hmac, argsHmac(servedK.audit.argsKey, args));
    assert.equal(JSON.parse(nlk.out).hmac, JSON.parse(a.out).hmac);
    assert.equal(run(['hash-args', '--key-env', 'MISSING', join(dir, 'args.json')], {}).code, 2);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('CLI: exit 2 for input errors, 1 for a broken chain, 0 when it holds', () => {
  const dir = tmp();
  try {
    const { lines } = makeRun();
    writeFileSync(join(dir, 'ok.jsonl'), lines.join('\n'));
    writeFileSync(join(dir, 'gap.jsonl'), lines.filter((_, i) => i !== 9).join('\n'));
    writeFileSync(join(dir, 'empty.jsonl'), '{"hello":"world"}\n');
    const cli = (...a) => spawnSync(process.execPath, [VERIFY, ...a], { encoding: 'utf8' });
    assert.equal(cli(join(dir, 'ok.jsonl')).status, 0);
    assert.equal(cli(join(dir, 'gap.jsonl')).status, 1);
    assert.match(cli(join(dir, 'gap.jsonl')).stdout, /9-9 \(NOT explained\)/);
    assert.equal(cli(join(dir, 'empty.jsonl')).status, 2);
    assert.equal(cli(join(dir, 'missing.jsonl')).status, 2);
    assert.equal(cli('--format', 'xml', join(dir, 'ok.jsonl')).status, 2);
    const piped = spawnSync(process.execPath, [VERIFY, '-'], { input: lines.join('\n'), encoding: 'utf8' });
    assert.equal(piped.status, 0, piped.stderr);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
