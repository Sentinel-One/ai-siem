#!/usr/bin/env node
/**
 * Verifies the hash chain of MCP audit records from any copy of the audit trail.
 *
 *   node s1-secops-mcp/http/tools/audit-verify.mjs [--format auto|lines|azure|gcp|sdl] [--copy auto|siem|platform] [--partial] [--json] <file|dir|->...
 *   node s1-secops-mcp/http/tools/audit-verify.mjs --compare <copyA> <copyB> [--format ...] [--json]
 *   node s1-secops-mcp/http/tools/audit-verify.mjs hash-args --key-env NAME | --hec-key-env NAME <args.json>
 *
 * Input copies (directories are read recursively, .gz files are gunzipped):
 *   lines  stdout lines and AWS Firehose objects: {"mcp_audit":"v1","record":{...}} or a bare record,
 *          one per line or written back to back
 *   azure  Azure Monitor resource-log JSON lines: the console line sits in a string property
 *   gcp    Cloud Logging export (LogEntry per line, or a JSON array): jsonPayload.record
 *   sdl    AI SIEM (Singularity Data Lake) export rows with flattened, dotted field names
 *   auto   (default) looks for the wrapper anywhere in each object, else reads it as an SDL row
 *
 * Checks, per process instance (unmapped.chain.instance), after dropping duplicates by
 * metadata.uid: sequence numbers are consecutive, each record's prev is the previous record's
 * hash, and each record's hash matches the SHA-256 of its canonical JSON. A gap is "explained"
 * only in the AI SIEM copy (--copy siem), when a sink_gap record of the same instance covers it;
 * the stdout, cloud log and write-once copies get every record, so a gap there always fails. Each
 * instance must begin with its start record at sequence 0 unless --partial says the copy is a
 * time slice.
 *
 * Exit codes: 0 every check passed; 1 a hash mismatch, a broken link, an unexplained gap, a missing
 * start record (without --partial) or (with --compare) records that differ between the copies;
 * 2 input error.
 *
 * Output names instances, sequence numbers and counts only, never record content.
 */

import { readFileSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { argsHmac, argsKeyFromSecret, argsKeyId, canonical, deriveArgsKey, recordHash, secretText, ZERO_HASH } from '../lib/audit-canon.js';

const ROOTS = new Set([
  'activity_id', 'activity_name', 'actor', 'api', 'category_uid', 'class_uid', 'cloud', 'dst_endpoint', 'duration',
  'http_request', 'http_response', 'metadata', 'severity_id', 'src_endpoint', 'status_code', 'status_detail',
  'status_id', 'time', 'type_uid', 'unmapped',
]);
const INT_FIELDS = new Set([
  'activity_id', 'category_uid', 'class_uid', 'type_uid', 'severity_id', 'status_id', 'time', 'duration',
  'metadata.sequence', 'actor.user.type_id', 'api.response.code', 'http_response.code',
  'unmapped.mcp.batch_size', 'unmapped.mcp.batch_index', 'unmapped.mcp.args.bytes', 'unmapped.mcp.count',
  'unmapped.mcp.gap_from', 'unmapped.mcp.gap_to', 'unmapped.mcp.stdout_dropped', 'unmapped.mcp.late_records', 'unmapped.chain.v',
  'unmapped.mcp.config.tools_listed',
]);
const BOOL_FIELDS = new Set([
  'unmapped.mcp.writes', 'unmapped.mcp.args.truncated', 'unmapped.mcp.config.read_only', 'unmapped.mcp.config.hec_key_shared',
]);

export class InputError extends Error {}

// --- Reading copies ---

function listFiles(p) {
  const st = statSync(p);
  if (!st.isDirectory()) return [p];
  const out = [];
  for (const d of readdirSync(p, { withFileTypes: true }).sort((x, y) => (x.name < y.name ? -1 : 1))) {
    if (d.name.startsWith('.')) continue;
    const q = join(p, d.name);
    if (d.isDirectory()) out.push(...listFiles(q));
    else if (d.isFile()) out.push(q);
  }
  return out;
}

function readText(p) {
  if (p === '-') return readFileSync(0).toString('utf8');
  let buf = readFileSync(p);
  if (p.endsWith('.gz') || (buf[0] === 0x1f && buf[1] === 0x8b)) buf = gunzipSync(buf);
  return buf.toString('utf8');
}

/**
 * Splits text made of JSON objects written back to back with no separator ({...}{...}, as a log
 * delivery stream can write them) into one string per object. Returns null unless the whole text
 * is such a run of objects.
 */
export function splitConcatenated(s) {
  const out = [];
  let depth = 0; let inString = false; let escaped = false; let begin = -1;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (c === '\\') escaped = true;
      else if (c === '"') inString = false;
      continue;
    }
    if (c === '"') { if (depth === 0) return null; inString = true; continue; }
    if (c === '{' || c === '[') { if (depth === 0) { if (c === '[') return null; begin = i; } depth++; continue; }
    if (c === '}' || c === ']') {
      depth--;
      if (depth < 0) return null;
      if (depth === 0) out.push(s.slice(begin, i + 1));
      continue;
    }
    if (depth === 0 && !/\s/.test(c)) return null;
  }
  return depth === 0 && out.length ? out : null;
}

/** Turns file text into JSON values: a whole-file JSON value, one value per line, or objects written back to back. */
export function parseText(text) {
  const t = text.replace(/^\uFEFF/, '').trim();
  if (!t) return [];
  if (t.startsWith('[') || t.startsWith('{')) {
    try {
      const v = JSON.parse(t);
      return Array.isArray(v) ? v : [v];
    } catch { /* JSON lines */ }
  }
  const out = [];
  for (const raw of t.split(/\r?\n/)) {
    const l = raw.trim();
    if (!l) continue;
    try { out.push(JSON.parse(l)); } catch {
      const i = l.indexOf('{');
      if (i > 0) { try { out.push(JSON.parse(l.slice(i))); continue; } catch { /* fall through */ } }
      const parts = i >= 0 ? splitConcatenated(l.slice(i)) : null;
      if (parts) {
        for (const p of parts) { try { out.push(JSON.parse(p)); } catch { out.push({ __unparsed: true }); } }
        continue;
      }
      out.push({ __unparsed: true });
    }
  }
  return out;
}

/** Expands {columns:[{name}], values:[[...]]} tables (PowerQuery API results) into row objects. */
function expandTables(values) {
  const out = [];
  for (const v of values) {
    const t = v?.data && Array.isArray(v.data.columns) ? v.data : v;
    if (t && Array.isArray(t.columns) && Array.isArray(t.values)) {
      const names = t.columns.map(c => (typeof c === 'string' ? c : c?.name));
      for (const row of t.values) out.push(Object.fromEntries(names.map((n, i) => [n, row[i]])));
    } else out.push(v);
  }
  return out;
}

// Records read from an {"mcp_audit":"v1","record":...} wrapper. Only the server's standard output
// and the cloud log copies made from it carry the wrapper, and those copies get every record, so
// a gap in them is never excused by a sink_gap record (which is about the AI SIEM copy).
const WRAPPED = new WeakSet();

function isWrapper(o) {
  const yes = o && typeof o === 'object' && o.mcp_audit === 'v1' && o.record && typeof o.record === 'object';
  if (yes) WRAPPED.add(o.record);
  return yes;
}
function isRecord(o) {
  return o && typeof o === 'object' && o.unmapped && typeof o.unmapped === 'object' && o.unmapped.chain && typeof o.unmapped.chain === 'object';
}

function fromString(s) {
  const i = s.indexOf('{"mcp_audit"');
  if (i < 0) return null;
  const tail = s.slice(i).trim();
  try { const o = JSON.parse(tail); return isWrapper(o) ? o.record : null; } catch { /* try line by line */ }
  for (const l of tail.split(/\r?\n/)) {
    try { const o = JSON.parse(l.trim()); if (isWrapper(o)) return o.record; } catch { /* next */ }
  }
  return null;
}

/** Deep search for an mcp_audit wrapper (or a string holding one). */
function findWrapped(o, depth = 0) {
  if (depth > 8 || o === null || o === undefined) return null;
  if (typeof o === 'string') return o.includes('"mcp_audit"') ? fromString(o) : null;
  if (typeof o !== 'object') return null;
  if (isWrapper(o)) return o.record;
  for (const v of Array.isArray(o) ? o : Object.values(o)) {
    const r = findWrapped(v, depth + 1);
    if (r) return r;
  }
  return null;
}

function setPath(obj, parts, value) {
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    if (!cur[parts[i]] || typeof cur[parts[i]] !== 'object') cur[parts[i]] = {};
    cur = cur[parts[i]];
  }
  cur[parts[parts.length - 1]] = value;
}

function coerce(path, v) {
  if (INT_FIELDS.has(path)) {
    if (typeof v === 'string' && /^-?\d+(\.0+)?$/.test(v.trim())) return Number(v);
    if (typeof v === 'number' && Number.isInteger(v)) return v;
    return v;
  }
  if (BOOL_FIELDS.has(path)) {
    if (v === 'true') return true;
    if (v === 'false') return false;
    return v;
  }
  if (path.startsWith('unmapped.mcp.config.') && (v === 'true' || v === 'false' || typeof v === 'boolean' || typeof v === 'number')) return v;
  // Everything else in a record is a string. A copy that typed a numeric-looking value as a number
  // gets it back as text.
  if (typeof v === 'number' && Number.isSafeInteger(v)) return String(v);
  if (typeof v === 'boolean') return String(v);
  return v;
}

/**
 * Rebuilds a record from an SDL export row: dotted keys under the record's top-level names are
 * unflattened, SDL's reserved-name renames (<name>_) are reversed, declared integer and boolean
 * fields are coerced from text, nulls and SDL's own fields are dropped.
 */
export function fromSdlRow(row) {
  if (!row || typeof row !== 'object') return null;
  const flat = [];
  const walk = (prefix, v) => {
    if (v && typeof v === 'object' && !Array.isArray(v)) { for (const [k, x] of Object.entries(v)) walk(prefix ? `${prefix}.${k}` : k, x); return; }
    flat.push([prefix, v]);
  };
  walk('', row);
  const rec = {};
  let n = 0;
  for (const [key, v] of flat) {
    if (v === null || v === undefined || Array.isArray(v)) continue;
    const parts = key.split('.').map(p => (p.length > 1 && p.endsWith('_') ? p.slice(0, -1) : p));
    if (!ROOTS.has(parts[0])) continue;
    setPath(rec, parts, coerce(parts.join('.'), v));
    n++;
  }
  return n && isRecord(rec) ? rec : null;
}

/** Extracts audit records from parsed JSON values for one --format. */
export function extractRecords(values, format = 'auto') {
  const records = [];
  let skipped = 0;
  for (const v of expandTables(values)) {
    let r = null;
    if (v && v.__unparsed) { skipped++; continue; }
    switch (format) {
      case 'lines': r = isWrapper(v) ? v.record : isRecord(v) ? v : null; break;
      case 'azure': r = findWrapped(v); break;
      case 'gcp': r = isWrapper(v?.jsonPayload) ? v.jsonPayload.record : null; break;
      case 'sdl': r = fromSdlRow(v); break;
      case 'auto':
        r = isWrapper(v) ? v.record : isRecord(v) ? v : findWrapped(v);
        if (!r) r = fromSdlRow(v);
        break;
      default: throw new InputError(`unknown format ${String(format).slice(0, 20)}`);
    }
    if (r) records.push(r); else skipped++;
  }
  return { records, skipped };
}

export function loadCopy(paths, format = 'auto') {
  const records = [];
  let skipped = 0;
  let files = 0;
  for (const p of paths) {
    let list;
    try { list = p === '-' ? ['-'] : listFiles(p); } catch { throw new InputError(`cannot read ${p}`); }
    for (const f of list) {
      let text;
      try { text = readText(f); } catch { throw new InputError(`cannot read ${f}`); }
      files++;
      const r = extractRecords(parseText(text), format);
      records.push(...r.records);
      skipped += r.skipped;
    }
  }
  return { records, skipped, files };
}

// --- Checks ---

function seqOf(r) { return Number(r?.metadata?.sequence); }

/**
 * Verifies records (any order, any copy). Returns a report per instance.
 *
 * options.copy: 'siem' (the AI SIEM copy: a gap that a sink_gap record covers is explained),
 * 'platform' (standard output, cloud log and write-once copies: they get every record, so every
 * gap fails), or 'auto' (default: platform for an instance with any record read from the
 * {"mcp_audit":...} wrapper, which only those copies carry; else siem).
 * options.partial: the copy is a time slice, so an instance may begin after its start record. By
 * default an instance must begin with its start record at sequence 0, or it fails: records removed
 * from the head of a copy leave no gap to find.
 */
export function verify(records, { copy = 'auto', partial = false } = {}) {
  if (!['auto', 'siem', 'platform'].includes(copy)) throw new InputError(`unknown copy ${String(copy).slice(0, 20)}`);
  const byUid = new Map();
  const conflicts = [];
  let duplicates = 0;
  const instances = new Map();
  let invalid = 0;
  for (const r of records) {
    const inst = r?.unmapped?.chain?.instance;
    const uid = r?.metadata?.uid;
    if (typeof inst !== 'string' || !Number.isSafeInteger(seqOf(r))) { invalid++; continue; }
    if (uid !== undefined) {
      const seen = byUid.get(uid);
      if (seen) {
        duplicates++;
        if (canonical(seen) !== canonical(r)) conflicts.push({ instance: inst, sequence: seqOf(r) });
        continue;
      }
      byUid.set(uid, r);
    }
    if (!instances.has(inst)) instances.set(inst, []);
    instances.get(inst).push(r);
  }

  const report = [];
  for (const [instance, list] of instances) {
    list.sort((x, y) => seqOf(x) - seqOf(y));
    const kind = copy === 'auto' ? (list.some(r => WRAPPED.has(r)) ? 'platform' : 'siem') : copy;
    const res = {
      instance, copy: kind, records: list.length, first: seqOf(list[0]), last: seqOf(list[list.length - 1]),
      firstTime: list[0].time, lastTime: list[list.length - 1].time,
      hasStart: seqOf(list[0]) === 0 && list[0].metadata?.event_code === 'start',
      hasStop: list[list.length - 1].metadata?.event_code === 'stop',
      gaps: [], mismatches: [], brokenLinks: [], sameSequence: [],
      conflicts: conflicts.filter(c => c.instance === instance).map(c => c.sequence),
    };
    const sinkGaps = list.filter(r => r.metadata?.event_code === 'sink_gap')
      .map(r => [Number(r.unmapped?.mcp?.gap_from), Number(r.unmapped?.mcp?.gap_to)]);
    let prev = null;
    for (const r of list) {
      const s = seqOf(r);
      const h = recordHash(r);
      if (h !== r.unmapped.chain.hash) res.mismatches.push(s);
      if (prev === null) {
        // Records before the first one held cannot be told apart from removed ones. Without
        // --partial the instance then fails (hasStart false); with it, the head is not checked.
        if (s === 0 && r.unmapped.chain.prev !== ZERO_HASH) res.brokenLinks.push(s);
      } else {
        const ps = seqOf(prev);
        if (s === ps) res.sameSequence.push(s);
        else if (s === ps + 1) {
          if (r.unmapped.chain.prev !== prev.unmapped.chain.hash) res.brokenLinks.push(s);
        } else {
          const covered = sinkGaps.some(([a, b]) => a <= ps + 1 && b >= s - 1);
          res.gaps.push({ from: ps + 1, to: s - 1, covered, explained: covered && kind === 'siem' });
        }
      }
      prev = r;
    }
    res.ok = !res.mismatches.length && !res.brokenLinks.length && !res.sameSequence.length && !res.conflicts.length
      && res.gaps.every(g => g.explained) && (res.hasStart || partial);
    report.push(res);
  }
  report.sort((x, y) => (Number(x.firstTime) || 0) - (Number(y.firstTime) || 0));
  return { instances: report, duplicates, invalid, partial, ok: report.length > 0 && report.every(r => r.ok) };
}

/** (instance, sequence) pairs whose recomputed hashes differ between two copies, or exist in one only. */
export function compare(recordsA, recordsB) {
  const index = (rs) => {
    const m = new Map();
    for (const r of rs) {
      const inst = r?.unmapped?.chain?.instance;
      if (typeof inst !== 'string' || !Number.isSafeInteger(seqOf(r))) continue;
      m.set(`${inst} ${seqOf(r)}`, recordHash(r));
    }
    return m;
  };
  const a = index(recordsA);
  const b = index(recordsB);
  const differ = [];
  const onlyA = [];
  const onlyB = [];
  for (const [k, h] of a) {
    if (!b.has(k)) onlyA.push(k);
    else if (b.get(k) !== h) differ.push(k);
  }
  for (const k of b.keys()) if (!a.has(k)) onlyB.push(k);
  const split = (k) => { const [instance, sequence] = k.split(' '); return { instance, sequence: Number(sequence) }; };
  return { compared: a.size, differ: differ.map(split), onlyA: onlyA.map(split), onlyB: onlyB.map(split), ok: differ.length === 0 };
}

// --- Output ---

function ranges(nums) {
  if (!nums.length) return 'none';
  return nums.slice(0, 20).join(', ') + (nums.length > 20 ? `, ... (${nums.length} in all)` : '');
}

function printReport(out, v, extra = {}) {
  out(`records read: ${extra.read ?? '?'}; not audit records: ${extra.skipped ?? 0}; duplicates dropped: ${v.duplicates}; without instance or sequence: ${v.invalid}`);
  for (const r of v.instances) {
    out(`instance ${r.instance}: ${r.ok ? 'OK' : 'FAILED'} (${r.copy === 'siem' ? 'AI SIEM copy' : 'complete copy: stdout, cloud log or write-once'})`);
    out(`  records ${r.records}, sequence ${r.first} to ${r.last}, time ${r.firstTime} to ${r.lastTime}`);
    const head = r.hasStart ? 'yes'
      : v.partial ? 'no (--partial: records before the first one held are not checked)'
        : 'NO (the first records are missing from this copy; use --partial if it is a time slice)';
    out(`  starts with start record: ${head}; ends with stop record: ${r.hasStop ? 'yes' : 'no (still running, crashed, or the tail is missing)'}`);
    const why = (g) => (g.explained ? 'explained by sink_gap'
      : g.covered ? 'NOT explained: a sink_gap covers it, but this copy should hold every record' : 'NOT explained');
    out(`  gaps: ${r.gaps.length ? r.gaps.map(g => `${g.from}-${g.to} (${why(g)})`).join('; ') : 'none'}`);
    out(`  hash mismatches at sequence: ${ranges(r.mismatches)}`);
    out(`  broken links (prev does not match) at sequence: ${ranges(r.brokenLinks)}`);
    if (r.sameSequence.length) out(`  two different records share sequence: ${ranges(r.sameSequence)}`);
    if (r.conflicts.length) out(`  same metadata.uid with different content at sequence: ${ranges(r.conflicts)}`);
  }
  out(v.ok ? 'RESULT: OK' : 'RESULT: FAILED');
}

const HELP = `usage:
  audit-verify.mjs [--format auto|lines|azure|gcp|sdl] [--copy auto|siem|platform] [--partial] [--json] <file|dir|->...
  audit-verify.mjs --compare <copyA> <copyB> [--format ...] [--json]
  audit-verify.mjs hash-args --key-env NAME | --hec-key-env NAME <args.json>
  --copy     siem: the AI SIEM copy, where a sink_gap record explains a gap; platform: stdout, cloud log
             or write-once copy, where every gap fails; auto (default): platform when the records carry
             the {"mcp_audit":...} wrapper, else siem
  --partial  the copy is a time slice: an instance may begin after its start record
exit codes: 0 ok, 1 mismatch, unexplained gap, missing start record (without --partial) or copies differ, 2 input error`;

export function main(argv, { out = (s) => process.stdout.write(`${s}\n`), err = (s) => process.stderr.write(`${s}\n`), env = process.env } = {}) {
  try {
    if (argv[0] === 'hash-args') {
      let keyEnv = ''; let hecEnv = ''; let file = '';
      for (let i = 1; i < argv.length; i++) {
        if (argv[i] === '--key-env') keyEnv = argv[++i] || '';
        else if (argv[i] === '--hec-key-env') hecEnv = argv[++i] || '';
        else file = argv[i];
      }
      if (!file || Boolean(keyEnv) === Boolean(hecEnv)) throw new InputError('hash-args needs one of --key-env NAME or --hec-key-env NAME, and an arguments file');
      // Trimmed exactly as the server trims it (audit-canon.js secretText), so a value that ends in a
      // newline gives the same fingerprint.
      const secret = secretText(env[keyEnv || hecEnv]);
      if (!secret) throw new InputError(`environment variable ${(keyEnv || hecEnv).slice(0, 64)} is not set`);
      const key = keyEnv ? argsKeyFromSecret(secret) : deriveArgsKey(secret);
      let args;
      try { args = JSON.parse(readText(file)); } catch { throw new InputError('the arguments file is not JSON'); }
      out(JSON.stringify({ hmac: argsHmac(key, args), key_id: argsKeyId(key) }));
      return 0;
    }
    let format = 'auto'; let json = false; let compareMode = false; let copyKind = 'auto'; let partial = false;
    const paths = [];
    for (let i = 0; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--format') format = argv[++i] || '';
      else if (a.startsWith('--format=')) format = a.slice(9);
      else if (a === '--copy') copyKind = argv[++i] || '';
      else if (a.startsWith('--copy=')) copyKind = a.slice(7);
      else if (a === '--partial') partial = true;
      else if (a === '--json') json = true;
      else if (a === '--compare') compareMode = true;
      else if (a === '-h' || a === '--help') { out(HELP); return 0; }
      else if (a.startsWith('--')) throw new InputError(`unknown option ${a.slice(0, 40)}`);
      else paths.push(a);
    }
    if (!['auto', 'lines', 'azure', 'gcp', 'sdl'].includes(format)) throw new InputError(`unknown format ${String(format).slice(0, 20)}`);
    if (!['auto', 'siem', 'platform'].includes(copyKind)) throw new InputError(`unknown copy ${String(copyKind).slice(0, 20)}`);
    if (compareMode) {
      if (paths.length !== 2) throw new InputError('--compare needs exactly two copies');
      const A = loadCopy([paths[0]], format);
      const B = loadCopy([paths[1]], format);
      if (!A.records.length || !B.records.length) throw new InputError('no audit records found in one of the copies');
      const c = compare(A.records, B.records);
      if (json) out(JSON.stringify(c));
      else {
        out(`compared ${c.compared} records of the first copy`);
        out(`different in the two copies: ${c.differ.length ? c.differ.slice(0, 50).map(x => `${x.instance}#${x.sequence}`).join(', ') : 'none'}`);
        out(`only in the first copy: ${c.onlyA.length}; only in the second copy: ${c.onlyB.length}`);
        out(c.ok ? 'RESULT: OK' : 'RESULT: FAILED');
      }
      return c.ok ? 0 : 1;
    }
    if (!paths.length) throw new InputError(HELP);
    const copy = loadCopy(paths, format);
    if (!copy.records.length) throw new InputError('no audit records found');
    const v = verify(copy.records, { copy: copyKind, partial });
    if (json) out(JSON.stringify({ read: copy.records.length, skipped: copy.skipped, ...v }));
    else printReport(out, v, { read: copy.records.length, skipped: copy.skipped });
    return v.ok ? 0 : 1;
  } catch (e) {
    err(`audit-verify: ${e instanceof InputError ? e.message : `input error: ${String(e.message).slice(0, 200)}`}`);
    return 2;
  }
}

const self = (p) => { try { return realpathSync(p); } catch { return p; } };
if (process.argv[1] && self(fileURLToPath(import.meta.url)) === self(process.argv[1])) {
  process.exitCode = main(process.argv.slice(2));
}
