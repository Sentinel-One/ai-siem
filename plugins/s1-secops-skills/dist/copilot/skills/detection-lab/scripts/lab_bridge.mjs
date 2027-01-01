#!/usr/bin/env node
// Bridge from the detection-lab skill to the Detection Intelligence Lab engine.
//
// The Lab's engine (window.DetectionLabCore, the <script id="lab-core"> block, bundled
// as assets/lab-core.html) is loaded exactly the way the Lab's own tests load it: node:vm with
// a minimal context. The engine is kept verbatim, not reimplemented, so the Diff
// and the workflow report are the Lab's own. Pass --lab to run a newer Lab copy.
//
//   node lab_bridge.mjs diff --baseline b.json --candidate c.json --labels l.json [--id-field F] [--lab lab-core.html]
//   node lab_bridge.mjs workflow --input wf.json [--lab lab-core.html]
//
// b.json / c.json: event-level results only. A powerquery_run result ({rows: [...]}
//   or {columns, values}) where EVERY row carries --id-field (default "id"), or a
//   JSON array of ids. Rows without an id, an object without rows, or a result
//   that reports matches but returns no rows are refused (exit 2): an aggregate
//   (counts per group) cannot show which events a change keeps. Compare aggregates
//   with dl_compare.py aggregate instead.
// l.json: {"required": [ids], "benign": [ids], "complete": true|false,
//          "expected": n, "incompleteReasons": [...]}  (labels are the analyst's, not inferred)
//
// --lab runs the lab-core script of the given file inside node:vm, which is not a
// security boundary: point it only at a trusted checkout of the Lab.
//
// Output: the Lab's own detection-diff/1 or detection-lab-workflow/1 object,
// wrapped with {engine, source}. A diff also carries a gate the bridge enforces:
//   BLOCK    a required positive is lost (requiredMissed)            exit 3
//   WITHHELD the labeled set is incomplete, or no required positive
//            is labeled, so coverage cannot be shown                   exit 4
//   PASS     every required positive is kept and the set is complete  exit 0
// Bad input exits 2. Automation must read the exit status or gate.verdict; a
// BLOCK or WITHHELD result never promotes a change.
import { readFileSync, realpathSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const here = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const cmd = args[0];
const opt = name => {
  const i = args.indexOf('--' + name);
  if (i <= 0) return undefined;
  const v = args[i + 1];
  if (v === undefined || v.startsWith('--')) throw new InputError(`--${name} needs a value`);
  return v;
};
const readJson = p => JSON.parse(readFileSync(p, 'utf8'));

export const EXIT = { PASS: 0, BAD_INPUT: 2, BLOCK: 3, WITHHELD: 4 };

export class InputError extends Error {}

export function loadCore(labPath) {
  const html = readFileSync(labPath, 'utf8');
  const m = /<script id="lab-core">([\s\S]*?)<\/script>/.exec(html);
  if (!m) throw new Error('lab-core script not found in ' + labPath);
  const ctx = { window: {}, AbortController, setTimeout, clearTimeout };
  vm.createContext(ctx);
  vm.runInContext(m[1], ctx);
  const core = ctx.window.DetectionLabCore;
  if (!core || typeof core.buildDetectionDiff !== 'function') throw new Error('DetectionLabCore.buildDetectionDiff missing');
  return core;
}

function rowsOf(result) {
  if (result && Array.isArray(result.rows)) return result.rows;
  const cols = result && Array.isArray(result.columns) ? result.columns.map(c => (c && typeof c === 'object' ? c.name : c)) : null;
  if (cols && Array.isArray(result.values)) return result.values.map(v => Object.fromEntries(cols.map((c, i) => [c, Array.isArray(v) ? v[i] : undefined])));
  return null;
}

const isAbsent = v => v === null || v === undefined || (typeof v === 'string' && !v.trim());

// Event ids from one result. Refuses anything that is not event-level: every row must
// carry the id, so a missing id can never read as "matched nothing".
export function idsOf(result, idField = 'id', label = 'input') {
  if (Array.isArray(result)) {
    const bad = result.filter(x => (x && typeof x === 'object' ? isAbsent(x[idField]) : isAbsent(x)));
    if (bad.length) throw new InputError(`${label}: ${bad.length} of ${result.length} entries carry no ${idField}: event-level ids are required`);
    return result.map(x => String(x && typeof x === 'object' ? x[idField] : x));
  }
  const rows = rowsOf(result);
  if (!rows) throw new InputError(`${label}: no rows: expected a powerquery_run result ({rows} or {columns, values}) or an array of ids`);
  const reported = Number(result.matchCount ?? (result.data && result.data.matchCount));
  if (!rows.length && Number.isFinite(reported) && reported > 0)
    throw new InputError(`${label}: reports ${reported} matches but returns no rows: rerun it returning one row per event with ${idField}`);
  const missing = rows.filter(r => !r || typeof r !== 'object' || isAbsent(r[idField]));
  if (missing.length) {
    const cols = [...new Set(rows.flatMap(r => (r && typeof r === 'object' ? Object.keys(r) : [])))];
    const aggregate = !cols.includes(idField) && cols.some(c => rows.every(r => r && typeof r[c] === 'number'));
    throw new InputError(`${label}: ${missing.length} of ${rows.length} rows carry no ${idField} (columns: ${cols.join(', ') || 'none'}). `
      + (aggregate ? 'This looks like an aggregate (counts per group): compare it with dl_compare.py aggregate, which never claims event-level coverage.'
        : 'Return one row per event with a stable id (an event id, or a key built from time, host and user) and pass it with --id-field.'));
  }
  return rows.map(r => String(r[idField]));
}

export function buildRows(baseline, candidate, labels) {
  const b = new Set(baseline), c = new Set(candidate);
  const req = new Set((labels.required || []).map(String)), ben = new Set((labels.benign || []).map(String));
  const universe = [...new Set([...req, ...ben, ...b, ...c])].sort();
  return universe.map(id => ({ id, required: req.has(id) ? true : ben.has(id) ? false : undefined, baselineMatch: b.has(id), candidateMatch: c.has(id) }));
}

// The bridge's own gate over the Lab's diff. Precedence: BLOCK > WITHHELD > PASS.
export function gateOf(diff, labels) {
  const missed = (diff.coverage && diff.coverage.requiredMissed) || [];
  const reasons = [];
  if (missed.length) {
    reasons.push(`${missed.length} required positive(s) lost: ${missed.slice(0, 10).join(', ')}${missed.length > 10 ? ', ...' : ''}`);
    return { verdict: 'BLOCK', exit: EXIT.BLOCK, reasons, note: 'A tuning change that loses a required positive is blocked, whatever noise it removes.' };
  }
  if (diff.status !== 'complete') {
    const why = (diff.incompleteReasons || labels.incompleteReasons || []).map(String).filter(Boolean);
    reasons.push(`the Lab withheld the verdict: status ${diff.status}${why.length ? ` (${why.join('; ')})` : ''}`);
  }
  if (!(labels.required || []).length) reasons.push('no required positive is labeled, so the diff cannot show coverage is kept');
  if (reasons.length) return { verdict: 'WITHHELD', exit: EXIT.WITHHELD, reasons, note: 'Complete the labeled set (or label the required positives) and rerun. A withheld diff never promotes a change.' };
  return { verdict: 'PASS', exit: EXIT.PASS, reasons: ['every labeled required positive is kept and the labeled set is complete'],
    note: 'PASS covers the labeled set only; hold out part of it and rerun the alert proof before deploying.' };
}

export function runDiff(core, baseline, candidate, labels, idField = 'id') {
  if (!labels || typeof labels !== 'object' || Array.isArray(labels)) throw new InputError('labels: expected an object');
  for (const k of ['required', 'benign']) {
    if (labels[k] !== undefined && !Array.isArray(labels[k])) throw new InputError(`labels.${k}: expected a list of event ids`);
  }
  const rows = buildRows(idsOf(baseline, idField, 'baseline'), idsOf(candidate, idField, 'candidate'), labels);
  const incomplete = Array.isArray(labels.incompleteReasons) ? labels.incompleteReasons.map(String) : [];
  if (labels.complete !== true && !incomplete.length) incomplete.push('The analyst did not mark the labeled set complete');
  const expected = Number.isInteger(labels.expected) ? labels.expected : rows.length;
  const diff = JSON.parse(JSON.stringify(core.buildDetectionDiff({ rows, status: labels.complete === true && !incomplete.length ? 'complete' : 'incomplete',
    received: rows.length, expected, readUnit: 'events', incompleteReasons: incomplete })));
  return { diff, gate: gateOf(diff, labels) };
}

function main() {
  const lab = resolve(opt('lab') || resolve(here, '..', 'assets', 'lab-core.html'));
  let out, code = 0;
  try {
    const core = loadCore(lab);
    if (cmd === 'diff') {
      for (const k of ['baseline', 'candidate', 'labels']) if (!opt(k)) throw new InputError(`--${k} is required`);
      const { diff, gate } = runDiff(core, readJson(opt('baseline')), readJson(opt('candidate')), readJson(opt('labels')), opt('id-field') || 'id');
      out = { engine: 'DetectionLabCore.buildDetectionDiff', source: lab, gate, diff };
      code = gate.exit;
    } else if (cmd === 'workflow') {
      const rep = core.buildWorkflowReport(readJson(opt('input')));
      out = { engine: 'DetectionLabCore.buildWorkflowReport', source: lab, report: JSON.parse(JSON.stringify(rep)) };
    } else {
      process.stderr.write('usage: lab_bridge.mjs diff|workflow ... (see header)\n');
      process.exitCode = EXIT.BAD_INPUT;
      return;
    }
  } catch (e) {
    if (e instanceof InputError || e instanceof SyntaxError || (e && e.code === 'ENOENT')) {
      process.stderr.write('lab_bridge: ' + e.message + '\n');
      process.stdout.write(JSON.stringify({ error: e.message, gate: { verdict: 'REFUSED', exit: EXIT.BAD_INPUT } }, null, 2) + '\n');
      process.exitCode = EXIT.BAD_INPUT;
      return;
    }
    throw e;
  }
  // exitCode, not exit(): a large result written to a pipe must flush before the process ends
  process.stdout.write(JSON.stringify(out, null, 2) + '\n');
  process.exitCode = code;
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) main();
