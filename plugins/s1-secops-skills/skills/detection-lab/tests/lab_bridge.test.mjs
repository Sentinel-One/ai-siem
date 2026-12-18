// node --test detection-lab/tests/
// The bridge must hand rows to the Lab's own engine and return the Lab's own verdicts.
import test from 'node:test';
import assert from 'node:assert/strict';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadCore, idsOf, buildRows, runDiff, gateOf, InputError } from '../scripts/lab_bridge.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const LAB = resolve(here, '..', 'assets', 'lab-core.html');
const core = loadCore(LAB);
const norm = o => JSON.parse(JSON.stringify(o));

test('loads the bundled Lab engine', () => {
  assert.equal(typeof core.buildDetectionDiff, 'function');
  assert.equal(typeof core.buildWorkflowReport, 'function');
});

test('ids come from a powerquery_run result or a plain array', () => {
  assert.deepEqual(idsOf({ rows: [{ id: 'a' }, { id: 2 }] }), ['a', '2']);
  assert.deepEqual(idsOf({ columns: [{ name: 'id' }, { name: 'h' }], values: [['a', 'x'], ['b', 'y']] }), ['a', 'b']);
  assert.deepEqual(idsOf({ rows: [] }), []);
  assert.deepEqual(idsOf([{ event_id: 'e' }], 'event_id'), ['e']);
  assert.deepEqual(idsOf(['x', 'y']), ['x', 'y']);
});

test('rows join labels and both result sets; the Lab partitions them', () => {
  const rows = buildRows(['e1', 'e2', 'e3'], ['e1', 'e4'], { required: ['e1', 'e4'], benign: ['e2', 'e3'] });
  const d = norm(core.buildDetectionDiff({ rows, status: 'complete', received: 4, expected: 4, readUnit: 'events', incompleteReasons: [] }));
  assert.equal(d.schema, 'detection-diff/1');
  assert.deepEqual(d.partition.both, ['e1']);
  assert.deepEqual(d.coverage.requiredMissed, []);
  assert.deepEqual(d.coverage.requiredNewlyMatched, ['e4']);
  assert.deepEqual(d.noise.benignRemoved, ['e2', 'e3']);
});

test('a lost required event is reported as missed', () => {
  const rows = buildRows(['r1', 'b1'], ['b1'], { required: ['r1'], benign: ['b1'] });
  const d = norm(core.buildDetectionDiff({ rows, status: 'complete', received: 2, expected: 2, readUnit: 'events', incompleteReasons: [] }));
  assert.deepEqual(d.coverage.requiredMissed, ['r1']);
});

test('an unlabeled universe stays incomplete in the Lab engine', () => {
  const rows = buildRows(['a'], ['a'], {});
  const d = norm(core.buildDetectionDiff({ rows, status: 'incomplete', received: 1, expected: 1, readUnit: 'events', incompleteReasons: ['not marked complete'] }));
  assert.notEqual(d.status, 'complete');
});

test('a row without the id is refused, never read as "matched nothing"', () => {
  assert.throws(() => idsOf({ rows: [{ id: 'a' }, { x: 1 }] }), InputError);
  assert.throws(() => idsOf({ rows: [{ id: '' }] }), InputError);
  assert.throws(() => idsOf([{ event_id: 'e' }, {}], 'event_id'), InputError);
  assert.throws(() => idsOf(['x', null]), InputError);
});

test('an aggregate-only result is refused and pointed at the aggregate compare', () => {
  assert.throws(() => idsOf({ rows: [{ user: 'u1', n: 4 }, { user: 'u2', n: 9 }] }), /aggregate.*dl_compare\.py aggregate/);
  assert.throws(() => idsOf({ matchCount: 12, rows: [] }), /reports 12 matches but returns no rows/);
  assert.throws(() => idsOf({ total: 5 }), /no rows/);
});

const labels = { required: ['r1'], benign: ['b1'], complete: true };
test('the gate blocks a lost required positive', () => {
  const { gate } = runDiff(core, ['r1', 'b1'], ['b1'], labels);
  assert.equal(gate.verdict, 'BLOCK');
  assert.equal(gate.exit, 3);
});

test('the gate withholds an incomplete set or one with no required label', () => {
  assert.equal(runDiff(core, ['r1', 'b1'], ['r1'], { ...labels, complete: false }).gate.verdict, 'WITHHELD');
  const g = runDiff(core, ['b1'], [], { benign: ['b1'], complete: true }).gate;
  assert.equal(g.verdict, 'WITHHELD');
  assert.match(g.reasons.join(' '), /no required positive/);
});

test('the gate passes only a complete set that keeps every required positive', () => {
  const { gate, diff } = runDiff(core, ['r1', 'b1'], ['r1'], labels);
  assert.equal(gate.verdict, 'PASS');
  assert.deepEqual(diff.noise.benignRemoved, ['b1']);
  assert.equal(gateOf({ status: 'complete', coverage: { requiredMissed: [] } }, { required: ['x'] }).exit, 0);
});

test('the CLI exit status carries the gate: 3 block, 4 withheld, 0 pass, 2 refused', () => {
  const dir = mkdtempSync(join(tmpdir(), 'dl-bridge-'));
  const w = (n, o) => { const p = join(dir, n); writeFileSync(p, JSON.stringify(o)); return p; };
  const cli = (b, c, l) => spawnSync(process.execPath, [resolve(here, '..', 'scripts', 'lab_bridge.mjs'), 'diff', '--baseline', w('b.json', b),
    '--candidate', w('c.json', c), '--labels', w('l.json', l)], { encoding: 'utf8' });
  let r = cli({ rows: [{ id: 'r1' }, { id: 'b1' }] }, { rows: [{ id: 'b1' }] }, labels);
  assert.equal(r.status, 3); assert.equal(JSON.parse(r.stdout).gate.verdict, 'BLOCK');
  r = cli(['r1', 'b1'], ['r1'], { ...labels, complete: false });
  assert.equal(r.status, 4);
  r = cli(['r1', 'b1'], ['r1'], labels);
  assert.equal(r.status, 0); assert.equal(JSON.parse(r.stdout).gate.verdict, 'PASS');
  r = cli(['r1', 'b1'], { rows: [{ user: 'u', n: 3 }] }, labels);
  assert.equal(r.status, 2); assert.match(r.stderr, /aggregate/);
});

test('malformed labels or a flag with no value is refused with exit 2, not a crash', () => {
  const dir = mkdtempSync(join(tmpdir(), 'dl-bridge-'));
  const w = (n, o) => { const p = join(dir, n); writeFileSync(p, JSON.stringify(o)); return p; };
  const script = resolve(here, '..', 'scripts', 'lab_bridge.mjs');
  let r = spawnSync(process.execPath, [script, 'diff', '--baseline', w('b.json', ['a']), '--candidate', w('c.json', ['a']),
    '--labels', w('l.json', { required: 'a', complete: true })], { encoding: 'utf8' });
  assert.equal(r.status, 2); assert.match(r.stderr, /labels.required/);
  r = spawnSync(process.execPath, [script, 'diff', '--candidate', w('c.json', ['a']), '--labels', w('l.json', { required: ['a'] }), '--baseline'],
    { encoding: 'utf8' });
  assert.equal(r.status, 2); assert.match(r.stderr, /--baseline needs a value/);
});
