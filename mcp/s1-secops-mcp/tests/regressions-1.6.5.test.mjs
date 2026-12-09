/**
 * Regression tests for 1.6.5.
 *
 *   1. `| sql join` (no join type) opens a query like the typed joins: no
 *      metering term is prepended, and the site filter goes inside each subquery.
 *   2. writeOutput removes a file it could not finish writing, so no truncated
 *      result stays on disk and a retry is not refused as "already exists".
 *
 * No network.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

process.env.S1_CONSOLE_URL ||= 'https://tenant.sentinelone.net';
process.env.S1_CONSOLE_API_TOKEN ||= 'test-token';

const { excludeMetering } = await import('../lib/metering.js');
const { addSiteFilter } = await import('../lib/lrq-scope.js');
const { writeOutput } = await import('../lib/output.js');

test('| sql join opens the query: metering passthrough and per-subquery site filter', () => {
  const q = '| sql join (a=1), (b=2) on k';
  const r = excludeMetering(q);
  assert.equal(r.applied, false);
  assert.equal(r.query, q);
  const s = addSiteFilter(q, '2175066823985525506');
  assert.match(s.query, /^\| sql join \(site\.id=/);
});

test('a failed write removes the partial file', t => {
  const dir = fs.mkdtempSync(join(tmpdir(), 's1-out-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const target = join(dir, 'result.csv');
  t.mock.method(fs, 'writeSync', () => 0);
  syncBuiltinESMExports();
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  assert.throws(() => writeOutput(target, 'a,b\n1,2\n'), /Short write/);
  assert.equal(fs.existsSync(target), false);
});
