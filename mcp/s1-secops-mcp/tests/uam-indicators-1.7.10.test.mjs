/**
 * UAM alert indicators (1.7.10): uam_get_alert returns alert(id).indicators as a flat array and
 * names the trigger only when exactly one indicator is marked primary. A console that refuses the
 * indicator fields still gets the alert, its notes and its history. HTTP is mocked; no network.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

process.env.S1_CONSOLE_URL = 'https://mgmt.example.invalid';
process.env.S1_CONSOLE_API_TOKEN = 'tok';

const { ALL_TOOLS } = await import('../lib/server-core.js');
const tool = (name) => ALL_TOOLS.find((t) => t.name === name);

const ind = (uid, primary) => ({
  type: 'PROCESS', uid, title: `t ${uid}`, description: 'd', message: 'm', severity: 'HIGH', primary,
  eventTime: '2026-12-31T00:00:00Z',
  eventSearchParams: { startTime: '2026-12-30T00:00:00Z', endTime: '2026-12-31T00:00:00Z', filter: "event.id = 'x'", type: 'PQ' },
  observables: [{ name: 'process.name', value: 'w3wp.exe', type: 'PROCESS_NAME' }],
});

async function getAlert({ indicators, errors, alert = { id: 'a1', name: 'x' } }) {
  process.env.S1_CONSOLE_URL = 'https://mgmt.example.invalid';
  process.env.S1_CONSOLE_API_TOKEN = 'tok';
  const queries = {};
  const real = globalThis.fetch;
  const json = (obj) => new Response(JSON.stringify(obj), { status: 200, headers: { 'Content-Type': 'application/json' } });
  globalThis.fetch = async (url, opts = {}) => {
    const body = JSON.parse(opts.body);
    const op = body.query.match(/(query|mutation)\s+(\w+)/)?.[2];
    queries[op] = body;
    if (op === 'GetAlert') return json({ data: { alert } });
    if (op === 'GetAlertNotes') return json({ data: { alertNotes: { data: [{ id: 'n1', text: 'MDR verdict' }] } } });
    if (op === 'GetAlertIndicators') return json(errors ? { errors } : { data: { alert: alert && { indicators } } });
    return json({ data: {} });
  };
  try {
    return { r: JSON.parse(await tool('uam_get_alert').handler({ alertId: 'a1' })), queries };
  } finally { globalThis.fetch = real; }
}

test('indicators come back whole, with the trigger named when one is marked', async () => {
  const { r, queries } = await getAlert({ indicators: [ind('i1', false), ind('i2', true)] });
  assert.deepEqual(r.indicators, [ind('i1', false), ind('i2', true)]);
  assert.equal(r.triggerMarked, true);
  assert.equal(r.triggerIndicatorUid, 'i2');
  assert.equal(r.indicatorsError, undefined);
  const q = queries.GetAlertIndicators.query.replace(/\s+/g, ' ');
  assert.match(q, /primary eventTime eventSearchParams \{ startTime endTime filter type \} observables \{ name value type \}/);
  assert.doesNotMatch(queries.GetAlert.query, /indicators/, 'asked separately, so a refusal cannot lose the alert');
});

test('no trigger is named when none is marked, or more than one is', async () => {
  for (const indicators of [[ind('i1', false), ind('i2', false)], [ind('i1', null)], [ind('i1', true), ind('i2', true)]]) {
    const { r } = await getAlert({ indicators });
    assert.equal(r.indicators.length, indicators.length);
    assert.equal(r.triggerMarked, false);
    assert.equal(r.triggerIndicatorUid, null);
  }
});

test('an alert without indicators gives an empty list, not an error', async () => {
  for (const indicators of [[], null]) {
    const { r } = await getAlert({ indicators });
    assert.deepEqual(r.indicators, []);
    assert.equal(r.triggerMarked, false);
    assert.equal(r.indicatorsError, undefined);
  }
});

test('a console that refuses the fields still returns the alert, notes and history', async () => {
  const { r } = await getAlert({ errors: [{ message: "Field 'primary' in type 'Indicator' is undefined" }] });
  assert.equal(r.name, 'x');
  assert.equal(r.notes.length, 1);
  assert.deepEqual(r.history, []);
  assert.equal(r.indicators, null, 'null, so it does not read as "no indicators"');
  assert.match(r.indicatorsError, /primary/);
});

test('a missing alert stays null', async () => {
  const { r } = await getAlert({ alert: null, indicators: [] });
  assert.equal(r, null);
});
