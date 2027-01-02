/**
 * 1.7.4 detection_prove: the detection-lab L9 alert proof as one tool call.
 *
 * Every tenant call goes through a fake `ops` object and every wait through a virtual clock
 * (proveTestHooks), so the full protocol runs in milliseconds. A second group checks the real
 * operations at the wire (globalThis.fetch mocked): enable, disable and delete bodies, isLegacy on
 * reads only. No network, no tenant. Ids are synthetic and domains use .example.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SKILLS_DIR } from './skills-dir.mjs';

process.env.S1_CONSOLE_URL ||= 'https://mgmt.example.invalid';
process.env.S1_CONSOLE_API_TOKEN ||= 'test-token-not-a-jwt';
process.env.S1_HEC_INGEST_URL ||= 'https://ingest.example.invalid';
process.env.S1_HEC_TOKEN ||= 'test-hec-key';
delete process.env.S1_SCOPE;

const { ALL_TOOLS, dispatch, setNotificationSink, abortInFlight, inFlightCount } = await import('../lib/server-core.js');
const { proveTestHooks } = await import('../tools/detection-lab.js');
const prove = await import('../lib/detection-prove.js');
const access = await import('../lib/access.js');
const { PROTOCOL } = prove;
const handler = ALL_TOOLS.find(t => t.name === 'detection_prove').handler;

const ACCOUNT = '1000000000000000010';
const SITE = '1000000000000000020';
const RULE_ID = '1000000000000000001';
const TAG = 'unit7a1b';
const PREFIX = `DLTEST-${TAG}`;
const T0 = Date.UTC(2026, 11, 1, 0, 0, 0);   // virtual clock start
const SEED_NOW_S = T0 / 1000 - 3600;            // seeded an hour "before" the run

// ─── Fixtures ────────────────────────────────────────────────────────────────

function ruleBody(over = {}) {
  return {
    data: {
      name: `${PREFIX} Suspicious evil.exe launch`,
      queryType: 'events',
      queryLang: '2.0',
      s1ql: `dtest_run='${TAG}' src.process.name='evil.exe'`,
      severity: 'High',
      status: 'Draft',
      expirationMode: 'Permanent',
      treatAsThreat: 'UNDEFINED',
      networkQuarantine: false,
      ...over,
    },
    filter: { accountIds: [ACCOUNT] },
  };
}

function ev(dlCase, host, proc, offset = 0) {
  const t = SEED_NOW_S + offset;
  return {
    dtest_run: TAG, dl_case: dlCase, 'endpoint.name': host, 'src.process.name': proc,
    time: t, timestamp: String(BigInt(Math.round(t * 1000)) * 1000000n),
  };
}

function seed(over = {}) {
  return {
    ok: true,
    tag: TAG,
    phases: {
      negatives: { events: [ev('negative:benign', 'host-neg.example', 'ok.exe', -5)] },
      positives: { events: [ev('positive:evil', 'host-pos.example', 'evil.exe', 0)] },
    },
    baseline: { events: [] },
    expect: {
      positivePrincipals: ['host-pos.example'], negativePrincipals: ['host-neg.example'],
      ruleType: 'events', positiveCases: 1,
      caseIds: { 'positive:evil': ['host-pos.example'], 'negative:benign': ['host-neg.example'] },
    },
    caseAssets: {},
    expectDevice: false,
    ...over,
  };
}

const baseArgs = (over = {}) => ({ rule: ruleBody(), seed: seed(), tag: TAG, accountId: ACCOUNT, ...over });

// ─── Fakes ───────────────────────────────────────────────────────────────────

function fakeClock(start = T0) {
  let t = start;
  return { now: () => t, sleep: async ms => { t += Math.max(0, ms); }, advance(ms) { t += ms; } };
}

/**
 * A fake tenant. `alertWhen(state)` returns the alerts listAlerts should show now.
 * Options override single operations to inject failures.
 */
function fakeTenant(clock, { activeAfterPolls = 2, alertWhen = () => [], probeVisible = true, over = {} } = {}) {
  const s = {
    rules: [], calls: [], sends: [], probes: [], indexed: 0, polls: 0,
    negativesSentAt: null, positivesSentAt: null,
  };
  const log = (op, arg) => s.calls.push({ op, at: clock.now(), arg });
  const ops = {
    async createRule(body) { log('createRule', body); s.rules.push({ id: RULE_ID, name: body.data.name, status: 'Draft' }); return RULE_ID; },
    async enableRule(id) { log('enableRule', id); return { data: { affected: 1 } }; },
    async disableRule(ids) { log('disableRule', ids); return { data: { affected: ids.length } }; },
    async deleteRules(ids) { log('deleteRules', ids); s.rules = s.rules.filter(r => !ids.includes(r.id)); return { data: { affected: ids.length } }; },
    async getRule(id) { log('getRule', id); s.polls += 1; return { id, status: s.polls > activeAfterPolls ? 'Active' : 'Activating' }; },
    async listRulesByName(prefix) { log('listRulesByName', prefix); return s.rules.filter(r => r.name.includes(prefix)); },
    async hecSend(content) {
      const events = content.split('\n').map(l => JSON.parse(l));
      if (events.some(e => e.dl_probe !== undefined)) { log('hecProbe', events); s.probes.push({ at: clock.now(), events }); return { status: 200, body: { code: 0 } }; }
      log('hecSend', events);
      s.sends.push({ at: clock.now(), events });
      s.indexed += events.length;
      for (const e of events) {
        if (String(e.dl_case).startsWith('negative') && s.negativesSentAt === null) s.negativesSentAt = clock.now();
        if (String(e.dl_case).startsWith('positive') && s.positivesSentAt === null) s.positivesSentAt = clock.now();
      }
      return { status: 200, body: { code: 0 } };
    },
    async countTag(tag) { log('countTag', tag); return s.indexed; },
    async countProbe(tag, marker) { log('countProbe', { tag, marker }); return probeVisible ? s.probes.filter(p => p.events.some(e => e.dl_probe === marker && e.dtest_run === tag)).length : 0; },
    async listAlerts(prefix, since) { log('listAlerts', { prefix, since }); return alertWhen(s, clock); },
    async getAlert(id) { log('getAlert', id); return { id, severity: 'HIGH', analystVerdict: 'UNDEFINED' }; },
    async alertStreamByRule(ruleId) {
      log('alertStreamByRule', ruleId);
      return (alertWhen(s, clock) || []).map(a => ({ time: a.createdAt, 'finding_info.uid': a.externalId, 'finding_info.title': a.name, 'finding_info.analytic.uid': ruleId, resources: JSON.stringify([{ name: 'host-pos.example' }]) }));
    },
    async alertStreamByTitle(prefix) { log('alertStreamByTitle', prefix); return []; },
    async otherAlerts(since) { log('otherAlerts', since); return []; },
    async runQuery(q) { log('runQuery', q); return [{ dl_case: 'positive:evil', 'endpoint.name': 'host-pos.example', n: 1 }]; },
    ...over,
  };
  return { s, ops };
}

/** An alert two minutes after the positives are sent, naming the positive host. */
const alertAfterPositives = (s, clock) => (s.positivesSentAt !== null && clock.now() >= s.positivesSentAt + 120000
  ? [{ id: 'alert-0001', externalId: 'ext-0001', name: `${PREFIX} Suspicious evil.exe launch`, assetName: 'host-pos.example', createdAt: new Date(s.positivesSentAt + 90000).toISOString() }]
  : []);

const logs = [];
function hook(t, clock) {
  proveTestHooks.ops = t.ops;
  proveTestHooks.clock = clock;
  proveTestHooks.log = m => logs.push(m);
}
function unhook() { proveTestHooks.ops = null; proveTestHooks.clock = null; proveTestHooks.log = null; }

async function run(args, tenantOpts = {}, ctx = {}) {
  const clock = fakeClock();
  const t = fakeTenant(clock, tenantOpts);
  hook(t, clock);
  try {
    const out = await handler(args, ctx);
    return { out: JSON.parse(out), t, clock };
  } finally {
    unhook();
  }
}

const ops = t => t.s.calls.map(c => c.op);
const ms = iso => Date.parse(iso);

// ─── Protocol runs ───────────────────────────────────────────────────────────

test('happy path: staged proof, quiet period from timestamps, alert read back, cleanup read back', async () => {
  const { out, t } = await run(baseArgs(), { alertWhen: alertAfterPositives });
  assert.equal(out.outcome, 'ALERT_RAISED');
  assert.equal(out.ruleId, RULE_ID);
  assert.equal(out.evidenceKind, 'simulated');
  assert.deepEqual(out.scope, { accountId: ACCOUNT });

  // Order: create, enable, Active, negatives, quiet, positives, alerts, cleanup.
  const seq = ops(t);
  const first = op => seq.indexOf(op);
  assert.ok(first('createRule') < first('enableRule'));
  assert.ok(first('enableRule') < first('getRule'));
  assert.equal(t.s.sends[0].events[0].dl_case, 'negative:benign');
  assert.equal(t.s.sends[1].events[0].dl_case, 'positive:evil');
  assert.ok(first('disableRule') < first('deleteRules'));
  assert.ok(seq.lastIndexOf('listRulesByName') > first('deleteRules'), 'read back after delete');

  // Quiet period: measured by wall clock from the later of Active and negatives indexed.
  const quietFrom = Math.max(ms(out.ruleActiveAt), ms(out.staging.negativesIndexedAt));
  const quiet = (ms(out.staging.positivesSentAt) - quietFrom) / 1000;
  assert.ok(quiet >= PROTOCOL.QUIET_REALTIME_S, `quiet ${quiet} s`);
  assert.equal(out.staging.quietSeconds, quiet);
  assert.ok(t.s.positivesSentAt >= ms(out.staging.positivesSentAt), 'positivesSentAt recorded just before the call');
  assert.ok(ms(out.enabledAt) <= ms(out.ruleActiveAt));

  // Fresh timestamps: the seeded hour-old events are moved to now, offsets kept.
  const neg = t.s.sends[0].events[0];
  assert.ok(Math.abs(neg.time * 1000 - t.s.sends[0].at) < 10000, 'negatives land near the send time');
  assert.equal(BigInt(neg.timestamp) / 1000000n, BigInt(Math.round(neg.time * 1000)));

  // Evidence fields the score reads.
  assert.equal(out.ingested, 2);
  assert.equal(out.indexed, 2);
  assert.deepEqual(out.sendsByPhase, { negatives: 1, positives: 1 });
  assert.deepEqual(out.sendsByPhaseAtIndexCheck, { negatives: 1, positives: 1 });
  assert.deepEqual(out.eventsByPhase, { negatives: 1, positives: 1 });
  assert.equal(out.alerts.length, 1);
  assert.equal(out.alerts[0].severity, 'HIGH', 'alert read back with uam_get_alert');
  assert.equal(out.alerts[0].streamRecords.length, 1);
  assert.equal(out.alerts[0].streamRecords[0]['finding_info.analytic.uid'], RULE_ID);
  assert.deepEqual(out.alertIds, ['alert-0001']);
  assert.deepEqual(out.cases.positives, [{ case: 'positive:evil', alerted: true, how: 'an alert names one of its seeded identifiers' }]);
  assert.equal(out.cases.negatives[0].fired, false);
  assert.equal(out.cleanup.remaining, 0);
  assert.equal(out.cleanup.deleted, true);
  assert.equal(out.cleanup.disabled, true);
  assert.deepEqual(out.postRun, { collateralAlerts: [], endpointAlertsInWindow: [] });
  assert.match(out.next, /dl_prove_plan\.py score/);
});

test('a negative twin raising an alert in the quiet period fails the run; positives never sent; cleanup runs', async () => {
  const fired = s => (s.negativesSentAt !== null
    ? [{ id: 'alert-neg', externalId: 'ext-neg', name: `${PREFIX} Suspicious evil.exe launch`, assetName: 'host-neg.example', createdAt: new Date(s.negativesSentAt + 30000).toISOString() }]
    : []);
  const { out, t } = await run(baseArgs(), { alertWhen: fired });
  assert.equal(out.outcome, 'NEGATIVE_FIRED');
  assert.equal(t.s.positivesSentAt, null, 'positives are not sent after a negative fired');
  assert.equal(out.sendsByPhase.positives, 0);
  assert.equal(out.staging.positivesSentAt, undefined);
  assert.equal(out.cases.negatives[0].fired, true);
  assert.ok(ops(t).includes('disableRule') && ops(t).includes('deleteRules'));
  assert.equal(out.cleanup.remaining, 0);
});

test('a positive that never alerts ends NO_ALERT_BY_DEADLINE after resends every 10 minutes', async () => {
  const r = await run(baseArgs(), { alertWhen: () => [] });
  assert.equal(r.out.outcome, 'NO_ALERT_BY_DEADLINE');
  const posSends = r.t.s.sends.filter(x => x.events[0].dl_case.startsWith('positive'));
  assert.ok(posSends.length >= 5, `positives resent (${posSends.length} sends)`);
  for (let i = 1; i < posSends.length; i++) {
    assert.ok(posSends[i].at - posSends[i - 1].at >= PROTOCOL.RESEND_MIN * 60000, 'resend no sooner than 10 minutes');
  }
  // Negatives are resent before each positive resend, with fresh timestamps.
  assert.equal(r.out.sendsByPhase.negatives, r.out.sendsByPhase.positives);
  assert.ok(posSends.at(-1).events[0].time > posSends[0].events[0].time);
  // Alerts waited for up to the budget after Active, then the stream fallback was read.
  const lastPoll = r.t.s.calls.filter(c => c.op === 'listAlerts').at(-1).at;
  assert.ok(lastPoll >= ms(r.out.ruleActiveAt) + PROTOCOL.ALERT_BUDGET_MIN * 60000 - 60000);
  assert.ok(ops(r.t).includes('alertStreamByTitle'));
  assert.equal(r.out.cleanup.remaining, 0);
  assert.equal(r.out.cases.positives[0].alerted, false);
});

test('a quiet period below the minimum is refused before any tenant call', async () => {
  const clock = fakeClock();
  const t = fakeTenant(clock);
  hook(t, clock);
  try {
    await assert.rejects(handler(baseArgs({ quietSeconds: 175 }), {}), /quietSeconds 175 is below the protocol minimum 180/);
    // Scheduled: two runs at the interval.
    const sched = ruleBody({ queryType: 'scheduled', s1ql: undefined, scheduledParams: { query: `dtest_run='${TAG}' | group n=count() by endpoint.name`, runIntervalMinutes: 5, lookbackWindowMinutes: 60, threshold: { value: 0, operator: 'GreaterThan' } } });
    delete sched.data.s1ql;
    await assert.rejects(handler(baseArgs({ rule: sched, quietSeconds: 599 }), {}), /below the protocol minimum 600/);
  } finally { unhook(); }
  assert.equal(t.s.calls.length, 0);
});

test('create succeeds and enable fails: ERROR, and cleanup still disables, deletes and reads back', async () => {
  const r = await run(baseArgs(), { over: { async enableRule() { throw new Error('HTTP 500 synthetic enable failure'); } } });
  assert.equal(r.out.outcome, 'ERROR');
  assert.match(r.out.runError, /synthetic enable failure/);
  const seq = ops(r.t);
  assert.ok(seq.includes('disableRule'));
  assert.ok(seq.includes('deleteRules'));
  assert.ok(seq.lastIndexOf('listRulesByName') > seq.indexOf('deleteRules'));
  assert.equal(r.out.cleanup.remaining, 0);
  assert.equal(r.t.s.sends.length, 0, 'nothing ingested');
});

test('a lost create response is found by name and cleaned up', async () => {
  const clock = fakeClock();
  const t = fakeTenant(clock);
  t.ops.createRule = async body => { t.s.rules.push({ id: RULE_ID, name: body.data.name }); throw new Error('socket hang up'); };
  hook(t, clock);
  try {
    const out = JSON.parse(await handler(baseArgs(), {}));
    assert.equal(out.outcome, 'ERROR');
    assert.deepEqual(out.recoveredRuleIds, [RULE_ID]);
    assert.equal(out.cleanup.remaining, 0);
    assert.ok(t.s.calls.some(c => c.op === 'deleteRules'));
  } finally { unhook(); }
});

test('a failed cleanup delete is reported loudly with the remaining ids', async () => {
  const clock = fakeClock();
  const t = fakeTenant(clock, { alertWhen: alertAfterPositives });
  t.ops.deleteRules = async ids => { t.s.calls.push({ op: 'deleteRules', arg: ids }); throw new Error('HTTP 403 synthetic delete refusal'); };
  hook(t, clock);
  try {
    await assert.rejects(handler(baseArgs(), {}), e => {
      assert.match(e.message, /^CLEANUP FAILED/);
      assert.match(e.message, new RegExp(RULE_ID));
      assert.match(e.message, /synthetic delete refusal/);
      assert.match(e.message, /"accountIds": \["1000000000000000010"\]/);
      return true;
    });
  } finally { unhook(); }
  assert.equal(t.s.calls.filter(c => c.op === 'deleteRules').length, PROTOCOL.CLEANUP_ROUNDS, 'delete retried each round');
});

test('a failed cleanup read-back is reported as unknown, never as clean', async () => {
  const clock = fakeClock();
  const t = fakeTenant(clock, { alertWhen: alertAfterPositives });
  const realList = t.ops.listRulesByName;
  let deleted = false;
  t.ops.deleteRules = async ids => { deleted = true; t.s.rules = t.s.rules.filter(r => !ids.includes(r.id)); return { data: { affected: 1 } }; };
  t.ops.listRulesByName = async p => { if (deleted) throw new Error('HTTP 502 synthetic'); return realList(p); };
  hook(t, clock);
  try {
    await assert.rejects(handler(baseArgs(), {}), /CLEANUP FAILED[\s\S]*unknown \(read-back failed\)/);
  } finally { unhook(); }
});

test('the overall deadline stops the run and cleanup still runs', async () => {
  const r = await run(baseArgs({ deadlineMinutes: 5 }), { activeAfterPolls: 1000 });
  assert.equal(r.out.outcome, 'ERROR');
  assert.equal(r.out.deadlineReached, true);
  assert.ok(ops(r.t).includes('deleteRules'));
  assert.equal(r.out.cleanup.remaining, 0);
});

test('correlation sends batches oldest first, 15 s apart, and never resends inside the window', async () => {
  const corr = ruleBody({
    queryType: 'correlation',
    correlationParams: { timeWindow: { windowMinutes: 30 }, subQueries: [{ subQuery: `dtest_run='${TAG}' src.process.name='a.exe'` }, { subQuery: `dtest_run='${TAG}' src.process.name='b.exe'` }] },
  });
  delete corr.data.s1ql;
  const positives = [ev('positive:chain', 'host-pos.example', 'b.exe', 0), ev('positive:chain', 'host-pos.example', 'a.exe', -20)];
  const sd = seed({ phases: { negatives: { events: [ev('negative:half', 'host-neg.example', 'a.exe', -40)] }, positives: { events: positives } } });
  await assert.rejects(handler(baseArgs({ rule: corr, seed: sd, resendMinutes: 10 }), {}), /below the protocol minimum 1800/);
  const r = await run(baseArgs({ rule: corr, seed: sd }), { alertWhen: () => [] });
  const pos = r.t.s.sends.filter(x => x.events[0].dl_case.startsWith('positive'));
  assert.equal(pos[0].events[0]['src.process.name'], 'a.exe', 'oldest batch first');
  assert.equal(pos[1].events[0]['src.process.name'], 'b.exe');
  assert.equal(pos[1].at - pos[0].at, PROTOCOL.SPACING_S * 1000);
  // A 60 min budget and a 30 min window: at most one resend, at least 30 min after the first.
  const sends = r.out.sendsByPhase.positives;
  assert.ok(sends <= 2);
  if (sends === 2) assert.ok(pos[2].at - pos[0].at >= 30 * 60000);
});

test('scheduled: negatives go in before Active; late pass held after the first alert', async () => {
  const sched = ruleBody({
    queryType: 'scheduled',
    scheduledParams: { query: `dtest_run='${TAG}' src.process.name='evil.exe' | group n=count() by endpoint.name`, runIntervalMinutes: 5, lookbackWindowMinutes: 60, threshold: { value: 0, operator: 'GreaterThan' } },
  });
  delete sched.data.s1ql;
  const sd = seed({ expect: { ...seed().expect, ruleType: 'scheduled' } });
  const r = await run(baseArgs({ rule: sched, seed: sd }), { alertWhen: alertAfterPositives, activeAfterPolls: 4 });
  assert.equal(r.out.outcome, 'ALERT_RAISED');
  const activeAt = ms(r.out.ruleActiveAt);
  assert.ok(r.t.s.negativesSentAt < activeAt, 'scheduled negatives before Active');
  assert.ok(r.out.staging.quietSeconds >= 600, 'two runs at 5 minutes');
  assert.equal(r.out.runIntervalMinutes, 5);
  const late = r.out.steps.find(x => x.step === 'late_pass');
  assert.ok(late, 'late pass ran');
  const firstAlertCreated = ms(alertAfterPositives(r.t.s, { now: () => Infinity })[0].createdAt);
  assert.ok(ms(late.at) >= firstAlertCreated + (2 * 5 + 8) * 60000);
  assert.ok(Array.isArray(r.out.lateAlerts), 'recount after cleanup');
});

test('First Seen: the baseline is ingested and indexed before the rule is created', async () => {
  const fs = ruleBody({ queryType: 'uebafirstseen' });
  const sd = seed({ baseline: { events: [ev('baseline', 'host-pos.example', 'evil-old.exe', -600)] }, expect: { ...seed().expect, ruleType: 'uebafirstseen' } });
  const r = await run(baseArgs({ rule: fs, seed: sd }), { alertWhen: alertAfterPositives });
  const seq = ops(r.t);
  assert.ok(seq.indexOf('hecSend') < seq.indexOf('createRule'));
  assert.ok(seq.indexOf('countTag') < seq.indexOf('createRule'));
  assert.equal(r.out.baselineEvents, 1);
  assert.equal(r.out.indexed, 3);
  // The first event after Active waits out the hold: a First Seen rule can miss one sent sooner.
  assert.ok(r.t.s.negativesSentAt - ms(r.out.ruleActiveAt) >= 120000, 'negatives wait two minutes after Active');
  const plain = await run(baseArgs(), { alertWhen: alertAfterPositives });
  assert.ok(plain.t.s.negativesSentAt - ms(plain.out.ruleActiveAt) < 120000, 'other real-time rules do not wait');
});

test('queryProofQuery fills queryProof from dl_case rows', async () => {
  const q = `dtest_run='${TAG}' src.process.name='evil.exe' | group n=count() by dl_case`;
  const r = await run(baseArgs({ queryProofQuery: q }), { alertWhen: alertAfterPositives });
  assert.deepEqual(r.out.queryProof, { positiveRows: 1, negativeRows: 0, positiveRowsSample: [{ dl_case: 'positive:evil', 'endpoint.name': 'host-pos.example', n: 1 }] });
  await assert.rejects(handler(baseArgs({ queryProofQuery: "src.process.name='evil.exe'" }), {}), /filter on the run's tag with a predicate/);
  await assert.rejects(handler(baseArgs({ queryProofQuery: `dtest_run='${TAG}' | head 5` }), {}), /PowerQuery lint/);
});

test('outputFile keeps the full evidence on disk and returns a summary', async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'dlprove-')));
  const saved = process.env.S1_OUTPUT_DIRS;
  process.env.S1_OUTPUT_DIRS = dir;
  try {
    const file = join(dir, 'evidence.json');
    const r = await run(baseArgs({ outputFile: file }), { alertWhen: alertAfterPositives });
    assert.equal(r.out.outputFile, file);
    assert.equal(r.out.outcome, 'ALERT_RAISED');
    assert.equal(r.out.alerts, undefined);
    const evd = JSON.parse(readFileSync(file, 'utf8'));
    assert.equal(evd.ruleId, RULE_ID);
    assert.equal(evd.alerts.length, 1);
  } finally {
    if (saved === undefined) delete process.env.S1_OUTPUT_DIRS; else process.env.S1_OUTPUT_DIRS = saved;
    rmSync(dir, { recursive: true, force: true });
  }
});

// ─── Refusals before any tenant call ─────────────────────────────────────────

test('refusals happen before any tenant call', async () => {
  const clock = fakeClock();
  const t = fakeTenant(clock);
  hook(t, clock);
  const cases = [
    [baseArgs({ rule: ruleBody({ name: 'Suspicious evil.exe launch' }) }), /must start with "DLTEST-"/],
    [baseArgs({ rule: ruleBody({ name: 'DLTEST-otherrun Suspicious' }) }), /prefix of this run's tag/],
    [baseArgs({ rule: ruleBody({ s1ql: `dtest_run='${TAG}' | head 5` }) }), /PowerQuery lint[\s\S]*no override/],
    [baseArgs({ rule: ruleBody({ s1ql: `dtest_run='${TAG}' x not in ('a','b')` }) }), /PowerQuery lint/],
    [baseArgs({ rule: ruleBody({ queryLang: '1.0', queryType: 'scheduled', scheduledParams: { query: `dtest_run='${TAG}'` } }) }), /payload refused/],
    [baseArgs({ accountId: undefined }), /accountId is required/],
    [baseArgs({ accountId: 'all' }), /"all" is not allowed/],
    [baseArgs({ accountId: 'acme' }), /numeric console id/],
    [baseArgs({ rule: { ...ruleBody(), filter: { accountIds: ['1000000000000000099'] } } }), /does not match the scope/],
    [baseArgs({ rule: { ...ruleBody(), filter: { tenant: true } } }), /filter carries "tenant"/],
    [baseArgs({ siteId: SITE }), /does not match the scope/],
    [baseArgs({ tag: 'x' }), /tag must be/],
    [baseArgs({ seed: seed({ ok: false }) }), /seed\.ok is false/],
    [baseArgs({ seed: seed({ enrichParser: { name: 'p' } }) }), /enrichment parser/],
    [baseArgs({ seed: seed({ phases: { negatives: { events: [] }, positives: { events: [] } } }) }), /nothing to prove/],
    [baseArgs({ seed: seed({ phases: { negatives: { events: [] }, positives: { events: [{ ...ev('positive:x', 'h.example', 'evil.exe'), dtest_run: 'other' }] } } }) }), /not this run's tag/],
    [baseArgs({ seed: seed({ phases: { negatives: { events: [] }, positives: { events: [{ dtest_run: TAG }] } } }) }), /epoch-seconds "time"/],
    [baseArgs({ deadlineMinutes: 1 }), /deadlineMinutes 1 is below/],
    [baseArgs({ seedNowNs: 'yesterday' }), /seedNowNs/],
  ];
  try {
    for (const [args, re] of cases) await assert.rejects(handler(args, {}), re, String(re));
    // A site-scoped proof needs a seed stamped with that site.
    const siteRule = { ...ruleBody(), filter: { siteIds: [SITE] } };
    await assert.rejects(handler(baseArgs({ rule: siteRule, siteId: SITE }), {}), /seed stamped no site\.id/);
  } finally { unhook(); }
  assert.equal(t.s.calls.length, 0, 'no tenant call on any refusal');
});

test('a missing filter is filled from the scope given', () => {
  const body = ruleBody();
  delete body.filter;
  assert.deepEqual(prove.validateProveArgs(baseArgs({ rule: body })).body.filter, { accountIds: [ACCOUNT] });
  const siteSeed = seed({ site: SITE });
  assert.deepEqual(prove.validateProveArgs(baseArgs({ rule: { data: ruleBody().data }, siteId: SITE, seed: siteSeed })).body.filter, { siteIds: [SITE] });
  // The whole dl_payload output (request.body) is accepted.
  assert.equal(prove.validateProveArgs(baseArgs({ rule: { request: { body: ruleBody() } } })).name, ruleBody().data.name);
});

test('read-only mode refuses detection_prove through dispatch; it is a classified, destructive write', async () => {
  const clock = fakeClock();
  const t = fakeTenant(clock);
  hook(t, clock);
  const saved = process.env.S1_READ_ONLY;
  process.env.S1_READ_ONLY = 'true';
  try {
    const r = await dispatch('tools/call', { name: 'detection_prove', arguments: baseArgs() }, 7);
    const text = JSON.stringify(r);
    assert.match(text, /read-only mode/);
  } finally {
    process.env.S1_READ_ONLY = saved;
    unhook();
  }
  assert.equal(t.s.calls.length, 0);
  assert.ok(access.WRITE_TOOLS.has('detection_prove'));
  assert.equal(access.accessOf('detection_prove'), 'write');
  const listed = (await dispatch('tools/list', {}, 10)).result.tools.find(x => x.name === 'detection_prove');
  assert.equal(listed.annotations.destructiveHint, true);
  assert.equal(listed.annotations.readOnlyHint, false);
});

test('progress notifications are sent when the client passes a progressToken', async () => {
  const clock = fakeClock();
  const t = fakeTenant(clock, { alertWhen: alertAfterPositives });
  hook(t, clock);
  const notes = [];
  setNotificationSink(n => notes.push(n));
  try {
    const r = await dispatch('tools/call', { name: 'detection_prove', arguments: baseArgs(), _meta: { progressToken: 'tok-1' } }, 8);
    assert.notEqual(r.result.isError, true, JSON.stringify(r).slice(0, 400));
    assert.ok(notes.length >= 8, `${notes.length} notifications`);
    assert.ok(notes.every(n => n.method === 'notifications/progress' && n.params.progressToken === 'tok-1'));
    for (let i = 1; i < notes.length; i++) assert.ok(notes[i].params.progress > notes[i - 1].params.progress, 'progress increases');
    assert.ok(notes.some(n => /cleanup/.test(n.params.message)));
    // No token: no notification.
    notes.length = 0;
    await dispatch('tools/call', { name: 'detection_prove', arguments: baseArgs() }, 9);
    assert.equal(notes.length, 0);
  } finally {
    setNotificationSink(null);
    unhook();
  }
});

// ─── Review fixes: abort, scope filter, HEC probe, finally, deadline, prefix, query proof ────

const deferred = () => { let resolve; const promise = new Promise(r => { resolve = r; }); return { promise, resolve }; };
const opIndex = (t, op) => t.s.calls.findIndex(c => c.op === op);

test('abort mid-run (signal): every wait stops, positives are never sent, cleanup disables, deletes and reads back', async () => {
  const controller = new AbortController();
  let polls = 0;
  logs.length = 0;
  const r = await run(baseArgs(), {
    activeAfterPolls: 1000,
    over: { async getRule(id) { polls += 1; if (polls === 2) controller.abort('SIGTERM'); return { id, status: 'Activating' }; } },
  }, { signal: controller.signal });
  assert.equal(r.out.outcome, 'ABORTED');
  assert.match(r.out.aborted.reason, /SIGTERM/);
  assert.equal(polls, 2, 'no poll after the abort');
  assert.equal(r.t.s.sends.length, 0, 'nothing ingested after the abort');
  const seq = ops(r.t);
  assert.ok(seq.includes('disableRule') && seq.includes('deleteRules'));
  assert.ok(seq.lastIndexOf('listRulesByName') > seq.indexOf('deleteRules'), 'read back after delete');
  assert.equal(r.out.cleanup.remaining, 0);
  assert.ok(!seq.includes('alertStreamByRule') && !seq.includes('otherAlerts'), 'post-cleanup reads skipped after an abort');
  // The rule id was logged (id only) and sent as progress as soon as it existed.
  assert.ok(logs.some(m => m.includes(`created temporary rule ${RULE_ID}`)));
  assert.ok(!logs.some(m => /token|Bearer/i.test(m)));
  assert.ok(r.out.steps.find(x => x.step === 'create').detail.includes(`delete rule ${RULE_ID} by hand`));
});

test('the wall clock sleep rejects at once on abort', async () => {
  const c = new AbortController();
  const started = Date.now();
  setTimeout(() => c.abort('SIGINT'), 10);
  await assert.rejects(prove.realClock.sleep(60000, c.signal), e => e instanceof prove.AbortedError && /SIGINT/.test(e.message));
  assert.ok(Date.now() - started < 5000);
});

test('notifications/cancelled for the request aborts the run and cleanup still runs', async () => {
  const clock = fakeClock();
  const reached = deferred();
  const release = deferred();
  const t = fakeTenant(clock, { activeAfterPolls: 1000 });
  t.ops.getRule = async id => { t.s.calls.push({ op: 'getRule', at: clock.now() }); reached.resolve(); await release.promise; return { id, status: 'Activating' }; };
  hook(t, clock);
  try {
    const call = dispatch('tools/call', { name: 'detection_prove', arguments: baseArgs() }, 'req-42');
    await reached.promise;
    assert.equal(inFlightCount(), 1);
    assert.equal(await dispatch('notifications/cancelled', { requestId: 'req-42', reason: 'user stopped it' }), null);
    release.resolve();
    const res = await call;
    const out = JSON.parse(res.result.content[0].text);
    assert.equal(out.outcome, 'ABORTED');
    assert.match(out.aborted.reason, /cancelled by the client: user stopped it/);
    assert.equal(out.cleanup.remaining, 0);
    assert.equal(inFlightCount(), 0);
  } finally { unhook(); }
  assert.ok(t.s.calls.some(c => c.op === 'deleteRules'));
});

test('shutdown (abortInFlight, what SIGINT and SIGTERM call) waits for the cleanup within the grace period', async () => {
  const clock = fakeClock();
  const reached = deferred();
  const release = deferred();
  const t = fakeTenant(clock, { activeAfterPolls: 1000 });
  t.ops.getRule = async id => { reached.resolve(); await release.promise; return { id, status: 'Activating' }; };
  hook(t, clock);
  try {
    const call = dispatch('tools/call', { name: 'detection_prove', arguments: baseArgs() }, 77);
    await reached.promise;
    const stopping = abortInFlight('SIGTERM', 5000);
    release.resolve();
    assert.deepEqual(await stopping, { calls: 1, settled: true });
    const out = JSON.parse((await call).result.content[0].text);
    assert.equal(out.outcome, 'ABORTED');
    assert.equal(out.cleanup.remaining, 0);
  } finally { unhook(); }
  // A call that never finishes is left behind after the grace period.
  const stuck = deferred();
  const t2 = fakeTenant(fakeClock());
  t2.ops.createRule = async () => { await stuck.promise; return RULE_ID; };
  hook(t2, fakeClock());
  try {
    const call = dispatch('tools/call', { name: 'detection_prove', arguments: baseArgs() }, 78);
    await new Promise(r => setTimeout(r, 5));
    assert.deepEqual(await abortInFlight('SIGINT', 20), { calls: 1, settled: false });
    stuck.resolve();
    await call;
  } finally { unhook(); }
});

test('an abort before the create sends nothing more and creates no rule', async () => {
  const controller = new AbortController();
  controller.abort('SIGINT');
  const clock = fakeClock();
  const t = fakeTenant(clock);
  hook(t, clock);
  try {
    await assert.rejects(handler(baseArgs(), { signal: controller.signal }), /SIGINT/);
  } finally { unhook(); }
  assert.equal(t.s.calls.length, 0);
});

test('the create filter is rebuilt from the arguments; any other filter key is refused', () => {
  const refusedFilters = [
    { accountIds: [ACCOUNT], tenant: true },
    { accountIds: [ACCOUNT], groupIds: ['1000000000000000030'] },
    { accountIds: [ACCOUNT], siteIds: [SITE] },
    { accountIds: [ACCOUNT], tenant: false },
    { groupIds: ['1000000000000000030'] },
  ];
  for (const filter of refusedFilters) {
    assert.throws(() => prove.validateProveArgs(baseArgs({ rule: { ...ruleBody(), filter } })), /filter carries/, JSON.stringify(filter));
  }
  assert.throws(() => prove.validateProveArgs(baseArgs({ rule: { ...ruleBody(), filter: [ACCOUNT] } })), /must be an object/);
  assert.throws(() => prove.validateProveArgs(baseArgs({ siteId: SITE, seed: seed({ site: SITE }), rule: { ...ruleBody(), filter: { siteIds: [SITE], tenant: true } } })), /filter carries "tenant"/);
  assert.deepEqual(prove.validateProveArgs(baseArgs()).body.filter, { accountIds: [ACCOUNT] });
  assert.deepEqual(prove.validateProveArgs(baseArgs({ siteId: SITE, seed: seed({ site: SITE }), rule: { ...ruleBody(), filter: { siteIds: [SITE], accountIds: [ACCOUNT] } } })).body.filter, { siteIds: [SITE] });
  assert.deepEqual(prove.validateProveArgs(baseArgs({ rule: { ...ruleBody(), filter: {} } })).body.filter, { accountIds: [ACCOUNT] });
});

test('HEC probe: sent before any rule, tagged and backdated, counted in the named scope', async () => {
  const r = await run(baseArgs(), { alertWhen: alertAfterPositives });
  const seq = ops(r.t);
  assert.ok(seq.indexOf('hecProbe') < seq.indexOf('countProbe'));
  assert.ok(seq.indexOf('countProbe') < seq.indexOf('createRule'));
  const probe = r.t.s.probes[0].events[0];
  assert.equal(probe.dtest_run, TAG);
  assert.match(probe.dl_probe, /^probe-[0-9a-f]{8}$/);
  assert.ok(r.t.s.probes[0].at - probe.time * 1000 >= 60 * 60000, 'backdated at least an hour');
  assert.equal(probe['site.id'], undefined);
  assert.equal(r.out.hecProbe.marker, probe.dl_probe);
  assert.equal(r.out.indexed, 2, 'the probe is not in the proof counts');
  // Scheduled: backdated past the lookback.
  const p = prove.validateProveArgs(baseArgs({ rule: (() => { const b = ruleBody({ queryType: 'scheduled', scheduledParams: { query: `dtest_run='${TAG}'`, runIntervalMinutes: 5, lookbackWindowMinutes: 120 } }); delete b.data.s1ql; return b; })() }));
  assert.equal(p.probeBackdateMin, 130);
});

test('HEC probe not visible in the named scope: refused after the bounded wait, no rule created', async () => {
  const clock = fakeClock();
  const t = fakeTenant(clock, { probeVisible: false });
  hook(t, clock);
  try {
    await assert.rejects(handler(baseArgs({ siteId: SITE, seed: seed({ site: SITE }), rule: { ...ruleBody(), filter: { siteIds: [SITE] } } }), {}), e => {
      assert.match(e.message, /not counted in account 1000000000000000010, site 1000000000000000020 within 3 minutes/);
      assert.match(e.message, /appears to belong to a different account or site/);
      assert.match(e.message, /probe event may have landed there/);
      assert.match(e.message, /No rule was created/);
      return true;
    });
  } finally { unhook(); }
  assert.equal(t.s.calls.filter(c => c.op === 'createRule').length, 0);
  assert.equal(t.s.sends.length, 0, 'no proof event sent');
  assert.equal(t.s.probes[0].events[0]['site.id'], SITE, 'a site proof stamps the probe with the site');
  assert.ok(clock.now() - T0 <= PROTOCOL.PROBE_MAX_MIN * 60000 + 10000);
  assert.ok(t.s.calls.filter(c => c.op === 'countProbe').length >= 10);
});

test('a throw while handling alert records (and a throwing progress callback) still cleans up', async () => {
  let explode = false;
  const trap = {
    externalId: 'ext-trap', name: `${PREFIX} Suspicious evil.exe launch`, assetName: 'host-pos.example',
    get id() { if (explode) throw new Error('synthetic alert shape failure'); return 'alert-trap'; },
  };
  const progress = ({ message }) => { if (/^await_alert/.test(message)) explode = true; throw new Error('progress sink down'); };
  const r = await run(baseArgs(), {
    alertWhen: (s, clock) => (s.positivesSentAt !== null && clock.now() >= s.positivesSentAt + 60000
      ? [Object.defineProperty(trap, 'createdAt', { value: new Date(s.positivesSentAt + 30000).toISOString(), configurable: true, enumerable: true })]
      : []),
  }, { progress });
  assert.ok(explode, 'the trap was armed');
  assert.ok(r.out.warnings.some(w => /alert records could not be read: synthetic alert shape failure/.test(w)), JSON.stringify(r.out.warnings));
  assert.equal(r.out.cleanup.remaining, 0);
  assert.ok(ops(r.t).includes('deleteRules'));
});

test('a throw in the main run after create (bad alert list) still cleans up', async () => {
  const r = await run(baseArgs(), { over: { async listAlerts() { return null.length; } } });
  assert.equal(r.out.outcome, 'ERROR');
  assert.equal(r.out.cleanup.remaining, 0);
  assert.ok(ops(r.t).includes('deleteRules'));
});

test('deadline: cleanup runs before the alert stream grace wait; stream rows are read after', async () => {
  const sd = seed({ expect: { ...seed().expect, positiveCases: 3 } });
  const r = await run(baseArgs({ seed: sd, deadlineMinutes: 5 }), {
    alertWhen: (s, clock) => (s.positivesSentAt !== null && clock.now() >= s.positivesSentAt + 30000
      ? [{ id: 'alert-0001', externalId: 'ext-0001', name: `${PREFIX} Suspicious evil.exe launch`, assetName: 'host-pos.example', createdAt: new Date(s.positivesSentAt + 20000).toISOString() }]
      : []),
    over: { async alertStreamByRule(ruleId) { this._streamCalls = (this._streamCalls || 0) + 1; return []; } },
  });
  assert.equal(r.out.deadlineReached, true, JSON.stringify(r.out.steps.slice(-6)));
  const del = r.t.s.calls.find(c => c.op === 'deleteRules');
  assert.ok(del, 'cleanup ran');
  assert.ok(r.out.timeline.cleanupDoneAt <= r.out.steps.find(x => x.step === 'alert_stream').at);
  const streamStep = r.out.steps.findIndex(x => x.step === 'alert_stream');
  const cleanStep = r.out.steps.findIndex(x => x.step === 'cleanup');
  assert.ok(cleanStep < streamStep, 'cleanup step before the stream rows');
  assert.ok(ms(r.out.steps[streamStep].at) - del.at >= 60000, 'the grace wait happened after the delete');
  assert.ok(r.out.warnings.some(w => /alert stream row yet/.test(w)));
});

test('happy path: cleanup happens before the stream rows are read', async () => {
  const r = await run(baseArgs(), { alertWhen: alertAfterPositives });
  assert.ok(opIndex(r.t, 'deleteRules') < opIndex(r.t, 'alertStreamByRule'));
  assert.equal(r.out.alerts[0].streamRecords.length, 1);
});

test('tag-prefix collision: another run whose tag starts with this one is never attributed or deleted', async () => {
  const other = [
    { id: 'alert-x', externalId: 'ext-x', name: `${PREFIX}2 Suspicious`, createdAt: new Date(T0).toISOString() },
    { id: 'alert-y', externalId: 'ext-y', name: `${PREFIX}-x Suspicious`, createdAt: new Date(T0).toISOString() },
  ];
  const clock = fakeClock();
  const t = fakeTenant(clock, { alertWhen: () => other });
  t.s.rules.push({ id: '1000000000000000002', name: `${PREFIX}2 Other run` });
  hook(t, clock);
  let out;
  try { out = JSON.parse(await handler(baseArgs(), {})); } finally { unhook(); }
  assert.equal(out.outcome, 'NO_ALERT_BY_DEADLINE', 'the other run\'s alerts neither fail the quiet period nor prove this rule');
  assert.deepEqual(out.alertIds, []);
  assert.ok(t.s.calls.filter(c => c.op === 'deleteRules').every(c => !c.arg.includes('1000000000000000002')));
  assert.ok(t.s.rules.some(r => r.id === '1000000000000000002'), 'the other run\'s rule is untouched');
  assert.equal(out.cleanup.remaining, 0);
  // The boundary rule, and attribution by rule id once known.
  assert.equal(prove.namesRun({ name: PREFIX }, PREFIX), true);
  assert.equal(prove.namesRun({ name: `${PREFIX} x` }, PREFIX), true);
  assert.equal(prove.namesRun({ name: `${PREFIX}2 x` }, PREFIX), false);
  assert.equal(prove.namesRun({ title: 'renamed', detectionSource: { ruleId: RULE_ID } }, PREFIX, RULE_ID), true);
  assert.equal(prove.namesRun({ detectionSource: { ruleId: `${RULE_ID}9` } }, PREFIX, RULE_ID), false);
});

test('queryProofQuery: | savelookup and a tag only in a comment are refused', () => {
  const v = q => prove.validateProveArgs(baseArgs({ queryProofQuery: q }));
  assert.throws(() => v(`dtest_run='${TAG}' | group n=count() by dl_case | savelookup 'x'`), /savelookup/);
  assert.throws(() => v(`dtest_run='${TAG}' | group n=count() by dl_case |savelookup "x"`), /savelookup/);
  assert.throws(() => v(`src.process.name='evil.exe' // dtest_run='${TAG}'\n| group n=count() by dl_case`), /predicate/);
  assert.throws(() => v(`src.process.name='${TAG}' | group n=count() by dl_case`), /predicate/);
  assert.throws(() => v(`xdtest_run='${TAG}' | group n=count()`), /predicate/);
  assert.equal(v(`dtest_run="${TAG}" src.process.name='evil.exe' | group n=count() by dl_case`).queryProofQuery.includes(TAG), true);
  assert.ok(v(`src.process.name='a//b' dtest_run == '${TAG}' | group n=count() by dl_case`).queryProofQuery);
});

test('a seed event carrying the probe field is refused', () => {
  const bad = seed({ phases: { negatives: { events: [] }, positives: { events: [{ ...ev('positive:x', 'h.example', 'evil.exe'), dl_probe: 'x' }] } } });
  assert.throws(() => prove.validateProveArgs(baseArgs({ seed: bad })), /dl_probe/);
});

// ─── Real operations at the wire ─────────────────────────────────────────────

function withFetch(impl) {
  const real = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, opts = {}) => {
    let body;
    try { body = typeof opts.body === 'string' ? JSON.parse(opts.body) : undefined; } catch { body = opts.body; }
    calls.push({ url: new URL(String(url)), method: opts.method || 'GET', body, headers: opts.headers });
    return impl(String(url), opts);
  };
  return { calls, restore: () => { globalThis.fetch = real; } };
}
const json = obj => new Response(JSON.stringify(obj), { status: 200, headers: { 'Content-Type': 'application/json' } });

test('real ops: enable, disable and delete send ids with accountIds and never isLegacy; reads send isLegacy=false', async () => {
  const f = withFetch(() => json({ data: { affected: 1 } }));
  try {
    const o = prove.realOps({ accountId: ACCOUNT });
    await o.enableRule(RULE_ID);
    await o.disableRule([RULE_ID]);
    await o.deleteRules([RULE_ID]);
    await o.getRule(RULE_ID);
    await o.listRulesByName(PREFIX);
  } finally { f.restore(); }
  const [en, dis, del, get, list] = f.calls;
  assert.equal(en.method, 'PUT');
  assert.equal(en.url.pathname, '/web/api/v2.1/cloud-detection/rules/enable');
  assert.deepEqual(en.body, { filter: { ids: [RULE_ID], accountIds: [ACCOUNT] } });
  assert.equal(dis.url.pathname, '/web/api/v2.1/cloud-detection/rules/disable');
  assert.deepEqual(dis.body, { filter: { ids: [RULE_ID], accountIds: [ACCOUNT] } });
  assert.equal(del.method, 'DELETE');
  assert.equal(del.url.pathname, '/web/api/v2.1/cloud-detection/rules');
  assert.deepEqual(del.body, { filter: { ids: [RULE_ID], accountIds: [ACCOUNT] } });
  for (const c of [en, dis, del]) {
    assert.ok(!JSON.stringify(c.body).includes('isLegacy'), 'no isLegacy on an action');
    assert.equal(c.url.searchParams.get('isLegacy'), null);
  }
  for (const c of [get, list]) {
    assert.equal(c.method, 'GET');
    assert.equal(c.url.searchParams.get('isLegacy'), 'false');
    assert.equal(c.url.searchParams.get('accountIds'), ACCOUNT);
  }
  assert.equal(list.url.searchParams.get('name__contains'), PREFIX);
});

test('real ops: HEC sends to the event endpoint', async () => {
  const f = withFetch(() => json({ code: 0, text: 'Success' }));
  try {
    await prove.realOps({ accountId: ACCOUNT }).hecSend(JSON.stringify(ev('positive:x', 'h.example', 'evil.exe')));
  } finally { f.restore(); }
  assert.equal(f.calls[0].url.pathname, '/services/collector/event');
  assert.equal(f.calls[0].headers['Content-Type'], 'application/json');
});

test('real ops: proof counts leave the probe out; the probe is counted with the account and site scope', async () => {
  const f = withFetch(() => json({ id: 'q1', stepsCompleted: 1, stepsTotal: 1, data: { columns: [{ name: 'n' }], values: [[1]] } }));
  try {
    await prove.realOps({ accountId: ACCOUNT, siteId: SITE }).countTag(TAG, { startTime: new Date(T0).toISOString() });
    assert.equal(await prove.realOps({ accountId: ACCOUNT, siteId: SITE }).countProbe(TAG, 'probe-0a1b2c3d', { startTime: new Date(T0).toISOString() }), 1);
  } finally { f.restore(); }
  const launches = f.calls.filter(c => c.method === 'POST' && c.url.pathname.endsWith('/sdl/v2/api/queries'));
  assert.equal(launches.length, 2);
  const [tagQ, probeQ] = launches.map(c => c.body);
  assert.match(tagQ.pq.query, new RegExp(`dtest_run='${TAG}' !\\(dl_probe = \\*\\)`));
  assert.deepEqual(tagQ.accountIds, [ACCOUNT]);
  assert.match(probeQ.pq.query, /dl_probe='probe-0a1b2c3d'/);
  assert.match(probeQ.pq.query, new RegExp(`site\\.id='${SITE}'`));
  assert.deepEqual(probeQ.accountIds, [ACCOUNT]);
});

// ─── The score script accepts the evidence ───────────────────────────────────

const SCORE = join(SKILLS_DIR, 'detection-lab', 'scripts', 'dl_prove_plan.py');
const hasPython = spawnSync('python3', ['--version']).status === 0;

test('dl_prove_plan.py score accepts the evidence record', { skip: !(hasPython && existsSync(SCORE)) && 'python3 or detection-lab/scripts not present' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'dlscore-'));
  try {
    const score = evd => {
      const file = join(dir, 'evidence.json');
      writeFileSync(file, JSON.stringify(evd));
      const p = spawnSync('python3', ['-I', SCORE, 'score', file], { encoding: 'utf8' });
      assert.ok(p.stdout, p.stderr);
      return JSON.parse(p.stdout);
    };
    const q = `dtest_run='${TAG}' src.process.name='evil.exe' | group n=count() by dl_case`;
    const good = await run(baseArgs({ queryProofQuery: q, contextColumns: ['endpoint.name'] }), { alertWhen: alertAfterPositives });
    const s = score(good.out);
    const byId = Object.fromEntries(s.checks.map(c => [c.id, c.ok]));
    assert.ok(['PROVEN', 'PROVEN_WITH_LIMITATIONS'].includes(s.verdict), JSON.stringify(s));
    for (const id of ['A1_alert_exists', 'A2_after_active', 'A3_positive_bound', 'A4_no_negative_fired', 'Q_query_proof', 'I_indexed', 'C_cleanup']) {
      assert.equal(byId[id], true, `${id}: ${JSON.stringify(s.checks.find(c => c.id === id))}`);
    }
    const neg = await run(baseArgs(), { alertWhen: s2 => (s2.negativesSentAt !== null ? [{ id: 'a-n', externalId: 'e-n', name: `${PREFIX} x`, assetName: 'host-neg.example', createdAt: new Date(s2.negativesSentAt + 1000).toISOString() }] : []) });
    assert.equal(score(neg.out).verdict, 'FAILED');
    const none = await run(baseArgs(), { alertWhen: () => [] });
    assert.equal(score(none.out).verdict, 'NOT_PROVEN');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
