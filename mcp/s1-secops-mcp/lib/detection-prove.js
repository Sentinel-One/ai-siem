/**
 * detection_prove: detection-lab's L9 alert proof as one tool call.
 *
 * The protocol is detection-lab/references/prove-it-fires.md, with the timings in
 * detection-lab/references/platform-facts.md and the constants in
 * detection-lab/scripts/dl_prove_plan.py. This module runs the same ordered steps that
 * `dl_prove_plan.py plan` prints, with the timing and the cleanup enforced in code, and returns
 * the evidence record that `dl_prove_plan.py score` reads. It never scores: the verdict comes from
 * the score script.
 *
 *   validate (no tenant call)   DLTEST- rule name carrying the run's tag, explicit account (and
 *                               optional site), the create filter rebuilt from them (any other
 *                               filter key is refused), rule lint and payload checks
 *                               (lib/save-checks.js), a seed whose events all carry
 *                               dtest_run=<tag>, timing knobs at or above the protocol minimums
 *   HEC probe (no rule yet)     one probe event (dtest_run=<tag>, dl_probe=<marker>) must be
 *                               counted in the named account (and site) within 3 minutes, or the
 *                               call is refused: the Log Write Key decides where events land
 *   First Seen baseline         ingested and indexed BEFORE the rule exists
 *   create                      lands Draft; the id is recorded first (stderr and progress, so an
 *                               interrupted run can be cleaned up by hand); never retried
 *   enable                      enabledAt recorded just before the call
 *   wait Active                 every 15 s, capped per type (events/correlation 20 min, First Seen
 *                               30, scheduled 60)
 *   negatives                   scheduled: before Active, resent only after a full lookback;
 *                               others: after Active. Then the exact tag count is polled every 10 s
 *   quiet period                negatives alone in front of the Active rule, alerts polled every
 *                               minute; measured by wall clock from the later of Active and the
 *                               negatives being indexed to the positives' send: 180 s real-time,
 *                               two runs at the proof interval for scheduled
 *   positives                   positivesSentAt recorded just before the call; correlation sends
 *                               batches oldest first, 15 s apart
 *   await alert                 every minute, up to 60 minutes after Active; resend (negatives then
 *                               positives, fresh timestamps) every 10 minutes for events and First
 *                               Seen, never inside the window for scheduled and correlation
 *   late pass (scheduled)       2 x runIntervalMinutes + 8 minutes after the first alert's detectedAt
 *   alert records               uam_get_alert per proof alert (a failure is a warning)
 *   cleanup (finally, always)   disable, delete by id with accountIds, read back by name, delete
 *                               again with only the ids still listed; a failure is reported loudly.
 *                               Also runs after an abort (signal: SIGINT / SIGTERM or the client's
 *                               notifications/cancelled), the deadline, or any throw
 *   after cleanup               alert stream rows by rule id (they land up to 8 minutes after
 *                               detection), recount (scheduled), post-run collateral (other rules'
 *                               alerts carrying the tag or a principal). Skipped after an abort
 *
 * Every external call goes through `ops` and every wait through `clock`, so the tests run the whole
 * protocol offline in seconds with fakes.
 */

import { apiGet, apiPost, apiPut, apiDelete, lrqRun, uamListAlerts, uamGetAlert } from './s1.js';
import { hecIngest } from './hec.js';
import { checkRuleWrite } from './save-checks.js';
import { lintPowerQuery, lintRefusal } from './pq-lint.js';
import { randomBytes } from 'node:crypto';

export const RULES_PATH = '/web/api/v2.1/cloud-detection/rules';
export const PROOF_PREFIX = 'DLTEST-';
export const RUN_FIELD = 'dtest_run';
export const PROBE_FIELD = 'dl_probe';
export const TAG_RE = /^[A-Za-z0-9_-]{4,64}$/;
export const RULE_TYPES = Object.freeze(['events', 'correlation', 'uebafirstseen', 'scheduled']);

/**
 * Protocol constants. Each one names where it comes from; change it there first.
 *   dl_prove_plan.py: ACTIVE_POLL_S, ACTIVE_MAX_MIN, COUNT_POLL_S (and the 10 min index poll limit),
 *     QUIET_REALTIME_S, FIRSTSEEN_HOLD_S, QUIET_SCHEDULED_RUNS, PROOF_INTERVAL_DEFAULT (dl_common.PROOF_SLOW_INTERVAL),
 *     ALERT_POLL_MIN, BUDGET_MIN, RESEND_MIN, SPACING_S, ALERT_LAND_MIN.
 *   prove-it-fires.md: the same values in "The sequence" steps 4, 5, 6 and 8 and the Timings table.
 */
export const PROTOCOL = Object.freeze({
  ACTIVE_POLL_S: 15,
  ACTIVE_MAX_MIN: Object.freeze({ events: 20, correlation: 20, uebafirstseen: 30, scheduled: 60 }),
  COUNT_POLL_S: 10,
  INDEX_MAX_MIN: 10,
  QUIET_REALTIME_S: 180,
  FIRSTSEEN_HOLD_S: 120,
  QUIET_SCHEDULED_RUNS: 2,
  PROOF_INTERVAL_DEFAULT: 5,
  ALERT_POLL_S: 60,
  ALERT_BUDGET_MIN: 60,
  RESEND_MIN: 10,
  SPACING_S: 15,
  ALERT_LAND_MIN: 8,
  CLEANUP_ROUNDS: 3,
  // Not a protocol value: after the first proof alert of a real-time rule, keep polling this many
  // more times (one per minute) so the other positive cases' alerts, which land within seconds, are
  // listed too. Scheduled rules use the late pass instead.
  SETTLE_POLLS: 2,
  MAX_DEADLINE_MIN: 240,
  MAX_ALERT_READS: 25,
  // Not protocol values: the HEC scope probe waits this long for its one event, and is placed this
  // many minutes before any scheduled lookback or correlation window (at least an hour back), so a
  // rule created later never has it in range.
  PROBE_MAX_MIN: 3,
  PROBE_BACKDATE_MIN: 10,
});

/** dl_dashboard / sdl_dashboard_validate: a query that writes a lookup table. */
export const SAVELOOKUP_RE = /\|\s*savelookup\b/i;

const WINDOWED = new Set(['scheduled', 'correlation']);

export function rulePrefix(tag) {
  const t = String(tag);
  return PROOF_PREFIX + (t.toUpperCase().startsWith(PROOF_PREFIX) ? t.slice(PROOF_PREFIX.length) : t);
}

/** dl_prove_plan.quiet_seconds: two scheduled runs at the proof interval, else 180 s. */
export function quietSecondsFor(type, intervalMin) {
  if (type === 'scheduled') return PROTOCOL.QUIET_SCHEDULED_RUNS * Number(intervalMin || PROTOCOL.PROOF_INTERVAL_DEFAULT) * 60;
  return PROTOCOL.QUIET_REALTIME_S;
}

/** dl_prove_plan.resend_seconds: the scheduled lookback, the correlation window, else 10 minutes. */
export function resendSecondsFor(type, rule) {
  if (type === 'scheduled') return Number(rule?.scheduledParams?.lookbackWindowMinutes || 60) * 60;
  if (type === 'correlation') return Number(rule?.correlationParams?.timeWindow?.windowMinutes || 60) * 60;
  return PROTOCOL.RESEND_MIN * 60;
}

/** dl_prove_plan.late_pass_seconds: (2 x interval + 8) minutes after the first alert's detectedAt. */
export function latePassSecondsFor(intervalMin) {
  return (2 * Number(intervalMin || PROTOCOL.PROOF_INTERVAL_DEFAULT) + PROTOCOL.ALERT_LAND_MIN) * 60;
}

const isoOf = ms => new Date(ms).toISOString();
const msOf = v => {
  if (v === null || v === undefined || v === '') return null;
  if (typeof v === 'number') return v > 1e17 ? v / 1e6 : v > 1e14 ? v / 1e3 : v > 1e11 ? v : v * 1000;
  if (/^\d+$/.test(String(v))) return msOf(Number(v));
  const t = Date.parse(String(v));
  return Number.isFinite(t) ? t : null;
};

class DeadlineError extends Error {}
/** Thrown by every wait once the run is aborted (signal). */
export class AbortedError extends Error {}

const abortReason = signal => {
  const r = signal?.reason;
  return r instanceof Error ? r.message : r === undefined ? 'aborted' : String(r);
};

/** True when name is this run's rule name: the prefix alone or the prefix then a space. */
export function isRunName(name, prefix) {
  const n = String(name ?? '');
  return n === prefix || n.startsWith(`${prefix} `);
}

/**
 * True when a record (alert, stream row) names this run's rule with the same boundary rule as
 * cleanup: a string value equal to the prefix or starting with "<prefix> ", or the rule id as a
 * whole value once it is known. "DLTEST-abcd" never matches "DLTEST-abcd2 ..." or "DLTEST-abcd-x".
 */
export function namesRun(record, prefix, ruleId) {
  const blob = JSON.stringify(record ?? null);
  const esc = prefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (new RegExp(`"${esc}(?: [^"]*)?"`).test(blob)) return true;
  return Boolean(ruleId) && names(ruleId, blob);
}

/** Text of a PowerQuery with // comments removed (quotes respected), for predicate checks. */
function stripComments(q) {
  let out = '';
  let quote = null;
  for (let i = 0; i < q.length; i++) {
    const c = q[i];
    if (quote) {
      out += c;
      if (c === '\\' && i + 1 < q.length) { out += q[++i]; continue; }
      if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") { quote = c; out += c; continue; }
    if (c === '/' && q[i + 1] === '/') { while (i < q.length && q[i] !== '\n') i++; out += '\n'; continue; }
    out += c;
  }
  return out;
}

// ─── Validation (no tenant call) ─────────────────────────────────────────────

function refuse(msg) { return new Error(`detection_prove refused: ${msg}`); }

function idString(v, name, { required }) {
  if (v === undefined || v === null || v === '') {
    if (required) throw refuse(`${name} is required. Name the account the user approved for a temporary proof rule; the tool never defaults to S1_SCOPE or to every account.`);
    return null;
  }
  const s = String(v).trim();
  if (s.toLowerCase() === 'all') throw refuse(`${name} "all" is not allowed: a proof runs in one test account (and optionally one site) that the user named.`);
  if (!/^\d{1,30}$/.test(s)) throw refuse(`${name} must be one numeric console id (got ${JSON.stringify(String(v)).slice(0, 60)}).`);
  return s;
}

function positiveNumber(v, name, { min, max, dflt }) {
  if (v === undefined || v === null) return dflt;
  const n = Number(v);
  if (!Number.isFinite(n)) throw refuse(`${name} must be a number.`);
  if (n < min) throw refuse(`${name} ${n} is below the protocol minimum ${min}.`);
  if (n > max) throw refuse(`${name} ${n} is above the maximum ${max}.`);
  return n;
}

function phaseEvents(seed, phase) {
  const p = seed?.phases?.[phase];
  if (p === undefined) return [];
  if (!p || !Array.isArray(p.events)) throw refuse(`seed.phases.${phase}.events must be the array dl_seed.py writes.`);
  return p.events;
}

/**
 * Check every argument and build the run plan. Throws a refusal before any tenant call.
 * Exported for the tests.
 */
export function validateProveArgs(args = {}) {
  const warnings = [];
  const accountId = idString(args.accountId, 'accountId', { required: true });
  const siteId = idString(args.siteId, 'siteId', { required: false });
  const tag = typeof args.tag === 'string' ? args.tag : '';
  if (!TAG_RE.test(tag)) throw refuse('tag must be 4 to 64 characters of [A-Za-z0-9_-], the --proof-tag given to dl_payload.py and --tag given to dl_seed.py.');
  const prefix = rulePrefix(tag);

  let body = args.rule;
  if (body && typeof body === 'object' && body.request && typeof body.request === 'object' && body.request.body) body = body.request.body;
  if (!body || typeof body !== 'object' || Array.isArray(body) || !body.data || typeof body.data !== 'object') {
    throw refuse('rule must be the create body dl_payload.py --proof-tag builds ({"data": {...}, "filter": {...}}, its request.body).');
  }
  body = JSON.parse(JSON.stringify(body));
  const rule = body.data;
  const name = String(rule.name || '');
  if (!name.startsWith(PROOF_PREFIX)) throw refuse(`the rule name must start with "${PROOF_PREFIX}" (got ${JSON.stringify(name.slice(0, 80))}). Build it with dl_payload.py --proof-tag.`);
  if (!(name === prefix || name.startsWith(`${prefix} `))) {
    throw refuse(`the rule name must start with "${prefix} ", the prefix of this run's tag, so cleanup finds exactly this run's rule (got ${JSON.stringify(name.slice(0, 80))}).`);
  }
  const type = rule.queryType;
  if (!RULE_TYPES.includes(type)) throw refuse(`queryType ${JSON.stringify(type)} is not one of ${RULE_TYPES.join(', ')}.`);

  // Scope: the create filter is always the one built from the arguments. A caller's filter may only
  // repeat it (accountIds, and siteIds for a site proof); any other key (tenant, groupIds, ...) or a
  // different id is refused, so nothing in the payload can widen or move the rule.
  const want = siteId ? { siteIds: [siteId] } : { accountIds: [accountId] };
  const f = body.filter;
  if (f !== undefined && f !== null) {
    const scopeMsg = siteId ? `site ${siteId}` : `account ${accountId}`;
    const rebuild = 'Rebuild the payload with dl_payload.py --account <id> [--site <id>] for the scope the user approved, or omit filter.';
    if (typeof f !== 'object' || Array.isArray(f)) throw refuse(`the rule's filter must be an object (got ${JSON.stringify(f).slice(0, 80)}). ${rebuild}`);
    const allowed = siteId ? ['siteIds', 'accountIds'] : ['accountIds'];
    const extra = Object.keys(f).filter(k => !allowed.includes(k));
    if (extra.length) {
      throw refuse(`the rule's filter carries ${extra.map(k => JSON.stringify(k)).join(', ')}: only ${allowed.join(' and ')} naming ${scopeMsg} may be given. ${rebuild}`);
    }
    const same = (a, b) => Array.isArray(a) && a.length === 1 && String(a[0]) === b;
    const ok = siteId ? same(f.siteIds, siteId) && (f.accountIds === undefined || same(f.accountIds, accountId))
      : same(f.accountIds, accountId);
    if (Object.keys(f).length && !ok) {
      throw refuse(`the rule's filter ${JSON.stringify(f).slice(0, 200)} does not match the scope given (${scopeMsg}). ${rebuild}`);
    }
  }
  body.filter = want;

  // The same checks s1_api_post applies to a rule create (lint and payload), with no override.
  try {
    checkRuleWrite(RULES_PATH, body, {});
  } catch (e) {
    throw refuse(`${e.message.replace(/\s*(Fix the body and send it again, or pass skipRuleChecks: true to send it unchanged\.|or pass skipLint: true[^\n]*)/g, '')} detection_prove has no override: fix the payload.`);
  }

  // Seed: the dl_seed.py output.
  const seed = args.seed;
  if (!seed || typeof seed !== 'object' || !seed.phases || typeof seed.phases !== 'object') {
    throw refuse('seed must be the dl_seed.py output (with phases.negatives and phases.positives).');
  }
  if (seed.ok === false) {
    throw refuse(`seed.ok is false (guard ${JSON.stringify(seed.guard || []).slice(0, 120)}, failedChecks ${seed.failedChecks ?? '?'}, unknownChecks ${seed.unknownChecks ?? '?'}): the seed guard, the offline predicate check and the group-key check must pass before anything is sent.`);
  }
  if (seed.enrichParser) {
    throw refuse('the seed uses the enrichment parser route (seed.enrichParser). detection_prove does not deploy parsers: run that proof step by step (sdl_put_file, wait 5 minutes, hec_ingest raw with the parser).');
  }
  if (seed.tag !== undefined && seed.tag !== tag) throw refuse(`seed.tag ${JSON.stringify(seed.tag)} is not the run's tag ${JSON.stringify(tag)}.`);
  const negatives = phaseEvents(seed, 'negatives');
  const positives = phaseEvents(seed, 'positives');
  const baseline = Array.isArray(seed?.baseline?.events) ? seed.baseline.events : [];
  if (!positives.length) throw refuse('seed.phases.positives.events is empty: there is nothing to prove.');
  if (!negatives.length) warnings.push('the seed has no negative twins: the quiet period proves nothing and A4 is judged by the alert count only.');
  for (const [label, evs] of [['negatives', negatives], ['positives', positives], ['baseline', baseline]]) {
    for (const [i, e] of evs.entries()) {
      if (!e || typeof e !== 'object' || Array.isArray(e)) throw refuse(`seed ${label} event ${i} is not an object.`);
      if (e._route === 'parser') throw refuse(`seed ${label} event ${i} is routed to the enrichment parser, which detection_prove does not deploy.`);
      if (e[PROBE_FIELD] !== undefined) throw refuse(`seed ${label} event ${i} carries ${PROBE_FIELD}, which marks the HEC scope probe and is left out of every count.`);
      if (e[RUN_FIELD] !== tag) throw refuse(`seed ${label} event ${i} carries ${RUN_FIELD}=${JSON.stringify(e[RUN_FIELD])}, not this run's tag: the rule can only see this run's events.`);
      if (msOf(e.time) === null) throw refuse(`seed ${label} event ${i} has no epoch-seconds "time" (dl_seed.py writes one; HEC /event places events by it).`);
    }
  }
  if (siteId && String(seed.site ?? '') !== siteId) {
    throw refuse(`the proof is site-scoped (site ${siteId}) but the seed stamped ${seed.site ? `site ${seed.site}` : 'no site.id'}: a site-scoped rule alerts only on events that carry its site.id. Re-run dl_seed.py with --site ${siteId}.`);
  }
  if (!siteId && seed.site) warnings.push(`the seed stamped site.id ${seed.site} but the rule is created at the account: the account rule still sees those events.`);
  if (type === 'uebafirstseen' && !baseline.length) warnings.push('a First Seen proof with no baseline events: a negative "already-seen value" case is negative only if its host saw the value before the rule activated.');
  if (type !== 'uebafirstseen' && baseline.length) warnings.push(`the seed has ${baseline.length} baseline event(s); only First Seen proofs send a baseline, so they are not sent.`);

  // Timings.
  const interval = type === 'scheduled' ? Number(rule.scheduledParams?.runIntervalMinutes || PROTOCOL.PROOF_INTERVAL_DEFAULT) : null;
  const quietNeed = quietSecondsFor(type, interval);
  const quietSeconds = positiveNumber(args.quietSeconds, 'quietSeconds', { min: quietNeed, max: 3600, dflt: quietNeed });
  const resendNeed = resendSecondsFor(type, rule);
  const resendSeconds = WINDOWED.has(type)
    ? positiveNumber(args.resendMinutes === undefined ? undefined : args.resendMinutes * 60, 'resendMinutes (in seconds)', { min: resendNeed, max: 24 * 3600, dflt: resendNeed })
    : positiveNumber(args.resendMinutes === undefined ? undefined : args.resendMinutes * 60, 'resendMinutes (in seconds)', { min: 60, max: 3600, dflt: resendNeed });
  const activeTimeoutMin = positiveNumber(args.activeTimeoutMinutes, 'activeTimeoutMinutes', { min: 1, max: 120, dflt: PROTOCOL.ACTIVE_MAX_MIN[type] });
  const alertTimeoutMin = positiveNumber(args.alertTimeoutMinutes, 'alertTimeoutMinutes', { min: 1, max: 120, dflt: PROTOCOL.ALERT_BUDGET_MIN });
  const indexTimeoutMin = positiveNumber(args.indexTimeoutMinutes, 'indexTimeoutMinutes', { min: 1, max: 30, dflt: PROTOCOL.INDEX_MAX_MIN });
  const latePassSeconds = type === 'scheduled' ? latePassSecondsFor(interval) : 0;
  const budget = (type === 'uebafirstseen' ? indexTimeoutMin + PROTOCOL.FIRSTSEEN_HOLD_S / 60 : 0) + activeTimeoutMin + 2 * indexTimeoutMin
    + quietSeconds / 60 + alertTimeoutMin + latePassSeconds / 60 + PROTOCOL.ALERT_LAND_MIN;
  const deadlineMin = positiveNumber(args.deadlineMinutes, 'deadlineMinutes', { min: 5, max: PROTOCOL.MAX_DEADLINE_MIN, dflt: Math.min(PROTOCOL.MAX_DEADLINE_MIN, Math.ceil(budget)) });

  let queryProofQuery = null;
  if (args.queryProofQuery !== undefined && args.queryProofQuery !== null) {
    if (typeof args.queryProofQuery !== 'string' || !args.queryProofQuery.trim()) throw refuse('queryProofQuery must be a non-empty PowerQuery string.');
    if (SAVELOOKUP_RE.test(args.queryProofQuery)) throw refuse('queryProofQuery writes a lookup table (| savelookup): the query proof only reads.');
    const tagPred = new RegExp(`(?<![\\w.])${RUN_FIELD}\\s*==?\\s*(['"])${tag}\\1`);
    if (!tagPred.test(stripComments(args.queryProofQuery))) {
      throw refuse(`queryProofQuery must filter on the run's tag with a predicate (${RUN_FIELD}='${tag}'), outside any comment.`);
    }
    const r = lintRefusal(lintPowerQuery(args.queryProofQuery));
    if (r) throw refuse(`queryProofQuery: ${r}`);
    queryProofQuery = args.queryProofQuery;
  }

  let seedAnchorMs = null;
  if (args.seedNowNs !== undefined && args.seedNowNs !== null) {
    if (!/^\d{16,20}$/.test(String(args.seedNowNs))) throw refuse('seedNowNs must be the --now-ns value given to dl_seed.py (epoch nanoseconds).');
    seedAnchorMs = Number(BigInt(String(args.seedNowNs)) / 1000000n);
  } else {
    seedAnchorMs = Math.max(...[...negatives, ...positives].map(e => msOf(e.time)));
  }

  return {
    accountId, siteId, tag, prefix, body, rule, type, name,
    seed, negatives, positives, baseline: type === 'uebafirstseen' ? baseline : [],
    seedAnchorMs,
    interval,
    lookbackMin: type === 'scheduled' ? Number(rule.scheduledParams?.lookbackWindowMinutes || 60) : null,
    disableStreaksLogic: type === 'scheduled' ? rule.scheduledParams?.disableStreaksLogic === true : undefined,
    quietNeed, quietSeconds, resendSeconds, activeTimeoutMin, alertTimeoutMin, indexTimeoutMin, latePassSeconds, deadlineMin,
    queryProofQuery,
    probeBackdateMin: Math.max(60, type === 'scheduled' ? Number(rule.scheduledParams?.lookbackWindowMinutes || 60) : 0,
      type === 'correlation' ? Number(rule.correlationParams?.timeWindow?.windowMinutes || 60) : 0) + PROTOCOL.PROBE_BACKDATE_MIN,
    contextColumns: Array.isArray(args.contextColumns) ? args.contextColumns.map(String) : null,
    fieldGate: args.fieldGate && typeof args.fieldGate === 'object' ? args.fieldGate : null,
    warnings,
  };
}

// ─── Events ──────────────────────────────────────────────────────────────────

/** Copy events with every time moved by deltaMs: `time` (epoch seconds) and `timestamp` (ns string). */
export function restamp(events, deltaMs) {
  const d = Math.round(deltaMs);
  return events.map(e => {
    const o = { ...e };
    delete o._route;
    const t = msOf(o.time);
    if (t !== null) o.time = Math.round(t + d) / 1000;
    if (o.timestamp !== undefined && /^\d+$/.test(String(o.timestamp))) o.timestamp = String(BigInt(String(o.timestamp)) + BigInt(d) * 1000000n);
    return o;
  });
}

const line = e => JSON.stringify(e);

/** dl_seed.batched: events grouped by event time, oldest first, one logContent per group. */
export function batchesOf(events) {
  const groups = new Map();
  for (const e of events) {
    const k = msOf(e.time);
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(e);
  }
  return [...groups.keys()].sort((a, b) => a - b).map(k => groups.get(k).map(line).join('\n'));
}

// ─── Real tenant operations ──────────────────────────────────────────────────

const STREAM_COLUMNS = 'time, finding_info.uid, finding_info.title, finding_info.analytic.uid, resources';

/** The tenant calls the run makes. Tests replace this object. */
export function realOps({ accountId, siteId = null }) {
  const acct = { accountIds: [accountId] };
  const scope = accountId;
  const probeScope = siteId ? `${accountId}:${siteId}` : accountId;
  const rows = r => Array.isArray(r?.rows) ? r.rows : [];
  return {
    async createRule(body) {
      const r = await apiPost(RULES_PATH, body);
      const id = r?.data?.id;
      if (id === undefined || id === null || id === '') throw new Error(`rule create returned no data.id: ${JSON.stringify(r).slice(0, 300)}`);
      return String(id);
    },
    // isLegacy is a listing parameter only: never sent on enable, disable or delete (400 Unknown field).
    async enableRule(id) { return apiPut(`${RULES_PATH}/enable`, { filter: { ids: [id], ...acct } }); },
    async disableRule(ids) { return apiPut(`${RULES_PATH}/disable`, { filter: { ids, ...acct } }); },
    async deleteRules(ids) { return apiDelete(RULES_PATH, { filter: { ids, ...acct } }); },
    async getRule(id) {
      const r = await apiGet(RULES_PATH, { isLegacy: false, ids: id, accountIds: accountId });
      return Array.isArray(r?.data) ? r.data[0] || null : null;
    },
    async listRulesByName(prefix) {
      const r = await apiGet(RULES_PATH, { isLegacy: false, name__contains: prefix, accountIds: accountId, limit: 1000 });
      return Array.isArray(r?.data) ? r.data : [];
    },
    async hecSend(logContent) { return hecIngest(logContent, { endpoint: 'event' }); },
    // The scope probe carries dl_probe and is left out of every proof count.
    async countTag(tag, { startTime }) {
      const r = await lrqRun(`${RUN_FIELD}='${tag}' !(${PROBE_FIELD} = *) | group n=count()`, { startTime, scope, maxRows: 10 });
      const n = rows(r)[0]?.n;
      return n === undefined || n === null ? 0 : Number(n);
    },
    // Counted in the named account, and the site when one is given (lrqRun adds the site.id term).
    async countProbe(tag, marker, { startTime }) {
      const r = await lrqRun(`${RUN_FIELD}='${tag}' ${PROBE_FIELD}='${marker}' | group n=count()`, { startTime, scope: probeScope, maxRows: 10 });
      const n = rows(r)[0]?.n;
      return n === undefined || n === null ? 0 : Number(n);
    },
    async listAlerts(prefix, sinceIso) {
      const r = await uamListAlerts({ searchText: prefix, startTime: sinceIso, first: 50, scope: { scopeIds: [accountId], scopeType: 'ACCOUNT' } });
      return Array.isArray(r?.alerts) ? r.alerts : [];
    },
    async getAlert(id) { return uamGetAlert(id); },
    async alertStreamByRule(ruleId, sinceIso) {
      return rows(await lrqRun(`dataSource.name='alert' finding_info.analytic.uid='${ruleId}' | columns ${STREAM_COLUMNS}`, { startTime: sinceIso, scope, maxRows: 1000 }));
    },
    async alertStreamByTitle(prefix, sinceIso) {
      return rows(await lrqRun(`dataSource.name='alert' finding_info.title contains '${prefix}' | columns ${STREAM_COLUMNS}`, { startTime: sinceIso, scope, maxRows: 1000 }));
    },
    async otherAlerts(sinceIso) {
      return rows(await lrqRun(`dataSource.name='alert' !(finding_info.title contains '${PROOF_PREFIX}') | columns ${STREAM_COLUMNS}`, { startTime: sinceIso, scope, maxRows: 1000 }));
    },
    async runQuery(query, { startTime }) { return rows(await lrqRun(query, { startTime, scope, maxRows: 1000 })); },
  };
}

/** Wall clock. sleep rejects at once when the signal aborts. */
export const realClock = Object.freeze({
  now: () => Date.now(),
  sleep: (ms, signal) => new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new AbortedError(abortReason(signal))); return; }
    const onAbort = () => { clearTimeout(t); reject(new AbortedError(abortReason(signal))); };
    const t = setTimeout(() => { signal?.removeEventListener?.('abort', onAbort); resolve(); }, Math.max(0, ms));
    signal?.addEventListener?.('abort', onAbort, { once: true });
  }),
});

const stderrLog = msg => { try { process.stderr.write(`[s1-secops-mcp] ${msg}\n`); } catch { /* best effort */ } };

/**
 * HEC scope probe, before any rule exists: one event tagged with the run and a probe marker, counted
 * in the named account (and site). The Log Write Key decides which account HEC events land in, so a
 * key for another account would put every proof event out of the rule's sight. Throws a refusal when
 * the probe is not counted within PROBE_MAX_MIN. Returns the probe record for the evidence.
 */
export async function probeHecScope(plan, { ops, clock = realClock, signal, progress, marker } = {}) {
  const P = PROTOCOL;
  const m = marker || `probe-${randomBytes(4).toString('hex')}`;
  const sentMs = clock.now();
  const eventMs = sentMs - plan.probeBackdateMin * 60000;
  const ev = { [RUN_FIELD]: plan.tag, [PROBE_FIELD]: m, dl_case: 'probe:hec-scope', time: eventMs / 1000, ...(plan.siteId ? { 'site.id': plan.siteId } : {}) };
  const scopeText = plan.siteId ? `account ${plan.accountId}, site ${plan.siteId}` : `account ${plan.accountId}`;
  const tell = msg => { try { progress?.({ message: msg }); } catch { /* best effort */ } };
  if (signal?.aborted) throw new AbortedError(abortReason(signal));
  await ops.hecSend(JSON.stringify(ev));
  tell(`hec_probe: sent ${m}, waiting up to ${P.PROBE_MAX_MIN} min for it in ${scopeText}`);
  const until = sentMs + P.PROBE_MAX_MIN * 60000;
  const window = { startTime: isoOf(eventMs - 3600000) };
  let n = 0;
  for (;;) {
    n = await ops.countProbe(plan.tag, m, window);
    if (n >= 1) {
      const rec = { marker: m, sentAt: isoOf(sentMs), eventTime: isoOf(eventMs), seenAt: isoOf(clock.now()), waitedSeconds: Math.round((clock.now() - sentMs) / 1000), scope: scopeText };
      tell(`hec_probe: counted in ${scopeText} after ${rec.waitedSeconds} s`);
      return rec;
    }
    if (clock.now() + P.COUNT_POLL_S * 1000 > until) break;
    if (signal?.aborted) throw new AbortedError(abortReason(signal));
    await clock.sleep(P.COUNT_POLL_S * 1000, signal);
    if (signal?.aborted) throw new AbortedError(abortReason(signal));
  }
  throw refuse(`the HEC scope probe (${RUN_FIELD}='${plan.tag}' ${PROBE_FIELD}='${m}') was not counted in ${scopeText} within ${P.PROBE_MAX_MIN} minutes. `
    + `The Log Write Key (S1_HEC_TOKEN) appears to belong to a different account or site, so the proof events would land where the rule cannot see them; the probe event may have landed there. `
    + 'No rule was created. Store a Log Write Key for the approved test account (or check that ingest is healthy) and run again.');
}

// ─── Scoring helpers (reported, never a verdict) ─────────────────────────────

/** dl_prove_plan._names: ident appears in blob as a whole value. */
function names(ident, blob) {
  if (!ident) return false;
  const esc = String(ident).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(?<![\\w.-])${esc}(?![\\w-])`).test(blob);
}

/** dl_prove_plan.collateral, ported: other rules' alerts carrying the tag or a seeded principal. */
export function collateral({ tag, ruleId, otherAlerts, expect, caseAssets }) {
  const endpointKeys = new Set();
  for (const a of Object.values(caseAssets || {})) for (const k of ['name', 'agentId', 'assetId', 'agentUuid']) if (a?.[k]) endpointKeys.add(String(a[k]));
  const seeded = new Set([...(expect?.positivePrincipals || []), ...(expect?.negativePrincipals || [])].filter(Boolean).map(String).filter(x => !endpointKeys.has(x)));
  for (const a of Object.values(caseAssets || {})) if (a?.principal) seeded.add(String(a.principal));
  const hits = [];
  const endpointHits = [];
  for (const row of otherAlerts || []) {
    if (ruleId && String(row['finding_info.analytic.uid']) === String(ruleId)) continue;
    const blob = JSON.stringify(row);
    const item = { uid: row['finding_info.uid'] ?? null, title: row['finding_info.title'] ?? null };
    if ((tag && blob.includes(tag)) || [...seeded].some(k => names(k, blob))) hits.push(item);
    else if ([...endpointKeys].some(k => names(k, blob))) endpointHits.push(item);
  }
  return { collateralAlerts: hits, endpointAlertsInWindow: endpointHits };
}

/** Per-case view of the run: which positives an alert names, which negatives fired. Not a verdict. */
export function caseVerdicts({ caseIds, proofAlerts, quietAlerts }) {
  const blobs = proofAlerts.map(a => JSON.stringify(a));
  const quietBlobs = quietAlerts.map(a => JSON.stringify(a));
  const entries = Object.entries(caseIds || {});
  const anyNamed = entries.some(([, ids]) => (ids || []).some(i => blobs.some(b => names(i, b))));
  const positives = [];
  const negatives = [];
  for (const [c, ids] of entries) {
    const named = (ids || []).some(i => blobs.some(b => names(i, b)));
    const namedQuiet = (ids || []).some(i => quietBlobs.some(b => names(i, b)));
    if (String(c).startsWith('positive')) {
      positives.push(named ? { case: c, alerted: true, how: 'an alert names one of its seeded identifiers' }
        : !proofAlerts.length ? { case: c, alerted: false, how: 'no proof alert' }
          : anyNamed ? { case: c, alerted: false, how: 'alerts name other cases, none names this one' }
            : { case: c, alerted: null, how: 'the alerts carry no seeded identifiers: attributed by time only (all newer than the positives\' send); the score decides' });
    } else if (String(c).startsWith('negative')) {
      negatives.push(named || namedQuiet ? { case: c, fired: true, how: 'an alert names one of its seeded identifiers' }
        : quietAlerts.length ? { case: c, fired: null, how: 'an alert arrived while only the negatives were present: a negative fired, which one is not on the alert' }
          : { case: c, fired: false, how: 'no alert names it and the quiet period stayed silent' });
    }
  }
  return { positives, negatives };
}

// ─── The run ─────────────────────────────────────────────────────────────────

/**
 * Run the proof. Never throws for a failed step: the error is recorded in the evidence and cleanup
 * still runs, in a finally, once the create has been attempted. `signal` aborts the run: every wait
 * throws at once, cleanup runs, and the reads after cleanup are skipped. Returns { evidence, cleanupOk }.
 */
export async function runProof(plan, { ops, clock = realClock, progress, signal, log = stderrLog, probe = null } = {}) {
  const P = PROTOCOL;
  const startedAt = clock.now();
  const deadlineAt = startedAt + plan.deadlineMin * 60000;
  let tick = 0;
  const steps = [];
  const note = (step, detail, ok = true) => {
    const at = isoOf(clock.now());
    steps.push({ step, at, ok, ...(detail ? { detail } : {}) });
    tick += 1;
    try { progress?.({ progress: tick, message: `${step}${detail ? `: ${detail}` : ''}` }); } catch { /* progress is best effort */ }
  };
  const aborted = () => Boolean(signal?.aborted);
  const checkAbort = () => { if (aborted()) throw new AbortedError(abortReason(signal)); };
  const remainingMs = () => deadlineAt - clock.now();
  const wait = async ms => {
    checkAbort();
    if (remainingMs() <= 0) throw new DeadlineError(`the overall deadline (${plan.deadlineMin} min) passed`);
    await clock.sleep(Math.min(ms, Math.max(0, remainingMs())), signal);
    checkAbort();
  };

  const ev = {
    tag: plan.tag,
    type: plan.type,
    evidenceKind: 'simulated',
    scope: { accountId: plan.accountId, ...(plan.siteId ? { siteId: plan.siteId } : {}) },
    ruleName: plan.name,
    ruleId: null,
    enabledAt: null,
    ruleActiveAt: null,
    timeline: { startedAt: isoOf(startedAt) },
    protocol: {
      quietSecondsRequired: plan.quietNeed, quietSecondsTarget: plan.quietSeconds,
      resendSeconds: plan.resendSeconds, activeTimeoutMinutes: plan.activeTimeoutMin,
      alertTimeoutMinutes: plan.alertTimeoutMin, indexTimeoutMinutes: plan.indexTimeoutMin,
      deadlineMinutes: plan.deadlineMin, ...(plan.type === 'scheduled' ? { latePassSeconds: plan.latePassSeconds } : {}),
    },
    ...(probe ? { hecProbe: probe } : {}),
    expect: { ...(plan.seed.expect || {}), ruleType: plan.seed.expect?.ruleType || plan.type },
    expectDevice: plan.seed.expectDevice === true,
    caseAssets: plan.seed.caseAssets || {},
    baselineEvents: 0,
    eventsPerSend: plan.negatives.length + plan.positives.length,
    eventsByPhase: { negatives: plan.negatives.length, positives: plan.positives.length },
    sendsByPhase: { negatives: 0, positives: 0 },
    sends: 0,
    ingested: 0,
    indexed: null,
    staging: {},
    alerts: [],
    ...(plan.type === 'scheduled' ? { runIntervalMinutes: plan.interval, disableStreaksLogic: plan.disableStreaksLogic } : {}),
    ...(plan.fieldGate ? { fieldGate: plan.fieldGate } : {}),
    ...(plan.contextColumns ? { contextColumns: plan.contextColumns } : {}),
    warnings: [...plan.warnings],
    steps,
  };

  let minSentMs = null;
  const sendSet = async (phase, events) => {
    // Fresh timestamps on every send, relative offsets kept: the newest event of the seed lands now.
    const delta = clock.now() - plan.seedAnchorMs;
    const stamped = restamp(events, delta);
    for (const e of stamped) { const t = msOf(e.time); if (t !== null && (minSentMs === null || t < minSentMs)) minSentMs = t; }
    const ordered = plan.type === 'correlation' && phase !== 'baseline';
    const parts = ordered ? batchesOf(stamped) : [stamped.map(line).join('\n')];
    for (const [i, content] of parts.entries()) {
      if (i > 0) await wait(P.SPACING_S * 1000);
      checkAbort();
      await ops.hecSend(content);
    }
    ev.ingested += events.length;
    return parts.length;
  };
  const sendPhase = async phase => {
    const events = phase === 'negatives' ? plan.negatives : plan.positives;
    if (!events.length) return;
    const at = clock.now();
    const calls = await sendSet(phase, events);
    ev.sendsByPhase[phase] += 1;
    ev.sends = Math.max(ev.sendsByPhase.negatives, ev.sendsByPhase.positives);
    (ev.timeline[`${phase}SentAt`] ||= []).push(isoOf(at));
    note(`ingest_${phase}`, `${events.length} event(s) in ${calls} HEC call(s), send ${ev.sendsByPhase[phase]}`);
    return at;
  };
  const expectedCount = () => ev.baselineEvents
    + plan.negatives.length * ev.sendsByPhase.negatives + plan.positives.length * ev.sendsByPhase.positives;
  const countWindow = () => ({ startTime: isoOf((minSentMs ?? clock.now()) - 2 * 3600000) });
  const waitIndexed = async (step, expected) => {
    const until = clock.now() + plan.indexTimeoutMin * 60000;
    let n = null;
    for (;;) {
      checkAbort();
      n = await ops.countTag(plan.tag, countWindow());
      if (n >= expected) { note(step, `indexed ${n} of ${expected}`); return { n, at: clock.now(), timedOut: false }; }
      if (clock.now() + P.COUNT_POLL_S * 1000 > until) break;
      await wait(P.COUNT_POLL_S * 1000);
    }
    note(step, `indexed ${n} of ${expected} after ${plan.indexTimeoutMin} min`, false);
    ev.warnings.push(`${step}: only ${n} of ${expected} events were indexed within ${plan.indexTimeoutMin} minutes`);
    return { n, at: clock.now(), timedOut: true };
  };
  // Attribution uses the cleanup boundary rule (the prefix alone or the prefix then a space), or the
  // rule id once known, so another run whose tag starts with this one is never counted.
  const mine = list => (list || []).filter(a => namesRun(a, plan.prefix, ev.ruleId));
  const alertKey = a => String(a?.id ?? a?.externalId ?? JSON.stringify(a));
  const seen = new Map();
  const pollAlerts = async () => {
    checkAbort();
    const list = mine(await ops.listAlerts(plan.prefix, ev.enabledAt));
    for (const a of list) if (!seen.has(alertKey(a))) seen.set(alertKey(a), a);
    return list;
  };

  let runError = null;
  let negativeFired = false;
  let quietAlerts = [];
  let activeAtMs = null;
  let positivesAtMs = null;
  let createAttempted = false;
  const recordError = e => {
    if (e?.expected) return;
    runError = String(e?.message || e).slice(0, 1000);
    if (e instanceof DeadlineError) ev.deadlineReached = true;
    if (e instanceof AbortedError) ev.aborted = { reason: runError, at: isoOf(clock.now()) };
    note(e instanceof AbortedError ? 'aborted' : 'error', runError, false);
  };

  const cleanup = { attempted: false, disabled: null, rounds: [], errors: [], remaining: null, remainingIds: [] };
  try {
    // 1. First Seen baseline: in and indexed before the rule exists.
    if (plan.baseline.length) {
      await sendSet('baseline', plan.baseline);
      ev.baselineEvents = plan.baseline.length;
      ev.timeline.baselineSentAt = isoOf(clock.now());
      note('ingest_baseline', `${plan.baseline.length} event(s)`);
      const r = await waitIndexed('wait_baseline_indexed', plan.baseline.length);
      ev.timeline.baselineIndexedAt = isoOf(r.at);
      if (r.timedOut) throw new Error('the First Seen baseline was not indexed: a baseline value the rule cannot see at activation counts as new, so the proof would be invalid');
    }
    checkAbort();

    // 2. Create. From here on cleanup runs in the finally, whatever happens.
    createAttempted = true;
    try {
      // 2a. The id is recorded before anything else, and logged so an interrupted run can be cleaned up by hand.
      try {
        ev.ruleId = await ops.createRule(plan.body);
        ev.timeline.created = isoOf(clock.now());
        log(`detection_prove created temporary rule ${ev.ruleId}. If this run is interrupted before its cleanup, delete it: DELETE /web/api/v2.1/cloud-detection/rules {"filter":{"ids":["${ev.ruleId}"]}}`);
        note('create', `rule ${ev.ruleId} (Draft). If this run is interrupted before cleanup, delete rule ${ev.ruleId} by hand`);
      } catch (e) {
        ev.createError = String(e.message || e).slice(0, 500);
        note('create', ev.createError, false);
        // A lost response can still have created the rule: find it by name so cleanup removes it.
        try {
          const found = (await ops.listRulesByName(plan.prefix)).filter(r => String(r?.name || '') === plan.name);
          if (found.length) {
            ev.ruleId = String(found[0].id);
            ev.recoveredRuleIds = found.map(r => String(r.id));
            log(`detection_prove found temporary rule(s) ${ev.recoveredRuleIds.join(', ')} after a lost create response; cleanup deletes them`);
            note('create_recovered', `the create response was lost but ${found.length} rule(s) named ${plan.name} exist: adopted for cleanup (${ev.recoveredRuleIds.join(', ')})`);
          }
        } catch (e2) { ev.warnings.push(`create read-back failed: ${e2.message}`); }
        throw new Error(`rule create failed: ${ev.createError}`);
      }
      if (!/^\d+$/.test(ev.ruleId)) throw new Error(`rule create returned a non-numeric id ${JSON.stringify(ev.ruleId)}`);
      checkAbort();

      // 3. Enable; enabledAt just before the call.
      const enabledMs = clock.now();
      ev.enabledAt = isoOf(enabledMs);
      const en = await ops.enableRule(ev.ruleId);
      const affected = en?.data?.affected;
      if (affected !== undefined && Number(affected) !== 1) throw new Error(`enable returned affected=${affected}, expected 1`);
      ev.timeline.enabled = ev.enabledAt;
      note('enable', `affected ${affected ?? '?'}`);

      // 4. Scheduled: the negatives go in before Active, once, and again only after a full lookback.
      let lastNegMs = null;
      if (plan.type === 'scheduled') lastNegMs = await sendPhase('negatives');

      // 5. Wait for Active.
      const activeUntil = enabledMs + plan.activeTimeoutMin * 60000;
      let status = null;
      for (;;) {
        checkAbort();
        const r = await ops.getRule(ev.ruleId);
        status = r?.status ?? null;
        if (status === 'Active') break;
        if (r?.statusReason) ev.lastStatusReason = r.statusReason;
        if (clock.now() + P.ACTIVE_POLL_S * 1000 > activeUntil) {
          throw new Error(`the rule did not reach Active within ${plan.activeTimeoutMin} min (last status ${status}${r?.statusReason ? `, ${r.statusReason}` : ''})`);
        }
        if (plan.type === 'scheduled' && lastNegMs !== null && plan.negatives.length && clock.now() - lastNegMs >= plan.lookbackMin * 60000) {
          lastNegMs = await sendPhase('negatives');
          ev.warnings.push('the scheduled rule was still Activating a full lookback after the negatives were sent: they were sent again (the earlier copy left the window)');
        }
        await wait(P.ACTIVE_POLL_S * 1000);
      }
      activeAtMs = clock.now();
      ev.ruleActiveAt = isoOf(activeAtMs);
      ev.timeline.active = ev.ruleActiveAt;
      note('wait_active', `Active ${Math.round((activeAtMs - enabledMs) / 1000)} s after enable`);

      // 5a. A First Seen rule can miss an event sent in its first minute or two as Active. A negative sent then would
      //     stay silent whether or not the rule is right, so hold before sending anything.
      if (plan.type === 'uebafirstseen') {
        await wait(P.FIRSTSEEN_HOLD_S * 1000);
        note('hold_active', `${P.FIRSTSEEN_HOLD_S} s after Active before the first event`);
      }

      // 6. Negatives alone (real-time types send them now), then the exact indexed count.
      if (plan.type !== 'scheduled') await sendPhase('negatives');
      const negIdx = await waitIndexed('wait_indexed', expectedCount());
      ev.staging.negativesIndexedAt = isoOf(negIdx.at);
      if (negIdx.timedOut) ev.staging.negativesIndexTimedOut = true;

      // 7. Quiet period, measured by wall clock from the later of Active and the negatives being indexed.
      const quietFrom = Math.max(activeAtMs, negIdx.at);
      ev.staging.quietFrom = isoOf(quietFrom);
      for (;;) {
        const list = await pollAlerts();
        if (list.length) { negativeFired = true; quietAlerts = list; break; }
        const left = quietFrom + plan.quietSeconds * 1000 - clock.now();
        if (left <= 0) break;
        await wait(Math.min(left, P.ALERT_POLL_S * 1000));
      }
      if (negativeFired) {
        ev.staging.quietSeconds = Math.round((clock.now() - quietFrom) / 1000);
        ev.alerts = quietAlerts;
        note('quiet', `${quietAlerts.length} alert(s) while only the negatives were present: a negative twin fired, the proof fails; positives not sent`, false);
        throw Object.assign(new Error('a negative twin raised an alert during the quiet period'), { expected: true });
      }

      // 8. Positives. positivesSentAt is taken just before the call and the quiet period is checked
      //    against it from timestamps, so a short sleep can never pass for a full quiet period.
      let pAt = clock.now();
      if (pAt - quietFrom < plan.quietSeconds * 1000) { await wait(plan.quietSeconds * 1000 - (pAt - quietFrom)); pAt = clock.now(); }
      positivesAtMs = pAt;
      ev.staging.positivesSentAt = isoOf(pAt);
      ev.staging.quietSeconds = Math.round((pAt - quietFrom) / 1000 * 1000) / 1000;
      ev.staging.quietSecondsRequired = plan.quietNeed;
      note('quiet', `${ev.staging.quietSeconds} s with only the negatives present (need ${plan.quietNeed})`);
      let lastSendMs = await sendPhase('positives');
      const allIdx = await waitIndexed('wait_indexed_all', expectedCount());
      ev.indexed = allIdx.n;
      ev.sendsAtIndexCheck = ev.sends;
      ev.sendsByPhaseAtIndexCheck = { ...ev.sendsByPhase };

      // Optional query proof: the rule body scoped to the tag, after the positives are indexed.
      if (plan.queryProofQuery) {
        try {
          const rows = await ops.runQuery(plan.queryProofQuery, countWindow());
          const pos = rows.filter(r => String(r?.dl_case ?? '').startsWith('positive'));
          const neg = rows.filter(r => String(r?.dl_case ?? '').startsWith('negative'));
          const hasCase = rows.some(r => r && 'dl_case' in r);
          ev.queryProof = hasCase
            ? { positiveRows: pos.length, negativeRows: neg.length, positiveRowsSample: pos.slice(0, 5) }
            : { rows: rows.length, note: 'the query returns no dl_case column, so rows cannot be split into positive and negative cases', positiveRowsSample: rows.slice(0, 5) };
          note('query_proof', hasCase ? `positive rows ${pos.length}, negative rows ${neg.length}` : `${rows.length} row(s), no dl_case column`);
        } catch (e) {
          ev.queryProofError = String(e.message || e).slice(0, 400);
          note('query_proof', ev.queryProofError, false);
        }
      }

      // 9. Await the alert: every minute, up to alertTimeoutMinutes after Active, resending when due.
      const alertUntil = activeAtMs + plan.alertTimeoutMin * 60000;
      let firstAlert = null;
      let settle = 0;
      const proofAlerts = () => [...seen.values()].filter(a => (msOf(a.createdAt ?? a.detectedAt) ?? 0) >= positivesAtMs);
      for (;;) {
        await pollAlerts();
        const got = proofAlerts();
        if (got.length && !firstAlert) {
          firstAlert = got.slice().sort((a, b) => (msOf(a.createdAt) ?? 0) - (msOf(b.createdAt) ?? 0))[0];
          ev.timeline.firstAlertAt = isoOf(clock.now());
          note('await_alert', `first proof alert ${firstAlert.id ?? firstAlert.externalId}`);
        }
        if (firstAlert) {
          const cases = Number(plan.seed.expect?.positiveCases || 1);
          if (plan.type === 'scheduled' || got.length >= cases || settle >= P.SETTLE_POLLS) break;
          settle += 1;
        }
        if (clock.now() >= alertUntil) break;
        if (!firstAlert && clock.now() - lastSendMs >= plan.resendSeconds * 1000) {
          await sendPhase('negatives');
          lastSendMs = await sendPhase('positives');
          continue;
        }
        await wait(Math.min(P.ALERT_POLL_S * 1000, Math.max(1000, alertUntil - clock.now())));
      }
      if (!firstAlert) {
        // The list can hide alerts on a scope or filter mismatch: read the alert stream directly.
        checkAbort();
        const rows = (await ops.alertStreamByTitle(plan.prefix, ev.enabledAt)).filter(r => isRunName(r['finding_info.title'], plan.prefix));
        if (rows.length) {
          ev.alertsFromStreamFallback = rows.length;
          for (const row of rows) seen.set(String(row['finding_info.uid']), { externalId: row['finding_info.uid'], name: row['finding_info.title'], time: row.time, streamRecords: [row] });
          note('await_alert', `no alert in the UAM list, ${rows.length} in the alert stream`, false);
        } else {
          note('await_alert', `no proof alert within ${plan.alertTimeoutMin} min of Active`, false);
        }
      }

      // 10. Scheduled late pass: later runs can raise further alerts.
      if (plan.type === 'scheduled' && firstAlert) {
        const detected = msOf(firstAlert.detectedAt ?? firstAlert.createdAt) ?? clock.now();
        const until = detected + plan.latePassSeconds * 1000;
        while (clock.now() < until) {
          await wait(Math.min(P.ALERT_POLL_S * 1000, until - clock.now()));
          await pollAlerts();
        }
        note('late_pass', `held ${plan.latePassSeconds} s after the first alert's detectedAt`);
      }
    } catch (e) {
      recordError(e);
    }

    // Alert records: the full alert per proof alert (bounded). Skipped after an abort; a failure
    // here is a warning, never a reason to skip cleanup.
    if (!aborted()) {
      try {
        const proof = [...seen.values()];
        if (proof.length) {
          const read = [];
          for (const a of proof.slice(0, P.MAX_ALERT_READS)) {
            let full = a;
            if (a?.id) { try { full = { ...a, ...(await ops.getAlert(a.id) || {}) }; } catch (e) { full = { ...a, readError: String(e.message || e).slice(0, 200) }; } }
            read.push(full);
          }
          if (proof.length > P.MAX_ALERT_READS) ev.warnings.push(`${proof.length} proof alerts; only the first ${P.MAX_ALERT_READS} were read back`);
          ev.alerts = read;
          note('alert_records', `${ev.alerts.length} alert(s) read back`);
        }
      } catch (e) {
        ev.warnings.push(`alert records could not be read: ${String(e?.message || e).slice(0, 300)}`);
      }
    }
  } catch (e) {
    // Only the steps before the create can land here (baseline, an abort before create).
    recordError(e);
  } finally {
    // Cleanup: always once the create was attempted, even after a failure, an abort or the deadline.
    // Disable, delete by id with accountIds, read back by name, delete again with only the ids still
    // listed (an id already gone makes the call 400).
    if (createAttempted) await runCleanup();
    else { cleanup.remaining = 0; cleanup.skipped = 'no rule was created'; }
    cleanup.deleted = cleanup.remaining === 0;
    cleanup.ok = cleanup.remaining === 0;
    ev.cleanup = cleanup;
    ev.timeline.cleanupDoneAt = isoOf(clock.now());
    if (createAttempted) {
      note('cleanup', cleanup.ok ? `no ${plan.prefix} rule remains` : `CLEANUP FAILED: remaining ${cleanup.remaining ?? 'unknown'} ${JSON.stringify(cleanup.remainingIds)}`, cleanup.ok);
      if (!cleanup.ok) log(`detection_prove CLEANUP FAILED: temporary rule(s) ${cleanup.remainingIds.length ? cleanup.remainingIds.join(', ') : (ev.ruleId || 'unknown')} may remain; delete by id`);
      else if (ev.ruleId) log(`detection_prove deleted temporary rule ${ev.ruleId}`);
    }
  }

  async function runCleanup() {
    ev.timeline.cleanupStartedAt = isoOf(clock.now());
    let ids = [...new Set([ev.ruleId, ...(ev.recoveredRuleIds || [])].filter(Boolean))];
    try {
      if (!ids.length) {
        // No id: a create that failed before answering. Read back by name to be sure nothing is left.
        const listed = (await ops.listRulesByName(plan.prefix)).filter(r => isRunName(r?.name, plan.prefix));
        ids = listed.map(r => String(r.id));
        if (ids.length) cleanup.foundByName = ids;
      }
      if (ids.length) {
        cleanup.attempted = true;
        try { await ops.disableRule(ids); cleanup.disabled = true; } catch (e) { cleanup.disabled = false; cleanup.errors.push(`disable: ${String(e.message || e).slice(0, 300)}`); }
        let pending = ids;
        for (let round = 1; round <= P.CLEANUP_ROUNDS && pending.length; round++) {
          const r = { round, ids: pending };
          try { const d = await ops.deleteRules(pending); r.affected = d?.data?.affected ?? null; } catch (e) { r.error = String(e.message || e).slice(0, 300); cleanup.errors.push(`delete round ${round}: ${r.error}`); }
          try {
            const listed = (await ops.listRulesByName(plan.prefix)).filter(x => isRunName(x?.name, plan.prefix));
            pending = listed.map(x => String(x.id));
            r.remainingAfter = pending.length;
          } catch (e) {
            r.readBackError = String(e.message || e).slice(0, 300);
            cleanup.errors.push(`read-back round ${round}: ${r.readBackError}`);
            pending = null;
          }
          cleanup.rounds.push(r);
          if (pending === null) break;
        }
        cleanup.remaining = pending === null ? null : pending.length;
        cleanup.remainingIds = pending || ids;
      } else {
        cleanup.remaining = 0;
      }
    } catch (e) {
      cleanup.errors.push(`cleanup: ${String(e.message || e).slice(0, 300)}`);
      cleanup.remainingIds = ids;
    }
  }

  // After cleanup (the rule is gone, its alert records stay). Skipped after an abort: the process is
  // shutting down and has only its grace period.
  if (!aborted()) {
    // Alert stream rows by rule id: they land up to about 8 minutes after detection, so they are read
    // now, with the rule already deleted, instead of holding the rule while they arrive.
    if (ev.alerts.length && ev.ruleId) {
      try {
        const graceUntil = clock.now() + P.ALERT_LAND_MIN * 60000;
        for (;;) {
          const rows = await ops.alertStreamByRule(ev.ruleId, ev.enabledAt || ev.timeline.startedAt);
          for (const a of ev.alerts) {
            const k = String(a?.externalId ?? '');
            const recs = rows.filter(r => String(r['finding_info.uid']) === k);
            if (recs.length) a.streamRecords = recs;
          }
          if (ev.alerts.every(a => a?.streamRecords?.length)) break;
          if (clock.now() + P.ALERT_POLL_S * 1000 > Math.min(graceUntil, deadlineAt + P.ALERT_LAND_MIN * 60000) || aborted()) {
            ev.warnings.push('not every proof alert has an alert stream row yet (they land up to about 8 minutes after detection): E1 and R1 read them');
            break;
          }
          await clock.sleep(P.ALERT_POLL_S * 1000, signal);
        }
        note('alert_stream', `${ev.alerts.filter(a => a?.streamRecords?.length).length} of ${ev.alerts.length} alert(s) have stream rows`);
      } catch (e) { ev.warnings.push(`alert stream read failed: ${String(e?.message || e).slice(0, 300)}`); }
    }

    // Recount (scheduled): every alert stream row by rule id.
    if (plan.type === 'scheduled' && ev.ruleId && ev.enabledAt) {
      try {
        ev.lateAlerts = await ops.alertStreamByRule(ev.ruleId, ev.enabledAt);
        note('recount', `${ev.lateAlerts.length} alert stream row(s) for the rule`);
      } catch (e) { ev.warnings.push(`recount failed: ${e.message}`); }
    }

    // Post-run: other rules' alerts since enable; collateral carries the tag or a seeded principal.
    if (ev.enabledAt) {
      try {
        ev.otherAlerts = await ops.otherAlerts(ev.enabledAt);
        ev.postRun = collateral({ tag: plan.tag, ruleId: ev.ruleId, otherAlerts: ev.otherAlerts, expect: ev.expect, caseAssets: ev.caseAssets });
        note('post_run', `${ev.postRun.collateralAlerts.length} collateral alert(s), ${ev.postRun.endpointAlertsInWindow.length} on a case endpoint`);
      } catch (e) { ev.warnings.push(`post-run read failed: ${e.message}`); }
    }
  }

  try {
    const proofAlerts = ev.alerts.filter(a => !negativeFired && positivesAtMs !== null && ((msOf(a?.createdAt ?? a?.detectedAt ?? a?.time) ?? 0) >= positivesAtMs || a?.streamRecords?.length));
    ev.cases = caseVerdicts({ caseIds: ev.expect.caseIds, proofAlerts, quietAlerts });
    ev.alertIds = ev.alerts.map(a => a?.id ?? a?.externalId).filter(Boolean);
    ev.outcome = ev.aborted ? 'ABORTED' : runError ? 'ERROR' : negativeFired ? 'NEGATIVE_FIRED' : proofAlerts.length ? 'ALERT_RAISED' : 'NO_ALERT_BY_DEADLINE';
  } catch (e) {
    ev.warnings.push(`evidence summary failed: ${String(e?.message || e).slice(0, 300)}`);
    ev.outcome = ev.aborted ? 'ABORTED' : 'ERROR';
  }
  if (runError) ev.runError = runError;
  ev.timeline.finishedAt = isoOf(clock.now());
  ev.next = 'Score it: save this record as evidence.json and run detection-lab/scripts/dl_prove_plan.py score evidence.json. '
    + 'The verdict (PROVEN, PROVEN_WITH_LIMITATIONS, NOT_PROVEN, FAILED) comes from the score, and the events are simulated: never report the proof as real telemetry.'
    + (ev.queryProof ? '' : ' Q (query proof) and C1 (context) are unknown until queryProof is added (pass queryProofQuery, or run the rule body on the tag and add it).')
    + ' Placeholders (dl- assets before and after) are not counted by this tool.';
  return { evidence: ev, cleanupOk: cleanup.ok };
}
