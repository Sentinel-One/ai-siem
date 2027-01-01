/**
 * Detection lab tools: detection-lab skill
 *
 * Tools:
 *   detection_prove   Run the L9 alert proof of a temporary DLTEST- rule end to end, with the
 *                     protocol timings and the cleanup enforced in code (lib/detection-prove.js)
 */

import { validateProveArgs, runProof, probeHecScope, realOps, realClock, PROTOCOL } from '../lib/detection-prove.js';
import { writeOutput, resolveOutputPath } from '../lib/output.js';

/** Test hook: the suites replace the tenant operations and the clock. Not reachable from the environment. */
export const proveTestHooks = { ops: null, clock: null, log: null, probeMarker: null };

const P = PROTOCOL;

export const tools = [
  {
    name: 'detection_prove',
    description: `Prove that a custom detection raises a real UAM alert, as one call: detection-lab's L9 alert proof (detection-lab/references/prove-it-fires.md) with every timing and the cleanup enforced in code. WRITE TOOL: it creates a temporary rule, ingests synthetic events through HEC and deletes the rule. Run it only on a test account the user approved for a proof run in this conversation, never production: the seeded events are visible to every rule, dashboard and automation in that scope.

Input: the rule create body from dl_payload.py --proof-tag (name "DLTEST-<tag> ...", every query scoped to dtest_run='<tag>'), the dl_seed.py output for the same tag (negative twins and positives), the tag, accountId and optional siteId. Refused before any tenant call: a rule name without the DLTEST-<tag> prefix, a rule that fails the PowerQuery lint or the rule payload checks (no override), a seed with seed.ok false, an event without dtest_run=<tag>, an enrichment-parser seed, a missing or "all" account, a filter naming another scope or carrying any key other than accountIds (and siteIds for a site proof; the create filter is always rebuilt from accountId and siteId), and a timing knob below the protocol minimum.

HEC scope probe: HEC events land in the account (or site) the Log Write Key belongs to, not the one named here. Before any rule exists, one probe event (dtest_run=<tag>, dl_probe=<marker>, backdated at least an hour so no rule window covers it) is sent and must be counted in accountId (and siteId) within ${P.PROBE_MAX_MIN} minutes; otherwise the call is refused with no rule created, because the key appears to belong to a different account or site (the probe event may have landed there). The probe carries the run's tag, so exclusions on dtest_run drop it, and it is left out of every proof count.

Steps: First Seen baseline ingested and indexed before the rule exists; create (lands Draft, never retried); enable (enabledAt recorded just before); poll every ${P.ACTIVE_POLL_S} s until Active (cap ${P.ACTIVE_MAX_MIN.events} min events and correlation, ${P.ACTIVE_MAX_MIN.uebafirstseen} First Seen, ${P.ACTIVE_MAX_MIN.scheduled} scheduled); negatives first (scheduled: before Active), exact tag count polled every ${P.COUNT_POLL_S} s; a quiet period with only the negatives present, measured by wall clock from the later of Active and the negatives being indexed to the positives' send (${P.QUIET_REALTIME_S} s real-time, two runs at the proof interval scheduled), any alert in it fails the proof; positives (correlation: batches oldest first, ${P.SPACING_S} s apart); alerts polled every minute up to ${P.ALERT_BUDGET_MIN} min after Active, resending negatives then positives with fresh timestamps every ${P.RESEND_MIN} min for events and First Seen rules (no backfill) and never inside the window for scheduled and correlation; scheduled late pass (2 x interval + ${P.ALERT_LAND_MIN} min after the first alert); each alert read back with its alert stream rows; then ALWAYS cleanup (in a finally, also after an error, the deadline, or an abort): disable, delete by id with accountIds, read back by name, delete again until none remains; alert stream rows are read after cleanup. A cleanup that leaves a rule fails the call loudly with the remaining ids. The rule id is written to the server's stderr and to a progress message as soon as it exists. Interrupting the run (the client cancelling the call with notifications/cancelled, or SIGINT / SIGTERM to the server) aborts every wait at once and runs cleanup before the server exits, within a 60 s grace period; the outcome is ABORTED.

Output: the evidence record dl_prove_plan.py score reads (every timestamp, staging, sends per phase, indexed counts, alerts with streamRecords, lateAlerts, otherAlerts and collateral, cleanup, the HEC probe), plus outcome (ALERT_RAISED, NEGATIVE_FIRED, NO_ALERT_BY_DEADLINE, ERROR, ABORTED) and a per-case view. It does not score: run dl_prove_plan.py score on it for the verdict. A run takes 15 minutes to over an hour: progress notifications are sent when the client passes a progressToken, deadlineMinutes is a hard overall deadline (cleanup runs after it), and the client's tool timeout must be longer than the run. A cancel, a client disconnect or a remote server stop ends the run as ABORTED, and the rule is still deleted. Pass outputFile to keep the record on disk.`,
    inputSchema: {
      type: 'object',
      properties: {
        rule: { type: 'object', description: 'The rule create body from dl_payload.py spec.json --account <id> [--site <id>] --proof-tag <tag> (its request.body: {"data": {...}, "filter": {...}}); the whole dl_payload output is accepted too. The name must start with "DLTEST-<tag> ". A missing filter is filled from accountId / siteId.', additionalProperties: true },
        seed: { type: 'object', description: 'The dl_seed.py output for the same tag (phases.negatives.events, phases.positives.events, baseline.events for First Seen, expect, caseAssets, expectDevice, site). Every event must carry dtest_run=<tag>. Timestamps are refreshed at each send, offsets kept.', additionalProperties: true },
        tag: { type: 'string', description: 'The run tag given to dl_payload.py --proof-tag and dl_seed.py --tag: 4 to 64 characters of [A-Za-z0-9_-].' },
        accountId: { type: 'string', description: 'Required. The test account the user approved for a temporary proof rule. Never "all"; S1_SCOPE is not used.' },
        siteId: { type: 'string', description: 'Optional. The site of a site-scoped proof: the rule is created at the site and the seed must have stamped this site.id (dl_seed.py --site). Enable, read-back and delete keep the accountIds filter.' },
        quietSeconds: { type: 'number', description: `Quiet period in seconds. Default and minimum: ${P.QUIET_REALTIME_S} for real-time rules, ${P.QUIET_SCHEDULED_RUNS} x runIntervalMinutes x 60 for scheduled. A lower value is refused.` },
        activeTimeoutMinutes: { type: 'number', description: `Longest wait for Active after enable. Default ${P.ACTIVE_MAX_MIN.events} (events, correlation), ${P.ACTIVE_MAX_MIN.uebafirstseen} (First Seen), ${P.ACTIVE_MAX_MIN.scheduled} (scheduled); 1 to 120.` },
        alertTimeoutMinutes: { type: 'number', description: `How long after Active to wait for the alert. Default ${P.ALERT_BUDGET_MIN}; 1 to 120.` },
        resendMinutes: { type: 'number', description: `Resend interval. Default ${P.RESEND_MIN} for events and First Seen; for scheduled the proof lookback and for correlation the window, which are also the minimum (a copy inside the window changes counts or order).` },
        indexTimeoutMinutes: { type: 'number', description: `Longest wait for the exact tag count after a send. Default ${P.INDEX_MAX_MIN}; 1 to 30.` },
        deadlineMinutes: { type: 'number', description: `Hard overall deadline for the run; cleanup always runs after it. Default: the sum of the step limits, at most ${P.MAX_DEADLINE_MIN}.` },
        queryProofQuery: { type: 'string', description: 'Optional. The rule body scoped to the tag with a dtest_run=\'<tag>\' predicate (not in a comment), grouped or listed by dl_case, run after the positives are indexed; fills queryProof (positive and negative rows, a 5-row sample) for the Q and C1 checks. A query with | savelookup is refused.' },
        contextColumns: { type: 'array', items: { type: 'string' }, description: 'Optional. The spec\'s context columns (else its entity columns), copied to the evidence for C1.' },
        fieldGate: { type: 'object', description: 'Optional. plan.evidence.fieldGate from dl_prove_plan.py plan, copied to the evidence for F1.', additionalProperties: true },
        seedNowNs: { type: 'string', description: 'Optional. The --now-ns given to dl_seed.py, so refreshed timestamps keep each event\'s exact offset from now. Without it the newest seeded event is taken as "now".' },
        outputFile: { type: 'string', description: 'Optional absolute path on the machine running this MCP server. The full evidence record is written there as JSON and the response carries a summary. Must be inside S1_OUTPUT_DIRS (default: home and temp). Refuses to overwrite unless overwrite is true.' },
        overwrite: { type: 'boolean', description: 'Allow outputFile to replace an existing file.' },
      },
      required: ['rule', 'seed', 'tag', 'accountId'],
    },
    async handler(args = {}, ctx = {}) {
      const plan = validateProveArgs(args);
      if (args.outputFile) resolveOutputPath(args.outputFile, { overwrite: args.overwrite === true });
      const ops = proveTestHooks.ops || realOps({ accountId: plan.accountId, siteId: plan.siteId });
      const clock = proveTestHooks.clock || realClock;
      const log = proveTestHooks.log || undefined;
      // Refused here, with no rule created, when the Log Write Key writes to another account or site.
      const probe = await probeHecScope(plan, { ops, clock, signal: ctx.signal, progress: ctx.progress, marker: proveTestHooks.probeMarker || undefined });
      const { evidence, cleanupOk } = await runProof(plan, { ops, clock, progress: ctx.progress, signal: ctx.signal, log, probe });

      let out = evidence;
      if (args.outputFile) {
        const w = writeOutput(args.outputFile, JSON.stringify(evidence, null, 2), { overwrite: args.overwrite === true });
        out = {
          outputFile: w.path, bytesWritten: w.bytes, sha256: w.sha256,
          tag: evidence.tag, type: evidence.type, ruleId: evidence.ruleId, outcome: evidence.outcome,
          ...(evidence.runError ? { runError: evidence.runError } : {}),
          alertIds: evidence.alertIds, cases: evidence.cases, staging: evidence.staging, cleanup: evidence.cleanup,
          postRun: evidence.postRun, warnings: evidence.warnings, next: evidence.next,
        };
      }
      if (!cleanupOk) {
        const c = evidence.cleanup;
        throw new Error(`CLEANUP FAILED: detection_prove could not confirm that the temporary rule is gone. `
          + `Remaining: ${c.remaining === null ? 'unknown (read-back failed)' : c.remaining} ${JSON.stringify(c.remainingIds)}. Errors: ${JSON.stringify(c.errors)}. `
          + `Delete it now: s1_api_delete ${'/web/api/v2.1/cloud-detection/rules'} with {"filter": {"ids": [...], "accountIds": ["${plan.accountId}"]}}, then read back with s1_api_get name__contains "${plan.prefix}".\n`
          + JSON.stringify(out, null, 2));
      }
      return JSON.stringify(out, null, 2);
    },
  },
];
