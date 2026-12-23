// SDL dashboard validation: static panel checks plus a replay of every panel query.
//
// A JavaScript port of the offline logic of two sdl-dashboard scripts, because the server image
// has no Python:
//   - scripts/panel_safety_check.py: the pre-deploy static rules (L01, Q01, M01, P01 to P08, N01,
//     N02, S01, S02) with the same ids, panel labels and messages. P01, P02, P05 and P07 come from
//     the shared PowerQuery lint engine, as the Python script does when powerquery/scripts/pq_lint.py
//     sits beside it; here that engine is lib/pq-lint.js, which is parity-tested against it.
//   - scripts/validate_dashboard.py: the panel walk (top-level graphs, or every tab of a TABBED
//     dashboard), which panels are runnable (markdown and filter+facet panels are skipped), the
//     panel key, and the per-panel verdict (PASS, WARN, EMPTY, FAIL, SKIP).
// The Python replay calls the tenant through SDLClient; here the caller injects `runQuery`, so this
// module makes no network call and imports no query client.
//
// Two checks the skill documents but neither script runs are added, as warnings, and marked with
// source 'skill' so they are never confused with the ported rules:
//   - T01: a table panel with layout.h under 10 renders headers and no rows (SKILL.md pitfalls).
//   - B01: a timebucket too fine for the window (references/query-performance.md, "Match
//     timebucket granularity to your dashboard duration": the sizing table tops out at 168 points
//     per series, 7d at 1h).
// The replay adds a status on top of the Python verdict: error, slow, empty or ok, with the
// acceptance thresholds of references/deployment.md (slowest panel at most 2 s, parallel wall
// clock at most 5 s, zero failures) and its parallel load test width (about 10 at a time).

import { parseDashboard, checkDashboardWrite, dashboardPanels } from './save-checks.js';
import { lintPowerQuery } from './pq-lint.js';
import { pyRepr } from './parser-lint.js';

export const DASHBOARD_THRESHOLDS = Object.freeze({
  slowPanelMs: 2000, // deployment.md: slowest single panel <= 2s
  wallClockMs: 5000, // deployment.md: wall-clock parallel <= 5s
  concurrency: 10, // deployment.md: parallel load test, about 10 at a time
  timeoutMs: 60000, // query-performance.md: the 60s MCP query timeout
  maxPointsPerSeries: 168, // query-performance.md sizing table: 7d at 1h
  minTableHeight: 10, // SKILL.md: table panel layout.h of at least 10
  errorChars: 300, // validate_dashboard.py: str(e)[:300]
  sampleRows: 3, // validate_dashboard.py: values[:3]
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const truthy = v => !(v === undefined || v === null || v === false || v === 0 || v === '' || (Array.isArray(v) && !v.length) || (isObj(v) && !Object.keys(v).length));
const str = v => (typeof v === 'string' ? v : v === undefined || v === null ? 'None' : pyRepr(v));
const lowerOr = (v, dflt) => (truthy(v) ? String(v) : dflt).toLowerCase();
const queryOf = panel => (typeof panel.query === 'string' ? panel.query : '');

// Python's `\w` and `\b` are Unicode-aware; re() rewrites them for the u flag (`\w` inside a
// character class becomes the bare class members).
const W_MEMBERS = '\\p{L}\\p{N}_';
const W = `[${W_MEMBERS}]`;
const B = `(?:(?<=${W})(?!${W})|(?<!${W})(?=${W}))`;
function re(src, flags = '') {
  let out = '';
  let inClass = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '\\') {
      const e = src[i + 1];
      if (e === 'w') out += inClass ? W_MEMBERS : W;
      else if (e === 'b' && !inClass) out += B;
      else out += c + e;
      i += 1;
      continue;
    }
    if (c === '[' && !inClass) inClass = true;
    else if (c === ']' && inClass) inClass = false;
    out += c;
  }
  return new RegExp(out, `${flags}u`);
}

function graphsOf(value) {
  if (Array.isArray(value)) return value;
  if (typeof value === 'string') {
    try {
      const v = JSON.parse(value);
      return Array.isArray(v) ? v : Array.isArray(v?.graphs) ? v.graphs : [];
    } catch { return []; }
  }
  return [];
}

/**
 * The panels of a dashboard as validate_dashboard.py and panel_safety_check.py walk them: every
 * tab's graphs when configType is "TABBED" and tabs is a list, otherwise the top-level graphs.
 * Returns [{tab, index, globalIndex, panel, key, label}].
 */
export function dashboardPanelList(dash) {
  const out = [];
  if (!isObj(dash)) return out;
  const push = (tab, graphs) => graphsOf(graphs).forEach((g, index) => {
    if (!isObj(g)) return;
    const globalIndex = out.length;
    out.push({
      tab,
      index,
      globalIndex,
      panel: g,
      key: `${tab}::${globalIndex}::${truthy(g.title) ? str(g.title) : `panel-${globalIndex}`}`,
      label: `${tab} :: panel#${index} '${has(g, 'title') ? str(g.title) : '(untitled)'}'`,
    });
  });
  if (dash.configType === 'TABBED' && Array.isArray(dash.tabs)) {
    for (const t of dash.tabs) if (isObj(t)) push(truthy(t.tabName) ? str(t.tabName) : '(unnamed tab)', t.graphs);
  } else {
    push('(single-tab)', dash.graphs);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Static rules (panel_safety_check.py)
// ---------------------------------------------------------------------------

function ruleL01(panel) {
  const layout = truthy(panel.layout) ? panel.layout : {};
  const present = k => (isObj(layout) ? has(layout, k) : Array.isArray(layout) || typeof layout === 'string' ? layout.includes(k) : false);
  const missing = ['x', 'y', 'w', 'h'].filter(k => !present(k));
  if (missing.length) return ['L01', `layout missing keys: ${pyRepr(missing)}. Every panel must specify explicit x, y, w, h.`];
  return null;
}

function ruleQ01(panel) {
  if (lowerOr(panel.graphStyle, '') === 'area' && has(panel, 'query')) {
    return ['Q01', "graphStyle 'area' with a `query:` field renders an indefinite spinner. "
      + "Switch to graphStyle 'stacked_bar' or 'line', or restructure to use `plots:` instead of `query:`."];
  }
  return null;
}

function ruleM01(panel) {
  if (lowerOr(panel.graphStyle, '') === 'markdown' && has(panel, 'content') && !has(panel, 'markdown')) {
    return ['M01', 'Markdown panel uses `content:` instead of `markdown:`. '
      + 'The renderer will display a blank tile with no error. Rename to `markdown:`.'];
  }
  return null;
}

/** The first pq-lint finding of `engineRule`, as panel_safety_check._engine_rule reports it. */
function engineRule(query, rule, panelRule) {
  const f = lintPowerQuery(query).find(x => x.rule === rule);
  return f ? [panelRule, `${f.message} ${f.fix}`.trim()] : null;
}

const ruleP01 = q => engineRule(q, 'E_TRANSPOSE_POSITION', 'P01');
const ruleP02 = q => engineRule(q, 'E_HYPHEN_ARITH', 'P02');
const ruleP05 = q => engineRule(q, 'E_UNION_POSITION', 'P05');
const ruleP07 = q => engineRule(q, 'E_REGEX_BACKSLASH', 'P07');

function ruleP03(q) {
  if (re('\\bcount_if\\s*\\(', 'i').test(q) || re('\\bcountif\\s*\\(', 'i').test(q)) {
    return ['P03', '`count_if(...)` / `countif(...)` aggregates produce HTTP 500 in dashboards. '
      + 'Replace with `| filter <pred> | group hits=count()` or a side-by-side breakdown panel.'];
  }
  return null;
}

function ruleP04(q) {
  if (re('\\bsum\\s*\\(\\s*if\\s*\\(', 'i').test(q)) {
    return ['P04', '`sum(if(predicate, value, 0))` aggregates produce HTTP 500 inside `| group`. '
      + 'Replace with two adjacent panels (totals + breakdown) or a `| filter` before group.'];
  }
  return null;
}

function ruleP06(q) {
  if (re('\\blet\\s+\\w+\\s*=\\s*\\([^)]*\\|\\s*group\\b', 'is').test(q)) {
    return ['P06', 'Named subquery (`let name = (... | group ...)`) produces HTTP 500. '
      + 'Inline the values or split into two adjacent panels.'];
  }
  return null;
}

/** Heuristic from panel_safety_check._has_fulltext: a bare quoted token in the index-level filter. */
function hasFulltext(query) {
  const head = query.split('|')[0];
  let cleaned = head.replace(re("\\b[\\w.]+\\s*(?:=|!=|contains|matches|in)\\s*'[^']*'", 'gi'), ' ');
  cleaned = cleaned.replace(re('\\b[\\w.]+\\s*(?:=|!=|contains|matches|in)\\s*"[^"]*"', 'gi'), ' ');
  cleaned = cleaned.replace(re('\\b\\w+\\s*\\([^)]*\\)', 'g'), ' ');
  return /'[^']+'/.test(cleaned) || /"[^"]+"/.test(cleaned);
}

function ruleP08(q) {
  if (!hasFulltext(q)) return null;
  if (re('\\btimebucket\\s*\\(', 'i').test(q) && re('\\|\\s*transpose\\b', 'i').test(q)) {
    return ['P08', 'Full-text predicate combined with `timebucket` + `transpose` reliably times out. '
      + 'Use a structured-field equivalent for timelines, or restrict the timeline to a '
      + 'narrower co-filter.'];
  }
  return null;
}

function ruleN01(panel) {
  if (lowerOr(panel.graphStyle, '') !== 'number') return null;
  const q = queryOf(panel).trim();
  if (!q) return null;
  if (!/\|\s*limit\s+1\s*$/i.test(q)) {
    return ['N01', 'Number panel must terminate with `| limit 1`. '
      + 'Without it the engine keeps scanning after the answer is computed.'];
  }
  return null;
}

const isTableStyle = panel => ['table', ''].includes(lowerOr(panel.graphStyle, 'table'));

function ruleN02(panel) {
  if (!isTableStyle(panel)) return null;
  const q = queryOf(panel).trim();
  if (!q) return null;
  if (!/\|\s*limit\s+\d+/i.test(q)) {
    return ['N02', 'Table panel must include an explicit `| limit N` somewhere in the pipeline. '
      + 'Unbounded tables force a full scan.'];
  }
  return null;
}

const SITE_ID_RE = re('site\\.id\\s*(?:==?|\\bin\\b)', 'i');
const SITE_ID_VALUE_RE = () => re('site\\.id\\s*(?:==?|\\bin\\b)\\s*(\\[[^\\]]*\\]|\'[^\']*\'|"[^"]*"|[\\w-]+)', 'gi');
const SITE_NAME_RE = re('site\\.name\\s*(?:==?|\\bin\\b|\\bcontains\\b)', 'i');

function isQueryPanel(panel) {
  if (['markdown', 'alerts_table', 'distribution'].includes(lowerOr(panel.graphStyle, ''))) return false;
  return Boolean(queryOf(panel).trim());
}

function ruleS01(panel, siteId) {
  if (!siteId || !isQueryPanel(panel)) return null;
  const q = queryOf(panel);
  if ([...q.matchAll(SITE_ID_VALUE_RE())].some(m => m[1].includes(siteId))) return null;
  if (SITE_ID_RE.test(q)) {
    return ['S01', `Panel filters on site.id but not on the target site id ${siteId}. `
      + 'Either scope it to the deployment site or pass '
      + '--allow-account-scope-queries if the cross-site read is deliberate.'];
  }
  return ['S01', `Dashboard targets site ${siteId} but this panel has no \`site.id\` predicate. `
    + `Add \`site.id='${siteId}'\` to the query, or pass `
    + '--allow-account-scope-queries if account-wide panels are intended.'];
}

function ruleS02(panel) {
  if (!isQueryPanel(panel)) return null;
  const q = queryOf(panel);
  if (!SITE_NAME_RE.test(q) || SITE_ID_RE.test(q)) return null;
  return ['S02', 'Scoping on `site.name` drops records that carry site.id with a null '
    + 'site.name (measured: alert, asset, ActivityFeed and Windows Event Log '
    + "records). Use `site.id='<siteId>'` instead; it is also rename-proof and "
    + 'matches the S1-Scope siteId.'];
}

const QUERY_RULES = [ruleP01, ruleP02, ruleP03, ruleP04, ruleP05, ruleP06, ruleP07, ruleP08];

// The pq-lint rule that reports the same fault as a P rule. On a save, the PowerQuery lint has
// already reported these for every panel query it linted, so the dashboard check leaves them out
// rather than report one fault twice in one response.
const LINT_TWIN = Object.freeze({
  P01: 'E_TRANSPOSE_POSITION',
  P02: 'E_HYPHEN_ARITH',
  P03: 'E_UNKNOWN_FUNCTION',
  P04: 'E_UNKNOWN_FUNCTION',
  P05: 'E_UNION_POSITION',
  P06: 'E_NAMED_SUBQUERY',
  P07: 'E_REGEX_BACKSLASH',
});

// ---------------------------------------------------------------------------
// Checks the skill documents but the scripts do not run (warnings)
// ---------------------------------------------------------------------------

function ruleT01(panel) {
  const h = panel.layout?.h;
  if (!isTableStyle(panel) || !queryOf(panel).trim() || typeof h !== 'number' || h >= DASHBOARD_THRESHOLDS.minTableHeight) return null;
  return ['T01', `Table panel layout.h is ${h}; under ${DASHBOARD_THRESHOLDS.minTableHeight} the table renders its header and no rows. `
    + `Give table panels a layout.h of at least ${DASHBOARD_THRESHOLDS.minTableHeight}.`];
}

const UNIT_MS = {
  s: 1e3, sec: 1e3, secs: 1e3, second: 1e3, seconds: 1e3,
  m: 6e4, min: 6e4, mins: 6e4, minute: 6e4, minutes: 6e4,
  h: 36e5, hr: 36e5, hrs: 36e5, hour: 36e5, hours: 36e5,
  d: 864e5, day: 864e5, days: 864e5,
  w: 6048e5, week: 6048e5, weeks: 6048e5,
};

/** '10m', '1 day', '24h' to milliseconds, or null. */
export function parseSpan(text) {
  const m = /^\s*(\d+(?:\.\d+)?)\s*([A-Za-z]+)\s*$/.exec(String(text ?? ''));
  const unit = m && UNIT_MS[m[2].toLowerCase()];
  return unit ? Number(m[1]) * unit : null;
}

/** Window length in ms from startTime/endTime (relative spans, ISO 8601 or epoch ms), or null. */
export function windowMs(startTime, endTime, now = Date.now()) {
  const at = (v, dflt) => {
    if (v === undefined || v === null || v === '' || v === 'now') return dflt;
    if (typeof v === 'number') return v;
    const span = parseSpan(v);
    if (span !== null) return now - span;
    const t = Date.parse(v);
    return Number.isNaN(t) ? null : t;
  };
  const start = at(startTime, null);
  const end = at(endTime, now);
  return start === null || end === null || end <= start ? null : end - start;
}

function safeBucket(ms) {
  if (ms <= 36e5) return '1m';
  if (ms <= 4 * 36e5) return '5m';
  if (ms <= 7 * 864e5) return '1h';
  return '1d';
}

function ruleB01(panel, durMs, durLabel) {
  if (!durMs) return null;
  for (const m of queryOf(panel).matchAll(/\btimebucket\s*\(([^)]*)\)/gi)) {
    const lits = [...m[1].matchAll(/'([^']*)'|"([^"]*)"/g)].map(x => x[1] ?? x[2]);
    const bucket = lits.at(-1);
    if (bucket === undefined || bucket.includes('#')) continue; // a #Timebucket# parameter
    const bucketMs = parseSpan(bucket);
    if (!bucketMs) continue;
    const points = Math.round(durMs / bucketMs);
    if (points > DASHBOARD_THRESHOLDS.maxPointsPerSeries) {
      return ['B01', `timebucket('${bucket}') over a ${durLabel} window is ${points} points per series; `
        + `the sizing table tops out at ${DASHBOARD_THRESHOLDS.maxPointsPerSeries} (7d at 1h). `
        + `Use timebucket('${safeBucket(durMs)}') or coarser for this window.`];
    }
  }
  return null;
}

function durationLabel(ms) {
  for (const [u, v] of [['d', 864e5], ['h', 36e5], ['m', 6e4]]) if (ms >= v && ms % v === 0) return `${ms / v}${u}`;
  return `${Math.round(ms / 1000)}s`;
}

// ---------------------------------------------------------------------------
// Static check
// ---------------------------------------------------------------------------

function staticFindings(doc, opts) {
  const { ignore = [], siteId = null, allowAccountScopeQueries = false, skillChecks = true } = opts;
  const skip = new Set(ignore);
  const effectiveSite = allowAccountScopeQueries ? null : (siteId ? String(siteId) : null);
  // B01 window: an explicit durationMs, else the dashboard's own `duration` (what the renderer
  // opens with), else the startTime/endTime given.
  const durMs = opts.durationMs
    || (typeof doc.duration === 'string' ? parseSpan(doc.duration) : null)
    || (opts.startTime !== undefined && opts.startTime !== null ? windowMs(opts.startTime, opts.endTime) : null);
  const durLabel = durMs ? durationLabel(durMs) : null;

  const linted = opts.lintedQueries ? new Set(opts.lintedQueries) : null;
  const findings = [];
  let deduped = 0;
  for (const p of dashboardPanelList(doc)) {
    const add = (v, severity, source) => {
      if (v && !skip.has(v[0])) findings.push({ rule: v[0], severity, source, panel: p.label, tab: p.tab, index: p.index, title: p.panel.title ?? null, message: v[1] });
    };
    const panel = p.panel;
    for (const v of [ruleS01(panel, effectiveSite), ruleS02(panel)]) add(v, 'error', 'panel_safety_check');
    for (const r of [ruleL01, ruleQ01, ruleM01]) add(r(panel), 'error', 'panel_safety_check');
    for (const r of [ruleN01, ruleN02]) add(r(panel), 'error', 'panel_safety_check');
    const q = queryOf(panel);
    const twins = q && linted && linted.has(q) ? new Set(lintPowerQuery(q).map(f => f.rule)) : null;
    if (q) {
      for (const r of QUERY_RULES) {
        const v = r(q);
        if (v && twins && twins.has(LINT_TWIN[v[0]])) { deduped += 1; continue; }
        add(v, 'error', 'panel_safety_check');
      }
    }
    if (skillChecks) {
      add(ruleT01(panel), 'warning', 'skill');
      add(ruleB01(panel, durMs, durLabel), 'warning', 'skill');
    }
  }
  return { findings, deduped };
}

function countSeverities(findings) {
  const c = { error: 0, warning: 0 };
  for (const f of findings) c[f.severity] += 1;
  return c;
}

/**
 * Static checks only, no queries. `config` is a dashboard object or console-style loose JSON text.
 * Options: ignore (rule ids), siteId (enables S01), allowAccountScopeQueries (suppresses S01),
 * startTime/endTime or durationMs (window for B01; defaults to the dashboard's `duration`),
 * skillChecks (false drops T01 and B01), lintedQueries (panel queries the PowerQuery lint has
 * already reported on: a P rule whose pq-lint twin fired on that query is left out, and the number
 * left out is returned as dedupedAgainstLint).
 * Returns {parsed, findings: [{rule, severity, source, panel, tab, index, title, message}], counts}.
 */
export function staticCheckDashboard(config, opts = {}) {
  const doc = parseDashboard(config);
  if (!isObj(doc)) return { parsed: false, findings: [], counts: { error: 0, warning: 0 }, note: 'The dashboard is not JSON or augmented JSON, so it was not checked.' };
  const { findings, deduped } = staticFindings(doc, opts);
  return {
    parsed: true,
    panels: dashboardPanelList(doc).length,
    findings,
    counts: countSeverities(findings),
    ...(opts.lintedQueries ? { dedupedAgainstLint: deduped } : {}),
  };
}

/**
 * What a dashboard SAVE does with each static rule. Only faults that stop a panel loading or
 * rendering refuse the save: the P rules (queries dashboards reject with HTTP 400 or 500, that time
 * out, or, for P07, that the PowerQuery lint refuses anyway), Q01 (an area chart with a query spins
 * forever) and M01 (a markdown panel with `content` renders blank). Everything else is attached as
 * a warning: L01 (no explicit layout; console-made dashboards often have none and render), N01 and
 * N02 (missing limits cost scan time but load), S01 and S02 (site scoping: the panel loads and
 * renders, with rows that change meaning when the dashboard moves scope, or that miss records with
 * a null site.name), T01 and B01. sdl_dashboard_validate still reports every rule at its
 * panel_safety_check severity and marks the ones that would refuse a save.
 */
export const DASHBOARD_SAVE_POLICY = Object.freeze({
  refuse: Object.freeze(['P01', 'P02', 'P03', 'P04', 'P05', 'P06', 'P07', 'P08', 'Q01', 'M01']),
  warn: Object.freeze(['L01', 'N01', 'N02', 'S01', 'S02', 'T01', 'B01']),
});

/** True when this static finding refuses a dashboard save under DASHBOARD_SAVE_POLICY. */
export function refusesSave(f) {
  return f?.severity === 'error' && DASHBOARD_SAVE_POLICY.refuse.includes(f.rule);
}

/** A finding's panel in the words of the PowerQuery lint refusal: tab "T", panel N "title". */
function saveLabel(f) {
  const tab = f.tab === '(single-tab)' ? null : f.tab;
  return `${tab !== null ? `tab "${tab}", ` : ''}panel ${f.index}${f.title ? ` "${f.title}"` : ''}`;
}

/**
 * The refusal for a dashboard save, worded like the PowerQuery lint refusal on the same save
 * (lib/save-checks.js): the panels by tab, then each rule with what is wrong and the fix. Null
 * when no finding refuses under DASHBOARD_SAVE_POLICY. `also` words it as a second block after
 * another refusal.
 */
export function dashboardSaveRefusal(res, { override = 'skipDashboardChecks', also = false } = {}) {
  const errors = (res?.findings || []).filter(refusesSave);
  if (!errors.length) return null;
  const byPanel = new Map();
  for (const f of errors) {
    const k = saveLabel(f);
    if (!byPanel.has(k)) byPanel.set(k, []);
    byPanel.get(k).push(f);
  }
  const blocks = [...byPanel].map(([label, fs]) => `${label}:\n${fs.map(f => `- ${f.rule}: ${f.message}`).join('\n')}`);
  const head = also ? 'The dashboard check also found' : 'Dashboard not saved. The dashboard check found';
  return `${head} problems in ${byPanel.size} of ${res.panels ?? byPanel.size} panels that the renderer or PowerQuery `
    + `fails on. Fix the panels and save again, or pass ${override}: true to save unchanged.\n${blocks.join('\n')}`;
}

/**
 * Every pre-save check of a dashboard write: the PowerQuery lint of lib/save-checks.js, then the
 * static dashboard check, with the lint's findings left out of the second so no fault is reported
 * twice. Only the DASHBOARD_SAVE_POLICY refuse rules refuse; the other findings come back with
 * severity 'warning' and their rule severity in ruleSeverity. Throws one refusal naming both when
 * both refuse. Options: skipLint (the lint does not refuse), skipDashboardChecks (the static check
 * does not refuse), siteId (enables S01). Returns {lint, dashboardChecks}; either is null when it
 * has nothing to report, and lint keeps checked: false when the content is not JSON or augmented
 * JSON.
 */
export function checkDashboardSave(content, { skipLint = false, skipDashboardChecks = false, siteId = null } = {}) {
  let lint = null;
  let lintError = null;
  try { lint = checkDashboardWrite(content, { skipLint }); } catch (e) { lintError = e; }
  const doc = parseDashboard(content);
  if (!isObj(doc)) {
    if (lintError) throw lintError;
    return { lint, dashboardChecks: null };
  }
  const res = staticCheckDashboard(doc, { siteId, lintedQueries: dashboardPanels(doc).map(p => p.query) });
  const refusal = skipDashboardChecks ? null : dashboardSaveRefusal(res, { also: !!lintError });
  if (lintError && refusal) throw new Error(`${lintError.message}\n\n${refusal}`);
  if (lintError) throw lintError;
  if (refusal) throw new Error(refusal);
  const findings = res.findings.map(f => (refusesSave(f) ? f : { ...f, severity: 'warning', ruleSeverity: f.severity }));
  const dashboardChecks = findings.length || res.dedupedAgainstLint
    ? {
        panelsChecked: res.panels,
        siteId: siteId ? String(siteId) : null,
        ...(skipDashboardChecks ? { skipDashboardChecks: true } : {}),
        counts: countSeverities(findings),
        findings,
        ...(res.dedupedAgainstLint ? { dedupedAgainstLint: res.dedupedAgainstLint, dedupeNote: 'Faults the PowerQuery lint already reported under lint are not repeated here.' } : {}),
      }
    : null;
  return { lint, dashboardChecks };
}

/** The refusal message for a dashboard save, or null when the static check found no error. */
export function dashboardCheckRefusal(res, { override = 'skipDashboardChecks' } = {}) {
  const errors = (res?.findings || []).filter(f => f.severity === 'error');
  if (!errors.length) return null;
  return `Dashboard check found ${errors.length} problem(s) the renderer or PowerQuery fails on. `
    + `Fix them and save again, or pass ${override}: true to save unchanged.\n`
    + errors.map(f => `- [${f.rule}] ${f.panel}: ${f.message}`).join('\n');
}

// ---------------------------------------------------------------------------
// Replay (validate_dashboard.py)
// ---------------------------------------------------------------------------

/** validate_dashboard._is_runnable: a non-markdown panel with a non-empty `query`. */
export function isRunnablePanel(panel) {
  if (!isObj(panel) || panel.graphStyle === 'markdown') return false;
  return typeof panel.query === 'string' && panel.query.trim() !== '';
}

/** validate_dashboard._verdict. `columns` null means unknown, and the shape check is skipped. */
export function panelVerdict(panel, { ok, rowCount, columns }) {
  if (!ok) return 'FAIL';
  const style = lowerOr(panel.graphStyle, 'table');
  const rows = rowCount || 0;
  if (rows === 0) return 'EMPTY';
  if (columns === null || columns === undefined) return 'PASS';
  const cols = columns.length;
  if (style === 'number') return rows === 1 && cols === 1 ? 'PASS' : 'WARN';
  if (style === 'donut' || style === 'pie') return cols >= 2 ? 'PASS' : 'WARN';
  if (['stacked_bar', 'bar', 'line', 'area', 'stacked', 'honeycomb'].includes(style)) return cols >= 2 ? 'PASS' : 'WARN';
  return 'PASS';
}

function normalize(r) {
  const values = Array.isArray(r?.rows) ? r.rows : Array.isArray(r?.values) ? r.values : null;
  // totalRows: the engine's full row count when the runner returned only the first few rows.
  const rowCount = Number.isFinite(r?.totalRows) ? r.totalRows
    : values ? values.length : Number.isFinite(r?.rows) ? r.rows : Number.isFinite(r?.rowCount) ? r.rowCount : 0;
  let columns = null;
  if (Array.isArray(r?.columns)) columns = r.columns.map(c => (isObj(c) ? c.name ?? null : c));
  else if (values && values.length) {
    const first = values[0];
    if (Array.isArray(first)) columns = first.map((_, i) => `col${i}`);
    else if (isObj(first)) columns = Object.keys(first);
  }
  const matchCount = r?.matchCount ?? (isObj(r?.data) ? r.data.matchCount : undefined) ?? r?.matchingEvents ?? null;
  return {
    rowCount,
    columns,
    sampleRows: values ? values.slice(0, DASHBOARD_THRESHOLDS.sampleRows) : [],
    matchCount,
    omittedEvents: r?.omittedEvents ?? null,
    reportedMs: Number.isFinite(r?.elapsedMs) ? r.elapsedMs : null,
  };
}

const truncate = (s, n) => [...String(s)].slice(0, n).join('');

async function replayPanel(p, { runQuery, startTime, endTime, timeoutMs, slowMs }) {
  const { panel } = p;
  const query = panel.query;
  const base = { key: p.key, tab: p.tab, index: p.index, title: panel.title ?? null, style: panel.graphStyle || 'table', query };
  const t0 = performance.now();
  let timer;
  try {
    const call = Promise.resolve().then(() => runQuery(query, { startTime, endTime, panel: { key: p.key, tab: p.tab, index: p.index, title: panel.title ?? null, graphStyle: panel.graphStyle ?? null } }));
    call.catch(() => {}); // a query that fails after its timeout must not become an unhandled rejection
    const raced = timeoutMs
      ? Promise.race([call, new Promise((_, reject) => { timer = setTimeout(() => reject(Object.assign(new Error(`panel query timed out after ${timeoutMs} ms`), { timedOut: true })), timeoutMs); })])
      : call;
    const r = normalize(await raced);
    const elapsedMs = r.reportedMs ?? Math.round(performance.now() - t0);
    const verdict = panelVerdict(panel, { ok: true, rowCount: r.rowCount, columns: r.columns });
    const status = elapsedMs > slowMs ? 'slow' : r.rowCount === 0 ? 'empty' : 'ok';
    return { ...base, ok: true, status, verdict, rows: r.rowCount, columns: r.columns, sampleRows: r.sampleRows, matchCount: r.matchCount, omittedEvents: r.omittedEvents, elapsedMs, error: null };
  } catch (e) {
    const elapsedMs = Math.round(performance.now() - t0);
    return { ...base, ok: false, status: 'error', verdict: 'FAIL', rows: null, columns: null, sampleRows: [], matchCount: null, omittedEvents: null, elapsedMs, error: truncate(e?.message ?? e, DASHBOARD_THRESHOLDS.errorChars), ...(e?.timedOut ? { timedOut: true } : {}) };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Validate a dashboard: static checks, then (when `runQuery` is given) a replay of every runnable
 * panel query with at most `concurrency` in flight.
 *
 * runQuery(query, {startTime, endTime, panel}) is supplied by the caller and returns
 * {rows, matchCount, elapsedMs, columns?} (rows an array of result rows, or a row count) or throws.
 * Without runQuery the result is static-only and runnable panels have status 'not_run'.
 *
 * Options: runQuery, startTime (default '7d', as validate_dashboard.py), endTime (default now),
 * concurrency (default 10), slowMs (default 2000), timeoutMs (default 60000; 0 disables),
 * skipPanel (panel => reason or null: a runnable panel with a reason is not replayed and gets
 * status skipped), plus the staticCheckDashboard options.
 *
 * Returns {parsed, static: {findings, counts}, panels: [...], summary}. Each panel carries key,
 * tab, index, title, style, status (ok | empty | slow | error | skipped | not_run), verdict
 * (PASS | WARN | EMPTY | FAIL | SKIP, as validate_dashboard.py), rows, columns, sampleRows,
 * matchCount, elapsedMs and error.
 */
export async function validateDashboard(config, opts = {}) {
  const {
    runQuery = null,
    startTime = '7d',
    endTime = undefined,
    concurrency = DASHBOARD_THRESHOLDS.concurrency,
    slowMs = DASHBOARD_THRESHOLDS.slowPanelMs,
    timeoutMs = DASHBOARD_THRESHOLDS.timeoutMs,
    skipPanel = null,
  } = opts;
  const doc = parseDashboard(config);
  if (!isObj(doc)) {
    return { parsed: false, static: { findings: [], counts: { error: 0, warning: 0 } }, panels: [], summary: null, note: 'The dashboard is not JSON or augmented JSON, so it was not checked.' };
  }
  const { findings: stat, deduped } = staticFindings(doc, opts);
  const list = dashboardPanelList(doc);
  const skipReason = p => (typeof skipPanel === 'function' ? skipPanel(p.panel) || null : null);
  const panels = list.map(p => {
    const base = { key: p.key, tab: p.tab, index: p.index, title: p.panel.title ?? null, style: p.panel.graphStyle || 'table' };
    if (!isRunnablePanel(p.panel)) return { ...base, status: 'skipped', verdict: 'SKIP', reason: 'markdown or filter+facet panel' };
    const reason = skipReason(p);
    if (reason) return { ...base, query: p.panel.query, status: 'skipped', verdict: 'SKIP', reason };
    return { ...base, query: p.panel.query, status: 'not_run', verdict: null };
  });

  let wallClockMs = null;
  if (typeof runQuery === 'function') {
    const queue = list.map((p, i) => [p, i]).filter(([p, i]) => isRunnablePanel(p.panel) && panels[i].status !== 'skipped');
    const width = Math.max(1, Math.floor(concurrency) || 1);
    const t0 = performance.now();
    const worker = async () => {
      for (let next = queue.shift(); next; next = queue.shift()) {
        const [p, i] = next;
        panels[i] = await replayPanel(p, { runQuery, startTime, endTime, timeoutMs, slowMs });
      }
    };
    await Promise.all(Array.from({ length: Math.min(width, queue.length || 1) }, worker));
    wallClockMs = Math.round(performance.now() - t0);
  }

  const by = k => panels.reduce((acc, p) => { if (p[k]) acc[p[k]] = (acc[p[k]] || 0) + 1; return acc; }, {});
  const ran = panels.filter(p => p.status !== 'skipped' && p.status !== 'not_run');
  const slowest = ran.reduce((a, p) => (a && a.elapsedMs >= p.elapsedMs ? a : p), null);
  const failures = ran.filter(p => p.status === 'error').length;
  const summary = {
    panels: panels.length,
    runnable: panels.filter(p => p.status !== 'skipped').length,
    skipped: panels.filter(p => p.status === 'skipped').length,
    replayed: ran.length,
    byStatus: by('status'),
    byVerdict: by('verdict'),
    wallClockMs,
    slowestPanel: slowest ? { key: slowest.key, elapsedMs: slowest.elapsedMs } : null,
    ...(ran.length ? {
      acceptance: {
        slowestPanelMs: slowMs,
        wallClockMs: DASHBOARD_THRESHOLDS.wallClockMs,
        failures,
        pass: failures === 0 && slowest.elapsedMs <= slowMs && wallClockMs <= DASHBOARD_THRESHOLDS.wallClockMs,
      },
    } : {}),
  };
  return { parsed: true, static: { findings: stat, counts: countSeverities(stat), ...(opts.lintedQueries ? { dedupedAgainstLint: deduped } : {}) }, panels, summary };
}
