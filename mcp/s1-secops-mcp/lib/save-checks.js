/**
 * Checks that run before a detection rule or a dashboard is saved (1.7.4).
 *
 * The same PowerQuery lint that powerquery_run applies before a query runs (lib/pq-lint.js) is
 * applied to the queries a write would store, so a query that SDL rejects, or that returns wrong
 * rows without an error, is caught before it is deployed rather than after the rule never fires
 * or the panel renders empty:
 *
 *   - Custom Detection rule create (POST /web/api/v2.1/cloud-detection/rules) and update
 *     (PUT /web/api/v2.1/cloud-detection/rules/<id>) with queryLang "2.0": the scheduled body
 *     (data.scheduledParams.query), the real-time filter (data.s1ql on events and First Seen
 *     rules) and every correlation sub-query (data.correlationParams.subQueries[].subQuery).
 *     The general lint rules apply to a filter expression as they do to the initial filter of a
 *     query; detection-lab lints the same fields with the same engine.
 *   - Dashboards (sdl_create_dashboard, and sdl_put_file to /dashboards/ or by udoId): every
 *     panel `query`, on the top-level graphs and on every tab. Markdown panels and plots[]
 *     filters are not PowerQuery and are not linted.
 *
 * `skipLint: true` sends the write unchanged, as on powerquery_run.
 *
 * Rule payload checks are separate from the lint and have their own override, skipRuleChecks.
 * They catch payloads the rules API is documented to reject or misread: a scheduled rule with
 * mitigation set (400 "can't apply mitigation actions on a scheduled rule"; null is 400 "Field
 * may not be null"), and a queryLang outside the enum "1.0" / "2.0" (the common "powerQuery" is
 * 400 "not a valid choice") or a PowerQuery rule type without "2.0". A separate flag keeps a
 * caller who skips a lint finding from also skipping checks it never saw.
 */

import { lintPowerQuery, lintRefusal, PQ_LINT_VERSION } from './pq-lint.js';
import { resolvedPostPath } from './access.js';
import { parseJsonExact } from './json.js';

// ─── Custom Detection rules ──────────────────────────────────────────────────

const RULES_COLLECTION = '/web/api/v2.1/cloud-detection/rules';
const RULE_ITEM_RE = /^\/web\/api\/v2\.1\/cloud-detection\/rules\/\d+$/;

/** The pathname of a rule create or update call, or null for any other path. */
export function rulesWritePath(path) {
  const resolved = resolvedPostPath(path) ?? String(path || '').split(/[?#]/)[0];
  const p = resolved.replace(/\/+$/, '');
  if (p === RULES_COLLECTION || RULE_ITEM_RE.test(p)) return p;
  return null;
}

const POWERQUERY_TYPES = new Set(['scheduled', 'correlation']);
const QUERY_LANGS = new Set(['1.0', '2.0']);

/** Payload problems in one rule body (`data`), as human-readable strings. */
export function rulePayloadProblems(rule) {
  const problems = [];
  if (!rule || typeof rule !== 'object' || Array.isArray(rule)) return problems;
  const type = rule.queryType;
  const lang = rule.queryLang;
  if (lang !== undefined && !QUERY_LANGS.has(lang)) {
    problems.push(`queryLang ${JSON.stringify(lang)} is not a valid choice: the enum is "1.0" (S1QL) or "2.0" (PowerQuery). `
      + 'For a PowerQuery rule use "queryLang": "2.0".');
  } else if ((POWERQUERY_TYPES.has(type) || rule.scheduledParams) && lang !== '2.0') {
    problems.push(`a ${type || 'scheduled'} rule has a PowerQuery body and needs "queryLang": "2.0" `
      + `(got ${lang === undefined ? 'none; omitted is stored as "1.0"' : JSON.stringify(lang)}).`);
  }
  if (type === 'scheduled') {
    if (rule.treatAsThreat !== 'UNDEFINED') {
      problems.push(`a scheduled rule must set "treatAsThreat": "UNDEFINED" (got ${rule.treatAsThreat === undefined ? 'none' : JSON.stringify(rule.treatAsThreat)}). `
        + 'Mitigation is not supported on scheduled rules (400 "can\'t apply mitigation actions on a scheduled rule"), and null is '
        + 'refused as "Field may not be null" even though a GET shows null. Drive any response from a Hyperautomation flow on the alert.');
    }
    if (rule.networkQuarantine !== false) {
      problems.push(`a scheduled rule must set "networkQuarantine": false (got ${rule.networkQuarantine === undefined ? 'none' : JSON.stringify(rule.networkQuarantine)}).`);
    }
  }
  return problems;
}

/** The PowerQuery texts a rule body would store, labelled by field. Only queryLang "2.0". */
export function ruleQueries(rule) {
  const out = [];
  if (!rule || typeof rule !== 'object' || rule.queryLang !== '2.0') return out;
  const add = (where, q) => { if (typeof q === 'string' && q.trim()) out.push({ where, query: q }); };
  add('scheduledParams.query', rule.scheduledParams?.query);
  add('s1ql', rule.s1ql);
  const subs = rule.correlationParams?.subQueries;
  if (Array.isArray(subs)) subs.forEach((s, i) => add(`correlationParams.subQueries[${i}].subQuery`, s?.subQuery));
  return out;
}

/**
 * Check a rule create or update before it is sent. Throws on a payload problem (unless
 * skipRuleChecks) or a lint error (unless skipLint). Returns null when the call is not a rule
 * write, otherwise a summary to attach to the response ({lintVersion, skipped..., findings}).
 */
export function checkRuleWrite(path, body, { skipLint = false, skipRuleChecks = false } = {}) {
  if (!rulesWritePath(path)) return null;
  const rule = body && typeof body === 'object' ? body.data : null;
  if (!rule || typeof rule !== 'object' || Array.isArray(rule)) return null;

  const problems = rulePayloadProblems(rule);
  if (problems.length && !skipRuleChecks) {
    throw new Error(`Custom Detection rule payload refused before sending, ${problems.length} problem(s):\n`
      + problems.map(p => `- ${p}`).join('\n')
      + '\nFix the body and send it again, or pass skipRuleChecks: true to send it unchanged.');
  }

  const findings = [];
  for (const { where, query } of ruleQueries(rule)) {
    for (const f of lintPowerQuery(query)) findings.push({ where, ...f });
  }
  if (!skipLint) {
    const refusal = lintRefusal(findings);
    if (refusal) {
      const where = [...new Set(findings.filter(f => f.severity === 'error').map(f => f.where))].join(', ');
      throw new Error(`Rule not saved. ${refusal.replace(/^PowerQuery lint/, `PowerQuery lint of ${where}`)}`);
    }
  }
  if (!findings.length && !problems.length) return null;
  return {
    lintVersion: PQ_LINT_VERSION,
    ...(skipLint ? { skipLint: true } : {}),
    ...(problems.length ? { skipRuleChecks: true, payloadProblems: problems } : {}),
    findings,
  };
}

// ─── Dashboards ──────────────────────────────────────────────────────────────

/**
 * Parse dashboard content: strict JSON first, then the augmented JSON SDL config files allow
 * (comments, unquoted keys, trailing commas). Returns the object or null when neither parses.
 */
export function parseDashboard(content) {
  if (content && typeof content === 'object') return content;
  if (typeof content !== 'string') return null;
  try { return JSON.parse(content); } catch { /* try augmented JSON */ }
  try { return JSON.parse(augmentedToJson(content)); } catch { return null; }
}

/** Augmented JSON to JSON: drop comments, quote bare keys, drop trailing commas. Strings untouched. */
export function augmentedToJson(text) {
  let out = '';
  let last = '';   // last non-space character written, to tell a key position from a value
  let i = 0;
  const n = text.length;
  const emit = s => { out += s; const t = s.trimEnd(); if (t) last = t[t.length - 1]; };
  while (i < n) {
    const c = text[i];
    if (c === '"' || c === "'") {
      let j = i + 1;
      let body = '';
      while (j < n && text[j] !== c) {
        if (text[j] === '\\' && j + 1 < n) { body += text[j] + text[j + 1]; j += 2; continue; }
        body += text[j]; j++;
      }
      // A single-quoted string becomes a double-quoted one.
      emit(c === '"' ? `"${body}"` : `"${body.replace(/\\'/g, "'").replace(/"/g, '\\"')}"`);
      i = j + 1;
      continue;
    }
    if (c === '/' && text[i + 1] === '/') { while (i < n && text[i] !== '\n') i++; continue; }
    if (c === '/' && text[i + 1] === '*') { const e = text.indexOf('*/', i + 2); i = e === -1 ? n : e + 2; continue; }
    const key = (last === '{' || last === ',') && /[A-Za-z_$]/.test(c) ? /^[A-Za-z_$][\w$]*(?=\s*:)/.exec(text.slice(i, i + 200)) : null;
    if (key) { emit(`"${key[0]}"`); i += key[0].length; continue; }
    if ((c === '}' || c === ']') && last === ',') { const k = out.lastIndexOf(','); out = out.slice(0, k) + out.slice(k + 1); }
    emit(c); i++;
  }
  return out;
}

function graphsOf(value) {
  if (Array.isArray(value)) return value;
  if (typeof value === 'string') {
    try { const v = JSON.parse(value); return Array.isArray(v) ? v : Array.isArray(v?.graphs) ? v.graphs : []; } catch { return []; }
  }
  return [];
}

/** Every PowerQuery panel in a dashboard document: [{tab, index, title, query}]. */
export function dashboardPanels(doc) {
  const out = [];
  if (!doc || typeof doc !== 'object') return out;
  const take = (tab, graphs) => graphsOf(graphs).forEach((g, index) => {
    if (!g || typeof g !== 'object' || g.graphStyle === 'markdown') return;
    if (typeof g.query === 'string' && g.query.trim()) out.push({ tab, index, title: g.title ?? null, query: g.query });
  });
  take(null, doc.graphs);
  if (Array.isArray(doc.tabs)) doc.tabs.forEach((t, i) => take(t?.tabName ?? t?.name ?? `tabs[${i}]`, t?.graphs));
  return out;
}

const panelLabel = p => `${p.tab !== null ? `tab "${p.tab}", ` : ''}panel ${p.index}${p.title ? ` "${p.title}"` : ''}`;

/**
 * Lint every panel query of a dashboard before it is saved. Throws on lint errors unless
 * skipLint, naming each panel. Returns a summary to attach to the response, or null when
 * there is nothing to report. Content that does not parse is reported as unchecked.
 */
export function checkDashboardWrite(content, { skipLint = false } = {}) {
  const doc = parseDashboard(content);
  if (!doc) return { lintVersion: PQ_LINT_VERSION, checked: false, note: 'The content is not JSON or augmented JSON, so panel queries were not linted.' };
  const panels = dashboardPanels(doc);
  const results = panels.map(p => ({ panel: panelLabel(p), findings: lintPowerQuery(p.query) })).filter(r => r.findings.length);
  if (!skipLint) {
    const bad = results.filter(r => r.findings.some(f => f.severity === 'error'));
    if (bad.length) {
      const blocks = bad.map(r => `${r.panel}:\n${r.findings.filter(f => f.severity === 'error').map(f => `- ${f.rule}: ${f.message} Fix: ${f.fix}`).join('\n')}`);
      throw new Error(`Dashboard not saved. PowerQuery lint found problems in ${bad.length} of ${panels.length} panel queries that make them `
        + `fail or return wrong rows. Fix the panels and save again, or pass skipLint: true to save unchanged.\n${blocks.join('\n')}`);
    }
  }
  if (!results.length) return null;
  return { lintVersion: PQ_LINT_VERSION, ...(skipLint ? { skipLint: true } : {}), panelsChecked: panels.length, panels: results };
}

/** True when an sdl_put_file call writes a dashboard: a /dashboards/ path or a udoId. */
export function isDashboardWrite({ path, udoId } = {}) {
  if (udoId !== undefined && udoId !== null && udoId !== '') return true;
  return String(path ?? '').trim().toLowerCase().startsWith('/dashboards/');
}

/** Add a `lint` (or other) key to a JSON string or object result. */
export function attachToResult(out, key, value) {
  if (value === null || value === undefined) return out;
  if (typeof out === 'string') {
    try {
      const o = parseJsonExact(out);
      if (o && typeof o === 'object' && !Array.isArray(o)) return JSON.stringify({ ...o, [key]: value }, null, 2);
      return JSON.stringify({ result: o, [key]: value }, null, 2);
    } catch { return `${out}\n\n${key}: ${JSON.stringify(value)}`; }
  }
  if (out && typeof out === 'object' && !Array.isArray(out)) return { ...out, [key]: value };
  return { result: out, [key]: value };
}
