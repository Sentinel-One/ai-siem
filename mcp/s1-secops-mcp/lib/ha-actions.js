// Offline Hyperautomation action library search, ported from the hyperautomation skill's
// scripts/find_action.py so the server can answer without spawning python3.
//
// findActions() returns what `find_action.py ... --json` prints: { total, shown, results }, with
// the same filtering, ranking, tie-breaks and key order. tests/reference-parity.test.mjs checks
// it against the script. Where the script exits 2 with a plain-text message (a usage error or an
// unreadable data file), the port returns { error: '<the same message text>' }.

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

// ---------------------------------------------------------------------------------------------
// Python compatibility helpers
// ---------------------------------------------------------------------------------------------

/** Python truthiness: None, False, 0, '', [] and {} are false. */
function pyTruthy(v) {
  if (v === null || v === undefined || v === false || v === 0 || v === '') return false;
  if (Array.isArray(v)) return v.length > 0;
  if (typeof v === 'object') return Object.keys(v).length > 0;
  return true;
}

/** Python str() for the values that occur in the library (strings, numbers, None, booleans). */
function pyStr(v) {
  if (typeof v === 'string') return v;
  if (v === null || v === undefined) return 'None';
  if (v === true) return 'True';
  if (v === false) return 'False';
  return String(v);
}

/** Python len(): code points, not UTF-16 code units. */
function pyLen(s) {
  let n = 0;
  for (const _ of s) n++;
  return n;
}

/** Python string ordering: by code point, not by UTF-16 code unit as JavaScript's < does. */
function pyCmp(a, b) {
  if (a === b) return 0;
  const A = Array.from(a);
  const B = Array.from(b);
  const n = Math.min(A.length, B.length);
  for (let i = 0; i < n; i++) {
    if (A[i] !== B[i]) return A[i].codePointAt(0) < B[i].codePointAt(0) ? -1 : 1;
  }
  return A.length - B.length;
}

// ---------------------------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------------------------

/**
 * Load assets/action-library.json and assets/marketplace-templates.json from a skills checkout
 * (the folder holding hyperautomation/). Returns null when the action library is absent.
 * `templates` is null when its file is absent; findActions then reports the error the script
 * would, but only for a templates search.
 */
export function loadHaLibrary(skillsDir) {
  const assets = join(skillsDir, 'hyperautomation', 'assets');
  const libPath = join(assets, 'action-library.json');
  if (!existsSync(libPath)) return null;
  const lib = JSON.parse(readFileSync(libPath, 'utf-8'));
  const tplPath = join(assets, 'marketplace-templates.json');
  const templates = existsSync(tplPath) ? JSON.parse(readFileSync(tplPath, 'utf-8')) : null;
  return { lib, templates };
}

// ---------------------------------------------------------------------------------------------
// find_action.py
// ---------------------------------------------------------------------------------------------

// Every term must occur as a substring of the lower-cased text (terms are already lower-case).
function allIn(haystack, terms) {
  const h = haystack.toLowerCase();
  return terms.every((t) => h.includes(t));
}

function searchActions(lib, terms, integration, actionId) {
  const out = [];
  for (const g of lib.integrations) {
    const gtext = [g.label, g.product_key || '', g.integration_id].map(pyStr).join(' ');
    if (integration && !gtext.toLowerCase().includes(integration.toLowerCase())) continue;
    for (const a of g.actions) {
      if (actionId) {
        // --id ignores the terms for matching (they still rank).
        const derived = a.derived_from === undefined ? [] : a.derived_from;
        if (actionId !== a.public_action_id && !derived.includes(actionId)) continue;
      } else {
        const text = [gtext, a.name, a.method || '', a.url_path || '', a.description || ''].map(pyStr).join(' ');
        if (!allIn(text, terms)) continue;
      }
      const name = a.name.toLowerCase();
      const urlPath = (a.url_path || '').toLowerCase();
      const score = terms.filter((t) => name.includes(t)).length * 3 + terms.filter((t) => urlPath.includes(t)).length;
      // Same construction as the Python dict literal: the four leading keys first, then the
      // action's own keys. A duplicate key keeps its first position and takes the later value.
      out.push({ integration: g.label, integration_id: g.integration_id, product_key: g.product_key ?? null, _score: score, ...a });
    }
  }
  // Key: (-score, len(name), integration.lower(), name.lower()). Array sort is stable.
  out.sort((x, y) => (y._score - x._score)
    || (pyLen(x.name) - pyLen(y.name))
    || pyCmp(x.integration.toLowerCase(), y.integration.toLowerCase())
    || pyCmp(x.name.toLowerCase(), y.name.toLowerCase()));
  for (const r of out) delete r._score;
  return out;
}

function searchTemplates(lib, terms) {
  return lib.templates.filter((t) => allIn([t.name, t.description, t.steps.join(' '), t.integrations.join(' ')].join(' '), terms));
}

/**
 * find_action.py --json.
 *   lib        the parsed action-library.json (loadHaLibrary().lib)
 *   templates  the parsed marketplace-templates.json (loadHaLibrary().templates), or null
 *   opts       { terms: string[], integration, actionId, templates: bool, listIntegrations: bool,
 *                limit (default 20; 0 or negative = no limit) }
 * Precedence follows the script: templates, then listIntegrations, then the action search.
 */
export function findActions(lib, templates, opts = {}) {
  const { terms: rawTerms = [], integration, actionId, templates: wantTemplates = false,
    listIntegrations = false, limit = 20 } = opts;
  const terms = (Array.isArray(rawTerms) ? rawTerms : [rawTerms]).map((t) => String(t).toLowerCase());
  const lim = limit == null ? 20 : Math.trunc(Number(limit));

  let rows;
  if (wantTemplates) {
    if (!templates) return { error: 'cannot read hyperautomation/assets/marketplace-templates.json' };
    rows = searchTemplates(templates, terms);
  } else if (listIntegrations) {
    rows = lib.integrations
      .filter((g) => allIn([g.label, g.product_key || '', g.integration_id].join(' '), terms))
      .map((g) => ({ integration: g.label, product_key: g.product_key ?? null, integration_id: g.integration_id, actions: g.actions.length }));
  } else {
    if (!terms.length && !actionId && !integration) {
      // argparse ap.error(): usage on stderr, exit 2.
      return { error: 'give search terms, --id, --integration, --list-integrations or --templates' };
    }
    rows = searchActions(lib, terms, integration ? String(integration) : integration, actionId ? String(actionId) : actionId);
  }

  const total = rows.length;
  if (lim > 0) rows = rows.slice(0, lim);
  return { total, shown: rows.length, results: rows };
}
