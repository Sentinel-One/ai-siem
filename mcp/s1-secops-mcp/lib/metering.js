/**
 * Default exclusion of SDL ingest-metering rows from PowerQuery.
 *
 * Every HEC/collector ingest writes receive-time accounting rows under the
 * source's own dataSource.name: tag='logVolume', metric logBytes|logEvents,
 * value, path1, and no event fields. Unfiltered per-source counts, baselines,
 * schema samples and "is this source silent?" checks all include them. The
 * console's XDR view hides them (its preFilter is dataSource.category='security',
 * which metering rows lack); the API and the All Data view do not.
 *
 * Live-verified 2026-10-03 over a fixed 12h window: unfiltered 383,044, metering
 * 7,390, `tag != 'logVolume'` 375,654, which reconciles exactly. Rows with no
 * `tag` are KEPT by `!=`, so the older `(tag != 'logVolume' OR !(tag = *))` form
 * is redundant (same 375,654) and costs an extra predicate.
 *
 * The predicate goes into the INITIAL filter (before the first pipe), the stage
 * that is evaluated during the scan, which is the cheapest place to drop rows.
 */

export const METERING_PREDICATE = "tag != 'logVolume'";

// Queries that open with one of these commands do not scan the event stream
// directly (inventory, config tables, multi-branch queries), so a leading
// predicate would be wrong or rejected. They are passed through unchanged.
export const PASSTHROUGH_COMMANDS = new Set(['datasource', 'dataset', 'join', 'union', 'inputlookup', 'lookup', 'savelookup']);

// The opening command's name. A join can carry its type first
// (`| [sql] [inner|left|outer] join`), so skip that prefix to reach `join`;
// otherwise `| left join` reads as `left` and gets the predicate prepended,
// which SDL rejects (400 "join can only be used as the first command").
// Same prefix as SUBQUERY_CMD in lib/lrq-scope.js.
const OPENING_COMMAND = /^\|\s*(?:sql\s+)?(?:(?:inner|left|outer)\s+)?([A-Za-z_]+)/i;

/**
 * Index of the first `|` that is outside single or double quotes AND at
 * parenthesis depth 0, or -1. This is the split point between the initial
 * filter and the rest of the pipeline. Depth matters: a subquery in the
 * initial filter (`f in (a | group 1 by f) | group n=count()`) has its own
 * `|`, and splitting there sends unbalanced parentheses (HTTP 400
 * `Expected ")"`). Mirrors `_first_top_level_pipe` in
 * mgmt-console-api/scripts/pq.py.
 *
 * A `//` comment outside quotes runs to the end of the line, and a `|` inside it
 * is not a pipe: splitting there turned a commented-out stage into a real one.
 *
 * With `{ ignoreParens: true }` the depth check is off and the first unquoted
 * `|` is returned wherever it sits, including inside parentheses. Use that to
 * ask "does this query contain a pipe at all?" (see hasUnquotedPipe).
 */
export function firstTopLevelPipe(q, { ignoreParens = false } = {}) {
  const s = String(q ?? '');
  let quote = null;
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) {
      if (c === '\\') { i++; continue; }
      if (c === quote) quote = null;
    } else if (c === '/' && s[i + 1] === '/') {
      const nl = s.indexOf('\n', i);
      if (nl === -1) return -1;
      i = nl;
    } else if (c === "'" || c === '"') {
      quote = c;
    } else if (c === '(') {
      depth++;
    } else if (c === ')') {
      depth = Math.max(0, depth - 1);
    } else if (c === '|' && (ignoreParens || depth === 0)) {
      return i;
    }
  }
  return -1;
}

/**
 * The query without the whitespace and whole-line `//` comments that open it, or
 * the query unchanged when it does not open with a comment. A comment-only first
 * line is not an initial filter: wrapping it as one sends `(// note\n)`, which
 * SDL rejects (HTTP 400).
 */
export function stripLeadingComments(q) {
  const s = String(q ?? '');
  let t = s.trimStart();
  if (!t.startsWith('//')) return s;
  while (t.startsWith('//')) {
    const nl = t.indexOf('\n');
    t = nl === -1 ? '' : t.slice(nl + 1).trimStart();
  }
  return t;
}

/** True when the query has any `|` outside quotes, at any parenthesis depth. */
export function hasUnquotedPipe(q) {
  return firstTopLevelPipe(q, { ignoreParens: true }) !== -1;
}

/**
 * Return { query, applied, reason }. `query` is the text to send.
 * Never throws; anything it cannot classify safely is passed through.
 */
export function excludeMetering(query) {
  const q = String(query ?? '');
  if (/logVolume/i.test(q)) {
    return { query: q, applied: false, reason: 'query references logVolume explicitly' };
  }
  const body = stripLeadingComments(q);
  const pipe = firstTopLevelPipe(body);
  const initial = (pipe === -1 ? body : body.slice(0, pipe)).trim();
  const rest = pipe === -1 ? '' : body.slice(pipe);

  if (!initial) {
    const cmd = (rest.match(OPENING_COMMAND) || [])[1]?.toLowerCase();
    if (!cmd) return { query: q, applied: false, reason: 'empty query' };
    if (PASSTHROUGH_COMMANDS.has(cmd)) {
      return { query: q, applied: false, reason: `query opens with | ${cmd}, which does not scan the event stream directly` };
    }
    return { query: `${METERING_PREDICATE} ${rest}`, applied: true, reason: 'added as the initial filter' };
  }
  // Parenthesise the caller's filter so a top-level OR keeps its meaning. The
  // closing paren goes on its own line so a trailing // comment cannot eat it.
  return {
    query: `${METERING_PREDICATE} and (${initial}\n)${rest ? ` ${rest}` : ''}`,
    applied: true,
    reason: 'ANDed into the initial filter',
  };
}
