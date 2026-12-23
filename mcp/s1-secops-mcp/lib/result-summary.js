/**
 * Column summary of a query result (1.7.4), so a large result can be described to the model
 * without its rows: row count, columns, per-column stats and a small sample.
 *
 * Per column:
 *   type        number | string | boolean | object | mixed | empty. A string that parses as a
 *               finite number counts as a number: SDL columns are type-locked at first ingest, so a
 *               numeric field often arrives as strings, and integers beyond 2^53 arrive as exact
 *               integer strings (lib/json.js).
 *   nullCount   rows where the value is null, absent or the empty string
 *   distinct    distinct non-null values, counted up to distinctCap; distinctCapped is true when
 *               the column has more, and then distinct is a lower bound
 *   top         the topN most frequent non-null values with their counts. When the column passed
 *               distinctCap, values first seen after the cap are not counted, so topApproximate is true
 *   min / max   for number columns: exact for integers (BigInt), else floating point
 */

export const SUMMARY_DEFAULTS = Object.freeze({ sampleRows: 5, maxSampleRows: 20, topN: 5, maxTopN: 20, distinctCap: 1000 });

const NUM_STR = /^\s*-?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?\s*$/;
const INT_STR = /^\s*-?\d+\s*$/;

function kindOf(v) {
  if (typeof v === 'number') return Number.isFinite(v) ? 'number' : 'string';
  if (typeof v === 'bigint') return 'number';
  if (typeof v === 'boolean') return 'boolean';
  if (typeof v === 'string') return NUM_STR.test(v) ? 'number' : 'string';
  if (typeof v === 'object') return 'object';
  return 'string';
}

const isNull = v => v === null || v === undefined || v === '';
const keyOf = v => (typeof v === 'object' ? JSON.stringify(v) : typeof v === 'string' ? v : String(v));

function isIntegral(v) {
  if (typeof v === 'bigint') return true;
  if (typeof v === 'number') return Number.isSafeInteger(v);
  return typeof v === 'string' && INT_STR.test(v);
}

function fromBig(b) {
  const n = Number(b);
  return Number.isSafeInteger(n) ? n : b.toString();
}

/** Columns in order: the result's column descriptors first, then any other keys in order seen. */
function columnNames(rows, columns) {
  const out = [];
  const seen = new Set();
  for (const c of columns || []) {
    const n = typeof c === 'string' ? c : c?.name;
    if (typeof n === 'string' && !seen.has(n)) { seen.add(n); out.push(n); }
  }
  for (const r of rows) {
    if (!r || typeof r !== 'object') continue;
    for (const k of Object.keys(r)) if (!seen.has(k)) { seen.add(k); out.push(k); }
  }
  return out;
}

function clampInt(v, name, { dflt, min, max }) {
  if (v === undefined || v === null) return dflt;
  const n = Number(v);
  if (!Number.isFinite(n)) throw new Error(`${name} must be a number`);
  return Math.max(min, Math.min(max, Math.floor(n)));
}

export function summaryOptions({ sampleRows, topN, distinctCap } = {}) {
  return {
    sampleRows: clampInt(sampleRows, 'summarySampleRows', { dflt: SUMMARY_DEFAULTS.sampleRows, min: 0, max: SUMMARY_DEFAULTS.maxSampleRows }),
    topN: clampInt(topN, 'summaryTopN', { dflt: SUMMARY_DEFAULTS.topN, min: 1, max: SUMMARY_DEFAULTS.maxTopN }),
    distinctCap: clampInt(distinctCap, 'summaryDistinctCap', { dflt: SUMMARY_DEFAULTS.distinctCap, min: 1, max: 100000 }),
  };
}

/** Summarise rows (array of objects). `columns` (LRQ descriptors or names) fixes the column order. */
export function summarizeRows(rows, { columns, sampleRows, topN, distinctCap } = {}) {
  const opts = summaryOptions({ sampleRows, topN, distinctCap });
  const list = Array.isArray(rows) ? rows : [];
  const names = columnNames(list, columns);
  const stats = names.map(() => ({ nulls: 0, counts: new Map(), capped: false, kinds: new Set(), ints: true, numStr: false, numMin: null, numMax: null, bigMin: null, bigMax: null }));

  for (const r of list) {
    const row = r && typeof r === 'object' ? r : {};
    names.forEach((name, i) => {
      const v = row[name];
      const s = stats[i];
      if (isNull(v)) { s.nulls++; return; }
      const kind = kindOf(v);
      s.kinds.add(kind);
      const k = keyOf(v);
      if (s.counts.has(k)) s.counts.set(k, s.counts.get(k) + 1);
      else if (s.counts.size < opts.distinctCap) s.counts.set(k, 1);
      else s.capped = true;
      if (kind === 'number') {
        if (typeof v === 'string') s.numStr = true;
        const num = Number(v);
        if (s.numMin === null || num < s.numMin) s.numMin = num;
        if (s.numMax === null || num > s.numMax) s.numMax = num;
        if (s.ints && isIntegral(v)) {
          const b = BigInt(typeof v === 'string' ? v.trim() : v);
          if (s.bigMin === null || b < s.bigMin) s.bigMin = b;
          if (s.bigMax === null || b > s.bigMax) s.bigMax = b;
        } else {
          s.ints = false;
        }
      }
    });
  }

  const columnStats = names.map((name, i) => {
    const s = stats[i];
    const kinds = [...s.kinds];
    const type = kinds.length === 0 ? 'empty' : kinds.length === 1 ? kinds[0] : 'mixed';
    const top = [...s.counts.entries()]
      .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .slice(0, opts.topN)
      .map(([value, count]) => ({ value, count }));
    const out = { name, type, nullCount: s.nulls, distinct: s.counts.size, ...(s.capped ? { distinctCapped: true, topApproximate: true } : {}), top };
    if (type === 'number') {
      if (s.ints && s.bigMin !== null) { out.min = fromBig(s.bigMin); out.max = fromBig(s.bigMax); }
      else { out.min = s.numMin; out.max = s.numMax; }
      if (s.numStr) out.numericStrings = true;
    }
    return out;
  });

  return {
    rowCount: list.length,
    columns: names,
    columnStats,
    sample: list.slice(0, opts.sampleRows),
    options: opts,
  };
}
