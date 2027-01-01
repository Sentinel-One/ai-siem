// Pre-flight PowerQuery lint for powerquery_run.
//
// A JavaScript port of the general path of powerquery/scripts/pq_lint.py (no
// Custom Detection rule type, no perf or Summary Service tier), because the
// server image has no Python. Function names and order follow the Python file
// so the two can be read side by side. The rule catalogue, unknown-function
// table and EDR field patterns are generated from the Python engine into
// pq-lint-rules.json by scripts/sync_pq_lint_rules.py, and
// tests/powerquery-lint.test.mjs checks that both engines return identical
// findings.
//
// Every error-severity rule is a measured behaviour: an HTTP 400 or 500, or a
// query that returns 0 rows (or every row) without an error.

import { readFileSync } from 'node:fs';

const DATA = JSON.parse(readFileSync(new URL('./pq-lint-rules.json', import.meta.url), 'utf8'));

export const PQ_LINT_VERSION = DATA.version;

const EDR_FIELDS = DATA.edrFields.map(e => ({ rx: new RegExp(e.pattern, e.flags), hasQuote: e.pattern.includes("'"), message: e.message }));
const WRITE_COMMANDS = DATA.writeCommands;

function finding(rule, message, fix) {
  const r = DATA.rules[rule];
  return { rule, severity: r.severity, message: message ?? r.message, fix: fix ?? r.fix, case: r.case };
}

// ---------------------------------------------------------------- text helpers
const LITERAL = "'(?:[^'\\\\]|\\\\.)*'|\"(?:[^\"\\\\]|\\\\.)*\"";
const literalRe = () => new RegExp(LITERAL, 'gs');
const blank = n => ' '.repeat(n);
const isSpace = s => s.trim() === '';
const pyStrip = s => s.trim();
const pySplit = s => s.trim().split(/\s+/).filter(Boolean);
const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export function stripStrings(q) {
  return q.replace(literalRe(), m => m[0] + blank(m.length - 2) + m[m.length - 1]);
}

function stripTemplates(q) {
  return q.replace(/\{\{.*?\}\}/gs, m => blank(m.length));
}

// One left-to-right pass: // comments outside quotes blanked, and quoted literals blanked
// (quotes and length kept) unless keepStrings. Returns the text and the literal spans that sit
// outside comments. A quote inside a comment opens no string, and // inside a string is text.
function scan(q, keepStrings = false) {
  const out = [];
  const spans = [];
  const lit = new RegExp(LITERAL, 'sy');
  let i = 0;
  const n = q.length;
  while (i < n) {
    const c = q[i];
    if (c === "'" || c === '"') {
      lit.lastIndex = i;
      const m = lit.exec(q);
      if (m) {
        const t = m[0];
        out.push(keepStrings ? t : t[0] + blank(t.length - 2) + t[t.length - 1]);
        spans.push([i, i + t.length]);
        i += t.length;
        continue;
      }
    } else if (c === '/' && q.startsWith('//', i)) {
      let j = q.indexOf('\n', i);
      if (j === -1) j = n;
      out.push(blank(j - i));
      i = j;
      continue;
    }
    out.push(c);
    i += 1;
  }
  return [out.join(''), spans];
}

const blankText = q => scan(q)[0];
const uncomment = q => scan(q, true)[0];

export function prepare(q) {
  return blankText(stripTemplates(q)).replaceAll('||', ' OR ');
}

const VALUE_BEFORE = /(?:[=<>]|\b(?:contains|matches|starts_with|ends_with|in)(?::\w+)?)\s*$/i;

// A quoted literal that is an indexed field name ('a[0].b') in field position. A literal after
// an operator (x contains 'list[1]') or inside parentheses (an in-list or a function argument)
// is a value and is not flagged.
// A quoted literal in the field list of any(...) / all(...): any(a, 'b c') contains 'x'.
function anyQuotedField(qt) {
  const [b, spans] = scan(qt);
  const starts = new Set(spans.map(([a]) => a));
  for (const m of b.matchAll(/\b(?:any|all)\s*\(/gi)) {
    let d = 1;
    let j = m.index + m[0].length;
    let lits = false;
    while (j < b.length && d) {
      if (b[j] === '(') d += 1;
      else if (b[j] === ')') d -= 1;
      else if (d === 1 && starts.has(j)) lits = true;
      j += 1;
    }
    if (lits && /^\s*(?:!?=|==|contains|matches|starts_with|ends_with|in\b)/i.test(b.slice(j))) return true;
  }
  return false;
}

function quotedIndexedName(qt) {
  const [b, spans] = scan(qt);
  const depth = new Array(b.length + 1).fill(0);
  let d = 0;
  for (let k = 0; k < b.length; k++) {
    depth[k] = d;
    if (b[k] === '(') d += 1;
    else if (b[k] === ')' && d > 0) d -= 1;
  }
  for (const [a, e] of spans) {
    if (!/^[A-Za-z_][\w.]*\[\d+\][\w.]*$/.test(qt.slice(a + 1, e - 1))) continue;
    if (depth[a] > 0 || VALUE_BEFORE.test(b.slice(0, a))) continue;
    return true;
  }
  return false;
}

function splitInitial(q) {
  const s = prepare(q);
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '|' && s[i + 1] !== '|' && (i === 0 || s[i - 1] !== '|')) return [pyStrip(q.slice(0, i)), q.slice(i)];
  }
  return [pyStrip(q), ''];
}

function depthMask(s) {
  let out = '';
  let depth = 0;
  for (const ch of s) {
    if (ch === '(') {
      depth += 1;
      out += depth > 1 ? ' ' : '(';
    } else if (ch === ')') {
      out += depth > 1 ? ' ' : ')';
      depth = Math.max(0, depth - 1);
    } else {
      out += depth === 0 ? ch : ' ';
    }
  }
  return out;
}

function stages(s) {
  const parts = [];
  let cur = '';
  let depth = 0;
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (ch === '(' || ch === '[') depth += 1;
    else if (ch === ')' || ch === ']') depth = Math.max(0, depth - 1);
    if (ch === '|' && depth === 0) {
      if (s[i + 1] === '|') {
        cur += '  ';
        i += 2;
        continue;
      }
      parts.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
    i += 1;
  }
  parts.push(cur);
  return parts;
}

function cmd(stage) {
  const words = pySplit(stage);
  if (!words.length) return '';
  const w0 = words[0].toLowerCase();
  if (['left', 'inner', 'outer', 'right', 'full', 'sql'].includes(w0) && words.length > 1) {
    if (words[1].toLowerCase() === 'join' || (words.length > 2 && words[2].toLowerCase() === 'join')) return 'join';
  }
  return w0;
}

function parenGroups(s) {
  const out = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '(') {
      depth += 1;
      if (depth === 1) start = i + 1;
    } else if (ch === ')' && depth) {
      depth -= 1;
      if (depth === 0) out.push([start, i]);
    }
  }
  return out;
}

export function pipelines(s) {
  const out = [];
  const walk = text => {
    const sts = stages(text);
    out.push(sts);
    for (const st of sts) {
      const branchy = ['union', 'join'].includes(cmd(st));
      for (const [a, b] of parenGroups(st)) {
        const inner = st.slice(a, b);
        if (branchy || depthMask(inner).replaceAll('||', '').includes('|')) {
          walk(inner);
        } else {
          for (const [c, d] of parenGroups(inner)) {
            if (depthMask(inner.slice(c, d)).includes('|')) walk(inner.slice(c, d));
          }
        }
      }
    }
  };
  walk(s);
  return out;
}

function maskSubqueries(stage) {
  const chars = stage.split('');
  for (const [a, b] of parenGroups(stage)) {
    if (stage.slice(a, b).includes('|')) for (let k = a; k < b; k++) chars[k] = ' ';
  }
  return chars.join('');
}

// earlyOnly stops at the first | limit, | group or | lookup (filters after them are evaluated
// on fewer rows, where == null is accepted).
const NULL_OK_AFTER = ['limit', 'group', 'lookup'];
function filterContexts(pl, earlyOnly = false) {
  const out = [];
  if (pl.length && !['union', 'join'].includes(cmd(pl[0]))) out.push([maskSubqueries(pl[0]), true]);
  for (const st of pl.slice(1)) {
    if (earlyOnly && NULL_OK_AFTER.includes(cmd(st))) break;
    if (cmd(st) === 'filter') out.push([maskSubqueries(pyStrip(st).slice('filter'.length)), false]);
  }
  return out;
}

function lookupNames(pl) {
  const names = new Set();
  for (const st of pl.slice(1)) {
    if (cmd(st) === 'lookup') {
      const head = pyStrip(st).slice('lookup'.length).split(/\bfrom\b/)[0];
      for (const m of head.matchAll(/([A-Za-z_][\w.]*)\s*=(?!=)/g)) names.add(m[1]);
    }
  }
  return names;
}

// ---------------------------------------------------------------- backslash helpers
const REGEX_OP = /\b(?:matches|regex)\s*(?::\w+)?\s*/gi;
const LIT_LIST = new RegExp(`^\\(\\s*(?:[rR]?(?:${LITERAL})\\s*,?\\s*)+\\)?`, 's');

function isRaw(q, start) {
  return start > 0 && 'rR'.includes(q[start - 1]) && (start < 2 || !(/^[\p{L}\p{N}]$/u.test(q[start - 2]) || '_.'.includes(q[start - 2])));
}

function unterminatedQuote(q) {
  let quote = null;
  let start = 0;
  let i = 0;
  while (i < q.length) {
    const ch = q[i];
    if (quote) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
    } else if (ch === '/' && q[i + 1] === '/') {
      const nl = q.indexOf('\n', i);
      i = nl < 0 ? q.length : nl;
      continue;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      start = i;
    }
    i += 1;
  }
  return quote !== null && q.slice(start + 1).includes('\\' + quote);
}

function regexLiteralSpans(q) {
  const out = [];
  for (const m of q.matchAll(REGEX_OP)) {
    const end = m.index + m[0].length;
    const rest = q.slice(end);
    const lst = rest.match(LIT_LIST);
    if (lst) {
      for (const x of lst[0].matchAll(literalRe())) out.push([end + x.index, end + x.index + x[0].length]);
      continue;
    }
    const one = /^[rR]?/.exec(rest)[0].length;
    const sticky = new RegExp(LITERAL, 'sy');
    sticky.lastIndex = one;
    const lit = sticky.exec(rest);
    if (lit) out.push([end + lit.index, end + lit.index + lit[0].length]);
  }
  return out;
}

function singleBackslash(body) {
  let i = 0;
  while (i < body.length) {
    if (body[i] === '\\') {
      // \\ is one backslash; \' and \" are an escaped quote, also kept
      if (body[i + 1] === '\\' || body[i + 1] === "'" || body[i + 1] === '"') {
        i += 2;
        continue;
      }
      return true;
    }
    i += 1;
  }
  return false;
}

const RX_OPERATORS = new Set('+*?()[]{}|^$');
const RX_SAME = new Set('/:');
const isAlnum = (c) => /^[\p{L}\p{N}]$/u.test(c);

// How bad the backslashes the string drops are in a regex literal: 'error' when the regex
// changes (a letter or digit, an operator, - inside [...], a trailing backslash), 'warning' for
// a dot or other punctuation, null when none is dropped or the regex is the same (\/, \:, - outside [...]).
function droppedBackslash(body) {
  const chars = Array.from(body);
  const decoded = []; // [char, dropped]; a doubled backslash decodes to one kept backslash
  let i = 0;
  while (i < chars.length) {
    const c = chars[i];
    if (c === '\\') {
      if (i + 1 >= chars.length) return 'error';
      const n = chars[i + 1];
      decoded.push([n, !'\\\'"'.includes(n)]);
      i += 2;
      continue;
    }
    decoded.push([c, false]);
    i += 1;
  }
  let worst = null;
  let inClass = false;
  let j = 0;
  while (j < decoded.length) {
    const [c, dropped] = decoded[j];
    if (c === '\\' && !dropped) {
      j += 2;
      continue;
    }
    if (dropped) {
      if (isAlnum(c) || RX_OPERATORS.has(c) || (c === '-' && inClass)) return 'error';
      if (!(RX_SAME.has(c) || c === '-')) worst = 'warning';
    }
    if (c === '[' && !inClass) inClass = true;
    else if (c === ']' && inClass) inClass = false;
    j += 1;
  }
  return worst;
}

// ---------------------------------------------------------------- other helpers
/** True when the text before position i ends in ! or the word not (spaces skipped). */
function negatedBefore(s, i) {
  let j = i - 1;
  while (j >= 0 && /\s/.test(s[j])) j--;
  if (j < 0) return false;
  if (s[j] === '!') return true;
  return /(?:^|[^\w])not$/i.test(s.slice(Math.max(0, j - 3), j + 1));
}

const EQ_PIN = /(?<![\w.])([A-Za-z_][\w.]*)\s*==?\s*('[^']*'|"[^"]*"|-?\d+(?:\.\d+)?(?![\w.]))/g;

// str(float(x)) in Python, so numeric values compare as the Python engine does.
function pyFloatStr(text) {
  const x = Number(text);
  if (x === 0) return Object.is(x, -0) || text.trim().startsWith('-') ? '-0.0' : '0.0';
  if (!Number.isFinite(x)) return x > 0 ? 'inf' : '-inf';
  const [mant, expStr] = x.toExponential().split('e');
  const exp = Number(expStr);
  const neg = mant.startsWith('-');
  const digits = mant.replace('-', '').replace('.', '');
  let body;
  if (exp >= -4 && exp < 16) {
    if (exp >= 0) {
      const intPart = digits.slice(0, exp + 1).padEnd(exp + 1, '0');
      const frac = digits.slice(exp + 1) || '0';
      body = `${intPart}.${frac}`;
    } else {
      body = `0.${'0'.repeat(-exp - 1)}${digits}`;
    }
  } else {
    const m = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
    body = `${m}e${exp < 0 ? '-' : '+'}${String(Math.abs(exp)).padStart(2, '0')}`;
  }
  return (neg ? '-' : '') + body;
}

function contradiction(q) {
  const initial = splitInitial(q)[0];
  const blankText = scan(initial)[0];
  if (/\bor\b|\|\|/i.test(blankText)) return null;
  const masked = blankText.split('');
  for (const m of blankText.matchAll(/(?:!|\bnot\b)\s*\(/gi)) {
    let depth = 0;
    let j = m.index + m[0].length - 1;
    while (j < blankText.length) {
      depth += blankText[j] === '(' ? 1 : 0;
      depth -= blankText[j] === ')' ? 1 : 0;
      masked[j] = ' ';
      if (depth === 0) break;
      j += 1;
    }
  }
  const maskedS = depthMask(masked.join(''));
  const pins = new Map();
  for (const m of maskedS.matchAll(EQ_PIN)) {
    const prev = m.index > 0 ? maskedS[m.index - 1] : '';
    if (negatedBefore(maskedS, m.index) || prev === '.' || prev === '!') continue;
    const g2Start = m.index + m[0].length - m[2].length;
    const raw = initial.slice(g2Start, g2Start + m[2].length);
    const val = raw[0] === "'" || raw[0] === '"' ? raw.slice(1, -1) : raw;
    const key = /^-?\d+(?:\.\d+)?$/.test(val) ? pyFloatStr(val) : val;
    if (!pins.has(m[1])) pins.set(m[1], new Map());
    const vals = pins.get(m[1]);
    if (!vals.has(key)) vals.set(key, raw);
  }
  for (const [fld, vals] of pins) {
    if (vals.size > 1) {
      const [a, b] = [...vals.values()];
      return [fld, a, b];
    }
  }
  return null;
}

/** A let right-hand side that yields a number: a literal, number()/len(), or arithmetic with a digit. */
const letNumeric = rhs => /^-?\d+(?:\.\d+)?$/.test(rhs) || /^(?:number|len)\s*\(/i.test(rhs) || /[-+*/%]\s*-?\d|\d\s*[-+*/%]/.test(rhs);

// Names a | let stage sets to a computed number: a number literal, number(), len(), or
// arithmetic with a number. A plain field copy is left out: SDL converts a quoted number for it.
function numericLets(blankText) {
  const names = new Set();
  for (const m of blankText.matchAll(/\|\s*let\s+([^|]*)/gi)) {
    const body = m[1];
    const parts = [];
    let depth = 0;
    let start = 0;
    const chars = body.split('');
    chars.forEach((ch, i) => {
      depth += (ch === '(' ? 1 : 0) - (ch === ')' ? 1 : 0);
      if (ch === ',' && depth === 0) {
        parts.push(body.slice(start, i));
        start = i + 1;
      }
    });
    parts.push(body.slice(start));
    for (const part of parts) {
      const a = /^\s*([A-Za-z_][\w.]*)\s*=(?!=)\s*([\s\S]*?)\s*$/.exec(part);
      if (a && letNumeric(a[2])) names.add(a[1]);
    }
  }
  return names;
}

// (inside count(), in a | filter after a group, in a | filter on a number computed by let):
// a quoted number compared where SDL does not convert it. qt is the query with templates blanked.
function quotedNumbers(qt) {
  const blankText = scan(qt)[0];
  const gm = /\|\s*group\b/i.exec(blankText);
  let agg = false;
  let post = false;
  let letQ = false;
  for (const m of qt.matchAll(literalRe())) {
    if (blankText[m.index] !== m[0][0] || !/^-?\d+(?:\.\d+)?$/.test(m[0].slice(1, -1))) continue;
    const pre = blankText.slice(0, m.index);
    if (!/(?:==?|!=|<=?|>=?)\s*$/.test(pre)) continue;
    const calls = [...pre.matchAll(/\bcount\s*\(/gi)];
    if (calls.length) {
      const last = calls.at(-1);
      let depth = 1;
      for (const ch of pre.slice(last.index + last[0].length)) {
        depth += (ch === '(' ? 1 : 0) - (ch === ')' ? 1 : 0);
        if (depth === 0) break;
      }
      if (depth > 0) {
        agg = true;
        continue;
      }
    }
    const flat = pre.replaceAll('||', '  ');
    if (!/^\s*filter\b/i.test(flat.slice(flat.lastIndexOf('|') + 1))) continue;
    if (gm && m.index > gm.index) {
      post = true;
      continue;
    }
    const name = /([A-Za-z_][\w.]*)\s*(?:==?|!=|<=?|>=?)\s*$/.exec(pre);
    if (name && numericLets(pre).has(name[1])) letQ = true;
  }
  return [agg, post, letQ];
}

function letNames(stage) {
  const body = pyStrip(stage).slice('let'.length);
  let depth = 0;
  let part = '';
  const parts = [];
  for (const ch of body) {
    depth += ch === '(' ? 1 : 0;
    depth -= ch === ')' ? 1 : 0;
    if (ch === ',' && depth === 0) {
      parts.push(part);
      part = '';
    } else {
      part += ch;
    }
  }
  parts.push(part);
  const out = [];
  for (const p of parts) {
    const m = /^\s*([A-Za-z_][\w.]*)\s*=(?!=)/.exec(p);
    if (m) out.push(m[1]);
  }
  return out;
}

function branchOutput(branch) {
  let out = new Set(['timestamp', 'message']);
  for (const st of stages(branch).slice(1)) {
    const c = cmd(st);
    const body = pyStrip(st).slice(c.length);
    if (c === 'group' || c === 'columns') {
      out = new Set();
      for (let part of body.split(/,|\bby\b/)) {
        part = pyStrip(part);
        const m = /^([A-Za-z_][\w.]*)\s*=(?!=)/.exec(part);
        if (m) out.add(m[1]);
        else if (/^[A-Za-z_][\w.]*$/.test(part)) out.add(part);
      }
    } else if (c === 'let') {
      for (const n of letNames(st)) out.add(n);
    }
  }
  return out;
}

const NEG_OP = String.raw`(?:==?(?!=)|=:|\bin\b|\bin:|\bcontains\b|\bmatches\b|\bstarts_with\b|\bends_with\b)`;
const BARE_BANG_OP = new RegExp(String.raw`(?<![!=<>\w])!\s*([A-Za-z_][\w.]*)\s*` + NEG_OP, 'i');
const BARE_BANG = new RegExp(String.raw`(?<![!=<>\w.])!\s*(?![=(\s])([A-Za-z_][\w.]*)(?![\w.]*\s*\()(?!\s*` + NEG_OP + ')', 'i');

// ---------------------------------------------------------------- the linter
/**
 * Lint one PowerQuery (a hunt or dashboard query; no rule-type checks).
 * Returns findings {rule, severity, message, fix, case}, in the same order and
 * with the same text as pq_lint.lint(q) in Python.
 */
// %X% is a template placeholder only in its upper-case form. Windows environment variables (%TEMP%, %SystemRoot%)
// and two-character hex escapes (%C0%) are literal text that detections match on, so they are not flagged.
const WINDOWS_ENV_VARS = new Set([
  'TEMP', 'TMP', 'APPDATA', 'LOCALAPPDATA', 'PROGRAMDATA', 'PROGRAMFILES', 'PROGRAMW6432', 'COMMONPROGRAMFILES',
  'SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC', 'PUBLIC', 'USERPROFILE', 'ALLUSERSPROFILE', 'HOMEDRIVE',
  'HOMEPATH', 'USERDNSDOMAIN', 'LOGONSERVER', 'PATHEXT', 'PSMODULEPATH', 'ONEDRIVE', 'DRIVERDATA']);

function hasPlaceholder(text) {
  if (/<[A-Za-z][A-Za-z0-9_]*>/.test(text)) return true;
  for (const m of text.matchAll(/%([A-Za-z][A-Za-z0-9_]*)%/g)) {
    const name = m[1];
    if (name === name.toUpperCase() && !WINDOWS_ENV_VARS.has(name) && !/^[A-F][0-9A-F]$/.test(name)) return true;
  }
  return false;
}

export function lintPowerQuery(query) {
  const f = [];
  const add = x => f.push(x);
  const q = query || '';
  const s = prepare(q);
  const t = pyStrip(s);
  const pls = pipelines(s);
  const top = pls[0];

  if (quotedIndexedName(stripTemplates(q))) add(finding('E_INDEXED_ARRAY_QUOTED'));
  if (anyQuotedField(stripTemplates(q))) add(finding('E_ANY_QUOTED_FIELD'));
  if (t === '*' || (t.startsWith('*') && !/^\*\s*(contains|matches)\b/.test(t))) add(finding('E_BARE_STAR'));
  else if (t.startsWith('*')) add(finding('W_ALL_FIELD_SEARCH'));

  // filter-context rules, per pipeline
  let nullHit = false;
  let negHit = false;
  let bareFieldHit = false;
  let dotQuoteWarn = false;
  let anycaseHit = false;
  for (const pl of pls) {
    const lookups = lookupNames(pl);
    const joined = pl.length > 0 && cmd(!isSpace(pl[0]) ? pl[0] : (pl.length > 1 ? pl[1] : '')) === 'join';
    for (const [text] of filterContexts(pl, true)) {
      for (const m of text.matchAll(/(?<![\w.])([A-Za-z_][\w.]*)\s*(?<![!<>=])==?\s*null\b/g)) {
        if (lookups.has(m[1]) || joined) continue;
        nullHit = true;
      }
    }
    for (const [text, isInitial] of filterContexts(pl)) {
      if (BARE_BANG_OP.test(text)) negHit = true;
      if (isInitial) {
        if (BARE_BANG.test(depthMask(text))) negHit = true;
      } else if (/^\s*!\s*[A-Za-z_][\w.]*\s*$/.test(text)) {
        negHit = true;
      } else if (/^\s*[A-Za-z_][\w.]*\s*$/.test(text)) {
        bareFieldHit = true;
      }
      if (/[\w\]]\."/.test(text)) dotQuoteWarn = true;
      if (/=:anycase\b/i.test(text)) anycaseHit = true;
    }
  }
  if (nullHit) add(finding('E_NULL_EQ'));
  if (negHit) add(finding('E_BARE_NEGATION'));
  if (bareFieldHit) add(finding('W_FILTER_BARE_FIELD'));
  if (anycaseHit) add(finding('E_ANYCASE_EQ'));

  if (/[\w.\]]\s+not\s+in\s*\(/i.test(s) || /\bnot\s+contains\b/i.test(s)
      || /\bnot\s+[\w.]+\s*(==?|!=|in\b|in:|contains\b|matches\b|starts_with\b|ends_with\b)/i.test(s)) add(finding('E_NOT_IN'));
  if (/\b(ContainsCIS|StartsWithCIS|EndsWithCIS|RegExp)\b|\bIn\s+(Contains|AnyCase)\b/.test(s)) add(finding('E_QUERYLANG_1_OPERATOR'));
  else if (/[\w.\]]\s+In\s*\(/.test(s)) add(finding('W_QUERYLANG_1_OPERATOR'));
  if (/\bcount\s*\(\s*!?\(?\s*[\w.]+\s*=\s*\*/.test(s)) add(finding('E_COUNT_PRESENCE'));
  if (/!=\s*\*/.test(s)) add(finding('E_NOT_STAR'));
  if (/(?<![\w.])[A-Za-z_][\w.]*\[\d+\]/.test(s) && !f.some(x => x.rule === 'E_INDEXED_ARRAY_QUOTED')) add(finding('E_INDEXED_ARRAY'));
  if (/[\w.\]]\[\s*['"]/.test(s)) add(finding('E_BRACKET_KEY'));
  const stageDotQuote = pls.some(pl => pl.slice(1).some(st => ['columns', 'group', 'let'].includes(cmd(st)) && /[\w\]]\."/.test(st)));
  if (stageDotQuote) add(finding('E_DOT_QUOTE'));
  else if (dotQuoteWarn) add(finding('W_DOT_QUOTE'));
  if (/\|\s*head\b/.test(s)) add(finding('E_HEAD'));
  if (/\|\s*sort\s+-?[\w."']+\s+(asc|desc)\b/i.test(s)) add(finding('E_SORT_DIRECTION'));
  for (const [fn, fix] of Object.entries(DATA.unknownFunctions)) {
    if (new RegExp(`(?<![\\w.])${fn}\\s*\\(`, 'i').test(s)) {
      add(finding('E_UNKNOWN_FUNCTION', `${fn}() is not a PowerQuery function (HTTP 400 "Unknown function").`, `Use ${fix}.`));
    }
  }
  if (/\bcount\s*\(\s*distinct\b/i.test(s)) add(finding('E_UNKNOWN_FUNCTION', 'count(distinct x) is a parse error.', 'Use estimate_distinct(x).'));
  if (/\bsum\s*\(\s*if\s*\(/i.test(s)) add(finding('E_UNKNOWN_FUNCTION', 'sum(if(...)) is not valid: if() is not a function.', 'Use count(predicate).'));
  if (/`[\w.]+`\s*(?:==?|!=|<|>|\bcontains\b|\bmatches\b|\bin\b|,|\))|(?:\b(?:by|columns|sort|let|filter)\s+-?|[=,(]\s*)`[\w.]+`/i.test(s)) add(finding('E_BACKTICK'));
  if (/\|\s*columns\s+\*/.test(s)) add(finding('E_COLUMNS_STAR'));
  for (const e of EDR_FIELDS) {
    if (e.rx.test(e.hasQuote ? uncomment(stripTemplates(q)) : s)) add(finding('W_EDR_FIELD', e.message));
  }
  const wm = new RegExp(String.raw`\|\s*(` + WRITE_COMMANDS.join('|') + String.raw`)\b`, 'i').exec(s);
  if (wm) add(finding('W_WRITE_COMMAND', `| ${wm[1].toLowerCase()} writes to the tenant.`));
  if (hasPlaceholder(uncomment(q))) add(finding('I_PLACEHOLDER'));

  // stage rules, per pipeline
  let posHit = false;
  let transposeHit = false;
  let compareHit = false;
  const dup = new Set();
  let firstLast = false;
  let nolimitSub = false;
  for (const pl of pls) {
    const sts = [...pl];
    const lets = new Map();
    sts.forEach((p, i) => {
      const c = cmd(p);
      if (i >= 1 && (c === 'union' || c === 'join') && !(i === 1 && isSpace(sts[0]))) posHit = true;
      const rest = sts.slice(i + 1).filter(x => !isSpace(x));
      if ((c === 'transpose' || c === 'compare') && rest.length && cmd(rest[0]) !== c) {
        if (c === 'transpose') transposeHit = true;
        else compareHit = true;
      }
      if (c === 'let') for (const nm of letNames(p)) lets.set(nm, (lets.get(nm) || 0) + 1);
      if (c === 'group' && /\b(?:first|last)\s*\(/i.test(p)) {
        if (!sts.slice(1, i).some(prev => cmd(prev) === 'sort')) firstLast = true;
      }
    });
    for (const [n, c] of lets) if (c > 1) dup.add(n);
    if (pl.slice(1).some(x => cmd(x) === 'nolimit') && /\bin\s*\([^)]*\|/is.test(s)) nolimitSub = true;
  }
  if (posHit) add(finding('E_UNION_POSITION'));
  const tCmds = top.map(cmd);
  if (top.length > 2 && isSpace(top[0]) && tCmds[1] === 'union' && tCmds.slice(2).includes('group')) {
    const gstage = top[tCmds.indexOf('group', 2)];
    const by = /\bby\b(.*)$/s.exec(gstage);
    const keys = new Set();
    for (let k of (by ? by[1].split(',') : [])) {
      k = pyStrip(k.split('=').at(-1));
      if (/^[A-Za-z_][\w.]*$/.test(k)) keys.add(k);
    }
    const branches = parenGroups(top[1]).map(([a, b]) => top[1].slice(a, b)).filter(br => !isSpace(br));
    if (keys.size && branches.some(br => { const out = branchOutput(br); return [...keys].some(k => !out.has(k)); })) {
      add(finding('W_UNION_BRANCH_GROUP'));
    }
  }
  if (transposeHit) add(finding('E_TRANSPOSE_POSITION'));
  if (compareHit) add(finding('E_COMPARE_POSITION'));
  for (const name of [...dup].sort()) {
    add(finding('E_LET_DUPLICATE', `'${name}' is defined in more than one let stage of the same pipeline (HTTP 400 "duplicate definition of field").`));
  }
  if (firstLast) add(finding('E_FIRST_LAST_NO_SORT'));
  if (nolimitSub) add(finding('E_NOLIMIT_SUBQUERY'));
  let hyErr = false;
  let hyWarn = false;
  for (const pl of pls) {
    let seen = pl[0];
    for (const st of pl.slice(1)) {
      const body = st.replace(/<[\w.-]+>/g, ' ');
      if (['let', 'group', 'columns'].includes(cmd(st))) {
        for (const m of body.matchAll(/(?<![\w.\\])([A-Za-z_][\w.]*)-([A-Za-z_][\w.]*)/g)) {
          const prefix = seen + ' ' + body.slice(0, m.index);
          if ([m[1], m[2]].some(part => new RegExp(String.raw`(?<![\w.-])` + escapeRe(part) + String.raw`(?![\w.(-])`).test(prefix))) hyErr = true;
          else if (m[1].includes('.') && m[2].includes('.')) hyWarn = true;
        }
      }
      seen += ' ' + body;
    }
  }
  if (hyErr) add(finding('E_HYPHEN_ARITH'));
  else if (hyWarn) add(finding('W_HYPHEN_FIELD'));
  if (/\blet\s+\w+\s*=\s*\([^)]*\|\s*group\b/is.test(s)) add(finding('E_NAMED_SUBQUERY'));

  // backslashes (original text: they live inside literals)
  const qt = stripTemplates(q);
  if (unterminatedQuote(qt)) add(finding('E_BACKSLASH_QUOTE'));
  const rxStarts = new Set(regexLiteralSpans(qt).map(([a]) => a));
  let plainSingle = false;
  let rxDropped = null;
  let rxDot = false;
  for (const [start, end] of scan(qt)[1]) {
    if (isRaw(qt, start)) continue;
    const body = qt.slice(start + 1, end - 1);
    if (rxStarts.has(start)) {
      const level = droppedBackslash(body);
      if (level === 'error' || (level && !rxDropped)) rxDropped = level;
      if (/(?<=\w)(?<!\\)\.(?=\w)/.test(body)) rxDot = true;
    } else if (singleBackslash(body)) {
      plainSingle = true;
    }
  }
  if (plainSingle) add(finding('W_LITERAL_BACKSLASH'));
  if (rxDropped === 'error') add(finding('E_REGEX_BACKSLASH'));
  else if (rxDropped === 'warning') add(finding('W_REGEX_BACKSLASH'));
  else if (rxDot) add(finding('W_REGEX_DOT'));

  const contra = contradiction(q);
  if (contra) {
    const [fld, a, b] = contra;
    add(finding('E_CONTRADICTION', `The initial filter ANDs ${fld} = ${a} and ${fld} = ${b}: no event carries both values, so the query returns 0 rows.`));
  }
  if (/dataSource\.name\s*==?\s*['"](alert|vulnerability|misconfiguration|asset|Identity)['"]/.test(q) && /(?<![\w.])severity\s*(==?|!=|in\b)/.test(s)) add(finding('W_SEVERITY_FIELD'));
  if (/\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b/.test(q) || /'\d{1,3}(?:\.\d{1,3}){3}'/.test(q)) add(finding('W_CASE_LITERAL'));
  const [aggQ, postQ, letQ] = quotedNumbers(qt);
  if (aggQ) add(finding('W_AGG_QUOTED_NUMBER'));
  if (postQ) add(finding('W_POST_GROUP_QUOTED_NUMBER'));
  if (letQ) add(finding('W_LET_QUOTED_NUMBER'));
  return f;
}

/** Error-severity findings, formatted as one refusal message, or null when there are none. */
export function lintRefusal(findings) {
  const errors = findings.filter(x => x.severity === 'error');
  if (!errors.length) return null;
  const lines = errors.map(x => `- ${x.rule}: ${x.message} Fix: ${x.fix}`);
  return `PowerQuery lint found ${errors.length} problem(s) that make this query fail or return wrong rows. Fix the query and run it again, or pass skipLint: true to send it unchanged.\n${lines.join('\n')}`;
}
