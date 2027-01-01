// Offline lint for SDL log parsers (the augmented-JSON files at /logParsers/).
//
// A JavaScript port of sdl-log-parser/scripts/parser_rules.py, because the server image has no
// Python. Function names, rule ids, severities, messages, paths and line numbers follow the Python
// file so the two can be read side by side, and tests/parser-lint.test.mjs checks that both return
// identical findings over every parser in the repository plus a synthetic case for every rule.
//
// What this does NOT do: it does not run the parser. The SDL parser engine is server-side and has
// no local equivalent, so a clean lint means "none of the known traps are present", never "this
// parser parses". Deploy and validate live before calling a parser done.
//
// Python semantics that change a result are reproduced on purpose:
//   - Dict key order is insertion order (a plain JS object would put integer-like keys first), so
//     parsed objects carry their key order and every iteration uses it.
//   - Truthiness is Python's (`x or []`: 0, "", [], {} and null are all empty).
//   - `==` between numbers and booleans is Python's (true == 1, 1.0 == 1, "1" != 1).
//   - A float stays a float (`1.0` is reported as 1.0, not 1) and values in messages use Python repr.
//   - `\w` and `\d` in the rule regexes are Unicode-aware, as in Python's `re`.
//   - Where the Python lint raises (for example `formats: 5`, or `attributes` given as a list),
//     the JS port returns `lintError` naming the same exception type instead of findings.

export const PARSER_LINT_DISCLAIMER = (
  'Offline lint checks known traps only. It does not prove the parser parses: '
  + 'deploy it and validate on the live stream (or the synthetic-ingest fallback) '
  + 'before calling it done.'
);

// Python severities map one to one onto the house style used by lib/pq-lint.js.
const SEVERITY = { ERROR: 'error', WARN: 'warning', INFO: 'info' };

// ---------------------------------------------------------------------------
// Python value model
// ---------------------------------------------------------------------------

const KEYS = Symbol('keys');

/** A float read from the parser text, kept apart from an int so repr and messages match Python. */
export class PyFloat {
  constructor(value) { this.value = value; }
  valueOf() { return this.value; }
  toJSON() { return this.value; }
}

class PyError extends Error {
  constructor(type, message) { super(message); this.pyType = type; }
}

function newDict() {
  const o = Object.create(null);
  Object.defineProperty(o, KEYS, { value: [], enumerable: false });
  return o;
}

function dictSet(o, k, v) {
  if (!(k in o)) o[KEYS].push(k);
  o[k] = v;
}

const isDict = v => v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof PyFloat);
const isStr = v => typeof v === 'string';
const keysOf = o => o[KEYS] ?? Object.keys(o);
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const get = (o, k) => (has(o, k) ? o[k] : undefined);
const isNone = v => v === undefined || v === null;

function pyTypeName(v) {
  if (isNone(v)) return 'NoneType';
  if (typeof v === 'boolean') return 'bool';
  if (v instanceof PyFloat) return 'float';
  if (typeof v === 'number') return Number.isInteger(v) ? 'int' : 'float';
  if (isStr(v)) return 'str';
  if (Array.isArray(v)) return 'list';
  return 'dict';
}

function truthy(v) {
  if (isNone(v) || v === false) return false;
  if (v instanceof PyFloat) return v.value !== 0;
  if (typeof v === 'number') return v !== 0;
  if (isStr(v) || Array.isArray(v)) return v.length > 0;
  if (isDict(v)) return keysOf(v).length > 0;
  return true;
}

const or = (v, dflt) => (truthy(v) ? v : dflt);

/** Python iteration: a list's items, a dict's keys, a string's characters. */
function iter(v) {
  if (Array.isArray(v)) return v;
  if (isStr(v)) return [...v];
  if (isDict(v)) return keysOf(v);
  throw new PyError('TypeError', `'${pyTypeName(v)}' object is not iterable`);
}

/** `(x or {}).items()` */
function items(v) {
  const d = or(v, newDict());
  if (!isDict(d)) throw new PyError('AttributeError', `'${pyTypeName(d)}' object has no attribute 'items'`);
  return keysOf(d).map(k => [k, d[k]]);
}

/** A value usable as a set member (Python raises on an unhashable list or dict). */
function hashable(v) {
  if (Array.isArray(v) || isDict(v)) throw new PyError('TypeError', `unhashable type: '${pyTypeName(v)}'`);
  return v instanceof PyFloat ? v.value : v;
}

function numOf(v) {
  if (typeof v === 'boolean') return Number(v);
  if (v instanceof PyFloat) return v.value;
  if (typeof v === 'number') return v;
  return null;
}

/** Python `==`. */
function pyEq(a, b) {
  const na = numOf(a);
  const nb = numOf(b);
  if (na !== null || nb !== null) return na !== null && nb !== null && na === nb;
  if (isNone(a) || isNone(b)) return isNone(a) && isNone(b);
  if (isStr(a) || isStr(b)) return a === b;
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => pyEq(x, b[i]));
  }
  if (isDict(a) && isDict(b)) {
    const ka = keysOf(a);
    return ka.length === keysOf(b).length && ka.every(k => has(b, k) && pyEq(a[k], b[k]));
  }
  return false;
}

// Python str.isprintable() is false for these categories (ASCII space excepted).
const NON_PRINTABLE = /^[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}]$/u;
const hex = (n, w) => n.toString(16).padStart(w, '0');

function strRepr(s) {
  const quote = s.includes("'") && !s.includes('"') ? '"' : "'";
  let out = quote;
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (ch === quote || ch === '\\') out += `\\${ch}`;
    else if (ch === '\t') out += '\\t';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (cp < 0x20 || cp === 0x7f) out += `\\x${hex(cp, 2)}`;
    else if (cp < 0x7f) out += ch;
    else if (ch !== ' ' && NON_PRINTABLE.test(ch)) {
      out += cp <= 0xff ? `\\x${hex(cp, 2)}` : cp <= 0xffff ? `\\u${hex(cp, 4)}` : `\\U${hex(cp, 8)}`;
    } else out += ch;
  }
  return out + quote;
}

function floatRepr(x) {
  if (Number.isNaN(x)) return 'nan';
  if (!Number.isFinite(x)) return x > 0 ? 'inf' : '-inf';
  if (x === 0) return Object.is(x, -0) ? '-0.0' : '0.0';
  const [mant, e] = x.toExponential().split('e');
  const exp = Number(e);
  const sign = mant.startsWith('-') ? '-' : '';
  const digits = mant.replace(/^-/, '').replace('.', '');
  if (exp < -4 || exp >= 16) {
    const m = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
    return `${sign}${m}e${exp < 0 ? '-' : '+'}${String(Math.abs(exp)).padStart(2, '0')}`;
  }
  if (exp >= 0) {
    const intPart = digits.slice(0, exp + 1).padEnd(exp + 1, '0');
    return `${sign}${intPart}.${digits.slice(exp + 1) || '0'}`;
  }
  return `${sign}0.${'0'.repeat(-exp - 1)}${digits}`;
}

/** Python repr(). */
export function pyRepr(v) {
  if (isNone(v)) return 'None';
  if (v === true) return 'True';
  if (v === false) return 'False';
  if (v instanceof PyFloat) return floatRepr(v.value);
  if (typeof v === 'number') return Number.isInteger(v) ? String(v) : floatRepr(v);
  if (isStr(v)) return strRepr(v);
  if (Array.isArray(v)) return `[${v.map(pyRepr).join(', ')}]`;
  if (isDict(v)) return `{${keysOf(v).map(k => `${pyRepr(k)}: ${pyRepr(v[k])}`).join(', ')}}`;
  return String(v);
}

/** Python str(). */
const pyStr = v => (isStr(v) ? v : pyRepr(v));

/** Python sorted() over strings: code point order. */
function sortedStrings(arr) {
  const cps = s => [...s].map(c => c.codePointAt(0));
  return [...arr].sort((a, b) => {
    const x = cps(String(a));
    const y = cps(String(b));
    for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
    return x.length - y.length;
  });
}

// ---------------------------------------------------------------------------
// Augmented-JSON reader
// ---------------------------------------------------------------------------
// SDL parser files are "augmented JSON": // and /* */ comments, unquoted keys, single- or
// double-quoted strings, "a" + "b" string concatenation, trailing commas, and (tolerated here)
// missing commas between members. `#` is NOT a comment, so a placeholder file of `#` lines is
// reported as unparseable. The reader records the source line of every value by its path, so
// findings can point at a line.

export class ParserParseError extends Error {
  constructor(msg, line) {
    super(`line ${line}: ${msg}`);
    this.line = line;
  }
}

const IDENT = /[A-Za-z0-9_$.\-@]+/y;
const IDENT_CHAR = /^[A-Za-z0-9_$.\-@]/;
// Python's `\d` (and int()/float()) accept any Unicode decimal digit, so numbers do here too.
const NUM = /-?(?:0[xX][0-9a-fA-F]+|(?:\p{Nd}+\.?\p{Nd}*|\.\p{Nd}+)(?:[eE][+-]?\p{Nd}+)?)/uy;
const ND = /^\p{Nd}$/u;

/** Unicode decimal digits to ASCII. Each Nd run is exactly ten code points in order 0 to 9. */
function asciiDigits(t) {
  return t.replace(/[^\x00-\x7f]/gu, ch => {
    let cp = ch.codePointAt(0);
    let k = 0;
    while (ND.test(String.fromCodePoint(cp - 1))) { cp -= 1; k += 1; }
    return String(k % 10);
  });
}
const SIMPLE_ESC = { '"': '"', "'": "'", '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
const WS = new Set([' ', '\t', '\r', '\n', '\ufeff']);

function matchAt(re, s, i) {
  re.lastIndex = i;
  return re.exec(s);
}

const charAt = (s, i) => (i < s.length ? String.fromCodePoint(s.codePointAt(i)) : '');

class Reader {
  constructor(text) {
    this.s = text;
    this.i = 0;
    this.n = text.length;
    this.lines = new Map();
    this.nl = [];
    for (let i = 0; i < text.length; i++) if (text[i] === '\n') this.nl.push(i);
  }

  line(pos = this.i) {
    let lo = 0;
    let hi = this.nl.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (this.nl[mid] < pos) lo = mid + 1; else hi = mid;
    }
    return lo + 1;
  }

  ws() {
    const { s, n } = this;
    while (this.i < n) {
      const c = s[this.i];
      if (WS.has(c)) this.i += 1;
      else if (s.startsWith('//', this.i)) {
        const j = s.indexOf('\n', this.i);
        this.i = j < 0 ? n : j + 1;
      } else if (s.startsWith('/*', this.i)) {
        const j = s.indexOf('*/', this.i + 2);
        if (j < 0) throw new ParserParseError('unterminated /* comment', this.line());
        this.i = j + 2;
      } else return;
    }
  }

  value(path) {
    this.ws();
    if (this.i >= this.n) throw new ParserParseError('unexpected end of input', this.line());
    if (!this.lines.has(path)) this.lines.set(path, this.line());
    const c = this.s[this.i];
    if (c === '{') return this.obj(path);
    if (c === '[') return this.arr(path);
    if (c === '"' || c === "'") {
      // Augmented JSON allows string concatenation: "a" + "b".
      let out = this.string();
      for (;;) {
        const save = this.i;
        this.ws();
        if (this.i < this.n && this.s[this.i] === '+') {
          this.i += 1;
          this.ws();
          if (this.i < this.n && (this.s[this.i] === '"' || this.s[this.i] === "'")) {
            out += this.string();
            continue;
          }
          throw new ParserParseError("'+' not followed by a string", this.line());
        }
        this.i = save;
        return out;
      }
    }
    let m = matchAt(NUM, this.s, this.i);
    if (m && (NUM.lastIndex === this.n || !IDENT_CHAR.test(this.s[NUM.lastIndex]))) {
      this.i = NUM.lastIndex;
      const t = asciiDigits(m[0]);
      const lower = t.toLowerCase();
      if (lower.startsWith('0x') || lower.startsWith('-0x')) {
        const neg = t.startsWith('-');
        const v = parseInt(t.replace(/^-?0[xX]/, ''), 16);
        return neg ? -v : v;
      }
      return /[.eE]/.test(t) ? new PyFloat(Number(t)) : Number(t);
    }
    m = matchAt(IDENT, this.s, this.i);
    if (m) {
      this.i = IDENT.lastIndex;
      const word = m[0];
      if (word === 'true') return true;
      if (word === 'false') return false;
      if (word === 'null') return null;
      return word;
    }
    throw new ParserParseError(`unexpected character ${strRepr(charAt(this.s, this.i))}`, this.line());
  }

  string() {
    const q = this.s[this.i];
    const startLine = this.line();
    this.i += 1;
    let out = '';
    const { s, n } = this;
    while (this.i < n) {
      const c = s[this.i];
      if (c === q) {
        this.i += 1;
        return out;
      }
      if (c === '\\' && this.i + 1 < n) {
        const e = s[this.i + 1];
        if (has(SIMPLE_ESC, e)) {
          out += SIMPLE_ESC[e];
          this.i += 2;
        } else if (e === 'u' && /^[0-9a-fA-F]{4}/.test(s.slice(this.i + 2, this.i + 6))) {
          out += String.fromCharCode(parseInt(s.slice(this.i + 2, this.i + 6), 16));
          this.i += 6;
        } else if (e === '\n') {
          this.i += 2; // line continuation
        } else {
          // Unknown escape: keep it verbatim so regex text survives.
          out += `\\${e}`;
          this.i += 2;
        }
        continue;
      }
      out += c;
      this.i += 1;
    }
    throw new ParserParseError('unterminated string', startLine);
  }

  key() {
    this.ws();
    if (this.i < this.n && (this.s[this.i] === '"' || this.s[this.i] === "'")) return this.string();
    const m = matchAt(IDENT, this.s, this.i);
    if (!m) throw new ParserParseError(`expected a key, found ${strRepr(charAt(this.s, this.i))}`, this.line());
    this.i = IDENT.lastIndex;
    return m[0];
  }

  obj(path) {
    this.i += 1;
    const out = newDict();
    for (;;) {
      this.ws();
      if (this.i >= this.n) throw new ParserParseError('unterminated object', this.line());
      if (this.s[this.i] === '}') {
        this.i += 1;
        return out;
      }
      if (this.s[this.i] === ',') {
        this.i += 1;
        continue;
      }
      const k = this.key();
      this.ws();
      if (this.i >= this.n || this.s[this.i] !== ':') throw new ParserParseError(`expected ':' after key ${strRepr(k)}`, this.line());
      this.i += 1;
      dictSet(out, k, this.value(path ? `${path}.${k}` : k));
    }
  }

  arr(path) {
    this.i += 1;
    const out = [];
    for (;;) {
      this.ws();
      if (this.i >= this.n) throw new ParserParseError('unterminated array', this.line());
      if (this.s[this.i] === ']') {
        this.i += 1;
        return out;
      }
      if (this.s[this.i] === ',') {
        this.i += 1;
        continue;
      }
      out.push(this.value(`${path}[${out.length}]`));
    }
  }
}

/** Parse augmented JSON. Returns {value, lines} with lines a Map of path to source line. Throws ParserParseError. */
export function loadAugmentedJson(text) {
  const r = new Reader(String(text));
  r.ws();
  if (r.i >= r.n) throw new ParserParseError('no parser content (the file is empty or comments only)', r.line());
  const value = r.value('');
  r.ws();
  if (r.i < r.n) throw new ParserParseError('trailing content after the top-level value', r.line());
  return { value, lines: r.lines };
}

/** A parsed value as plain JSON-compatible data (floats become numbers, key order kept where JS allows). */
export function toPlain(v) {
  if (v instanceof PyFloat) return v.value;
  if (Array.isArray(v)) return v.map(toPlain);
  if (isDict(v)) {
    const o = {};
    for (const k of keysOf(v)) o[k] = toPlain(v[k]);
    return o;
  }
  return v;
}

// ---------------------------------------------------------------------------
// Rule helpers
// ---------------------------------------------------------------------------

function formats(o) {
  const out = [];
  iter(or(get(o, 'formats'), [])).forEach((f, i) => { if (isDict(f)) out.push([`formats[${i}]`, f]); });
  return out;
}

/** Every string that the engine treats as a format or regex. */
function allRegexStrings(o) {
  const out = [];
  for (const [p, f] of formats(o)) {
    if (isStr(get(f, 'format'))) out.push([`${p}.format`, f.format]);
    iter(or(get(f, 'rewrites'), [])).forEach((rw, j) => {
      if (isDict(rw) && isStr(get(rw, 'match'))) out.push([`${p}.rewrites[${j}].match`, rw.match]);
    });
  }
  for (const [k, v] of items(get(o, 'patterns'))) if (isStr(v)) out.push([`patterns.${k}`, v]);
  iter(or(get(o, 'lineGroupers'), [])).forEach((g, i) => {
    if (!isDict(g)) return;
    for (const k of ['start', 'continueThrough', 'continuePast', 'haltBefore', 'haltWith']) {
      if (isStr(get(g, k))) out.push([`lineGroupers[${i}].${k}`, g[k]]);
    }
  });
  return out;
}

/** The `{regex=...}` bodies inside a format string. */
function inlineRegexes(fmt) {
  const out = [];
  for (const m of fmt.matchAll(/\{regex=/g)) {
    const end = m.index + m[0].length;
    let depth = 1;
    let j = end;
    while (j < fmt.length && depth) {
      if (fmt[j] === '\\') {
        j += 2;
        continue;
      }
      if (fmt[j] === '{') depth += 1;
      else if (fmt[j] === '}') depth -= 1;
      j += 1;
    }
    out.push(fmt.slice(end, Math.max(end, j - 1)));
  }
  return out;
}

function mappingEntries(o) {
  const m = get(o, 'mappings');
  if (!isDict(m)) return [null, []];
  const entries = [];
  iter(or(get(m, 'mappings'), [])).forEach((e, i) => { if (isDict(e)) entries.push([`mappings.mappings[${i}]`, e]); });
  return [get(m, 'version'), entries];
}

const numEq = (v, n) => numOf(v) === n;

function isAlwaysTrue(pred) {
  return pred === true || (isStr(pred) && ['true', '1==1', '1 == 1'].includes(pred.trim().toLowerCase()));
}

function* walkStrings(v, path = '') {
  if (isStr(v)) yield [path, v];
  else if (isDict(v)) for (const k of keysOf(v)) yield* walkStrings(v[k], path ? `${path}.${k}` : k);
  else if (Array.isArray(v)) for (let i = 0; i < v.length; i++) yield* walkStrings(v[i], `${path}[${i}]`);
}

const KV = '$_=identifier$=$_=quoteOrSpace$';

// --- rule bodies -------------------------------------------------------------

function* r01KvLeadingDotstar(c) {
  for (const [p, f] of formats(c.obj)) {
    const fmt = get(f, 'format');
    if (isStr(fmt) && fmt.includes(KV) && !fmt.startsWith('.*')) {
      const idx = fmt.indexOf(KV);
      if (fmt.slice(Math.max(0, idx - 2), idx) !== '.*') {
        yield [`${p}.format`,
          'key=value catch-all has no leading `.*`: it anchors at position 0 '
          + 'and captures nothing on lines starting with a priority, CEF header '
          + 'or timestamp. Use ".*$_=identifier$=$_=quoteOrSpace$".'];
      }
    }
  }
}

function* r02KvRepeat(c) {
  for (const [p, f] of formats(c.obj)) {
    const fmt = get(f, 'format');
    // Only the canonical catch-all idiom. Positional `$_=identifier$` captures and explicit
    // `repeat: false` last-value formats are deliberate and are not flagged.
    if (isStr(fmt) && fmt.includes(KV) && !has(f, 'repeat')) {
      yield [`${p}.repeat`, 'key=value catch-all without `repeat: true` captures only the first pair.'];
    }
  }
}

function* r03V0Constants(c) {
  // A v0 constant keyed `field` deploys and applies; keyed `output` putFile rejects it.
  const [ver, entries] = mappingEntries(c.obj);
  if (!numEq(ver, 0)) return;
  for (const [p, e] of entries) {
    const consts = iter(or(get(e, 'constants'), []));
    for (let j = 0; j < consts.length; j++) {
      const k = consts[j];
      if (isDict(k) && has(k, 'output') && !has(k, 'field')) {
        yield [`${p}.constants[${j}]`,
          'v0 constant keyed `output`: putFile rejects it. v0 constants take '
          + '`field` (unlike v0 renames/copies, which take `output`).'];
      }
    }
  }
}

function* r04V1Version(c) {
  const m = get(c.obj, 'mappings');
  if (isDict(m) && truthy(get(m, 'mappings')) && !has(m, 'version')) {
    yield ['mappings.version',
      "`mappings` has no `version`: the tenant returns 'unsupported event "
      + "mapper version -1'. Set `version: 1` (or 0 for a v0 body)."];
  } else if (isDict(m)) {
    const v = get(m, 'version');
    if (!(isNone(v) || numEq(v, 0) || numEq(v, 1))) {
      yield ['mappings.version', `\`mappings.version\` is ${pyRepr(v)}; only 0 and 1 exist.`];
    }
  }
}

/** Field names the parser writes: attributes, format captures, mapping outputs. */
function emittedFields(o) {
  const names = new Set();
  for (const k of iter(or(get(o, 'attributes'), newDict()))) names.add(hashable(k));
  for (const [, f] of formats(o)) {
    for (const k of iter(or(get(f, 'attributes'), newDict()))) names.add(hashable(k));
    const fmt = get(f, 'format');
    if (isStr(fmt)) for (const m of fmt.matchAll(/\$([A-Za-z_][\p{L}\p{N}_.]*)(?=[$={])/gu)) names.add(m[1]);
  }
  const [, entries] = mappingEntries(o);
  for (const [, e] of entries) {
    for (const t of iter(or(get(e, 'transformations'), []))) {
      if (!isDict(t)) continue;
      for (const k0 of keysOf(t)) {
        const body = t[k0];
        if (!isDict(body)) continue;
        for (const k of ['to', 'field']) if (isStr(get(body, k))) names.add(body[k]);
      }
    }
    for (const op of ['renames', 'copies', 'constants']) {
      for (const t of iter(or(get(e, op), []))) {
        if (!isDict(t)) continue;
        for (const k of ['output', 'field']) if (isStr(get(t, k))) names.add(t[k]);
      }
    }
  }
  return names;
}

function* r05Severity(c) {
  const names = emittedFields(c.obj);
  if (names.has('severity') && names.has('severity_id')) {
    yield ['',
      'parser writes both reserved `severity` (coerced to 0-6) and `severity_id`. '
      + 'Emit `severity_id` (int) and put the vendor string in `severity_name`.'];
  }
}

function* r06SameNameRename(c) {
  const [, entries] = mappingEntries(c.obj);
  for (const [p, e] of entries) {
    const ts = iter(or(get(e, 'transformations'), []));
    for (let j = 0; j < ts.length; j++) {
      const t = ts[j];
      if (isDict(t) && isDict(get(t, 'rename'))) {
        const b = t.rename;
        if (!isNone(get(b, 'from')) && pyEq(get(b, 'from'), get(b, 'to'))) {
          yield [`${p}.transformations[${j}].rename`,
            `same-name rename of \`${pyStr(b.from)}\` silently nulls the field; omit it to keep the value.`];
        }
      }
    }
    // v0 `renames` with inputs == output are NOT flagged: a same-name v0 rename keeps the value.
  }
}

function* r07CatchallNotLast(c) {
  const [, entries] = mappingEntries(c.obj);
  for (let idx = 0; idx < entries.length - 1; idx++) {
    const [p, e] = entries[idx];
    if (isAlwaysTrue(get(e, 'predicate'))) {
      yield [`${p}.predicate`,
        `always-true catch-all is entry ${idx} of ${entries.length}: mappings are `
        + 'first-match-wins, so every entry after it never fires. Move it last.'];
    }
  }
}

function* r08TrailingDotstar(c) {
  for (const [p, f] of formats(c.obj)) {
    const fmt = get(f, 'format');
    if (isStr(fmt) && /\{regex=\.\*\}\$\s*$/.test(fmt)) {
      yield [`${p}.format`,
        'format ends with `{regex=.*}$`: SDL strips the `.*`, so the field '
        + 'captures an empty string. Use `[\\s\\S]+` or `[\\s\\S]*`.'];
    }
  }
}

const bodiesOf = (p, s) => (p.endsWith('.format') ? inlineRegexes(s) : [s]);

function* r09LeadingLazyDotstar(c) {
  for (const [p, s] of allRegexStrings(c.obj)) {
    for (const b of bodiesOf(p, s)) {
      if (b.startsWith('.*?')) {
        yield [p, 'regex starts with `.*?`: SDL strips the leading `.*` and the Java '
          + "engine rejects the orphaned `?` ('Dangling meta character'). Use "
          + 'greedy `[\\s\\S]*` plus a literal anchor.'];
      }
    }
  }
}

function* r10LazyClassPrefix(c) {
  for (const [p, s] of allRegexStrings(c.obj)) {
    for (const b of bodiesOf(p, s)) {
      // Only a lazy capture with nothing after it in its own regex. With a literal anchor inside
      // (`[\s\S]*?COMMAND=`) it works.
      if (b === '[\\s\\S]*?' || b === '[\\S\\s]*?') {
        yield [p, 'anchorless lazy `[\\s\\S]*?` capture: the engine does not backtrack '
          + 'across field boundaries, so it matches almost nothing. Put a literal '
          + 'anchor inside the regex, or use greedy `[\\s\\S]*` plus an anchor.'];
      }
    }
  }
}

/** Top-level `a|b|c` and `(a|b|c)` alternatives made only of literal words. */
function alternationGroups(regex) {
  const groups = [];
  for (const m of regex.matchAll(/\((?:\?:)?([A-Za-z0-9_\-|]+)\)/g)) groups.push(m[1].split('|'));
  if (/^[A-Za-z0-9_-]+(?:\|[A-Za-z0-9_-]+)+$/.test(regex)) groups.push(regex.split('|'));
  return groups;
}

function usedPatterns(o) {
  const used = new Set();
  for (const [, f] of formats(o)) {
    const fmt = get(f, 'format');
    if (isStr(fmt)) for (const m of fmt.matchAll(/\$[\p{L}\p{N}_.-]*=([A-Za-z_][\p{L}\p{N}_]*)\$/gu)) used.add(m[1]);
  }
  return used;
}

function* r11AlternationOrder(c) {
  for (const [p, s] of allRegexStrings(c.obj)) {
    // The no-backtrack behaviour is at FIELD boundaries (inline {regex=} and named patterns). A
    // rewrite `match` is one Java regex that backtracks normally, so it is not checked.
    if (p.includes('.rewrites[')) continue;
    // A named pattern only matters if some format uses it ($field=name$).
    if (p.startsWith('patterns.') && !usedPatterns(c.obj).has(p.slice(p.indexOf('.') + 1))) continue;
    for (const b of bodiesOf(p, s)) {
      for (const alts of alternationGroups(b)) {
        for (let i = 0; i < alts.length; i++) {
          const a = alts[i];
          for (const later of alts.slice(i + 1)) {
            if (a && later !== a && later.startsWith(a)) {
              yield [p, `alternation \`${a}\` comes before \`${later}\`: alternatives `
                + 'match in declaration order, so the longer one never '
                + 'matches. Put the longer alternative first.'];
              break;
            }
          }
        }
      }
    }
  }
}

function* r12RootDiscardOfScratch(c) {
  const root = or(get(c.obj, 'discardAttributes'), []);
  if (!Array.isArray(root)) return;
  const scratch = root.filter(a => isStr(a) && a.startsWith('_'));
  if (!scratch.length) return;
  const perFormat = new Set();
  for (const [, f] of formats(c.obj)) {
    for (const a of iter(or(get(f, 'discardAttributes'), []))) if (isStr(a)) perFormat.add(a);
  }
  const leaked = scratch.filter(a => !perFormat.has(a));
  if (leaked.length) {
    yield ['discardAttributes',
      `scratch capture(s) ${sortedStrings(leaked).join(', ')} discarded only at parser root: `
      + 'root scope does not reliably drop format captures. Put them in the '
      + "format's own `discardAttributes`."];
  }
}

function* r13EscapedDotsInFrom(c) {
  const [, entries] = mappingEntries(c.obj);
  for (const [p, e] of entries) {
    const ts = iter(or(get(e, 'transformations'), []));
    for (let j = 0; j < ts.length; j++) {
      const t = ts[j];
      if (!isDict(t)) continue;
      for (const op of keysOf(t)) {
        const body = t[op];
        if (!isDict(body)) continue;
        const srcs = get(body, 'from');
        for (const s of (Array.isArray(srcs) ? srcs : [srcs])) {
          if (isStr(s) && s.includes('\\.')) {
            yield [`${p}.transformations[${j}].${op}.from`,
              `\`${s}\` escapes dots: gron/dottedJson keys are flat, so `
              + 'the escaped form does not match. Write the dotted name plainly.'];
          }
        }
      }
    }
  }
}

/** Root attributes plus every format's attributes. */
function attrSources(o) {
  const out = [['attributes', or(get(o, 'attributes'), newDict())]];
  for (const [p, f] of formats(o)) if (isDict(get(f, 'attributes'))) out.push([`${p}.attributes`, f.attributes]);
  return out.filter(([, a]) => isDict(a));
}

function* r14RequiredAttributes(c) {
  if (has(c.obj, 'aliasTo')) return;
  const emitted = emittedFields(c.obj);
  for (const k of ['dataSource.name', 'dataSource.vendor', 'dataSource.category']) {
    if (!emitted.has(k)) {
      yield [`attributes.${k}`, `mandatory attribute \`${k}\` is never set (not at the `
        + 'root, on a format, or by a mapping).'];
    }
  }
}

function* r15CategorySecurity(c) {
  for (const [p, a] of attrSources(c.obj)) {
    const v = get(a, 'dataSource.category');
    if (!isNone(v) && v !== 'security') {
      yield [`${p}.dataSource.category`,
        `\`dataSource.category\` is ${pyRepr(v)}; it is a fixed constant and must be "security".`];
    }
  }
}

function* r16MetadataVersion(c) {
  if (has(c.obj, 'aliasTo')) return;
  const attrs = or(get(c.obj, 'attributes'), newDict());
  if (!isDict(attrs)) throw new PyError('AttributeError', `'${pyTypeName(attrs)}' object has no attribute 'get'`);
  const v = get(attrs, 'metadata.version');
  if (isNone(v)) {
    yield ['attributes.metadata.version',
      'no `metadata.version`: without it you cannot tell from the live stream which '
      + 'parser version parsed an event. Add a semver and bump it on every deploy.'];
  } else if (!(isStr(v) && /^\p{Nd}+\.\p{Nd}+\.\p{Nd}+(?:-[0-9A-Za-z.]+)?$/u.test(v))) {
    yield ['attributes.metadata.version', `\`metadata.version\` ${pyRepr(v)} is not semver (MAJOR.MINOR.PATCH).`];
  }
}

function* r17ClaudeTest(c) {
  for (const [p, s] of walkStrings(c.obj)) {
    if (s.includes('claude_test_')) {
      yield [p, '`claude_test_*` throwaway name: deploy to the real parser name instead.'];
      return;
    }
  }
}

function* r18SyslogPriority(c) {
  for (const [p, s] of allRegexStrings(c.obj)) {
    if (s.includes('{parse=syslogPriority}')) {
      yield [p, '`{parse=syslogPriority}` has caused silent event drops on some tenants. '
        + 'If events go missing, capture the priority as `$pri{regex=\\d+}$` instead.'];
    }
  }
}

const V1_OPS = new Set(['rename', 'copy', 'cast', 'constant', 'drop', 'drop_tree', 'copy_tree',
  'rename_tree', 'hash', 'reduce_array', 'replace', 'zip']);

function* r19TransformationOneKey(c) {
  // putFile 400 "Expected one entry in object in 'transformations' array" for an entry carrying
  // a "_comment" key.
  const [ver, entries] = mappingEntries(c.obj);
  if (!numEq(ver, 1)) return;
  for (const [p, e] of entries) {
    const ts = iter(or(get(e, 'transformations'), []));
    for (let j = 0; j < ts.length; j++) {
      const t = ts[j];
      if (isDict(t) && keysOf(t).length !== 1) {
        yield [`${p}.transformations[${j}]`,
          `transformation entry has ${keysOf(t).length} keys (${sortedStrings(keysOf(t)).join(', ')}); `
          + 'each entry must hold exactly one op. Use // comments, not a '
          + '"_comment" key.'];
      }
    }
  }
}

function* r20UnknownOp(c) {
  // putFile 400 "Unsupported transformation 'regex'".
  const [ver, entries] = mappingEntries(c.obj);
  if (!numEq(ver, 1)) return;
  for (const [p, e] of entries) {
    const ts = iter(or(get(e, 'transformations'), []));
    for (let j = 0; j < ts.length; j++) {
      const t = ts[j];
      if (isDict(t) && keysOf(t).length === 1) {
        const op = keysOf(t)[0];
        if (!V1_OPS.has(op) && !op.startsWith('_')) {
          yield [`${p}.transformations[${j}]`,
            `unsupported v1 transformation \`${op}\`; supported: `
            + `${sortedStrings([...V1_OPS]).join(', ')}. A regex rewrite belongs in `
            + "the format's `rewrites`."];
        }
      }
    }
  }
}

function* r21NameSpecifier(c) {
  // putFile 400 'Unknown option "name" for attribute specifier'.
  for (const [p, f] of formats(c.obj)) {
    const fmt = get(f, 'format');
    if (isStr(fmt) && fmt.includes('{name=')) {
      yield [`${p}.format`,
        '`{name=...}` is not a field-matcher option. To capture with a named '
        + 'pattern use `$field=pattern$`.'];
    }
  }
}

const PREDEFINED_PATTERNS = new Set(['digits', 'number', 'alphanumeric', 'identifier', 'quotable',
  'quotableNoEscape', 'quoteOrSpace', 'quoteOrSpaceNoEscape', 'json']);

/** The bodies of the `$...$` field matchers in a format string, skipping `{...}` options and escapes. */
function fieldMatchers(fmt) {
  const out = [];
  let i = 0;
  while (i < fmt.length) {
    if (fmt[i] === '\\') { i += 2; continue; }
    if (fmt[i] !== '$') { i += 1; continue; }
    let j = i + 1;
    let depth = 0;
    while (j < fmt.length) {
      const ch = fmt[j];
      if (ch === '\\') { j += 2; continue; }
      if (ch === '{') depth += 1;
      else if (ch === '}') depth -= 1;
      else if (ch === '$' && depth <= 0) break;
      j += 1;
    }
    if (j >= fmt.length) break;
    out.push(fmt.slice(i + 1, j));
    i = j + 1;
  }
  return out;
}

function* r23UnknownPattern(c) {
  // putFile 400 'Content is invalid json ... Unknown pattern "timestamp"'.
  const pats = get(c.obj, 'patterns');
  const defined = new Set(isDict(pats) ? keysOf(pats) : []);
  for (const [p, f] of formats(c.obj)) {
    const fmt = get(f, 'format');
    if (!isStr(fmt)) continue;
    const seen = new Set();
    for (const body of fieldMatchers(fmt)) {
      const head = body.split('{')[0];
      const eq = head.indexOf('=');
      if (eq < 0) continue;
      const name = head.slice(eq + 1).trim();
      if (!name || PREDEFINED_PATTERNS.has(name) || defined.has(name) || seen.has(name)) continue;
      seen.add(name);
      yield [`${p}.format`,
        `unknown pattern \`${name}\` in \`$${head}$\`. Define it under \`patterns:\` or use a `
        + 'predefined pattern (digits, number, alphanumeric, identifier, quotable, quotableNoEscape, '
        + 'quoteOrSpace, quoteOrSpaceNoEscape, json).'];
    }
  }
}

function* r22EmptyBracketsInPredicate(c) {
  // putFile 400 "Don't understand [[] -- try enclosing it in quotes".
  const [, entries] = mappingEntries(c.obj);
  for (const [p, e] of entries) {
    const preds = [[`${p}.predicate`, get(e, 'predicate')]];
    const ts = iter(or(get(e, 'transformations'), []));
    for (let j = 0; j < ts.length; j++) {
      const t = ts[j];
      if (!isDict(t)) continue;
      for (const op of keysOf(t)) {
        const body = t[op];
        if (isDict(body)) preds.push([`${p}.transformations[${j}].${op}.predicate`, get(body, 'predicate')]);
      }
    }
    for (const [path, pred] of preds) {
      if (isStr(pred) && pred.includes('[]')) {
        yield [path, '`[]` in a predicate is rejected on deploy. Reference an '
          + 'indexed element (`[0]`) or a flattened field.'];
      }
    }
  }
}

const RULE_TABLE = [
  ['R01', 'ERROR', 'key=value catch-all missing leading .*', 'SKILL.md: Critical pitfalls #1', r01KvLeadingDotstar],
  ['R02', 'ERROR', 'key=value catch-all missing repeat: true', 'SKILL.md: Critical pitfalls #1', r02KvRepeat],
  ['R03', 'ERROR', 'v0 constant keyed `output` (rejected by putFile)', 'SKILL.md: Critical pitfalls #3', r03V0Constants],
  ['R04', 'ERROR', 'mappings without a valid version', 'SKILL.md: mappings block rules (v1)', r04V1Version],
  ['R05', 'ERROR', 'emits both severity and severity_id', 'SKILL.md: reserved severity field', r05Severity],
  ['R06', 'ERROR', 'same-name v1 rename nulls the field', 'SKILL.md: Critical pitfalls #4', r06SameNameRename],
  ['R07', 'ERROR', 'always-true mapping entry is not last',
    'SKILL.md: v1 mappings are first-match-wins; references/mappers.md', r07CatchallNotLast],
  ['R08', 'ERROR', 'format ends with {regex=.*}$ (captures empty)', 'SKILL.md: trailing .* is stripped', r08TrailingDotstar],
  ['R09', 'ERROR', 'regex starts with .*? (dangling meta character)', 'SKILL.md: leading .* is stripped', r09LeadingLazyDotstar],
  ['R10', 'ERROR', 'anchorless lazy [\\s\\S]*? capture',
    'SKILL.md: lazy [\\s\\S]*? prefix matches almost nothing', r10LazyClassPrefix],
  ['R11', 'ERROR', 'alternation not longest-first',
    'SKILL.md: regex alternation matches in declaration order', r11AlternationOrder],
  ['R12', 'WARN', 'scratch captures discarded only at root',
    'SKILL.md: discardAttributes must be per-format', r12RootDiscardOfScratch],
  ['R13', 'ERROR', 'escaped dots in a mapping source', 'SKILL.md: gron-captured dotted keys are flat', r13EscapedDotsInFrom],
  ['R14', 'WARN', 'mandatory dataSource attribute missing', 'SKILL.md: Rule 1, the mandatory attributes', r14RequiredAttributes],
  ['R15', 'WARN', 'dataSource.category is not "security"',
    'SKILL.md: dataSource.category MUST always be "security"', r15CategorySecurity],
  ['R16', 'INFO', 'metadata.version missing or not semver',
    'SKILL.md: metadata.version is mandatory, semver', r16MetadataVersion],
  ['R17', 'ERROR', 'claude_test_ throwaway name', 'SKILL.md: Validation, deploy to the real parser name', r17ClaudeTest],
  ['R18', 'INFO', '{parse=syslogPriority} in use', 'SKILL.md: syslogPriority can drop events', r18SyslogPriority],
  ['R19', 'ERROR', 'v1 transformation entry with more than one key',
    'SKILL.md: mappings block rules (v1)', r19TransformationOneKey],
  ['R20', 'ERROR', 'unsupported v1 transformation op', 'references/mappers.md: Operations', r20UnknownOp],
  ['R21', 'ERROR', '{name=...} field-matcher option',
    'SKILL.md: Field-matcher syntax inside a format string', r21NameSpecifier],
  ['R22', 'ERROR', '[] in a mapping predicate', 'SKILL.md: mappings block rules', r22EmptyBracketsInPredicate],
  ['R23', 'ERROR', 'unknown pattern name in a field matcher', 'references/syntax.md: Field-matcher syntax', r23UnknownPattern],
];

/** The rule catalogue: [{id, severity, title, ref}], severity in house style (error, warning, info). */
export const PARSER_RULES = Object.freeze(RULE_TABLE.map(([id, sev, title, ref]) => Object.freeze({ id, severity: SEVERITY[sev], title, ref })));

function effectiveSeverity(id, sev, isNew) {
  // For a parser being authored now, these are hard-rule violations. For an inherited catalog
  // parser they are findings to fix on the next edit.
  if (isNew && (id === 'R14' || id === 'R15' || id === 'R16')) return 'ERROR';
  return sev;
}

function counts(findings) {
  const c = { error: 0, warning: 0, info: 0 };
  for (const f of findings) c[f.severity] += 1;
  return c;
}

function result(findings, parsed, extra = {}) {
  return { parsed, findings, counts: counts(findings), ...extra };
}

/**
 * Lint an already-parsed parser value (a parsed augmented-JSON value or a plain JS object).
 * `lines` is the Map loadAugmentedJson returns, for line numbers. Options: {new, only}.
 */
export function lintParserObject(obj, { lines = null, new: isNew = false, only = null } = {}) {
  const lineMap = lines instanceof Map ? lines : new Map(Object.entries(lines || {}));
  if (!isDict(obj)) {
    return result([{ rule: 'R00', severity: 'error', path: '', line: null, message: 'top-level value is not an object', ref: 'SKILL.md: syntax' }], true);
  }
  const ctx = { obj, new: isNew };
  const wanted = only && [...only].length ? new Set(only) : null;
  const out = [];
  try {
    for (const [id, sev, , ref, check] of RULE_TABLE) {
      if (wanted && !wanted.has(id)) continue;
      for (const [path, message] of check(ctx)) {
        let line = lineMap.get(path) ?? null;
        if (line === null) {
          // Fall back to the nearest recorded ancestor path.
          let q = path;
          while (q && line === null) {
            const parent = q.replace(/(\.[^.[]+|\[\d+\])$/, '');
            q = parent === q ? '' : parent;
            line = lineMap.get(q) ?? null;
          }
        }
        out.push({ rule: id, severity: SEVERITY[effectiveSeverity(id, sev, isNew)], path, line, message, ref });
      }
    }
  } catch (e) {
    if (!(e instanceof PyError)) throw e;
    return result([], true, { lintError: `${e.pyType}: ${e.message}` });
  }
  return result(out, true);
}

/**
 * Lint parser source text. Never throws on bad input.
 * Returns {parsed, findings: [{rule, severity, path, line, message, ref}], counts: {error, warning, info}}
 * plus `lintError` when the parser has a shape the Python lint raises on. A file that does not
 * parse yields `parsed: false` and one R00 finding with the line of the problem.
 */
export function lintParser(text, opts = {}) {
  let loaded;
  try {
    loaded = loadAugmentedJson(text);
  } catch (e) {
    if (!(e instanceof ParserParseError)) throw e;
    return result([{ rule: 'R00', severity: 'error', path: '', line: e.line, message: `does not parse as augmented JSON: ${e.message}`, ref: 'references/syntax.md' }], false);
  }
  return lintParserObject(loaded.value, { ...opts, lines: loaded.lines });
}

/** True when an SDL config file path is a log parser (/logParsers/...). */
export function isParserPath(path) {
  return String(path ?? '').trim().toLowerCase().startsWith('/logparsers/');
}

/**
 * The refusal message for a save, or null when the lint found no error. Warnings and info never
 * refuse. Name the override the caller exposes in `override` (default skipLint).
 */
export function parserLintRefusal(res, { override = 'skipLint' } = {}) {
  const errors = (res?.findings || []).filter(f => f.severity === 'error');
  if (!errors.length) return null;
  const lines = errors.map(f => `- ${f.rule}${f.line ? ` (line ${f.line})` : ''}${f.path ? ` ${f.path}` : ''}: ${f.message}`);
  return `Parser lint found ${errors.length} error(s) that make the parser fail to deploy or parse wrongly. `
    + `Fix them and save again, or pass ${override}: true to save unchanged.\n${lines.join('\n')}\n${PARSER_LINT_DISCLAIMER}`;
}

/**
 * The pre-save check of a /logParsers/ write. Throws "Parser not saved. ..." when the lint finds an
 * error and skipLint is not set. A lintError (a parser shape the lint cannot check, or a fault in
 * the lint itself) never refuses: it comes back in the result instead. Returns
 * {skipLint?, counts, findings, lintError?, disclaimer} for the response.
 */
export function checkParserSave(content, { skipLint = false } = {}) {
  let res;
  try {
    res = lintParser(typeof content === 'string' ? content : String(content ?? ''));
  } catch (e) {
    res = result([], false, { lintError: `lint failed: ${e?.message ?? e}` });
  }
  if (!skipLint && !res.lintError) {
    const refusal = parserLintRefusal(res);
    if (refusal) throw new Error(`Parser not saved. ${refusal}`);
  }
  return {
    ...(skipLint ? { skipLint: true } : {}),
    counts: res.counts,
    findings: res.findings,
    ...(res.lintError ? { lintError: res.lintError, lintErrorNote: 'The lint stopped on this parser and did not check it; the save was not refused for that.' } : {}),
    disclaimer: PARSER_LINT_DISCLAIMER,
  };
}
