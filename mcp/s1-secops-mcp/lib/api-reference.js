// Offline Management Console API reference lookups, ported from the mgmt-console-api skill's
// Python helpers so the server can answer without spawning python3:
//
//   searchEndpoints   = scripts/search_endpoints.py --json
//   describeEndpoint  = scripts/describe_endpoint.py METHOD PATH --json
//
// Both are pure functions over data loaded once by loadApiReference(). They return the same
// structure the Python scripts print with --json (same keys, key order, ranking and tie-breaks),
// which tests/reference-parity.test.mjs checks against the scripts themselves.
//
// Where the Python script exits non-zero with a plain-text message instead of JSON, the port
// returns { error: '<the same message text>' }.

import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

// ---------------------------------------------------------------------------------------------
// Python compatibility helpers
// ---------------------------------------------------------------------------------------------

// The characters Python's str.isspace() treats as whitespace. Used for str.split() with no
// argument, str.strip(), and the \s class of a str regex. JavaScript's \s differs: it includes
// U+FEFF and leaves out U+001C to U+001F and U+0085.
const PY_WS_CHARS = '\\t\\n\\x0b\\x0c\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
const PY_WS_RUN = new RegExp(`[${PY_WS_CHARS}]+`, 'g');
const PY_WS_EDGES = new RegExp(`^[${PY_WS_CHARS}]+|[${PY_WS_CHARS}]+$`, 'g');

/** Python str.split() with no separator: split on whitespace runs, drop empty strings. */
function pySplitWs(s) {
  return s.split(PY_WS_RUN).filter((x) => x !== '');
}

/** Python str.strip() with no argument. */
function pyStrip(s) {
  return s.replace(PY_WS_EDGES, '');
}

/** Python truthiness: None, False, 0, '', [] and {} are false. */
function pyTruthy(v) {
  if (v === null || v === undefined || v === false || v === 0 || v === '') return false;
  if (Array.isArray(v)) return v.length > 0;
  if (typeof v === 'object') return Object.keys(v).length > 0;
  return true;
}

function isDict(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** dict.get(key, fallback): own keys only, so "constructor" or "toString" never hit the prototype. */
function get(obj, key, fallback = undefined) {
  return isDict(obj) && Object.hasOwn(obj, key) ? obj[key] : fallback;
}

function has(obj, key) {
  return isDict(obj) && Object.hasOwn(obj, key);
}

/** Python str() of a JSON value, for the rare non-string "type" value. */
function pyStr(v) {
  return typeof v === 'string' ? v : pyRepr(v);
}

function pyRepr(v) {
  if (v === null || v === undefined) return 'None';
  if (v === true) return 'True';
  if (v === false) return 'False';
  if (typeof v === 'number') return Number.isInteger(v) ? String(v) : String(v);
  if (typeof v === 'string') return `'${v.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
  if (Array.isArray(v)) return `[${v.map(pyRepr).join(', ')}]`;
  return `{${Object.entries(v).map(([k, x]) => `${pyRepr(k)}: ${pyRepr(x)}`).join(', ')}}`;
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

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf-8'));
}

/**
 * Load the reference data from a skills checkout (the folder holding mgmt-console-api/).
 * Returns null when references/endpoint_index.json is absent.
 *
 * The result carries:
 *   index  the endpoint index (array), for searchEndpoints
 *   caps   references/tenant_capabilities.json, or null when absent or unreadable
 *   spec   the bundled swagger (14 MB), parsed on first access, null when absent
 *   notes  Map of hand-written note file name -> text, from references/tags/_notes
 * Pass the whole object to describeEndpoint.
 */
export function loadApiReference(skillsDir) {
  const skill = join(skillsDir, 'mgmt-console-api');
  const indexPath = join(skill, 'references', 'endpoint_index.json');
  if (!existsSync(indexPath)) return null;
  const index = readJson(indexPath);

  // search_endpoints.py swallows any error reading the capabilities file.
  let caps = null;
  const capsPath = join(skill, 'references', 'tenant_capabilities.json');
  if (existsSync(capsPath)) {
    try { caps = readJson(capsPath); } catch { caps = null; }
  }

  const notes = new Map();
  const notesDir = join(skill, 'references', 'tags', '_notes');
  if (existsSync(notesDir)) {
    for (const name of readdirSync(notesDir)) {
      if (name.endsWith('.md')) notes.set(name, readFileSync(join(notesDir, name), 'utf-8'));
    }
  }

  const specPath = join(skill, 'spec', 'swagger_2_1.json');
  let spec;
  const ref = { index, caps, notes, specPath };
  // The swagger is large and only describeEndpoint needs it, so parse it lazily, once.
  Object.defineProperty(ref, 'spec', {
    enumerable: true,
    get() {
      if (spec === undefined) spec = existsSync(specPath) ? readJson(specPath) : null;
      return spec;
    },
  });
  return ref;
}

// ---------------------------------------------------------------------------------------------
// search_endpoints.py
// ---------------------------------------------------------------------------------------------

// Verb synonyms -> the HTTP method they imply. Maps, not object literals, so a token such as
// "constructor" cannot resolve to an Object.prototype member.
const VERB_MAP = new Map(Object.entries({
  list: 'GET', get: 'GET', show: 'GET', fetch: 'GET',
  read: 'GET', view: 'GET', find: 'GET', search: 'GET',
  count: 'GET',
  create: 'POST', make: 'POST', add: 'POST', new: 'POST',
  post: 'POST', run: 'POST', start: 'POST', execute: 'POST',
  update: 'PUT', edit: 'PUT', modify: 'PUT', change: 'PUT',
  put: 'PUT', set: 'PUT',
  delete: 'DELETE', remove: 'DELETE', destroy: 'DELETE',
  isolate: 'POST', disconnect: 'POST', reconnect: 'POST',
  shutdown: 'POST', uninstall: 'POST', decommission: 'POST',
  // Kept for parity; a token can never contain "-", so this entry never matches.
  'fetch-logs': 'POST', initiate: 'POST', trigger: 'POST',
  scan: 'POST', move: 'POST',
}));

// S1 synonym expansion: both the original and the synonym become search tokens.
const SYNONYMS = new Map(Object.entries({
  isolate: ['disconnect', 'quarantine'],
  deisolate: ['reconnect'],
  unisolate: ['reconnect'],
  endpoint: ['agent'],
  endpoints: ['agents'],
  machine: ['agent'],
  host: ['agent'],
  device: ['agent'],
  hunt: ['dv', 'powerquery', 'deep-visibility'],
  query: ['dv', 'powerquery'],
  policy: ['policies'],
  mitigate: ['mitigation'],
  pq: ['powerquery'],
}));

function tokenize(s) {
  const toks = s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').split(' ').filter((t) => t !== '');
  // Original tokens keep duplicates ("threats threats" scores twice, as in Python); synonyms
  // are added only when not already present.
  const out = [...toks];
  for (const t of toks) {
    for (const syn of SYNONYMS.get(t) || []) {
      if (!out.includes(syn)) out.push(syn);
    }
  }
  return out;
}

function score(entry, tokens) {
  if (tokens.length === 0) return 0;
  const hayPath = entry.path.toLowerCase();
  const haySum = (pyTruthy(entry.summary) ? entry.summary : '').toLowerCase();
  const hayOp = (pyTruthy(entry.operationId) ? entry.operationId : '').toLowerCase();
  const hayTag = entry.tag.toLowerCase();
  const pathSegs = hayPath.split(/[/{}]/);
  const sumWords = pySplitWs(haySum);
  const params = pyTruthy(entry.params) ? entry.params : [];
  const bodyFields = pyTruthy(entry.bodyFields) ? entry.bodyFields : [];
  let s = 0;
  // Same additions in the same order as the Python, so float ties come out identical.
  for (const t of tokens) {
    if (pathSegs.includes(t)) s += 10.0;
    else if (hayPath.includes(t)) s += 4.0;
    if (sumWords.includes(t)) s += 3.0;
    else if (haySum.includes(t)) s += 1.5;
    if (hayOp.includes(t)) s += 2.5;
    if (hayTag.includes(t)) s += 4.0;
    if (params.some((p) => t === p.toLowerCase())) s += 1.0;
    if (bodyFields.some((f) => f.toLowerCase().split('.').includes(t))) s += 1.0;
    const expected = VERB_MAP.get(t);
    if (expected && entry.method === expected) s += 5.0;
  }
  // Tie-breaker: shorter paths win.
  s -= entry.path.length / 1000.0;
  return s;
}

/** The set of "METHOD path" that returned 200 in the last smoke test, or null (no filter). */
function worksOnly(caps) {
  if (!isDict(caps)) return null;
  const ok = new Set();
  for (const row of get(caps, 'rows', [])) {
    if (pyTruthy(get(row, 'ok'))) ok.add(`${row.method} ${row.path_template}`);
  }
  return ok.size ? ok : null;
}

/**
 * search_endpoints.py --json. Options mirror the CLI flags; empty strings count as "not given",
 * like argparse values tested for truthiness. `onlyWorks` is --only-works and is the only use
 * of `caps`. Returns the array the script prints.
 */
export function searchEndpoints(index, caps, opts = {}) {
  const { query = '', tag, method: methodOpt, path, param, field, limit = 30, onlyWorks = false } = opts;
  const tokens = tokenize(query == null ? '' : String(query));
  const method = (methodOpt ? String(methodOpt) : '').toUpperCase();
  const works = onlyWorks ? worksOnly(caps) : null;
  const lim = limit == null ? 30 : Math.trunc(Number(limit));

  const scores = new Map();
  const scoreOf = (e) => {
    if (!scores.has(e)) scores.set(e, score(e, tokens));
    return scores.get(e);
  };

  const matches = (e) => {
    if (tag && e.tag !== tag) return false;
    if (method && e.method !== method) return false;
    if (path && !e.path.toLowerCase().includes(String(path).toLowerCase())) return false;
    if (works !== null && !works.has(`${e.method} ${e.path}`)) return false;
    if (param) {
      const p = String(param).toLowerCase();
      if (!(pyTruthy(e.params) ? e.params : []).some((x) => x.toLowerCase().includes(p))) return false;
    }
    if (field) {
      const f = String(field).toLowerCase();
      if (!(pyTruthy(e.bodyFields) ? e.bodyFields : []).some((x) => x.toLowerCase().includes(f))) return false;
    }
    if (tokens.length) return scoreOf(e) > 0;
    return true;
  };

  const hits = index.filter(matches);
  // Array.prototype.sort is stable, like Python's sort.
  if (tokens.length) hits.sort((a, b) => scoreOf(b) - scoreOf(a));
  else hits.sort((a, b) => pyCmp(a.tag, b.tag) || pyCmp(a.path, b.path));
  // slice(0, n) has Python's hits[:n] semantics, negative n included.
  return hits.slice(0, lim);
}

// ---------------------------------------------------------------------------------------------
// describe_endpoint.py
// ---------------------------------------------------------------------------------------------

const METHODS = ['get', 'post', 'put', 'delete', 'patch'];
const METHOD_CHOICES = [...METHODS.map((m) => m.toUpperCase()), ...METHODS];

/** Inline every $ref. A schema met again on its own path becomes {"$circular": name}. */
function resolve(spec, schema, seen = []) {
  if (isDict(schema)) {
    if (has(schema, '$ref')) {
      const name = String(schema.$ref).split('/').pop();
      if (seen.includes(name)) return { $circular: name };
      return resolve(spec, get(get(spec, 'definitions', {}), name, {}), [...seen, name]);
    }
    const out = {};
    for (const [k, v] of Object.entries(schema)) out[k] = resolve(spec, v, seen);
    return out;
  }
  if (Array.isArray(schema)) return schema.map((v) => resolve(spec, v, seen));
  return schema;
}

function typeOf(s) {
  if (has(s, '$circular')) return `object (circular: ${s.$circular})`;
  if (has(s, 'type')) {
    const t = s.type;
    if (t === 'array') {
      const items = get(s, 'items');
      const inner = pyTruthy(items) ? items : {};
      return pyTruthy(inner) ? `array of ${typeOf(inner)}` : 'array';
    }
    return pyStr(t);
  }
  for (const key of ['anyOf', 'oneOf', 'allOf']) {
    if (has(s, key)) {
      const kinds = s[key].filter((x) => get(x, 'type') !== 'null').map(typeOf);
      // dict.fromkeys: de-duplicate, keeping first-seen order.
      return [...new Set(kinds)].join(' | ') || 'null';
    }
  }
  return has(s, 'properties') ? 'object' : 'any';
}

function mergeAllOf(s) {
  if (!has(s, 'allOf')) return s;
  const merged = {};
  for (const [k, v] of Object.entries(s)) if (k !== 'allOf') merged[k] = v;
  const props = { ...get(merged, 'properties', {}) };
  const req = [...get(merged, 'required', [])];
  for (let part of s.allOf) {
    part = mergeAllOf(part);
    Object.assign(props, get(part, 'properties', {}));
    req.push(...get(part, 'required', []));
  }
  // Assigning an existing key keeps its position, a new key is appended: same as a Python dict.
  merged.properties = props;
  merged.required = req;
  if (!has(merged, 'type')) merged.type = 'object';
  return merged;
}

/** One row per field: path, type, required, enum, description. */
function flatten(schema, prefix = '', depth = 0, maxDepth = 8) {
  const rows = [];
  if (!isDict(schema) || depth > maxDepth) return rows;
  schema = mergeAllOf(schema);
  const required = new Set(get(schema, 'required', []));
  const props = get(schema, 'properties');
  if (!isDict(props)) return rows;
  for (const [name, raw] of Object.entries(props)) {
    const sub = mergeAllOf(isDict(raw) ? raw : {});
    const path = `${prefix}${name}`;
    const row = { path, type: typeOf(sub), required: required.has(name) };
    let en = get(sub, 'enum');
    if (!pyTruthy(en)) {
      const items = get(sub, 'items');
      en = get(pyTruthy(items) ? items : {}, 'enum');
    }
    if (pyTruthy(en)) row.enum = en;
    let desc = get(sub, 'description');
    desc = typeof desc === 'string' ? pyStrip(desc) : '';
    if (desc) row.description = desc.replace(PY_WS_RUN, ' ');
    rows.push(row);
    if (has(sub, 'properties') || has(sub, 'allOf')) {
      rows.push(...flatten(sub, `${path}.`, depth + 1, maxDepth));
    } else if (get(sub, 'type') === 'array' && isDict(get(sub, 'items'))) {
      rows.push(...flatten(sub.items, `${path}[].`, depth + 1, maxDepth));
    }
  }
  return rows;
}

function paramType(p) {
  if (get(p, 'in') === 'body') {
    const schema = pyTruthy(get(p, 'schema')) ? p.schema : {};
    const ref = get(schema, '$ref', '');
    return pyTruthy(ref) ? String(ref).split('/').pop() : typeOf(schema);
  }
  if (has(p, 'type')) return pyStr(p.type);
  if (has(p, 'schema')) return typeOf(p.schema);
  for (const key of ['anyOf', 'oneOf']) if (has(p, key)) return typeOf(p);
  return 'string';
}

// Compiled template regexes, per spec object, so repeated calls do not rebuild them.
const templateCache = new WeakMap();

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&');
}

function templateRegexes(paths) {
  let list = templateCache.get(paths);
  if (!list) {
    list = Object.keys(paths).map((template) => {
      // describe_endpoint.py escapes the template, then turns each {placeholder} into [^/]+.
      // Python's $ also matches before one trailing newline, hence \n?$.
      const parts = template.split(/\{[^}]+\}/).map(escapeRegex);
      return [template, new RegExp(`^${parts.join('[^/]+')}\\n?$`)];
    });
    templateCache.set(paths, list);
  }
  return list;
}

function findOperation(spec, method, path) {
  const m = method.toLowerCase();
  path = `/${path.replace(/^\/+/, '')}`;
  const paths = get(spec, 'paths', {});
  if (has(paths, path) && has(paths[path], m)) return [path, paths[path][m]];
  for (const [template, rx] of templateRegexes(paths)) {
    if (rx.test(path) && has(paths[template], m)) return [template, paths[template][m]];
  }
  return null;
}

function opNotes(notes, tag, method, template) {
  const fname = `${String(tag).replace(/[^A-Za-z0-9]+/g, '_').replace(/_+/g, '_').replace(/^_+|_+$/g, '')}.md`;
  // Exact name match. Python's Path.exists() is case-insensitive on a default macOS volume and
  // case-sensitive on Linux; the note files are named after the spec's tags, so both agree.
  const text = notes ? notes.get(fname) : undefined;
  if (text === undefined) return '';
  const key = `<!-- op: ${method.toUpperCase()} ${template} -->`;
  const at = text.indexOf(key);
  if (at < 0) return '';
  const after = text.slice(at + key.length);
  return pyStrip(after.split(/<!-- (?:op|tag): /)[0]);
}

/**
 * describe_endpoint.py METHOD PATH --json. `ref` is the object loadApiReference() returns (it
 * needs the swagger and the notes, not the endpoint index). Returns the described operation,
 * or { error } with the text the script prints to stderr before exiting 2.
 */
export function describeEndpoint(ref, { method, path } = {}) {
  method = method == null ? '' : String(method);
  path = path == null ? '' : String(path);
  if (!METHOD_CHOICES.includes(method)) {
    // argparse rejects the method before the script runs (exit 2). Its wording varies by Python
    // version (3.15 adds a "maybe you meant" hint); this is the 3.12+ form without the hint.
    return { error: `argument method: invalid choice: '${method}' (choose from ${METHOD_CHOICES.map((c) => `'${c}'`).join(', ')})` };
  }
  const spec = ref ? ref.spec : null;
  if (!spec) return { error: 'the bundled swagger (mgmt-console-api/spec/swagger_2_1.json) is not available' };
  const hit = findOperation(spec, method, path);
  if (!hit) return { error: `${method.toUpperCase()} ${path} is not in the bundled swagger` };
  const [template, op] = hit;
  const tags = get(op, 'tags');
  const tag = (pyTruthy(tags) ? tags : ['untagged'])[0];
  const params = [];
  let body = [];
  for (const p of get(op, 'parameters', [])) {
    if (get(p, 'in') === 'body') {
      const schema = pyTruthy(get(p, 'schema')) ? p.schema : {};
      body = flatten(resolve(spec, schema));
      continue;
    }
    const row = { name: p.name, in: p.in, type: paramType(p), required: pyTruthy(get(p, 'required')) };
    if (pyTruthy(get(p, 'enum'))) row.enum = p.enum;
    if (pyTruthy(get(p, 'description'))) row.description = pyStrip(p.description.replace(PY_WS_RUN, ' '));
    params.push(row);
  }
  const orEmpty = (v) => (pyTruthy(v) ? v : []);
  return {
    method: method.toUpperCase(),
    path: template,
    tag,
    summary: get(op, 'summary', ''),
    deprecated: pyTruthy(get(op, 'deprecated')),
    consumes: orEmpty(get(op, 'consumes')),
    permissions: orEmpty(get(op, 'x-s1-required-permissions')),
    optionalPermissions: orEmpty(get(op, 'x-s1-optional-permissions')),
    parameters: params,
    body,
    notes: opNotes(ref.notes, tag, method, template),
  };
}
