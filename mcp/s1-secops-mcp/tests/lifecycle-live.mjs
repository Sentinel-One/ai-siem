/**
 * Live write lifecycles through the MCP server's tools. NOT part of `npm test`, never run in CI.
 *
 * Speaks MCP over stdio to a real server and drives every write tool through a full lifecycle
 * on one lab account, one lab site and one lab user: create, read back, change, delete, and
 * prove the object is gone. Every object carries a per-run tag (ZZ_SCOPE_LC_<random>), and the
 * run ends with a sweep that counts tagged objects still present (all must be zero).
 *
 * Lifecycles
 *   dashboards  sdl_create_dashboard, sdl_get_dashboard, sdl_save_dashboard_layout,
 *               sdl_delete_dashboard, at account scope and at site scope
 *   share       sdl_share_dashboard: a private site dashboard shared to the lab user (ADD),
 *               read back from access.users, unshared (REMOVE), read back, deleted
 *   files       sdl_put_file, sdl_get_file, sdl_delete_file, at account scope and at site scope
 *   savelookup  powerquery_run with | savelookup, the datatable read back and deleted
 *   hec         hec_ingest with fields, then a scoped powerquery_run finds the event
 *   uam         uam_ingest_alert, uam_list_alerts (site scope), uam_available_actions,
 *               uam_add_note, uam_assign_alert (assign, unassign), uam_set_verdict,
 *               uam_set_status (IN_PROGRESS, RESOLVED), uam_get_alert
 *   uampost     uam_post_alert with one synthetic OCSF alert at the lab site, listed (site
 *               scope), set RESOLVED, read back. Alerts cannot be deleted: it stays resolved.
 *   dac         dac_export at the lab site, dac_diff (exactly one create), dac_apply of one Draft
 *               events rule, rule read back (s1_api_get; dac_export by id leaves a managed rule out), then deleted with a
 *               second dac_diff/dac_apply (exactly one delete) and proven gone with s1_api_get
 *               (isLegacy=false). The rule is created with deletePolicy Delete under a per-run
 *               vcsRepoId, so no real repository's rules are touched.
 *   ha          ha_import_workflow of a manual-trigger workflow at the lab site,
 *               ha_list_workflows, ha_get_workflow, ha_export_workflow (the ZIP is read and
 *               must contain the workflow), ha_delete_workflow, then absent from the listing and
 *               archived when read by revision (the delete is soft: the console can restore it)
 *
 * Writes go ONLY to the lab account, site and user given below. Use a non-production tenant.
 *
 * Environment (or flags)
 *   LC_ACCOUNT_ID   --account   lab account id (required)
 *   LC_SITE_ID      --site      lab site id under that account (required)
 *   LC_USER_ID      --user      lab console user id: assign target and share target (required)
 *   LC_SERVER_CMD   --server-cmd  shell command that starts the server over stdio
 *                               (default: node <this package>/index.js)
 *   LC_OUTPUT_DIR   --output-dir  directory the SERVER can write and this script can read at
 *                               the same path, for the ha_export_workflow ZIP (default: the OS
 *                               temp directory, which works natively; for the container set it
 *                               and pass the same path to the launcher as S1_OUTPUT_DIR)
 *   LC_ONLY         --only      comma-separated lifecycle names to run (default: all)
 * The server needs write enabled (S1_READ_ONLY=false) and its usual credentials (environment
 * or keychain profile, S1_PROFILE). Credentials never pass through this script.
 *
 * Run natively, from s1-secops-mcp:
 *   S1_PROFILE=<profile> S1_READ_ONLY=false LC_ACCOUNT_ID=<accountId> LC_SITE_ID=<siteId> \
 *     LC_USER_ID=<userId> npm run test:lifecycle-live
 *
 * Run against a container image through the launcher:
 *   LC_OUTPUT_DIR=<dir> LC_SERVER_CMD='S1_MCP_IMAGE=<image:tag> S1_READ_ONLY=false \
 *     S1_PROFILE=<profile> S1_OUTPUT_DIR=<dir> sh <repo>/docker/s1-secops-mcp-launch.sh s1-secops-mcp' \
 *     LC_ACCOUNT_ID=<accountId> LC_SITE_ID=<siteId> LC_USER_ID=<userId> node tests/lifecycle-live.mjs
 *
 * Output is one JSON line per step: label, pass, and only error codes, counts and statuses.
 * No ids, names, hosts, emails or rows are printed; error text is passed through a sanitiser.
 *
 * A tool result with isError set fails its step unless the step expects a refusal.
 * Exit codes: 0 every step passed; 1 at least one step failed (or the server died);
 * 2 missing configuration (no step was run).
 */
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';

// ─── Configuration ───────────────────────────────────────────────────────────

const flags = {};
for (let i = 2; i < process.argv.length; i++) {
  const m = process.argv[i].match(/^--([a-z-]+)(?:=(.*))?$/);
  if (!m) continue;
  flags[m[1]] = m[2] !== undefined ? m[2] : process.argv[++i];
}
const ACCT = flags.account || process.env.LC_ACCOUNT_ID || '';
const SITE = flags.site || process.env.LC_SITE_ID || '';
const USER = flags.user || process.env.LC_USER_ID || '';
const SERVER_CMD = flags['server-cmd'] || process.env.LC_SERVER_CMD || '';
const OUT_DIR = resolve(flags['output-dir'] || process.env.LC_OUTPUT_DIR || tmpdir());
const ONLY = new Set(String(flags.only || process.env.LC_ONLY || '').split(',').map(s => s.trim()).filter(Boolean));
const LIFECYCLES = ['dashboards', 'share', 'files', 'savelookup', 'hec', 'uam', 'uampost', 'dac', 'ha'];

const missing = [['LC_ACCOUNT_ID', ACCT], ['LC_SITE_ID', SITE], ['LC_USER_ID', USER]].filter(([, v]) => !/^\d+$/.test(v)).map(([k]) => k);
if (missing.length) {
  console.error(`missing or non-numeric: ${missing.join(', ')}. See the header of this file.`);
  process.exit(2);
}
const unknown = [...ONLY].filter(n => !LIFECYCLES.includes(n));
if (unknown.length) {
  console.error(`unknown lifecycle in LC_ONLY: ${unknown.join(', ')} (known: ${LIFECYCLES.join(', ')})`);
  process.exit(2);
}
const runs = name => !ONLY.size || ONLY.has(name);

const TAG = 'ZZ_SCOPE_LC_' + randomUUID().replace(/-/g, '').slice(0, 8).toUpperCase();
const SITE_SCOPE = `${ACCT}:${SITE}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ─── MCP over stdio ──────────────────────────────────────────────────────────

const SERVER = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'index.js');
const child = SERVER_CMD
  ? spawn('/bin/sh', ['-c', SERVER_CMD], { env: { ...process.env, MCP_TRANSPORT: 'stdio' }, stdio: ['pipe', 'pipe', 'ignore'] })
  : spawn(process.execPath, [SERVER], { env: { ...process.env, MCP_TRANSPORT: 'stdio' }, stdio: ['pipe', 'pipe', 'ignore'] });

const pending = new Map();
let serverGone = false;
let buf = '';
child.stdout.on('data', chunk => {
  buf += chunk.toString();
  let i;
  while ((i = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, i).trim();
    buf = buf.slice(i + 1);
    if (!line) continue;
    let msg; try { msg = JSON.parse(line); } catch { continue; }
    const r = pending.get(msg.id);
    if (r) { pending.delete(msg.id); r(msg); }
  }
});
child.on('exit', () => {
  serverGone = true;
  for (const [, r] of pending) r({ error: { message: 'server exited' } });
  pending.clear();
});

let nextId = 1;
function rpc(method, params, timeoutMs = 300000) {
  return new Promise(res => {
    if (serverGone) return res({ error: { message: 'server exited' } });
    const id = nextId++;
    pending.set(id, res);
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    setTimeout(() => { if (pending.has(id)) { pending.delete(id); res({ error: { message: `${method} timed out` } }); } }, timeoutMs);
  });
}

/** One tool call. ok is false for a JSON-RPC error and for a result with isError set. */
async function call(name, args) {
  const m = await rpc('tools/call', { name, arguments: args });
  const text = m.error ? JSON.stringify(m.error) : (m.result?.content || []).map(x => x.text || '').join('\n');
  let obj = null;
  try { obj = JSON.parse(text); } catch {
    const j = text.indexOf('\n{');
    if (j >= 0) { try { obj = JSON.parse(text.slice(j + 1)); } catch { /* not JSON */ } }
  }
  const ok = !(m.error || m.result?.isError);
  const code = ok ? null : ((text.match(/^([a-z_]+):/) || [])[1] || (m.error ? 'rpc_error' : 'error'));
  return { ok, code, obj, text };
}

// ─── Reporting ───────────────────────────────────────────────────────────────

const results = [];
function rec(label, pass, extra = {}) {
  const row = { label, pass: !!pass, ...extra };
  results.push(row);
  console.log(JSON.stringify(row));
  return !!pass;
}
/** Error text with every tenant value removed: ids, URLs, hosts, emails, the run tag. */
const clean = s => String(s || '')
  .replace(/https?:\/\/\S+/g, '<url>')
  .replace(/[\w.+-]+@[\w-]+(\.[\w-]+)+/g, '<email>')
  .replace(/\b[\w-]+(\.[\w-]+)*\.sentinelone\.(net|com)\b/gi, '<host>')
  .replace(/ZZ_SCOPE_LC_\w+/gi, '<tag>')
  .replace(/zz-scope-lc-[\w-]+/gi, '<tag>')
  .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<uuid>')
  .replace(/\b[0-9a-f]{40,}\b/gi, '<hash>')
  .replace(/\d{6,}/g, '<id>')
  .slice(0, 300);
const fail = r => ({ code: r.code, msg: clean(r.text) });
function findKey(o, keys, depth = 0) {
  if (!o || typeof o !== 'object' || depth > 5) return null;
  for (const k of keys) if (o[k] != null && typeof o[k] !== 'object') return String(o[k]);
  for (const v of Object.values(o)) { const r = findKey(v, keys, depth + 1); if (r) return r; }
  return null;
}
const guardMode = r => r.obj?.scopeApplied?.guard?.mode || r.obj?.scopeApplied?.mode || null;

/** Cleanups run in reverse order in the finally block; a step that deletes its object drops its entry. */
const cleanups = [];
function addCleanup(label, fn) { const c = { label, fn }; cleanups.push(c); return () => { const i = cleanups.indexOf(c); if (i >= 0) cleanups.splice(i, 1); }; }

/** Minimal ZIP reader: entry names and inflated contents, from the central directory. */
function readZip(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('not a ZIP (no end of central directory)');
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  const entries = [];
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error('bad central directory');
    const method = buf.readUInt16LE(p + 10), csize = buf.readUInt32LE(p + 20);
    const nlen = buf.readUInt16LE(p + 28), xlen = buf.readUInt16LE(p + 30), clen = buf.readUInt16LE(p + 32);
    const off = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nlen);
    const dataAt = off + 30 + buf.readUInt16LE(off + 26) + buf.readUInt16LE(off + 28);
    const raw = buf.subarray(dataAt, dataAt + csize);
    entries.push({ name, data: method === 8 ? inflateRawSync(raw) : raw });
    p += 46 + nlen + xlen + clen;
  }
  return entries;
}

// ─── Lifecycles ──────────────────────────────────────────────────────────────

const GRAPH = { title: 'Events', graphStyle: 'number', query: 'dataSource.name=* | group n=count() | limit 1', layout: { x: 0, y: 0, w: 6, h: 6 } };
const dashConfig = () => ({ configType: 'TABBED', duration: '1h', description: 'lifecycle-live test, deleted at end of run', tabs: [{ tabName: 'Tab1', graphs: [GRAPH] }] });
const dashGone = r => !r.ok || r.obj == null || r.obj?.status === 'notFound' || /not found|deleted/i.test(r.text);

async function dashboards() {
  for (const [lvl, scope] of [['account', ACCT], ['site', SITE_SCOPE]]) {
    const cr = await call('sdl_create_dashboard', { name: `${TAG}_dash_${lvl}`, config: dashConfig(), isPublic: true, scope });
    const did = cr.ok ? findKey(cr.obj, ['udoId', 'id', 'dashboardId']) : null;
    rec(`dashboards.${lvl}.create`, cr.ok && !!did, cr.ok ? {} : fail(cr));
    if (!did) continue;
    const drop = addCleanup(`dashboards.${lvl}`, () => call('sdl_delete_dashboard', { id: did, scope }));
    const g = await call('sdl_get_dashboard', { id: did, scope });
    rec(`dashboards.${lvl}.get`, g.ok && JSON.stringify(g.obj || {}).includes(`${TAG}_dash_${lvl}`), g.ok ? {} : fail(g));
    const lay = await call('sdl_save_dashboard_layout', { id: did, tabName: 'Tab1', graphs: JSON.stringify({ graphs: [{ ...GRAPH, layout: { x: 0, y: 0, w: 8, h: 7 } }] }), scope });
    rec(`dashboards.${lvl}.save_layout`, lay.ok, lay.ok ? {} : fail(lay));
    const del = await call('sdl_delete_dashboard', { id: did, scope });
    rec(`dashboards.${lvl}.delete`, del.ok, del.ok ? {} : fail(del));
    if (del.ok) drop();
    const g2 = await call('sdl_get_dashboard', { id: did, scope });
    rec(`dashboards.${lvl}.gone`, dashGone(g2), { code: g2.code, status: g2.obj?.status ?? null });
  }
}

async function share() {
  const u = await call('s1_api_get', { path: `/web/api/v2.1/users/${USER}` });
  const email = u.ok ? (u.obj?.data?.email || '') : '';
  if (!rec('share.lab_user_resolved', u.ok && !!email, u.ok ? {} : fail(u))) return;
  const sharedTo = r => (r.obj?.access?.users || r.obj?.dashboard?.access?.users || []).some(x => String(typeof x === 'object' ? (x.email ?? JSON.stringify(x)) : x).toLowerCase() === email.toLowerCase());
  const cr = await call('sdl_create_dashboard', { name: `${TAG}_share`, config: dashConfig(), isPublic: false, scope: SITE_SCOPE });
  const did = cr.ok ? findKey(cr.obj, ['udoId', 'id', 'dashboardId']) : null;
  if (!rec('share.create_private', cr.ok && !!did, cr.ok ? {} : fail(cr))) return;
  const drop = addCleanup('share.dashboard', () => call('sdl_delete_dashboard', { id: did, scope: SITE_SCOPE }));
  const g0 = await call('sdl_get_dashboard', { id: did, scope: SITE_SCOPE });
  rec('share.before_not_shared', g0.ok && g0.obj?.access?.public === false && !sharedTo(g0), g0.ok ? { public: g0.obj?.access?.public ?? null, users: (g0.obj?.access?.users || []).length } : fail(g0));
  const add = await call('sdl_share_dashboard', { id: did, scopes: [], users: [{ email, operation: 'ADD' }], scope: SITE_SCOPE });
  rec('share.add_user', add.ok, add.ok ? {} : fail(add));
  const g1 = await call('sdl_get_dashboard', { id: did, scope: SITE_SCOPE });
  rec('share.read_back_shared', g1.ok && sharedTo(g1), g1.ok ? { users: (g1.obj?.access?.users || []).length } : fail(g1));
  const rem = await call('sdl_share_dashboard', { id: did, scopes: [], users: [{ email, operation: 'REMOVE' }], scope: SITE_SCOPE });
  rec('share.remove_user', rem.ok, rem.ok ? {} : fail(rem));
  const g2 = await call('sdl_get_dashboard', { id: did, scope: SITE_SCOPE });
  rec('share.read_back_unshared', g2.ok && !sharedTo(g2), g2.ok ? { users: (g2.obj?.access?.users || []).length } : fail(g2));
  const del = await call('sdl_delete_dashboard', { id: did, scope: SITE_SCOPE });
  rec('share.delete', del.ok, del.ok ? {} : fail(del));
  if (del.ok) drop();
  const g3 = await call('sdl_get_dashboard', { id: did, scope: SITE_SCOPE });
  rec('share.gone', dashGone(g3), { code: g3.code });
}

async function files() {
  for (const [lvl, scope] of [['account', ACCT], ['site', SITE_SCOPE]]) {
    const path = `/lookups/${TAG.toLowerCase()}_${lvl}.csv`;
    const put = await call('sdl_put_file', { path, content: 'k,v\na,1\n', scope });
    rec(`files.${lvl}.put`, put.ok, put.ok ? {} : fail(put));
    if (!put.ok) continue;
    const drop = addCleanup(`files.${lvl}`, () => call('sdl_delete_file', { path, scope }));
    const get = await call('sdl_get_file', { path, scope });
    const content = String(get.obj?.content ?? get.obj?.data?.content ?? '');
    rec(`files.${lvl}.get`, get.ok && /a,1/.test(content), get.ok ? {} : fail(get));
    const ver = get.obj?.version ?? get.obj?.data?.version;
    const del = await call('sdl_delete_file', ver != null ? { path, expectedVersion: Number(ver), scope } : { path, scope });
    rec(`files.${lvl}.delete`, del.ok, del.ok ? {} : fail(del));
    if (del.ok) drop();
    const get2 = await call('sdl_get_file', { path, scope });
    rec(`files.${lvl}.gone`, !get2.ok || get2.obj?.status === 'notFound', { code: get2.code, status: get2.obj?.status ?? null });
  }
}

async function savelookup() {
  const name = `${TAG.toLowerCase()}_pq`;
  const w = await call('powerquery_run', { query: `| limit 1 | let k = 'a', v = '1' | columns k, v | savelookup '${name}'`, hours: 1, scope: ACCT });
  rec('savelookup.write', w.ok, w.ok ? { scopeMode: guardMode(w) } : fail(w));
  if (!w.ok) return;
  const dt = `/datatables/${name}`;
  const drop = addCleanup('savelookup.datatable', () => call('sdl_delete_file', { path: dt, scope: ACCT }));
  rec('savelookup.reports_rows', Number(w.obj?.rows?.[0]?.rows) === 1, { rows: w.obj?.rows?.[0]?.rows ?? null });
  const r = await call('sdl_get_file', { path: dt, scope: ACCT });
  rec('savelookup.read_back_at_account', r.ok && r.obj?.version != null && /a/.test(String(r.obj?.content || '')), r.ok ? { status: r.obj?.status ?? 'found' } : fail(r));
  const d = await call('sdl_delete_file', { path: dt, scope: ACCT, ...(r.obj?.version != null ? { expectedVersion: Number(r.obj.version) } : {}) });
  rec('savelookup.delete', d.ok, d.ok ? {} : fail(d));
  if (d.ok) drop();
  const r2 = await call('sdl_get_file', { path: dt, scope: ACCT });
  rec('savelookup.gone', !r2.ok || r2.obj?.status === 'notFound', { code: r2.code, status: r2.obj?.status ?? null });
}

async function hec() {
  const ev = JSON.stringify({ message: 'lifecycle-live test event', lc_tag: TAG, 'dataSource.name': 'ZZ Scope LC' });
  const h = await call('hec_ingest', { logContent: ev, fields: { lc_tag: TAG }, scope: SITE_SCOPE });
  rec('hec.ingest', h.ok, h.ok ? {} : fail(h));
  if (!h.ok) return;
  let found = 0, last = null;
  for (let i = 0; i < 20 && !found; i++) {
    await sleep(15000);
    last = await call('powerquery_run', { query: `lc_tag='${TAG}' | group n=count() | limit 1`, hours: 1, scope: ACCT });
    found = Number(last.obj?.values?.[0]?.[0] ?? last.obj?.data?.values?.[0]?.[0] ?? last.obj?.rows?.[0]?.n ?? 0) || 0;
  }
  rec('hec.scoped_query_finds_event', found >= 1, found ? { rows: found } : { rows: 0, ...(last && !last.ok ? fail(last) : {}) });
}

/** Poll uam_list_alerts at the lab site until an alert with this exact name appears. */
async function findAlert(name, tries = 30) {
  let last = null;
  for (let i = 0; i < tries; i++) {
    await sleep(10000);
    last = await call('uam_list_alerts', { scopeIds: [SITE], scopeType: 'SITE', searchText: name, first: 10 });
    const list = last.obj?.alerts || last.obj?.edges || last.obj?.data || [];
    const hit = (Array.isArray(list) ? list : []).find(a => JSON.stringify(a).includes(name));
    if (hit) return { id: findKey(hit, ['id', 'alertId']), polls: i + 1 };
  }
  return { id: null, polls: tries, last };
}
const alertStatus = r => r.obj?.status ?? r.obj?.alert?.status ?? null;

async function uam() {
  const title = `${TAG}_ingest`;
  const ing = await call('uam_ingest_alert', { scope: SITE_SCOPE, title, description: 'lifecycle-live test alert', hostname: 'zz-lc-host' });
  rec('uam.ingest', ing.ok, ing.ok ? {} : fail(ing));
  if (!ing.ok) return;
  const f = await findAlert(title);
  rec('uam.list_site_scope_finds_alert', !!f.id, f.id ? { polls: f.polls } : { polls: f.polls, ...(f.last && !f.last.ok ? fail(f.last) : {}) });
  if (!f.id) return;
  const alertId = f.id;
  const acct = { scopeIds: [ACCT], scopeType: 'ACCOUNT' };
  const av = await call('uam_available_actions', { alertId, ...acct });
  rec('uam.available_actions', av.ok, av.ok ? {} : fail(av));
  const note = await call('uam_add_note', { alertId, note: 'lifecycle-live test note' });
  rec('uam.add_note', note.ok, note.ok ? {} : fail(note));
  const as = await call('uam_assign_alert', { alertId, userId: USER, ...acct });
  rec('uam.assign', as.ok, as.ok ? {} : fail(as));
  let un = await call('uam_assign_alert', { alertId, unassign: true, ...acct });
  if (!un.ok && /\b5\d\d\b/.test(un.text)) { await sleep(5000); un = await call('uam_assign_alert', { alertId, unassign: true, ...acct }); }
  rec('uam.unassign', un.ok, un.ok ? {} : fail(un));
  const vd = await call('uam_set_verdict', { alertId, verdict: 'FALSE_POSITIVE_BENIGN', ...acct });
  rec('uam.set_verdict', vd.ok, vd.ok ? {} : fail(vd));
  for (const st of ['IN_PROGRESS', 'RESOLVED']) {
    const s = await call('uam_set_status', { alertId, status: st, ...acct });
    rec(`uam.set_status.${st}`, s.ok, s.ok ? {} : fail(s));
  }
  const ga = await call('uam_get_alert', { alertId });
  const notes = ga.obj?.notes || ga.obj?.alert?.notes || [];
  rec('uam.get_after_writes', ga.ok && alertStatus(ga) === 'RESOLVED' && notes.length >= 1, ga.ok ? { status: alertStatus(ga), notes: notes.length } : fail(ga));
}

/** One OCSF SecurityAlert (class 99602001) with its indicator inline, the shape uam_post_alert documents. */
function syntheticAlert(title) {
  const now = Date.now(), dev = { uid: randomUUID(), name: 'zz-lc-host', hostname: 'zz-lc-host', type_id: 1 };
  const sha = '0'.repeat(64);
  return {
    finding_info: {
      uid: randomUUID(), title, desc: 'lifecycle-live test alert (uam_post_alert)',
      related_events: [{
        message: 'File zz-lc.exe action_1', time: now, uid: randomUUID(), severity_id: 2,
        class_uid: 1001, type_uid: 100101, category_uid: 1, activity_id: 1,
        observables: [
          { type_id: 7, type: 'File Name', typeName: 'File Name', name: 'file.name', value: 'zz-lc.exe' },
          { type_id: 1, type: 'Hostname', typeName: 'Hostname', name: 'device.hostname', value: dev.hostname },
        ],
        file: { name: 'zz-lc.exe', type_id: 1, hashes: [{ algorithm_id: 3, algorithm: 'SHA-256', value: sha }] },
        device: dev,
        actor: { user: { name: 'zz-lc-user', type: 'System', uid: randomUUID(), type_id: 3 } },
      }],
    },
    resources: [{ uid: dev.uid, name: dev.hostname, type_id: 1, type: 'host' }],
    category_uid: 2, category_name: 'Findings',
    class_uid: 99602001, class_name: 'S1 Security Alert',
    type_uid: 9960200101, type_name: 'S1 Security Alert: Create', activity_id: 1,
    metadata: { version: '1.6.0-dev', extension: { name: 's1', uid: '998', version: '0.1.0' }, product: { name: 'zz-lifecycle', vendor_name: 'zz-lifecycle' }, logged_time: now, modified_time: now },
    time: now, attack_surface_ids: [1], severity_id: 2, state_id: 1, s1_classification_id: 1,
  };
}

async function uampost() {
  const title = `${TAG}_post`;
  const p = await call('uam_post_alert', { scope: SITE_SCOPE, alert: syntheticAlert(title) });
  rec('uampost.post', p.ok, p.ok ? { httpStatus: p.obj?.status ?? null } : fail(p));
  if (!p.ok) return;
  const f = await findAlert(title);
  rec('uampost.list_site_scope_finds_alert', !!f.id, f.id ? { polls: f.polls } : { polls: f.polls, ...(f.last && !f.last.ok ? fail(f.last) : {}) });
  if (!f.id) return;
  const s = await call('uam_set_status', { alertId: f.id, status: 'RESOLVED' });
  rec('uampost.set_status.RESOLVED', s.ok, s.ok ? { outcome: s.obj?.outcome ?? null, verified: s.obj?.verified ?? null } : fail(s));
  const g = await call('uam_get_alert', { alertId: f.id });
  rec('uampost.read_back_resolved', g.ok && alertStatus(g) === 'RESOLVED', g.ok ? { status: alertStatus(g) } : fail(g));
}

async function dac() {
  const ext = TAG.toLowerCase().replace(/_/g, '-');
  const ruleName = `${TAG}_dac`;
  const vcs = { vcsRepoId: `${ext}-repo`, vcsRepoName: `zz-lifecycle/${ext}`, vcsCommitId: randomUUID().replace(/-/g, '') };
  const manifest = `targets:\n  lab-site:\n    scopeId: "${SITE}"\n    scopeLevel: site\ndeploy:\n  lab-site:\n    - "rules/*.yaml"\n`;
  const rule = [
    `id: "${ext}"`,
    `name: "${ruleName}"`,
    'description: "lifecycle-live test rule, deleted at end of run"',
    'severity: Low',
    'status: Draft',
    'expirationMode: Permanent',
    'queryType: events',
    'queryLang: "2.0"',
    `s1ql: 'event.type = "Process Creation" AND src.process.name = "${ext}.exe"'`,
    'treatAsThreat: UNDEFINED',
    'networkQuarantine: false',
    'coolOffSettings:',
    '  renotifyMinutes: 60',
    'hideLogic: false',
    'deletePolicy: Delete',
    '',
  ].join('\n');
  const listRules = () => call('s1_api_get', { path: '/web/api/v2.1/cloud-detection/rules', params: { isLegacy: false, name__contains: TAG, limit: 100 } });
  const tagged = r => (r.obj?.data || []).filter(x => String(x.name || '').startsWith(TAG));
  const totals = s => s ? ['totalChanges', 'totalCreates', 'totalUpdates', 'totalDeletes', 'totalImports', 'totalRetains'].map(k => Number(s[k] || 0)) : null;

  const ex = await call('dac_export', { filters: { siteIds: [SITE], limit: 5 }, maxPages: 1, listLimit: 5 });
  rec('dac.export_site', ex.ok && Number.isInteger(ex.obj?.pages) && ex.obj.pages >= 1, ex.ok ? { pages: ex.obj?.pages ?? null, rules: ex.obj?.rules ?? null } : fail(ex));

  const pre = await listRules();
  rec('dac.name_free_before', pre.ok && tagged(pre).length === 0, pre.ok ? { tagged: tagged(pre).length } : fail(pre));

  const filesAdd = { 'deployments.yaml': manifest, [`rules/${ext}.yaml`]: rule };
  const d1 = await call('dac_diff', { files: filesAdd, ...vcs });
  const t1 = totals(d1.obj?.summary);
  const oneCreate = d1.ok && JSON.stringify(t1) === JSON.stringify([1, 1, 0, 0, 0, 0]) && d1.obj?.creates?.length === 1 && d1.obj.creates[0]?.externalId === ext;
  rec('dac.diff_exactly_one_create', oneCreate, d1.ok ? { totals: t1 } : fail(d1));
  if (!oneCreate) return;

  const a1 = await call('dac_apply', { files: filesAdd, ...vcs, expectedSummary: d1.obj.summary, expectedZipSha256: d1.obj.bundle.zipSha256 });
  rec('dac.apply_create', a1.ok, a1.ok ? { totals: totals(a1.obj?.summary ?? a1.obj?.diffSummary) } : fail(a1));
  let ruleId = null;
  for (let i = 0; i < 6 && !ruleId; i++) {
    const l = await listRules();
    const hit = tagged(l).find(x => x.name === ruleName);
    if (hit) ruleId = String(hit.id);
    else await sleep(5000);
  }
  rec('dac.rule_listed', !!ruleId);
  if (!ruleId && !a1.ok) return;
  // Fallback cleanup for a rule the second apply did not remove.
  const dropRule = addCleanup('dac.rule', async () => {
    const l = await listRules();
    const ids = tagged(l).map(x => String(x.id));
    if (!ids.length) return { ok: true };
    return call('s1_api_delete', { path: '/web/api/v2.1/cloud-detection/rules', body: { filter: { ids } } });
  });
  if (ruleId) {
    const one = await call('s1_api_get', { path: '/web/api/v2.1/cloud-detection/rules', params: { isLegacy: false, ids: ruleId } });
    const r = (one.obj?.data || [])[0] || {};
    rec('dac.read_back', one.ok && String(r.id) === ruleId && r.status === 'Draft' && r.source === 'DAC', one.ok ? { status: r.status ?? null, source: r.source ?? null, editable: r.editable ?? null } : fail(one));
    // export-vcs leaves out a rule that Detection as Code manages (source DAC): measured live, by id
    // and site-wide, while a rule created through the REST rule API at the same site is exported.
    const exId = await call('dac_export', { filters: { ids: [ruleId], siteIds: [SITE] }, maxPages: 1, listLimit: 5 });
    rec('dac.export_leaves_out_managed_rule', exId.ok && exId.obj?.rules === 0, exId.ok ? { rules: exId.obj?.rules ?? null } : fail(exId));
  }

  const filesDel = { 'deployments.yaml': manifest };
  const d2 = await call('dac_diff', { files: filesDel, ...vcs });
  const t2 = totals(d2.obj?.summary);
  const oneDelete = d2.ok && JSON.stringify(t2) === JSON.stringify([1, 0, 0, 1, 0, 0]);
  rec('dac.diff_exactly_one_delete', oneDelete, d2.ok ? { totals: t2 } : fail(d2));
  if (oneDelete) {
    const a2 = await call('dac_apply', { files: filesDel, ...vcs, expectedSummary: d2.obj.summary, expectedZipSha256: d2.obj.bundle.zipSha256 });
    rec('dac.apply_delete', a2.ok, a2.ok ? { totals: totals(a2.obj?.summary ?? a2.obj?.diffSummary) } : fail(a2));
  }
  let left = null, gone = false;
  for (let i = 0; i < 24 && !gone; i++) {
    left = ruleId
      ? await call('s1_api_get', { path: '/web/api/v2.1/cloud-detection/rules', params: { isLegacy: false, ids: ruleId } })
      : await listRules();
    gone = left.ok && (ruleId ? (left.obj?.data || []).length === 0 : tagged(left).length === 0);
    if (!gone) await sleep(5000);
  }
  rec('dac.gone', gone, left?.ok ? { remaining: (left.obj?.data || []).length } : fail(left));
  if (!gone && left?.ok) {
    // Diagnostics only: what the console still holds, and whether it still sees a pending delete.
    const r = (left.obj?.data || [])[0] || {};
    const d3 = await call('dac_diff', { files: filesDel, ...vcs });
    rec('dac.diag_after_delete', true, { status: r.status ?? null, source: r.source ?? null, editable: r.editable ?? null, pendingTotals: d3.ok ? totals(d3.obj?.summary) : null });
  }
  if (gone) dropRule();
}

async function ha() {
  const name = `${TAG}_ha`;
  const wf = {
    name,
    description: 'lifecycle-live test workflow, deleted at end of run',
    actions: [{
      action: {
        client_data: { collapsed: false, dimensions: { height: 76.0, width: 256.0 }, position: { x: 286.0, y: -29.0 } },
        connection_id: null, connection_name: null,
        data: { action_type: 'manual_trigger', dynamic_properties: {}, name: 'Manual Trigger', static_payload: '{}', trigger_type: 'dynamic' },
        description: null, integration_id: null, tag: 'core_action', type: 'manual_trigger', use_connection_name: false,
      },
      connected_to: [], export_id: 0, parent_action: null,
    }],
  };
  const imp = await call('ha_import_workflow', { siteIds: SITE, workflowJson: JSON.stringify(wf) });
  const wid = imp.ok ? (imp.obj?.id ? String(imp.obj.id) : null) : null;
  if (!rec('ha.import', imp.ok && !!wid, imp.ok ? {} : fail(imp))) return;
  const drop = addCleanup('ha.workflow', () => call('ha_delete_workflow', { workflowIds: [wid], siteIds: SITE }));
  const mine = r => (r.obj?.workflows || r.obj?.data || []).filter(w => String(w.id) === wid && w.name === name);

  const l1 = await call('ha_list_workflows', { siteIds: SITE, nameContains: TAG, limit: 50 });
  const hit = mine(l1)[0];
  rec('ha.list_finds_workflow', l1.ok && !!hit, l1.ok ? { matches: mine(l1).length } : fail(l1));
  const rev = hit?.revisionId ?? hit?.version_id;
  rec('ha.list_gives_revision', !!rev);
  if (!rev) return;
  const g = await call('ha_get_workflow', { workflowId: wid, revisionId: String(rev) });
  rec('ha.get', g.ok && (g.obj?.workflow?.name ?? g.obj?.name) === name, g.ok ? {} : fail(g));

  const zipPath = join(OUT_DIR, `${TAG.toLowerCase()}_ha_export.zip`);
  const ex = await call('ha_export_workflow', { siteIds: SITE, outputFile: zipPath, overwrite: true });
  let inZip = false, entries = 0;
  if (ex.ok && existsSync(zipPath)) {
    try {
      const z = readZip(readFileSync(zipPath));
      entries = z.length;
      inZip = z.some(e => e.name.includes(name) || e.data.toString('utf8').includes(name));
    } catch (e) { rec('ha.export_zip_readable', false, { msg: clean(e.message) }); }
    try { unlinkSync(zipPath); } catch { /* best effort: the file is the run's own export */ }
  }
  rec('ha.export_contains_workflow', ex.ok && inZip, ex.ok ? { entries, fileWritten: entries > 0 } : fail(ex));

  const del = await call('ha_delete_workflow', { workflowIds: [wid], siteIds: SITE });
  rec('ha.delete', del.ok, del.ok ? {} : fail(del));
  if (del.ok) drop();
  const l2 = await call('ha_list_workflows', { siteIds: SITE, nameContains: TAG, limit: 50 });
  rec('ha.gone_from_list', l2.ok && mine(l2).length === 0, l2.ok ? { matches: mine(l2).length } : fail(l2));
  // The delete is soft (the console offers a restore): read by revision, the workflow is archived.
  const g2 = await call('ha_get_workflow', { workflowId: wid, revisionId: String(rev) });
  const w2 = g2.obj?.workflow ?? g2.obj ?? {};
  rec('ha.archived_after_delete', g2.ok && w2.state === 'archived' && w2.lifecycle_state === 'archived',
    g2.ok ? { state: w2.state ?? null, lifecycleState: w2.lifecycle_state ?? null } : fail(g2));
}

// ─── Leftover sweep: tagged objects still present after the run ──────────────

async function sweep() {
  const counts = {};
  for (const [lvl, scope] of [['account', ACCT], ['site', SITE_SCOPE]]) {
    let n = 0, offset = 0, ok = true;
    for (;;) {
      const r = await call('sdl_list_dashboards', { limit: 100, offset, namesOnly: true, scope });
      if (!r.ok) { ok = false; break; }
      const page = r.obj?.dashboards || [];
      n += page.filter(d => String(d.name ?? d).includes(TAG)).length;
      if (page.length < 100) break;
      offset += 100;
    }
    counts[`dashboards_${lvl}`] = ok ? n : 'error';
    let nf = 0, fo = 0, fok = true;
    for (;;) {
      const f = await call('sdl_list_files', { limit: 500, offset: fo, scope });
      if (!f.ok) { fok = false; break; }
      const page = f.obj?.files || [];
      nf += page.filter(x => String(x.name ?? x).toLowerCase().includes(TAG.toLowerCase())).length;
      if (page.length < 500) break;
      fo += 500;
    }
    counts[`files_${lvl}`] = fok ? nf : 'error';
  }
  const rl = await call('s1_api_get', { path: '/web/api/v2.1/cloud-detection/rules', params: { isLegacy: false, name__contains: TAG, limit: 100 } });
  counts.rules = rl.ok ? (rl.obj?.data || []).length : 'error';
  const hl = await call('ha_list_workflows', { siteIds: SITE, nameContains: TAG, limit: 50 });
  counts.workflows = hl.ok ? (hl.obj?.workflows || hl.obj?.data || []).length : 'error';
  rec('leftovers.none', Object.values(counts).every(v => v === 0), counts);
}

// ─── Main ────────────────────────────────────────────────────────────────────

const init = await rpc('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'lifecycle-live', version: '1' } }, 120000);
if (!rec('server.initialize', !!init.result, init.result ? {} : { msg: clean(JSON.stringify(init.error)) })) {
  child.kill();
  process.exit(1);
}
const tl = await rpc('tools/list', {});
const toolNames = new Set((tl.result?.tools || []).map(t => t.name));
const needed = {
  dashboards: ['sdl_create_dashboard', 'sdl_get_dashboard', 'sdl_save_dashboard_layout', 'sdl_delete_dashboard'],
  share: ['sdl_share_dashboard', 's1_api_get'],
  files: ['sdl_put_file', 'sdl_get_file', 'sdl_delete_file'],
  savelookup: ['powerquery_run', 'sdl_get_file', 'sdl_delete_file'],
  hec: ['hec_ingest', 'powerquery_run'],
  uam: ['uam_ingest_alert', 'uam_list_alerts', 'uam_available_actions', 'uam_add_note', 'uam_assign_alert', 'uam_set_verdict', 'uam_set_status', 'uam_get_alert'],
  uampost: ['uam_post_alert', 'uam_list_alerts', 'uam_set_status', 'uam_get_alert'],
  dac: ['dac_export', 'dac_diff', 'dac_apply', 's1_api_get', 's1_api_delete'],
  ha: ['ha_import_workflow', 'ha_list_workflows', 'ha_get_workflow', 'ha_export_workflow', 'ha_delete_workflow'],
};
const absent = [...new Set(Object.entries(needed).filter(([k]) => runs(k)).flatMap(([, v]) => v))].filter(n => !toolNames.has(n));
rec('server.tools_present', absent.length === 0, absent.length ? { absent } : { tools: toolNames.size });

const steps = { dashboards, share, files, savelookup, hec, uam, uampost, dac, ha };
try {
  for (const name of LIFECYCLES) {
    if (!runs(name)) continue;
    try { await steps[name](); } catch (e) { rec(`${name}.exception`, false, { msg: clean(e?.message || e) }); }
  }
} finally {
  for (const c of cleanups.reverse()) {
    try {
      const r = await c.fn();
      rec(`cleanup.${c.label}`, r?.ok !== false, r?.ok === false ? fail(r) : {});
    } catch (e) { rec(`cleanup.${c.label}`, false, { msg: clean(e?.message || e) }); }
  }
  await sweep().catch(e => rec('leftovers.none', false, { msg: clean(e?.message || e) }));
  const failed = results.filter(r => !r.pass).length;
  console.log(JSON.stringify({ summary: { tag: '<tag>', steps: results.length, passed: results.length - failed, failed } }));
  child.kill();
  process.exit(failed || serverGone ? 1 : 0);
}
