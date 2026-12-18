/**
 * Live end-to-end check. NOT part of `npm test`, and never run in CI.
 *
 * Spawns the server over real stdio JSON-RPC, so every assertion exercises
 * protocol -> handler -> live API rather than a mock. Unit and contract tests
 * cannot catch a payload the API rejects, a scope the endpoint ignores, or a
 * response whose size depends on tenant cardinality; this can.
 *
 * Run against a NON-PRODUCTION tenant. Writes are confined to the site given in
 * E2E_SITE_ID and every object created is deleted again before exit.
 *
 *   s1-secops-mcp setup                         # once: console URL + token in the OS keychain
 *                                               # (or export S1_CONSOLE_URL / S1_CONSOLE_API_TOKEN)
 *   export E2E_SITE_ID=<scratch site id>        # required, receives the writes
 *   export E2E_ACCOUNT_ID=<account id>          # optional: read-only checks, and the account that
 *                                               # receives the datatable write cycle (skipped when unset)
 *
 * Every call that takes a scope gets one: the PowerQuery and SDL tools `scope: E2E_ACCOUNT_ID`,
 * Hyperautomation `siteIds: E2E_SITE_ID`, and dac_export `filters.accountIds` (or `filters.siteIds`
 * when E2E_ACCOUNT_ID is unset). Without E2E_ACCOUNT_ID the PowerQuery and SDL calls run unscoped,
 * which a token that reaches more than one account refuses (scope_required), and those checks fail.
 * A tool result with isError set counts as a failed call, so a refusal never passes a check.
 *   node tests/e2e-live.mjs
 *
 * Set E2E_SERVER to an installed package's index.js to verify what was actually
 * published rather than the working tree. This is the isolation check in step 5 of
 * docs/release-process.md, and it is the only way to catch a packaging fault such as
 * a file missing from the "files" allowlist, which no working-tree run can see.
 *
 *   npm i --prefix /tmp/verify <package-name>@<version>
 *   E2E_SERVER=/tmp/verify/node_modules/<package-name>/index.js \
 *     node tests/e2e-live.mjs
 *
 * Exit code is 0 only when every check passes.
 */
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const SERVER = process.env.E2E_SERVER
  ? resolve(process.env.E2E_SERVER)
  : resolve(dirname(fileURLToPath(import.meta.url)), '..', 'index.js');

// E2E_SERVER_CMD runs an arbitrary command as the server instead of `node <path>`,
// so the container can be tested as shipped rather than the source it was built from.
// The image is what users actually run, and a build can differ from its inputs.
//   E2E_SERVER_CMD='S1_MCP_IMAGE=sentinelone/secops-mcps:<tag> \
//     docker/s1-secops-mcp-launch.sh s1-secops-mcp'
// (the launcher reads the keychain and passes secrets over stdin, as shipped)
const SERVER_CMD = process.env.E2E_SERVER_CMD;
const SITE = process.env.E2E_SITE_ID;
const ACCOUNT = process.env.E2E_ACCOUNT_ID;

// Console credentials come from the environment or the OS keychain (the server
// resolves them itself, exactly as in production), so only the site is required.
for (const v of ['E2E_SITE_ID']) {
  if (!process.env[v]) {
    console.error(`missing ${v}. See the header of this file.`);
    process.exit(2);
  }
}

const child = SERVER_CMD
  ? spawn('/bin/sh', ['-c', SERVER_CMD], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, MCP_TRANSPORT: 'stdio' },
    })
  : spawn(process.execPath, [SERVER], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, MCP_TRANSPORT: 'stdio' },
    });
console.log(SERVER_CMD ? `server: ${SERVER_CMD}` : `server: node ${SERVER}`);
let stderr = '';
child.stderr.on('data', c => { stderr += c.toString(); });

const pending = new Map();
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

let nextId = 1;
const rpc = (method, params) => new Promise((res, rej) => {
  const id = nextId++;
  pending.set(id, res);
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  setTimeout(() => { if (pending.has(id)) { pending.delete(id); rej(new Error(`${method} timed out`)); } }, 120000);
});

// A JSON-RPC error and a tool result with isError set (a scope_required or read-only refusal,
// an API error) both come back as `error`. `parsed` is set only on a successful call.
const call = async (name, args) => {
  const r = await rpc('tools/call', { name, arguments: args });
  if (r.error) return { error: r.error, text: JSON.stringify(r.error) };
  const text = r.result?.content?.[0]?.text ?? '';
  if (r.result?.isError) return { error: { isError: true, text: text.slice(0, 300) }, text };
  try { return { parsed: JSON.parse(text), text }; } catch { return { text }; }
};
const good = (...rs) => rs.every(r => r && !r.error);
const why = r => (r?.error ? JSON.stringify(r.error).slice(0, 160) : '');

let pass = 0, fail = 0;
const ok = (cond, label, detail = '') => {
  if (cond) { pass++; console.log(`  PASS  ${label}${detail ? '  ' + detail : ''}`); }
  else { fail++; console.log(`  FAIL  ${label}${detail ? '  ' + detail : ''}`); }
};
const section = s => console.log(`\n${s}`);

/** Smallest workflow the import endpoint accepts: a manual trigger, no inputs. */
const wf = name => ({
  name,
  description: 'e2e live check, deleted at end of run',
  actions: [{
    action: {
      client_data: { collapsed: false, dimensions: { height: 76.0, width: 256.0 }, position: { x: 286.0, y: -29.0 } },
      connection_id: null, connection_name: null,
      data: { action_type: 'manual_trigger', dynamic_properties: {}, name: 'Manual Trigger', static_payload: '{}', trigger_type: 'dynamic' },
      description: null, integration_id: null, tag: 'core_action', type: 'manual_trigger', use_connection_name: false,
    },
    connected_to: [], export_id: 0, parent_action: null,
  }],
});

const created = [];
const createdTables = [];
// Scope for the PowerQuery and SDL tools (S1-Scope) and for dac_export.
const SCOPE = ACCOUNT ? { scope: ACCOUNT } : {};
const DAC = ACCOUNT ? { accountIds: [ACCOUNT] } : { siteIds: [SITE] };
const PKG = JSON.parse((await import('node:fs')).readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

try {
  section('1. protocol');
  const init = await rpc('initialize', {
    protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'e2e', version: PKG.version },
  });
  ok(init.result?.serverInfo?.version === PKG.version, 'server version matches package.json', init.result?.serverInfo?.version);
  const tools = await rpc('tools/list', {});
  ok(tools.result?.tools?.length > 0, 'tools/list returns tools', String(tools.result?.tools?.length));

  // Control for the client-side defaults defect: over raw JSON-RPC the server
  // applies its own defaults, which is how we know the rejection seen in some
  // hosts happens in the host and not here.
  section('2. omitted default-bearing parameters');
  const pq = await call('powerquery_run', { query: '| group ct=count() by dataSource.name | sort -ct | limit 3', ...SCOPE });
  ok(good(pq), 'powerquery_run succeeds with hours and maxRows omitted',
    pq.error ? why(pq) : 'server applied its defaults');

  section('3. ha_import_workflow envelope handling');
  const stamp = Date.now();
  const bare = await call('ha_import_workflow', { siteIds: SITE, workflowJson: JSON.stringify(wf(`e2e-bare-${stamp}`)) });
  ok(!!bare.parsed?.id, 'bare workflow imports', bare.parsed?.id || JSON.stringify(bare).slice(0, 160));
  ok(good(bare) && bare.parsed?.importNote === undefined, 'bare payload is not reported as unwrapped');
  if (bare.parsed?.id) created.push(bare.parsed.id);

  // The raw-API body shape. The tool adds the envelope itself, so this arrives
  // double-wrapped and must be unwrapped rather than 422'd.
  const wrapped = await call('ha_import_workflow', { siteIds: SITE, workflowJson: JSON.stringify({ data: wf(`e2e-wrapped-${stamp}`) }) });
  ok(!!wrapped.parsed?.id, 'data-wrapped workflow imports', wrapped.parsed?.id || JSON.stringify(wrapped).slice(0, 160));
  ok(/unwrapped/i.test(wrapped.parsed?.importNote || ''), 'the unwrap is reported, not silent');
  if (wrapped.parsed?.id) created.push(wrapped.parsed.id);

  section('4. ha_export_workflow scope');
  const exp = await call('ha_export_workflow', { siteIds: SITE });
  ok(exp.parsed?.sizeBytes > 0, 'site-scoped export returns a ZIP', `${exp.parsed?.sizeBytes} bytes`);
  if (ACCOUNT) {
    const expAcct = await call('ha_export_workflow', { accountIds: ACCOUNT });
    ok(expAcct.parsed?.sizeBytes > 0, 'account-scoped export returns a ZIP', `${expAcct.parsed?.sizeBytes} bytes`);
  }

  section('5. list-tool pagination');
  const d1 = await call('sdl_list_dashboards', { ...SCOPE });
  ok(good(d1) && d1.parsed?.returned <= 100, 'default page is at most 100', `returned=${d1.parsed?.returned} of ${d1.parsed?.totalCount} ${why(d1)}`);
  ok(good(d1) && d1.text.length < 200000, 'response under the 200k budget', `${d1.text.length} chars`);

  const a = await call('sdl_list_dashboards', { limit: 5, offset: 0, ...SCOPE });
  const b = await call('sdl_list_dashboards', { limit: 5, offset: 5, ...SCOPE });
  const both = await call('sdl_list_dashboards', { limit: 10, offset: 0, ...SCOPE });
  // Page on name: a dashboard created the old, name-addressed way has a null id,
  // so comparing ids would compare null to null and prove nothing.
  const na = (a.parsed?.dashboards || []).map(d => d.name);
  const nb = (b.parsed?.dashboards || []).map(d => d.name);
  ok(good(a, b) && na.length && na.every(n => !nb.includes(n)), 'offset advances the window with no overlap', why(a) || why(b));
  ok(good(a, b, both) && JSON.stringify((both.parsed?.dashboards || []).map(d => d.name)) === JSON.stringify([...na, ...nb]),
    'consecutive pages concatenate to one larger page, nothing skipped or duplicated');

  const names = await call('sdl_list_dashboards', { limit: 50, namesOnly: true, ...SCOPE });
  const full = await call('sdl_list_dashboards', { limit: 50, ...SCOPE });
  ok(good(names, full) && names.text.length < full.text.length, 'namesOnly is smaller', `${names.text.length} vs ${full.text.length} chars`);

  const f = await call('sdl_list_files', { pathPrefix: '/logParsers/', limit: 10, ...SCOPE });
  ok(good(f) && f.parsed?.returned <= 10, 'sdl_list_files page size honoured', `returned=${f.parsed?.returned} count=${f.parsed?.count} ${why(f)}`);
  ok(good(f) && (f.parsed?.files || []).every(x => x.name.startsWith('/logParsers/')), 'pathPrefix applied before paging');
  section('6. SDL REST through s1_api_get (Bearer) and the datatable tools');
  const dtScope = SCOPE;
  const rawList = await call('s1_api_get', { path: '/sdl/v2/api/datatables' });
  ok(good(rawList) && Array.isArray(rawList.parsed), 's1_api_get /sdl/v2/api/datatables returns the list', rawList.error ? why(rawList) : `${rawList.parsed?.length} tables`);
  const rawQuota = await call('s1_api_get', { path: '/sdl/v2/api/datatables:account-quota' });
  ok(good(rawQuota) && Number.isFinite(rawQuota.parsed?.fileUpload?.maxSizeBytes), 's1_api_get quota returns fileUpload.maxSizeBytes', why(rawQuota));
  const dtList = await call('sdl_datatable_list', { ...dtScope });
  ok(good(dtList, rawList) && dtList.parsed?.total === rawList.parsed?.length, 'sdl_datatable_list total matches the raw listing', `${dtList.parsed?.total} vs ${rawList.parsed?.length} ${why(dtList)}`);
  const dtQuota = await call('sdl_datatable_quota', { ...dtScope });
  ok(good(dtQuota) && Number.isFinite(dtQuota.parsed?.datatables?.maxCount), 'sdl_datatable_quota returns datatables.maxCount', why(dtQuota));

  if (!ACCOUNT) {
    console.log('  SKIP  datatable write cycle: set E2E_ACCOUNT_ID to the scratch account');
  } else {
    const tid = `e2e_dt_${stamp}`;
    const c1 = await call('sdl_datatable_create', { id: tid, description: 'e2e live check, deleted at end of run', columnNames: ['host', 'n'], rows: [['h1', 1], ['h2', 2]], ...dtScope });
    ok(c1.parsed?.created?.id === tid, 'sdl_datatable_create returns the new metadata', c1.parsed ? '' : c1.text.slice(0, 160));
    if (c1.parsed?.created?.id === tid) createdTables.push(tid);
    const dup = await call('sdl_datatable_create', { id: tid, columnNames: ['a'], rows: [['1']], ...dtScope });
    ok(!!dup.error && /409/.test(dup.text || ''), 'creating an existing id is refused with 409');
    const g1 = await call('sdl_datatable_get', { id: tid, ...dtScope });
    ok(g1.parsed?.sizeBytes > 0, 'sdl_datatable_get shows the size', `${g1.parsed?.sizeBytes} bytes`);
    const r1 = await call('sdl_datatable_get_content', { id: tid, ...dtScope });
    ok(JSON.stringify(r1.parsed?.columnNames) === '["host","n"]' && r1.parsed?.rowCount === 2, 'content reads back: 2 columns, 2 rows', JSON.stringify(r1.parsed?.rows));
    const pc = await call('sdl_datatable_put_content', { id: tid, columnNames: ['host', 'n'], rows: [['h3', 3]], ...dtScope });
    ok(pc.parsed?.updated?.id === tid, 'sdl_datatable_put_content returns the metadata');
    const r2 = await call('sdl_datatable_get_content', { id: tid, ...dtScope });
    ok(r2.parsed?.rowCount === 1 && r2.parsed?.rows?.[0]?.[0] === 'h3', 'content replaced: 1 row, the new one');
    const up = await call('sdl_datatable_update', { id: tid, description: 'e2e updated', ...dtScope });
    ok(up.parsed?.description === 'e2e updated', 'sdl_datatable_update changes the description');
    const del = await call('sdl_datatable_delete', { id: tid, ...dtScope });
    ok(del.parsed?.verified === true, 'sdl_datatable_delete is verified by a 404 read-back');
    if (del.parsed?.verified) createdTables.splice(createdTables.indexOf(tid), 1);
    const gone = await call('sdl_datatable_get', { id: tid, ...dtScope });
    ok(!!gone.error && /404/.test(gone.text || ''), 'the table is gone');
  }

  section('7. dac_export filters change the result');
  const all = await call('dac_export', { filters: { ...DAC, countOnly: true } });
  const total = all.parsed?.totalItems;
  ok(good(all) && Number.isInteger(total) && all.parsed?.rules === 0 && all.parsed?.pages === 1, 'countOnly returns totalItems only, one page', `totalItems=${total} ${why(all)}`);
  const one = await call('dac_export', { filters: { ...DAC, limit: 1 }, maxPages: 1, listLimit: 1 });
  ok(good(one) && one.parsed?.rules === 1 && one.parsed?.pageSummaries?.[0]?.limit === 1, 'limit 1 exports one rule per page', why(one));
  const firstPath = one.parsed?.listing?.[0]?.path || '';
  const firstId = (firstPath.match(/exported-rule-(\d+)\.ya?ml$/) || [])[1];
  if (firstId) {
    const byId = await call('dac_export', { filters: { ...DAC, ids: [firstId] } });
    ok(good(byId) && byId.parsed?.rules === 1 && byId.parsed?.totalItems === 1, 'ids narrows the export to that rule');
  } else {
    ok(false, 'ids check: no rule id in the first page listing', firstPath);
  }
  const sev = await call('dac_export', { filters: { ...DAC, severity: ['Critical'], countOnly: true } });
  ok(good(sev) && Number.isInteger(sev.parsed?.totalItems) && sev.parsed.totalItems <= total, 'severity narrows the count', `${sev.parsed?.totalItems} of ${total}`);
  const qs = await call('dac_export', { filters: { ...DAC, queryType: ['scheduled'], countOnly: true } });
  const qe = await call('dac_export', { filters: { ...DAC, queryType: ['events'], countOnly: true } });
  const qt = await call('dac_export', { filters: { ...DAC, queryType: ['scheduled', 'events'], countOnly: true } });
  ok(good(qs, qe, qt) && Number.isInteger(qt.parsed?.totalItems) && qt.parsed.totalItems === qs.parsed?.totalItems + qe.parsed?.totalItems,
    'a queryType list matches both types (scheduled + events)', `${qt.parsed?.totalItems} = ${qs.parsed?.totalItems} + ${qe.parsed?.totalItems}`);
  const legacy = await call('dac_export', { filters: { ...DAC, isLegacy: false } });
  ok(!!legacy.error && /isLegacy/.test(legacy.text || ''), 'isLegacy is refused before any request');
} catch (e) {
  fail++;
  console.log(`\n  FAIL  harness error: ${e.message}`);
} finally {
  section('cleanup');
  if (!created.length && !createdTables.length) console.log('  nothing to remove');
  for (const id of createdTables) {
    const del = await call('sdl_datatable_delete', { id, ...SCOPE });
    ok(del.parsed?.verified === true, `deleted datatable ${id}`);
  }
  for (const id of created) {
    const del = await call('ha_delete_workflow', { workflowIds: [id], siteIds: SITE });
    ok(del.parsed?.deleted?.[0]?.status === 'deleted', `deleted ${id}`);
  }
  console.log(`\n${fail === 0 ? 'ALL PASS' : 'FAILURES'}: ${pass} passed, ${fail} failed`);
  if (fail && stderr.trim()) console.log(`\nserver stderr:\n${stderr.trim().split('\n').slice(0, 15).join('\n')}`);
  child.kill('SIGKILL');
  process.exit(fail === 0 ? 0 : 1);
}
