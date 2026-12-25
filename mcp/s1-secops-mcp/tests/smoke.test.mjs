/**
 * Smoke test: introspect ALL_TOOLS without spawning the server.
 *
 * This is the canonical source-of-truth check for the tool count.
 * If the README, header comment, or any doc says a different number,
 * one of them is wrong, not this test.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { ALL_TOOLS, TOOL_DEFS, SERVER_INFO, isListed } from '../lib/server-core.js';

// Single source of truth for the expected version: package.json. This keeps
// the test from going stale on every release bump.
const PKG_VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url))).version;

const EXPECTED_TOOLS = [
  // PowerQuery (3)
  'powerquery_enumerate_sources',
  'powerquery_run',
  'powerquery_schema_discover',
  'powerquery_lint',
  // Mgmt Console (15)
  's1_api_get',
  's1_api_post',
  's1_api_put',
  's1_api_delete',
  's1_api_patch',
  's1_api_download',
  'purple_ai_alert_summary',
  'purple_ai_query',
  'uam_list_alerts',
  'uam_get_alert',
  'uam_add_note',
  'uam_available_actions',
  'uam_set_status',
  'uam_set_verdict',
  'uam_assign_alert',
  // SDL API: config files (4)
  'sdl_list_files',
  'sdl_get_file',
  'sdl_put_file',
  'sdl_delete_file',
  // SDL API: dashboard lifecycle, dashboardsV2 (6)
  'sdl_list_dashboards',
  'sdl_get_dashboard',
  'sdl_create_dashboard',
  'sdl_share_dashboard',
  'sdl_save_dashboard_layout',
  'sdl_delete_dashboard',
  // SDL checks with no write: offline parser lint, dashboard validation (2)
  'sdl_parser_lint',
  'sdl_dashboard_validate',
  // SDL API: datatables REST (8)
  'sdl_datatable_list',
  'sdl_datatable_get',
  'sdl_datatable_quota',
  'sdl_datatable_get_content',
  'sdl_datatable_create',
  'sdl_datatable_put_content',
  'sdl_datatable_update',
  'sdl_datatable_delete',
  // SDL API: ingest (1)
  'hec_ingest',
  // Hyperautomation (5)
  'ha_list_workflows',
  'ha_get_workflow',
  'ha_delete_workflow',
  'ha_import_workflow',
  'ha_export_workflow',
  // UAM Ingest (3)
  'uam_ingest_alert',
  'uam_post_alert',
  // Built-in threat intelligence (4): listed only when their key is set
  'ti_vt_lookup',
  'ti_vt_relationship',
  'ti_shodan_host',
  'ti_shodan_dns',
  // Detection as Code (3)
  'dac_export',
  'dac_diff',
  'dac_apply',
  // Asset Inventory GraphQL (4)
  'asset_inventory_counts',
  'asset_inventory_search',
  'asset_inventory_get',
  'asset_inventory_filter_values',
  // Case Management GraphQL (18)
  'case_list',
  'case_get',
  'case_for_alert',
  'case_metadata',
  'case_rules',
  'case_create',
  'case_update',
  'case_triage',
  'case_add_note',
  'case_task',
  'case_iocs',
  'case_post_message',
  'case_alerts',
  'case_files',
  'case_watchers',
  'case_assets',
  'case_rule_apply',
  'case_rules_scope',
  // Detection Lab (1)
  'detection_prove',
  // Skill reference data and helper scripts, no tenant call (4)
  's1_api_search_endpoints',
  's1_api_describe_endpoint',
  'ha_find_action',
  'skill_script_run',
];
const KEY_GATED = new Set(['ti_vt_lookup', 'ti_vt_relationship', 'ti_shodan_host', 'ti_shodan_dns']);

test('server version matches package.json', () => {
  assert.equal(SERVER_INFO.version, PKG_VERSION);
});

test('ALL_TOOLS registers exactly 81 tools', () => {
  assert.equal(ALL_TOOLS.length, 81, `expected 81, got ${ALL_TOOLS.length}`);
});

test('every expected tool is registered, no extras', () => {
  const actualNames = ALL_TOOLS.map(t => t.name).sort();
  const expectedNames = [...EXPECTED_TOOLS].sort();
  assert.deepEqual(actualNames, expectedNames);
});

test('every tool has name, description, inputSchema, handler', () => {
  for (const t of ALL_TOOLS) {
    assert.ok(typeof t.name === 'string' && t.name.length > 0, `tool missing name: ${JSON.stringify(t)}`);
    assert.ok(typeof t.description === 'string' && t.description.length > 0, `tool ${t.name} missing description`);
    assert.ok(t.inputSchema && typeof t.inputSchema === 'object', `tool ${t.name} missing inputSchema`);
    assert.equal(t.inputSchema.type, 'object', `tool ${t.name} inputSchema.type must be 'object'`);
    assert.ok(typeof t.handler === 'function', `tool ${t.name} missing handler`);
  }
});

test('TOOL_DEFS lists every tool except key-gated ones without a key, and excludes handlers', () => {
  // The suite runs with no VirusTotal or Shodan key (setup.mjs turns the keychain off).
  // skill_script_run is listed only where Python 3.10+ runs; the count follows what this host has.
  assert.equal(TOOL_DEFS.length, ALL_TOOLS.filter(t => !KEY_GATED.has(t.name) && isListed(t)).length);
  assert.ok(!TOOL_DEFS.some(d => KEY_GATED.has(d.name)));
  for (const def of TOOL_DEFS) {
    assert.ok(def.name);
    assert.ok(def.description);
    assert.ok(def.inputSchema);
    assert.equal(def.handler, undefined, `TOOL_DEFS leaked handler for ${def.name}`);
  }
});

test('no removed tools sneak back in', () => {
  // purple_ai_investigate (aiInvestigation/run) needs a browser-session teamToken that service-account
  // API tokens never obtain. purple_ai_query returned in 1.6.0 with a request shape that works.
  const removed = ['purple_ai_investigate'];
  const names = new Set(ALL_TOOLS.map(t => t.name));
  for (const r of removed) {
    assert.ok(!names.has(r), `removed tool reintroduced: ${r}`);
  }
});

test('s1_api_get description warns about isLegacy=false on /cloud-detection/rules', () => {
  const tool = ALL_TOOLS.find(t => t.name === 's1_api_get');
  assert.ok(tool, 's1_api_get tool missing');
  // The tool description that models see in the JSON schema must loudly
  // flag the requirement, so even if the handler guard is bypassed Claude
  // sees it in the tool list.
  assert.match(tool.description, /isLegacy=false/i, 's1_api_get description must mention isLegacy=false');
  assert.match(tool.description, /cloud-detection\/rules/i, 's1_api_get description must mention /cloud-detection/rules');
});

test('normalizeS1ApiGetParams auto-injects isLegacy=false on /cloud-detection/rules', async () => {
  // Guard: without isLegacy=false the S1 API lists only events-type rules,
  // so a caller asking for scheduled PowerQuery rules gets an empty list.
  // Keep the auto-injection.
  const { normalizeS1ApiGetParams } = await import('../tools/mgmt-console.js');

  // 1. Missing isLegacy → injected as false
  const a = normalizeS1ApiGetParams('/web/api/v2.1/cloud-detection/rules', { limit: 5 });
  assert.equal(a.isLegacy, false, 'missing isLegacy must be injected as false');

  // 2. Explicit isLegacy=true preserved (caller knows what they're doing)
  const b = normalizeS1ApiGetParams('/web/api/v2.1/cloud-detection/rules', { isLegacy: true, limit: 5 });
  assert.equal(b.isLegacy, true, 'explicit isLegacy=true must be preserved');

  // 3. Explicit isLegacy=false preserved
  const c = normalizeS1ApiGetParams('/web/api/v2.1/cloud-detection/rules', { isLegacy: false, limit: 5 });
  assert.equal(c.isLegacy, false, 'explicit isLegacy=false must be preserved');

  // 4. snake_case is_legacy also satisfies the guard
  const d = normalizeS1ApiGetParams('/web/api/v2.1/cloud-detection/rules', { is_legacy: false });
  assert.equal(d.isLegacy, undefined, 'snake_case is_legacy must short-circuit the inject');
  assert.equal(d.is_legacy, false);

  // 5. Sub-paths under cloud-detection/rules (e.g. /enable, /{id}) also get guarded
  const e = normalizeS1ApiGetParams('/web/api/v2.1/cloud-detection/rules/2484136149984408477', {});
  assert.equal(e.isLegacy, false, 'rule-detail path must also be guarded');

  // 6. Unrelated paths must NOT have isLegacy added
  const f = normalizeS1ApiGetParams('/web/api/v2.1/agents', {});
  assert.equal(f.isLegacy, undefined, 'unrelated paths must not have isLegacy injected');
  const g = normalizeS1ApiGetParams('/web/api/v2.1/threats', { limit: 10 });
  assert.equal(g.isLegacy, undefined);

  // 7. Defensive: undefined / null params still produce a valid object
  const h = normalizeS1ApiGetParams('/web/api/v2.1/cloud-detection/rules', undefined);
  assert.equal(h.isLegacy, false);
});

// node --test skips a missing file without failing, so a renamed or rewritten entry in the test
// script would drop its tests unnoticed. This check lives here, in a file whose name carries no
// version, so a release bump cannot drop the check along with the file it guards.
test('the package.json test script runs every test file, and names no file that is missing', () => {
  const root = new URL('../', import.meta.url);
  const script = JSON.parse(readFileSync(new URL('package.json', root), 'utf8')).scripts.test;
  const words = script.split(/\s+/).filter(w => w.startsWith('tests/'));
  const named = words.filter(w => !w.includes('*') && w.endsWith('.test.mjs'));
  const globs = words.filter(w => w.includes('*')).map(g => new RegExp('^' + g.replace(/[.]/g, '\\.').replace(/\*/g, '.*') + '$'));
  assert.ok(named.length > 20, `expected the explicit test list, found ${named.length}`);
  const missing = named.filter(f => !existsSync(new URL(f, root)));
  assert.deepEqual(missing, [], `package.json names test files that do not exist: ${missing.join(', ')}`);
  const onDisk = readdirSync(new URL('tests/', root)).filter(f => f.endsWith('.test.mjs')).map(f => `tests/${f}`);
  const unlisted = onDisk.filter(f => !named.includes(f) && !globs.some(g => g.test(f)));
  assert.deepEqual(unlisted, [], `test files the test script does not run: ${unlisted.join(', ')}`);
  const dupes = named.filter((f, i) => named.indexOf(f) !== i);
  assert.deepEqual(dupes, [], `test files named twice: ${dupes.join(', ')}`);
});
