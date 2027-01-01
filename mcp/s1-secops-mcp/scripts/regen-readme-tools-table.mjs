#!/usr/bin/env node
/**
 * Regenerate the "What this exposes" tools table in s1-secops-mcp/README.md
 * directly from the live ALL_TOOLS array in server-core.js.
 *
 * This is the guard against the drift that produced the original
 * 19-vs-21-vs-26 confusion: if the table doesn't match the registered
 * tools, the build fails (when run via `npm run regen:readme -- --check`).
 *
 * Usage:
 *   node scripts/regen-readme-tools-table.mjs           Rewrite README in place.
 *   node scripts/regen-readme-tools-table.mjs --check   Exit 1 if table is stale.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ALL_TOOLS } from '../lib/server-core.js';

const __dir = dirname(fileURLToPath(import.meta.url));
const README = resolve(__dir, '..', 'README.md');

// Map each tool to its origin module + originating skill name(s).
// This is the only hand-maintained mapping; updating it is part of adding a
// new tool's row to the README.
const TOOL_SKILL = {
  // PowerQuery
  powerquery_enumerate_sources:  'powerquery',
  powerquery_run:                'powerquery / threat-hunter',
  powerquery_schema_discover:    'powerquery / threat-hunter',
  powerquery_lint:               'powerquery / detection-lab / sdl-dashboard',
  // Mgmt Console
  s1_api_get:                    'mgmt-console-api',
  s1_api_post:                   'mgmt-console-api / threat-hunter',
  s1_api_put:                    'mgmt-console-api',
  s1_api_delete:                 'mgmt-console-api',
  s1_api_patch:                  'mgmt-console-api',
  s1_api_download:               'mgmt-console-api',
  purple_ai_alert_summary:       'mgmt-console-api',
  purple_ai_query:               'mgmt-console-api / powerquery / soc-investigator',
  uam_list_alerts:              'mgmt-console-api',
  uam_get_alert:                 'mgmt-console-api',
  uam_add_note:                  'mgmt-console-api',
  uam_set_status:                'mgmt-console-api',
  uam_set_verdict:               'mgmt-console-api',
  uam_assign_alert:              'mgmt-console-api',
  uam_available_actions:         'mgmt-console-api',
  // SDL API
  sdl_list_files:                'sdl-api / sdl-dashboard / sdl-log-parser',
  sdl_get_file:                  'sdl-api / sdl-dashboard / sdl-log-parser',
  sdl_put_file:                  'sdl-api / sdl-dashboard / sdl-log-parser',
  sdl_delete_file:               'sdl-api',
  sdl_parser_lint:               'sdl-log-parser / sdl-api',
  // SDL dashboard lifecycle (dashboardsV2)
  sdl_list_dashboards:           'sdl-api / sdl-dashboard',
  sdl_get_dashboard:             'sdl-api / sdl-dashboard',
  sdl_create_dashboard:          'sdl-api / sdl-dashboard',
  sdl_share_dashboard:           'sdl-api / sdl-dashboard',
  sdl_save_dashboard_layout:     'sdl-api / sdl-dashboard',
  sdl_delete_dashboard:          'sdl-api / sdl-dashboard',
  sdl_dashboard_validate:        'sdl-dashboard / sdl-api / powerquery',
  // SDL datatables (REST /sdl/v2/api/datatables)
  sdl_datatable_list:            'sdl-api / powerquery',
  sdl_datatable_get:             'sdl-api / powerquery',
  sdl_datatable_quota:           'sdl-api / powerquery',
  sdl_datatable_get_content:     'sdl-api / powerquery',
  sdl_datatable_create:          'sdl-api / powerquery',
  sdl_datatable_put_content:     'sdl-api / powerquery',
  sdl_datatable_update:          'sdl-api / powerquery',
  sdl_datatable_delete:          'sdl-api / powerquery',
  hec_ingest:                    'sdl-api / sdl-log-parser',
  // Hyperautomation
  ha_list_workflows:             'hyperautomation',
  ha_get_workflow:               'hyperautomation',
  ha_delete_workflow:           'hyperautomation',
  ha_import_workflow:            'hyperautomation',
  ha_export_workflow:            'hyperautomation',
  // UAM Ingest
  uam_ingest_alert:              'mgmt-console-api (UAM Alert Interface)',
  uam_post_alert:                'mgmt-console-api (UAM Alert Interface)',
  // Detection as Code (1.6.1)
  dac_export:                    'sdl-solutions (Detection as Code)',
  dac_diff:                      'sdl-solutions (Detection as Code)',
  dac_apply:                     'sdl-solutions (Detection as Code)',
  // Asset Inventory (1.6.1)
  asset_inventory_counts:        'mgmt-console-api / sdl-solutions',
  asset_inventory_search:        'mgmt-console-api / sdl-solutions',
  asset_inventory_get:           'mgmt-console-api / soc-investigator',
  asset_inventory_filter_values: 'mgmt-console-api / sdl-solutions',
  // Case Management (1.6.4)
  case_list:                     'mgmt-console-api / soc-investigator',
  case_get:                      'mgmt-console-api / soc-investigator',
  case_for_alert:                'mgmt-console-api / soc-investigator',
  case_metadata:                 'mgmt-console-api',
  case_rules:                    'mgmt-console-api / sdl-solutions',
  case_create:                   'mgmt-console-api / soc-investigator',
  case_update:                   'mgmt-console-api',
  case_triage:                   'mgmt-console-api / soc-investigator',
  case_add_note:                 'mgmt-console-api / soc-investigator',
  case_task:                     'mgmt-console-api / soc-investigator',
  case_iocs:                     'mgmt-console-api / soc-investigator',
  case_post_message:             'mgmt-console-api / soc-investigator',
  case_alerts:                   'mgmt-console-api',
  case_files:                    'mgmt-console-api / soc-investigator',
  case_watchers:                 'mgmt-console-api',
  case_assets:                   'mgmt-console-api',
  case_rule_apply:               'mgmt-console-api / sdl-solutions',
  case_rules_scope:              'mgmt-console-api / sdl-solutions',
  // Threat intelligence (1.6.0; listed only when the key is stored)
  ti_vt_lookup:                  'soc-investigator / threat-hunter (VIRUSTOTAL_API_KEY)',
  ti_vt_relationship:            'soc-investigator / threat-hunter (VIRUSTOTAL_API_KEY)',
  ti_shodan_host:                'soc-investigator (SHODAN_API_KEY)',
  ti_shodan_dns:                 'soc-investigator (SHODAN_API_KEY)',
  // Detection Lab
  detection_prove:               'detection-lab',
  // Skill reference and script tools
  s1_api_search_endpoints:       'mgmt-console-api',
  s1_api_describe_endpoint:      'mgmt-console-api',
  ha_find_action:                'hyperautomation',
  skill_script_run:              'every skill with offline scripts (Python 3.10+)',
};

const SKILL_TOOLS = new Set(['s1_api_search_endpoints', 's1_api_describe_endpoint', 'ha_find_action', 'skill_script_run']);

const GROUPS = [
  { label: 'Skill reference and scripts', test: n => SKILL_TOOLS.has(n) },
  { label: 'PowerQuery',       prefix: 'powerquery_' },
  { label: 'Mgmt Console',     test: n => /^(s1_api_|purple_ai_|uam_(list|get|add|set|assign|available))/.test(n) },
  { label: 'SDL API',          test: n => n.startsWith('sdl_') || n === 'hec_ingest' },
  { label: 'Hyperautomation',  prefix: 'ha_' },
  { label: 'UAM Ingest',       test: n => /^(uam_ingest_|uam_post_)/.test(n) },
  { label: 'Detection as Code', prefix: 'dac_' },
  { label: 'Asset Inventory',  prefix: 'asset_inventory_' },
  { label: 'Case Management',  prefix: 'case_' },
  { label: 'Detection Lab',    prefix: 'detection_' },
  { label: 'Threat Intel',     prefix: 'ti_' },
];

function groupOf(name) {
  for (const g of GROUPS) {
    if (g.prefix && name.startsWith(g.prefix)) return g.label;
    if (g.test && g.test(name)) return g.label;
  }
  return '???';
}

// Build the new table block. The leading "**N tools**" header is regenerated
// too so the count and the table can't drift apart.
function buildTable() {
  const sorted = [...ALL_TOOLS]
    .map(t => t.name)
    .sort((a, b) => {
      const ga = GROUPS.findIndex(g => groupOf(a) === g.label);
      const gb = GROUPS.findIndex(g => groupOf(b) === g.label);
      if (ga !== gb) return ga - gb;
      return a.localeCompare(b);
    });

  const lines = [];
  lines.push(`**${ALL_TOOLS.length} tools** across PowerQuery, Mgmt Console, SDL API, Hyperautomation, UAM Ingest, Detection as Code, Asset Inventory, Case Management, Detection Lab and Threat Intel (the Threat Intel tools are listed only when their key is stored):`);
  lines.push('');
  lines.push('| Group | Tool | Skill |');
  lines.push('|-------|------|-------|');
  for (const name of sorted) {
    const group = groupOf(name);
    const skill = TOOL_SKILL[name] || '';
    if (!skill) {
      throw new Error(`Missing TOOL_SKILL mapping for "${name}". Update scripts/regen-readme-tools-table.mjs.`);
    }
    lines.push(`| ${group} | \`${name}\` | ${skill} |`);
  }
  return lines.join('\n');
}

const START = '<!-- BEGIN AUTO-GENERATED TOOLS TABLE -->';
const END   = '<!-- END AUTO-GENERATED TOOLS TABLE -->';

function spliceTable(readme, table) {
  const start = readme.indexOf(START);
  const end   = readme.indexOf(END);
  if (start < 0 || end < 0 || end < start) {
    throw new Error(
      `README is missing the BEGIN/END auto-generated markers:\n  ${START}\n  ${END}\n` +
      `Add both to README.md around the tools table block before running this script.`
    );
  }
  const head = readme.slice(0, start + START.length);
  const tail = readme.slice(end);
  return head + '\n' + table + '\n' + tail;
}

const args = process.argv.slice(2);
const checkOnly = args.includes('--check');

const before = readFileSync(README, 'utf-8');
const table = buildTable();
const after = spliceTable(before, table);

if (checkOnly) {
  if (before !== after) {
    process.stderr.write('README tools table is out of sync with ALL_TOOLS.\n');
    process.stderr.write('Run `npm run regen:readme` to fix.\n');
    process.exit(1);
  }
  process.stdout.write('README tools table is in sync.\n');
} else {
  if (before === after) {
    process.stdout.write('No changes; README tools table already in sync.\n');
  } else {
    writeFileSync(README, after);
    process.stdout.write(`Updated README tools table (${ALL_TOOLS.length} tools).\n`);
  }
}
