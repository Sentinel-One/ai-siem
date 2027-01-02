// Parity between the JavaScript ports in lib/api-reference.js and lib/ha-actions.js and the
// skills' Python scripts they replace:
//
//   mgmt-console-api/scripts/search_endpoints.py   -> searchEndpoints
//   mgmt-console-api/scripts/describe_endpoint.py  -> describeEndpoint
//   hyperautomation/scripts/find_action.py         -> findActions
//
// Each case runs the script with --json (the argument shapes tools/skills.js uses) and
// requires the port's result to be deep-equal to the script's output, key order included. Error
// cases compare the port's { error } text with what the script prints to stderr. Skipped when
// python3 or the skills' data files are not available.

import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { SKILLS_DIR } from './skills-dir.mjs';

import { loadApiReference, searchEndpoints, describeEndpoint } from '../lib/api-reference.js';
import { loadHaLibrary, findActions } from '../lib/ha-actions.js';

const SKILLS = SKILLS_DIR;
const SEARCH_PY = join(SKILLS, 'mgmt-console-api', 'scripts', 'search_endpoints.py');
const DESCRIBE_PY = join(SKILLS, 'mgmt-console-api', 'scripts', 'describe_endpoint.py');
const FIND_PY = join(SKILLS, 'hyperautomation', 'scripts', 'find_action.py');

const python = spawnSync('python3', ['--version'], { encoding: 'utf-8' });
const HAVE_PYTHON = !python.error && python.status === 0;
const HAVE_DATA = [SEARCH_PY, DESCRIBE_PY, FIND_PY].every(existsSync);
const SKIP = !HAVE_PYTHON ? 'python3 is not available' : !HAVE_DATA ? 'skill scripts or data not found' : false;

const flag = (name, v) => (v === undefined || v === null || v === '' ? [] : [name, String(v)]);

// ---------------------------------------------------------------------------------------------
// Cases. Values are taken from the bundled data so the cases hit real results.
// ---------------------------------------------------------------------------------------------

const SEARCH_CASES = [
  { query: 'threats' },
  { query: 'isolate endpoint' },
  { query: 'count threats' },
  { query: 'Isolate Agent' },
  { query: 'THREATS' },
  { query: 'list sites' },
  { query: 'create exclusion' },
  { query: 'delete user' },
  { query: 'hunt' },
  { query: 'pq' },
  { query: 'policy' },
  { query: 'fetch logs' },
  { query: 'threats threats' },
  { query: 'constructor' },
  { query: 'mitigate threat', limit: 10 },
  { tag: 'Agents' },
  { tag: 'Threats', method: 'GET' },
  { tag: 'Agent Actions', limit: 50 },
  { method: 'patch' },
  { method: 'DELETE', limit: 100 },
  { path: '/web/api/v2.1/cloud-detection' },
  { path: 'CLOUD-DETECTION/RULES' },
  { param: 'siteIds' },
  { param: 'SITEIDS', query: 'threats' },
  { field: 'scheduledParams' },
  { field: 'scheduledParams', method: 'PUT' },
  { query: 'rules', tag: 'Custom Detection Rule', method: 'GET' },
  { query: 'agents', path: 'actions', param: 'filter' },
  { query: 'threats', limit: 5 },
  { query: 'agents', limit: 0 },
  { query: 'agents', limit: 100 },
  { query: 'agents', limit: -1 },
  { query: 'agents', onlyWorks: true },
  { onlyWorks: true, tag: 'Sites' },
  { query: 'xyzzyqq' },
  { tag: 'NoSuchTag' },
  { query: '!!!' },
  {},
];

const searchArgs = (c) => [
  ...(c.query ? [String(c.query)] : []),
  ...flag('--tag', c.tag), ...flag('--method', c.method), ...flag('--path', c.path),
  ...flag('--param', c.param), ...flag('--field', c.field),
  ...flag('--limit', c.limit), ...(c.onlyWorks ? ['--only-works'] : []), '--json',
];

const DESCRIBE_CASES = [
  { method: 'GET', path: '/web/api/v2.1/agents' },
  { method: 'GET', path: 'web/api/v2.1/agents' },
  { method: 'POST', path: '/web/api/v2.1/cloud-detection/rules' },
  { method: 'GET', path: '/web/api/v2.1/cloud-detection/rules' },
  { method: 'PUT', path: '/web/api/v2.1/cloud-detection/rules/123' },
  { method: 'DELETE', path: '/web/api/v2.1/cloud-detection/rules' },
  { method: 'PUT', path: '/web/api/v2.1/accounts/225494730938493804' },
  { method: 'POST', path: '/web/api/v2.1/agents/actions/disconnect' },
  { method: 'POST', path: '/web/api/v2.1/filters' },
  { method: 'POST', path: '/web/api/v2.1/xdr/assets/tags/rules' },
  { method: 'POST', path: '/web/api/v2.1/remote-scripts' },
  { method: 'PATCH', path: '/sdl/v2/api/datatables/abc' },
  { method: 'patch', path: '/web/api/v2.1/hyper-automate/api/v1/connections/xyz' },
  { method: 'get', path: '/web/api/v2.1/threats' },
  { method: 'GET', path: '/web/api/v2.1/agents/' },
  { method: 'GET', path: '/web/api/v2.1/nope' },
  { method: 'POST', path: '/web/api/v2.1/system/status' },
  { method: 'Get', path: '/web/api/v2.1/agents' },
];

const FIND_CASES = [
  { terms: ['slack', 'post', 'message'] },
  { terms: ['isolate'] },
  { terms: ['create', 'ticket'] },
  { terms: ['Slack'] },
  { terms: ['malop'] },
  { terms: ['user'], limit: 5 },
  { terms: ['get'], limit: 0 },
  { terms: ['xyzzyqq'] },
  { integration: 'jira', terms: ['create', 'issue'] },
  { integration: 'JIRA' },
  { integration: 'virustotal', terms: ['ip'], limit: -1 },
  { actionId: '71fe9d22-1985-40e7-9638-e7635c62043b' },
  { actionId: '340ff965-c3c3-4ea5-b256-1ad6f6e31f4c' },
  { actionId: '71fe9d22-1985-40e7-9638-e7635c62043b', terms: ['audit'] },
  { actionId: '00000000-0000-0000-0000-000000000000' },
  { templates: true, terms: ['phishing'] },
  { templates: true },
  { templates: true, limit: 0 },
  { templates: true, terms: ['jira', 'critical'] },
  { listIntegrations: true },
  { listIntegrations: true, terms: ['aws'] },
  { listIntegrations: true, limit: 0 },
  {},
];

const findArgs = (c) => [
  ...(c.terms || []).map(String),
  ...flag('--integration', c.integration), ...flag('--id', c.actionId),
  ...(c.templates ? ['--templates'] : []), ...(c.listIntegrations ? ['--list-integrations'] : []),
  ...flag('--limit', c.limit), '--json',
];

// ---------------------------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------------------------

function runPy(script, args) {
  return new Promise((resolve) => {
    execFile('python3', ['-I', script, ...args], { maxBuffer: 256 * 1024 * 1024, encoding: 'utf-8' },
      (err, stdout, stderr) => resolve({ code: err ? (typeof err.code === 'number' ? err.code : -1) : 0, stdout, stderr }));
  });
}

async function pool(jobs, size) {
  const out = new Array(jobs.length);
  let next = 0;
  await Promise.all(Array.from({ length: size }, async () => {
    while (next < jobs.length) {
      const i = next++;
      out[i] = await jobs[i]();
    }
  }));
  return out;
}

// Exact equality including key order: deepStrictEqual ignores key order, JSON text does not.
function assertSame(js, py) {
  assert.deepStrictEqual(js, py);
  assert.equal(JSON.stringify(js), JSON.stringify(py));
}

/** The message argparse's ap.error() prints, from the last stderr line. */
function argparseError(stderr) {
  const last = stderr.trim().split('\n').pop();
  return last.replace(/^[^:]+: error: /, '');
}

let api;
let ha;
let py;

before(async () => {
  if (SKIP) return;
  api = loadApiReference(SKILLS);
  ha = loadHaLibrary(SKILLS);
  const jobs = [
    ...SEARCH_CASES.map((c) => () => runPy(SEARCH_PY, searchArgs(c))),
    ...DESCRIBE_CASES.map((c) => () => runPy(DESCRIBE_PY, [c.method, c.path, '--json'])),
    ...FIND_CASES.map((c) => () => runPy(FIND_PY, findArgs(c))),
  ];
  const res = await pool(jobs, 8);
  py = {
    search: res.slice(0, SEARCH_CASES.length),
    describe: res.slice(SEARCH_CASES.length, SEARCH_CASES.length + DESCRIBE_CASES.length),
    find: res.slice(SEARCH_CASES.length + DESCRIBE_CASES.length),
  };
});

test('loaders find the bundled data', { skip: SKIP }, () => {
  assert.ok(api && Array.isArray(api.index) && api.index.length > 0);
  assert.ok(api.spec && api.spec.paths);
  assert.ok(ha && Array.isArray(ha.lib.integrations) && ha.templates);
  assert.equal(loadApiReference('/nonexistent-skills-dir'), null);
  assert.equal(loadHaLibrary('/nonexistent-skills-dir'), null);
});

test(`search_endpoints.py parity (${SEARCH_CASES.length} cases)`, { skip: SKIP }, async (t) => {
  for (const [i, c] of SEARCH_CASES.entries()) {
    await t.test(`search ${JSON.stringify(c)}`, () => {
      const r = py.search[i];
      assert.equal(r.code, 0, r.stderr);
      assertSame(searchEndpoints(api.index, api.caps, c), JSON.parse(r.stdout));
    });
  }
});

test(`describe_endpoint.py parity (${DESCRIBE_CASES.length} cases)`, { skip: SKIP }, async (t) => {
  for (const [i, c] of DESCRIBE_CASES.entries()) {
    await t.test(`describe ${c.method} ${c.path}`, () => {
      const r = py.describe[i];
      const js = describeEndpoint(api, c);
      if (r.code === 0) {
        assertSame(js, JSON.parse(r.stdout));
        return;
      }
      assert.equal(r.code, 2, r.stderr);
      assert.ok(js.error, `expected an error, got ${JSON.stringify(js).slice(0, 200)}`);
      if (r.stderr.includes('usage:')) {
        // argparse wording varies by Python version; the rejected value must agree.
        const want = argparseError(r.stderr).match(/^argument method: invalid choice: '[^']*'/);
        assert.ok(want, r.stderr);
        assert.ok(js.error.startsWith(want[0]), `${js.error} vs ${want[0]}`);
      } else {
        assert.equal(js.error, r.stderr.trim());
      }
    });
  }
});

test(`find_action.py parity (${FIND_CASES.length} cases)`, { skip: SKIP }, async (t) => {
  for (const [i, c] of FIND_CASES.entries()) {
    await t.test(`find ${JSON.stringify(c)}`, () => {
      const r = py.find[i];
      const js = findActions(ha.lib, ha.templates, c);
      if (r.code === 2) {
        assert.ok(js.error, `expected an error, got ${JSON.stringify(js).slice(0, 200)}`);
        assert.equal(js.error, argparseError(r.stderr));
        return;
      }
      // Exit 1 means "nothing matched"; the JSON is still printed.
      assert.ok(r.code === 0 || r.code === 1, r.stderr);
      const want = JSON.parse(r.stdout);
      assert.equal(r.code, want.total ? 0 : 1);
      assertSame(js, want);
    });
  }
});
