/**
 * Regressions found by the live lifecycle suite (1.7.0).
 *
 * HTTP is mocked; no network. Ids are placeholders, not a real tenant.
 */

import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';

process.env.S1_CONSOLE_URL ||= 'https://tenant.sentinelone.net';
process.env.S1_CONSOLE_API_TOKEN ||= 'test-token';

const { ALL_TOOLS } = await import('../lib/server-core.js');
const tool = name => ALL_TOOLS.find(x => x.name === name);

function res(status, body) {
  const text = JSON.stringify(body);
  return { ok: status >= 200 && status < 300, status, headers: new Map(), text: async () => text, json: async () => JSON.parse(text) };
}

const realFetch = globalThis.fetch;
const savedReach = globalThis.__S1_SCOPE_GUARD_TEST_REACH;
afterEach(() => { globalThis.fetch = realFetch; globalThis.__S1_SCOPE_GUARD_TEST_REACH = savedReach; });

test('ha_get_workflow: a workflow missing from the list scan is an error, not a success', async () => {
  globalThis.__S1_SCOPE_GUARD_TEST_REACH = { scope: 'account', accountCount: 1 };
  globalThis.fetch = async () => res(200, { data: [{ id: 'other-workflow', workflow: { version_id: 'rev-1' } }] });
  await assert.rejects(
    () => tool('ha_get_workflow').handler({ workflowId: 'missing-workflow' }),
    /missing-workflow not found in the first 200 results/,
  );
});

test('ha_get_workflow: a workflow found by the list scan is fetched by its revision', async () => {
  globalThis.__S1_SCOPE_GUARD_TEST_REACH = { scope: 'account', accountCount: 1 };
  const urls = [];
  globalThis.fetch = async url => {
    urls.push(String(url));
    if (String(url).includes('/workflows/single/')) return res(200, { data: { id: 'wf-1', name: 'n' } });
    return res(200, { data: [{ id: 'wf-1', workflow: { version_id: 'rev-1' } }] });
  };
  const out = JSON.parse(await tool('ha_get_workflow').handler({ workflowId: 'wf-1' }));
  assert.equal(out.data.id, 'wf-1');
  assert.ok(urls.some(u => u.includes('/workflows/single/wf-1/rev-1')));
});

test('ha_list_workflows and ha_get_workflow describe the revisionId field the list returns', () => {
  assert.match(tool('ha_list_workflows').description, /revisionId/);
  assert.doesNotMatch(tool('ha_list_workflows').description, /version_id/);
  assert.doesNotMatch(tool('ha_get_workflow').inputSchema.properties.revisionId.description, /version_id/);
});

test('saved table filters take Bearer: /web/api/v2.1/saved-filters/ answers ApiToken with 401', async () => {
  const { authHeaderFor } = await import('../lib/s1.js');
  const base = process.env.S1_CONSOLE_URL;
  assert.match(authHeaderFor(`${base}/web/api/v2.1/saved-filters/filters?resourceType=inventoryinventoryTable`), /^Bearer /);
  assert.match(authHeaderFor(`${base}/sdl/v2/api/datatables`), /^Bearer /);
  assert.match(authHeaderFor(`${base}/web/api/v2.1/filters`), /^ApiToken /);
  assert.match(authHeaderFor(`${base}/web/api/v2.1/saved-filters-other`), /^ApiToken /);
});
