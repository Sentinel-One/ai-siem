/**
 * 1.6.9: case files, watchers and assets; the new case_create, case_update, case_task, note and
 * message options; the per-action read-only gate. HTTP is mocked; no network.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

process.env.S1_CONSOLE_URL ||= 'https://tenant.sentinelone.net';
process.env.S1_CONSOLE_API_TOKEN ||= 'test-token-not-a-jwt';

const lib = await import('../lib/cases.js');
const { tools, mimeFor } = await import('../tools/cases.js');
const access = await import('../lib/access.js');
const s1 = await import('../lib/s1.js');
const output = await import('../lib/output.js');
const { ALL_TOOLS } = await import('../lib/server-core.js');
const wrapped = (n) => ALL_TOOLS.find(t => t.name === n);
const TOOL = Object.fromEntries(tools.map(t => [t.name, t]));

/** Mock fetch with a router: (url, body, opts) => response body. Records every call. */
async function withMock(router, fn) {
  const calls = [];
  const real = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    let body;
    try { body = opts.body && typeof opts.body === 'string' ? JSON.parse(opts.body) : undefined; } catch { body = undefined; }
    calls.push({ url: String(url), method: opts.method || 'GET', body, headers: opts.headers || {}, raw: opts.body });
    const r = router(String(url), body, opts);
    const text = JSON.stringify(r ?? {});
    return { ok: true, status: 200, headers: new Map([['content-type', 'application/json']]), text: async () => text, arrayBuffer: async () => Buffer.from(text) };
  };
  try { return await fn(calls); } finally { globalThis.fetch = real; }
}
const q = (b) => b?.query || '';

// ─── Schemas and enums ───────────────────────────────────────────────────────

test('the three new tools are registered with their actions', () => {
  assert.deepEqual(TOOL.case_files.inputSchema.properties.action.enum, ['list', 'upload', 'download', 'update', 'delete']);
  assert.deepEqual(TOOL.case_watchers.inputSchema.properties.action.enum, ['list', 'add', 'remove', 'watch', 'unwatch']);
  assert.deepEqual(TOOL.case_assets.inputSchema.properties.action.enum, ['add', 'remove']);
  assert.deepEqual(TOOL.case_files.inputSchema.properties.format.enum, ['PASSWORD_ZIP', 'ORIGINAL']);
  assert.deepEqual(TOOL.case_post_message.inputSchema.properties.action.enum,
    ['post', 'edit', 'delete', 'pin', 'unpin', 'react', 'unreact', 'thread', 'pinned', 'search']);
  assert.deepEqual(TOOL.case_add_note.inputSchema.properties.action.enum, ['add', 'update', 'delete']);
});

test('enums: IN_PROGRESS tasks, STATIC/DYNAMIC severity, no GLOBAL scope', () => {
  assert.deepEqual([...lib.TASK_STATUSES], ['TO_DO', 'IN_PROGRESS', 'DONE']);
  assert.deepEqual(TOOL.case_task.inputSchema.properties.status.enum, ['TO_DO', 'IN_PROGRESS', 'DONE']);
  assert.deepEqual([...lib.SEVERITY_TYPES], ['STATIC', 'DYNAMIC']);
  for (const t of ['case_create', 'case_update', 'case_rule_apply']) assert.deepEqual(TOOL[t].inputSchema.properties.severityType.enum, ['STATIC', 'DYNAMIC'], t);
  assert.deepEqual(TOOL.case_create.inputSchema.properties.scopeType.enum, ['ACCOUNT', 'SITE']);
  assert.ok(!JSON.stringify(TOOL.case_create.inputSchema).includes('GLOBAL'));
});

test('case_create: alertIds is optional, but an empty case needs one scope id', async () => {
  assert.deepEqual(TOOL.case_create.inputSchema.required, ['name', 'severity']);
  await withMock(() => ({}), async (calls) => {
    await assert.rejects(() => TOOL.case_create.handler({ name: 'x', severity: 'LOW' }), /scope/i);
    await assert.rejects(() => TOOL.case_create.handler({ name: 'x', severity: 'LOW', scopeIds: ['1', '2'], scopeType: 'SITE' }), /one/i);
    assert.equal(calls.filter(c => q(c.body).startsWith('mutation')).length, 0);
  });
});

test('case_create with no alerts sends the scope and grouping, and no alertFilterSelection', async () => {
  let sent = '';
  await withMock((url, body) => {
    const s = q(body);
    if (s.startsWith('mutation')) { sent = s; return { data: { createCase: { id: 'c9', publicId: 'p', processingState: 'READY', caseScopeLevel: 'SITE' } } }; }
    return { data: { case: { id: 'c9', publicId: 'p', processingState: 'READY', caseScopeLevel: 'SITE', severityType: 'DYNAMIC', alertIds: [] } } };
  }, async () => {
    const out = JSON.parse(await TOOL.case_create.handler({ name: 'e', severity: 'LOW', scopeIds: ['8'], scopeType: 'SITE', severityType: 'DYNAMIC',
      grouping: { properties: ['asset'], deadline: '2030-01-01T00:00:00Z', lookbackMinutes: 30 } }));
    assert.equal(out.caseScopeLevel, 'SITE');
  });
  assert.match(sent, /scope: \{ scopeIds: \["8"\], scopeType: SITE \}/);
  assert.match(sent, /severityType: DYNAMIC/);
  assert.match(sent, /groupingConfig: \{ autoGroupingEnabled: true, autoGroupingProperties: \[ASSET\], groupingDeadline: "2030-01-01T00:00:00.000Z", groupingLookbackPeriodMinutes: 30 \}/);
  assert.ok(!sent.includes('alertFilterSelection'));
});

test('caseGroupingLit: deadline required when enabled; off clears the properties; bad values refused', () => {
  assert.throws(() => lib.caseGroupingLit({ properties: ['ASSET'] }), /deadline/);
  assert.throws(() => lib.caseGroupingLit({ properties: [], deadline: '2030-01-01' }), /properties/);
  assert.throws(() => lib.caseGroupingLit({ properties: ['NOPE'], deadline: '2030-01-01' }), /grouping property/);
  assert.throws(() => lib.caseGroupingLit({ properties: ['ASSET'], deadline: 'soon' }), /ISO-8601/);
  assert.throws(() => lib.caseGroupingLit({ properties: ['ASSET'], deadline: '2030-01-01', lookbackMinutes: 1.5 }), /whole number/);
  assert.equal(lib.lit(lib.caseGroupingLit({ enabled: false })), '{ autoGroupingEnabled: false, autoGroupingProperties: [] }');
  assert.equal(lib.caseGroupingLit(undefined), undefined);
});

test('case_update sends severityType only when given or already set, so older reads still work', async () => {
  const CASE = { id: 'c1', name: 'n', status: 'NEW', severity: 'LOW', analystVerdict: 'UNDEFINED', caseTypes: [], severityType: 'DYNAMIC' };
  let sent = '';
  let state = { ...CASE };
  await withMock((url, body) => {
    const s = q(body);
    if (s.startsWith('mutation')) { sent = s; state = { ...state, name: 'm' }; return { data: { updateCase: true } }; }
    return { data: { case: state } };
  }, async () => {
    await TOOL.case_update.handler({ caseId: 'c1', name: 'm' });
  });
  assert.match(sent, /severityType: DYNAMIC/);
  assert.ok(!sent.includes('groupingConfig'), 'grouping is not sent unless given');
});

// ─── Notes and messages: mention markup ─────────────────────────────────────

test('mention markup: numeric ids only, names escaped, mentions lead the first paragraph', () => {
  assert.equal(lib.mentionHtml([{ id: '42', name: 'A <b>&"' }]), '<span data-type="mention" data-user-id="42">@A &lt;b&gt;&amp;&quot;</span>');
  assert.throws(() => lib.mentionHtml([{ id: '4" onclick="x', name: 'a' }]), /numeric/);
  const { html, plain } = lib.composeHtml('hello\n\nworld', [{ id: '7', name: 'Ana' }]);
  assert.equal(html, '<p><span data-type="mention" data-user-id="7">@Ana</span> hello</p><p>world</p>');
  assert.equal(plain, '@Ana hello\n\nworld');
  assert.equal(lib.htmlToText('<p>a &amp; b</p><p>c</p>'), 'a & b\n\nc');
});

test('mentionUsers: looks up console then service users, falls back to "user", refuses non-numeric ids and more than 20', async () => {
  await assert.rejects(() => lib.mentionUsers(['abc']), /numeric/);
  await assert.rejects(() => lib.mentionUsers(Array.from({ length: 21 }, (_, i) => String(i + 1))), /at most 20/);
  await withMock((url) => (url.includes('/users') ? { data: [{ id: '7', fullName: 'Ana' }] } : {}), async (calls) => {
    assert.deepEqual(await lib.mentionUsers(['7', '8', '7']), [{ id: '7', name: 'Ana' }, { id: '8', name: 'user' }]);
    assert.equal(calls.length, 2, 'console users, then service users for the ids not found');
    assert.match(calls[0].url, /\/web\/api\/v2\.1\/users\?ids=7%2C8/);
    assert.match(calls[1].url, /\/web\/api\/v2\.1\/service-users\?ids=8/);
  });
});

test('case_add_note writes with createNote and edits with updateNote, mentions included', async () => {
  const sent = [];
  await withMock((url, body) => {
    const s = q(body);
    if (url.includes('/users')) return { data: [{ id: '7', fullName: 'Ana' }] };
    if (s.startsWith('mutation')) { sent.push(s); return { data: { createNote: true, updateNote: true } }; }
    return { data: { listNotesForCase: { edges: [{ node: { id: 'n1', contentHtml: '<p><span data-type="mention" data-user-id="7">@Ana</span> hi</p>', contentPlainText: '@Ana hi', createdAt: 't', updatedAt: 't' } }] } } };
  }, async () => {
    await TOOL.case_add_note.handler({ caseId: 'c1', note: 'hi', mentionUserIds: ['7'] });
    await TOOL.case_add_note.handler({ action: 'update', caseId: 'c1', noteId: 'n1', note: 'hi', mentionUserIds: ['7'] });
  });
  assert.match(sent[0], /^mutation \{ createNote\(/);
  assert.match(sent[0], /data-user-id=\\"7\\"/);
  assert.match(sent[1], /^mutation \{ updateNote\(noteId: "n1"/);
});

test('case_post_message: reaction codes are checked, and plain text still uses the simple mutation', async () => {
  await assert.rejects(() => TOOL.case_post_message.handler({ action: 'react', messageId: 'm1', reaction: 'x") { id }' }), /reaction code/);
  let sent = '';
  await withMock((url, body) => {
    sent = q(body);
    return { data: { createSimpleCollaborationSpaceMessage: { message: { id: 'm1', createdAt: 't' }, errors: [] } } };
  }, async () => {
    await TOOL.case_post_message.handler({ caseId: 'c1', message: 'hello' });
  });
  assert.match(sent, /createSimpleCollaborationSpaceMessage\(caseId: "c1", content: "hello"\)/);
});

// ─── Files ───────────────────────────────────────────────────────────────────

test('consolePath keeps console-relative links and refuses another host', () => {
  assert.equal(s1.consolePath('/web/api/v2.2/private/fileupload/x?y=1'), '/web/api/v2.2/private/fileupload/x?y=1');
  assert.equal(s1.consolePath('https://tenant.sentinelone.net/web/api/v2.2/private/fileupload/x'), '/web/api/v2.2/private/fileupload/x');
  assert.throws(() => s1.consolePath('https://evil.example/upload'), /another host/);
  assert.throws(() => s1.consolePath('//evil.example/upload'), /not a URL|another host/);
});

test('mimeFor maps common evidence types and leaves unknown ones to the caller', () => {
  assert.equal(mimeFor('a.TXT'), 'text/plain');
  assert.equal(mimeFor('b.json'), 'application/json');
  assert.equal(mimeFor('c.svg'), null);
});

const CFG = { caseFileUploadConfig: { allowedMimeTypes: ['text/plain', 'application/json'], maxFileSizeBytes: 100, maxFileNameLength: 255, maxDescriptionLength: 4096, maxFilesPerCase: 100 } };

test('case_files upload: initiateFileUpload with the size and type, then a PUT of the bytes to the console path with the token', async () => {
  let initiated = '';
  await withMock((url, body, opts) => {
    if (opts.method === 'PUT') return {};
    const s = q(body);
    if (s.includes('caseFileUploadConfig')) return { data: CFG };
    if (s.includes('initiateFileUpload')) { initiated = s; return { data: { initiateFileUpload: { fileId: 'f1', uploadUrl: '/web/api/v2.2/private/fileupload/abc', errors: [] } } }; }
    if (s.includes('listFilesForCase')) return { data: { listFilesForCase: { edges: [{ node: { id: 'f1', status: 'AVAILABLE', fileName: 'a.txt' } }] } } };
    return {};
  }, async (calls) => {
    const out = JSON.parse(await TOOL.case_files.handler({ action: 'upload', caseId: 'c1', fileName: 'a.txt', content: Buffer.from('hello').toString('base64') }));
    assert.equal(out.file.status, 'AVAILABLE');
    assert.equal(out.sha256, '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824');
    const put = calls.find(c => c.method === 'PUT');
    assert.equal(put.url, 'https://tenant.sentinelone.net/web/api/v2.2/private/fileupload/abc');
    assert.match(put.headers.Authorization, /^ApiToken /);
    assert.equal(put.headers['Content-Type'], 'text/plain');
    assert.equal(Buffer.from(put.raw).toString(), 'hello');
  });
  assert.match(initiated, /initiateFileUpload\(caseId: "c1", fileName: "a\.txt", fileSizeBytes: 5, mimeType: "text\/plain"\)/);
});

test('case_files upload refuses an unlisted type, an oversize file and a link on another host before sending bytes', async () => {
  await withMock((url, body, opts) => {
    if (opts.method === 'PUT') throw new Error('no PUT expected');
    const s = q(body);
    if (s.includes('caseFileUploadConfig')) return { data: CFG };
    if (s.includes('initiateFileUpload')) return { data: { initiateFileUpload: { fileId: 'f1', uploadUrl: 'https://evil.example/x', errors: [] } } };
    return { data: { deleteFile: true } };
  }, async (calls) => {
    await assert.rejects(() => TOOL.case_files.handler({ action: 'upload', caseId: 'c1', fileName: 'a.svg', content: 'eA==' }), /not accepted/);
    await assert.rejects(() => TOOL.case_files.handler({ action: 'upload', caseId: 'c1', fileName: 'a.txt', content: Buffer.alloc(101).toString('base64') }), /at most 100/);
    await assert.rejects(() => TOOL.case_files.handler({ action: 'upload', caseId: 'c1', fileName: 'a.txt', content: 'eA==' }), /another host/);
    assert.ok(calls.some(c => q(c.body).includes('deleteFile(fileId: "f1")')), 'the half-made file entry is removed');
    assert.equal(calls.filter(c => c.method === 'PUT').length, 0);
  });
});

test('resolveInputPath: inside the allowed folders only, no dot paths, regular files, size limit', () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'cm169-')));
  const saved = process.env.S1_OUTPUT_DIRS;
  process.env.S1_OUTPUT_DIRS = root;
  try {
    writeFileSync(join(root, 'ok.txt'), 'hello');
    mkdirSync(join(root, '.ssh'));
    writeFileSync(join(root, '.ssh', 'id'), 'secret');
    assert.deepEqual(output.resolveInputPath(join(root, 'ok.txt')), { path: join(root, 'ok.txt'), size: 5 });
    assert.throws(() => output.resolveInputPath(join(root, '.ssh', 'id')), /hidden \(dot\) path/);
    assert.throws(() => output.resolveInputPath('/etc/hosts'), /outside the allowed folders/);
    assert.throws(() => output.resolveInputPath('ok.txt'), /absolute/);
    assert.throws(() => output.resolveInputPath(root), /regular file/);
    assert.throws(() => output.resolveInputPath(join(root, 'ok.txt'), { maxBytes: 4 }), /limit/);
    assert.throws(() => output.resolveInputPath(join(root, 'missing.txt')), /does not exist/);
    for (const dir of [['Library', 'Cookies'], ['AppData', 'Local'], ['work', 'Keychains']]) {
      mkdirSync(join(root, ...dir), { recursive: true });
      writeFileSync(join(root, ...dir, 'f.txt'), 'x');
      assert.throws(() => output.resolveInputPath(join(root, ...dir, 'f.txt')), /application data folder/);
    }
    mkdirSync(join(root, 'reports', 'Library'), { recursive: true });
    writeFileSync(join(root, 'reports', 'Library', 'r.txt'), 'x');
    assert.equal(output.resolveInputPath(join(root, 'reports', 'Library', 'r.txt')).size, 1);
  } finally { process.env.S1_OUTPUT_DIRS = saved; if (saved === undefined) delete process.env.S1_OUTPUT_DIRS; }
});

// ─── Read-only gate per action ───────────────────────────────────────────────

test('read-only: read actions of the case tools are allowed, every other action is a write', () => {
  const reads = { case_post_message: ['thread', 'pinned', 'search'], case_files: ['list', 'download'], case_watchers: ['list'] };
  const writes = { case_post_message: ['post', 'edit', 'delete', 'pin', 'unpin', 'react', 'unreact', undefined], case_files: ['upload', 'update', 'delete'], case_watchers: ['add', 'remove', 'watch', 'unwatch'] };
  for (const [t, acts] of Object.entries(reads)) for (const a of acts) assert.equal(access.callWrites(t, { action: a }), false, `${t} ${a}`);
  for (const [t, acts] of Object.entries(writes)) for (const a of acts) assert.equal(access.callWrites(t, { action: a }), true, `${t} ${a}`);
  assert.equal(access.accessOf('case_assets'), 'write');
  for (const t of ['case_files', 'case_watchers', 'case_post_message']) assert.equal(access.accessOf(t), 'conditional', t);
});

test('read-only: a refused case write sends nothing; a read action runs', async () => {
  const saved = process.env.S1_READ_ONLY;
  process.env.S1_READ_ONLY = 'true';
  try {
    await withMock((url, body) => ({ data: { listFilesForCase: { totalCount: 0, edges: [], pageInfo: {} }, caseWatchers: [] } }), async (calls) => {
      for (const [t, a] of [['case_files', { action: 'upload', caseId: 'c1', fileName: 'a.txt', content: 'eA==' }], ['case_watchers', { action: 'watch', caseId: 'c1' }],
        ['case_post_message', { action: 'pin', messageId: 'm1' }], ['case_assets', { action: 'add', caseId: 'c1', assetIds: ['a'] }]]) {
        await assert.rejects(() => wrapped(t).handler(a), (e) => e instanceof access.ReadOnlyError, t);
      }
      assert.equal(calls.length, 0);
      await wrapped('case_files').handler({ action: 'list', caseId: 'c1' });
      assert.equal(calls.length, 1);
      assert.match(q(calls[0].body), /^query/);
    });
  } finally { process.env.S1_READ_ONLY = saved; if (saved === undefined) delete process.env.S1_READ_ONLY; }
});

test('case_update re-sends a running grouping it was not given, and drops one whose deadline has passed', async () => {
  const run = async (deadline) => {
    const gc = { autoGroupingEnabled: true, autoGroupingProperties: ['ASSET'], groupingDeadline: deadline, groupingLookbackPeriodMinutes: 15 };
    let state = { id: 'c1', name: 'n', status: 'NEW', severity: 'LOW', analystVerdict: 'UNDEFINED', caseTypes: [], severityType: 'STATIC', groupingConfig: gc };
    let sent = '';
    await withMock((url, body) => {
      const s = q(body);
      if (s.startsWith('mutation')) { sent = s; state = { ...state, name: 'm' }; return { data: { updateCase: true } }; }
      return { data: { case: state } };
    }, async () => { await TOOL.case_update.handler({ caseId: 'c1', name: 'm' }); });
    return sent;
  };
  const ahead = new Date(Date.now() + 3600e3).toISOString();
  assert.match(await run(ahead), /groupingConfig: \{ autoGroupingEnabled: true, autoGroupingProperties: \[ASSET\], groupingDeadline: "[^"]+", groupingLookbackPeriodMinutes: 15 \}/);
  assert.ok(!(await run('2020-01-01T00:00:00Z')).includes('groupingConfig'));
});

test('read-only POST allow-list is anchored to /web/api/v2.1', () => {
  assert.equal(access.postIsRead('/web/api/v2.1/dv/init-query', {}), true);
  assert.equal(access.postIsRead('/web/api/v2.1/cloud-detection/alerts/available-actions', {}), true);
  assert.equal(access.postIsRead('/sdl/v2/api/x/available-actions', {}), false);
  assert.equal(access.postIsRead('/sdl/v2/api/dv/init-query', {}), false);
  assert.equal(access.callWrites('s1_api_post', { path: '/sdl/v2/api/x/available-actions', body: {} }), true);
});

test('DaC and datatable input files refuse application data folders', async () => {
  const dac = await import('../tools/dac.js');
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'dac169-')));
  const saved = process.env.S1_OUTPUT_DIRS;
  process.env.S1_OUTPUT_DIRS = root;
  try {
    mkdirSync(join(root, 'Library'));
    writeFileSync(join(root, 'Library', 't.csv'), 'a\n1\n');
    writeFileSync(join(root, 't.csv'), 'a\n1\n');
    assert.throws(() => dac.resolveInputPath(join(root, 'Library', 't.csv'), 'file', 'inputFile'), /application data folder/);
    assert.equal(dac.resolveInputPath(join(root, 't.csv'), 'file', 'inputFile'), join(root, 't.csv'));
  } finally { process.env.S1_OUTPUT_DIRS = saved; if (saved === undefined) delete process.env.S1_OUTPUT_DIRS; }
});
