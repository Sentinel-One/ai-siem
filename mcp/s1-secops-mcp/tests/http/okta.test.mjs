// Offline tests for Okta sign-in: tokens signed with a local key, a stubbed Okta, no network.
process.env.S1_KEYCHAIN = 'off';
delete process.env.S1_READ_ONLY;
delete process.env.S1_CONSOLE_URL;
delete process.env.S1_CONSOLE_API_TOKEN;

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { generateKeyPairSync, createSign } from 'node:crypto';
import { once } from 'node:events';

const { loadConfig } = await import('../../http/lib/config.js');
const { createHandler } = await import('../../http/lib/mcp-http.js');
const { createOktaValidator } = await import('../../http/lib/okta-jwt.js');
const { createAudit } = await import('../../http/lib/audit.js');

const ISSUER = 'https://example.okta.com/oauth2/default';
const JWKS = `${ISSUER}/v1/keys`;
const ENV = {
  MCP_AUTH: 'okta', MCP_OKTA_ISSUER: ISSUER, MCP_OKTA_AUDIENCE: 'api://s1-mcp', MCP_OKTA_REQUIRED_SCOPES: 'mcp.access',
  MCP_OKTA_READ_GROUPS: 'SecOps Readers', MCP_OKTA_WRITE_GROUPS: 'SecOps Writers',
};
const okta = (env = {}) => loadConfig({ MCP_PORT: '1', ...ENV, ...env }).okta;

const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig' };
const reply = (body, status = 200) => ({ ok: status < 400, status, json: async () => body });
function fakeOkta(over = {}) {
  const calls = [];
  const f = async (url, opts) => {
    calls.push(String(url));
    assert.equal(opts?.redirect, 'error', 'a redirect could leave the identity provider\'s host');
    if (String(url).endsWith('/.well-known/openid-configuration')) return over.discovery ? over.discovery() : reply({ issuer: ISSUER, jwks_uri: JWKS });
    if (String(url) === JWKS) return over.jwks ? over.jwks() : reply({ keys: [jwk] });
    throw new Error(`unexpected url ${url}`);
  };
  f.calls = calls;
  return f;
}
function sign(claims, { kid = 'k1', alg = 'RS256', key = privateKey } = {}) {
  const b = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const h = `${b({ alg, kid })}.${b(claims)}`;
  return `${h}.${createSign('RSA-SHA256').update(h).sign(key).toString('base64url')}`;
}
const now = Math.floor(Date.now() / 1000);
const EMAIL = 'someone@example.com';
const good = {
  ver: 1, jti: 'AT.abc-1', iss: ISSUER, aud: 'api://s1-mcp', sub: EMAIL, iat: now - 5, exp: now + 600,
  cid: '0oaclient1', uid: '00uuser1', scp: ['openid', 'mcp.access'], groups: ['SecOps Readers'],
};
const { uid: _uid, groups: _groups, ...service } = { ...good, sub: '0oaclient1' };
const validator = (env, f = fakeOkta()) => createOktaValidator(okta(env), { fetchImpl: f });

test('okta config fails closed', () => {
  const bad = (env, re) => assert.throws(() => loadConfig({ MCP_PORT: '1', ...ENV, ...env }), re);
  for (const issuer of ['', 'example.okta.com', 'http://example.okta.com/oauth2/default', 'https://example.okta.com',
    'https://example.okta.com/oauth2', 'https://example.okta.com/oauth2/default?x=1', 'https://u:p@example.okta.com/oauth2/default',
    'https://example.okta.com/oauth2/default/v1']) bad({ MCP_OKTA_ISSUER: issuer }, /MCP_OKTA_ISSUER/);
  bad({ MCP_OKTA_AUDIENCE: '' }, /MCP_OKTA_AUDIENCE/);
  bad({ MCP_OKTA_REQUIRED_SCOPES: '' }, /MCP_OKTA_REQUIRED_SCOPES/);
  bad({ MCP_OKTA_READ_GROUPS: '' }, /MCP_OKTA_ALLOWED_CLIENT_IDS.*MCP_OKTA_READ_GROUPS/);
  assert.ok(loadConfig({ MCP_PORT: '1', ...ENV, MCP_OKTA_READ_GROUPS: '', MCP_OKTA_ALLOWED_CLIENT_IDS: '0oaclient1' }));
  assert.equal(okta({ MCP_OKTA_ISSUER: `${ISSUER}/` }).issuer, ISSUER, 'a trailing slash is dropped');
  bad({ MCP_OKTA_WRITE_GROUPS: '', S1_READ_ONLY: 'false' }, /MCP_OKTA_WRITE_GROUPS is not set/);
  assert.ok(loadConfig({ MCP_PORT: '1', ...ENV, S1_READ_ONLY: 'false' }));
});

test('okta: a valid token is accepted and every bad claim refused', async () => {
  const v = validator();
  const who = await v(sign(good));
  assert.equal(who.subject, '00uuser1');
  assert.equal(who.client, '0oaclient1');
  assert.equal(who.tenant, 'example.okta.com');
  assert.ok(!JSON.stringify(who).includes(EMAIL), 'the sign-in name is never carried');
  await assert.rejects(v(sign({ ...good, iss: 'https://example.okta.com' })), /issuer/);
  await assert.rejects(v(sign({ ...good, iss: 'https://example.okta.com/oauth2/other' })), /issuer/);
  await assert.rejects(v(sign({ ...good, aud: 'api://other' })), /audience/);
  await assert.rejects(v(sign({ ...good, aud: undefined })), /audience/);
  await assert.rejects(v(sign({ ...good, exp: now - 3600 })), /expired/);
  await assert.rejects(v(sign({ ...good, exp: undefined })), /expired/);
  await assert.rejects(v(sign({ ...good, scp: ['openid'] })), { status: 403 });
  await assert.rejects(v(sign({ ...good, scp: undefined })), { status: 403 });
  await assert.rejects(v(sign({ ...good, uid: EMAIL })), /usable subject/);
  await assert.rejects(v(sign(good, { alg: 'HS256' })), /algorithm/);
  await assert.rejects(v(sign(good, { alg: 'none' })), /algorithm/);
  await assert.rejects(v(sign(good, { kid: 'nope' })), /unknown key/);
  await assert.rejects(v(sign(good, { key: other.privateKey })), /signature/);
  await assert.rejects(v('a.b'), /malformed/);
  const pinned = validator({ MCP_OKTA_ALLOWED_CLIENT_IDS: '0oaclient2' });
  await assert.rejects(pinned(sign(good)), /calling application/);
});

test('okta groups: readers read, writers write, everyone else is refused', async () => {
  const v = validator();
  assert.equal((await v(sign(good))).canWrite, false);
  assert.equal((await v(sign({ ...good, groups: ['SecOps Writers'] }))).canWrite, true, 'a writer need not be in the read group');
  assert.equal((await v(sign({ ...good, groups: ['SecOps Readers', 'SecOps Writers'] }))).canWrite, true);
  for (const groups of [undefined, [], ['Everyone'], ['secops writers'], ['SecOps Writers 2'], { 0: 'SecOps Writers' }, [['SecOps Writers']]]) {
    await assert.rejects(v(sign({ ...good, groups })), { status: 403, message: /allowed group/ });
  }
  assert.equal((await v(sign({ ...good, groups: 'SecOps Readers' }))).canWrite, false, 'a single group sent as text');
  const renamed = validator({ MCP_OKTA_GROUPS_CLAIM: 'mcp_groups' });
  await assert.rejects(renamed(sign(good)), /allowed group/);
  assert.equal((await renamed(sign({ ...good, mcp_groups: ['SecOps Writers'] }))).canWrite, true);
});

test('okta: a token with no user is never a writer, and is refused when read groups are set', async () => {
  await assert.rejects(validator()(sign(service)), /allowed group/);
  const byClient = { MCP_OKTA_READ_GROUPS: '', MCP_OKTA_ALLOWED_CLIENT_IDS: '0oaclient1' };
  const who = await validator(byClient)(sign(service));
  assert.deepEqual([who.subject, who.appOnly, who.canWrite], ['0oaclient1', true, false]);
  assert.equal((await validator(byClient)(sign({ ...service, groups: ['SecOps Writers'] }))).canWrite, false, 'groups count only with a user');
});

test('okta keys: discovery must match, an outage is 503, held keys survive it', async () => {
  const down = { status: 503 };
  await assert.rejects(validator({}, fakeOkta({ discovery: () => reply({}, 500) }))(sign(good)), down);
  await assert.rejects(validator({}, fakeOkta({ jwks: () => reply({}, 500) }))(sign(good)), down);
  await assert.rejects(validator({}, fakeOkta({ discovery: () => reply({ issuer: 'https://evil.example/oauth2/default', jwks_uri: JWKS }) }))(sign(good)), down);
  for (const jwks_uri of ['https://evil.example/keys', 'http://example.okta.com/oauth2/default/v1/keys', undefined]) {
    await assert.rejects(validator({}, fakeOkta({ discovery: () => reply({ issuer: ISSUER, jwks_uri }) }))(sign(good)), down);
  }
  let up = true; let t = Date.now();
  const f = fakeOkta({ discovery: () => (up ? reply({ issuer: ISSUER, jwks_uri: JWKS }) : reply({}, 500)) });
  const v = createOktaValidator(okta(), { fetchImpl: f, now: () => t });
  await Promise.all([v(sign(good)), v(sign(good)), v(sign(good))]);
  assert.equal(f.calls.length, 2, 'one discovery and one key fetch for concurrent callers');
  up = false; t += 2 * 3600_000;
  const later = sign({ ...good, exp: Math.floor(t / 1000) + 600 });
  assert.equal((await v(later)).subject, '00uuser1', 'keys already held keep working');
  t += 23 * 3600_000;
  await assert.rejects(v(sign({ ...good, exp: Math.floor(t / 1000) + 600 })), down);
});

test('okta over HTTP: metadata, 401, 403, and write tools only for writers', async () => {
  const before = process.env.S1_READ_ONLY;
  process.env.S1_READ_ONLY = 'false';
  const cfg = loadConfig({ MCP_PORT: '1', ...ENV, S1_READ_ONLY: 'false' });
  const srv = createServer(createHandler(cfg, { fetchImpl: fakeOkta() }));
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  const base = `http://127.0.0.1:${srv.address().port}`;
  const post = (token) => fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
  });
  try {
    const r = await post();
    assert.equal(r.status, 401);
    const prm = await (await fetch(/resource_metadata="([^"]+)"/.exec(r.headers.get('www-authenticate'))[1])).json();
    assert.equal(prm.resource, `${base}/mcp`);
    assert.deepEqual(prm.authorization_servers, [ISSUER]);
    assert.deepEqual(prm.scopes_supported, ['mcp.access']);
    assert.equal((await post(sign({ ...good, groups: ['Everyone'] }))).status, 403);
    const names = async (groups) => (await (await post(sign({ ...good, groups }))).json()).result.tools.map(x => x.name);
    const ro = await names(['SecOps Readers']); const rw = await names(['SecOps Writers']);
    assert.ok(ro.includes('powerquery_run') && !ro.includes('sdl_delete_file'));
    assert.ok(rw.includes('powerquery_run') && rw.includes('sdl_delete_file'));
  } finally {
    await new Promise(res => srv.close(res));
    if (before === undefined) delete process.env.S1_READ_ONLY; else process.env.S1_READ_ONLY = before;
  }
});

test('okta audit: the record names the Okta user id and app, never the sign-in name or groups', async () => {
  const who = { ...(await validator()(sign(good))), mode: 'okta' };
  const audit = createAudit(loadConfig({ MCP_PORT: '1', ...ENV }), { write: () => {} });
  const rec = audit.actor(who);
  assert.equal(rec.authMode, 'okta');
  assert.equal(rec.actor.user.uid, '00uuser1');
  assert.equal(rec.actor.user.org.uid, 'example.okta.com');
  assert.equal(rec.actor.application.uid, '0oaclient1');
  assert.ok(!/someone@|SecOps/.test(JSON.stringify(rec)));
});

test('okta: which refusals carry the caller, and what they carry', async () => {
  const refused = async (claims, env, opts) => {
    try { await validator(env)(sign(claims, opts)); } catch (e) { return { status: e.status, who: e.who }; }
    return assert.fail('accepted');
  };
  const past = now - 7200;
  const named = {
    audience: [{ ...good, aud: 'api://another' }, 401],
    expired: [{ ...good, iat: past - 60, exp: past }, 401],
    notYetValid: [{ ...good, nbf: now + 3600, exp: now + 4200 }, 401],
    scope: [{ ...good, scp: ['openid'] }, 403],
    group: [{ ...good, groups: ['Everyone'] }, 403],
  };
  for (const [name, [claims, status]] of Object.entries(named)) {
    const r = await refused(claims);
    assert.equal(r.status, status, name);
    assert.equal(r.who?.subject, '00uuser1', name);
    assert.ok(!/someone@|Everyone|SecOps/.test(JSON.stringify(r.who)), `${name}: no sign-in name or group`);
    assert.equal('canWrite' in r.who, false, `${name}: a refusal grants nothing`);
  }
  const app = await refused({ ...good, cid: '0oaother' }, { MCP_OKTA_ALLOWED_CLIENT_IDS: '0oaclient1' });
  assert.deepEqual([app.status, app.who.subject, app.who.client], [403, '00uuser1', '0oaother']);
  // grants lists only configured scopes the token really holds.
  assert.equal((await refused(named.scope[0])).who.grants, '');
  assert.equal((await refused(named.group[0])).who.grants, 'mcp.access');
  // No user behind the token: the application is named, as a service.
  const svc = await refused(service);
  assert.deepEqual([svc.status, svc.who.subject, svc.who.appOnly], [403, '0oaclient1', true]);

  // Not vouched for, or no usable id: nobody is named.
  assert.equal((await refused(good, {}, { key: other.privateKey })).who, undefined, 'bad signature');
  assert.equal((await refused(good, {}, { kid: 'k9' })).who, undefined, 'unknown key');
  assert.equal((await refused({ ...named.group[0], cid: EMAIL })).who.client, '', 'an address is never an app id');
  assert.equal((await refused({ ...good, iss: 'https://other-org.example/oauth2/default' })).who, undefined, 'wrong issuer');
  const email = await refused({ ...good, uid: EMAIL });
  assert.deepEqual([email.status, email.who], [401, undefined], 'an id that is an e-mail address is never carried');
});

test('okta over HTTP: a person outside the groups is named in the audit trail, not in the reply', async () => {
  const lines = [];
  const cfg = loadConfig({ MCP_PORT: '1', ...ENV });
  const audit = createAudit(cfg, { stdout: { writableLength: 0, write: (c, cb) => { lines.push(...String(c).split('\n').filter(Boolean)); setImmediate(() => cb?.()); return true; } }, strict: true, stderr: () => {} });
  const srv = createServer(createHandler(cfg, { audit, fetchImpl: fakeOkta() }));
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  try {
    const r = await fetch(`http://127.0.0.1:${srv.address().port}/mcp`, {
      method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${sign({ ...good, groups: ['Everyone'] })}` },
    });
    assert.equal(r.status, 403);
    assert.ok(!`${await r.text()} ${JSON.stringify([...r.headers])}`.includes('00uuser1'));
  } finally { await new Promise(res => { srv.closeAllConnections(); srv.close(res); }); }
  const recs = lines.map(l => JSON.parse(l).record);
  assert.equal(recs.length, 1);
  assert.deepEqual([recs[0].metadata.event_code, recs[0].unmapped.mcp.outcome, recs[0].actor.user.uid, recs[0].actor.application.uid, recs[0].actor.user.org.uid],
    ['auth_refused', 'auth_insufficient_scope', '00uuser1', '0oaclient1', 'example.okta.com']);
  assert.ok(!/someone@|Everyone/.test(lines.join('\n')));
});
