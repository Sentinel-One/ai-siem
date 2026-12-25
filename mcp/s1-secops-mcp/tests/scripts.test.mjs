// Offline tests for the skill script runner and the tools built on it. Needs python3 >= 3.10.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

process.env.S1_KEYCHAIN = 'off';
const { runScript, allScripts, pythonSupport, toMcpContent, VENDOR } = await import('../lib/script-runner.js');
const { tools: skillTools, skillScriptsAvailable } = await import('../tools/skills.js');
const { dispatch, toolDefs } = await import('../lib/server-core.js');
const { loadConfig } = await import('../http/lib/config.js');
const { createRemoteDispatch } = await import('../http/lib/mcp-http.js');

let callId = 0;
/** tools/call through the shared dispatcher, as every client reaches a tool. */
async function callTool(name, args) {
  const res = await dispatch('tools/call', { name, arguments: args }, ++callId);
  return res.error ? { isError: true, content: [{ type: 'text', text: res.error.message }] } : res.result;
}

const py = pythonSupport();
const skip = py.available ? false : 'python3 3.10+ not available';
const ROOT = resolve(import.meta.dirname, '..');  // s1-secops-mcp

test('allowlist matches the source audit', { skip }, () => {
  const r = spawnSync(py.python, [join(ROOT, 'scripts/audit_scripts.py'), '--check-allowlist'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr || r.stdout);
});

test('no allowlisted script needs the network, native code or an unreviewed program', { skip }, () => {
  const r = spawnSync(py.python, [join(ROOT, 'scripts/audit_scripts.py'), '--json'], { encoding: 'utf8', maxBuffer: 1 << 24 });
  const audit = JSON.parse(r.stdout);
  for (const s of allScripts()) {
    const a = audit[s.path];
    assert.ok(a, `${s.path} missing from the audit`);
    assert.deepEqual([a.net, a.native, a.dynamic, a.thirdparty], [[], [], [], []], s.path);
    if (!s.startsScripts) assert.deepEqual(a.proc, [], s.path);
  }
});

test('every allowlisted script starts in the sandbox (--help)', { skip, timeout: 300000 }, async () => {
  for (const s of allScripts()) {
    const run = await runScript({ script: s.id, args: ['--help'] });
    assert.equal(run.exitCode, 0, `${s.id}: ${run.stderr.slice(-400)}`);
  }
});

// A throwaway script the tests add to the allowlist, to drive the sandbox and the runner.
const scratch = mkdtempSync(join(tmpdir(), 's1-script-test-'));
process.on('exit', () => rmSync(scratch, { recursive: true, force: true }));
function testScript(body) {
  const p = join(scratch, `t${Math.random().toString(36).slice(2)}.py`);
  writeFileSync(p, body);
  return { id: 'test/' + p.split('/').pop(), absolutePath: p, needs: 'python' };
}
async function runBody(body, opts = {}) {
  const entry = testScript(body);
  return runScript({ script: entry.id, ...opts }, { testEntry: entry });
}

test('sandbox refuses network, other programs, native code and files outside the work folder', { skip }, async () => {
  const cases = {
    network: ['import socket\nsocket.create_connection(("192.0.2.1", 80), timeout=1)', /network access/],
    dns: ['import socket\nsocket.getaddrinfo("example.com", 443)', /network access/],
    urllib: ['import urllib.request\nurllib.request.urlopen("https://example.com", timeout=1)', /network access/],
    program: ['import subprocess\nsubprocess.run(["/bin/echo", "hi"])', /starting another program/],
    system: ['import os\nos.system("echo hi")', /os\.system/],
    ctypesLib: ['import ctypes\nctypes.CDLL("libc.so.6")', /loading native library libc\.so\.6/],
    ctypesSym: ['import ctypes\nctypes.CDLL(None).system', /ctypes\.dlsym/],
    readSecret: ['print(open("/etc/passwd").read())', /reading \/etc\/passwd/],
    readProc: ['print(open("/proc/1/environ").read())', /reading \/proc\/1\/environ/],
    writeOut: ['open("/tmp/s1-sandbox-escape", "w").write("x")', /writing \/tmp\/s1-sandbox-escape/],
    writeUp: ['open("../escape.txt", "w").write("x")', /writing \.\.\/escape\.txt/],
    listRoot: ['import os\nprint(os.listdir("/"))', /listing \//],
    remove: ['import os\nos.remove("/tmp/anything")', /os\.remove/],
    prefixSibling: ['open("/sys/fs/cgroup-sibling")', /reading \/sys\/fs\/cgroup-sibling/],
  };
  for (const [name, [body, reason]] of Object.entries(cases)) {
    const run = await runBody(body);
    assert.notEqual(run.exitCode, 0, name);
    assert.match(run.stderr, /Not allowed in the skill script sandbox/, `${name}: ${run.stderr.slice(-300)}`);
    assert.match(run.stderr.split('\n').filter(l => l.includes('Not allowed')).pop(), reason, `${name}: ${run.stderr.slice(-300)}`);
  }
  assert.equal(existsSync('/tmp/s1-sandbox-escape'), false);
});

test('a script may start an allowlisted sibling, which runs sandboxed too', { skip }, async () => {
  const child = testScript('import sys, socket\nprint("child ran", sys.argv[1:])\nsocket.getaddrinfo("example.com", 443)');
  const parent = testScript(`import subprocess, sys\nr = subprocess.run([sys.executable, ${JSON.stringify(child.absolutePath)}, "x"], capture_output=True, text=True)\nprint(r.stdout)\nprint(r.stderr.strip().splitlines()[-1])`);
  const run = await runScript({ script: parent.id }, { testEntry: [parent, child] });
  assert.equal(run.exitCode, 0, run.stderr);
  assert.match(run.stdout, /child ran \['x'\]/);
  assert.match(run.stdout, /Not allowed in the skill script sandbox: network access/);
  const other = testScript('import subprocess, sys\nsubprocess.run([sys.executable, "-c", "print(1)"])');
  const r2 = await runScript({ script: other.id }, { testEntry: other });
  assert.match(r2.stderr, /starting another program/);
});

test('the child environment carries no credentials', { skip }, async () => {
  process.env.S1_CONSOLE_API_TOKEN = 'secret-value-for-test';
  try {
    const run = await runBody('import os, json\nprint(json.dumps(sorted(os.environ)))');
    const keys = JSON.parse(run.stdout);
    assert.ok(!keys.some(k => /TOKEN|KEY|SECRET|S1_CONSOLE|MCP_BEARER/.test(k)), keys.join(','));
  } finally { delete process.env.S1_CONSOLE_API_TOKEN; }
});

test('inputs go in, new and changed files come out, the work folder is removed', { skip }, async () => {
  const run = await runBody([
    'import json, os',
    'spec = json.load(open("in/spec.json"))',
    'open("in/spec.json", "w").write(json.dumps({**spec, "seen": True}))',
    'os.makedirs("out", exist_ok=True)',
    'open("out/report.md", "w").write("# hi\\n")',
    'open("out/blob.bin", "wb").write(bytes(range(256)))',
    'print(os.getcwd())',
  ].join('\n'), { files: [{ name: 'in/spec.json', content: '{"a":1}' }, { name: 'keep.txt', content: 'same' }] });
  assert.equal(run.exitCode, 0, run.stderr);
  const names = run.files.map(f => f.name).sort();
  assert.deepEqual(names, ['in/spec.json', 'out/blob.bin', 'out/report.md']);
  assert.equal(existsSync(run.stdout.trim()), false, 'work folder removed');
  const mcp = toMcpContent(run);
  const res = mcp.content.filter(c => c.type === 'resource').map(c => c.resource);
  assert.ok(res.find(r => r.uri.endsWith('out/report.md')).text.startsWith('# hi'));
  assert.ok(res.find(r => r.uri.endsWith('out/blob.bin')).blob);
});

test('time limit stops a script', { skip }, async () => {
  const run = await runBody('import time\ntime.sleep(30)', { timeoutSeconds: 1 });
  assert.equal(run.timedOut, true);
  assert.equal(toMcpContent(run).isError, true);
});

test('input validation', { skip }, async () => {
  for (const name of ['../x', '/etc/x', 'a/../../b', 'a\\b', '', 'a/b/c/d/e/f']) {
    const r = await callTool('skill_script_run', { script: 'detection-lab/dl_lint.py', files: [{ name, content: 'x' }] });
    assert.equal(r.isError, true, name);
  }
  assert.equal((await callTool('skill_script_run', { script: 'mgmt-console-api/s1_client.py' })).isError, true);
  assert.equal((await callTool('skill_script_run', { script: 'detection-lab/dl_lint.py', args: 'x' })).isError, true);
});

test('a run that cannot make its work folder gives its slot back', { skip }, async () => {
  const bad = { ...process.env, MCP_SCRIPT_TMPDIR: join(tmpdir(), 's1-missing-dir', 'x') };
  for (let i = 0; i < 4; i++) await assert.rejects(runScript({ script: 'hyperautomation/find_action.py', args: ['--help'] }, { env: bad }));
  const ok = await runScript({ script: 'hyperautomation/find_action.py', args: ['--help'] });
  assert.equal(ok.exitCode, 0);
});

test('no allowlisted script needs a document or chart library', () => {
  for (const s of allScripts()) assert.equal(s.needs, undefined, s.id);
});

test('reference tools answer natively, with no Python', async () => {
  const text = (r) => r.content[0].text;
  let r = await callTool('s1_api_search_endpoints', { query: 'disconnect', method: 'POST', limit: 5 });
  assert.equal(r.isError, false); assert.match(text(r), /\/web\/api\/v2\.1\/agents\/actions\/disconnect/);
  r = await callTool('s1_api_describe_endpoint', { method: 'post', path: '/web/api/v2.1/agents/actions/disconnect' });
  assert.equal(r.isError, false); assert.match(text(r), /"bodyFields"|"body"|filter/);
  r = await callTool('ha_find_action', { terms: ['isolate'], limit: 1 });
  assert.equal(r.isError, false); assert.match(text(r), /public_action_id/);
  r = await callTool('s1_api_describe_endpoint', { method: 'GET', path: '/web/api/v2.1/no-such-thing' });
  assert.equal(r.isError, true);
});

test('both editions list the same skill tools; MCP_TOOLS and MCP_SKILL_SCRIPTS apply', { skip }, async () => {
  const names = skillTools.map(t => t.name).sort();
  assert.deepEqual(names, ['ha_find_action', 's1_api_describe_endpoint', 's1_api_search_endpoints', 'skill_script_run']);
  const local = toolDefs().map(t => t.name);
  for (const n of names) assert.ok(local.includes(n), `${n} listed by the shared server`);
  const remote = async (env) => {
    const d = createRemoteDispatch(loadConfig({ MCP_AUTH: 'none', ...env }));
    return (await d('tools/list', {}, 1)).result.tools.map(t => t.name);
  };
  const r = await remote({});
  for (const n of names) assert.ok(r.includes(n), `${n} listed remotely`);
  assert.deepEqual(await remote({ MCP_TOOLS: 'ha_find_action' }), ['ha_find_action']);
  const prev = process.env.MCP_SKILL_SCRIPTS;
  process.env.MCP_SKILL_SCRIPTS = 'false';
  try {
    assert.equal(skillScriptsAvailable(), false);
    assert.equal(toolDefs().some(t => t.name === 'skill_script_run'), false);
    assert.equal((await callTool('skill_script_run', { script: 'list' })).isError, true);
    assert.equal(toolDefs().some(t => t.name === 'ha_find_action'), true, 'reference tools do not need Python');
  } finally {
    if (prev === undefined) delete process.env.MCP_SKILL_SCRIPTS; else process.env.MCP_SKILL_SCRIPTS = prev;
  }
});

test('skill_script_run returns the files a script writes through the shared dispatcher', { skip }, async () => {
  const r = await callTool('skill_script_run', { script: 'list' });
  assert.equal(r.isError, false); assert.match(r.content[0].text, /Skill scripts on this server/);
});

test('script ids map to skill files', () => {
  for (const s of allScripts()) assert.ok(existsSync(join(VENDOR, s.path)), s.path);
});
