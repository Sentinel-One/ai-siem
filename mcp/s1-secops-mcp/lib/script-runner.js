// Runs the skills' offline helper scripts for skill_script_run, for clients that cannot run them
// themselves.
//
// Each call gets a new, empty work folder. The caller's input files are written into it, the
// script runs there under python/sandbox_boot.py (no network, no other programs, no
// files outside the work folder and the skills), and every file it creates or changes comes
// back in the result. The folder is then deleted. Only scripts in script-allowlist.json
// run; that list is generated from a source audit (scripts/audit_scripts.py) and checked by
// `npm test`.

import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, extname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
// The skill folders: S1_SKILLS_DIR when set (the image sets /app), otherwise found from this file,
// at the repository root beside s1-secops-mcp/ or, in the ai-siem layout, under
// plugins/s1-secops-skills/skills/.
export const VENDOR = process.env.S1_SKILLS_DIR
  ? resolve(process.env.S1_SKILLS_DIR)
  : [resolve(HERE, '../..'), resolve(HERE, '../../../plugins/s1-secops-skills/skills')]
      .find(d => existsSync(join(d, 'powerquery', 'SKILL.md'))) || resolve(HERE, '../..');
const BOOT = resolve(HERE, '../python/sandbox_boot.py');
// What a script may read: the skill folders only (each folder under VENDOR with a SKILL.md), never
// the rest of VENDOR, which on a desktop install is the repository root (.env, local data).
export function skillRoots(vendor = VENDOR) {
  try {
    return readdirSync(vendor, { withFileTypes: true })
      .filter(e => e.isDirectory() && existsSync(join(vendor, e.name, 'SKILL.md')))
      .map(e => join(vendor, e.name));
  } catch { return []; }
}
const ALLOWLIST = JSON.parse(readFileSync(resolve(HERE, '../script-allowlist.json'), 'utf8')).scripts;

export const LIMITS = {
  maxArgs: 100,
  maxArgChars: 64 * 1024,
  maxInputFiles: 20,
  maxStdout: 200 * 1024,
  maxStderr: 32 * 1024,
  maxOutputFiles: 20,
  maxOutputBytes: 8 * 1024 * 1024,   // Copilot Studio returns files up to 10 MB
  maxInlineText: 256 * 1024,
  defaultTimeout: 60,
  maxTimeout: 300,
};

const MIME = {
  '.json': 'application/json', '.md': 'text/markdown', '.txt': 'text/plain', '.csv': 'text/csv',
  '.html': 'text/html', '.yaml': 'application/yaml', '.yml': 'application/yaml', '.xml': 'application/xml',
  '.log': 'text/plain', '.pq': 'text/plain', '.svg': 'image/svg+xml', '.png': 'image/png',
  '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.pdf': 'application/pdf',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
};

// ─── Environment detection ────────────────────────────────────────────────────

let detected;
/** Which Python is available. Cached. */
export function pythonSupport(env = process.env) {
  if (detected) return detected;
  const python = env.S1_PYTHON || 'python3';
  const extraPath = (env.S1_SCRIPT_PYTHONPATH || '').split(':').filter(Boolean);
  const probe = (code) => {
    const r = spawnSync(python, ['-I', '-c', code], { encoding: 'utf8', timeout: 30000,
      env: { PATH: env.PATH || '/usr/bin:/bin', S1_X: extraPath.join(':') } });
    return r.status === 0 ? r.stdout.trim() : null;
  };
  const version = probe('import sys; print("%d.%d" % sys.version_info[:2])');
  const [major, minor] = (version || '0.0').split('.').map(Number);
  detected = { python, version, available: major === 3 && minor >= 10, extraPath };
  return detected;
}
export function resetPythonSupport() { detected = undefined; }

/** The allowlisted scripts this server can run now. */
export function runnableScripts(env = process.env) {
  const py = pythonSupport(env);
  if (!py.available) return [];
  return ALLOWLIST;
}

export function allScripts() { return ALLOWLIST; }

// ─── Validation ──────────────────────────────────────────────────────────────

const NAME_RE = /^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+){0,3}$/;

export class ScriptError extends Error {}

function checkName(name) {
  if (typeof name !== 'string' || !NAME_RE.test(name) || name.split('/').some(p => p === '.' || p === '..')) {
    throw new ScriptError(`Invalid file name "${String(name).slice(0, 80)}": use a relative name such as spec.json or in/rule.pq`);
  }
}

function decodeInput(f) {
  checkName(f?.name);
  if (typeof f.content !== 'string') throw new ScriptError(`File ${f.name}: content must be a string`);
  const enc = f.encoding || 'utf-8';
  if (enc === 'utf-8' || enc === 'utf8') return Buffer.from(f.content, 'utf8');
  if (enc === 'base64') return Buffer.from(f.content, 'base64');
  throw new ScriptError(`File ${f.name}: encoding must be utf-8 or base64`);
}

// ─── Running ─────────────────────────────────────────────────────────────────

let running = 0;
const waiting = [];
function acquire(max, signal) {
  const cancelled = () => new ScriptError('The script run was cancelled before it started.');
  if (signal?.aborted) return Promise.reject(cancelled());
  if (running < max) { running++; return Promise.resolve(); }
  if (waiting.length >= max * 5) return Promise.reject(new ScriptError('The script runner is busy. Try again in a moment.'));
  // A queued run leaves the queue when its caller cancels or disconnects, and frees its caller slot.
  return new Promise((res, rej) => {
    const onAbort = () => {
      const i = waiting.indexOf(start);
      if (i >= 0) waiting.splice(i, 1);
      rej(cancelled());
    };
    const start = () => { signal?.removeEventListener('abort', onAbort); res(); };
    signal?.addEventListener('abort', onAbort, { once: true });
    waiting.push(start);
  });
}
function release() {
  const next = waiting.shift();
  if (next) next(); else running--;
}
const perCaller = new Map();   // caller -> runs in progress (running or queued)
function releaseCaller(key) {
  if (key === null) return;
  const n = (perCaller.get(key) || 1) - 1;
  if (n > 0) perCaller.set(key, n); else perCaller.delete(key);
}

function snapshot(root) {
  const out = new Map();
  const walk = (dir) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory()) { if (!['.tmp', '.mpl', '.cache'].includes(e.name) || dir !== root) walk(p); }
      else if (e.isFile()) out.set(relative(root, p).split(sep).join('/'), p);
    }
  };
  walk(root);
  return out;
}

const sha = (buf) => createHash('sha256').update(buf).digest('hex');

function capped(buf, max) {
  if (buf.length <= max) return { text: buf.toString('utf8'), truncated: false };
  return { text: buf.subarray(0, max).toString('utf8'), truncated: true };
}

/**
 * Run one allowlisted script.
 * @returns {{ exitCode, signal, timedOut, ms, stdout, stderr, stdoutTruncated, stderrTruncated, files, skippedFiles }}
 */
export async function runScript({ script, args = [], files = [], timeoutSeconds }, { env = process.env, testEntry, caller, signal } = {}) {
  // testEntry: an absolute script path the tests add to the allowlist. Not reachable from MCP.
  const allow = testEntry ? [...ALLOWLIST, ...[].concat(testEntry)] : ALLOWLIST;
  const entry = allow.find(s => s.id === script);
  if (!entry) throw new ScriptError(`Unknown script "${String(script).slice(0, 100)}". Call skill_script_run with script "list" to see the available scripts.`);
  const py = pythonSupport(env);
  if (!py.available) throw new ScriptError('Python 3.10 or later is not available on this server, so skill scripts cannot run here.');
  if (!Array.isArray(args) || args.length > LIMITS.maxArgs || args.some(a => typeof a !== 'string' || a.length > LIMITS.maxArgChars)) {
    throw new ScriptError(`args must be a list of at most ${LIMITS.maxArgs} strings, each under ${LIMITS.maxArgChars} characters`);
  }
  if (!Array.isArray(files) || files.length > LIMITS.maxInputFiles) throw new ScriptError(`files must be a list of at most ${LIMITS.maxInputFiles} items`);
  const inputs = files.map(f => [f.name, decodeInput(f)]);
  const timeout = Math.min(Math.max(1, Number(timeoutSeconds) || LIMITS.defaultTimeout), LIMITS.maxTimeout);

  // One caller (a remote access key or signed-in user) may hold only MCP_SCRIPT_PER_CALLER runs at
  // once, running or queued, so one caller cannot take every slot and lock the others out.
  const callerKey = caller === undefined || caller === null || caller === '' ? null : String(caller);
  if (callerKey !== null) {
    const limit = Math.max(1, Number(env.MCP_SCRIPT_PER_CALLER) || 1);
    const mine = perCaller.get(callerKey) || 0;
    if (mine >= limit) throw new ScriptError(`You already have ${mine} script run${mine === 1 ? '' : 's'} in progress on this server. Wait for ${mine === 1 ? 'it' : 'them'} to finish, then try again.`);
    perCaller.set(callerKey, mine + 1);
  }
  try {
    await acquire(Number(env.MCP_SCRIPT_CONCURRENCY) || 2, signal);
  } catch (e) {
    releaseCaller(callerKey);
    throw e;
  }
  let work;
  try {
    work = mkdtempSync(join(env.MCP_SCRIPT_TMPDIR || tmpdir(), 's1-script-'));
    for (const d of ['.tmp', '.mpl']) mkdirSync(join(work, d));
    const before = new Map();
    for (const [name, buf] of inputs) {
      const p = join(work, ...name.split('/'));
      mkdirSync(dirname(p), { recursive: true });
      writeFileSync(p, buf);
      before.set(name, sha(buf));
    }
    const pathOf = (s) => (s.absolutePath || join(VENDOR, s.path));
    const scriptPath = pathOf(entry);
    const childEnv = {
      PATH: '/usr/bin:/bin',
      HOME: work,
      TMPDIR: join(work, '.tmp'),
      LANG: 'C.UTF-8',
      LC_ALL: 'C.UTF-8',
      MPLBACKEND: 'Agg',
      MPLCONFIGDIR: join(work, '.mpl'),
      S1_SANDBOX_WORKDIR: work,
      S1_SANDBOX_READ_ROOTS: skillRoots().join(delimiter),
      S1_SANDBOX_SCRIPTS: allow.map(pathOf).join(':'),
      S1_SANDBOX_EXTRA_PATH: py.extraPath.join(':'),
      S1_SANDBOX_CPU_SECONDS: String(timeout + 5),
    };
    const started = Date.now();
    const result = await new Promise((resolveRun) => {
      const child = spawn(py.python, ['-I', '-B', '-X', 'utf8', BOOT, scriptPath, ...args], {
        cwd: work, env: childEnv, stdio: ['ignore', 'pipe', 'pipe'], detached: process.platform !== 'win32',
      });
      const out = [], err = [];
      let outLen = 0, errLen = 0, timedOut = false;
      child.stdout.on('data', c => { if (outLen <= LIMITS.maxStdout) out.push(c); outLen += c.length; });
      child.stderr.on('data', c => { if (errLen <= LIMITS.maxStderr) err.push(c); errLen += c.length; });
      const kill = () => { try { process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch { /* gone */ } } };
      const timer = setTimeout(() => { timedOut = true; kill(); }, timeout * 1000);
      // The call was cancelled, the client disconnected or the server is stopping: stop the script.
      const onAbort = () => kill();
      if (signal) { if (signal.aborted) onAbort(); else signal.addEventListener('abort', onAbort, { once: true }); }
      child.on('close', () => signal?.removeEventListener('abort', onAbort));
      child.on('error', (e) => { clearTimeout(timer); resolveRun({ exitCode: null, signal: null, timedOut, spawnError: e.message, out, err, outLen, errLen }); });
      child.on('close', (code, signal) => { clearTimeout(timer); kill(); resolveRun({ exitCode: code, signal, timedOut, out, err, outLen, errLen }); });
    });
    const stdout = capped(Buffer.concat(result.out), LIMITS.maxStdout);
    const stderr = capped(Buffer.concat(result.err), LIMITS.maxStderr);

    const outFiles = [];
    const skippedFiles = [];
    let total = 0;
    for (const [name, p] of snapshot(work)) {
      const st = statSync(p);
      if (before.has(name) && st.size < 64 * 1024 * 1024 && before.get(name) === sha(readFileSync(p))) continue;
      if (outFiles.length >= LIMITS.maxOutputFiles || total + st.size > LIMITS.maxOutputBytes) {
        skippedFiles.push({ name, bytes: st.size });
        continue;
      }
      total += st.size;
      outFiles.push({ name, bytes: st.size, mimeType: MIME[extname(name).toLowerCase()] || 'application/octet-stream', data: readFileSync(p) });
    }
    return {
      script: entry.id,
      exitCode: result.exitCode,
      signal: result.signal,
      timedOut: result.timedOut,
      spawnError: result.spawnError,
      ms: Date.now() - started,
      stdout: stdout.text, stdoutTruncated: stdout.truncated || result.outLen > LIMITS.maxStdout,
      stderr: stderr.text, stderrTruncated: stderr.truncated || result.errLen > LIMITS.maxStderr,
      files: outFiles,
      skippedFiles,
    };
  } finally {
    if (work) rmSync(work, { recursive: true, force: true });
    release();
    releaseCaller(callerKey);
  }
}

// ─── MCP shaping ─────────────────────────────────────────────────────────────

function isText(buf) {
  if (buf.includes(0)) return false;
  try { new TextDecoder('utf-8', { fatal: true }).decode(buf); return true; } catch { return false; }
}

/** Turn a run into MCP tool-result content: a text summary, then one item per output file. */
export function toMcpContent(run) {
  const lines = [];
  const status = run.timedOut ? `stopped after the time limit (${run.ms} ms)`
    : run.spawnError ? `could not start: ${run.spawnError}`
      : `exit code ${run.exitCode}${run.signal ? ` (signal ${run.signal})` : ''}, ${run.ms} ms`;
  lines.push(`${run.script}: ${status}`);
  if (run.stdout) lines.push('', '--- output ---', run.stdout + (run.stdoutTruncated ? '\n[output truncated]' : ''));
  if (run.stderr) lines.push('', '--- messages ---', run.stderr + (run.stderrTruncated ? '\n[messages truncated]' : ''));
  if (run.files.length) {
    lines.push('', '--- files written ---');
    for (const f of run.files) lines.push(`${f.name} (${f.bytes} bytes, ${f.mimeType})`);
  }
  if (run.skippedFiles.length) {
    lines.push('', `--- not returned (over ${LIMITS.maxOutputFiles} files or ${LIMITS.maxOutputBytes / 1048576} MiB) ---`);
    for (const f of run.skippedFiles) lines.push(`${f.name} (${f.bytes} bytes)`);
  }
  const content = [{ type: 'text', text: lines.join('\n') }];
  for (const f of run.files) {
    const uri = `file:///skill-script-output/${f.name}`;
    if (f.mimeType.startsWith('image/') && f.mimeType !== 'image/svg+xml') {
      content.push({ type: 'image', data: f.data.toString('base64'), mimeType: f.mimeType });
    } else if (isText(f.data) && f.bytes <= LIMITS.maxInlineText) {
      content.push({ type: 'resource', resource: { uri, mimeType: f.mimeType === 'application/octet-stream' ? 'text/plain' : f.mimeType, text: f.data.toString('utf8') } });
    } else {
      content.push({ type: 'resource', resource: { uri, mimeType: f.mimeType, blob: f.data.toString('base64') } });
    }
  }
  return { content, isError: Boolean(run.timedOut || run.spawnError || run.exitCode !== 0) };
}

export function listContent(env = process.env) {
  const py = pythonSupport(env);
  const can = new Set(runnableScripts(env).map(s => s.id));
  const lines = [`Skill scripts on this server (Python ${py.version || 'not available'}).`,
    'Run one with skill_script_run { script, args, files }. Pass "--help" in args to see its usage.', ''];
  for (const s of ALLOWLIST) {
    lines.push(`${can.has(s.id) ? '' : '[unavailable here] '}${s.id}: ${s.summary}`);
  }
  return { content: [{ type: 'text', text: lines.join('\n') }], isError: false };
}

