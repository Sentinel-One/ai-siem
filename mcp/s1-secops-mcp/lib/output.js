/**
 * Write tool results to a file on the machine running the MCP server, so bulk
 * data (query results, exports, downloads) does not have to pass through the
 * model's context window.
 *
 * Safety rules:
 *   - The path must be absolute and resolve (after symlinks) inside one of the
 *     allowed roots: S1_OUTPUT_DIRS (path-delimiter separated) or, when unset,
 *     the user's home directory and the OS temp directory.
 *   - In the Docker image (S1_IN_CONTAINER=1) there is no default root. The
 *     container's home and temp folders vanish with the container, so a write
 *     there reports success and then loses the file. Only S1_OUTPUT_DIRS counts,
 *     and the launcher sets it when `install --output-dir` mounted a host folder.
 *   - Existing files are never overwritten unless overwrite is true.
 *   - Files are created with mode 0600 (results can hold sensitive telemetry).
 */

import { createHash } from 'crypto';
import { existsSync, mkdirSync, realpathSync, lstatSync, statSync, openSync, writeSync, closeSync, unlinkSync, constants as fsConstants } from 'fs';
import { homedir, tmpdir } from 'os';
import { delimiter, dirname, isAbsolute, join, relative, resolve, sep, extname } from 'path';

/** True when running inside the secops-mcps image (docker/Dockerfile sets it). */
export function inContainer() {
  return process.env.S1_IN_CONTAINER === '1';
}

export function allowedRoots() {
  const raw = process.env.S1_OUTPUT_DIRS;
  const roots = raw ? raw.split(delimiter).filter(Boolean) : (inContainer() ? [] : [homedir(), tmpdir()]);
  return roots.map(r => { try { return realpathSync(resolve(r)); } catch { return resolve(r); } });
}

// The advice has to work where the server actually runs. Under Docker,
// S1_OUTPUT_DIRS in the MCP client config never reaches the container: only the
// launcher's `install --output-dir` mounts a host folder and sets it.
const CONTAINER_ADVICE = 'outputFile needs a folder shared with this container. Ask the user to run '
  + '"s1-secops-mcp-launch.sh install --output-dir <folder>" (Windows: -OutputDir) and restart Claude Desktop, '
  + 'then write inside that folder (Windows: under /output). Setting S1_OUTPUT_DIRS in the client config has no effect under Docker.';

function within(child, root) {
  return child === root || child.startsWith(root.endsWith(sep) ? root : root + sep);
}

/** Validate and normalise an output path. Throws with a clear reason. */
export function resolveOutputPath(p, { overwrite = false } = {}) {
  if (typeof p !== 'string' || !p.trim()) throw new Error('outputFile must be a non-empty string');
  if (!isAbsolute(p)) throw new Error(`outputFile must be an absolute path (got ${p})`);
  const target = resolve(p);
  const roots = allowedRoots();
  if (roots.length === 0) {
    // Only reachable in the container with no shared folder.
    throw new Error(`outputFile ${target} refused: no output folder is shared with this container. ${CONTAINER_ADVICE}`);
  }

  // Resolve the deepest existing ancestor through symlinks, so a symlinked
  // directory cannot be used to escape the allowed roots.
  let probe = dirname(target);
  while (!existsSync(probe)) { const up = dirname(probe); if (up === probe) break; probe = up; }
  const realTarget = join(realpathSync(probe), relative(probe, target));
  if (!roots.some(r => within(realTarget, r))) {
    throw new Error(inContainer()
      ? `outputFile ${target} is outside the folder shared with this container (${roots.join(', ')}). Write inside it, or: ${CONTAINER_ADVICE}`
      : `outputFile ${target} is outside the allowed output directories (${roots.join(', ')}). Set S1_OUTPUT_DIRS to allow another directory.`);
  }
  // Below the allowed root, refuse places where a written file changes what runs
  // or who can log in: any dot-file or dot-directory (.ssh/authorized_keys,
  // .zshrc, .config/autostart), macOS LaunchAgents/LaunchDaemons, and the Windows
  // Startup folder. Content can come from the tenant (s1_api_download), so a
  // steered model must not be able to plant it. This applies under every root,
  // including an explicit S1_OUTPUT_DIRS such as the whole home folder; the root
  // itself may be a dot directory (S1_OUTPUT_DIRS=~/.cache/s1 is fine).
  const root = roots.filter(r => within(realTarget, r)).sort((a, b) => b.length - a.length)[0];
  const rel = relative(root, realTarget).replace(/\\/g, '/');
  const segs = rel.split('/').filter(Boolean);
  if (segs.some(seg => seg.startsWith('.'))
    || /(^|\/)Library\/Launch(Agents|Daemons)(\/|$)/i.test(rel)
    || /(^|\/)Start Menu\/Programs\/Startup(\/|$)/i.test(rel)) {
    throw new Error(`outputFile ${target} is a hidden (dot) path or an autostart location below ${root}, which the output policy refuses. Write to a normal folder.`);
  }
  // lstat, not exists: existsSync follows links and reports a DANGLING symlink as
  // absent, which would let a write through it land outside the allowed roots.
  let st = null;
  try { st = lstatSync(target); } catch (e) { if (e.code !== 'ENOENT') throw e; }
  if (st) {
    if (st.isSymbolicLink()) throw new Error(`outputFile ${target} is a symlink; refusing to write through it`);
    if (!st.isFile()) throw new Error(`outputFile ${target} exists and is not a regular file`);
    if (!overwrite) throw new Error(`outputFile ${target} already exists; pass overwrite: true to replace it`);
  }
  return target;
}

/** Write bytes or text. Returns { path, bytes, sha256 }. */
export function writeOutput(p, data, { overwrite = false } = {}) {
  const target = resolveOutputPath(p, { overwrite });
  mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf-8');
  // O_NOFOLLOW closes the race between the check above and the open: if a
  // symlink appears at the path in between, the open fails instead of following it.
  const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | (fsConstants.O_NOFOLLOW || 0)
    | (overwrite ? fsConstants.O_TRUNC : fsConstants.O_EXCL);
  const fd = openSync(target, flags, 0o600);
  try {
    let offset = 0;
    while (offset < buf.length) {
      const written = writeSync(fd, buf, offset, buf.length - offset);
      if (written <= 0) throw new Error(`Short write to ${target}: wrote ${offset} of ${buf.length} bytes`);
      offset += written;
    }
  } catch (err) {
    // The file was just created or truncated, so what is there is partial: remove
    // it, so a retry is not refused as "already exists" and no truncated result stays.
    closeSync(fd);
    try { unlinkSync(target); } catch { /* already gone */ }
    throw err;
  }
  closeSync(fd);
  return { path: target, bytes: buf.length, sha256: createHash('sha256').update(buf).digest('hex') };
}

function csvCell(v) {
  if (v === null || v === undefined) return '';
  const s = typeof v === 'object' ? JSON.stringify(v) : String(v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** Rows (array of objects) to CSV text, header from the union of keys in order seen. */
export function rowsToCsv(rows) {
  const cols = [];
  const seen = new Set();
  for (const r of rows) for (const k of Object.keys(r || {})) if (!seen.has(k)) { seen.add(k); cols.push(k); }
  const lines = [cols.map(csvCell).join(',')];
  for (const r of rows) lines.push(cols.map(c => csvCell(r?.[c])).join(','));
  return lines.join('\n') + '\n';
}

/** Format for a query result based on the file extension (.csv, .jsonl, else JSON). */
export function serialiseRows(path, rows, fullResult) {
  const ext = extname(path).toLowerCase();
  if (ext === '.csv') return rowsToCsv(rows);
  if (ext === '.jsonl' || ext === '.ndjson') return rows.map(r => JSON.stringify(r)).join('\n') + '\n';
  return JSON.stringify(fullResult, null, 2);
}

/**
 * Validate a local file the server is asked to read and send to the tenant (a case file upload).
 * The same roots as outputFile apply: the path must resolve, through symlinks, inside
 * S1_OUTPUT_DIRS (default: home and temp), and no part of it below the root may be a dot path,
 * and no application data folder (Library, AppData, Keychains), so keys, config and app stores
 * such as ~/.ssh, ~/.aws or browser profiles cannot be uploaded. Returns { path, size }.
 */
export function resolveInputPath(p, { maxBytes } = {}) {
  if (typeof p !== 'string' || !p.trim()) throw new Error('path must be a non-empty string');
  if (!isAbsolute(p)) throw new Error(`path must be an absolute path (got ${p})`);
  const roots = allowedRoots();
  if (roots.length === 0) throw new Error(`path ${p} refused: no folder is shared with this container. ${CONTAINER_ADVICE}`);
  let real;
  try { real = realpathSync(resolve(p)); } catch { throw new Error(`path ${p} does not exist or cannot be read`); }
  const root = roots.filter(r => within(real, r)).sort((a, b) => b.length - a.length)[0];
  if (!root) throw new Error(`path ${p} is outside the allowed folders (${roots.join(', ')}). Set S1_OUTPUT_DIRS to allow another folder.`);
  const segs = relative(root, real).replace(/\\/g, '/').split('/').filter(Boolean);
  if (segs.some(s => s.startsWith('.'))) throw new Error(`path ${p} is a hidden (dot) path below ${root}; the file policy refuses it`);
  // Application data holds browser profiles, keychains and app tokens: never send it to the tenant.
  if (/^(Library|AppData)$/i.test(segs[0] || '') || segs.some(s => /^Keychains$/i.test(s))) {
    throw new Error(`path ${p} is in an application data folder (${segs[0]}) below ${root}; the file policy refuses it`);
  }
  const st = statSync(real);
  if (!st.isFile()) throw new Error(`path ${p} is not a regular file`);
  if (maxBytes != null && st.size > maxBytes) throw new Error(`path ${p} is ${st.size} bytes, over the ${maxBytes}-byte limit`);
  return { path: real, size: st.size };
}
