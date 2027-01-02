/**
 * What changes when the same tools are served to remote clients over HTTPS.
 *
 * 1. No server-side files. A remote caller must not read or write the server's disk, so every
 *    argument that names a local path (outputFile, outputDir, inputFile, repoDir, and the upload
 *    path of case_files) is removed from the published schema and refused at call time. The image
 *    also sets S1_IN_CONTAINER=1 with no S1_OUTPUT_DIRS, which makes the shared code refuse paths
 *    on its own: this is the second, independent layer.
 * 2. Write tools are hidden while the server is read-only (they would only be refused), unless
 *    MCP_LIST_WRITE_TOOLS=true. MCP_TOOLS narrows the list further.
 * 3. Copilot Studio schema compatibility: a multi-type `type` array truncates the schema there,
 *    so it is collapsed to one type ("string" when it is one of the choices; every such field in
 *    the shared tools also accepts a string).
 * 4. Advice text written for the desktop launcher is replaced with advice for this deployment.
 */

import { HOW_TO_ENABLE } from '../../lib/access.js';

// Argument names that are paths on the machine running the server.
const PATH_ARGS = new Set(['outputFile', 'outputDir', 'inputFile', 'repoDir', 'deploymentsFile']);
// Tool-specific path arguments whose name is also used for non-path values elsewhere.
const TOOL_PATH_ARGS = { case_files: new Set(['path']) };

// Tools whose only output is a file on the server's disk: never offered to a remote client.
export const REMOTE_HIDDEN = new Set(['s1_api_download']);

export const REMOTE_HOW_TO_ENABLE = 'This server is read-only. Write access is an operator decision: the operator sets '
  + 'S1_READ_ONLY=false on the server and should use a console token whose role allows only the intended writes. '
  + 'Do not look for another way to make the change.';

export const REMOTE_INSTRUCTIONS_READONLY = 'SentinelOne SecOps MCP server (PowerQuery, Management Console API, UAM alerts, '
  + 'Purple AI, Singularity Data Lake, Hyperautomation, cases, asset inventory, threat intelligence). '
  + 'It is READ-ONLY: tools that change the tenant are not offered or are refused. Never claim a change was made. '
  + 'Results are not written to files on this server; page through large results instead.';

// For a caller without write on a server where write is on: the cause is the caller's group, role
// or key, not the server's mode, and nothing in the client or the launcher changes it.
export const REMOTE_INSTRUCTIONS_READ_CALLER = 'SentinelOne SecOps MCP server (PowerQuery, Management Console API, UAM alerts, '
  + 'Purple AI, Singularity Data Lake, Hyperautomation, cases, asset inventory, threat intelligence). '
  + 'THIS USER HAS READ-ONLY ACCESS: tools that change the tenant are not offered or are refused. Never claim a change was made. '
  + 'The group, role or access key the user signed in with decides this, so if they need a change, tell them to ask the administrator '
  + 'of this server for write access, then sign in again. No launcher command, S1_READ_ONLY setting or client setting changes it. '
  + 'Do not look for another way to make the change; offer the finished content instead. '
  + 'Results are not written to files on this server; page through large results instead.';

export const REMOTE_INSTRUCTIONS_WRITE = 'SentinelOne SecOps MCP server (PowerQuery, Management Console API, UAM alerts, '
  + 'Purple AI, Singularity Data Lake, Hyperautomation, cases, asset inventory, threat intelligence). '
  + 'WRITE IS ENABLED: tools can change the SentinelOne tenant. Confirm intent with the user before any action that '
  + 'creates, changes or deletes tenant objects. Results are not written to files on this server.';

function isPathArg(tool, name) {
  return PATH_ARGS.has(name) || Boolean(TOOL_PATH_ARGS[tool]?.has(name));
}

/** Copy of a JSON schema with path arguments removed and multi-type arrays collapsed. */
export function remoteSchema(tool, schema, { top = true } = {}) {
  if (!schema || typeof schema !== 'object' || Array.isArray(schema)) return schema;
  const out = { ...schema };
  if (Array.isArray(out.type)) out.type = out.type.includes('string') ? 'string' : out.type[0];
  if (out.properties) {
    out.properties = {};
    for (const [k, v] of Object.entries(schema.properties)) {
      if (top && isPathArg(tool, k)) continue;
      const hasPathOut = 'outputFile' in schema.properties || 'outputDir' in schema.properties;
      if (top && (k === 'overwrite' || k === 'previewRows') && hasPathOut) continue;   // only meaningful with a path output
      out.properties[k] = remoteSchema(tool, v, { top: false });
    }
    if (Array.isArray(out.required)) out.required = out.required.filter(r => r in out.properties);
  }
  if (out.items) out.items = remoteSchema(tool, out.items, { top: false });
  for (const k of ['anyOf', 'oneOf', 'allOf']) {
    // A combinator at the root still describes the tool's own arguments, so it keeps `top`.
    if (Array.isArray(out[k])) out[k] = out[k].map(x => remoteSchema(tool, x, { top }));
  }
  if (out.additionalProperties && typeof out.additionalProperties === 'object') {
    out.additionalProperties = remoteSchema(tool, out.additionalProperties, { top: false });
  }
  return out;
}

/** Throws when a call names a local path. */
export function refusePathArgs(tool, args) {
  if (!args || typeof args !== 'object') return;
  const hit = Object.keys(args).filter(k => isPathArg(tool, k) && args[k] !== undefined && args[k] !== null && args[k] !== '');
  if (hit.length) {
    throw new Error(`${hit.join(', ')} refused: this server is remote and does not read or write files on its own disk. `
      + 'Leave the argument out and page through the result instead (for case_files upload, pass base64 content).');
  }
}

/** Replace launcher-specific advice in a refusal message. */
export function rewriteAdvice(text) {
  return typeof text === 'string' && text.includes(HOW_TO_ENABLE) ? text.split(HOW_TO_ENABLE).join(REMOTE_HOW_TO_ENABLE) : text;
}
