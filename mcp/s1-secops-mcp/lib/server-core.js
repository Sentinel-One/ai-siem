/**
 * MCP server core: transport-agnostic.
 *
 * Exports:
 *   - dispatch(method, params, id):    JSON-RPC method dispatcher
 *   - SERVER_INFO, PROTOCOL_VERSION:    server identity
 *   - TOOL_DEFS:                        for diagnostics / introspection
 *   - ALL_TOOLS:                        for tests
 *
 * stdio-transport imports dispatch() and feeds it parsed JSON-RPC envelopes;
 * it owns serialization and framing. http/lib/mcp-http.js wraps the same dispatch() for
 * MCP Streamable HTTP.
 */

import { readFileSync, existsSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

import { tools as pqTools }        from '../tools/powerquery.js';
import { tools as mgmtTools }       from '../tools/mgmt-console.js';
import { tools as sdlTools }        from '../tools/sdl-api.js';
import { tools as haTools }         from '../tools/hyperautomation.js';
import { tools as uamIngestTools }  from '../tools/uam-ingest.js';
import { tools as tiTools }         from '../tools/threat-intel.js';
import { tools as dacTools }        from '../tools/dac.js';
import { tools as assetTools }      from '../tools/asset-inventory.js';
import { tools as caseTools }       from '../tools/cases.js';
import { tools as detectionLabTools } from '../tools/detection-lab.js';
import { tools as skillTools }      from '../tools/skills.js';
import { getCreds, hasS1Creds, hasSdlCreds, loadCredentials } from './credentials.js';
import { hasHecCreds } from './uam-ingest.js';
import { redact } from './redact.js';
import { VERSION } from './version.js';
import { gate, describe, annotationsFor, modeSummary, readOnlyMode, accessOf, ReadOnlyError } from './access.js';
import { scopeGate, attachScopeApplied, attachScopeWarning, restScopeWarning, scopeNote, ScopeError } from './scope-guard.js';

const __dir = dirname(fileURLToPath(import.meta.url));

// ─── SOC context (CLAUDE.md) ──────────────────────────────────────────────────

function loadSocContext() {
  const candidates = [
    process.env.S1_CLAUDE_MD_PATH,
    process.cwd() ? join(process.cwd(), 'CLAUDE.md') : null,
    join(__dir, '..', '..', 'CLAUDE.md'),    // s1-secops-skills/CLAUDE.md (git clone)
    join(__dir, '..', '..', '..', 'CLAUDE.md'),
    join(__dir, '..', 'CLAUDE.md'),
  ].filter(Boolean);
  for (const p of candidates) {
    if (existsSync(p)) {
      try { return readFileSync(p, 'utf-8'); } catch { /* skip */ }
    }
  }
  return '# SentinelOne SOC Analyst Context\n\n_CLAUDE.md not found. Place it in the project folder the MCP client starts this server in, or set S1_CLAUDE_MD_PATH to an absolute path._';
}

const SOC_CONTEXT = loadSocContext();

// ─── Tool registry ────────────────────────────────────────────────────────────

export const ALL_TOOLS = [...pqTools, ...mgmtTools, ...sdlTools, ...haTools, ...uamIngestTools, ...tiTools, ...dacTools, ...assetTools, ...caseTools, ...detectionLabTools, ...skillTools];

/** A tool with an `available()` check (the threat-intel tools) is listed only when it returns true. */
export function isListed(t) {
  try { return typeof t.available === 'function' ? !!t.available() : true; } catch { return false; }
}

// Read-only gate (lib/access.js). Wrapped here, once, so it applies to every caller of a handler
// (the MCP dispatcher and direct calls alike) and always runs before the handler's first request.
for (const t of ALL_TOOLS) {
  if (t.__gated) continue;
  const inner = t.handler;
  t.handler = async (args = {}, ctx = {}) => {
    gate(t.name, args);
    // Scope guard (lib/scope-guard.js): a call that would span every account needs a scope.
    const { args: scoped, applied } = await scopeGate(t.name, args);
    const warning = await restScopeWarning(t.name, scoped).catch(() => null);
    // ctx carries per-call extras such as progress(); handlers that do not use it ignore it.
    let out = await inner(scoped, ctx);
    if (applied) out = attachScopeApplied(out, applied);
    if (warning) out = attachScopeWarning(out, warning);
    return out;
  };
  t.__gated = true;
}

// Built per tools/list call: the description reflects the current read-only mode.
export function toolDefs() {
  return ALL_TOOLS.filter(isListed).map(t => ({
    name: t.name,
    description: describe(t) + scopeNote(t.name),
    inputSchema: t.inputSchema,
    annotations: annotationsFor(t.name),
  }));
}
export const TOOL_DEFS = toolDefs();

const HANDLERS = Object.fromEntries(ALL_TOOLS.map(t => [t.name, t.handler]));

// ─── Resources ────────────────────────────────────────────────────────────────

const RESOURCES = [
  {
    uri: 'sentinelone://soc-context',
    name: 'SOC Analyst Operating Instructions',
    description: 'CLAUDE.md: Principal SOC Analyst operating instructions including investigation workflow, evidence discipline, anomaly detection playbook, MITRE ATT&CK mapping, and tool usage priorities.',
    mimeType: 'text/markdown',
  },
  {
    uri: 'sentinelone://credentials-status',
    name: 'Credential Configuration Status',
    description: 'Reports which credentials are configured and which API surfaces are available.',
    mimeType: 'application/json',
  },
];

// ─── Prompts ──────────────────────────────────────────────────────────────────

const PROMPTS = [
  {
    name: 'soc_analyst',
    description: 'Load the Principal SOC Analyst system context from CLAUDE.md. Call at the start of every security investigation session to prime the operating instructions, evidence discipline rules, investigation workflow, and tool usage priorities.',
    arguments: [],
  },
  {
    name: 'session_init',
    description: 'Structured session initialization prompt. Triggers mandatory data-source enumeration, alert triage, and schema discovery in parallel, mirroring the standard engagement workflow from the SOC playbook.',
    arguments: [],
  },
];

// ─── MCP envelope helpers ─────────────────────────────────────────────────────

export const SERVER_INFO = {
  name: 's1-secops-mcp-server',
  version: VERSION,
};

export const PROTOCOL_VERSION = '2024-11-05';

export function ok(id, result) {
  return { jsonrpc: '2.0', id, result };
}

export function err(id, code, message, data) {
  return { jsonrpc: '2.0', id, error: { code, message, ...(data ? { data } : {}) } };
}

function log(...args) {
  process.stderr.write(redact('[s1-secops-mcp] ' + args.join(' ')) + '\n');
}

// ─── Progress notifications ───────────────────────────────────────────────────
// A long tool call (detection_prove) reports progress with notifications/progress when the
// client asked for it by sending params._meta.progressToken on tools/call. The transport
// registers how a notification is written (stdio: one JSON line on stdout).

let notificationSink = null;

/** The transport registers a function that writes one JSON-RPC notification. */
export function setNotificationSink(fn) {
  notificationSink = typeof fn === 'function' ? fn : null;
}

/** progress({progress, total?, message?}) for one call, or undefined when the client gave no token. */
export function progressReporter(token) {
  if (token === undefined || token === null || !notificationSink) return undefined;
  let last = 0;
  return ({ progress, total, message } = {}) => {
    // The progress value must increase with every notification.
    last = Number.isFinite(progress) && progress > last ? progress : last + 1;
    notificationSink({
      jsonrpc: '2.0',
      method: 'notifications/progress',
      params: { progressToken: token, progress: last, ...(Number.isFinite(total) ? { total } : {}), ...(message ? { message: redact(String(message)).slice(0, 500) } : {}) },
    });
  };
}

// ─── Cancellation ────────────────────────────────────────────────────────────
// Every tools/call gets an AbortSignal (ctx.signal). It aborts when the client sends
// notifications/cancelled for that request id, or when the transport shuts down (SIGINT /
// SIGTERM) through abortInFlight. Tools that hold tenant state (detection_prove) watch it and
// clean up before returning; the others ignore it.

const inFlightCalls = new Map();   // String(request id) -> { controller, done }

/** Abort one in-flight tools/call (notifications/cancelled). Returns true when it was found. */
export function cancelRequest(requestId, reason) {
  const c = inFlightCalls.get(String(requestId));
  if (!c) return false;
  c.controller.abort(reason ? `cancelled by the client: ${String(reason).slice(0, 200)}` : 'cancelled by the client');
  return true;
}

export function inFlightCount() { return inFlightCalls.size; }

/**
 * Abort every in-flight tools/call and wait for them to finish (their cleanup), at most graceMs.
 * Returns { calls, settled }: settled is false when the grace period ran out first.
 */
export async function abortInFlight(reason, graceMs = 60000) {
  const calls = [...inFlightCalls.values()];
  for (const c of calls) c.controller.abort(reason);
  if (!calls.length) return { calls: 0, settled: true };
  let timer;
  const timeout = new Promise(r => { timer = setTimeout(() => r(false), graceMs); });
  const settled = await Promise.race([Promise.allSettled(calls.map(c => c.done)).then(() => true), timeout]);
  clearTimeout(timer);
  return { calls: calls.length, settled };
}

// ─── dispatch ────────────────────────────────────────────────────────────────

export async function dispatch(method, params, id) {
  switch (method) {

    case 'initialize': {
      return ok(id, {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {
          resources: { subscribe: false, listChanged: false },
          tools: { listChanged: false },
          prompts: { listChanged: false },
        },
        serverInfo: SERVER_INFO,
        instructions: 'SentinelOne MCP server providing PowerQuery, Mgmt Console API, SDL API, and Hyperautomation tools. Load the "soc_analyst" prompt at session start for full operating context. '
          + (readOnlyMode()
            ? 'This server is in READ-ONLY mode (S1_READ_ONLY): tools that change the tenant are refused. When a refusal says so, tell the user how to enable write (s1-secops-mcp-launch.sh install --read-write, then restart the MCP client or reload this server in it) and do not look for another way to make the change.'
            : 'WRITE IS ENABLED: tools can change the SentinelOne tenant. Confirm intent with the user before any action that creates, changes or deletes tenant objects.'),
      });
    }

    case 'ping': {
      return ok(id, {});
    }

    case 'resources/list': {
      return ok(id, { resources: RESOURCES });
    }

    case 'resources/read': {
      const uri = params?.uri;
      if (uri === 'sentinelone://soc-context') {
        return ok(id, {
          contents: [{ uri, mimeType: 'text/markdown', text: SOC_CONTEXT }],
        });
      }
      if (uri === 'sentinelone://credentials-status') {
        const c = getCreds();
        const { sources, keychain } = loadCredentials();
        const status = {
          mode: modeSummary(),
          s1MgmtApi: {
            configured: hasS1Creds(),
            consoleUrl: c.S1_CONSOLE_URL ? c.S1_CONSOLE_URL.replace(/https?:\/\//, '').split('.')[0] + '...' : 'NOT SET',
            tokenPresent: !!c.S1_CONSOLE_API_TOKEN,
          },
          sdlApi: {
            configured: hasSdlCreds(),
            tokenPresent: !!c.S1_CONSOLE_API_TOKEN,
          },
          uamIngestApi: {
            configured: hasHecCreds(),
            hecUrl: c.S1_HEC_INGEST_URL || 'NOT SET (run `s1-secops-mcp setup` or set S1_HEC_INGEST_URL)',
            tokenPresent: !!c.S1_CONSOLE_API_TOKEN,
          },
          hecTokenPresent: !!c.S1_HEC_TOKEN,
          // Built-in threat intelligence (1.6.0): each ti_* tool is listed only when its key is set.
          threatIntel: {
            virustotal: !!c.VIRUSTOTAL_API_KEY,
            shodan: !!c.SHODAN_API_KEY,
            purpleAi: hasS1Creds(),
          },
          // Where each value came from (env:<VAR> or keychain:<backend>). Never the value.
          sources,
          keychain: { backend: keychain.backend, available: !keychain.error, note: keychain.error || undefined },
        };
        return ok(id, {
          contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(status, null, 2) }],
        });
      }
      return err(id, -32002, `Resource not found: ${uri}`);
    }

    case 'prompts/list': {
      return ok(id, { prompts: PROMPTS });
    }

    case 'prompts/get': {
      const name = params?.name;

      if (name === 'soc_analyst') {
        return ok(id, {
          description: 'Principal SOC Analyst operating instructions from CLAUDE.md',
          messages: [
            {
              role: 'user',
              content: {
                type: 'text',
                text: `You are operating as a Principal SOC Analyst. Load and follow the instructions below precisely.\n\n${SOC_CONTEXT}`,
              },
            },
          ],
        });
      }

      if (name === 'session_init') {
        return ok(id, {
          description: 'Structured session initialization',
          messages: [
            {
              role: 'user',
              content: {
                type: 'text',
                text: `Begin a new SOC analyst session. Follow this initialization sequence:

1. Call \`powerquery_enumerate_sources\` to discover active SDL data sources (MANDATORY, never assume sources from prior sessions).
2. In parallel, call \`uam_list_alerts\` with status="NEW" to pull untriaged active alerts. Valid status values are "NEW", "IN_PROGRESS", or "RESOLVED" (there is no "OPEN" status; it silently returns 0 results). Omit the status argument to pull the most recent alerts across all states.
3. For each discovered data source not already in the schema registry, plan schema discovery via \`powerquery_schema_discover\`.
4. Report: (a) active data sources list, (b) untriaged (NEW) alert count and top 5 by severity, (c) which sources need schema discovery.

Apply the SOC analyst context from the soc_analyst prompt throughout.`,
              },
            },
          ],
        });
      }

      return err(id, -32002, `Prompt not found: ${name}`);
    }

    case 'tools/list': {
      return ok(id, { tools: toolDefs() });
    }

    case 'tools/call': {
      const toolName = params?.name;
      const args = params?.arguments || {};

      if (!toolName) {
        return err(id, -32602, 'Missing tool name');
      }

      const handler = HANDLERS[toolName];
      if (!handler) {
        return err(id, -32602, `Tool not found: ${toolName}`);
      }

      const controller = new AbortController();
      const key = id === undefined || id === null ? null : String(id);
      const running = Promise.resolve().then(() => handler(args, { progress: progressReporter(params?._meta?.progressToken), signal: controller.signal }));
      if (key !== null) inFlightCalls.set(key, { controller, done: running.catch(() => {}) });
      try {
        const output = await running;
        // A handler that returns a whole MCP result (skill_script_run: text plus output files).
        if (output && typeof output === 'object' && output.__mcpResult) {
          const r = output.__mcpResult;
          return ok(id, {
            content: (r.content || []).map(c => (c.type === 'text' ? { ...c, text: redact(c.text, { patterns: false }) }
              : c.type === 'resource' && typeof c.resource?.text === 'string' ? { ...c, resource: { ...c.resource, text: redact(c.resource.text, { patterns: false }) } }
                : c)),
            isError: !!r.isError,
          });
        }
        const text = typeof output === 'string' ? output : JSON.stringify(output, null, 2);
        return ok(id, {
          // Success output: exact configured secrets only, never pattern masking
          // (see lib/redact.js: patterns would corrupt legitimate file content).
          content: [{ type: 'text', text: redact(text, { patterns: false }) }],
          isError: false,
        });
      } catch (e) {
        log(e instanceof ReadOnlyError ? `Refused (read-only) [${toolName}]` : e instanceof ScopeError ? `Refused (${e.code}) [${toolName}]` : `Tool error [${toolName}]:`, e.message);
        return ok(id, {
          content: [{ type: 'text', text: redact(`Error: ${e.message}`) }],
          isError: true,
        });
      } finally {
        if (key !== null && inFlightCalls.get(key)?.controller === controller) inFlightCalls.delete(key);
      }
    }

    case 'notifications/cancelled': {
      if (cancelRequest(params?.requestId, params?.reason)) log(`Request ${String(params?.requestId).slice(0, 40)} cancelled by the client`);
      return null;
    }

    case 'notifications/initialized':
    case 'initialized':
      return null;

    default: {
      if (id !== undefined) {
        return err(id, -32601, `Method not found: ${method}`);
      }
      return null;
    }
  }
}
