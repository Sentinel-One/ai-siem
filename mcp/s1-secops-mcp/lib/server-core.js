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
 * it owns serialization and framing. (The HTTP transport was removed in 1.5.0.)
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
  return '# SentinelOne SOC Analyst Context\n\n_CLAUDE.md not found. Place it in your Cowork project folder, or set S1_CLAUDE_MD_PATH to an absolute path._';
}

const SOC_CONTEXT = loadSocContext();

// ─── Tool registry ────────────────────────────────────────────────────────────

export const ALL_TOOLS = [...pqTools, ...mgmtTools, ...sdlTools, ...haTools, ...uamIngestTools, ...tiTools, ...dacTools, ...assetTools, ...caseTools];

/** A tool with an `available()` check (the threat-intel tools) is listed only when it returns true. */
export function isListed(t) {
  try { return typeof t.available === 'function' ? !!t.available() : true; } catch { return false; }
}

// Read-only gate (lib/access.js). Wrapped here, once, so it applies to every caller of a handler
// (the MCP dispatcher and direct calls alike) and always runs before the handler's first request.
for (const t of ALL_TOOLS) {
  if (t.__gated) continue;
  const inner = t.handler;
  t.handler = async (args = {}) => {
    gate(t.name, args);
    // Scope guard (lib/scope-guard.js): a call that would span every account needs a scope.
    const { args: scoped, applied } = await scopeGate(t.name, args);
    const warning = await restScopeWarning(t.name, scoped).catch(() => null);
    let out = await inner(scoped);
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
            ? 'This server is in READ-ONLY mode (S1_READ_ONLY): tools that change the tenant are refused. When a refusal says so, tell the user how to enable write (s1-secops-mcp-launch.sh install --read-write, then restart Claude Desktop) and do not look for another way to make the change.'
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

      try {
        const output = await handler(args);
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
      }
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
