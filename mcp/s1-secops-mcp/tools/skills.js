/**
 * Tools that answer from the skills' own reference data and helper scripts, without reaching the
 * tenant, so they stay available in read-only mode:
 *
 *   s1_api_search_endpoints    find Management Console API operations (mgmt-console-api reference)
 *   s1_api_describe_endpoint   describe one operation: parameters, body fields, response
 *   ha_find_action             find Hyperautomation actions and marketplace templates
 *   skill_script_run           run an allowlisted skill helper script (Python) in a sandbox
 *
 * The first three are native ports of the skills' search_endpoints.py, describe_endpoint.py and
 * find_action.py (tests/reference-parity.test.mjs checks they give the same answers). Each is
 * listed when its data is present. skill_script_run is listed when Python 3.10 or later is on the
 * server and the skills are present, the way the threat-intel tools are listed when their key is.
 */

import { existsSync } from 'node:fs';
import { join } from 'node:path';

import { loadApiReference, searchEndpoints, describeEndpoint } from '../lib/api-reference.js';
import { loadHaLibrary, findActions } from '../lib/ha-actions.js';
import { VENDOR, allScripts, listContent, pythonSupport, runScript, ScriptError, toMcpContent } from '../lib/script-runner.js';

const str = (description) => ({ type: 'string', description });
const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

const out = (data) => JSON.stringify(data, null, 2);
const fail = (message) => { throw new Error(message); };
// A full MCP tool result (text plus the files a script wrote), passed through by the dispatcher.
const mcpResult = (result) => ({ __mcpResult: result });

// Loaded on first use and kept: the endpoint index and the action library are a few MB each.
let apiRef, haLib;
const api = () => (apiRef === undefined ? (apiRef = loadApiReference(VENDOR)) : apiRef);
const ha = () => (haLib === undefined ? (haLib = loadHaLibrary(VENDOR)) : haLib);

const hasFile = (...p) => existsSync(join(VENDOR, ...p));
const hasApiIndex = () => hasFile('mgmt-console-api', 'references', 'endpoint_index.json');
const hasApiSpec = () => hasFile('mgmt-console-api', 'spec', 'swagger_2_1.json');
const hasHaLibrary = () => hasFile('hyperautomation', 'assets', 'action-library.json');

/** skill_script_run: on by default; off with MCP_SKILL_SCRIPTS=false, without Python 3.10+, or without the skills. */
export function skillScriptsAvailable(env = process.env) {
  if (String(env.MCP_SKILL_SCRIPTS ?? 'true').toLowerCase() === 'false') return false;
  if (process.platform === 'win32') return false;
  const first = allScripts()[0];
  if (!first || !hasFile(first.path)) return false;
  return pythonSupport(env).available;
}

export const tools = [
  {
    name: 's1_api_search_endpoints',
    available: hasApiIndex,
    description: 'Search the SentinelOne Management Console REST API reference for operations by keyword, tag, method, path, parameter or body field. '
      + 'Use it before calling s1_api_get / s1_api_post to find the right endpoint. Returns matching operations with method, path and summary. No tenant call.',
    inputSchema: {
      type: 'object',
      properties: {
        query: str('Keywords, such as "isolate agent" or "exclusions"'),
        tag: str('Exact API tag, such as Threats or Agents'),
        method: { type: 'string', enum: METHODS, description: 'HTTP method' },
        path: str('Substring of the endpoint path'),
        param: str('Substring of a query or path parameter name'),
        field: str('Substring of a request-body field path'),
        limit: { type: 'integer', minimum: 1, maximum: 100, description: 'Most results to return, default 30' },
      },
    },
    async handler(a = {}) {
      const ref = api();
      if (!ref) return fail('The API reference is not bundled with this server.');
      return out(searchEndpoints(ref.index, ref.caps, {
        query: a.query ?? '', tag: a.tag, method: a.method, path: a.path, param: a.param, field: a.field,
        limit: a.limit ?? 30,
      }));
    },
  },
  {
    name: 's1_api_describe_endpoint',
    available: () => hasApiIndex() && hasApiSpec(),
    description: 'Describe one SentinelOne Management Console REST API operation from the bundled API spec: its parameters, request body fields and response. '
      + 'Use it to build a correct s1_api_* call after s1_api_search_endpoints found the endpoint. No tenant call.',
    inputSchema: {
      type: 'object',
      properties: {
        method: { type: 'string', enum: METHODS, description: 'HTTP method' },
        path: str('Endpoint path, such as /web/api/v2.1/agents/actions/disconnect'),
      },
      required: ['method', 'path'],
    },
    async handler(a = {}) {
      const ref = api();
      if (!ref) return fail('The API reference is not bundled with this server.');
      const r = describeEndpoint(ref, { method: String(a.method ?? '').toUpperCase(), path: a.path });
      return r && r.error ? fail(r.error) : out(r);
    },
  },
  {
    name: 'ha_find_action',
    available: hasHaLibrary,
    description: 'Search the SentinelOne Hyperautomation action library (and, with templates, the marketplace workflow templates) for the actions a workflow needs, '
      + 'with their integration, action id, URL and payload. Use it while designing a Hyperautomation workflow. No tenant call.',
    inputSchema: {
      type: 'object',
      properties: {
        terms: { type: 'array', items: { type: 'string' }, description: 'Words that must all appear, such as ["isolate"] or ["create", "ticket"]' },
        integration: str('Limit to integrations whose name, product key or id contains this'),
        actionId: str('Look up one action by its public action id'),
        templates: { type: 'boolean', description: 'Search marketplace templates instead of actions' },
        listIntegrations: { type: 'boolean', description: 'List the integrations instead of searching' },
        limit: { type: 'integer', minimum: 0, maximum: 200, description: 'Most results, default 20, 0 for all' },
      },
    },
    async handler(a = {}) {
      const h = ha();
      if (!h) return fail('The Hyperautomation action library is not bundled with this server.');
      const r = findActions(h.lib, h.templates, {
        terms: Array.isArray(a.terms) ? a.terms : [], integration: a.integration, actionId: a.actionId,
        templates: !!a.templates, listIntegrations: !!a.listIntegrations, limit: a.limit ?? 20,
      });
      return r && r.error ? fail(r.error) : out(r);
    },
  },
  {
    name: 'skill_script_run',
    available: () => skillScriptsAvailable(),
    description: 'Run one of the SentinelOne skills\' offline helper scripts (Python), the way the skill instructions describe. '
      + 'Use it whenever a skill says to run scripts/<name>.py, for example to plan, classify, lint or build a detection (detection-lab), '
      + 'compile or evaluate a hunt and rank CVEs (threat-hunter), or check a parser or dashboard. '
      + 'Call it with script "list" first to see what is available. The script runs in a sandbox with no network and no tenant access: '
      + 'fetch any tenant data with the other tools, then pass it in "files" and refer to the files by name in "args". '
      + 'Files the script writes come back in the result. Add "--help" to args to see a script\'s usage.',
    inputSchema: {
      type: 'object',
      properties: {
        script: str('Script id, such as "detection-lab/dl_classify.py" or "threat-hunter/cve_rank.py", or "list" to list them all'),
        args: { type: 'array', items: { type: 'string' }, description: 'Command-line arguments, as in the skill instructions. Name input files by the names given in "files".' },
        files: {
          type: 'array',
          description: 'Input files to place in the script\'s work folder.',
          items: {
            type: 'object',
            properties: {
              name: str('Relative file name, such as spec.json or in/events.jsonl'),
              content: str('File content'),
              encoding: { type: 'string', enum: ['utf-8', 'base64'], description: 'utf-8 (default) or base64 for binary files' },
            },
            required: ['name', 'content'],
          },
        },
        timeoutSeconds: { type: 'integer', minimum: 1, maximum: 300, description: 'Time limit, default 60' },
      },
      required: ['script'],
    },
    async handler(a = {}, ctx = {}) {
      // The dispatcher runs any registered handler, so check here as well as in the listing.
      if (!skillScriptsAvailable()) fail('Skill scripts are off on this server (MCP_SKILL_SCRIPTS=false, no Python 3.10 or later, or the skills are not bundled).');
      if (!a.script || a.script === 'list') return mcpResult(listContent());
      try {
        return mcpResult(toMcpContent(await runScript(a, { caller: ctx.caller, signal: ctx.signal })));
      } catch (e) {
        if (e instanceof ScriptError) fail(e.message);
        throw e;
      }
    },
  },
];
