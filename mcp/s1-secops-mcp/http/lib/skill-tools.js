// MCP tools this HTTP front end adds to the shared s1-secops-mcp tools, so that remote
// clients (Copilot Studio in particular) get what the skills' Python scripts do.
//
//   skill_script_run           run any allowlisted skill script, sandboxed
//   s1_api_search_endpoints    typed: mgmt-console-api/search_endpoints.py
//   s1_api_describe_endpoint   typed: mgmt-console-api/describe_endpoint.py
//   ha_find_action             typed: hyperautomation/find_action.py
//   sdl_dashboard_check        typed: sdl-dashboard/panel_safety_check.py
//
// The typed tools call the same scripts through the same runner, so their behaviour is the
// skills' behaviour. None of them reaches the tenant: they work on bundled reference data
// and on the input the caller passes, so they stay available in read-only mode.

import { listContent, runScript, runnableScripts, ScriptError, toMcpContent } from './script-runner.js';

const str = (description) => ({ type: 'string', description });

export const TOOL_DEFS = [
  {
    name: 'skill_script_run',
    script: null,
    description: 'Run one of the SentinelOne skills\' offline helper scripts (Python), the way the skill instructions describe. '
      + 'Use it whenever a skill says to run scripts/<name>.py, for example to plan, classify, lint or build a detection (detection-lab), '
      + 'compile or evaluate a hunt and rank CVEs (threat-hunter), check a parser or dashboard, or build a report. '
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
  },
  {
    name: 's1_api_search_endpoints',
    script: 'mgmt-console-api/search_endpoints.py',
    description: 'Search the SentinelOne Management Console REST API reference (the bundled API spec) for operations by keyword, tag, method, path, parameter or body field. '
      + 'Use it before calling s1_api_get / s1_api_post to find the right endpoint. Returns matching operations with method, path and summary.',
    inputSchema: {
      type: 'object',
      properties: {
        query: str('Keywords, such as "isolate agent" or "exclusions"'),
        tag: str('Exact API tag, such as Threats or Agents'),
        method: { type: 'string', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], description: 'HTTP method' },
        path: str('Substring of the endpoint path'),
        param: str('Substring of a query or path parameter name'),
        field: str('Substring of a request-body field path'),
        limit: { type: 'integer', minimum: 1, maximum: 100, description: 'Most results to return, default 30' },
      },
    },
    toArgs: (a) => [
      ...(a.query ? [String(a.query)] : []),
      ...flag('--tag', a.tag), ...flag('--method', a.method), ...flag('--path', a.path),
      ...flag('--param', a.param), ...flag('--field', a.field),
      ...flag('--limit', a.limit != null ? String(a.limit) : undefined), '--json',
    ],
  },
  {
    name: 's1_api_describe_endpoint',
    script: 'mgmt-console-api/describe_endpoint.py',
    description: 'Describe one SentinelOne Management Console REST API operation from the bundled API spec: its parameters, request body fields and response. '
      + 'Use it to build a correct s1_api_* call after s1_api_search_endpoints found the endpoint.',
    inputSchema: {
      type: 'object',
      properties: {
        method: { type: 'string', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], description: 'HTTP method' },
        path: str('Endpoint path, such as /web/api/v2.1/agents/actions/disconnect'),
      },
      required: ['method', 'path'],
    },
    toArgs: (a) => [String(a.method).toUpperCase(), String(a.path), '--json'],
  },
  {
    name: 'ha_find_action',
    script: 'hyperautomation/find_action.py',
    description: 'Search the SentinelOne Hyperautomation action library (and, with templates, the marketplace workflow templates) for the actions a workflow needs, '
      + 'with their integration, action id, URL and payload. Use it while designing a Hyperautomation workflow.',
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
    toArgs: (a) => [
      ...(Array.isArray(a.terms) ? a.terms.map(String) : []),
      ...flag('--integration', a.integration), ...flag('--id', a.actionId),
      ...(a.templates ? ['--templates'] : []), ...(a.listIntegrations ? ['--list-integrations'] : []),
      ...flag('--limit', a.limit != null ? String(a.limit) : undefined), '--json',
    ],
  },
  {
    name: 'sdl_dashboard_check',
    script: 'sdl-dashboard/panel_safety_check.py',
    description: 'Check a Singularity Data Lake dashboard JSON for panel definitions known to render blank, time out or error, before deploying it with sdl_create_dashboard or sdl_put_file. '
      + 'Returns each finding with its rule id and the fix. Pass siteId when the dashboard is deployed to a site.',
    inputSchema: {
      type: 'object',
      properties: {
        dashboard: str('The dashboard JSON (as text)'),
        siteId: str('Site the dashboard is deployed to; enables the check that every query is site-scoped'),
        allowAccountScopeQueries: { type: 'boolean', description: 'Deployed at a site but deliberately querying account-wide (only when the user asked for it)' },
        ignore: str('Comma-separated rule ids to skip'),
      },
      required: ['dashboard'],
    },
    files: (a) => [{ name: 'dashboard.json', content: typeof a.dashboard === 'string' ? a.dashboard : JSON.stringify(a.dashboard) }],
    toArgs: (a) => ['dashboard.json', ...flag('--site-id', a.siteId), ...(a.allowAccountScopeQueries ? ['--allow-account-scope-queries'] : []),
      ...flag('--ignore', a.ignore)],
    findingsExit: 1,
  },
];

function flag(name, value) {
  return value === undefined || value === null || value === '' ? [] : [name, String(value)];
}

/** The extra tools' definitions, minus those whose script this server cannot run. */
export function extraTools(env = process.env) {
  const can = new Set(runnableScripts(env).map(s => s.id));
  if (can.size === 0) return [];
  return TOOL_DEFS
    .filter(t => t.script === null || can.has(t.script))
    .map(({ name, description, inputSchema }) => ({ name, description, inputSchema, annotations: { readOnlyHint: true, openWorldHint: false } }));
}

export const EXTRA_TOOL_NAMES = new Set(TOOL_DEFS.map(t => t.name));

function errorResult(message) {
  return { content: [{ type: 'text', text: `Error: ${message}` }], isError: true };
}

/** Handle tools/call for one of the extra tools. Returns an MCP tool result. */
export async function callExtraTool(name, args = {}, { env = process.env } = {}) {
  const def = TOOL_DEFS.find(t => t.name === name);
  if (!def) return errorResult(`Unknown tool ${name}`);
  try {
    if (def.script === null) {
      if (!args.script || args.script === 'list') return listContent(env);
      return toMcpContent(await runScript(args, { env }));
    }
    const run = await runScript({ script: def.script, args: def.toArgs(args), files: def.files ? def.files(args) : [] }, { env });
    const result = toMcpContent(run);
    // A linter that found problems exits 1 with its findings on stdout: that is a result, not a failure.
    if (def.findingsExit && run.exitCode === def.findingsExit && run.stdout) result.isError = false;
    return result;
  } catch (e) {
    if (e instanceof ScriptError) return errorResult(e.message);
    throw e;
  }
}
