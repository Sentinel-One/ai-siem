#!/usr/bin/env node
/**
 * s1-secops-mcp over HTTPS: the MCP Streamable HTTP transport for Microsoft Copilot Studio,
 * GitHub Copilot in VS Code and any other remote MCP client.
 *
 * The tools, guardrails (read-only gate, scope guard, PowerQuery lint, metering exclusion,
 * redaction) and the dispatcher are the shared s1-secops-mcp code in ../lib, unchanged.
 * This file only adds the network front end. Configuration: see docs/remote-server.md.
 *
 *   node http/index.js            start the server
 *   node http/index.js --check    validate the configuration and exit
 */

import { readFileSync } from 'node:fs';
import { createServer as createHttp } from 'node:http';
import { createServer as createHttps } from 'node:https';
import { loadConfig, isLoopback } from './lib/config.js';
import { loadSecretsFile } from './lib/secrets-file.js';

function fatal(msg) {
  process.stderr.write(`[s1-secops-mcp-http] ${msg}\n`);
  process.exit(2);
}

// The OS keychain is a desktop feature. On a server, credentials come from the environment
// (Azure Container Apps maps Key Vault secrets to environment variables) or from a mounted
// secrets file (S1_SECRETS_FILE), which keeps them out of `docker inspect`.
if (process.env.S1_KEYCHAIN === undefined) process.env.S1_KEYCHAIN = 'off';
// Second layer of the no-server-files policy (the first is in lib/remote-policy.js): with
// S1_IN_CONTAINER=1 and no S1_OUTPUT_DIRS, the shared code has no folder it may read or write.
process.env.S1_IN_CONTAINER = '1';
delete process.env.S1_OUTPUT_DIRS;
if (process.env.S1_SECRETS_FILE) {
  try {
    const n = loadSecretsFile(process.env.S1_SECRETS_FILE);
    process.stderr.write(`[s1-secops-mcp-http] Read ${n} value(s) from S1_SECRETS_FILE.\n`);
  } catch (e) { fatal(`S1_SECRETS_FILE: ${e.message}`); }
}

let cfg;
try { cfg = loadConfig(); } catch (e) { fatal(`configuration error: ${e.message}`); }
for (const w of [...cfg.audit.warnings, ...cfg.warnings]) process.stderr.write(`[s1-secops-mcp-http] WARNING: ${w}\n`);

const { createHandler, createToolFilter, listedExtraTools } = await import('./lib/mcp-http.js');
const { pythonSupport } = await import('./lib/script-runner.js');
const { EXTRA_TOOL_NAMES } = await import('./lib/skill-tools.js');
const { SERVER_INFO, ALL_TOOLS, isListed } = await import('../lib/server-core.js');
const { modeSummary } = await import('../lib/access.js');
const { hasS1Creds } = await import('../lib/credentials.js');

if (process.argv.includes('--check')) {
  process.stdout.write('configuration ok\n');
  process.exit(0);
}

// The audit trail: one OCSF record per MCP message on stdout, and to the AI SIEM over HEC when
// configured (lib/audit.js, docs/audit-trail.md). MCP_AUDIT=false turns it off.
let audit = null;
if (cfg.audit.enabled) {
  const { createAudit } = await import('./lib/audit.js');
  audit = createAudit(cfg, { serverName: SERVER_INFO.name });
}

const handler = createHandler(cfg, { audit });
const tls = cfg.tlsCert ? { cert: readFileSync(cfg.tlsCert), key: readFileSync(cfg.tlsKey) } : null;
const server = tls ? createHttps(tls, handler) : createHttp(handler);
server.requestTimeout = cfg.requestTimeoutMs;
if (cfg.maxConnections > 0) server.maxConnections = cfg.maxConnections;
server.headersTimeout = 20000;
server.keepAliveTimeout = 65000;
let open = 0;
server.on('request', (_req, res) => { open += 1; res.on('close', () => { open -= 1; }); });

server.listen(cfg.port, cfg.host, () => {
  const visible = createToolFilter(cfg);
  const extras = listedExtraTools(cfg);
  const listed = ALL_TOOLS.filter(isListed).filter(t => visible(t.name, { canWrite: true })).length + extras.length;
  const mode = modeSummary();
  const log = (s) => process.stderr.write(`[s1-secops-mcp-http] ${s}\n`);
  log(`${SERVER_INFO.name} ${SERVER_INFO.version} on ${tls ? 'https' : 'http'}://${cfg.host}:${cfg.port}${cfg.path} (node ${process.version})`);
  log(`Auth: ${cfg.auth}${cfg.auth === 'entra' ? ` (tenant ${cfg.entra.tenantId})` : ''}. Read-only: ${mode.readOnly}. Tools listed: ${listed} of ${ALL_TOOLS.length + EXTRA_TOOL_NAMES.size}.`);
  const py = pythonSupport();
  log(cfg.skillScripts
    ? `Skill scripts: ${py.available ? `Python ${py.version}${py.reports ? ', with the document libraries' : ', without the document libraries'}` : 'off, no Python 3.10+ found'}.`
    : 'Skill scripts: off (MCP_SKILL_SCRIPTS=false).');
  log(`S1 credentials: ${hasS1Creds() ? 'present' : 'MISSING (set S1_CONSOLE_URL and S1_CONSOLE_API_TOKEN)'}`);
  if (!tls && !isLoopback(cfg.host)) log('TLS is expected to terminate in front of this container (for example Azure Container Apps ingress).');
  log(audit
    ? `Audit trail: stdout${cfg.audit.siem === 'on' ? ` and AI SIEM (${cfg.audit.hecHost}, data source "${cfg.audit.dataSourceName}")` : ' only (AI SIEM not configured)'}; fail mode ${cfg.audit.failMode}; delivery ${cfg.audit.delivery}; arguments ${cfg.audit.argsMode}.`
    : 'Audit trail: off (MCP_AUDIT=false).');
  audit?.start({ read_only: mode.readOnly, tools_listed: listed });
});

// Shutdown: stop taking connections, let requests in flight finish (MCP_AUDIT_DRAIN_MS), record
// stop, send the audit queue and wait for stdout (MCP_AUDIT_SHUTDOWN_MS), then exit. With the
// default budgets the hard exit is at 9.5 s, inside the shortest platform grace period (Cloud Run,
// 10 s). Larger budgets move it to their sum plus 0.5 s; config.js warns when they do.
const HARD_EXIT_MS = Math.max(9500, cfg.audit.drainMs + cfg.audit.shutdownMs + 500);
let stopping = false;
async function shutdown() {
  if (stopping) return;
  stopping = true;
  setTimeout(() => process.exit(0), HARD_EXIT_MS).unref();
  server.close();
  server.closeIdleConnections?.();
  if (audit) {
    const until = Date.now() + cfg.audit.drainMs;
    while (open > 0 && Date.now() < until) await new Promise(r => setTimeout(r, 50));
    audit.stop({ open });
    const r = await audit.close(cfg.audit.shutdownMs);
    if (r.remaining) process.stderr.write(`[s1-secops-mcp-http] audit: ${r.remaining} record(s) not acknowledged by the AI SIEM at shutdown (they are on stdout).\n`);
  } else {
    const until = Date.now() + 3000;
    while (open > 0 && Date.now() < until) await new Promise(r => setTimeout(r, 50));
  }
  process.exit(0);
}
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { shutdown(); });
