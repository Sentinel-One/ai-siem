#!/usr/bin/env node
/**
 * SentinelOne MCP Server
 *
 * Implements the Model Context Protocol over stdio, using raw JSON-RPC 2.0.
 * No required runtime dependencies (optional: @napi-rs/keyring, used for the
 * Windows Credential Manager).
 *
 * Exposes 77 tools across PowerQuery, Mgmt Console REST, UAM, Purple AI, SDL API,
 * Hyperautomation, UAM Ingest, Detection as Code, Asset Inventory, Case Management, Detection Lab and built-in threat intelligence (VirusTotal and Shodan
 * tools are listed only when their keys are set); plus 2 resources and 2 prompts.
 *
 * Credentials come from environment variables, then the OS keychain. There is
 * no file fallback. Store them once with `s1-secops-mcp setup`.
 *
 * This entry point is the stdio transport. The same tools over MCP Streamable HTTP
 * are served by http/index.js (the image's `serve` command; docs/remote-server.md).
 */

import { dispatch, SERVER_INFO, ALL_TOOLS, isListed } from './lib/server-core.js';
import { getCreds, hasS1Creds, hasSdlCreds, loadCredentials } from './lib/credentials.js';
import { hasHecCreds } from './lib/uam-ingest.js';
import { runCli, SUBCOMMANDS } from './lib/cli.js';
import { redact } from './lib/redact.js';
import { modeSummary } from './lib/access.js';

function log(...args) {
  process.stderr.write(redact('[s1-secops-mcp] ' + args.join(' ')) + '\n');
}

function printHelp() {
  process.stdout.write(`\
s1-secops-mcp ${SERVER_INFO.version}

USAGE
  s1-secops-mcp                       Run the MCP server on stdio (what MCP clients launch)
  s1-secops-mcp setup  [options]      Store credentials in the OS keychain
  s1-secops-mcp status [--profile P]  Show where each value comes from (secrets masked)
  s1-secops-mcp forget [options]      Remove stored credentials
  s1-secops-mcp exec   [--profile P] -- <command> [args...]
                                      Run another MCP server you installed yourself
                                      (e.g. the official purple-mcp) with the keychain
                                      values in its environment

SETUP OPTIONS
  --profile <name>        Keychain profile (default: "default", or S1_PROFILE)
  --name <NAME>           Only this value
  --import-json <file>    Migrate an old credentials.json into the keychain,
                          then delete the file yourself

  setup prompts without echo on a terminal. Without a terminal it reads
  NAME=value lines from stdin. Secrets are never taken as arguments.

OPTIONS
  -h, --help              Show this help.
  -v, --version           Show server version.

CREDENTIALS (environment variables override the keychain, per value)
  S1_CONSOLE_URL                     Console URL, e.g. https://usea1-acme.sentinelone.net
  S1_CONSOLE_API_TOKEN               Mgmt Console API token. Required for most tools.
  S1_HEC_INGEST_URL                  HEC ingest host for uam_ingest_alert, uam_post_alert, hec_ingest
  S1_HEC_TOKEN                       SDL Log Write Key, for hec_ingest only
  S1_SCOPE                           Default S1-Scope for SDL requests
  VIRUSTOTAL_API_KEY                 Optional. Enables the built-in ti_vt_* tools
  SHODAN_API_KEY                     Optional. Enables the built-in ti_shodan_* tools

OTHER ENVIRONMENT
  S1_READ_ONLY            Read-only mode, default true. Tools that change the tenant are
                          refused unless this is set to false. See docs/read-only.md.
  S1_PROFILE              Keychain profile to read (default "default")
  S1_KEYCHAIN=off         Do not use the OS keychain (environment variables only)
  S1_KEYCHAIN_BACKEND     Force a backend: macos | linux | native
  S1_OUTPUT_DIRS          Directories outputFile may write to (default: home and temp)
  S1_CLAUDE_MD_PATH       Absolute path to CLAUDE.md for the soc_analyst prompt

KEYCHAIN
  macOS: login keychain via /usr/bin/security. Linux: Secret Service via secret-tool
  (needs a D-Bus session and an unlocked keyring; on headless hosts use environment
  variables). Windows: Credential Manager via the optional @napi-rs/keyring package.
  Items: service "sentinelone-mcp", account "<profile>:<NAME>".
`);
}

async function main() {
  const argv = process.argv.slice(2);
  const first = argv[0];

  if (first === '-h' || first === '--help' || first === 'help') { printHelp(); process.exit(0); }
  if (first === '-v' || first === '--version') { process.stdout.write(`${SERVER_INFO.version}\n`); process.exit(0); }

  if (first && SUBCOMMANDS.has(first)) {
    process.exit(await runCli(first, argv.slice(1)));
  }

  // This entry point serves stdio only. Fail loudly instead of silently starting on stdio when
  // a config asks for HTTP here: HTTP is a separate entry point with its own authentication.
  const HTTP_HINT = 'For MCP over HTTP, run the image with the `serve` command, or `node http/index.js` (docs/remote-server.md).';
  const transportIdx = argv.indexOf('--transport');
  if (transportIdx !== -1 && argv[transportIdx + 1] && argv[transportIdx + 1] !== 'stdio') {
    process.stderr.write(`This entry point runs on stdio only. ${HTTP_HINT}\n`);
    process.exit(2);
  }
  if ((process.env.MCP_TRANSPORT || 'stdio') !== 'stdio') {
    process.stderr.write(`MCP_TRANSPORT is set to a non-stdio value; this entry point runs on stdio only. ${HTTP_HINT}\n`);
    process.exit(2);
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--transport') { i++; continue; }
    process.stderr.write(`Unknown argument: ${a}\nRun with --help for usage.\n`);
    process.exit(2);
  }

  log(`Starting ${SERVER_INFO.name} v${SERVER_INFO.version} (node ${process.version})`);

  // With S1_SECRETS_STDIN=1 the credentials arrive as the first stdin lines, so report
  // them once the transport has read that preamble.
  const secretsPreamble = process.env.S1_SECRETS_STDIN === '1';
  const { startStdio } = await import('./lib/stdio-transport.js');
  await startStdio(dispatch, { secretsPreamble, onReady: startupReport });
}

function startupReport() {
  const creds = getCreds();
  const { keychain } = loadCredentials();
  log(`Credentials:  env, then keychain (${keychain.backend}${keychain.error ? ': unavailable, ' + keychain.error : ''})`);
  log(`S1 Mgmt API:  ${hasS1Creds() ? 'configured (' + creds.S1_CONSOLE_URL + ')' : 'NOT configured (run `s1-secops-mcp setup`)'}`);
  log(`SDL API:      ${hasSdlCreds() ? 'configured (' + creds.S1_CONSOLE_URL + '/sdl)' : 'NOT configured'}`);
  log(`UAM Ingest:   ${hasHecCreds() ? 'configured (' + creds.S1_HEC_INGEST_URL + ')' : 'NOT configured (S1_HEC_INGEST_URL missing)'}`);
  log(`Threat intel: Purple AI ${hasS1Creds() ? 'on' : 'off (no console token)'}, VirusTotal ${creds.VIRUSTOTAL_API_KEY ? 'on' : 'off (no VIRUSTOTAL_API_KEY)'}, Shodan ${creds.SHODAN_API_KEY ? 'on' : 'off (no SHODAN_API_KEY)'}`);
  log(`Tools:        ${ALL_TOOLS.filter(isListed).length} listed (${ALL_TOOLS.length} registered)`);
  const mode = modeSummary();
  if (mode.readOnly) {
    log(`Mode:         READ-ONLY (${mode.setting}). Tools that change the tenant are refused; set S1_READ_ONLY=false (launcher: install --read-write) to allow them.`);
  } else {
    log(`Mode:         WRITE ENABLED (${mode.setting}).`);
    log('NOTICE: write actions change your SentinelOne tenant and run as the user that owns this token; each one is recorded in this log. Use a least-privilege service user. See docs/read-only.md.');
  }
  if (mode.tokenExpiresInDays !== null && mode.tokenExpiresInDays < 0) {
    log(`WARNING: the console API token expired on ${mode.tokenExpires}. Generate a new token and run setup again.`);
  } else if (mode.tokenExpiresInDays !== null && mode.tokenExpiresInDays <= 7) {
    log(`WARNING: the console API token expires in ${mode.tokenExpiresInDays} day(s), on ${mode.tokenExpires}.`);
  }
}

main().catch(e => {
  process.stderr.write(redact(`Fatal: ${e.message}\n${e.stack}`) + '\n');
  process.exit(1);
});
