// Dispatcher for the SentinelOne SecOps MCP image (1.7.10).
//
// The image has no shell, no package manager and no init. This script is the entry point, run by
// the image's node (ENTRYPOINT /nodejs/bin/node):
//
//   s1-secops-mcp | s1    run the MCP server on stdio (the default). The secrets preamble
//                         (S1_SECRETS_STDIN=1) is read by the server itself, see lib/stdio-transport.js
//   serve                 run the same server over MCP Streamable HTTP on MCP_HOST:MCP_PORT
//                         (default 0.0.0.0:8080); see docs/remote-server.md
//   versions              print /etc/sentinelone/versions.json
//   notices               print the third-party notices
//   help                  usage
//   __image_setup         build time only: normalise file modes, write versions.json
//   __image_verify        build time only: crypto, TLS and zlib work, the server loads, a skill
//                         script runs in the sandbox
import { readFileSync, writeFileSync, mkdirSync, readdirSync, statSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const APP = '/app/s1-secops-mcp';
const SERVER = `${APP}/index.js`;
const HTTP_SERVER = `${APP}/http/index.js`;
const VERSIONS = '/etc/sentinelone/versions.json';
const NOTICES = '/usr/share/doc/secops-mcps/THIRD_PARTY_NOTICES.md';

const HELP = `SentinelOne SecOps MCP

Commands:
  s1-secops-mcp     The MCP server on stdio (the default command). PowerQuery,
                    SDL, Mgmt Console REST, UAM, Hyperautomation, Case
                    Management, Purple AI (purple_ai_query), the skills'
                    reference lookups and offline scripts, and built-in
                    threat intelligence:
                    VirusTotal (ti_vt_*) and Shodan (ti_shodan_*), each listed
                    only when its API key is stored
  serve             The same server over MCP Streamable HTTP on port 8080, for
                    remote clients such as Copilot Studio and GitHub Copilot.
                    Needs caller authentication settings (MCP_AUTH); see
                    docs/remote-server.md
  versions          Print what is inside this image as JSON
  notices           Print third-party notices, licenses and service terms

Read-only by default: the server refuses tools that change the tenant
(create, update, delete, ingest, alert status or verdict changes) unless
S1_READ_ONLY=false is set. Launcher: \`install --read-write\`. Write actions
run as the API token's user.

VirusTotal and Shodan lookups go directly to those services under your own
API keys and are subject to their terms. See \`notices\`.

Usage on your machine (recommended): run through the host launcher, which
reads the OS keychain and passes secrets over stdin so they never appear in
\`docker inspect\`:
  s1-secops-mcp-launch.sh setup            # once: store values in the keychain
  s1-secops-mcp-launch.sh s1-secops-mcp    # what the MCP client runs

Manual equivalent (secrets as the first stdin lines, then an empty line):
  docker run -i --rm -e S1_SECRETS_STDIN=1 sentinelone/secops-mcps:<version>

Remote server (one user locally, or a team behind TLS):
  docker run --rm -p 127.0.0.1:8080:8080 --env-file <file> sentinelone/secops-mcps:<version> serve

The image has no shell, no package manager, no npm and no third-party MCP
server.

Reference:
  https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/docs/docker.md
`;

const LEGACY = new Set(['purple-mcp', 'purple', 'virustotal-mcp', 'virustotal', 'vt', 'shodan-mcp', 'shodan']);

/** Build time: a+rX on the server tree, the skills and the docs, then the version manifest. */
function imageSetup() {
  const fix = (p) => {
    const st = statSync(p);
    if (st.isDirectory()) {
      chmodSync(p, 0o755);
      for (const e of readdirSync(p)) fix(join(p, e));
    } else {
      chmodSync(p, (st.mode & 0o111) ? 0o755 : 0o644);
    }
  };
  for (const p of ['/app', '/usr/share/doc/secops-mcps', '/usr/local/lib/s1-secops']) fix(p);
  const env = process.env;
  if (!env.IMAGE_VERSION) throw new Error('IMAGE_VERSION build-arg is required');
  const pkg = JSON.parse(readFileSync(`${APP}/package.json`, 'utf-8'));
  if (env.S1_MCP_VERSION && pkg.version !== env.S1_MCP_VERSION) {
    throw new Error(`S1_MCP_VERSION ${env.S1_MCP_VERSION} does not match package.json ${pkg.version}`);
  }
  if (!process.version.startsWith('v24.')) throw new Error(`base image runs ${process.version}, expected Node 24`);
  const py = spawnSync(env.S1_PYTHON || '/usr/bin/python3', ['-I', '-c', 'import sys; print("%d.%d.%d" % sys.version_info[:3])'], { encoding: 'utf-8' });
  if (py.status !== 0) throw new Error(`python did not start: ${py.stderr}`);
  const manifest = {
    image_version: env.IMAGE_VERSION,
    build_date: env.BUILD_DATE || '',
    vcs_ref: env.VCS_REF || '',
    node: process.version,
    python: py.stdout.trim(),
    base: { python: env.PYTHON_IMAGE || 'cgr.dev/chainguard/python', node: env.NODE_IMAGE || 'gcr.io/distroless/nodejs24-debian13' },
    servers: {
      's1-secops-mcp': {
        source: 'git',
        repo: 'https://github.com/Sentinel-One/ai-siem',
        ref: env.VCS_REF || '',
        path: 'mcp/s1-secops-mcp',
        version: pkg.version,
      },
    },
    modes: ['stdio', 'serve (MCP Streamable HTTP)'],
    builtin_tools: ['purple_ai_query', 'ti_vt_lookup', 'ti_vt_relationship', 'ti_shodan_host', 'ti_shodan_dns', 'skill_script_run'],
    shell: false,
    npm: false,
  };
  mkdirSync('/etc/sentinelone', { recursive: true });
  writeFileSync(VERSIONS, JSON.stringify(manifest, null, 2) + '\n', { mode: 0o644 });
  process.stdout.write(`image setup ok: ${env.IMAGE_VERSION}, server ${pkg.version}, node ${process.version}, python ${manifest.python}\n`);
}

/** Build time, after setup: crypto, TLS and zlib work, every server module loads, a script runs. */
async function imageVerify() {
  const zlib = await import('node:zlib');
  const crypto = await import('node:crypto');
  const tls = await import('node:tls');
  await import('node:https');
  if (zlib.gunzipSync(zlib.gzipSync('ok')).toString() !== 'ok') throw new Error('zlib round trip failed');
  crypto.createHash('sha256').update('x').digest('hex');
  crypto.randomUUID();
  tls.createSecureContext();
  if (tls.rootCertificates.length < 50) throw new Error('bundled root certificates missing');
  for (const m of ['lib/server-core.js', 'tools/skills.js', 'http/lib/mcp-http.js', 'http/lib/audit.js', 'http/lib/config.js']) await import(`${APP}/${m}`);
  const v = spawnSync(process.execPath, [SERVER, '--version'], { encoding: 'utf-8' });
  if (v.status !== 0) throw new Error(`server --version failed: ${v.stderr}`);
  const runner = await import(`${APP}/lib/script-runner.js`);
  const run = await runner.runScript({ script: 'hyperautomation/find_action.py', args: ['--list-integrations'] });
  if (run.exitCode !== 0) throw new Error(`skill script failed in the sandbox: ${run.stderr}`);
  const { skillScriptsAvailable } = await import(`${APP}/tools/skills.js`);
  if (!skillScriptsAvailable()) throw new Error('skill_script_run would not be listed in this image');
  process.stdout.write(`image verify ok: node ${process.version} (openssl ${process.versions.openssl}, zlib ${process.versions.zlib} built in), server ${v.stdout.trim()}, skill scripts run\n`);
}

/** Run a server entry point as if node had started it with these arguments. */
async function runServer(entry, args) {
  process.argv = [process.argv[0], entry, ...args];
  await import(entry);
}

const [cmd = 's1-secops-mcp', ...rest] = process.argv.slice(2);

switch (cmd) {
  case 's1-secops-mcp':
  case 's1':
    await runServer(SERVER, rest);
    break;
  case 'serve':
  case 'http':
    await runServer(HTTP_SERVER, rest);
    break;
  case 'versions':
  case 'version':
    process.stdout.write(readFileSync(VERSIONS, 'utf-8'));
    break;
  case 'notices':
  case 'licenses':
  case 'license':
    process.stdout.write(readFileSync(NOTICES, 'utf-8'));
    break;
  case 'help':
  case '--help':
  case '-h':
    process.stdout.write(HELP);
    break;
  case '__image_setup':
    imageSetup();
    break;
  case '__image_verify':
    await imageVerify();
    break;
  default:
    if (LEGACY.has(cmd)) {
      process.stderr.write(`entrypoint: '${cmd}' is not part of this image. Purple AI (purple_ai_query), VirusTotal (ti_vt_*) and Shodan (ti_shodan_*) are built-in tools of s1-secops-mcp. Run 's1-secops-mcp-launch.sh install' again to update your MCP client config, then restart the client. To run another MCP server, install it from its official source: see docs/connect-optional-tools.md.\n`);
      process.exit(78);
    }
    process.stderr.write(`entrypoint: unknown command '${cmd}'\nvalid: s1-secops-mcp, serve, versions, notices, help\n`);
    process.exit(64);
}
