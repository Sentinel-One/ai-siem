// The tool reference (docs/mcp-tools.md) must match the registered tools: every tool has its own
// entry, every entry names a registered tool, the access table matches the server's Read,
// Conditional and Write classes, and
// every argument of the newest tools, and of the remote edition's extra tools, is described. The
// remote edition's extra tools (http/lib/skill-tools.js) have entries of their own. The file sits at docs/ in the
// source repo and at plugins/s1-secops-skills/docs/ in ai-siem; the test reads whichever exists.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ALL_TOOLS } from '../lib/server-core.js';
import { READ_TOOLS, WRITE_TOOLS, CONDITIONAL_TOOLS } from '../lib/access.js';
import { TOOL_DEFS as REMOTE_TOOLS } from '../http/lib/skill-tools.js';

const here = dirname(fileURLToPath(import.meta.url));
const DOC = [
  resolve(here, '../../docs/mcp-tools.md'),
  resolve(here, '../../../plugins/s1-secops-skills/docs/mcp-tools.md'),
].find(existsSync);

const names = ALL_TOOLS.map(t => t.name);
const remoteNames = REMOTE_TOOLS.map(t => t.name);
const documented = [...names, ...remoteNames];

test('docs/mcp-tools.md is present in this layout', { skip: DOC ? false : 'no docs tree beside the package' }, () => {
  assert.ok(DOC);
});

test('every registered tool has its own entry, and every entry is a registered tool', { skip: !DOC }, () => {
  const doc = readFileSync(DOC, 'utf8');
  const entries = [...doc.matchAll(/^\*\*`([a-z0-9_]+)`\*\*/gm)].map(m => m[1]);
  assert.deepEqual(documented.filter(n => !entries.includes(n)), [], 'tools with no entry');
  assert.deepEqual(entries.filter(e => !documented.includes(e)), [], 'entries for tools that do not exist');
  assert.equal(new Set(entries).size, entries.length, 'a tool has two entries');
});

test('the access table lists exactly the tools the server classes as Read, Conditional and Write', { skip: !DOC }, () => {
  const doc = readFileSync(DOC, 'utf8');
  const row = tier => doc.split('\n').find(l => l.startsWith(`| ${tier} |`));
  const toolsIn = line => [...line.matchAll(/`([a-z0-9_]+)`/g)].map(m => m[1]).filter(n => names.includes(n));
  for (const [tier, set] of [['Read', READ_TOOLS], ['Write', WRITE_TOOLS], ['Conditional', CONDITIONAL_TOOLS]]) {
    const line = row(tier);
    assert.ok(line, `no ${tier} row in the access table`);
    assert.deepEqual([...new Set(toolsIn(line))].sort(), [...set].filter(n => names.includes(n)).sort(), `${tier} row`);
    const count = (line.match(/\((\d+)\)\s*\|\s*$/) || [])[1];
    if (count !== undefined) assert.equal(Number(count), [...set].filter(n => names.includes(n)).length, `the (N) count on the ${tier} row`);
  }
});

test('every argument of the tools added in this release is described', { skip: !DOC }, () => {
  const doc = readFileSync(DOC, 'utf8');
  for (const name of ['powerquery_lint', 'sdl_parser_lint', 'sdl_dashboard_validate', 'detection_prove', ...remoteNames]) {
    const tool = [...ALL_TOOLS, ...REMOTE_TOOLS].find(t => t.name === name);
    assert.ok(tool, `${name} is registered`);
    const start = doc.indexOf(`**\`${name}\`**`);
    const next = doc.slice(start + 4).search(/\n\*\*`[a-z0-9_]+`\*\*|\n#{2,3} /);
    const entry = next < 0 ? doc.slice(start) : doc.slice(start, start + 4 + next);
    const missing = Object.keys(tool.inputSchema?.properties || {})
      .filter(p => !['scope', 'outputFile', 'overwrite'].includes(p) && !new RegExp('`' + p + '(`|:)').test(entry));
    assert.deepEqual(missing, [], `${name} arguments not described in its entry`);
  }
});
