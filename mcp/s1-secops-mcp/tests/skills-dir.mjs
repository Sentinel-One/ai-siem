// The skill folders that ship with this server: beside s1-secops-mcp/ in this repository or, in the
// ai-siem layout, under plugins/s1-secops-skills/skills/. The same search as lib/script-runner.js,
// without S1_SKILLS_DIR, so the parity tests always read the skills in this checkout.
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const SOURCE = resolve(HERE, '../..');
const AISIEM = resolve(HERE, '../../../plugins/s1-secops-skills/skills');

export const SKILLS_DIR = [SOURCE, AISIEM].find(d => existsSync(join(d, 'powerquery', 'SKILL.md'))) || SOURCE;
// True in this repository's layout, where the fixture generators can also rebuild their corpus.
export const SOURCE_LAYOUT = SKILLS_DIR === SOURCE;
