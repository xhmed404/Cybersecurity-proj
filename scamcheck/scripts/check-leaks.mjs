// npm run check: makes sure no value from .env appears in files that get published or bundled.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { readEnv, isReal, LEAK_NAMES } from './env.mjs';

const env = readEnv('.env');
if (!env) { console.error('No .env file found.'); process.exit(1); }
const secrets = LEAK_NAMES.map((n) => [n, env[n]]).filter(([, v]) => isReal(v));
let problems = 0;

function walk(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]);
}
for (const f of [...walk('public'), ...walk('functions')]) {
  const text = fs.readFileSync(f, 'utf8');
  for (const [n, v] of secrets) if (text.includes(v)) { console.error('LEAK: the value of ' + n + ' appears in ' + f); problems++; }
}
if (fs.existsSync('public/.env') || fs.existsSync('public/.dev.vars')) { console.error('LEAK: a secrets file is inside public/'); problems++; }

const tracked = spawnSync('git', ['ls-files', '--error-unmatch', '.env'], { stdio: 'ignore' });
if (tracked.status === 0) { console.error('WARNING: .env is tracked by git. Remove it with: git rm --cached .env'); problems++; }

console.log(problems ? problems + ' problem(s) found.' : 'OK: no keys found in public/ or functions/, and .env is not tracked.');
process.exit(problems ? 1 : 0);
