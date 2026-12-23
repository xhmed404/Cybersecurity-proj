// npm run dev: reads .env, starts the local site, and cleans up afterwards.
import fs from 'node:fs';
import { spawn } from 'node:child_process';
import { readEnv, isReal, NAMES } from './env.mjs';

const env = readEnv('.env');
if (!env) {
  console.error('No .env file found. Copy .env.example to .env and add your keys.');
  process.exit(1);
}
const lines = NAMES.filter((n) => isReal(env[n])).map((n) => `${n}="${env[n].replace(/"/g, '\\"')}"`);
if (!lines.length) console.warn('No real keys found in .env, so live link checks will be skipped.');

// Wrangler reads local secrets from .dev.vars. It is rebuilt from .env each run and deleted on exit.
fs.writeFileSync('.dev.vars', lines.join('\n') + '\n', { mode: 0o600 });
const cleanup = () => { try { fs.unlinkSync('.dev.vars'); } catch (_) {} };

const child = spawn('npx', ['wrangler', 'pages', 'dev', 'public'], {
  stdio: 'inherit',
  shell: process.platform === 'win32'
});
child.on('exit', (code) => { cleanup(); process.exit(code ?? 0); });
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => child.kill(s));
