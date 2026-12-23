// npm run secrets: sends the values in .env to Cloudflare as encrypted secrets.
// Values travel through stdin, so they never appear in the command line or in logs.
import { readEnv, isReal, NAMES, npx } from './env.mjs';

const arg = process.argv.find((a) => a.startsWith('--project='));
const project = arg ? arg.split('=')[1] : 'scamcheck';
const dry = process.argv.includes('--dry-run');

const env = readEnv('.env');
if (!env) { console.error('No .env file found. Copy .env.example to .env first.'); process.exit(1); }
const todo = NAMES.filter((n) => isReal(env[n]));
if (!todo.length) { console.error('No real values found in .env.'); process.exit(1); }

for (const n of todo) {
  if (dry) { console.log('Would upload ' + n); continue; }
  console.log('Uploading ' + n + ' ...');
  const r = npx(['wrangler', 'pages', 'secret', 'put', n, '--project-name', project], env[n] + '\n');
  if (r.status !== 0) { console.error('Upload failed for ' + n); process.exit(1); }
}
console.log(dry ? 'Dry run only. Nothing was uploaded.' : 'Done. Deploy again so the secrets take effect.');
