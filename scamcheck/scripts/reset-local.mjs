// npm run reset:local
// Rebuilds your LOCAL database from scratch and creates the administrator from .env.
// This deletes all local accounts and history. Stop the app first (Ctrl+C).
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';

const sh = process.platform === 'win32';
console.log('Resetting the local database...');
fs.rmSync('.wrangler/state', { recursive: true, force: true });

let r = spawnSync('npx', ['wrangler', 'd1', 'execute', 'scamcheck-db', '--local', '--file=schema.sql'], { stdio: 'inherit', shell: sh });
if (r.status !== 0) { console.error('Could not create the tables. See the message above.'); process.exit(1); }

r = spawnSync('node', ['scripts/create-admin.mjs', '--local'], { stdio: 'inherit' });
if (r.status !== 0) process.exit(1);

console.log('\nDone. Start the app with:  npm run dev');
