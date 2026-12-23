// npm run doctor             checks your LOCAL database
// npm run doctor -- --remote checks the Cloudflare database
// It only reads. It prints the email of administrators, never passwords.
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';

const target = process.argv.includes('--remote') ? '--remote' : '--local';

function query(statements) {
  const file = '.doctor.sql';
  fs.writeFileSync(file, statements.join('\n'));
  const r = spawnSync('npx', ['wrangler', 'd1', 'execute', 'scamcheck-db', target, '--json', '--file=' + file],
    { encoding: 'utf8', shell: process.platform === 'win32' });
  try { fs.unlinkSync(file); } catch (_) {}
  const out = r.stdout || '';
  try { return { sets: JSON.parse(out.slice(out.indexOf('['), out.lastIndexOf(']') + 1)) }; }
  catch (_) {
    return { error: ((r.stderr || '') + out).split('\n').filter((l) => l.trim() && !l.includes('ENOTFOUND')).slice(-6).join('\n') };
  }
}

const problems = [];
const ok = (m) => console.log('  OK       ' + m);
const no = (m, fix) => { console.log('  PROBLEM  ' + m); problems.push(fix); };
console.log('Checking the ' + (target === '--local' ? 'local' : 'Cloudflare') + ' database...\n');

const first = query([
  "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY name;",
  "SELECT name FROM pragma_table_info('users');",
  "SELECT name FROM pragma_table_info('sessions');"
]);
if (first.error) {
  console.log('Could not read the database. Message from the tool:\n' + first.error);
  console.log('\nFIX: stop the app (Ctrl+C), then run:  npm run reset:local');
  process.exit(1);
}
const names = (i) => (first.sets[i].results || []).map((x) => x.name);
const tables = names(0), ucols = names(1), scols = names(2);
for (const t of ['users', 'sessions', 'login_attempts', 'audit_log', 'check_events'])
  tables.includes(t) ? ok('table "' + t + '" exists') : no('table "' + t + '" is missing (this is an old database)', 'reset');
if (tables.includes('users')) ucols.includes('role') ? ok('users has a role column') : no('users has no role column (this is an old database)', 'reset');
if (tables.includes('sessions')) scols.includes('last_seen') ? ok('sessions has a last_seen column') : no('sessions has no last_seen column (this is an old database)', 'reset');

if (ucols.includes('role')) {
  const second = query([
    "SELECT username FROM users WHERE role = 'admin';",
    'SELECT COUNT(*) AS n FROM users;'
  ]);
  if (second.error) no('could not read the accounts', 'reset');
  else {
    const admins = (second.sets[0].results || []).map((x) => x.username);
    admins.length ? ok('administrator account(s): ' + admins.join(', ')) : no('there is NO administrator account in this database', 'admin');
    ok('accounts in total: ' + ((second.sets[1].results[0] || {}).n ?? 0));
  }
}

console.log('');
if (!problems.length) { console.log('Everything looks correct.'); process.exit(0); }
if (problems.includes('reset')) console.log('FIX: stop the app (Ctrl+C), then run:  npm run reset:local   (this clears local accounts and history)');
else if (problems.includes('admin')) console.log('FIX: put ADMIN_EMAIL and ADMIN_PASSWORD in .env, then run:  npm run admin:local');
process.exit(1);
