// npm run admin:local / npm run admin:remote
// Creates (or updates) the administrator account from ADMIN_EMAIL and ADMIN_PASSWORD in .env.
// The password is hashed here and only the hash is sent to the database.
import fs from 'node:fs';
import crypto from 'node:crypto';
import { readEnv, npx } from './env.mjs';

const target = process.argv.includes('--remote') ? '--remote' : '--local';
const env = readEnv('.env');
if (!env) { console.error('No .env file found. Copy .env.example to .env first.'); process.exit(1); }

const email = String(env.ADMIN_EMAIL || '').trim().toLowerCase();
const password = env.ADMIN_PASSWORD || '';
if (!email || !password || /^(your-|paste-|choose-)/i.test(password)) {
  console.error('Add ADMIN_EMAIL and ADMIN_PASSWORD to your .env file first.');
  process.exit(1);
}

// The same rules the website enforces.
const EMAIL_RE = /^[a-z0-9._%+'-]{1,64}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const problem =
  (email.length > 254 || email.includes('..') || !EMAIL_RE.test(email)) ? 'ADMIN_EMAIL is not a valid email address.' :
  password.length < 12 ? 'ADMIN_PASSWORD must be at least 12 characters.' :
  password.length > 128 ? 'ADMIN_PASSWORD is too long (128 characters maximum).' :
  !(/[a-z]/.test(password) && /[A-Z]/.test(password) && /[0-9]/.test(password) && /[^A-Za-z0-9]/.test(password))
    ? 'ADMIN_PASSWORD needs an uppercase letter, a lowercase letter, a number and a symbol.' :
  (email.split('@')[0].length >= 4 && password.toLowerCase().includes(email.split('@')[0]))
    ? 'ADMIN_PASSWORD must not contain the part of your email before the @.' : null;
if (problem) { console.error(problem); process.exit(1); }

const ITER = 100000; // must match the server
const salt = crypto.randomBytes(16);
const hash = crypto.pbkdf2Sync(password, salt, ITER, 32, 'sha256');
const stored = `pbkdf2$${ITER}$${salt.toString('base64')}$${hash.toString('base64')}`;

const q = (v) => "'" + String(v).replace(/'/g, "''") + "'";
const sql =
  `INSERT INTO users (username, password_hash, role, created_at) VALUES (${q(email)}, ${q(stored)}, 'admin', ${Date.now()})\n` +
  `ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, role = 'admin';\n` +
  `DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = ${q(email)});\n`;

const file = '.admin-seed.sql';
fs.writeFileSync(file, sql, { mode: 0o600 });
let status = 1;
try {
  status = npx(['wrangler', 'd1', 'execute', 'scamcheck-db', target, '--file=' + file]).status;
} finally {
  try { fs.unlinkSync(file); } catch (_) {}
}
if (status !== 0) { console.error('Could not create the administrator. See the message above.'); process.exit(1); }
console.log('Administrator ready: ' + email + (target === '--local' ? ' (local database)' : ' (Cloudflare database)'));
console.log('Tip: now delete the ADMIN_PASSWORD line from .env so the password is not left on disk.');
