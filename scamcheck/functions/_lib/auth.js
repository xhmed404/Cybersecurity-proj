// Shared login helpers. This file has no onRequest export, so it is not a route.
const enc = new TextEncoder();
const ITER = 100000; // the maximum Cloudflare Workers allows for PBKDF2
export const SESSION_SECONDS = 12 * 60 * 60;   // absolute limit
export const IDLE_MS = 10 * 60 * 1000;         // signed out after 10 minutes without a request
export const LOG_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

export const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers }
  });

const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const toB64Url = (buf) => toB64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function pbkdf2(password, salt, iterations) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(
    await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256)
  );
}

export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt, ITER);
  return `pbkdf2$${ITER}$${toB64(salt)}$${toB64(hash)}`;
}

export async function verifyPassword(password, stored) {
  const [alg, iter, salt, hash] = String(stored).split('$');
  if (alg !== 'pbkdf2') return false;
  const got = await pbkdf2(password, fromB64(salt), Number(iter));
  const want = fromB64(hash);
  let diff = got.length ^ want.length;
  for (let i = 0; i < got.length; i++) diff |= got[i] ^ (want[i] || 0);
  return diff === 0;
}

// Burn the same time as a real check, so unknown usernames are not revealed by speed.
export async function fakeVerify(password) {
  await pbkdf2(password, new Uint8Array(16), ITER);
}

async function sha256(text) {
  const d = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const COMMON = ['password', 'password1', 'password12', 'password123', 'password1234', '1234567890', '12345678910', 'qwertyuiop',
  'qwerty12345', 'iloveyou123', 'letmein1234', 'administrator', 'welcome123', 'abcdefghij', '0123456789', 'changeme123'];

const EMAIL_RE = /^[a-z0-9._%+'-]{1,64}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// The email is the login name. It is stored in the "username" column.
// Passwords must be strong: 12+ characters with upper and lower case, a number and a symbol.
export function validate(email, password) {
  if (email.length > 254 || email.includes('..') || !EMAIL_RE.test(email)) return 'Please enter a valid email address.';
  if (typeof password !== 'string' || password.length < 12) return 'Password must be at least 12 characters.';
  if (password.length > 128) return 'Password is too long (128 characters maximum).';
  const low = password.toLowerCase();
  if (COMMON.includes(low)) return 'That password is too common. Choose a less guessable one.';
  if (!/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/[0-9]/.test(password) || !/[^A-Za-z0-9]/.test(password))
    return 'Password needs an uppercase letter, a lowercase letter, a number and a symbol.';
  const local = email.split('@')[0];
  if (low === email || (local.length >= 4 && low.includes(local))) return 'Password cannot contain your email name.';
  return null;
}

export const sameOrigin = (request) => request.headers.get('Origin') === new URL(request.url).origin;

export async function createSession(env, userId) {
  const raw = toB64Url(crypto.getRandomValues(new Uint8Array(32)));
  const now = Date.now();
  await env.DB.prepare('INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_seen) VALUES (?, ?, ?, ?, ?)')
    .bind(await sha256(raw), userId, now, now + SESSION_SECONDS * 1000, now)
    .run();
  return raw;
}

// HttpOnly keeps scripts from reading it, SameSite=Strict blocks cross-site use.
export function sessionCookie(raw, request, maxAge) {
  const secure = new URL(request.url).protocol === 'https:' ? 'Secure; ' : '';
  return `sid=${raw}; HttpOnly; ${secure}SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

export function sessionToken(request) {
  const m = (request.headers.get('Cookie') || '').match(/(?:^|;\s*)sid=([A-Za-z0-9_-]{20,})/);
  return m ? m[1] : null;
}

// Returns { id, username, role } for a valid session, otherwise null.
// A session ends after SESSION_SECONDS, or after IDLE_MS without any request.
export async function getUser(env, request) {
  if (!env.DB) return null;
  const token = sessionToken(request);
  if (!token) return null;
  const hash = await sha256(token);
  const now = Date.now();
  const row = await env.DB.prepare(
    'SELECT s.last_seen AS last_seen, s.expires_at AS expires_at, u.id AS id, u.username AS username, u.role AS role ' +
    'FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?'
  ).bind(hash).first();
  if (!row) return null;
  if (row.expires_at <= now || now - row.last_seen > IDLE_MS) {
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(hash).run();
    return null;
  }
  if (now - row.last_seen > 30000)
    await env.DB.prepare('UPDATE sessions SET last_seen = ? WHERE token_hash = ?').bind(now, hash).run();
  return { id: row.id, username: row.username, role: row.role };
}

export async function deleteSession(env, request) {
  const token = sessionToken(request);
  if (token && env.DB) await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256(token)).run();
}

// Activity log. Never pass passwords, tokens, keys or full links in here.
export async function audit(env, request, event, username, ok = true, detail = '') {
  try {
    await env.DB.prepare('INSERT INTO audit_log (at, event, username, ok, detail, ip) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(Date.now(), event, String(username || '-').slice(0, 64), ok ? 1 : 0, String(detail || '').slice(0, 200),
        request.headers.get('CF-Connecting-IP') || 'unknown')
      .run();
  } catch (_) { /* logging must never break the request */ }
}

// For administrator-only routes. Checked on the server on every request.
export async function requireAdmin(env, request) {
  const user = await getUser(env, request);
  if (!user) return { error: json({ error: 'Login required' }, 401) };
  if (user.role !== 'admin') {
    await audit(env, request, 'access_denied', user.username, false, new URL(request.url).pathname);
    return { error: json({ error: 'Access denied (403): administrators only.' }, 403) };
  }
  return { user };
}
