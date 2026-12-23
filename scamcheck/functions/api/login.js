import { json, verifyPassword, fakeVerify, createSession, sessionCookie, sameOrigin, audit, SESSION_SECONDS, LOG_RETENTION_MS } from '../_lib/auth.js';

const WINDOW_MS = 15 * 60 * 1000;
const MAX_PER_USER = 5;  // failed tries per username in the window
const MAX_PER_IP = 20;   // failed tries per address in the window

export async function onRequestPost({ request, env }) {
  if (!env.DB) return json({ error: 'Login is not set up on the server yet.' }, 503);
  if (!sameOrigin(request)) return json({ error: 'Forbidden' }, 403);

  let b;
  try { b = await request.json(); } catch (_) { return json({ error: 'Bad request' }, 400); }
  const username = String(b.email ?? b.username ?? '').trim().toLowerCase().slice(0, 254);
  const password = typeof b.password === 'string' ? b.password.slice(0, 128) : '';
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const now = Date.now();

  await env.DB.prepare('DELETE FROM login_attempts WHERE at < ?').bind(now - WINDOW_MS).run();
  await env.DB.prepare('DELETE FROM audit_log WHERE at < ?').bind(now - LOG_RETENTION_MS).run();
  const byUser = await env.DB.prepare('SELECT COUNT(*) AS n FROM login_attempts WHERE username = ? AND at > ?').bind(username, now - WINDOW_MS).first();
  const byIp = await env.DB.prepare('SELECT COUNT(*) AS n FROM login_attempts WHERE ip = ? AND at > ?').bind(ip, now - WINDOW_MS).first();
  if (byUser.n >= MAX_PER_USER || byIp.n >= MAX_PER_IP) {
    await audit(env, request, 'login_locked', username, false);
    return json({ error: 'Too many failed attempts. Please wait 15 minutes and try again.' }, 429);
  }

  const user = await env.DB.prepare('SELECT id, password_hash, role FROM users WHERE username = ?').bind(username).first();
  let ok = false;
  if (user) ok = await verifyPassword(password, user.password_hash);
  else await fakeVerify(password);

  if (!ok) {
    await env.DB.prepare('INSERT INTO login_attempts (username, ip, at) VALUES (?, ?, ?)').bind(username, ip, now).run();
    await audit(env, request, 'login_failed', username, false);
    return json({ error: 'Incorrect username or password.' }, 401);
  }
  await env.DB.prepare('DELETE FROM login_attempts WHERE username = ?').bind(username).run();
  const raw = await createSession(env, user.id);
  await audit(env, request, 'login', username, true);
  return json({ user: username, role: user.role }, 200, { 'Set-Cookie': sessionCookie(raw, request, SESSION_SECONDS) });
}
