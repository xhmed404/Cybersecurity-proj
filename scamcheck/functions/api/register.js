import { json, validate, hashPassword, createSession, sessionCookie, sameOrigin, audit, SESSION_SECONDS } from '../_lib/auth.js';

export async function onRequestPost({ request, env }) {
  if (!env.DB) return json({ error: 'Login is not set up on the server yet.' }, 503);
  if (!sameOrigin(request)) return json({ error: 'Forbidden' }, 403);

  let b;
  try { b = await request.json(); } catch (_) { return json({ error: 'Bad request' }, 400); }

  // The email address is the login name (kept in the "username" column).
  const username = String(b.email ?? b.username ?? '').trim().toLowerCase();
  const bad = validate(username, b.password);
  if (bad) return json({ error: bad }, 400);
  if (env.INVITE_CODE && String(b.invite || '') !== env.INVITE_CODE) {
    await audit(env, request, 'register_blocked', username, false, 'bad invite code');
    return json({ error: 'Invalid invite code.' }, 403);
  }

  const maxUsers = Math.max(1, parseInt(env.MAX_USERS, 10) || 10);
  try {
    // One atomic statement: the account is created only while there is room, so two people
    // cannot both slip past the limit. Everyone who signs up here is a normal user.
    // The administrator is created separately with: npm run admin:local / admin:remote
    const res = await env.DB.prepare(
      "INSERT INTO users (username, password_hash, role, created_at) " +
      "SELECT ?, ?, 'user', ? " +
      "WHERE (SELECT COUNT(*) FROM users) < ?"
    ).bind(username, await hashPassword(b.password), Date.now(), maxUsers).run();

    if (res.meta.changes !== 1) {
      await audit(env, request, 'register_blocked', username, false, 'user limit');
      return json({ error: 'User limit reached (' + maxUsers + '). No new accounts can be created.' }, 403);
    }
    const id = res.meta.last_row_id;
    const row = await env.DB.prepare('SELECT role FROM users WHERE id = ?').bind(id).first();
    const raw = await createSession(env, id);
    await audit(env, request, 'register', username, true, row.role);
    return json({ user: username, role: row.role }, 201, { 'Set-Cookie': sessionCookie(raw, request, SESSION_SECONDS) });
  } catch (e) {
    if (/UNIQUE/i.test(String(e.message))) return json({ error: 'That email address is already registered.' }, 409);
    return json({ error: 'Could not create the account.' }, 500);
  }
}
