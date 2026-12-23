import { json, requireAdmin, sameOrigin, audit } from '../../_lib/auth.js';

export async function onRequestPost({ request, env }) {
  if (!sameOrigin(request)) return json({ error: 'Forbidden' }, 403);
  const a = await requireAdmin(env, request);
  if (a.error) return a.error;

  let b;
  try { b = await request.json(); } catch (_) { return json({ error: 'Bad request' }, 400); }
  const id = Number(b.id);
  if (!Number.isInteger(id)) return json({ error: 'Bad request' }, 400);
  if (id === a.user.id) return json({ error: 'You cannot remove your own account.' }, 400);

  const target = await env.DB.prepare('SELECT username FROM users WHERE id = ?').bind(id).first();
  if (!target) return json({ error: 'User not found.' }, 404);
  await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(id).run();
  await env.DB.prepare('DELETE FROM check_events WHERE user_id = ?').bind(id).run();
  await env.DB.prepare('DELETE FROM users WHERE id = ?').bind(id).run();
  await audit(env, request, 'user_removed', a.user.username, true, target.username);
  return json({ ok: true });
}
