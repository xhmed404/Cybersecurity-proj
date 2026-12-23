import { json, requireAdmin } from '../../_lib/auth.js';

export async function onRequestGet({ request, env }) {
  const a = await requireAdmin(env, request);
  if (a.error) return a.error;
  const rows = await env.DB.prepare('SELECT id, username, role, created_at FROM users ORDER BY id').all();
  return json({ users: rows.results });
}
