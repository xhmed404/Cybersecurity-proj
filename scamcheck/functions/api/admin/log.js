import { json, requireAdmin } from '../../_lib/auth.js';

export async function onRequestGet({ request, env }) {
  const a = await requireAdmin(env, request);
  if (a.error) return a.error;
  const rows = await env.DB.prepare('SELECT at, event, username, ok, detail, ip FROM audit_log ORDER BY id DESC LIMIT 50').all();
  return json({ log: rows.results });
}
