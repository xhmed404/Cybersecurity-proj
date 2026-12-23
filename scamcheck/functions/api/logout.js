import { json, getUser, deleteSession, sessionCookie, sameOrigin, audit } from '../_lib/auth.js';

export async function onRequestPost({ request, env }) {
  if (!sameOrigin(request)) return json({ error: 'Forbidden' }, 403);
  const user = await getUser(env, request);
  await deleteSession(env, request);
  if (user) await audit(env, request, 'logout', user.username, true);
  return json({ ok: true }, 200, { 'Set-Cookie': sessionCookie('', request, 0) });
}
