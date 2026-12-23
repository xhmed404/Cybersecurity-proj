import { json, getUser } from '../_lib/auth.js';

export async function onRequestGet({ request, env }) {
  const user = await getUser(env, request);
  return json({
    user: user ? user.username : null,
    role: user ? user.role : null,
    authReady: !!env.DB,
    inviteRequired: !!env.INVITE_CODE
  });
}
