// Cloudflare Pages Function: POST /api/check (login required)
// Runs on the server. API keys come from secrets (env.VT_KEY, env.GSB_KEY)
// and are never sent to the browser.

import { getUser, audit } from '../_lib/auth.js';

const CHECKS_PER_MIN = 5;   // live checks allowed per user per minute

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
  });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const b64 = (u) =>
  btoa(String.fromCharCode(...new TextEncoder().encode(u)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// Make sure an error message can never contain a key.
const clean = (m, env) => {
  let t = String(m || 'Request failed');
  for (const k of [env.VT_KEY, env.GSB_KEY]) if (k) t = t.split(k).join('***');
  return t.slice(0, 200);
};

async function vtMsg(r) {
  if (r.status === 401 || r.status === 403) return 'The API key was rejected.';
  if (r.status === 429) return 'Rate limit reached (free keys allow 4 requests per minute). Wait a minute and try again.';
  let m = 'HTTP ' + r.status;
  try { const j = await r.json(); if (j.error && j.error.message) m = j.error.message; } catch (_) {}
  return m;
}

async function vtCheck(key, url) {
  const h = { 'x-apikey': key };
  const r = await fetch('https://www.virustotal.com/api/v3/urls/' + b64(url), { headers: h });
  if (r.ok) {
    const d = (await r.json()).data;
    return { url, id: d.id, stats: d.attributes.last_analysis_stats };
  }
  if (r.status !== 404) throw new Error(await vtMsg(r));

  // Not scanned before: submit it, then wait briefly for the result.
  const sr = await fetch('https://www.virustotal.com/api/v3/urls', {
    method: 'POST',
    headers: { ...h, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'url=' + encodeURIComponent(url)
  });
  if (!sr.ok) throw new Error(await vtMsg(sr));
  const aid = (await sr.json()).data.id;
  for (let i = 0; i < 2; i++) {
    await sleep(5000);
    const ar = await fetch('https://www.virustotal.com/api/v3/analyses/' + aid, { headers: h });
    if (!ar.ok) throw new Error(await vtMsg(ar));
    const j = await ar.json();
    if (j.data.attributes.status === 'completed') {
      const id = j.meta && j.meta.url_info && j.meta.url_info.id;
      return { url, id: id || null, stats: j.data.attributes.stats };
    }
  }
  return { url, pending: true };
}

async function gsb(key, urls) {
  const r = await fetch(
    'https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' + encodeURIComponent(key),
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client: { clientId: 'scamcheck', clientVersion: '1.0' },
        threatInfo: {
          threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: urls.map((url) => ({ url }))
        }
      })
    }
  );
  if (!r.ok) {
    let m = 'HTTP ' + r.status;
    try { const j = await r.json(); if (j.error && j.error.message) m = j.error.message; } catch (_) {}
    throw new Error(m);
  }
  const j = await r.json();
  return (j.matches || []).map((m) => ({
    type: m.threatType.replace(/_/g, ' ').toLowerCase(),
    url: m.threat.url
  }));
}

export async function onRequestPost({ request, env }) {
  // Only accept calls from this site's own pages.
  const origin = request.headers.get('Origin');
  if (origin && origin !== new URL(request.url).origin) return json({ error: 'Forbidden' }, 403);

  // Live checks use your quota, so only signed-in users may run them.
  const user = await getUser(env, request);
  if (!user) return json({ error: 'Login required', loginRequired: true }, 401);

  let body;
  try { body = await request.json(); } catch (_) { return json({ error: 'Bad request' }, 400); }

  const links = (Array.isArray(body.links) ? body.links : [])
    .slice(0, 3)
    .map(String)
    .filter((u) => u.length <= 2048)
    .map((u) => (/^https?:\/\//i.test(u) ? u : 'http://' + u))
    .filter((u) => { try { new URL(u); return true; } catch (_) { return false; } });

  const out = { services: { virustotal: !!env.VT_KEY, safebrowsing: !!env.GSB_KEY } };
  if (!links.length) return json(out);

  // Rate limit: at most CHECKS_PER_MIN checks per user per minute.
  const now = Date.now();
  await env.DB.prepare('DELETE FROM check_events WHERE at < ?').bind(now - 60000).run();
  const c = await env.DB.prepare('SELECT COUNT(*) AS n, MIN(at) AS first FROM check_events WHERE user_id = ? AND at > ?')
    .bind(user.id, now - 60000).first();
  if (c.n >= CHECKS_PER_MIN) {
    const retryAfter = Math.max(1, Math.ceil((60000 - (now - c.first)) / 1000));
    await audit(env, request, 'rate_limited', user.username, false, 'link check');
    return json({ error: 'Too many checks. Please wait ' + retryAfter + ' seconds.', rateLimited: true, retryAfter }, 429);
  }
  await env.DB.prepare('INSERT INTO check_events (user_id, at) VALUES (?, ?)').bind(user.id, now).run();

  const tasks = [];
  if (env.VT_KEY) {
    tasks.push((async () => {
      const results = [];
      try {
        for (const u of links.slice(0, 2)) results.push(await vtCheck(env.VT_KEY, u));
        out.virustotal = { results };
      } catch (e) {
        out.virustotal = { results, error: clean(e.message, env) };
      }
    })());
  }
  if (env.GSB_KEY) {
    tasks.push((async () => {
      try { out.safebrowsing = { matches: await gsb(env.GSB_KEY, links) }; }
      catch (e) { out.safebrowsing = { error: clean(e.message, env) }; }
    })());
  }
  await Promise.all(tasks);

  // Log the site names only, never the full link (it may contain private tokens).
  const hosts = [...new Set(links.map((u) => new URL(u).hostname))].slice(0, 3).join(', ');
  await audit(env, request, 'link_check', user.username, true, hosts);
  return json(out);
}
