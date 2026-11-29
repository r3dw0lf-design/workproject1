// Cloudflare Pages Function: accounts + per-user expense data stored in KV (binding name: EXPENSES)
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = h => new Uint8Array(h.match(/../g).map(x => parseInt(x, 16)));
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json' } });

async function hash(pw, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(salt), iterations: 100000 }, k, 256));
}
const rand = n => hex(crypto.getRandomValues(new Uint8Array(n)));
async function newSession(KV, user) {
  const t = rand(32);
  await KV.put('s:' + t, user, { expirationTtl: 60 * 60 * 24 * 60 });
  return t;
}
function clean(d) {
  const str = (s, n) => String(s ?? '').slice(0, n);
  return {
    cur: /^[A-Z]{3}$/.test(String(d.cur)) ? String(d.cur) : undefined,
    expenses: (Array.isArray(d.expenses) ? d.expenses : []).slice(0, 500).map(e => ({ id: str(e.id, 40), name: str(e.name, 80) })),
    payments: (Array.isArray(d.payments) ? d.payments : []).slice(0, 50000)
      .filter(p => /^\d{4}-\d{2}-\d{2}$/.test(p.date) && isFinite(p.amt))
      .map(p => ({ id: str(p.id, 40), eid: str(p.eid, 40), date: p.date, amt: Math.round(Number(p.amt) * 100) / 100 })),
  };
}

async function api(request, env) {
  const KV = env.EXPENSES;
  if (!KV) return json({ error: 'Storage not connected: add a KV binding named EXPENSES.' }, 500);
  const route = new URL(request.url).pathname.replace(/^\/api\/?/, '').replace(/\/$/, '');
  let body = {};
  if (request.method !== 'GET') { try { body = await request.json(); } catch { } }

  if (route === 'register' && request.method === 'POST') {
    const u = String(body.username || '').trim().toLowerCase(), pw = String(body.password || '');
    if (!/^[a-z0-9_.-]{3,30}$/.test(u)) return json({ error: 'Username: 3-30 letters, numbers, . _ -' }, 400);
    if (pw.length < 6) return json({ error: 'Password must be at least 6 characters.' }, 400);
    if (await KV.get('u:' + u)) return json({ error: 'That username is taken.' }, 409);
    const salt = rand(16);
    await KV.put('u:' + u, JSON.stringify({ salt, hash: await hash(pw, salt) }));
    return json({ token: await newSession(KV, u), user: u });
  }
  if (route === 'login' && request.method === 'POST') {
    const u = String(body.username || '').trim().toLowerCase();
    const rec = JSON.parse((await KV.get('u:' + u)) || 'null');
    if (!rec || (await hash(String(body.password || ''), rec.salt)) !== rec.hash) return json({ error: 'Wrong username or password.' }, 401);
    return json({ token: await newSession(KV, u), user: u });
  }

  const token = (request.headers.get('authorization') || '').slice(7);
  const user = token ? await KV.get('s:' + token) : null;
  if (!user) return json({ error: 'Please log in.' }, 401);

  if (route === 'data' && request.method === 'GET')
    return json(JSON.parse((await KV.get('d:' + user)) || '{"expenses":[],"payments":[]}'));
  if (route === 'data' && request.method === 'PUT') {
    await KV.put('d:' + user, JSON.stringify(clean(body.data || {})));
    return json({ ok: true });
  }
  if (route === 'verify' && request.method === 'POST') {
    const rec = JSON.parse(await KV.get('u:' + user));
    return (await hash(String(body.password || ''), rec.salt)) === rec.hash ? json({ ok: true }) : json({ error: 'Wrong password.' }, 403);
  }
  if (route === 'logout') { await KV.delete('s:' + token); return json({ ok: true }); }
  return json({ error: 'Not found' }, 404);
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (pathname === '/api/geo') return new Response(JSON.stringify({ country: (request.cf && request.cf.country) || null }), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
    if (pathname === '/api/rates') {
      try {
        const r = await fetch('https://open.er-api.com/v6/latest/USD', { cf: { cacheTtl: 3600, cacheEverything: true } });
        const j = await r.json();
        if (j.result === 'success' && j.rates) return json({ rates: j.rates, updated: (j.time_last_update_unix || 0) * 1000 });
      } catch { }
      return json({ error: 'Rates unavailable' }, 502);
    }
    if (pathname.startsWith('/api/')) return api(request, env);
    return env.ASSETS.fetch(request);
  },
};
