// Baby Feed Tracker service (Cloudflare Worker + SQLite Durable Objects).
//
// - Serves the app on babyfeedtracker.co.uk. The app files live in the GitHub repo (published with
//   GitHub Pages); they are fetched from there and cached at the edge, so a git push deploys the app.
// - Sync: one Durable Object per family keeps an append-only log of change batches. Each batch is
//   encrypted on the phone with a key derived from the family's secret, so the service stores only
//   ciphertext. Requests carry a separate key derived from the secret; the service keeps its hash.
// - Invites: single-use, expiring envelopes holding the family secret, encrypted with the invite code.
//   The service never sees the code or the secret.
// - Reminders: phones send the next reminder times. A Durable Object alarm sends them as Web Push
//   notifications (VAPID, RFC 8291 encryption) to every phone in the family that turned them on.
//
// API requests are POSTs with a text/plain JSON body, so browsers send them without a preflight.

import { DurableObject } from 'cloudflare:workers';

const SITE = 'babyfeedtracker.co.uk';
const APP_ORIGIN = 'https://cybersecdigestdaily.github.io/milkrun';
const ORIGINS = [`https://${SITE}`, 'https://cybersecdigestdaily.github.io', 'http://localhost:8765'];
const FID_RE = /^mrd-[0-9a-z]{26}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const PUSH_HOST_RE = /(^|\.)push\.apple\.com$|^fcm\.googleapis\.com$|(^|\.)push\.services\.mozilla\.com$|(^|\.)notify\.windows\.com$/;
const MAX_ITEM = 1_500_000;
const MAX_ROWS = 50_000;
const MAX_BYTES = 40_000_000;
const PULL_ROWS = 300;
const PULL_BYTES = 3_000_000;
const STALE_ALERT_MS = 45 * 60_000;
const INVITE_TTL_MS = 48 * 3600_000;
const MAX_SUBS = 10;
const DAILY_TESTS = 30;
const APP_FILES = /^\/(index\.html|sw\.js|manifest\.webmanifest|icons\/[a-z0-9-]+\.(png|svg))$/;

const enc = new TextEncoder();
const b64u = {
  e: u8 => { let s = ''; for (const b of u8) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); },
  d: s => { s = String(s).replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); },
};
const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
async function sha256hex(s) {
  const b = await crypto.subtle.digest('SHA-256', enc.encode(s));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
}
const today = () => new Date().toISOString().slice(0, 10);
const errText = e => String((e && e.message) || e).slice(0, 120);

function corsHeaders(origin) {
  return {
    'Access-Control-Allow-Origin': ORIGINS.includes(origin) ? origin : ORIGINS[0],
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    'Cache-Control': 'no-store',
    Vary: 'Origin',
  };
}
const json = (body, status, headers) => new Response(JSON.stringify(body), { status, headers: { ...headers, 'Content-Type': 'application/json' } });

// ---------- Web Push: RFC 8291 payload encryption and RFC 8292 VAPID ----------
async function hkdf(salt, ikm, info, bytes) {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, bytes * 8));
}
async function encryptPush(sub, payload) {
  const uaPublic = b64u.d(sub.keys.p256dh), authSecret = b64u.d(sub.keys.auth);
  const as = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey('raw', as.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', uaPublic, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, as.privateKey, 256));
  const ikm = await hkdf(authSecret, secret, concat(enc.encode('WebPush: info\0'), uaPublic, asPublic), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, enc.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, ikm, enc.encode('Content-Encoding: nonce\0'), 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, concat(enc.encode(payload), new Uint8Array([2]))));
  const head = new Uint8Array(21);
  head.set(salt, 0);
  new DataView(head.buffer).setUint32(16, 4096);
  head[20] = asPublic.length;
  return concat(head, asPublic, ct);
}
async function vapidHeader(endpoint, vapid) {
  const aud = new URL(endpoint).origin;
  const h = b64u.e(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const p = b64u.e(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: `https://${SITE}` })));
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, vapid.key, enc.encode(`${h}.${p}`)));
  return `vapid t=${h}.${p}.${b64u.e(sig)}, k=${vapid.pub}`;
}

export class Family extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec('CREATE TABLE IF NOT EXISTS log (seq INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER NOT NULL, d TEXT, m TEXT NOT NULL)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)');
  }
  get(k) { const r = this.sql.exec('SELECT v FROM kv WHERE k = ?', k).toArray(); return r.length ? JSON.parse(r[0].v) : null; }
  put(k, v) { this.sql.exec('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', k, JSON.stringify(v)); }
  del(k) { this.sql.exec('DELETE FROM kv WHERE k = ?', k); }

  // The first write claims the family for that key; after that only the same key is accepted.
  auth(keyHash, claim) {
    const have = this.get('auth');
    if (have) { if (have !== keyHash) throw new Error('403 This phone is not part of this log.'); return; }
    if (claim) this.put('auth', keyHash);
  }
  open() { if (this.get('closed')) throw new Error('410 This log was closed on another phone.'); }
  // Per-family daily counter, so one family can't run up shared limits.
  bump(name, max) {
    const k = `n:${name}`, d = today(), cur = this.get(k);
    const n = cur && cur.d === d ? cur.n : 0;
    if (n >= max) return false;
    this.put(k, { d, n: n + 1 });
    return true;
  }

  // ----- sync -----
  async pull(keyHash, after) {
    this.auth(keyHash, false);
    if (this.get('closed')) return { closed: true, items: [], more: false };
    const items = []; let bytes = 0, more = false;
    for (const r of this.sql.exec('SELECT seq, t, d, m FROM log WHERE seq > ? ORDER BY seq LIMIT ?', after, PULL_ROWS + 1)) {
      if (items.length >= PULL_ROWS || (items.length && bytes + r.m.length > PULL_BYTES)) { more = true; break; }
      items.push({ seq: r.seq, t: r.t, d: r.d, m: r.m }); bytes += r.m.length;
    }
    return { items, more, last: this.sql.exec('SELECT COALESCE(MAX(seq), 0) AS s FROM log').one().s };
  }
  async push(keyHash, device, m) {
    this.auth(keyHash, true); this.open();
    if (typeof m !== 'string' || !m.startsWith('mr1') || m.length > MAX_ITEM) throw new Error('400 Bad batch.');
    const usage = this.sql.exec('SELECT COUNT(*) AS n, COALESCE(SUM(LENGTH(m)), 0) AS b FROM log').one();
    if (usage.n >= MAX_ROWS || usage.b + m.length > MAX_BYTES) throw new Error('507 This log has reached its storage limit.');
    return { seq: this.sql.exec('INSERT INTO log (t, d, m) VALUES (?, ?, ?) RETURNING seq', Date.now(), device, m).one().seq };
  }
  // Ends the log for every phone: the entries, reminders and phone registrations are deleted. Only a
  // marker stays, so the other phones learn that sharing has stopped.
  async close(keyHash) {
    this.auth(keyHash, false);
    await this.ctx.storage.deleteAlarm();
    this.sql.exec('DELETE FROM log');
    this.sql.exec('DELETE FROM kv');
    this.put('auth', keyHash);
    this.put('closed', Date.now());
    return { ok: true };
  }

  // ----- notifications -----
  async subscribe(keyHash, device, sub) {
    this.auth(keyHash, true); this.open();
    let host = '';
    try { host = new URL(sub.endpoint).hostname; } catch {}
    if (!device || !sub || typeof sub.endpoint !== 'string' || !sub.endpoint.startsWith('https://') || !PUSH_HOST_RE.test(host)
      || !sub.keys || typeof sub.keys.p256dh !== 'string' || typeof sub.keys.auth !== 'string' || sub.endpoint.length > 2000) throw new Error('400 Bad subscription.');
    const subs = this.get('subs') || {};
    for (const d of Object.keys(subs)) if (subs[d].endpoint === sub.endpoint) delete subs[d];
    subs[device] = { endpoint: sub.endpoint, keys: { p256dh: sub.keys.p256dh.slice(0, 200), auth: sub.keys.auth.slice(0, 100) }, added: Date.now() };
    const keys = Object.keys(subs).sort((a, b) => subs[b].added - subs[a].added);
    for (const k of keys.slice(MAX_SUBS)) delete subs[k];
    this.put('subs', subs);
    return { ok: true, phones: Object.keys(subs).length };
  }
  async unsubscribe(keyHash, device) {
    this.auth(keyHash, false);
    if (this.get('closed')) return { ok: true };
    const subs = this.get('subs') || {};
    delete subs[device];
    this.put('subs', subs);
    return { ok: true };
  }
  async vapid() {
    if (!this.vapidCache) {
      const k = await this.env.FAMILY.get(this.env.FAMILY.idFromName('vapid-keys')).vapidKeys();
      this.vapidCache = { pub: k.pub, key: await crypto.subtle.importKey('jwk', k.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']) };
    }
    return this.vapidCache;
  }
  // Only the 'vapid-keys' object uses this: the service's push key pair, made once and kept here.
  async vapidKeys() {
    let k = this.get('vapid');
    if (k) return k;
    await this.ctx.blockConcurrencyWhile(async () => {
      k = this.get('vapid');
      if (k) return;
      const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
      k = { pub: b64u.e(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))), jwk: await crypto.subtle.exportKey('jwk', pair.privateKey) };
      this.put('vapid', k);
    });
    return k;
  }
  async sendPush(title, body, only) {
    const subs = this.get('subs') || {};
    const devices = Object.keys(subs).filter(d => !only || d === only);
    const out = { sent: 0, failed: 0, phones: devices.length };
    if (!devices.length) return out;
    const vapid = await this.vapid();
    const payload = JSON.stringify({ title, body, tag: 'feed' });
    let changed = false;
    await Promise.all(devices.map(async dev => {
      const s = subs[dev];
      try {
        const r = await fetch(s.endpoint, {
          method: 'POST',
          headers: { Authorization: await vapidHeader(s.endpoint, vapid), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '1800', Urgency: 'high' },
          body: await encryptPush(s, payload),
        });
        if (r.ok) { out.sent++; return; }
        out.failed++; out.error = `${r.status} ${(await r.text()).slice(0, 80)}`.trim();
        // The phone dropped this subscription; it re-registers next time the app opens.
        if (r.status === 404 || r.status === 410) { delete subs[dev]; changed = true; }
      } catch (e) { out.failed++; out.error = errText(e); }
    }));
    if (changed) this.put('subs', subs);
    return out;
  }

  // A plan is the family's next reminders. The plan built from the newest data wins: `w` is the
  // newest change time the phone knew about when it built the plan.
  async alerts(keyHash, body) {
    this.auth(keyHash, true); this.open();
    const w = Number(body.w) || 0, cur = this.get('plan');
    if (cur && cur.w > w) return { ok: true, kept: true, pending: this.pending(cur) };
    const now = Date.now();
    const items = (Array.isArray(body.items) ? body.items : []).slice(0, 4)
      .filter(x => x && Number.isFinite(Number(x.at)) && Number(x.at) > now - 60_000)
      .map(x => {
        const it = { key: String(x.key || '').slice(0, 16), at: Number(x.at), title: String(x.title || '').slice(0, 120), body: String(x.body || '').slice(0, 300), sent: false };
        const prev = cur && (cur.items || []).find(o => o.key === it.key && o.at === it.at && o.title === it.title && o.body === it.body);
        if (prev && prev.sent) it.sent = true;
        return it;
      });
    const plan = { w, items, updated: now };
    this.put('plan', plan);
    await this.schedule(plan);
    return { ok: true, pending: this.pending(plan) };
  }
  pending(plan) { return (plan.items || []).filter(x => !x.sent).map(x => ({ key: x.key, at: x.at })); }
  // A reminder that is already due waits for the retry time, so a failing push service isn't hammered.
  async schedule(plan, retryAt) {
    const now = Date.now();
    const due = plan ? (plan.items || []).filter(x => !x.sent).map(x => (x.at > now ? x.at : retryAt || now + 500)) : [];
    if (due.length) await this.ctx.storage.setAlarm(Math.max(now + 500, Math.min(...due)));
    else await this.ctx.storage.deleteAlarm();
  }
  // Sends every reminder that has fallen due to each phone in the family. A failed send is retried,
  // 20 seconds later at first and then less often, until the reminder is 45 minutes old.
  async alarm() {
    const inv = this.get('inv');
    if (inv) {   // an invite object: delete it once it expires
      if (inv.exp <= Date.now() + 1000) await this.ctx.storage.deleteAll();
      else await this.ctx.storage.setAlarm(inv.exp);
      return;
    }
    if (this.get('closed')) return;
    const plan = this.get('plan');
    if (!plan) return;
    const now = Date.now();
    let retry = 0;
    for (const x of plan.items || []) {
      if (x.sent || x.at > now + 1000) continue;
      if (now - x.at >= STALE_ALERT_MS) { x.sent = true; x.skipped = true; continue; }
      let r;
      try { r = await this.sendPush(x.title, x.body); } catch (e) { r = { sent: 0, failed: 1, phones: -1, error: errText(e) }; }
      if (r.sent > 0 || r.phones === 0) { x.sent = true; x.sentAt = Date.now(); }
      else { x.tries = (x.tries || 0) + 1; retry = Math.max(retry, Date.now() + Math.min(300_000, 20_000 * 2 ** Math.min(x.tries - 1, 4))); }
      this.put('last', { key: x.key, at: x.at, when: Date.now(), sentAt: x.sentAt, ok: !!x.sent, phones: r.phones, sent: r.sent, failed: r.failed, error: r.error || '' });
    }
    this.put('plan', plan);
    await this.schedule(plan, retry);
  }
  async test(keyHash, device) {
    this.auth(keyHash, true); this.open();
    const subs = this.get('subs') || {};
    if (!device || !subs[device]) throw new Error('400 Notifications aren\u2019t turned on for this phone.');
    if (!this.bump('test', DAILY_TESTS)) throw new Error('429 That\u2019s enough test notifications for today.');
    return { push: await this.sendPush('Test notification', 'Notifications are working. You\u2019ll get one like this when a feed is due.', device) };
  }
  async status(keyHash) {
    this.auth(keyHash, false);
    if (this.get('closed')) return { closed: true };
    const log = this.sql.exec('SELECT COUNT(*) AS n, COALESCE(MAX(seq), 0) AS last FROM log').one();
    const subs = this.get('subs') || {};
    return { entries: log.n, last: log.last, notifyPhones: Object.keys(subs).length, plan: this.get('plan'), lastAlert: this.get('last'), alarmAt: await this.ctx.storage.getAlarm() };
  }

  // ----- invites: one object per invite -----
  async inviteNew(envelope) {
    if (typeof envelope !== 'string' || !envelope.startsWith('mr1') || envelope.length > 4000) throw new Error('400 Bad invite.');
    if (this.get('inv')) throw new Error('409 Invite already exists.');
    const inv = { env: envelope, exp: Date.now() + INVITE_TTL_MS };
    this.put('inv', inv);
    await this.ctx.storage.setAlarm(inv.exp);
    return { ok: true, expires: inv.exp };
  }
  async inviteTake() {
    const inv = this.get('inv');
    if (!inv || inv.used || inv.exp <= Date.now()) throw new Error('404 That invite code has been used or has expired. Ask for a new one.');
    this.put('inv', { used: Date.now(), exp: inv.exp });
    return { env: inv.env };
  }
  async inviteCheck() {
    const inv = this.get('inv');
    if (!inv || inv.exp <= Date.now()) return { state: 'expired' };
    return { state: inv.used ? 'used' : 'waiting' };
  }
}

// ---------- the site ----------
const SECURITY = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), interest-cohort=()',
  'Strict-Transport-Security': 'max-age=31536000',
};
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', webmanifest: 'application/manifest+json', png: 'image/png', svg: 'image/svg+xml' };
// iPhone also asks for these at the root when it makes a Home Screen icon.
const ALIASES = { '/apple-touch-icon.png': '/icons/icon-180.png', '/apple-touch-icon-precomposed.png': '/icons/icon-180.png', '/favicon.ico': '/icons/icon-192.png' };
async function serveSite(req, url) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return new Response('Method not allowed', { status: 405, headers: SECURITY });
  let path = url.pathname === '/' ? '/index.html' : ALIASES[url.pathname] || url.pathname;
  if (path === '/robots.txt') return new Response('User-agent: *\nAllow: /\n', { headers: { 'Content-Type': 'text/plain', ...SECURITY } });
  if (!APP_FILES.test(path)) {
    if ((req.headers.get('Accept') || '').includes('text/html')) path = '/index.html';
    else return new Response('Not found', { status: 404, headers: SECURITY });
  }
  const up = await fetch(APP_ORIGIN + path, { cf: { cacheTtl: 60, cacheEverything: true } });
  if (!up.ok) return new Response('Not found', { status: up.status === 404 ? 404 : 502, headers: SECURITY });
  const ext = path.split('.').pop();
  const fresh = path === '/index.html' || path === '/sw.js' || path === '/manifest.webmanifest';
  return new Response(req.method === 'HEAD' ? null : up.body, {
    status: 200,
    headers: { 'Content-Type': TYPES[ext] || 'application/octet-stream', 'Cache-Control': fresh ? 'no-cache' : 'public, max-age=86400', ...SECURITY },
  });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.hostname === `www.${SITE}`) return Response.redirect(`https://${SITE}${url.pathname}${url.search}`, 301);
    if (!url.pathname.startsWith('/v1/')) {
      if (url.hostname === SITE) return serveSite(req, url);
      return json({ ok: true, service: 'babyfeedtracker-sync', site: `https://${SITE}` }, 200, corsHeaders(''));
    }
    const headers = corsHeaders(req.headers.get('Origin') || '');
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers });
    try {
      if (url.pathname === '/v1/health') return json({ ok: true }, 200, headers);
      if (url.pathname === '/v1/push-key') {
        const k = await env.FAMILY.get(env.FAMILY.idFromName('vapid-keys')).vapidKeys();
        return json({ key: k.pub }, 200, { ...headers, 'Cache-Control': 'public, max-age=3600' });
      }
      if (req.method !== 'POST') return json({ error: 'Not found.' }, 404, headers);
      if (Number(req.headers.get('Content-Length') || 0) > MAX_ITEM + 8192) return json({ error: 'Too large.' }, 413, headers);
      let body;
      try { body = JSON.parse(await req.text()); } catch { return json({ error: 'Bad JSON.' }, 400, headers); }
      if (!body || typeof body !== 'object') return json({ error: 'Bad JSON.' }, 400, headers);

      const inv = url.pathname.match(/^\/v1\/invite\/(new|take|check)$/);
      if (inv) {
        if (typeof body.id !== 'string' || !HEX64.test(body.id)) return json({ error: 'Bad invite id.' }, 400, headers);
        const stub = env.FAMILY.get(env.FAMILY.idFromName('inv-' + body.id));
        const out = inv[1] === 'new' ? await stub.inviteNew(body.env) : inv[1] === 'take' ? await stub.inviteTake() : await stub.inviteCheck();
        return json(out, 200, headers);
      }

      const m = url.pathname.match(/^\/v1\/f\/([^/]+)\/(pull|push|alerts|test|status|sub|unsub|close)$/);
      if (!m) return json({ error: 'Not found.' }, 404, headers);
      if (!FID_RE.test(m[1])) return json({ error: 'Bad family id.' }, 400, headers);
      if (typeof body.a !== 'string' || !HEX64.test(body.a)) return json({ error: 'Missing family key.' }, 401, headers);
      const keyHash = await sha256hex(body.a);
      const stub = env.FAMILY.get(env.FAMILY.idFromName(m[1]));
      const device = String(body.d || '').slice(0, 32);
      let out;
      switch (m[2]) {
        case 'pull': out = await stub.pull(keyHash, Math.max(0, Math.floor(Number(body.after) || 0))); break;
        case 'push': out = await stub.push(keyHash, device, body.m); break;
        case 'alerts': out = await stub.alerts(keyHash, { w: body.w, items: body.items }); break;
        case 'status': out = await stub.status(keyHash); break;
        case 'sub': out = await stub.subscribe(keyHash, device, body.sub); break;
        case 'unsub': out = await stub.unsubscribe(keyHash, device); break;
        case 'close': out = await stub.close(keyHash); break;
        default: out = await stub.test(keyHash, device);
      }
      return json(out, 200, headers);
    } catch (e) {
      const msg = String((e && e.message) || e);
      const code = /^([45]\d\d)\b/.exec(msg);
      return json({ error: msg.replace(/^\d{3}\s*/, '') }, code ? Number(code[1]) : 500, headers);
    }
  },
};
