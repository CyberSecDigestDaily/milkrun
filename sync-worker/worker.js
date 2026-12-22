// Milk Run sync service (Cloudflare Worker + one SQLite Durable Object per family).
//
// Why this exists: ntfy.sh now refuses publishes sent from web pages (403 "blocked" for any
// cross-origin request), so the app can no longer sync or schedule alerts through ntfy directly.
//
// What it stores: an append-only log of change batches per family. Each batch is encrypted on the
// phone with a key derived from the family code, so this service only ever sees ciphertext.
// Alerts: the phones send the next alert times and text; a Durable Object alarm publishes them to
// ntfy.sh from the server side when they fall due.
//
// Every request is a POST with a text/plain JSON body (no preflight), carrying `a`: a key derived
// from the family code. The Durable Object keeps only a hash of it and refuses any other key.

import { DurableObject } from 'cloudflare:workers';

const ORIGINS = ['https://cybersecdigestdaily.github.io', 'http://localhost:8765'];
const FID_RE = /^mrd-[0-9a-z]{26}$/;
const TOPIC_RE = /^milkrun-[0-9a-z]{16}$/;
const MAX_ITEM = 1_500_000;          // one encrypted batch (a full-history upload fits easily)
const MAX_ROWS = 50_000;             // per family
const MAX_BYTES = 40_000_000;        // per family
const PULL_ROWS = 300;
const PULL_BYTES = 3_000_000;
const STALE_ALERT_MS = 45 * 60_000;  // never send an alert more than 45 minutes late

function corsHeaders(origin) {
  return {
    'Access-Control-Allow-Origin': ORIGINS.includes(origin) ? origin : ORIGINS[0],
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    'Cache-Control': 'no-store',
    Vary: 'Origin',
  };
}
const json = (body, status, headers) =>
  new Response(JSON.stringify(body), { status, headers: { ...headers, 'Content-Type': 'application/json' } });

async function sha256hex(s) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
}

export class Family extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec('CREATE TABLE IF NOT EXISTS log (seq INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER NOT NULL, d TEXT, m TEXT NOT NULL)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)');
  }

  get(k) {
    const r = this.sql.exec('SELECT v FROM kv WHERE k = ?', k).toArray();
    return r.length ? JSON.parse(r[0].v) : null;
  }
  put(k, v) {
    this.sql.exec('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', k, JSON.stringify(v));
  }

  // The first write claims the family for that key; after that only the same key is accepted.
  auth(keyHash, claim) {
    const have = this.get('auth');
    if (have) { if (have !== keyHash) throw new Error('403 This family code does not match.'); return; }
    if (claim) this.put('auth', keyHash);
  }

  async pull(keyHash, after) {
    this.auth(keyHash, false);
    const items = [];
    let bytes = 0, more = false;
    for (const r of this.sql.exec('SELECT seq, t, d, m FROM log WHERE seq > ? ORDER BY seq LIMIT ?', after, PULL_ROWS + 1)) {
      if (items.length >= PULL_ROWS || (items.length && bytes + r.m.length > PULL_BYTES)) { more = true; break; }
      items.push({ seq: r.seq, t: r.t, d: r.d, m: r.m });
      bytes += r.m.length;
    }
    const last = this.sql.exec('SELECT COALESCE(MAX(seq), 0) AS s FROM log').one().s;
    return { items, more, last };
  }

  async push(keyHash, device, m) {
    this.auth(keyHash, true);
    if (typeof m !== 'string' || !m.startsWith('mr1') || m.length > MAX_ITEM) throw new Error('400 Bad batch.');
    const usage = this.sql.exec('SELECT COUNT(*) AS n, COALESCE(SUM(LENGTH(m)), 0) AS b FROM log').one();
    if (usage.n >= MAX_ROWS || usage.b + m.length > MAX_BYTES) throw new Error('507 This family has reached its storage limit.');
    const seq = this.sql.exec('INSERT INTO log (t, d, m) VALUES (?, ?, ?) RETURNING seq', Date.now(), device, m).one().seq;
    return { seq };
  }

  // A plan is the next alerts for the family. The plan built from the newest data wins:
  // `w` is the newest change time the phone knew about when it built the plan.
  async alerts(keyHash, body) {
    this.auth(keyHash, true);
    const topic = this.checkTopic(body.topic);
    const w = Number(body.w) || 0;
    const cur = this.get('plan');
    if (cur && cur.w > w) return { ok: true, kept: true, pending: this.pending(cur) };
    const now = Date.now();
    const items = (Array.isArray(body.items) ? body.items : []).slice(0, 4)
      .filter(x => x && Number.isFinite(Number(x.at)) && Number(x.at) > now - 60_000)
      .map(x => {
        const it = { key: String(x.key || '').slice(0, 16), at: Number(x.at), title: String(x.title || '').slice(0, 120), body: String(x.body || '').slice(0, 300), sent: false };
        const prev = cur && cur.items.find(o => o.key === it.key && o.at === it.at && o.title === it.title && o.body === it.body);
        if (prev && prev.sent) it.sent = true;
        return it;
      });
    const plan = { w, topic, items, updated: now };
    this.put('plan', plan);
    await this.schedule(plan);
    return { ok: true, pending: this.pending(plan) };
  }

  async test(keyHash, topicIn) {
    this.auth(keyHash, true);
    const topic = this.checkTopic(topicIn);
    for (let i = 0; ; i++) {
      try { await this.publish(topic, 'Milk Run test', 'Alerts are working. You\u2019ll get one like this when a feed is due.'); return { ok: true }; }
      catch (e) { if (i >= 3) throw e; await new Promise(r => setTimeout(r, 1500)); }
    }
  }

  checkTopic(t) {
    const topic = String(t || '');
    if (!TOPIC_RE.test(topic)) throw new Error('400 Bad alert topic.');
    const known = this.get('topic');
    if (known && known !== topic) throw new Error('409 Alert topic does not match this family.');
    if (!known) this.put('topic', topic);
    return topic;
  }

  pending(plan) { return plan.items.filter(x => !x.sent).map(x => ({ key: x.key, at: x.at })); }

  async schedule(plan, retryAt) {
    const due = plan.items.filter(x => !x.sent).map(x => x.at);
    if (retryAt) due.push(retryAt);
    if (due.length) await this.ctx.storage.setAlarm(Math.max(Date.now() + 500, Math.min(...due)));
    else await this.ctx.storage.deleteAlarm();
  }

  // Sends every alert that has fallen due. If ntfy refuses one (for example its per-IP daily limit
  // on shared Cloudflare addresses), it tries again every 20 seconds until the alert is 45 minutes old.
  async alarm() {
    const plan = this.get('plan');
    if (!plan) return;
    const now = Date.now();
    let retry = 0;
    for (const x of plan.items) {
      if (x.sent || x.at > now + 1000) continue;
      if (now - x.at >= STALE_ALERT_MS) { x.sent = true; x.skipped = true; continue; }
      try {
        await this.publish(plan.topic, x.title, x.body);
        x.sent = true; x.sentAt = Date.now();
        this.put('last', { ok: true, key: x.key, at: x.at, sentAt: x.sentAt });
      } catch (e) {
        x.tries = (x.tries || 0) + 1;
        this.put('last', { ok: false, key: x.key, at: x.at, tries: x.tries, error: String(e.message || e).slice(0, 200), when: Date.now() });
        retry = Date.now() + 20_000;
      }
    }
    this.put('plan', plan);
    await this.schedule(plan, retry);
  }

  async status(keyHash) {
    this.auth(keyHash, false);
    const log = this.sql.exec('SELECT COUNT(*) AS n, COALESCE(MAX(seq), 0) AS last FROM log').one();
    return { entries: log.n, last: log.last, plan: this.get('plan'), lastAlert: this.get('last'), alarmAt: await this.ctx.storage.getAlarm() };
  }

  async publish(topic, title, message) {
    const headers = { 'Content-Type': 'application/json' };
    if (this.env.NTFY_TOKEN) headers.Authorization = `Bearer ${this.env.NTFY_TOKEN}`;
    const r = await fetch('https://ntfy.sh/', {
      method: 'POST', headers,
      body: JSON.stringify({ topic, title, message, priority: 5, tags: ['baby_bottle'] }),
    });
    if (!r.ok) throw new Error(`502 ntfy refused the alert (${r.status}): ${(await r.text()).slice(0, 120)}`);
  }
}

export default {
  async fetch(req, env) {
    const headers = corsHeaders(req.headers.get('Origin') || '');
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers });
    const url = new URL(req.url);
    if (url.pathname === '/' || url.pathname === '/v1/health') return json({ ok: true, service: 'milkrun-sync' }, 200, headers);
    const m = url.pathname.match(/^\/v1\/f\/([^/]+)\/(pull|push|alerts|test|status)$/);
    if (!m || req.method !== 'POST') return json({ error: 'Not found.' }, 404, headers);
    if (!FID_RE.test(m[1])) return json({ error: 'Bad family id.' }, 400, headers);
    const len = Number(req.headers.get('Content-Length') || 0);
    if (len > MAX_ITEM + 8192) return json({ error: 'Too large.' }, 413, headers);
    let body;
    try { body = JSON.parse(await req.text()); } catch { return json({ error: 'Bad JSON.' }, 400, headers); }
    if (!body || typeof body.a !== 'string' || !/^[0-9a-f]{64}$/.test(body.a)) return json({ error: 'Missing family key.' }, 401, headers);
    const keyHash = await sha256hex(body.a);
    const stub = env.FAMILY.get(env.FAMILY.idFromName(m[1]));
    try {
      let out;
      if (m[2] === 'pull') out = await stub.pull(keyHash, Math.max(0, Math.floor(Number(body.after) || 0)));
      else if (m[2] === 'push') out = await stub.push(keyHash, String(body.d || '').slice(0, 32), body.m);
      else if (m[2] === 'alerts') out = await stub.alerts(keyHash, { topic: body.topic, w: body.w, items: body.items });
      else if (m[2] === 'status') out = await stub.status(keyHash);
      else out = await stub.test(keyHash, body.topic);
      return json(out, 200, headers);
    } catch (e) {
      const msg = String((e && e.message) || e);
      const code = /^([45]\d\d)\b/.exec(msg);
      return json({ error: msg.replace(/^\d{3}\s*/, '') }, code ? Number(code[1]) : 500, headers);
    }
  },
};
