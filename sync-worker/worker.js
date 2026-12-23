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
// - Phones: every phone has its own access token, so one phone can be listed, and removed, without
//   touching the others. A new phone needs an invite's one-time ticket or a signed-in account.
// - Accounts: a passkey signs a person in. The account holds the log's secret, encrypted with a key
//   that only the passkey carries (see index.html), so the service still can't read any log.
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
const MAX_PHONES = 20;
const DAY_MS = 86_400_000;
// Phones running a version older than 3.0 have no token. A log they made accepts them for this long.
const LEGACY_MS = 30 * DAY_MS;
const RETAKE_MS = 10 * 60_000;
const CHALLENGE_MS = 10 * 60_000;
const MAX_SESSIONS = 20;
const MAX_PASSKEYS = 10;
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
const same = (a, b) => { if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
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

// ---------- passkeys (WebAuthn) ----------
// Just enough CBOR for an attestation object and a public key.
function cbor(u8, at = 0) {
  const v = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  let o = at;
  const len = n => { if (n < 24) return n; if (n === 24) return v.getUint8(o++); if (n === 25) { o += 2; return v.getUint16(o - 2); } if (n === 26) { o += 4; return v.getUint32(o - 4); } throw new Error('400 Bad passkey data.'); };
  const read = depth => {
    if (depth > 8) throw new Error('400 Bad passkey data.');
    const b = v.getUint8(o++), t = b >> 5, n = b & 31;
    if (t === 7) { if (n === 20) return false; if (n === 21) return true; if (n === 22 || n === 23) return null; throw new Error('400 Bad passkey data.'); }
    const l = len(n);
    if (t === 0) return l;
    if (t === 1) return -1 - l;
    if (t === 2 || t === 3) { if (o + l > u8.length) throw new Error('400 Bad passkey data.'); const s = u8.slice(o, o + l); o += l; return t === 2 ? s : new TextDecoder().decode(s); }
    if (t === 4) { const a = []; for (let i = 0; i < l; i++) a.push(read(depth + 1)); return a; }
    if (t === 5) { const m = new Map(); for (let i = 0; i < l; i++) { const k = read(depth + 1); m.set(k, read(depth + 1)); } return m; }
    throw new Error('400 Bad passkey data.');
  };
  return read(0);
}
function coseToJwk(m) {
  const kty = m.get(1), alg = m.get(3);
  if (kty === 2 && alg === -7 && m.get(-1) === 1) return { kty: 'EC', crv: 'P-256', x: b64u.e(m.get(-2)), y: b64u.e(m.get(-3)) };
  if (kty === 3 && alg === -257) return { kty: 'RSA', n: b64u.e(m.get(-1)), e: b64u.e(m.get(-2)) };
  if (kty === 1 && alg === -8 && m.get(-1) === 6) return { kty: 'OKP', crv: 'Ed25519', x: b64u.e(m.get(-2)) };
  throw new Error('400 This passkey type isn\u2019t supported.');
}
const KEY_ALG = { EC: { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' }, RSA: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, OKP: { name: 'Ed25519' } };
// Passkeys sign ECDSA in DER; WebCrypto wants the two 32-byte numbers.
function derToRaw(der) {
  const out = new Uint8Array(64); let o = der[1] & 0x80 ? 2 + (der[1] & 0x7f) : 2;
  for (const end of [32, 64]) {
    if (der[o] !== 2) throw new Error('403 Passkey check failed.');
    let n = der[o + 1], from = o + 2; o = from + n;
    while (n > 32) { from++; n--; }
    out.set(der.slice(from, from + n), end - n);
  }
  return out;
}
const rpFor = (origin, env) => origin === `https://${SITE}` ? SITE : env.DEV && origin === 'http://localhost:8765' ? 'localhost' : null;
async function checkClientData(b64, type, challenge, env) {
  const c = JSON.parse(new TextDecoder().decode(b64u.d(b64)));
  const rp = rpFor(c.origin, env);
  if (c.type !== type || !rp || c.crossOrigin === true || !same(c.challenge, challenge)) throw new Error('403 Passkey check failed.');
  return rp;
}
async function checkAuthData(ad, rp) {
  const want = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(rp)));
  if (ad.length < 37 || want.some((b, i) => b !== ad[i]) || !(ad[32] & 1)) throw new Error('403 Passkey check failed.');
}

export class Family extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.tables();
  }
  // deleteAll() drops the tables too, and the object may live on in memory, so it calls this again.
  async wipe() { await this.ctx.storage.deleteAll(); this.tables(); }
  tables() {
    this.sql.exec('CREATE TABLE IF NOT EXISTS log (seq INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER NOT NULL, d TEXT, m TEXT NOT NULL)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)');
    // th: hash of the phone's token (null: it hasn't updated to 3.0). n: its name, encrypted.
    // sq + dg: how far it has synced and a digest of what it holds, to spot phones that disagree.
    this.sql.exec('CREATE TABLE IF NOT EXISTS phones (id TEXT PRIMARY KEY, th TEXT, n TEXT, acct TEXT, added INTEGER NOT NULL, seen INTEGER NOT NULL, sq INTEGER, dg TEXT, gone INTEGER)');
  }
  get(k) { const r = this.sql.exec('SELECT v FROM kv WHERE k = ?', k).toArray(); return r.length ? JSON.parse(r[0].v) : null; }
  put(k, v) { this.sql.exec('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', k, JSON.stringify(v)); }
  del(k) { this.sql.exec('DELETE FROM kv WHERE k = ?', k); }

  // ----- access -----
  // The first write claims the family for that key; after that only the same key is accepted. The
  // caller must also be a phone in the log: `c` is its id and token hash ({ d, th }).
  auth(keyHash, c, claim) {
    const have = this.get('auth');
    if (have) { if (!same(have, keyHash)) throw new Error('403 This phone is not part of this log.'); }
    else if (claim && !c.th) { this.put('auth', keyHash); this.put('v3', { until: Date.now() + LEGACY_MS }); }
    else if (c.th) throw new Error('401 [enrol] This phone needs to register first.');
    else return;
    if (this.get('closed')) return;
    this.upgrade();
    const row = c.d ? this.phone(c.d) : null;
    if (row && row.gone) throw new Error('403 [removed] This phone was removed from the log.');
    if (c.th) {
      if (!row || !row.th) throw new Error('401 [enrol] This phone needs to register first.');
      if (!same(row.th, c.th)) throw new Error('403 [removed] This phone is not part of this log.');
    } else if ((row && row.th) || !this.legacyOpen()) throw new Error('403 Update the app to keep syncing: close it and open it again.');
    if (row && Date.now() - row.seen > 60_000) this.sql.exec('UPDATE phones SET seen = ? WHERE id = ?', Date.now(), c.d);
  }
  phone(id) { return this.sql.exec('SELECT * FROM phones WHERE id = ?', id).toArray()[0] || null; }
  active() { return this.sql.exec('SELECT * FROM phones WHERE gone IS NULL ORDER BY added').toArray(); }
  legacyOpen() { const v = this.get('v3'); return !!v && v.until > Date.now(); }
  // A log made before 3.0 only knew the phones that get reminders: list those to start with.
  upgrade() {
    if (this.get('v3')) return;
    const subs = this.get('subs') || {};
    for (const d of Object.keys(subs)) {
      const t = this.sql.exec('SELECT MAX(t) AS t FROM log WHERE d = ?', d).one().t || 0;
      this.sql.exec('INSERT OR IGNORE INTO phones (id, added, seen) VALUES (?, ?, ?)', d, subs[d].added, Math.max(t, subs[d].added));
    }
    this.put('v3', { until: Date.now() + LEGACY_MS });
  }
  // Once a phone has been removed, the log's key alone must not let a phone in, so stop accepting
  // phones without a token as soon as every listed phone has one.
  tighten() {
    const n = this.sql.exec('SELECT SUM(gone IS NOT NULL) AS gone, SUM(gone IS NULL AND th IS NULL) AS old FROM phones').one();
    if (n.gone && !n.old && this.legacyOpen()) this.put('v3', { until: 0 });
  }
  // Registers a phone. It must be the log's first phone, hold an unused ticket from an invite, be
  // signed in to an account that has this log, or be updating from an older version.
  async enrol(keyHash, c, { name, ticket, acct }) {
    if (!c.d || !c.th) throw new Error('400 Missing phone id.');
    if (this.get('closed')) { this.auth(keyHash, c, false); return { closed: true }; }
    const have = this.get('auth'), now = Date.now();
    if (have && !same(have, keyHash)) throw new Error('403 This phone is not part of this log.');
    if (!have) { this.put('auth', keyHash); this.put('v3', { until: 0 }); }
    this.upgrade();
    const row = this.phone(c.d);
    const n = typeof name === 'string' && name.startsWith('mr1') && name.length < 1000 ? name : null;
    const byAcct = !!acct && (this.get('accts') || []).includes(acct);
    if (!(row && !row.gone && row.th && same(row.th, c.th))) {
      const tk = typeof ticket === 'string' && HEX64.test(ticket) ? `t:${ticket}` : '';
      const byTicket = !!tk && (this.get(tk) || 0) > now;
      const legacy = this.legacyOpen() && !(row && (row.gone || row.th));
      if (have && !byTicket && !byAcct && !legacy) throw new Error(row && row.gone ? '403 [removed] This phone was removed from the log.' : '403 [removed] This phone needs a new invite to join this log.');
      if (!row && this.active().length >= MAX_PHONES) throw new Error('409 This log already has the most phones it can hold. Remove one first.');
      if (byTicket) this.del(tk);
    }
    this.sql.exec('INSERT INTO phones (id, th, n, acct, added, seen) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET th = excluded.th, n = COALESCE(excluded.n, n), acct = COALESCE(excluded.acct, acct), seen = excluded.seen, gone = NULL',
      c.d, c.th, n, byAcct ? acct : null, now, now);
    this.tighten();
    return { ok: true };
  }
  async ticket(keyHash, c, id) {
    this.auth(keyHash, c, false); this.open();
    if (typeof id !== 'string' || !HEX64.test(id)) throw new Error('400 Bad ticket.');
    this.sql.exec("DELETE FROM kv WHERE k LIKE 't:%' AND CAST(v AS INTEGER) < ?", Date.now());
    this.put(`t:${id}`, Date.now() + INVITE_TTL_MS);
    return { ok: true };
  }
  async rename(keyHash, c, name) {
    this.auth(keyHash, c, false); this.open();
    if (typeof name !== 'string' || !name.startsWith('mr1') || name.length > 1000) throw new Error('400 Bad name.');
    this.sql.exec('UPDATE phones SET n = ? WHERE id = ?', name, c.d);
    return { ok: true };
  }
  // Takes one phone out of the log. Its account loses access too, unless another phone still uses it.
  async remove(keyHash, c, id) {
    this.auth(keyHash, c, false); this.open();
    const row = this.phone(String(id || ''));
    if (!row) return { ok: true };
    this.sql.exec('UPDATE phones SET gone = ? WHERE id = ?', Date.now(), row.id);
    const subs = this.get('subs') || {};
    delete subs[row.id]; this.put('subs', subs);
    if (row.acct && row.id !== c.d && !this.active().some(p => p.acct === row.acct)) this.put('accts', (this.get('accts') || []).filter(a => a !== row.acct));
    this.tighten();
    return { ok: true };
  }
  async link(keyHash, c, acct) {
    this.auth(keyHash, c, false); this.open();
    const list = this.get('accts') || [];
    if (!list.includes(acct)) { if (list.length >= MAX_PHONES) throw new Error('409 Too many accounts on this log.'); list.push(acct); this.put('accts', list); }
    this.sql.exec('UPDATE phones SET acct = ? WHERE id = ?', acct, c.d);
    return { ok: true };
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
  async pull(keyHash, c, after, sq, dg) {
    this.auth(keyHash, c, false);
    if (this.get('closed')) return { closed: true, items: [], more: false };
    const items = []; let bytes = 0, more = false;
    for (const r of this.sql.exec('SELECT seq, t, d, m FROM log WHERE seq > ? ORDER BY seq LIMIT ?', after, PULL_ROWS + 1)) {
      if (items.length >= PULL_ROWS || (items.length && bytes + r.m.length > PULL_BYTES)) { more = true; break; }
      items.push({ seq: r.seq, t: r.t, d: r.d, m: r.m }); bytes += r.m.length;
    }
    const out = { items, more, last: this.sql.exec('SELECT COALESCE(MAX(seq), 0) AS s FROM log').one().s };
    if (c.th) {
      const me = this.phone(c.d);
      if (typeof dg === 'string' && dg.length === 16 && Number.isInteger(sq) && (me.sq !== sq || me.dg !== dg)) this.sql.exec('UPDATE phones SET sq = ?, dg = ? WHERE id = ?', sq, dg, c.d);
      out.peers = this.active().filter(p => p.id !== c.d && p.dg).map(p => ({ sq: p.sq, dg: p.dg }));
    }
    return out;
  }
  async push(keyHash, c, m) {
    this.auth(keyHash, c, true); this.open();
    if (typeof m !== 'string' || !m.startsWith('mr1') || m.length > MAX_ITEM) throw new Error('400 Bad batch.');
    const usage = this.sql.exec('SELECT COUNT(*) AS n, COALESCE(SUM(LENGTH(m)), 0) AS b FROM log').one();
    if (usage.n >= MAX_ROWS || usage.b + m.length > MAX_BYTES) throw new Error('507 This log has reached its storage limit.');
    return { seq: this.sql.exec('INSERT INTO log (t, d, m) VALUES (?, ?, ?) RETURNING seq', Date.now(), c.d, m).one().seq };
  }
  // Ends the log for every phone: the entries, reminders and phone registrations are deleted. Only a
  // marker stays, so the other phones learn that sharing has stopped.
  async close(keyHash, c) {
    this.auth(keyHash, c, false);
    await this.ctx.storage.deleteAlarm();
    this.sql.exec('DELETE FROM log');
    this.sql.exec('DELETE FROM kv');
    this.sql.exec('DELETE FROM phones');
    this.put('auth', keyHash);
    this.put('closed', Date.now());
    return { ok: true };
  }

  // ----- notifications -----
  async subscribe(keyHash, c, sub) {
    this.auth(keyHash, c, true); this.open();
    const device = c.d;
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
    this.sql.exec('INSERT OR IGNORE INTO phones (id, added, seen) VALUES (?, ?, ?)', device, Date.now(), Date.now());   // a phone still on 2.0
    return { ok: true, phones: Object.keys(subs).length };
  }
  async unsubscribe(keyHash, c) {
    this.auth(keyHash, c, false);
    if (this.get('closed')) return { ok: true };
    const subs = this.get('subs') || {};
    delete subs[c.d];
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
  async alerts(keyHash, c, body) {
    this.auth(keyHash, c, true); this.open();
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
      if (inv.used && inv.env) { this.put('inv', { used: inv.used, exp: inv.exp }); await this.ctx.storage.setAlarm(Math.max(inv.exp, Date.now() + 1000)); }
      else if (inv.exp <= Date.now() + 1000) await this.wipe();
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
  async test(keyHash, c) {
    this.auth(keyHash, c, true); this.open();
    const device = c.d;
    const subs = this.get('subs') || {};
    if (!device || !subs[device]) throw new Error('400 Notifications aren\u2019t turned on for this phone.');
    if (!this.bump('test', DAILY_TESTS)) throw new Error('429 That\u2019s enough test notifications for today.');
    return { push: await this.sendPush('Test notification', 'Notifications are working. You\u2019ll get one like this when a feed is due.', device) };
  }
  async status(keyHash, c) {
    this.auth(keyHash, c, false);
    if (this.get('closed')) return { closed: true };
    // A phone that never opened 3.0 and has been silent for two weeks is an old Home Screen icon.
    for (const p of this.active()) if (!p.th && Date.now() - p.seen > 14 * DAY_MS) {
      this.sql.exec('DELETE FROM phones WHERE id = ?', p.id);
      const s = this.get('subs') || {}; delete s[p.id]; this.put('subs', s);
    }
    const log = this.sql.exec('SELECT COUNT(*) AS n, COALESCE(MAX(seq), 0) AS last FROM log').one();
    const subs = this.get('subs') || {};
    const phones = this.active().map(p => ({ id: p.id, n: p.n, added: p.added, seen: p.seen, old: !p.th, acct: !!p.acct, push: !!subs[p.id] }));
    return { phones, entries: log.n, last: log.last, notifyPhones: Object.keys(subs).length, plan: this.get('plan'), lastAlert: this.get('last'), alarmAt: await this.ctx.storage.getAlarm() };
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
  // `n` is a random number from the phone that joins. If the answer is lost on the way, the same phone
  // can ask again for 10 minutes; nobody else can.
  async inviteTake(n) {
    const inv = this.get('inv'), now = Date.now();
    const again = inv && inv.used && inv.env && inv.n && same(inv.n, n) && now - inv.used < RETAKE_MS;
    if (!inv || inv.exp <= now || (inv.used && !again)) throw new Error('404 That invite code has been used or has expired. Ask for a new one.');
    if (again) return { env: inv.env };
    if (typeof n === 'string' && HEX64.test(n)) {
      this.put('inv', { used: now, exp: inv.exp, env: inv.env, n });
      await this.ctx.storage.setAlarm(Math.min(inv.exp, now + RETAKE_MS));
    } else this.put('inv', { used: now, exp: inv.exp });
    return { env: inv.env };
  }
  async inviteCheck() {
    const inv = this.get('inv');
    if (!inv || inv.exp <= Date.now()) return { state: 'expired' };
    return { state: inv.used ? 'used' : 'waiting' };
  }

  // ----- passkey accounts: one object per account -----
  // Only the 'vapid-keys' object uses this: the key that signs passkey challenges.
  async challengeKey() {
    let k = this.get('chal');
    if (!k) { k = b64u.e(crypto.getRandomValues(new Uint8Array(32))); this.put('chal', k); }
    return k;
  }
  // Each challenge is signed by the service, expires, and works once per account.
  async useChallenge(ch) {
    const u8 = b64u.d(ch);
    if (u8.length !== 56) throw new Error('403 Passkey check failed.');
    const key = await challengeHmac(this.env);
    const exp = Number(new DataView(u8.buffer, u8.byteOffset + 16, 8).getBigUint64(0));
    if (!(await crypto.subtle.verify('HMAC', key, u8.slice(24), u8.slice(0, 24)))) throw new Error('403 Passkey check failed.');
    if (exp < Date.now()) throw new Error('408 That took too long. Try again.');
    const used = this.get('used') || {};
    if (used[ch]) throw new Error('403 Passkey check failed.');
    for (const c of Object.keys(used)) if (used[c] < Date.now()) delete used[c];
    used[ch] = exp; this.put('used', used);
  }
  newSession(acct) {
    const tok = [...crypto.getRandomValues(new Uint8Array(32))].map(x => x.toString(16).padStart(2, '0')).join('');
    return sha256hex(tok).then(h => {
      acct.sess = [...(acct.sess || []), h].slice(-MAX_SESSIONS);
      return tok;
    });
  }
  async readNewPasskey(b) {
    const rp = await checkClientData(b.client, 'webauthn.create', b.challenge, this.env);
    const ad = cbor(b64u.d(b.att)).get('authData');
    await checkAuthData(ad, rp);
    if (!(ad[32] & 0x40) || ad.length < 55) throw new Error('400 Bad passkey data.');
    const n = (ad[53] << 8) | ad[54];
    const jwk = coseToJwk(cbor(ad, 55 + n));
    await crypto.subtle.importKey('jwk', jwk, KEY_ALG[jwk.kty], false, ['verify']);
    return { id: b64u.e(ad.slice(55, 55 + n)), jwk, added: Date.now() };
  }
  async acctNew(b) {
    if (this.get('acct')) throw new Error('409 That account already exists. Sign in instead.');
    if (typeof b.env !== 'string' || !b.env.startsWith('mr1') || b.env.length > 4000) throw new Error('400 Bad account.');
    const cred = await this.readNewPasskey(b);
    await this.useChallenge(b.challenge);
    const acct = { creds: [cred], env: b.env, made: Date.now(), sess: [] };
    const tok = await this.newSession(acct);
    this.put('acct', acct);
    return { tok };
  }
  async acctLogin(b) {
    const acct = this.get('acct');
    const cred = acct && acct.creds.find(x => x.id === b.cred);
    if (!cred) throw new Error('404 [noacct] That passkey\u2019s account no longer exists. You can delete the passkey.');
    const rp = await checkClientData(b.client, 'webauthn.get', b.challenge, this.env);
    const ad = b64u.d(b.auth);
    await checkAuthData(ad, rp);
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', b64u.d(b.client)));
    const alg = KEY_ALG[cred.jwk.kty], sig = b64u.d(b.sig);
    const key = await crypto.subtle.importKey('jwk', cred.jwk, alg, false, ['verify']);
    if (!(await crypto.subtle.verify(alg, key, cred.jwk.kty === 'EC' ? derToRaw(sig) : sig, concat(ad, hash)))) throw new Error('403 Passkey check failed.');
    await this.useChallenge(b.challenge);
    const now = this.get('acct');   // re-read: another request may have changed it meanwhile
    if (!now) throw new Error('404 [noacct] That account no longer exists.');
    const tok = await this.newSession(now);
    this.put('acct', now);
    return { tok, env: now.env };
  }
  async session(tok) {
    const acct = this.get('acct');
    if (!acct || typeof tok !== 'string' || !(acct.sess || []).includes(await sha256hex(tok))) throw new Error('401 [signin] Sign in again with your passkey.');
    return this.get('acct');
  }
  async acctCheck(tok) { await this.session(tok); return true; }
  async acctInfo(tok) { const a = await this.session(tok); return { passkeys: a.creds.map(c => ({ id: c.id, added: c.added })) }; }
  async acctSet(tok, env) {
    if (typeof env !== 'string' || !env.startsWith('mr1') || env.length > 4000) throw new Error('400 Bad account.');
    const a = await this.session(tok); a.env = env; this.put('acct', a);
    return { ok: true };
  }
  async acctAdd(b) {
    await this.session(b.tok);
    const cred = await this.readNewPasskey(b);
    await this.useChallenge(b.challenge);
    const a = await this.session(b.tok);
    if (a.creds.length >= MAX_PASSKEYS) throw new Error('409 This account has the most passkeys it can hold.');
    a.creds = [...a.creds.filter(x => x.id !== cred.id), cred];
    this.put('acct', a);
    return { passkeys: a.creds.length };
  }
  async acctOut(tok) {
    const h = await sha256hex(String(tok)), a = await this.session(tok);
    a.sess = a.sess.filter(x => x !== h); this.put('acct', a);
    return { ok: true };
  }
  async acctDel(tok) { await this.session(tok); await this.wipe(); return { ok: true }; }
}
let hmacKey = null;
async function challengeHmac(env) {
  if (!hmacKey) hmacKey = await crypto.subtle.importKey('raw', b64u.d(await env.FAMILY.get(env.FAMILY.idFromName('vapid-keys')).challengeKey()), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  return hmacKey;
}
async function newChallenge(env) {
  const head = crypto.getRandomValues(new Uint8Array(24));
  new DataView(head.buffer).setBigUint64(16, BigInt(Date.now() + CHALLENGE_MS));
  return b64u.e(concat(head, new Uint8Array(await crypto.subtle.sign('HMAC', await challengeHmac(env), head))));
}

// ---------- the site ----------
const SECURITY = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'publickey-credentials-create=(self), publickey-credentials-get=(self), camera=(), microphone=(), geolocation=(), payment=(), interest-cohort=()',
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
        const out = inv[1] === 'new' ? await stub.inviteNew(body.env) : inv[1] === 'take' ? await stub.inviteTake(body.n) : await stub.inviteCheck();
        return json(out, 200, headers);
      }

      if (url.pathname === '/v1/acct/challenge') return json({ challenge: await newChallenge(env) }, 200, headers);
      const ac = url.pathname.match(/^\/v1\/acct\/(new|login|info|set|add|out|del)$/);
      const account = id => { if (typeof id !== 'string' || !HEX64.test(id)) throw new Error('400 Bad account id.'); return env.FAMILY.get(env.FAMILY.idFromName('acct-' + id)); };
      if (ac) {
        const stub = account(body.id);
        let out;
        switch (ac[1]) {
          case 'new': out = await stub.acctNew(body); break;
          case 'login': out = await stub.acctLogin(body); break;
          case 'info': out = await stub.acctInfo(body.tok); break;
          case 'set': out = await stub.acctSet(body.tok, body.env); break;
          case 'add': out = await stub.acctAdd(body); break;
          case 'out': out = await stub.acctOut(body.tok); break;
          default: out = await stub.acctDel(body.tok);
        }
        return json(out, 200, headers);
      }

      const m = url.pathname.match(/^\/v1\/f\/([^/]+)\/(enrol|ticket|rename|remove|link|pull|push|alerts|test|status|sub|unsub|close)$/);
      if (!m) return json({ error: 'Not found.' }, 404, headers);
      if (!FID_RE.test(m[1])) return json({ error: 'Bad family id.' }, 400, headers);
      if (typeof body.a !== 'string' || !HEX64.test(body.a)) return json({ error: 'Missing family key.' }, 401, headers);
      const keyHash = await sha256hex(body.a);
      const stub = env.FAMILY.get(env.FAMILY.idFromName(m[1]));
      const c = { d: String(body.d || '').slice(0, 32), th: typeof body.k === 'string' && HEX64.test(body.k) ? await sha256hex(body.k) : '' };
      // The account's own object checks its session; the log then checks the account belongs to it.
      const acct = body.acct && (m[2] === 'enrol' || m[2] === 'link') ? body.acct : null;
      let acctId = '';
      if (acct) {
        try { await account(acct.id).acctCheck(acct.tok); acctId = acct.id; }
        catch (e) { if (m[2] === 'link') throw e; }
      }
      let out;
      switch (m[2]) {
        case 'enrol': out = await stub.enrol(keyHash, c, { name: body.n, ticket: body.ticket ? await sha256hex(String(body.ticket)) : '', acct: acctId }); break;
        case 'ticket': out = await stub.ticket(keyHash, c, body.id); break;
        case 'rename': out = await stub.rename(keyHash, c, body.n); break;
        case 'remove': out = await stub.remove(keyHash, c, body.id); break;
        case 'link': if (!acctId) throw new Error('400 Bad account id.'); out = await stub.link(keyHash, c, acctId); break;
        case 'pull': out = await stub.pull(keyHash, c, Math.max(0, Math.floor(Number(body.after) || 0)), body.sq, body.dg); break;
        case 'push': out = await stub.push(keyHash, c, body.m); break;
        case 'alerts': out = await stub.alerts(keyHash, c, { w: body.w, items: body.items }); break;
        case 'status': out = await stub.status(keyHash, c); break;
        case 'sub': out = await stub.subscribe(keyHash, c, body.sub); break;
        case 'unsub': out = await stub.unsubscribe(keyHash, c); break;
        case 'close': out = await stub.close(keyHash, c); break;
        default: out = await stub.test(keyHash, c);
      }
      return json(out, 200, headers);
    } catch (e) {
      const msg = String((e && e.message) || e);
      const code = /^([45]\d\d)\b/.exec(msg);
      const tag = /^\d{3} \[(\w+)\]/.exec(msg);
      return json({ error: msg.replace(/^\d{3}\s*(\[\w+\]\s*)?/, ''), code: tag ? tag[1] : undefined }, code ? Number(code[1]) : 500, headers);
    }
  },
};
