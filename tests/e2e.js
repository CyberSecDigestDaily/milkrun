// End-to-end tests on emulated phones: sync, invites, the phone list, removing phones, upgrades from
// 2.0.2, stuck requests, and passkey accounts (Chromium's virtual passkey app).
//   1. npx wrangler dev --port 8787 --var DEV:1        (in sync-worker/)
//   2. OLD=<folder with a 2.0.2 checkout> PREV=<folder with a 3.0.0 or later checkout> node tests/e2e.js      (needs playwright)
const { chromium, devices } = require('playwright');
const http = require('http'), fs = require('fs'), path = require('path');
const API = process.env.API || 'http://127.0.0.1:8787';
const ROOT = path.join(__dirname, '..'), OLD = process.env.OLD, PREV = process.env.PREV;
const TYPES = { html: 'text/html', js: 'text/javascript', webmanifest: 'application/manifest+json', png: 'image/png', svg: 'image/svg+xml' };
// PART=sleep, dairy or sync runs one part, so they can run side by side, each with its own PORT.
// The phones always see localhost:8765, the address the service accepts.
const PORT = Number(process.env.PORT || 8765), PART = process.env.PART, part = n => !PART || PART === n;
const APP = `http://localhost:8765/?api=${encodeURIComponent(API)}`;
let serveOld = false;
const site = http.createServer((q, a) => {
  const f = path.join(serveOld === 'prev' ? PREV : serveOld ? OLD : ROOT, new URL(q.url, 'http://x').pathname.replace(/\/$/, '/index.html'));
  if (!fs.existsSync(f)) { a.writeHead(404); return a.end(); }
  a.writeHead(200, { 'Content-Type': TYPES[f.split('.').pop()] || 'text/plain', 'Cache-Control': 'no-store' }); a.end(fs.readFileSync(f));
});
const sleep = ms => new Promise(r => setTimeout(r, ms));
const errors = []; let pass = 0, fail = 0;
const check = (name, ok, extra) => { ok ? pass++ : fail++; console.log(ok ? 'PASS' : 'FAIL', name, ok || extra === undefined ? '' : JSON.stringify(extra)); };
async function until(p, fn, arg, ms = 12000) { const t = Date.now(); for (;;) { let v; try { v = await p.evaluate(fn, arg); } catch (e) {} if (v) return v; if (Date.now() - t > ms) return v; await sleep(150); } }

(async () => {
  await new Promise(r => site.listen(PORT, r));
  const browser = await chromium.launch({ args: [`--host-resolver-rules=MAP localhost:8765 127.0.0.1:${PORT}`] });
  async function phone(name, { hash = '', keep } = {}) {
    const ctx = keep || await browser.newContext({ ...devices['iPhone 14 Pro'], serviceWorkers: 'block' });
    if (!keep) await ctx.addInitScript(() => Object.defineProperty(navigator, 'standalone', { get: () => true }));
    const p = await ctx.newPage(); p.ctx = ctx;
    p.on('pageerror', e => errors.push(`${name}: ${e.message}`));
    p.on('console', m => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) errors.push(`${name}: ${m.text()}`); });
    await p.goto(APP + hash); await sleep(500);
    p.cdp = await ctx.newCDPSession(p); await p.cdp.send('WebAuthn.enable');
    p.keys = (await p.cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } })).authenticatorId;
    return p;
  }
  const start = p => p.click('[data-act="welcomeStart"]');
  const feed = async (p, ml) => { await p.click('.tab[data-to="now"]'); await p.click('.act.feed'); await p.fill('#amt', String(ml)); await p.click('.sh-save'); await p.evaluate(() => flush()); };
  const info = p => p.evaluate(() => ({ n: live().length, fam: L.fam, err: L.err, stop: L.stop, out: Object.keys(L.out).length, dev: L.dev, acct: !!L.acct, dirty: L.acctDirty }));
  const phones = async p => { await p.evaluate(() => loadStatus()); return p.evaluate(() => ((status && status.phones) || []).map(x => ({ id: x.id, name: phoneName(x), old: x.old }))); };
  const sync = async (...ps) => { for (let i = 0; i < 2; i++) for (const p of ps) await p.evaluate(() => flush()); };
  const settings = p => p.click('.tab[data-to="settings"]');
  const invite = async p => { await settings(p); await p.click('[data-act="invite"]'); const c = await until(p, () => F.code); await p.click('.sh-cancel'); return c; };
  const toast = p => p.evaluate(() => document.querySelector('#toastMsg').textContent);

  // --- sleep, measurements, trends and the report, on two phones ---
  if (part('sleep')) {
    const home = p => p.click('.tab[data-to="now"]'), hist = p => p.click('.tab[data-to="history"]'), text = (p, s) => p.evaluate(s => document.querySelector(s).innerText, s);
    if (PREV) serveOld = 'prev';
    const P = await phone('P'); await start(P); await feed(P, 90);
    const pc = await invite(P); const Q = await phone('Q'); await Q.fill('#welcomeCode', pc); await Q.click('[data-act="welcomeJoin"]');
    await until(Q, () => document.querySelector('#phoneName')); await Q.click('.sh-cancel'); await sync(P, Q);
    serveOld = false; await P.reload(); await sleep(700);
    await home(P); await P.click('[data-act="sleep"]'); await sync(P, Q);
    if (PREV) {
      await feed(Q, 50); await sync(Q, P);
      check('a phone still on 3.0 keeps syncing and keeps the sleep', (await info(Q)).n === 3 && (await info(P)).n === 3 && await Q.evaluate(() => live().some(e => e.k === 's' && e.e === 0)));
      await Q.reload(); await sleep(700); await sync(Q);
    }
    await home(Q); check('the other phone shows the baby asleep', /Asleep/.test(await text(Q, '#sleepBox')), await text(Q, '#sleepBox'));
    await Q.evaluate(() => { const e = asleep()[0]; setEv(Object.assign({}, e, { s: e.s - 90 * MIN })); commit(); });
    await Q.click('[data-act="sleep"]'); check('waking on the other phone reports the length', /Slept 1h 30m/.test(await toast(Q)), await toast(Q));
    await Q.click('#toastBtn'); check('waking can be undone', await Q.evaluate(() => asleep().length === 1));
    await sleep(400); await Q.click('[data-act="sleep"]'); await sync(Q, P);
    check('the first phone sees it ended', await P.evaluate(() => !asleep().length && sleeps()[0].e > sleeps()[0].s) && /Awake/.test(await text(P, '#sleepBox')));
    await P.ctx.setOffline(true); await Q.ctx.setOffline(true); await P.click('[data-act="sleep"]'); await Q.click('[data-act="sleep"]');
    await P.ctx.setOffline(false); await Q.ctx.setOffline(false); await sync(P, Q, P);
    check('sleep started on both phones offline counts once', await P.evaluate(() => { const o = asleep(), n = Date.now(); return o.length === 2 && sleepMs(n - HOUR, n) <= HOUR && sleepMs(o[1].s, n) <= n - o[1].s; }));
    await P.click('[data-act="sleep"]'); await sync(P, Q); check('one tap ends both', await Q.evaluate(() => !asleep().length));
    await Q.evaluate(() => { const n = Date.now(); setEv({ i: 'forgot', k: 's', s: n - 20 * HOUR, e: 0 }); commit(); });
    await Q.click('[data-act="sleep"]'); check('a forgotten sleep asks for the real wake time', await Q.evaluate(() => F.kind === 'sleep' && F.open && !S.ev.forgot.e));
    await Q.click('[data-act="stillAsleep"]');
    const w = await Q.evaluate(() => { const t = Date.now() - 12 * HOUR; $('#eDate').value = fmt.date(t); $('#eTime').value = fmt.time(t); updateRel(); return $('#whenRel').textContent; });
    await Q.click('.sh-save'); check('and saves it', /Slept (7h 59m|8h)/.test(w) && await Q.evaluate(() => S.ev.forgot.e > 0), w);
    await Q.evaluate(() => { openSleep(S.ev.forgot); $('#eDate').value = '2020-01-01'; saveSheet(); });
    check('a wake time before the start is refused', /before the sleep/.test(await toast(Q))); await Q.click('.sh-cancel');
    await hist(P); await P.click('[data-act="addGrowth"]'); await P.fill('#gWt', '4250'); await P.click('.sh-save'); check('grams typed as kg are refused', /in kg/.test(await toast(P)));
    await P.fill('#gWt', '4,25'); check('kg is shown in lb and oz', (await text(P, '#gHint')) === '9 lb 6 oz', await text(P, '#gHint')); await P.fill('#gHd', '38.2'); await P.click('.sh-save'); await sync(P, Q);
    check('measurements reach the other phone', await Q.evaluate(() => growthText(growth()[0]) === '4.25 kg (9 lb 6 oz), head 38.2 cm'), await Q.evaluate(() => growthText(growth()[0])));
    await P.click('.trend [data-v="weight"]'); check('one weight shows without a chart', /second weight/.test(await text(P, '.trend')));
    // Ten days of made-up history, to check totals, averages and the report.
    await P.evaluate(() => {
      for (let d = 1; d <= 9; d++) for (let h = 0; h < 8; h++) { const t = dayStart(Date.now(), -d) + (h * 3 + 1) * HOUR; setEv({ i: `f${d}${h}`, k: 'f', s: t, e: t, b: 100, m: 'f' }); if (h < 6) setEv({ i: `n${d}${h}`, k: 'n', s: t + 5 * MIN, w: 1, d: h < 2 ? 1 : 0 }); setEv({ i: `s${d}${h}`, k: 's', s: t + 30 * MIN, e: t + 150 * MIN }); }
      setEv({ i: 'g1', k: 'g', s: Date.now() - 8 * DAY, wt: 3980, len: 530, hd: 0 });
      S.cfg.name = 'Zoë (test) Łucja'; S.cfg.born = fmt.date(Date.now() - 40 * DAY); cfgChanged();
    });
    await P.click('.trend [data-v="milk"]'); check('daily averages', /Average: 800 ml over 8 feeds a day/.test(await text(P, '.trend')), await text(P, '.trend'));
    check('the age shows', (await text(P, '#brandAge')) === '5 weeks', await text(P, '#brandAge'));
    await P.evaluate(() => { L.hideAcct = L.hidePush = true; save(); renderNotices(); $('#toast').classList.remove('show'); });
    for (const v of ['milk', 'nappy', 'sleep', 'weight']) { await P.click(`.trend [data-v="${v}"]`); await P.waitForTimeout(100); await P.screenshot({ path: `/tmp/s-trend-${v}.png` }); }
    const saved = await P.evaluate(async () => { const got = {}; window.shareOrDownload = (n, t, c) => { got[n.split('.').pop()] = typeof c === 'string' ? c : Array.from(c); }; exportData('csv'); makeReport(28); return got; });
    const csv = saved.csv.split('\n').map(l => l.split(',').length); check('every CSV row has the same columns', new Set(csv).size === 1 && csv[0] === 15, [...new Set(csv)]);
    fs.writeFileSync('/tmp/report.pdf', Buffer.from(saved.pdf)); check('the report is a PDF', Buffer.from(saved.pdf).toString('latin1').startsWith('%PDF-1.4') && Buffer.from(saved.pdf).toString('latin1').includes('Zo\u00eb \\(test\\) Lucja'));
    await sync(P, Q, P); check('both phones end up equal', await P.evaluate(() => digest('x')) === await Q.evaluate(() => digest('x')));
    await hist(P); await P.evaluate(() => { $('#toast').classList.remove('show'); openSleep(); }); await sleep(400); await P.screenshot({ path: '/tmp/s-sleep.png' }); await P.click('.sh-cancel');
    await P.evaluate(() => openGrowth()); await sleep(400); await P.screenshot({ path: '/tmp/s-growth.png' }); await P.click('.sh-cancel');
    await home(P); await P.screenshot({ path: '/tmp/s-home.png' }); await P.click('[data-act="sleep"]'); await P.evaluate(() => $('#toast').classList.remove('show')); await sleep(300); await P.screenshot({ path: '/tmp/s-home-asleep.png' });
    await P.setViewportSize({ width: 393, height: 852 }); await sleep(200); await P.screenshot({ path: '/tmp/s-home-full.png' }); await P.setViewportSize({ width: 375, height: 667 }); await sleep(200); check('the 24-hour summary is clear of the buttons on a small iPhone', await P.evaluate(() => $('.day-sum').getBoundingClientRect().bottom <= $('.acts').getBoundingClientRect().top)); await P.screenshot({ path: '/tmp/s-home-se.png' });
    await settings(P); await P.setViewportSize({ width: 393, height: 852 }); await P.screenshot({ path: '/tmp/s-set.png' });
  }

  // --- dairy and dairy-free, on two phones, one of them updating later ---
  if (part('dairy')) {
    const home = p => p.click('.tab[data-to="now"]'), hist = p => p.click('.tab[data-to="history"]'), text = (p, s) => p.evaluate(s => document.querySelector(s).innerText, s);
    const on = p => p.evaluate(() => [...document.querySelectorAll('#sheet [data-act="dairy"][aria-pressed="true"]')].map(c => c.dataset.v).join());
    if (PREV) serveOld = 'prev';
    const M = await phone('M'); await start(M); await feed(M, 90); await M.evaluate(() => { const e = feeds()[0]; setEv(Object.assign({}, e, { s: e.s - 3 * HOUR, e: e.s - 3 * HOUR })); commit(); }); const mc = await invite(M);
    const N = await phone('N'); await N.fill('#welcomeCode', mc); await N.click('[data-act="welcomeJoin"]');
    await until(N, () => document.querySelector('#phoneName')); await N.click('.sh-cancel'); await sync(M, N);
    const before = await M.evaluate(() => JSON.stringify(S.ev));
    serveOld = false; await M.reload(); await sleep(700); await home(M);
    check('updating leaves logged feeds exactly as they were', await M.evaluate(() => JSON.stringify(S.ev)) === before);
    check('unmarked feeds are not guessed', !/dairy|marked/.test(await text(M, '#v-now')), await text(M, '#v-now'));
    await M.click('.act.feed'); check('nothing is chosen the first time', await on(M) === '');
    await M.fill('#amt', '60'); check('the Kendamil scoops show', /Kendamil: 2/.test(await text(M, '#scoops')));
    await M.click('[data-act="dairy"][data-v="n"]'); check('and hide for dairy-free', await text(M, '#scoops') === '');
    await sleep(400); await M.screenshot({ path: '/tmp/s-dairy-sheet.png' });
    await M.click('.sh-save'); await sync(M, N);
    if (PREV) {
      await N.evaluate(() => { openFeed(feeds()[0]); document.querySelector('#amt').value = '65'; saveSheet(); }); await sync(N, M);
      check('a phone not updated yet keeps the mark when it edits the feed', await M.evaluate(() => feeds()[0].b === 65 && feeds()[0].dy === 'n'));
      await N.reload(); await sleep(700);
    }
    await home(N); check('the other phone shows dairy-free', /ml of dairy-free formula/.test(await text(N, '#facts')), await text(N, '#facts'));
    await N.click('.act.feed'); check('it remembers the last choice', await on(N) === 'n');
    await N.click('[data-act="milk"][data-v="e"]'); check('expressed milk does not take on the formula choice', await on(N) === '');
    await N.click('[data-act="milk"][data-v="f"]'); check('and formula gets it back', await on(N) === 'n');
    await N.click('[data-act="dairy"][data-v="y"]'); await N.click('[data-act="milk"][data-v="e"]'); check('a choice made by hand stays', await on(N) === 'y');
    await N.fill('#amt', '40'); await N.click('.sh-save'); await sync(N, M);
    const ml = PREV ? 65 : 60, want = `${ml} ml dairy-free, 40 ml dairy, 90 ml not marked`;
    check('home splits the last 24 hours', (await text(M, '.day-sum')).includes(`(${ml} dairy-free, 40 dairy)`), await text(M, '.day-sum'));
    await M.evaluate(() => { const id = Object.values(S.ev).find(e => e.b === 90).i; openFeed(S.ev[id]); });
    check('an old feed opens unmarked', await on(M) === ''); await M.click('[data-act="dairy"][data-v="n"]'); await M.click('.sh-save'); await sync(M, N);
    check('an old feed can be marked, on both phones', await N.evaluate(() => Object.values(S.ev).find(e => e.b === 90).dy) === 'n');
    await M.click('#toastBtn'); await sync(M, N); check('and that can be undone', await N.evaluate(() => !Object.values(S.ev).find(e => e.b === 90).dy));
    await M.evaluate(() => { const e = feeds().find(x => x.dy === 'n'); openFeed(e); }); await M.click('[data-act="dairy"][data-v="n"]'); check('a second tap clears the choice', await on(M) === ''); await M.click('.sh-cancel');
    const saved = await M.evaluate(async () => { const got = {}, f = window.shareOrDownload; window.shareOrDownload = (n, t, c) => { got[n.split('.').pop()] = typeof c === 'string' ? c : Array.from(c); }; exportData('csv'); exportData('json'); makeReport(7); window.shareOrDownload = f; return got; });
    check('CSV has a dairy column', /,dairy$/m.test(saved.csv) && /,dairy-free$/m.test(saved.csv), saved.csv);
    check('a backup keeps the marks', JSON.parse(saved.json).ev.filter(e => e.dy).length === 2);
    fs.writeFileSync('/tmp/report-dairy.pdf', Buffer.from(saved.pdf)); check('the report splits the milk', Buffer.from(saved.pdf).toString('latin1').includes(want));
    check('both phones hold the same dairy log', await M.evaluate(() => digest('x')) === await N.evaluate(() => digest('x')));
    await M.evaluate(() => { L.hideAcct = L.hidePush = true; save(); renderNotices(); setEv({ i: 'nn', k: 'n', s: Date.now() - HOUR, w: 1, d: 1 }); for (let h = 5; h < 23; h += 3) { setEv({ i: `df${h}`, k: 'f', s: Date.now() - h * HOUR, b: 120, m: 'f', dy: 'n' }); setEv({ i: `dn${h}`, k: 'n', s: Date.now() - h * HOUR, w: h > 5 ? 1 : 0, d: h > 15 ? 1 : 0 }); } setEv({ i: 'ss', k: 's', s: Date.now() - 4 * HOUR, e: Date.now() - 2 * HOUR }); commit(); $('#toast').classList.remove('show'); });
    await home(M); await sleep(300); await M.screenshot({ path: '/tmp/s-dairy-home.png' });
    await M.setViewportSize({ width: 375, height: 667 }); await sleep(200); check('the split fits above the buttons on a small iPhone', await M.evaluate(() => $('.day-sum').getBoundingClientRect().bottom <= $('.acts').getBoundingClientRect().top)); await M.screenshot({ path: '/tmp/s-dairy-se.png' });
    await M.setViewportSize({ width: 393, height: 660 }); await hist(M); await sleep(200); await M.screenshot({ path: '/tmp/s-dairy-history.png' });
  }

  if (!part('sync')) return finish();

  // --- two phones ---
  const A = await phone('A'); await start(A); await feed(A, 90); await feed(A, 75);
  const code = await invite(A);
  const B = await phone('B'); await B.fill('#welcomeCode', code); await B.click('[data-act="welcomeJoin"]');
  await until(B, () => document.querySelector('#phoneName'));
  await B.fill('#phoneName', 'Phoebe\u2019s iPhone'); await B.click('[data-act="nameSave"]'); await sleep(600);
  await feed(B, 120); await sync(A, B);
  check('two phones hold the same log', (await info(A)).n === 3 && (await info(B)).n === 3, [await info(A), await info(B)]);
  let list = await phones(A);
  check('the list shows exactly two phones, with names', list.length === 2 && list.some(x => x.name === 'Phoebe\u2019s iPhone'), list);
  const X = await phone('X'); await X.fill('#welcomeCode', code); await X.click('[data-act="welcomeJoin"]'); await sleep(1200);
  check('a used invite is refused', /used or has expired/.test(await toast(X)) && (await info(X)).n === 0);
  check('the log\u2019s key alone does not let a new phone in', await X.evaluate(async f => { L.fam = f; K = null; L.live = true; await pull(); return L.stop === 'removed' && !live().length; }, (await info(A)).fam));

  // --- both phones offline, edits on both sides, a slow clock ---
  await A.ctx.setOffline(true); await B.ctx.setOffline(true);
  await feed(A, 61); await feed(B, 62);
  await A.ctx.setOffline(false); await B.ctx.setOffline(false); await sync(A, B, A);
  check('entries logged offline on both phones merge', (await info(A)).n === 5 && (await info(B)).n === 5);
  await B.evaluate(() => { const real = Date.now; Date.now = () => real() - 3600e3; deleteEvent(live().find(e => e.b === 61).i); Date.now = real; });
  await sync(B, A);
  check('a phone with a slow clock can still delete an entry', (await info(A)).n === 4, await info(A));

  // --- a request that never finishes ---
  await A.evaluate(() => { const f = window.fetch, st = window.setTimeout; window.__f = f; window.__st = st; window.setTimeout = (fn, ms, ...a) => st(fn, ms === 20000 ? 800 : ms, ...a); window.fetch = (u, o) => new Promise((_, no) => o.signal.addEventListener('abort', () => no(new Error('aborted')))); });
  await feed(A, 63);
  check('a stuck request gives up and is reported, not shown as synced', !!(await info(A)).err && (await info(A)).out === 1, await info(A));
  await A.evaluate(() => { window.fetch = window.__f; window.setTimeout = window.__st; });
  await sync(A, B);
  check('sync recovers without a restart', (await info(A)).err === '' && (await info(B)).n === 5, [await info(A), await info(B)]);

  // --- a lost answer to an invite, and phones that drift apart ---
  const code2 = await invite(A);
  const C = await phone('C');
  await C.evaluate(() => { const f = window.fetch; let lost = false; window.fetch = async (u, o) => { const r = await f(u, o); if (String(u).endsWith('/invite/take') && !lost) { lost = true; throw new Error('lost'); } return r; }; });
  await C.fill('#welcomeCode', code2); await C.click('[data-act="welcomeJoin"]');
  await until(C, () => document.querySelector('#phoneName') && live().length === 5);
  check('an invite survives a lost answer', (await info(C)).n === 5, await info(C));
  await C.click('.sh-cancel');
  await C.evaluate(() => { const e = live()[0]; delete S.ev[e.i]; save(); });
  await sync(A, B, C); await sleep(400); await sync(C, A);
  check('a phone that lost an entry notices and repairs itself', (await info(C)).n === 5, await info(C));

  // --- removing one phone ---
  await settings(A); await until(A, () => status && status.phones && status.phones.length === 3);
  const cDev = (await info(C)).dev;
  await A.click(`[data-act="phoneOut"][data-id="${cDev}"]`); await A.click('[data-act="phoneOutYes"]'); await sleep(600);
  await feed(C, 99); await feed(A, 64); await sync(A, B, C);
  const ci = await info(C);
  check('a removed phone stops, keeps its entries and says so', ci.stop === 'removed' && ci.n === 6 && ci.fam === (await info(A)).fam && await C.isVisible('[data-act="rejoin"]'), ci);
  check('the other two carry on', (await info(A)).n === 6 && (await info(B)).n === 6 && (await phones(B)).length === 2, [await info(A), await info(B)]);
  const code3 = await invite(B);
  await C.click('.tab[data-to="now"]'); await C.click('[data-act="rejoin"]'); await C.fill('#rejoinCode', code3); await C.click('[data-act="rejoinCode"]');
  await until(C, () => !L.stop && document.querySelector('#phoneName')); await C.click('.sh-cancel'); await sync(C, A);
  check('it can come back by invite with what it logged meanwhile', (await info(A)).n === 7, await info(A));
  await settings(C); await C.click('[data-act="erase"]'); await C.click('[data-act="leaveYes"]'); await until(C, () => !live().length, 0, 15000); await sync(A);
  check('Delete everything, only from this phone, leaves the shared log alone', (await phones(A)).length === 2 && (await info(A)).n === 7 && !(await info(A)).stop && (await info(C)).n === 0, [await phones(A), await info(A), await info(C), await toast(C)]);

  // --- passkeys ---
  await settings(A); await A.click('[data-act="acctNew"]'); await until(A, () => L.acct && !L.acctDirty);
  check('creating a passkey account works', (await info(A)).acct && !(await info(A)).dirty, [await info(A), await toast(A)]);
  const seen = []; A.on('request', q => seen.push(q.postData() || ''));
  const creds = (await A.cdp.send('WebAuthn.getCredentials', { authenticatorId: A.keys })).credentials;
  check('one passkey is stored, with its handle', creds.length === 1 && !!creds[0].userHandle);
  const clone = async p => { for (const c of creds) await p.cdp.send('WebAuthn.addCredential', { authenticatorId: p.keys, credential: c }); };
  const D = await phone('D'); await clone(D);   // the same person after adding the app again: empty storage, same passkey
  const sent = []; D.on('request', q => { if (/\/v1\//.test(q.url())) sent.push(q.postData() || ''); });
  await D.click('[data-act="acctIn"]'); await until(D, () => document.querySelector('#phoneName') && live().length === 7);
  check('signing in on an empty phone brings the whole log back', (await info(D)).n === 7, [await info(D), await toast(D)]);
  const h = await D.evaluate(() => L.acct.h), fam = (await info(D)).fam;
  check('the service never receives the handle or the log secret', sent.length > 3 && !sent.some(x => x.includes(h) || x.includes(fam)) && !sent.some(x => x.includes(creds[0].userHandle)));
  await D.screenshot({ path: '/tmp/s-name.png' });
  await D.click(`[data-act="oldPick"][data-id="${(await info(A)).dev}"]`); await D.click('[data-act="nameSave"]'); await sleep(900);
  list = await phones(B);
  check('the old copy is replaced: still two phones', list.length === 2 && list.some(x => x.id !== (list.find(y => y.name.startsWith('Phoebe')) || {}).id), list);
  await sync(A); check('the old copy is told', (await info(A)).stop === 'removed');
  await feed(D, 88); await sync(D, B); check('the new copy and the partner stay in sync', (await info(B)).n === 8);
  const Y = await phone('Y'); await Y.click('[data-act="acctIn"]').catch(() => {}); await sleep(1500);
  check('no passkey, no way in', !(await info(Y)).acct && (await info(Y)).n === 0);
  const forged = await D.evaluate(async () => { const out = []; for (const b of [{ id: L.acct.id, cred: 'x' }, { id: L.acct.id, tok: 'no' }]) { try { await post(b.tok ? '/v1/acct/info' : '/v1/acct/login', b); out.push('in'); } catch (e) { out.push(e.status); } } return out; });
  check('forged sign-ins are refused', !forged.includes('in') && forged.every(x => x >= 400 && x < 500), forged);
  const tamper = await D.evaluate(async () => {
    const run = async (mut, reuse) => {
      const ch = reuse || (await post('/v1/acct/challenge', {})).challenge;
      const c = await navigator.credentials.get({ publicKey: { challenge: b64u.d(ch) } });
      const b = { id: L.acct.id, cred: ub(c.rawId), challenge: ch, client: ub(c.response.clientDataJSON), auth: ub(c.response.authenticatorData), sig: ub(c.response.signature) };
      mut(b); try { await post('/v1/acct/login', b); return ['in', ch]; } catch (e) { return [e.status, ch]; }
    };
    const good = await run(() => {});
    const flip = await run(b => { const a = b64u.d(b.auth); a[33] ^= 1; b.auth = b64u.e(a); });
    const own = b64u.e(new Uint8Array(56)); const made = await run(() => {}, own);
    const again = await run(() => {}, good[1]);
    return [good[0], flip[0], made[0], again[0]];
  });
  check('changed, made-up and repeated passkey answers are refused', tamper.join() === 'in,403,403,403', tamper);
  await settings(D); await sleep(500); await D.screenshot({ path: '/tmp/s-settings.png', fullPage: true });

  // --- upgrade from 2.0.2: the live situation, with an old icon still on the list ---
  if (OLD) {
    serveOld = true;
    const P1 = await phone('old1'); await start(P1); await feed(P1, 70); const oc = await invite(P1);
    const P2 = await phone('old2'); await P2.fill('#welcomeCode', oc); await P2.click('[data-act="welcomeJoin"]'); await sleep(2000);
    const P3c = await invite(P1); const P3 = await phone('ghost'); await P3.fill('#welcomeCode', P3c); await P3.click('[data-act="welcomeJoin"]'); await sleep(2000);
    const subFor = (p, x) => p.evaluate(async x => { await api('sub', { d: L.dev, sub: { endpoint: 'https://web.push.apple.com/' + x, keys: { p256dh: 'a', auth: 'b' } } }); }, x);
    // v2 data as the live service stored it: no phone list yet.
    await subFor(P1, 'one'); await subFor(P2, 'two'); await subFor(P3, 'ghost');
    await feed(P2, 71); await feed(P1, 72);
    serveOld = false;
    await P1.reload(); await sleep(1500); await sync(P1);
    check('an updated phone keeps its log', (await info(P1)).n === 3 && !(await info(P1)).stop && !(await info(P1)).err, await info(P1));
    await P2.evaluate(() => { openFeed(); document.querySelector('#amt').value = '73'; saveSheet(); return flush(); }); await sync(P1);
    check('a phone still on 2.0.2 keeps syncing with an updated one', (await info(P1)).n === 4, await info(P1));
    await P2.reload(); await sleep(1500); await sync(P2, P1);
    const l1 = await phones(P1); console.log('     phones after upgrade:', JSON.stringify(l1));
    const gid = (await P3.evaluate(() => L.dev));
    await settings(P1); await P1.evaluate(() => loadStatus()); await P1.screenshot({ path: '/tmp/s-upgrade.png', fullPage: true });
    await P1.evaluate(id => api('remove', { id }), gid);
    await sync(P1, P2);
    check('removing the old icon leaves two phones that still sync', (await phones(P1)).length === 2 && (await info(P2)).n === 4 && !(await info(P2)).stop, await phones(P1));
    await P3.reload(); await sleep(1500);
    check('the old icon stops and keeps its entries', (await info(P3)).stop === 'removed' && (await info(P3)).n >= 1, await info(P3));
  }

  // --- everyone out ---
  await settings(D); await until(D, () => others().length === 1); await D.click('[data-act="erase"]'); await D.click('[data-act="eraseYes"]'); await sleep(2000); await sync(B);
  check('deleting for everyone stops the partner\u2019s phone without losing her copy or starting a separate log', (await info(B)).stop === 'closed' && (await info(B)).n === 8, await info(B));
  const E = await phone('E'); await clone(E); await E.click('[data-act="acctIn"]'); await sleep(1500);
  check('the deleted account is gone', /no longer exists/.test(await toast(E)), await toast(E));

  return finish();

  async function finish() {
  console.log(`\n${pass} passed, ${fail} failed; page errors: ${errors.length ? errors.join('\n') : 'none'}`);
  await browser.close(); site.close(); process.exit(fail || errors.length ? 1 : 0);
  }
})().catch(e => { console.error(e); process.exit(2); });
