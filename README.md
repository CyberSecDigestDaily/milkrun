# Baby Feed Tracker

A free, night-friendly baby feed, nappy and sleep tracker: log bottle feeds, nappies and sleep with exact amounts and times, see when the next feed is due, get a reminder on your phone, and share the log with your partner.

**Live:** https://babyfeedtracker.co.uk (formerly Milk Run, at https://cybersecdigestdaily.github.io/milkrun/, which still works and offers to move each phone over)

## Set up a phone

1. Open babyfeedtracker.co.uk. On iPhone, tap **Share**, then **Add to Home Screen**, and open **Feed Tracker** from the Home Screen. On Android, install it from Chrome's menu.
2. First phone: tap **Start a new log**. To add a phone: Settings → Sharing → **Invite a phone** makes a one-time code. Send it; the other phone opens the link, or taps **Paste invite code** on the welcome screen.
3. Reminders: tap **Turn on notifications** (on iPhone, in the Home Screen app) and allow them. Settings → Reminders → **Send a test** checks it.

## What it does

- **Feed:** type the exact amount in ml, or tap a preset. Choose formula or expressed milk, and dairy or dairy-free (each remembers your last choice), and set the exact date and time. For formula not marked dairy-free, it shows the Kendamil scoop count for multiples of 30 ml.
- **Nappy:** wet, dirty, wet and dirty, or clean and dry (a check with nothing to change), with an exact date and time.
- **Sleep:** tap Sleep on Home when the baby falls asleep and again when they wake, on either phone. History adds or corrects a sleep with exact times. If it has run for over 14 hours, the tap asks for the real wake time.
- **Weight and size:** weight in kg (shown in lb and oz too), length and head size, added from History.
- **Trends:** the last 7 days of milk, nappies and sleep, and every weight, at the top of History. Averages leave out today and the first day logged, because both are part days.
- **Report:** Settings makes a PDF of the last 7, 14 or 28 days for a midwife, health visitor or GP. It is made on the phone and not uploaded.
- **Home:** the next feed time (last feed + the interval in Settings, default 3 hours), the nappy check due, and the last 24 hours at a glance.
- **Reminders:** a notification when a feed is due (or 10, 15 or 30 minutes before), and another if no feed is logged after it, on every phone in the log that turned notifications on.
- **Sharing:** invite codes work once and expire after 48 hours. Settings lists every phone in the log by name, and any one of them can be removed without affecting the rest. **Delete everything** asks whether to clear only this phone or the log for everyone.
- **Account (optional):** create a passkey in any passkey app. Signing in with it brings the log back on a new phone, or after adding the app to the Home Screen again.
- **History:** tap any entry to change or delete it. Every save can be undone. Export as CSV, back up and restore as JSON.

## How it works

- Single-file web app (`index.html`), no build step and no dependencies. Works offline via `sw.js`, which also shows the reminders.
- The site and the sync service are one Cloudflare Worker, `milkrun-sync` (source in `sync-worker/`), on babyfeedtracker.co.uk. It serves the app files from this repo's GitHub Pages copy (cached for a minute), so pushing to `main` deploys the app. The Worker itself is deployed separately.
- Each log has a random 100-bit secret that never leaves the phones. Every change is sent as a batch encrypted with AES-GCM using a key derived from it, so the service only stores ciphertext. Requests carry a separate key derived from the secret; the service keeps only its hash. One SQLite Durable Object per log.
- Phones: each phone registers its own random token, and the service refuses phones that aren't on the log's list, even if they know the log's key. Registering needs an invite's one-time ticket or a signed-in account. Logs made before 3.0 accept phones without a token for 30 days, or until a phone has been removed and every phone left has updated.
- Sync safety: requests time out, a failed fetch is never reported as synced, the newest change wins even with a wrong clock, and phones compare a digest of what they hold and repair themselves if they differ. A phone that is removed, or whose log is deleted, keeps its entries and asks what to do. It never starts a separate log by itself.
- Accounts: the passkey's user handle is 32 random bytes. The service gets only a hash of it (the account id). A second hash is the key that encrypts the log's secret, and the service releases that ciphertext only after checking the passkey's signature. This uses the handle rather than the WebAuthn PRF extension because not every passkey app supports PRF, while all of them return the handle. The trade-off: WebAuthn doesn't treat the handle as a secret, so someone who can read the passkey app's records and also gets the service's stored data could open the log.
- Invites: the inviting phone makes a 12-character code (60 bits), and stores the log's secret on the service encrypted with a key derived from the code, under an id that is a hash of the code. The joining phone takes it once; then it's gone. The code itself is never sent.
- Reminders: after a change, a phone sends the next reminder times and wording (no amounts or names) to the service. A Durable Object alarm sends them as Web Push notifications (VAPID, RFC 8291 encryption) when they fall due, retrying with backoff for up to 45 minutes and dropping subscriptions the push service says are gone. The service's VAPID key pair is generated and kept in a Durable Object.
- Entries: `k` is `f` feed, `n` nappy, `s` sleep (`e` is 0 while asleep) or `g` measurements (`wt` in g, `len` and `hd` in mm). A phone still on 3.0 stores sleep and measurements safely but shows them as feeds until it updates, which it does the next time it opens online.
- Feeds: `b` is ml, `m` is `f` formula or `e` expressed, and `dy` is `y` dairy or `n` dairy-free. Feeds with no `dy` were never marked, and are never guessed.
- Version 3.2 (Dec 2026) added dairy and dairy-free. The Worker didn't change. Version 3.1 (Dec 2026) added sleep, measurements, trends and the PDF report. The Worker didn't change. Version 3.0 (Dec 2026) added passkey accounts, the phone list and the sync safety above. Version 2.0 (Dec 2026) moved to babyfeedtracker.co.uk with built-in notifications and one-time invites. Version 1.2 had moved sync from ntfy.sh, which stopped accepting publishes from web pages, to the Worker. ntfy.sh is no longer used: from Cloudflare's shared addresses it hits ntfy's per-IP daily limit even with a free-account token.

## Tests

`tests/e2e.js` runs emulated phones against a local copy of the service; the steps are at the top of the file. Release order: deploy the Worker first (it works with 2.0 phones), then push the app.

## Archived: breastfeeding timer

The left/right breastfeeding timer from version 1.0 is removed for now. The full version is preserved at commit [`51b6874`](https://github.com/CyberSecDigestDaily/milkrun/tree/51b68746f66d1a818c391e769501e046ff4eb9ee). Breastfeeds logged with it still show in History, and their side times are kept.

## Limits

- iPhone shows web-app notifications only for apps added to the Home Screen (iOS 16.4 or later). They follow the ring/silent switch and Focus settings, and can't be Time Sensitive. For a wake-up that rings on silent, use the optional Set alarm button (an iOS Shortcut that creates a Clock alarm).
- Not medical advice. Use the feed gap your midwife or health visitor recommends.
