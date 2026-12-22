# Milk Run

A night-friendly feed and nappy tracker for iPhone: log bottle feeds and nappies with exact amounts and times, see when the next feed is due, and get a push alert when it is.

**Live app:** https://cybersecdigestdaily.github.io/milkrun/

## Set up a phone

1. Open the link in Safari, tap **Share**, then **Add to Home Screen**. Open Milk Run from the Home Screen.
2. First phone: tap **Start tracking**. Second phone: open the invite from Settings → Partner → **Share invite** on the first phone, or paste the code on the welcome screen.
3. Alerts: install **ntfy** from the App Store, tap **+**, paste the topic from Settings → Phone alerts, and subscribe. Allow notifications, including Time Sensitive. Tap **Send a test alert** to check.

## What it does

- **Feed:** type the exact amount in ml, or tap a preset. Choose formula or expressed milk, and set the exact date and time. It shows the Kendamil scoop count for multiples of 30 ml.
- **Nappy:** wet, dirty, wet and dirty, or clean and dry (a check with nothing to change), with an exact date and time.
- **Home:** the next feed time (last feed + the interval in Settings, default 3 hours), the nappy check due, and the last 24 hours at a glance.
- **Navigation:** a tab bar for Home, History and Settings. A swipe from the left edge also goes back Home.
- **History:** tap any entry to change or delete it. Every save can be undone.

## Archived: breastfeeding timer

The left/right breastfeeding timer from version 1.0 is removed for now. The full version is preserved at commit [`51b6874`](https://github.com/CyberSecDigestDaily/milkrun/tree/51b68746f66d1a818c391e769501e046ff4eb9ee). Breastfeeds logged with it still show in History, and their side times are kept.

## How it works

- Single-file web app (`index.html`), no build step and no dependencies. Works offline via `sw.js`.
- Entries live on each phone. Sync and alerts go through a small Cloudflare Worker, `milkrun-sync` (source in `sync-worker/`), with one SQLite Durable Object per family.
- Every change is sent as a batch encrypted with AES-GCM on the phone. The key comes from the family code, which never leaves the phones, so the service only stores ciphertext. Requests carry a separate key derived from the code; the service keeps only its hash and refuses any other key.
- A new or re-joined phone downloads the family's whole history, not just recent entries.
- Alerts: after a change, a phone sends the next alert times to the service. A Durable Object alarm publishes each one to ntfy.sh when it falls due, retrying for up to 45 minutes.
- Version 1.2 (Dec 2026) replaced the old design, where the phones published straight to ntfy.sh. ntfy.sh now refuses publishes from web pages, which broke sync and alerts.

## Alert reliability

Without an account, ntfy.sh counts its 250-messages-a-day limit per IP address, and Cloudflare's addresses are shared. Add a free ntfy.sh access token so alerts are counted against your own account: create one at ntfy.sh (Account, Access tokens), then add it to the `milkrun-sync` Worker as a secret named `NTFY_TOKEN`.

## Limits

- iPhone notifications follow the ring/silent switch. For a wake-up that rings on silent, use the optional Set alarm button (an iOS Shortcut that creates a Clock alarm).
