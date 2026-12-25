# Afterburner chat - Worker + Durable Objects

Accounts, 6-character user codes, direct chats (with approval), groups,
profiles, blocking and end-to-end encrypted messaging, all in one Worker.

- `src/index.js` - the Worker (HTTP API + `/ws`) plus two Durable Objects:
  - `Registry` - usernames, salted PBKDF2 password hashes, sessions, codes, groups.
  - `ChatRoom` - one DO per conversation (DM pair or group), WebSocket fan-out,
    last 100 messages kept.
- `wrangler.toml` - bindings and migrations.
- `.dev.vars` - local-only settings (gitignored). Never put real secrets here.
- `../chat.html` + `../emoji-picker.js` - the frontend.

## Security and privacy model

- Passwords: PBKDF2-SHA256, 210k iterations, 16-byte per-user salt. Never
  stored or logged in plaintext, never returned by any endpoint.
- Sessions: 32-byte random token, stored server-side only as a SHA-256 hash,
  30-day expiry. The raw token lives only in the user's browser.
- No IP addresses, emails or other personal data are stored.
- Usernames are pseudonyms; messages are plain text rendered with
  `textContent` (no HTML injection).
- Brute force: 10 attempts per username per minute; message rate 5/10 s.

## Run locally

```
npm install
npx wrangler dev --port 8787
```

`.dev.vars` already sets `ALLOW_INSECURE_DEV=1` so register/login work without
Turnstile while testing. Serve the frontend with any static server, e.g.
`python -m http.server 8000` from the folder above, and point `API_BASE` in
`chat.html` at `http://127.0.0.1:8787`.

## Deploy

1. `npx wrangler login` (one-time) or export `CLOUDFLARE_API_TOKEN`.
2. Bot protection (required before going public):
   - Google reCAPTCHA: put the site key in `RECAPTCHA_SITE_KEY` in `chat.html`,
     then `npx wrangler secret put RECAPTCHA_SECRET` (paste when prompted -
     never into a file, never into git).
   - or Cloudflare Turnstile: site key in `TURNSTILE_SITE_KEY`, secret via
     `npx wrangler secret put TURNSTILE_SECRET`.
   - Register your domains (afterburnerz.github.io, afterburner.eu.org) in the
     reCAPTCHA admin console, or the widget won't load there.
   - Without either secret, register/login returns an error unless
     `ALLOW_INSECURE_DEV=1` - never set that in production.
   - `worker/.dev.vars` holds local test secrets and is gitignored:
     never upload or commit it.
3. `npx wrangler deploy`
4. Copy the printed URL into `API_BASE` in `chat.html`.
5. Upload `chat.html` and `emoji-picker.js` to the site.

## Notes

- A group code works like a password: anyone who has it can join. Share codes
  only with the people you want in the group. Direct chats are only between
  the two code owners.
- Cloudflare (as the platform) still sees connection metadata like any host;
  the app itself stores nothing personal.
