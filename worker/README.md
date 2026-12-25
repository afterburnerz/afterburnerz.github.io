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
- No IP addresses, emails or other personal data are stored for normal
  accounts. Exception: the owner's own account (`admin`) keeps a private login
  log and records IP / coarse location on its own sessions, readable only by
  that owner (see below).
- Usernames are pseudonyms; messages are plain text rendered with
  `textContent` (no HTML injection).
- Brute force: 10 attempts per username per minute; message rate 5/10 s.

## Developer account, feedback inbox and temporary files
- There is one owner-only account with login username `admin` (`role: "dev"`).
  It has no 6-character code, cannot create or join groups, cannot be added
  to, kicked from or removed from a group, and cannot be reached by DM.
  Nobody can register the usernames `admin` or `dev` (the old owner name is
  kept reserved so it can't be squatted).
- The login username is fixed. The owner is the developer (`dev`) account and
  shows the display name `Developer` by default (the old `Anonymous` placeholder
  is treated as that default). The display name is changeable in Settings and
  shown on the profile and in the header; it never changes the username. It is
  stored as `displayName` on the account, sanitized and capped at 32 characters.
  The badge next to the name says `dev`, and feedback replies are always shown
  to senders as coming from the developer.
- One-time setup: set a private setup key (`npx wrangler secret put
  DEV_SETUP_KEY`, at least 16 characters) and open `chat.html`. While no
  owner account exists, the sign-in screen shows "Owner setup". Type the
  setup key and choose your own password. The page posts them to
  `POST /api/dev/setup`; the Worker only stores a PBKDF2 salt and hash of the
  password. The password must be 12-200 characters (the owner chooses it).
  Setup is refused afterwards. Changing the password later uses the same rule;
  the owner account has no chat encryption key, so changing the password does
  not affect messages.
- Dev sessions last 7 days. Owner login and password checks are limited to
  5 failed attempts per 15 minutes (normal accounts: 10 per window); a
  successful password change logs out every other device.
- Help questions, bug reports and suggestions from `help.html`,
  `report.html` and `suggestion.html` are posted to `POST /api/feedback`
  (rate limited, bot-checked, 5-4000 characters) and stored in the `Registry`
  Durable Object. Only the `admin` account can list, reply to, close, reopen
  or delete them (`/api/admin/feedback*`).
- A signed-in sender is linked by their account code; an anonymous sender gets
  a 48-hex private receipt stored in their browser. Only the hash of the
  receipt is kept server-side. Senders read replies with their receipt or by
  signing in; opening a reply records when it was seen.
- `admin` also has private temporary file storage in the `Registry` Durable
  Object: up to 20 MB per file, 200 MB total, 30-day automatic expiry
  (unfinished uploads are pruned after 1 day). Uploads are chunked; every
  file endpoint requires the dev session. No other account can read or list
  these files. This is not a backup service - do not store the only copy of
  anything important.
- Uploads use 1 MB chunks, up to 3 in flight from the browser, with one retry
  per chunk; downloads fetch the stored chunks in parallel (16 per Registry
  call) and stream to the browser with live progress.
- Owner login log: every sign-in attempt for the username `admin` (success,
  wrong password, locked out, captcha failure) and every owner password
  change (success or failure) is recorded in the `Registry` Durable Object
  with time, IP address (`CF-Connecting-IP`), coarse Cloudflare location
  (country/city/region/edge code/timezone), device label and, on success, a
  short session reference. The log is append-only: readable and exportable
  (CSV) only through the dev-only `GET /api/admin/logs` endpoint. There is no
  clear or delete endpoint (neither in the Worker nor in the Registry Durable
  Object), so nobody - not even the owner or another admin session - can wipe
  it. Entries leave only automatically: the oldest are dropped beyond 200
  entries, and anything older than 180 days is pruned by the alarm. Active owner
  sessions (`GET /api/sessions`) also include IP and coarse location so the
  owner can spot and revoke unknown sessions; normal accounts' sessions do not
  store these. The log is shown in the developer panel (Login logs / Admin
  tools tabs), which is reachable from the chat rail, the sidebar "Dev panel"
  button and Settings.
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
  the app itself stores nothing personal except the owner's own admin login
  log and active-session info described above.
