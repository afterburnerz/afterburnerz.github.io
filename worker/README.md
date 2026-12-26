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

- Passwords: PBKDF2-SHA256, 100k iterations (Cloudflare Workers caps WebCrypto
  PBKDF2 at 100k), 16-byte per-user salt. Never
  stored or logged in plaintext, never returned by any endpoint.
- Sessions: 32-byte random token, stored server-side only as a SHA-256 hash,
  30-day expiry. The raw token lives only in the user's browser.
- No IP addresses, emails or other personal data are stored for normal
  accounts. Exception: the owner's own account (`admin`) keeps a private login
  log and records IP / coarse location on its own sessions, readable only by
  that owner (see below). For ban evasion, signup/sign-in/app use/feedback
  link one-way SHA-256 hashes of the connection IP (same salted scheme as
  feedback) and of coarse browser headers (User-Agent, main Accept-Language,
  Sec-CH-UA*) to the account code. Raw IPs and raw header strings are never
  stored in those records; see the Bans section.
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
  signing in; opening a reply records when it was seen. Replies are one-way:
  the sender reads the developer's reply but has no reply box in the thread;
  to write back they submit a new message through the form.
- Bans: the owner can ban the sender of a feedback item for 1 hour, 24 hours,
  7 days, 30 days, a chosen date or permanently (`POST /api/admin/bans`, plus
  unban and `GET /api/admin/bans`). A signed-in sender is banned by their
  account code; an anonymous sender is banned by a salted SHA-256 hash of
  their connection IP (first 32 hex chars, with the feedback `ipHash` stored on
  the record) - the raw IP is never stored for feedback. A signed-in ban also
  carries the sender's `ipHash` so switching to anonymous on the same
  connection does not bypass it. Banned senders get HTTP 403 with a `banned`
  flag and the expiry from `POST /api/feedback`; expired bans are pruned
  automatically. Ban records hold the key, optional label/reason, timestamps
  and never a password or raw IP.
- Ban evasion: `connRecord` stores per-account connection/device hashes
  (`acctconn:<code>`, capped) and reverse indexes (`conn:<ipHash>`,
  `dev:<deviceHash>`, capped) in the `Registry` DO. When a code ban is added,
  every hash known for that account (including feedback records it sent) is
  copied into the ban as `ipHashes` / `deviceHashes` (old bans are backfilled
  on `banList`). While a ban is active, `signupBlocked` makes
  `POST /api/register` return 403 (no account created) when the request's IP
  hash or device hash matches the ban. Unbanning or expiry lifts the block.
  `GET /api/admin/bans` returns hash counts and a trace of linked accounts
  (username/code/banned/shared) sharing a banned fingerprint; the owner can
  ban a linked account directly with `{action:"ban", code, duration, reason}`
  (`feedbackId` is then optional). Banned accounts can still sign in to read
  the notice but cannot open `/ws`, call, message, upload or send feedback.
- Chat reports (WhatsApp-style "Report to Afterburner"): a signed-in user can
  report the open direct or group chat. The browser collects the last 5
  messages of that chat (for a direct chat, the last 5 from the other person)
  as plaintext and sends them explicitly to `POST /api/report`; the report is
  stored in the `Registry` Durable Object and only the owner account can list,
  resolve, dismiss or delete it (`/api/admin/reports*`). The reporter never
  sees anything different afterwards and the reported person is not told. This
  is the only place the server stores plaintext chat content, and only because
  the reporter deliberately submits it. Reporting is limited to 10 per hour
  per account. In a direct chat the dialog also offers "Report and block",
  which adds the usual block entry. The report dialog also asks the reporter
  to pick a category and explain why they reported; both are stored on the
  report record and passed to Afterburner Jarvis (see below).
- Afterburner Jarvis (admin-only moderation helper): a deterministic rules
  analyzer inside the Worker, visible and controllable only through the
  owner's dev panel and `/api/admin/jarvis` (`requireDev`). It has three live
  switches - `bans`, `suggestions`, `bugs` - plus `spamDays` (1-365, default
  7), stored in the `Registry` DO under `jarvis:config`; every switch change
  is appended to the `jarvis:log` activity log (capped at 200 entries). When
  a switch is off, or the analyzer's confidence is below 0.65, Jarvis does
  not act: the case stays in the dev inbox with a "needs you" note for the
  owner to handle manually.
  - Reports: `POST /api/report` accepts `category` (one of `illegal`,
    `threats`, `hate`, `sexual`, `malware`, `fraud`, `harassment`, `doxxing`,
    `impersonation`, `spam`, `other`; legacy clients without it are treated
    as `other` / manual) and `explanation` (10-600 characters). Jarvis
    analyzes the 5 submitted excerpts plus the category and explanation and
    records a verdict (`true` / `false` or `uncertain`), confidence, category,
    severity, suggested action, reason and evidence summary on the report
    (`report.jarvis`). Auto-ban needs a verified direct report: the reporter
    and reported account must be approved contacts and every excerpt's
    timestamp must match a stored, non-deleted message from the reported
    account in that DM room (checked in the `ChatRoom` DO at
    `/verify-report`). When that check passes and the report is true, a
    serious category (`illegal`, `threats`, `hate`, `sexual`, `malware`,
    `fraud`, `harassment`, `doxxing`, `impersonation`) results in a permanent
    ban; `spam` results in a timed ban of `spamDays` days, with the `bans`
    switch on. Jarvis writes the ban reason. An unverified direct report
    (not approved contacts, or excerpts/timestamps that don't match the chat
    history) is never auto-banned: it is handed to the owner (`manual`) with
    the `verifyNote` explaining why. A report with no real evidence and high
    confidence is dismissed; ambiguous or low-confidence reports are left for
    the owner. Group reports are never auto-banned (the target is not a
    single account) and are always flagged for review with Jarvis's verdict
    attached.
  - Feedback: with the `bugs` or `suggestions` switch on, Jarvis can post a
    clearly signed automatic reply ("Afterburner Jarvis (automatic)") on bug
    reports and suggestions when it is confident; spam or abusive feedback is
    held without a reply and marked in the owner's inbox with Jarvis's
    analysis. Senders never see anything claiming to be from a human.
  - `GET /api/admin/jarvis` returns `{config, log, stats, health}`; `health`
    is the owner-visible accuracy summary computed from the Main Bot ban log
    (`bans`, `reviewed`, `right`, `wrong`, `other`, `accuracy` - only
    `right` vs `wrong` grades count, `else` is tracked separately - plus
    `autoFixed`, `fixes` and `rules`). `POST /api/admin/jarvis` accepts
    boolean `bans` / `suggestions` / `bugs` and/or integer `spamDays` and
    returns the updated config. Both require
    the dev session. Jarvis stores only what it needs for each case (the
    report excerpts/explanation it was given, ban keys and timestamps); the
    activity log never includes message text, explanation text, tokens or
    IP/device hashes.
  - New owner notifications: `jarvis-action` inbox events summarize what
    Jarvis did (ban, auto-reply, held, manual) and open the relevant dev
    panel tab.
- Afterburner Main Bot (admin-only supervisor of Jarvis): deterministic
  supervisor and learning loop in the `Registry` Durable Object; never calls
  an external model or leaves the Worker/DO. Controlled from the dev panel's
  "Main bot" tab and `/api/admin/main` (`requireDev`).
  - Live switches stored under `main:config`: `enabled`, `autoFix`, `learn`,
    `monitor`, `bans`, `suggestions`, `bugs`. Every switch change is written
    to the `main:log` activity log (capped at 200 entries).
  - Ban log: every bot ban is recorded under `main:banlog` (capped at 300
    entries) with target, category, action, reason, confidence, the short
    report evidence summary/excerpts Jarvis was given, and any follow-up
    fixes. The owner grades each case in the dev panel's "Ban log" tab (`It
    did right` / `It did wrong` / `Something else` plus an instruction).
    `right` teaches/confirms the rule for that category; `wrong` lifts the
    ban when it is still active and teaches a "hand to owner" rule; `else`
    parses the instruction (unban/dismiss, hand to owner, timed ban in
    days/weeks/months, permanent ban, optional keyword and category) into a
    learned rule and applies it to that case when auto-fix is on. Learned
    rules live under `main:rules` (capped at 60) and are consulted by Jarvis
    before it acts (`mainRuleMatch`).
  - Hourly monitor: the Registry alarm calls `mainRunCheck` (also run after
    each review and from "Run check now"). Two `wrong` grades in a category
    with no manual rule teach a manual rule; two `right` grades confirm the
    category rule; bans created after a manual/dismiss rule are lifted while
    auto-fix is on. Monitor runs only while `enabled` and `monitor` are on.
  - `GET /api/admin/main` returns `{config, stats, rules, log, bans, bots,
    state}`; `POST /api/admin/main` accepts switch booleans, `{check:true}`,
    `{review:{id,verdict,text}}` (`right`/`wrong`/`else`) or `{ruleDelete:id}`.
    `main-action` inbox events tell the owner when a review triggered a fix.
  - Bot chat: `/api/admin/botchat` (`GET ?bot=jarvis|main`, `POST {bot,
    message}`) stores the owner-only thread under `botchat:<bot>` (last 60
    messages). Replies are built from the live configuration, ban log,
    learned rules and activity logs. The Main Bot can be taught a rule in
    chat (same parser as `else` instructions) and understands "status",
    "run check" and short summaries such as "what are people suggesting?",
    "summarize bug reports", "show chat reports" or "what are the latest
    bans?". Jarvis answers the same summary questions from the same data.
  - Privacy: the ban log and bot chat are stored in the `Registry` DO and
    only readable through dev-only endpoints. They never contain tokens,
    password hashes, IP addresses or device hashes; report evidence excerpts
    appear only because the reporter explicitly submitted them to the owner.
- Feedback spam guard: bug and suggestion submissions (not help questions,
  not the dev account) are checked for random-character / keyboard-mash text
  before saving. Suspected garbage is refused with an explanation and never
  stored. Strikes are tracked per signed-in account (`fbguard:code:XXXXXX`)
  or per one-way IP hash for anonymous visitors (`fbguard:ip:<hash>`) and
  lapse after 30 days. The first strike is only a warning; repeat strikes
  climb a ban ladder (1-2 days, 7, 20, 45, 90, 180, 365, then permanent) and
  the warning says how long the next ban will be. Bans use the normal ban
  store (`ban:code:...` / `ban:ip:...`), so banned senders are blocked on all
  feedback forms and the ban shows up in the dev panel "Banned" tab.
- `admin` also has private temporary file storage in the `Registry` Durable
  Object: up to 4 GB per file and 4 GB total, 30-day automatic expiry
  (unfinished uploads are pruned after 1 day). Chunks are stored base64
  encoded inside the Durable Object, so 4 GB of raw files takes roughly 5.3 GB
  of object storage. Cloudflare's own ceiling is 10 GB per SQLite-backed
  Durable Object on the Workers Paid plan (5 GB for the whole account on
  Free), and accounts/messages share this object; on the Free plan keep total
  uploads to about 3.5 GB. Uploads are chunked; every file endpoint requires
  the dev session. No other account can read or list these files. This is not
  a backup service - do not store the only copy of anything important.
  Deleting a file, a failed upload, and expiry all remove every chunk.
- Uploads use 1 MB chunks, up to 3 in flight from the browser, with one retry
  per chunk. If an upload fails, the browser asks the server to delete the
  partial file so its reserved quota is released right away. Downloads are
  streamed page by page (8 chunks per Registry call, with backpressure) so a
  multi-GB file never has to fit in Worker memory. The browser shows live
  progress and checks the byte count before reporting success. Files over
  512 MB are streamed straight to disk where the File System Access API exists
  (Chromium) and ask for confirmation before being buffered in memory
  elsewhere (Firefox/Safari can hold a large Blob, but it costs RAM).
- The File storage tab offers "Upload directly" and "Compress & upload". The
  converter runs entirely in the browser with two formats: ZIP (built in,
  opens everywhere: CRC32, Deflate, or Store when compression would make an
  entry larger; UTF-8 names, 4 GB / 65535 entry limits) and 7Z (via the
  bundled `vendor/7z-wasm/` build of 7-Zip 1.2.0 running in
  `archive-worker.js` as a Web Worker; usually 10-30% smaller but slower and
  needs 7-Zip or a recent Windows to open). The converter is fed one file at
  a time, estimates the archive size for both formats, recommends whichever
  comes out smallest (and preselects it), and shows every chosen file with its
  own remove (x) button so single files can be dropped before building. A
  typed `.zip`/`.7z` ending is replaced to match the picked format; RAR is no
  longer offered (RAR compression is proprietary WinRAR software). The
  archive is only uploaded when the owner presses "Save to cloud storage",
  and finished bytes move into Blobs as it goes so memory stays near one file.
  With "Shrink photos too" ticked (default), JPEG/PNG/WebP photos are resized
  to at most 2048 px and re-saved as WebP when that is smaller; the archive
  entry is renamed to `.webp` to match. HEIC, GIF and videos are left
  untouched, and an animated WebP is flattened to its first frame if it is
  re-saved. Input is capped at 3 GB total, 128 MB per added file and 2000
  files; 7Z input is capped at 1 GB. Photos are often already compressed, so
  the converter reports honestly when neither format saves much. If the 7z
  worker fails to start, the UI falls back to ZIP.
- The Extract panel reads both `.zip` and `.7z` archives entirely in the
  browser (`archive-worker.js` lists the entries, then extracts only the ones
  ticked, each with its own checkbox; files can be unchecked one by one or
  with Select all). Limits: 512 MB archive, 1 GB extracted total, 2000
  entries; paths are sanitized and reserved Windows names are rewritten.
  Extracted files stay in memory until the owner downloads or discards them.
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
  button and Settings. Wrong owner passwords entered on the app-lock screen are
  logged as failed password events too.
- App lock (client-side, per device): `POST /api/verify-password` re-checks the
  signed-in account's password for the in-app lock screen. It never creates a
  session; a wrong password returns 403 (not 401, so the app stays signed in
  and just shows "Wrong password."), and wrong guesses share the per-username
  sign-in attempt budget (10 per minute, 5 for the owner, then 429).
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
   - Register your domains (afterburnerz.github.io, afterburnerz.pages.dev,
     afterburner.eu.org) in the
     reCAPTCHA admin console, or the widget won't load there.
   - Without either secret, register/login returns an error unless
     `ALLOW_INSECURE_DEV=1` - never set that in production.
   - `worker/.dev.vars` holds local test secrets and is gitignored:
     never upload or commit it.
3. `npx wrangler deploy`
4. Copy the printed URL into `API_BASE` in `chat.html`.
5. Publish the site files to the site host: every `.html` page (all of them
   load `terms-gate.js`), `terms-gate.js`, `emoji-picker.js`, `feedback.js`,
   `avatars.js`, `archive-worker.js` and the assets/fonts they reference. The
   site is deployed to Cloudflare Pages (`afterburnerz.pages.dev`) and
   mirrored on GitHub Pages, which redirects to the Pages deployment. When
   Terms change, follow the "Terms and Conditions updates" section in the site
   `README.md`.

## Notes

- A group code works like a password: anyone who has it can join. Share codes
  only with the people you want in the group. Direct chats are only between
  the two code owners.
- Cloudflare (as the platform) still sees connection metadata like any host;
  the app itself stores nothing personal except the owner's own admin login
  log and active-session info described above.
