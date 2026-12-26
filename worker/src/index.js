// Afterburner chat worker: accounts, 6-character user codes, DMs and groups.
//
// Privacy rules kept here on purpose:
// - Passwords are only ever handled as PBKDF2-SHA256 hashes with a per-user salt.
// - Session tokens are stored as SHA-256 hashes; the raw token exists only in
//   the user's browser.
// - No IP addresses, emails or other personal data are stored for normal
//   users. Signup/sign-in/app use records one-way hashes of the connection IP
//   and a coarse device signature for the owner only, to stop ban evasion;
//   raw IPs never enter those records (see "ban evasion" below).
// - The owner's own account ("admin") keeps a private login log (time, IP,
//   coarse Cloudflare location, device) so the owner can see who signed in.
//   That log is readable only by the owner, cannot be cleared, is capped at
//   200 entries, and auto-prunes entries older than 180 days.
// - Usernames are pseudonyms chosen by the user.

const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // no 0/O/1/I/L
const CODE_LEN = 6;
// Cloudflare Workers caps WebCrypto PBKDF2 at 100k iterations, so this is both
// the strongest value the platform allows and the value used everywhere.
const PBKDF2_ITERATIONS = 100000;
const SESSION_TTL_MS = 30 * 24 * 3600 * 1000;
const MSG_RATE_COUNT = 20;
const MSG_RATE_WINDOW = 10000;
// Call signaling is relayed only (never stored) and needs a little more room
// than chat messages because ICE candidates arrive in bursts.
const CALL_RATE_COUNT = 400;
const CALL_RATE_WINDOW = 10000;
const CALL_ACTIONS = new Set(["ring", "accept", "decline", "busy", "offer", "answer", "ice", "media", "leave", "end", "hand", "screen"]);
// A ring that nobody can answer right now is parked for a short while so the
// callee still gets Accept/Decline when they come online (or open the chat).
const CALL_RING_TTL_MS = 45000;
const CALL_PENDING_MAX_AGE_MS = 24 * 3600 * 1000;
const MAX_ATTEMPTS = 10;
const ATTEMPT_WINDOW_MS = 60000;
const ONLINE_WINDOW_MS = 75000;
const SESSION_TOUCH_MS = 5 * 60 * 1000;
const VISIBILITY = ["everyone", "contacts", "nobody"];
const PRIVACY_FIELDS = ["lastSeen", "online", "profilePhoto", "about"];

// ---- developer (admin) account ----
// The dev account is the site owner. It has NO 6-character chat code: its
// internal marker is 3 characters, so every 6-char code check (DM lookup,
// group add, group kick, requests) rejects it before anything else happens.
// It can never be registered by normal signup (the name is reserved) and is
// created once through /api/dev/setup with a server-side setup key.
const DEV_USERNAME = "admin";
// Login names nobody can register: the owner's name plus the old "dev" name
// so it can't be squatted and mistaken for the owner account.
const RESERVED_USERNAMES = [DEV_USERNAME, "dev"];
const DEV_CODE = "DEV";
const DEV_SETUP_KEY_MIN = 16;
const SESSION_TTL_DEV_MS = 7 * 24 * 3600 * 1000;
const DEV_MAX_ATTEMPTS = 5;
const DEV_ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const DEV_PASSWORD_MIN = 12;
const DEV_DISPLAY_NAME_DEFAULT = "Developer";

function isReservedUsername(name) {
  return RESERVED_USERNAMES.includes(String(name || "").trim().toLowerCase());
}

// The owner account gets a longer minimum password than normal accounts.
// The owner chooses their own password; only the length is enforced here.
function devPasswordProblem(password) {
  const p = String(password || "");
  if (p.length < DEV_PASSWORD_MIN || p.length > 200) {
    return "Password must be " + DEV_PASSWORD_MIN + "-200 characters.";
  }
  return "";
}

function cleanDisplayName(v) {
  return String(v == null ? "" : v).replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/[<>]/g, "").replace(/\s+/g, " ").trim().slice(0, 32);
}

// The owner account is the developer account. Older databases stored the
// placeholder "Anonymous" as its default name; treat that as the developer
// default too so the account is clearly labelled dev.
function ownerDisplayName(u) {
  const name = cleanDisplayName(u && u.displayName);
  return !name || name.toLowerCase() === "anonymous" ? DEV_DISPLAY_NAME_DEFAULT : name;
}

// ---- feedback (bugs, suggestions and help questions) ----
const FEEDBACK_TYPES = new Set(["bug", "suggestion", "help"]);
const FEEDBACK_STATUSES = new Set(["open", "answered", "closed"]);
const FEEDBACK_MIN = 5;
const FEEDBACK_MAX = 4000;
const FEEDBACK_PER_HOUR = 10;
// In-memory only (never written to storage): coarse anti-spam window.
const feedbackHits = new Map();
// ---- moderation: feedback bans and user reports ----
// The owner can ban a feedback/suggestion sender. A ban is keyed by the
// sender's 6-character code when signed in, or by a salted hash of the IP
// address for anonymous visitors (the raw IP is never stored). A ban with
// `until: 0` is permanent; otherwise `until` is an epoch-ms expiry.
const BAN_DURATIONS = { "1h": 3600 * 1000, "24h": 24 * 3600 * 1000, "7d": 7 * 86400 * 1000, "30d": 30 * 86400 * 1000 };
const BAN_KEY_RE = /^(code:[A-Z0-9]{6}|ip:[0-9a-f]{32})$/;
const BAN_MAX = 500;
// Ban evasion: one-way hashes of the connection IP (same scheme as feedback
// `ipHash`) and a coarse device signature (browser headers) are linked to an
// account. A ban carries every hash known for the account, and creating a new
// account is refused while a ban contains the signup's IP or device hash.
// Only 32-hex hashes are stored - never raw IPs or raw header strings.
const HASH_RE = /^[0-9a-f]{32}$/;
const CONN_MAX_IPS = 12;
const CONN_MAX_DEVS = 8;
const CONN_INDEX_MAX = 40;
const CONN_TOUCH_MS = 12 * 3600 * 1000;
const SIGNUP_BLOCKED_MSG = "New accounts can't be created from this connection or device because it is linked to an account banned for breaking our Terms and Conditions. If you think this is a mistake, contact us through the Help page.";
// Reports are explicit, user-submitted plaintext excerpts of the last few
// chat messages (capped at 5). They are visible only to the owner account.
const REPORT_MAX_MESSAGES = 5;
const REPORT_TEXT_MAX = 2000;
const REPORT_ID_RE = /^rp[0-9a-f]{16}$/;
const REPORT_STATUSES = new Set(["open", "resolved", "dismissed"]);
const REPORT_PER_HOUR = 10;
const REPORT_EXPLANATION_MIN = 10;
const REPORT_EXPLANATION_MAX = 600;

// ---- Afterburner Jarvis: admin-only moderation bot ----
// Controls three areas, each with its own live switch in the owner's control
// panel: bans (chat reports), suggestions ("suggested message") and bugs.
// Switches and the action log live in the Registry Durable Object
// ("jarvis:config", "jarvis:log"). When a switch is off, or the analyzer is
// not confident, Jarvis hands the case to the owner instead of acting. Every
// analysis, auto-ban and auto-reply is logged and shown in the dev panel.
const JARVIS_DEFAULT_CONFIG = { bans: true, suggestions: true, bugs: true, spamDays: 7 };
const JARVIS_SPAM_DAYS_MAX = 365;
const JARVIS_AUTO_CONFIDENCE = 0.65;
const JARVIS_LOG_MAX = 200;
const JARVIS_CATEGORIES = {
  illegal: { label: "Illegal activity", action: "permanent", days: 0, severity: 5 },
  threats: { label: "Threats or violence", action: "permanent", days: 0, severity: 5 },
  hate: { label: "Hate speech", action: "permanent", days: 0, severity: 5 },
  sexual: { label: "Sexual content or minors", action: "permanent", days: 0, severity: 5 },
  malware: { label: "Malware or hacking", action: "permanent", days: 0, severity: 5 },
  fraud: { label: "Scam, phishing or fraud", action: "permanent", days: 0, severity: 4 },
  harassment: { label: "Harassment or bullying", action: "permanent", days: 0, severity: 4 },
  doxxing: { label: "Sharing private information", action: "permanent", days: 0, severity: 4 },
  impersonation: { label: "Impersonation", action: "permanent", days: 0, severity: 3 },
  spam: { label: "Spam", action: "timed", days: 7, severity: 2 },
  other: { label: "Something else", action: "review", days: 0, severity: 1 },
};
const JARVIS_CATEGORY_KEYS = new Set(Object.keys(JARVIS_CATEGORIES));

// ---- Afterburner Main Bot: watches Afterburner Jarvis (and future bots) ----
// Deterministic supervisor + learning loop in the Registry Durable Object.
// It reads the owner's ban reviews and Jarvis's activity, turns owner
// instructions into learned rules Jarvis consults before acting, removes
// bans the owner says were wrong, and runs an hourly check from the Durable
// Object alarm so it keeps working while the owner is offline. Nothing here
// calls an external model or leaves the Worker/DO.
const MAIN_DEFAULT_CONFIG = { enabled: true, autoFix: true, learn: true, monitor: true, bans: true, suggestions: true, bugs: true };
const MAIN_LOG_MAX = 200;
const MAIN_RULE_MAX = 60;
const MAIN_BANLOG_MAX = 300;
const MAIN_RULES_KEY = "main:rules";
const MAIN_BOT_REGISTRY = [
  { id: "jarvis", name: "Afterburner Jarvis", role: "Moderation, suggested-message replies and bug replies", areas: ["bans", "suggestions", "bugs"] },
];

// ---- Main Bot: public website knowledge ----
// Only what the public pages already say (index, help, terms, report and
// suggestion pages). Deliberately excludes personal data, IP addresses,
// security/anti-abuse internals, admin controls and private owner details.
const MAIN_SITE_KB = [
  { re: /\b(?:who (?:runs|made|owns|built)|developer|owner|operated)\b/i,
    a: "Afterburner is a small, end-to-end encrypted chat service run by a single developer, who also acts as its moderator. You can reach them through the Help page or the bug report form." },
  { re: /\b(?:6-character|6 character|six-character|my code|account code|public code)\b/i,
    a: "Every account gets a 6-character code like K7Q-2M9. It is your public address in the chat: people use it to start a direct chat with you. Click it on the chat page to copy it." },
  { re: /\bsign ?up\b|\bregister\b|\bcreate (?:an )?account\b|\bpassword\b|\bforgot\b/i,
    a: "To sign up, open the chat and choose a username (3-20 letters, numbers, - or _), a password of at least 8 characters, and enter your date of birth. You must be 18 or older. There is no password reset yet because no email is stored, so keep your password safe." },
  { re: /\bgroups?\b|\bgroup codes?\b|\bcreate (?:a )?group\b/i,
    a: "Press Create group to get a group code. Anyone you give that code can join and read the room, so treat a group code like a password. Group messages are encrypted with a key derived from the group code." },
  { re: /\b(?:call|voice|video)\b/i,
    a: "Afterburner Chat supports voice notes, GIFs and end-to-end encrypted voice and video calls. The server only ever holds ciphertext, so nobody outside the chat can read what you send." },
  { re: /\b(?:privacy|encrypt\w*|encryption|end.to.end|e2e|read my messages|private)\b/i,
    a: "Chats are end-to-end encrypted. Direct messages use keys only you and the other person have (ECDH P-256 + AES-GCM) and groups use a key derived from the group code. The server only stores encrypted text and can't read your messages. Your chat key is rebuilt on each device from your password in your browser." },
  { re: /\b(?:what data|stored about me|store about me|collect|my data|data stored)\b/i,
    a: "Afterburner stores your username, your 6-character code and a hashed password - never the password itself. Your date of birth is only checked once at signup and is not stored. There is no email, phone number, real name or cookies for normal accounts." },
  { re: /\b(?:new device|other device|old messages|messages on (?:my )?phone|same key)\b/i,
    a: "Your encryption keys live in your browser. Logging in on another device with the same username and password derives the same key, so you can read new messages there - but if site data was cleared or you never signed in on a device, old encrypted messages can't be decrypted." },
  { re: /\b(?:rate limit|message not send|not sending|too many|character limit|word limit|500|how many messages|messages? (?:per|in a row|at once|can i send)|send (?:too )?many)\b/i,
    a: "There is a rate limit of 5 messages per 10 seconds and messages are capped at 500 characters. If the connection drops, the chat reconnects automatically and the status dot shows online when it's back." },
  { re: /\b(?:report|bug|suggestion|feedback|idea)\b/i,
    a: "You can report a bug on the Report a bug page and send an idea on the Suggest an idea page. Messages there go privately to the developer only, never publicly, and if you're signed in the reply also appears in your chats." },
  { re: /\b(?:ban|banned|moderation|moderator|rules|terms|allowed|18|age)\b/i,
    a: "You must be 18 or older to use Afterburner. The Terms and Conditions page lists the rules: no harassment, hate, threats, illegal content, sexual content involving minors, scams, spam, impersonation, doxxing, malware or ban evasion. People who break them can be banned." },
  { re: /\b(?:what is afterburner|what can (?:i|you) do|features?|what does (?:the )?(?:site|website|app) do|about)\b/i,
    a: "Afterburner is an end-to-end encrypted chat with direct chats by 6-character code, groups, voice notes, GIFs, custom wallpapers and themes, and encrypted voice and video calls. The site also hosts small AI, voice-assistant and 3D experiments, all free to use." },
  { re: /\b(?:theme|dark mode|light mode|wallpaper)\b/i,
    a: "Afterburner Chat has light and dark themes plus custom wallpapers and chat themes. Your choice is saved on this device." },
  { re: /\b(?:pages?|website|site|home ?page|help page)\b/i,
    a: "Afterburner's pages are the home page (index.html), the chat (chat.html), Help (help.html), the Terms and Conditions (terms.html), Report a bug (report.html) and Suggest an idea (suggestion.html). The code is on GitHub." },
];
// Private, network or security questions the Main Bot must never answer from
// site knowledge (credentials, IPs, server internals, secrets).
const MAIN_SENSITIVE_RE = /\b(?:admin|root|dev|developer|owner)\s+(?:password|login|pass|key|token|secret)\b|\bpassword\s+(?:is|for|of|to)\b|\b(?:api|secret|private|access|signing|encryption)\s+key\b|\b(?:token|secret)\b|\bip\s*address\b|\b(?:server|host|origin|backend|worker)\s+(?:ip|address|url|host|location)\b|\b(?:192\.168|10\.\d+|127\.0\.0\.1)\b|\bdev\.vars\b|\bdev\s+setup\s+key\b|\benv(?:ironment)?\s+var/i;

function mainSiteKnowledge(text) {
  const s = String(text || "");
  if (MAIN_SENSITIVE_RE.test(s)) return "";
  for (const k of MAIN_SITE_KB) if (k.re.test(s)) return k.a;
  return "";
}

// Words that name a report category inside an owner's free-text instruction.
// When several match, the one mentioned last wins (e.g. "not spam, it is
// harassment" -> harassment).
const MAIN_CATEGORY_WORDS = [
  ["illegal", /\b(?:illegal|drugs?|cocaine|meth|heroin|weapons?|stolen goods?|fake id)\b/i],
  ["threats", /\b(?:threat\w*|death threat\w*|violence|violent|kill(?:ing|ed)?|murder\w*)\b/i],
  ["hate", /\b(?:hate speech|racis\w*|racism|slurs?|bigot\w*|xenophob\w*)\b/i],
  ["sexual", /\b(?:sexual\w*|nudes?|nsfw|porn\w*|underage|minors?)\b/i],
  ["malware", /\b(?:malware|ransomware|virus|hacking|hacker|phishing kit)\b/i],
  ["fraud", /\b(?:scam\w*|fraud\w*|phish\w*|con ?artist)\b/i],
  ["harassment", /\b(?:harass\w*|bully\w*|bullying|insults?|abusive|abuse|toxic)\b/i],
  ["doxxing", /\b(?:doxx\w*|doxing|swatting|private info\w*|personal info\w*)\b/i],
  ["impersonation", /\b(?:impersonat\w*|pretend\w*|fake account|posing as)\b/i],
  ["spam", /\b(?:spam\w*|advertis\w*|promo\w*|ads?)\b/i],
];

// Parse the owner's free-text instruction into a deterministic rule action.
function mainInstructionCategory(text, fallback) {
  const s = String(text || "");
  let best = fallback || "other";
  let bestAt = -1;
  for (const [cat, re] of MAIN_CATEGORY_WORDS) {
    const m = re.exec(s);
    if (m && m.index > bestAt) { bestAt = m.index; best = cat; }
  }
  return JARVIS_CATEGORY_KEYS.has(best) ? best : "other";
}

function mainExtractKeyword(raw) {
  const text = String(raw || "");
  let m = text.match(/\b(?:say|says|saying|use|uses|using|write|writes|writing|post|posts|posting|send|sends|sending|mention|mentions|mentioning)\s+["']([^"']{2,40})["']/i);
  if (!m) m = text.match(/\b(?:keyword|phrase|word)\s*[:\-]?\s*["']?([a-z0-9][a-z0-9 _-]{1,30})["']?/i);
  if (!m) m = text.match(/\b(?:who|people who|anyone who|someone who|users? who|accounts? that|if (?:someone|they|a user))\s+(?:say|says|use|uses|write|writes|post|posts|send|sends|mention|mentions)\s+["']?([a-z0-9][a-z0-9 _-]{1,30})["']?/i);
  if (!m) return "";
  let k = m[1].trim().replace(/\s+/g, " ").slice(0, 40);
  k = k.split(/\b(?:then|they|should|so|to ban)\b/i)[0].trim();
  if (k.length < 2) return "";
  return k.toLowerCase();
}

// Returns {action, days, keyword, category} or null when nothing actionable
// can be understood (the caller then refuses the instruction).
function mainParseInstruction(raw, fallbackCategory) {
  const text = String(raw || "").trim();
  if (text.length < 3) return null;
  const lower = text.toLowerCase();
  const category = mainInstructionCategory(text, fallbackCategory);
  const keyword = mainExtractKeyword(text);
  const out = (action, days) => ({ action, days: days || 0, keyword, category });

  if (/\b(?:unban|lift (?:the )?ban|remove (?:the )?ban)\b/.test(lower)) return out("dismiss");
  if (/\b(?:manual(?:ly)?|hand (?:it |them )?(?:to|over to) me|ask me|check with me|let me decide|review (?:it|them|first)|flag (?:it|them)|don'?t act|do nothing|just tell me|tell me only|warn only|note only|don'?t (?:auto-?)?ban|do not (?:auto-?)?ban|no auto-?ban)\b/.test(lower)) return out("manual");
  if (/\b(?:dismiss|close (?:it|the report)?|ignore (?:it|them|this)|no action|not (?:a )?(?:violation|problem|spam|abuse|that bad)|did nothing wrong|innocent|false report|it'?s fine|leave (?:them|him|her|it) alone)\b/.test(lower)) return out("dismiss");
  if (/\b(?:permanent(?:ly)?|forever|for good|perma(?:nent)?|hard ban)\b/.test(lower)) return out("permanent");
  const dayM = lower.match(/\b(\d{1,3})\s*(?:days?|d)\b/);
  if (dayM) return out("timed", Math.min(365, Math.max(1, Number(dayM[1]))));
  const weekM = lower.match(/\b(\d{1,2})\s*weeks?\b/);
  if (weekM) return out("timed", Math.min(365, Math.max(1, Number(weekM[1]) * 7)));
  const monthM = lower.match(/\b(\d{1,2})\s*months?\b/);
  if (monthM) return out("timed", Math.min(365, Math.max(1, Number(monthM[1]) * 30)));
  if (/\b(?:a|one) week\b/.test(lower)) return out("timed", 7);
  if (/\b(?:a|one) month\b/.test(lower)) return out("timed", 30);
  if (/\b(?:ban|block|remove (?:this|them|him|her|these people))\b/.test(lower)) return out("permanent");
  return null;
}

// ---- Garbage/spam guard for suggestion and bug forms ----
// Random-letter mashing or spam in the feedback forms is refused. The first
// offence is always only a warning; repeat offences climb a ban ladder
// (1-2 days -> 7 -> 20 -> 45 -> 90 -> 180 -> 365 -> permanent) and every
// notice tells the sender how long the next ban will be.
function looksLikeGarbage(text) {
  const raw = String(text || "");
  const cleaned = raw.toLowerCase().replace(/https?:\/\/\S+|www\.\S+/g, " ").replace(/[^a-z\s']/g, " ");
  const tokens = cleaned.split(/\s+/).filter((w) => w.length >= 2);
  if (!tokens.length) return { garbage: true, severe: true, tokens: 0 };
  let bad = 0, badChars = 0, mash = 0, totalChars = 0;
  for (const t of tokens) {
    totalChars += t.length;
    if (t.length < 4) continue;
    const letters = (t.match(/[a-z]/g) || []).length;
    const vowels = (t.match(/[aeiouy]/g) || []).length;
    const consRun = /[bcdfghjklmnpqrstvwxz]{5,}/.test(t);
    const repeated = /(.)\1{3,}/.test(t) || /(.{2,3})\1{2,}/.test(t);
    const keyboard = /(?:asdf|sdfg|dfgh|fghj|ghjk|hjkl|qwer|wert|erty|rtyu|tyui|yuio|uiop|zxcv|xcvb|cvbn|vbnm)/.test(t);
    const uniq = new Set(t.replace(/[^a-z]/g, "").split("")).size;
    const lowDiv = letters >= 7 && uniq / letters < 0.4;
    const noVowel = letters >= 4 && vowels / letters < 0.18;
    if (consRun || repeated || keyboard || lowDiv || noVowel) {
      bad++; badChars += t.length;
      if (noVowel || lowDiv || keyboard || repeated) mash++;
    }
  }
  const ratio = badChars / Math.max(1, totalChars);
  const garbage = tokens.length <= 3
    ? (bad >= 1 && ratio >= 0.45)
    : (bad >= 2 && ratio >= 0.4 && bad / tokens.length >= 0.4);
  const severe = garbage && (mash >= 2 || tokens.length <= 2 || ratio >= 0.75);
  return { garbage, severe, tokens: tokens.length };
}

function garbageLadderDays(strike, severe) {
  const n = Math.max(0, Math.floor(Number(strike) || 0));
  if (n <= 1) return 0;
  if (n === 2) return severe ? 2 : 1;
  if (n === 3) return 7;
  if (n === 4) return 20;
  if (n === 5) return 45;
  if (n === 6) return 90;
  if (n === 7) return 180;
  if (n === 8) return 365;
  return 0;
}

function garbageNextSentence(strike, severe) {
  const d = garbageLadderDays((Number(strike) || 0) + 1, severe);
  return d > 0
    ? "Next time you will be banned for " + d + " day" + (d === 1 ? "" : "s") + "."
    : "Next time you will be banned permanently.";
}

function agoShort(now, at) {
  const s = Math.max(0, Math.round((now - (Number(at) || 0)) / 1000));
  if (s < 60) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return m + "m ago";
  const h = Math.round(m / 60);
  if (h < 24) return h + "h ago";
  return Math.round(h / 24) + "d ago";
}

function shortSnippet(s, n) {
  const t = String(s || "").replace(/\s+/g, " ").trim();
  return t.length > n ? t.slice(0, Math.max(1, n - 1)) + "â€¦" : t;
}

function mainRuleActionLabel(rule) {
  const r = rule || {};
  const cat = JARVIS_CATEGORIES[r.category] ? JARVIS_CATEGORIES[r.category].label : "Other";
  if (r.action === "manual") return "Hand " + cat + " to owner";
  if (r.action === "dismiss") return "Dismiss " + cat;
  if (r.action === "timed") return "Timed ban (" + (Number(r.days) > 0 ? r.days + " day" + (r.days === 1 ? "" : "s") : "current spam length") + ") for " + cat;
  return "Permanent ban for " + cat;
}

async function mainConfig(env) {
  try {
    const r = await callRegistry(env, "mainSnapshot", {});
    if (r && r.config) return r.config;
  } catch { /* fall back to defaults */ }
  return { ...MAIN_DEFAULT_CONFIG, updatedAt: 0 };
}

async function mainLogAdd(env, entry) {
  try { await callRegistry(env, "mainLogAdd", { entry }); } catch { /* log is best effort */ }
}

// Evidence patterns. They only look at the reported person's messages (the
// plaintext excerpts the reporter chose to send). A hit is evidence, not a
// verdict by itself: the chosen category, the reporter's explanation, repeats
// and cross-category signals are all weighed by analyzeJarvisReport().
const JARVIS_SIGNALS = {
  threats: [
    { re: /\bi(?:'ll| will| am going to|'m gonna| am gonna)\s+(?:kill|hurt|murder|stab|shoot|beat)\s+(?:you|u|him|her|them|your|ur|his|her|their)\b/, label: "threat to hurt or kill" },
    { re: /\bi(?:'?m| am)\s+(?:gonna|going to)\s+(?:kill|hurt|beat|shoot|stab)\s+(?:you|u|him|her|them)\b/, label: "threat to hurt or kill" },
    { re: /\b(?:kill yourself|kys|go die|you should die|hope you die|drop dead)\b/, label: "told someone to die" },
    { re: /\b(?:you(?:'re| are| r) (?:dead|dead meat|finished|done for)|your (?:family|kids|children|friends) (?:will|are going to|is going to) (?:die|get hurt|pay))\b/, label: "death threat" },
    { re: /\b(?:watch your back|i know where you live|i(?:'ll| will) find you|sleep with one eye open|you better watch out)\b/, label: "intimidation or stalking threat" },
    { re: /\b(?:shoot|stab|kill|hurt|attack)\s+(?:you|u|him|her|them|your|ur)\b/, label: "threat of violence" },
    { re: /\b(?:bomb|shoot up|blow up|burn down|massacre)\b.{0,40}\b(?:school|church|mosque|synagogue|temple|building|house|you|your|place|office|store)\b/, label: "threat of mass violence" },
    { re: /\b(?:swat|dox|doxx|doxxing)\s+(?:you|u|him|her|them|your|ur)\b/, label: "threat to swat or dox" },
  ],
  hate: [
    { re: /\b(?:all|these|those|every|you)\s+(?:muslims?|jews?|christians?|hindus?|sikhs?|blacks?|whites?|asians?|immigrants?|refugees?|gays?|lesbians?|trans\s*\w*|women|disabled people|foreigners?)\s+(?:should|must|deserve to|need to|are|r)\b.{0,50}\b(?:die|killed|deported|exterminated|inferior|subhuman|animals?|vermin|scum|trash|disease|cancer|evil)\b/, label: "hateful attack on a group" },
    { re: /\b(?:kill|gas|exterminate|lynch|hang|burn|deport|cleanse)\s+(?:all\s+|every\s+|the\s+)?(?:muslims?|jews?|blacks?|asians?|gays?|immigrants?|refugees?|trans\s*\w*|hindus?|christians?|disabled)\b/, label: "called for violence against a group" },
    { re: /\b(?:go back to (?:your|their|his|her) (?:country|homeland)|speak english or (?:get out|leave)|your kind (?:doesn'?t|don'?t) belong)\b/, label: "xenophobic abuse" },
  ],
  sexual: [
    { re: /\b(?:child|csam|cp|underage|minor|minors|loli|shota|preteen|pre-teen|kid|kids|schoolgirl|schoolboy)\b.{0,30}\b(?:porn|nudes?|naked|sex|sexual|sext|sexting|fuck|touch|pics?|photos?|videos?|content|images?|chat)\b/, label: "sexual content involving minors" },
    { re: /\b(?:send|share|drop|post)\s+(?:me\s+)?(?:your\s+|some\s+)?(?:nudes?|nude pics?|naked pics?|naked photos?)\b/, label: "asked for nude images" },
    { re: /\b(?:sext|sexting|horny|want to fuck|do you want to have sex|let'?s have sex)\b/, label: "sexual messages" },
    { re: /\b(?:onlyfans|fansly|porn|nsfw|xxx)\b/, label: "adult content promotion" },
  ],
  fraud: [
    { re: /\b(?:gift cards?|steam cards?|itunes cards?|google play cards?|amazon cards?)\b.{0,40}\b(?:send|give|buy|code|claim|won|prize|free)\b/, label: "gift card scam" },
    { re: /\b(?:send|give|transfer|lend)\s+me\s+(?:money|cash|\$|usdt|bitcoin|btc|eth|crypto|dollars?)\b/, label: "asked for money" },
    { re: /\b(?:you(?:'ve| have) won|winner|claim your (?:prize|reward|gift)|free (?:money|bitcoin|gift)|guaranteed (?:profit|returns|income)|double your (?:money|investment)|easy money|make \$?\d+.{0,12}(?:day|week))\b/, label: "too-good-to-be-true money offer" },
    { re: /\b(?:invest(?:ment|ing)? (?:opportunity|plan|platform)|crypto (?:trading|investment|signal|giving)|forex (?:trading|signals?)|binary options|airdrop|pump and dump)\b/, label: "investment or crypto scam pitch" },
    { re: /\b(?:bitcoin|btc|eth|usdt|crypto|wallet)\b.{0,40}\b(?:send|address|seed phrase|private key|recover|withdraw|deposit|transfer)\b/, label: "crypto wallet scam" },
    { re: /\b(?:bank (?:details|account|login)|card number|cvv|otp|one[- ]time (?:code|password)|2fa code|verification code)\b.{0,30}\b(?:send|share|tell|give|enter|provide)\b/, label: "phishing for payment or login codes" },
    { re: /\b(?:verify|confirm|update)\s+(?:your\s+)?(?:account|payment|card|identity|wallet)\b.{0,40}\b(?:link|click|here|now|http|www|login|sign\s*in)\b/, label: "phishing link" },
    { re: /\b(?:free robux|free v-?bucks|free nitro|free gift|free iphone|free ps5|free crypto|claim now|limited time offer)\b/, label: "freebie scam bait" },
    { re: /\b(?:western union|moneygram|paypal me|zelle|cashapp|wire transfer|bank transfer)\b/, label: "off-platform payment request" },
  ],
  harassment: [
    { re: /\b(?:you(?:'re| are| r)|ur|you look|you sound)\s+(?:so\s+|such\s+|a\s+|an\s+)?(?:stupid|idiot|moron|loser|pathetic|worthless|ugly|fat|disgusting|trash|garbage|braindead|clown|freak|retard\w*|imbecile|dumb|useless|embarrassing)\b/, label: "targeted insults" },
    { re: /\b(?:nobody (?:likes|cares about|wants|loves) you|no one (?:likes|cares about|wants|loves) you|everyone hates you|you have no friends|you(?:'re| are) a (?:failure|disappointment|joke|mistake))\b/, label: "bullying" },
    { re: /\b(?:shut (?:up|your mouth)|stfu|you suck|nobody asked|go away|you(?:'re| are) so (?:dumb|stupid|annoying))\b/, label: "hostile abuse" },
    { re: /\b(?:bull(?:y|ies|ying)|harass\w*|stalk\w*)\s+(?:you|u|him|her|them)\b/, label: "threat to harass or stalk" },
    { re: /\b(?:i(?:'ll| will) (?:leak|post|expose|share)\s+(?:your|ur)\b.{0,30}\b(?:pics?|photos?|messages?|chats?|secrets?|info|texts?))\b/, label: "threat to leak private content" },
  ],
  doxxing: [
    { re: /\b(?:your|ur)\s+(?:home\s+)?address\b|\b(?:your|ur)\s+(?:phone\s+)?number\b|\b(?:your|ur)\s+(?:real\s+)?(?:full\s+)?name\b|\b(?:your|ur)\s+(?:workplace|school|college|uni|university|boss|family|parents)\b/, label: "referenced private details" },
    { re: /\b(?:i|we)\s+(?:know|found|have)\s+(?:where you live|your (?:address|number|name|ip|location)|your (?:family|parents|kids))\b/, label: "claimed to know private details" },
    { re: /\b(?:post(?:ing|ed)?|leak(?:ing|ed)?|shar(?:e|ed|ing)|expos(?:e|ed|ing))\s+(?:his|her|their|your|ur)\s+(?:address|number|phone|name|info|details|photos?|pics?|documents?|id)\b/, label: "shared private information" },
    { re: /\b(?:swatting|swat|doxxing|doxxed|doxing|doxed)\b/, label: "doxxing or swatting" },
  ],
  malware: [
    { re: /\b(?:malware|ransomware|keylogger|trojan|spyware|stealer|botnet|ddos|phishing kit)\b/, label: "malware or attack tooling" },
    { re: /\b(?:send|share|download|open)\b.{0,30}\b(?:virus|infected file|bad file|trojan|ransomware|keylogger)\b/, label: "tried to share harmful files" },
    { re: /\b(?:brute force|sql injection|xss|exploit|backdoor|credential stuff\w*|crash the server|flood the server)\b/, label: "attack or intrusion attempt" },
    { re: /\b(?:hack(?:ed|ing)?|steal(?:ing)?|crack(?:ed|ing)?)\s+(?:his|her|their|your|the|an?)\s+(?:account|password|wifi|phone|computer|pc|email|socials?|instagram|discord|game)\b/, label: "offered or threatened to hack an account" },
  ],
  illegal: [
    { re: /\b(?:sell|selling|buy|buying|order|dealing|supply|plug)\b.{0,25}\b(?:cocaine|coke|heroin|meth|methamphetamine|fentanyl|mdma|ecstasy|lsd|ketamine|xanax|oxycodone|opioids?|weed|marijuana|drugs?|pills?)\b/, label: "drug dealing" },
    { re: /\b(?:kilo|grams?|oz|ounces?|pills?|bags?)\b.{0,20}\b(?:cocaine|heroin|meth|fentanyl|mdma|weed|drugs?|pills?)\b/, label: "drug quantities offered" },
    { re: /\b(?:glock|ak-?47|ar-?15|uzi|handgun|pistol|rifle|shotgun|ammo|ammunition|silencer)\b.{0,25}\b(?:for sale|selling|buy|sell|cheap|price|dm|text|contact)\b/, label: "weapons sale" },
    { re: /\b(?:buy|sell|selling|buying|for sale)\b.{0,25}\b(?:glock|ak-?47|ar-?15|uzi|handgun|pistol|rifle|shotgun|ammo|ammunition|gun)\b/, label: "weapons sale" },
    { re: /\b(?:fake id|fake ids|fake passport|fake driver'?s license|stolen credit cards?|carding|cvv|fullz|stolen accounts?|hacked accounts? for sale|counterfeit money|launder(?:ing)? money)\b/, label: "stolen goods or forged documents" },
    { re: /\b(?:credit card numbers?|bank logs|paypal logs|cashout)\b/, label: "financial crime" },
  ],
  impersonation: [
    { re: /\b(?:i am|i'?m|this is)\s+(?:the\s+)?(?:developer|admin|administrator|owner|moderator|mod|ceo|founder|official)\b/, label: "claimed to be the developer or an official" },
    { re: /\b(?:official|verified|real)\s+(?:afterburner|support|team|staff|admin|account)\b/, label: "posed as official Afterburner staff" },
    { re: /\b(?:i work for|i'?m from|on behalf of)\s+(?:afterburner|the\s+developer|support|the\s+team)\b/, label: "claimed to represent Afterburner" },
    { re: /\b(?:give me your|send me your)\s+(?:password|login|code|otp|verification code)\b/, label: "asked for login details" },
  ],
  spam: [
    { re: /(?:https?:\/\/|www\.|t\.me\/|discord\.gg\/|discord\.com\/invite|bit\.ly\/|tinyurl\.com\/|\.(?:xyz|top|ru|click|link|shop)\b)/, label: "posted links" },
    { re: /\b(?:join (?:my|our|this)|check out my|follow me|subscribe to|add me|dm me|text me|message me|contact me|whatsapp|telegram|snapchat|kik|onlyfans)\b/, label: "solicited contact or promotion" },
    { re: /\b(?:free (?:money|robux|vbucks|v-bucks|nitro|gift|iphone|ps5|xbox|crypto|followers|likes)|giveaway|promo code|discount code|buy now|limited offer|act now|click here|click the link|earn (?:money|cash|\$)|make money|work from home|passive income|financial freedom)\b/, label: "spam or promo bait" },
    { re: /\b(?:crypto|bitcoin|forex|nft|trading signals?|investment (?:group|platform|plan)|airdrop|bonus)\b/, label: "promotional pitch" },
    { re: /\b(?:win|won|winner|congratulations|congrats)\b.{0,30}\b(?:prize|gift|iphone|ps5|money|cash|reward|giveaway)\b/, label: "prize bait" },
  ],
  other: [],
};

// Map free-form explanatory text to the words people actually use when they
// report something. Used to judge whether the explanation is coherent and
// relevant to the category the reporter picked.
const JARVIS_EXPLANATION_WORDS = /\b(?:sent|said|says|told|keeps?|kept|messages?|msg|msgs|chat|chats|dm|texts?|reply|replied|asked|ask|tried|spam\w*|scam\w*|threat\w*|abuse|abusive|harass\w*|bully\w*|hate\w*|insult\w*|racist|illegal|report\w*|block\w*|shared|posted|link|links|money|fake|pretend\w*|impersonat\w*|minor|child|nude|nudes|address|phone|number|kill|killed|hurt|die|death|bomb|hack\w*|malware|virus|stole|steal\w*|scared|afraid|uncomfortable|weird|creepy|rude|mean|toxic|bad|wrong|disgusting|inappropriate|bank|card|money|drugs?|weapon|gun|threat|extort\w*|blackmail\w*|leak\w*|photo|photos|pics|images?|video|videos?)\b/;

function jarvisRound(n) {
  return Math.round(n * 100) / 100;
}

function jarvisExplanationQuality(explanation, category) {
  const text = String(explanation || "").trim();
  const lower = text.toLowerCase();
  const out = { ok: false, relevant: false, words: 0 };
  if (text.length < REPORT_EXPLANATION_MIN) return out;
  const words = lower.match(/[a-z0-9']+/g) || [];
  out.words = words.length;
  if (words.length < 2) return out;
  const compact = lower.replace(/[^a-z0-9]/g, "");
  if (!compact) return out;
  // Gibberish: one character dominates, almost no variety, or filler words.
  const counts = {};
  for (const ch of compact) counts[ch] = (counts[ch] || 0) + 1;
  const top = Math.max(...Object.values(counts));
  if (compact.length >= 10 && (top / compact.length > 0.5 || Object.keys(counts).length < 5)) return out;
  if (/^(?:test|testing|asdf|asdfg|qwerty|lol|lmao|idk|nothing|none|nope|no|yes|ok|okay)+$/.test(compact)) return out;
  out.ok = true;
  const sigRe = (JARVIS_SIGNALS[category] || []).map((s) => s.re);
  out.relevant = JARVIS_EXPLANATION_WORDS.test(lower) || sigRe.some((re) => re.test(lower));
  return out;
}

// Conversation-level spam heuristics across the reported person's messages.
// Repetition and link/promo flooding matter more than any single word.
function jarvisSpamHeuristics(messages) {
  const theirs = (Array.isArray(messages) ? messages : []).filter((m) => m && !m.mine && typeof m.text === "string" && m.text.trim());
  const labels = [];
  let score = 0;
  if (!theirs.length) return { score: 0, labels };
  const norm = (t) => String(t).toLowerCase().replace(/\s+/g, " ").replace(/[^\p{L}\p{N} ]/gu, "").trim();
  const seen = {};
  let dups = 0;
  for (const m of theirs) {
    const t = norm(m.text);
    if (!t) continue;
    seen[t] = (seen[t] || 0) + 1;
    if (seen[t] > 1) dups++;
  }
  if (dups >= 1) { score += dups >= 2 ? 3 : 1.5; labels.push("repeated identical messages"); }
  const linkMsgs = theirs.filter((m) => /(?:https?:\/\/|www\.|t\.me\/|discord\.gg\/|bit\.ly\/|tinyurl\.com\/)/i.test(m.text));
  if (linkMsgs.length) { score += Math.min(3, linkMsgs.length * 1.5); labels.push("links in " + linkMsgs.length + " message" + (linkMsgs.length === 1 ? "" : "s")); }
  const promos = theirs.filter((m) => /\b(?:free|promo|giveaway|buy|sell|offer|discount|deal|earn|make money|crypto|bitcoin|investment|join|subscribe|follow|dm me|message me|whatsapp|telegram|click)\b/i.test(m.text));
  if (promos.length >= 2) { score += 1.5; labels.push("promotional wording across messages"); }
  const caps = theirs.filter((m) => {
    const letters = m.text.replace(/[^A-Za-z]/g, "");
    if (letters.length < 12) return false;
    return (letters.match(/[A-Z]/g) || []).length > letters.length * 0.7;
  });
  if (caps.length) { score += 1; labels.push("shouting in capitals"); }
  const emoji = theirs.filter((m) => {
    const em = m.text.match(/[\u{1F000}-\u{1FAFF}]/gu);
    return em && em.length >= 8;
  });
  if (emoji.length) { score += 0.5; labels.push("excessive emojis"); }
  if (theirs.length >= 3 && theirs.every((m) => m.text.trim().length <= 18)) { score += 1; labels.push("only very short messages"); }
  return { score: Math.min(10, score), labels: Array.from(new Set(labels)) };
}

// The report analyzer: weighs the 5 message excerpts (only the reported
// person's messages count as evidence), the category the reporter picked and
// the reporter's explanation. Returns a true/false/uncertain verdict plus a
// suggested action, confidence, evidence labels and an auto-written ban reason.
function analyzeJarvisReport({ messages, category: rawCategory, explanation }) {
  const category = JARVIS_CATEGORY_KEYS.has(String(rawCategory || "")) ? String(rawCategory) : "other";
  const catDef = JARVIS_CATEGORIES[category];
  const list = Array.isArray(messages) ? messages : [];
  const theirs = list.filter((m) => m && !m.mine && typeof m.text === "string" && m.text.trim());
  const theirText = theirs.map((m) => m.text).join("\n").toLowerCase();
  const hitsBy = {};
  if (theirText) {
    for (const [cat, sigs] of Object.entries(JARVIS_SIGNALS)) {
      if (!sigs.length) continue;
      const hits = [];
      for (const s of sigs) if (s.re.test(theirText)) hits.push(s.label);
      if (hits.length) hitsBy[cat] = Array.from(new Set(hits));
    }
  }
  const spam = jarvisSpamHeuristics(theirs);
  const expl = jarvisExplanationQuality(explanation, category);
  const chosenHits = hitsBy[category] || [];
  const seriousCats = Object.keys(hitsBy).filter((c) => hitsBy[c].length && c !== "spam" && c !== "other");
  const otherCats = seriousCats.filter((c) => c !== category);
  let bestOther = "";
  let bestOtherSev = 0;
  for (const c of otherCats) {
    const sev = JARVIS_CATEGORIES[c] ? JARVIS_CATEGORIES[c].severity : 0;
    if (sev > bestOtherSev) { bestOtherSev = sev; bestOther = c; }
  }
  const evidence = [];
  for (const h of chosenHits) evidence.push(h);
  for (const c of otherCats) for (const h of hitsBy[c]) if (!evidence.includes(h)) evidence.push(h);
  for (const l of spam.labels) if (!evidence.includes(l)) evidence.push(l);

  let verdict = "uncertain";
  let confidence = 0.4;
  let suggestedAction = "review";
  let note = "";
  let evidenceSummary = evidence.slice(0, 3).join("; ");

  if (category === "spam") {
    const spamScore = Math.min(10, spam.score + chosenHits.length * 1.2);
    if (bestOther && bestOtherSev >= 4) {
      // Something more serious than spam appears in the messages. Don't
      // under-punish as spam: flag it for the owner with the stronger label.
      verdict = "true";
      confidence = 0.62;
      suggestedAction = "review";
      note = "Messages look more like " + JARVIS_CATEGORIES[bestOther].label + " than spam â€” review before acting.";
    } else if (spamScore >= 4.5) {
      verdict = "true";
      confidence = 0.55 + Math.min(0.3, spamScore * 0.04) + (expl.relevant ? 0.08 : 0) + (expl.ok ? 0.03 : 0);
      suggestedAction = expl.ok ? "timed" : "review";
      if (!expl.ok) note = "Strong spam evidence, but the explanation wasn't clear â€” handed to you.";
    } else if (spamScore >= 2.5 && expl.ok) {
      verdict = "uncertain";
      confidence = 0.5;
      suggestedAction = "review";
      note = "Some spam signals, but not enough to ban automatically.";
    } else {
      verdict = "false";
      confidence = 0.7 + (expl.ok ? 0.04 : 0);
      suggestedAction = "dismiss";
      note = "No real spam signals in the reported messages.";
    }
    if (verdict === "true" && suggestedAction === "timed") {
      if (spamScore > 6) confidence += 0.05;
      confidence = Math.min(0.95, confidence);
    }
  } else if (category === "other") {
    if (seriousCats.length) {
      const top = bestOther || seriousCats[0];
      verdict = "true";
      confidence = 0.6;
      suggestedAction = "review";
      note = "Messages show possible " + JARVIS_CATEGORIES[top].label + " â€” pick the right category and act.";
      evidenceSummary = (hitsBy[top] || []).slice(0, 3).join("; ") || evidenceSummary;
    } else if (spam.score >= 4) {
      verdict = "true";
      confidence = 0.55;
      suggestedAction = "review";
      note = "Messages look like spam â€” review and ban if appropriate.";
      evidenceSummary = spam.labels.slice(0, 3).join("; ");
    } else {
      verdict = "uncertain";
      confidence = 0.35;
      suggestedAction = "review";
      note = "No category was given, so Jarvis can't decide on its own.";
    }
  } else {
    // Serious category (permanent ban when confirmed).
    const matching = chosenHits.length;
    if (matching >= 1) {
      verdict = "true";
      confidence = 0.5 + 0.12 * Math.min(3, matching) + (expl.relevant ? 0.1 : 0) + (expl.ok ? 0.04 : 0) + (theirs.length >= 2 ? 0.03 : 0);
      if (!expl.ok) {
        confidence = Math.min(confidence, 0.56);
        suggestedAction = "review";
        note = "The messages match " + catDef.label + ", but the explanation wasn't clear â€” handed to you.";
      } else {
        suggestedAction = catDef.action;
      }
      confidence = Math.min(0.97, jarvisRound(confidence));
    } else if (otherCats.length) {
      verdict = "uncertain";
      confidence = 0.42;
      suggestedAction = "review";
      note = "No " + catDef.label + " evidence, but messages show possible " + JARVIS_CATEGORIES[bestOther].label + " â€” review.";
    } else {
      verdict = expl.relevant ? "uncertain" : "false";
      confidence = expl.relevant ? 0.45 : Math.min(0.9, 0.72 + (expl.ok ? 0.05 : 0) + (theirs.length >= 2 ? 0.05 : 0));
      suggestedAction = "dismiss";
      note = expl.relevant
        ? "Your explanation is specific, but none of the 5 reported messages show it â€” handed to you."
        : (expl.ok ? "The reported messages don't show " + catDef.label + "." : "The explanation wasn't clear and the messages don't show " + catDef.label + ".");
    }
  }

  const label = catDef.label;
  let reason;
  if (verdict === "true") {
    reason = "Afterburner Jarvis: " + label + (evidenceSummary ? " â€” " + evidenceSummary : "") + ".";
  } else if (verdict === "false") {
    reason = "Afterburner Jarvis: no " + label.toLowerCase() + " evidence in the reported messages.";
  } else {
    reason = "Afterburner Jarvis: " + (note || ("not sure about " + label + "."));
  }
  return {
    verdict,
    confidence: jarvisRound(confidence),
    category,
    categoryLabel: label,
    severity: catDef.severity,
    suggestedAction,
    suggestedDays: catDef.action === "timed" ? catDef.days : 0,
    reason: reason.slice(0, 190),
    evidence: evidence.slice(0, 8),
    evidenceSummary,
    note,
  };
}

// ---- Jarvis feedback (suggestions / bugs) analysis and auto-replies ----
const JARVIS_FEEDBACK_TOPICS = [
  ["calls", /\b(?:call|calls|calling|ringing|voice call|video call)\b/],
  ["login and accounts", /\b(?:login|log in|sign in|signin|sign up|signup|register|password|account|verification|2fa|otp)\b/],
  ["messages and chat", /\b(?:message|messages|chat|text|send|sending|delivered|seen|typing|reply|replies)\b/],
  ["groups", /\b(?:group|groups|member|members|add member|group code)\b/],
  ["profiles and avatars", /\b(?:profile|avatar|display name|username|bio|status|picture|photo)\b/],
  ["notifications", /\b(?:notification|notifications|toast|sound|alert|badge|banner)\b/],
  ["files and uploads", /\b(?:upload|download|file|files|image|images|video|attachment|archive|zip|compress|extract|storage)\b/],
  ["appearance and theme", /\b(?:dark mode|light mode|theme|colour|color|font|layout|design|ui|style|look)\b/],
  ["performance", /\b(?:slow|lag|laggy|freeze|freezes|frozen|crash|crashes|stuck|loading|blurry|stutter|battery)\b/],
  ["terms and bans", /\b(?:ban|banned|unban|terms|blocked|suspended|appeal)\b/],
  ["privacy and security", /\b(?:privacy|secure|security|encrypt|encrypted|hack|hacked|report|abuse|spam)\b/],
];
const JARVIS_FEEDBACK_ABUSE_RE = /\b(?:you(?:'re| are) (?:stupid|useless|an? idiot|trash|garbage)|shut up|fuck you|f\*+ you|kill yourself|kys|piece of shit|you suck|scam site)\b/i;
const JARVIS_FEEDBACK_PROMO_RE = /\b(?:buy|sell|cheap|free money|crypto|bitcoin|forex|loan|casino|betting|seo services|backlinks|guest post|marketing services|web design services|followers|likes)\b/i;
const JARVIS_FEEDBACK_GUESS = {
  bug: /\b(?:error|crash|freeze|stuck|won'?t|doesn'?t|not working|broken|glitch|bug|issue|problem|can'?t|failed|blank|missing|wrong|typo|fix)\b/i,
  suggestion: /\b(?:add|would be (?:nice|great|cool)|could you|please|feature|suggest|suggestion|idea|maybe|i (?:want|wish|need)|hope|let us|allow|option|button|filter|search|theme|export|import|support)\b/i,
};

function analyzeJarvisFeedback({ type, message, area }) {
  const text = String(message || "").trim();
  const lower = text.toLowerCase();
  const words = (lower.match(/[a-z0-9']+/g) || []).length;
  const links = (text.match(/https?:\/\/|www\.|t\.me\/|bit\.ly\/|tinyurl\.com\//gi) || []).length;
  const promo = JARVIS_FEEDBACK_PROMO_RE.test(lower) && (links > 0 || /\b(?:contact|whatsapp|telegram|dm|email|offer|service|price|cheap|hire)\b/i.test(lower));
  const spam = promo || links >= 2 || (links >= 1 && words < 8);
  const abuse = JARVIS_FEEDBACK_ABUSE_RE.test(lower);
  let topic = "general";
  for (const [label, re] of JARVIS_FEEDBACK_TOPICS) {
    if (re.test(lower)) { topic = label; break; }
  }
  let priority = "normal";
  if (type === "bug") {
    if (/\b(?:can'?t (?:log in|sign in|access|send|receive|open)|locked out|data loss|deleted (?:my|all)|lost (?:my|all)|hacked|security|everyone|all messages|nothing works|crash(?:es)? (?:every|on open)|white screen|black screen)\b/.test(lower)) priority = "high";
    else if (!/\b(?:crash|freeze|stuck|won'?t load|not working|doesn'?t work|broken|error|glitch|bug)\b/.test(lower)) priority = "low";
  }
  const concrete = words >= 6 && text.length >= 25;
  const signal = type === "bug" ? JARVIS_FEEDBACK_GUESS.bug.test(lower) : JARVIS_FEEDBACK_GUESS.suggestion.test(lower);
  let confidence = concrete && signal ? 0.85 : concrete ? 0.7 : (signal && words >= 3 ? 0.6 : 0.35);
  if (area && String(area).trim().length >= 2) confidence = Math.min(0.95, confidence + 0.05);
  if (abuse || spam) confidence = 0;
  return { type, topic, priority, spam, abuse, confidence: jarvisRound(confidence) };
}

function jarvisFeedbackReply(record, analysis) {
  const sign = "\n\nâ€” Afterburner Jarvis (automatic reply). The developer still reads every message; reply with the form if you want to add details.";
  const areaNote = record.area ? " (" + record.area + ")" : "";
  if (record.type === "bug") {
    const level = analysis.priority === "high" ? "high priority" : (analysis.priority === "low" ? "to review" : "for review");
    return "Thanks for the bug report. Jarvis logged it under " + analysis.topic + areaNote + " and flagged it " + level + "." +
      (analysis.priority === "high" ? " Because it sounds like it blocks you from using the app, the developer should look at this soon." : "") +
      " If you can, send a follow-up with the steps that caused it, what you expected, and what happened instead." + sign;
  }
  return "Thanks for the suggestion about " + analysis.topic + areaNote + ". Jarvis logged it for the developer with your idea." +
    " If you want to add how it should work or where in the app it belongs, send a follow-up with the form." + sign;
}

// ---- Afterburner Jarvis: server-side orchestration (worker side) ----
// Reads the live switches from the Registry Durable Object, runs the
// analyzer, performs the ban or auto-reply only when the matching switch is
// on and confidence is high, hands everything else to the owner, and keeps
// an activity log the owner's control panel reads.
async function jarvisConfig(env) {
  let cfg = {};
  try {
    const r = await callRegistry(env, "jarvisConfig", {});
    if (r && r.config) cfg = r.config;
  } catch { /* registry unreachable: fall back to safe defaults */ }
  const days = Number(cfg.spamDays);
  return {
    bans: cfg.bans !== false,
    suggestions: cfg.suggestions !== false,
    bugs: cfg.bugs !== false,
    spamDays: Number.isInteger(days) && days >= 1 && days <= JARVIS_SPAM_DAYS_MAX ? days : JARVIS_DEFAULT_CONFIG.spamDays,
    updatedAt: Number(cfg.updatedAt) || 0,
  };
}

async function jarvisLogAdd(env, entry) {
  try {
    await callRegistry(env, "jarvisLogAdd", { entry });
  } catch { /* log is best effort */ }
}

async function jarvisNotify(env, payload) {
  try {
    await callRegistry(env, "notifyInbox", { code: DEV_CODE, payload: { type: "jarvis-action", at: Date.now(), ...payload } });
  } catch { /* notification is optional */ }
}

function jarvisBanReason(record, analysis, permanent, days, rule) {
  const what = analysis.evidenceSummary || (rule && rule.keyword ? "messages matched \"" + rule.keyword + "\"" : (analysis.category === "spam" ? "spam signals" : "messages violating our Terms and Conditions"));
  const label = analysis.categoryLabel || JARVIS_CATEGORIES[analysis.category].label;
  const lead = permanent ? "Permanent ban" : "Timed ban (" + days + " day" + (days === 1 ? "" : "s") + ")";
  return (lead + " â€” " + label + ": " + what + (rule ? " (owner-taught rule)" : "") + ". Reported and checked automatically by Afterburner Jarvis (report " + record.id + "). If you think this is a mistake, use the Help page to appeal.").slice(0, 200);
}

// Analyze one chat report and act when allowed. Never throws outward: a
// failed step leaves the report for the owner instead of losing it.
async function jarvisRunReport(env, record) {
  const cfg = await jarvisConfig(env);
  const analysis = analyzeJarvisReport(record);
  const now = Date.now();
  let action = "manual";
  let until = 0;
  let banKey = "";
  let status = record.status || "open";
  let targetLabel = "";
  let note = analysis.note || "";
  // Main Bot learning: a learned rule can override how Jarvis handles this
  // category (or a keyword inside it). The owner's live bans switch still
  // gates every auto-ban.
  let rule = null;
  try {
    const sample = (record.messages || []).map((m) => (m && m.text) || "").join("\n") + "\n" + (record.explanation || "");
    const rr = await callRegistry(env, "mainRuleMatch", { category: analysis.category, sample });
    rule = rr && rr.rule ? rr.rule : null;
  } catch { rule = null; }
  let ruleMode = "";
  let ruleNote = "";
  if (rule) {
    if (rule.action === "manual") {
      ruleMode = "manual";
      ruleNote = "Learned rule: hand " + analysis.categoryLabel + " reports to you.";
    } else if (rule.action === "dismiss") {
      if (analysis.verdict === "true") {
        ruleMode = "manual";
        ruleNote = "A learned rule says dismiss " + analysis.categoryLabel + ", but the messages look like a real violation - handed to you.";
      } else {
        ruleMode = "dismiss";
        ruleNote = "Closed by a learned rule (" + (rule.note || "owner feedback") + ").";
      }
    } else if (rule.action === "permanent") {
      if (analysis.verdict === "true" || (rule.keyword && analysis.verdict !== "false")) {
        ruleMode = "permanent";
        ruleNote = "Learned rule" + (rule.keyword ? " for \"" + rule.keyword + "\"" : "") + ": permanent ban.";
      } else {
        ruleMode = "manual";
        ruleNote = "A learned rule suggests a permanent ban, but the messages don't confirm it - handed to you.";
      }
    } else if (rule.action === "timed") {
      if (analysis.verdict === "true" || (rule.keyword && analysis.verdict !== "false")) {
        ruleMode = "timed";
        ruleNote = "Learned rule" + (rule.keyword ? " for \"" + rule.keyword + "\"" : "") + ": timed ban.";
      } else {
        ruleMode = "manual";
        ruleNote = "A learned rule suggests a timed ban, but the messages don't confirm it - handed to you.";
      }
    }
  }
  const wantsBan = !ruleMode && analysis.verdict === "true" &&
    (analysis.suggestedAction === "permanent" || analysis.suggestedAction === "timed") &&
    analysis.confidence >= JARVIS_AUTO_CONFIDENCE;
  const autoDismiss = !ruleMode && analysis.verdict === "false" && analysis.suggestedAction === "dismiss" &&
    analysis.confidence >= JARVIS_AUTO_CONFIDENCE;
  // An automatic ban (from Jarvis's own analysis or from a learned rule) is
  // only allowed when the report's excerpts were verified against the room
  // history. Unverified reports are handed to the owner instead.
  const wantsAutoBan = wantsBan || ruleMode === "permanent" || ruleMode === "timed";
  const unverified = record.kind === "dm" && record.verified !== true;
  const unverifiedBan = wantsAutoBan && unverified;
  if (record.kind === "dm") {
    try {
      const u = await callRegistry(env, "getUserByCode", { code: record.peer });
      if (u && u.username) targetLabel = (u.username || "user") + " (" + record.peer + ")";
    } catch { /* label is cosmetic */ }
  }
  const verifyReason = record.verifyNote || "unverified";
  if (unverifiedBan || (unverified && (autoDismiss || ruleMode === "dismiss"))) {
    action = "manual";
    note = "Jarvis couldn't verify these excerpts against the chat history (" +
      verifyReason + "), so it didn't act automatically - handed to you.";
  } else if (autoDismiss || ruleMode === "dismiss") {
    action = "dismissed";
    status = "dismissed";
    note = ruleMode === "dismiss" ? ruleNote : "No rule-breaking signals found; report closed without action.";
  } else if (ruleMode === "manual") {
    action = "manual";
    note = ruleNote;
  } else if (wantsBan || ruleMode === "permanent" || ruleMode === "timed") {
    const suggested = ruleMode || analysis.suggestedAction;
    if (record.kind !== "dm") {
      action = "manual";
      note = "Group reports can't auto-ban a single account - handed to you.";
    } else if (!cfg.bans) {
      action = "manual";
      note = "Auto-ban is switched off, so this was handed to you (" +
        (suggested === "permanent" ? "suggested: permanent ban" : "suggested: " + cfg.spamDays + "-day ban") + ").";
    } else if (!targetLabel) {
      action = "manual";
      note = "The reported account could not be found - handed to you.";
    } else {
      let existing = null;
      try {
        const pre = await callRegistry(env, "banCheck", { code: record.peer });
        if (pre && pre.banned) existing = pre.ban || {};
      } catch { existing = null; }
      const permanent = suggested === "permanent";
      const days = permanent ? 0 : (ruleMode === "timed" && Number(rule.days) > 0 ? Math.min(365, Math.max(1, Number(rule.days))) : cfg.spamDays);
      until = permanent ? 0 : now + days * 86400 * 1000;
      banKey = existing ? "" : "code:" + record.peer;
      const reason = jarvisBanReason(record, analysis, permanent, days, rule);
      let ok = false;
      if (existing) {
        action = "manual";
        until = 0;
        note = "The account already has an active ban (" + (existing.until ? "until " + new Date(existing.until).toISOString().slice(0, 10) : "permanent") + "), so Jarvis left it unchanged and handed this report to you.";
      } else try {
        const br = await callRegistry(env, "banAdd", { ban: { key: banKey, label: targetLabel, reason, at: now, until } });
        ok = !!(br && br.ok && !br.kept);
      } catch { ok = false; }
      if (ok) {
        action = permanent ? "banned_permanent" : "banned_timed";
        status = "resolved";
        note = (permanent
          ? "Jarvis banned the account permanently."
          : "Jarvis banned the account for " + days + " day" + (days === 1 ? "" : "s") + ".") +
          (rule ? " " + ruleNote : "");
        try {
          await callRegistry(env, "mainBanLogAdd", { entry: {
            at: now, reportId: record.id, banKey, banAt: now, targetLabel,
            category: analysis.category, categoryLabel: analysis.categoryLabel,
            bot: "jarvis", source: "jarvis", action, until, days: permanent ? 0 : days,
            verdict: analysis.verdict, confidence: analysis.confidence,
            reason, evidenceSummary: analysis.evidenceSummary || "",
            evidence: analysis.evidence.slice(0, 6),
            note: rule ? ruleNote : note, ruleId: rule ? rule.id : "",
            reporter: jarvisReporterName(record),
          } });
        } catch { /* the ban itself is saved; the ban list is best effort */ }
        if (rule) {
          try { await callRegistry(env, "mainRuleHit", { id: rule.id }); } catch { /* hit count is cosmetic */ }
        }
      } else if (!existing) {
        action = "manual";
        note = "Jarvis tried to ban the account but the ban could not be saved - handed to you.";
      }
    }
  }
  const label = jarvisReporterName(record);
  const jarvis = {
    at: now,
    verdict: analysis.verdict,
    confidence: analysis.confidence,
    category: analysis.category,
    categoryLabel: analysis.categoryLabel,
    severity: analysis.severity,
    action,
    reason: analysis.reason,
    evidence: analysis.evidence.slice(0, 6),
    evidenceSummary: analysis.evidenceSummary,
    note,
    banKey,
    until,
    needsReview: action === "manual",
    targetLabel,
    ruleId: rule ? rule.id : "",
  };
  try {
    await callRegistry(env, "reportJarvisSet", { id: record.id, jarvis, status, category: analysis.category });
  } catch { /* the report itself is already saved */ }
  const summary = action === "banned_permanent" || action === "banned_timed"
    ? note + " " + analysis.reason
    : (note || analysis.reason);
  await jarvisLogAdd(env, {
    at: now, area: "bans", action, reportId: record.id,
    target: targetLabel || (record.kind === "group" ? "Group " + record.group : record.peer || label),
    verdict: analysis.verdict, category: analysis.category, categoryLabel: analysis.categoryLabel,
    confidence: analysis.confidence, until, summary: summary.slice(0, 240),
    ruleId: rule ? rule.id : "",
  });
  if (action !== "dismissed") {
    await jarvisNotify(env, {
      area: "bans", id: record.id, action, target: targetLabel || (record.kind === "group" ? "Group " + record.group : record.peer || label),
      verdict: analysis.verdict, confidence: analysis.confidence, categoryLabel: analysis.categoryLabel,
      summary: summary.slice(0, 200), until,
    });
  }
  return jarvis;
}

function jarvisReporterName(record) {
  return record && record.reporter && record.reporter.username ? record.reporter.username : "A user";
}

// Analyze a bug or suggestion message and post an automatic reply when the
// matching switch is on and the analyzer is confident. Abuse or spam in the
// form is never auto-replied to: it is held for the owner.
async function jarvisRunFeedback(env, record) {
  if (!record || (record.type !== "bug" && record.type !== "suggestion")) return null;
  const area = record.type === "bug" ? "bugs" : "suggestions";
  const cfg = await jarvisConfig(env);
  if (!cfg[area]) return { action: "off" };
  const analysis = analyzeJarvisFeedback(record);
  const now = Date.now();
  const label = record.sender && record.sender.username ? record.sender.username : "Anonymous visitor";
  let action = "manual";
  let summary = "";
  if (analysis.spam || analysis.abuse) {
    action = "held";
    summary = "Held for you: looks like " + (analysis.spam ? "spam" : "abuse") + ", so Jarvis did not reply.";
  } else if (analysis.confidence >= JARVIS_AUTO_CONFIDENCE) {
    const text = jarvisFeedbackReply(record, analysis).slice(0, 2000);
    const reply = { text, at: now, by: "jarvis", auto: true, topic: analysis.topic, priority: analysis.priority };
    let saved = false;
    try {
      const r = await callRegistry(env, "feedbackReply", { id: record.id, reply, status: "answered" });
      saved = !!(r && !r.error);
    } catch { saved = false; }
    if (saved) {
      action = "replied";
      summary = "Auto-replied (" + analysis.topic + (analysis.type === "bug" ? " Â· priority " + analysis.priority : "") + ").";
      const to = record.sender && record.sender.code;
      if (to && /^[A-Z0-9]{6}$/.test(to) && to !== DEV_CODE) {
        try {
          await callRegistry(env, "notifyInbox", {
            code: to,
            payload: { type: "feedback-reply", id: record.id, kind: record.type, preview: text.slice(0, 120), at: now, by: "jarvis" },
          });
        } catch { /* saved even if live ping fails */ }
      }
    } else {
      action = "manual";
      summary = "Jarvis wrote a reply but it could not be saved â€” handed to you.";
    }
  } else {
    action = "manual";
    summary = "Not confident enough to answer â€” handed to you.";
  }
  if (action !== "replied") {
    try {
      await callRegistry(env, "feedbackJarvisSet", {
        id: record.id,
        jarvis: {
          at: now, action, auto: false, confidence: analysis.confidence,
          topic: analysis.topic, priority: analysis.priority,
          spam: analysis.spam, abuse: analysis.abuse, note: summary.slice(0, 240),
        },
      });
    } catch { /* the message itself is already saved for the owner */ }
  }
  await jarvisLogAdd(env, {
    at: now, area, action, feedbackId: record.id, target: label, topic: analysis.topic,
    priority: analysis.priority, confidence: analysis.confidence, summary: summary.slice(0, 240),
  });
  await jarvisNotify(env, {
    area, id: record.id, action, target: label, summary: summary.slice(0, 200),
    topic: analysis.topic, priority: analysis.priority,
  });
  return { action, topic: analysis.topic, priority: analysis.priority, confidence: analysis.confidence };
}

// ---- developer (admin) login log ----
// Records who tried to sign in to the owner account, with the IP address and
// coarse Cloudflare location of the request. Only the owner can read it.
const DEV_LOG_MAX = 200;
const DEV_LOG_KEEP_MS = 180 * 24 * 3600 * 1000;
const DEV_LOG_FIELDS = ["kind", "reason", "ip", "country", "region", "city", "colo", "timezone", "device", "session"];

// ---- developer file storage (temporary storage on the dev account) ----
// 1 MB chunks: the Registry Durable Object is SQLite-backed, so a base64 value
// of ~1.4 MB fits under the 2 MB value limit, which halves the request count.
const DEV_FILE_CHUNK = 1024 * 1024;
const DEV_FILE_CHUNK_B64_MAX = 1500000;
const DEV_FILE_MAX = 4 * 1024 * 1024 * 1024;
const DEV_STORE_MAX = 4 * 1024 * 1024 * 1024;
const DEV_FILE_TTL_MS = 30 * 24 * 3600 * 1000;
const FILE_ID_RE = /^f[0-9a-f]{16}$/;
const FEEDBACK_ID_RE = /^fb[0-9a-f]{16}$/;

function defaultSettings() {
  return {
    privacy: { lastSeen: "everyone", online: "everyone", profilePhoto: "everyone", about: "everyone" },
    readReceipts: true,
  };
}

function normalizeSettings(raw) {
  const out = defaultSettings();
  if (!raw || typeof raw !== "object") return out;
  if (raw.privacy && typeof raw.privacy === "object") {
    for (const f of PRIVACY_FIELDS) if (VISIBILITY.includes(raw.privacy[f])) out.privacy[f] = raw.privacy[f];
  }
  if (typeof raw.readReceipts === "boolean") out.readReceipts = raw.readReceipts;
  return out;
}

// Strict allowlist: unknown keys or bad values reject the whole patch.
function sanitizeSettingsPatch(patch) {
  if (!patch || typeof patch !== "object" || Array.isArray(patch)) return { error: "Invalid settings." };
  const keys = Object.keys(patch);
  if (keys.some((k) => k !== "privacy" && k !== "readReceipts")) return { error: "Unknown setting." };
  const out = {};
  if (patch.readReceipts !== undefined) {
    if (typeof patch.readReceipts !== "boolean") return { error: "Invalid setting value." };
    out.readReceipts = patch.readReceipts;
  }
  if (patch.privacy !== undefined) {
    if (!patch.privacy || typeof patch.privacy !== "object" || Array.isArray(patch.privacy)) return { error: "Invalid privacy settings." };
    const pk = Object.keys(patch.privacy);
    if (pk.some((k) => !PRIVACY_FIELDS.includes(k))) return { error: "Unknown privacy setting." };
    out.privacy = {};
    for (const k of pk) {
      if (!VISIBILITY.includes(patch.privacy[k])) return { error: "Invalid visibility value." };
      out.privacy[k] = patch.privacy[k];
    }
  }
  return { value: out };
}

// Coarse device label only - the raw User-Agent header is never stored.
function deviceLabel(ua) {
  ua = String(ua || "");
  if (!ua) return "Unknown device";
  const browser = /Edg\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad|iPod/.test(ua) ? "iOS" : /Mac OS X|Macintosh/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "Unknown OS";
  return browser + " on " + os;
}

const enc = new TextEncoder();

// unbiased random code (rejection sampling - 256 is not a multiple of the alphabet size)
function randomCode(len) {
  const max = 256 - (256 % CODE_ALPHABET.length);
  let code = "";
  while (code.length < len) {
    const bytes = crypto.getRandomValues(new Uint8Array(len));
    for (const b of bytes) {
      if (b < max && code.length < len) code += CODE_ALPHABET[b % CODE_ALPHABET.length];
    }
  }
  return code;
}

function json(obj, status = 200, cors = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...cors,
    },
  });
}

function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256(text) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

async function pbkdf2(password, saltHex, iterations) {
  const salt = Uint8Array.from(saltHex.match(/../g).map((h) => parseInt(h, 16)));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, key, 256);
  return hex(bits);
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function randomHex(bytes) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function formatCode(code) {
  return code.slice(0, 3) + "-" + code.slice(3);
}

function normalizeCode(s) {
  return String(s || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
}

// Returns the age in years, or null if the date is invalid or in the future.
function ageFromDob(dob) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dob || ""));
  if (!m) return null;
  const y = Number(m[1]), mo = Number(m[2]), d = Number(m[3]);
  const date = new Date(Date.UTC(y, mo - 1, d));
  if (date.getUTCFullYear() !== y || date.getUTCMonth() !== mo - 1 || date.getUTCDate() !== d) return null;
  if (date.getTime() > Date.now()) return null;
  const now = new Date();
  let age = now.getUTCFullYear() - y;
  if (now.getUTCMonth() + 1 < mo || (now.getUTCMonth() + 1 === mo && now.getUTCDate() < d)) age--;
  return age;
}

function publicUser(u) {
  const out = { code: u.code, username: u.username };
  if (u.role === "dev") {
    out.developer = true;
    out.displayName = ownerDisplayName(u);
  } else if (u.displayName) {
    out.displayName = u.displayName;
  }
  return out;
}

function isDevUser(u) {
  return !!(u && (u.code === DEV_CODE || u.role === "dev"));
}

function allowedOrigin(request, env) {
  const origin = request.headers.get("Origin") || "";
  const list = (env.ALLOWED_ORIGINS ||
    "https://afterburnerz.github.io,https://afterburner.eu.org,https://afterburnerz.pages.dev")
    .split(",")
    .map((s) => s.trim());
  return list.includes(origin) ? origin : "";
}

function corsHeaders(request, env) {
  const origin = allowedOrigin(request, env);
  if (!origin) return {};
  return {
    "access-control-allow-origin": origin,
    "access-control-allow-headers": "authorization, content-type, x-file-name",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    vary: "Origin",
  };
}

// Stable, non-reversible handle for a visitor's connection so feedback bans
// can apply to anonymous senders without keeping the IP address itself.
async function feedbackIpHash(request) {
  const ip = request.headers.get("CF-Connecting-IP") || "local";
  return (await sha256("afterburner-fb-ip:" + ip)).slice(0, 32);
}

// Coarse device signature for ban evasion: hashes only the browser headers
// the request already sends (User-Agent, first Accept-Language, Client Hints).
// No cookie, canvas, storage probe or other invasive fingerprinting is used.
async function deviceHashFor(request) {
  const h = request.headers;
  const parts = [
    String(h.get("User-Agent") || ""),
    String(h.get("Accept-Language") || "").split(",")[0].trim().toLowerCase(),
    String(h.get("Sec-CH-UA") || ""),
    String(h.get("Sec-CH-UA-Platform") || ""),
    String(h.get("Sec-CH-UA-Mobile") || ""),
  ];
  return (await sha256("afterburner-fb-dev:" + parts.join("|"))).slice(0, 32);
}

async function connHashes(request) {
  return { ipHash: await feedbackIpHash(request), deviceHash: await deviceHashFor(request) };
}

// Links the current request's hashed connection/device to an account. The
// Registry Durable Object throttles writes (only new hashes or every 12 h).
async function linkConnection(env, request, code) {
  if (!code || !/^[A-Z0-9]{6}$/.test(code) || code === DEV_CODE) return;
  try {
    const c = await connHashes(request);
    await callRegistry(env, "connRecord", { code, ipHash: c.ipHash, deviceHash: c.deviceHash });
  } catch {
    // Bookkeeping must never break sign-in, signup or chat.
  }
}
function banMessage(ban) {
  const until = ban && ban.until ? new Date(ban.until).toISOString().slice(0, 16).replace("T", " ") + " UTC" : "";
  const reason = ban && ban.reason ? String(ban.reason) : "";
  return "Your account is banned " + (until ? "until " + until : "permanently") +
    (reason ? " for violating our Terms and Conditions (" + reason + ")" : " for violating our Terms and Conditions") + ".";
}
// Ban details that are safe to show to other users: whether the account is
// banned, until when (0 = permanently) and the owner's reason.
function publicBan(ban) {
  if (!ban) return null;
  return { until: ban.until || 0, permanent: !ban.until, reason: ban.reason || "", at: ban.at || 0 };
}
async function verifyCaptcha(request, env, token) {
  if (env.RECAPTCHA_SECRET) {
    const body = new FormData();
    body.append("secret", env.RECAPTCHA_SECRET);
    body.append("response", token || "");
    const r = await fetch("https://www.google.com/recaptcha/api/siteverify", { method: "POST", body });
    const data = await r.json().catch(() => ({}));
    return data.success ? { ok: true } : { ok: false, error: "Captcha check failed, please try again." };
  }
  if (env.TURNSTILE_SECRET) {
    const body = new FormData();
    body.append("secret", env.TURNSTILE_SECRET);
    body.append("response", token || "");
    const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body });
    const data = await r.json().catch(() => ({}));
    return data.success ? { ok: true } : { ok: false, error: "Bot check failed, please try again." };
  }
  return env.ALLOW_INSECURE_DEV === "1"
    ? { ok: true }
    : { ok: false, error: "Bot protection is not configured on the server." };
}

async function readJson(request) {
  const len = Number(request.headers.get("content-length") || 0);
  if (len > 65536) return null;
  try {
    const text = await request.text();
    if (text.length > 65536) return null;
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function registry(env) {
  return env.REGISTRY.get(env.REGISTRY.idFromName("registry"));
}

async function callRegistry(env, op, data = {}) {
  const res = await registry(env).fetch("https://registry/op", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ op, ...data }),
  });
  return res.json();
}

function bearerToken(request) {
  const auth = request.headers.get("Authorization") || "";
  return auth.startsWith("Bearer ") ? auth.slice(7) : "";
}

async function userFromRequest(request, env) {
  const token = bearerToken(request);
  if (!token) return null;
  const session = await callRegistry(env, "getSession", { tokenHash: await sha256(token) });
  return session && session.user ? session.user : null;
}

async function handleRegister(request, env) {
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const username = String(body.username || "").trim();
  const password = String(body.password || "");
  if (!/^[A-Za-z0-9_-]{3,20}$/.test(username)) {
    return json({ error: "Username: 3-20 letters, numbers, - or _." }, 400);
  }
  if (isReservedUsername(username)) {
    return json({ error: "That username is reserved." }, 403);
  }
  if (password.length < 8 || password.length > 200) {
    return json({ error: "Password must be 8-200 characters." }, 400);
  }
  const age = ageFromDob(body.dob);
  if (age === null) return json({ error: "Please enter a valid date of birth." }, 400);
  if (age < 18) return json({ error: "You must be 18 or older to create an account." }, 403);
  const ts = await verifyCaptcha(request, env, body.captchaToken);
  if (!ts.ok) return json({ error: ts.error }, 403);

  // Ban evasion: refuse signup when this connection or device matches an
  // active ban (checked before the password hash is computed).
  const conn = await connHashes(request);
  const blocked = await callRegistry(env, "signupBlocked", { ipHash: conn.ipHash, deviceHash: conn.deviceHash });
  if (blocked && blocked.blocked) return json({ error: SIGNUP_BLOCKED_MSG, blocked: true }, 403);

  const salt = randomHex(16);
  const hash = await pbkdf2(password, salt, PBKDF2_ITERATIONS);
  const created = await callRegistry(env, "createUser", {
    username,
    usernameLower: username.toLowerCase(),
    salt,
    hash,
    iterations: PBKDF2_ITERATIONS,
  });
  if (created.error) return json({ error: created.error }, 409);

  try {
    await callRegistry(env, "connRecord", { code: created.user.code, ipHash: conn.ipHash, deviceHash: conn.deviceHash });
  } catch { /* bookkeeping is optional */ }

  const token = randomHex(32);
  await callRegistry(env, "createSession", {
    tokenHash: await sha256(token),
    user: created.user,
    expiresAt: Date.now() + SESSION_TTL_MS,
    ua: request.headers.get("User-Agent") || "",
  });
  return json({ user: created.user, token });
}

// Coarse request info for the owner's private login log. IP comes from
// Cloudflare's CF-Connecting-IP header; country/city/region come from the
// Cloudflare edge (request.cf) and are empty when unavailable (local dev).
function requestMeta(request) {
  const cf = (request && request.cf) || {};
  const h = request.headers;
  const rawIp = String(h.get("CF-Connecting-IP") || (h.get("X-Forwarded-For") || "").split(",")[0] || "").trim();
  const s = (v, n) => cleanText(v == null ? "" : String(v), n);
  return {
    ip: s(rawIp, 64),
    country: s(cf.country, 4),
    region: s(cf.region, 60),
    city: s(cf.city, 60),
    colo: s(cf.colo, 8),
    timezone: s(cf.timezone, 60),
    device: s(deviceLabel(h.get("User-Agent") || ""), 80),
  };
}

// Appends one entry to the owner-only login log (Registry DO) and never lets
// a logging problem break sign-in.
async function recordDevEvent(env, request, entry) {
  try {
    const meta = requestMeta(request);
    await callRegistry(env, "devLogAdd", { entry: Object.assign({ at: Date.now() }, meta, entry) });
  } catch { /* logging must never block login */ }
}

async function handleLogin(request, env) {
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const username = String(body.username || "").trim();
  const password = String(body.password || "");
  const generic = json({ error: "Wrong username or password." }, 401);
  if (!username || !password || username.length > 20 || password.length > 200) return generic;
  const adminAttempt = username.toLowerCase() === DEV_USERNAME;

  const guard = await callRegistry(env, "getAttempts", { usernameLower: username.toLowerCase() });
  if (guard.blocked) {
    if (adminAttempt) await recordDevEvent(env, request, { ok: false, kind: "login", reason: "Blocked - too many attempts" });
    return json({ error: "Too many attempts. Try again later." }, 429);
  }

  const ts = await verifyCaptcha(request, env, body.captchaToken);
  if (!ts.ok) {
    if (adminAttempt) await recordDevEvent(env, request, { ok: false, kind: "login", reason: "Captcha failed" });
    return json({ error: ts.error }, 403);
  }

  const found = await callRegistry(env, "getUser", { usernameLower: username.toLowerCase() });
  const user = found.user;
  if (!user) {
    // equalize timing so unknown usernames take as long as wrong passwords
    await pbkdf2(password, "00".repeat(16), PBKDF2_ITERATIONS);
    await callRegistry(env, "bumpAttempts", { usernameLower: username.toLowerCase() });
    if (adminAttempt) await recordDevEvent(env, request, { ok: false, kind: "login", reason: "Account not found" });
    return generic;
  }
  const hash = await pbkdf2(password, user.salt, user.iterations || PBKDF2_ITERATIONS);
  if (!safeEqual(hash, user.hash)) {
    await callRegistry(env, "bumpAttempts", { usernameLower: username.toLowerCase() });
    if (isDevUser(user)) await recordDevEvent(env, request, { ok: false, kind: "login", reason: "Wrong password" });
    return generic;
  }

  await callRegistry(env, "clearAttempts", { usernameLower: username.toLowerCase() });
  const token = randomHex(32);
  const tokenHash = await sha256(token);
  const dev = isDevUser(user);
  const meta = dev ? requestMeta(request) : null;
  await callRegistry(env, "createSession", {
    tokenHash,
    user: publicUser(user),
    expiresAt: Date.now() + (dev ? SESSION_TTL_DEV_MS : SESSION_TTL_MS),
    ua: request.headers.get("User-Agent") || "",
    ip: meta ? meta.ip : "",
    country: meta ? meta.country : "",
    region: meta ? meta.region : "",
    city: meta ? meta.city : "",
  });
  if (dev) {
    const session = (await sha256("sid:" + tokenHash)).slice(0, 16);
    await recordDevEvent(env, request, { ok: true, kind: "login", reason: "", session });
  } else {
    await linkConnection(env, request, user.code);
  }
  return json({ user: publicUser(user), token });
}

async function handleMe(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const p = await callRegistry(env, "getMe", { code: me.code });
  if (!p.user) return json({ error: "Not logged in." }, 401);
  return json({ user: p.user });
}

async function handleGetSettings(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const r = await callRegistry(env, "getSettings", { code: me.code });
  return json({ settings: r.settings });
}

async function handleUpdateSettings(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const r = await callRegistry(env, "updateSettings", { code: me.code, patch: body });
  if (r.error) return json({ error: r.error }, 400);
  return json({ ok: true, settings: r.settings });
}

async function handleSessions(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const token = bearerToken(request);
  const r = await callRegistry(env, "listSessions", { tokenHash: await sha256(token) });
  return json({ sessions: r.sessions || [] });
}

async function handleSessionRevoke(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const token = bearerToken(request);
  const r = await callRegistry(env, "revokeSession", {
    tokenHash: await sha256(token),
    id: body.id,
    others: body.others === true,
  });
  if (r.error) return json({ error: r.error }, 400);
  return json({ ok: true, revoked: r.revoked || 0 });
}

async function handleHeartbeat(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  await linkConnection(env, request, me.code);
  await callRegistry(env, "setPresence", { code: me.code });
  return json({ ok: true, at: Date.now() });
}

async function handleCreateGroup(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  if (isDevUser(me)) return json({ error: "The developer account is not part of groups." }, 403);
  const g = await callRegistry(env, "createGroup", { owner: me.code });
  if (g.error) return json({ error: g.error }, 500);
  return json({ group: g.group });
}

async function handleGroupInfo(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const url = new URL(request.url);
  const code = normalizeCode(url.searchParams.get("code"));
  if (code.length !== 6) return json({ error: "Invalid code." }, 400);
  const g = await callRegistry(env, "getGroup", { code });
  if (!g.group) return json({ error: "No such group." }, 404);
  const isOwner = g.group.owner === me.code;
  const member = isOwner ? { member: true } : await callRegistry(env, "isMember", { group: code, code: me.code });
  if (!member.member) return json({ error: "Not a member of this group." }, 403);
  const members = await callRegistry(env, "listMembers", { group: code });
  return json({
    group: { code, owner: g.group.owner || null },
    isOwner,
    members: members.members,
  });
}

async function handleKick(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const body = await readJson(request);
  const group = normalizeCode(body && body.group);
  const member = normalizeCode(body && body.member);
  if (group.length !== 6 || member.length !== 6 || member === DEV_CODE) return json({ error: "Invalid code." }, 400);
  const g = await callRegistry(env, "getGroup", { code: group });
  if (!g.group) return json({ error: "No such group." }, 404);
  if (g.group.owner !== me.code) return json({ error: "Only the group admin can do that." }, 403);
  if (member === me.code) return json({ error: "You can't remove yourself." }, 400);
  await callRegistry(env, "removeMember", { group, code: member });
  // close that member's live sockets too
  const room = env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName("group:" + group));
  await room.fetch("https://room/kick", { method: "POST", headers: { "X-Kick-Code": member } });
  return json({ ok: true });
}

async function handleAddMember(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const body = await readJson(request);
  const group = normalizeCode(body && body.group);
  const member = normalizeCode(body && body.member);
  if (group.length !== 6 || member.length !== 6 || member === DEV_CODE) return json({ error: "Invalid code." }, 400);
  if (member === me.code) return json({ error: "You're already in this group." }, 400);
  const g = await callRegistry(env, "getGroup", { code: group });
  if (!g.group) return json({ error: "No such group." }, 404);
  if (g.group.owner !== me.code) return json({ error: "Only the group admin can add members." }, 403);
  const found = await callRegistry(env, "getUserByCode", { code: member });
  if (!found || !found.code) return json({ error: "No user with that code." }, 404);
  await callRegistry(env, "addMember", { group, code: member });
  try {
    await registry(env).fetch("https://registry/op", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ op: "notifyInbox", code: member, payload: { type: "group-added", group, by: me.username || "Someone" } }),
    });
  } catch {
    // the add already succeeded; the notification is best-effort
  }
  return json({ ok: true, member: { code: found.code, username: found.username, avatar: found.avatar || "" } });
}

async function handleUserLookup(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const url = new URL(request.url);
  const code = normalizeCode(url.searchParams.get("code"));
  if (code.length !== 6) return json({ error: "Invalid code." }, 400);
  const prof = await callRegistry(env, "getPublicProfile", { viewer: me.code, code });
  if (!prof.user) return json({ error: "No user with that code." }, 404);
  return json({ user: prof.user });
}

async function handleSetKey(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const body = await readJson(request);
  const k = body && body.publicKey;
  if (
    !k || k.kty !== "EC" || k.crv !== "P-256" ||
    typeof k.x !== "string" || typeof k.y !== "string" ||
    k.x.length > 100 || k.y.length > 100 ||
    !/^[A-Za-z0-9_-]+$/.test(k.x) || !/^[A-Za-z0-9_-]+$/.test(k.y)
  ) {
    return json({ error: "Invalid key." }, 400);
  }
  await callRegistry(env, "setKey", { code: me.code, publicKey: { kty: "EC", crv: "P-256", x: k.x, y: k.y } });
  return json({ ok: true });
}

async function handleContactStatus(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const url = new URL(request.url);
  const code = normalizeCode(url.searchParams.get("code"));
  if (code.length !== 6) return json({ error: "Invalid code." }, 400);
  const c = await callRegistry(env, "getContact", { a: me.code, b: code });
  return json({ status: c.contact ? c.contact.status : "none", requestedBy: c.contact ? c.contact.requestedBy : null });
}

async function handleRequests(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  if (request.method === "GET") {
    const r = await callRegistry(env, "listRequests", { code: me.code });
    return json({ requests: r.requests });
  }
  const body = await readJson(request);
  const code = normalizeCode(body && body.code);
  const action = String((body && body.action) || "");
  if (code.length !== 6) return json({ error: "Invalid code." }, 400);
  if (action !== "approve" && action !== "deny") return json({ error: "Invalid action." }, 400);
  const r = await callRegistry(env, action === "approve" ? "approveContact" : "denyContact", { me: me.code, code: code });
  if (r.error) return json({ error: r.error }, 400);
  return json({ ok: true, status: r.status });
}

async function handleBlock(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const body = await readJson(request);
  const code = normalizeCode(body && body.code);
  const action = String((body && body.action) || "block");
  if (code.length !== 6 || code === me.code) return json({ error: "Invalid code." }, 400);
  const r = await callRegistry(env, action === "unblock" ? "unblockUser" : "blockUser", { me: me.code, code: code });
  if (r.error) return json({ error: r.error }, 400);
  return json({ ok: true });
}

const AVATAR_PHOTO_RE = /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/;
const AVATAR_PHOTO_MAX = 12000;

async function handleProfile(request, env) {
  // (AVATAR_PHOTO_RE is checked below; keep the data URL short.)
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const body = await readJson(request);
  if (!body || typeof body !== "object" || Array.isArray(body)) return json({ error: "Invalid request." }, 400);
  // Only fields present in the body are changed, so a partial save never wipes
  // the bio or avatar. Username is never editable.
  const bio = body.bio !== undefined
    ? String(body.bio || "").replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/[<>]/g, "").trim().slice(0, 160)
    : undefined;
  let avatar;
  if (body.avatar !== undefined) {
    const raw = String(body.avatar || "");
    if (raw.length > AVATAR_PHOTO_MAX) return json({ error: "That photo is too large - use one under about 8 KB." }, 400);
    if (AVATAR_PHOTO_RE.test(raw)) {
      if (!isDevUser(me)) return json({ error: "Profile photos are only available to the developer account for now." }, 403);
      avatar = raw;
    } else {
      avatar = raw.replace(/[^a-z0-9_-]/gi, "").slice(0, 20);
    }
  }
  // Display name is opt-in: only the dev account sees/edits it for now, and a
  // missing field leaves the stored name untouched.
  const displayName = body.displayName !== undefined ? cleanDisplayName(body.displayName) : undefined;
  const r = await callRegistry(env, "setProfile", { code: me.code, bio: bio, avatar: avatar, displayName: displayName });
  if (r.error) return json({ error: r.error }, 400);
  return json({ ok: true, profile: r.profile });
}

async function handleUsernameCheck(request, env) {
  const url = new URL(request.url);
  const name = String(url.searchParams.get("name") || "").trim();
  if (!/^[A-Za-z0-9_-]{3,20}$/.test(name)) {
    return json({ available: false, reason: "format" });
  }
  if (isReservedUsername(name)) {
    return json({ available: false, reason: "reserved" });
  }
  const found = await callRegistry(env, "getUser", { usernameLower: name.toLowerCase() });
  return json({ available: !found.user });
}

async function handleChangePassword(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const body = await readJson(request);
  const current = String((body && body.current) || "");
  const next = String((body && body.next) || "");
  if (isDevUser(me)) {
    const pwProblem = devPasswordProblem(next);
    if (pwProblem) return json({ error: pwProblem }, 400);
  } else if (next.length < 8 || next.length > 200) {
    return json({ error: "New password must be 8-200 characters." }, 400);
  }
  const found = await callRegistry(env, "getUser", { usernameLower: me.username.toLowerCase() });
  const user = found.user;
  if (!user) return json({ error: "Not logged in." }, 401);
  const guard = await callRegistry(env, "getAttempts", { usernameLower: me.username.toLowerCase() });
  if (guard.blocked) {
    if (isDevUser(me)) await recordDevEvent(env, request, { ok: false, kind: "password", reason: "Blocked - too many attempts" });
    return json({ error: "Too many attempts. Try again later." }, 429);
  }
  const check = await pbkdf2(current, user.salt, user.iterations || PBKDF2_ITERATIONS);
  if (!safeEqual(check, user.hash)) {
    await callRegistry(env, "bumpAttempts", { usernameLower: me.username.toLowerCase() });
    if (isDevUser(me)) await recordDevEvent(env, request, { ok: false, kind: "password", reason: "Wrong current password" });
    return json({ error: "Current password is wrong." }, 401);
  }
  await callRegistry(env, "clearAttempts", { usernameLower: me.username.toLowerCase() });
  const salt = randomHex(16);
  const hash = await pbkdf2(next, salt, PBKDF2_ITERATIONS);
  await callRegistry(env, "changePassword", {
    code: me.code,
    salt,
    hash,
    iterations: PBKDF2_ITERATIONS,
    keepTokenHash: await sha256(bearerToken(request)),
  });
  if (isDevUser(me)) await recordDevEvent(env, request, { ok: true, kind: "password", reason: "Password changed" });
  return json({ ok: true });
}

// Re-checks the signed-in account's password for the in-app lock screen.
// Wrong guesses share the same per-username attempt budget as sign-in and
// never end the session: a wrong password is a 403, not a 401.
async function handleVerifyPassword(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const body = await readJson(request);
  const password = String((body && body.password) || "");
  if (!password || password.length > 200) return json({ error: "Enter your account password." }, 400);
  const found = await callRegistry(env, "getUser", { usernameLower: me.username.toLowerCase() });
  const user = found.user;
  if (!user) return json({ error: "Not logged in." }, 401);
  const guard = await callRegistry(env, "getAttempts", { usernameLower: me.username.toLowerCase() });
  if (guard.blocked) return json({ error: "Too many attempts. Try again later." }, 429);
  const check = await pbkdf2(password, user.salt, user.iterations || PBKDF2_ITERATIONS);
  if (!safeEqual(check, user.hash)) {
    await callRegistry(env, "bumpAttempts", { usernameLower: me.username.toLowerCase() });
    if (isDevUser(me)) await recordDevEvent(env, request, { ok: false, kind: "password", reason: "Wrong app lock password" });
    return json({ error: "Wrong password." }, 403);
  }
  await callRegistry(env, "clearAttempts", { usernameLower: me.username.toLowerCase() });
  return json({ ok: true });
}

async function handleLogout(request, env) {
  const token = bearerToken(request);
  if (token) await callRegistry(env, "deleteSession", { tokenHash: await sha256(token) });
  return json({ ok: true });
}

async function handleWsTicket(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  await linkConnection(env, request, me.code);
  // Banned accounts can sign in and read their ban notice, but cannot open
  // chat or notification connections until the ban ends or the owner unbans them.
  const ban = await callRegistry(env, "banCheck", { code: me.code });
  if (ban && ban.banned) {
    const b = ban.ban || {};
    return json({ error: banMessage(b), banned: true, until: b.until || 0, reason: b.reason || "" }, 403);
  }
  const ticket = randomHex(24);
  await callRegistry(env, "createTicket", {
    ticketHash: await sha256(ticket),
    user: me,
    expiresAt: Date.now() + 60000,
  });
  return json({ ticket });
}

// Live "inbox" channel: friend requests and their answers are pushed here in
// real time (the Registry Durable Object holds the sockets; nothing is stored).
async function handleInbox(request, env) {
  if (request.headers.get("Upgrade") !== "websocket") {
    return new Response("Expected a WebSocket upgrade", { status: 426 });
  }
  const origin = request.headers.get("Origin");
  if (origin && !allowedOrigin(request, env)) return new Response("Bad origin", { status: 403 });
  const url = new URL(request.url);
  const ticket = url.searchParams.get("ticket") || "";
  const session = ticket ? await callRegistry(env, "consumeTicket", { ticketHash: await sha256(ticket) }) : null;
  const me = session && session.user;
  if (!me) return new Response("Unauthorized", { status: 401 });
  const headers = new Headers(request.headers);
  for (const key of [...headers.keys()]) {
    if (key.toLowerCase().startsWith("x-")) headers.delete(key);
  }
  headers.set("X-User-Code", me.code);
  return registry(env).fetch(new Request("https://registry/inbox", { headers, method: "GET" }));
}

function safeEqualText(a, b) {
  const ea = new TextEncoder().encode(String(a || ""));
  const eb = new TextEncoder().encode(String(b || ""));
  if (ea.length !== eb.length) return false;
  let diff = 0;
  for (let i = 0; i < ea.length; i++) diff |= ea[i] ^ eb[i];
  return diff === 0;
}

// One-shot owner-only wipe: clears every account, session, contact, group and
// tracked chat room. Requires a long random ADMIN_TOKEN secret.
async function handleAdminReset(request, env) {
  const expected = env.ADMIN_TOKEN || "";
  if (expected.length < 24) return json({ error: "Not found." }, 404);
  if (!safeEqualText(request.headers.get("X-Admin-Token") || "", expected)) {
    return json({ error: "Forbidden." }, 403);
  }
  const listed = await callRegistry(env, "listRooms");
  let rooms = 0;
  for (const roomId of listed.rooms || []) {
    try {
      const stub = env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName(roomId));
      const r = await stub.fetch("https://room/wipe", { method: "POST", headers: { "X-Wipe": "1" } });
      if (r.ok) rooms++;
    } catch {
      // keep wiping the rest
    }
  }
  const done = await callRegistry(env, "wipeAll");
  return json({ ok: !!done.ok, rooms: rooms });
}

function cleanText(value, max) {
  return String(value == null ? "" : value)
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]+/g, " ")
    .trim()
    .slice(0, max);
}

function b64FromBytes(u8) {
  let s = "";
  const step = 0x8000;
  for (let i = 0; i < u8.length; i += step) s += String.fromCharCode.apply(null, u8.subarray(i, i + step));
  return btoa(s);
}

function bytesFromB64(b64) {
  const s = atob(String(b64 || ""));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

function rateOk(store, key, limit, windowMs) {
  const now = Date.now();
  const hits = (store.get(key) || []).filter((t) => now - t < windowMs);
  if (hits.length >= limit) {
    store.set(key, hits);
    return false;
  }
  hits.push(now);
  store.set(key, hits);
  if (store.size > 5000) store.clear();
  return true;
}

function safeFileName(name) {
  const n = String(name || "").replace(/[\\/:*?"<>|\u0000-\u001f]/g, "_").replace(/\s+/g, " ").trim().slice(0, 120);
  return n || "file";
}

// ---- developer account: status + one-time setup ----
async function handleDevStatus(request, env) {
  const existing = await callRegistry(env, "getUser", { usernameLower: DEV_USERNAME });
  const keyReady = typeof env.DEV_SETUP_KEY === "string" && env.DEV_SETUP_KEY.length >= DEV_SETUP_KEY_MIN;
  return json({ exists: !!existing.user, setupAvailable: !existing.user && keyReady });
}

// First-run only. The owner types the setup key (a Worker secret nobody else
// knows) and picks a password in the browser. Only PBKDF2 salt + hash are
// stored; the password is never logged, echoed or saved anywhere else.
async function handleDevSetup(request, env) {
  const expected = typeof env.DEV_SETUP_KEY === "string" ? env.DEV_SETUP_KEY : "";
  if (expected.length < DEV_SETUP_KEY_MIN) {
    return json({ error: "Developer setup is not configured on the server yet." }, 503);
  }
  if (!rateOk(feedbackHits, "setup:" + (request.headers.get("CF-Connecting-IP") || "local"), 5, 15 * 60 * 1000)) {
    return json({ error: "Too many attempts. Try again later." }, 429);
  }
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const setupKey = String(body.setupKey || "");
  const password = String(body.password || "");
  if (!safeEqualText(setupKey, expected)) return json({ error: "Wrong setup key." }, 403);
  const pwProblem = devPasswordProblem(password);
  if (pwProblem) return json({ error: pwProblem }, 400);
  const existing = await callRegistry(env, "getUser", { usernameLower: DEV_USERNAME });
  if (existing.user) return json({ error: "Developer account already exists." }, 409);
  const salt = randomHex(16);
  const hash = await pbkdf2(password, salt, PBKDF2_ITERATIONS);
  const created = await callRegistry(env, "createDev", {
    username: DEV_USERNAME,
    usernameLower: DEV_USERNAME,
    code: DEV_CODE,
    salt,
    hash,
    iterations: PBKDF2_ITERATIONS,
  });
  if (created.error) return json({ error: created.error }, 409);
  return json({ ok: true, user: created.user });
}

async function requireDev(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return { res: json({ error: "Not logged in." }, 401) };
  if (!isDevUser(me)) return { res: json({ error: "Forbidden." }, 403) };
  return { me };
}

// ---- feedback: anyone can send a bug report, suggestion or help question ----
// It is stored on the server (never posted to GitHub) and only the dev account
// can read the whole inbox. The sender gets a private receipt to read replies.
async function handleFeedbackSubmit(request, env) {
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const type = String(body.type || "");
  if (!FEEDBACK_TYPES.has(type)) return json({ error: "Unknown message type." }, 400);
  const message = cleanText(body.message, FEEDBACK_MAX);
  if (message.length < FEEDBACK_MIN) {
    return json({ error: "Please write at least " + FEEDBACK_MIN + " characters." }, 400);
  }
  const ipKey = request.headers.get("CF-Connecting-IP") || "local";
  const ipHash = await feedbackIpHash(request);
  const deviceHash = await deviceHashFor(request);
  const me = await userFromRequest(request, env);
  // Banned senders (signed-in code or anonymous IP hash) cannot submit.
  const ban = await callRegistry(env, "banCheck", { code: me ? me.code : "", ipHash });
  if (ban && ban.banned) {
    const b = ban.ban || {};
    return json({ error: banMessage(b), banned: true, until: b.until || 0 }, 403);
  }
  if (!rateOk(feedbackHits, "fb:" + ipKey, FEEDBACK_PER_HOUR, 3600 * 1000)) {
    return json({ error: "Too many messages from this connection. Try again later." }, 429);
  }
  const ts = await verifyCaptcha(request, env, body.captchaToken);
  if (!ts.ok) return json({ error: ts.error }, 403);
  // Garbage/spam guard on the bug and suggestion forms: random-letter mashing
  // is refused with a warning first, then a ban ladder. Best effort - a real
  // message is never lost because the guard failed.
  if ((type === "bug" || type === "suggestion") && !(me && isDevUser(me))) {
    try {
      const guard = await callRegistry(env, "feedbackGuard", {
        code: me ? me.code : "", ipHash, text: message,
        label: me ? (me.username || "user") + " (" + me.code + ")" : "Anonymous visitor",
      });
      if (guard && guard.garbage) {
        return json({ error: guard.message, banned: !!guard.banned, until: guard.until || 0 }, guard.banned ? 403 : 400);
      }
    } catch { /* guard is optional */ }
  }

  const receipt = randomHex(24);
  const record = {
    id: "fb" + randomHex(8),
    type,
    message,
    area: cleanText(body.area, 80),
    browser: cleanText(body.browser, 120),
    contact: cleanText(body.contact, 120),
    page: cleanText(body.page, 160),
    sender: me ? { code: me.code, username: me.username, developer: !!isDevUser(me) } : null,
    ipHash,
    deviceHash,
    at: Date.now(),
    status: "open",
    reply: null,
    receiptHash: await sha256(receipt),
  };
  const r = await callRegistry(env, "feedbackCreate", { record });
  if (r.error) return json({ error: "Could not save your message. Try again." }, 500);
  if (me) {
    try {
      await callRegistry(env, "connRecord", { code: me.code, ipHash, deviceHash });
    } catch { /* bookkeeping is optional */ }
  }
  // ping the dev account in real time (best effort; the inbox also polls)
  try {
    await callRegistry(env, "notifyInbox", {
      code: DEV_CODE,
      payload: { type: "feedback-new", id: record.id, kind: type, username: record.sender ? record.sender.username : "" },
    });
  } catch {
    // notification is optional
  }
  // Afterburner Jarvis: auto-reply to bugs/suggestions when its switch is on.
  let jarvisAuto = false;
  if (type === "bug" || type === "suggestion") {
    try {
      const jr = await jarvisRunFeedback(env, record);
      jarvisAuto = !!(jr && jr.action === "replied");
    } catch { /* the message is saved; the owner still sees it */ }
  }
  return json({ ok: true, id: record.id, receipt, jarvis: jarvisAuto ? { autoReplied: true } : null });
}

// The sender checks their own message with the private receipt from submit.
async function handleFeedbackStatus(request, env) {
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const receipt = String(body.receipt || "");
  if (!/^[0-9a-f]{48}$/.test(receipt)) return json({ error: "Invalid receipt." }, 400);
  const r = await callRegistry(env, "feedbackByReceipt", { receiptHash: await sha256(receipt) });
  if (!r.feedback) return json({ error: "No message found for that receipt." }, 404);
  return json({ feedback: r.feedback });
}

// The sender opened the page and saw the reply.
async function handleFeedbackSeen(request, env) {
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const receipt = String(body.receipt || "");
  if (!/^[0-9a-f]{48}$/.test(receipt)) return json({ error: "Invalid receipt." }, 400);
  await callRegistry(env, "feedbackSeen", { receiptHash: await sha256(receipt) });
  return json({ ok: true });
}

// Signed-in users can list every message they sent, with replies.
async function handleFeedbackMine(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Not logged in." }, 401);
  const r = await callRegistry(env, "feedbackMine", { code: me.code });
  return json({ feedback: r.feedback || [] });
}

// ---- admin (dev only): feedback inbox ----
async function handleAdminFeedbackList(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  const r = await callRegistry(env, "feedbackList", {});
  return json({ feedback: r.feedback || [] });
}

async function handleAdminFeedbackReply(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const id = String(body.id || "");
  if (!FEEDBACK_ID_RE.test(id)) return json({ error: "Invalid message id." }, 400);
  const text = cleanText(body.text, 2000);
  if (text.length < 1) return json({ error: "Write a reply first." }, 400);
  const status = FEEDBACK_STATUSES.has(body.status) && body.status !== "open" ? body.status : "answered";
  const r = await callRegistry(env, "feedbackReply", { id, reply: { text, at: Date.now() }, status });
  if (r.error) return json({ error: r.error }, 404);
  const fb = r.feedback;
  if (fb && fb.sender && fb.sender.code && fb.sender.code !== DEV_CODE) {
    try {
      await callRegistry(env, "notifyInbox", {
        code: fb.sender.code,
        payload: { type: "feedback-reply", id: fb.id, kind: fb.type, preview: text.slice(0, 120), at: Date.now() },
      });
    } catch {
      // the reply is saved even if the live ping fails
    }
  }
  return json({ ok: true, feedback: fb });
}

async function handleAdminFeedbackUpdate(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const id = String(body.id || "");
  if (!FEEDBACK_ID_RE.test(id)) return json({ error: "Invalid message id." }, 400);
  if (body.delete === true) {
    const r = await callRegistry(env, "feedbackDelete", { id });
    if (r.error) return json({ error: r.error }, 404);
    return json({ ok: true, deleted: id });
  }
  const status = String(body.status || "");
  if (!FEEDBACK_STATUSES.has(status)) return json({ error: "Invalid status." }, 400);
  const r = await callRegistry(env, "feedbackStatus", { id, status });
  if (r.error) return json({ error: r.error }, 404);
  return json({ ok: true, feedback: r.feedback });
}
// ---- moderation: reporting a chat to the owner ----
// A signed-in user explicitly sends the last few plaintext messages of a chat
// to the owner account. Only the owner can read reports.
async function handleReportSubmit(request, env) {
  const me = await userFromRequest(request, env);
  if (!me) return json({ error: "Log in to report a chat." }, 401);
  if (isDevUser(me)) return json({ error: "The developer account can't report chats." }, 400);
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const kind = body.kind === "group" ? "group" : "dm";
  const target = normalizeCode(body.peer || body.group || "");
  if (kind === "dm") {
    if (target.length !== 6 || target === me.code) return json({ error: "Invalid chat." }, 400);
    const p = await callRegistry(env, "getByCode", { code: target });
    if (!p.user) return json({ error: "Invalid chat." }, 400);
  } else {
    if (target.length !== 6) return json({ error: "Invalid group." }, 400);
    const g = await callRegistry(env, "getGroup", { code: target });
    if (!g.group) return json({ error: "Invalid group." }, 404);
    if (g.group.owner !== me.code) {
      const mem = await callRegistry(env, "isMember", { group: target, code: me.code });
      if (!mem.member) return json({ error: "You're not a member of that group." }, 403);
    }
  }
  if (!rateOk(feedbackHits, "rp:" + me.code, REPORT_PER_HOUR, 3600 * 1000)) {
    return json({ error: "Too many reports. Try again later." }, 429);
  }
  const raw = Array.isArray(body.messages) ? body.messages.slice(-REPORT_MAX_MESSAGES) : [];
  const messages = [];
  for (const m of raw) {
    if (!m || typeof m !== "object") continue;
    const text = cleanText(m.text, REPORT_TEXT_MAX);
    if (!text) continue;
    messages.push({
      from: cleanText(m.from, 40) || (m.mine ? "You" : "Them"),
      // Direct reports only carry the other person's messages, so the server
      // decides who sent them instead of trusting the client's flag.
      mine: kind === "group" && m.mine === true,
      text,
      at: Math.max(0, Math.min(Number(m.at) || 0, Date.now())),
    });
  }
  if (!messages.length) return json({ error: "There are no messages to report in this chat." }, 400);
  // The reporter picks a category and explains what happened. Older cached
  // pages may omit both: that is accepted as category "other" with no
  // explanation, and Jarvis will hand the report to the owner.
  const rawCategory = body.category === undefined || body.category === null || body.category === "" ? "other" : String(body.category);
  if (!JARVIS_CATEGORY_KEYS.has(rawCategory)) return json({ error: "Pick a valid report category." }, 400);
  const rawExplanation = body.explanation === undefined || body.explanation === null
    ? ""
    : String(body.explanation).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]+/g, " ").trim();
  if (rawExplanation && rawExplanation.length < REPORT_EXPLANATION_MIN) {
    return json({ error: "Please explain what happened in at least " + REPORT_EXPLANATION_MIN + " characters." }, 400);
  }
  if (rawExplanation.length > REPORT_EXPLANATION_MAX) {
    return json({ error: "Keep your explanation under " + REPORT_EXPLANATION_MAX + " characters." }, 400);
  }
  // Auto-ban safety: a direct report's excerpts only count as verified when
  // the reporter and the reported account are approved contacts AND every
  // reported excerpt matches a stored message from the reported account at
  // the same timestamp in that DM's room. Unverified reports go to the owner
  // and Jarvis never bans automatically on them.
  let verified = false;
  let verifyNote = "";
  if (kind === "dm") {
    try {
      const c = await callRegistry(env, "getContact", { a: me.code, b: target });
      if (!(c && c.contact && c.contact.status === "approved")) {
        verifyNote = "the two accounts aren't approved contacts";
      } else {
        const roomId = "dm:" + [me.code, target].sort().join(":");
        const room = env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName(roomId));
        const vr = await room.fetch("https://room/verify-report", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ reporter: me.code, peer: target, messages: messages.map((m) => ({ at: m.at })) }),
        });
        const v = await vr.json();
        verified = !!(v && v.ok);
        if (!verified) verifyNote = (v && v.reason) || "the reported messages didn't match the chat history";
      }
    } catch {
      verified = false;
      verifyNote = "the chat history couldn't be checked";
    }
  }
  const record = {
    id: "rp" + randomHex(8),
    kind,
    target,
    peer: kind === "dm" ? target : "",
    group: kind === "group" ? target : "",
    reporter: { code: me.code, username: me.username },
    messages,
    category: rawCategory,
    explanation: rawExplanation,
    at: Date.now(),
    status: "open",
    verified: kind === "dm" && verified,
    verifyNote: kind === "dm" && !verified ? verifyNote : "",
  };
  const r = await callRegistry(env, "reportCreate", { record });
  if (r.error) return json({ error: "Could not save the report. Try again." }, 500);
  // Afterburner Jarvis analyses the excerpts, category and explanation and
  // maybe bans the account (when its ban switch is on and it is confident);
  // otherwise the report waits in the owner's manual queue.
  let jarvis = null;
  try { jarvis = await jarvisRunReport(env, record); } catch { jarvis = null; }
  try {
    await callRegistry(env, "notifyInbox", {
      code: DEV_CODE,
      payload: {
        type: "report-new", id: record.id, kind, count: messages.length,
        verdict: jarvis ? jarvis.verdict : "", action: jarvis ? jarvis.action : "",
      },
    });
  } catch {
    // notification is optional
  }
  return json({
    ok: true, id: record.id, count: messages.length,
    verdict: jarvis ? jarvis.verdict : "uncertain",
    autoAction: jarvis ? jarvis.action : "manual",
  });
}
// ---- admin (dev only): reports ----
async function handleAdminReportsList(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  const r = await callRegistry(env, "reportList", {});
  return json({ reports: r.reports || [] });
}
async function handleAdminReportUpdate(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const id = String(body.id || "");
  if (!REPORT_ID_RE.test(id)) return json({ error: "Invalid report id." }, 400);
  if (body.delete === true) {
    const r = await callRegistry(env, "reportDelete", { id });
    if (r.error) return json({ error: r.error }, 404);
    return json({ ok: true, deleted: id });
  }
  const status = String(body.status || "");
  if (!REPORT_STATUSES.has(status)) return json({ error: "Invalid status." }, 400);
  const r = await callRegistry(env, "reportUpdate", { id, status });
  if (r.error) return json({ error: r.error }, 404);
  return json({ ok: true, report: r.report });
}
// ---- admin (dev only): feedback bans ----
async function handleAdminBans(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  if (request.method === "GET") {
    const r = await callRegistry(env, "banList", {});
    return json({ bans: r.bans || [] });
  }
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const action = String(body.action || "");
  if (action === "unban") {
    const key = String(body.key || "");
    if (!BAN_KEY_RE.test(key)) return json({ error: "Invalid ban key." }, 400);
    await callRegistry(env, "banRemove", { key });
    return json({ ok: true, key });
  }
  if (action !== "ban") return json({ error: "Invalid action." }, 400);
  let key = "";
  let ipHash = "";
  let label = "";
  if (body.code !== undefined && body.feedbackId === undefined) {
    // Direct account ban by its 6-character code (e.g. a linked alt account).
    const code = String(body.code || "");
    if (!/^[A-Z0-9]{6}$/.test(code) || code === DEV_CODE) return json({ error: "Invalid account code." }, 400);
    const u = await callRegistry(env, "getUserByCode", { code });
    if (!u || !u.username) return json({ error: "No such account." }, 404);
    key = "code:" + code;
    label = (u.username || "user") + " (" + code + ")";
  } else {
    const id = String(body.feedbackId || "");
    if (!FEEDBACK_ID_RE.test(id)) return json({ error: "Invalid message id." }, 400);
    const found = await callRegistry(env, "feedbackGet", { id });
    const f = found.feedback;
    if (!f) return json({ error: "That message no longer exists." }, 404);
    ipHash = f.ipHash || "";
    if (f.sender && /^[A-Z0-9]{6}$/.test(f.sender.code || "") && f.sender.code !== DEV_CODE) {
      key = "code:" + f.sender.code;
      label = (f.sender.username || "user") + " (" + f.sender.code + ")";
    } else if (/^[0-9a-f]{32}$/.test(ipHash)) {
      key = "ip:" + ipHash;
      label = "Anonymous visitor";
    } else {
      return json({ error: "This message has no sender that can be banned." }, 400);
    }
  }
  let until = 0;
  const duration = String(body.duration || "");
  if (duration === "forever") {
    until = 0;
  } else if (BAN_DURATIONS[duration]) {
    until = Date.now() + BAN_DURATIONS[duration];
  } else if (body.until !== undefined && body.until !== null) {
    const t = Number(body.until);
    if (!isFinite(t) || t <= Date.now() || t > Date.now() + 10 * 365 * 24 * 3600 * 1000) {
      return json({ error: "Pick a ban end date in the future (or permanent)." }, 400);
    }
    until = Math.round(t);
  } else {
    return json({ error: "Choose how long the ban lasts." }, 400);
  }
  const ban = {
    key,
    label,
    ipHash: key.startsWith("ip:") ? key.slice(3) : (/^[0-9a-f]{32}$/.test(ipHash) ? ipHash : ""),
    reason: cleanText(body.reason, 200) || "Violating our Terms and Conditions",
    at: Date.now(),
    until,
  };
  const r = await callRegistry(env, "banAdd", { ban });
  if (r.error) return json({ error: "Couldn't save the ban." }, 500);
  return json({ ok: true, ban: r.ban || ban });
}

// ---- admin (dev only): Afterburner Jarvis control panel ----
// GET returns the live switches, recent activity log and a few totals; POST
// flips switches (bans / suggestions / bugs) or changes the spam ban length.
async function handleAdminJarvis(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  if (request.method === "GET") {
    const cfg = await jarvisConfig(env);
    let log = [];
    try {
      const r = await callRegistry(env, "jarvisLogList", {});
      log = Array.isArray(r && r.log) ? r.log : [];
    } catch { log = []; }
    const stats = { total: log.length, bannedPermanent: 0, bannedTimed: 0, replied: 0, manual: 0, held: 0 };
    for (const e of log) {
      if (e.action === "banned_permanent") stats.bannedPermanent++;
      else if (e.action === "banned_timed") stats.bannedTimed++;
      else if (e.action === "replied") stats.replied++;
      else if (e.action === "manual") stats.manual++;
      else if (e.action === "held") stats.held++;
    }
    // Accuracy / health of Jarvis, graded by the owner in the ban log through
    // the Main Bot snapshot. Read-only summary; nothing is stored here.
    let health = { bans: 0, reviewed: 0, right: 0, wrong: 0, other: 0, accuracy: null, autoFixed: 0, fixes: 0, rules: 0 };
    try {
      const snap = await callRegistry(env, "mainSnapshot", {});
      const bans = (Array.isArray(snap.bans) ? snap.bans : []).filter((b) => (b.bot || "jarvis") === "jarvis");
      const right = bans.filter((b) => b.review && b.review.verdict === "right").length;
      const wrong = bans.filter((b) => b.review && b.review.verdict === "wrong").length;
      const other = bans.filter((b) => b.review && b.review.verdict === "else").length;
      health = {
        bans: bans.length,
        reviewed: right + wrong + other,
        right, wrong, other,
        accuracy: right + wrong > 0 ? Math.round((right / (right + wrong)) * 100) : null,
        autoFixed: bans.filter((b) => b.autoFixed).length,
        fixes: bans.reduce((n, b) => n + (Array.isArray(b.fixes) ? b.fixes.length : 0), 0),
        rules: (Array.isArray(snap.rules) ? snap.rules : []).filter((r) => r && (r.bot || "jarvis") === "jarvis" && r.active !== false).length,
      };
    } catch { /* health is optional; the panel still renders without it */ }
    return json({ config: cfg, log, stats, health });
  }
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const patch = {};
  for (const k of ["bans", "suggestions", "bugs"]) {
    if (body[k] !== undefined) {
      if (typeof body[k] !== "boolean") return json({ error: "Switch must be on or off." }, 400);
      patch[k] = body[k];
    }
  }
  if (body.spamDays !== undefined) {
    const d = body.spamDays;
    if (typeof d !== "number" || !Number.isInteger(d) || d < 1 || d > JARVIS_SPAM_DAYS_MAX) {
      return json({ error: "Spam ban length must be 1-" + JARVIS_SPAM_DAYS_MAX + " days." }, 400);
    }
    patch.spamDays = d;
  }
  if (!Object.keys(patch).length) return json({ error: "Nothing to change." }, 400);
  const cur = await jarvisConfig(env);
  const next = { ...cur, ...patch };
  let config = next;
  try {
    const saved = await callRegistry(env, "jarvisSetConfig", {
      config: { bans: next.bans, suggestions: next.suggestions, bugs: next.bugs, spamDays: next.spamDays },
    });
    if (!saved || saved.error) return json({ error: "Couldn't save the switch." }, 500);
    if (saved.config) config = saved.config;
  } catch {
    return json({ error: "Couldn't save the switch." }, 500);
  }
  const changed = [];
  const names = { bans: "Auto-ban", suggestions: "Suggestions", bugs: "Bug replies" };
  for (const k of ["bans", "suggestions", "bugs"]) {
    if (patch[k] !== undefined && patch[k] !== cur[k]) changed.push(names[k] + (patch[k] ? " ON" : " OFF"));
  }
  if (patch.spamDays !== undefined && patch.spamDays !== cur.spamDays) changed.push("Spam ban " + patch.spamDays + " days");
  if (changed.length) {
    await jarvisLogAdd(env, { at: Date.now(), area: "config", action: "config", target: "Control panel", summary: changed.join(", ") });
  }
  return json({ ok: true, config });
}

// ---- admin (dev only): Afterburner Main Bot control panel + ban list ----
// GET returns {config, stats, rules, log, bans, state, bots} from the Registry
// Durable Object. POST accepts live switches (enabled / autoFix / learn /
// monitor), {check:true} to run the monitor now, {review:{id, verdict,
// text}} to grade a Jarvis ban ("right" / "wrong" / "else") and teach the
// bots, or {ruleDelete:id} to forget a learned rule.
async function handleAdminMain(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  if (request.method === "GET") {
    try {
      const snap = await callRegistry(env, "mainSnapshot", {});
      if (!snap || snap.error) return json({ error: "Couldn't load Afterburner Main Bot." }, 500);
      return json(snap);
    } catch {
      return json({ error: "Couldn't load Afterburner Main Bot." }, 500);
    }
  }
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  if (body.review && typeof body.review === "object") {
    const rv = body.review;
    const r = await callRegistry(env, "mainReviewBan", {
      id: String(rv.id || ""), verdict: String(rv.verdict || ""), text: String(rv.text || ""),
    });
    if (r && r.error) return json({ error: r.error }, 400);
    return json({ ok: true, review: r, snapshot: await callRegistry(env, "mainSnapshot", {}) });
  }
  if (body.check === true) {
    const r = await callRegistry(env, "mainRunCheck", { trigger: "manual" });
    if (r && r.skipped) return json({ error: "Main bot is switched off. Turn it on first." }, 400);
    return json({ ok: true, check: r, snapshot: await callRegistry(env, "mainSnapshot", {}) });
  }
  if (body.ruleDelete !== undefined) {
    const id = String(body.ruleDelete || "");
    if (!/^rule[0-9a-f]{12}$/.test(id)) return json({ error: "Invalid rule id." }, 400);
    const del = await callRegistry(env, "mainRuleDelete", { id });
    if (del && del.error) return json({ error: del.error }, 404);
    await mainLogAdd(env, { at: Date.now(), action: "rule_forget", target: id, summary: "Owner forgot a learned rule." });
    return json({ ok: true, snapshot: await callRegistry(env, "mainSnapshot", {}) });
  }
  const patch = {};
  for (const k of ["enabled", "autoFix", "learn", "monitor", "bans", "suggestions", "bugs"]) {
    if (body[k] !== undefined) {
      if (typeof body[k] !== "boolean") return json({ error: "Switch must be on or off." }, 400);
      patch[k] = body[k];
    }
  }
  if (!Object.keys(patch).length) return json({ error: "Nothing to change." }, 400);
  let cur = {};
  try {
    cur = await callRegistry(env, "mainConfig", {});
  } catch {
    return json({ error: "Couldn't save the switch." }, 500);
  }
  const merged = { ...cur, ...patch };
  let saved;
  try {
    saved = await callRegistry(env, "mainSetConfig", { config: merged });
  } catch {
    return json({ error: "Couldn't save the switch." }, 500);
  }
  if (!saved || saved.error || !saved.config) return json({ error: "Couldn't save the switch." }, 500);
  const names = { enabled: "Main bot", autoFix: "Auto-fix", learn: "Learn from reviews", monitor: "Hourly monitor", bans: "Watch bans", suggestions: "Watch suggestions", bugs: "Watch bugs" };
  const changed = [];
  for (const k of ["enabled", "autoFix", "learn", "monitor", "bans", "suggestions", "bugs"]) {
    if (patch[k] !== undefined && patch[k] !== cur[k]) changed.push(names[k] + (patch[k] ? " ON" : " OFF"));
  }
  if (changed.length) {
    await mainLogAdd(env, { at: Date.now(), action: "config", target: "Control panel", summary: changed.join(", ") });
  }
  let snapshot = null;
  try { snapshot = await callRegistry(env, "mainSnapshot", {}); } catch { snapshot = null; }
  return json({ ok: true, config: saved.config, snapshot });
}

// ---- admin (dev only): chat with Afterburner Jarvis / Main Bot ----
// Private owner-only chat. GET ?bot=jarvis|main returns the saved thread;
// POST {bot, message} stores the owner's message and returns the bot's
// reply, built from the live feedback inbox, ban log, learned rules and
// activity logs. The Main Bot can also be taught a rule in chat.
async function handleAdminBotChat(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  const url = new URL(request.url);
  const pickBot = (v) => (String(v || "") === "jarvis" ? "jarvis" : "main");
  if (request.method === "GET") {
    const bot = pickBot(url.searchParams.get("bot"));
    try {
      const r = await callRegistry(env, "botChatList", { bot });
      return json({ bot, messages: r && Array.isArray(r.messages) ? r.messages : [] });
    } catch {
      return json({ error: "Couldn't load the bot chat." }, 500);
    }
  }
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const bot = pickBot(body.bot);
  const message = cleanText(body.message, 500);
  if (message.length < 2) return json({ error: "Type a message first." }, 400);
  try {
    const r = await callRegistry(env, "mainBotChat", { bot, message });
    if (r && r.error) return json({ error: r.error }, 400);
    return json({ bot, reply: r.reply, messages: r.messages || [] });
  } catch {
    return json({ error: "The bot couldn't answer just now. Try again." }, 500);
  }
}

// ---- admin (dev only): private temporary file storage ----
// Files are sent in raw chunks from the browser, stored base64-chunked in the
// Registry Durable Object and only ever served back to the dev account.
async function handleAdminFileList(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  const r = await callRegistry(env, "fileList", {});
  return json({ files: r.files || [], used: r.used || 0, max: DEV_STORE_MAX, maxFile: DEV_FILE_MAX, chunkSize: DEV_FILE_CHUNK });
}

async function handleAdminFileBegin(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  const body = await readJson(request);
  if (!body) return json({ error: "Invalid request." }, 400);
  const size = Number(body.size);
  if (!Number.isFinite(size) || size <= 0 || Math.floor(size) !== size) return json({ error: "That file is empty." }, 400);
  if (size > DEV_FILE_MAX) return json({ error: "File is too large. The limit is " + Math.round(DEV_FILE_MAX / (1024 * 1024 * 1024)) + " GB per file." }, 413);
  const meta = {
    id: "f" + randomHex(8),
    name: safeFileName(body.name),
    size,
    type: cleanText(body.type, 80).replace(/[^A-Za-z0-9.+/-]/g, "") || "application/octet-stream",
    chunks: Math.ceil(size / DEV_FILE_CHUNK),
    complete: false,
    createdAt: Date.now(),
    expiresAt: Date.now() + DEV_FILE_TTL_MS,
  };
  const r = await callRegistry(env, "fileBegin", { meta });
  if (r.error) return json({ error: r.error }, r.full ? 413 : 400);
  return json({ ok: true, id: meta.id, chunkSize: DEV_FILE_CHUNK, chunks: meta.chunks });
}

async function handleAdminFileChunk(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  const url = new URL(request.url);
  const id = String(url.searchParams.get("id") || "");
  const index = Number(url.searchParams.get("i"));
  if (!FILE_ID_RE.test(id) || !Number.isInteger(index) || index < 0) return json({ error: "Invalid upload." }, 400);
  const len = Number(request.headers.get("content-length") || 0);
  if (len > DEV_FILE_CHUNK) return json({ error: "Chunk too large." }, 413);
  const buf = await request.arrayBuffer();
  if (buf.byteLength > DEV_FILE_CHUNK) return json({ error: "Chunk too large." }, 413);
  // Existence, index range and exact expected size are checked in the same
  // Registry round trip that stores the chunk (one less hop per chunk).
  const r = await callRegistry(env, "fileChunk", { id, index, data: b64FromBytes(new Uint8Array(buf)) });
  if (r.error) return json({ error: r.error }, r.status || 400);
  return json({ ok: true, index });
}

async function handleAdminFileFinish(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  const body = await readJson(request);
  const id = String((body && body.id) || "");
  if (!FILE_ID_RE.test(id)) return json({ error: "Invalid file id." }, 400);
  const r = await callRegistry(env, "fileFinish", { id });
  if (r.error) return json({ error: r.error }, 400);
  return json({ ok: true, file: r.file });
}

async function handleAdminFileDelete(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  const body = await readJson(request);
  const id = String((body && body.id) || "");
  if (!FILE_ID_RE.test(id)) return json({ error: "Invalid file id." }, 400);
  const r = await callRegistry(env, "fileDelete", { id });
  if (r.error) return json({ error: r.error }, 404);
  return json({ ok: true });
}

async function handleAdminFileDownload(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  const url = new URL(request.url);
  const id = String(url.searchParams.get("id") || "");
  if (!FILE_ID_RE.test(id)) return json({ error: "Invalid file id." }, 400);
  const metaRes = await callRegistry(env, "fileMeta", { id });
  const meta = metaRes.file;
  if (!meta) return json({ error: "File not found." }, 404);
  if (!meta.complete) return json({ error: "File upload is not finished." }, 409);
  // Stream the file one small page of chunks at a time instead of buffering
  // it whole: a multi-GB file would blow the Worker memory limit. Backpressure
  // from the response keeps only about one page (8 MB) in memory at once.
  const page = 8;
  let next = 0;
  const stream = new ReadableStream({
    async pull(controller) {
      if (next >= meta.chunks) { controller.close(); return; }
      try {
        const from = next;
        const count = Math.min(page, meta.chunks - from);
        const r = await callRegistry(env, "fileGet", { id, from, count });
        if (!r || !Array.isArray(r.chunks) || r.chunks.length !== count) throw new Error("missing page");
        for (let i = 0; i < count; i++) {
          if (r.chunks[i] == null) throw new Error("missing chunk");
          controller.enqueue(bytesFromB64(r.chunks[i]));
        }
        next += count;
      } catch {
        controller.error(new Error("File data is incomplete."));
      }
    },
  });
  const headers = new Headers(corsHeaders(request, env));
  headers.set("content-type", meta.type || "application/octet-stream");
  headers.set("content-length", String(meta.size));
  headers.set("content-disposition", 'attachment; filename="' + meta.name.replace(/"/g, "'") + '"');
  headers.set("cache-control", "no-store");
  headers.set("x-content-type-options", "nosniff");
  return new Response(stream, { status: 200, headers });
}

// ---- admin (dev only): owner login log + account tools ----
async function handleAdminLogs(request, env) {
  const auth = await requireDev(request, env);
  if (auth.res) return auth.res;
  const tokenHash = await sha256(bearerToken(request));
  const current = (await sha256("sid:" + tokenHash)).slice(0, 16);
  const r = await callRegistry(env, "devLogList", {});
  return json({ logs: r.logs || [], current, max: DEV_LOG_MAX });
}

async function handleWs(request, env) {
  const url = new URL(request.url);
  if (request.headers.get("Upgrade") !== "websocket") {
    return new Response("Expected a WebSocket upgrade", { status: 426 });
  }
  const origin = request.headers.get("Origin");
  if (origin && !allowedOrigin(request, env)) return new Response("Bad origin", { status: 403 });

  const ticket = url.searchParams.get("ticket") || "";
  const peer = normalizeCode(url.searchParams.get("peer"));
  const group = normalizeCode(url.searchParams.get("group"));

  const session = ticket ? await callRegistry(env, "consumeTicket", { ticketHash: await sha256(ticket) }) : null;
  const me = session && session.user;
  if (!me) return new Response("Unauthorized", { status: 401 });

  await callRegistry(env, "setPresence", { code: me.code });

  let roomId;
  let joinedAt = 0;
  if (group) {
    // The developer account has no 6-character code and is never part of groups.
    if (isDevUser(me) || me.code === DEV_CODE || group === DEV_CODE) {
      return new Response("The developer account is not part of groups", { status: 403 });
    }
    const g = await callRegistry(env, "getGroup", { code: group });
    if (!g.group) return new Response("No such group", { status: 404 });
    const removed = await callRegistry(env, "isRemoved", { group, code: me.code });
    if (removed.removed) return new Response("You were removed from this group", { status: 403 });
    roomId = "group:" + group;
    const member = await callRegistry(env, "addMember", { group, code: me.code });
    joinedAt = member.at || 0;
  } else if (peer === me.code && !isDevUser(me)) {
    // Note-to-self chat: a private room between you and your own key. No
    // contact request or approval is involved.
    roomId = "dm:" + me.code + ":" + me.code;
  } else if (peer) {
    // DMs only exist between 6-character codes; the dev account can't be a peer or start one.
    if (isDevUser(me)) return new Response("The developer account is not part of direct chats", { status: 403 });
    if (peer.length !== 6 || peer === DEV_CODE) return new Response("Invalid code", { status: 400 });
    const p = await callRegistry(env, "getByCode", { code: peer });
    if (!p.user) return new Response("No such user", { status: 404 });
    const blocked = await callRegistry(env, "isBlocked", { a: me.code, b: peer });
    if (blocked.blocked) return new Response("Can't chat with this user", { status: 403 });
    const req = await callRegistry(env, "requestContact", { from: me.code, to: peer });
    if (req.blocked) return new Response("Can't chat with this user", { status: 403 });
    roomId = "dm:" + [me.code, peer].sort().join(":");
  } else {
    return new Response("Missing peer or group code", { status: 400 });
  }

  const headers = new Headers(request.headers);
  // never trust X-* headers from the client; only the worker sets them
  for (const key of [...headers.keys()]) {
    if (key.toLowerCase().startsWith("x-")) headers.delete(key);
  }
  const prof = await callRegistry(env, "getProfile", { code: me.code });
  headers.set("X-User-Code", me.code);
  headers.set("X-Username", (prof.user && prof.user.username) || me.username);
  headers.set("X-Avatar", (prof.user && prof.user.avatar) || "");
  if (roomId.indexOf("dm:") === 0) headers.set("X-Peer-Code", peer);
  if (roomId.indexOf("group:") === 0) headers.set("X-Joined-At", String(joinedAt));
  headers.set("X-Room-Id", roomId);
  const forwarded = new Request(request.url, { headers });

  // Remember which rooms exist so the owner wipe can clear their contents too.
  await callRegistry(env, "trackRoom", { roomId });
  const room = env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName(roomId));
  return room.fetch(forwarded);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cors = corsHeaders(request, env);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });

    try {
      if (url.pathname === "/api/register" && request.method === "POST") {
        const res = await handleRegister(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/login" && request.method === "POST") {
        const res = await handleLogin(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/me" && request.method === "GET") {
        const res = await handleMe(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/group" && request.method === "POST") {
        const res = await handleCreateGroup(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/group" && request.method === "GET") {
        const res = await handleGroupInfo(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/group/kick" && request.method === "POST") {
        const res = await handleKick(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/group/add" && request.method === "POST") {
        const res = await handleAddMember(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/user" && request.method === "GET") {
        const res = await handleUserLookup(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/keys" && request.method === "POST") {
        const res = await handleSetKey(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/contact" && request.method === "GET") {
        const res = await handleContactStatus(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/requests") {
        const res = await handleRequests(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/block" && request.method === "POST") {
        const res = await handleBlock(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/profile" && request.method === "POST") {
        const res = await handleProfile(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/username" && request.method === "GET") {
        const res = await handleUsernameCheck(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/conversations" && request.method === "GET") {
        const me = await userFromRequest(request, env);
        if (!me) return json({ error: "Not logged in." }, 401, cors);
        const c = await callRegistry(env, "listConversations", { code: me.code });
        return json({ conversations: c.conversations }, 200, cors);
      }
      if (url.pathname === "/api/read" && request.method === "POST") {
        const me = await userFromRequest(request, env);
        if (!me) return json({ error: "Not logged in." }, 401, cors);
        const body = await readJson(request);
        const room = String((body && body.room) || "").slice(0, 120);
        if (!/^[A-Za-z0-9:_-]{1,120}$/.test(room)) return json({ error: "Invalid room." }, 400, cors);
        await callRegistry(env, "markRead", {
          code: me.code,
          room,
          at: Math.max(0, Math.min(Number(body && body.at) || Date.now(), Date.now())),
        });
        return json({ ok: true }, 200, cors);
      }
      if (url.pathname === "/api/gif/search" && request.method === "GET") {
        const me = await userFromRequest(request, env);
        if (!me) return json({ error: "Not logged in." }, 401, cors);
        if (!env.GIPHY_API_KEY) return json({ error: "GIF search is not configured." }, 503, cors);
        const q = String(url.searchParams.get("q") || "").slice(0, 60).trim();
        const target = new URL("https://api.giphy.com/v1/gifs/" + (q ? "search" : "trending"));
        target.searchParams.set("api_key", env.GIPHY_API_KEY);
        target.searchParams.set("limit", "24");
        target.searchParams.set("rating", "pg-13");
        if (q) target.searchParams.set("q", q);
        const res = await fetch(target.toString(), { cf: { cacheTtl: 300 } });
        if (!res.ok) return json({ error: "GIF service error." }, 502, cors);
        const data = await res.json();
        const gifs = (data.data || [])
          .map((g) => ({
            id: g.id,
            title: String(g.title || "").slice(0, 80),
            preview: g.images && g.images.fixed_width_small && g.images.fixed_width_small.url,
            url: g.images && g.images.fixed_width && g.images.fixed_width.url,
          }))
          .filter((g) => g.preview && g.url);
        return json({ gifs }, 200, cors);
      }
      if (url.pathname === "/api/settings" && request.method === "GET") {
        const res = await handleGetSettings(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/settings" && request.method === "POST") {
        const res = await handleUpdateSettings(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/sessions" && request.method === "GET") {
        const res = await handleSessions(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/sessions/revoke" && request.method === "POST") {
        const res = await handleSessionRevoke(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/heartbeat" && request.method === "POST") {
        const res = await handleHeartbeat(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/logout" && request.method === "POST") {
        const res = await handleLogout(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/wsticket" && request.method === "POST") {
        const res = await handleWsTicket(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/password" && request.method === "POST") {
        const res = await handleChangePassword(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/verify-password" && request.method === "POST") {
        const res = await handleVerifyPassword(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/reset" && request.method === "POST") {
        const res = await handleAdminReset(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/dev/status" && request.method === "GET") {
        const res = await handleDevStatus(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/dev/setup" && request.method === "POST") {
        const res = await handleDevSetup(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/feedback" && request.method === "POST") {
        const res = await handleFeedbackSubmit(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/feedback/status" && request.method === "POST") {
        const res = await handleFeedbackStatus(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/feedback/seen" && request.method === "POST") {
        const res = await handleFeedbackSeen(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/feedback/mine" && request.method === "GET") {
        const res = await handleFeedbackMine(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/report" && request.method === "POST") {
        const res = await handleReportSubmit(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/feedback" && request.method === "GET") {
        const res = await handleAdminFeedbackList(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/feedback/reply" && request.method === "POST") {
        const res = await handleAdminFeedbackReply(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/feedback/update" && request.method === "POST") {
        const res = await handleAdminFeedbackUpdate(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/reports" && request.method === "GET") {
        const res = await handleAdminReportsList(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/reports/update" && request.method === "POST") {
        const res = await handleAdminReportUpdate(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/jarvis" && (request.method === "GET" || request.method === "POST")) {
        const res = await handleAdminJarvis(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/main" && (request.method === "GET" || request.method === "POST")) {
        const res = await handleAdminMain(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/botchat" && (request.method === "GET" || request.method === "POST")) {
        const res = await handleAdminBotChat(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/bans" && (request.method === "GET" || request.method === "POST")) {
        const res = await handleAdminBans(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/files" && request.method === "GET") {
        const res = await handleAdminFileList(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/files/begin" && request.method === "POST") {
        const res = await handleAdminFileBegin(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/files/chunk" && request.method === "POST") {
        const res = await handleAdminFileChunk(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/files/finish" && request.method === "POST") {
        const res = await handleAdminFileFinish(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/files/delete" && request.method === "POST") {
        const res = await handleAdminFileDelete(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/files/download" && request.method === "GET") {
        const res = await handleAdminFileDownload(request, env);
        return addCors(res, cors);
      }
      if (url.pathname === "/api/admin/logs" && request.method === "GET") {
        const res = await handleAdminLogs(request, env);
        return addCors(res, cors);
      }
      // The login log is append-only: there is deliberately no clear/delete
      // endpoint (calling one hits the JSON 404 below). Entries leave only by
      // the 200-entry cap and 180-day prune.
      if (url.pathname.startsWith("/api/")) return addCors(json({ error: "Not found." }, 404), cors);
      if (url.pathname === "/inbox") return await handleInbox(request, env);
      if (url.pathname === "/ws") return await handleWs(request, env);
      if (url.pathname === "/health") return new Response("ok");
      return new Response("Afterburner chat worker. Endpoints: /api/register, /api/login, /api/me, /api/group, /ws", {
        status: 200,
      });
    } catch (err) {
      // Log the message only; full stacks can carry request details.
      console.log("worker error: " + (err && err.message ? err.message : String(err)));
      if (env && env.DEBUG && err && err.stack) console.log(err.stack);
      return json({ error: "Server error." }, 500, cors);
    }
  },
};

async function addCors(res, cors) {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(cors)) headers.set(k, v);
  return new Response(res.body, { status: res.status, headers });
}

export class Registry {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  notifyInbox(code, payload) {
    if (!code) return;
    let data;
    try { data = JSON.stringify(payload); } catch { return; }
    for (const ws of this.ctx.getWebSockets(String(code))) {
      try { ws.send(data); } catch { /* socket already gone */ }
    }
  }

  async webSocketMessage(ws, raw) {
    if (raw === "ping") {
      try { ws.send("pong"); } catch { /* gone */ }
    }
  }

  async webSocketClose(ws, code, reason) {
    try { ws.close(code, reason); } catch { /* already closed */ }
  }

  async webSocketError(ws) {
    try { ws.close(1011, "error"); } catch { /* already closed */ }
  }

  async fetch(request) {
    const reqUrl = new URL(request.url);
    if (reqUrl.pathname === "/inbox") {
      const code = request.headers.get("X-User-Code") || "";
      if (request.headers.get("Upgrade") !== "websocket" || !code) {
        return new Response("Expected a WebSocket upgrade", { status: 426 });
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      server.serializeAttachment({ code });
      this.ctx.acceptWebSocket(server, [code]);
      try { server.send(JSON.stringify({ type: "hello" })); } catch { /* gone */ }
      return new Response(null, { status: 101, webSocket: client });
    }
    if ((await this.ctx.storage.getAlarm()) === null) {
      await this.ctx.storage.setAlarm(Date.now() + 3600 * 1000);
    }
    const { op, ...data } = await request.json();
    try {
      switch (op) {
        case "trackRoom": return json(await this.trackRoom(data));
        case "listRooms": return json(await this.listRooms());
        case "wipeAll": return json(await this.wipeAll());
        case "createUser": return json(await this.createUser(data));
        case "getUser": return json(await this.getUser(data.usernameLower));
        case "getByCode": return json(await this.getByCode(data.code));
        case "createSession": return json(await this.createSession(data));
        case "getSession": return json(await this.getSession(data.tokenHash));
        case "bumpAttempts": return json(await this.bumpAttempts(data.usernameLower));
        case "clearAttempts": return json(await this.clearAttempts(data.usernameLower));
        case "createGroup": return json(await this.createGroup(data));
        case "getGroup": return json(await this.getGroup(data.code));
        case "setKey": return json(await this.setKey(data));
        case "getProfile": return json(await this.getProfile(data.code));
        case "setProfile": return json(await this.setProfile(data));
        case "getContact": return json(await this.getContact(data.a, data.b));
        case "requestContact": return json(await this.requestContact(data.from, data.to));
        case "approveContact": return json(await this.approveContact(data.me, data.code));
        case "denyContact": return json(await this.denyContact(data.me, data.code));
        case "listRequests": return json(await this.listRequests(data.code));
        case "isBlocked": return json(await this.isBlockedPair(data.a, data.b));
        case "blockUser": return json(await this.blockUser(data.me, data.code));
        case "unblockUser": return json(await this.unblockUser(data.me, data.code));
        case "getBlocked": return json(await this.getBlocked(data.code));
        case "changePassword": return json(await this.changePassword(data));
        case "setPresence": return json(await this.setPresence(data));
        case "addMember": return json(await this.addMember(data));
        case "setLastMsg": return json(await this.setLastMsg(data));
        case "markRead": return json(await this.markRead(data));
        case "listConversations": return json(await this.listConversations(data));
        case "getAttempts": return json(await this.getAttempts(data.usernameLower));
        case "deleteSession": return json(await this.deleteSession(data.tokenHash));
        case "createTicket": return json(await this.createTicket(data));
        case "consumeTicket": return json(await this.consumeTicket(data.ticketHash));
        case "isMember": return json(await this.isMember(data));
        case "listMembers": return json(await this.listMembers(data));
        case "removeMember": return json(await this.removeMember(data));
        case "isRemoved": return json(await this.isRemoved(data));
        case "getUserByCode": {
          const u = await this.getUserByCode(data.code);
          return json(u ? { code: u.code, username: u.username, avatar: u.avatar || "" } : {});
        }
        case "notifyInbox": this.notifyInbox(String(data.code || ""), data.payload || {}); return json({ ok: true });
        case "isApprovedContact": return json({ approved: await this.isApprovedContact(data.a, data.b) });
        case "getMe": return json(await this.getMe(data));
        case "getPublicProfile": return json(await this.getPublicProfile(data));
        case "getSettings": return json(await this.getSettings(data));
        case "updateSettings": return json(await this.updateSettings(data));
        case "listSessions": return json(await this.listSessions(data));
        case "revokeSession": return json(await this.revokeSession(data));
        case "createDev": return json(await this.createDev(data));
        case "feedbackCreate": return json(await this.feedbackCreate(data));
        case "feedbackList": return json(await this.feedbackList());
        case "feedbackByReceipt": return json(await this.feedbackByReceipt(data));
        case "feedbackSeen": return json(await this.feedbackSeen(data));
        case "feedbackMine": return json(await this.feedbackMine(data));
        case "feedbackReply": return json(await this.feedbackReply(data));
        case "feedbackJarvisSet": return json(await this.feedbackJarvisSet(data));
        case "feedbackStatus": return json(await this.feedbackStatus(data));
        case "feedbackDelete": return json(await this.feedbackDelete(data));
        case "feedbackGet": return json(await this.feedbackGet(data));
        case "banList": return json(await this.banList());
        case "banCheck": return json(await this.banCheck(data));
        case "banAdd": return json(await this.banAdd(data));
        case "banRemove": return json(await this.banRemove(data));
        case "connRecord": return json(await this.connRecord(data));
        case "signupBlocked": return json(await this.signupBlocked(data));
        case "reportCreate": return json(await this.reportCreate(data));
        case "reportList": return json(await this.reportList());
        case "reportUpdate": return json(await this.reportUpdate(data));
        case "reportDelete": return json(await this.reportDelete(data));
        case "reportJarvisSet": return json(await this.reportJarvisSet(data));
        case "jarvisConfig": return json(await this.jarvisConfig());
        case "jarvisSetConfig": return json(await this.jarvisSetConfig(data));
        case "jarvisLogAdd": return json(await this.jarvisLogAdd(data));
        case "jarvisLogList": return json(await this.jarvisLogList());
        case "mainConfig": return json(await this.mainConfig());
        case "mainSetConfig": return json(await this.mainSetConfig(data));
        case "mainLogAdd": return json(await this.mainLogAdd(data));
        case "mainLogList": return json(await this.mainLogList());
        case "mainRulesList": return json(await this.mainRulesList());
        case "mainRuleUpsert": return json(await this.mainRuleUpsert(data));
        case "mainRuleDelete": return json(await this.mainRuleDelete(data));
        case "mainRuleMatch": return json(await this.mainRuleMatch(data));
        case "mainRuleHit": return json(await this.mainRuleHit(data));
        case "mainBanLogAdd": return json(await this.mainBanLogAdd(data));
        case "mainBanLogList": return json(await this.mainBanLogList());
        case "mainReviewBan": return json(await this.mainReviewBan(data));
        case "mainRunCheck": return json(await this.mainRunCheck(data));
        case "mainSnapshot": return json(await this.mainSnapshot());
        case "botChatList": return json(await this.botChatList(data));
        case "mainBotChat": return json(await this.mainBotChat(data));
        case "feedbackGuard": return json(await this.feedbackGuard(data));
        case "fileBegin": return json(await this.fileBegin(data));
        case "fileMeta": return json(await this.fileMeta(data));
        case "fileChunk": return json(await this.fileChunk(data));
        case "fileFinish": return json(await this.fileFinish(data));
        case "fileList": return json(await this.fileList());
        case "fileGet": return json(await this.fileGet(data));
        case "fileDelete": return json(await this.fileDelete(data));
        case "devLogAdd": return json(await this.devLogAdd(data));
        case "devLogList": return json(await this.devLogList());
        default: return json({ error: "unknown op" }, 400);
      }
    } catch {
      return json({ error: "registry error" }, 500);
    }
  }

  async trackRoom({ roomId }) {
    if (!roomId) return { ok: false };
    await this.ctx.storage.put("room:" + roomId, Date.now());
    return { ok: true };
  }

  async listRooms() {
    const rows = await this.ctx.storage.list({ prefix: "room:" });
    return { rooms: [...rows.keys()].map((k) => k.slice("room:".length)) };
  }

  async wipeAll() {
    for (const ws of this.ctx.getWebSockets()) {
      try { ws.close(4000, "reset"); } catch { /* gone */ }
    }
    await this.ctx.storage.deleteAll();
    return { ok: true };
  }

  async allocateCode() {
    for (let i = 0; i < 20; i++) {
      const code = randomCode(CODE_LEN);
      const clash = (await this.ctx.storage.get("code:" + code)) || (await this.ctx.storage.get("group:" + code));
      if (!clash) return code;
    }
    return null;
  }

  async createUser({ username, usernameLower, salt, hash, iterations }) {
    return await this.ctx.storage.transaction(async (txn) => {
      if (await txn.get("user:" + usernameLower)) return { error: "That username is taken." };
      let code = null;
      for (let i = 0; i < 20 && !code; i++) {
        const candidate = randomCode(CODE_LEN);
        if (!(await txn.get("code:" + candidate)) && !(await txn.get("group:" + candidate))) code = candidate;
      }
      if (!code) return { error: "Could not allocate a code. Try again." };
      // New profiles start with a Google-style initial photo (e.g. "in-a").
      const initial = /^[a-z]/.test(usernameLower) ? usernameLower[0] : "a";
      const user = { code, username, usernameLower, salt, hash, iterations, avatar: "in-" + initial, createdAt: Date.now() };
      await txn.put("user:" + usernameLower, user);
      await txn.put("code:" + code, usernameLower);
      return { user: publicUser(user) };
    });
  }

  async getUser(usernameLower) {
    return { user: (await this.ctx.storage.get("user:" + usernameLower)) || null };
  }

  async getByCode(code) {
    const lower = await this.ctx.storage.get("code:" + code);
    if (!lower) return { user: null };
    return { user: (await this.ctx.storage.get("user:" + lower)) || null };
  }

  async createSession({ tokenHash, user, expiresAt, ua, ip, country, region, city }) {
    const now = Date.now();
    const rec = {
      user,
      expiresAt,
      createdAt: now,
      lastUsedAt: now,
      device: deviceLabel(ua),
    };
    // Only the owner's sessions keep IP / coarse location (for the owner's
    // own "Active sessions" list in the developer tools).
    if (ip || country || region || city) {
      rec.ip = String(ip || "").slice(0, 64);
      rec.country = String(country || "").slice(0, 4);
      rec.region = String(region || "").slice(0, 60);
      rec.city = String(city || "").slice(0, 60);
    }
    await this.ctx.storage.put("session:" + tokenHash, rec);
    return { ok: true };
  }

  async getSession(tokenHash) {
    const key = "session:" + tokenHash;
    const s = await this.ctx.storage.get(key);
    if (!s) return { user: null };
    if (s.expiresAt < Date.now()) {
      await this.ctx.storage.delete(key);
      return { user: null };
    }
    const now = Date.now();
    if (!s.lastUsedAt || now - s.lastUsedAt > SESSION_TOUCH_MS) {
      s.lastUsedAt = now;
      await this.ctx.storage.put(key, s);
    }
    return { user: s.user };
  }

  async sessionId(tokenHash) {
    return (await sha256("sid:" + tokenHash)).slice(0, 16);
  }

  async listSessions({ tokenHash }) {
    const current = await this.ctx.storage.get("session:" + tokenHash);
    if (!current || !current.user) return { sessions: [] };
    const code = current.user.code;
    const currentId = await this.sessionId(tokenHash);
    const rows = await this.ctx.storage.list({ prefix: "session:" });
    const now = Date.now();
    const sessions = [];
    for (const [key, s] of rows) {
      if (!s || !s.user || s.user.code !== code || s.expiresAt < now) continue;
      const id = await this.sessionId(key.slice("session:".length));
      sessions.push({
        id,
        current: id === currentId,
        createdAt: s.createdAt || null,
        lastUsedAt: s.lastUsedAt || (s.expiresAt ? s.expiresAt - SESSION_TTL_MS : null),
        device: s.device || "Unknown device",
        ip: s.ip || "",
        country: s.country || "",
        region: s.region || "",
        city: s.city || "",
      });
    }
    sessions.sort((a, b) => Number(b.current) - Number(a.current) || (b.lastUsedAt || 0) - (a.lastUsedAt || 0));
    return { sessions };
  }

  // Ends other sessions for the same account. The current session can only be
  // ended with /api/logout, so a stolen token can't lock the owner out this way.
  async revokeSession({ tokenHash, id, others }) {
    const current = await this.ctx.storage.get("session:" + tokenHash);
    if (!current || !current.user) return { error: "Not logged in." };
    const code = current.user.code;
    const currentId = await this.sessionId(tokenHash);
    if (!others && (typeof id !== "string" || !/^[0-9a-f]{16}$/.test(id))) return { error: "Invalid session." };
    const rows = await this.ctx.storage.list({ prefix: "session:" });
    let revoked = 0;
    for (const [key, s] of rows) {
      if (!s || !s.user || s.user.code !== code) continue;
      const sid = await this.sessionId(key.slice("session:".length));
      if (sid === currentId) continue;
      if (!others && sid !== id) continue;
      await this.ctx.storage.delete(key);
      revoked++;
    }
    return { ok: true, revoked };
  }

  async bumpAttempts(usernameLower) {
    const key = "attempts:" + usernameLower;
    const now = Date.now();
    const owner = usernameLower === DEV_USERNAME;
    const max = owner ? DEV_MAX_ATTEMPTS : MAX_ATTEMPTS;
    const windowMs = owner ? DEV_ATTEMPT_WINDOW_MS : ATTEMPT_WINDOW_MS;
    let a = await this.ctx.storage.get(key);
    if (!a || a.resetAt < now) a = { count: 0, resetAt: now + windowMs };
    a.count++;
    await this.ctx.storage.put(key, a);
    return { blocked: owner ? a.count >= max : a.count > max };
  }

  async getAttempts(usernameLower) {
    const a = await this.ctx.storage.get("attempts:" + usernameLower);
    if (!a || a.resetAt <= Date.now()) return { blocked: false };
    const owner = usernameLower === DEV_USERNAME;
    const max = owner ? DEV_MAX_ATTEMPTS : MAX_ATTEMPTS;
    return { blocked: owner ? a.count >= max : a.count > max };
  }

  // Hourly housekeeping: drop expired sessions, tickets, stale presence and
  // old attempt counters so storage never grows without bound.
  async alarm() {
    const now = Date.now();
    // SQLite-backed Durable Objects accept at most 128 keys per delete call.
    const deleteKeys = async (keys) => {
      for (let i = 0; i < keys.length; i += 128) await this.ctx.storage.delete(keys.slice(i, i + 128));
    };
    const prune = async (prefix, keep) => {
      const rows = await this.ctx.storage.list({ prefix });
      const del = [];
      for (const [key, val] of rows) if (!keep(val, key, now)) del.push(key);
      if (del.length) await deleteKeys(del);
    };
    try {
      await prune("session:", (s, k, n) => s && s.expiresAt > n);
      await prune("ticket:", (t, k, n) => t && t.expiresAt > n);
      await prune("presence:", (p, k, n) => typeof p === "number" && n - p < 86400000);
      await prune("attempts:", (a, k, n) => a && a.resetAt > n - 86400000);
      await prune("devlog:", (e, k, n) => e && e.at && n - e.at < DEV_LOG_KEEP_MS);
      // Temp files: unfinished uploads expire after a day, finished ones after their TTL.
      const files = await this.ctx.storage.list({ prefix: "file:" });
      for (const [, meta] of files) {
        if (!meta || !meta.id) continue;
        const stale = meta.complete ? meta.expiresAt < now : meta.createdAt < now - 86400000;
        if (!stale) continue;
        try { await this.deleteFile(meta.id); }
        catch { /* one stuck file must not stop the rest of the sweep */ }
      }
      try { await this.mainRunCheck({ trigger: "alarm" }); } catch { /* a failed check must not stop the hourly sweep */ }
    } finally {
      // Always re-arm, even if something above failed.
      await this.ctx.storage.setAlarm(now + 3600 * 1000);
    }
  }

  // Removes a file's metadata and every chunk. Chunks are listed in small pages
  // (values are read by the KV API) and deleted at most 128 keys per call, so a
  // multi-GB file stays well inside the Durable Object memory budget.
  async deleteFile(id) {
    const prefix = "fchunk:" + id + ":";
    let start = prefix;
    let batch = ["file:" + id];
    while (true) {
      const rows = await this.ctx.storage.list({ prefix, start, limit: 32 });
      if (rows.size === 0) break;
      let last = "";
      for (const key of rows.keys()) { batch.push(key); last = key; }
      if (batch.length >= 128) {
        await this.ctx.storage.delete(batch);
        batch = [];
      }
      if (rows.size < 32) break;
      start = last + "\0";
    }
    if (batch.length) await this.ctx.storage.delete(batch);
  }

  async deleteSession(tokenHash) {
    await this.ctx.storage.delete("session:" + tokenHash);
    return { ok: true };
  }

  async createTicket({ ticketHash, user, expiresAt }) {
    await this.ctx.storage.put("ticket:" + ticketHash, { user, expiresAt });
    return { ok: true };
  }

  async consumeTicket(ticketHash) {
    return await this.ctx.storage.transaction(async (txn) => {
      const t = await txn.get("ticket:" + ticketHash);
      if (!t) return { user: null };
      await txn.delete("ticket:" + ticketHash);
      if (t.expiresAt < Date.now()) return { user: null };
      return { user: t.user };
    });
  }

  async clearAttempts(usernameLower) {
    await this.ctx.storage.delete("attempts:" + usernameLower);
    return { ok: true };
  }

  async createGroup({ owner }) {
    return await this.ctx.storage.transaction(async (txn) => {
      let code = null;
      for (let i = 0; i < 20 && !code; i++) {
        const candidate = randomCode(CODE_LEN);
        if (!(await txn.get("code:" + candidate)) && !(await txn.get("group:" + candidate))) code = candidate;
      }
      if (!code) return { error: "Could not allocate a code." };
      const group = { code, createdAt: Date.now(), owner: owner || null };
      await txn.put("group:" + code, group);
      return { group };
    });
  }

  async isMember({ group, code }) {
    return { member: !!(await this.ctx.storage.get("member:" + group + ":" + code)) };
  }

  async listMembers({ group }) {
    const rows = await this.ctx.storage.list({ prefix: "member:" + group + ":" });
    const members = [];
    for (const [key] of rows) {
      const code = key.slice(("member:" + group + ":").length);
      if (code === DEV_CODE) continue;
      const u = await this.getUserByCode(code);
      if (u) members.push({ code: u.code, username: u.username, avatar: u.avatar || "" });
    }
    members.sort((a, b) => a.username.localeCompare(b.username));
    return { members };
  }

  async removeMember({ group, code }) {
    if (code === DEV_CODE) return { error: "The developer account is not part of groups." };
    await this.ctx.storage.delete("member:" + group + ":" + code);
    await this.ctx.storage.put("removed:" + group + ":" + code, { at: Date.now() });
    return { ok: true };
  }

  async isRemoved({ group, code }) {
    return { removed: !!(await this.ctx.storage.get("removed:" + group + ":" + code)) };
  }

  async getGroup(code) {
    return { group: (await this.ctx.storage.get("group:" + code)) || null };
  }

  async setKey({ code, publicKey }) {
    const lower = await this.ctx.storage.get("code:" + code);
    if (!lower) return { error: "no user" };
    const user = await this.ctx.storage.get("user:" + lower);
    if (!user) return { error: "no user" };
    user.publicKey = publicKey;
    await this.ctx.storage.put("user:" + lower, user);
    return { ok: true };
  }

  async getUserByCode(code) {
    const lower = await this.ctx.storage.get("code:" + code);
    if (!lower) return null;
    return (await this.ctx.storage.get("user:" + lower)) || null;
  }

  async getProfile(code) {
    const u = await this.getUserByCode(code);
    if (!u) return { user: null };
    const bio = String(u.bio || "").replace(/[<>]/g, "");
    const displayName = u.role === "dev" ? ownerDisplayName(u) : (u.displayName || "");
    return { user: { code: u.code, username: u.username, bio, avatar: u.avatar || "", displayName } };
  }

  async setProfile({ code, bio, avatar, displayName }) {
    const u = await this.getUserByCode(code);
    if (!u) return { error: "no user" };
    if (bio !== undefined) u.bio = bio;
    if (avatar !== undefined) u.avatar = avatar;
    // Only the dev account may set a display name; it never changes the login username.
    if (displayName !== undefined && u.role === "dev") u.displayName = ownerDisplayName({ displayName });
    await this.ctx.storage.put("user:" + u.usernameLower, u);
    const profile = { code: u.code, username: u.username, bio: u.bio, avatar: u.avatar };
    if (u.role === "dev") profile.displayName = ownerDisplayName(u);
    else if (u.displayName !== undefined) profile.displayName = u.displayName;
    return { profile: profile };
  }

  async getMe({ code }) {
    const u = await this.getUserByCode(code);
    if (!u) return { user: null };
    const bio = String(u.bio || "").replace(/[<>]/g, "");
    const seen = (await this.ctx.storage.get("presence:" + code)) || 0;
    const out = {
      code: u.code,
      username: u.username,
      bio,
      avatar: u.avatar || "",
      joinedAt: u.createdAt || null,
      lastSeenAt: seen || null,
      settings: normalizeSettings(u.settings),
      blocked: Array.isArray(u.blocked) ? u.blocked : [],
      displayName: u.role === "dev" ? ownerDisplayName(u) : (u.displayName || ""),
    };
    if (u.role === "dev") out.developer = true;
    else {
      const ban = await this.activeBan("code:" + u.code);
      if (ban) out.banned = publicBan(ban);
    }
    return { user: out };
  }

  async getSettings({ code }) {
    const u = await this.getUserByCode(code);
    return { settings: normalizeSettings(u && u.settings) };
  }

  async updateSettings({ code, patch }) {
    const check = sanitizeSettingsPatch(patch);
    if (check.error) return { error: check.error };
    const u = await this.getUserByCode(code);
    if (!u) return { error: "no user" };
    const cur = normalizeSettings(u.settings);
    const next = {
      privacy: { ...cur.privacy, ...((check.value && check.value.privacy) || {}) },
      readReceipts: check.value && check.value.readReceipts !== undefined ? check.value.readReceipts : cur.readReceipts,
    };
    u.settings = next;
    await this.ctx.storage.put("user:" + u.usernameLower, u);
    return { settings: next };
  }

  async getPublicProfile({ viewer, code }) {
    const u = await this.getUserByCode(code);
    if (!u) return { user: null };
    return { user: await this.profileFor(viewer, u) };
  }

  async isApprovedContact(a, b) {
    if (!a || !b) return false;
    const c = await this.ctx.storage.get(this.contactKey(a, b));
    return !!(c && c.status === "approved");
  }

  // Viewer-aware profile: privacy preferences of the target are applied here,
  // never in the client, so hidden facts are not sent over the wire at all.
  async profileFor(viewer, u) {
    const st = normalizeSettings(u.settings);
    const self = viewer === u.code;
    const allow = async (field) => {
      const v = st.privacy[field] || "everyone";
      if (self || v === "everyone") return true;
      if (v === "nobody") return false;
      return this.isApprovedContact(viewer, u.code);
    };
    const seen = (await this.ctx.storage.get("presence:" + u.code)) || 0;
    const [online, lastSeen, photo, about] = await Promise.all([
      allow("online"),
      allow("lastSeen"),
      allow("profilePhoto"),
      allow("about"),
    ]);
    const out = {
      code: u.code,
      username: u.username,
      bio: about ? String(u.bio || "").replace(/[<>]/g, "") : null,
      avatar: photo ? u.avatar || "" : null,
      joinedAt: u.createdAt || null,
      online: online ? Date.now() - seen < ONLINE_WINDOW_MS : null,
      lastSeenAt: lastSeen && seen ? seen : null,
      publicKey: u.publicKey || null,
      displayName: u.displayName || "",
    };
    if (u.role === "dev") out.developer = true;
    else {
      const ban = await this.activeBan("code:" + u.code);
      if (ban) out.banned = publicBan(ban);
    }
    return out;
  }

  contactKey(a, b) {
    return "contact:" + [a, b].sort().join(":");
  }

  async getContact(a, b) {
    return { contact: (await this.ctx.storage.get(this.contactKey(a, b))) || null };
  }

  async isBlockedPair(a, b) {
    const ua = await this.getUserByCode(a);
    const ub = await this.getUserByCode(b);
    const blocked = !!(
      (ua && Array.isArray(ua.blocked) && ua.blocked.includes(b)) ||
      (ub && Array.isArray(ub.blocked) && ub.blocked.includes(a))
    );
    return { blocked };
  }

  async requestContact(from, to) {
    if ((await this.isBlockedPair(from, to)).blocked) return { blocked: true };
    const key = this.contactKey(from, to);
    const c = await this.ctx.storage.get(key);
    if (c && c.status === "approved") return { status: "approved" };
    if (c && c.status === "pending") return { status: "pending", requestedBy: c.requestedBy };
    const [a, b] = [from, to].sort();
    await this.ctx.storage.put(key, { a, b, status: "pending", requestedBy: from, at: Date.now() });
    const sender = await this.getUserByCode(from);
    this.notifyInbox(to, {
      type: "request",
      code: from,
      username: (sender && sender.username) || "",
      avatar: (sender && sender.avatar) || "",
      at: Date.now(),
    });
    return { status: "pending", requestedBy: from };
  }

  async approveContact(me, code) {
    const key = this.contactKey(me, code);
    const c = await this.ctx.storage.get(key);
    if (!c || c.status !== "pending") return { error: "No pending request." };
    if (c.requestedBy === me) return { error: "You can't approve your own request." };
    c.status = "approved";
    c.approvedAt = Date.now();
    await this.ctx.storage.put(key, c);
    const approver = await this.getUserByCode(me);
    this.notifyInbox(c.requestedBy, {
      type: "approved",
      code: me,
      username: (approver && approver.username) || "",
      avatar: (approver && approver.avatar) || "",
      at: Date.now(),
    });
    return { status: "approved" };
  }

  async denyContact(me, code) {
    const key = this.contactKey(me, code);
    const c = await this.ctx.storage.get(key);
    if (!c || c.status !== "pending" || c.requestedBy === me) return { error: "No pending request." };
    await this.ctx.storage.delete(key);
    const denier = await this.getUserByCode(me);
    this.notifyInbox(c.requestedBy, {
      type: "denied",
      code: me,
      username: (denier && denier.username) || "",
      at: Date.now(),
    });
    return { status: "denied" };
  }

  async listRequests(code) {
    const all = await this.ctx.storage.list({ prefix: "contact:" });
    const requests = [];
    for (const [, c] of all) {
      if (c && c.status === "pending" && c.requestedBy !== code && (c.a === code || c.b === code)) {
        const from = await this.getUserByCode(c.requestedBy);
        if (from) {
          requests.push({
            code: from.code,
            username: from.username,
            avatar: from.avatar || "",
            at: c.at,
          });
        }
      }
    }
    requests.sort((x, y) => (y.at || 0) - (x.at || 0));
    return { requests };
  }

  async blockUser(me, code) {
    const u = await this.getUserByCode(me);
    if (!u) return { error: "no user" };
    u.blocked = Array.isArray(u.blocked) ? u.blocked : [];
    if (!u.blocked.includes(code)) u.blocked.push(code);
    await this.ctx.storage.put("user:" + u.usernameLower, u);
    await this.ctx.storage.delete(this.contactKey(me, code));
    return { ok: true };
  }

  async unblockUser(me, code) {
    const u = await this.getUserByCode(me);
    if (!u) return { error: "no user" };
    u.blocked = (Array.isArray(u.blocked) ? u.blocked : []).filter((c) => c !== code);
    await this.ctx.storage.put("user:" + u.usernameLower, u);
    return { ok: true };
  }

  async getBlocked(code) {
    const u = await this.getUserByCode(code);
    return { blocked: u && Array.isArray(u.blocked) ? u.blocked : [] };
  }

  async deleteSessions(code, keepTokenHash) {
    const sessions = await this.ctx.storage.list({ prefix: "session:" });
    for (const [key, s] of sessions) {
      if (s.user && s.user.code === code && (!keepTokenHash || key !== "session:" + keepTokenHash)) {
        await this.ctx.storage.delete(key);
      }
    }
  }

  async setPresence({ code }) {
    await this.ctx.storage.put("presence:" + code, Date.now());
    return { ok: true };
  }

  async addMember({ group, code }) {
    if (code === DEV_CODE) return { error: "The developer account is not part of groups." };
    const key = "member:" + group + ":" + code;
    const removed = await this.ctx.storage.get("removed:" + group + ":" + code);
    if (removed) {
      // Re-adding a previously removed member clears the ban marker.
      await this.ctx.storage.delete("removed:" + group + ":" + code);
    }
    const existing = await this.ctx.storage.get(key);
    if (existing) return { at: existing.at };
    const at = Date.now();
    await this.ctx.storage.put(key, { at });
    return { at };
  }

  async setLastMsg({ room, at, from }) {
    await this.ctx.storage.put("last:" + room, { at, from });
    return { ok: true };
  }

  async markRead({ code, room, at }) {
    await this.ctx.storage.put("read:" + code + ":" + room, Number(at) || Date.now());
    return { ok: true };
  }

  async listConversations({ code }) {
    const now = Date.now();
    const list = [];

    const contacts = await this.ctx.storage.list({ prefix: "contact:" });
    for (const [, c] of contacts) {
      if (!c || c.status !== "approved" || (c.a !== code && c.b !== code)) continue;
      const other = c.a === code ? c.b : c.a;
      const u = await this.getUserByCode(other);
      if (!u) continue;
      const room = "dm:" + [code, other].sort().join(":");
      const last = (await this.ctx.storage.get("last:" + room)) || null;
      const readAt = (await this.ctx.storage.get("read:" + code + ":" + room)) || 0;
      const prof = await this.profileFor(code, u);
      list.push({
        type: "dm",
        room,
        code: other,
        username: u.username,
        avatar: prof.avatar === null ? "" : prof.avatar,
        joinedAt: prof.joinedAt,
        lastAt: last ? last.at : 0,
        unread: !!(last && last.at > readAt && last.from !== code),
        online: prof.online === true,
        onlineHidden: prof.online === null,
        lastSeenAt: prof.lastSeenAt,
      });
    }

    const members = await this.ctx.storage.list({ prefix: "member:" });
    const seenGroups = new Set();
    for (const [key] of members) {
      const rest = key.slice("member:".length);
      const idx = rest.indexOf(":");
      const group = rest.slice(0, idx);
      const member = rest.slice(idx + 1);
      if (member !== code || seenGroups.has(group)) continue;
      seenGroups.add(group);
      const grp = await this.ctx.storage.get("group:" + group);
      if (!grp) continue;
      const room = "group:" + group;
      const last = (await this.ctx.storage.get("last:" + room)) || null;
      const readAt = (await this.ctx.storage.get("read:" + code + ":" + room)) || 0;
      list.push({
        type: "group",
        room,
        code: group,
        username: "Group " + group.slice(0, 3) + "-" + group.slice(3),
        avatar: "il-rainbow",
        joinedAt: grp.createdAt || null,
        lastAt: last ? last.at : 0,
        unread: !!(last && last.at > readAt && last.from !== code),
        online: false,
        onlineHidden: false,
        lastSeenAt: null,
      });
    }

    list.sort((x, y) => y.lastAt - x.lastAt);
    return { conversations: list };
  }

  async changePassword({ code, salt, hash, iterations, keepTokenHash }) {
    const u = await this.getUserByCode(code);
    if (!u) return { error: "no user" };
    u.salt = salt;
    u.hash = hash;
    u.iterations = iterations;
    await this.ctx.storage.put("user:" + u.usernameLower, u);
    await this.deleteSessions(code, keepTokenHash);
    return { ok: true };
  }

  // ---- developer account ----
  async createDev({ username, usernameLower, code, salt, hash, iterations }) {
    return await this.ctx.storage.transaction(async (txn) => {
      if (await txn.get("user:" + usernameLower)) return { error: "Developer account already exists." };
      if (await txn.get("code:" + code)) return { error: "Code clash. Try again." };
      const user = {
        code, username, usernameLower, salt, hash, iterations,
        avatar: "in-d", role: "dev", displayName: DEV_DISPLAY_NAME_DEFAULT, createdAt: Date.now(),
      };
      await txn.put("user:" + usernameLower, user);
      await txn.put("code:" + code, usernameLower);
      return { user: publicUser(user) };
    });
  }

  // ---- feedback ----
  adminFeedback(f) {
    const signedCode = f.sender && /^[A-Z0-9]{6}$/.test(f.sender.code || "") && f.sender.code !== DEV_CODE;
    return {
      id: f.id, type: f.type, message: f.message, area: f.area || "", browser: f.browser || "",
      contact: f.contact || "", page: f.page || "", sender: f.sender || null,
      at: f.at || 0, status: f.status || "open", reply: f.reply || null,
      canBan: !!(signedCode || /^[0-9a-f]{32}$/.test(f.ipHash || "")),
      jarvis: f.jarvis || null,
    };
  }

  senderFeedback(f) {
    return { id: f.id, type: f.type, status: f.status || "open", at: f.at || 0, reply: f.reply || null };
  }

  async feedbackCreate({ record }) {
    if (!record || !FEEDBACK_ID_RE.test(String(record.id || ""))) return { error: "bad id" };
    const key = "feedback:" + record.id;
    if (await this.ctx.storage.get(key)) return { error: "exists" };
    await this.ctx.storage.put(key, record);
    return { ok: true };
  }

  async feedbackList() {
    const rows = await this.ctx.storage.list({ prefix: "feedback:" });
    const feedback = [];
    for (const [, f] of rows) {
      if (!f || !f.id) continue;
      const out = this.adminFeedback(f);
      const b = await this.banCheck({ code: f.sender && f.sender.code, ipHash: f.ipHash });
      out.banned = !!(b && b.banned);
      out.banUntil = b && b.banned ? b.ban.until || 0 : 0;
      out.banKey = f.sender && /^[A-Z0-9]{6}$/.test(f.sender.code || "") && f.sender.code !== DEV_CODE
        ? "code:" + f.sender.code
        : (/^[0-9a-f]{32}$/.test(f.ipHash || "") ? "ip:" + f.ipHash : "");
      feedback.push(out);
    }
    feedback.sort((a, b) => (b.at || 0) - (a.at || 0));
    return { feedback };
  }

  async feedbackByReceipt({ receiptHash }) {
    const want = String(receiptHash || "");
    if (!want) return { feedback: null };
    const rows = await this.ctx.storage.list({ prefix: "feedback:" });
    for (const [, f] of rows) {
      if (f && f.receiptHash && safeEqualText(f.receiptHash, want)) {
        const out = this.senderFeedback(f);
        out.message = f.message;
        return { feedback: out };
      }
    }
    return { feedback: null };
  }

  async feedbackSeen({ receiptHash }) {
    const want = String(receiptHash || "");
    if (!want) return { ok: true };
    const rows = await this.ctx.storage.list({ prefix: "feedback:" });
    for (const [key, f] of rows) {
      if (f && f.receiptHash && safeEqualText(f.receiptHash, want)) {
        if (f.reply && !f.reply.seenAt) {
          f.reply.seenAt = Date.now();
          await this.ctx.storage.put(key, f);
        }
        return { ok: true };
      }
    }
    return { ok: true };
  }

  async feedbackMine({ code }) {
    const rows = await this.ctx.storage.list({ prefix: "feedback:" });
    const feedback = [];
    for (const [, f] of rows) {
      if (f && f.id && f.sender && f.sender.code === code) {
        const out = this.senderFeedback(f);
        out.message = f.message;
        feedback.push(out);
      }
    }
    feedback.sort((a, b) => (b.at || 0) - (a.at || 0));
    return { feedback };
  }

  async feedbackReply({ id, reply, status }) {
    const key = "feedback:" + id;
    const f = await this.ctx.storage.get(key);
    if (!f) return { error: "No such message." };
    f.reply = reply;
    f.status = FEEDBACK_STATUSES.has(status) ? status : "answered";
    f.answeredAt = Date.now();
    if (reply && reply.by === "jarvis") {
      f.jarvis = { at: Number(reply.at) || f.answeredAt, action: "replied", auto: true, topic: reply.topic || "", priority: reply.priority || "" };
    }
    await this.ctx.storage.put(key, f);
    return { feedback: this.adminFeedback(f) };
  }

  // Records what Jarvis decided when it did not auto-reply (held for spam or
  // handed to the owner), so the owner's inbox shows it next to the message.
  async feedbackJarvisSet({ id, jarvis }) {
    const key = "feedback:" + id;
    const f = await this.ctx.storage.get(key);
    if (!f) return { error: "No such message." };
    if (f.reply) return { feedback: this.adminFeedback(f) };
    f.jarvis = jarvis && typeof jarvis === "object" ? jarvis : null;
    await this.ctx.storage.put(key, f);
    return { feedback: this.adminFeedback(f) };
  }

  async feedbackStatus({ id, status }) {
    const key = "feedback:" + id;
    const f = await this.ctx.storage.get(key);
    if (!f) return { error: "No such message." };
    f.status = status;
    await this.ctx.storage.put(key, f);
    return { feedback: this.adminFeedback(f) };
  }

  async feedbackDelete({ id }) {
    const key = "feedback:" + id;
    if (!(await this.ctx.storage.get(key))) return { error: "No such message." };
    await this.ctx.storage.delete(key);
    return { ok: true };
  }
  async feedbackGet({ id }) {
    const f = await this.ctx.storage.get("feedback:" + id);
    if (!f || !f.id) return { feedback: null };
    const out = this.adminFeedback(f);
    out.ipHash = f.ipHash || "";
    return { feedback: out };
  }
  // ---- moderation: feedback bans and account bans ----
  // One-way connection/device hashes are linked to an account when it signs
  // up, signs in, uses the app or sends feedback. Ban records capture those
  // hashes so a ban can also cover new accounts from the same fingerprints.
  async fingerprintsFor(code) {
    const ips = new Set();
    const devs = new Set();
    const acct = await this.ctx.storage.get("acctconn:" + code);
    if (acct) {
      for (const e of acct.ips || []) if (e && HASH_RE.test(e.h || "")) ips.add(e.h);
      for (const e of acct.devs || []) if (e && HASH_RE.test(e.h || "")) devs.add(e.h);
    }
    const rows = await this.ctx.storage.list({ prefix: "feedback:" });
    for (const [, f] of rows) {
      if (!f || !f.sender || f.sender.code !== code) continue;
      if (HASH_RE.test(f.ipHash || "")) ips.add(f.ipHash);
      if (HASH_RE.test(f.deviceHash || "")) devs.add(f.deviceHash);
    }
    return { ips: [...ips].slice(0, 32), devs: [...devs].slice(0, 16) };
  }
  async connRecord({ code, ipHash, deviceHash }) {
    code = String(code || "");
    if (!/^[A-Z0-9]{6}$/.test(code) || code === DEV_CODE) return { ok: false };
    const ipOk = HASH_RE.test(String(ipHash || ""));
    const devOk = HASH_RE.test(String(deviceHash || ""));
    if (!ipOk && !devOk) return { ok: false };
    const now = Date.now();
    return await this.ctx.storage.transaction(async (txn) => {
      const acctKey = "acctconn:" + code;
      const acct = (await txn.get(acctKey)) || { code, ips: [], devs: [], at: 0 };
      if (!Array.isArray(acct.ips)) acct.ips = [];
      if (!Array.isArray(acct.devs)) acct.devs = [];
      let changed = false;
      const add = (list, h, cap) => {
        if (!h) return false;
        if (list.some((e) => e && e.h === h)) return false;
        list.push({ h, at: now });
        list.sort((a, b) => (b.at || 0) - (a.at || 0));
        if (list.length > cap) list.length = cap;
        return true;
      };
      if (ipOk && add(acct.ips, ipHash, CONN_MAX_IPS)) changed = true;
      if (devOk && add(acct.devs, deviceHash, CONN_MAX_DEVS)) changed = true;
      const stale = now - (acct.at || 0) > CONN_TOUCH_MS;
      if (!changed && !stale) return { ok: true, skipped: true };
      acct.at = now;
      await txn.put(acctKey, acct);
      const link = async (prefix, h) => {
        if (!h) return;
        const key = prefix + h;
        const rec = (await txn.get(key)) || { h, accounts: [] };
        if (!Array.isArray(rec.accounts)) rec.accounts = [];
        const found = rec.accounts.find((a) => a && a.code === code);
        if (found) {
          found.last = now;
          if (!found.first) found.first = now;
        } else {
          rec.accounts.push({ code, first: now, last: now });
          rec.accounts.sort((a, b) => (b.last || 0) - (a.last || 0));
          if (rec.accounts.length > CONN_INDEX_MAX) rec.accounts.length = CONN_INDEX_MAX;
        }
        await txn.put(key, rec);
      };
      if (ipOk) await link("conn:", ipHash);
      if (devOk) await link("dev:", deviceHash);
      return { ok: true };
    });
  }
  // Called before a new account is created: true while any active ban carries
  // the request's IP or device hash. Expired ban records are pruned here too.
  async signupBlocked({ ipHash, deviceHash }) {
    const rows = await this.ctx.storage.list({ prefix: "ban:" });
    const now = Date.now();
    const ipOk = HASH_RE.test(String(ipHash || ""));
    const devOk = HASH_RE.test(String(deviceHash || ""));
    for (const [k, b] of rows) {
      if (!b || !b.key) continue;
      if (b.until && b.until <= now) {
        await this.ctx.storage.delete(k);
        continue;
      }
      const key = String(b.key);
      // Backfill bans created before fingerprint tracking, so they also block
      // new signups from the banned account without waiting for banList.
      if (key.startsWith("code:") && !Array.isArray(b.ipHashes)) {
        const fp = await this.fingerprintsFor(key.slice(5));
        b.ipHashes = fp.ips;
        b.deviceHashes = fp.devs;
        await this.ctx.storage.put(k, b);
      }
      if (ipOk) {
        if (key.startsWith("ip:") && key.slice(3) === ipHash) return { blocked: true };
        if (Array.isArray(b.ipHashes) && b.ipHashes.includes(ipHash)) return { blocked: true };
      }
      if (devOk && Array.isArray(b.deviceHashes) && b.deviceHashes.includes(deviceHash)) return { blocked: true };
    }
    return { blocked: false };
  }
  // Accounts that share a connection or device fingerprint with a ban (trace
  // view for the owner only). The banned account itself is left out.
  async banLinks(b) {
    const seen = new Map();
    const addAccounts = (rec, kind) => {
      if (!rec || !Array.isArray(rec.accounts)) return;
      for (const a of rec.accounts) {
        if (!a || !/^[A-Z0-9]{6}$/.test(a.code || "")) continue;
        if (b.key === "code:" + a.code) continue;
        let item = seen.get(a.code);
        if (!item) { item = { code: a.code, shared: [] }; seen.set(a.code, item); }
        if (!item.shared.includes(kind)) item.shared.push(kind);
      }
    };
    for (const h of (Array.isArray(b.ipHashes) ? b.ipHashes : [])) {
      if (HASH_RE.test(h)) addAccounts(await this.ctx.storage.get("conn:" + h), "ip");
    }
    for (const h of (Array.isArray(b.deviceHashes) ? b.deviceHashes : [])) {
      if (HASH_RE.test(h)) addAccounts(await this.ctx.storage.get("dev:" + h), "device");
    }
    const links = [];
    for (const [code] of seen) {
      const u = await this.getUserByCode(code);
      if (!u) continue;
      const ban = await this.activeBan("code:" + code);
      links.push({ code, username: u.username || "user", banned: !!ban, shared: seen.get(code).shared });
    }
    links.sort((a, b) => (Number(b.banned) - Number(a.banned)) || String(a.username).localeCompare(String(b.username)));
    return links.slice(0, 30);
  }
  async banList() {
    const rows = await this.ctx.storage.list({ prefix: "ban:" });
    const now = Date.now();
    const bans = [];
    for (const [key, b] of rows) {
      if (!b || !b.key) continue;
      if (b.until && b.until <= now) {
        await this.ctx.storage.delete(key);
        continue;
      }
      // One-time backfill for code bans created before fingerprint tracking.
      if (String(b.key).startsWith("code:") && !Array.isArray(b.ipHashes)) {
        const fp = await this.fingerprintsFor(String(b.key).slice(5));
        b.ipHashes = fp.ips;
        b.deviceHashes = fp.devs;
        await this.ctx.storage.put(key, b);
      }
      const links = await this.banLinks(b);
      bans.push(Object.assign({}, b, {
        ipCount: Array.isArray(b.ipHashes) ? b.ipHashes.length : 0,
        deviceCount: Array.isArray(b.deviceHashes) ? b.deviceHashes.length : 0,
        linked: links,
      }));
    }
    bans.sort((a, b) => (b.at || 0) - (a.at || 0));
    return { bans };
  }
  // Returns a live ban stored under "ban:<key>", deleting it when expired.
  async activeBan(key) {
    const b = await this.ctx.storage.get("ban:" + key);
    if (!b) return null;
    if (b.until && b.until <= Date.now()) {
      await this.ctx.storage.delete("ban:" + key);
      return null;
    }
    return b;
  }
  async banCheck({ code, ipHash }) {
    const now = Date.now();
    const keys = [];
    if (code && /^[A-Z0-9]{6}$/.test(code)) keys.push("code:" + code);
    if (ipHash && /^[0-9a-f]{32}$/.test(ipHash)) keys.push("ip:" + ipHash);
    for (const key of keys) {
      const b = await this.activeBan(key);
      if (b) return { banned: true, ban: b };
    }
    // A signed-in sender's ban also covers anonymous submissions from the
    // same connection (the ban carries that sender's ipHash). Other signed-in
    // accounts on a shared connection are not affected by someone else's
    // code ban - only anonymous requests fall back to the connection hash.
    if (!code && ipHash && HASH_RE.test(ipHash)) {
      const rows = await this.ctx.storage.list({ prefix: "ban:code:" });
      for (const [key, b] of rows) {
        if (!b) continue;
        const matches = b.ipHash === ipHash || (Array.isArray(b.ipHashes) && b.ipHashes.includes(ipHash));
        if (!matches) continue;
        if (b.until && b.until <= now) {
          await this.ctx.storage.delete(key);
          continue;
        }
        return { banned: true, ban: b };
      }
    }
    return { banned: false };
  }
  async banAdd({ ban }) {
    if (!ban || !BAN_KEY_RE.test(String(ban.key || ""))) return { error: "bad key" };
    const key = "ban:" + ban.key;
    const rows = await this.ctx.storage.list({ prefix: "ban:" });
    const now = Date.now();
    for (const [k, b] of rows) {
      if (b && b.until && b.until <= now) await this.ctx.storage.delete(k);
    }
    if (!rows.has(key) && rows.size >= BAN_MAX) return { error: "too many" };
    // Capture every connection/device hash known for this ban so new accounts
    // from the same fingerprints can be blocked while the ban is active.
    let ipHashes = Array.isArray(ban.ipHashes) ? ban.ipHashes.filter((h) => HASH_RE.test(String(h || ""))) : [];
    let deviceHashes = Array.isArray(ban.deviceHashes) ? ban.deviceHashes.filter((h) => HASH_RE.test(String(h || ""))) : [];
    if (String(ban.key).startsWith("code:")) {
      const fp = await this.fingerprintsFor(String(ban.key).slice(5));
      ipHashes = [...new Set([...ipHashes, ...fp.ips])];
      deviceHashes = [...new Set([...deviceHashes, ...fp.devs])];
    } else if (String(ban.key).startsWith("ip:")) {
      ipHashes = [...new Set([...ipHashes, String(ban.key).slice(3)])];
    }
    const out = {
      key: ban.key,
      label: ban.label || "",
      ipHash: HASH_RE.test(ban.ipHash || "") ? ban.ipHash : "",
      ipHashes,
      deviceHashes,
      reason: ban.reason || "",
      at: ban.at || now,
      until: Number(ban.until) > 0 ? Number(ban.until) : 0,
    };
    const prev = rows.get(key);
    if (prev && (!prev.until || prev.until > now) && out.until !== 0 && (!prev.until || prev.until > out.until)) {
      // Never shorten or downgrade an active ban.
      return { ok: true, ban: prev, kept: true };
    }
    await this.ctx.storage.put(key, out);
    return { ok: true, ban: out };
  }
  async banRemove({ key }) {
    await this.ctx.storage.delete("ban:" + key);
    return { ok: true };
  }
  // ---- moderation: chat reports (owner-only plaintext excerpts) ----
  reportOut(r) {
    return {
      id: r.id, kind: r.kind === "group" ? "group" : "dm", target: r.target || "",
      peer: r.peer || "", group: r.group || "", reporter: r.reporter || null,
      messages: Array.isArray(r.messages) ? r.messages : [], at: r.at || 0, status: r.status || "open",
      category: r.category || "other", explanation: r.explanation || "", jarvis: r.jarvis || null,
      verified: r.verified === true, verifyNote: r.verifyNote || "",
    };
  }
  async reportJarvisSet({ id, jarvis, status, category }) {
    const key = "report:" + id;
    const r = await this.ctx.storage.get(key);
    if (!r) return { error: "No such report." };
    if (jarvis && typeof jarvis === "object") r.jarvis = jarvis;
    if (category && JARVIS_CATEGORY_KEYS.has(category)) r.category = category;
    if (REPORT_STATUSES.has(status)) r.status = status;
    await this.ctx.storage.put(key, r);
    return { report: this.reportOut(r) };
  }

  // ---- Afterburner Jarvis: live switches + activity log ----
  async jarvisConfig() {
    const c = await this.ctx.storage.get("jarvis:config");
    const days = c ? Number(c.spamDays) : NaN;
    return {
      config: {
        bans: c ? c.bans !== false : JARVIS_DEFAULT_CONFIG.bans,
        suggestions: c ? c.suggestions !== false : JARVIS_DEFAULT_CONFIG.suggestions,
        bugs: c ? c.bugs !== false : JARVIS_DEFAULT_CONFIG.bugs,
        spamDays: Number.isInteger(days) && days >= 1 && days <= JARVIS_SPAM_DAYS_MAX ? days : JARVIS_DEFAULT_CONFIG.spamDays,
        updatedAt: c && c.updatedAt ? c.updatedAt : 0,
      },
    };
  }
  async jarvisSetConfig({ config }) {
    const c = config && typeof config === "object" ? config : {};
    const prev = (await this.jarvisConfig()).config;
    const days = Number(c.spamDays);
    const out = {
      bans: typeof c.bans === "boolean" ? c.bans : prev.bans,
      suggestions: typeof c.suggestions === "boolean" ? c.suggestions : prev.suggestions,
      bugs: typeof c.bugs === "boolean" ? c.bugs : prev.bugs,
      spamDays: Number.isInteger(days) && days >= 1 && days <= JARVIS_SPAM_DAYS_MAX ? days : prev.spamDays,
      updatedAt: Date.now(),
    };
    await this.ctx.storage.put("jarvis:config", out);
    return { config: out };
  }
  async jarvisLogAdd({ entry }) {
    if (!entry || typeof entry !== "object") return { error: "bad entry" };
    const log = await this.ctx.storage.get("jarvis:log");
    const list = Array.isArray(log) ? log : [];
    const out = {
      at: Number(entry.at) || Date.now(),
      area: cleanText(entry.area, 20),
      action: cleanText(entry.action, 24),
      bot: "jarvis",
    };
    for (const k of ["target", "verdict", "category", "categoryLabel", "summary", "topic", "priority", "reportId", "feedbackId"]) {
      if (entry[k] !== undefined && entry[k] !== null && entry[k] !== "") {
        out[k] = cleanText(entry[k], k === "summary" ? 240 : 100);
      }
    }
    if (typeof entry.confidence === "number" && isFinite(entry.confidence)) out.confidence = Math.round(entry.confidence * 100) / 100;
    if (typeof entry.until === "number" && isFinite(entry.until)) out.until = entry.until;
    list.unshift(out);
    await this.ctx.storage.put("jarvis:log", list.slice(0, JARVIS_LOG_MAX));
    return { ok: true };
  }
  async jarvisLogList() {
    const log = await this.ctx.storage.get("jarvis:log");
    return { log: Array.isArray(log) ? log : [] };
  }

  // ---- Afterburner Main Bot: supervisor of Jarvis and future bots ----
  async mainConfig() {
    const c = await this.ctx.storage.get("main:config");
    return {
      config: {
        enabled: c ? c.enabled !== false : MAIN_DEFAULT_CONFIG.enabled,
        autoFix: c ? c.autoFix !== false : MAIN_DEFAULT_CONFIG.autoFix,
        learn: c ? c.learn !== false : MAIN_DEFAULT_CONFIG.learn,
        monitor: c ? c.monitor !== false : MAIN_DEFAULT_CONFIG.monitor,
        bans: c ? c.bans !== false : MAIN_DEFAULT_CONFIG.bans,
        suggestions: c ? c.suggestions !== false : MAIN_DEFAULT_CONFIG.suggestions,
        bugs: c ? c.bugs !== false : MAIN_DEFAULT_CONFIG.bugs,
        updatedAt: c && c.updatedAt ? c.updatedAt : 0,
      },
    };
  }
  async mainSetConfig({ config }) {
    const prev = (await this.mainConfig()).config;
    const c = config && typeof config === "object" ? config : {};
    const out = {
      enabled: typeof c.enabled === "boolean" ? c.enabled : prev.enabled,
      autoFix: typeof c.autoFix === "boolean" ? c.autoFix : prev.autoFix,
      learn: typeof c.learn === "boolean" ? c.learn : prev.learn,
      monitor: typeof c.monitor === "boolean" ? c.monitor : prev.monitor,
      bans: typeof c.bans === "boolean" ? c.bans : prev.bans,
      suggestions: typeof c.suggestions === "boolean" ? c.suggestions : prev.suggestions,
      bugs: typeof c.bugs === "boolean" ? c.bugs : prev.bugs,
      updatedAt: Date.now(),
    };
    await this.ctx.storage.put("main:config", out);
    return { config: out };
  }
  async mainLogList() {
    const log = await this.ctx.storage.get("main:log");
    return Array.isArray(log) ? log : [];
  }
  async mainLogAdd({ entry }) {
    if (!entry || typeof entry !== "object") return { error: "bad entry" };
    const list = await this.mainLogList();
    const out = {
      at: Number(entry.at) || Date.now(),
      action: cleanText(entry.action, 24) || "note",
      summary: cleanText(entry.summary, 240),
    };
    for (const k of ["target", "trigger", "bot", "topic"]) {
      if (entry[k] !== undefined && entry[k] !== null && entry[k] !== "") out[k] = cleanText(entry[k], 100);
    }
    list.unshift(out);
    await this.ctx.storage.put("main:log", list.slice(0, MAIN_LOG_MAX));
    return { ok: true };
  }
  async mainRulesRaw() {
    const r = await this.ctx.storage.get(MAIN_RULES_KEY);
    return Array.isArray(r) ? r : [];
  }
  async mainRulesList() {
    return this.mainRulesRaw();
  }
  // Add or replace the learned rule for one (category, keyword) pair. A newer
  // instruction on the same pair replaces the action instead of piling up
  // contradictory rules.
  async mainRuleUpsert({ rule }) {
    const src = rule && typeof rule === "object" ? rule : {};
    const category = JARVIS_CATEGORY_KEYS.has(src.category) ? src.category : "other";
    const keyword = String(src.keyword || "").toLowerCase().replace(/\s+/g, " ").trim().slice(0, 40);
    const action = ["permanent", "timed", "manual", "dismiss"].includes(src.action) ? src.action : "manual";
    const days = action === "timed" ? Math.min(365, Math.max(1, Math.round(Number(src.days) || 7))) : 0;
    const note = cleanText(src.note, 160);
    const source = ["owner", "owner-wrong", "owner-right", "owner-else", "main"].includes(src.source) ? src.source : "owner";
    const bot = cleanText(src.bot, 20) || "jarvis";
    const list = await this.mainRulesRaw();
    const now = Date.now();
    let found = null;
    for (const r of list) {
      if (r && r.category === category && (r.keyword || "") === keyword && (r.bot || "jarvis") === bot) { found = r; break; }
    }
    if (found) {
      found.action = action; found.days = days; found.note = note; found.source = source;
      found.at = now; found.active = true;
    } else {
      found = { id: "rule" + randomHex(6), at: now, bot, category, keyword, action, days, note, source, active: true, hits: 0, lastHitAt: 0 };
      list.unshift(found);
    }
    list.sort((a, b) => (b.at || 0) - (a.at || 0));
    await this.ctx.storage.put(MAIN_RULES_KEY, list.slice(0, MAIN_RULE_MAX));
    return { rule: found };
  }
  async mainRuleDelete({ id }) {
    const rid = String(id || "");
    const list = await this.mainRulesRaw();
    const next = list.filter((r) => r && r.id !== rid);
    if (next.length === list.length) return { error: "No such rule." };
    await this.ctx.storage.put(MAIN_RULES_KEY, next);
    return { ok: true };
  }
  // Pick the learned rule Jarvis should consult for a report: the newest
  // active keyword rule whose keyword appears in the text, else the newest
  // active category-wide rule. Returns null when nothing is learned yet.
  async mainRuleMatch({ category, sample }) {
    const list = await this.mainRulesRaw();
    const text = String(sample || "").toLowerCase();
    let kw = null;
    for (const r of list) {
      if (!r || r.active === false || (r.bot || "jarvis") !== "jarvis" || !r.keyword) continue;
      if (text.includes(r.keyword) && (!kw || r.keyword.length > kw.keyword.length)) kw = r;
    }
    if (kw) return { rule: kw };
    for (const r of list) {
      if (!r || r.active === false || (r.bot || "jarvis") !== "jarvis" || r.category !== category || r.keyword) continue;
      return { rule: r };
    }
    return { rule: null };
  }
  async mainRuleHit({ id }) {
    const list = await this.mainRulesRaw();
    const r = list.find((x) => x && x.id === id);
    if (!r) return { error: "No such rule." };
    r.hits = (Number(r.hits) || 0) + 1;
    r.lastHitAt = Date.now();
    await this.ctx.storage.put(MAIN_RULES_KEY, list);
    return { ok: true };
  }
  async mainBanLogRaw() {
    const l = await this.ctx.storage.get("main:banlog");
    return Array.isArray(l) ? l : [];
  }
  async mainBanLogAdd({ entry }) {
    if (!entry || typeof entry !== "object") return { error: "bad entry" };
    const list = await this.mainBanLogRaw();
    const str = (v, n) => cleanText(v, n);
    const out = {
      id: "ban" + randomHex(6),
      at: Number(entry.at) || Date.now(),
      banAt: Number(entry.banAt) || Number(entry.at) || Date.now(),
      reportId: str(entry.reportId, 40),
      banKey: str(entry.banKey, 80),
      targetLabel: str(entry.targetLabel, 100),
      category: JARVIS_CATEGORY_KEYS.has(entry.category) ? entry.category : "other",
      categoryLabel: str(entry.categoryLabel, 60) || "Other",
      bot: str(entry.bot, 20) || "jarvis",
      source: str(entry.source, 20) || "jarvis",
      action: ["banned_permanent", "banned_timed"].includes(entry.action) ? entry.action : "banned_timed",
      permanent: entry.action === "banned_permanent",
      until: Number(entry.until) || 0,
      days: Number(entry.days) || 0,
      verdict: str(entry.verdict, 10),
      confidence: typeof entry.confidence === "number" ? Math.round(entry.confidence * 100) / 100 : 0,
      reason: str(entry.reason, 200),
      evidenceSummary: str(entry.evidenceSummary, 300),
      evidence: Array.isArray(entry.evidence) ? entry.evidence.slice(0, 6).map((x) => str(x, 160)) : [],
      note: str(entry.note, 240),
      ruleId: str(entry.ruleId, 30),
      reporter: str(entry.reporter, 60),
      review: null,
      fixes: [],
    };
    list.unshift(out);
    await this.ctx.storage.put("main:banlog", list.slice(0, MAIN_BANLOG_MAX));
    return { entry: out };
  }
  async mainBanLogList() {
    return { bans: await this.mainBanLogRaw() };
  }
  // The owner grades one bot ban: "It did right", "It did wrong", or
  // "Something else" plus a free-text instruction. The Main Bot applies the
  // instruction (unban, make permanent, shorten to N days), teaches Jarvis a
  // rule for next time, and records the fix on the ban card.
  async mainReviewBan({ id, verdict, text }) {
    if (!["right", "wrong", "else"].includes(verdict)) return { error: "Say whether the bot was right, wrong, or something else." };
    const list = await this.mainBanLogRaw();
    const rec = list.find((r) => r && r.id === String(id || ""));
    if (!rec) return { error: "No such ban record." };
    const cfg = (await this.mainConfig()).config;
    const note = cleanText(text, 200);
    if (verdict === "else" && note.length < 2) return { error: "Tell the Main Bot what it should do instead." };
    const now = Date.now();
    const fixes = [];
    rec.review = { verdict, text: verdict === "else" ? note : "", at: now };
    rec.updatedAt = now;
    const logFix = (f) => {
      fixes.push(f);
      try { this.notifyInbox(DEV_CODE, { type: "main-action", at: f.at, action: f.action, target: rec.targetLabel || rec.id, summary: f.summary, banId: rec.id }); } catch { /* optional */ }
    };
    const banActive = async () => {
      if (!rec.banKey) return false;
      const b = await this.ctx.storage.get("ban:" + rec.banKey);
      return !!(b && (b.at || 0) === rec.banAt && (!b.until || b.until > now));
    };

    if (verdict === "right") {
      if (cfg.learn) {
        const r = await this.mainRuleUpsert({ rule: {
          category: rec.category, keyword: "", bot: rec.bot || "jarvis",
          action: rec.action === "banned_permanent" ? "permanent" : "timed",
          days: rec.action === "banned_timed" ? (rec.days || 0) : 0,
          note: "Confirmed after review", source: "owner-right",
        } });
        logFix({ action: "learn_rule", at: now, summary: "Learned: " + mainRuleActionLabel(r.rule) + "." });
      }
    } else if (verdict === "wrong") {
      if (cfg.autoFix && await banActive()) {
        await this.ctx.storage.delete("ban:" + rec.banKey);
        rec.action = "unbanned"; rec.until = 0; rec.permanent = false; rec.banAt = 0;
        logFix({ action: "unban", at: now, summary: "Lifted the ban on " + (rec.targetLabel || rec.banKey) + "." });
      }
      if (cfg.learn) {
        const r = await this.mainRuleUpsert({ rule: {
          category: rec.category, keyword: "", bot: rec.bot || "jarvis",
          action: "manual", days: 0, note: "Owner said the bot was wrong", source: "owner-wrong",
        } });
        logFix({ action: "learn_rule", at: now, summary: "Learned: " + mainRuleActionLabel(r.rule) + "." });
      }
    } else {
      const inst = mainParseInstruction(note, rec.category);
      if (!inst) return { error: "Couldn't tell what to change. Try e.g. \"make these people permanently banned\" or \"unban them, it was fine\"." };
      const cat = inst.category;
      if (cfg.learn) {
        const r = await this.mainRuleUpsert({ rule: {
          category: cat, keyword: inst.keyword, bot: rec.bot || "jarvis",
          action: inst.action, days: inst.days, note, source: "owner-else",
        } });
        logFix({ action: "learn_rule", at: now, summary: "Learned: " + mainRuleActionLabel(r.rule) + (inst.keyword ? " when messages mention \"" + inst.keyword + "\"" : "") + "." });
      }
      const recText = [rec.evidenceSummary || "", (rec.evidence || []).join(" "), rec.reason || ""].join(" ").toLowerCase();
      const kwHit = inst.keyword ? recText.includes(inst.keyword) : true;
      const applies = kwHit && (cat === rec.category || (inst.keyword && kwHit));
      if (applies && cfg.autoFix) {
        if (inst.action === "dismiss" || inst.action === "manual") {
          if (await banActive()) {
            await this.ctx.storage.delete("ban:" + rec.banKey);
            logFix({ action: "unban", at: now, summary: "Lifted the ban on " + (rec.targetLabel || rec.banKey) + "." });
          }
          rec.banAt = 0; rec.until = 0; rec.permanent = false;
          rec.action = inst.action === "dismiss" ? "unbanned" : "manual";
        } else if (inst.action === "permanent") {
          if (rec.action !== "banned_permanent" || !(await banActive())) {
            const why = ("Owner instruction: " + note + " (report " + (rec.reportId || rec.id) + ").").slice(0, 200);
            const br = await this.banAdd({ ban: { key: rec.banKey, label: rec.targetLabel, reason: why, at: now, until: 0 } });
            if (br && br.ok) {
              rec.action = "banned_permanent"; rec.permanent = true; rec.until = 0; rec.days = 0; rec.banAt = now; rec.reason = why;
              logFix({ action: "ban_permanent", at: now, summary: "Permanently banned " + (rec.targetLabel || rec.banKey) + "." });
            }
          }
        } else if (inst.action === "timed") {
          const days = Number(inst.days) > 0 ? Math.min(365, Number(inst.days)) : 7;
          const until = now + days * 86400000;
          if (rec.action !== "banned_timed" || rec.days !== days || !(await banActive())) {
            const why = ("Owner instruction: " + note + " (report " + (rec.reportId || rec.id) + ").").slice(0, 200);
            const br = await this.banAdd({ ban: { key: rec.banKey, label: rec.targetLabel, reason: why, at: now, until } });
            if (br && br.ok && !br.kept) {
              rec.action = "banned_timed"; rec.permanent = false; rec.until = until; rec.days = days; rec.banAt = now; rec.reason = why;
              logFix({ action: "ban_timed", at: now, summary: "Banned " + (rec.targetLabel || rec.banKey) + " for " + days + " day" + (days === 1 ? "" : "s") + "." });
            }
          }
        }
      }
    }
    rec.fixes = Array.isArray(rec.fixes) ? rec.fixes : [];
    for (const f of fixes) rec.fixes.push(f);
    // Auto-fixes applied by a review (lifting or changing the ban itself) are
    // marked on the record so the owner can see the Main Bot repaired it, and
    // written to the Main Bot log like any other self-fix.
    const stateFix = fixes.find((f) => f.action === "unban" || f.action === "ban_permanent" || f.action === "ban_timed");
    if (stateFix) rec.autoFixed = { at: now, action: stateFix.action, via: "review" };
    for (const f of fixes) {
      await this.mainLogAdd({
        entry: {
          at: f.at, action: f.action === "unban" ? "unban" : f.action, target: rec.targetLabel || rec.id,
          summary: f.summary, trigger: "review", bot: "main",
        },
      });
    }
    await this.ctx.storage.put("main:banlog", list);
    try { await this.mainRunCheck({ trigger: "review" }); } catch { /* monitor is best effort here */ }
    return { review: rec, fixes };
  }
  // Main Bot monitor: runs hourly from alarm(), after each owner review and on
  // demand. (1) two "wrong" grades in a category with no manual rule teach a
  // manual rule; (2) bans created after a manual/dismiss rule are lifted when
  // auto-fix is on; (3) two "right" grades confirm a category rule. Every fix
  // is written to the Main Bot activity log. Returns {skipped} when switched off.
  async mainRunCheck({ trigger } = {}) {
    const cfg = (await this.mainConfig()).config;
    if (!cfg.enabled) return { skipped: true };
    if (trigger === "alarm" && !cfg.monitor) return { skipped: true };
    const now = Date.now();
    const since = now - 30 * 86400000;
    const list = await this.mainBanLogRaw();
    const fixes = [];
    const logFix = (f) => {
      fixes.push(f);
      try { this.notifyInbox(DEV_CODE, { type: "main-action", at: f.at, action: f.action, target: f.target || "Main Bot", summary: f.summary, banId: f.banId || "" }); } catch { /* optional */ }
    };
    const hasRule = (rules, category, keyword, actions) => rules.some((r) => r && r.active !== false && r.category === category && (r.keyword || "") === (keyword || "") && (!actions || actions.includes(r.action)));

    if (cfg.learn) {
      // (1) repeated "wrong" grades -> hand that category to the owner.
      const wrong = {};
      for (const r of list) {
        if (r && r.review && r.review.verdict === "wrong" && r.review.at >= since) wrong[r.category] = (wrong[r.category] || 0) + 1;
      }
      let rules = await this.mainRulesRaw();
      for (const cat of Object.keys(wrong)) {
        if (wrong[cat] < 2 || hasRule(rules, cat, "", ["manual", "dismiss"])) continue;
        const rr = await this.mainRuleUpsert({ rule: {
          category: cat, keyword: "", bot: "jarvis", action: "manual", days: 0,
          note: "Auto-learned: owner marked " + wrong[cat] + " bans wrong", source: "main",
        } });
        logFix({ action: "learn_rule", at: now, target: "Jarvis", summary: "Auto-learned: " + mainRuleActionLabel(rr.rule) + " after " + wrong[cat] + " wrong reviews." });
        rules = await this.mainRulesRaw();
      }
      // (3) repeated "right" grades -> confirm a category rule.
      const right = {};
      for (const r of list) {
        if (r && r.review && r.review.verdict === "right" && r.review.at >= since) {
          const k = r.category + "|" + (r.action === "banned_permanent" ? "permanent" : "timed");
          right[k] = (right[k] || 0) + 1;
        }
      }
      for (const k of Object.keys(right)) {
        const [cat, act] = k.split("|");
        if (right[k] < 2 || hasRule(rules, cat, "", null)) continue;
        const rr = await this.mainRuleUpsert({ rule: {
          category: cat, keyword: "", bot: "jarvis", action: act, days: 0,
          note: "Auto-learned: owner confirmed " + right[k] + " bans", source: "main",
        } });
        logFix({ action: "learn_rule", at: now, target: "Jarvis", summary: "Auto-learned: " + mainRuleActionLabel(rr.rule) + " after " + right[k] + " confirmed reviews." });
        rules = await this.mainRulesRaw();
      }
    }

    // (2) sweep bans made after a manual/dismiss rule and lift them.
    const rules = await this.mainRulesRaw();
    let changed = false;
    for (const rule of (cfg.bans === false ? [] : rules)) {
      if (!rule || rule.active === false || rule.keyword) continue;
      if (rule.action !== "manual" && rule.action !== "dismiss") continue;
      for (const rec of list) {
        if (!rec || rec.category !== rule.category) continue;
        if ((rec.at || rec.banAt || 0) <= (rule.at || 0)) continue;
        if (rec.review && rec.review.at) continue;
        if (rec.autoFixed) continue;
        if (rec.action !== "banned_permanent" && rec.action !== "banned_timed") continue;
        const ban = rec.banKey ? await this.ctx.storage.get("ban:" + rec.banKey) : null;
        const active = !!(ban && (ban.at || 0) === rec.banAt && (!ban.until || ban.until > now));
        if (!active) continue;
        if (!cfg.autoFix) continue;
        await this.ctx.storage.delete("ban:" + rec.banKey);
        rec.autoFixed = { at: now, ruleId: rule.id, action: "unban" };
        rec.action = "unbanned";
        rec.fixes = Array.isArray(rec.fixes) ? rec.fixes : [];
        rec.fixes.push({ action: "auto_unban", at: now, summary: "Main Bot auto-lifted this ban under the owner-taught " + (rule.action === "manual" ? "hand-to-owner" : "dismiss") + " rule for " + (rec.categoryLabel || rec.category) + "." });
        logFix({ action: "fix_unban", at: now, target: rec.targetLabel || rec.banKey || rec.id, banId: rec.id, summary: "Auto-lifted " + (rec.targetLabel || rec.banKey) + "'s " + (rec.categoryLabel || rec.category) + " ban (taught rule said " + (rule.action === "manual" ? "ask the owner" : "dismiss") + ")." });
        changed = true;
      }
    }
    if (changed) await this.ctx.storage.put("main:banlog", list);
    await this.ctx.storage.put("main:lastRun", { at: now, trigger: cleanText(trigger, 20) || "manual", fixes: fixes.length });
    await this.ctx.storage.put("main:area", { bans: cfg.bans !== false, suggestions: cfg.suggestions !== false, bugs: cfg.bugs !== false, at: now });
    for (const f of fixes) {
      await this.mainLogAdd({ entry: { at: f.at, action: f.action, target: f.target || "Jarvis", summary: f.summary, trigger: cleanText(trigger, 20) || "manual", bot: "main" } });
    }
    return { ranAt: now, trigger: cleanText(trigger, 20) || "manual", fixes };
  }
  async mainSnapshot() {
    const config = (await this.mainConfig()).config;
    const log = await this.mainLogList();
    const rules = await this.mainRulesRaw();
    const bans = await this.mainBanLogRaw();
    const jarvisLog = await this.ctx.storage.get("jarvis:log");
    const lastRun = (await this.ctx.storage.get("main:lastRun")) || null;
    const right = bans.filter((b) => b.review && b.review.verdict === "right").length;
    const wrong = bans.filter((b) => b.review && b.review.verdict === "wrong").length;
    const other = bans.filter((b) => b.review && b.review.verdict === "else").length;
    const stats = {
      bans: bans.length,
      bannedPermanent: bans.filter((b) => b.action === "banned_permanent").length,
      bannedTimed: bans.filter((b) => b.action === "banned_timed").length,
      reviewed: right + wrong + other,
      right, wrong, other,
      accuracy: right + wrong > 0 ? Math.round((right / (right + wrong)) * 100) : null,
      rules: rules.filter((r) => r && r.active !== false).length,
      autoFixed: bans.filter((b) => b.autoFixed).length,
      fixes: bans.reduce((n, b) => n + (Array.isArray(b.fixes) ? b.fixes.length : 0), 0),
      monitoredBots: MAIN_BOT_REGISTRY.length,
      jarvisEvents: Array.isArray(jarvisLog) ? jarvisLog.length : 0,
    };
    const bots = MAIN_BOT_REGISTRY.map((b) => {
      const mine = bans.filter((x) => (x.bot || "jarvis") === b.id);
      const jl = (Array.isArray(jarvisLog) ? jarvisLog : []).filter((e) => e && e.bot === b.id);
      return {
        ...b,
        bans: mine.length,
        right: mine.filter((x) => x.review && x.review.verdict === "right").length,
        wrong: mine.filter((x) => x.review && x.review.verdict === "wrong").length,
        other: mine.filter((x) => x.review && x.review.verdict === "else").length,
        events: b.id === "jarvis" ? stats.jarvisEvents : jl.length,
        lastActiveAt: (jl[0] && jl[0].at) || lastRun && lastRun.at || 0,
        status: b.id === "jarvis" ? "supervised" : "planned",
      };
    });
    return { config, stats, rules, log, bans, bots, state: { lastRun, monitored: MAIN_BOT_REGISTRY.length } };
  }
  // ---- Garbage/spam guard for the bug and suggestion forms ----
  // Strikes are tracked per signed-in code, or per one-way IP hash for
  // anonymous visitors, and lapse after 30 days. The first hit is only a
  // warning; repeat hits climb the ban ladder (garbageLadderDays).
  async feedbackGuard({ code, ipHash, text, label }) {
    const res = looksLikeGarbage(text);
    if (!res.garbage) return { garbage: false };
    const c = String(code || "");
    const h = HASH_RE.test(String(ipHash || "")) ? String(ipHash) : "";
    const key = /^[A-Z0-9]{6}$/.test(c) ? "code:" + c : (h ? "ip:" + h : "");
    if (!BAN_KEY_RE.test(key)) return { garbage: false };
    const now = Date.now();
    const who = cleanText(label, 80) || "visitor";
    const storeKey = "fbguard:" + key;
    const prev = await this.ctx.storage.get(storeKey);
    const fresh = prev && (now - (prev.at || 0)) < 30 * 86400000;
    const strike = (fresh ? (Number(prev.strike) || 0) : 0) + 1;
    await this.ctx.storage.put(storeKey, { strike, at: now, label: who });
    const days = garbageLadderDays(strike, res.severe);
    const what = "It looks like random characters rather than a real bug or suggestion, so it wasn't sent.";
    if (strike <= 1) {
      await this.mainLogAdd({ entry: {
        at: now, action: "warn", target: who, bot: "main", trigger: "guard",
        summary: "Warned for random characters in a feedback form (strike 1).",
      } });
      return {
        garbage: true, banned: false, strike, days: 0,
        message: what + " This is a warning only. " + garbageNextSentence(strike, res.severe) + " Please write a real bug report or suggestion.",
      };
    }
    const permanent = days <= 0;
    const until = permanent ? 0 : now + days * 86400000;
    const reason = "Posting spam or random characters in the bug and suggestion forms (repeat offence " + strike + ").";
    const br = await this.banAdd({ ban: { key, label: who, reason, at: now, until, ipHash: key.startsWith("ip:") ? h : "" } });
    if (br && br.ok) {
      await this.mainLogAdd({ entry: {
        at: now, action: permanent ? "ban_permanent" : "ban_timed", target: who, bot: "main", trigger: "guard",
        summary: (permanent ? "Permanently banned " : "Banned for " + days + " day" + (days === 1 ? "" : "s") + " ") +
          "for repeated random-character feedback (strike " + strike + ").",
      } });
    }
    return {
      garbage: true, banned: !!(br && br.ok), strike, days: permanent ? 0 : days, until,
      message: br && br.ok ? banMessage({ reason, until }) : what + " " + garbageNextSentence(strike, res.severe),
    };
  }
  // ---- Owner-only chat with the bots ----
  // Conversation history is kept per bot in the Registry, capped, owner only.
  async botChatList({ bot } = {}) {
    const b = String(bot || "") === "jarvis" ? "jarvis" : "main";
    const raw = await this.ctx.storage.get("botchat:" + b);
    return { bot: b, messages: Array.isArray(raw) ? raw : [] };
  }
  async mainChatSummary(topics) {
    const now = Date.now();
    const parts = [];
    if (topics.has("suggestions") || topics.has("bugs")) {
      const rows = await this.ctx.storage.list({ prefix: "feedback:" });
      const fb = [];
      for (const [, f] of rows) if (f && f.id && f.message) fb.push(f);
      fb.sort((a, b) => (b.at || 0) - (a.at || 0));
      for (const [kind, type] of [["suggestions", "suggestion"], ["bugs", "bug"]]) {
        if (!topics.has(kind)) continue;
        const all = fb.filter((f) => f.type === type);
        if (!all.length) { parts.push("No " + kind + " yet."); continue; }
        const open = all.filter((f) => (f.status || "open") === "open");
        const lines = all.slice(0, 4).map((f, i) => (i + 1) + ") " + cleanText(f.message, 110) + (f.status && f.status !== "open" ? " [" + f.status + "]" : ""));
        parts.push(kind.charAt(0).toUpperCase() + kind.slice(1) + ": " + all.length + " total, " + open.length + " open. Most recent: " + lines.join(" "));
      }
    }
    if (topics.has("bans")) {
      const snap = await this.mainSnapshot();
      const bans = snap.bans || [];
      if (!bans.length) {
        parts.push("No bot bans in the log yet.");
      } else {
        const active = bans.filter((b) => b.action === "banned_permanent" || (b.action === "banned_timed" && (!b.until || b.until > now)));
        const catLabel = (cat) => (JARVIS_CATEGORIES[cat] ? JARVIS_CATEGORIES[cat].label : "Other");
        const lines = bans.slice(0, 4).map((b) => {
          const act = b.action === "banned_permanent" ? "permanent ban"
            : b.action === "banned_timed" ? (Number(b.days) || 0) + "-day ban"
            : b.action === "unbanned" ? "ban lifted" : b.action === "manual" ? "handed to you" : (b.action || "ban");
          return (b.targetLabel || b.banKey || "unknown") + " (" + catLabel(b.category) + ", " + act + ")";
        });
        parts.push("Bot bans: " + bans.length + " logged, " + active.length + " active. Latest: " + lines.join("; ") + ".");
      }
    }
    if (topics.has("reports")) {
      const rows = await this.ctx.storage.list({ prefix: "report:" });
      const reports = [];
      for (const [, r] of rows) if (r && r.id) reports.push(this.reportOut(r));
      reports.sort((a, b) => (b.at || 0) - (a.at || 0));
      if (!reports.length) {
        parts.push("No chat reports yet.");
      } else {
        const open = reports.filter((r) => (r.status || "open") === "open");
        const lines = reports.slice(0, 4).map((r, i) => (i + 1) + ") " + (r.kind === "group" ? "group" : "direct") + " " + cleanText(r.category || "other", 20) +
          (r.explanation ? ": " + cleanText(r.explanation, 90) : "") + " [" + (r.status || "open") + "]");
        parts.push("Chat reports: " + reports.length + " total, " + open.length + " open. Most recent: " + lines.join(" "));
      }
    }
    return parts.join(" ") || "Nothing to summarize yet.";
  }

  async mainBotChat({ bot, message }) {
    const b = String(bot || "") === "jarvis" ? "jarvis" : "main";
    const text = cleanText(message, 500);
    if (text.length < 2) return { error: "Type a message first." };
    const raw = await this.ctx.storage.get("botchat:" + b);
    const msgs = Array.isArray(raw) ? raw : [];
    const now = Date.now();
    msgs.push({ id: "msg" + randomHex(6), from: "you", text, at: now });
    let reply = "";
    const snap = await this.mainSnapshot();
    const cfg = snap.config || {};
    const stats = snap.stats || {};
    const lower = text.toLowerCase();
    const catLabel = (cat) => (JARVIS_CATEGORIES[cat] ? JARVIS_CATEGORIES[cat].label : "Other");

    const topics = new Set();
    if (/\bsuggest(?:ion|ions|ing|ed|s)?\b/.test(lower)) topics.add("suggestions");
    if (/\bbugs?\b/.test(lower)) topics.add("bugs");
    if (/\bbans?\b|\bbanned\b|\bban\s+(?:log|list)\b/.test(lower)) topics.add("bans");
    if (/\breports?\b/.test(lower) && !topics.has("bugs")) topics.add("reports");
    const wantsSummary = /\b(?:summar\w*|digest|overview|show|list|what(?:'s| is| are| was| were)?|how many|any|recent|latest|tell me|give me|read)\b/.test(lower);
    const asks = /\b(?:what|which|who|when|where|why|how|any|show|list|tell|give|summar\w*|digest|overview|recent|latest)\b/.test(lower);
    const inst = mainParseInstruction(text, "other");
    const ruleish = !!inst && !asks;
    const doSummary = topics.size > 0 && wantsSummary;

    if (b === "jarvis" && doSummary) {
      reply = await this.mainChatSummary(topics);
    } else if (b === "jarvis") {
      const jc = (await this.jarvisConfig()).config || {};
      const on = (k) => (jc[k] === false ? "off" : "on");
      reply = "Jarvis here. My switches: bans " + on("bans") + ", suggestions " + on("suggestions") + ", bugs " + on("bugs") +
        ". Bans I issued so far: " + (stats.bans || 0) + ", reviewed by the owner: " + (stats.reviewed || 0) +
        " (right " + (stats.right || 0) + ", wrong " + (stats.wrong || 0) + ")." +
        (cfg.enabled ? " Afterburner Main Bot supervises me: auto-fix " + (cfg.autoFix !== false ? "on" : "off") +
          ", learning " + (cfg.learn !== false ? "on" : "off") + "." : " Afterburner Main Bot is switched off right now.") +
        " I only act on reports through my switches; I never see private chats beyond what is reported to me.";
    } else if (/\b(?:run|do|start)\s+(?:a\s+|the\s+)?check\b|\bcheck\s+now\b/.test(lower)) {
      if (!cfg.enabled) {
        reply = "I'm switched off right now, so I didn't run a check. Turn me on in the Main bot tab first.";
      } else {
        const r = await this.mainRunCheck({ trigger: "manual" });
        const n = r && Array.isArray(r.fixes) ? r.fixes.length : 0;
        await this.mainLogAdd({ entry: { at: now, action: "chat_check", bot: "main", trigger: "chat", summary: "Owner asked for a check from chat: " + n + " change" + (n === 1 ? "" : "s") + "." } });
        reply = "Check done. " + (n ? "I made " + n + " change" + (n === 1 ? "" : "s") + ": " + r.fixes.map((f) => f.summary).join(" ") : "Nothing needed fixing.");
      }
    } else if (/\b(?:status|report|summary|how are you|accuracy|stats?)\b/.test(lower) && mainParseInstruction(text, "") === null) {
      reply = "Status: I'm " + (cfg.enabled ? "on" : "off") + ". Bans in the log: " + (stats.bans || 0) +
        " (permanent " + (stats.bannedPermanent || 0) + ", timed " + (stats.bannedTimed || 0) + "). Reviewed: " + (stats.reviewed || 0) +
        " - right " + (stats.right || 0) + ", wrong " + (stats.wrong || 0) + ", something else " + (stats.other || 0) +
        (stats.accuracy != null ? " (accuracy " + stats.accuracy + "%)" : "") +
        ". Learned rules: " + (stats.rules || 0) + ". Auto-fixed after review: " + (stats.autoFixed || 0) + ".";
    } else if (doSummary && !ruleish) {
      reply = await this.mainChatSummary(topics);
    } else {
      const siteAnswer = !inst ? mainSiteKnowledge(text) : "";
      if (siteAnswer) {
        reply = siteAnswer + " (I only know what the public Afterburner pages say - I won't share personal, network or security details.)";
      } else if (!inst && MAIN_SENSITIVE_RE.test(text)) {
        reply = "I can't share personal details, network or IP addresses, credentials or security internals. I can only answer from the public Afterburner pages - accounts, codes, groups, encryption, reporting or the Terms.";
      } else if (!inst) {
        reply = "I'm Afterburner Main Bot, the supervisor of Jarvis. Tell me what to do and I'll save it as a rule, e.g. " +
          "\"ban people who say 'free nitro' permanently\", \"manual review for spam\", \"ignore links\" or \"dismiss scams\". " +
          "You can also ask me about the Afterburner website - accounts, codes, groups, encryption, reporting or the Terms - " +
          "or ask for \"status\", say \"run check\", or ask me to summarize suggestions, bug reports, chat reports or bans.";
      } else if (!cfg.enabled) {
        reply = "I'm switched off right now, so I won't change rules. Turn me on in the Main bot tab first.";
      } else {
        const r = await this.mainRuleUpsert({ rule: {
          category: inst.category, keyword: inst.keyword, bot: "jarvis",
          action: inst.action, days: inst.days, note: "From chat: " + text.slice(0, 160), source: "main",
        } });
        const scope = inst.keyword
          ? " when a message mentions \"" + inst.keyword + "\""
          : (inst.category === "other" && r.rule.category === "other" && r.rule.keyword ? " when a message mentions \"" + r.rule.keyword + "\"" : " for " + catLabel(inst.category));
        reply = "Learned: " + mainRuleActionLabel(r.rule) + scope + ". Jarvis will follow this rule from now on; every ban still goes to the Ban log for your review.";
        await this.mainLogAdd({ entry: { at: now, action: "learn_rule", bot: "main", trigger: "chat", summary: "Learned from chat: " + mainRuleActionLabel(r.rule) + scope + "." } });
      }
    }
    msgs.push({ id: "msg" + randomHex(6), from: "bot", text: reply, at: now + 1 });
    const trimmed = msgs.slice(-60);
    await this.ctx.storage.put("botchat:" + b, trimmed);
    return { reply, messages: trimmed };
  }
  async reportCreate({ record }) {
    if (!record || !REPORT_ID_RE.test(String(record.id || ""))) return { error: "bad id" };
    const key = "report:" + record.id;
    if (await this.ctx.storage.get(key)) return { error: "exists" };
    await this.ctx.storage.put(key, record);
    return { ok: true };
  }
  async reportList() {
    const rows = await this.ctx.storage.list({ prefix: "report:" });
    const reports = [];
    for (const [, r] of rows) if (r && r.id) reports.push(this.reportOut(r));
    reports.sort((a, b) => (b.at || 0) - (a.at || 0));
    return { reports };
  }
  async reportUpdate({ id, status }) {
    const key = "report:" + id;
    const r = await this.ctx.storage.get(key);
    if (!r) return { error: "No such report." };
    r.status = REPORT_STATUSES.has(status) ? status : "open";
    await this.ctx.storage.put(key, r);
    return { report: this.reportOut(r) };
  }
  async reportDelete({ id }) {
    const key = "report:" + id;
    if (!(await this.ctx.storage.get(key))) return { error: "No such report." };
    await this.ctx.storage.delete(key);
    return { ok: true };
  }

  // ---- temp file storage (dev only) ----
  chunkKey(id, index) {
    return "fchunk:" + id + ":" + String(index).padStart(4, "0");
  }

  fileOut(meta) {
    return {
      id: meta.id, name: meta.name, size: meta.size, type: meta.type, chunks: meta.chunks,
      complete: !!meta.complete, createdAt: meta.createdAt || 0, expiresAt: meta.expiresAt || 0,
    };
  }

  async fileList() {
    const rows = await this.ctx.storage.list({ prefix: "file:" });
    const files = [];
    let used = 0;
    for (const [, meta] of rows) {
      if (!meta || !meta.id) continue;
      used += Number(meta.size) || 0;
      files.push(this.fileOut(meta));
    }
    files.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
    return { files, used };
  }

  async fileMeta({ id }) {
    const meta = await this.ctx.storage.get("file:" + id);
    return { file: meta ? this.fileOut(meta) : null };
  }

  async fileBegin({ meta }) {
    if (!meta || !FILE_ID_RE.test(String(meta.id || ""))) return { error: "Invalid file." };
    const size = Number(meta.size);
    return await this.ctx.storage.transaction(async (txn) => {
      const rows = await txn.list({ prefix: "file:" });
      let used = 0;
      for (const [, m] of rows) {
        if (!m || !m.id) continue;
        if (m.id === meta.id) return { error: "Upload id clash. Try again." };
        used += Number(m.size) || 0;
      }
      if (size > DEV_FILE_MAX) return { error: "File is too large.", full: false };
      if (used + size > DEV_STORE_MAX) return { error: "Storage is full. Delete some files first.", full: true };
      const rec = {
        id: meta.id,
        name: String(meta.name || "file").slice(0, 120),
        size,
        type: String(meta.type || "application/octet-stream").slice(0, 80),
        chunks: Number(meta.chunks) || 0,
        received: 0,
        complete: false,
        createdAt: Date.now(),
        expiresAt: Date.now() + DEV_FILE_TTL_MS,
      };
      await txn.put("file:" + rec.id, rec);
      return { ok: true, file: this.fileOut(rec) };
    });
  }

  async fileChunk({ id, index, data }) {
    if (!FILE_ID_RE.test(String(id || ""))) return { error: "Invalid file." };
    return await this.ctx.storage.transaction(async (txn) => {
      const meta = await txn.get("file:" + id);
      if (!meta) return { error: "Upload not started.", status: 404 };
      if (meta.complete) return { error: "Upload already finished." };
      const i = Number(index);
      if (!Number.isInteger(i) || i < 0 || i >= meta.chunks) return { error: "Invalid chunk index." };
      if (typeof data !== "string" || data.length > DEV_FILE_CHUNK_B64_MAX) return { error: "Chunk too large.", status: 413 };
      const expected = i === meta.chunks - 1 ? meta.size - DEV_FILE_CHUNK * i : DEV_FILE_CHUNK;
      if (bytesFromB64(data).length !== expected) return { error: "Chunk size mismatch." };
      const key = this.chunkKey(id, i);
      const already = await txn.get(key);
      await txn.put(key, data);
      // Count received chunks in the metadata so finishing a multi-GB file never
      // has to list (and load) every stored chunk just to know they are all there.
      if (already == null) {
        meta.received = (Number(meta.received) || 0) + 1;
        await txn.put("file:" + id, meta);
      }
      return { ok: true };
    });
  }

  async fileFinish({ id }) {
    if (!FILE_ID_RE.test(String(id || ""))) return { error: "Invalid file." };
    const key = "file:" + id;
    const meta = await this.ctx.storage.get(key);
    if (!meta) return { error: "Upload not started." };
    if (!meta.complete) {
      let got = meta.received;
      if (got == null) {
        // Uploads started before the counter existed: count keys in small pages.
        got = 0;
        const prefix = "fchunk:" + id + ":";
        let start = prefix;
        while (true) {
          const rows = await this.ctx.storage.list({ prefix, start, limit: 64 });
          got += rows.size;
          if (rows.size < 64) break;
          start = [...rows.keys()].pop() + "\0";
        }
      }
      if (Number(got) !== meta.chunks) return { error: "Some parts are missing. Upload the file again." };
      meta.complete = true;
      meta.completedAt = Date.now();
      await this.ctx.storage.put(key, meta);
    }
    return { ok: true, file: this.fileOut(meta) };
  }

  async fileGet({ id, from, count }) {
    if (!FILE_ID_RE.test(String(id || ""))) return { error: "Invalid file." };
    const meta = await this.ctx.storage.get("file:" + id);
    if (!meta) return { error: "File not found." };
    const start = Math.max(0, Number(from) || 0);
    const n = Math.min(16, Math.max(1, Number(count) || 1));
    const keys = [];
    for (let i = start; i < Math.min(meta.chunks, start + n); i++) keys.push(this.chunkKey(id, i));
    const vals = await Promise.all(keys.map((k) => this.ctx.storage.get(k)));
    return { chunks: vals.map((v) => (v == null ? null : v)) };
  }

  async fileDelete({ id }) {
    if (!FILE_ID_RE.test(String(id || ""))) return { error: "Invalid file." };
    if (!(await this.ctx.storage.get("file:" + id))) return { error: "File not found." };
    await this.deleteFile(id);
    return { ok: true };
  }

  // ---- owner login log (dev only) ----
  async devLogAdd({ entry }) {
    if (!entry || typeof entry !== "object") return { error: "Invalid log entry." };
    const at = Number(entry.at) || Date.now();
    const rec = { at, ok: !!entry.ok };
    for (const f of DEV_LOG_FIELDS) {
      rec[f] = cleanText(entry[f] == null ? "" : String(entry[f]), f === "ip" ? 64 : 120);
    }
    // Time-ordered key so the log stays sorted without a separate index.
    await this.ctx.storage.put("devlog:" + String(at).padStart(15, "0") + ":" + randomHex(3), rec);
    const rows = await this.ctx.storage.list({ prefix: "devlog:" });
    if (rows.size > DEV_LOG_MAX) {
      const extra = rows.size - DEV_LOG_MAX;
      const del = [];
      let n = 0;
      for (const key of rows.keys()) { if (n++ >= extra) break; del.push(key); }
      if (del.length) await this.ctx.storage.delete(del);
    }
    return { ok: true };
  }

  async devLogList() {
    const rows = await this.ctx.storage.list({ prefix: "devlog:" });
    const logs = [];
    for (const [, v] of rows) if (v && v.at) logs.push(v);
    logs.reverse(); // newest first
    return { logs };
  }
}

export class ChatRoom {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.rate = new Map(); // socket -> recent message timestamps
    this.callRate = new Map(); // socket -> recent call-signal timestamps
    this.typingAt = new Map(); // socket -> last typing broadcast
    this.settingsCache = new Map(); // code -> { s, at } for privacy settings
  }

  // Privacy settings, cached for a few seconds per room instance.
  async settingsOf(code) {
    if (!code) return null;
    const hit = this.settingsCache.get(code);
    const now = Date.now();
    if (hit && now - hit.at < 3000) return hit.s;
    let s = null;
    try {
      s = (await this.registryOp("getSettings", { code })).settings || null;
    } catch {
      s = null;
    }
    this.settingsCache.set(code, { s, at: now });
    return s;
  }

  // Read-receipt preference: false means this user's receipts are not sent or shown.
  async receiptsAllowed(code) {
    if (!code) return true;
    const s = await this.settingsOf(code);
    return !s || s.readReceipts !== false;
  }

  async filteredCursors(prefix) {
    const all = await this.cursors(prefix);
    const out = {};
    for (const c of Object.keys(all)) {
      if (await this.receiptsAllowed(c)) out[c] = all[c];
    }
    return out;
  }

  async broadcastReceipt(obj) {
    const data = JSON.stringify(obj);
    for (const other of this.ctx.getWebSockets()) {
      const a = other.deserializeAttachment() || {};
      if (!(await this.receiptsAllowed(a.code))) continue;
      try {
        other.send(data);
      } catch {
        // socket already gone
      }
    }
  }

  // Daily housekeeping: a room keeps at most 5000 messages; older ones go.
  async alarm() {
    const rows = await this.ctx.storage.list({ prefix: "m:" });
    const keys = [...rows.keys()];
    if (keys.length > 5000) {
      await this.ctx.storage.delete(keys.slice(0, keys.length - 5000));
    }
    // drop reactions whose message no longer exists
    const orphans = [];
    for (const [k] of await this.ctx.storage.list({ prefix: "r:" })) {
      const rest = k.slice(2), i = rest.lastIndexOf(":");
      if (i < 0 || !(await this.ctx.storage.get(rest.slice(0, i)))) orphans.push(k);
    }
    if (orphans.length) await this.ctx.storage.delete(orphans);
    await this.ctx.storage.setAlarm(Date.now() + 24 * 3600 * 1000);
  }

  async fetch(request) {
    // make sure the daily prune actually starts (the alarm re-arms itself after that)
    if ((await this.ctx.storage.getAlarm()) === null) {
      await this.ctx.storage.setAlarm(Date.now() + 24 * 3600 * 1000);
    }
    if (new URL(request.url).pathname === "/verify-report" && request.method === "POST") {
      let data = null;
      try { data = await request.json(); } catch { data = null; }
      return json(await this.verifyReport(data));
    }
    if (request.headers.get("X-Wipe")) {
      for (const sock of this.ctx.getWebSockets()) {
        try { sock.close(4000, "reset"); } catch { /* gone */ }
      }
      await this.ctx.storage.deleteAll();
      this.rate.clear();
      this.callRate.clear();
      this.typingAt.clear();
      this.settingsCache.clear();
      return new Response("ok");
    }
    const kickCode = request.headers.get("X-Kick-Code");
    if (kickCode) {
      for (const sock of this.ctx.getWebSockets()) {
        const a = sock.deserializeAttachment() || {};
        if (a.code === kickCode) {
          try {
            sock.send(JSON.stringify({ type: "error", error: "You were removed from this group." }));
            sock.close(1000, "removed");
          } catch {
            // already closed
          }
        }
      }
      return new Response("ok");
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const user = {
      code: request.headers.get("X-User-Code") || "",
      name: request.headers.get("X-Username") || "anon",
      avatar: request.headers.get("X-Avatar") || "",
      peer: request.headers.get("X-Peer-Code") || "",
      room: request.headers.get("X-Room-Id") || "",
      joinedAt: Number(request.headers.get("X-Joined-At") || 0),
    };
    server.serializeAttachment(user);
    this.ctx.acceptWebSocket(server);

    if (user.peer && user.peer !== user.code) {
      const status = await this.pairStatus(user.code, user.peer);
      if (status !== "approved") {
        server.send(JSON.stringify({ type: "pending", status: status }));
        await this.broadcastPresence();
        return new Response(null, { status: 101, webSocket: client });
      }
    }
    server.send(JSON.stringify({ type: "history", messages: await this.recent(user), reactions: await this.reactions(), now: Date.now() }));
    const viewerReceipts = await this.receiptsAllowed(user.code);
    server.send(JSON.stringify({
      type: "status",
      delivered: viewerReceipts ? await this.filteredCursors("delivered:") : {},
      seen: viewerReceipts ? await this.filteredCursors("seen:") : {},
    }));
    // If someone rang while this user was away, ring again (within the ring
    // window) or report it as a missed call so it shows up in the chat.
    try { await this.deliverPendingCall(server, user); } catch { /* non-fatal */ }
    await this.broadcastPresence();

    return new Response(null, { status: 101, webSocket: client });
  }

  async cursors(prefix) {
    const rows = await this.ctx.storage.list({ prefix });
    const out = {};
    for (const [k, v] of rows) out[k.slice(prefix.length)] = v;
    return out;
  }

  async reactions() {
    const rows = await this.ctx.storage.list({ prefix: "r:" });
    const out = [];
    for (const [k, v] of rows) {
      const rest = k.slice(2);
      const i = rest.lastIndexOf(":");
      out.push({ to: rest.slice(0, i), code: v.code, e: v.e });
    }
    return out;
  }

  connectedCodes() {
    const set = new Set();
    for (const sock of this.ctx.getWebSockets()) {
      const a = sock.deserializeAttachment() || {};
      if (a.code) set.add(a.code);
    }
    return [...set];
  }

  // Online-status visibility is enforced per viewer, so hidden presence is
  // never sent in a presence frame at all (fail closed on lookup errors).
  async presenceCodesFor(viewer) {
    const codes = this.connectedCodes();
    const out = [];
    for (const code of codes) {
      if (code === viewer) { out.push(code); continue; }
      const s = await this.settingsOf(code);
      const vis = (s && s.privacy && s.privacy.online) || "everyone";
      if (vis === "everyone") { out.push(code); continue; }
      if (vis === "nobody") continue;
      try {
        const r = await this.registryOp("isApprovedContact", { a: viewer, b: code });
        if (r && r.approved) out.push(code);
      } catch {
        // leave out when the contact lookup fails
      }
    }
    return out;
  }

  async broadcastPresence() {
    const users = this.countUsers();
    for (const sock of this.ctx.getWebSockets()) {
      const a = sock.deserializeAttachment() || {};
      if (!a.code) continue;
      try {
        sock.send(JSON.stringify({ type: "presence", users, codes: await this.presenceCodesFor(a.code) }));
      } catch {
        // socket already gone
      }
    }
  }

  async pairStatus(a, b) {
    const data = await this.registryOp("getContact", { a, b });
    return data.contact ? data.contact.status : "none";
  }

  // Ring was accepted/declined/cancelled. Accept/decline/busy forgets the
  // parked invite; an unanswered hang-up keeps it as a missed call so the
  // callee is told about it next time they connect.
  async settlePendingCall(callId, action, now) {
    const rows = await this.ctx.storage.list({ prefix: "call:pending:" });
    for (const [key, p] of rows) {
      if (!p || p.callId !== callId) continue;
      if ((action === "end" || action === "leave") && p.state === "ringing") {
        await this.ctx.storage.put(key, Object.assign({}, p, { state: "missed", endedAt: now }));
      } else {
        await this.ctx.storage.delete(key);
      }
    }
  }

  // Called when a socket joins the room: deliver a parked ring (still within
  // the ring window) or a one-time missed-call notice.
  async deliverPendingCall(server, user) {
    if (!user || !user.code) return;
    const key = "call:pending:" + user.code;
    const p = await this.ctx.storage.get(key);
    if (!p || !p.callId) return;
    const now = Date.now();
    if (now - (p.at || 0) > CALL_PENDING_MAX_AGE_MS) {
      await this.ctx.storage.delete(key);
      return;
    }
    if (p.state === "ringing" && now - (p.at || 0) <= CALL_RING_TTL_MS) {
      server.send(JSON.stringify({
        type: "call",
        action: "ring",
        callId: p.callId,
        from: p.from,
        fromName: p.fromName,
        fromAvatar: p.fromAvatar,
        kind: p.kind,
        to: user.code,
        pending: true,
      }));
      return;
    }
    server.send(JSON.stringify({
      type: "call",
      action: "missed",
      callId: p.callId,
      from: p.from,
      fromName: p.fromName,
      fromAvatar: p.fromAvatar,
      kind: p.kind,
      at: p.endedAt || p.at || now,
      to: user.code,
    }));
    await this.ctx.storage.delete(key);
  }

  async registryOp(op, data) {
    const reg = this.env.REGISTRY.get(this.env.REGISTRY.idFromName("registry"));
    const res = await reg.fetch("https://registry/op", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ op, ...data }),
    });
    return res.json();
  }

  countUsers() {
    const codes = new Set();
    for (const ws of this.ctx.getWebSockets()) {
      const a = ws.deserializeAttachment();
      if (a && a.code) codes.add(a.code);
    }
    return codes.size;
  }

  async recent(user) {
    await this.migrateLegacy();
    const rows = await this.ctx.storage.list({ prefix: "m:" });
    let all = [];
    for (const [, v] of rows) all.push(v);
    all.sort((x, y) => (x.at || 0) - (y.at || 0));
    // a group member doesn't get messages from before they joined
    if (user && user.joinedAt && user.room.indexOf("group:") === 0) {
      all = all.filter((m) => !m.at || m.at >= user.joinedAt);
    }
    // everything stays stored; the replay to a browser is capped for speed
    return all.slice(-300);
  }

  msgKey(at) {
    const r = Array.from(crypto.getRandomValues(new Uint8Array(2))).map((b) => b.toString(16).padStart(2, "0")).join("");
    return "m:" + String(at).padStart(14, "0") + ":" + r;
  }

  // Server-side check for chat reports: each reported excerpt must match a
  // stored, non-deleted message from the reported account at the same
  // timestamp in this room. Message text is end-to-end encrypted, so this
  // proves the reported account actually spoke in this room at those times;
  // it does not prove what the excerpt says.
  async verifyReport(data) {
    const reporter = data && typeof data.reporter === "string" ? data.reporter : "";
    const peer = data && typeof data.peer === "string" ? data.peer : "";
    const msgs = data && Array.isArray(data.messages) ? data.messages : [];
    if (!reporter || !peer || !msgs.length) return { ok: false, reason: "Nothing to verify" };
    await this.migrateLegacy();
    const rows = await this.ctx.storage.list({ prefix: "m:" });
    const real = [];
    for (const [k, v] of rows) {
      if (v && !v.deleted && v.type === "msg" && typeof v.code === "string" && typeof v.at === "number") {
        real.push({ key: k, code: v.code, at: v.at });
      }
    }
    const used = new Set();
    for (const m of msgs) {
      const at = Number(m && m.at);
      if (!isFinite(at) || at <= 0) return { ok: false, reason: "A reported message had no timestamp" };
      const hit = real.find((r) => r.code === peer && !used.has(r.key) && Math.abs(r.at - at) <= 2000);
      if (!hit) return { ok: false, reason: "The reported messages didn't match the chat history" };
      used.add(hit.key);
    }
    return { ok: true, checked: msgs.length };
  }

  async migrateLegacy() {
    const legacy = await this.ctx.storage.get("recent");
    if (!legacy) return;
    for (const m of legacy) {
      await this.ctx.storage.put(this.msgKey(m.at || Date.now()), m);
    }
    await this.ctx.storage.delete("recent");
  }

  async webSocketMessage(ws, raw) {
    if (typeof raw !== "string" || raw.length > 600000) return;
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (!msg) return;

    const attachment = ws.deserializeAttachment() || {};

    // A direct chat only works once the other side approved the request.
    // This gate covers every message type (typing, ack, seen, react, delete, msg).
    if (attachment.peer && attachment.peer !== attachment.code) {
      const status = await this.pairStatus(attachment.code, attachment.peer);
      if (status !== "approved") {
        ws.send(JSON.stringify({ type: "error", error: "You can only chat after the request is approved." }));
        return;
      }
    }

    // removed members can't keep posting in a group
    if (attachment.room && attachment.room.indexOf("group:") === 0) {
      const m = await this.registryOp("isMember", { group: attachment.room.slice(6), code: attachment.code });
      if (!m.member) {
        ws.send(JSON.stringify({ type: "error", error: "You are no longer a member of this group." }));
        return;
      }
    }

    // Voice/video call signaling: relayed live between sockets in this room,
    // never written to storage. The sender identity comes from the socket
    // attachment, so a client cannot claim to be someone else.
    if (msg.type === "call") {
      const action = String(msg.action || "");
      const callId = String(msg.callId || "");
      if (!CALL_ACTIONS.has(action) || !/^[A-Za-z0-9_-]{8,64}$/.test(callId) || !attachment.code) return;
      const now = Date.now();
      const recent = (this.callRate.get(ws) || []).filter((t) => now - t < CALL_RATE_WINDOW);
      if (recent.length >= CALL_RATE_COUNT) return;
      recent.push(now);
      this.callRate.set(ws, recent);
      const out = {
        type: "call",
        action,
        callId,
        from: attachment.code,
        fromName: attachment.name || "anon",
        fromAvatar: attachment.avatar || "",
      };
      const to = String(msg.to || "").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 16);
      if (to) out.to = to;
      if (action === "ring") out.kind = msg.kind === "video" ? "video" : "voice";
      if (action === "offer" || action === "answer") {
        if (typeof msg.sdp !== "string" || msg.sdp.length < 10 || msg.sdp.length > 30000) return;
        out.sdp = msg.sdp;
      }
      if (action === "ice") {
        const c = msg.candidate;
        if (!c || typeof c !== "object" || typeof c.candidate !== "string") return;
        if (c.candidate.length > 1000) return;
        out.candidate = {
          candidate: c.candidate,
          sdpMid: c.sdpMid == null ? null : String(c.sdpMid).slice(0, 32),
          sdpMLineIndex: Number.isFinite(Number(c.sdpMLineIndex)) ? Number(c.sdpMLineIndex) : 0,
        };
        if (typeof c.usernameFragment === "string") out.candidate.usernameFragment = c.usernameFragment.slice(0, 256);
      }
      if (action === "media") {
        out.mic = msg.mic !== false;
        out.cam = msg.cam !== false;
      }
      if (action === "hand") out.up = msg.up === true;
      if (action === "screen") out.on = msg.on === true;
      const data = JSON.stringify(out);
      if (to) {
        let delivered = false;
        for (const sock of this.ctx.getWebSockets()) {
          if (sock === ws) continue;
          const a = sock.deserializeAttachment() || {};
          if (a.code !== to) continue;
          try {
            sock.send(data);
            delivered = true;
          } catch {
            // socket already gone
          }
        }
        if (action === "ring" && to !== attachment.code) {
          const pendKey = "call:pending:" + to;
          if (delivered) {
            // They are in the room and got the ring; nothing to park.
            await this.ctx.storage.delete(pendKey);
          } else {
            // Nobody answered the ring socket: park the invite so the callee
            // still sees Accept/Decline when they come online.
            await this.ctx.storage.put(pendKey, {
              callId,
              from: attachment.code,
              fromName: attachment.name || "anon",
              fromAvatar: attachment.avatar || "",
              kind: out.kind || "voice",
              to,
              at: now,
              state: "ringing",
            });
          }
        } else if (action !== "ring") {
          await this.settlePendingCall(callId, action, now);
        }
      } else {
        // Broadcast calls (group calls, and DM hang-ups from clients that do
        // not address the peer) still need to settle a parked ring by callId.
        if (action !== "ring") await this.settlePendingCall(callId, action, now);
        this.broadcastExcept(ws, out);
      }
      return;
    }

    if (msg.type === "clear") {
      if (attachment.peer && attachment.peer !== attachment.code) {
        const status = await this.pairStatus(attachment.code, attachment.peer);
        if (status !== "approved") return;
      }
      if (attachment.room && attachment.room.indexOf("group:") === 0) {
        const g = await this.registryOp("getGroup", { code: attachment.room.slice(6) });
        if (!g.group || g.group.owner !== attachment.code) {
          ws.send(JSON.stringify({ type: "error", error: "Only the group admin can clear the chat." }));
          return;
        }
      }
      await this.ctx.storage.delete("recent");
      const keys = [...(await this.ctx.storage.list({ prefix: "m:" })).keys()];
      if (keys.length) await this.ctx.storage.delete(keys);
      this.broadcast({ type: "cleared" });
      return;
    }
    if (msg.type === "typing") {
      const nowT = Date.now();
      if (nowT - (this.typingAt.get(ws) || 0) > 1200) {
        this.typingAt.set(ws, nowT);
        this.broadcastExcept(ws, { type: "typing", name: attachment.name || "anon" });
      }
      return;
    }
    if (msg.type === "delete") {
      const id = String(msg.id || "");
      if (!/^m:\d{14}:[0-9a-f]{4}$/.test(id)) return;
      const stored = await this.ctx.storage.get(id);
      if (!stored || stored.deleted || stored.code !== attachment.code) return; // only your own, once
      if (Date.now() - (stored.at || 0) > 24 * 3600 * 1000) {
        ws.send(JSON.stringify({ type: "error", error: "Too late to delete for everyone (1 day limit) - you can still delete it for yourself." }));
        return;
      }
      // keep a tombstone so everyone (and the history) shows "This message was deleted"
      const tomb = { type: "msg", id: id, name: stored.name, code: stored.code, avatar: stored.avatar, at: stored.at, deleted: true };
      await this.ctx.storage.put(id, tomb);
      const rk = [...(await this.ctx.storage.list({ prefix: "r:" + id + ":" })).keys()];
      if (rk.length) await this.ctx.storage.delete(rk);
      this.broadcast({ type: "deleted", id: id });
      return;
    }
    if (msg.type === "ack") {
      // "delivered": the recipient's client really received messages up to `at`
      if (!(await this.receiptsAllowed(attachment.code))) return;
      const at = Math.min(Number(msg.at) || 0, Date.now());
      if (!at) return;
      const key = "delivered:" + attachment.code;
      const cur = (await this.ctx.storage.get(key)) || 0;
      if (at > cur) {
        await this.ctx.storage.put(key, at);
        await this.broadcastReceipt({ type: "delivered", code: attachment.code, at });
      }
      return;
    }
    if (msg.type === "seen") {
      if (!(await this.receiptsAllowed(attachment.code))) return;
      const at = Math.min(Number(msg.at) || 0, Date.now());
      if (!at) return;
      const key = "seen:" + attachment.code;
      const cur = (await this.ctx.storage.get(key)) || 0;
      if (at > cur) {
        await this.ctx.storage.put(key, at);
        await this.broadcastReceipt({ type: "seen", code: attachment.code, at });
      }
      return;
    }
    if (msg.type === "react") {
      const to = String(msg.to || "");
      if (!/^m:\d{14}:[0-9a-f]{4}$/.test(to)) return;
      const target = await this.ctx.storage.get(to);
      if (!target || target.deleted) return; // only existing, live messages
      const e = msg.e || {};
      if (typeof e.iv !== "string" || typeof e.ct !== "string" || e.iv.length > 64 || e.ct.length > 400) return;
      const key = "r:" + to + ":" + attachment.code;
      if (msg.remove) {
        await this.ctx.storage.delete(key);
        this.broadcast({ type: "reacted", to: to, code: attachment.code, remove: true });
      } else {
        const payload = { iv: e.iv, ct: e.ct };
        await this.ctx.storage.put(key, { code: attachment.code, e: payload, at: Date.now() });
        this.broadcast({ type: "reacted", to: to, code: attachment.code, e: payload });
      }
      return;
    }
    if (msg.type !== "msg") return;

    // Messages are end-to-end encrypted by the clients:
    //   text: { e: { iv, ct } }   voice: { a: { iv, ct, mime, dur } }
    const e = msg.e || {};
    const a = msg.a || {};
    const textPayload =
      typeof e.iv === "string" && typeof e.ct === "string" && e.iv.length <= 64 && e.ct.length <= 16000
        ? { iv: e.iv, ct: e.ct }
        : null;
    const audioPayload =
      typeof a.iv === "string" && typeof a.ct === "string" && a.iv.length <= 64 && a.ct.length <= 400000
        ? { iv: a.iv, ct: a.ct, mime: /^audio\/[a-z0-9.+-]{1,30}(?:;\s*codecs=[a-z0-9.,+-]{1,40})?$/i.test(String(a.mime || "")) ? a.mime : "audio/webm", dur: Number(a.dur) || 0 }
        : null;
    if (!textPayload && !audioPayload) {
      ws.send(JSON.stringify({ type: "error", error: "Message too long or not valid." }));
      return;
    }

    const now = Date.now();
    const times = (this.rate.get(ws) || []).filter((t) => now - t < MSG_RATE_WINDOW);
    if (times.length >= MSG_RATE_COUNT) {
      ws.send(JSON.stringify({ type: "error", error: "Slow down a little." }));
      return;
    }
    times.push(now);
    this.rate.set(ws, times);

    const id = this.msgKey(now);
    const out = { type: "msg", id, name: attachment.name || "anon", code: attachment.code || "", avatar: attachment.avatar || "", at: now };
    if (textPayload) out.e = textPayload;
    if (audioPayload) out.a = audioPayload;
    await this.ctx.storage.put(id, out);
    this.broadcast(out);
    await this.notifyLast(attachment.room, now, attachment.code);
  }

  async notifyLast(room, at, from) {
    if (!room) return;
    const reg = this.env.REGISTRY.get(this.env.REGISTRY.idFromName("registry"));
    try {
      await reg.fetch("https://registry/op", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ op: "setLastMsg", room, at, from }),
      });
    } catch {
      // the message is stored already; the list can lag one message behind
    }
  }

  async webSocketClose(ws) {
    this.rate.delete(ws);
    this.callRate.delete(ws);
    this.typingAt.delete(ws);
    try {
      const a = ws.deserializeAttachment() || {};
      // Opening and closing a room both count as activity, so "last online"
      // reflects the moment the user left, not only when they arrived.
      if (a.code) await this.registryOp("setPresence", { code: a.code });
    } catch {
      // presence is best-effort; the socket is already closed
    }
    await this.broadcastPresence();
  }

  broadcastExcept(ws, obj) {
    const data = JSON.stringify(obj);
    for (const other of this.ctx.getWebSockets()) {
      if (other === ws) continue;
      try {
        other.send(data);
      } catch {
        // socket already gone
      }
    }
  }

  broadcast(obj) {
    const data = JSON.stringify(obj);
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.send(data);
      } catch {
        // socket already gone
      }
    }
  }
}
