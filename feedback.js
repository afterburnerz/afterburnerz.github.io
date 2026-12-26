/* Shared helper for the bug report, suggestion and help pages.
 * Sends feedback straight to the Afterburner worker (never to GitHub), where
 * only the developer account can read it, and keeps a private receipt in this
 * browser so the sender can come back and read the reply. */
(function () {
  "use strict";
  var API_BASE = "https://afterburner-chat.afterburnerz.workers.dev";
  var TURNSTILE_SITE_KEY = "0x4AAAAAAHCqdlt1t7AYuafR";
  var RECAPTCHA_SITE_KEY = "";
  var STORE_KEY = "ab-feedback-receipts";
  var MAX_STORED = 20;
  var captchaWidget = null;
  var captchaToken = "";
  var captchaWaiter = null;

  /* ---------- managed Turnstile (same widget as the chat page) ---------- */
  var mount = document.getElementById("captcha");
  if (!mount) {
    mount = document.createElement("div");
    mount.id = "captcha";
    document.body.appendChild(mount);
  }
  function captchaProvider() {
    if (TURNSTILE_SITE_KEY) return "turnstile";
    if (RECAPTCHA_SITE_KEY) return "recaptcha";
    return "";
  }
  function finishCaptchaWait() {
    var w = captchaWaiter;
    captchaWaiter = null;
    if (w) w();
  }
  if (TURNSTILE_SITE_KEY) {
    window.abTurnstile = function () {
      try {
        captchaWidget = window.turnstile.render("#captcha", {
          sitekey: TURNSTILE_SITE_KEY, theme: "dark", appearance: "interaction-only",
          callback: function (t) {
            captchaToken = t;
            finishCaptchaWait();
          },
          "expired-callback": function () { captchaToken = ""; },
          "error-callback": function () { captchaToken = ""; finishCaptchaWait(); },
          "timeout-callback": function () { captchaToken = ""; finishCaptchaWait(); }
        });
      } catch (e) { captchaWidget = null; }
    };
    var ts = document.createElement("script");
    ts.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?onload=abTurnstile&render=explicit";
    ts.async = true;
    ts.onerror = function () { /* the submit error below explains it */ };
    document.head.appendChild(ts);
  } else if (RECAPTCHA_SITE_KEY) {
    window.abRecaptcha = function () {
      try {
        captchaWidget = window.grecaptcha.render("captcha", {
          sitekey: RECAPTCHA_SITE_KEY, theme: "dark", size: "invisible",
          callback: function (t) {
            captchaToken = t;
            finishCaptchaWait();
          },
          "expired-callback": function () { captchaToken = ""; }
        });
      } catch (e) { captchaWidget = null; }
    };
    var rs = document.createElement("script");
    rs.src = "https://www.google.com/recaptcha/api.js?onload=abRecaptcha&render=explicit";
    rs.async = true;
    rs.onerror = function () { /* the submit error below explains it */ };
    document.head.appendChild(rs);
  }

  function getCaptchaToken() {
    if (!captchaProvider()) return Promise.resolve("");
    return new Promise(function (resolve) {
      var started = Date.now();
      (function wait() {
        var provider = captchaProvider();
        var ready = captchaWidget != null && (provider === "turnstile" ? !!window.turnstile : !!window.grecaptcha);
        if (ready) {
          if (captchaToken) { resolve(takeToken()); return; }
          var done = false;
          var finish = function () { if (done) return; done = true; clearTimeout(timer); resolve(takeToken()); };
          captchaWaiter = finish;
          var timer = setTimeout(finish, 12000);
          if (provider === "recaptcha") {
            try {
              var maybe = window.grecaptcha.execute(captchaWidget);
              if (maybe && typeof maybe.then === "function") maybe.then(function (t) { if (t) captchaToken = t; finish(); }, finish);
            } catch (err) { captchaWaiter = null; finish(); }
          }
          return;
        }
        if (Date.now() - started > 12000) { resolve(""); return; }
        setTimeout(wait, 150);
      })();
    });
  }
  function takeToken() {
    var t = captchaToken;
    captchaToken = "";
    if (captchaWidget != null) {
      try { if (window.turnstile && TURNSTILE_SITE_KEY) window.turnstile.reset(captchaWidget); } catch (e) { /* ignore */ }
      try { if (window.grecaptcha && RECAPTCHA_SITE_KEY) window.grecaptcha.reset(captchaWidget); } catch (e) { /* ignore */ }
    }
    return t;
  }

  /* ---------- session + receipts ---------- */
  function sessionToken() {
    try {
      var s = JSON.parse(localStorage.getItem("ab-session") || "null");
      return s && s.token ? s.token : "";
    } catch (e) { return ""; }
  }
  function loadReceipts() {
    try {
      var a = JSON.parse(localStorage.getItem(STORE_KEY) || "[]");
      return Array.isArray(a) ? a.filter(function (r) { return r && r.receipt && r.type; }) : [];
    } catch (e) { return []; }
  }
  function saveReceipts(a) {
    try { localStorage.setItem(STORE_KEY, JSON.stringify(a.slice(0, MAX_STORED))); } catch (e) { /* private mode */ }
  }
  function addReceipt(entry) {
    var a = loadReceipts().filter(function (r) { return r.receipt !== entry.receipt; });
    a.unshift(entry);
    saveReceipts(a);
  }

  async function call(path, opts) {
    var headers = { "content-type": "application/json" };
    var tok = sessionToken();
    if (tok) headers.authorization = "Bearer " + tok;
    var res = await fetch(API_BASE + path, {
      method: opts.method || "POST",
      headers: headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined
    });
    var data = {};
    try { data = await res.json(); } catch (e) { /* empty */ }
    return { ok: res.ok, status: res.status, data: data };
  }

  /* ---------- rendering helpers ---------- */
  var LABEL = { bug: "Bug report", suggestion: "Suggestion", help: "Help question" };
  var STATUS = { open: "Received", answered: "Answered", closed: "Closed" };

  function fmtWhen(ms) {
    if (!ms) return "";
    var d = new Date(ms);
    return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) + " " +
      d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  }

  function renderList(host) {
    if (!host) return;
    var receipts = loadReceipts();
    host.replaceChildren();
    if (!receipts.length) { host.hidden = true; return; }
    host.hidden = false;
    var title = document.createElement("h2");
    title.className = "fb-sub";
    title.textContent = "Your recent messages";
    host.appendChild(title);
    var note = document.createElement("p");
    note.className = "fb-lead";
    note.textContent = "Replies appear here in this browser. A private receipt for each message is kept on this device only.";
    host.appendChild(note);
    receipts.forEach(function (r) {
      var card = document.createElement("article");
      card.className = "fb-item";
      var head = document.createElement("div");
      head.className = "fb-head";
      var kind = document.createElement("span");
      kind.className = "fb-kind";
      kind.textContent = LABEL[r.type] || "Message";
      var when = document.createElement("span");
      when.className = "fb-when";
      when.textContent = fmtWhen(r.at);
      var chip = document.createElement("span");
      chip.className = "fb-chip";
      chip.textContent = "Checking\u2026";
      head.appendChild(kind); head.appendChild(chip); head.appendChild(when);
      card.appendChild(head);
      var msg = document.createElement("p");
      msg.className = "fb-msg";
      msg.textContent = r.message || "";
      if (r.message) card.appendChild(msg);
      var replyBox = document.createElement("div");
      replyBox.className = "fb-reply";
      replyBox.hidden = true;
      card.appendChild(replyBox);
      host.appendChild(card);

      call("/api/feedback/status", { body: { receipt: r.receipt } }).then(function (res) {
        if (!res.ok || !res.data || !res.data.feedback) {
          chip.textContent = "Not found";
          chip.className = "fb-chip gone";
          return;
        }
        var f = res.data.feedback;
        chip.textContent = STATUS[f.status] || f.status;
        chip.className = "fb-chip " + (f.status || "open");
        if (f.message && !r.message) {
          msg.textContent = f.message;
          r.message = f.message;
        }
        if (f.reply && f.reply.text) {
          replyBox.hidden = false;
          replyBox.replaceChildren();
          var who = document.createElement("div");
          who.className = "fb-reply-who";
          who.textContent = (f.reply.by === "jarvis" ? "Reply from Afterburner Jarvis (automatic)" : "Reply from the developer") + (f.reply.at ? " \u00b7 " + fmtWhen(f.reply.at) : "");
          var txt = document.createElement("div");
          txt.className = "fb-reply-text";
          txt.textContent = f.reply.text;
          var seen = document.createElement("div");
          seen.className = "fb-reply-seen";
          seen.textContent = (f.reply.seenAt ? "You've seen this reply. " : "") + "Replies are one-way \u2014 to write back, send a new message with the form.";
          replyBox.appendChild(who); replyBox.appendChild(txt); replyBox.appendChild(seen);
          if (!f.reply.seenAt) {
            call("/api/feedback/seen", { body: { receipt: r.receipt } }).then(function (ok) {
              if (ok && ok.ok) { seen.textContent = "You've seen this reply. Replies are one-way \u2014 to write back, send a new message with the form."; f.reply.seenAt = Date.now(); }
            }).catch(function () {});
          }
        }
      }).catch(function () {
        chip.textContent = "Offline";
        chip.className = "fb-chip gone";
      });
    });
  }

  /* ---------- form wiring ----------
   * cfg = { form, type, message, area?, browser?, contact?, submit?, status?, list?, done? } */
  function init(cfg) {
    var form = document.getElementById(cfg.form);
    if (!form) return;
    var msgEl = document.getElementById(cfg.message);
    var areaEl = cfg.area ? document.getElementById(cfg.area) : null;
    var browserEl = cfg.browser ? document.getElementById(cfg.browser) : null;
    var contactEl = cfg.contact ? document.getElementById(cfg.contact) : null;
    var btn = form.querySelector('button[type="submit"]');
    var statusEl = cfg.status ? document.getElementById(cfg.status) : null;
    var listEl = cfg.list ? document.getElementById(cfg.list) : null;
    var doneEl = cfg.done ? document.getElementById(cfg.done) : null;
    var btnLabel = btn ? btn.textContent : "";

    function say(text, kind) {
      if (!statusEl) return;
      statusEl.textContent = text || "";
      statusEl.hidden = !text;
      statusEl.className = "fb-status" + (kind ? " " + kind : "");
    }

    form.addEventListener("submit", async function (e) {
      e.preventDefault();
      var message = (msgEl.value || "").trim();
      if (message.length < 5) {
        say("Please write a little more (at least 5 characters).", "err");
        msgEl.focus();
        return;
      }
      if (message.length > 4000) {
        say("That's a bit long - please keep it under 4000 characters.", "err");
        return;
      }
      if (btn) { btn.disabled = true; btn.textContent = "Sending\u2026"; }
      say("", "");
      try {
        var token = await getCaptchaToken();
        var res = await call("/api/feedback", {
          body: {
            type: cfg.type,
            message: message,
            area: areaEl ? areaEl.value : "",
            browser: browserEl ? (browserEl.value || "").trim() : navigator.userAgent.slice(0, 120),
            contact: contactEl ? (contactEl.value || "").trim() : "",
            page: location.href.slice(0, 160),
            captchaToken: token
          }
        });
        if (!res.ok) {
          if (btn) { btn.disabled = false; btn.textContent = btnLabel; }
          say((res.data && res.data.error) || "Couldn't send that. Please try again.", "err");
          return;
        }
        var entry = { id: res.data.id, receipt: res.data.receipt, type: cfg.type, at: Date.now(), message: message };
        addReceipt(entry);
        msgEl.value = "";
        if (browserEl) browserEl.value = "";
        if (contactEl) contactEl.value = "";
        form.hidden = true;
        if (doneEl) {
          doneEl.hidden = false;
          var dTitle = document.createElement("strong");
          dTitle.textContent = "Sent - thank you.";
          var dText = document.createElement("p");
          dText.textContent = "Only the developer account can read it. When there's a reply it will show under \u201cYour recent messages\u201d below (keep this browser to see it).";
          var again = document.createElement("button");
          again.type = "button";
          again.className = "fb-again";
          again.textContent = "Send another";
          again.addEventListener("click", function () {
            doneEl.hidden = true;
            form.hidden = false;
            if (btn) { btn.disabled = false; btn.textContent = btnLabel; }
            msgEl.focus();
          });
          doneEl.replaceChildren(dTitle, dText, again);
        }
        say("", "");
        renderList(listEl);
      } catch (err) {
        if (btn) { btn.disabled = false; btn.textContent = btnLabel; }
        say("Couldn't reach the server. Check your connection and try again.", "err");
      }
    });

    renderList(listEl);
    // Refresh replies when the tab regains focus or the chat page hears about one.
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) renderList(listEl);
    });
    window.addEventListener("ab-feedback-refresh", function () { renderList(listEl); });
    window.addEventListener("storage", function (e) {
      if (e.key === STORE_KEY) renderList(listEl);
    });
  }

  window.ABFeedback = { init: init };
})();
