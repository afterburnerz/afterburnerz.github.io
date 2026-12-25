/* Afterburner site-wide Terms acceptance gate.
 *
 * A visitor must explicitly accept the current Terms and Conditions before
 * they can use the site. Acceptance is recorded only in this browser's
 * localStorage (version + timestamp), never sent to the server.
 *
 * To make the gate reappear after editing terms.html:
 *   1. Update <meta name="terms-version"> (YYYY-MM-DD) in terms.html.
 *   2. Update the visible "Last updated" / version line in terms.html.
 *   3. Keep FALLBACK_VERSION below in sync (used only if terms.html cannot
 *      be fetched).
 * The script reads terms.html itself, so updating the meta tag is enough
 * to trigger the gate even if this file is cached.
 */
(function () {
  "use strict";

  var STORE_KEY = "ab-terms-accepted";
  var FALLBACK_VERSION = "2026-12-26";
  var EXIT_URL = "about:blank";
  var GATE_ID = "ab-terms-gate";
  var STYLE_ID = "abtg-style";
  var VERSION_RE = /^[A-Za-z0-9._-]{1,40}$/;
  var MONTHS = [
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
  ];

  var isTermsPage = document.documentElement.hasAttribute("data-terms-page");
  var domReady = false;
  var versionResolved = false;
  var initialVersion = cleanVersion(readMetaFromDoc("terms-version")) || FALLBACK_VERSION;
  var version = initialVersion;
  var memoryAccepted = null;
  var waiters = [];
  var gate = null;
  var panel = null;
  var metaEl = null;
  var acceptBtn = null;
  var exitBtn = null;
  var lockedEls = [];
  var accepting = false;
  var trapBound = false;

  function cleanText(value) {
    return String(value == null ? "" : value).replace(/\s+/g, " ").trim().slice(0, 240);
  }

  function cleanVersion(value) {
    var v = cleanText(value);
    return VERSION_RE.test(v) ? v : "";
  }

  function readMetaFromDoc(name) {
    try {
      var el = document.querySelector('meta[name="' + name + '"]');
      return el ? el.getAttribute("content") || "" : "";
    } catch (e) {
      return "";
    }
  }

  function parseMeta(html, name) {
    if (!html) return "";
    try {
      var tagRe = new RegExp(
        '<meta\\b[^>]*\\bname\\s*=\\s*["\\\']' + name + '["\\\'][^>]*>',
        "i"
      );
      var tag = tagRe.exec(html);
      if (!tag) return "";
      var contentRe = /\bcontent\s*=\s*["']([^"']*)["']/i;
      var m = contentRe.exec(tag[0]);
      return m ? m[1] : "";
    } catch (e) {
      return "";
    }
  }

  function fetchTermsVersion() {
    return new Promise(function (resolve) {
      var finished = false;
      var timer = setTimeout(function () {
        finish(initialVersion);
      }, 4000);

      function finish(result) {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        resolve(result);
      }

      try {
        fetch("terms.html", { cache: "no-store", credentials: "same-origin" })
          .then(function (res) {
            if (!res.ok) throw new Error("HTTP " + res.status);
            return res.text();
          })
          .then(function (html) {
            var v = cleanVersion(parseMeta(html, "terms-version"));
            if (!v) throw new Error("missing terms-version");
            finish(v);
          })
          .catch(function () {
            finish(initialVersion);
          });
      } catch (e) {
        finish(initialVersion);
      }
    });
  }

  function readAccepted() {
    try {
      var raw = localStorage.getItem(STORE_KEY);
      if (raw) {
        var rec = JSON.parse(raw);
        if (rec && typeof rec.version === "string") return rec;
      }
    } catch (e) { /* storage may be unavailable or blocked */ }
    return memoryAccepted;
  }

  function isCurrentAccepted() {
    var rec = readAccepted();
    return !!(rec && rec.version === version);
  }

  function saveAccepted(ver) {
    var rec = {
      version: ver,
      acceptedAt: new Date().toISOString(),
    };
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify(rec));
    } catch (e) { /* keep in memory for this page */ }
    memoryAccepted = rec;
    return rec;
  }

  function formatVersion(v) {
    var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v);
    if (!m) return v;
    var monthIndex = parseInt(m[2], 10) - 1;
    var day = parseInt(m[3], 10);
    if (monthIndex < 0 || monthIndex > 11 || day < 1 || day > 31) return v;
    return day + " " + MONTHS[monthIndex] + " " + m[1];
  }

  function flushWaiters() {
    var list = waiters;
    waiters = [];
    for (var i = 0; i < list.length; i++) {
      var waiter = list[i];
      waiter.resolve(version);
      if (typeof waiter.cb === "function") {
        try {
          waiter.cb(version);
        } catch (err) {
          if (window.console && console.error) console.error("ABTerms callback failed", err);
        }
      }
    }
  }

  var api = {
    version: version,
    isAccepted: function () {
      return versionResolved && isCurrentAccepted();
    },
    whenAccepted: function (cb) {
      return new Promise(function (resolve) {
        waiters.push({ cb: cb, resolve: resolve });
        if (versionResolved && isCurrentAccepted()) flushWaiters();
      });
    },
  };
  window.ABTerms = api;

  /* ---------- gate styling ---------- */
  function injectStyle() {
    if (document.getElementById(STYLE_ID)) return;
    var style = document.createElement("style");
    style.id = STYLE_ID;
    style.textContent = [
      "@keyframes abtg-fade{from{opacity:0}to{opacity:1}}",
      "@keyframes abtg-rise{from{opacity:0;transform:translateY(14px) scale(.985)}to{opacity:1;transform:none}}",
      "#" + GATE_ID + "{position:fixed;inset:0;z-index:2147483647;display:flex;align-items:center;justify-content:center;",
      "padding:max(18px,env(safe-area-inset-top)) 18px max(18px,env(safe-area-inset-bottom));overflow-y:auto;",
      "background:radial-gradient(900px 520px at 70% 0%,rgba(124,192,255,.16),transparent 60%),",
      "radial-gradient(700px 420px at 15% 100%,rgba(255,154,77,.12),transparent 60%),rgba(5,8,16,.88);",
      "-webkit-backdrop-filter:blur(12px);backdrop-filter:blur(12px);color:#e6ecff;line-height:1.5;",
      'font-family:"Space Grotesk","Segoe UI",system-ui,sans-serif;-webkit-font-smoothing:antialiased;animation:abtg-fade .22s ease both}',
      "#" + GATE_ID + " *{box-sizing:border-box}",
      "#" + GATE_ID + " .abtg-panel{position:relative;width:min(560px,100%);margin:auto;overflow:hidden;outline:none;",
      "padding:28px 28px 24px;border:1px solid #2b3a5c;border-radius:22px;background:linear-gradient(180deg,#111a2e,#0b0f1a);",
      "box-shadow:0 30px 80px rgba(0,0,0,.65),inset 0 1px 0 rgba(255,255,255,.05);",
      "animation:abtg-rise .32s cubic-bezier(.22,1,.36,1) both}",
      "#" + GATE_ID + " .abtg-panel::before{content:\"\";position:absolute;left:0;right:0;top:0;height:3px;",
      "background:linear-gradient(90deg,#7cc0ff,#ff9a4d)}",
      "#" + GATE_ID + " .abtg-panel:focus-visible{outline:2px solid #7cc0ff;outline-offset:3px}",
      "#" + GATE_ID + " h2{margin:0;font-size:clamp(22px,4.5vw,28px);font-weight:700;line-height:1.2;",
      "letter-spacing:-.02em;color:#f4f7ff}",
      "#" + GATE_ID + " .abtg-meta{margin:10px 0 0;font-size:13.5px;color:#8fa3c8}",
      "#" + GATE_ID + " .abtg-actions{margin-top:22px;display:flex;flex-wrap:wrap;gap:10px;align-items:center}",
      "#" + GATE_ID + " .abtg-btn,#" + GATE_ID + " .abtg-link{min-height:44px;font:inherit;font-size:14.5px;",
      "letter-spacing:normal;text-transform:none;text-decoration:none;border-radius:999px;cursor:pointer;",
      "display:inline-flex;align-items:center;justify-content:center;transition:transform .15s cubic-bezier(.22,1,.36,1),",
      "border-color .2s,color .2s,filter .2s,opacity .2s}",
      "#" + GATE_ID + " .abtg-btn{padding:0 22px;border:1px solid transparent}",
      "#" + GATE_ID + " .abtg-primary{padding:0 26px;border:none;font-weight:700;color:#08101f;",
      "background:linear-gradient(90deg,#7cc0ff,#ff9a4d);box-shadow:0 8px 24px rgba(124,192,255,.22)}",
      "#" + GATE_ID + " .abtg-primary:hover{filter:brightness(1.08);transform:translateY(-1px)}",
      "#" + GATE_ID + " .abtg-primary:active{transform:scale(.97)}",
      "#" + GATE_ID + " .abtg-primary:disabled{opacity:.65;cursor:default;transform:none;filter:none}",
      "#" + GATE_ID + " .abtg-ghost{background:transparent;color:#c7d4ee;border-color:#2b3a5c}",
      "#" + GATE_ID + " .abtg-ghost:hover{border-color:#7cc0ff;color:#fff}",
      "#" + GATE_ID + " .abtg-ghost:active{transform:scale(.97)}",
      "#" + GATE_ID + " .abtg-link{padding:0 8px;color:#7cc0ff;text-decoration:underline;text-underline-offset:3px;background:none;border:none}",
      "#" + GATE_ID + " .abtg-link:hover{color:#fff}",
      "#" + GATE_ID + " .abtg-btn:focus-visible,#" + GATE_ID + " .abtg-link:focus-visible{outline:2px solid #7cc0ff;outline-offset:3px}",
      "html.abtg-lock{overflow:hidden!important}",
      /* Terms page: readable page + non-dismissable bottom notice bar. */
      "#" + GATE_ID + ".abtg-terms{align-items:flex-end;justify-content:center;overflow:visible;pointer-events:none;padding:16px;",
      "background:linear-gradient(180deg,transparent 0%,rgba(5,8,16,.58) 100%);-webkit-backdrop-filter:none;backdrop-filter:none}",
      "#" + GATE_ID + ".abtg-terms .abtg-panel{pointer-events:auto;width:min(760px,100%);margin:0;padding:18px 20px;border-radius:18px;",
      "animation:abtg-rise .28s cubic-bezier(.22,1,.36,1) both}",
      "#" + GATE_ID + ".abtg-terms h2{font-size:clamp(18px,3.5vw,22px)}",
      "#" + GATE_ID + ".abtg-terms .abtg-meta{margin-top:4px}",
      "#" + GATE_ID + ".abtg-terms .abtg-actions{margin-top:14px}",
      "html.abtg-terms-active body{padding-bottom:calc(var(--abtg-space,190px) + 24px)!important}",
      "@media (max-width:480px){#" + GATE_ID + " .abtg-panel{padding:22px 18px 18px;border-radius:18px}",
      "#" + GATE_ID + " .abtg-actions{gap:8px}#" + GATE_ID + " .abtg-actions .abtg-btn{flex:1 1 auto}",
      "#" + GATE_ID + " .abtg-link{flex:1 1 100%}",
      "#" + GATE_ID + ".abtg-terms .abtg-actions .abtg-link{display:none}}",
      "@media (prefers-reduced-motion:reduce){#" + GATE_ID + ",#" + GATE_ID + " .abtg-panel,#" + GATE_ID + " .abtg-btn,#" + GATE_ID + " .abtg-link{animation:none!important;transition:none!important}}",
    ].join("");
    (document.head || document.documentElement).appendChild(style);
  }

  function make(tag, className, text) {
    var el = document.createElement(tag);
    if (className) el.className = className;
    if (text != null) el.textContent = text;
    return el;
  }

  function updateGateText() {
    if (!gate) return;
    if (metaEl) {
      metaEl.textContent = "Updated " + formatVersion(version);
    }
    if (!isTermsPage) {
      gate.setAttribute("aria-label", "Updated Terms and Conditions");
    }
  }

  function updateTermsSpace() {
    if (!isTermsPage || !panel) return;
    var height = Math.ceil(panel.getBoundingClientRect().height || panel.offsetHeight || 0);
    if (height > 0) {
      document.documentElement.style.setProperty("--abtg-space", height + "px");
    }
  }

  function buildGate() {
    injectStyle();
    gate = document.createElement("div");
    gate.id = GATE_ID;
    gate.className = "abtg" + (isTermsPage ? " abtg-terms" : "");
    if (!isTermsPage) gate.setAttribute("role", "presentation");

    panel = make("div", "abtg-panel");
    panel.tabIndex = -1;
    if (isTermsPage) {
      panel.setAttribute("role", "region");
      panel.setAttribute("aria-labelledby", "abtg-title");
      panel.setAttribute("aria-describedby", "abtg-meta");
    } else {
      panel.setAttribute("role", "alertdialog");
      panel.setAttribute("aria-modal", "true");
      panel.setAttribute("aria-labelledby", "abtg-title");
      panel.setAttribute("aria-describedby", "abtg-meta");
    }

    var title = make("h2", null, "We\u2019ve updated our Terms and Conditions");
    title.id = "abtg-title";
    panel.appendChild(title);

    metaEl = make("p", "abtg-meta");
    metaEl.id = "abtg-meta";
    panel.appendChild(metaEl);

    var actions = make("div", "abtg-actions");

    acceptBtn = make("button", "abtg-btn abtg-primary", "Accept Terms");
    acceptBtn.type = "button";
    acceptBtn.id = "abtg-accept";
    acceptBtn.addEventListener("click", onAccept);
    actions.appendChild(acceptBtn);

    if (!isTermsPage) {
      var read = make("a", "abtg-link", "Read full Terms");
      read.id = "abtg-read";
      read.href = "terms.html";
      read.target = "_blank";
      read.rel = "noopener noreferrer";
      read.setAttribute("aria-label", "Read the full Terms and Conditions (opens in a new tab)");
      actions.appendChild(read);
    }

    exitBtn = make("button", "abtg-btn abtg-ghost", "Exit site");
    exitBtn.type = "button";
    exitBtn.id = "abtg-exit";
    exitBtn.addEventListener("click", onExit);
    actions.appendChild(exitBtn);

    panel.appendChild(actions);

    // Keep typing and shortcuts inside the notice from reaching the page.
    gate.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && !isTermsPage) {
        e.preventDefault();
        if (panel) panel.focus();
      }
      e.stopPropagation();
    });
    gate.addEventListener("keyup", function (e) { e.stopPropagation(); });
    gate.addEventListener("keypress", function (e) { e.stopPropagation(); });

    gate.appendChild(panel);
    document.body.appendChild(gate);
    updateGateText();

    if (isTermsPage) {
      document.documentElement.classList.add("abtg-terms-active");
      updateTermsSpace();
      window.addEventListener("resize", updateTermsSpace);
    } else {
      document.documentElement.classList.add("abtg-lock");
      lockBackground();
      bindTrap();
      try { panel.focus({ preventScroll: true }); } catch (e) { panel.focus(); }
    }
  }

  function showGate() {
    if (!document.body) return;
    if (!gate) {
      buildGate();
    } else {
      updateGateText();
      if (isTermsPage) updateTermsSpace();
    }
  }

  function lockBackground() {
    if (isTermsPage) return;
    lockedEls = [];
    var children = document.body.children;
    for (var i = 0; i < children.length; i++) {
      var el = children[i];
      if (el === gate) continue;
      var tag = el.tagName;
      if (tag === "SCRIPT" || tag === "STYLE" || tag === "LINK" || tag === "TEMPLATE") continue;
      lockedEls.push({ el: el, inert: el.inert, ariaHidden: el.getAttribute("aria-hidden") });
      try { el.inert = true; } catch (e) {}
      el.setAttribute("aria-hidden", "true");
    }
  }

  function unlockBackground() {
    for (var i = 0; i < lockedEls.length; i++) {
      var rec = lockedEls[i];
      try { rec.el.inert = rec.inert; } catch (e) {}
      if (rec.ariaHidden === null) rec.el.removeAttribute("aria-hidden");
      else rec.el.setAttribute("aria-hidden", rec.ariaHidden);
    }
    lockedEls = [];
  }

  function getFocusable() {
    if (!gate) return [];
    var list = gate.querySelectorAll("a[href], button:not([disabled]), [tabindex]:not([tabindex=\"-1\"])");
    return Array.prototype.filter.call(list, function (el) {
      return !el.hidden && el.getClientRects().length > 0;
    });
  }

  function onKeydownTrap(e) {
    if (!gate || isTermsPage) return;
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopImmediatePropagation();
      if (panel) panel.focus();
      return;
    }
    if (e.key === "Tab") {
      var items = getFocusable();
      var active = document.activeElement;
      if (!items.length) {
        e.preventDefault();
        if (panel) panel.focus();
        return;
      }
      var first = items[0];
      var last = items[items.length - 1];
      if (!gate.contains(active) || active === panel) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
      } else if (e.shiftKey && active === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && active === last) {
        e.preventDefault();
        first.focus();
      }
      e.stopImmediatePropagation();
    }
  }

  function onFocusInTrap(e) {
    if (!gate || isTermsPage) return;
    if (e.target && !gate.contains(e.target)) {
      if (panel) panel.focus({ preventScroll: true });
    }
  }

  function bindTrap() {
    if (trapBound || isTermsPage) return;
    trapBound = true;
    document.addEventListener("keydown", onKeydownTrap, true);
    document.addEventListener("focusin", onFocusInTrap, true);
  }

  function unbindTrap() {
    if (!trapBound) return;
    trapBound = false;
    document.removeEventListener("keydown", onKeydownTrap, true);
    document.removeEventListener("focusin", onFocusInTrap, true);
  }

  function removeGate() {
    unbindTrap();
    unlockBackground();
    document.documentElement.classList.remove("abtg-lock", "abtg-terms-active");
    document.documentElement.style.removeProperty("--abtg-space");
    window.removeEventListener("resize", updateTermsSpace);
    if (gate && gate.parentNode) gate.parentNode.removeChild(gate);
    gate = null;
    panel = null;
    metaEl = null;
    acceptBtn = null;
    exitBtn = null;
    accepting = false;
  }

  function settleIfAccepted() {
    if (!versionResolved || !document.body) return;
    if (isCurrentAccepted()) {
      if (gate) removeGate();
      flushWaiters();
    } else if (domReady) {
      showGate();
    }
  }

  function onAccept() {
    if (accepting) return;
    accepting = true;
    if (acceptBtn) {
      acceptBtn.disabled = true;
      acceptBtn.textContent = "Accepting\u2026";
    }
    versionPromise.then(function (resolvedVersion) {
      version = resolvedVersion || version;
      api.version = version;
      versionResolved = true;
      saveAccepted(version);
      settleIfAccepted();
      if (gate) {
        accepting = false;
        if (acceptBtn) {
          acceptBtn.disabled = false;
          acceptBtn.textContent = "Accept Terms";
        }
      }
    });
  }

  function onExit() {
    try {
      window.location.replace(EXIT_URL);
    } catch (e) {
      window.location.href = EXIT_URL;
    }
    setTimeout(function () {
      try { window.close(); } catch (e) {}
    }, 150);
  }

  function syncFromStorage() {
    if (!versionResolved) {
      versionPromise.then(settleIfAccepted);
      return;
    }
    settleIfAccepted();
  }

  var versionPromise = fetchTermsVersion().then(function (resolvedVersion) {
    version = resolvedVersion || initialVersion;
    api.version = version;
    versionResolved = true;
    settleIfAccepted();
    return version;
  });

  document.addEventListener("DOMContentLoaded", function () {
    domReady = true;
    if (versionResolved) {
      settleIfAccepted();
    } else if (!isCurrentAccepted()) {
      // Show the notice immediately; the meta fetch only refreshes its date.
      showGate();
    }
  });

  window.addEventListener("storage", function (e) {
    if (e.key !== null && e.key !== STORE_KEY) return;
    syncFromStorage();
  });
  window.addEventListener("focus", function () {
    if (versionResolved && gate) syncFromStorage();
  });
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && versionResolved && gate) syncFromStorage();
  });
  window.addEventListener("load", function () {
    // Subresources (e.g. preview iframes) can steal focus after DOMContentLoaded.
    if (gate && !isTermsPage && !gate.contains(document.activeElement) && panel) {
      try { panel.focus({ preventScroll: true }); } catch (e) {}
    }
    if (versionResolved && gate) syncFromStorage();
  });
  window.addEventListener("pageshow", function () {
    if (versionResolved && gate) syncFromStorage();
  });
})();
