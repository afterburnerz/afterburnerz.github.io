// Preset avatars: the only pictures a profile can use.
// Each is a gradient circle with a simple glyph, drawn as inline SVG.
// Families: abstract (a*), animals (an*), cyber (cy*).
// Ids are permanent: profiles store them, so never remove or rename one -
// add new presets at the end of their family instead.
(function () {
  "use strict";

  var PRESETS = [
    // abstract
    { id: "a1", from: "#7cc0ff", to: "#ff9a4d", glyphs: ["M12 2.5c2.2 4.2 5.5 6.5 5.5 10.5a5.5 5.5 0 0 1-11 0c0-3 1.8-4.5 3.2-6.5.4 1.8 1.2 2.6 2 3 .5-2.3.8-4.7.3-7z"] },
    { id: "a2", from: "#22d3ee", to: "#a78bfa", glyphs: ["M13 2 5 13h5l-2 9 8-11h-5l2-9z"] },
    { id: "a3", from: "#f43f5e", to: "#fbbf24", glyphs: ["M12 2l2.4 7.6L22 12l-7.6 2.4L12 22l-2.4-7.6L2 12l7.6-2.4L12 2z"] },
    { id: "a4", from: "#34d399", to: "#60a5fa", glyphs: ["M12 3l9 18h-6.5L12 15.5 9.5 21H3l9-18z"] },
    { id: "a5", from: "#ff71ce", to: "#01cdfe", glyphs: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zm0 2.5a6.5 6.5 0 1 1 0 13 6.5 6.5 0 0 1 0-13z"] },
    { id: "a6", from: "#a3e635", to: "#f97316", glyphs: ["M12 2l10 10-10 10L2 12 12 2zm0 5L7 12l5 5 5-5-5-5z"] },
    { id: "a7", from: "#8b5cf6", to: "#fbbf24", glyphs: ["M5 20V10h3.5v10H5zm5.25 0V4h3.5v16h-3.5zM15.5 20v-7H19v7h-3.5z"] },
    { id: "a8", from: "#e6ecff", to: "#6f83a8", glyphs: ["M2 14c2.5-6 5 6 7.5 0s5 6 7.5 0 3.5-3 5-1v5c-2.5 6-5-6-7.5 0s-5-6-7.5 0-3.5 3-5 1v-5z"] },
    { id: "a9", from: "#38bdf8", to: "#818cf8", glyphs: [
      "M12 4a8 8 0 1 1 0 16 8 8 0 0 1 0-16zm0 2.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11z",
      "M18.2 6.2a2 2 0 1 1 0 4 2 2 0 0 1 0-4z",
    ] },
    { id: "a10", from: "#f472b6", to: "#7c3aed", glyphs: [
      "M12 3 21 20H3L12 3zm0 4.6L6 18h12L12 7.6z",
      "M7 14.5h10v1.8H7z",
    ] },
    { id: "a11", from: "#fbbf24", to: "#f97316", glyphs: ["M4.5 13h2.4v6H4.5zm4.2-5h2.4v11H8.7zm4.2-4.5h2.4V19h-2.4zm4.2 7h2.4v8.5h-2.4z"] },
    { id: "a12", from: "#a3e635", to: "#0ea5e9", glyphs: [
      "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zm0 3a6 6 0 1 1 0 12 6 6 0 0 1 0-12z",
      "M19 4l.8 1.9L21.7 6.7l-1.9.8L19 9.4l-.8-1.9-1.9-.8 1.9-.8z",
    ] },
    { id: "a13", from: "#fde68a", to: "#f472b6", glyphs: [
      "M20.5 14.2A8.5 8.5 0 1 1 9.8 3.5a6.8 6.8 0 0 0 10.7 10.7z",
      "M18 3.5l.8 2 2 .8-2 .8-.8 2-.8-2-2-.8 2-.8z",
    ] },
    { id: "a14", from: "#5eead4", to: "#6366f1", glyphs: [
      "M2.5 11h4.2l2.4-6 4.2 12.5L15.6 11h5.9v2h-4.8l-2.7 7-4.3-12.6L8 13H2.5z",
    ] },

    // animals
    { id: "an1", from: "#f59e0b", to: "#ef4444", glyphs: [
      "M12 21c-5.5 0-9-4.2-9-8.8C3 7.6 7 4.6 12 4.6s9 3 9 7.6S17.5 21 12 21z",
      "M4.8 8.8 4.2 3.2l5.2 2.5z",
      "M19.2 8.8l.6-5.6-5.2 2.5z",
    ] },
    { id: "an2", from: "#fb923c", to: "#a16207", glyphs: [
      "M12 21 4 10l2-7 4 4h4l4-4 2 7z",
    ] },
    { id: "an3", from: "#e5e7eb", to: "#64748b", glyphs: [
      "M12 20a7.5 7.5 0 1 1 0-15 7.5 7.5 0 0 1 0 15z",
      "M5.5 9a2.6 2.6 0 1 0 .001 0z",
      "M18.5 9a2.6 2.6 0 1 0 .001 0z",
    ] },
    { id: "an4", from: "#fda4af", to: "#a78bfa", glyphs: [
      "M12 21a6.5 6.5 0 1 1 0-13 6.5 6.5 0 0 1 0 13z",
      "M8 9C7 4.5 8 2 9.5 2.5 11 3 11 6 10.5 9z",
      "M16 9c1-4.5 0-7-1.5-6.5C13 3 13 6 13.5 9z",
    ] },
    { id: "an5", from: "#818cf8", to: "#312e81", glyphs: [
      "M12 21c-5 0-8-3.8-8-8.2C4 8 7.4 4.4 12 4.4s8 3.6 8 8.4c0 4.4-3 8.2-8 8.2z",
      "M5 6.5 4.4 3l3.4 1.6z",
      "M19 6.5 19.6 3l-3.4 1.6z",
      "M10.4 13h3.2L12 16z",
    ] },
    { id: "an6", from: "#4ade80", to: "#0ea5e9", glyphs: [
      "M12 20c-5.8 0-9.5-3-9.5-7 0-3.6 2.8-6 6-6.2C9 5.4 10.4 4.6 12 4.6s3 .8 3.5 2.2c3.2.2 6 2.6 6 6.2 0 4-3.7 7-9.5 7z",
    ] },
    { id: "an7", from: "#38bdf8", to: "#1e3a8a", glyphs: [
      "M2 14c4.5-.4 7-5.5 11-5.5S20 12 22 15c-3.5-.8-6-.4-8.5 1 2-2 2.2-4.3.5-5.7-2 3-7 4.2-12 3.7z",
      "M15.5 11.8a.9.9 0 1 0 .001 0z",
    ] },
    { id: "an8", from: "#60a5fa", to: "#0c4a6e", glyphs: [
      "M3 15.5c2.8 0 4.3-2.3 6.8-2.3s3.7 2.3 5.7 2.3 3-1 4.2-2.1c.8.8 1.8 1.3 1.8 1.3-.6 3.6-4.1 6.3-8.6 6.3S4.2 18.9 3 15.5z",
      "M19.5 8.5l2.5-3v6.4l-2.5-2.2z",
      "M8 12.2a.9.9 0 1 0 .001 0z",
    ] },
    { id: "an9", from: "#fbbf24", to: "#78350f", glyphs: [
      "M7 5.5 5.5 2.8 9.6 4M17 5.5l1.5-2.7L14.4 4",
      "M12 20a7.8 7.8 0 1 1 0-15.6A7.8 7.8 0 0 1 12 20z",
      "M8.4 10a2.4 2.4 0 1 0 .001 0zM15.6 10a2.4 2.4 0 1 0 .001 0z",
    ] },
    { id: "an10", from: "#f9a8d4", to: "#7c3aed", glyphs: [
      "M12 12C10.2 8.6 7.2 6.8 4.8 7.8c-2.4 1-2 4.4.4 5.8 2.4 1.4 5 .4 6.8-1.6z",
      "M12 12c1.8-3.4 4.8-5.2 7.2-4.2 2.4 1 2 4.4-.4 5.8-2.4 1.4-5 .4-6.8-1.6z",
      "M11.4 9.8h1.2v6.4h-1.2z",
    ] },
    { id: "an11", from: "#fcd34d", to: "#b45309", glyphs: [
      "M12 21c-3.2 0-5.6-1.7-5.6-4 0-2.3 2.3-4.8 5.6-4.8s5.6 2.5 5.6 4.8c0 2.3-2.4 4-5.6 4z",
      "M6.3 9.1a2.1 2.1 0 1 0 .001 0z",
      "M10.1 6.6a2.1 2.1 0 1 0 .001 0z",
      "M13.9 6.6a2.1 2.1 0 1 0 .001 0z",
      "M17.7 9.1a2.1 2.1 0 1 0 .001 0z",
    ] },

    // cyber
    { id: "cy1", from: "#22d3ee", to: "#0f766e", glyphs: [
      "M7 10a2 2 0 0 1 2-2h6a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2z",
      "M11.2 7h1.6v3h-1.6z",
      "M10.5 1.8h3v2h-3z",
    ] },
    { id: "cy2", from: "#a78bfa", to: "#1e1b4b", glyphs: [
      "M6 6h12v12H6zm3.5 3.5v5h5v-5z",
      "M9 2h1.5v3H9zm4.5 0H15v3h-1.5zM9 19h1.5v3H9zm4.5 0H15v3h-1.5zM2 9h3v1.5H2zm0 4.5h3V15H2zM19 9h3v1.5h-3zm0 4.5h3V15h-3z",
    ] },
    { id: "cy3", from: "#f472b6", to: "#312e81", glyphs: [
      "M4 8h10v2.5H4z",
      "M8 12h12v2.5H8z",
      "M5 16h8v2.5H5z",
    ] },
    { id: "cy4", from: "#60a5fa", to: "#111827", glyphs: [
      "M4 10h16v4a3 3 0 0 1-3 3H7a3 3 0 0 1-3-3z",
      "M4 7h16v2H4z",
    ] },
    { id: "cy5", from: "#34d399", to: "#052e16", glyphs: [
      "M6 7l6 5-6 5z",
      "M13 15h5v2h-5z",
    ] },
    { id: "cy6", from: "#fbbf24", to: "#7c2d12", glyphs: [
      "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zm0 3a6 6 0 1 1 0 12 6 6 0 0 1 0-12z",
      "M15.5 17.5a1.9 1.9 0 1 0 .001 0z",
    ] },
    { id: "cy7", from: "#22d3ee", to: "#4c1d95", glyphs: [
      "M12 7a5 5 0 1 1 0 10 5 5 0 0 1 0-10z",
      "M12 10.4a1.6 1.6 0 1 1 0 3.2 1.6 1.6 0 0 1 0-3.2zM3.5 12.8c0-1 3.8-1.8 8.5-1.8s8.5.8 8.5 1.8-3.8 1.8-8.5 1.8-8.5-.8-8.5-1.8z",
    ] },
    { id: "cy8", from: "#f43f5e", to: "#1e1b4b", glyphs: [
      "M4 4h16v16H4zm2 2v12h12V6z",
      "M13.2 8 10 13h2.4l-1.6 4 4.2-5.6h-2.6L13.2 8z",
    ] },
    { id: "cy9", from: "#e6ecff", to: "#334155", glyphs: [
      "M12 3.5c4.6 0 7.5 3.2 7.5 7.7v9.3l-2.5-2-2.5 2-2.5-2-2.5 2-2.5-2-2.5 2v-8.3c0-4.5 2.9-7.7 7.5-7.7z",
      "M9 10a1.7 1.7 0 1 0 .001 0zM15 10a1.7 1.7 0 1 0 .001 0z",
    ] },
    { id: "cy10", from: "#67e8f9", to: "#1e40af", glyphs: [
      "M7 7h10v10H7zm2.5 2.5v5h5v-5z",
      "M11 2.5h2V6h-2zM11 18h2v3.5h-2zM2.5 11h3.5v2H2.5zM18 11h3.5v2H18z",
    ] },
    { id: "cy11", from: "#86efac", to: "#065f46", glyphs: [
      "M4.9 12.7l1.8 1.8a7.4 7.4 0 0 1 10.6 0l1.8-1.8a10 10 0 0 0-14.2 0z",
      "M7.8 15.6l1.8 1.8a3.4 3.4 0 0 1 4.8 0l1.8-1.8a6 6 0 0 0-8.4 0z",
      "M10.4 19.1l1.6-1.6 1.6 1.6-1.6 1.6z",
    ] },
  ];

  var FAMILIES = [
    { id: "abstract", label: "Abstract" },
    { id: "animals", label: "Animals" },
    { id: "cyber", label: "Cyber" },
  ];

  function family(id) {
    if (/^an/.test(id || "")) return "animals";
    if (/^cy/.test(id || "")) return "cyber";
    return "abstract";
  }

  var uid = 0;

  function el(name, attrs) {
    var n = document.createElementNS("http://www.w3.org/2000/svg", name);
    for (var k in attrs) n.setAttribute(k, attrs[k]);
    return n;
  }

  function make(id, size) {
    var p = null;
    for (var i = 0; i < PRESETS.length; i++) if (PRESETS[i].id === id) p = PRESETS[i];
    if (!p) p = PRESETS[0];

    var gid = "avg" + (++uid);
    var hid = "avh" + uid;
    var sid = "avs" + uid;
    var rid = "avr" + uid;
    var svg = el("svg", { viewBox: "0 0 24 24", "aria-hidden": "true", class: "ab-avatar" });
    if (size) { svg.setAttribute("width", size); svg.setAttribute("height", size); }

    var defs = el("defs", {});

    var grad = el("linearGradient", { id: gid, x1: "0", y1: "0", x2: "1", y2: "1" });
    grad.appendChild(el("stop", { offset: "0", "stop-color": p.from }));
    grad.appendChild(el("stop", { offset: "1", "stop-color": p.to }));
    defs.appendChild(grad);

    var hl = el("radialGradient", { id: hid, cx: "0.30", cy: "0.22", r: "0.9" });
    hl.appendChild(el("stop", { offset: "0", "stop-color": "#ffffff", "stop-opacity": "0.38" }));
    hl.appendChild(el("stop", { offset: "0.45", "stop-color": "#ffffff", "stop-opacity": "0.08" }));
    hl.appendChild(el("stop", { offset: "1", "stop-color": "#ffffff", "stop-opacity": "0" }));
    defs.appendChild(hl);

    var sh = el("radialGradient", { id: sid, cx: "0.72", cy: "0.95", r: "0.9" });
    sh.appendChild(el("stop", { offset: "0", "stop-color": "#070a13", "stop-opacity": "0.5" }));
    sh.appendChild(el("stop", { offset: "0.55", "stop-color": "#070a13", "stop-opacity": "0.14" }));
    sh.appendChild(el("stop", { offset: "1", "stop-color": "#070a13", "stop-opacity": "0" }));
    defs.appendChild(sh);

    var rim = el("linearGradient", { id: rid, x1: "0", y1: "0", x2: "1", y2: "1" });
    rim.appendChild(el("stop", { offset: "0", "stop-color": "#ffffff", "stop-opacity": "0.5" }));
    rim.appendChild(el("stop", { offset: "0.5", "stop-color": "#ffffff", "stop-opacity": "0.06" }));
    rim.appendChild(el("stop", { offset: "1", "stop-color": "#ffffff", "stop-opacity": "0.28" }));
    defs.appendChild(rim);

    // outer glow halo
    var glid = "avgl" + uid;
    var glow = el("radialGradient", { id: glid, cx: "0.5", cy: "0.5", r: "0.95" });
    glow.appendChild(el("stop", { offset: "0", "stop-color": p.from, "stop-opacity": "0.35" }));
    glow.appendChild(el("stop", { offset: "0.5", "stop-color": p.to, "stop-opacity": "0.12" }));
    glow.appendChild(el("stop", { offset: "1", "stop-color": p.from, "stop-opacity": "0" }));
    defs.appendChild(glow);

    // inner depth vignette
    var ivid = "avid" + uid;
    var inv = el("radialGradient", { id: ivid, cx: "0.5", cy: "0.5", r: "0.9" });
    inv.appendChild(el("stop", { offset: "0", "stop-color": "#070a13", "stop-opacity": "0" }));
    inv.appendChild(el("stop", { offset: "0.55", "stop-color": "#070a13", "stop-opacity": "0.2" }));
    inv.appendChild(el("stop", { offset: "1", "stop-color": "#070a13", "stop-opacity": "0.45" }));
    defs.appendChild(inv);

    // lens flare accent
    var flid = "avfl" + uid;
    var flare = el("radialGradient", { id: flid, cx: "0.32", cy: "0.28", r: "0.5" });
    flare.appendChild(el("stop", { offset: "0", "stop-color": "#ffffff", "stop-opacity": "0.5" }));
    flare.appendChild(el("stop", { offset: "1", "stop-color": "#ffffff", "stop-opacity": "0" }));
    defs.appendChild(flare);

    svg.appendChild(defs);

    // base gradient circle
    svg.appendChild(el("circle", { cx: "12", cy: "12", r: "12", fill: "url(#" + gid + ")" }));
    // outer glow halo (slightly larger, behind)
    svg.appendChild(el("circle", { cx: "12", cy: "12", r: "12.6", fill: "url(#" + glid + ")", opacity: "0.6" }));
    // highlight
    svg.appendChild(el("circle", { cx: "12", cy: "12", r: "12", fill: "url(#" + hid + ")" }));
    // shadow
    svg.appendChild(el("circle", { cx: "12", cy: "12", r: "12", fill: "url(#" + sid + ")" }));
    // inner depth vignette
    svg.appendChild(el("circle", { cx: "12", cy: "12", r: "11.5", fill: "url(#" + ivid + ")" }));
    // lens flare
    svg.appendChild(el("circle", { cx: "9", cy: "5", r: "4", fill: "url(#" + flid + ")" }));
    svg.appendChild(el("ellipse", { cx: "8.4", cy: "5.6", rx: "4.8", ry: "2.7", fill: "#ffffff", opacity: "0.09", transform: "rotate(-28 8.4 5.6)" }));

    var g;
    for (g = 0; g < p.glyphs.length; g++) {
      svg.appendChild(el("path", { d: p.glyphs[g], fill: "#ffffff", opacity: "0.12", transform: "translate(-0.2 -0.24)" }));
    }
    for (g = 0; g < p.glyphs.length; g++) {
      svg.appendChild(el("path", { d: p.glyphs[g], fill: "#0b0f1a", opacity: "0.84" }));
    }
    svg.appendChild(el("circle", { cx: "12", cy: "12", r: "11.4", fill: "none", stroke: "url(#" + rid + ")", "stroke-width": "0.9" }));
    return svg;
  }

  function randomId() {
    return PRESETS[Math.floor(Math.random() * PRESETS.length)].id;
  }

  window.ABAvatars = { PRESETS: PRESETS, FAMILIES: FAMILIES, family: family, make: make, randomId: randomId };
})();
