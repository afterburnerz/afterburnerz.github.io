// Archive worker: runs the 7-Zip engine (7z-wasm, see vendor/7z-wasm) off the
// main thread so the page stays responsive while measuring, compressing,
// listing and extracting .7z files. Files are mounted read-only through
// Emscripten's WORKERFS, so they are never copied into WebAssembly memory and
// nothing leaves this device.
import SevenZip from "./vendor/7z-wasm/7zz.es6.js";

var enginePromise = null;
var logs = [];

function engine() {
  if (!enginePromise) {
    enginePromise = SevenZip({
      locateFile: function (p) { return new URL("./vendor/7z-wasm/" + p, import.meta.url).href; },
      print: function (s) { if (logs.length < 4000) logs.push(String(s)); },
      printErr: function (s) { if (logs.length < 4000) logs.push(String(s)); },
    });
    enginePromise.catch(function () { enginePromise = null; });
  }
  return enginePromise;
}

// 7-Zip reports failure through its exit code and log text rather than a
// JavaScript exception, so both are checked.
function run(m, args) {
  logs = [];
  var rc = 0;
  try { rc = m.callMain(args); }
  catch (e) {
    rc = e && typeof e.status === "number" ? e.status : 1;
    if (!rc && !logs.length) logs.push(String((e && e.message) || e));
  }
  if (rc || (logs.join(" ").indexOf("ERROR:") >= 0 && !logs.some(function (l) { return /^Path = /.test(l) || /^Everything is Ok/.test(l); }))) {
    var err = new Error("7-Zip could not process this archive. It may be damaged, password-protected, or use a method this engine does not support.");
    err.zip7 = true;
    throw err;
  }
}

function mkdir(m, path) {
  var cur = "";
  String(path).split("/").forEach(function (part) {
    if (!part) return;
    cur += "/" + part;
    try { m.FS.mkdir(cur); } catch (e) {}
  });
}

function rmrf(m, path) {
  var st;
  try { st = m.FS.stat(path); } catch (e) { return; }
  if (m.FS.isDir(st.mode)) {
    m.FS.readdir(path).forEach(function (n) { if (n !== "." && n !== "..") rmrf(m, path + "/" + n); });
    try { m.FS.rmdir(path); } catch (e) {}
  } else {
    try { m.FS.unlink(path); } catch (e) {}
  }
}

function unmount(m, dir) {
  try { m.FS.unmount(dir); } catch (e) {}
  try { m.FS.rmdir(dir); } catch (e) {}
}

function mountFile(m, dir, file) {
  unmount(m, dir);
  rmrf(m, dir);
  mkdir(m, dir);
  m.FS.mount(m.WORKERFS, { files: [file] }, dir);
  return dir + "/" + file.name;
}

// Compress a small sample blob to estimate the 7z ratio on the main thread's
// behalf. The sample is tiny (at most a few hundred KB), so MEMFS is fine.
async function opEstimate(msg) {
  var m = await engine();
  mkdir(m, "/est");
  mkdir(m, "/est/in");
  var data = new Uint8Array(msg.data);
  var st = m.FS.open("/est/in/sample.bin", "w+");
  m.FS.write(st, data, 0, data.length);
  m.FS.close(st);
  try { m.FS.unlink("/est/out.7z"); } catch (e) {}
  m.FS.chdir("/est");
  try {
    run(m, ["a", "-t7z", "-mx=5", "-mmt=1", "-y", "-bso0", "-bsp0", "/est/out.7z", "in/sample.bin"]);
  } finally {
    try { m.FS.chdir("/"); } catch (e) {}
  }
  var out = m.FS.readFile("/est/out.7z");
  var size = out.length;
  try { m.FS.unlink("/est/out.7z"); } catch (e) {}
  return { size: size, raw: data.length };
}

async function opBuild(msg) {
  var m = await engine();
  var files = msg.files || [];
  if (!files.length) throw new Error("No files to compress.");
  var outPath = "/out/out.7z";
  mkdir(m, "/out");
  rmrf(m, outPath);
  var inPath = "/in";
  unmount(m, inPath);
  rmrf(m, inPath);
  mkdir(m, inPath);
  m.FS.mount(m.WORKERFS, { files: files }, inPath);
  try {
    m.FS.chdir(inPath);
    try {
      run(m, ["a", "-t7z", "-mx=" + (msg.level || 5), "-mmt=1", "-y", "-bso0", "-bsp0", outPath, "--"].concat(msg.names));
    } finally {
      try { m.FS.chdir("/"); } catch (e) {}
    }
    var out;
    try { out = m.FS.readFile(outPath); } catch (e) { throw new Error("7-Zip did not produce an archive."); }
    var copy = new Uint8Array(out.length);
    copy.set(out);
    return { buffer: copy.buffer };
  } finally {
    try { m.FS.chdir("/"); } catch (e) {}
    unmount(m, inPath);
    rmrf(m, outPath);
  }
}

function parseList(text) {
  var entries = [];
  var chunks = text.replace(/\r/g, "\n").split(/Path = /).slice(1);
  chunks.forEach(function (chunk) {
    var lines = chunk.split("\n");
    var p = lines[0].trim();
    if (!p) return;
    var size = 0, packed = 0, folder = false, enc = false, attr = "";
    lines.forEach(function (l) {
      var mm;
      if ((mm = /^Size = (\d+)/.exec(l))) size = Number(mm[1]);
      else if ((mm = /^Packed Size = (\d+)/.exec(l))) packed = Number(mm[1]);
      else if (/^Folder = \+/.test(l)) folder = true;
      else if (/^Encrypted = \+/.test(l)) enc = true;
      else if ((mm = /^Attributes = (.*)$/.exec(l))) attr = mm[1];
    });
    if (folder || /^D/.test(attr.trim()) || /\/$/.test(p)) return;
    entries.push({ path: p, size: size, packed: packed, encrypted: enc });
  });
  return entries;
}

async function opList(msg) {
  var m = await engine();
  var path = mountFile(m, "/work/in", msg.file);
  try {
    run(m, ["l", "-slt", "-ba", path]);
    return { entries: parseList(logs.join("\n")) };
  } finally {
    unmount(m, "/work/in");
  }
}

async function opExtract(msg) {
  var m = await engine();
  var path = mountFile(m, "/work/in", msg.file);
  var outDir = "/work/out";
  rmrf(m, outDir);
  mkdir(m, outDir);
  try {
    run(m, ["x", "-y", "-bso0", "-bsp0", "-o" + outDir, "--", path].concat(msg.names));
    var files = [];
    (function walk(dir, rel) {
      m.FS.readdir(dir).forEach(function (name) {
        if (name === "." || name === "..") return;
        var full = dir + "/" + name;
        var st = m.FS.stat(full);
        if (m.FS.isDir(st.mode)) walk(full, rel + name + "/");
        else if (m.FS.isFile(st.mode)) {
          var data = m.FS.readFile(full);
          var copy = new Uint8Array(data.length);
          copy.set(data);
          files.push({ path: rel + name, size: copy.length, buffer: copy.buffer });
        }
      });
    })(outDir, "");
    return { files: files };
  } finally {
    unmount(m, "/work/in");
    rmrf(m, outDir);
  }
}

async function handle(msg) {
  var result, transfer = [];
  if (msg.op === "estimate") {
    result = await opEstimate(msg);
  } else if (msg.op === "build") {
    result = await opBuild(msg);
    transfer = [result.buffer];
  } else if (msg.op === "list") {
    result = await opList(msg);
  } else if (msg.op === "extract") {
    result = await opExtract(msg);
    transfer = result.files.map(function (f) { return f.buffer; });
  } else {
    throw new Error("Unknown archive operation.");
  }
  return { result: result, transfer: transfer };
}

var chain = Promise.resolve();
self.onmessage = function (ev) {
  var msg = ev.data || {};
  chain = chain.then(function () {
    return handle(msg).then(function (out) {
      self.postMessage({ id: msg.id, ok: true, result: out.result }, out.transfer);
    }, function (err) {
      self.postMessage({ id: msg.id, ok: false, error: ((err && (err.message || err.stack)) || String(err) || "The 7-Zip engine failed.") });
    });
  }).catch(function () {});
};
