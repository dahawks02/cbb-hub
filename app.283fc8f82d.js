// hubcrypto.js - browser side of the hub's file encryption (pairs with hub_crypto.R).
// Uses only WebCrypto (crypto.subtle: PBKDF2, HMAC, AES-CTR) and DecompressionStream("deflate").
// Works in Safari/iOS 16.4+, Chrome/Edge 80+, Firefox 113+, and Node 18+ (same globals), on https:// or localhost.
//
// File layout v1 (all offsets in bytes, n = file length):
//   0..3      "CBH1"
//   4..19     AES-CTR counter block (8 random bytes + 8 zero bytes); counter length 64 bits
//   20..n-33  AES-256-CTR ciphertext of zlib(JSON)   (zlib = RFC1950, what R memCompress(type="gzip") writes)
//   n-32..n-1 HMAC-SHA256(macKey, utf8(name) + 0x00 + bytes[0..n-33])
// Keys: master = PBKDF2-HMAC-SHA256(password, salt, iter, 256 bits) (salt + iter come from the public crypto.json)
//       encKey = HMAC-SHA256(master, "cbbhub-enc-v1"), macKey = HMAC-SHA256(master, "cbbhub-mac-v1")
var HubCrypto = (function () {
  "use strict";
  var te = new TextEncoder(), S = globalThis.crypto.subtle;

  function b64ToBytes(b64) { var s = atob(b64), u = new Uint8Array(s.length); for (var i = 0; i < s.length; i++) u[i] = s.charCodeAt(i); return u; }

  // password -> {enc, mac} non-extractable CryptoKeys (both structured-cloneable: they can be kept in IndexedDB)
  async function deriveKeys(password, params) {
    if (params.v !== 1 || params.kdf !== "PBKDF2-SHA256") throw new Error("unknown crypto.json version");
    var pw = await S.importKey("raw", te.encode(password), "PBKDF2", false, ["deriveBits"]);
    var master = await S.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: b64ToBytes(params.salt), iterations: params.iter }, pw, 256);
    var mk = await S.importKey("raw", master, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    var encRaw = await S.sign("HMAC", mk, te.encode("cbbhub-enc-v1"));
    var macRaw = await S.sign("HMAC", mk, te.encode("cbbhub-mac-v1"));
    return {
      enc: await S.importKey("raw", encRaw, { name: "AES-CTR" }, false, ["decrypt"]),
      mac: await S.importKey("raw", macRaw, { name: "HMAC", hash: "SHA-256" }, false, ["verify"])
    };
  }

  // ArrayBuffer of a .bin file -> JSON text. Throws "MAC" on a wrong password, a corrupt file or a file served under another name.
  async function decryptText(buf, name, keys) {
    var b = new Uint8Array(buf);
    if (b.length < 52 || b[0] !== 67 || b[1] !== 66 || b[2] !== 72 || b[3] !== 49) throw new Error("not a hub file");
    var body = b.subarray(0, b.length - 32), tag = b.subarray(b.length - 32), nm = te.encode(name);
    var msg = new Uint8Array(nm.length + 1 + body.length);
    msg.set(nm, 0); msg[nm.length] = 0; msg.set(body, nm.length + 1);
    if (!(await S.verify("HMAC", keys.mac, tag, msg))) throw new Error("MAC");
    var z = await S.decrypt({ name: "AES-CTR", counter: body.slice(4, 20), length: 64 }, keys.enc, body.subarray(20));
    var stream = new Blob([z]).stream().pipeThrough(new DecompressionStream("deflate"));
    return await new Response(stream).text();
  }

  async function decryptJSON(buf, name, keys) { return JSON.parse(await decryptText(buf, name, keys)); }

  return { deriveKeys: deriveKeys, decryptText: decryptText, decryptJSON: decryptJSON };
})();
if (typeof module !== "undefined") module.exports = HubCrypto;
;
// app.js -- the hub's core: unlock (passphrase -> keys kept in this phone's IndexedDB), the encrypted index (a root
// index plus one sub-index per prefix, read on first use; a v1 index with "files" only is still read), data loading
// (fetch -> verify -> decrypt -> JSON, cached by physical file), the tab router and small shared helpers.
// Pages register themselves in VIEWS (view_*.js):
//   VIEWS.<name> = { tab: {label, order[, href]} (optional; or an array of them), render: function (el, arg) {...} }
//   Tab order: Today 10, Sim 20, 2027 30, 2026 40, Bets 50, Status 90. Route #<name>/<arg>: arg = the rest, decoded.
// Network: this site's own files only. The one planned exception is ESPN's public scoreboard
// (https://site.api.espn.com, live scores on Today); the CSP in index.html allows no other host.
// ASCII only: other characters are written as \u escapes.
var VIEWS = {};
var HUB = (function () {
  "use strict";
  var DB = "cbbhub", STORE = "keys", TZ = "America/Chicago";
  var state = {
    keys: null, params: null, index: null, subs: {}, subLoads: {}, cache: {}, labels: null, labelsFile: null,
    started: false, seq: 0, phase: "boot", t0: Date.now(), bootTimer: null, lastIndexAt: 0,
    unlockMs: null, openMs: null, keyStored: null, persisted: null, persistAsked: false,
    offline: false, swTried: false, swOn: null, swErr: "", pruned: null, errors: [], note: "", phoneP: null, phoneF: null,
    view: null, rebuilt: null
  };
  function now() { return Date.now(); }
  function own(o, k) { return !!o && typeof o === "object" && k != null && Object.prototype.hasOwnProperty.call(o, k); }
  function $(id) { return typeof document !== "undefined" && document.getElementById ? document.getElementById(id) : null; }

  // Script errors are kept for "Copy debug info" on Status (messages only, never data)
  if (typeof window !== "undefined" && window.addEventListener) {
    window.addEventListener("error", function (e) {
      var t = e && e.target, src = t && (t.src || t.href);
      var m = (e && e.message) || (src ? "could not load " + src : "error");
      if (state.errors.length < 20) state.errors.push(String(m).slice(0, 200));
    }, true);
    window.addEventListener("unhandledrejection", function (e) {
      var r = e && e.reason;
      if (state.errors.length < 20) state.errors.push(("promise: " + ((r && r.message) || r)).slice(0, 200));
    });
  }
  // index.html shows "The app did not load" after a few seconds unless this script runs: it ran, so remove that card
  (function () { var bf = $("bootfail"); if (bf && bf.parentNode) bf.parentNode.removeChild(bf); })();

  // ---- errors: a fetch problem (offline, HTTP 5xx / 404) is never reported as a passphrase problem ----
  function fail(kind, msg, status) { var e = new Error(msg); e.kind = kind; if (status) e.status = status; return e; }
  function isMac(e) { return !!e && (e.kind === "mac" || String((e && e.message) || e) === "MAC"); }
  function reason(e) { return String((e && e.message) || e || "unknown error"); }

  // ---- IndexedDB: the derived keys (non-extractable CryptoKeys) and the crypto.json salt they belong to ----
  // Every call gives up after 4 s (an IndexedDB that never answers must not leave the app on "Loading").
  function settle(p, ms, dflt) {
    return new Promise(function (res) {
      var done = false, t = setTimeout(function () { if (!done) { done = true; res(dflt); } }, ms);
      p.then(function (v) { if (!done) { done = true; clearTimeout(t); res(v); } },
        function () { if (!done) { done = true; clearTimeout(t); res(dflt); } });
    });
  }
  function idb() {
    return new Promise(function (res, rej) {
      if (typeof indexedDB === "undefined" || !indexedDB) { rej(new Error("no IndexedDB")); return; }
      var r = indexedDB.open(DB, 1);
      r.onupgradeneeded = function () { r.result.createObjectStore(STORE); };
      r.onsuccess = function () { res(r.result); };
      r.onerror = function () { rej(r.error); };
      r.onblocked = function () { rej(new Error("IndexedDB blocked")); };
    });
  }
  function idbGet(k) {
    return settle(idb().then(function (db) {
      return new Promise(function (res) {
        var t = db.transaction(STORE).objectStore(STORE).get(k);
        t.onsuccess = function () { res(t.result); }; t.onerror = function () { res(undefined); };
      });
    }), 4000, undefined);
  }
  function idbPut(k, v) {
    return settle(idb().then(function (db) {
      return new Promise(function (res) {
        var tx = db.transaction(STORE, "readwrite"); tx.objectStore(STORE).put(v, k);
        tx.oncomplete = function () { res(true); }; tx.onerror = function () { res(false); }; tx.onabort = function () { res(false); };
      });
    }), 4000, false);
  }
  function idbDel(k) {
    return settle(idb().then(function (db) {
      return new Promise(function (res) {
        var tx = db.transaction(STORE, "readwrite"); tx.objectStore(STORE).delete(k);
        tx.oncomplete = function () { res(true); }; tx.onerror = function () { res(false); };
      });
    }), 4000, false);
  }

  // ---- data ----
  function getBin(path, fresh) {
    return fetch(path + (fresh ? "?t=" + now() : ""), { cache: fresh ? "no-store" : "default" }).then(function (r) {
      if (!r.ok) throw fail("fetch", "HTTP " + r.status + " for " + path, r.status);
      // hook for the service worker (web/sw.js, later): it marks a copy it served without the network
      if (r.headers && r.headers.get && r.headers.get("X-Hub-Offline") === "1") setOffline(true);
      return r.arrayBuffer();
    }, function (e) { throw fail("fetch", "no connection (" + reason(e) + ")"); });
  }
  function decrypt(buf, name) {
    return Promise.resolve().then(function () { return HubCrypto.decryptJSON(buf, name, state.keys); }).catch(function (e) {
      if (String((e && e.message) || e) === "MAC") throw fail("mac", "MAC");
      throw fail("data", "could not read " + name + " (" + reason(e) + ")");
    });
  }
  function normIndex(ix) {
    if (!ix || typeof ix !== "object") throw fail("data", "the index is empty");
    if (!ix.files || typeof ix.files !== "object") ix.files = {};
    if (!ix.subs || typeof ix.subs !== "object") ix.subs = {};
    if (!ix.flags || typeof ix.flags !== "object") ix.flags = {};
    return ix;
  }
  function loadIndex() {
    return getBin("d/index.bin", true).then(function (b) { return decrypt(b, "index"); }).then(function (ix) {
      ix = normIndex(ix);
      Object.keys(state.subs).forEach(function (p) {
        var e = ix.subs[p]; if (!e || e.file !== state.subs[p].file) delete state.subs[p];
      });
      state.index = ix; state.lastIndexAt = now();
      swCheck(ix);
      return ix;
    });
  }
  // A name's prefix is the text before its first "/"; names without "/" and names starting "sys/" live in the root.
  function prefixOf(name) {
    var s = String(name), i = s.indexOf("/");
    return (i <= 0 || s.slice(0, 4) === "sys/") ? "" : s.slice(0, i);
  }
  function rootEntry(name) { var ix = state.index; return ix && own(ix.files, name) ? ix.files[name] : null; }
  function loadSub(p) {
    var ix = state.index, e = ix && own(ix.subs, p) ? ix.subs[p] : null;
    if (!e || !e.file) return Promise.resolve(null);
    var c = state.subs[p]; if (c && c.file === e.file) return Promise.resolve(c.json);
    var k = p + "|" + e.file; if (state.subLoads[k]) return state.subLoads[k];
    var pr = getBin("d/" + e.file, false).then(function (b) { return decrypt(b, "sys/index/" + p); }).then(function (j) {
      if (!j || typeof j !== "object") j = {};
      if (!j.files || typeof j.files !== "object") j.files = {};
      var cur = state.index && own(state.index.subs, p) ? state.index.subs[p] : null;
      if (cur && cur.file === e.file) state.subs[p] = { file: e.file, json: j };
      return j;
    });
    state.subLoads[k] = pr;
    var clear = function () { delete state.subLoads[k]; };
    pr.then(clear, clear);
    return pr;
  }
  // The index entry of a logical name (a Promise: loads the prefix's sub-index on first use)
  function entry(name) {
    var r = rootEntry(name); if (r) return Promise.resolve(r);
    var p = prefixOf(name); if (!p) return Promise.resolve(null);
    return loadSub(p).then(function (s) { return s && own(s.files, name) ? s.files[name] : null; });
  }
  // The index entry, now (null while the prefix's sub-index is not loaded yet; HUB.data loads it). Its as_of is the
  // page's freshness (never the as_of inside the data: a reused encrypted file keeps an older one).
  function fileInfo(name) {
    var r = rootEntry(name); if (r) return r;
    var p = prefixOf(name), c = p ? state.subs[p] : null;
    return c && own(c.json.files, name) ? c.json.files[name] : null;
  }
  function fetchFile(name, file) {
    return getBin("d/" + file, false).then(function (b) { return decrypt(b, name); }).then(function (json) {
      state.cache[name] = { file: file, json: json }; return json;
    });
  }
  // D5: a fetch failure (a file or a sub-index file the build has since removed: the previous files are kept for one
  // more publish only) reads the root index again, ONCE per call, and the call goes on with the NEW entries.
  // once() gives a call its own retry; a second fetch failure (or any other kind) is the call's error.
  function once() {
    var used = false;
    return function (e) {
      if (used || !e || e.kind !== "fetch") return Promise.reject(e);
      used = true; return loadIndex();
    };
  }
  // A page's data by logical name: null when the index does not list it (the page then says "not built yet")
  function data(name) {
    if (!state.index) return Promise.resolve(null);
    var again = once();
    var look = function () { return entry(name).catch(function (e) { return again(e).then(function () { return entry(name); }); }); };
    return look().then(function (f) {
      if (!f || !f.file) return null;
      var c = state.cache[name]; if (c && c.file === f.file) return c.json;
      return fetchFile(name, f.file).catch(function (e) {
        // the build moved on since this index was read: read the index again, once, and use the NEW entry
        return again(e).then(look).then(function (g) {
          if (!g || !g.file) return null;
          var c2 = state.cache[name]; if (c2 && c2.file === g.file) return c2.json;
          return fetchFile(name, g.file);
        });
      });
    });
  }
  // Every logical name under a prefix (a Promise of a sorted array)
  function list(prefix) {
    if (!state.index) return Promise.resolve([]);
    var p = String(prefix).replace(/\/+$/, ""), again = once();
    var go = function () {
      var ix = state.index, root = Object.keys(ix.files).filter(function (n) { return n.indexOf(p + "/") === 0; });
      if (!own(ix.subs, p)) return Promise.resolve(root.sort());
      return loadSub(p).then(function (s) { return root.concat(Object.keys((s && s.files) || {})).sort(); });
    };
    return go().catch(function (e) { return again(e).then(go); });
  }

  // ---- labels (R/labels.R builds "sys/labels": key -> {text, kind[, rule, until, early, season]}) ----
  function loadLabels() {
    var f = rootEntry("sys/labels");
    if (!f || !f.file) { state.labels = null; state.labelsFile = null; return Promise.resolve(null); }
    if (state.labels && state.labelsFile === f.file) return Promise.resolve(state.labels);
    return data("sys/labels").then(function (L) { state.labels = L || null; state.labelsFile = f.file; return state.labels; },
      function () { return state.labels; });
  }
  function dayOf(s) { var m = /^(\d{4}-\d{2}-\d{2})/.exec(String(s == null ? "" : s)); return m ? m[1] : null; }
  // The early-season window end in force: the base date, moved later (never earlier) by diamond_sim's own date
  function earlyUntil(base, ext) { var u = dayOf(base), x = dayOf(ext); return x && (!u || x > u) ? x : u; }
  // D-E7, the twin of R/labels.R: a date on or before the window end is "early", after it "season"; an unknown date
  // (or no window) counts as early, so the label rather shows once too often than once too few.
  function labelRule(date, until, ext) {
    var d = dayOf(date), u = earlyUntil(until, ext);
    if (!d || !u) return "early";
    return d <= u ? "early" : "season";
  }
  function labelMap() {
    var L = state.labels;
    return L && typeof L === "object" ? (L.labels && typeof L.labels === "object" ? L.labels : L) : {};
  }
  // A label key, or {key, date, data_date, team, ...}, resolved to {key, text, kind}; {text, kind} passes through
  function labelObj(x) {
    var o = typeof x === "string" ? { key: x } : (x && typeof x === "object" ? x : {});
    if (o.key == null && o.text != null) return { key: null, text: String(o.text), kind: String(o.kind || "") };
    var M = labelMap(), key = o.key, e = own(M, key) ? M[key] : null;
    if (!e || typeof e !== "object") return { key: key, text: String(key == null ? "" : key), kind: "missing" };
    var d = dayOf(o.date);
    if (e.rule === "ds" && o.date != null && o.date !== "") {
      var k2 = labelRule(o.date, e.until, e.until_ext) === "early" ? e.early : e.season;
      if (own(M, k2) && M[k2] && typeof M[k2] === "object") { key = k2; e = M[k2]; }
    }
    var fill = {};
    Object.keys(o).forEach(function (n) { if (n !== "key" && o[n] != null && typeof o[n] !== "object") fill[n] = String(o[n]); });
    if (d) fill.date = d;
    var txt = String(e.text == null ? "" : e.text).replace(/\{([a-z_]+)\}/g, function (m, n) {
      return own(fill, n) && fill[n] !== "" ? fill[n] : m;
    });
    return { key: key, text: txt, kind: String(e.kind || "") };
  }
  // The label as HTML: <span class="label k-<kind>">; kind "early" is orange and bold (app.css)
  function label(x) {
    var o = labelObj(x); if (!o.text) return "";
    return '<span class="label k-' + String(o.kind || "plain").replace(/[^a-z0-9_-]/gi, "") + '">' + esc(o.text) + "</span>";
  }

  // ---- unlock ----
  function main() { return $("main"); }
  function setPhase(s) {
    state.phase = s;
    if (typeof document !== "undefined" && document.body && document.body.setAttribute) document.body.setAttribute("data-hub", s);
  }
  function emit(type, detail) {
    try { document.dispatchEvent(new CustomEvent(type, { detail: detail })); } catch (e) { /* an old browser: no event */ }
  }
  function standalone() {
    try { return navigator.standalone === true || !!(window.matchMedia && window.matchMedia("(display-mode: standalone)").matches); }
    catch (e) { return false; }
  }
  function touchPhone() {
    var n = typeof navigator !== "undefined" ? navigator : {};
    var ua = n.userAgent || "";   // a phone or tablet (an iPad reports a Mac user agent with touch points)
    return /iPhone|iPad|iPod|Android/.test(ua) || (/Macintosh/.test(ua) && (n.maxTouchPoints || 0) > 1);
  }
  function homeHint() {
    return '<p class="hint small">On the iPhone: open this site in Safari, tap Share, then <b>Add to Home Screen</b>, and ' +
      "unlock it from that new icon. The icon keeps the key and the data (a Safari tab can forget them after 7 days).</p>";
  }
  function showUnlock(msg) {
    stopBootTimer(); setPhase("unlock");
    $("tabs").innerHTML = "";
    main().innerHTML = '<div class="card unlock"><h2>Unlock</h2><p class="muted small">Type the site passphrase (from ' +
      "hub_set_password()). This phone keeps the key afterwards, so you type it once.</p>" +
      (standalone() || !touchPhone() ? "" : homeHint()) +
      '<input id="pw" type="password" autocomplete="current-password" autocapitalize="none" spellcheck="false" ' +
      'placeholder="passphrase"><button id="go">Unlock</button><p id="msg" class="small ' + (msg ? "bad" : "muted") + '">' +
      esc(msg || "") + "</p></div>";
    var go = function () {
      var pw = $("pw").value.trim(); if (!pw) return;
      var m = $("msg"); m.className = "small muted"; m.textContent = "Checking (a second or two)...";
      var t = now();
      Promise.resolve().then(function () { return HubCrypto.deriveKeys(pw, state.params); })
        .catch(function (e) { throw fail("crypto", "this browser could not derive the key (" + reason(e) + ")"); })
        .then(function (k) { state.keys = k; return loadIndex(); })
        .then(function () {
          state.unlockMs = now() - t;
          return idbPut("k", { salt: state.params.salt, enc: state.keys.enc, mac: state.keys.mac });
        })
        .then(function (ok) { state.keyStored = !!ok; start(); })
        .catch(function (e) {
          state.keys = null;
          if (isMac(e)) showUnlock("That passphrase does not open this site.");
          else if (e && e.kind === "crypto") showUnlock("Could not unlock: " + reason(e));
          else showUnlock("Could not load the site (" + reason(e) + "). Check the connection and tap Unlock again.");
        });
    };
    $("go").onclick = go;
    $("pw").onkeydown = function (e) { if (e.key === "Enter") go(); };
    emit("hub:state", { phase: "unlock" });
  }
  // With a stored key, the root index failed for a reason other than a wrong key (MAC). A fetch failure (D3: offline,
  // HTTP 5xx / 404) offers Retry only and never mentions the passphrase. Any other failure (an unreadable index, or a
  // stored key this browser can no longer use) offers Retry AND typing the passphrase again (that clears the key).
  function showRetry(e) {
    stopBootTimer(); setPhase("retry");
    $("tabs").innerHTML = "";
    var net = !!e && e.kind === "fetch";
    main().innerHTML = '<div class="card"><h2>' + (net ? "Could not load the site" : "Could not open the site") + '</h2><p class="small">' +
      esc(reason(e)) + "</p>" + (net ?
      '<p class="small muted">This is a connection or server problem, so there is nothing to type. Check the connection, ' +
      'then tap Retry.</p><button id="retry" class="btn">Retry</button>' :
      '<p class="small muted">Tap Retry. If this keeps happening, type the passphrase again: this phone then makes a new key.</p>' +
      '<button id="retry" class="btn">Retry</button> <button id="retry-pw" class="linkbtn">Type the passphrase again</button>') +
      "</div>";
    $("retry").onclick = function () { main().innerHTML = '<div class="card muted">Loading&hellip;</div>'; boot(); };
    if ($("retry-pw")) $("retry-pw").onclick = lock;
    emit("hub:state", { phase: "retry", kind: (e && e.kind) || "" });
  }
  function hardReload() {
    try { location.replace(location.pathname + "?r=" + now() + location.hash); } catch (e) { location.reload(); }
  }
  function showStuck() {
    setPhase("stuck");
    main().innerHTML = '<div class="card err-card"><h2>The app did not finish loading</h2><p class="small">It waited 20 ' +
      'seconds. Reload it; if this keeps happening, use "Copy debug info" on Status once it opens.</p>' +
      '<button id="reload" class="btn">Reload</button></div>';
    $("reload").onclick = hardReload;
    emit("hub:state", { phase: "stuck" });
  }
  function startBootTimer() {
    stopBootTimer();
    state.bootTimer = setTimeout(function () { if (state.phase === "boot") showStuck(); }, 20000);
  }
  function stopBootTimer() { if (state.bootTimer) { clearTimeout(state.bootTimer); state.bootTimer = null; } }
  function lock() {
    idbDel("k");
    state.keys = null; state.index = null; state.cache = {}; state.subs = {}; state.labels = null; state.labelsFile = null;
    state.keyStored = null; showUnlock("");
  }
  // Ask the phone to keep this site's storage (iOS may otherwise clear a Safari tab's storage after 7 days)
  function persist() {
    if (state.persistAsked) return; state.persistAsked = true;
    var s = typeof navigator !== "undefined" && navigator.storage;
    if (!s || !s.persist) return;
    (s.persisted ? s.persisted() : Promise.resolve(false)).then(function (p) { return p ? true : s.persist(); })
      .then(function (p) { state.persisted = !!p; }, function () { state.persisted = null; });
  }

  // ---- service worker (web/sw.js, a later package): registered only when the index says flags.sw = true; with
  // flags.sw = false an earlier registration is removed (the kill switch). Nothing happens until sw.js exists.
  // NOTE for that package: the CSP's worker-src (blob: only) also governs service workers; add 'self' with sw.js. ----
  // The kill switch removes only the hub's OWN registration: one whose scope lies under this page's folder (the same
  // host also serves other GitHub Pages sites, e.g. https://<user>.github.io/<other repo>/, and their workers stay).
  function baseOf(href) { return String(href || "").split("#")[0].split("?")[0].replace(/[^\/]*$/, ""); }
  function swMine(scope, href) { var b = baseOf(href); return !!b && String(scope || "").indexOf(b) === 0; }
  function swCheck(ix) {
    var sw = typeof navigator !== "undefined" ? navigator.serviceWorker : null;
    if (!sw || typeof location === "undefined" || !/^https?:$/.test(location.protocol) || state.swTried) return;
    if (ix.flags.sw === true) {
      state.swTried = true;
      sw.register("sw.js", { scope: "./" }).then(function () { state.swOn = true; },
        function (e) { state.swOn = false; state.swErr = reason(e); });
    } else if (ix.flags.sw === false && sw.getRegistrations) {
      state.swTried = true;
      sw.getRegistrations().then(function (rs) {
        rs.forEach(function (r) { if (r && swMine(r.scope, location.href)) r.unregister(); });
        state.swOn = false;
      }, function () {});
    }
  }
  function onSwMessage(e) {   // the prune hook: the service worker reports the old copies it removed
    var m = (e && e.data) || {};
    if (m.type === "pruned") { state.pruned = { files: +m.files || 0, bytes: +m.bytes || 0, at: now() }; notes(); }
    if (m.type === "offline") setOffline(!!m.on);
  }
  if (typeof navigator !== "undefined" && navigator.serviceWorker && navigator.serviceWorker.addEventListener)
    navigator.serviceWorker.addEventListener("message", onSwMessage);
  function setOffline(on) { if (state.offline !== on) { state.offline = on; notes(); } }

  // ---- router ----
  function tabs() {
    var out = [];
    Object.keys(VIEWS).forEach(function (n) {
      var v = VIEWS[n], t = v && v.tab; if (!t) return;
      (Array.isArray(t) ? t : [t]).forEach(function (x) {
        if (!x || !x.label) return;
        out.push({ name: n, label: String(x.label), order: isFinite(+x.order) ? +x.order : 999, href: String(x.href || "#" + n) });
      });
    });
    out.sort(function (a, b) { return a.order - b.order || (a.label < b.label ? -1 : a.label > b.label ? 1 : 0); });
    return out;
  }
  function parseHash() {
    var raw = String(location.hash || "").replace(/^#/, ""), parts = raw.split("/"), arg = parts.slice(1).join("/");
    try { arg = decodeURIComponent(arg); } catch (e) { /* keep it as typed */ }
    return { raw: raw, name: parts[0], arg: arg };
  }
  function defaultView() {
    if (VIEWS.today) return "today";
    var t = tabs(); return t.length ? t[0].name : Object.keys(VIEWS)[0];
  }
  function drawTabs(name, raw) {
    var t = tabs(), on = null, best = -1;
    t.forEach(function (x) {
      var h = x.href.replace(/^#/, "");
      if ((raw === h || raw.indexOf(h + "/") === 0) && h.length > best) { best = h.length; on = x; }
    });
    if (!on) t.forEach(function (x) { if (!on && x.name === name) on = x; });
    $("tabs").innerHTML = t.map(function (x) {
      return '<a href="' + esc(x.href) + '"' + (x === on ? ' class="on" aria-current="page"' : "") + ">" + esc(x.label) + "</a>";
    }).join("");
  }
  function errorCard(e) {
    return '<div class="card err-card"><b>This page could not be shown</b><div class="small">' + esc(reason(e)) + "</div>" +
      '<button class="btn small" data-act="again">Try again</button></div>';
  }
  function route(opt) {
    opt = opt || {};
    if (!state.index) return;
    var r = parseHash(), name = r.name, arg = r.arg;
    if (!name || !VIEWS[name] || typeof VIEWS[name].render !== "function") { name = defaultView(); arg = ""; r.raw = name; }
    if (!name) return;
    var seq = ++state.seq, m = main(), el = document.createElement("div");
    state.view = name; state.rebuilt = null;
    drawTabs(name, r.raw);
    el.className = "view"; el.innerHTML = '<div class="card muted">Loading&hellip;</div>';
    m.innerHTML = ""; m.appendChild(el);
    setPhase("loading"); notes();
    if (!opt.keepScroll) window.scrollTo(0, 0);
    var finish = function (ok, e) {
      if (seq !== state.seq) return;    // the user moved on: a late page never draws over the new one
      if (!ok) {
        el.innerHTML = errorCard(e);
        var b = el.querySelector('[data-act="again"]'); if (b) b.onclick = function () { route({ keepScroll: true }); };
      }
      setPhase(ok ? "ready" : "error");
      emit("hub:rendered", { route: r.raw, view: name, ok: ok });
    };
    loadLabels().then(function () {           // labels are read before the page draws, so HUB.label is synchronous
      if (seq !== state.seq) return;
      var p; try { p = VIEWS[name].render(el, arg); } catch (e) { p = Promise.reject(e); }
      return Promise.resolve(p);
    }).then(function () { finish(true); }, function (e) { finish(false, e); });
  }
  function header() {
    var ix = state.index; if (!ix) return;
    var stale = !ix.replay && ix.today && ix.today !== centralDate(now()), a = $("asof");
    if (a) {
      a.textContent = (ix.replay ? "REPLAY " + ix.today + " \u00b7 " : "") + "built " + ago(ix.built_at);
      a.className = "small " + (stale ? "warn" : "muted");
    }
    var f = $("foot");
    if (f) {
      f.innerHTML = "Stats: PEARatings \u00b7 Lines: The Odds API \u00b7 Scores: ESPN \u00b7 Weather: Open-Meteo<br>" +
        '<button class="linkbtn" id="lockbtn">Lock this phone</button>';
      $("lockbtn").onclick = lock;
    }
  }
  // Notes above the page: offline, a failed refresh, a key this phone could not keep, the Home Screen hint
  function notes() {
    if (typeof document === "undefined") return;
    var n = $("note");
    if (!n) {
      var m = main(); if (!m || !m.parentNode) return;
      n = document.createElement("div"); n.id = "note"; m.parentNode.insertBefore(n, m);
    }
    var h = "", ix = state.index;
    if (state.offline) {
      h += '<div class="banner">Offline: showing the last copy' + (ix ? " (built " + esc(ago(ix.built_at)) + ")" : "") + ".</div>";
    }
    if (state.note) h += '<div class="banner">' + esc(state.note) + "</div>";
    if (state.rebuilt && state.rebuilt.seq === state.seq) {
      h += '<div class="hint small row" id="rebuilt-note"><span class="grow">New data was built ' + esc(ago(state.rebuilt.built_at) || "") +
        " since this page opened; the page was kept as it is.</span>" +
        '<button class="linkbtn" data-act="rebuilt">Show the new data</button></div>';
    }
    if (state.keyStored === false) h += '<div class="banner">This phone could not keep the key, so it will ask for the passphrase ' +
      "each time the site opens (private browsing, or website data turned off?). The site works until you close it.</div>";
    if (ix && !standalone() && touchPhone() && !store.get("hint.home.off", false))
      h += '<div class="hint small row"><span class="grow">Tip: Share, then Add to Home Screen, then open the site from that ' +
        'icon: it keeps the key and the data longer.</span><button class="linkbtn" data-act="hint-off">Hide</button></div>';
    n.innerHTML = h;
    var b = n.querySelector('[data-act="hint-off"]'); if (b) b.onclick = function () { store.set("hint.home.off", true); notes(); };
    var rb = n.querySelector('[data-act="rebuilt"]');
    if (rb) rb.onclick = function () { state.rebuilt = null; route({ keepScroll: true }); };
  }
  function refresh() {
    var b = $("refresh"); if (b) b.disabled = true;
    loadIndex().then(function () { state.cache = {}; state.note = ""; setOffline(false); header(); route({ keepScroll: true }); },
      function (e) {
        state.note = "Could not refresh (" + reason(e) + "): showing what was loaded before.";
        if (e && e.kind === "fetch") setOffline(true);
        notes();
      }).then(function () { if (b) b.disabled = false; });
  }
  // Back in the app (or a page restored from the back-forward cache): read the index again; when the build changed,
  // redraw the page too, not only the header. A page with state worth keeping (e.g. Sim: a typed line, a running
  // 1,000-game result) opts out:
  //   VIEWS.x.keepOnRebuild = true      the page stays; a quiet note offers "Show the new data" (a redraw)
  //   VIEWS.x.onRebuild = function (info) {...}   called instead of the redraw with {before, built_at}; returning
  //                                       true asks for the redraw after all; anything else keeps the page as it is
  function onRebuild(before, ix) {
    var v = state.view && own(VIEWS, state.view) ? VIEWS[state.view] : null, info = { before: before, built_at: ix.built_at };
    if (v && typeof v.onRebuild === "function") {
      var r = false; try { r = v.onRebuild(info); } catch (e) { r = false; }
      if (r === true) route({ keepScroll: true }); else notes();
    } else if (v && v.keepOnRebuild) { state.rebuilt = { seq: state.seq, built_at: ix.built_at }; notes(); }
    else route({ keepScroll: true });
  }
  function onVisible() {
    if (document.visibilityState === "hidden" || !state.keys || !state.index || now() - state.lastIndexAt < 15000) return;
    var before = state.index.built_at;
    loadIndex().then(function (ix) {
      state.note = ""; setOffline(false); header();
      if (ix.built_at !== before) onRebuild(before, ix); else notes();
    }, function (e) { if (e && e.kind === "fetch") setOffline(true); header(); });
  }
  function start() {
    stopBootTimer();
    header();
    if (!state.started) {      // listeners are added once per page load, not again after Lock + unlock
      state.started = true;
      window.addEventListener("hashchange", function () { route(); });
      var b = $("refresh"); if (b) b.addEventListener("click", refresh);
      document.addEventListener("visibilitychange", onVisible);
      window.addEventListener("pageshow", function (e) { if (e && e.persisted) onVisible(); });
    }
    persist();
    route();
  }
  function boot() {
    setPhase("boot"); startBootTimer(); state.t0 = now();
    fetch("crypto.json?t=" + now(), { cache: "no-store" }).then(function (r) {
      if (!r.ok) throw fail("fetch", "HTTP " + r.status + " for crypto.json", r.status);
      return r.json().catch(function () { throw fail("data", "crypto.json is not readable"); });
    }, function (e) { throw fail("fetch", "no connection (" + reason(e) + ")"); }).then(function (p) {
      state.params = p;
      return idbGet("k").then(function (k) {
        if (!k || !k.enc || !k.mac) return showUnlock("");
        if (k.salt !== p.salt) return showUnlock("The site's passphrase has changed: type the new one.");
        state.keys = { enc: k.enc, mac: k.mac }; state.keyStored = true;
        return loadIndex().then(function () { state.openMs = now() - state.t0; start(); }, function (e) {
          if (isMac(e)) { state.keys = null; showUnlock("The site's passphrase has changed: type the new one."); }
          else showRetry(e);
        });
      });
    }).catch(function (e) { showRetry(e); });
  }

  // ---- Central time (the site's clock). Intl when the browser has it; otherwise the US rule (daylight time from the
  // second Sunday of March 2:00 to the first Sunday of November 2:00) ----
  function sunday(y, mon, n, hourUTC) {
    var dow = new Date(Date.UTC(y, mon, 1)).getUTCDay();
    return Date.UTC(y, mon, 1 + (7 - dow) % 7 + 7 * (n - 1), hourUTC);
  }
  function ruleOffsetMin(ms) {
    var y = new Date(ms).getUTCFullYear();
    return ms >= sunday(y, 2, 2, 8) && ms < sunday(y, 10, 1, 7) ? -300 : -360;
  }
  var dtf = null;
  function intlParts(ms) {
    if (typeof Intl === "undefined" || !Intl.DateTimeFormat) return null;
    try {
      if (!dtf) dtf = new Intl.DateTimeFormat("en-US", { timeZone: TZ, hourCycle: "h23", year: "numeric", month: "2-digit",
        day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
      var o = {}; dtf.formatToParts(new Date(ms)).forEach(function (p) { o[p.type] = p.value; });
      return { y: +o.year, mo: +o.month, d: +o.day, h: (+o.hour) % 24, mi: +o.minute, s: +o.second };
    } catch (e) { return null; }
  }
  function ruleParts(ms) {
    var t = new Date(ms + ruleOffsetMin(ms) * 60000);
    return { y: t.getUTCFullYear(), mo: t.getUTCMonth() + 1, d: t.getUTCDate(), h: t.getUTCHours(), mi: t.getUTCMinutes(),
      s: t.getUTCSeconds() };
  }
  function ctParts(ms) { return intlParts(ms) || ruleParts(ms); }
  function p2(n) { return (n < 10 ? "0" : "") + n; }
  // The Central date ("YYYY-MM-DD") of an instant (ms; default: now, by this phone's clock)
  function centralDate(ms) { var p = ctParts(ms == null ? now() : ms); return p.y + "-" + p2(p.mo) + "-" + p2(p.d); }
  function offsetMin(ms) {
    var p = ctParts(ms);
    return Math.round((Date.UTC(p.y, p.mo - 1, p.d, p.h, p.mi, p.s) - Math.floor(ms / 1000) * 1000) / 60000);
  }
  // "YYYY-MM-DD HH:MM" in Central time -> a Date (two passes, so the hours next to a DST change come out right)
  function fromCentral(s) {
    var m = /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2}))?/.exec(String(s)); if (!m) return null;
    var u = Date.UTC(+m[1], +m[2] - 1, +m[3], m[4] ? +m[4] : 0, m[5] ? +m[5] : 0);
    var t = u - offsetMin(u + 6 * 3600000) * 60000;
    return new Date(u - offsetMin(t) * 60000);
  }

  // ---- helpers shared by the pages ----
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function num(x, d) { return (x == null || isNaN(x)) ? "\u2013" : Number(x).toFixed(d == null ? 1 : d); }
  function sgn(x, d) { return (x == null || isNaN(x)) ? "\u2013" : (x > 0 ? "+" : "") + Number(x).toFixed(d == null ? 1 : d); }
  function pct(x, d) { return (x == null || isNaN(x)) ? "\u2013" : (x > 0 ? "+" : "") + (100 * x).toFixed(d == null ? 1 : d) + "%"; }
  function odds(o) { return (o == null || isNaN(o)) ? "\u2013" : (o > 0 ? "+" + o : String(o)); }
  function money(x) { return (x == null || isNaN(x)) ? "\u2013" : (x < 0 ? "-$" : "$") + Math.abs(x).toFixed(Math.abs(x) % 1 ? 2 : 0); }
  // Two kinds of time strings arrive: ISO UTC from the odds feed and ESPN ("2026-04-10T23:00:00Z", "2026-04-10T23:00Z")
  // and the build's own Central-time stamps ("2026-04-10 18:05")
  function toDate(s) {
    if (s == null || s === "") return null; s = String(s);
    return /T\d/.test(s) && /(Z|[+-]\d{2}:?\d{2})$/.test(s) ? new Date(s) : fromCentral(s);
  }
  function timeCT(s) {
    var d = toDate(s); return d && !isNaN(d) ? d.toLocaleTimeString("en-US", { timeZone: TZ, hour: "numeric", minute: "2-digit" }) : "";
  }
  function dayCT(s) {
    var d = toDate(s);
    return d && !isNaN(d) ? d.toLocaleDateString("en-US", { timeZone: TZ, weekday: "short", month: "short", day: "numeric" }) : "";
  }
  function ago(s) {
    var d = toDate(s); if (!d || isNaN(d)) return "";
    var m = Math.round((now() - d.getTime()) / 60000);
    return m < 1 ? "just now" : m < 60 ? m + " min ago" : m < 1440 ? Math.round(m / 60) + " h ago" : Math.round(m / 1440) + " d ago";
  }
  // Banners at the top of a page: its last rebuild failed (or it is paused); the site was not built today (Central
  // date by the PHONE's clock); the page's own day is not the build's day. opt.phoneDate = false leaves out the
  // "not today's data" banner (frozen pages, e.g. the 2026 archive). Times come from the index entry (fileInfo).
  function freshness(name, d, dayField, opt) {
    opt = opt || {};
    var f = fileInfo(name), out = "", ix = state.index, why = (d && d.reason) || (f && f.error) || "";
    if (f && f.status === "paused") out += '<div class="banner">Paused' + (why ? ": " + esc(why) : "") +
      (f.as_of ? " (as of " + esc(f.as_of) + ")" : "") + ".</div>";
    else if (f && f.status && f.status !== "ok") out += '<div class="banner err">This page could not be rebuilt at the last run (' +
      esc(f.error || f.status) + "); showing the copy from " + esc(f.as_of || "earlier") + ".</div>";
    if (ix && !ix.replay && opt.phoneDate !== false && ix.today && ix.today !== centralDate(now()))
      out += '<div class="banner stale">Not today\'s data: the site was last built ' + esc(ago(ix.built_at) || ix.built_at || "earlier") +
        " (" + esc(dayCT(ix.today + "T17:00:00Z") || ix.today) + "). The laptop may be off or asleep.</div>";
    else if (d && dayField && ix && d[dayField] && d[dayField] !== ix.today)
      out += '<div class="banner">This is ' + esc(d[dayField]) + "'s data, not today's.</div>";
    return out;
  }
  // rows from a column-wise data frame ({col: [...], ...}) to an array of objects
  function rows(df) {
    if (!df) return []; if (Array.isArray(df)) return df; var k = Object.keys(df); if (!k.length) return [];
    var n = Array.isArray(df[k[0]]) ? df[k[0]].length : 1, out = [];
    for (var i = 0; i < n; i++) { var o = {}; k.forEach(function (c) { o[c] = Array.isArray(df[c]) ? df[c][i] : df[c]; }); out.push(o); }
    return out;
  }
  // A sortable table. cols: [{k, t (title), f (format fn), r (right-align)}]
  function table(rs, cols, opt) {
    opt = opt || {}; var id = "t" + Math.random().toString(36).slice(2), sortK = opt.sort || null, desc = opt.desc !== false;
    function cmp(a, b) {
      var x = a[sortK], y = b[sortK]; if (x == null) return 1; if (y == null) return -1;
      return (x < y ? -1 : x > y ? 1 : 0) * (desc ? -1 : 1);
    }
    function draw() {
      var dd = rs.slice(); if (sortK) dd.sort(cmp);
      if (opt.limit) dd = dd.slice(0, opt.limit);
      var h = "<table><thead><tr>" + cols.map(function (c) {
        var arrow = sortK === c.k ? (desc ? " \u25be" : " \u25b4") : "";
        return '<th data-k="' + esc(c.k) + '" class="' + (c.r ? "r" : "") + '">' + esc(c.t) + arrow + "</th>";
      }).join("") + "</tr></thead><tbody>" + dd.map(function (r) {
        return "<tr>" + cols.map(function (c) {
          var v = c.f ? c.f(r[c.k], r) : esc(r[c.k]); return '<td class="' + (c.r ? "r" : "") + '">' + (v == null ? "" : v) + "</td>";
        }).join("") + "</tr>";
      }).join("") + "</tbody></table>";
      var el = $(id);
      if (el) {
        el.innerHTML = h;
        el.querySelectorAll("th").forEach(function (th) {
          th.onclick = function () {
            var k = th.getAttribute("data-k"); if (sortK === k) desc = !desc; else { sortK = k; desc = true; }
            draw();
          };
        });
      }
    }
    setTimeout(draw, 0);
    return '<div class="tablewrap" id="' + id + '"></div>';
  }
  // A small line chart (inline SVG), kept for the pages that use it; HUB.svg.line is the fuller one
  function sparkline(ys, opt) {
    opt = opt || {}; if (!ys || ys.length < 2) return "";
    var w = 600, h = 150, p = 6, lo = Math.min.apply(null, ys.concat([0])), hi = Math.max.apply(null, ys.concat([0]));
    if (hi === lo) hi = lo + 1;
    var X = function (i) { return p + i * (w - 2 * p) / (ys.length - 1); };
    var Y = function (v) { return h - p - (v - lo) * (h - 2 * p) / (hi - lo); };
    var path = ys.map(function (v, i) { return (i ? "L" : "M") + X(i).toFixed(1) + " " + Y(v).toFixed(1); }).join(" ");
    return '<svg class="chart" viewBox="0 0 ' + w + " " + h + '" preserveAspectRatio="none"><line x1="0" x2="' + w + '" y1="' + Y(0) +
      '" y2="' + Y(0) + '" stroke="var(--line)" stroke-dasharray="4 4"/><path d="' + path + '" fill="none" stroke="' +
      esc(opt.color || "var(--accent)") + '" stroke-width="2.5" vector-effect="non-scaling-stroke"/></svg>';
  }
  function f1(x) { return String(Math.round(x * 10) / 10); }
  // HUB.svg.hist(counts, opt): a bar chart. counts: numbers. opt: labels (array or function(i)), mark (index drawn in
  // the warning colour), color, height (viewBox units, default 120; the width is 360), title (for screen readers)
  function svgHist(counts, opt) {
    opt = opt || {}; var n = counts ? counts.length : 0; if (!n) return "";
    var w = 360, h = opt.height || 120, pb = 16, pt = 4;
    var vals = counts.map(function (c) { return +c > 0 ? +c : 0; }), max = Math.max.apply(null, vals.concat([1]));
    var lab = function (i) {
      return typeof opt.labels === "function" ? opt.labels(i) : (opt.labels && opt.labels[i] != null ? opt.labels[i] : String(i));
    };
    var bw = w / n, out = ['<line x1="0" x2="' + w + '" y1="' + (h - pb) + '" y2="' + (h - pb) + '" stroke="var(--line)"/>'];
    vals.forEach(function (v, i) {
      var bh = (h - pb - pt) * v / max, fill = i === opt.mark ? "var(--warn)" : (opt.color || "var(--accent)");
      out.push('<rect x="' + f1(i * bw + bw * 0.1) + '" y="' + f1(h - pb - bh) + '" width="' + f1(Math.max(bw * 0.8, 0.5)) +
        '" height="' + f1(bh) + '" fill="' + esc(fill) + '"><title>' + esc(lab(i) + ": " + v) + "</title></rect>");
    });
    var step = Math.max(1, Math.ceil(n / 8));
    for (var i = 0; i < n; i += step) {
      out.push('<text x="' + f1(i * bw + bw / 2) + '" y="' + (h - 3) + '" text-anchor="middle">' + esc(lab(i)) + "</text>");
    }
    return '<svg class="chart hist" viewBox="0 0 ' + w + " " + h + '" role="img" aria-label="' + esc(opt.title || "chart") + '">' +
      out.join("") + "</svg>";
  }
  // HUB.svg.line(series, opt): one or more lines. series: numbers, or [{ys, color, label}]. opt: xs (x labels; the
  // first and last are drawn), zero (draw y = 0), min, max, height (default 140), title, fmt (y label format)
  function svgLine(series, opt) {
    opt = opt || {};
    var multi = series && series.length && series[0] !== null && typeof series[0] === "object" && series[0].ys;
    var S = multi ? series : [{ ys: series || [] }];
    var all = [];
    S.forEach(function (s) { (s.ys || []).forEach(function (v) { if (v != null && !isNaN(v)) all.push(+v); }); });
    var n = Math.max.apply(null, S.map(function (s) { return (s.ys || []).length; }).concat([0]));
    if (n < 2 || !all.length) return "";
    var ext = opt.zero ? all.concat([0]) : all;
    var lo = opt.min != null ? +opt.min : Math.min.apply(null, ext), hi = opt.max != null ? +opt.max : Math.max.apply(null, ext);
    if (hi === lo) hi = lo + 1;
    var w = 360, h = opt.height || 140, pl = 30, pr = 6, pt = 6, pb = 16;
    var fmt = opt.fmt || function (v) { return String(Math.round(v * 10) / 10); };
    var X = function (i) { return pl + i * (w - pl - pr) / (n - 1); };
    var Y = function (v) { return h - pb - (v - lo) * (h - pt - pb) / (hi - lo); };
    var out = ['<text x="' + (pl - 3) + '" y="' + f1(Y(hi) + 4) + '" text-anchor="end">' + esc(fmt(hi)) + "</text>",
      '<text x="' + (pl - 3) + '" y="' + f1(Y(lo)) + '" text-anchor="end">' + esc(fmt(lo)) + "</text>",
      '<line x1="' + pl + '" x2="' + (w - pr) + '" y1="' + f1(Y(lo)) + '" y2="' + f1(Y(lo)) + '" stroke="var(--line)"/>'];
    if (opt.zero && lo < 0 && hi > 0) {
      out.push('<line x1="' + pl + '" x2="' + (w - pr) + '" y1="' + f1(Y(0)) + '" y2="' + f1(Y(0)) +
        '" stroke="var(--line)" stroke-dasharray="4 4"/>');
    }
    S.forEach(function (s) {
      var d = "", pen = false;
      (s.ys || []).forEach(function (v, i) {
        if (v == null || isNaN(v)) { pen = false; return; }
        d += (pen ? "L" : "M") + f1(X(i)) + " " + f1(Y(+v)) + " "; pen = true;
      });
      out.push('<path d="' + d + '" fill="none" stroke="' + esc(s.color || "var(--accent)") + '" stroke-width="2"><title>' +
        esc(s.label || "") + "</title></path>");
    });
    if (opt.xs && opt.xs.length) {
      out.push('<text x="' + pl + '" y="' + (h - 3) + '" text-anchor="start">' + esc(opt.xs[0]) + "</text>");
      out.push('<text x="' + (w - pr) + '" y="' + (h - 3) + '" text-anchor="end">' + esc(opt.xs[opt.xs.length - 1]) + "</text>");
    }
    return '<svg class="chart line" viewBox="0 0 ' + w + " " + h + '" role="img" aria-label="' + esc(opt.title || "chart") + '">' +
      out.join("") + "</svg>";
  }

  // ---- slugs and game keys (the twins of R/labels.R hub_slug and hub_game_key) ----
  var TRANS = { "\u00e1": "a", "\u00e0": "a", "\u00e2": "a", "\u00e4": "a", "\u00e3": "a", "\u00e5": "a", "\u00e9": "e", "\u00e8": "e",
    "\u00ea": "e", "\u00eb": "e", "\u00ed": "i", "\u00ec": "i", "\u00ee": "i", "\u00ef": "i", "\u00f3": "o", "\u00f2": "o", "\u00f4": "o",
    "\u00f6": "o", "\u00f5": "o", "\u00fa": "u", "\u00f9": "u", "\u00fb": "u", "\u00fc": "u", "\u00f1": "n", "\u00e7": "c", "\u00fd": "y",
    "\u00ff": "y" };
  // Transliterate (accents dropped; the table covers engines without Unicode normalization), lower case, every run
  // of other characters -> "-", trimmed: "San Jos\u00e9 State" -> "san-jose-state", "Saint Mary\u2019s" -> "saint-mary-s".
  function slug(x) {
    if (x == null) return "";
    var s = String(x);
    try { s = s.normalize("NFD"); } catch (e) { /* no normalization here: the table below */ }
    s = s.replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^\x00-\x7f]/g, function (c) { return own(TRANS, c) ? TRANS[c] : c; });
    return s.replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  }
  // "<YYYY-MM-DD>_<away>_at_<home>_<game number>" from slugs (a slug passed in comes out unchanged)
  function gameKey(date, away, home, gameNo) {
    var g = parseInt(gameNo, 10); if (!isFinite(g)) g = 1;
    return (dayOf(date) || String(date)) + "_" + slug(away) + "_at_" + slug(home) + "_" + g;
  }

  // ---- this phone's own settings (localStorage, every key under "cbbhub."; name keys "<package>.<what>") ----
  var store = {
    get: function (k, dflt) {
      try { var v = localStorage.getItem("cbbhub." + k); return v == null ? dflt : JSON.parse(v); } catch (e) { return dflt; }
    },
    set: function (k, v) { try { localStorage.setItem("cbbhub." + k, JSON.stringify(v)); return true; } catch (e) { return false; } },
    del: function (k) { try { localStorage.removeItem("cbbhub." + k); return true; } catch (e) { return false; } }
  };

  // ---- phone facts (Status "Phone check" and "Copy debug info") ----
  function iosVersion(ua) {
    var m = /(?:iPhone|iPad|iPod)[^)]*? OS (\d+)[_.](\d+)(?:[_.](\d+))?/.exec(ua || "");
    if (m) return m[1] + "." + m[2] + (m[3] ? "." + m[3] : "");
    if (/Macintosh/.test(ua || "") && typeof navigator !== "undefined" && navigator.maxTouchPoints > 1) {
      var v = /Version\/(\d+(?:\.\d+)*)/.exec(ua); return (v ? v[1] : "?") + " (iPad; Safari version)";
    }
    return null;
  }
  function blobWorkerTest() {   // the engine runs in a worker made from a Blob (CSP worker-src blob:)
    return new Promise(function (res) {
      var u = null, w = null, t = null;
      var fin = function (r) {
        if (t) clearTimeout(t);
        try { if (w) w.terminate(); } catch (e) { /* already gone */ }
        if (u) URL.revokeObjectURL(u);
        res(r);
      };
      try {
        u = URL.createObjectURL(new Blob(["postMessage(6 * 7);"], { type: "text/javascript" }));
        w = new Worker(u);
      } catch (e) { fin({ ok: false, why: reason(e) }); return; }
      t = setTimeout(function () { fin({ ok: false, why: "no answer in 3 s" }); }, 3000);
      w.onmessage = function (e) { fin({ ok: e.data === 42, why: e.data === 42 ? "" : "wrong answer" }); };
      w.onerror = function (e) { if (e && e.preventDefault) e.preventDefault(); fin({ ok: false, why: (e && e.message) || "refused" }); };
    });
  }
  function blobScriptTest() {   // the engine's main-thread fallback runs a blob: script (CSP script-src blob:)
    return new Promise(function (res) {
      var u = null, s = null, t = null;
      var fin = function (r) {
        if (t) clearTimeout(t);
        if (u) URL.revokeObjectURL(u);
        if (s && s.parentNode) s.parentNode.removeChild(s);
        res(r);
      };
      try {
        u = URL.createObjectURL(new Blob(["window.__hubBlobScript = 42;"], { type: "text/javascript" }));
        s = document.createElement("script"); s.src = u;
      } catch (e) { fin({ ok: false, why: reason(e) }); return; }
      t = setTimeout(function () { fin({ ok: false, why: "no answer in 3 s" }); }, 3000);
      s.onload = function () { fin({ ok: window.__hubBlobScript === 42, why: "" }); };
      s.onerror = function () { fin({ ok: false, why: "refused" }); };
      document.head.appendChild(s);
    });
  }
  // Facts about this phone (a Promise, run once per page load unless again = true)
  function phone(again) {
    if (state.phoneP && !again) return state.phoneP;
    var n = typeof navigator !== "undefined" ? navigator : {}, ua = n.userAgent || "";
    var f = {
      standalone: standalone(), ios: iosVersion(ua), decompression: typeof DecompressionStream === "function",
      worker: typeof Worker === "function", subtle: !!(typeof crypto !== "undefined" && crypto.subtle),
      secure: typeof isSecureContext !== "undefined" ? isSecureContext === true : null, unlock_ms: state.unlockMs, open_ms: state.openMs,
      key_stored: state.keyStored, persisted: state.persisted, online: n.onLine !== false,
      screen: (typeof screen !== "undefined" ? screen.width + "x" + screen.height : "?") + " @" + (window.devicePixelRatio || 1),
      sw: { flag: state.index ? state.index.flags.sw : null, on: state.swOn, error: state.swErr, pruned: state.pruned }, ua: ua
    };
    var stp = n.storage && n.storage.persisted ? n.storage.persisted().then(function (p) { return !!p; }, function () { return null; }) :
      Promise.resolve(null);
    state.phoneP = Promise.all([blobWorkerTest(), blobScriptTest(), stp]).then(function (r) {
      f.blob_worker = r[0]; f.blob_script = r[1]; if (r[2] != null) f.persisted = r[2];
      state.phoneF = f;
      return f;
    });
    return state.phoneP;
  }
  function yn(v) { return v === true ? "yes" : v === false ? "no" : "unknown"; }
  // Text for "Copy debug info": the build, the bundle file names, phone facts, script errors. Never a data row.
  // debugTextNow() is synchronous (the phone facts of the last check, the rest as of now), so the Status button can
  // hand it to the clipboard inside the tap itself (iOS Safari refuses a copy that comes after a wait).
  function debugTextNow() {
    var f = state.phoneF || {}, bw = f.blob_worker || {}, bs = f.blob_script || {};
    var ix = state.index || { files: {}, subs: {}, flags: {} }, fl = ix.flags || {}, names = [];
    var n = typeof navigator !== "undefined" ? navigator : {};
    if (typeof document !== "undefined" && document.querySelectorAll) {
      Array.prototype.forEach.call(document.querySelectorAll("script[src]"), function (s) { names.push(s.getAttribute("src")); });
      Array.prototype.forEach.call(document.querySelectorAll('link[rel="stylesheet"]'), function (l) {
        names.push(l.getAttribute("href"));
      });
    }
    var subs = Object.keys(ix.subs || {}).map(function (p) { return p + "(" + (ix.subs[p].n == null ? "?" : ix.subs[p].n) + ")"; });
    var scr = typeof screen !== "undefined" ? screen.width + "x" + screen.height : "?";
    var dpr = typeof window !== "undefined" && window.devicePixelRatio ? window.devicePixelRatio : 1;
    return ["CBB Hub debug info",
      "built: " + (ix.built_at || "?") + " (index v" + (ix.v || 1) + ", season " + (ix.season || "?") + ", today " + (ix.today || "?") +
        (ix.replay ? ", REPLAY" : "") + ")",
      "bundle: " + names.filter(function (x) { return /^app\./.test(x || ""); }).join(", "),
      "files in the root index: " + Object.keys(ix.files || {}).length + "; sub-indexes: " + (subs.join(" ") || "none"),
      "flags: service worker " + (fl.sw === true ? "on" : "off") + ", engine " + ((fl.engine && fl.engine.status) || "?") +
        ", load errors " + (fl.load_errors || []).length + ", stale locks " + (fl.stale_locks || []).length,
      "phone: Home Screen " + yn(standalone()) + ", iOS " + (iosVersion(n.userAgent || "") || "no") + ", storage kept " +
        yn(f.persisted != null ? f.persisted : state.persisted) + ", key stored " + yn(state.keyStored),
      (state.phoneF ? "phone: DecompressionStream " + yn(f.decompression) + ", Worker " + yn(f.worker) + ", Blob worker " + yn(bw.ok) +
        (bw.why ? " (" + bw.why + ")" : "") + ", blob script " + yn(bs.ok) + ", crypto.subtle " + yn(f.subtle) +
        ", secure " + yn(f.secure) :
        "phone: Blob worker / blob script not checked yet (open Status and wait for the Phone check)"),
      "times: unlock " + (state.unlockMs == null ? "not this session" : state.unlockMs + " ms") + ", open with the stored key " +
        (state.openMs == null ? "not this session" : state.openMs + " ms"),
      "screen " + scr + " @" + dpr + ", online " + yn(n.onLine !== false) + ", offline copy " + yn(state.offline) + ", service worker " +
        yn(state.swOn) + (state.swErr ? " (" + state.swErr + ")" : "") + (state.pruned ? ", pruned " + state.pruned.files + " files" : ""),
      "script errors: " + state.errors.length + (state.errors.length ? " - " + state.errors.slice(-5).join(" | ") : ""),
      "user agent: " + (n.userAgent || "")].join("\n");
  }
  // The same text after a fresh phone check (a Promise; again = false reuses this page load's check)
  function debugText(again) { return phone(again !== false).then(function () { return debugTextNow(); }); }

  if (typeof document !== "undefined" && document.addEventListener) document.addEventListener("DOMContentLoaded", boot);
  return {
    data: data, fileInfo: fileInfo, list: list, index: function () { return state.index; }, reload: loadIndex, route: route,
    esc: esc, num: num, sgn: sgn, pct: pct, odds: odds, money: money, timeCT: timeCT, dayCT: dayCT, ago: ago, freshness: freshness,
    rows: rows, table: table, sparkline: sparkline, svg: { hist: svgHist, line: svgLine },
    slug: slug, gameKey: gameKey, label: label, labelObj: labelObj, labelRule: labelRule, earlyUntil: earlyUntil,
    store: store, phone: phone, debugText: debugText, debugTextNow: debugTextNow, standalone: standalone, offline: setOffline,
    swMine: swMine,
    swState: function () {
      return { flag: state.index ? state.index.flags.sw : null, on: state.swOn, error: state.swErr, pruned: state.pruned };
    },
    ct: { date: centralDate, parts: ctParts, offset: offsetMin, fromCentral: fromCentral, _rule: ruleParts, _intl: intlParts },
    loadLabels: loadLabels, now: now, version: 2
  };
})();
;
// lib_gd_core.js -- GD (R2): Game Day's numbers, with no drawing. One global, GDCore.
//   - norm(): one game shape for the page. A game of the site's engine (EN2 diamond_engine.js, DiamondSim, the API of
//     engine/API_EN2.txt: g.log rows, g.box string tables, g.wls, g.last_bip, g.tm, DiamondSim.bullpen) is mapped
//     onto it; the engine's own box tables (boxscore.R's strings, held to R by EN2's L2 gate) are drawn as they are.
//   - the fixture engine (tests only): the same API over games recorded from diamond_sim's R engine
//     (tests/gameday/fixtures/*.json); its box is raw numbers, printed with boxscore.R's rules below.
//   - boxscore.R's tables as the same strings R prints (linescore_df, batting_table, batting_notes, pitching_table,
//     scoring_plays), app.R's bullpen table and win-probability series, ui_helpers.R's feed grouping.
// No data is shipped here: the recorded games live in tests/ only.
var GDCore = (function () {
  "use strict";
  var FEED_CAP = 450;                                      // rows of play-by-play the feed keeps
  var SPEEDS = [{ k: "slow", label: "Slow", ms: 1800 }, { k: "broadcast", label: "Broadcast", ms: 900 },
    { k: "fast", label: "Fast", ms: 350 }, { k: "turbo", label: "Turbo", ms: 150 }];   // app.R SPEEDS
  var DEFAULT_SPEED = "broadcast";
  var LAYOUTS = [{ k: "rail", label: "Setup at the side" }, { k: "theater", label: "Scoreboard on top" },
    { k: "top", label: "Setup on top" }];                 // app.R GD_LAYOUTS
  var BAT = ["pa", "ab", "r", "h", "x2b", "x3b", "hr", "rbi", "bb", "k", "hbp", "sb", "cs", "sf", "sh"];  // engine.R
  var PSF = ["pc", "strikes", "outs", "bf", "h", "r", "er", "bb", "k", "hr", "hbp"];
  var REG = 9;                                             // SIM$innings
  var GUARD_STEP = 400, GUARD_GAME = 3000;                 // engine.R step_until and sim_game guards

  function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function arr(v) { return Array.isArray(v) ? v : (v == null ? [] : [v]); }    // R writes a length-1 vector bare
  function num(v) { return typeof v === "number" && isFinite(v); }

  // ---- R's number formats ------------------------------------------------------------------------------------------
  // sprintf("%.<d>f"): toFixed rounds an exact binary tie (0.25 to one place) up; C's printf rounds it to even. The
  // exact decimal expansion (toFixed with many places is exact) finds such a tie.
  function fix(x, d) {
    var s = x.toFixed(d), e = Math.abs(x).toFixed(Math.min(100, d + 70)), dot = e.indexOf(".");
    if (dot > 0 && /^50*$/.test(e.slice(dot + 1 + d))) {
      var t = d > 0 ? e.slice(0, dot + 1 + d) : e.slice(0, dot);
      if (+t.charAt(t.length - 1) % 2 === 0) s = (x < 0 ? "-" : "") + t;
    }
    return s;
  }
  function fmtAvg(x) { return num(x) ? fix(x, 3).replace(/^0/, "") : "-"; }           // utils.R fmt_avg
  function fmtIp(outs) { return Math.floor(outs / 3) + "." + (outs % 3); }              // utils.R fmt_ip
  function fmtEra(x) { return num(x) ? fix(x, 2) : "-"; }
  function shortName(full) {                                                          // utils.R short_name
    var s = String(full == null ? "" : full).replace(/^\s+|\s+$/g, "");
    if (/^(Reserve|Reliever|Starter)/.test(s)) return s;
    var p = s.split(" ");
    if (p.length < 2) return s;
    return p[0].charAt(0) + ". " + p.slice(1).join(" ");
  }
  function ordinal(n) {
    var m100 = n % 100, suf = (m100 >= 11 && m100 <= 13) ? "th" : ["th", "st", "nd", "rd", "th", "th", "th", "th", "th", "th"][n % 10];
    return n + suf;
  }

  // ---- the fixture engine ------------------------------------------------------------------------------------------
  // list: recorded games (make_fixtures.R). A game is found by away slug, home slug and seed; a recorded game was
  // played with default settings, so a setting that differs (park, neutral site, the 10-run rule) finds nothing.
  function fixtureEngine(list) {
    var F = arr(list).filter(function (f) { return f && f.kind === "gd_fixture"; });
    function find(away, home, o) {
      o = o || {};
      var seed = o.seed == null ? 12345 : +o.seed;
      for (var i = 0; i < F.length; i++) {
        var f = F[i];
        if (f.setup.away_slug !== away || f.setup.home_slug !== home || +f.seed !== seed) continue;
        if (o.neutral === true || o.park != null || o.mercy === false) continue;
        return f;
      }
      return null;
    }
    function need(away, home, o) {
      var f = find(away, home, o);
      if (!f) throw new Error("no recorded game for this matchup, seed and settings");
      return f;
    }
    return {
      version: "gd-fixture-1", fixture: true, games: F.map(function (f) {
        return { id: f.id, away: f.setup.away_slug, home: f.setup.home_slug, seed: f.seed };
      }),
      league: function () { return { kind: "gd-fixture" }; },
      addTeam: function (D, T) { return T && T.team && T.team.slug ? T.team.slug : String(T); },
      has: function (D, away, home, o) { return !!find(away, home, o); },
      formula: function (D, away, home, o) {
        var f = need(away, home, o);
        return { exp_runs: { away: f.exp_runs.away, home: f.exp_runs.home }, total: f.exp_runs.away + f.exp_runs.home,
                 wp: f.pregame_wp, pf: f.park_factor, weather: f.weather_factor, air: f.air };
      },
      newGame: function (D, away, home, o) { return startFixture(need(away, home, o)); },
      step: stepFixture,
      stepUntil: function (g, what, max) { return stepUntil(stepFixture, g, what, max); }
    };
  }
  function zeros(n) { var a = []; for (var i = 0; i < n; i++) a.push(0); return a; }
  function fxTeam(t) {
    return { info: t.info, lineup: t.lineup, staff: t.staff, batNext: 0, pitCur: 0, used: [0],
             bs: t.lineup.map(function () { return zeros(BAT.length); }),
             ps: t.staff.map(function () { var o = {}; PSF.forEach(function (k) { o[k] = 0; }); return o; }) };
  }
  function startFixture(f) {
    var g = { gdNorm: true, fixture: f.id, F: f, i: 0, log: [], box: null, wls: null, over: false, inning: 1,
              half: "top", top: true, outs: 0, balls: 0, strikes: 0, score: { away: 0, home: 0 },
              line: { away: [], home: [] }, hits: { away: 0, home: 0 }, errors: { away: 0, home: 0 },
              bases: [null, null, null], lastBip: null, paSlot: null, wp: f.pregame_wp, dec: null,
              pregameWp: f.pregame_wp, expRuns: { away: f.exp_runs.away, home: f.exp_runs.home },
              pf: f.park_factor, wf: f.weather_factor, air: f.air,
              tm: { away: fxTeam(f.teams.away), home: fxTeam(f.teams.home) } };
    applyState(g, f.first);
    g.box = boxOf(g);
    return g;
  }
  // the recorded state fields (R's names and 1-based indices) -> the game's fields (0-based)
  function applyState(g, s) {
    if (!s || Array.isArray(s)) return;
    Object.keys(s).forEach(function (k) {
      var v = s[k];
      switch (k) {
        case "inning": case "outs": case "balls": case "strikes": case "wp": g[k] = v; break;
        case "half": g.half = v; g.top = v === "top"; break;
        case "over": g.over = !!v; break;
        case "score": g.score = { away: v[0], home: v[1] }; break;
        case "hits": g.hits = { away: v[0], home: v[1] }; break;
        case "errors": g.errors = { away: v[0], home: v[1] }; break;
        case "line_a": g.line.away = arr(v); break;
        case "line_h": g.line.home = arr(v); break;
        case "b1": case "b2": case "b3":
          g.bases[+k.charAt(1) - 1] = v ? { short: v.short, slot: num(v.slot) ? v.slot - 1 : null } : null; break;
        case "bip": g.lastBip = v ? { x: v.x, y: v.y, kind: v.kind } : null; break;
        case "slot": g.paSlot = v == null ? null : v - 1; break;
        case "bn": g.tm.away.batNext = v[0] - 1; g.tm.home.batNext = v[1] - 1; break;
        case "pc": g.tm.away.pitCur = v[0] - 1; g.tm.home.pitCur = v[1] - 1; break;
        case "used_a": g.tm.away.used = arr(v).map(function (i) { return i - 1; }); break;
        case "used_h": g.tm.home.used = arr(v).map(function (i) { return i - 1; }); break;
        case "dec": g.dec = v ? { win: v.win, W: v.W - 1, L: v.L - 1, S: v.S == null ? null : v.S - 1 } : null; break;
        default: break;
      }
    });
  }
  function stepFixture(g) {
    if (g.over) return g;
    var st = g.F.steps[g.i];
    if (!st) { g.over = true; return g; }
    g.i++;
    arr(st.r).forEach(function (r) { g.log.push(r); });
    applyState(g, st.s);
    arr(st.d).forEach(function (d) { g.tm[d[0] ? "home" : "away"].bs[d[1] - 1][d[2] - 1] += d[3]; });
    arr(st.p).forEach(function (p) { g.tm[p[0] ? "home" : "away"].ps[p[1] - 1][PSF[p[2] - 1]] += p[3]; });
    g.box = boxOf(g);
    if (g.over && g.dec) g.wls = wlsOf(g);
    return g;
  }
  // engine.R step_until for "pa" (a result or a half-inning row) and "half" (the inning or half changed); "pitch" is
  // one step (the app's Next pitch); "final" plays the game out. Returns the number of steps.
  function stepUntil(stepFn, g, what, max) {
    var n = 0, inn0 = g.inning, top0 = g.top, lim = max == null ? (what === "final" ? GUARD_GAME : GUARD_STEP + 1) : max;
    if (g.over) return 0;
    if (what === "pitch") { stepFn(g); return 1; }
    while (!g.over && n < lim) {
      stepFn(g); n++;
      var last = g.log.length ? g.log[g.log.length - 1] : null;
      if (what === "pa" && last && (last.kind === "result" || last.kind === "half")) break;
      if (what === "half" && (g.inning !== inn0 || g.top !== top0)) break;
    }
    return n;
  }
  function wlsOf(g) {
    var d = g.dec; if (!d) return null;
    var w = g.tm[d.win], l = g.tm[d.win === "home" ? "away" : "home"];
    return { win: d.win, W: w.staff[d.W].name, L: l.staff[d.L].name, S: d.S == null ? null : w.staff[d.S].name,
             w_idx: d.W, l_idx: d.L, s_idx: d.S };
  }

  // ---- the box (raw numbers; the formats below print R's strings) ----------------------------------------------------
  function boxOf(g) { return { away: sideBox(g, "away"), home: sideBox(g, "home") }; }
  function sideBox(g, side) {
    var tm = g.tm[side];
    return {
      batting: tm.lineup.map(function (b, i) {
        var r = tm.bs[i] || zeros(BAT.length), o = { name: b.name, short: b.short, pos: b.pos, avg: b.avg };
        BAT.forEach(function (k, j) { o[k] = r[j]; });
        return o;
      }),
      pitching: tm.used.map(function (i) {
        var p = tm.staff[i], s = tm.ps[i], o = { idx: i, name: p.name, era: p.era };
        PSF.forEach(function (k) { o[k] = s[k]; });
        return o;
      })
    };
  }
  // boxscore.R batting_table: Batter, AB, R, H, RBI, BB, K, Season AVG
  var BAT_NAMES = ["Batter", "AB", "R", "H", "RBI", "BB", "K", "Season AVG"];
  function battingRows(box, side) {
    return box[side].batting.map(function (b) {
      return [b.name + " " + String(b.pos).toLowerCase(), String(b.ab), String(b.r), String(b.h), String(b.rbi),
              String(b.bb), String(b.k), fmtAvg(b.avg)];
    });
  }
  // boxscore.R batting_notes: "2B: A. Name, B. Other 2", ...
  function battingNotes(box, side) {
    var B = box[side].batting, out = [];
    [["x2b", "2B"], ["x3b", "3B"], ["hr", "HR"], ["sb", "SB"], ["cs", "CS"], ["sf", "SF"], ["sh", "SH"], ["hbp", "HBP"]]
      .forEach(function (n) {
        var hit = B.filter(function (b) { return b[n[0]] > 0; });
        if (hit.length) out.push(n[1] + ": " + hit.map(function (b) { return b.short + (b[n[0]] > 1 ? " " + b[n[0]] : ""); }).join(", "));
      });
    return out;
  }
  // boxscore.R pitching_table: Pitcher (W/L/S), IP, H, R, ER, BB, K, HR, Pitches-Strikes, Season ERA
  var PIT_NAMES = ["Pitcher", "IP", "H", "R", "ER", "BB", "K", "HR", "Pitches-Strikes", "Season ERA"];
  function pitchingRows(box, side, wls) {
    return box[side].pitching.map(function (p) {
      var tag = "";
      if (wls) {
        if (wls.win === side && wls.w_idx === p.idx) tag = " (W)";
        if (wls.win !== side && wls.l_idx === p.idx) tag = " (L)";
        if (wls.win === side && wls.s_idx != null && wls.s_idx === p.idx) tag = " (S)";
      }
      return [p.name + tag, fmtIp(p.outs), String(p.h), String(p.r), String(p.er), String(p.bb), String(p.k), String(p.hr),
              p.pc + "-" + p.strikes, fmtEra(p.era)];
    });
  }
  // boxscore.R linescore_df: "", 1..n, R, H, E (E = the other side's errors); "X" for the home team's unplayed last
  // inning when it won. An engine game brings its own table (g.box.line, R's strings): drawn as it is.
  function linescore(m) {
    var tl = m.tables && m.tables.line;
    if (tl && Array.isArray(tl.cols) && Array.isArray(tl.rows) && tl.cols.length >= 4) {
      return { names: tl.cols.map(String), rows: tl.rows.map(function (r) { return arr(r).map(function (c) {
        return c == null ? "" : String(c); }); }), n: tl.cols.length - 4, cur: m.over ? -1 : m.inning };
    }
    return linescoreRule(m);
  }
  function linescoreRule(m) {
    var n = Math.max(REG, m.inning), names = [""], rows = [];
    for (var i = 1; i <= n; i++) names.push(String(i));
    names.push("R", "H", "E");
    ["away", "home"].forEach(function (side) {
      var runs = m.line[side] || [], r = [m.tm[side].info.abbr];
      for (var j = 1; j <= n; j++) {
        if (j <= runs.length && runs[j - 1] != null) r.push(String(runs[j - 1]));
        else if (m.over && side === "home" && j === n && m.score.home > m.score.away && runs.length < n) r.push("X");
        else r.push("");
      }
      r.push(String(m.score[side]), String(m.hits[side]), String(m.errors[side === "home" ? "away" : "home"]));
      rows.push(r);
    });
    return { names: names, rows: rows, n: n, cur: m.over ? -1 : m.inning };
  }
  // boxscore.R scoring_plays: rows with runs, or a desc that says scores / homer / GRAND SLAM
  function scoringPlays(rows) {
    return arr(rows).filter(function (r) { return r.runs > 0 || /scores|homer|GRAND SLAM/.test(r.desc); })
      .map(function (r) { return { inning: r.inning, half: r.half, desc: r.desc, away: r.away, home: r.home }; });
  }
  // the scoring plays of a game: the engine's table (g.box.scoring: inning, half, desc, away, home) or R's rule
  function scoringOf(m) {
    var ts = m.tables && m.tables.scoring;
    if (ts && Array.isArray(ts.rows)) {
      return ts.rows.map(function (r) { return { inning: r[0], half: r[1], desc: r[2], away: r[3], home: r[4] }; });
    }
    return scoringPlays(m.log);
  }
  // the box tables to draw: { batting: {away, home}, notes: {away, home}, pitching: {away, home} } of {cols, rows}
  // (notes: lists of strings). An engine game: g.box as it is; a fixture game: printed from its raw box with R's rules.
  function tablesOf(m) {
    if (m.tables && m.tables.batting) return m.tables;
    if (!m.box || !m.box.away || !m.box.away.batting) return null;
    var t = { batting: {}, notes: {}, pitching: {} };
    ["away", "home"].forEach(function (s) {
      t.batting[s] = { cols: BAT_NAMES.slice(), rows: battingRows(m.box, s) };
      t.notes[s] = battingNotes(m.box, s);
      t.pitching[s] = { cols: PIT_NAMES.slice(), rows: pitchingRows(m.box, s, m.wls) };
    });
    return t;
  }
  // app.R output$bullpens: Pitcher, Role, K%, BB%, the opponents' weighted on-base value (header from a label key),
  // Status
  function penRows(m, side) {
    var tm = m.tm[side];
    return tm.staff.map(function (p, i) {
      var st = (i === tm.pitCur && !m.over) ? "Pitching" : (tm.used.indexOf(i) >= 0 ? "Used (" + tm.ps[i].pc + " pitches)" :
        "Available");
      return [p.name, p.role == null ? "" : String(p.role), num(p.kr) ? fix(100 * p.kr, 1) : "-",
              num(p.bbr) ? fix(100 * p.bbr, 1) : "-", num(p.w) ? fix(p.w, 3).replace(/^0/, "") : "-", st];
    });
  }
  // app.R wp_chart's data: the pregame value then one per row; the rows where a top half starts (inning lines)
  function wpSeries(m) {
    var pts = [m.pregameWp], tops = [];
    m.log.forEach(function (r, i) {
      pts.push(num(r.wp) ? r.wp : pts[pts.length - 1]);
      if (r.kind === "half" && r.half === "top") tops.push(i + 1);
    });
    return { pts: pts, tops: tops, xmax: Math.max(320, m.log.length + 5) };
  }
  // ui_helpers.R feed_ui over the last FEED_CAP rows, newest first: plate appearances gathered (pitches, steals,
  // result), other rows as breaks / changes / steals / the final
  function feedItems(m, cap) {
    var all = m.log, r = all.slice(Math.max(0, all.length - (cap || FEED_CAP))), items = [], i = r.length - 1;
    while (i >= 0) {
      var x = r[i];
      if (x.pa_id != null) {
        var j = i;
        while (j > 0 && r[j - 1].pa_id === x.pa_id) j--;
        var grp = r.slice(j, i + 1), res = null, notes = [], pitches = [];
        grp.forEach(function (y) {
          if (y.kind === "result") res = y;
          if (y.kind === "pitch" || y.kind === "result") pitches.push(y.code);
          if (y.kind === "steal") notes.push(y.desc);
        });
        var live = !res && i === r.length - 1 && !m.over;
        var main = res ? res.desc : (live ? "Batting... " + x.desc : notes[notes.length - 1]);
        if (!res && !live) notes = notes.slice(0, -1);
        var runs = res ? res.runs : 0;
        items.push({ type: "play", off: x.off, half: x.half, inning: x.inning, batter: shortName(x.batter),
                     pitcher: shortName(x.pitcher), main: main == null ? "" : main, notes: notes, pitches: pitches,
                     runs: runs, score: res ? { away: res.away, home: res.home } : null, live: live,
                     hr: !!res && (res.flash === "HOME RUN" || res.flash === "GRAND SLAM"), rows: grp.length });
        i = j - 1;
      } else {
        items.push({ type: { half: "break", change: "change", steal: "steal", final: "final" }[x.kind] || "other",
                     main: x.desc, rows: 1 });
        i--;
      }
    }
    return items;
  }
  function feedRowCount(items) { return items.reduce(function (s, it) { return s + it.rows; }, 0); }

  // ---- one game shape for the page ------------------------------------------------------------------------------------
  // The fixture game is already in this shape. A game of the site's engine (EN2, engine/API_EN2.txt) is mapped:
  //   g.log rows (add_row's 21 fields) as they are; g.last_bip; g.pa.slot; g.tm[side] lineup / staff (n, s, pos, role,
  //   era, w), ps, used, pitCur, batNext; g.box = { line, batting, notes, pitching, scoring } of R's strings (read once
  //   per call: it is a getter that builds the box); g.wls = { win, W, L, S: { side, idx, id, name } | null };
  //   DiamondSim.bullpen(g, side) = app.R's Bullpens table. g.tm[side].bs is engine-internal and never read.
  // ctx: { away, home: team rows of eng/<league>/teams (team, abbr, color, alt_color: the colours),
  //        files: { away, home }: the two team files (eng/<league>/team/<slug>: the season lines the matchup cards show,
  //        by player id), engine: the engine object (for bullpen) }
  function norm(g, ctx) {
    if (!g || g.gdNorm) return g;
    ctx = ctx || {};
    var F = ctx.files || {};
    var T = { away: normTeam(g.tm.away, ctx.away, F.away), home: normTeam(g.tm.home, ctx.home, F.home) };
    var off = g.top ? "away" : "home";
    var m = { gdNorm: true, engine: true, log: arr(g.log), over: !!g.over, inning: g.inning, top: !!g.top,
              half: g.top ? "top" : "bottom", outs: g.outs, balls: g.balls, strikes: g.strikes, score: g.score, line: g.line,
              hits: g.hits || { away: 0, home: 0 }, errors: g.errors || { away: 0, home: 0 },
              lastBip: g.last_bip ? { x: g.last_bip.x, y: g.last_bip.y, kind: g.last_bip.kind } : null,
              paSlot: g.pa ? g.pa.slot : null, pregameWp: g.pregameWp, expRuns: g.expRuns, tm: T,
              wls: wlsApi(g.wls), box: null, tables: null };
    m.bases = (g.bases || [null, null, null]).map(function (b) {
      if (!b) return null;
      var p = b.slot != null ? T[off].lineup[b.slot] : null;
      return { short: b.short || (p && p.short) || "", slot: b.slot };
    });
    var B = g.box;
    if (B && B.line && B.batting && B.batting.away && Array.isArray(B.batting.away.rows) && B.pitching && B.notes) {
      m.tables = { line: B.line, batting: B.batting, notes: { away: arr(B.notes.away), home: arr(B.notes.home) },
                   pitching: B.pitching, scoring: B.scoring || null, pens: null };
      var E = ctx.engine;
      if (E && typeof E.bullpen === "function") {
        try { m.tables.pens = { away: E.bullpen(g, "away"), home: E.bullpen(g, "home") }; } catch (e) { m.tables.pens = null; }
      }
    }
    return m;
  }
  // g.wls of the API ({ win, W, L, S: { side, idx, id, name } | null }) -> the page's { win, W, L, S: names, w_idx, l_idx,
  // s_idx } (the fixture games' shape)
  function wlsApi(w) {
    if (!w || (w.win !== "away" && w.win !== "home")) return null;
    function nm(p) { return p == null ? null : (typeof p === "object" ? p.name : p); }
    function ix(p) { return p != null && typeof p === "object" && num(p.idx) ? p.idx : null; }
    return { win: w.win, W: nm(w.W), L: nm(w.L), S: nm(w.S), w_idx: ix(w.W), l_idx: ix(w.L), s_idx: ix(w.S) };
  }
  // one side of an engine game; row: the teams.json row (colours); file: the team file (season lines by player id)
  function normTeam(t, row, file) {
    row = row || {};
    var ti = t.info || {}, bat = {}, pit = {};
    if (file) {
      arr(file.batters).forEach(function (b) { if (b && b.id != null) bat[b.id] = b; });
      arr(file.pitchers).forEach(function (p) { if (p && p.id != null) pit[p.id] = p; });
    }
    return {
      info: { team: ti.team || row.team || "", abbr: ti.abbr || row.abbr || "", slug: ti.slug || row.slug || "",
              color: row.color || "#94A3B8", alt_color: row.alt_color || null },
      lineup: arr(t.lineup).map(function (p) {
        var x = (p && bat[p.id]) || {};
        return { id: p.id, name: p.n || x.name || "", short: p.s || x.short || shortName(p.n || x.name), pos: p.pos || x.pos || "",
                 filler: !!x.filler, avg: num(p.avg) ? p.avg : x.avg, obp: x.obp, slg: x.slg, hr: x.hr, sb: x.sb };
      }),
      staff: arr(t.staff).map(function (p) {
        var x = (p && pit[p.id]) || {}, r = p.r || x.rates || null;
        return { id: p.id, name: p.n || x.name || "", short: p.s || x.short || shortName(p.n || x.name), role: p.role || x.role,
                 filler: !!x.filler, est: !!x.est, era: num(p.era) ? p.era : x.era, ip: x.ip, k: x.k, bb: x.bb,
                 kr: r ? r[0] : null, bbr: r ? r[1] : null, w: num(p.w) ? p.w : null };
      }),
      batNext: t.batNext, pitCur: t.pitCur, used: arr(t.used), ps: arr(t.ps)
    };
  }

  // ---- small helpers the page uses --------------------------------------------------------------------------------------
  function offense(m) { return m.top ? "away" : "home"; }
  function defense(m) { return m.top ? "home" : "away"; }
  function lastRow(m) { return m.log.length ? m.log[m.log.length - 1] : null; }
  // ui_helpers.R batter_today: "2-for-3, HR, 2B, 2 RBI, BB, K" or "First at-bat today"
  function batterToday(m, side, slot) {
    var b = m.box && m.box[side] && m.box[side].batting ? m.box[side].batting[slot] : (m.tables ? apiBatter(m, side, slot) : null);
    if (!b || !b.pa) return "First at-bat today";
    var out = [b.h + "-for-" + b.ab];
    if (b.hr > 0) out.push((b.hr > 1 ? b.hr : "") + "HR");
    if (b.x2b > 0) out.push("2B");
    if (b.rbi > 0) out.push(b.rbi + " RBI");
    if (b.bb > 0) out.push((b.bb > 1 ? b.bb : "") + "BB");
    if (b.k > 0) out.push((b.k > 1 ? b.k : "") + "K");
    return out.join(", ");
  }
  // An engine game's counts for batter_today, from the API only: AB, H, RBI, BB and K from his row of the box's
  // batting table (lineup order: row = slot while nobody pinch-hits; Game Day makes no substitution); PA, HR and 2B
  // from the log's "result" rows of his plate appearances (row.batter is the full name, unique on a team; a home run's
  // row has flash "HOME RUN" or "GRAND SLAM", a double's text says "<short> doubles ..."). The notes are not used:
  // they name players by short name, which two players of a team can share.
  function apiBatter(m, side, slot) {
    var T = m.tables, rows = T && T.batting && T.batting[side] && T.batting[side].rows, p = m.tm[side].lineup[slot];
    if (!rows || !p) return null;
    var r = rows.length === 9 ? rows[slot] : null;
    if (!r) for (var i = rows.length - 1; i >= 0; i--) if (String(rows[i][0]).indexOf(p.name + " ") === 0) { r = rows[i]; break; }
    if (!r) return null;
    var o = { pa: 0, ab: +r[1], r: +r[2], h: +r[3], rbi: +r[4], bb: +r[5], k: +r[6], hr: 0, x2b: 0 };
    var dbl = p.short + " doubles ";
    m.log.forEach(function (x) {
      if (x.kind !== "result" || x.off !== side || x.batter !== p.name) return;
      o.pa++;
      if (x.flash === "HOME RUN" || x.flash === "GRAND SLAM") o.hr++;
      else if (String(x.desc).indexOf(dbl) === 0) o.x2b++;
    });
    return o;
  }
  // weather.R weather_text: "61 F, 12 mph"
  function weatherText(w) {
    if (!w) return "";
    var p = [];
    if (num(w.temp_f)) p.push(fix(w.temp_f, 0) + " F");
    if (num(w.wind_mph)) p.push(fix(w.wind_mph, 0) + " mph");
    return p.join(", ");
  }
  function speedMs(k) { for (var i = 0; i < SPEEDS.length; i++) if (SPEEDS[i].k === k) return SPEEDS[i].ms; return 900; }
  // RGB distance of two hex colours (3 or 6 digits) (app.R wp_chart's ribbon rule); NaN when one is not a colour
  function rgb(h) {
    var s = String(h || "").replace(/^#/, "");
    if (/^[0-9a-f]{3}$/i.test(s)) s = s.charAt(0) + s.charAt(0) + s.charAt(1) + s.charAt(1) + s.charAt(2) + s.charAt(2);
    if (!/^[0-9a-f]{6}$/i.test(s)) return null;
    return [parseInt(s.slice(0, 2), 16), parseInt(s.slice(2, 4), 16), parseInt(s.slice(4, 6), 16)];
  }
  function colorDist(a, b) {
    var x = rgb(a), y = rgb(b);
    if (!x || !y) return NaN;
    return Math.sqrt(Math.pow(x[0] - y[0], 2) + Math.pow(x[1] - y[1], 2) + Math.pow(x[2] - y[2], 2));
  }
  function safeColor(h, dflt) { return rgb(h) ? String(h) : (dflt || "#94A3B8"); }
  // app.R wp_chart: the away ribbon colour (alt colour, or slate, when the two team colours are too close)
  function wpColors(m) {
    var hc = safeColor(m.tm.home.info.color), ac = safeColor(m.tm.away.info.color), alt = m.tm.away.info.alt_color;
    if (colorDist(hc, ac) < 90) ac = (rgb(alt) && colorDist(hc, alt) >= 90) ? String(alt) : "#94A3B8";
    return { home: hc, away: ac };
  }
  // ui_helpers.R text_on: dark text on a light colour
  function textOn(h) {
    var c = rgb(h); if (!c) return "#FFFFFF";
    return c[0] * 0.299 + c[1] * 0.587 + c[2] * 0.114 > 150 ? "rgb(17, 24, 39)" : "#FFFFFF";
  }

  return {
    FEED_CAP: FEED_CAP, SPEEDS: SPEEDS, DEFAULT_SPEED: DEFAULT_SPEED, LAYOUTS: LAYOUTS, BAT: BAT, PSF: PSF, REG: REG,
    BAT_NAMES: BAT_NAMES, PIT_NAMES: PIT_NAMES,
    fix: fix, fmtAvg: fmtAvg, fmtIp: fmtIp, fmtEra: fmtEra, shortName: shortName, ordinal: ordinal,
    fixtureEngine: fixtureEngine, stepUntil: stepUntil, boxOf: boxOf, wlsOf: wlsOf,
    battingRows: battingRows, battingNotes: battingNotes, pitchingRows: pitchingRows, linescore: linescore,
    scoringPlays: scoringPlays, scoringOf: scoringOf, tablesOf: tablesOf, linescoreRule: linescoreRule, wlsApi: wlsApi,
    apiBatter: apiBatter, penRows: penRows, wpSeries: wpSeries, feedItems: feedItems, feedRowCount: feedRowCount,
    norm: norm, offense: offense, defense: defense, lastRow: lastRow, batterToday: batterToday, weatherText: weatherText,
    speedMs: speedMs, colorDist: colorDist, safeColor: safeColor, wpColors: wpColors, textOn: textOn, own: own, arr: arr
  };
})();
;
// lib_gd_draw.js -- GD (R2): Game Day's HTML and SVG, as strings, from the one game shape (GDCore.norm). One global,
// GDDraw. Ports diamond_sim's ui_helpers.R (line score, field, count, matchup cards, strike zone, feed, box score) and
// app.R's win-probability chart and bullpen table; an engine game's box, scoring and bullpen rows are the engine's own
// strings (engine/API_EN2.txt). Every data string is escaped (HUB.esc) before it reaches HTML;
// colours from the data are used only when they are 3- or 6-digit hex colours.
var GDDraw = (function () {
  "use strict";
  var C = GDCore;
  function esc(s) {
    if (typeof HUB !== "undefined" && HUB && HUB.esc) return HUB.esc(s);
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function f1(x) { return (Math.round(x * 10) / 10).toFixed(1); }
  function col(h) { return C.safeColor(h); }
  function info(m, side) { return m.tm[side].info || {}; }
  var PITCH_COL = { B: "#22C55E", C: "#EF4444", S: "#EF4444", F: "#FACC15", X: "#3B82F6", H: "#A855F7" };
  var PITCH_SHORT = { B: "B", C: "S", S: "S", F: "F", X: "X", H: "HBP" };
  var PITCH_LAB = [["B", "Ball"], ["C", "Called strike"], ["S", "Swinging strike"], ["F", "Foul"], ["X", "In play"], ["H", "HBP"]];

  // ---- line score (ui_helpers.R linescore_ui) ------------------------------------------------------------------------
  function linescore(m) {
    var L = C.linescore(m), n = L.n, off = m.over ? null : C.offense(m), h = "<tr><th></th>";
    for (var i = 1; i <= n; i++) h += "<th" + (i === L.cur ? ' class="cur"' : "") + ">" + i + "</th>";
    h += '<th class="tot">R</th><th class="tot">H</th><th class="tot">E</th></tr>';
    var b = ["away", "home"].map(function (side, k) {
      var r = L.rows[k], inf = info(m, side), bat = side === off, t = '<tr class="' + (bat ? "batting" : "") + '" data-side="' +
        side + '"><td class="gd-ls-team" style="border-left-color:' + col(inf.color) + '"><span class="gd-ls-abbr">' +
        esc(inf.abbr) + "</span>" + (String(inf.team || "").toUpperCase() !== inf.abbr ? '<span class="gd-ls-name">' +
        esc(inf.team) + "</span>" : "") + (bat ? '<span class="gd-batdot" title="batting"></span>' : "") + "</td>";
      for (var j = 1; j <= n; j++) t += "<td" + (j === L.cur ? ' class="cur"' : "") + ">" + esc(r[j]) + "</td>";
      return t + '<td class="tot r">' + esc(r[n + 1]) + '</td><td class="tot">' + esc(r[n + 2]) + '</td><td class="tot">' +
        esc(r[n + 3]) + "</td></tr>";
    }).join("");
    return '<div class="tablewrap gd-lswrap"><table class="gd-ls" data-k="ls"><thead>' + h + "</thead><tbody>" + b +
      "</tbody></table></div>";
  }
  // ---- the last play (app.R output$last_play) ------------------------------------------------------------------------
  function lastPlay(m) {
    var last = C.lastRow(m);
    if (!last) return '<div class="gd-last" data-k="last">' + esc(info(m, "away").team) + " at " + esc(info(m, "home").team) +
      ". Press Play ball.</div>";
    var fl = last.flash || "";
    return '<div class="gd-last' + (fl ? " flash" : "") + '" data-k="last" data-n="' + m.log.length + '">' +
      (fl && fl !== "K" ? '<span class="gd-flash">' + esc(fl) + "</span> " : "") + esc(last.desc) + "</div>";
  }
  // ---- the field (ui_helpers.R field_svg, plus the nine fielders) ----------------------------------------------------
  var FT = 0.70, HX = 200, HY = 335;
  function fpt(x, y) { return [HX + x * FT, HY - y * FT]; }
  function pr(p) { return f1(p[0]) + "," + f1(p[1]); }
  var FIELDERS = [["P", 0, 60.5], ["C", 0, -9], ["1B", 38, 105], ["2B", 14, 148], ["SS", -14, 148], ["3B", -38, 105],
    ["LF", -28, 285], ["CF", 0, 315], ["RF", 28, 285]];
  function field(m) {
    var off = m.over ? null : C.offense(m), def = m.over ? null : C.defense(m);
    var oc = off ? col(info(m, off).color) : "#94A3B8", dc = def ? col(info(m, def).color) : "#94A3B8";
    var bxy = [fpt(63.6, 63.6), fpt(0, 127.3), fpt(-63.6, 63.6)], arc = [], a;
    for (a = -45; a <= 45; a += 3) {
      var rr = 340 + 60 * Math.cos(a * Math.PI / 180 * 2);
      arc.push(fpt(rr * Math.sin(a * Math.PI / 180), rr * Math.cos(a * Math.PI / 180)));
    }
    var of = "M " + HX + " " + HY + " " + arc.map(function (p) { return "L " + f1(p[0]) + " " + f1(p[1]); }).join(" ") + " Z";
    var ic = fpt(0, 60.5), lf = fpt(-250, 250), rf = fpt(250, 250);
    var s = '<svg class="gd-field" data-k="field" viewBox="20 45 360 305" preserveAspectRatio="xMidYMid meet" role="img" ' +
      'aria-label="The field"><defs><clipPath id="gd-fair"><path d="' + of + '"/></clipPath></defs>' +
      '<path d="' + of + '" fill="#2E7D32" stroke="#E5E7EB" stroke-width="3"/>' +
      '<circle cx="' + f1(ic[0]) + '" cy="' + f1(ic[1]) + '" r="' + f1(95 * FT) +
      '" fill="#A16207" opacity="0.85" clip-path="url(#gd-fair)"/>' +
      '<circle cx="' + HX + '" cy="' + HY + '" r="13" fill="#A16207" opacity="0.85"/>' +
      '<polygon points="' + [[HX, HY], bxy[0], bxy[1], bxy[2]].map(pr).join(" ") + '" fill="#2E7D32"/>' +
      '<circle cx="' + f1(ic[0]) + '" cy="' + f1(ic[1]) + '" r="7" fill="#B45309"/>' +
      '<line x1="' + HX + '" y1="' + HY + '" x2="' + f1(lf[0]) + '" y2="' + f1(lf[1]) + '" stroke="#F8FAFC" stroke-width="1.5"/>' +
      '<line x1="' + HX + '" y1="' + HY + '" x2="' + f1(rf[0]) + '" y2="' + f1(rf[1]) + '" stroke="#F8FAFC" stroke-width="1.5"/>' +
      '<polygon points="194,331 206,331 206,337 200,342 194,337" fill="#F8FAFC"/>';
    // the fielders (the defence's colour)
    s += FIELDERS.map(function (fd) {
      var ang = fd[1] * Math.PI / 180, p = fd[0] === "P" || fd[0] === "C" ? fpt(0, fd[2]) :
        fpt(fd[2] * Math.sin(ang), fd[2] * Math.cos(ang));
      if (fd[0] === "P") p = [p[0] + 12, p[1]];
      return '<g class="gd-fielder"><circle cx="' + f1(p[0]) + '" cy="' + f1(p[1]) + '" r="7.5" fill="' + dc +
        '" stroke="#FFF" stroke-width="1.5"/><text x="' + f1(p[0]) + '" y="' + f1(p[1] + 3) + '" text-anchor="middle" fill="' +
        C.textOn(dc) + '">' + fd[0] + "</text></g>";
    }).join("");
    // the bases and runners (the offence's colour)
    s += bxy.map(function (p, i) {
      var r = m.bases[i], occ = !!r;
      return '<rect class="gd-base' + (occ ? " on" : "") + '" data-base="' + (i + 1) + '" x="' + f1(p[0] - 6) + '" y="' + f1(p[1] - 6) +
        '" width="12" height="12" transform="rotate(45 ' + f1(p[0]) + " " + f1(p[1]) + ')" fill="' + (occ ? oc : "#F8FAFC") +
        '" stroke="' + (occ ? "#FFF" : "#CBD5E1") + '" stroke-width="2"/>' +
        (occ ? '<text class="gd-runner" x="' + f1(p[0]) + '" y="' + f1(p[1] - 14) + '" text-anchor="middle">' + esc(r.short) +
          "</text>" : "");
    }).join("");
    var last = C.lastRow(m), b = m.lastBip;
    if (b && last && (last.kind === "result" || last.kind === "final" || last.kind === "half") && isFinite(b.x) && isFinite(b.y)) {
      var q = fpt(b.x, b.y), c = { hr: "#FACC15", xbh: "#22C55E", of_hit: "#22C55E", gb_hit: "#22C55E", error: "#FB923C" }[b.kind] ||
        "#E2E8F0";
      s += '<line class="gd-bip" x1="' + HX + '" y1="' + HY + '" x2="' + f1(q[0]) + '" y2="' + f1(q[1]) + '" stroke="' + c +
        '" stroke-width="2" stroke-dasharray="5 4" opacity="0.8"/><circle cx="' + f1(q[0]) + '" cy="' + f1(q[1]) +
        '" r="6" fill="' + c + '" stroke="#0B1220" stroke-width="2"/>';
    }
    return s + "</svg>";
  }
  // ---- count and outs (ui_helpers.R count_ui) ------------------------------------------------------------------------
  function dots(n, max, cls) {
    var s = "";
    for (var i = 1; i <= max; i++) s += '<span class="gd-dot ' + cls + (i <= n ? " on" : "") + '"></span>';
    return s;
  }
  function count(m) {
    return '<div class="gd-count" data-k="count" data-bso="' + m.balls + "-" + m.strikes + "-" + Math.min(m.outs, 3) + '">' +
      '<div class="gd-crow"><span class="lbl">B</span>' + dots(m.balls, 3, "ball") + "</div>" +
      '<div class="gd-crow"><span class="lbl">S</span>' + dots(m.strikes, 2, "strike") + "</div>" +
      '<div class="gd-crow"><span class="lbl">O</span>' + dots(Math.min(m.outs, 3), 2, "out") + "</div></div>";
  }
  // ---- the matchup cards (ui_helpers.R matchup_ui) -------------------------------------------------------------------
  // the season line; SB only when the team data has the batter's season count (the engine's team files have none yet:
  // the card then ends at HR, never "- SB")
  function seasonBat(b) {
    if (b.filler) return "Composite of the team's bench at-bats";
    var sb = typeof b.sb === "number" && isFinite(b.sb) ? ", " + b.sb + " SB" : "";
    return C.fmtAvg(b.avg) + "/" + C.fmtAvg(b.obp) + "/" + C.fmtAvg(b.slg) + ", " + (b.hr == null ? "-" : b.hr) + " HR" + sb;
  }
  function seasonPit(p) {
    if (p.filler) return "Composite of the team's bullpen innings";
    if (p.est) return "Probable starter (no qualifying stats; team-based estimate)";
    return C.fmtEra(p.era) + " ERA, " + (p.ip == null ? "-" : p.ip) + " IP, " + (p.k == null ? "-" : p.k) + " K, " +
      (p.bb == null ? "-" : p.bb) + " BB";
  }
  function matchup(m) {
    if (m.over) {
      var last = C.lastRow(m);
      return '<div class="gd-matchup gd-final" data-k="matchup"><h3>Final</h3><p>' + esc(last ? last.desc : "") + "</p></div>";
    }
    var off = C.offense(m), def = C.defense(m), O = m.tm[off], Dd = m.tm[def];
    var slot = m.paSlot != null ? m.paSlot : O.batNext, b = O.lineup[slot] || {}, P = Dd.staff[Dd.pitCur] || {};
    var st = Dd.ps[Dd.pitCur] || { outs: 0, h: 0, r: 0, k: 0, bb: 0, pc: 0 };
    var nxt = [1, 2].map(function (i) { var x = O.lineup[(slot + i) % 9]; return x ? x.short : ""; });
    return '<div class="gd-matchup" data-k="matchup">' +
      '<div class="gd-mini" style="border-color:' + col(info(m, off).color) + '"><div class="gd-mlbl">At bat \u00b7 #' + (slot + 1) +
      ' in the order</div><div class="gd-mname">' + esc(b.name) + ' <span class="gd-pos">' + esc(b.pos) + "</span></div>" +
      '<div class="gd-mline">' + esc(seasonBat(b)) + '</div><div class="gd-mtoday">' + esc(C.batterToday(m, off, slot)) + "</div></div>" +
      '<div class="gd-mini" style="border-color:' + col(info(m, def).color) + '"><div class="gd-mlbl">Pitching</div>' +
      '<div class="gd-mname">' + esc(P.name) + ' <span class="gd-pos">' + esc(P.role || "") + "</span></div>" +
      '<div class="gd-mline">' + esc(seasonPit(P)) + '</div><div class="gd-mtoday">Today: ' + C.fmtIp(st.outs) + " IP, " + st.h +
      " H, " + st.r + " R, " + st.k + " K, " + st.bb + " BB \u00b7 " + st.pc + " pitches</div></div>" +
      '<div class="gd-due small">On deck: ' + esc(nxt.join(", ")) + "</div></div>";
  }
  // ---- the strike zone of this at-bat (ui_helpers.R zone_svg + zone_legend) -------------------------------------------
  function zone(m) {
    var r = m.log, cur = null, i;
    for (i = r.length - 1; i >= 0; i--) if (r[i].pa_id != null) { cur = r[i].pa_id; break; }
    var pts = cur == null ? [] : r.filter(function (x) { return x.pa_id === cur; });
    function zx(x) { return 100 + x * 60; }
    function zy(z) { return 232 - z * 52; }
    var s = '<svg class="gd-zone" data-k="zone" viewBox="0 0 200 240" role="img" aria-label="Strike zone, this at-bat">' +
      '<rect x="0" y="0" width="200" height="240" fill="#111A2E"/>' +
      '<rect x="' + f1(zx(-0.83)) + '" y="' + f1(zy(3.5)) + '" width="' + f1(1.66 * 60) + '" height="' + (2 * 52) +
      '" fill="#FFFFFF10" stroke="#E5E7EB" stroke-width="2"/>';
    for (i = 1; i <= 2; i++) {
      var xx = zx(-0.83 + i * 1.66 / 3), yy = zy(1.5 + i * 2 / 3);
      s += '<line x1="' + f1(xx) + '" x2="' + f1(xx) + '" y1="' + f1(zy(3.5)) + '" y2="' + f1(zy(1.5)) + '" stroke="#E5E7EB33"/>';
      s += '<line y1="' + f1(yy) + '" y2="' + f1(yy) + '" x1="' + f1(zx(-0.83)) + '" x2="' + f1(zx(0.83)) + '" stroke="#E5E7EB33"/>';
    }
    s += '<polygon points="88,226 112,226 112,231 100,237 88,231" fill="#E5E7EB"/>';
    var k = 0;
    pts.forEach(function (p) {
      k++;
      if (p.x == null || p.z == null || !PITCH_COL[p.code]) return;
      s += '<g class="gd-pitch"><circle cx="' + f1(zx(p.x)) + '" cy="' + f1(zy(p.z)) + '" r="10" fill="' + PITCH_COL[p.code] +
        '" opacity="0.9" stroke="' + (p.code === "S" ? "#FFF" : "none") + '" stroke-width="2"/><text x="' + f1(zx(p.x)) +
        '" y="' + f1(zy(p.z) + 4) + '" text-anchor="middle">' + k + "</text></g>";
    });
    return s + "</svg>";
  }
  function zoneLegend() {
    return '<div class="gd-legend">' + PITCH_LAB.map(function (l) {
      return '<span class="gd-lg"><span class="gd-lgdot' + (l[0] === "S" ? " sw" : "") + '" style="background:' + PITCH_COL[l[0]] +
        '"></span>' + l[1] + "</span>";
    }).join("") + "</div>";
  }
  // ---- the play-by-play feed (ui_helpers.R feed_ui; about 450 rows kept) --------------------------------------------
  function chip(inf) {
    var c = col(inf.color);
    return '<span class="gd-chip" style="background:' + c + ";color:" + C.textOn(c) + '">' + esc(inf.abbr) + "</span>";
  }
  function feed(m, cap) {
    if (!m.log.length) return '<div class="gd-feed" data-k="feed"><div class="muted">Press Play ball to start.</div></div>';
    var items = C.feedItems(m, cap);
    return '<div class="gd-feed" data-k="feed" data-rows="' + C.feedRowCount(items) + '">' + items.map(function (it) {
      if (it.type !== "play") return '<div class="gd-play ' + it.type + '"><div class="gd-pdesc">' + esc(it.main) + "</div></div>";
      var cls = "gd-play" + (it.runs > 0 ? " score" : "") + (it.live ? " live" : "") + (it.hr ? " hr" : "");
      return '<div class="' + cls + '"><div class="gd-pmeta">' + chip(info(m, it.off)) + '<span class="gd-when">' +
        (it.half === "top" ? "\u25b2" : "\u25bc") + " " + it.inning + '</span><span class="gd-who">' + esc(it.batter) + " vs. " +
        esc(it.pitcher) + "</span>" + (it.runs > 0 && it.score ? '<span class="gd-scorenow">' + esc(info(m, "away").abbr) + " " +
        it.score.away + ", " + esc(info(m, "home").abbr) + " " + it.score.home + "</span>" : "") + "</div>" +
        '<div class="gd-pdesc">' + esc(it.main) + "</div>" +
        (it.notes.length ? '<div class="gd-pnote">' + esc(it.notes.join(". ")) + "</div>" : "") +
        '<div class="gd-pseq">' + it.pitches.map(function (c) {
          return '<span class="pchip ' + (PITCH_COL[c] ? c : "") + '">' + esc(PITCH_SHORT[c] || c || "") + "</span>";
        }).join("") + "</div></div>";
    }).join("") + "</div>";
  }
  // ---- the win-probability chart (app.R wp_chart) --------------------------------------------------------------------
  function wpChart(m) {
    var S = C.wpSeries(m), cl = C.wpColors(m), W = 360, H = 170, x0 = 36, x1 = 352, y0 = 8, y1 = 158;
    function X(i) { return x0 + (x1 - x0) * i / S.xmax; }
    function Y(p) { return y0 + (y1 - y0) * (1 - p); }
    var mid = Y(0.5), up = [], dn = [], line = [];
    S.pts.forEach(function (p, i) {
      var x = f1(X(i));
      up.push(x + "," + f1(Y(Math.max(p, 0.5)))); dn.push(x + "," + f1(Y(Math.min(p, 0.5)))); line.push(x + "," + f1(Y(p)));
    });
    var last = f1(X(S.pts.length - 1)), first = f1(X(0));
    var s = '<svg class="gd-wp" data-k="wp" viewBox="0 0 ' + W + " " + H + '" role="img" aria-label="Win probability">' +
      '<rect x="0" y="0" width="' + W + '" height="' + H + '" fill="#111A2E"/>';
    [[1, "100%"], [0.75, "75%"], [0.5, "50%"], [0.25, "75%"], [0, "100%"]].forEach(function (t) {
      s += '<text class="gd-wpy" x="' + (x0 - 4) + '" y="' + f1(Y(t[0]) + 3) + '" text-anchor="end">' + t[1] + "</text>";
    });
    s += '<line x1="' + x0 + '" x2="' + x1 + '" y1="' + f1(mid) + '" y2="' + f1(mid) + '" stroke="rgb(71,85,105)" stroke-width="0.8"/>';
    S.tops.forEach(function (i, k) {
      var x = f1(X(i));
      s += '<line x1="' + x + '" x2="' + x + '" y1="' + y0 + '" y2="' + y1 +
        '" stroke="rgb(51,65,85)" stroke-dasharray="3 3" stroke-width="0.6"/>' +
        '<text class="gd-wpi" x="' + x + '" y="' + (y1 + 9) + '" text-anchor="middle">' + (k + 1) + "</text>";
    });
    s += '<polygon points="' + first + "," + f1(mid) + " " + up.join(" ") + " " + last + "," + f1(mid) + '" fill="' + cl.home +
      '" opacity="0.6"/><polygon points="' + first + "," + f1(mid) + " " + dn.join(" ") + " " + last + "," + f1(mid) +
      '" fill="' + cl.away + '" opacity="0.6"/><polyline points="' + line.join(" ") +
      '" fill="none" stroke="#F8FAFC" stroke-width="1.4"/>' +
      '<text class="gd-wpt" x="' + (x1 - 2) + '" y="' + f1(Y(0.96) + 4) + '" text-anchor="end">' + esc(info(m, "home").abbr) + "</text>" +
      '<text class="gd-wpt" x="' + (x1 - 2) + '" y="' + f1(Y(0.04)) + '" text-anchor="end">' + esc(info(m, "away").abbr) + "</text>";
    return s + "</svg>";
  }
  // ---- tables ----------------------------------------------------------------------------------------------------------
  function table(names, rows, key, textCols) {
    textCols = textCols || [0];
    function cl(j) { return textCols.indexOf(j) >= 0 ? "" : ' class="r"'; }
    return '<div class="tablewrap"><table class="gd-tbl" data-k="' + key + '"><thead><tr>' + names.map(function (n, j) {
      return "<th" + cl(j) + ">" + esc(n) + "</th>";
    }).join("") + "</tr></thead><tbody>" + rows.map(function (r) {
      return "<tr>" + r.map(function (c, j) { return "<td" + cl(j) + ">" + esc(c) + "</td>"; }).join("") + "</tr>";
    }).join("") + "</tbody></table></div>";
  }
  function teamHead(m, side) {
    var inf = info(m, side);
    return '<h3 class="gd-boxteam" style="border-color:' + col(inf.color) + '">' + esc(inf.team) + "</h3>";
  }
  // ui_helpers.R box_side_ui: batting, the notes, pitching (each side). An engine game's tables are R's strings as the
  // engine built them (g.box); a fixture game's are printed from its raw box (GDCore.tablesOf).
  function box(m) {
    var T = C.tablesOf(m);
    if (!T) return '<p class="muted" data-k="nobox">This engine does not keep a box score yet.</p>';
    return '<div class="gd-box">' + ["away", "home"].map(function (side) {
      var notes = C.arr(T.notes[side]), bt = T.batting[side], pt = T.pitching[side];
      return '<div class="gd-boxside" data-side="' + side + '">' + teamHead(m, side) +
        table(bt.cols, bt.rows, "bat-" + side) +
        (notes.length ? '<div class="gd-notes small" data-k="notes-' + side + '">' + notes.map(function (n) {
          return "<div>" + esc(n) + "</div>";
        }).join("") + "</div>" : "") +
        table(pt.cols, pt.rows, "pit-" + side) + "</div>";
    }).join("") + "</div>";
  }
  // app.R output$scoring: Inning ("Top 3" / "Bot 3"), Play, Score
  function scoring(m) {
    var s = C.scoringOf(m);
    if (!s.length) return '<p class="muted" data-k="noscore">No runs yet.</p>';
    var a = info(m, "away").abbr, h = info(m, "home").abbr;
    return table(["Inning", "Play", "Score"], s.map(function (r) {
      return [(r.half === "top" ? "Top " : "Bot ") + r.inning, r.desc, a + " " + r.away + ", " + h + " " + r.home];
    }), "scoring", [0, 1, 2]);
  }
  // app.R output$bullpens: Pitcher, Role, K%, BB%, the opponents' on-base value, Status. An engine game: the rows of
  // DiamondSim.bullpen as they are; a fixture game: penRows. penHead: the header of the on-base value column (a label
  // text), or null to leave that column out.
  function bullpens(m, penHead) {
    var P = m.tables && m.tables.pens;
    return '<div class="gd-box">' + ["away", "home"].map(function (side) {
      if (P && P[side] && Array.isArray(P[side].cols) && P[side].cols.length === 6) {
        var nm = P[side].cols.slice(), rw = C.arr(P[side].rows);
        if (penHead) nm[4] = penHead;
        else { nm.splice(4, 1); rw = rw.map(function (r) { return r.slice(0, 4).concat(r.slice(5)); }); }
        return '<div class="gd-boxside" data-side="' + side + '">' + teamHead(m, side) +
          table(nm, rw, "pen-" + side, [0, 1, nm.length - 1]) + "</div>";
      }
      var rows = C.penRows(m, side), names = ["Pitcher", "Role", "K%", "BB%", penHead || "", "Status"];
      if (!penHead) { names.splice(4, 1); rows = rows.map(function (r) { return r.slice(0, 4).concat(r.slice(5)); }); }
      return '<div class="gd-boxside" data-side="' + side + '">' + teamHead(m, side) +
        table(names, rows, "pen-" + side, [0, 1, names.length - 1]) + "</div>";
    }).join("") + "</div>";
  }

  return { linescore: linescore, lastPlay: lastPlay, field: field, count: count, matchup: matchup, zone: zone,
           zoneLegend: zoneLegend, feed: feed, wpChart: wpChart, box: box, scoring: scoring, bullpens: bullpens,
           table: table, esc: esc, PITCH_COL: PITCH_COL };
})();
;
// lib_lv_core.js -- helpers shared by the money pages (Today, Bets, Status; package LV). No label texts here: labels
// come from R/labels.R through HUB.label.
//   LV.table(rows, cols, opt)  a table drawn at once (no timer, so a page is complete when render() returns);
//                              cols [{k, t, f, r, sm}]: sm === false hides the column on a phone (class hide-sm,
//                              live.css); a tap on a column title sorts by it (LV.bind(root) after innerHTML)
//   LV.bind(root)              wires the tables and the "show more" buttons inside root
//   LV.key(v)                  one field of a reconciliation key (data-bet / data-held): numbers to 6 decimals
//   LV.hours(ct)               hours since a Central "YYYY-MM-DD HH:MM" stamp, by this phone's clock (null: unknown)
//   LV.more(id, n, shown, step) a "Show N more" button (data-lv-more) for a list paged step at a time
var LV = (function () {
  "use strict";
  var specs = {}, seq = 0;
  function H() { return HUB; }
  function cell(c, r) { var v = c.f ? c.f(r[c.k], r) : H().esc(r[c.k]); return v == null ? "" : v; }
  function cls(c) { return [c.r ? "r" : "", c.sm === false ? "hide-sm" : ""].join(" ").replace(/^ | $/g, ""); }
  function inner(id) {
    var s = specs[id], rs = s.rs.slice(), k = s.sortK, desc = s.desc;
    if (k) rs.sort(function (a, b) {
      var x = a[k], y = b[k]; if (x == null) return 1; if (y == null) return -1;
      return (x < y ? -1 : x > y ? 1 : 0) * (desc ? -1 : 1);
    });
    if (s.opt.limit) rs = rs.slice(0, s.opt.limit);
    return "<table><thead><tr>" + s.cols.map(function (c) {
      var arrow = k === c.k ? (desc ? " \u25be" : " \u25b4") : "";
      return '<th data-k="' + H().esc(c.k) + '" class="' + cls(c) + '">' + H().esc(c.t) + arrow + "</th>";
    }).join("") + "</tr></thead><tbody>" + rs.map(function (r) {
      return "<tr>" + s.cols.map(function (c) { return '<td class="' + cls(c) + '">' + cell(c, r) + "</td>"; }).join("") + "</tr>";
    }).join("") + "</tbody></table>";
  }
  function table(rs, cols, opt) {
    var id = "lvt" + (++seq);
    opt = opt || {};
    specs[id] = { rs: rs || [], cols: cols, opt: opt, sortK: opt.sort || null, desc: opt.desc !== false };
    return '<div class="tablewrap lv-table" id="' + id + '">' + inner(id) + "</div>";
  }
  function bindTable(w) {
    var id = w.id; if (!specs[id]) return;
    Array.prototype.forEach.call(w.querySelectorAll("th[data-k]"), function (th) {
      th.onclick = function () {
        var s = specs[id], k = th.getAttribute("data-k");
        if (s.sortK === k) s.desc = !s.desc; else { s.sortK = k; s.desc = true; }
        w.innerHTML = inner(id); bindTable(w);
      };
    });
  }
  function bind(root) {
    Object.keys(specs).forEach(function (id) { if (!document.getElementById(id)) delete specs[id]; });
    Array.prototype.forEach.call(root.querySelectorAll(".lv-table"), bindTable);
  }
  function key(v) {
    if (v == null || v === "") return "NA";
    if (typeof v === "number") return isFinite(v) ? String(Math.round(v * 1e6) / 1e6) : "NA";
    return String(v);
  }
  function hours(ct) {
    if (!ct) return null;
    var d = H().ct.fromCentral(String(ct)); if (!d || isNaN(d)) return null;
    return (H().now() - d.getTime()) / 3600000;
  }
  function more(id, n, shown, step) {
    var left = n - shown; if (left <= 0) return "";
    return '<button class="btn small lv-more" data-lv-more="' + H().esc(id) + '">Show ' + Math.min(step, left) + " more (" +
      left + " left)</button>";
  }
  return { table: table, bind: bind, key: key, hours: hours, more: more };
})();
;
// lib_se_core.js -- shared helpers of the season pages (package SE; view_season.js uses them). No label text lives
// here: pages carry label KEYS in their data and HUB.label resolves them (R/labels.R). ASCII only (\u escapes).
//   SE.prefix(year)          the logical-name prefix of a season ("a26" for 2026, "s27" for 2027)
//   SE.table(host, rows, cols, opt)   a sortable table drawn into host at once; tap a column title to sort
//   SE.rec(w, l, t)          "35-20" or "35-20-1";  SE.avg(.312) ".312";  SE.dateLong / SE.dateShort
//   SE.teamLink / SE.dayLink / SE.dot   links and the team colour dot (every data string escaped)
//   SE.playerLink / SE.boxLink / SE.isPid / SE.isKey / SE.ip(outs)   part 2 (SE2): player pages and box scores
//   SE.page (set by view_season.js: nav, head, foot, card, msg) and SE.more (view_season_more.js: the part-2 pages)
var SE = (function () {
  "use strict";
  var H = HUB;
  var DOW = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  var MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  var MONTH = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
    "November", "December"];
  var ROUND = { "regular": "Regular season", "conf_tourney": "Conference tournament", "regional": "NCAA Regional",
    "super": "Super Regional", "cws": "College World Series", "cws_final": "CWS Finals" };
  var DASH = "\u2013", DOT = "\u00b7";

  function prefix(year) {
    var y = String(year || "");
    if (y === "2026") return "a26";
    return /^\d{4}$/.test(y) ? "s" + y.slice(2) : "";
  }
  function isDate(s) { return /^\d{4}-\d{2}-\d{2}$/.test(String(s || "")); }
  function parts(s) {
    var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(s || "")); if (!m) return null;
    var y = +m[1], mo = +m[2], d = +m[3], t = Date.UTC(y, mo - 1, d);
    return { y: y, mo: mo, d: d, dow: new Date(t).getUTCDay() };
  }
  // "Fri, Apr 10, 2026" / "Apr 10" / "Fri 10" (a calendar date: no time zone involved)
  function dateLong(s) { var p = parts(s); return p ? DOW[p.dow] + ", " + MON[p.mo - 1] + " " + p.d + ", " + p.y : String(s || ""); }
  function dateShort(s) { var p = parts(s); return p ? MON[p.mo - 1] + " " + p.d : String(s || ""); }
  function dateDay(s) { var p = parts(s); return p ? DOW[p.dow] + " " + p.d : String(s || ""); }
  function monthName(s) { var p = parts(s); return p ? MONTH[p.mo - 1] + " " + p.y : ""; }
  function num(x) { return x == null || x === "" || (typeof x === "number" && isNaN(x)) ? null : +x; }
  function rec(w, l, t) {
    if (num(w) == null || num(l) == null) return DASH;
    return whole(w) + "-" + whole(l) + (num(t) ? "-" + whole(t) : "");
  }
  function avg(x) {
    var v = num(x); if (v == null) return DASH;
    var s = v.toFixed(3); return v < 1 && v >= 0 ? s.slice(1) : s;
  }
  function fix(x, d) { var v = num(x); return v == null ? DASH : v.toFixed(d); }
  function whole(x) { var v = num(x); return v == null ? DASH : String(Math.round(v)); }
  function pct0(p) { var v = num(p); return v == null ? DASH : Math.round(100 * v) + "%"; }
  function wpct(w, l) { var a = num(w) || 0, b = num(l) || 0; return a + b > 0 ? a / (a + b) : null; }
  function round(rd) { return ROUND[rd] || (rd ? String(rd) : ""); }
  // a team colour from the data, used only when it is a plain hex colour
  function color(c) { return /^#[0-9a-fA-F]{3,8}$/.test(String(c || "")) ? String(c) : ""; }
  function dot(c) {
    var k = color(c);
    return '<span class="se-dot"' + (k ? ' style="background:' + k + '"' : "") + "></span>";
  }
  function slugOk(s) { return /^[a-z0-9][a-z0-9-]*$/.test(String(s || "")); }
  function teamLink(year, name, slug) {
    if (!slugOk(slug)) return H.esc(name);
    return '<a href="#season/' + H.esc(year) + "/team/" + H.esc(slug) + '">' + H.esc(name) + "</a>";
  }
  function dayLink(year, date, text) {
    if (!isDate(date)) return H.esc(text || date || "");
    return '<a href="#season/' + H.esc(year) + "/day/" + H.esc(date) + '">' + H.esc(text || dateShort(date)) + "</a>";
  }
  function closest(el, sel, stop) {
    while (el && el !== stop && el.nodeType === 1) { if (el.matches && el.matches(sel)) return el; el = el.parentNode; }
    return null;
  }
  // part 2: player ids (PEAR's, e.g. 9 letters and digits) and box-score keys (hub_game_key, or "<date>_x<k>")
  function isPid(s) { return /^[A-Za-z0-9_-]{1,40}$/.test(String(s == null ? "" : s)); }
  function isKey(s) { return /^\d{4}-\d{2}-\d{2}_(?:[a-z0-9-]+_at_[a-z0-9-]+_\d+|x\d+)$/.test(String(s || "")); }
  function playerLink(year, name, id) {
    var nm = name == null || name === "" ? "(no name in the season file)" : String(name);
    if (!isPid(id)) return H.esc(nm);
    return '<a href="#season/' + H.esc(year) + "/player/" + encodeURIComponent(String(id)) + '">' + H.esc(nm) + "</a>";
  }
  function boxLink(year, key, text) {
    if (!isKey(key)) return H.esc(text || "");
    return '<a href="#season/' + H.esc(year) + "/day/" + H.esc(String(key).slice(0, 10)) + "/" + H.esc(key) + '">' +
      H.esc(text || "Box score") + "</a>";
  }
  // outs -> innings as box scores write them: 20 -> "6.2"
  function ip(outs) {
    var v = num(outs); if (v == null) return DASH;
    return Math.floor(v / 3) + "." + (Math.round(v) % 3);
  }
  function pad2(n) { return (n < 10 ? "0" : "") + n; }
  // "Jun 03" (diamond_sim's %b %d)
  function dateBd(s) { var p = parts(s); return p ? MON[p.mo - 1] + " " + pad2(p.d) : String(s || ""); }

  // ---- the sortable table ----
  // cols: [{k: key, t: title, f: function (value, row) -> HTML (default: the escaped value), r: right-align,
  //         s: function (row) -> sort value (default: row[k]), d: 1 ascending first | -1 descending first,
  //         c: extra class of the cells}]
  // opt: {sort: key, dir: 1 | -1, store: HUB.store key (the sort is remembered on this phone), cls: table class,
  //       empty: HTML when there are no rows, rowCls: function (row) -> class, limit: draw the first N rows of the
  //       order and a "Show all" button (long leaderboards on a phone)}
  // Returns {setRows(rows), sortBy(key)}. Nulls sort last either way; equal values keep the rows' own order.
  function table(host, rows, cols, opt) {
    opt = opt || {};
    var data = rows || [], st = { k: opt.sort || null, dir: opt.dir === -1 ? -1 : 1, all: false };
    function colOf(k) { for (var i = 0; i < cols.length; i++) if (cols[i].k === k) return cols[i]; return null; }
    if (opt.store) {
      var saved = H.store.get(opt.store, null);
      if (saved && colOf(saved.k)) { st.k = saved.k; st.dir = saved.dir === -1 ? -1 : 1; }
    }
    function val(c, r) {
      var v = c.s ? c.s(r) : r[c.k];
      if (v == null || v === "" || (typeof v === "number" && isNaN(v))) return null;
      return typeof v === "string" ? v.toLowerCase() : v;
    }
    function order() {
      var c = colOf(st.k), idx = data.map(function (r, i) { return i; });
      if (!c) return idx;
      var v = data.map(function (r) { return val(c, r); });
      idx.sort(function (a, b) {
        var x = v[a], y = v[b];
        if (x == null && y == null) return a - b;
        if (x == null) return 1;
        if (y == null) return -1;
        var o = x < y ? -1 : x > y ? 1 : 0;
        return o ? o * st.dir : a - b;
      });
      return idx;
    }
    function draw() {
      if (!data.length) { host.innerHTML = opt.empty || '<p class="muted small">Nothing to show.</p>'; return; }
      var h = '<table class="se-t' + (opt.cls ? " " + H.esc(opt.cls) : "") + '"><thead><tr>';
      cols.forEach(function (c) {
        var on = st.k === c.k, so = on ? (st.dir === 1 ? "ascending" : "descending") : "none";
        h += '<th data-k="' + H.esc(c.k) + '" aria-sort="' + so + '" class="' + (c.r ? "r " : "") + (on ? "on" : "") +
          '" tabindex="0">' + H.esc(c.t) + (on ? (st.dir === 1 ? " \u25b4" : " \u25be") : "") + "</th>";
      });
      h += "</tr></thead><tbody>";
      var idx = order(), cut = opt.limit && !st.all && idx.length > opt.limit ? opt.limit : 0;
      if (cut) idx = idx.slice(0, cut);
      idx.forEach(function (i) {
        var r = data[i], rc = opt.rowCls ? opt.rowCls(r) : "";
        h += "<tr" + (rc ? ' class="' + H.esc(rc) + '"' : "") + ">";
        cols.forEach(function (c) {
          var v = c.f ? c.f(r[c.k], r) : H.esc(r[c.k] == null ? "" : r[c.k]);
          h += '<td class="' + (c.r ? "r " : "") + (c.c || "") + '">' + (v == null ? "" : v) + "</td>";
        });
        h += "</tr>";
      });
      host.innerHTML = h + "</tbody></table>" + (cut ? '<button type="button" class="btn small se-more" data-more="1">Show all ' +
        data.length + " (" + cut + " shown)</button>" : "");
    }
    function sortBy(k) {
      var c = colOf(k); if (!c) return;
      if (st.k === k) st.dir = -st.dir; else { st.k = k; st.dir = c.d === -1 ? -1 : 1; }
      if (opt.store) H.store.set(opt.store, { k: st.k, dir: st.dir });
      draw();
    }
    host.addEventListener("click", function (e) {
      if (closest(e.target, "[data-more]", host)) { st.all = true; draw(); return; }
      var th = closest(e.target, "th", host); if (th && th.getAttribute("data-k")) sortBy(th.getAttribute("data-k"));
    });
    host.addEventListener("keydown", function (e) {
      if (e.key !== "Enter" && e.key !== " ") return;
      var th = closest(e.target, "th", host);
      if (th && th.getAttribute("data-k")) { e.preventDefault(); sortBy(th.getAttribute("data-k")); }
    });
    draw();
    return { setRows: function (r) { data = r || []; draw(); }, sortBy: sortBy };
  }

  return { prefix: prefix, isDate: isDate, dateLong: dateLong, dateShort: dateShort, dateDay: dateDay,
    monthName: monthName, rec: rec, avg: avg, fix: fix, whole: whole, pct0: pct0, wpct: wpct, round: round, dot: dot,
    color: color, slugOk: slugOk, teamLink: teamLink, dayLink: dayLink, closest: closest, table: table,
    isPid: isPid, isKey: isKey, playerLink: playerLink, boxLink: boxLink, ip: ip, dateBd: dateBd, num: num,
    DASH: DASH, DOT: DOT };
})();
;
// view_bets.js -- Bets (package LV2): the market-check gate, the record (the rule at listed prices, and real money),
// closing-line moves, open bets, the latest results, which books carry lines, and the K props log (paper through Sun
// Mar 7, 2027: cbb_slip never stakes them; the label comes from R/labels.R). All of it read from cbb_slip's own files.
VIEWS.bets = { tab: { label: "Bets", order: 50 }, render: function (el) {
  var H = HUB, dot = " \u00b7 ";
  return H.data("bets").then(function (d) {
    if (!d) { el.innerHTML = '<div class="card muted">Bets are not built yet.</div>'; return; }
    var h = '<div class="lv">' + H.freshness("bets", d), gate = H.rows(d.gate), g = gate.length ? gate[gate.length - 1] : null;
    var res = function (v) { return v ? '<b class="' + (v === "W" ? "good" : v === "L" ? "bad" : "") + '">' + H.esc(v) + "</b>" : ""; };
    var gameCell = function (v, r) { return H.esc(r.away) + " @ " + H.esc(r.home); };
    h += '<div class="card"><h2>The gate (market check)</h2>';
    if (g) {
      var stop = /STOP/.test(g.verdict || ""), okk = /unpriced/.test(g.verdict || "");
      h += '<div class="row"><span class="pill ' + (stop ? "bad" : okk ? "ok" : "warn") + '">' + (stop ? "STOP" : okk ? "GO" : "WAIT") +
        '</span><span class="grow">' + H.esc(g.verdict) + "</span></div>" +
        '<div class="kv lv-gap"><div><b>' + H.num(g.w, 2) + "</b><span>weather missed (1 = all)</span></div><div><b>" + H.num(g.w_t, 1) +
        "</b><span>t</span></div><div><b>" + H.num(g.n_weather, 0) + "</b><span>games with a forecast</span></div><div><b>" +
        H.pct(g.rule_roi) + "</b><span>rule at the close (" + H.num(g.rule_n, 0) + ")</span></div></div>" +
        '<div class="small muted lv-gap">Checked ' + H.esc(g.run_at) + dot + "season " + H.esc(g.season) + "</div>";
      if (gate.length > 2) h += "<h3>Weather number over time</h3>" + H.sparkline(gate.map(function (x) { return x.w == null ? 0 : x.w; }));
    } else h += '<p class="muted small">No reading yet: the morning run writes one each day in season.</p>';
    h += "</div>";
    var kp = d.kprops, krs = kp ? H.rows(kp.rows) : [];
    var kcard = "";
    if (d.klog_unreadable) kcard = '<div class="card"><h2>K props</h2><p class="small bad lv-kbad">The K props log could not be ' +
      "read (being rewritten, or damaged): K props are not shown.</p></div>";
    else if (krs.length) {
      var paper = krs.some(function (r) { return r.paper; });
      kcard = '<div class="card"><h2>K props (' + kp.n + " logged)</h2>" + (paper ? '<p class="small">' + H.label(kp.label) + "</p>" : "") +
        LV.table(krs, [{ k: "date", t: "Date", sm: false }, { k: "pitcher", t: "Pitcher" },
          { k: "team", t: "Game", f: function (v, r) { return H.esc(r.team) + (r.home || r.neutral ? " vs " : " at ") + H.esc(r.opp); } },
          { k: "line", t: "K", r: true, f: function (v) { return H.num(v, 1); } },
          { k: "over", t: "Over", r: true, sm: false, f: function (v) { return H.odds(v); } },
          { k: "under", t: "Under", r: true, sm: false, f: function (v) { return H.odds(v); } },
          { k: "side", t: "", f: function (v, r) {
            if (r.paper) return '<span class="pill warn">paper</span>';
            return r.bet ? '<span class="pill bet">BET</span> ' + H.esc(v) + " " + H.money(r.stake) : "";
          } },
          { k: "actual_k", t: "Got", r: true, f: function (v) { return v == null ? "" : H.num(v, 0); } },
          { k: "result", t: "", f: res }], { limit: 100 }) + "</div>";
    }
    if (!d.has_ledger) {
      el.innerHTML = h + '<div class="card muted">No bets logged yet. The first slip of the season logs them.</div>' + kcard + "</div>";
      LV.bind(el); return;
    }
    var rec = function (r, title) {
      return r ? "<div><b>" + r.w + "-" + r.l + "-" + r.p + (r.v ? " (" + r.v + " void)" : "") + "</b><span>" + title + "</span></div>" +
        "<div><b>" + H.money(r.profit) + "</b><span>profit on " + H.money(r.staked) + "</span></div><div><b>" + H.pct(r.roi) +
        "</b><span>ROI</span></div>" : "";
    };
    h += '<div class="card"><h2>Record</h2><div class="kv">' + rec(d.real, "real money") + "</div>" +
      '<h3>The rule at listed prices</h3><div class="kv">' + rec(d.record, "all listed bets") + "<div><b>" + H.pct(d.record.flat_roi) +
      "</b><span>flat 1-unit ROI</span></div></div>";
    var bs = d.by_side || {};
    h += '<div class="small muted lv-gap">' + Object.keys(bs).map(function (s) {
      var r = bs[s]; return H.esc(s) + "s " + r.w + "-" + r.l + "-" + r.p + " (" + H.pct(r.flat_roi) + " flat)";
    }).join(dot) + "</div>";
    var cv = H.rows(d.curve);
    if (cv.length > 1) h += "<h3>Units, the rule (flat)</h3>" + H.sparkline(cv.map(function (x) { return x.units; }));
    if (d.close) h += '<h3>Closing line</h3><div class="small">The market moved toward your bets by <b>' + H.sgn(d.close.move, 2) +
      " runs</b> on average (" + d.close.toward + " toward, " + d.close.against + " against, " + d.close.none +
      " no move); shopping added " +
      H.sgn(d.close.shop, 2) + " runs. This is not the gate: the close ignores weather too.</div>";
    h += "</div>";
    var cols = [{ k: "id", t: "#", sm: false }, { k: "date", t: "Date" }, { k: "away", t: "Game", f: gameCell },
      { k: "side", t: "Bet", f: function (v, r) {
        return H.esc(String(v).toUpperCase() + " " + H.num(r.bet_line, 1)) + " " + H.odds(r.price);
      } },
      { k: "book", t: "Book" }, { k: "stake", t: "$", r: true, f: function (v) { return H.money(v); } },
      { k: "placed", t: "Placed", f: function (v, r) {
        return v === "y" ? H.esc(r.book_got) + " " + H.odds(r.price_got) : "";
      } }];
    var open = H.rows(d.open);
    h += '<div class="card"><h2>Open bets (' + open.length + ")</h2>" +
      (open.length ? LV.table(open, cols.concat([{ k: "close_line", t: "Close",
      r: true }]), { sort: "date" }) : '<p class="muted small">None.</p>') + "</div>";
    var rec2 = H.rows(d.recent).reverse();
    h += '<div class="card"><h2>Latest results</h2>' + LV.table(rec2, cols.concat([{ k: "actual", t: "Final", r: true },
      { k: "innings", t: "Inn", r: true, sm: false }, { k: "result", t: "", f: res },
      { k: "profit", t: "Rule $", r: true, f: function (v) { return H.money(v); } },
      { k: "profit_got", t: "Real $", r: true, f: function (v, r) { return r.placed === "y" ? H.money(v) : ""; } }]),
      { limit: 60 }) + "</div>";
    h += kcard;
    var bm = d.by_month || {};
    h += '<div class="card"><h2>By month</h2>' + LV.table(Object.keys(bm).map(function (m) {
      var r = bm[m]; return { m: m, rec: r.w + "-" + r.l + "-" + r.p, flat: r.flat_roi, profit: r.profit };
    }), [{ k: "m", t: "Month" }, { k: "rec", t: "W-L-P" }, { k: "flat", t: "Flat ROI", r: true, f: function (v) { return H.pct(v); } },
      { k: "profit", t: "Rule $", r: true, f: function (v) { return H.money(v); } }]) + "</div>";
    var books = H.rows(d.books);
    if (books.length) h += '<div class="card"><h2>Books with college totals (last 14 days)</h2>' +
      LV.table(books, [{ k: "book", t: "Book" },
      { k: "share", t: "Share of games", r: true, f: function (v) { return Math.round(100 * v) + "%"; } },
      { k: "pulls", t: "Pulls", r: true }],
      { sort: "share" }) + "</div>";
    el.innerHTML = h + "</div>";
    LV.bind(el);
  });
} };
;
// view_gameday.js -- GD (R2): Game Day, one simulated game pitch by pitch on the phone (PLAN 2.6 GD, SETTLED S9).
// No tab: reached from the Sim page ("Watch one game") and from 2026 day pages ("Replay in Game Day").
// Routes (PLAN 2.2):
//   #gameday                                       pickers like the Sim page (the last game set up comes back)
//   #gameday/<league>/<away>/<home>/<opts>         the Sim page's option grammar (n pk as hs t w m sd); the page writes
//                                                  its settings into the route (history.replaceState: nothing redraws)
//   #gameday/replay/<date>/<game_key>[/sd=<seed>]  a real 2026 game's setup from eng/2026/replay/<date> (EN2: the
//                                                  game's key, engine team slugs, R's lineups, starters, staffs, park,
//                                                  neutral site, 10-run rule and weather): a NEW simulation of that
//                                                  game (label a26_replay), never the real result
// The engine is the encrypted eng/js text (as on the Sim page); a game plays through DiamondSim's Game Day API
// (engine/API_EN2.txt: newGame, step, stepUntil, g.log, g.box, g.wls, bullpen). A seed plays the same game as the
// Sim page's game 1 of the same link (seedFor(seed, 0) = seed). An engine without the API gets a note instead of a
// game. VIEWS.gameday.engine (tests only) replaces the engine with GDCore.fixtureEngine(...).
// One timer (setTimeout) plays the game; it stops when the route changes, the page is gone or the phone hides the
// page, and resumes once when the page shows again. Never a 2027 game or team (PLAN 5.1); never a betting line.
// No autoplay (app.R): a game starts on Play ball. On a phone (below the 900 px rail breakpoint) a route that names a
// matchup, or a replay, opens with the setup form folded behind one tap (the matchup header and Play ball on the first
// screen); bare #gameday keeps the form open (SETTLED S10). An engine error mid-game stops the loop, shows an error
// card and leaves only Play ball (a new game) enabled. Labels: a26_sim on the board always; a26_replay on a replay.
(function () {
  "use strict";
  var C = GDCore, Dr = GDDraw;
  var ST = { seq: 0, js: null, jsKey: null, cur: null, timer: null };

  function esc(s) { return HUB.esc(s); }
  function q(el, k) { return el.querySelector('[data-k="' + k + '"]'); }
  function card(html, cls) { return '<div class="card' + (cls ? " " + cls : "") + '">' + html + "</div>"; }
  function alive(el) { return !!(el && document.body && document.body.contains(el)); }
  function emit(state, S, extra) {
    var d = { state: state };
    if (S && S.g) { d.rows = S.g.log ? S.g.log.length : 0; d.over = !!S.g.over; d.running = !!S.running; }
    if (S) d.route = S.route || null;
    if (extra) Object.keys(extra).forEach(function (k) { d[k] = extra[k]; });
    try { document.dispatchEvent(new CustomEvent("gd:state", { detail: d })); } catch (e) { /* an old browser */ }
  }
  function onGameday() { return /^#gameday(\/|$)/.test(String(location.hash || "")); }

  // ---- the engine text (eng/js; the same text the Sim page loads) --------------------------------------------------------
  function loadScript(text) {
    return new Promise(function (res, rej) {
      var u = URL.createObjectURL(new Blob([text], { type: "text/javascript" })), s = document.createElement("script");
      s.onload = function () { URL.revokeObjectURL(u); res(); };
      s.onerror = function () { URL.revokeObjectURL(u); rej(new Error("the simulator's code did not load")); };
      s.src = u;
      document.head.appendChild(s);
    });
  }
  function loadEngine() {
    return HUB.data("eng/js").then(function (d) {
      if (!d) return { missing: true };
      if (d.paused) return { paused: true, d: d };
      var f = HUB.fileInfo("eng/js"), key = f && f.file;
      if (ST.js && ST.jsKey === key) return ST.js;
      var J = JSON.parse(d.text);
      var ready = typeof SimCore !== "undefined" && typeof DiamondSim !== "undefined" && SimCore.VERSION === J.core_version &&
        DiamondSim.version === J.engine_version;
      return (ready ? Promise.resolve() : loadScript(J.engine + "\n;\n" + J.worker + "\n;\n" + J.core)).then(function () {
        if (typeof SimCore === "undefined" || typeof DiamondSim === "undefined" || SimCore.VERSION !== J.core_version)
          throw new Error("the simulator's code did not start");
        ST.js = { J: J }; ST.jsKey = key;
        return ST.js;
      });
    });
  }
  function loadLeague(league) {
    var nm = SimCore.names(league);
    return Promise.all([HUB.data(nm.league), HUB.data(nm.teams)]).then(function (r) {
      if (!r[0] || !r[1]) return { missing: true };
      if (r[0].paused || r[1].paused) return { paused: true, name: r[0].paused ? nm.league : nm.teams, d: r[0].paused ? r[0] : r[1] };
      return { LG: SimCore.unwrap(r[0]), TL: SimCore.unwrap(r[1]) };
    });
  }
  function loadTeam(league, slug) {
    return HUB.data(SimCore.names(league).team(slug)).then(function (d) {
      if (!d) throw new Error("no engine file for " + slug);
      if (d.paused) throw new Error("the engine files are paused");
      return SimCore.unwrap(d);
    });
  }
  function banners(list) {
    return list.map(function (n) { return HUB.fileInfo(n) ? HUB.freshness(n, null, null, { phoneDate: false }) : ""; }).join("");
  }
  function pausedPage(el, name, d) {
    el.innerHTML = HUB.freshness(name, d) + card("<h2>Game Day</h2><p>Game Day is paused until the engine check passes " +
      "again.</p>");
  }

  // ---- the timer (one per page load) ----------------------------------------------------------------------------------
  function stopTimer() { if (ST.timer) { clearTimeout(ST.timer); ST.timer = null; } }
  function live(S) { return !!S && ST.cur === S && S.seq === ST.seq && alive(S.el) && onGameday(); }
  function schedule(S) { stopTimer(); ST.timer = setTimeout(function () { tick(S); }, C.speedMs(S.speed)); }
  function tick(S) {
    ST.timer = null;
    if (!live(S) || !S.running) { if (S) S.running = false; return; }
    if (document.hidden) { S.running = false; S.resume = true; controls(S); return; }
    if (!stepWith(S, function () { S.GE.step(S.g); })) return;     // an engine error: stopped, the error card is up
    if (S.g.over) { S.running = false; controls(S); return; }
    schedule(S);
  }
  function startLoop(S) {
    if (!S.g || S.g.over || S.failed) return;
    S.running = true; S.resume = false;
    controls(S);
    emit("running", S);
    tick(S);
  }
  function pause(S) { S.running = false; S.resume = false; stopTimer(); controls(S); emit("paused", S); }
  document.addEventListener("visibilitychange", function () {
    var S = ST.cur; if (!S) return;
    if (document.hidden) {
      if (S.running) { S.running = false; S.resume = true; stopTimer(); controls(S); emit("hidden", S); }
    } else if (S.resume) {
      S.resume = false;
      if (live(S) && S.g && !S.g.over) startLoop(S);
    }
  });
  window.addEventListener("hashchange", function () {
    if (onGameday()) return;
    if (ST.cur) { ST.cur.running = false; ST.cur.resume = false; }
    stopTimer(); ST.cur = null;
  });

  // ---- routes -----------------------------------------------------------------------------------------------------------
  function gdRoute(spec, replay) {
    if (replay) {
      return "gameday/replay/" + replay.date + "/" + replay.key + (spec.sd !== SimCore.DEFAULT_SEED ? "/sd=" + spec.sd : "");
    }
    var o = [];
    if (spec.neutral) o.push("n=1");
    if (spec.pk) o.push("pk=" + spec.pk);
    o.push("as=" + spec.as, "hs=" + spec.hs, "t=" + String(spec.t), "w=" + String(spec.w));
    if (!spec.m) o.push("m=0");
    o.push("sd=" + spec.sd);
    return "gameday/" + spec.league + "/" + spec.away + "/" + spec.home + "/" + o.join(",");
  }
  function writeRoute(S) {
    S.route = gdRoute(S.spec, S.replay);
    var h = "#" + S.route;
    try { if (location.hash !== h) history.replaceState(null, "", h); } catch (e) { /* the old route stays */ }
    if (!S.replay) HUB.store.set("gd.last", S.route);
  }
  function refuse2027(el) {
    el.innerHTML = card("<h2>Game Day</h2><p>Game Day plays 2026 teams only. There is no 2027 game or team here before " +
      "diamond_sim's first in-season build.</p><p><a href=\"#gameday\">Set up a 2026 game</a></p>");
    emit("refused", null);
  }

  // ---- the page ---------------------------------------------------------------------------------------------------------
  function newState(el, seq, E, L) {
    var GE = VIEWS.gameday.engine || DiamondSim;
    var sp = HUB.store.get("gd.speed", C.DEFAULT_SPEED), ly = HUB.store.get("gd.layout", "rail");
    var S = { el: el, seq: seq, E: E, GE: GE, league: "2026", LG: L.LG, TL: L.TL, teams: {}, added: {}, D: null, spec: null,
              replay: null, g: null, m: null, running: false, resume: false, tab: "box", lastN: -1, route: null,
              open: true, failed: null,
              speed: C.SPEEDS.some(function (x) { return x.k === sp; }) ? sp : C.DEFAULT_SPEED,
              layout: C.LAYOUTS.some(function (x) { return x.k === ly; }) ? ly : "rail" };
    ST.cur = S;
    return S;
  }
  function teamName(S, slug) { var t = SimCore.teamRow(S.TL, slug); return t ? t.team : slug; }
  function freePage(el, E, r, seq) {
    return loadLeague("2026").then(function (L) {
      if (seq !== ST.seq) return;
      if (L.missing) { el.innerHTML = card("<h2>Game Day</h2><p>The engine data is not built yet.</p>"); return; }
      if (L.paused) { pausedPage(el, L.name, L.d); return; }
      var S = newState(el, seq, E, L), nm = SimCore.names("2026");
      S.fresh = banners(["eng/js", nm.league, nm.teams]);
      var start = r;
      if (r.page !== "run") {
        var last = HUB.store.get("gd.last", null);
        var p2 = typeof last === "string" ? SimCore.parseRoute(last.replace(/^gameday\//, "")) : null;
        start = p2 && p2.page === "run" && p2.league === "2026" ? p2 : r;
      }
      S.open = r.page !== "run";                // a route that names a matchup: the form starts folded (phone only)
      draw(S);
      if (!start.away || !start.home || !SimCore.teamRow(S.TL, start.away) || !SimCore.teamRow(S.TL, start.home)) {
        setOpen(S, true);
        if (start.away || start.home) note(S, "A team in the link is not in the 2026 league; pick both teams.");
        emit("ready", S, { teams: false });
        return;
      }
      return Promise.all([loadTeam("2026", start.away), loadTeam("2026", start.home)]).then(function (T) {
        if (seq !== ST.seq) return;
        S.teams[start.away] = T[0]; S.teams[start.home] = T[1];
        S.away = start.away; S.home = start.home;
        settle(S, start);
      });
    });
  }
  // eng/2026/replay/<date>: { as_of, text }, JSON.parse(text) = { v, kind: "eng_replay", season: 2026, date, games: [G] },
  // G = { key (hub_game_key), away, home (engine team slugs), away_team, home_team, game_no, neutral, park (1 on a
  // neutral site, else null), mercy, weather ({ temp_f, wind_mph, source } | null), away_sp_known, home_sp_known,
  // away_setup, home_setup } (engine/API_EN2.txt REPLAY FILES). A plain object (no text) is read the same way.
  function replayPage(el, E, arg, seq) {
    var p = arg.split("/"), date = p[1] || "", key = p[2] || "", extra = p.slice(3).join("/");
    if (!/^2026-\d\d-\d\d$/.test(date)) { refuse2027(el); return Promise.resolve(); }
    var name = "eng/2026/replay/" + date;
    if (!HUB.fileInfo(name)) {
      el.innerHTML = card("<h2>Game Day replay</h2><p>No replay setups are built for " + esc(date) + ".</p>" +
        '<p><a href="#gameday">Set up a game</a></p>');
      emit("ready", null, { replay: "missing" });
      return Promise.resolve();
    }
    return Promise.all([HUB.data(name), loadLeague("2026")]).then(function (r) {
      if (seq !== ST.seq) return;
      var d = r[0], L = r[1];
      if (!d) { el.innerHTML = card("<h2>Game Day replay</h2><p>No replay setups are built for " + esc(date) + ".</p>"); return; }
      if (d.paused) { pausedPage(el, name, d); return; }
      if (L.missing) { el.innerHTML = card("<h2>Game Day</h2><p>The engine data is not built yet.</p>"); return; }
      if (L.paused) { pausedPage(el, L.name, L.d); return; }
      var doc;
      try { doc = d.text != null ? JSON.parse(d.text) : d; } catch (e) { doc = null; }
      if (!doc || (doc.season != null && +doc.season !== 2026) || (doc.date != null && doc.date !== date)) {
        el.innerHTML = card("<h2>Game Day replay</h2><p>The replay setups for " + esc(date) + " cannot be read.</p>");
        emit("ready", null, { replay: "unreadable" });
        return;
      }
      var games = C.arr(doc.games), x = null;
      games.forEach(function (gm) { if (!x && gm && gm.key === key) x = gm; });
      if (!x) {
        el.innerHTML = card("<h2>Game Day replay</h2><p>This game is not in the replay setups for " + esc(date) + ".</p>" +
          '<p><a href="#gameday">Set up a game</a></p>');
        emit("ready", null, { replay: "nogame" });
        return;
      }
      var S = newState(el, seq, E, L), nm = SimCore.names("2026");
      S.fresh = banners(["eng/js", nm.league, nm.teams, name]);
      var slugOf = function (sl, team) {          // the engine slugs (= the team files); a team name only as a fallback
        if (typeof sl === "string" && SimCore.teamRow(S.TL, sl)) return sl;
        var t = C.arr(S.TL.teams).filter(function (row) { return row.team === team; })[0];
        return t ? t.slug : null;
      };
      var a = slugOf(x.away, x.away_team), h = slugOf(x.home, x.home_team);
      if (!a || !h || a === h) {
        el.innerHTML = card("<h2>Game Day replay</h2><p>A team of this game is not in the 2026 engine data.</p>");
        emit("ready", null, { replay: "noteam" });
        return;
      }
      var sd = /^sd=/.test(extra) ? SimCore.optValue("sd", extra.slice(3)) : undefined;
      S.replay = { date: date, key: key, game: x, name: name };
      S.open = false;                           // a replay: the form (seed, layout) starts folded (phone only)
      draw(S);
      return Promise.all([loadTeam("2026", a), loadTeam("2026", h)]).then(function (T) {
        if (seq !== ST.seq) return;
        S.teams[a] = T[0]; S.teams[h] = T[1]; S.away = a; S.home = h;
        settleReplay(S, sd !== undefined ? sd : SimCore.DEFAULT_SEED);
      });
    });
  }
  // a replay's settings are the game's own (API_EN2 "Play one"); only the seed is the page's
  function settleReplay(S, sd) {
    var x = S.replay.game;
    S.spec = { league: "2026", away: S.away, home: S.home, sd: sd, neutral: !!x.neutral, m: x.mercy !== false,
               pk: x.neutral ? "avg" : null, park: x.park == null ? null : x.park, weather: x.weather || null, notes: [] };
    q(S.el, "sd").value = String(sd);
    writeRoute(S);
    newGame(S);
  }

  // ---- drawing the page -------------------------------------------------------------------------------------------------
  // The setup card: a header (the matchup; on a phone one tap opens or folds the form) and the form. Folded is
  // .gd-closed on the card; gameday.css hides the form only below 900 px (the rail layout shows it beside the board).
  function toggleText(S) {
    return S.open ? (S.replay ? "Hide options" : "Hide setup") : (S.replay ? "Replay options" : "Change matchup");
  }
  function setOpen(S, open) {
    S.open = !!open;
    var s = q(S.el, "setup"), t = S.el.querySelector('[data-toggle="setup"]');
    if (s) s.className = "card gd-setup" + (S.open ? "" : " gd-closed");
    if (t) { t.textContent = toggleText(S); t.setAttribute("aria-expanded", S.open ? "true" : "false"); }
  }
  function setMatchup(S) {                     // the free page's header line: "<away> at <home>" (vs on a neutral site)
    var e = q(S.el, "mu"); if (!e || S.replay) return;
    e.textContent = S.spec ? teamName(S, S.spec.away) + (S.spec.neutral ? " vs " : " at ") + teamName(S, S.spec.home) :
      "Pick two teams";
  }
  function draw(S) {
    var rp = S.replay, head, under = "", form;
    if (rp) {
      var x = rp.game, dt = new Date(rp.date + "T12:00:00Z");
      var when = isNaN(dt.getTime()) ? rp.date : ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][
        dt.getUTCMonth()] + " " + dt.getUTCDate() + ", " + dt.getUTCFullYear();
      var an = x.away_team || teamName(S, x.away), hn = x.home_team || teamName(S, x.home);
      var guess = [[x.away_sp_known, an], [x.home_sp_known, hn]].filter(function (p) { return p[0] === false; })
        .map(function (p) { return p[1]; });
      head = '<h2>Game Day replay</h2><p class="gd-rp" data-k="mu"><b>' + esc(an) + "</b> " + (x.neutral ? "vs" : "at") +
        " <b>" + esc(hn) + "</b>, " + esc(when) + (x.game_no > 1 ? " (game " + esc(x.game_no) + ")" : "") + "</p>";
      under = '<p class="small gd-rplbl">' + HUB.label("a26_replay") + "</p>";
      form = '<p class="small muted">The lineups, starters, park and weather diamond_sim set up for that game, played again ' +
        "pitch by pitch: not the real result." + (guess.length ? " No starter was named for " + esc(guess.join(" or ")) +
        ": diamond_sim's rotation guess pitches." : "") + "</p>";
    } else {
      head = '<h2>Game Day</h2><p class="gd-mu" data-k="mu"></p>';
      form = '<select data-k="league" aria-label="League"><option value="2026">2026 final</option></select>' +
        '<div class="gd-teams">' + pickHtml("away", "Away") + '<div class="gd-at">@</div>' + pickHtml("home", "Home") + "</div>" +
        '<details class="gd-more"><summary>Park, weather and rules</summary><div class="gd-opts">' +
        '<label class="gd-wide">Played at <select data-k="pk"></select></label>' +
        '<label>Temp (F) <input type="number" data-k="t" min="' + SimCore.TEMP[0] + '" max="' + SimCore.TEMP[1] + '" step="1"></label>' +
        '<label>Wind (mph) <input type="number" data-k="w" min="' + SimCore.WIND[0] + '" max="' + SimCore.WIND[1] + '" step="1"></label>' +
        '<label class="gd-check"><input type="checkbox" data-k="m"> 10-run rule after 7</label>' +
        '<label class="gd-check"><input type="checkbox" data-k="n"> Neutral site (no home-field advantage)</label></div></details>';
    }
    form += '<div class="gd-seedrow"><label class="gd-seed">Seed <input type="text" inputmode="numeric" data-k="sd" maxlength="10">' +
      '</label><button type="button" class="btn small gd-sec" data-act="nextseed">Next seed</button></div>' +
      '<div class="gd-lay"><span class="small muted">Layout</span><div class="chips" data-k="layout">' + C.LAYOUTS.map(function (l) {
        return '<button type="button" data-layout="' + l.k + '"' + (l.k === S.layout ? ' class="on"' : "") + ">" + esc(l.label) +
          "</button>";
      }).join("") + "</div></div>";
    var setup = '<div class="gd-head"><div class="gd-headtxt">' + head + "</div>" +
      '<button type="button" class="btn small gd-sec gd-toggle" data-toggle="setup" aria-controls="gd-form" aria-expanded="' +
      (S.open ? "true" : "false") + '">' + esc(toggleText(S)) + "</button></div>" + under +
      '<div class="small gd-note" data-k="notes"></div>' +
      '<div class="gd-form" id="gd-form" data-k="form">' + form + "</div>";
    // every Game Day number is a diamond_sim estimate: a26_sim on the board always (a replay adds a26_replay above)
    var board = '<div class="gd-boardtop"><div data-k="lsbox"></div><div data-k="lastbox"></div>' +
      '<div class="gd-pre small" data-k="pregame"></div><p class="small gd-lbl">' + HUB.label("a26_sim") + "</p></div>" +
      '<div data-k="errbox"></div>' +
      '<div class="gd-ctl" data-k="ctl">' +
      '<button type="button" class="btn" data-act="play">Play ball</button>' +
      '<button type="button" class="btn gd-sec" data-act="pause" disabled>Pause</button>' +
      '<button type="button" class="btn gd-sec" data-act="pitch">Next pitch</button>' +
      '<button type="button" class="btn gd-sec" data-act="pa">Next at-bat</button>' +
      '<button type="button" class="btn gd-sec" data-act="half">Next half-inning</button>' +
      '<button type="button" class="btn gd-sec" data-act="final">Sim to final</button></div>' +
      '<div class="gd-speed"><span class="small muted">Speed</span><div class="chips" data-k="speed">' + C.SPEEDS.map(function (s) {
        return '<button type="button" data-speed="' + s.k + '"' + (s.k === S.speed ? ' class="on"' : "") + ">" + esc(s.label) +
          "</button>";
      }).join("") + "</div></div>";
    S.el.innerHTML = '<div class="gd gd-' + S.layout + '" data-k="root">' + (S.fresh || "") +
      '<div class="gd-shell"><div class="card gd-setup' + (S.open ? "" : " gd-closed") + '" data-k="setup">' + setup + "</div>" +
      '<div class="gd-main"><div class="card gd-board" data-k="board">' + board + "</div>" +
      '<div data-k="game"></div></div></div>' +
      '<p class="small muted gd-credit">' + HUB.label("credit_pear_players") + "</p></div>";
    setMatchup(S);
    wire(S);
    controls(S);
  }
  function pickHtml(side, title) {
    return '<div class="gd-pick" data-side="' + side + '"><label>' + title +
      ' <input type="search" data-k="' + side + '-q" placeholder="Type a team" autocomplete="off" spellcheck="false"></label>' +
      '<div class="gd-hits" data-k="' + side + '-hits"></div>' +
      '<label>Starting pitcher <select data-k="' + side + '-sp" disabled></select></label></div>';
  }
  function gameHtml() {
    return '<div class="gd-grid"><div class="card gd-fieldcard"><div data-k="fieldbox"></div><div data-k="countbox"></div></div>' +
      '<div class="card gd-matchcard" data-k="matchbox"></div>' +
      '<div class="card gd-zonecard"><h3>This at-bat</h3><div data-k="zonebox"></div>' + Dr.zoneLegend() + "</div></div>" +
      '<div class="card gd-wpcard"><h3>Win probability</h3><div data-k="wpbox"></div></div>' +
      '<div class="card gd-feedcard"><h3>Play by play</h3><div data-k="feedbox"></div></div>' +
      '<div class="card gd-tabcard"><div class="chips gd-tabs" data-k="tabs">' +
      '<button type="button" data-tab="box">Box score</button><button type="button" data-tab="scoring">Scoring plays</button>' +
      '<button type="button" data-tab="pens">Bullpens</button></div><div data-k="tabbox"></div></div>';
  }
  function note(S, text) { var n = q(S.el, "notes"); if (n) n.textContent = text; }

  // the form from a parsed route: pickers, starters, park, weather, rules, seed; then a fresh (unplayed) game
  function settle(S, parsed) {
    var spec, data = { league: S.LG, teams: S.TL, away: S.teams[S.away] || null, home: S.teams[S.home] || null };
    var o = {}; Object.keys(parsed.o || {}).forEach(function (k) { if (k !== "x") o[k] = parsed.o[k]; });
    try { spec = SimCore.resolve({ page: "run", league: "2026", away: parsed.away, home: parsed.home, o: o,
                                   ignored: parsed.ignored || [] }, data); }
    catch (e) { setOpen(S, true); note(S, "This matchup cannot be played: " + e.message); return; }
    S.spec = spec;
    setMatchup(S);
    var el = S.el;
    if (!S.replay) {
      q(el, "away-q").value = teamName(S, spec.away); q(el, "home-q").value = teamName(S, spec.home);
      fillStarters(S, "away", spec.as); fillStarters(S, "home", spec.hs);
      var pk = q(el, "pk");
      pk.innerHTML = SimCore.parkChoices(S.TL, spec.home).map(function (c) {
        return '<option value="' + esc(c.v) + '">' + esc(c.label) + "</option>";
      }).join("");
      pk.value = spec.pk || "home";
      q(el, "t").value = String(spec.t); q(el, "w").value = String(spec.w);
      q(el, "m").checked = !!spec.m; q(el, "n").checked = !!spec.neutral;
      note(S, spec.notes.join(" \u00b7 "));
    }
    q(el, "sd").value = String(spec.sd);
    writeRoute(S);
    newGame(S);
  }
  function fillStarters(S, side, pick) {
    var T = S.teams[side === "away" ? S.away : S.home], sel = q(S.el, side + "-sp"), st = (T && T.starters) || [];
    sel.innerHTML = st.map(function (s) {
      return '<option value="' + esc(s.id) + '">' + esc(s.label) + (s.default ? " (default)" : "") + "</option>";
    }).join("");
    sel.disabled = !st.length;
    if (pick != null) sel.value = pick;
  }
  // the engine options: the Sim page's (SimCore.engineOpts: neutral, park, weather, 10-run rule, starters) plus the
  // seed; a replay: exactly API_EN2's "Play one" (neutral, park, mercy, weather, away_setup, home_setup, seed)
  function engineOpts(S) {
    var x = S.replay && S.replay.game;
    if (x) {
      return { neutral: !!x.neutral, park: x.park == null ? null : x.park, mercy: x.mercy !== false,
               weather: x.weather || null, away_setup: x.away_setup, home_setup: x.home_setup, seed: S.spec.sd };
    }
    var o = SimCore.engineOpts(S.spec);
    o.seed = S.spec.sd;
    return o;
  }
  function sides(S) {
    if (!S.D) S.D = S.GE.league(S.LG);
    [S.away, S.home].forEach(function (s) { if (!S.added[s]) S.added[s] = S.GE.addTeam(S.D, S.teams[s]); });
    return { a: S.added[S.away], h: S.added[S.home] };
  }
  // a fresh game from the settings (not started); the pregame card; the drawing
  function newGame(S) {
    stopTimer(); S.running = false; S.resume = false; S.g = null; S.m = null; S.lastN = -1; S.failed = null;
    set(S, "errbox", "");
    var box = q(S.el, "game"), x, o;
    try {
      x = sides(S); o = engineOpts(S);
      S.g = S.GE.newGame(S.D, x.a, x.h, o);
    } catch (e) {
      box.innerHTML = card("<p>Could not set up this game: " + esc(e.message) + "</p>", "err-card");
      pregame(S, null); controls(S); emit("error", S, { message: e.message }); return;
    }
    if (!S.g || !Array.isArray(S.g.log)) {
      S.g = null;
      box.innerHTML = card("<h2>Game Day needs the newer engine</h2><p>This copy of the simulator plays whole games only, so " +
        "this page cannot play pitch by pitch. Reload after the next site update.</p><p><a href=\"#" +
        esc(S.replay ? "sim/2026/" + S.away + "/" + S.home :
        S.route.replace(/^gameday\//, "sim/")) +
        '">Sim this matchup 1,000 times</a></p>', "gd-noengine");
      pregame(S, x && o ? { x: x, o: o } : null); controls(S); emit("noengine", S); return;
    }
    box.innerHTML = gameHtml();
    pregame(S, { x: x, o: o });
    redraw(S, true);
    controls(S);
    emit("ready", S, { teams: true });
  }
  // app.R output$preview: "Pregame: <team> NN%", expected runs, park, air
  function pregame(S, P) {
    var el = q(S.el, "pregame"); if (!el) return;
    if (!P) { el.innerHTML = ""; return; }
    var f;
    try { f = S.GE.formula(S.D, P.x.a, P.x.h, P.o); } catch (e) { el.textContent = "Pregame numbers: " + e.message; return; }
    var a = SimCore.teamRow(S.TL, S.away) || {}, h = SimCore.teamRow(S.TL, S.home) || {};
    var fav = f.wp >= 0.5 ? h : a, p = f.wp >= 0.5 ? f.wp : 1 - f.wp;
    var pk = SimCore.parkChoices(S.TL, S.home).filter(function (c) { return c.v === (S.spec.pk || "home"); })[0];
    var w = S.replay ? S.spec.weather : P.o.weather, wt = C.weatherText(w);
    if (S.replay) wt = w ? wt + (w.source ? " (" + w.source + ")" : "") : "no weather on file";
    el.innerHTML = '<span class="gd-pv">Pregame: <b>' + esc(fav.team) + " " + C.fix(100 * p, 0) + "%</b></span>" +
      '<span class="gd-pv">Expected runs: ' + esc(a.abbr) + " " + C.fix(f.exp_runs.away, 1) + ", " + esc(h.abbr) + " " +
      C.fix(f.exp_runs.home, 1) + " (total " + C.fix(f.exp_runs.away + f.exp_runs.home, 1) + ")</span>" +
      '<span class="gd-pv">Park: ' + esc(pk ? pk.label : "") + "</span>" +
      '<span class="gd-pv">Air: ' + esc(wt) + " (runs x" + C.fix(+f.weather || 1, 2) + ")</span>";
  }
  // the context norm() maps an engine game with: team rows (colours), the team files (season lines), the engine
  function infoRows(S) {
    return { away: SimCore.teamRow(S.TL, S.away), home: SimCore.teamRow(S.TL, S.home),
             files: { away: S.teams[S.away] || null, home: S.teams[S.home] || null }, engine: S.GE };
  }
  function set(S, k, html) { var e = q(S.el, k); if (e) e.innerHTML = html; }
  function redraw(S, all) {
    if (!S.g) return;
    var m = S.m = C.norm(S.g, infoRows(S)), n = m.log.length;
    set(S, "lsbox", Dr.linescore(m));
    if (n !== S.lastN || all) set(S, "lastbox", Dr.lastPlay(m));
    set(S, "fieldbox", Dr.field(m));
    set(S, "countbox", Dr.count(m));
    set(S, "matchbox", Dr.matchup(m));
    set(S, "zonebox", Dr.zone(m));
    set(S, "wpbox", Dr.wpChart(m));
    if (n !== S.lastN || all) set(S, "feedbox", Dr.feed(m));
    tabPanel(S);
    S.lastN = n;
  }
  function penHead() {
    var o = HUB.labelObj ? HUB.labelObj("gd_pen_wvs") : null;
    return o && o.kind !== "missing" && o.text ? o.text : null;
  }
  function tabPanel(S) {
    var t = q(S.el, "tabs"); if (!t || !S.m) return;
    Array.prototype.forEach.call(t.querySelectorAll("button"), function (b) {
      b.className = b.getAttribute("data-tab") === S.tab ? "on" : "";
    });
    set(S, "tabbox", S.tab === "scoring" ? Dr.scoring(S.m) : S.tab === "pens" ? Dr.bullpens(S.m, penHead()) : Dr.box(S.m));
  }
  // the buttons; a game stopped by an engine error (S.failed) keeps only Play ball (a new game)
  function controls(S) {
    var c = q(S.el, "ctl"); if (!c) return;
    var g = S.g, has = !!g, over = has && g.over, started = has && g.log.length > 0, dead = !!S.failed;
    var b = function (a) { return c.querySelector('[data-act="' + a + '"]'); };
    b("play").disabled = !has && !S.spec;
    b("pause").disabled = !has || over || dead || (!started && !S.running);
    b("pause").textContent = started && !over && !dead && !S.running ? "Resume" : "Pause";   // app.R: Resume when paused
    ["pitch", "pa", "half", "final"].forEach(function (a) { b(a).disabled = !has || over || dead; });
  }
  // one control's steps and the redraw; false (and the game stopped) when the engine or the drawing throws
  function stepWith(S, fn) {
    try { fn(); redraw(S); } catch (e) { failed(S, e); return false; }
    if (S.g && S.g.over) emit("final", S, { wls: S.g.wls || (S.m && S.m.wls) || null });
    else emit("step", S);
    return true;
  }
  function failed(S, e) {
    var msg = String((e && e.message) || e || "unknown error");
    S.running = false; S.resume = false; S.failed = msg; stopTimer();
    try { redraw(S, true); } catch (e2) { /* the game's state may be broken: the last drawing stays */ }
    set(S, "errbox", '<div class="gd-err" role="alert"><b>The game stopped.</b> The simulator hit an error: ' + esc(msg) +
      ". Play ball starts a new game.</div>");
    controls(S);
    emit("error", S, { message: msg });
  }

  // ---- the form's events --------------------------------------------------------------------------------------------------
  function fromForm(S) {
    var el = S.el, o = {}, bad = [];
    if (!S.replay && S.spec) {                // before the first game the form is blank: the defaults (SimCore.resolve)
      if (q(el, "n").checked) o.n = true;
      var pk = q(el, "pk").value; if (pk && pk !== "home") o.pk = pk;
      o.as = q(el, "away-sp").value; o.hs = q(el, "home-sp").value;
      var t = SimCore.optValue("t", q(el, "t").value), w = SimCore.optValue("w", q(el, "w").value);
      if (t !== undefined) o.t = t; else bad.push("temperature");
      if (w !== undefined) o.w = w; else bad.push("wind");
      if (!q(el, "m").checked) o.m = false;
    }
    var sd = formSeed(S);
    if (sd !== undefined) o.sd = sd; else bad.push("seed");
    return { p: { page: "run", league: "2026", away: S.away, home: S.home, o: o, ignored: [] }, bad: bad };
  }
  function formSeed(S) { return SimCore.optValue("sd", q(S.el, "sd").value.replace(/\s+/g, "")); }
  function changed(S) {
    if (!S.away || !S.home) return;
    if (S.replay) {                           // a replay: only the seed is the page's
      var sd = formSeed(S);
      settleReplay(S, sd !== undefined ? sd : SimCore.DEFAULT_SEED);
      if (sd === undefined) note(S, "Not a valid seed: the default is used.");
      return;
    }
    var f = fromForm(S);
    settle(S, f.p);
    if (f.bad.length) note(S, "Not a valid " + f.bad.join(", ") + ": the default is used.");
  }
  function pickTeam(S, side, slug) {
    var other = side === "away" ? S.home : S.away;
    if (slug === other) { note(S, "Pick two different teams."); return; }
    q(S.el, side + "-hits").innerHTML = "";
    return loadTeam("2026", slug).then(function (T) {
      if (S.seq !== ST.seq) return;
      S.teams[slug] = T;
      if (side === "away") S.away = slug; else S.home = slug;
      q(S.el, side + "-q").value = teamName(S, slug);
      fillStarters(S, side, null);
      if (!S.away || !S.home) { q(S.el, side + "-sp").disabled = false; return; }
      var f = fromForm(S);
      f.p.o[side === "away" ? "as" : "hs"] = undefined;
      if (side === "home" && f.p.o.pk === slug) delete f.p.o.pk;
      settle(S, f.p);
    }, function (e) { note(S, "Could not load " + teamName(S, slug) + ": " + e.message); });
  }
  function act(S, a) {
    if (a === "play") {
      if (S.replay) {                      // a new game of the same replay (a seed typed but not committed counts)
        var rs = formSeed(S);
        if (S.away && S.home && S.spec) settleReplay(S, rs !== undefined ? rs : S.spec.sd);
      } else {
        var f = fromForm(S);               // a value typed but not yet committed counts too
        if (S.away && S.home && !f.bad.length) settle(S, f.p); else if (S.spec) newGame(S);
      }
      if (S.g) startLoop(S);
      return;
    }
    if (!S.g || S.failed) return;
    if (a === "pause") { if (S.running) pause(S); else if (!S.g.over) startLoop(S); return; }
    if (S.running) pause(S);
    var what = { pitch: "pitch", pa: "pa", half: "half", final: "final" }[a];
    if (what) { stepWith(S, function () { S.GE.stepUntil(S.g, what); }); controls(S); }
  }
  function wire(S) {
    var el = S.el;
    el.addEventListener("input", function (ev) {
      var k = ev.target && ev.target.getAttribute("data-k");
      if (k === "away-q" || k === "home-q") {
        var side = k.slice(0, 4), hits = SimCore.searchTeams(S.TL, ev.target.value, 8);
        q(el, side + "-hits").innerHTML = hits.map(function (t) {
          return '<button type="button" data-pick="' + esc(t.slug) + '" data-side="' + side + '">' + esc(t.team) +
            ' <span class="muted small">' + esc(t.conference || "") + "</span></button>";
        }).join("");
      }
    });
    el.addEventListener("change", function (ev) {
      var k = ev.target && ev.target.getAttribute("data-k");
      if (k === "away-sp" || k === "home-sp" || k === "pk" || k === "t" || k === "w" || k === "m" || k === "n" || k === "sd")
        changed(S);
    });
    el.addEventListener("click", function (ev) {
      var t = ev.target && ev.target.closest ? ev.target.closest("button") : null;
      if (!t || !el.contains(t)) return;
      if (t.hasAttribute("data-pick")) pickTeam(S, t.getAttribute("data-side"), t.getAttribute("data-pick"));
      else if (t.hasAttribute("data-speed")) {
        S.speed = t.getAttribute("data-speed"); HUB.store.set("gd.speed", S.speed);
        Array.prototype.forEach.call(q(el, "speed").querySelectorAll("button"), function (b) {
          b.className = b.getAttribute("data-speed") === S.speed ? "on" : "";
        });
        if (S.running) schedule(S);
        emit("speed", S, { speed: S.speed, ms: C.speedMs(S.speed) });
      } else if (t.hasAttribute("data-layout")) {
        S.layout = t.getAttribute("data-layout"); HUB.store.set("gd.layout", S.layout);
        q(el, "root").className = "gd gd-" + S.layout;
        Array.prototype.forEach.call(q(el, "layout").querySelectorAll("button"), function (b) {
          b.className = b.getAttribute("data-layout") === S.layout ? "on" : "";
        });
        emit("layout", S, { layout: S.layout });
      } else if (t.hasAttribute("data-tab")) { S.tab = t.getAttribute("data-tab"); tabPanel(S); emit("tab", S, { tab: S.tab }); }
      else if (t.hasAttribute("data-toggle")) { setOpen(S, !S.open); emit("setup", S, { open: S.open }); }
      else if (t.getAttribute("data-act") === "nextseed") {
        var sd = SimCore.optValue("sd", q(el, "sd").value.replace(/\s+/g, ""));
        q(el, "sd").value = String(((sd === undefined ? SimCore.DEFAULT_SEED : sd) + 1) % 4294967296);
        changed(S);
      } else if (t.hasAttribute("data-act")) act(S, t.getAttribute("data-act"));
    });
  }

  VIEWS.gameday = {
    keepOnRebuild: true,
    engine: null,                 // tests only: an engine with DiamondSim's Game Day API (GDCore.fixtureEngine)
    route: gdRoute,
    current: function () { return ST.cur; },
    render: function (el, arg) {
      var seq = ++ST.seq;
      stopTimer();
      if (ST.cur) { ST.cur.running = false; ST.cur.resume = false; ST.cur = null; }
      arg = String(arg || "");
      if (/^2027(\/|$)/.test(arg)) { refuse2027(el); return Promise.resolve(); }
      el.innerHTML = card('<span class="muted">Loading Game Day\u2026</span>');
      return loadEngine().then(function (E) {
        if (seq !== ST.seq) return;
        if (E.missing) { el.innerHTML = card("<h2>Game Day</h2><p>The simulator is not built yet.</p>"); return; }
        if (E.paused) { pausedPage(el, "eng/js", E.d); emit("paused-engine", null); return; }
        if (/^replay\//.test(arg)) return replayPage(el, E, arg, seq);
        var r = SimCore.parseRoute(arg);
        if (r.league && r.league !== "2026") { refuse2027(el); return; }
        return freePage(el, E, r, seq);
      });
    }
  };
})();
;
// view_p27.js -- the 2027 tab (package PV): PEAR's 2027 schedule, rosters, portal list and returning production.
// FACTS ONLY (PLAN 5.1): no ratings, projections or sim numbers, and no link to Sim or Game Day on any 2027 page.
// Routes: #p27 (landing: data dates, counts, next game days, team search), #p27/date[/<YYYY-MM-DD>] (no date: the
// next game day by this phone's Central date), #p27/team/<slug>, #p27/portal, #p27/returning.
// Data (R/b_p27.R): p27/days, p27/teams, p27/schedule or p27/date/<d> (p27/days names the file of each day),
// p27/team/<slug>, p27/portal, p27/returning. Every file carries a label key ("p27_preview"; its {date} is the PEAR
// data date, read from the file's index entry, HUB.fileInfo(name).as_of) and the credit key ("credit_pear_players"):
// the texts come from sys/labels (HUB.label); none is written here.
// Player names link to a 2026 player page only when the 2026 archive's player search (a26/search) lists the
// player's id; players without an id (freshmen, outside D1) never get a link. Opponents outside D1 are plain text.
// Every data string goes through HUB.esc before innerHTML; links are built only from checked slugs, dates and ids.
// Phone first: every table scrolls inside its own box, never the page. ASCII only (\u escapes).
(function () {
  "use strict";
  var H = HUB;
  var ST = { ret: "Returning", tr: "Transfer", fr: "Freshman", out: "Outside D1" };
  var SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/, DAY = /^\d{4}-\d{2}-\d{2}$/, PID = /^[A-Za-z0-9_-]{1,40}$/;
  var FILE = /^p27\/(?:schedule|date\/\d{4}-\d{2}-\d{2})$/;
  var PAGE = 100, DASH = "\u2013", DOT = " \u00b7 ";
  var SEARCH = ' type="search" autocomplete="off" autocapitalize="none" spellcheck="false"';

  // ---- small pure helpers (also exercised by tests/p27/unit_p27.js) ----
  function own(o, k) { return !!o && typeof o === "object" && Object.prototype.hasOwnProperty.call(o, k); }
  function e(s) { return H.esc(s); }
  function low(s) { return String(s == null ? "" : s).toLowerCase(); }
  function dayOf(s) { var m = /^(\d{4}-\d{2}-\d{2})/.exec(String(s == null ? "" : s)); return m ? m[1] : null; }
  function isNum(x) { return typeof x === "number" && isFinite(x); }
  function fix(x, d) { return isNum(x) ? x.toFixed(d) : ""; }
  function int(x) { return isNum(x) ? String(Math.round(x)) : ""; }
  function share(x) { return isNum(x) ? Math.round(100 * x) + "%" : ""; }
  function fix1(x) { return fix(x, 1); }
  // innings from outs: 37 -> "12.1"
  function ip(outs) { return isNum(outs) ? Math.floor(outs / 3) + "." + (Math.round(outs) % 3) : ""; }
  // the game days from today on (n of them); none left -> the last n days, up = false
  function nextDays(days, today, n) {
    var up = (days || []).filter(function (r) { return r && r.date >= today; });
    return { up: up.length > 0, list: (up.length ? up : (days || []).slice(-n)).slice(0, n) };
  }
  // the day a schedule link opens: the first game day on or after today, else the last one
  function pickDay(days, today) {
    var d = days || [], i;
    for (i = 0; i < d.length; i++) if (d[i] && d[i].date >= today) return d[i].date;
    return d.length ? d[d.length - 1].date : null;
  }
  // a26/search (the 2026 archive's player search; SETTLED 3.2: player id -> team slug) -> function(id) -> true when
  // the id is listed; null when no shape below is found. Accepted shapes, in this order:
  //   "ids" / "players": an object id -> anything, a list of ids, a list of rows {player_id | id}, or columns
  //   player_id / id (a column list at the top counts too);
  //   else the top level itself as the map id -> slug: only entries whose value is a team slug count, so keys such
  //   as "label", "credit" or "as_of" are never taken for ids.
  // Unknown shapes give null (no links), never a wrong link.
  function idLookup(s) {
    if (!s || typeof s !== "object" || Array.isArray(s)) return null;
    var cands = [s.ids, s.players, s], i, c, col, set = {}, n = 0;
    var has = function (m) { return function (id) { return own(m, String(id)); }; };
    var add = function (x) {
      if (x && typeof x === "object") x = x.player_id != null ? x.player_id : x.id;
      if (typeof x === "string" ? x !== "" : isNum(x)) { set[String(x)] = true; n++; }
    };
    for (i = 0; i < cands.length; i++) {
      c = cands[i]; if (!c || typeof c !== "object") continue;
      if (Array.isArray(c)) { c.forEach(add); if (n) return has(set); continue; }
      col = Array.isArray(c.player_id) ? c.player_id : (Array.isArray(c.id) ? c.id : null);
      if (col) { col.forEach(add); return n ? has(set) : null; }
      if (c !== s) return has(c);
    }
    Object.keys(s).forEach(function (k) { if (typeof s[k] === "string" && SLUG.test(s[k])) add(k); });
    return n ? has(set) : null;
  }
  function teamLink(name, slug) {
    if (slug != null && SLUG.test(String(slug))) return '<a href="#p27/team/' + slug + '">' + e(name) + "</a>";
    return '<span class="p27-plain">' + e(name) + "</span>";
  }
  function playerLink(name, pid, has) {
    if (pid != null && has && PID.test(String(pid)) && has(pid))
      return '<a href="#season/2026/player/' + encodeURIComponent(String(pid)) + '">' + e(name) + "</a>";
    return e(name);
  }
  function badge(st) {
    var k = own(ST, st) ? st : "x";
    return '<span class="p27-st st-' + k + '">' + e(own(ST, st) ? ST[st] : (st == null ? "" : st)) + "</span>";
  }
  function tag(txt) { return ' <span class="p27-st st-x">' + e(txt) + "</span>"; }
  // a game day as escaped HTML: "Fri, Feb 19" (noon Central of that date, so the weekday is the date's own)
  function dayName(d) { return e(DAY.test(String(d)) ? (H.dayCT(d + "T17:00:00Z") || d) : (d == null ? "" : d)); }
  function dayHref(d) { return "#p27/date/" + (DAY.test(String(d)) ? d : ""); }
  function from(v, x) { return v == null ? "" : (x.from_slug ? teamLink(v, x.from_slug) : e(v)); }
  function options(list, first, sel) {
    return (first == null ? "" : '<option value="">' + e(first) + "</option>") + list.map(function (o) {
      return '<option value="' + e(o.v) + '"' + (o.v === sel ? " selected" : "") + ">" + e(o.t) + "</option>";
    }).join("");
  }
  function chips(el, attr, fn) {
    var bs = el.querySelectorAll(".p27-chips button");
    Array.prototype.forEach.call(bs, function (b) {
      b.onclick = function () {
        Array.prototype.forEach.call(bs, function (x) { x.className = x === b ? "on" : ""; });
        fn(b.getAttribute(attr));
      };
    });
  }
  function confList(rows, conf) {
    var out = [];
    rows.forEach(function (x) { var c = conf[x.slug]; if (c && out.indexOf(c) < 0) out.push(c); });
    return out.sort().map(function (c) { return { v: c, t: c }; });
  }

  // ---- page frame: the 2027 sub-tabs, the preview label (date = the file's data date), the credit ----
  function dataDay(name) { var f = H.fileInfo(name); return (f && dayOf(f.as_of)) || "an unknown date"; }
  function nav(active) {
    var items = [["", "Overview"], ["date", "Schedule"], ["portal", "Portal"], ["returning", "Returning"]];
    return '<nav class="p27-nav">' + items.map(function (it) {
      return '<a href="#p27' + (it[0] ? "/" + it[0] : "") + '"' + (it[0] === active ? ' class="on"' : "") + ">" +
        it[1] + "</a>";
    }).join("") + "</nav>";
  }
  function top(name, d, active) {
    return nav(active) + H.freshness(name, d, null, { phoneDate: false }) + '<div class="p27-label small">' +
      H.label({ key: (d && d.label) || "p27_preview", date: dataDay(name) }) + "</div>";
  }
  function foot(d) {
    return '<p class="p27-credit small muted">' + H.label((d && d.credit) || "credit_pear_players") + "</p>";
  }
  function plainCard(active, msg) {
    return nav(active) + '<div class="card muted">' + e(msg) + ' <a href="#p27">2027 overview</a></div>';
  }
  function searchFn() { return H.data("a26/search").then(idLookup, function () { return null; }); }

  // ---- a sortable table inside its own scrolling box (rows: objects; cols: {k, t, f, r, stick, title}) ----
  function table(box, rows, cols, opt) {
    opt = opt || {};
    var st = { k: opt.sort || null, desc: !!opt.desc, shown: opt.page || 0 };
    function blank(v) { return v == null || v === "" || (typeof v === "number" && !isFinite(v)); }
    function cmp(a, b) {
      var x = a[st.k], y = b[st.k], r;
      if (blank(x) && blank(y)) return 0;
      if (blank(x)) return 1;
      if (blank(y)) return -1;
      r = (isNum(x) && isNum(y)) ? x - y : (low(x) < low(y) ? -1 : low(x) > low(y) ? 1 : 0);
      return st.desc ? -r : r;
    }
    function cls(c) { return (c.r ? "r" : "") + (c.stick ? " stick" : ""); }
    function draw() {
      var rs = rows.slice(); if (st.k) rs.sort(cmp);
      var total = rs.length; if (st.shown && rs.length > st.shown) rs = rs.slice(0, st.shown);
      var h = '<div class="tablewrap p27-tw"><table class="p27-t"><thead><tr>' + cols.map(function (c) {
        var arrow = st.k === c.k ? (st.desc ? " \u25be" : " \u25b4") : "";
        return '<th data-k="' + e(c.k) + '" class="' + cls(c) + '"' + (c.title ? ' title="' + e(c.title) + '"' : "") +
          ">" + e(c.t) + arrow + "</th>";
      }).join("") + "</tr></thead><tbody>" + rs.map(function (row) {
        return "<tr>" + cols.map(function (c) {
          var v = c.f ? c.f(row[c.k], row) : e(row[c.k]);
          return '<td class="' + cls(c) + '">' + (v == null ? "" : v) + "</td>";
        }).join("") + "</tr>";
      }).join("") + "</tbody></table></div>";
      if (!total) h = '<p class="muted small">Nothing to show here.</p>';
      else if (rs.length < total) {
        h += '<p class="small muted">Showing ' + rs.length + " of " + total + '. <button class="p27-more" data-act="more">' +
          "Show " + Math.min(PAGE, total - rs.length) + " more</button></p>";
      }
      box.innerHTML = h;
      Array.prototype.forEach.call(box.querySelectorAll("th"), function (th) {
        th.onclick = function () {
          var k = th.getAttribute("data-k");
          if (st.k === k) st.desc = !st.desc; else { st.k = k; st.desc = false; }
          draw();
        };
      });
      var m = box.querySelector('[data-act="more"]');
      if (m) m.onclick = function () { st.shown += PAGE; draw(); };
    }
    draw();
    return { set: function (r) { rows = r; st.shown = opt.page || 0; draw(); } };
  }
  function bindDay(el) {
    var sel = el.querySelector("#p27-day");
    if (sel) sel.onchange = function () { if (DAY.test(sel.value)) location.hash = "#p27/date/" + sel.value; };
  }
  function dayOptions(days) {
    return days.map(function (x) { return { v: x.date, t: H.dayCT(x.date + "T17:00:00Z") + " (" + x.games + ")" }; });
  }

  // ---- #p27: the landing ----
  function landing(el) {
    return Promise.all([H.data("p27/days"), H.data("p27/teams")]).then(function (r) {
      var d = r[0], t = r[1];
      if (!d) { el.innerHTML = plainCard("", "The 2027 preview is not built yet."); return; }
      var c = d.counts || {}, dt = d.dates || {}, days = H.rows(d.days), teams = t ? H.rows(t.teams) : [];
      var nd = nextDays(days, H.ct.date(), 6), job = d.pear_job;
      var v = function (x) { return x == null ? DASH : x; };
      var kv = function (x, k) { return "<div><b>" + e(v(x)) + "</b><span>" + e(k) + "</span></div>"; };
      var h = top("p27/days", d, "") + '<div class="card"><h2>2027 season preview</h2><div class="kv">' +
        kv(c.games, "games") + kv(c.game_days, "game days") + kv(c.d1_teams, "D1 teams") +
        kv(v(c.teams_with_roster) + " of " + v(c.d1_teams), "rosters posted") + kv(c.roster_rows, "players on rosters") +
        kv(c.portal_rows, "portal arrivals") + "</div>" +
        '<p class="small muted p27-dates">PEAR data: schedule ' + e(dt.schedule || DASH) + DOT + "rosters " +
        e(dt.roster || "not posted") + DOT + "portal " + e(dt.portal || "not posted") + DOT + "returning " +
        e(dt.returning || "not posted") + (job && job.ran_at ? DOT + "PEAR's job last ran " + e(job.ran_at) : "") +
        (c.fall_lists ? ". " + e(c.fall_lists) + " of the posted rosters are fall 2026 lists." : ".") + "</p></div>";
      h += '<div class="card"><h2>' + (nd.up ? "Next game days" : "Last game days") + '</h2><ul class="p27-days">' +
        nd.list.map(function (x) {
          return '<li><a href="' + dayHref(x.date) + '">' + dayName(x.date) + '</a> <span class="muted small">' +
            e(x.games) + " games" + (x.conf ? DOT + e(x.conf) + " conference" : "") + "</span></li>";
        }).join("") + '</ul><label class="small muted p27-lab">Any game day <select id="p27-day">' +
        options(dayOptions(days), "pick a day") + "</select></label></div>";
      var confs = confList(teams, teams.reduce(function (m, x) { m[x.slug] = x.conf; return m; }, {}));
      h += '<div class="card"><h2>Find a team</h2><input id="p27-q" class="p27-in"' + SEARCH +
        ' placeholder="Team or conference"><select id="p27-conf" class="p27-in">' +
        options(confs, "or pick a conference") + '</select><div id="p27-found"></div></div>';
      h += '<div class="card"><h2>More</h2><ul class="p27-days"><li><a href="#p27/portal">Portal list</a> ' +
        '<span class="muted small">' + e(v(c.portal_rows)) + " players new to their team (transfers and from " +
        'outside D1)</span></li><li><a href="#p27/returning">Returning production</a> <span class="muted small">' +
        "PEAR's numbers, by team</span></li></ul></div>" + foot(d);
      el.innerHTML = h;
      bindDay(el);
      var q = el.querySelector("#p27-q"), cf = el.querySelector("#p27-conf"), out = el.querySelector("#p27-found");
      var find = function () {
        var s = low(q.value).trim(), k = cf.value, hit, more;
        if (!s && !k) { out.innerHTML = '<p class="small muted">Type a few letters, or pick a conference.</p>'; return; }
        hit = teams.filter(function (x) {
          return (!k || x.conf === k) && (!s || low(x.team).indexOf(s) >= 0 || low(x.conf).indexOf(s) >= 0);
        });
        more = hit.length > 40 ? '<p class="small muted">' + (hit.length - 40) + " more: type more letters.</p>" : "";
        out.innerHTML = hit.length ? '<ul class="p27-teams">' + hit.slice(0, 40).map(function (x) {
          return "<li>" + teamLink(x.team, x.slug) + ' <span class="muted small">' + e(x.conf || "") + "</span>" +
            (x.roster ? (x.fall ? tag("fall list") : "") : tag("no roster yet")) + "</li>";
        }).join("") + "</ul>" + more : '<p class="small muted">No team matches.</p>';
      };
      q.oninput = find; cf.onchange = find; find();
    });
  }

  // ---- #p27/date/<d>: one game day ----
  function gameRow(g) {
    var fin = g.final && isNum(g.away_score) && isNum(g.home_score);
    var sc = function (x) { return fin ? ' <b class="num">' + int(x) + "</b>" : ""; };
    return '<div class="p27-game"><span class="p27-time small muted">' + e(g.time || "TBA") + '</span>' +
      '<span class="p27-match">' + teamLink(g.away, g.away_slug) + sc(g.away_score) + ' <span class="muted">' +
      (g.neutral ? "vs" : "at") + "</span> " + teamLink(g.home, g.home_slug) + sc(g.home_score) + "</span>" +
      '<span class="p27-tags">' + (fin ? '<span class="pill">Final</span> ' : "") +
      (g.conf ? '<span class="pill">conf</span> ' : "") + (g.neutral ? '<span class="pill">neutral site</span>' : "") +
      "</span></div>";
  }
  function day(el, date) {
    return H.data("p27/days").then(function (d) {
      if (!d) { el.innerHTML = plainCard("date", "The 2027 schedule is not built yet."); return; }
      var days = H.rows(d.days), i, row = null;
      if (!date) date = pickDay(days, H.ct.date());
      for (i = 0; i < days.length; i++) if (days[i].date === date) { row = days[i]; break; }
      var pick = '<label class="small muted p27-lab">Game day <select id="p27-day">' +
        options(dayOptions(days), row ? null : "pick a day", date) + "</select></label>";
      if (!row) {     // the day picker still shows PEAR's game days: the same frame (banners, label, credit)
        el.innerHTML = top("p27/days", d, "date") + '<div class="card"><p>No 2027 games are listed on ' +
          e(date || "that day") + ".</p>" + pick + "</div>" + foot(d);
        bindDay(el); return;
      }
      var file = FILE.test(String(row.file)) ? row.file : "p27/schedule";
      return H.data(file).then(function (s) {
        var games = H.rows(s && s.games).filter(function (g) { return g.date === date; });
        var prev = i > 0 ? days[i - 1].date : null, next = i < days.length - 1 ? days[i + 1].date : null;
        var nConf = games.filter(function (g) { return g.conf; }).length;
        el.innerHTML = top(file, s || d, "date") + '<div class="card"><div class="row"><b class="grow">' + dayName(date) +
          '</b><span class="small muted">' + games.length + " games" + DOT + nConf + " conference</span></div>" +
          '<div class="row p27-pn">' +
          (prev ? '<a href="' + dayHref(prev) + '">\u2039 ' + dayName(prev) + "</a>" : "<span></span>") +
          '<span class="grow"></span>' + (next ? '<a href="' + dayHref(next) + '">' + dayName(next) + " \u203a</a>" : "") +
          "</div>" + pick + '<input id="p27-f" class="p27-in"' + SEARCH + ' placeholder="Filter by team">' +
          '<div class="chips p27-chips"><button data-c="all" class="on">All games</button>' +
          '<button data-c="conf">Conference games</button></div></div><div id="p27-games"></div>' + foot(s || d);
        bindDay(el);
        var f = el.querySelector("#p27-f"), box = el.querySelector("#p27-games"), only = false;
        var draw = function () {
          var q = low(f.value).trim();
          var gs = games.filter(function (g) {
            return (!only || g.conf) && (!q || low(g.away).indexOf(q) >= 0 || low(g.home).indexOf(q) >= 0);
          });
          box.innerHTML = gs.length ? '<div class="card p27-list">' + gs.map(gameRow).join("") + "</div>" :
            '<div class="card muted">No game matches.</div>';
        };
        f.oninput = draw;
        chips(el, "data-c", function (v) { only = v === "conf"; draw(); });
        draw();
      });
    });
  }

  // ---- #p27/team/<slug>: roster and games ----
  var ROSTER_COLS = [
    { k: "num", t: "#", r: true },
    { k: "name", t: "Player", stick: true },
    { k: "pos", t: "Pos" }, { k: "cls", t: "Class" }, { k: "bt", t: "B/T" },
    { k: "st", t: "Status", f: badge },
    { k: "from", t: "From", f: from },
    { k: "yr", t: "Last yr", r: true, f: int },
    { k: "pa", t: "PA", r: true, f: int },
    { k: "prv", t: "Bat PRV", r: true, title: "PEAR's hitting run value, last season (D1 scale)", f: fix1 },
    { k: "ip_outs", t: "IP", r: true, f: ip },
    { k: "p_prv", t: "Pitch PRV", r: true, title: "PEAR's pitching run value, last season (D1 scale)", f: fix1 }
  ];
  function withPlayer(cols, has) {
    return cols.map(function (c) {
      if (c.k !== "name") return c;
      return { k: c.k, t: c.t, stick: true, f: function (v, x) { return playerLink(v, x.pid, has); } };
    });
  }
  // The page label's date is the later of the schedule's and the roster's data dates; each card names its own file's
  // date too (from p27/days, the same build), since PEAR pulls the schedule daily but the rosters weekly.
  function team(el, slug) {
    var name = "p27/team/" + slug, days = H.data("p27/days").then(null, function () { return null; });
    return Promise.all([H.data(name), searchFn(), days]).then(function (r) {
      var t = r[0], has = r[1], dt = (r[2] && r[2].dates) || {}, rDay = dayOf(dt.roster), sDay = dayOf(dt.schedule);
      if (!t) { el.innerHTML = plainCard("team", "There is no 2027 page for this team."); return; }
      var ro = t.roster, gm = H.rows(t.games), c = (ro && ro.counts) || {};
      var h = top(name, t, "team") + '<div class="card"><h2>' + e(t.team) + '</h2><div class="small muted">' +
        e(t.conf || "") + (t.conf ? DOT : "") + gm.length + " games listed" + (ro ? DOT + "roster: " + e(ro.n) + " players" : "") +
        (t.new_d1 ? DOT + "new to D1 (not in diamond_sim's team list yet)" : "") + "</div></div>";
      if (!ro) {
        h += '<div class="card"><h2>Roster</h2><p class="p27-noroster">Roster not posted yet: PEAR has no 2027 roster ' +
          "for this team" + (rDay ? " (PEAR roster data as of " + e(rDay) + ")" : "") + ".</p></div>";
      } else {
        h += '<div class="card"><h2>Roster</h2><div class="small muted p27-src">' + e(ro.list || "") +
          (ro.fall ? tag("fall 2026 list") : "") +
          (rDay ? (ro.list || ro.fall ? DOT : "") + "PEAR roster data as of " + e(rDay) : "") +
          '</div><div class="chips p27-chips"><button data-s="" class="on">All ' +
          e(ro.n) + "</button>" + ["ret", "tr", "fr", "out"].map(function (k) {
            return '<button data-s="' + k + '">' + ST[k] + " " + e(c[k] == null ? 0 : c[k]) + "</button>";
          }).join("") + '</div><p class="small muted">Last season\'s line as PEAR lists it (PRV: PEAR\'s run value, ' +
          'D1 scale).</p><div id="p27-roster"></div></div>';
      }
      h += '<div class="card"><h2>Schedule</h2>' +
        (sDay ? '<div class="small muted p27-src">PEAR schedule data as of ' + e(sDay) + "</div>" : "") +
        '<div id="p27-sched"></div></div>' + foot(t);
      el.innerHTML = h;
      if (ro) {
        var all = H.rows(ro.players);
        var tb = table(el.querySelector("#p27-roster"), all, withPlayer(ROSTER_COLS, has));
        chips(el, "data-s", function (s) { tb.set(s ? all.filter(function (x) { return x.st === s; }) : all); });
      }
      table(el.querySelector("#p27-sched"), gm, [
        { k: "date", t: "Date", stick: true, f: function (v) { return '<a href="' + dayHref(v) + '">' + dayName(v) + "</a>"; } },
        { k: "opp", t: "Opponent", f: function (v, x) {
          return '<span class="muted">' + (x.ha === "a" ? "at" : "vs") + "</span> " + teamLink(v, x.opp_slug) +
            (x.ha === "n" ? ' <span class="muted small">(neutral)</span>' : "");
        } },
        { k: "time", t: "Time", f: function (v) { return e(v || "TBA"); } },
        { k: "conf", t: "Conf", f: function (v) { return v ? "conf" : ""; } },
        { k: "final", t: "Result", f: function (v, x) {
          if (!v || !isNum(x.us) || !isNum(x.them)) return "";
          return (x.us > x.them ? "W " : x.us < x.them ? "L " : "T ") + int(x.us) + DASH + int(x.them);
        } }
      ]);
    });
  }

  // ---- #p27/portal ----
  function portal(el) {
    return Promise.all([H.data("p27/portal"), H.data("p27/teams"), searchFn()]).then(function (r) {
      var p = r[0], t = r[1], has = r[2];
      if (!p) { el.innerHTML = plainCard("portal", "The 2027 portal list is not built yet."); return; }
      var conf = {}; (t ? H.rows(t.teams) : []).forEach(function (x) { conf[x.slug] = x.conf; });
      var rows = H.rows(p.rows);
      var n = function (s) { return rows.filter(function (x) { return x.st === s; }).length; };
      var intro = p.missing ? "PEAR has not posted the 2027 portal list yet." : "Players on a new team's 2027 roster: " +
        "transfers from another D1, D2 or D3 team, and players from outside D1 (junior college, NAIA or no matched " +
        "season). Last season's line as PEAR lists it.";
      el.innerHTML = top("p27/portal", p, "portal") + '<div class="card"><h2>Portal list</h2><p class="small muted">' +
        e(intro) + '</p><div class="chips p27-chips"><button data-s="" class="on">All ' + rows.length + "</button>" +
        '<button data-s="tr">Transfers ' + n("tr") + '</button><button data-s="out">Outside D1 ' + n("out") + "</button>" +
        '</div><select id="p27-conf" class="p27-in">' + options(confList(rows, conf), "All conferences") + "</select>" +
        '<input id="p27-q" class="p27-in"' + SEARCH + ' placeholder="Player, team or school"></div>' +
        '<div class="card"><div id="p27-portal"></div></div>' + foot(p);
      var stf = "", q = el.querySelector("#p27-q"), cf = el.querySelector("#p27-conf");
      var pick = function (k) { return withPlayer(ROSTER_COLS, has).filter(function (c) { return c.k === k; })[0]; };
      var cols = ["name", "from", "st", "cls", "pos", "yr", "pa", "prv", "ip_outs", "p_prv"].map(pick);
      cols.splice(1, 0, { k: "team", t: "To", f: function (v, x) { return teamLink(v, x.slug); } });
      var tb = table(el.querySelector("#p27-portal"), rows, cols, { page: PAGE });
      var apply = function () {
        var s = low(q.value).trim(), k = cf.value;
        tb.set(rows.filter(function (x) {
          return (!stf || x.st === stf) && (!k || conf[x.slug] === k) &&
            (!s || [x.name, x.team, x.from].some(function (v) { return v != null && low(v).indexOf(s) >= 0; }));
        }));
      };
      q.oninput = apply; cf.onchange = apply;
      chips(el, "data-s", function (v) { stf = v || ""; apply(); });
    });
  }

  // ---- #p27/returning: PEAR's returning-production table ----
  function returning(el) {
    return Promise.all([H.data("p27/returning"), H.data("p27/teams")]).then(function (r) {
      var p = r[0], t = r[1];
      if (!p) { el.innerHTML = plainCard("returning", "PEAR's returning production is not built yet."); return; }
      var conf = {}; (t ? H.rows(t.teams) : []).forEach(function (x) { conf[x.slug] = x.conf; });
      var rows = H.rows(p.rows);
      var intro = p.missing ? "PEAR has not posted its 2027 returning-production table yet." : "PEAR's table, from " +
        "each 2027 roster: players by status; hitting and pitching runs above average (RAA) last season of the players " +
        "the team has (returning players and transfers); the share of last season's at-bats and innings that returns " +
        "or arrives. These are PEAR's numbers, not diamond_sim's, and not a 2027 projection.";
      el.innerHTML = top("p27/returning", p, "returning") + '<div class="card"><h2>Returning production ' +
        "(PEAR's numbers)</h2>" + '<p class="small muted">' + e(intro) + '</p><select id="p27-conf" class="p27-in">' +
        options(confList(rows, conf), "All conferences") + '</select></div><div class="card"><div id="p27-ret"></div>' +
        "</div>" + foot(p);
      var tb = table(el.querySelector("#p27-ret"), rows, [
        { k: "team", t: "Team", stick: true, f: function (v, x) { return teamLink(v, x.slug); } },
        { k: "players", t: "Players", r: true, f: int }, { k: "returning", t: "Ret", r: true, f: int },
        { k: "transfer", t: "Tr", r: true, f: int }, { k: "freshman", t: "Fr", r: true, f: int },
        { k: "outside_d1", t: "Out", r: true, title: "from outside D1", f: int },
        { k: "hit_raa", t: "Hit RAA", r: true, f: fix1 }, { k: "hit_raa_ret", t: "ret", r: true, f: fix1 },
        { k: "hit_raa_tr", t: "tr", r: true, f: fix1 },
        { k: "pitch_raa", t: "Pitch RAA", r: true, f: fix1 }, { k: "pitch_raa_ret", t: "ret", r: true, f: fix1 },
        { k: "pitch_raa_tr", t: "tr", r: true, f: fix1 },
        { k: "ret_ab", t: "AB back", r: true, title: "share of last season's at-bats that returns", f: share },
        { k: "ret_ip", t: "IP back", r: true, title: "share of last season's innings that returns", f: share },
        { k: "added_ab", t: "AB added", r: true, title: "at-bats arriving, as a share of last season's", f: share },
        { k: "added_ip", t: "IP added", r: true, title: "innings arriving, as a share of last season's", f: share }
      ]);
      var cf = el.querySelector("#p27-conf");
      cf.onchange = function () {
        var k = cf.value; tb.set(k ? rows.filter(function (x) { return conf[x.slug] === k; }) : rows);
      };
    });
  }

  VIEWS.p27 = {
    tab: { label: "2027", order: 30 },
    render: function (el, arg) {
      var a = String(arg == null ? "" : arg).replace(/\/+$/, ""), m;
      if (!a) return landing(el);
      if ((m = /^date(?:\/(\d{4}-\d{2}-\d{2}))?$/.exec(a))) return day(el, m[1] || null);
      if ((m = /^team\/([a-z0-9-]+)$/.exec(a)) && SLUG.test(m[1])) return team(el, m[1]);
      if (a === "portal") return portal(el);
      if (a === "returning") return returning(el);
      el.innerHTML = plainCard("", "This 2027 page does not exist.");
      return Promise.resolve();
    },
    // test hooks (tests/p27/unit_p27.js): pure helpers only
    t: { nextDays: nextDays, pickDay: pickDay, ip: ip, share: share, idLookup: idLookup, teamLink: teamLink,
         playerLink: playerLink, badge: badge, gameRow: gameRow, dayName: dayName }
  };
})();
;
// view_season.js -- the season pages (packages SE1 and SE2: the 2026 archive). Routes:
//   #season/2026                 rankings (tap a column title to sort; a box to find a team); the engine's sim R/G and
//                                RA/G columns join in from eng/2026/teams when the build has it (hidden otherwise)
//   #season/2026/team/<slug>     a team: record, rating over the season, schedule and results, roster (player links)
//   #season/2026/day             the game days;   #season/2026/day/<date>   one day (previous / next day; box score
//                                links; "Replay in Game Day" links when VIEWS.gameday exists and the index lists
//                                eng/2026/replay/<date>)
//   #season/2026/standings       conference standings
//   part 2 (view_season_more.js, SE.more): #season/2026/players, /player/<id>, /day/<date>/<game key> (a box score),
//   /tourney, /report
// Data: a26/teams, a26/team/<slug>, a26/days, a26/day/<date>, a26/standings (R/b_a26.R). Every page shows its label
// (a label KEY in the data, resolved by HUB.label; the texts live in R/labels.R) and the PEAR credit. Counts such as
// "the model's favourite won X of Y" are made here, in the browser, from the per-game fields. The tab "2026" shows
// once the index lists the archive (the a26 sub-index). ASCII only (\u escapes); every data string is escaped.
(function () {
  "use strict";
  var H = HUB, S = SE, DASH = S.DASH, DOT = S.DOT;
  var TAB = { label: "2026", order: 40, href: "#season/2026" };
  VIEWS.season = { render: render };
  Object.defineProperty(VIEWS.season, "tab", { enumerable: true, configurable: true, get: function () {
    var ix = H.index(); return ix && ix.subs && Object.prototype.hasOwnProperty.call(ix.subs, "a26") ? TAB : null;
  } });

  function card(inner, cls) { return '<div class="card' + (cls ? " " + cls : "") + '">' + inner + "</div>"; }
  function msg(text) { return card('<p class="muted">' + H.esc(text) + "</p>"); }
  function nav(year, on) {
    var items = [["", "Rankings"], ["standings", "Standings"], ["day", "Game days"]];
    if (String(year) === "2026") items = items.concat([["players", "Players"], ["tourney", "Tournament"], ["report", "Report card"]]);
    return '<nav class="se-nav" aria-label="Season pages">' + items.map(function (x) {
      return '<a href="#season/' + H.esc(year) + (x[0] ? "/" + x[0] : "") + '"' + (x[0] === on ? ' class="on"' : "") + ">" +
        H.esc(x[1]) + "</a>";
    }).join("") + "</nav>";
  }
  // freshness banners (a frozen season: no "not today's data" banner), then the page's label
  function head(year, on, name, d) {
    return nav(year, on) + H.freshness(name, d, null, { phoneDate: false }) +
      (d && d.label ? '<p class="se-banner small">' + H.label(d.label) + "</p>" : "");
  }
  function foot(d) { return d && d.credit ? '<p class="se-credit small muted">' + H.label(d.credit) + "</p>" : ""; }
  function notBuilt(year, on, what) {
    return nav(year, on) + msg("The " + year + " " + what + " are not built yet.");
  }
  S.page = { card: card, msg: msg, nav: nav, head: head, foot: foot, notBuilt: notBuilt };

  function render(host, arg) {
    var p = String(arg || "").split("/"), year = p[0] || "2026", sub = p[1] || "", rest = p.slice(2).join("/");
    var pre = S.prefix(year), el = document.createElement("div"), M = S.more || {};
    el.className = "se"; host.innerHTML = ""; host.appendChild(el);      // season.css styles inside .se only
    if (!pre) { el.innerHTML = msg("There is no season " + year + " here."); return; }
    if (sub === "") return rankings(el, year, pre);
    if (sub === "team") return team(el, year, pre, rest);
    if (sub === "day" && p.length > 3 && M.box) return M.box(el, year, pre, p[2], p.slice(3).join("/"));
    if (sub === "day") return rest ? day(el, year, pre, rest) : days(el, year, pre);
    if (sub === "standings") return standings(el, year, pre);
    if (M[sub] && /^(players|player|tourney|report)$/.test(sub)) return M[sub](el, year, pre, rest);
    el.innerHTML = nav(year, null) + msg("There is no such page.");
  }

  // ---- rankings ----
  // The engine's team list (eng/<year>/teams: {as_of, text = the exporter's JSON}; package EN), read here in the
  // browser, never at build time: slug -> {rg, rag}. null when the build has no engine data (the columns then hide).
  function simTeams(year) {
    var d0 = H.data("eng/" + year + "/teams");
    return Promise.resolve(d0).then(function (d) {
      if (!d || d.paused || typeof d.text !== "string") return null;
      var J = JSON.parse(d.text), t = J && J.teams, rows = Array.isArray(t) ? t : (t && typeof t === "object" ? H.rows(t) : []);
      var m = {}, n = 0;
      rows.forEach(function (r) {
        if (!r || !S.slugOk(r.slug)) return;
        var a = S.num(r.sim_rg), b = S.num(r.sim_rag);
        if (a == null && b == null) return;
        m[r.slug] = { rg: a, rag: b }; n++;
      });
      return n ? m : null;
    }).catch(function () { return null; });
  }
  function rankings(el, year, pre) {
    var name = pre + "/teams";
    return H.data(name).then(function (d) {
      if (!d) { el.innerHTML = notBuilt(year, "", "rankings"); return; }
      var rows = H.rows(d.teams);
      el.innerHTML = head(year, "", name, d) + card("<h2>" + H.esc(year) + " final rankings</h2>" +
        '<p class="small muted">Rk and Rating: diamond_sim\'s final team rating. Record: every ' + H.esc(year) +
        " game (through " + H.esc(S.dateShort(d.games_through)) + "). Park: park factor (1.00 = average). " +
        "Tap a column title to sort.</p>" + '<div id="se-simnote"></div>' +
        '<input type="search" class="se-find" id="se-find" placeholder="Find a team or conference" autocomplete="off" ' +
        'aria-label="Find a team or conference"><p class="small muted se-count" id="se-count"></p>' +
        '<div class="tablewrap se-tw" id="se-rank"></div>') + foot(d);
      var cols = [
        { k: "rank", t: "Rk", r: true, f: S.whole },
        { k: "team", t: "Team", c: "se-name", f: function (v, r) { return S.dot(r.color) + S.teamLink(year, v, r.slug); } },
        { k: "w", t: "W-L", d: -1, s: function (r) { return S.wpct(r.w, r.l); }, f: function (v, r) { return S.rec(r.w, r.l, r.t); } },
        { k: "rating", t: "Rating", r: true, d: -1, f: function (v) { return S.fix(v, 2); } },
        { k: "park", t: "Park", r: true, d: -1, f: function (v) { return S.fix(v, 2); } },
        { k: "conf", t: "Conf", c: "se-wrap" }
      ];
      var host = el.querySelector("#se-rank"), cur = rows;
      var t = S.table(host, rows, cols, { sort: "rank", dir: 1, cls: "se-rankings" });
      var cnt = el.querySelector("#se-count"), box = el.querySelector("#se-find");
      var show = function (n) { cnt.textContent = n === rows.length ? rows.length + " teams" : n + " of " + rows.length + " teams"; };
      show(rows.length);
      box.addEventListener("input", function () {
        var q = box.value.trim().toLowerCase();
        cur = q ? rows.filter(function (r) {
          return String(r.team || "").toLowerCase().indexOf(q) >= 0 || String(r.conf || "").toLowerCase().indexOf(q) >= 0;
        }) : rows;
        t.setRows(cur); show(cur.length);
      });
      // the sim columns join in once the engine's team list is read (a fresh table box: no doubled tap handlers). They
      // sit right after Rating (in reach of a short swipe at 375 px, the Team column stays in view) and their note and
      // the a26_sim label sit above the table (R2b N1)
      return (String(year) === "2026" ? simTeams(year) : Promise.resolve(null)).then(function (m) {
        if (!m) return;
        rows.forEach(function (r) { var x = m[r.slug]; r.srg = x ? x.rg : null; r.sra = x ? x.rag : null; });
        var one = function (v) { return S.fix(v, 1); };
        var c2 = cols.slice(0, 4).concat([{ k: "srg", t: "Sim R/G", r: true, d: -1, f: one }, { k: "sra", t: "Sim RA/G", r: true, f: one }],
          cols.slice(4));
        var nh = host.cloneNode(false); host.parentNode.replaceChild(nh, host); host = nh;
        t = S.table(host, cur, c2, { sort: "rank", dir: 1, cls: "se-rankings" });
        el.querySelector("#se-simnote").innerHTML = '<p class="small se-simlab">' + H.label("a26_sim") + "</p>" +
          '<p class="small muted se-simnote">Sim R/G and Sim RA/G, next to Rating: runs a team scores and allows per game in ' +
          "diamond_sim's engine (average park).</p>";
      });
    });
  }

  // ---- one team ----
  function team(el, year, pre, slug) {
    if (!S.slugOk(slug)) { el.innerHTML = nav(year, null) + msg("There is no such team page."); return; }
    var name = pre + "/team/" + slug;
    return H.data(name).then(function (d) {
      if (!d) { el.innerHTML = nav(year, null) + msg("There is no " + year + " team page for \u201c" + slug + "\u201d."); return; }
      var sched = H.rows(d.sched), hit = H.rows(d.hitters), pit = H.rows(d.pitchers), tr = d.trend || {};
      var h = head(year, null, name, d);
      var facts = [H.esc(d.conf || ""), "<b>" + S.rec(d.w, d.l, d.t) + "</b>" + " overall",
        S.rec(d.cw, d.cl, d.ct) + " in conference"];
      if (d.rank != null) {
        facts.push("final rank <b>" + S.whole(d.rank) + "</b> of " + S.whole(d.n_teams) + " (rating " + S.fix(d.rating, 2) + ")");
      }
      if (d.park != null) facts.push("park factor " + S.fix(d.park, 2));
      h += card('<h2 class="se-team-h">' + S.dot(d.color) + H.esc(d.team) + "</h2>" +
        '<p class="small">' + facts.join(" " + DOT + " ") + "</p>" +
        '<p class="small muted">Runs ' + S.whole(d.rf) + " scored, " + S.whole(d.ra) + " allowed.</p>");
      var ys = (tr.r || []).map(function (v) { return v == null ? null : +v; }), ds = tr.d || [];
      if (ys.length > 1) {
        h += card("<h2>Rating over the season</h2>" + H.svg.line([{ ys: ys, label: d.team }],
          { xs: [S.dateShort(ds[0]), S.dateShort(ds[ds.length - 1])], zero: true, title: "Rating over the season",
            fmt: function (v) { return (Math.round(v * 10) / 10).toFixed(1); } }) +
          '<p class="small muted">diamond_sim\'s team rating as of each ' + H.esc(year) + " game date (" + ys.length +
          " dates, " + H.esc(S.dateShort(ds[0])) + " to " + H.esc(S.dateShort(ds[ds.length - 1])) + "). Final rating " +
          S.fix(d.rating, 2) + ".</p>");
      }
      var split = { H: [0, 0, 0], A: [0, 0, 0], N: [0, 0, 0] };
      sched.forEach(function (g) {
        var s = split[g.loc]; if (!s) return;
        if (g.res === "W") s[0]++; else if (g.res === "L") s[1]++; else if (g.res === "T") s[2]++;
      });
      var sp = [["H", "Home"], ["A", "Away"], ["N", "Neutral"]].filter(function (x) {
        var s = split[x[0]]; return s[0] + s[1] + s[2] > 0;
      }).map(function (x) { var s = split[x[0]]; return x[1] + " " + S.rec(s[0], s[1], s[2]); }).join(" " + DOT + " ");
      h += card("<h2>Schedule and results (" + sched.length + ")</h2>" + (sp ? '<p class="small">' + sp + "</p>" : "") +
        '<div class="tablewrap se-tw" id="se-sched"></div><p class="small muted">Model: diamond_sim\'s pregame win % for ' +
        H.esc(d.team) + " in that game (its as-of model).</p>");
      h += card("<h2>Hitters (" + hit.length + ")</h2>" + '<div class="tablewrap se-tw se-roster" id="se-hit"></div>');
      h += card("<h2>Pitchers (" + pit.length + ")</h2>" + '<div class="tablewrap se-tw se-roster" id="se-pit"></div>' +
        '<p class="small muted">Season lines as the ' + H.esc(year) + " season file holds them; tap a column title to sort." +
        (d.has_prv ? " PRV is PEAR's number." : "") + "</p>");
      el.innerHTML = h + foot(d);
      S.table(el.querySelector("#se-sched"), sched, [
        { k: "d", t: "Date", f: function (v) { return S.dayLink(year, v); } },
        { k: "opp", t: "Opponent", c: "se-name", f: function (v, r) {
          return '<span class="muted">' + (r.loc === "H" ? "vs" : r.loc === "A" ? "at" : "vs (N)") + "</span> " +
            S.teamLink(year, v, r.os) + (r.n > 1 ? ' <span class="muted small">(game ' + S.whole(r.n) + ")</span>" : "");
        } },
        { k: "res", t: "Result", s: function (r) { return r.rf == null ? null : r.rf - r.ra; }, d: -1, f: function (v, r) {
          if (!v) return '<span class="muted">' + DASH + "</span>";
          return '<b class="' + (v === "W" ? "good" : v === "L" ? "bad" : "") + '">' + H.esc(v) + "</b> " +
            S.whole(r.rf) + "-" + S.whole(r.ra);
        } },
        { k: "mp", t: "Model", r: true, d: -1, f: S.pct0 },
        { k: "rd", t: "Round", c: "se-wrap small", f: function (v, r) {
          return H.esc(v === "regular" ? (r.ev || "") : S.round(v) + (r.ev ? " " + DOT + " " + r.ev : ""));
        } }
      ], { sort: "d", dir: 1 });
      // a player with an id has a page (#season/<year>/player/<id>: his game log, from <prefix>/plog/<slug>)
      var pname = function (v, r) { return r.id != null && S.more ? S.playerLink(year, v, r.id) : H.esc(v == null ? "" : v); };
      var hc = [
        { k: "name", t: "Player", c: "se-name", f: pname }, { k: "pos", t: "Pos" }, { k: "cls", t: "Cl" }, { k: "bt", t: "B/T" },
        { k: "pa", t: "PA", r: true, d: -1, f: S.whole }, { k: "avg", t: "AVG", r: true, d: -1, f: S.avg },
        { k: "obp", t: "OBP", r: true, d: -1, f: S.avg }, { k: "slg", t: "SLG", r: true, d: -1, f: S.avg },
        { k: "hr", t: "HR", r: true, d: -1, f: S.whole }, { k: "sb", t: "SB", r: true, d: -1, f: S.whole }];
      var pc = [
        { k: "name", t: "Player", c: "se-name", f: pname }, { k: "role", t: "Role" }, { k: "cls", t: "Cl" }, { k: "th", t: "T" },
        { k: "gs", t: "GS", r: true, d: -1, f: S.whole }, { k: "ip", t: "IP", r: true, d: -1, f: function (v) { return S.fix(v, 1); } },
        { k: "era", t: "ERA", r: true, f: function (v) { return S.fix(v, 2); } },
        { k: "k", t: "K", r: true, d: -1, f: S.whole }, { k: "bb", t: "BB", r: true, d: -1, f: S.whole }];
      if (d.has_prv) {
        var prv = { k: "prv", t: "PEAR's PRV", r: true, d: -1,
          f: function (v) { return v == null ? DASH : (v > 0 ? "+" : "") + S.fix(v, 1); } };
        hc.push(prv); pc.push(prv);
      }
      S.table(el.querySelector("#se-hit"), hit, hc, { cls: "se-sticky" });
      S.table(el.querySelector("#se-pit"), pit, pc, { cls: "se-sticky" });
    });
  }

  // ---- the game days ----
  function days(el, year, pre) {
    var name = pre + "/days";
    return H.data(name).then(function (d) {
      if (!d) { el.innerHTML = notBuilt(year, "day", "game days"); return; }
      var rows = H.rows(d.days), h = "", month = "";
      rows.forEach(function (r) {
        var m = S.monthName(r.date);
        if (m !== month) { h += (month ? "</div>" : "") + "<h3>" + H.esc(m) + '</h3><div class="se-days">'; month = m; }
        h += '<a class="se-day" href="#season/' + H.esc(year) + "/day/" + H.esc(r.date) + '"><b>' + H.esc(S.dateDay(r.date)) +
          "</b><span>" + S.whole(r.n) + " game" + (r.n === 1 ? "" : "s") + "</span>" +
          (r.rd && r.rd !== "regular" ? "<i>" + H.esc(S.round(r.rd)) + "</i>" : "") + "</a>";
      });
      if (month) h += "</div>";
      el.innerHTML = head(year, "day", name, d) + card("<h2>" + H.esc(year) + " game days (" + rows.length + ")</h2>" +
        '<p class="small muted">Tap a day for its finals.</p>' + h) + foot(d);
    });
  }

  // ---- one game day ----
  // "Replay in Game Day": only when Game Day's view (package GD) exists AND the index lists eng/<year>/replay/<date>
  // (SETTLED S9); the link is the literal route #gameday/replay/<date>/<game key> (R2b M8)
  function replayDay(year, date) {
    var v = VIEWS.gameday;
    if (!v || typeof v.render !== "function") return Promise.resolve(false);
    return Promise.resolve(H.list("eng")).then(function (names) {
      return (names || []).indexOf("eng/" + year + "/replay/" + date) >= 0;
    }, function () { return false; });
  }
  function day(el, year, pre, date) {
    if (!S.isDate(date)) { el.innerHTML = nav(year, "day") + msg("There is no such day."); return; }
    var name = pre + "/day/" + date, replay = false;
    return Promise.all([H.data(name), replayDay(year, date)]).then(function (r2) {
      var d = r2[0]; replay = r2[1] === true;
      if (!d) {
        el.innerHTML = nav(year, "day") + card('<p class="muted">No ' + H.esc(year) + " games on " + H.esc(S.dateLong(date)) +
          '.</p><p><a href="#season/' + H.esc(year) + '/day">All ' + H.esc(year) + " game days</a></p>");
        return;
      }
      var games = H.rows(d.games), only = !!H.store.get("season.day.upsets", false);
      var decided = games.filter(function (g) { return g.up === true || g.up === false; });
      var favWon = decided.filter(function (g) { return g.up === false; }).length;
      var ties = games.filter(function (g) { return g.away_r != null && g.away_r === g.home_r; }).length;
      var pn = function (dt, txt, cls) {
        return S.isDate(dt) ? '<a class="btn small ' + cls + '" href="#season/' + H.esc(year) + "/day/" + H.esc(dt) + '">' + txt + "</a>" :
          '<span class="btn small ' + cls + ' off" aria-disabled="true">' + txt + "</span>";
      };
      var sum = games.length + " game" + (games.length === 1 ? "" : "s") + (decided.length ? " " + DOT + " the model's favorite won " +
        favWon + " of " + decided.length + " (" + Math.round(100 * favWon / decided.length) + "%)" : "") +
        (ties ? " " + DOT + " " + ties + " tie" + (ties === 1 ? "" : "s") : "");
      var h = head(year, "day", name, d) + card('<div class="se-daynav">' +
        pn(d.prev, "\u2039 " + H.esc(S.dateShort(d.prev)), "prev") + '<h2 class="grow">' + H.esc(S.dateLong(d.date)) + "</h2>" +
        pn(d.next, H.esc(S.dateShort(d.next)) + " \u203a", "next") + "</div>" +
        '<p class="small" id="se-daysum">' + sum + "</p>" +
        '<div class="chips"><button data-se="all" class="' + (only ? "" : "on") + '">All games</button>' +
        '<button data-se="upsets" class="' + (only ? "on" : "") + '">Upsets only</button></div>' +
        (replay ? '<p class="small se-replay-note">' + H.label("a26_replay") + "</p>" : "") +
        '<div id="se-games"></div><p class="small muted">Model: diamond_sim\'s pregame favorite and its win % ' +
        "(its as-of model). Upset: the favorite lost.</p>") + foot(d);
      el.innerHTML = h;
      var host = el.querySelector("#se-games");
      var draw = function () {
        var list = only ? games.filter(function (g) { return g.up === true; }) : games;
        host.innerHTML = list.length ? list.map(function (g) { return gameRow(year, g, date, replay); }).join("") :
          '<p class="muted small">No upsets on this day.</p>';
        Array.prototype.forEach.call(el.querySelectorAll("[data-se]"), function (b) {
          b.className = (b.getAttribute("data-se") === "upsets") === only ? "on" : "";
        });
      };
      draw();
      el.addEventListener("click", function (e) {
        var b = S.closest(e.target, "[data-se]", el); if (!b) return;
        only = b.getAttribute("data-se") === "upsets"; H.store.set("season.day.upsets", only); draw();
      });
    });
  }
  function gameRow(year, g, date, replay) {
    var played = g.away_r != null && g.home_r != null, aw = played && g.away_r > g.home_r, hw = played && g.home_r > g.away_r;
    var key = H.gameKey(date, g.away_slug, g.home_slug, g.n), links = [];
    if (g.bx === 1 && S.more) links.push(S.boxLink(year, key, "Box score"));
    if (replay && played && S.isKey(key)) {
      links.push('<a class="se-replay" href="#gameday/replay/' + H.esc(date) + "/" + H.esc(key) + '">Replay in Game Day</a>');
    }
    var side = function (nm, slug, r, win) {
      return '<span class="se-side' + (win ? " win" : "") + '">' + S.teamLink(year, nm, slug) + ' <b class="num">' +
        (r == null ? "" : S.whole(r)) + "</b></span>";
    };
    var model = "";
    if (g.ph != null) {
      // the favourite's side is fh, made in R from the unrounded p_home (a ph of 0.500 may still name the away team)
      var fh = g.fh === 1 || g.fh === 0 ? g.fh === 1 : g.ph >= 0.5;
      model = "Model: " + H.esc(fh ? g.home : g.away) + " " + S.pct0(fh ? g.ph : 1 - g.ph) +
        (g.up === true ? ' <span class="pill se-upset">Upset</span>' : g.up === false ? ' <span class="pill">Favorite won</span>' : "");
    } else model = '<span class="muted">Model: ' + DASH + "</span>";
    var info = [];
    if (g.asp || g.hsp) info.push("Starters: " + H.esc(g.asp || "?") + " / " + H.esc(g.hsp || "?"));
    if (g.rd && g.rd !== "regular") info.push(H.esc(S.round(g.rd)) + (g.rg ? " (" + H.esc(g.rg) + ")" : ""));
    if (g.ev) info.push(H.esc(g.ev));
    if (g.v) info.push(H.esc(g.v));
    if (g.n > 1) info.push("game " + S.whole(g.n));
    if (!played) info.push("not played");
    return '<div class="se-g' + (g.up === true ? " is-upset" : "") + '"><div class="se-g-t">' + side(g.away, g.away_slug, g.away_r, aw) +
      ' <span class="muted">' + (g.nt ? "vs" : "at") + "</span> " + side(g.home, g.home_slug, g.home_r, hw) + "</div>" +
      '<div class="small">' + model + "</div>" + (info.length ? '<div class="small muted">' + info.join(" " + DOT + " ") + "</div>" : "") +
      (links.length ? '<div class="small se-glinks">' + links.join(" ") + "</div>" : "") + "</div>";
  }

  // ---- conference standings ----
  function standings(el, year, pre) {
    var name = pre + "/standings";
    return H.data(name).then(function (d) {
      if (!d) { el.innerHTML = notBuilt(year, "standings", "standings"); return; }
      var confs = d.confs || [], pick = H.store.get("season.standings.conf", "");
      if (!confs.some(function (c) { return c.conf === pick; })) pick = "";
      var opts = '<option value="">All conferences (' + confs.length + ")</option>" + confs.map(function (c) {
        return '<option value="' + H.esc(c.conf) + '"' + (c.conf === pick ? " selected" : "") + ">" + H.esc(c.conf) + "</option>";
      }).join("");
      el.innerHTML = head(year, "standings", name, d) + card("<h2>" + H.esc(year) + " conference standings</h2>" +
        '<label class="small muted" for="se-conf">Conference</label> <select id="se-conf" class="se-select">' + opts + "</select>" +
        '<p class="small muted">Conf: regular-season games between conference members. Overall: every ' + H.esc(year) +
        " game. Rk: diamond_sim's final rank. Tap a column title to sort.</p>" + '<div id="se-confs"></div>') + foot(d);
      var host = el.querySelector("#se-confs"), sel = el.querySelector("#se-conf");
      var cols = [
        { k: "team", t: "Team", c: "se-name", f: function (v, r) { return S.teamLink(year, v, r.slug); } },
        { k: "cw", t: "Conf", d: -1, s: function (r) { return S.wpct(r.cw, r.cl); },
          f: function (v, r) { return S.rec(r.cw, r.cl, r.ct); } },
        { k: "w", t: "Overall", d: -1, s: function (r) { return S.wpct(r.w, r.l); }, f: function (v, r) { return S.rec(r.w, r.l, r.t); } },
        { k: "rf", t: "RS", r: true, d: -1, f: S.whole }, { k: "ra", t: "RA", r: true, f: S.whole },
        { k: "rank", t: "Rk", r: true, f: S.whole }];
      var draw = function () {
        var list = pick ? confs.filter(function (c) { return c.conf === pick; }) : confs;
        host.innerHTML = list.map(function (c, i) {
          return '<h3 class="se-conf-h">' + H.esc(c.conf) + '</h3><div class="tablewrap se-tw se-conf" id="se-c' + i + '"></div>';
        }).join("");
        list.forEach(function (c, i) { S.table(host.querySelector("#se-c" + i), H.rows(c.teams), cols, {}); });
      };
      draw();
      sel.addEventListener("change", function () { pick = sel.value; H.store.set("season.standings.conf", pick); draw(); });
    });
  }
})();
;
// view_season_more.js -- the 2026 archive, part 2 (package SE2). view_season.js dispatches these routes to SE.more:
//   #season/2026/players                 leaderboards: hitters / pitchers, tap a title to sort, a box to find a player
//                                        (a26/players_hit, a26/players_pit: qualified players, the season file's lines)
//   #season/2026/player/<id>             a player: season line, game log and its rolling chart (made here, in the
//                                        browser), team link (a26/search: id -> team slug; then a26/plog/<slug>)
//   #season/2026/day/<date>/<game key>   a box score (a26/box/<date>): batting and pitching lines only; reached from a
//                                        day page, a player's game log and the tournament page
//   #season/2026/tourney                 the NCAA bracket, the College World Series, title odds before the regionals
//                                        vs real life (a26/tourney: diamond_sim's own values and wording)
//   #season/2026/report                  the model's report card (a26/report; its sample label comes by key, a26_insample)
// Every page shows its label (a KEY in the data, resolved by HUB.label; texts in R/labels.R) and the PEAR credit.
// ASCII only (\u escapes); every data string is escaped before it reaches innerHTML; no inline handler.
(function () {
  "use strict";
  var H = HUB, S = SE, DASH = S.DASH, DOT = S.DOT;
  var M = {};
  S.more = M;
  function P() { return S.page; }
  function rowsOf(x) { return x && typeof x === "object" ? H.rows(x) : []; }
  function own(o, k) { return o != null && Object.prototype.hasOwnProperty.call(o, k); }
  function sum(rows, k) { var s = 0; rows.forEach(function (r) { var v = S.num(r[k]); if (v != null) s += v; }); return s; }
  // a total that is null when any row lacks the number (pitch counts are missing for some pitchers)
  function sumAll(rows, k) { return rows.some(function (r) { return S.num(r[k]) == null; }) ? null : sum(rows, k); }
  function hits(r) { return (S.num(r.x1b) || 0) + (S.num(r.x2b) || 0) + (S.num(r.x3b) || 0) + (S.num(r.hr) || 0); }
  function prvF(v) { return v == null ? DASH : (v > 0 ? "+" : "") + S.fix(v, 1); }
  function oneF(v) { return S.fix(v, 1); }
  function twoF(v) { return S.fix(v, 2); }
  // a plain table (no sorting): cols [{k, t, f(v, row), r, c}], optional totals row; rowCls(row) -> class
  function plain(rows, cols, opt) {
    opt = opt || {};
    var h = '<table class="se-t' + (opt.cls ? " " + opt.cls : "") + '"><thead><tr>';
    cols.forEach(function (c) { h += '<th class="' + (c.r ? "r" : "") + '">' + H.esc(c.t) + "</th>"; });
    h += "</tr></thead><tbody>";
    var line = function (r, cls) {
      var s = "<tr" + (cls ? ' class="' + H.esc(cls) + '"' : "") + ">";
      cols.forEach(function (c) {
        var v = c.f ? c.f(r[c.k], r) : H.esc(r[c.k] == null ? "" : r[c.k]);
        s += '<td class="' + (c.r ? "r " : "") + (c.c || "") + '">' + (v == null ? "" : v) + "</td>";
      });
      return s + "</tr>";
    };
    rows.forEach(function (r) { h += line(r, opt.rowCls ? opt.rowCls(r) : ""); });
    if (opt.totals) h += line(opt.totals, "se-tot");
    return h + "</tbody></table>";
  }
  function tw(inner, id) { return '<div class="tablewrap se-tw"' + (id ? ' id="' + id + '"' : "") + ">" + inner + "</div>"; }
  function noPage(el, year, on, text) { el.innerHTML = P().nav(year, on) + P().msg(text); }

  // ---- the leaderboards ----
  M.players = function (el, year, pre) {
    var kind = H.store.get("season.players.kind", "hit") === "pit" ? "pit" : "hit";
    var draw = function () {
      var name = pre + "/players_" + kind;
      return H.data(name).then(function (d) {
        if (!d) { el.innerHTML = P().notBuilt(year, "players", "player leaderboards"); return; }
        var rows = rowsOf(d.players), hit = kind === "hit";
        rows.forEach(function (r) { if (hit) r.ops = r.obp != null && r.slg != null ? Math.round((r.obp + r.slg) * 1000) / 1000 : null; });
        var rule = hit ? "Qualified hitters: at least " + S.fix(d.min_pa_per_game, 1) + " plate appearances per team game" :
          "Qualified pitchers: at least " + S.fix(d.min_ip_per_game, 0) + " inning per team game";
        el.innerHTML = P().head(year, "players", name, d) + P().card("<h2>" + H.esc(year) + " player leaderboards</h2>" +
          '<div class="chips"><button type="button" data-pk="hit" class="' + (hit ? "on" : "") + '">Hitters</button>' +
          '<button type="button" data-pk="pit" class="' + (hit ? "" : "on") + '">Pitchers</button></div>' +
          '<p class="small muted">' + H.esc(rule) + " (" + rows.length + "). Season lines as the " + H.esc(year) +
          " season file holds them" + (hit ? "; OPS = OBP + SLG" : "") + ". Tap a column title to sort, a name for the game log." +
          (d.has_prv ? " PRV is PEAR's number." : "") + "</p>" +
          '<input type="search" class="se-find" id="se-pfind" placeholder="Find a player or team" autocomplete="off" ' +
          'aria-label="Find a player or team"><p class="small muted se-count" id="se-pcount"></p>' +
          '<div class="tablewrap se-tw" id="se-players"></div>') + P().foot(d);
        var pl = { k: "name", t: "Player", c: "se-name", f: function (v, r) { return S.playerLink(year, v, r.id); } };
        var tm = { k: "team", t: "Team", c: "se-name", f: function (v, r) { return S.teamLink(year, v, r.slug); } };
        var cols = hit ? [pl, tm, { k: "pos", t: "Pos" },
          { k: "pa", t: "PA", r: true, d: -1, f: S.whole }, { k: "avg", t: "AVG", r: true, d: -1, f: S.avg },
          { k: "obp", t: "OBP", r: true, d: -1, f: S.avg }, { k: "slg", t: "SLG", r: true, d: -1, f: S.avg },
          { k: "ops", t: "OPS", r: true, d: -1, f: S.avg }, { k: "hr", t: "HR", r: true, d: -1, f: S.whole },
          { k: "rbi", t: "RBI", r: true, d: -1, f: S.whole }, { k: "sb", t: "SB", r: true, d: -1, f: S.whole },
          { k: "g", t: "G", r: true, d: -1, f: S.whole }, { k: "cls", t: "Cl" }] :
          [pl, tm, { k: "role", t: "Role" },
          { k: "ip", t: "IP", r: true, d: -1, f: oneF }, { k: "era", t: "ERA", r: true, f: twoF },
          { k: "whip", t: "WHIP", r: true, f: twoF }, { k: "k", t: "K", r: true, d: -1, f: S.whole },
          { k: "bb", t: "BB", r: true, f: S.whole }, { k: "w", t: "W", r: true, d: -1, f: S.whole },
          { k: "l", t: "L", r: true, f: S.whole }, { k: "sv", t: "SV", r: true, d: -1, f: S.whole },
          { k: "gs", t: "GS", r: true, d: -1, f: S.whole }, { k: "app", t: "G", r: true, d: -1, f: S.whole }, { k: "cls", t: "Cl" }];
        if (d.has_prv) cols.push({ k: "prv", t: "PEAR's PRV", r: true, d: -1, f: prvF });
        var t = S.table(el.querySelector("#se-players"), rows, cols, { sort: hit ? "avg" : "era", dir: hit ? -1 : 1,
          store: "season.players." + kind + ".sort", cls: "se-sticky se-lead", limit: 100 });
        var cnt = el.querySelector("#se-pcount"), box = el.querySelector("#se-pfind");
        var show = function (n) { cnt.textContent = n === rows.length ? rows.length + " players" : n + " of " + rows.length + " players"; };
        show(rows.length);
        box.addEventListener("input", function () {
          var q = box.value.trim().toLowerCase();
          var f = q ? rows.filter(function (r) {
            return String(r.name || "").toLowerCase().indexOf(q) >= 0 || String(r.team || "").toLowerCase().indexOf(q) >= 0;
          }) : rows;
          t.setRows(f); show(f.length);
        });
        Array.prototype.forEach.call(el.querySelectorAll("[data-pk]"), function (b) {
          b.addEventListener("click", function () {
            var k = b.getAttribute("data-pk") === "pit" ? "pit" : "hit";
            if (k === kind) return;
            kind = k; H.store.set("season.players.kind", kind); draw();
          });
        });
      });
    };
    return draw();
  };

  // ---- one player ----
  // The rolling chart: hitters -- batting average to date and over the last 10 games; pitchers -- ERA to date and over
  // the last 5 appearances (drawn up to 20.00). Both from the game log, per game, made here.
  function rolling(per, num, den, k, scale, cap) {
    var to = [], last = [], cn = 0, cd = 0;
    per.forEach(function (x, i) {
      cn += x[num]; cd += x[den];
      var wn = 0, wd = 0;
      for (var j = Math.max(0, i - k + 1); j <= i; j++) { wn += per[j][num]; wd += per[j][den]; }
      var a = cd > 0 ? scale * cn / cd : null, b = wd > 0 ? scale * wn / wd : null;
      to.push(a == null ? null : Math.min(a, cap)); last.push(b == null ? null : Math.min(b, cap));
    });
    return { to: to, last: last };
  }
  function chartCard(title, per, games, ser, note, fmt, opt) {
    if (per.length < 2) return "";
    var xs = [S.dateShort((games[per[0].g] || {}).d), S.dateShort((games[per[per.length - 1].g] || {}).d)];
    // the two lines' colours are app.css variables (the key below uses the same ones: .se-k1 / .se-k2 in season.css)
    var svg = H.svg.line([{ ys: ser.to, color: "var(--accent)", label: note[0] },
      { ys: ser.last, color: "var(--warn)", label: note[1] }],
      { xs: xs, min: 0, max: opt && opt.max, title: title, fmt: fmt });
    if (!svg) return "";
    return P().card("<h2>" + H.esc(title) + "</h2>" + svg + '<p class="small se-keys"><span class="se-key"><i class="se-k1"></i>' +
      H.esc(note[0]) + '</span> <span class="se-key"><i class="se-k2"></i>' + H.esc(note[1]) + "</span></p>" +
      '<p class="small muted">' + H.esc(note[2]) + "</p>");
  }
  function oppCell(year, g) {
    if (!g) return DASH;
    var w = g.loc === "H" ? "vs" : g.loc === "A" ? "at" : "vs (N)";
    return '<span class="muted">' + w + "</span> " +
      (g.opp ? S.teamLink(year, g.opp, g.os) : '<span class="muted">(not in the file)</span>');
  }
  function resCell(g) {
    if (!g || !g.res) return '<span class="muted">' + DASH + "</span>";
    return '<b class="' + (g.res === "W" ? "good" : g.res === "L" ? "bad" : "") + '">' + H.esc(g.res) + "</b> " +
      S.whole(g.rf) + "-" + S.whole(g.ra);
  }
  M.player = function (el, year, pre, id) {
    if (!S.isPid(id)) { noPage(el, year, "players", "There is no such player page."); return; }
    return H.data(pre + "/search").then(function (s) {
      var slug = s && own(s, id) && typeof s[id] === "string" && S.slugOk(s[id]) ? s[id] : null;
      if (!slug) { noPage(el, year, "players", "There is no " + year + " player page for \u201c" + id + "\u201d."); return; }
      var name = pre + "/plog/" + slug;
      return H.data(name).then(function (d) {
        if (!d) { el.innerHTML = P().notBuilt(year, "players", "player pages"); return; }
        var me = rowsOf(d.players).filter(function (r) { return r.id === id; })[0];
        if (!me) { noPage(el, year, "players", "There is no " + year + " player page for \u201c" + id + "\u201d."); return; }
        var games = rowsOf(d.games), hl = rowsOf(d.hit).filter(function (r) { return r.id === id; })[0];
        var pl = rowsOf(d.pit).filter(function (r) { return r.id === id; })[0];
        var bl = rowsOf(d.bl).filter(function (r) { return r.id === id; }), ql = rowsOf(d.pl).filter(function (r) { return r.id === id; });
        var byG = function (a, b) { return a.g - b.g; };
        bl.sort(byG); ql.sort(byG);
        var facts = [S.teamLink(year, d.team, d.slug)];
        if (me.pos) facts.push(H.esc(me.pos)); if (me.role) facts.push(H.esc(me.role));
        if (me.cls) facts.push(H.esc(me.cls)); if (me.bt) facts.push("B/T " + H.esc(me.bt));
        var h = P().head(year, "players", name, d) + P().card('<h2 class="se-team-h">' + S.dot(d.color) +
          H.esc(me.name || "(no name in the season file)") + "</h2>" + '<p class="small">' + facts.join(" " + DOT + " ") + "</p>" +
          '<p class="small muted"><a href="#season/' + H.esc(year) + '/players">All leaderboards</a></p>');
        if (hl || pl) {
          var sl = "<h2>" + H.esc(year) + " season line</h2>";
          if (hl) sl += tw(plain([hl], [{ k: "g", t: "G", r: true, f: S.whole }, { k: "pa", t: "PA", r: true, f: S.whole },
            { k: "avg", t: "AVG", r: true, f: S.avg }, { k: "obp", t: "OBP", r: true, f: S.avg }, { k: "slg", t: "SLG", r: true, f: S.avg },
            { k: "hr", t: "HR", r: true, f: S.whole }, { k: "rbi", t: "RBI", r: true, f: S.whole },
            { k: "sb", t: "SB", r: true, f: S.whole }]
            .concat(d.has_prv ? [{ k: "prv", t: "PEAR's PRV", r: true, f: prvF }] : [])), "se-hline");
          if (pl) sl += tw(plain([pl], [{ k: "app", t: "G", r: true, f: S.whole }, { k: "gs", t: "GS", r: true, f: S.whole },
            { k: "w", t: "W-L", f: function (v, r) { return S.rec(r.w, r.l); } }, { k: "sv", t: "SV", r: true, f: S.whole },
            { k: "ip", t: "IP", r: true, f: oneF }, { k: "era", t: "ERA", r: true, f: twoF }, { k: "whip", t: "WHIP", r: true, f: twoF },
            { k: "k", t: "K", r: true, f: S.whole }, { k: "bb", t: "BB", r: true, f: S.whole }]
            .concat(d.has_prv ? [{ k: "prv", t: "PEAR's PRV", r: true, f: prvF }] : [])), "se-pline");
          h += P().card(sl + '<p class="small muted">As diamond_sim\'s ' + H.esc(year) + " season file holds it. The game log below " +
            "comes from its box-score file; the two sources can differ." + (d.has_prv ? " PRV is PEAR's number." : "") + "</p>");
        }
        // per game (a player listed twice in one game counts once per game)
        var per = function (rows, f) {
          var out = [], at = {};
          rows.forEach(function (r) {
            if (!own(at, r.g)) { at[r.g] = out.length; out.push({ g: r.g, a: 0, b: 0 }); }
            var x = out[at[r.g]], v = f(r); x.a += v[0]; x.b += v[1];
          });
          return out;
        };
        var bper = per(bl, function (r) { return [hits(r), S.num(r.ab) || 0]; });
        var qper = per(ql, function (r) { return [S.num(r.er) || 0, S.num(r.outs) || 0]; });
        if (bl.length && sum(bl, "ab") > 0) {
          h += chartCard("Batting average over the season", bper, games, rolling(bper, "a", "b", 10, 1, 1),
            ["Season to date", "Last 10 games", "Hits / at-bats from the game log, game by game."], S.avg);
        }
        if (ql.length && sum(ql, "outs") > 0) {
          h += chartCard("ERA over the season", qper, games, rolling(qper, "a", "b", 5, 27, 20),
            ["Season to date", "Last 5 appearances", "Earned runs x 27 / outs from the game log, game by game (drawn up to 20.00)."],
            twoF, { max: null });
        }
        var gd = function (v, r) { var g = games[r.g]; return g ? S.boxLink(year, g.k, S.dateShort(g.d)) : DASH; };
        var go = function (v, r) { return oppCell(year, games[r.g]); }, gr = function (v, r) { return resCell(games[r.g]); };
        // a pitcher who never batted: the box-score file lists him in the batting lines (pos P) with nothing but zeros;
        // no batting card for him (R2b N4). A player without pitching lines keeps his batting log in any case.
        var BATK = ["pa", "ab", "x1b", "x2b", "x3b", "hr", "r", "rbi", "bb", "k", "hbp", "sb", "cs"];
        var batNone = bl.every(function (r) { return BATK.every(function (k) { return !S.num(r[k]); }); });
        if (bl.length && !(batNone && ql.length)) {
          var ab = sum(bl, "ab"), hh = 0; bl.forEach(function (r) { r.h = hits(r); hh += r.h; });
          var tot = { d: "Totals", pa: sum(bl, "pa"), ab: ab, h: hh, x2b: sum(bl, "x2b"), x3b: sum(bl, "x3b"), hr: sum(bl, "hr"),
            r: sum(bl, "r"), rbi: sum(bl, "rbi"), bb: sum(bl, "bb"), k: sum(bl, "k"), sb: sum(bl, "sb") };
          h += P().card("<h2>Batting game log (" + bper.length + " games)</h2>" + tw(plain(bl, [
            { k: "d", t: "Date", c: "se-name", f: function (v, r) { return r === tot ? "<b>Totals</b>" : gd(v, r); } },
            { k: "o", t: "Opponent", c: "se-name", f: function (v, r) { return r === tot ? "" : go(v, r); } },
            { k: "res", t: "Result", c: "se-name", f: function (v, r) { return r === tot ? "" : gr(v, r); } },
            { k: "pos", t: "Pos" }, { k: "pa", t: "PA", r: true, f: S.whole }, { k: "ab", t: "AB", r: true, f: S.whole },
            { k: "h", t: "H", r: true, f: S.whole }, { k: "x2b", t: "2B", r: true, f: S.whole }, { k: "x3b", t: "3B", r: true, f: S.whole },
            { k: "hr", t: "HR", r: true, f: S.whole }, { k: "r", t: "R", r: true, f: S.whole }, { k: "rbi", t: "RBI", r: true, f: S.whole },
            { k: "bb", t: "BB", r: true, f: S.whole }, { k: "k", t: "K", r: true, f: S.whole }, { k: "sb", t: "SB", r: true, f: S.whole }
          ], { cls: "se-sticky se-log", totals: tot }), "se-blog") + '<p class="small muted">Totals and AVG ' +
            (ab > 0 ? S.avg(hh / ab) : DASH) + " made here from the rows above. Tap a date for the box score.</p>");
        }
        if (ql.length) {
          var outs = sum(ql, "outs"), er = sum(ql, "er");
          var qt = { outs: outs, h: sum(ql, "h"), r: sum(ql, "r"), er: er, bb: sum(ql, "bb"), k: sum(ql, "k"),
            bf: sum(ql, "bf"), np: sumAll(ql, "np") };
          h += P().card("<h2>Pitching game log (" + qper.length + " games)</h2>" + tw(plain(ql, [
            { k: "d", t: "Date", c: "se-name", f: function (v, r) { return r === qt ? "<b>Totals</b>" : gd(v, r); } },
            { k: "o", t: "Opponent", c: "se-name", f: function (v, r) { return r === qt ? "" : go(v, r); } },
            { k: "res", t: "Result", c: "se-name", f: function (v, r) { return r === qt ? "" : gr(v, r); } },
            { k: "dec", t: "Dec", f: function (v, r) {
              return r === qt ? "" : H.esc(v || "") + (r.gs === 1 ? ' <span class="muted">GS</span>' : "");
            } },
            { k: "outs", t: "IP", r: true, f: S.ip }, { k: "h", t: "H", r: true, f: S.whole }, { k: "r", t: "R", r: true, f: S.whole },
            { k: "er", t: "ER", r: true, f: S.whole }, { k: "bb", t: "BB", r: true, f: S.whole }, { k: "k", t: "K", r: true, f: S.whole },
            { k: "bf", t: "BF", r: true, f: S.whole }, { k: "np", t: "NP", r: true, f: S.whole }
          ], { cls: "se-sticky se-log", totals: qt }), "se-qlog") + '<p class="small muted">Totals and ERA ' +
            (outs > 0 ? (27 * er / outs).toFixed(2) : DASH) + " made here from the rows above. Tap a date for the box score.</p>");
        }
        if (!bl.length && !ql.length) {
          h += P().card('<p class="muted small">No game-log rows for this player in the ' + H.esc(year) + " file.</p>");
        }
        el.innerHTML = h + P().foot(d);
      });
    });
  };

  // ---- one box score ----
  function batTable(year, rows) {
    rows.forEach(function (r) { r.h = hits(r); });
    var tot = { name: "Totals", ab: sum(rows, "ab"), r: sum(rows, "r"), h: sum(rows, "h"), rbi: sum(rows, "rbi"), bb: sum(rows, "bb"),
      k: sum(rows, "k"), x2b: sum(rows, "x2b"), x3b: sum(rows, "x3b"), hr: sum(rows, "hr"), sb: sum(rows, "sb"), hbp: sum(rows, "hbp") };
    return plain(rows, [
      { k: "name", t: "Batting", c: "se-name", f: function (v, r) { return r === tot ? "<b>Totals</b>" : S.playerLink(year, v, r.id); } },
      { k: "pos", t: "Pos" }, { k: "ab", t: "AB", r: true, f: S.whole }, { k: "r", t: "R", r: true, f: S.whole },
      { k: "h", t: "H", r: true, f: S.whole }, { k: "rbi", t: "RBI", r: true, f: S.whole }, { k: "bb", t: "BB", r: true, f: S.whole },
      { k: "k", t: "K", r: true, f: S.whole }, { k: "x2b", t: "2B", r: true, f: S.whole }, { k: "x3b", t: "3B", r: true, f: S.whole },
      { k: "hr", t: "HR", r: true, f: S.whole }, { k: "sb", t: "SB", r: true, f: S.whole }, { k: "hbp", t: "HBP", r: true, f: S.whole }
    ], { cls: "se-sticky se-box", totals: tot, rowCls: function (r) { return r.st === 0 ? "se-sub" : ""; } });
  }
  function pitTable(year, rows) {
    var tot = { name: "Totals", outs: sum(rows, "outs"), h: sum(rows, "h"), r: sum(rows, "r"), er: sum(rows, "er"), bb: sum(rows, "bb"),
      k: sum(rows, "k"), bf: sum(rows, "bf"), np: sumAll(rows, "np") };
    return plain(rows, [
      { k: "name", t: "Pitching", c: "se-name", f: function (v, r) {
        return r === tot ? "<b>Totals</b>" : S.playerLink(year, v, r.id) +
          (r.dec ? ' <span class="muted">(' + H.esc(r.dec) + ")</span>" : "");
      } },
      { k: "outs", t: "IP", r: true, f: S.ip }, { k: "h", t: "H", r: true, f: S.whole }, { k: "r", t: "R", r: true, f: S.whole },
      { k: "er", t: "ER", r: true, f: S.whole }, { k: "bb", t: "BB", r: true, f: S.whole }, { k: "k", t: "K", r: true, f: S.whole },
      { k: "bf", t: "BF", r: true, f: S.whole }, { k: "np", t: "NP", r: true, f: S.whole }
    ], { cls: "se-sticky se-box", totals: tot });
  }
  M.box = function (el, year, pre, date, key) {
    if (!S.isDate(date) || !S.isKey(key) || String(key).slice(0, 10) !== date) {
      noPage(el, year, "day", "There is no such box score."); return;
    }
    var name = pre + "/box/" + date;
    return H.data(name).then(function (d) {
      var back = '<p><a href="#season/' + H.esc(year) + "/day/" + H.esc(date) + '">' + H.esc(S.dateLong(date)) + ": all games</a></p>";
      if (!d) { el.innerHTML = P().nav(year, "day") + P().card('<p class="muted">No ' + H.esc(year) + " box scores on " +
        H.esc(S.dateLong(date)) + ".</p>" + back); return; }
      var games = rowsOf(d.games), gi = -1;
      games.forEach(function (g, i) { if (g.k === key) gi = i; });
      if (gi < 0) { el.innerHTML = P().head(year, "day", name, d) + P().card('<p class="muted">No box score for this game.</p>' + back) +
        P().foot(d); return; }
      var g = games[gi], byO = function (a, b) { return (a.o || 0) - (b.o || 0); };
      var bat = rowsOf(d.bat).filter(function (r) { return r.g === gi; }), pit = rowsOf(d.pit).filter(function (r) { return r.g === gi; });
      var played = g.away_r != null && g.home_r != null;
      var side = function (nm, slug, r, win) {
        return '<span class="se-side' + (win ? " win" : "") + '">' + (nm ? S.teamLink(year, nm, slug) :
          '<span class="muted">(opponent not in the file)</span>') + ' <b class="num">' + (r == null ? "" : S.whole(r)) + "</b></span>";
      };
      var info = [];
      if (g.rd && g.rd !== "regular") info.push(H.esc(S.round(g.rd)));
      if (g.ev) info.push(H.esc(g.ev));
      if (g.v) info.push(H.esc(g.v));
      if (g.n > 1) info.push("game " + S.whole(g.n));
      var h = P().head(year, "day", name, d) + P().card('<p class="small se-back"><a href="#season/' + H.esc(year) + "/day/" +
        H.esc(date) + '">\u2039 ' + H.esc(S.dateLong(date)) + "</a></p>" +
        '<h2 class="se-g-t se-box-h">' + side(g.away, g.away_slug, g.away_r, played && g.away_r > g.home_r) +
        ' <span class="muted">' + (g.nt ? "vs" : "at") + "</span> " + side(g.home, g.home_slug, g.home_r, played && g.home_r > g.away_r) +
        "</h2>" + (info.length ? '<p class="small muted">' + info.join(" " + DOT + " ") + "</p>" : "") +
        '<p class="small muted">Box score: batting and pitching lines from diamond_sim\'s ' + H.esc(year) +
        " box-score file (pitchers' home runs allowed are only estimated there: not shown).</p>");
      [[0, g.away, g.away_slug], [1, g.home, g.home_slug]].forEach(function (x) {
        var b = bat.filter(function (r) { return r.s === x[0]; }).sort(byO);
        var p = pit.filter(function (r) { return r.s === x[0]; }).sort(byO);
        if (!b.length && !p.length) return;
        h += P().card("<h2>" + (x[1] ? S.teamLink(year, x[1], x[2]) : "(no name)") + "</h2>" +
          (b.length ? tw(batTable(year, b), "se-bat" + x[0]) : "") + (p.length ? tw(pitTable(year, p), "se-pit" + x[0]) : ""));
      });
      el.innerHTML = h + P().foot(d);
    });
  };

  // ---- the tournament ----
  function gameLine(year, g, withDate) {
    var t = H.esc(g.away) + " " + S.whole(g.away_r) + ", " + H.esc(g.home) + " " + S.whole(g.home_r);
    var s = (withDate ? '<span class="se-bd">' + H.esc(S.dateBd(g.d)) + "</span> " : "") +
      (g.bx === 1 && S.isKey(g.k) ? '<a href="#season/' + H.esc(year) + "/day/" + H.esc(String(g.k).slice(0, 10)) + "/" +
        H.esc(g.k) + '">' +
        t + "</a>" : t);
    if (g.ev) s += ' <span class="muted small">' + H.esc(g.ev) + "</span>";
    return '<div class="se-bgame">' + s + "</div>";
  }
  function bracketCard(year, c, seeds) {
    var h = '<div class="se-reg"><div class="se-rhead">' + H.esc(c.head) + "</div>";
    rowsOf(c.teams).forEach(function (t) {
      h += '<div class="se-seed' + (t.team === c.winner ? " win" : "") + '">' +
        (seeds ? '<span class="se-sn">' + S.whole(t.seed) + "</span>" : "") +
        S.teamLink(year, t.team, t.slug) + "</div>";
    });
    return h + '<div class="se-bgames">' + rowsOf(c.games).map(function (g) { return gameLine(year, g, false); }).join("") + "</div></div>";
  }
  M.tourney = function (el, year, pre) {
    var name = pre + "/tourney";
    return H.data(name).then(function (d) {
      if (!d) { el.innerHTML = P().notBuilt(year, "tourney", "tournament pages"); return; }
      var h = P().head(year, "tourney", name, d);
      if (!d.has_bracket) { el.innerHTML = h + P().msg("No tournament in the " + year + " file.") + P().foot(d); return; }
      var hd = d.heads || {}, ti = rowsOf(d.titles);
      h += P().card("<h2>" + H.esc(year) + " NCAA Tournament</h2>" + '<p class="small muted">' + H.esc(d.status || "") + "</p>" +
        '<p class="small se-jump"><a href="#season/' + H.esc(year) + '/tourney" data-jump="se-tt">Title odds</a> ' +
        '<a href="#season/' + H.esc(year) + '/tourney" data-jump="se-tr">Regionals</a> ' +
        '<a href="#season/' + H.esc(year) + '/tourney" data-jump="se-ts">Super Regionals</a> ' +
        '<a href="#season/' + H.esc(year) + '/tourney" data-jump="se-to">Omaha</a></p>');
      // Team and Title (the order of the rows) first, then Real life: all three in view at 375 px (R2b N5); the app's
      // other columns follow, the deeper rounds first
      if (ti.length) {
        h += P().card('<h2 id="se-tt">Title odds before the regionals</h2>' + tw(plain(ti, [
          { k: "team", t: "Team", c: "se-name", f: function (v, r) { return S.teamLink(year, v, r.slug); } },
          { k: "ti", t: "Title", r: true }, { k: "real", t: "Real life", c: "se-name se-realc" },
          { k: "om", t: "Reach Omaha", r: true }, { k: "wr", t: "Win regional", r: true }, { k: "reg", t: "Regional", c: "se-name" }
        ], { cls: "se-sticky se-titles", rowCls: function (r) { return r.real ? "se-real" : ""; } }), "se-titles") +
          '<p class="small muted">The model\'s numbers before the regionals, as diamond_sim\'s app shows them, against what ' +
          "really happened.</p>");
      }
      h += P().card('<h2 id="se-tr">' + H.esc(hd.regional || "Regionals") + '</h2><div class="se-bracket">' +
        (d.regionals || []).map(function (c) { return bracketCard(year, c, true); }).join("") + "</div>");
      h += P().card('<h2 id="se-ts">' + H.esc(hd.super || "Super Regionals") + '</h2><div class="se-bracket">' +
        (d.supers || []).map(function (c) { return bracketCard(year, c, false); }).join("") + "</div>");
      var cw = d.cws || {};
      h += P().card('<h2 id="se-to">' + H.esc(hd.omaha || "Omaha") + '</h2><div class="se-reg se-cws"><div class="se-rhead">' +
        H.esc(cw.head || "") + '</div><div class="se-bgames">' +
        rowsOf(cw.games).map(function (g) { return gameLine(year, g, true); }).join("") +
        "</div></div>" + '<p class="small muted">Tap a game for its box score.</p>');
      el.innerHTML = h + P().foot(d);
      Array.prototype.forEach.call(el.querySelectorAll("[data-jump]"), function (a) {
        a.addEventListener("click", function (e) {
          var t = el.querySelector("#" + a.getAttribute("data-jump"));
          if (t && t.scrollIntoView) { e.preventDefault(); t.scrollIntoView(); }
        });
      });
    });
  };

  // ---- the model's report card ----
  M.report = function (el, year, pre) {
    var name = pre + "/report";
    return H.data(name).then(function (d) {
      if (!d) { el.innerHTML = P().notBuilt(year, "report", "report card pages"); return; }
      var h = P().head(year, "report", name, d);
      if (!d.has_card) { el.innerHTML = h + P().msg("No season evaluation in the " + year + " file.") + P().foot(d); return; }
      var wk = rowsOf(d.weeks), ch = d.chart || {}, ser = rowsOf(ch.series), svg = "", keys = "";
      if (wk.length > 1 && ser.length) {
        svg = H.svg.line(ser.map(function (s) {
          return { ys: wk.map(function (w) { return S.num(w[s.k]); }), color: S.color(s.color) || "var(--accent)", label: s.name };
        }), { xs: [S.dateShort(wk[0].ws), S.dateShort(wk[wk.length - 1].ws)], title: ch.ylab || "",
          fmt: function (v) { return v.toFixed(3); } });
        keys = '<p class="small se-keys">' + ser.map(function (s) {
          var c = S.color(s.color);
          return '<span class="se-key"><i' + (c ? ' style="background:' + c + '"' : "") + "></i>" + H.esc(s.name) + "</span>";
        }).join(" ") + "</p>";
      }
      h += P().card("<h2>How good is the model?</h2>" + '<p class="small se-sample">' + H.label(d.sample) + "</p>" +
        (svg ? '<p class="small muted se-ylab">' + H.esc(ch.ylab || "") + "</p>" + svg + keys +
          '<p class="small muted">Weeks with at least 30 games.</p>' : "") +
        (d.score ? '<p class="small">' + H.esc(d.score) + "</p>" : "") +
        (svg && ch.note ? '<p class="small">' + H.esc(ch.note) + "</p>" : "") +
        (d.rounds ? tw(plain(rowsOf(d.rounds), [{ k: "round", t: "Round", c: "se-name" }, { k: "n", t: "Games", r: true, f: S.whole },
          { k: "fav", t: "Favorite won", r: true }, { k: "ll", t: "Log loss", r: true }], { cls: "se-rounds" }), "se-rounds") : "") +
        '<p class="small muted">Every ' + H.esc(year) + " game through " +
        H.esc(S.dateShort(d.games_through)) + ".</p>");
      if (d.record) {
        h += P().card("<h2>Predictions logged before the games</h2>" + tw(plain(rowsOf(d.record), [
          { k: "src", t: "Source", c: "se-wrap" }, { k: "n", t: "Games", r: true, f: S.whole }, { k: "fav", t: "Favorite won", r: true },
          { k: "ll", t: "Log loss", r: true }, { k: "from", t: "From" }, { k: "to", t: "To" }], { cls: "se-record" }), "se-record"));
      }
      el.innerHTML = h + P().foot(d);
    });
  };
})();
;
// view_sim.js -- EN1c (2026-12-17): the Sim page (Sim 1,000x on the phone) and #sim/bench (the phone speed test).
// It only draws. The numbers come from SimCore (sim_core.js), which travels with the engine inside the encrypted output
// eng/js: this page decrypts eng/js, runs its text on this thread from a Blob script (CSP script-src blob:) and starts
// a worker from a Blob of the same text (worker-src blob:); when no worker starts, the same chunk loop runs here.
// Routes (PLAN 2.2): #sim, #sim/<league>/<away>/<home>/<opts>, #sim/bench. The page writes its settings into the route
// (history.replaceState, so nothing redraws), so a link reproduces a run exactly; a route that names two teams runs.
// League "2026 final" only; the 2027 code path exists but shows no number until 2027 engine data exists (PLAN 5.1).
// Labels are keys (HUB.label); the P(over) box starts empty and is never filled from a market line; a line Greg typed
// comes back only on a re-run of the same matchup (fix round 2026-12-18: review I1, N2, N4, N5).
(function () {
  "use strict";
  var ST = { seq: 0, js: null, jsKey: null, runner: null, runnerKind: "", runnerWhy: "", runnerWait: null, job: null,
    token: null };       // token: the current run (a replaced run's late answers are ignored; Cancel keeps the token)
  var WAIT_MS = 5000;

  function esc(s) { return HUB.esc(s); }
  function q(el, k) { return el.querySelector('[data-k="' + k + '"]'); }
  function fmtN(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ","); }
  function emit(state, detail) {
    try { document.dispatchEvent(new CustomEvent("sim:state", { detail: { state: state, info: detail || null } })); }
    catch (e) { /* an old browser: no event */ }
  }
  function nowMs() { return (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now(); }
  function alive(el) { return !!(el && document.body && document.body.contains(el)); }
  function card(html, cls) { return '<div class="card' + (cls ? " " + cls : "") + '">' + html + "</div>"; }

  // ---- the engine text (eng/js) ----------------------------------------------------------------------------------------
  function loadScript(text) {
    return new Promise(function (res, rej) {
      var u = URL.createObjectURL(new Blob([text], { type: "text/javascript" })), s = document.createElement("script");
      s.onload = function () { URL.revokeObjectURL(u); res(); };
      s.onerror = function () { URL.revokeObjectURL(u); rej(new Error("the simulator's code did not load")); };
      s.src = u;
      document.head.appendChild(s);
    });
  }
  // -> { J (the eng/js object), workerText } or { paused: true, d } or { missing: true }
  function loadEngine() {
    return HUB.data("eng/js").then(function (d) {
      if (!d) return { missing: true };
      if (d.paused) return { paused: true, d: d };
      var f = HUB.fileInfo("eng/js"), key = f && f.file;
      if (ST.js && ST.jsKey === key) return ST.js;
      var J = JSON.parse(d.text);
      return loadScript(J.engine + "\n;\n" + J.worker + "\n;\n" + J.core).then(function () {
        if (typeof SimCore === "undefined" || typeof DiamondSim === "undefined" || SimCore.VERSION !== J.core_version)
          throw new Error("the simulator's code did not start");
        if (ST.runner) { try { ST.runner.terminate(); } catch (e) { /* gone */ } }
        ST.runner = null; ST.runnerWait = null;
        ST.js = { J: J, workerText: J.engine + "\n;\n" + J.worker }; ST.jsKey = key;
        return ST.js;
      });
    });
  }
  // One runner per engine text: a Blob worker, or the main-thread fallback (DiamondWorker.local())
  function makeReal(E) {
    return function () {
      if (typeof Worker === "undefined" || typeof Blob === "undefined" || typeof URL === "undefined") return null;
      var u = URL.createObjectURL(new Blob([E.workerText], { type: "text/javascript" }));
      var w = new Worker(u);
      setTimeout(function () { URL.revokeObjectURL(u); }, 30000);
      return w;
    };
  }
  function makeLocal() { return DiamondWorker.local(); }
  function runner(E) {
    if (ST.runner) return Promise.resolve(ST.runner);
    if (!ST.runnerWait) {
      ST.runnerWait = new Promise(function (res) {
        SimCore.pickRunner(makeReal(E), makeLocal, function (fn, ms) { return setTimeout(fn, ms); }, WAIT_MS,
          function (w, kind, why) { ST.runner = w; ST.runnerKind = kind; ST.runnerWhy = why; res(w); });
      });
    }
    return ST.runnerWait;
  }
  function stopJob() { if (ST.job) { try { ST.job.cancel(); } catch (e) { /* done */ } ST.job = null; } }

  // eng/<league>/league and teams: -> { LG, TL } or a reason string
  function loadLeague(league) {
    var nm = SimCore.names(league);
    return Promise.all([HUB.data(nm.league), HUB.data(nm.teams)]).then(function (r) {
      if (!r[0] || !r[1]) return { missing: true };
      if (r[0].paused || r[1].paused) return { paused: true, name: r[0].paused ? nm.league : nm.teams, d: r[0].paused ? r[0] : r[1] };
      return { LG: SimCore.unwrap(r[0]), TL: SimCore.unwrap(r[1]) };
    });
  }
  function loadTeam(league, slug) {
    return HUB.data(SimCore.names(league).team(slug)).then(function (d) {
      if (!d) throw new Error("no engine file for " + slug);
      return SimCore.unwrap(d);
    });
  }

  // ---- labels (keys only; the texts live in R/labels.R) ---------------------------------------------------------------
  // league "2026": a26_sim on the page and next to P(over); "2027": s27_sim, and next to the P(over) number the loud
  // sim27_pover plus the D-E7 early label (rule "ds": early through 2027-03-07). PLAN 5.2: the rule date is the game
  // date for "Sim this game" (d=), else the league's data date (a free matchup) -- never the phone's clock (review N2).
  function labelsFor(league, ctx) {
    ctx = ctx || {};
    if (league === "2027") {
      var dt = ctx.date || ctx.data_date || null;
      return { page: { key: "s27_sim", date: dt, data_date: ctx.data_date || null },
               pover: ["sim27_pover", { key: "ds", date: dt }] };
    }
    return { page: "a26_sim", pover: ["a26_sim"] };
  }
  function labels(list) { return list.map(function (x) { return HUB.label(x); }).join(" "); }
  function labelCtx(S) {
    return { date: (S.spec && S.spec.d) || null, data_date: (S.LG && S.LG.league_data_date) || null };
  }
  // Review N4: a page whose last rebuild failed (status stale / missing) or is paused says so, for the engine text and
  // the league files alike (a stale eng/js could otherwise pair an older engine with newer league files unannounced)
  function banners(list) {
    return list.map(function (n) { return HUB.fileInfo(n) ? HUB.freshness(n, null, null, { phoneDate: false }) : ""; })
      .join("");
  }

  // ---- the Sim page ----------------------------------------------------------------------------------------------------
  // Any league the route names goes through here; only "2026 final" is offered in the league picker, and a league
  // without engine data (2027 until diamond_sim's first in-season build, PLAN 5.1) shows no number at all
  function page(el, E, r, seq) {
    return loadLeague(r.league).then(function (L) {
      if (seq !== ST.seq) return;
      if (L.missing) {
        el.innerHTML = card("<h2>Sim 1,000x</h2><p>" + (r.league === "2026" ? "The engine data is not built yet." :
          "The " + esc(r.league) + " simulator opens after diamond_sim's first in-season build. Nothing to show yet.") +
          "</p>");
        return;
      }
      if (L.paused) {
        el.innerHTML = HUB.freshness(L.name, L.d) + card("<h2>Sim 1,000x</h2><p>The simulator is paused until the engine " +
          "check passes again.</p>"); return;
      }
      if (r.league !== "2026" && !(L.LG && L.LG.league_data_date)) {   // no number without the date its label needs
        el.innerHTML = card("<h2>Sim 1,000x</h2><p>The " + esc(r.league) + " engine data has no data date. Nothing to " +
          "show yet.</p>");
        return;
      }
      var nm = SimCore.names(r.league);
      // line / lineKey: the P(over) line Greg typed and the matchup it belongs to (a new matchup starts empty, S4)
      var S = { E: E, league: r.league, LG: L.LG, TL: L.TL, teams: {}, spec: null, res: null, line: "", lineKey: null,
                el: el, seq: seq, fresh: banners(["eng/js", nm.league, nm.teams]) };
      var auto = r.page === "run";
      var start = r;
      if (!auto) {
        var last = HUB.store.get("en.last", null);
        var p2 = typeof last === "string" ? SimCore.parseRoute(last.replace(/^sim\//, "")) : null;
        start = p2 && p2.page === "run" && p2.league === r.league ? p2 : r;
      }
      S.parsed = start;
      draw(S);
      if (!start.away || !start.home || !SimCore.teamRow(S.TL, start.away) || !SimCore.teamRow(S.TL, start.home)) {
        if (start.away || start.home) note(S, "A team in the link is not in this league; pick both teams.");
        return;
      }
      return Promise.all([loadTeam(S.league, start.away), loadTeam(S.league, start.home)]).then(function (T) {
        if (seq !== ST.seq) return;
        S.teams[start.away] = T[0]; S.teams[start.home] = T[1];
        S.away = start.away; S.home = start.home;
        settle(S, start);
        if (auto) run(S);
      });
    });
  }
  function teamName(S, slug) { var t = SimCore.teamRow(S.TL, slug); return t ? t.team : slug; }
  function draw(S) {
    var el = S.el, X = SimCore.X_CHOICES;
    el.innerHTML = '<div class="sim">' + (S.fresh || "") +
      card('<div class="row"><h2 class="grow">Sim 1,000x</h2><select data-k="league" aria-label="League">' +
        '<option value="2026">2026 final</option></select></div>' +
        '<p class="small">' + labels([labelsFor(S.league, labelCtx(S)).page]) + "</p>" +
        '<div class="sim-teams">' + pickHtml("away", "Away") + '<div class="sim-at">@</div>' + pickHtml("home", "Home") + "</div>" +
        '<details class="sim-more"><summary>Park, weather and rules</summary><div class="sim-opts">' +
        '<label class="sim-wide">Played at <select data-k="pk"></select></label>' +
        '<label>Temp (F) <input type="number" data-k="t" min="' + SimCore.TEMP[0] + '" max="' + SimCore.TEMP[1] + '" step="1"></label>' +
        '<label>Wind (mph) <input type="number" data-k="w" min="' + SimCore.WIND[0] + '" max="' + SimCore.WIND[1] + '" step="1"></label>' +
        '<label class="sim-check"><input type="checkbox" data-k="m"> 10-run rule after 7</label>' +
        '<label class="sim-check"><input type="checkbox" data-k="n"> Neutral site (no home-field edge)</label>' +
        "</div></details>" +
        '<div class="sim-runrow"><div class="chips" data-k="x">' + X.map(function (x) {
          return '<button type="button" data-x="' + x + '">' + fmtN(x) + "</button>";
        }).join("") + '</div>' +
        '<label class="sim-seed">Seed <input type="text" inputmode="numeric" data-k="sd" maxlength="10"></label></div>' +
        '<button type="button" class="btn sim-go" data-act="run" disabled>Run</button>' +
        '<p class="small sim-watch" data-k="watchrow" hidden><a data-k="watch" href="#gameday">Watch one game</a></p>' +
        '<div class="small" data-k="notes"></div>') +
      '<div data-k="pregame"></div><div data-k="progress"></div><div data-k="results"></div>' +
      '<p class="small muted sim-credit">' + labels(["credit_pear_players"]) + "</p></div>";
    wire(S);
  }
  function pickHtml(side, title) {
    return '<div class="sim-pick" data-side="' + side + '"><label>' + title +
      ' <input type="search" data-k="' + side + '-q" placeholder="Type a team" autocomplete="off" spellcheck="false"></label>' +
      '<div class="sim-hits" data-k="' + side + '-hits"></div>' +
      '<label>Starting pitcher <select data-k="' + side + '-sp" disabled></select></label></div>';
  }
  function note(S, text) { var n = q(S.el, "notes"); if (n) n.textContent = text; }

  // the form from a parsed route (or the current spec): pickers, starters, park, weather, rules, games, seed
  function settle(S, parsed) {
    var data = specData(S);
    var spec;
    try { spec = SimCore.resolve(parsed, data); } catch (e) { note(S, "This matchup cannot be simulated: " + e.message); return; }
    S.spec = spec; S.parsed = SimCore.parseRoute(spec.route.replace(/^sim\//, ""));
    var el = S.el;
    q(el, "away-q").value = teamName(S, spec.away); q(el, "home-q").value = teamName(S, spec.home);
    fillStarters(S, "away", spec.as); fillStarters(S, "home", spec.hs);
    var pk = q(el, "pk");
    pk.innerHTML = SimCore.parkChoices(S.TL, spec.home).map(function (c) {
      return '<option value="' + esc(c.v) + '">' + esc(c.label) + "</option>";
    }).join("");
    pk.value = spec.pk || "home";
    q(el, "t").value = String(spec.t); q(el, "w").value = String(spec.w);
    q(el, "m").checked = !!spec.m; q(el, "n").checked = !!spec.neutral;
    Array.prototype.forEach.call(q(el, "x").querySelectorAll("button"), function (b) {
      b.className = +b.getAttribute("data-x") === spec.x ? "on" : "";
    });
    q(el, "sd").value = String(spec.sd);
    var go = el.querySelector('[data-act="run"]');
    go.disabled = false; go.textContent = "Run " + fmtN(spec.x) + " games";
    note(S, spec.notes.join(" \u00b7 "));
    writeRoute(spec);
    watchLink(S);
    pregame(S);
  }
  function specData(S) {
    return { league: S.LG, teams: S.TL, away: S.teams[S.away] || null, home: S.teams[S.home] || null };
  }
  function fillStarters(S, side, pick) {
    var T = S.teams[side === "away" ? S.away : S.home], sel = q(S.el, side + "-sp");
    var st = (T && T.starters) || [];
    sel.innerHTML = st.map(function (s) {
      return '<option value="' + esc(s.id) + '">' + esc(s.label) + (s.default ? " (default)" : "") + "</option>";
    }).join("");
    sel.disabled = !st.length;
    if (pick != null) sel.value = pick;
  }
  // EN2 (S9): "Watch one game" opens Game Day on the same matchup with the same options (#gameday/<league>/<away>/
  // <home>/<opts>, the Sim link's own option text), shown only when the Game Day view exists (VIEWS.gameday)
  function watchLink(S) {
    var row = q(S.el, "watchrow"), a = q(S.el, "watch");
    if (!row || !a) return;
    var on = typeof VIEWS !== "undefined" && !!VIEWS.gameday && !!(S.spec && S.spec.route);
    if (on) a.setAttribute("href", "#" + S.spec.route.replace(/^sim\//, "gameday/"));
    row.hidden = !on;
  }
  function writeRoute(spec) {
    var h = "#" + spec.route;
    try { if (location.hash !== h) history.replaceState(null, "", h); } catch (e) { /* the old route stays */ }
    HUB.store.set("en.last", spec.route);
  }
  // the parsed route the form now shows
  function fromForm(S) {
    var el = S.el, o = {};
    if (q(el, "n").checked) o.n = true;
    var pk = q(el, "pk").value; if (pk && pk !== "home") o.pk = pk;
    o.as = q(el, "away-sp").value; o.hs = q(el, "home-sp").value;
    // the numbers through SimCore's own option rule (the one the link parser uses; review N5)
    var t = SimCore.optValue("t", q(el, "t").value), w = SimCore.optValue("w", q(el, "w").value);
    var sd = SimCore.optValue("sd", q(el, "sd").value.replace(/\s+/g, ""));
    var bad = [];
    if (t !== undefined) o.t = t; else bad.push("temperature");
    if (w !== undefined) o.w = w; else bad.push("wind");
    if (!q(el, "m").checked) o.m = false;
    o.x = S.spec ? S.spec.x : SimCore.DEFAULT_X;
    if (sd !== undefined) o.sd = sd; else bad.push("seed");
    if (S.spec && S.spec.d) o.d = S.spec.d;
    if (S.spec && S.spec.g) o.g = S.spec.g;
    return { p: { page: "run", league: S.league, away: S.away, home: S.home, o: o, ignored: [] }, bad: bad };
  }
  function changed(S, xOverride) {
    if (!S.away || !S.home) return;
    var f = fromForm(S);
    if (xOverride) f.p.o.x = xOverride;
    settle(S, f.p);
    if (f.bad.length) note(S, "Not a valid " + f.bad.join(", ") + ": the default is used.");
    if (S.res) {
      var rs = q(S.el, "results");
      if (rs && !q(rs, "stale")) rs.insertAdjacentHTML("afterbegin", '<div class="banner" data-k="stale">The settings changed: ' +
        "these results are for the previous settings. Tap Run.</div>");
    }
  }
  function pickTeam(S, side, slug) {
    var other = side === "away" ? S.home : S.away;
    if (slug === other) { note(S, "Pick two different teams."); return; }
    q(S.el, side + "-hits").innerHTML = "";
    return loadTeam(S.league, slug).then(function (T) {
      if (S.seq !== ST.seq) return;
      S.teams[slug] = T;
      var before = matchKey(S);
      if (side === "away") S.away = slug; else S.home = slug;
      if (matchKey(S) !== before) forgetLine(S);              // a new matchup: the P(over) box starts empty (S4)
      q(S.el, side + "-q").value = teamName(S, slug);
      fillStarters(S, side, null);
      if (!S.away || !S.home) { q(S.el, side + "-sp").disabled = false; return; }
      var f = fromForm(S);
      f.p.o[side === "away" ? "as" : "hs"] = undefined;           // the new team's default starter
      if (side === "home" && f.p.o.pk === slug) delete f.p.o.pk;
      settle(S, f.p);
      clearResults(S);
    }, function (e) { note(S, "Could not load " + teamName(S, slug) + ": " + e.message); });
  }
  function clearResults(S) { S.res = null; S.disp = null; q(S.el, "results").innerHTML = ""; }
  // The typed line belongs to one matchup (league, away, home): it comes back on a re-run of THAT matchup only, never
  // on another one (review I1; SETTLED S4: the box starts empty, Greg types the line)
  function matchKey(S) { return [S.league, S.away || "", S.home || ""].join("/"); }
  function forgetLine(S) { S.line = ""; S.lineKey = null; }
  function wire(S) {
    var el = S.el;
    el.addEventListener("input", function (ev) {
      var k = ev.target && ev.target.getAttribute("data-k");
      if (k === "away-q" || k === "home-q") {
        var side = k.slice(0, 4), hits = SimCore.searchTeams(S.TL, ev.target.value, 8);
        q(el, side + "-hits").innerHTML = hits.map(function (t) {
          return '<button type="button" data-pick="' + esc(t.slug) + '" data-side="' + side + '">' + esc(t.team) +
            ' <span class="muted small">' + esc(t.conference || "") + "</span></button>";
        }).join("");
      } else if (k === "line") showOver(S);
    });
    el.addEventListener("change", function (ev) {
      var k = ev.target && ev.target.getAttribute("data-k");
      if (k === "league") return;
      if (k === "away-sp" || k === "home-sp" || k === "pk" || k === "t" || k === "w" || k === "m" || k === "n" || k === "sd")
        changed(S);
    });
    el.addEventListener("click", function (ev) {
      var t = ev.target && ev.target.closest ? ev.target.closest("button") : null;
      if (!t || !el.contains(t)) return;
      if (t.hasAttribute("data-pick")) pickTeam(S, t.getAttribute("data-side"), t.getAttribute("data-pick"));
      else if (t.hasAttribute("data-x")) changed(S, +t.getAttribute("data-x"));
      else if (t.getAttribute("data-act") === "run") run(S);
      else if (t.getAttribute("data-act") === "cancel") { stopJob(); }
    });
  }

  function pregame(S) {
    var box = q(S.el, "pregame"), p;
    try { p = SimCore.pregame(S.spec, specData(S)); } catch (e) { box.innerHTML = card("Pregame card: " + esc(e.message)); return; }
    var a = teamName(S, S.spec.away), h = teamName(S, S.spec.home);
    box.innerHTML = card("<h2>Pregame (formula)</h2>" +
      '<div class="kv"><div><b>' + esc(p.away) + "</b><span>" + esc(a) + " expected runs</span></div>" +
      "<div><b>" + esc(p.home) + "</b><span>" + esc(h) + " expected runs</span></div>" +
      "<div><b>" + esc(p.total) + "</b><span>Expected total</span></div>" +
      "<div><b>" + esc(p.home_win) + "%</b><span>" + esc(h) + " win</span></div></div>" +
      '<p class="small muted">Park factor ' + esc(p.park) + " \u00b7 park x weather " + esc(p.air) +
      ". This card is diamond_sim's closed-form estimate; the Sim below plays every pitch, so the two differ, most of " +
      "all in lopsided games.</p>");
  }

  function run(S) {
    if (!S.spec) return;
    stopJob();
    var f = fromForm(S);                       // a value typed but not yet committed (no change event) counts too
    if (!f.bad.length) settle(S, f.p);
    var spec = S.spec, data = specData(S), el = S.el, prog = q(el, "progress"), t0 = nowMs();
    var token = ST.token = {};
    clearResults(S);
    prog.innerHTML = card('<div class="row"><b class="grow" data-k="ptext">Starting\u2026</b>' +
      '<button type="button" class="btn small" data-act="cancel">Cancel</button></div>' +
      '<progress data-k="pbar" max="' + spec.x + '" value="0"></progress>');
    emit("run-start", { route: spec.route });
    return runner(S.E).then(function (w) {
      if (!alive(el) || S.seq !== ST.seq) return;
      var cancelled = false;
      ST.job = SimCore.runJob(w, spec, data, {
        progress: function (d, n) {
          if (ST.token !== token) return;
          if (!alive(el)) { stopJob(); return; }
          var pt = q(el, "ptext"), pb = q(el, "pbar");
          if (pt) pt.textContent = fmtN(d) + " of " + fmtN(n) + " games";
          if (pb) pb.value = d;
        },
        done: function (res) {
          if (ST.token !== token) return;
          ST.job = null;
          if (!alive(el)) return;
          res.secs = (nowMs() - t0) / 1000; res.where = ST.runnerKind; res.why = ST.runnerWhy;
          prog.innerHTML = ""; S.res = res; results(S);
          emit("run-done", { route: spec.route, where: ST.runnerKind, n: res.done });
        },
        cancelled: function (d, n) {
          if (ST.token !== token) return;
          ST.job = null; cancelled = true;
          if (!alive(el)) return;
          prog.innerHTML = card("Cancelled after " + fmtN(d) + " of " + fmtN(n) + " games. Tap Run to start again.");
          emit("run-cancelled", { done: d });
        },
        error: function (m) {
          if (ST.token !== token) return;
          ST.job = null;
          if (!alive(el)) return;
          prog.innerHTML = card("The simulator stopped: " + esc(m), "err-card");
          emit("run-error", { message: m });
        }
      });
      return cancelled;
    });
  }

  function results(S) {
    var res = S.res, spec = S.spec, d = SimCore.display(res, null), a = teamName(S, spec.away), h = teamName(S, spec.home);
    S.disp = d;
    var lab = labelsFor(S.league, labelCtx(S));
    var lo = d.margin_q10, hi = d.margin_q90;
    var mtxt = function (v) { return v === 0 ? "0" : (v > 0 ? "+" : "\u2212") + Math.abs(v); };
    var h1 = "<h2>Sim " + fmtN(d.n) + "x: " + esc(a) + (spec.neutral ? " vs " : " at ") + esc(h) + "</h2>" +
      '<p class="small">' + labels([lab.page]) + "</p>" +
      '<div class="kv"><div><b>' + esc(d.away_win) + "%</b><span>" + esc(a) + " win</span></div>" +
      "<div><b>" + esc(d.home_win) + "%</b><span>" + esc(h) + " win</span></div>" +
      "<div><b>" + esc(d.avg_away) + " \u2013 " + esc(d.avg_home) + "</b><span>Average score</span></div>" +
      "<div><b>" + esc(d.avg_total) + "</b><span>Average total (\u00b1" + esc(d.total_pm) + ")</span></div>" +
      "<div><b>" + esc(mtxt(lo)) + " to " + esc(mtxt(hi)) + "</b><span>" + esc(h) + " margin, middle 80%</span></div></div>" +
      (d.ties ? '<p class="small warn">' + d.ties + " games ended level (unfinished at the step limit).</p>" : "") +
      '<h3>Total runs</h3><div data-k="hist"></div>' +
      '<p class="small muted">Extra innings ' + esc(d.extras) + "% \u00b7 10-run games " + esc(d.short) + "%" +
      (d.unfinished ? " \u00b7 " + d.unfinished + " games hit the step limit (counted at their partial score)" : "") + "</p>" +
      '<div class="sim-pover"><label>Total runs line <input type="text" inputmode="decimal" data-k="line" maxlength="5" ' +
      'placeholder="type a line, e.g. 12.5" autocomplete="off"></label><div data-k="pover"></div></div>' +
      '<p class="small muted">Seed ' + esc(String(d.seed)) + " \u00b7 " + fmtN(d.n) + " games \u00b7 " +
      (res.where === "worker" ? "worker" : "this page (no worker" + (res.why ? ": " + esc(res.why) : "") + ")") +
      " \u00b7 " + esc(res.secs.toFixed(1)) + " s. The average total is within about \u00b1" + esc(d.total_pm) +
      " runs of the engine's own mean at this many games. The link in the address bar repeats this run exactly.</p>";
    q(S.el, "results").innerHTML = card(h1, "sim-results");
    var inp = q(S.el, "line");
    if (S.line && S.lineKey === matchKey(S)) inp.value = S.line;
    else forgetLine(S);
    showOver(S);
  }
  function showOver(S) {
    var el = S.el, inp = q(el, "line"), out = q(el, "pover"), hb = q(el, "hist");
    if (!inp || !out || !S.disp) return;
    S.line = inp.value; S.lineKey = inp.value ? matchKey(S) : null;
    var L = SimCore.parseLine(inp.value), d = S.disp, mark = null;
    if (L === null) {
      out.innerHTML = inp.value.replace(/\s+/g, "") ? '<p class="small muted">Type a number such as 12.5 or 12.</p>' : "";
    } else {
      var o = SimCore.overUnder(d.hist, d.n, L), lab = labelsFor(S.league, labelCtx(S));
      if (o.whole) mark = L;
      out.innerHTML = '<div class="sim-ou" data-k="ou"><span><b data-k="over">' + esc(o.over) + "%</b> over " + esc(String(L)) +
        "</span>" + (o.whole ? '<span><b data-k="push">' + esc(o.push) + "%</b> push (exactly " + esc(String(L)) + ")</span>" : "") +
        '<span><b data-k="under">' + esc(o.under) + "%</b> under</span></div>" +
        '<p class="small">' + labels(lab.pover) + "</p>" +
        '<p class="small muted">Shares of ' + fmtN(d.n) + " simulated games (\u00b1" + esc(o.pm) +
        " points at this many games). Your line, typed here; never a market line.</p>";
    }
    if (hb) {
      hb.innerHTML = HUB.svg.hist(d.hist, { mark: mark, title: "Total runs in " + fmtN(d.n) + " simulated games",
        labels: function (i) { return String(i); } });
    }
  }

  // ---- #sim/bench: the phone speed test and the engine repro check (SIMOU R-e) ------------------------------------------
  function bench(el, E, seq) {
    var R = E.J.repro || {}, cases = R.cases || [];
    el.innerHTML = '<div class="sim">' + card("<h2>Phone speed test</h2><p class=\"small\">Runs " + fmtN(1000) +
      " games on this phone in a worker, then on this page (the fallback), and repeats " + cases.length +
      " fixed runs on both, checking each against the hash the build computed. Keep this page open until it says Done.</p>" +
      '<p data-k="bstate"><b>Starting\u2026</b></p>') +
      '<div data-k="btime"></div><div data-k="brepro"></div><div data-k="bsend"></div></div>';
    var rows = [], times = {};
    var setState = function (t) { var b = q(el, "bstate"); if (b) b.innerHTML = "<b>" + esc(t) + "</b>"; };
    return loadLeague("2026").then(function (L) {
      if (seq !== ST.seq) return;
      if (!L.LG) { setState("The 2026 engine data is " + (L.paused ? "paused" : "not built yet") + "."); return; }
      var nm = SimCore.names("2026"), fr = banners(["eng/js", nm.league, nm.teams]), top = el.querySelector(".sim");
      if (fr && top) top.insertAdjacentHTML("afterbegin", fr);    // review N4: say so when a copy is an older one
      var teamCache = {};
      var dataFor = function (c) {
        var r = SimCore.parseRoute(c.route), need = [r.away, r.home].filter(function (s) { return !teamCache[s]; });
        return Promise.all(need.map(function (s) { return loadTeam("2026", s); })).then(function (T) {
          need.forEach(function (s, i) { teamCache[s] = T[i]; });
          var data = { league: L.LG, teams: L.TL, away: teamCache[r.away], home: teamCache[r.home] };
          return { spec: SimCore.resolve(r, data), data: data };
        });
      };
      var once = function (w, kind, c, x) {
        return new Promise(function (res) {
          var t0 = nowMs(), last = t0, gap = 0;
          SimCore.runJob(w, x.spec, x.data, {
            progress: function () { var t = nowMs(); gap = Math.max(gap, t - last); last = t; },
            done: function (r) {
              var secs = (nowMs() - t0) / 1000;
              res({ hash: SimCore.sha1Hex(SimCore.reproText(r)), secs: secs, gap: gap, n: r.done });
            },
            cancelled: function () { res({ hash: "cancelled", secs: 0, gap: 0, n: 0 }); },
            error: function (m) { res({ hash: "error: " + m, secs: 0, gap: 0, n: 0 }); }
          });
        });
      };
      var local = makeLocal();
      return runner(E).then(function (w) {
        var wk = ST.runnerKind === "worker" ? w : null;
        var chain = Promise.resolve();
        cases.forEach(function (c, i) {
          chain = chain.then(function () {
            if (!alive(el)) throw new Error("left the page");
            setState("Run " + (i + 1) + " of " + cases.length + ": " + c.label);
            return dataFor(c).then(function (x) {
              var pw = wk ? once(wk, "worker", c, x) : Promise.resolve({ hash: "no worker", secs: 0, gap: 0, n: 0 });
              return pw.then(function (a) {
                return once(local, "main", c, x).then(function (b) {
                  rows.push({ c: c, w: a, m: b });
                  if (i === 0) { times.worker = a; times.main = b; }
                  drawBench(el, rows, times, wk ? "" : ST.runnerWhy);
                });
              });
            });
          });
        });
        return chain.then(function () {
          // (no worker on this phone is not a mismatch: the page column still has to match)
          var all = rows.every(function (r) {
            return (r.w.hash === r.c.expected || r.w.hash === "no worker") && r.m.hash === r.c.expected;
          });
          setState(all ? "Done: every run matches the build." : "Done: some runs do NOT match the build (see below).");
          drawBench(el, rows, times, wk ? "" : ST.runnerWhy, true);
          emit("bench-done", { match: all, rows: rows.length });
        });
      });
    }).catch(function (e) {
      if (e && e.message === "left the page") return;
      setState("The speed test stopped: " + ((e && e.message) || e));
      emit("bench-error", { message: String((e && e.message) || e) });
    });
  }
  function drawBench(el, rows, times, why, final) {
    var tw = times.worker, tm = times.main, sec = function (t) { return t && t.n ? t.secs.toFixed(2) + " s" : "\u2013"; };
    var bt = q(el, "btime"), br = q(el, "brepro"), bs = q(el, "bsend");
    if (bt && tm) {
      bt.innerHTML = card("<h2>Time for 1,000 games</h2><div class=\"tablewrap\"><table class=\"sim-times\"><tbody>" +
        "<tr><td>In a worker</td><td class=\"r\" data-k=\"t-worker\">" +
          (tw && tw.n ? sec(tw) : esc(why ? "no worker: " + why : "\u2013")) + "</td></tr>" +
        "<tr><td>On this page (fallback)</td><td class=\"r\" data-k=\"t-main\">" + sec(tm) + "</td></tr>" +
        "<tr><td>Longest pause between progress steps on this page</td><td class=\"r\">" + (tm.gap / 1000).toFixed(2) + " s</td></tr>" +
        "</tbody></table></div>");
    }
    if (br) {
      var mk = function (h, want) {
        var ok = h === want;
        return '<td class="mono ' + (ok ? "good" : "bad") + '">' + esc(String(h).slice(0, 10)) + (ok ? " same" : " DIFFERENT") + "</td>";
      };
      br.innerHTML = card("<h2>Engine repro check</h2>" + '<div class="tablewrap"><table class="sim-repro"><thead><tr><th>Run</th>' +
        "<th>Build (V8)</th><th>Worker</th><th>This page</th></tr></thead><tbody>" + rows.map(function (r) {
          return "<tr><td>" + esc(r.c.label) + '</td><td class="mono">' + esc(r.c.expected.slice(0, 10)) + "</td>" +
            (r.w.hash === "no worker" ? '<td class="muted">no worker</td>' : mk(r.w.hash, r.c.expected)) +
            mk(r.m.hash, r.c.expected) + "</tr>";
        }).join("") + "</tbody></table></div>" +
        '<p class="small muted">Each hash covers every simulated game and the numbers the page shows. "same" means this phone ' +
        "reproduced the build's run exactly.</p>");
    }
    if (bs && final) {
      var txt = ["CBB Hub phone speed test (" + ((E0() && E0().engine_version) || "") + ")",
        "worker 1,000 games: " + (tw && tw.n ? tw.secs.toFixed(2) + " s" : "no worker" + (why ? " (" + why + ")" : "")),
        "this page 1,000 games: " + (tm && tm.n ? tm.secs.toFixed(2) + " s" : "-") +
          ", longest pause " + (tm ? (tm.gap / 1000).toFixed(2) : "-") + " s",
        "repro: " + rows.map(function (r) {
          return r.c.id + " " + (r.w.hash === r.c.expected ? "same" : r.w.hash === "no worker" ? "no-worker" : "DIFF") + "/" +
            (r.m.hash === r.c.expected ? "same" : "DIFF");
        }).join(", ")].join("\n");
      bs.innerHTML = card("<h2>What to send back</h2><p class=\"small\">Send Greg's hub builder these lines (tap Copy, or select " +
        "them): the two times and whether every run says same.</p>" +
        '<textarea class="debug" data-k="btext" rows="5" readonly></textarea>' +
        '<p><button type="button" class="btn small" data-act="bcopy">Copy</button> <span class="small" data-k="bcopied"></span></p>');
      q(el, "btext").value = txt;
      var b = el.querySelector('[data-act="bcopy"]');
      b.addEventListener("click", function () {
        var o = q(el, "bcopied");
        try {
          navigator.clipboard.writeText(txt).then(function () { o.textContent = "Copied."; },
            function () { o.textContent = "Select and copy the lines above."; });
        } catch (e) { o.textContent = "Select and copy the lines above."; }
      });
    }
  }
  function E0() { return ST.js && ST.js.J; }

  VIEWS.sim = {
    tab: { label: "Sim", order: 20 },
    keepOnRebuild: true,
    labelsFor: labelsFor,
    render: function (el, arg) {
      var seq = ++ST.seq;
      stopJob();
      el.innerHTML = card('<span class="muted">Loading the simulator\u2026</span>');
      return loadEngine().then(function (E) {
        if (seq !== ST.seq) return;
        if (E.missing) { el.innerHTML = card("<h2>Sim 1,000x</h2><p>The simulator is not built yet.</p>"); return; }
        if (E.paused) {
          el.innerHTML = HUB.freshness("eng/js", E.d) + card("<h2>Sim 1,000x</h2><p>The simulator is paused until the " +
            "engine check passes again.</p>");
          return;
        }
        var r = SimCore.parseRoute(arg);
        if (r.page === "bench") return bench(el, E, seq);
        return page(el, E, r, seq);
      });
    }
  };
})();
;
// view_status.js -- Status: build problems, this site's files, today's automation slots, every step it ran, how fresh
// each input is, the site builds, what is new, and a check of this phone (with "Copy debug info"). Each input's age is
// worked out here, from its "modified" time and this phone's clock (D10), so an old page never shows a young age.
VIEWS.status = { tab: { label: "Status", order: 90 }, render: function (el) {
  var H = HUB;
  return H.data("status").then(function (d) {
    if (!d) { el.innerHTML = '<div class="card muted">Status is not built yet.</div>'; return; }
    var pill = function (s) {
      return s ? '<span class="pill ' + ({ done: "ok", covered: "ok", failed: "bad", skipped: "" }[s] || "") + '">' + H.esc(s) + "</span>" :
        '<span class="muted small">not yet</span>';
    };
    var okPill = function (v) {
      return '<span class="pill ' + (v === "ok" ? "ok" : v === "paused" ? "warn" : "bad") + '">' + H.esc(v) + "</span>";
    };
    var h = '<div class="lv">' + H.freshness("status", d);
    var ix = H.index() || {}, files = ix.files || {}, subs = ix.subs || {}, fl = ix.flags || {};
    var bad = Object.keys(files).filter(function (k) { return files[k].status !== "ok"; });
    // Build problems (the root index's flags): a page file that did not load, a lock left behind, the engine paused
    var le = Array.isArray(fl.load_errors) ? fl.load_errors : [], sl0 = Array.isArray(fl.stale_locks) ? fl.stale_locks : [];
    var eng = fl.engine || {};
    if (le.length || sl0.length || eng.status === "paused") {
      h += '<div class="card err-card"><h2>Build problems</h2>';
      if (eng.status === "paused")
        h += '<p class="small"><b>The engine is paused</b>' + (eng.reason ? ": " + H.esc(eng.reason) : "") + ".</p>";
      if (le.length) {
        h += '<p class="small"><b>' + le.length + (le.length === 1 ? " page file" : " page files") +
          " did not load</b> (the last good copy is shown):</p>" +
          LV.table(le.map(function (x) { return { file: x && x.file, error: x && x.error }; }),
            [{ k: "file", t: "File" }, { k: "error", t: "Error" }]);
      }
      if (sl0.length) {
        h += '<p class="small"><b>Locks left behind</b>:</p><ul class="small">' +
          sl0.map(function (x) { return "<li>" + H.esc(x) + "</li>"; }).join("") + "</ul>";
      }
      h += "</div>";
    }
    h += '<div class="card"><h2>This site</h2><div class="small">Built ' + H.esc(ix.built_at) + " (" + H.esc(H.ago(ix.built_at)) + ")" +
      (bad.length ? ' \u00b7 <span class="bad">not current: ' + H.esc(bad.join(", ")) + "</span>" : " \u00b7 every page current") +
      "</div>" +
      LV.table(Object.keys(files).map(function (k) {
        var f = files[k]; return { page: k, as_of: f.as_of, status: f.status, kb: f.bytes / 1024, error: f.error };
      }), [{ k: "page", t: "Page" }, { k: "as_of", t: "Data as of" }, { k: "status", t: "", f: okPill },
        { k: "kb", t: "KB", r: true, sm: false, f: function (v) { return H.num(v, 0); } }, { k: "error", t: "Error" }]);
    var sk = Object.keys(subs);
    if (sk.length) {
      h += "<h3>Page groups</h3>" + LV.table(sk.map(function (p) {
        var s = subs[p] || {}; return { group: p + "/", n: s.n, built_at: s.built_at, kb: s.bytes / 1024 };
      }), [{ k: "group", t: "Group" }, { k: "n", t: "Files", r: true }, { k: "built_at", t: "Built", sm: false },
        { k: "kb", t: "Index KB", r: true, f: function (v) { return H.num(v, 0); } }]);
    }
    h += "</div>";
    var sl = H.rows(d.slots);
    h += '<div class="card"><h2>Automation today (' + H.esc(d.today) + ")</h2>" + (sl.length ? LV.table(sl, [{ k: "slot", t: "Slot" },
      { k: "at", t: "Due" }, { k: "status", t: "", f: pill }, { k: "ran_at", t: "Ran" }, { k: "detail", t: "Detail" }]) :
      '<p class="muted small">No automation settings found.</p>') + "</div>";
    var runs = H.rows(d.runs).reverse();
    h += '<div class="card"><h2>Every step, newest first</h2>' + (runs.length ? LV.table(runs, [{ k: "tick_at", t: "When" },
      { k: "job", t: "Job", sm: false }, { k: "step", t: "Step" }, { k: "status", t: "", f: pill },
      { k: "seconds", t: "s", r: true, sm: false },
      { k: "detail", t: "Detail" }], { limit: 60 }) :
      '<p class="muted small">The automation has not run yet.</p>') + "</div>";
    var age = function (v, r) {
      var hrs = LV.hours(r.modified);
      if (!r.modified) return '<span class="muted">missing</span>';
      if (hrs == null) return "";
      var txt = hrs < 48 ? H.num(Math.max(0, hrs), 1) + " h" : H.num(hrs / 24, 0) + " d";
      return '<span class="' + (hrs > 26 ? "warn" : "") + '">' + txt + "</span>";
    };
    h += '<div class="card"><h2>Inputs</h2>' + LV.table(H.rows(d.inputs), [{ k: "label", t: "File" },
      { k: "modified", t: "Updated", sm: false },
      { k: "age_hours", t: "Age", r: true, f: age },
      { k: "note", t: "Note" }]) + "</div>";
    var site = H.rows(d.site).reverse();
    if (site.length) {
      h += '<div class="card"><h2>Site builds</h2>' + LV.table(site, [{ k: "built_at", t: "When" }, { k: "status", t: "", f: function (v) {
        return '<span class="pill ' + (v === "ok" ? "ok" : v === "failed" ? "bad" : "") + '">' + H.esc(v) + "</span>";
      } }, { k: "seconds", t: "s", r: true, sm: false }, { k: "detail", t: "Detail" }], { limit: 20 }) + "</div>";
    }
    h += '<div id="st-news"></div>';
    h += '<div class="card" id="st-phone"><h2>Phone check</h2><p class="muted small">Checking this phone&hellip;</p></div>';
    h += '<div class="card small muted">' + (/^[a-z0-9_]+$/.test(String(d.credit || "")) ? H.label(d.credit) : H.esc(d.credit)) + "</div>";
    el.innerHTML = h + "</div>";
    LV.bind(el);
    var q = function (sel) { return el.querySelector(sel); };
    // What's new ("sys/changelog": {as_of, entries: [{date, name, items}]}), newest first
    var news = H.data("sys/changelog").then(function (c) {
      var es = c && (Array.isArray(c) ? c : c.entries);
      if (!Array.isArray(es) || !es.length) return;
      es = es.map(function (e, i) { return { e: e || {}, i: i }; }).sort(function (a, b) {
        var x = String(a.e.date || ""), y = String(b.e.date || ""); return x < y ? 1 : x > y ? -1 : a.i - b.i;
      }).slice(0, 5);
      q("#st-news").innerHTML = '<div class="card"><h2>What\'s new</h2>' + es.map(function (o) {
        var e = o.e, items = e.items || e.lines || [];
        if (!Array.isArray(items)) items = [items];
        return '<div class="small"><b>' + H.esc(e.date || "") + " " + H.esc(e.name || e.title || "") + "</b></div>" +
          (items.length ? '<ul class="small news">' + items.map(function (t) { return "<li>" + H.esc(t) + "</li>"; }).join("") +
            "</ul>" : "");
      }).join("") + "</div>";
    }, function () { /* no changelog: no card */ });
    // Phone check (HUB.phone: facts about this phone; the Blob worker is started for real under the CSP)
    var yn = function (v, good) {
      var s = v === true ? "yes" : v === false ? "no" : "unknown";
      return '<span class="' + (v === good ? "good" : v === !good ? "warn" : "muted") + '">' + s + "</span>";
    };
    var why = function (s) { return s ? ' <span class="muted">' + H.esc(s) + "</span>" : ""; };
    var phone = H.phone().then(function (f) {
      var rs = [
        ["Opened from the Home Screen", yn(f.standalone, true) +
          (f.standalone ? "" : ' <span class="muted">(a Safari tab may forget the key after 7 days)</span>')],
        ["Storage kept (persisted)", yn(f.persisted, true)],
        ["iOS version", f.ios ? H.esc(f.ios) : '<span class="muted">not an iPhone or iPad</span>'],
        ["DecompressionStream", yn(f.decompression, true)],
        ["Worker", yn(f.worker, true)],
        ["Blob worker starts", yn(f.blob_worker.ok, true) + why(f.blob_worker.why)],
        ["Blob script runs", yn(f.blob_script.ok, true) + why(f.blob_script.why)],
        ["crypto.subtle", yn(f.subtle, true)],
        ["Unlock time", f.unlock_ms == null ? '<span class="muted">not this session</span>' : H.esc(f.unlock_ms + " ms")],
        ["Open time (stored key)", f.open_ms == null ? '<span class="muted">not this session</span>' : H.esc(f.open_ms + " ms")],
        ["Key stored on this phone", yn(f.key_stored, true)]
      ];
      var bench = VIEWS.sim ? '<p class="small"><a href="#sim/bench">Phone speed test</a> (runs the simulator here and times it)</p>' : "";
      q("#st-phone").innerHTML = "<h2>Phone check</h2><div class=\"tablewrap\"><table class=\"phone\"><tbody>" +
        rs.map(function (r) {
          return "<tr><td>" + H.esc(r[0]) + "</td><td>" + r[1] + "</td></tr>";
        }).join("") + "</tbody></table></div>" + bench +
        '<p class="small"><button class="btn small" data-act="debug">Copy debug info</button> ' +
        '<span class="muted" data-out="debug"></span></p>' +
        '<p class="muted small">Debug info is the build time, the bundle file names and these phone facts: no data rows.</p>';
      var b = q('[data-act="debug"]'), out = q('[data-out="debug"]');
      // The text is made synchronously (H.debugTextNow: this check's phone facts) and handed to the clipboard inside
      // the tap itself: iOS Safari refuses a copy that comes after a wait. When the copy is refused, a text box shows it.
      b.onclick = function () {
        var t = H.debugTextNow();
        var shown = function () {
          out.textContent = "Select and copy:";
          var ta = document.createElement("textarea"); ta.className = "debug"; ta.readOnly = true; ta.value = t;
          var old = q("textarea.debug"); if (old) old.parentNode.removeChild(old);
          b.parentNode.parentNode.appendChild(ta); ta.focus(); ta.select();
        };
        var p = null;
        try { p = navigator.clipboard && navigator.clipboard.writeText ? navigator.clipboard.writeText(t) : null; } catch (e) { p = null; }
        if (p && p.then) p.then(function () { out.textContent = "Copied."; }, shown); else shown();
      };
    }, function (e) {
      q("#st-phone").innerHTML = '<h2>Phone check</h2><p class="small bad">The check failed: ' + H.esc((e && e.message) || e) + "</p>";
    });
    return Promise.all([news, phone]);
  });
} };
;
// view_today.js -- Today (package LV2). The newest slip's BET and HELD games come first and are never paged away or
// hidden by a chip (each BET card shows the slip's own time); logged bets of the day next; then the other games, 30 at
// a time, filtered by the chips. Below: the day's K props (paper), tomorrow, yesterday's bets and finals. Before the
// season: the opening weekend from PEAR's 2027 schedule (facts only, credited) and what starts when.
// Every BET card carries data-bet = "event_id|side|bet_line|price|stake|book" (the test reconciles it with the slip).
VIEWS.today = { tab: { label: "Today", order: 10 }, render: function (el) {
  var H = HUB, STEP = 30;
  return H.data("today").then(function (d) {
    if (!d) { el.innerHTML = '<div class="card muted">Today is not built yet.</div>'; return; }
    var games = d.games || [], filt = H.store.get("lv.todayFilter", "lines"), shown = STEP, extra = {};
    if (filt !== "lines" && filt !== "all") filt = "lines";
    var dash = "\u2013", dot = " \u00b7 ";
    function isBet(g) { return !!(g.rule && g.rule.bet); }
    function isHeld(g) { return !!(g.rule && g.rule.listed && !g.rule.bet); }
    function pinned(g) { return isBet(g) || isHeld(g) || !!g.my; }
    function betKey(g) {
      var r = g.rule; return [g.event_id, r.side, r.bet_line, r.price, r.stake, r.book].map(LV.key).join("|");
    }
    function heldKey(g) { var r = g.rule; return [g.event_id, r.side, r.bet_line, r.held].map(LV.key).join("|"); }
    function slipTime(at) { return at ? "slip " + H.timeCT(at) + " CT" : "slip time unknown"; }
    function day(s) { return H.esc(H.dayCT(s + "T17:00:00Z")); }
    function resCell(v) {
      return v ? '<b class="' + (v === "W" ? "good" : v === "L" ? "bad" : "") + '">' + H.esc(v) + "</b>" : "";
    }
    function gameCell(v, r) { return H.esc(r.away) + (r.neutral ? " vs " : " @ ") + H.esc(r.home); }
    function timeCell(v, r) { return r.start ? H.esc(H.timeCT(r.start)) : H.esc(r.time || ""); }
    function confCell(v) { return v ? "yes" : ""; }
    function credit() { return '<p class="small muted">' + H.label(d.credit) + "</p>"; }
    function paged(id, rs, n0) { var n = extra[id] || n0; return { rows: rs.slice(0, n), btn: LV.more(id, rs.length, n, n0) }; }
    function lineBlock(g) {
      return '<div class="lineup"><div><span>Total</span>' + H.num(g.line, 1) + "</div><div><span>Over / under</span>" +
        H.odds(g.over) + " / " + H.odds(g.under) + "</div><div><span>Fair (rule)</span>" + H.num(g.fair, 2) +
        ' <span class="' + (Math.abs(g.gap) >= 1 ? "warn" : "muted") + '">' + H.sgn(g.gap) + "</span></div>" +
        "<div><span>Weather</span>" + (g.temp_f == null ? dash : H.num(g.temp_f, 0) + "\u00b0F " + H.num(g.wind_mph, 0) + " mph") +
        "</div><div><span>Books</span>" + H.num(g.books, 0) + "</div><div><span>Line seen</span>" +
        (g.seen_at ? H.esc(H.timeCT(g.seen_at)) : dash) + "</div></div>";
    }
    function ruleBlock(g) {
      var r = g.rule, at = '<span class="lv-slipat">' + H.esc(slipTime(r.at)) + "</span>";
      if (isBet(g)) return '<div class="rule"><span class="pill bet">BET' + (r.id != null ? " #" + H.esc(r.id) : "") + "</span> " +
        H.esc(String(r.side).toUpperCase()) + " " + H.num(r.bet_line, 1) + " " + H.odds(r.price) + " at " + H.esc(r.book) +
        dot + "EV " + H.pct(r.ev) + dot + H.money(r.stake) +
        '<div class="muted small">good to ' + H.odds(r.good_to) + " there" + dot + at + "</div></div>";
      if (isHeld(g)) return '<div class="rule"><span class="pill held">HELD</span> ' + H.esc(String(r.side).toUpperCase()) + " " +
        H.num(r.bet_line, 1) + " \u2014 " + H.esc(String(r.held || "").replace(/_/g, " ")) +
        '<div class="muted small">' + at + "</div></div>";
      return "";
    }
    function myBlock(my) {
      var res = my.placed ? (my.result_got || "") : (my.result || "");
      return '<div class="rule">' + (my.placed ? '<span class="pill ok">PLACED</span> ' + H.esc(my.book_got) + " " +
        H.odds(my.price_got) + dot + H.money(my.stake_got) : '<span class="pill">logged #' + H.esc(my.id) + "</span> not placed") +
        (res ? dot + resCell(res) + " " + H.money(my.placed ? my.profit_got : my.profit) : "") +
        (my.close_line != null ? ' <span class="muted small">close ' + H.num(my.close_line, 1) + "</span>" : "") + "</div>";
    }
    function game(g) {
      var live = g.state === "in", fin = g.state === "post";
      var rk = function (x) { return x ? '<span class="rank">' + H.esc(x) + "</span>" : ""; };
      var score = (live || fin) && g.away_score != null ?
        ' <span class="score">' + H.num(g.away_score, 0) + "\u2013" + H.num(g.home_score, 0) + "</span>" : "";
      var when = live ? '<span class="pill live">' + H.esc(g.detail || "LIVE") + "</span>" :
        fin ? '<span class="pill">' + H.esc(g.detail || "Final") + "</span>" : (g.start ? H.esc(H.timeCT(g.start)) + " CT" : "");
      var attr = ' data-key="' + H.esc(g.key) + '"', c = "card game lv-game";
      if (isBet(g)) { attr += ' data-bet="' + H.esc(betKey(g)) + '"'; c += " lv-bet"; }
      else if (isHeld(g)) { attr += ' data-held="' + H.esc(heldKey(g)) + '"'; c += " lv-held"; }
      if (g.my) attr += ' data-led="' + H.esc(LV.key(g.my.id)) + '"';
      var s = '<div class="' + c + '"' + attr + '><div class="row"><span class="teams grow">' + rk(g.away_rank) +
        H.esc(g.away) + (g.neutral ? " vs " : " @ ") + rk(g.home_rank) + H.esc(g.home) + score + "</span>" +
        '<span class="small">' + when + "</span></div>";
      var where = [g.venue, g.indoor ? "indoor" : null, g.neutral ? "neutral site" : null].filter(Boolean).map(H.esc).join(dot);
      if (where || g.tv) s += '<div class="muted small">' + where + (g.tv ? (where ? dot : "") + H.esc(g.tv) : "") + "</div>";
      if (g.line != null) s += lineBlock(g);
      if (g.line_missing) s += '<div class="lv-flag small"><span class="pill warn">line row missing</span> ' +
        "the games log has no row for this game: the numbers above are the slip's own</div>";
      else if (g.line_date) s += '<div class="lv-flag small muted">line row dated ' + H.esc(g.line_date) + "</div>";
      if (g.rule) s += ruleBlock(g);
      if (g.my) s += myBlock(g.my);
      return s + "</div>";
    }
    function header() {
      var nl = games.filter(function (g) { return g.line != null; }).length, sl = d.slip, ls = d.last_slip, lg = d.ledger || {};
      var h = '<div class="card"><div class="row"><b class="grow">' + day(d.day) + (d.replay ? " (replay)" : "") +
        '</b><span class="small muted">' + nl + " with a total" + dot + (d.n_bet || 0) + " BET" + dot + (d.n_held || 0) +
        " HELD</span></div>";
      if (sl) {
        h += '<div class="small">Slip ' + H.esc(H.timeCT(sl.time)) + " CT" +
          (sl.n_files > 1 ? " (newest of " + sl.n_files + " today)" : "") +
          (sl.skipped && sl.skipped.length ? ' <span class="warn">(the newest slip file could not be read or was still ' +
            "being written; this is the one before)</span>" : "") +
          (sl.n_line_missing ? ' <span class="warn">' + sl.n_line_missing + " without a line row</span>" : "") + "</div>";
        // a guard: the slip's own BET count must equal the BET cards drawn (b_today.R makes a card for every slip row)
        if (sl.n_bet != null && Number(sl.n_bet) !== Number(d.n_bet || 0)) h += '<div class="small bad lv-guard">The slip lists ' +
          H.esc(sl.n_bet) + " BET rows but this page shows " + H.esc(d.n_bet || 0) + ": check the slip itself.</div>";
      } else {
        h += '<div class="small muted">No slip for this day yet' + (ls ? "; the newest is from " + day(ls.date) +
          (ls.time ? " " + H.esc(H.timeCT(ls.time)) + " CT" : "") : "") + ".</div>";
      }
      h += '<div class="small muted">Lines seen ' + (d.lines_as_of ? H.esc(H.timeCT(d.lines_as_of)) + " CT" : dash) + "</div>";
      if (lg.error) h += '<div class="small bad">The ledger could not be read (' + H.esc(lg.error) +
        "): your logged bets are not shown.</div>";
      if (d.klog_unreadable) h += '<div class="small bad lv-kbad">The K props log could not be read (being rewritten, or ' +
        "damaged): K props are not shown.</div>";
      if (lg.open_earlier) h += '<div class="small warn">' + lg.open_earlier + (lg.open_earlier === 1 ? " bet" : " bets") +
        ' from earlier days not graded yet (<a href="#bets">Bets</a>).</div>';
      // diamond_sim's estimate note (b_today.R .ds_estimate): no estimate before the first in-season build, then the label
      var e = d.estimate;
      if (e && e.note) h += '<div class="small ' + (e.early ? "warn" : "muted") + '">' + H.esc(e.note) + "</div>";
      return h + "</div>";
    }
    function preseason(p) {
      var days = H.rows(p.days), first = days.length ? days[0] : null;
      var slots = [].concat(p.slip_times || []).map(function (t) { return H.esc(H.timeCT(p.start + " " + t)); }).join(", ");
      var h = '<div class="card lv-pre"><h2>The season starts ' + day(p.start) + "</h2>" + '<div class="small">' +
        (p.days_to_go === 1 ? "1 day" : p.days_to_go + " days") + " to go" + dot + p.n_season + " games on PEAR's 2027 schedule" +
        '</div><p class="small">' + H.label(p.label) + '</p><h3>What starts when</h3><ul class="lv-when small">' +
        "<li><b>" + day(p.start) + "</b> Opening day" + (first ? ": " + first.n + " games" : "") +
        (slots ? "; slips at " + slots + " CT" : "") + "</li>" +
        "<li><b>" + day(p.first_build) + "</b> diamond_sim's first in-season build (planned)</li>" +
        "<li><b>" + day(p.label_ends) + "</b> the early-season label ends: " + H.label(p.early_line) + "</li>" +
        "<li>" + H.label(p.kprop) + "</li></ul><h3>Opening weekend</h3>";
      var sel = extra.preDay || (first && first.date), wk = H.rows(p.weekend).filter(function (r) { return r.date === sel; });
      h += '<div class="chips">' + days.map(function (x) {
        return '<button data-lv-day="' + H.esc(x.date) + '" class="' + (x.date === sel ? "on" : "") + '">' + day(x.date) +
          " (" + x.n + ")</button>";
      }).join("") + "</div>";
      var pg = paged("pre", wk, STEP);
      h += LV.table(pg.rows, [{ k: "time", t: "Time" }, { k: "away", t: "Game", f: gameCell },
        { k: "conf", t: "Conf.", sm: false, f: confCell }]) + pg.btn;
      return h + credit() + "</div>";
    }
    function sideCell(v, r) {
      if (r.paper) return '<span class="pill warn">paper</span>';
      return r.bet ? '<span class="pill bet">BET</span> ' + H.esc(v) + " " + H.money(r.stake) : "";
    }
    function kprops(k) {
      var rs = H.rows(k.rows); if (!rs.length) return "";
      var paper = rs.some(function (r) { return r.paper; });
      return '<div class="card"><h2>K props today (' + rs.length + ")</h2>" +
        (paper ? '<p class="small">' + H.label(k.label) + "</p>" : "") +
        LV.table(rs, [{ k: "pitcher", t: "Pitcher" },
          { k: "team", t: "Game", f: function (v, r) { return H.esc(r.team) + (r.neutral || r.home ? " vs " : " at ") + H.esc(r.opp); } },
          { k: "line", t: "K", r: true, f: function (v) { return H.num(v, 1); } },
          { k: "over", t: "Over", r: true, sm: false, f: function (v) { return H.odds(v); } },
          { k: "under", t: "Under", r: true, sm: false, f: function (v) { return H.odds(v); } },
          { k: "side", t: "", f: sideCell },
          { k: "actual_k", t: "Got", r: true, f: function (v) { return v == null ? "" : H.num(v, 0); } },
          { k: "result", t: "", f: resCell }]) + "</div>";
    }
    function tomorrow(t) {
      var rs = H.rows(t && t.games); if (!rs.length) return "";
      var pg = paged("tom", rs, STEP), cols = [{ k: "start", t: "Time", f: timeCell }, { k: "away", t: "Game", f: gameCell }];
      if (t.src === "lines") cols.push({ k: "line", t: "Total", r: true, f: function (v) { return H.num(v, 1); } });
      return '<div class="card"><h2>Tomorrow' + dot + day(t.day) + " (" + rs.length + ")</h2>" + LV.table(pg.rows, cols) +
        pg.btn + (t.src === "pear" ? credit() : "") + "</div>";
    }
    function yesterday(y) {
      y = y || {}; var yb = H.rows(y.bets), yf = H.rows(y.finals), h = "";
      if (!yb.length && !yf.length) return "";
      h += '<div class="card"><h2>Yesterday' + dot + day(y.day) + "</h2>";
      if (yb.length) h += "<h3>Your bets</h3>" + LV.table(yb, [{ k: "id", t: "#", sm: false }, { k: "away", t: "Game", f: gameCell },
        { k: "side", t: "Bet", f: function (v, r) {
          return H.esc(String(v).toUpperCase() + " " + H.num(r.bet_line, 1)) + " " + H.odds(r.price);
        } },
        { k: "book", t: "Book" }, { k: "actual", t: "Final", r: true }, { k: "result", t: "", f: resCell },
        { k: "profit", t: "$", r: true, f: function (v) { return H.money(v); } }]);
      if (yf.length) {
        var pg = paged("fin", yf, STEP);
        h += "<h3>Finals (" + yf.length + ")</h3>" + LV.table(pg.rows, [{ k: "away", t: "Game", f: gameCell },
          { k: "away_score", t: "Score", r: true, f: function (v, r) {
            return H.num(r.away_score, 0) + "\u2013" + H.num(r.home_score, 0);
          } },
          { k: "detail", t: "", sm: false }]) + pg.btn;
      }
      return h + "</div>";
    }
    function chips(nl, n) {
      return '<div class="chips">' + [["lines", "With a total (" + nl + ")"], ["all", "All games (" + n + ")"]].map(function (c) {
        return '<button data-f="' + c[0] + '" class="' + (filt === c[0] ? "on" : "") + '">' + c[1] + "</button>";
      }).join("") + "</div>";
    }
    function draw() {
      var pin = games.filter(pinned), rest = games.filter(function (g) { return !pinned(g); });
      var bets = pin.filter(isBet), held = pin.filter(isHeld), mine = pin.filter(function (g) { return !isBet(g) && !isHeld(g); });
      var nl = rest.filter(function (g) { return g.line != null; }).length;
      var pool = filt === "all" ? rest : rest.filter(function (g) { return g.line != null; });
      var h = '<div class="lv">' + H.freshness("today", d, "day") + header();
      if (d.preseason) h += preseason(d.preseason);
      if (bets.length || held.length) h += '<div class="lv-sec">The slip: ' + bets.length + " BET" + dot + held.length + " HELD</div>" +
        bets.map(game).join("") + held.map(game).join("");
      if (mine.length) h += '<div class="lv-sec">Your logged bets</div>' + mine.map(game).join("");
      if (rest.length) {
        h += '<div class="lv-sec">Other games</div>' + chips(nl, rest.length);
        h += pool.length ? pool.slice(0, shown).map(game).join("") + LV.more("games", pool.length, shown, STEP) :
          '<div class="card muted small">No other game has a total yet: totals go up a few hours before first pitch.</div>';
      } else if (!pin.length && !d.preseason) {
        h += '<div class="card muted">No games for this day' + (d.schedule ? " with a line yet." : ".") + "</div>";
      }
      var sc = H.rows(d.schedule);
      if (sc.length) {
        var pg = paged("sched", sc, STEP);
        h += '<div class="card"><h2>The day\'s schedule (' + sc.length + ")</h2>" + LV.table(pg.rows, [{ k: "time", t: "Time" },
          { k: "away", t: "Game", f: gameCell }, { k: "conf", t: "Conf.", sm: false, f: confCell }]) + pg.btn + credit() + "</div>";
      }
      if (d.kprops) h += kprops(d.kprops);
      h += tomorrow(d.tomorrow) + yesterday(d.yesterday) + "</div>";
      el.innerHTML = h;
      LV.bind(el);
      Array.prototype.forEach.call(el.querySelectorAll(".chips button[data-f]"), function (b) {
        b.onclick = function () { filt = b.getAttribute("data-f"); H.store.set("lv.todayFilter", filt); shown = STEP; draw(); };
      });
      Array.prototype.forEach.call(el.querySelectorAll("button[data-lv-day]"), function (b) {
        b.onclick = function () { extra.preDay = b.getAttribute("data-lv-day"); extra.pre = 0; draw(); };
      });
      Array.prototype.forEach.call(el.querySelectorAll("button[data-lv-more]"), function (b) {
        b.onclick = function () {
          var id = b.getAttribute("data-lv-more");
          if (id === "games") shown += STEP; else extra[id] = (extra[id] || STEP) + STEP;
          draw();
        };
      });
    }
    draw();
  });
} };
