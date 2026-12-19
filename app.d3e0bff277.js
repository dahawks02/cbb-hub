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
// lib_se_core.js -- shared helpers of the season pages (package SE; view_season.js uses them). No label text lives
// here: pages carry label KEYS in their data and HUB.label resolves them (R/labels.R). ASCII only (\u escapes).
//   SE.prefix(year)          the logical-name prefix of a season ("a26" for 2026, "s27" for 2027)
//   SE.table(host, rows, cols, opt)   a sortable table drawn into host at once; tap a column title to sort
//   SE.rec(w, l, t)          "35-20" or "35-20-1";  SE.avg(.312) ".312";  SE.dateLong / SE.dateShort
//   SE.teamLink / SE.dayLink / SE.dot   links and the team colour dot (every data string escaped)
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

  // ---- the sortable table ----
  // cols: [{k: key, t: title, f: function (value, row) -> HTML (default: the escaped value), r: right-align,
  //         s: function (row) -> sort value (default: row[k]), d: 1 ascending first | -1 descending first,
  //         c: extra class of the cells}]
  // opt: {sort: key, dir: 1 | -1, store: HUB.store key (the sort is remembered on this phone), cls: table class,
  //       empty: HTML when there are no rows, rowCls: function (row) -> class}
  // Returns {setRows(rows), sortBy(key)}. Nulls sort last either way; equal values keep the rows' own order.
  function table(host, rows, cols, opt) {
    opt = opt || {};
    var data = rows || [], st = { k: opt.sort || null, dir: opt.dir === -1 ? -1 : 1 };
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
      order().forEach(function (i) {
        var r = data[i], rc = opt.rowCls ? opt.rowCls(r) : "";
        h += "<tr" + (rc ? ' class="' + H.esc(rc) + '"' : "") + ">";
        cols.forEach(function (c) {
          var v = c.f ? c.f(r[c.k], r) : H.esc(r[c.k] == null ? "" : r[c.k]);
          h += '<td class="' + (c.r ? "r " : "") + (c.c || "") + '">' + (v == null ? "" : v) + "</td>";
        });
        h += "</tr>";
      });
      host.innerHTML = h + "</tbody></table>";
    }
    function sortBy(k) {
      var c = colOf(k); if (!c) return;
      if (st.k === k) st.dir = -st.dir; else { st.k = k; st.dir = c.d === -1 ? -1 : 1; }
      if (opt.store) H.store.set(opt.store, { k: st.k, dir: st.dir });
      draw();
    }
    host.addEventListener("click", function (e) {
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
    DASH: DASH, DOT: DOT };
})();
;
// view_bets.js -- Bets: the market-check gate, the record (the rule at listed prices, and real money), closing-line
// moves, open bets, the latest results and which books carry lines. All of it read from cbb_slip's own files.
VIEWS.bets = { tab: { label: "Bets", order: 50 }, render: function (el) {
  var H = HUB;
  return H.data("bets").then(function (d) {
    if (!d) { el.innerHTML = '<div class="card muted">Bets are not built yet.</div>'; return; }
    var h = H.freshness("bets", d), gate = H.rows(d.gate), g = gate.length ? gate[gate.length - 1] : null;
    h += '<div class="card"><h2>The gate (market check)</h2>';
    if (g) {
      var stop = /STOP/.test(g.verdict || ""), okk = /unpriced/.test(g.verdict || "");
      h += '<div class="row"><span class="pill ' + (stop ? "bad" : okk ? "ok" : "warn") + '">' + (stop ? "STOP" : okk ? "GO" : "WAIT") + '</span><span class="grow">' + H.esc(g.verdict) + "</span></div>" +
        '<div class="kv" style="margin-top:8px"><div><b>' + H.num(g.w, 2) + "</b><span>weather missed (1 = all)</span></div><div><b>" + H.num(g.w_t, 1) + "</b><span>t</span></div>" +
        "<div><b>" + H.num(g.n_weather, 0) + "</b><span>games with a forecast</span></div><div><b>" + H.pct(g.rule_roi) + "</b><span>rule at the close (" + H.num(g.rule_n, 0) + ")</span></div></div>" +
        '<div class="small muted" style="margin-top:6px">Checked ' + H.esc(g.run_at) + " · season " + H.esc(g.season) + "</div>";
      if (gate.length > 2) h += '<h3>Weather number over time</h3>' + H.sparkline(gate.map(function (x) { return x.w == null ? 0 : x.w; }));
    } else h += '<p class="muted small">No reading yet: the morning run writes one each day in season.</p>';
    h += "</div>";
    if (!d.has_ledger) { el.innerHTML = h + '<div class="card muted">No bets logged yet. The first slip of the season logs them.</div>'; return; }
    var rec = function (r, title) { return r ? '<div><b>' + r.w + "-" + r.l + "-" + r.p + (r.v ? " (" + r.v + " void)" : "") + "</b><span>" + title + "</span></div>" +
      "<div><b>" + H.money(r.profit) + "</b><span>profit on " + H.money(r.staked) + "</span></div><div><b>" + H.pct(r.roi) + "</b><span>ROI</span></div>" : ""; };
    h += '<div class="card"><h2>Record</h2><div class="kv">' + rec(d.real, "real money") + "</div>" +
      '<h3>The rule at listed prices</h3><div class="kv">' + rec(d.record, "all listed bets") + "<div><b>" + H.pct(d.record.flat_roi) + "</b><span>flat 1-unit ROI</span></div></div>";
    var bs = d.by_side || {};
    h += '<div class="small muted" style="margin-top:6px">' + Object.keys(bs).map(function (s) { var r = bs[s]; return H.esc(s) + "s " + r.w + "-" + r.l + "-" + r.p + " (" + H.pct(r.flat_roi) + " flat)"; }).join(" · ") + "</div>";
    var cv = H.rows(d.curve); if (cv.length > 1) h += "<h3>Units, the rule (flat)</h3>" + H.sparkline(cv.map(function (x) { return x.units; }));
    if (d.close) h += '<h3>Closing line</h3><div class="small">The market moved toward your bets by <b>' + H.sgn(d.close.move, 2) + " runs</b> on average (" + d.close.toward + " toward, " +
      d.close.against + " against, " + d.close.none + " no move); shopping added " + H.sgn(d.close.shop, 2) + " runs. This is not the gate: the close ignores weather too.</div>";
    h += "</div>";
    var cols = [{ k: "id", t: "#" }, { k: "date", t: "Date" }, { k: "away", t: "Game", f: function (v, r) { return H.esc(r.away + " @ " + r.home); } },
      { k: "side", t: "Bet", f: function (v, r) { return H.esc(String(v).toUpperCase() + " " + r.bet_line) + " " + H.odds(r.price); } }, { k: "book", t: "Book" },
      { k: "stake", t: "$", r: true, f: function (v) { return H.money(v); } }, { k: "placed", t: "Placed", f: function (v, r) { return v === "y" ? H.esc(r.book_got) + " " + H.odds(r.price_got) : ""; } }];
    var open = H.rows(d.open); h += '<div class="card"><h2>Open bets (' + open.length + ")</h2>" + (open.length ? H.table(open, cols.concat([{ k: "close_line", t: "Close", r: true }]), { sort: "date" }) : '<p class="muted small">None.</p>') + "</div>";
    var rec2 = H.rows(d.recent).reverse();
    h += '<div class="card"><h2>Latest results</h2>' + H.table(rec2, cols.concat([{ k: "actual", t: "Final", r: true }, { k: "innings", t: "Inn", r: true },
      { k: "result", t: "", f: function (v) { return '<b class="' + (v === "W" ? "good" : v === "L" ? "bad" : "") + '">' + H.esc(v) + "</b>"; } },
      { k: "profit", t: "Rule $", r: true, f: function (v) { return H.money(v); } }, { k: "profit_got", t: "Real $", r: true, f: function (v, r) { return r.placed === "y" ? H.money(v) : ""; } }]), { limit: 60 }) + "</div>";
    var bm = d.by_month || {}; h += '<div class="card"><h2>By month</h2>' + H.table(Object.keys(bm).map(function (m) { var r = bm[m]; return { m: m, rec: r.w + "-" + r.l + "-" + r.p, flat: r.flat_roi, profit: r.profit }; }),
      [{ k: "m", t: "Month" }, { k: "rec", t: "W-L-P" }, { k: "flat", t: "Flat ROI", r: true, f: function (v) { return H.pct(v); } }, { k: "profit", t: "Rule $", r: true, f: function (v) { return H.money(v); } }]) + "</div>";
    var books = H.rows(d.books); if (books.length) h += '<div class="card"><h2>Books with college totals (last 14 days)</h2>' + H.table(books, [{ k: "book", t: "Book" },
      { k: "share", t: "Share of games", r: true, f: function (v) { return Math.round(100 * v) + "%"; } }, { k: "pulls", t: "Pulls", r: true }], { sort: "share" }) + "</div>";
    el.innerHTML = h;
  });
} };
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
// view_season.js -- the season pages (package SE1: the 2026 archive). Routes:
//   #season/2026                 rankings (tap a column title to sort; a box to find a team)
//   #season/2026/team/<slug>     a team: record, rating over the season, schedule and results, roster
//   #season/2026/day             the game days;   #season/2026/day/<date>   one day (previous / next day)
//   #season/2026/standings       conference standings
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

  function render(host, arg) {
    var p = String(arg || "").split("/"), year = p[0] || "2026", sub = p[1] || "", rest = p.slice(2).join("/");
    var pre = S.prefix(year), el = document.createElement("div");
    el.className = "se"; host.innerHTML = ""; host.appendChild(el);      // season.css styles inside .se only
    if (!pre) { el.innerHTML = msg("There is no season " + year + " here."); return; }
    if (sub === "") return rankings(el, year, pre);
    if (sub === "team") return team(el, year, pre, rest);
    if (sub === "day") return rest ? day(el, year, pre, rest) : days(el, year, pre);
    if (sub === "standings") return standings(el, year, pre);
    el.innerHTML = nav(year, null) + msg("There is no such page.");
  }

  // ---- rankings ----
  function rankings(el, year, pre) {
    var name = pre + "/teams";
    return H.data(name).then(function (d) {
      if (!d) { el.innerHTML = notBuilt(year, "", "rankings"); return; }
      var rows = H.rows(d.teams);
      el.innerHTML = head(year, "", name, d) + card("<h2>" + H.esc(year) + " final rankings</h2>" +
        '<p class="small muted">Rk and Rating: diamond_sim\'s final team rating. Record: every ' + H.esc(year) +
        " game (through " + H.esc(S.dateShort(d.games_through)) + "). Park: park factor (1.00 = average). " +
        "Tap a column title to sort.</p>" +
        '<input type="search" class="se-find" id="se-find" placeholder="Find a team or conference" autocomplete="off" ' +
        'aria-label="Find a team or conference"><p class="small muted se-count" id="se-count"></p>' +
        '<div class="tablewrap se-tw" id="se-rank"></div>') + foot(d);
      var t = S.table(el.querySelector("#se-rank"), rows, [
        { k: "rank", t: "Rk", r: true, f: S.whole },
        { k: "team", t: "Team", c: "se-name", f: function (v, r) { return S.dot(r.color) + S.teamLink(year, v, r.slug); } },
        { k: "w", t: "W-L", d: -1, s: function (r) { return S.wpct(r.w, r.l); }, f: function (v, r) { return S.rec(r.w, r.l, r.t); } },
        { k: "rating", t: "Rating", r: true, d: -1, f: function (v) { return S.fix(v, 2); } },
        { k: "park", t: "Park", r: true, d: -1, f: function (v) { return S.fix(v, 2); } },
        { k: "conf", t: "Conf", c: "se-wrap" }
      ], { sort: "rank", dir: 1, cls: "se-rankings" });
      var cnt = el.querySelector("#se-count"), box = el.querySelector("#se-find");
      var show = function (n) { cnt.textContent = n === rows.length ? rows.length + " teams" : n + " of " + rows.length + " teams"; };
      show(rows.length);
      box.addEventListener("input", function () {
        var q = box.value.trim().toLowerCase();
        var f = q ? rows.filter(function (r) {
          return String(r.team || "").toLowerCase().indexOf(q) >= 0 || String(r.conf || "").toLowerCase().indexOf(q) >= 0;
        }) : rows;
        t.setRows(f); show(f.length);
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
      var hc = [
        { k: "name", t: "Player", c: "se-name" }, { k: "pos", t: "Pos" }, { k: "cls", t: "Cl" }, { k: "bt", t: "B/T" },
        { k: "pa", t: "PA", r: true, d: -1, f: S.whole }, { k: "avg", t: "AVG", r: true, d: -1, f: S.avg },
        { k: "obp", t: "OBP", r: true, d: -1, f: S.avg }, { k: "slg", t: "SLG", r: true, d: -1, f: S.avg },
        { k: "hr", t: "HR", r: true, d: -1, f: S.whole }, { k: "sb", t: "SB", r: true, d: -1, f: S.whole }];
      var pc = [
        { k: "name", t: "Player", c: "se-name" }, { k: "role", t: "Role" }, { k: "cls", t: "Cl" }, { k: "th", t: "T" },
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
  function day(el, year, pre, date) {
    if (!S.isDate(date)) { el.innerHTML = nav(year, "day") + msg("There is no such day."); return; }
    var name = pre + "/day/" + date;
    return H.data(name).then(function (d) {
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
        '<div id="se-games"></div><p class="small muted">Model: diamond_sim\'s pregame favorite and its win % ' +
        "(its as-of model). Upset: the favorite lost.</p>") + foot(d);
      el.innerHTML = h;
      var host = el.querySelector("#se-games");
      var draw = function () {
        var list = only ? games.filter(function (g) { return g.up === true; }) : games;
        host.innerHTML = list.length ? list.map(function (g) { return gameRow(year, g); }).join("") :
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
  function gameRow(year, g) {
    var played = g.away_r != null && g.home_r != null, aw = played && g.away_r > g.home_r, hw = played && g.home_r > g.away_r;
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
      "</div>";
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
// each input is, the site builds, what is new, and a check of this phone (with "Copy debug info").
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
    var h = H.freshness("status", d);
    var ix = H.index() || {}, files = ix.files || {}, subs = ix.subs || {}, fl = ix.flags || {};
    var bad = Object.keys(files).filter(function (k) { return files[k].status !== "ok"; });
    // Build problems (the root index's flags): a page file that did not load, a lock left behind, the engine paused
    var le = Array.isArray(fl.load_errors) ? fl.load_errors : [], sl0 = Array.isArray(fl.stale_locks) ? fl.stale_locks : [];
    var eng = fl.engine || {};
    if (le.length || sl0.length || eng.status === "paused") {
      h += '<div class="card err-card"><h2>Build problems</h2>';
      if (eng.status === "paused") h += '<p class="small"><b>The engine is paused</b>' + (eng.reason ? ": " + H.esc(eng.reason) : "") + ".</p>";
      if (le.length) {
        h += '<p class="small"><b>' + le.length + (le.length === 1 ? " page file" : " page files") +
          " did not load</b> (the last good copy is shown):</p>" +
          H.table(le.map(function (x) { return { file: x && x.file, error: x && x.error }; }),
            [{ k: "file", t: "File" }, { k: "error", t: "Error" }]);
      }
      if (sl0.length) {
        h += '<p class="small"><b>Locks left behind</b>:</p><ul class="small">' +
          sl0.map(function (x) { return "<li>" + H.esc(x) + "</li>"; }).join("") + "</ul>";
      }
      h += "</div>";
    }
    h += '<div class="card"><h2>This site</h2><div class="small">Built ' + H.esc(ix.built_at) + " (" + H.esc(H.ago(ix.built_at)) + ")" +
      (bad.length ? ' \u00b7 <span class="bad">not current: ' + H.esc(bad.join(", ")) + "</span>" : " \u00b7 every page current") + "</div>" +
      H.table(Object.keys(files).map(function (k) {
        var f = files[k]; return { page: k, as_of: f.as_of, status: f.status, kb: f.bytes / 1024, error: f.error };
      }), [{ k: "page", t: "Page" }, { k: "as_of", t: "Data as of" }, { k: "status", t: "", f: okPill },
        { k: "kb", t: "KB", r: true, f: function (v) { return H.num(v, 0); } }, { k: "error", t: "Error" }]);
    var sk = Object.keys(subs);
    if (sk.length) {
      h += "<h3>Page groups</h3>" + H.table(sk.map(function (p) {
        var s = subs[p] || {}; return { group: p + "/", n: s.n, built_at: s.built_at, kb: s.bytes / 1024 };
      }), [{ k: "group", t: "Group" }, { k: "n", t: "Files", r: true }, { k: "built_at", t: "Built" },
        { k: "kb", t: "Index KB", r: true, f: function (v) { return H.num(v, 0); } }]);
    }
    h += "</div>";
    var sl = H.rows(d.slots);
    h += '<div class="card"><h2>Automation today (' + H.esc(d.today) + ")</h2>" + (sl.length ? H.table(sl, [{ k: "slot", t: "Slot" },
      { k: "at", t: "Due" }, { k: "status", t: "", f: pill }, { k: "ran_at", t: "Ran" }, { k: "detail", t: "Detail" }]) :
      '<p class="muted small">No automation settings found.</p>') + "</div>";
    var runs = H.rows(d.runs).reverse();
    h += '<div class="card"><h2>Every step, newest first</h2>' + (runs.length ? H.table(runs, [{ k: "tick_at", t: "When" },
      { k: "job", t: "Job" }, { k: "step", t: "Step" }, { k: "status", t: "", f: pill }, { k: "seconds", t: "s", r: true },
      { k: "detail", t: "Detail" }], { limit: 60 }) :
      '<p class="muted small">The automation has not run yet.</p>') + "</div>";
    h += '<div class="card"><h2>Inputs</h2>' + H.table(H.rows(d.inputs), [{ k: "label", t: "File" }, { k: "modified", t: "Updated" },
      { k: "age_hours", t: "Age (h)", r: true, f: function (v) {
        return v == null ? '<span class="muted">missing</span>' : '<span class="' + (v > 26 ? "warn" : "") + '">' + H.num(v, 1) + "</span>";
      } },
      { k: "note", t: "Note" }]) + "</div>";
    var site = H.rows(d.site).reverse();
    if (site.length) {
      h += '<div class="card"><h2>Site builds</h2>' + H.table(site, [{ k: "built_at", t: "When" }, { k: "status", t: "", f: function (v) {
        return '<span class="pill ' + (v === "ok" ? "ok" : v === "failed" ? "bad" : "") + '">' + H.esc(v) + "</span>";
      } }, { k: "seconds", t: "s", r: true }, { k: "detail", t: "Detail" }], { limit: 20 }) + "</div>";
    }
    h += '<div id="st-news"></div>';
    h += '<div class="card" id="st-phone"><h2>Phone check</h2><p class="muted small">Checking this phone&hellip;</p></div>';
    h += '<div class="card small muted">' + H.esc(d.credit) + "</div>";
    el.innerHTML = h;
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
          (items.length ? '<ul class="small news">' + items.map(function (t) { return "<li>" + H.esc(t) + "</li>"; }).join("") + "</ul>" : "");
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
      q("#st-phone").innerHTML = "<h2>Phone check</h2><table class=\"phone\"><tbody>" + rs.map(function (r) {
        return "<tr><td>" + H.esc(r[0]) + "</td><td>" + r[1] + "</td></tr>";
      }).join("") + "</tbody></table>" + bench +
        '<p class="small"><button class="btn small" data-act="debug">Copy debug info</button> <span class="muted" data-out="debug"></span></p>' +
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
// view_today.js -- Today: every game of the day, its line, cbb_slip's fair total and rule status, your bet, the score.
VIEWS.today = { tab: { label: "Today", order: 10 }, render: function (el) {
  var H = HUB;
  return H.data("today").then(function (d) {
    if (!d) { el.innerHTML = '<div class="card muted">Today is not built yet.</div>'; return; }
    var games = d.games || [];
    var filt = (sessionStorage.getItem("todayFilter")) || "lines";
    function card(g) {
      var live = g.state === "in", fin = g.state === "post";
      var rk = function (r) { return r ? '<span class="rank">' + r + "</span>" : ""; };
      var score = (live || fin) ? ' <span class="score">' + H.num(g.away_score, 0) + "–" + H.num(g.home_score, 0) + "</span>" : "";
      var when = live ? '<span class="pill live">' + H.esc(g.detail || "LIVE") + "</span>" : fin ? '<span class="pill">' + H.esc(g.detail || "Final") + "</span>" : H.timeCT(g.start) + " CT";
      var where = [g.venue, g.indoor ? "indoor" : null, g.neutral ? "neutral site" : null].filter(Boolean).join(" · ");
      var s = '<div class="card game"><div class="row"><span class="teams grow">' + rk(g.away_rank) + H.esc(g.away) + " @ " + rk(g.home_rank) + H.esc(g.home) + score + "</span>" +
        '<span class="small">' + when + "</span></div>";
      if (where || g.tv) s += '<div class="muted small">' + H.esc(where) + (g.tv ? " · " + H.esc(g.tv) : "") + "</div>";
      if (g.line != null) {
        s += '<div class="lineup"><div><span>Total</span>' + H.num(g.line, 1) + '</div><div><span>Over / under</span>' + H.odds(g.over) + " / " + H.odds(g.under) + "</div>" +
          "<div><span>Fair (rule)</span>" + H.num(g.fair, 2) + ' <span class="' + (Math.abs(g.gap) >= 1 ? "warn" : "muted") + '">' + H.sgn(g.gap) + "</span></div>" +
          "<div><span>Weather</span>" + (g.temp_f == null ? "–" : H.num(g.temp_f, 0) + "°F " + H.num(g.wind_mph, 0) + " mph") + "</div>" +
          "<div><span>Books</span>" + H.num(g.books, 0) + "</div><div><span>Line seen</span>" + H.timeCT(g.seen_at) + "</div></div>";
      }
      var r = g.rule, my = g.my;
      if (r && r.bet) s += '<div class="rule"><span class="pill bet">BET' + (r.id != null ? " #" + r.id : "") + "</span> " + H.esc(String(r.side).toUpperCase()) + " " + H.num(r.bet_line, 1) + " " +
        H.odds(r.price) + " at " + H.esc(r.book) + " · EV " + H.pct(r.ev) + " · " + H.money(r.stake) + '<div class="muted small">good to ' + H.odds(r.good_to) + " there</div></div>";
      else if (r && r.listed) s += '<div class="rule"><span class="pill held">HELD</span> ' + H.esc(String(r.side).toUpperCase()) + " " + H.num(r.bet_line, 1) + " — " + H.esc((r.held || "").replace(/_/g, " ")) + "</div>";
      if (my) {
        var res = my.placed ? (my.result_got || "") : (my.result || "");
        s += '<div class="rule">' + (my.placed ? '<span class="pill ok">PLACED</span> ' + H.esc(my.book_got) + " " + H.odds(my.price_got) + " · " + H.money(my.stake_got)
                                              : '<span class="pill">not placed</span>') +
          (res ? ' · <b class="' + (res === "W" ? "good" : res === "L" ? "bad" : "") + '">' + H.esc(res) + "</b> " + H.money(my.placed ? my.profit_got : my.profit) : "") +
          (my.close_line != null ? ' <span class="muted small">close ' + H.num(my.close_line, 1) + "</span>" : "") + "</div>";
      }
      return s + "</div>";
    }
    function draw() {
      var shown = games.filter(function (g) { return filt === "all" ? true : filt === "bets" ? (g.my || (g.rule && (g.rule.bet || g.rule.listed))) : g.line != null; });
      shown.sort(function (a, b) { return String(a.start).localeCompare(String(b.start)); });
      var nb = games.filter(function (g) { return g.rule && g.rule.bet; }).length, nl = games.filter(function (g) { return g.line != null; }).length;
      // diamond_sim's estimate note (b_today.R .ds_estimate): "no estimate until the first in-season build", or the weeks 1-3 label
      var est = d.estimate && d.estimate.note ? '<div class="small ' + (d.estimate.early ? "warn" : "muted") + '">' + H.esc(d.estimate.note) + "</div>" : "";
      var h = H.freshness("today", d, "day") + '<div class="card"><div class="row"><b class="grow">' + H.dayCT(d.day + "T17:00:00Z") + (d.replay ? " (replay)" : "") + "</b>" +
        '<span class="small muted">' + nl + " with a total · " + nb + " bets</span></div>" +
        '<div class="small muted">Lines seen ' + (d.lines_as_of ? H.timeCT(d.lines_as_of) + " CT" : "–") + " · slip " + (d.slip_as_of ? H.ago(d.slip_as_of) : "–") + "</div>" + est + "</div>" +
        '<div class="chips">' + [["lines", "With a total"], ["bets", "Bets & held"], ["all", "All games"]].map(function (c) {
          return '<button data-f="' + c[0] + '" class="' + (filt === c[0] ? "on" : "") + '">' + c[1] + "</button>"; }).join("") + "</div>";
      h += shown.length ? shown.map(card).join("") : '<div class="card muted">No games here yet' + (filt === "lines" ? ": totals go up a few hours before first pitch." : ".") + "</div>";
      var y = d.yesterday || {}, yb = H.rows(y.bets);
      if (yb.length) h += '<div class="card"><h2>Yesterday\'s bets (' + H.esc(y.day) + ")</h2>" + H.table(yb, [
        { k: "id", t: "#" }, { k: "away", t: "Game", f: function (v, r) { return H.esc(r.away + " @ " + r.home); } },
        { k: "side", t: "Bet", f: function (v, r) { return H.esc(String(v).toUpperCase() + " " + r.bet_line) + " " + H.odds(r.price); } },
        { k: "actual", t: "Final", r: true }, { k: "result", t: "", f: function (v) { return v ? '<b class="' + (v === "W" ? "good" : v === "L" ? "bad" : "") + '">' + H.esc(v) + "</b>" : ""; } },
        { k: "profit", t: "$", r: true, f: function (v) { return H.money(v); } }]) + "</div>";
      el.innerHTML = h;
      el.querySelectorAll(".chips button").forEach(function (b) { b.onclick = function () { filt = b.getAttribute("data-f"); sessionStorage.setItem("todayFilter", filt); draw(); }; });
    }
    draw();
  });
} };
