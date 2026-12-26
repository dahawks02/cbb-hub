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
// Network: this site's own files only, with two exceptions: ESPN's public scoreboard (https://site.api.espn.com: live
// scores on Today every 60 s while the page is visible, and the Status check when tapped; simple GETs only, written
// at the fetch in web/js/lib_lv_espn.js, LV3) and, for images only, ESPN's image server (https://a.espncdn.com: team
// logos, UX3); the CSP in index.html allows no other host. VIEWS.<name>.parent(arg) (optional, UX3): the route Back
// opens when this session has no earlier page. ASCII only: other characters are written as \u escapes.
// Offline (round 3, package SW): on https: with flags.sw = true, web/sw.js keeps the last copy on the phone; the index
// read decides the "Offline: showing the last copy" note, and the index is read again when the app comes back.
var VIEWS = {};
var HUB = (function () {
  "use strict";
  var DB = "cbbhub", STORE = "keys", TZ = "America/Chicago";
  var state = {
    keys: null, params: null, index: null, subs: {}, subLoads: {}, cache: {}, labels: null, labelsFile: null,
    started: false, seq: 0, phase: "boot", t0: Date.now(), bootTimer: null, lastIndexAt: 0,
    unlockMs: null, openMs: null, keyStored: null, persisted: null, persistAsked: false,
    offline: false, swDone: "", swOn: null, swErr: "", swReg: null, swSynced: null, swTimer: null, swUpdAt: 0,
    swKilled: false, swSeen: {}, pruned: null, errors: [], note: "", phoneP: null, phoneF: null, view: null, rebuilt: null,
    visP: null
  };
  function now() { return Date.now(); }
  function own(o, k) { return !!o && typeof o === "object" && k != null && Object.prototype.hasOwnProperty.call(o, k); }
  function $(id) { return typeof document !== "undefined" && document.getElementById ? document.getElementById(id) : null; }

  // Script errors are kept for "Copy debug info" on Status (messages only, never data)
  if (typeof window !== "undefined" && window.addEventListener) {
    window.addEventListener("error", function (e) {
      var t = e && e.target, src = t && (t.src || t.href);
      if (t && /(^|\s)tlogo-img(\s|$)/.test(String(t.className || ""))) return;   // a team logo: the badge shows (UX3)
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
  // The service worker (web/sw.js) marks a copy it answered without the network with the header X-Hub-Offline: 1
  // (only index.html, crypto.json, d/index.bin and the icons can be such copies); meta.offline reports it.
  function offlineCopy(r) { return !!(r && r.headers && r.headers.get && r.headers.get("X-Hub-Offline") === "1"); }
  function getBin(path, fresh, meta) {
    return fetch(path + (fresh ? "?t=" + now() : ""), { cache: fresh ? "no-store" : "default" }).then(function (r) {
      if (!r.ok) throw fail("fetch", "HTTP " + r.status + " for " + path, r.status);
      if (meta) meta.offline = offlineCopy(r);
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
  // The root index, always from the network (no-store); a copy the service worker kept is used only offline, and
  // then the page says so ("Offline: showing the last copy"). Each read decides that banner afresh.
  // UNL-1: a kept copy that does not decrypt (MAC) says so in its error (e.offline), for the Unlock screen.
  function loadIndex() {
    var meta = {};
    return getBin("d/index.bin", true, meta).then(function (b) {
      return decrypt(b, "index").catch(function (e) { if (meta.offline) e.offline = true; throw e; });
    }).then(function (ix) {
      ix = normIndex(ix);
      Object.keys(state.subs).forEach(function (p) {
        var e = ix.subs[p]; if (!e || e.file !== state.subs[p].file) delete state.subs[p];
      });
      state.index = ix; state.lastIndexAt = now();
      setOffline(!!meta.offline);
      swCheck(ix);
      if (!meta.offline) swSoon(4000);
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
      state.cache[name] = { file: file, json: json }; state.swSeen[name] = 1; return json;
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
  // UNL-1 (SETTLED S19.7): every Unlock tap reads crypto.json again before it derives the key, so a passphrase change
  // while the Unlock screen is open never tests the passphrase against the old salt. no-store and a cache-busting
  // query, as boot() reads it: web/sw.js answers crypto.json from the network first and its kept copy only when the
  // network fails, marked X-Hub-Offline: 1. -> {params, old}; old = true when the params are not known to be the
  // site's current ones: the worker's kept copy, or the copy boot() read when crypto.json cannot be read now (no
  // connection, an HTTP error, not readable). Never rejects.
  function unlockParams() {
    var boot = { params: state.params, old: true };
    return fetch("crypto.json?t=" + now(), { cache: "no-store" }).then(function (r) {
      if (!r.ok) return boot;
      var old = offlineCopy(r);
      return r.json().then(function (p) { return p && typeof p === "object" ? { params: p, old: old } : boot; },
        function () { return boot; });
    }, function () { return boot; });
  }
  // The passphrase -> the keys (with the crypto.json just read) -> the root index (a Promise). A failure after a
  // crypto.json that is not known to be current carries e.old = true (unlockMsg). state.unlockMs times the key and the
  // index read as before (the crypto.json read is not in it).
  function unlockTry(pw) {
    var old = false, t = 0;
    return unlockParams().then(function (c) {
      state.params = c.params; old = c.old; t = now();
      return HubCrypto.deriveKeys(pw, c.params);
    }).catch(function (e) { throw fail("crypto", "this browser could not derive the key (" + reason(e) + ")"); })
      .then(function (k) { state.keys = k; return loadIndex(); })
      .then(function () { state.unlockMs = now() - t; }, function (e) {
        if (old && e && typeof e === "object") e.old = true;
        throw e;
      });
  }
  // The Unlock screen's message after a failed tap. A MAC on a copy that is not known to be current (e.old: the
  // crypto.json used; e.offline: the root index was the worker's kept copy) is an old copy, never a wrong passphrase.
  var OLD_COPY = "This is an old offline copy of the site. Connect to the internet and try again.";
  function unlockMsg(e) {
    if (isMac(e)) return e && (e.old || e.offline) ? OLD_COPY : "That passphrase does not open this site.";
    if (e && e.kind === "crypto") return "Could not unlock: " + reason(e);
    return "Could not load the site (" + reason(e) + "). Check the connection and tap Unlock again.";
  }
  function showUnlock(msg) {
    stopBootTimer(); setPhase("unlock"); hideBack();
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
      unlockTry(pw).then(function () {
        return idbPut("k", { salt: state.params.salt, enc: state.keys.enc, mac: state.keys.mac });
      })
        .then(function (ok) { state.keyStored = !!ok; start(); })
        .catch(function (e) { state.keys = null; showUnlock(unlockMsg(e)); });
    };
    $("go").onclick = go;
    $("pw").onkeydown = function (e) { if (e.key === "Enter") go(); };
    emit("hub:state", { phase: "unlock" });
  }
  // With a stored key, the root index failed for a reason other than a wrong key (MAC). A fetch failure (D3: offline,
  // HTTP 5xx / 404) offers Retry only and never mentions the passphrase. Any other failure (an unreadable index, or a
  // stored key this browser can no longer use) offers Retry AND typing the passphrase again (that clears the key).
  function showRetry(e) {
    stopBootTimer(); setPhase("retry"); hideBack();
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

  // ---- service worker (web/sw.js, package SW of round 3): the phone keeps the last copy for offline use ----
  // Registered only on https: and only when the root index says flags.sw = true (the build shipped the worker): a
  // file:// preview, the test harness (file://) and http: never register and never touch a registration. With
  // flags.sw = false the hub's own registration and caches are removed (the kill switch; hub_sw_off() in hub.R also
  // ships a sw.js that removes itself). The CSP's worker-src has 'self' for it (S7 M3).
  // The kill switch removes only the hub's OWN registration: one whose scope lies under this page's folder (the same
  // host also serves other GitHub Pages sites, e.g. https://<user>.github.io/<other repo>/, and their workers stay);
  // the worker's caches are named "cbbhub:<this folder's path>:..." and only those are deleted.
  function baseOf(href) { return String(href || "").split("#")[0].split("?")[0].replace(/[^\/]*$/, ""); }
  function swMine(scope, href) { var b = baseOf(href); return !!b && String(scope || "").indexOf(b) === 0; }
  function swApi() {
    if (typeof navigator === "undefined" || typeof location === "undefined" || location.protocol !== "https:") return null;
    var sw = navigator.serviceWorker; return sw && typeof sw.register === "function" ? sw : null;
  }
  function swCacheMine(n) { return String(n).indexOf("cbbhub:" + location.pathname.replace(/[^\/]*$/, "") + ":") === 0; }
  function swClear() {      // the worker's caches (the kill switch: no copy stays behind)
    var c = typeof caches !== "undefined" ? caches : null;
    if (!c || !c.keys) return Promise.resolve(0);
    return c.keys().then(function (ks) {
      var mine = ks.filter(swCacheMine);
      return Promise.all(mine.map(function (k) { return c.delete(k); })).then(function () { return mine.length; });
    });
  }
  function swOff(sw) {
    var g = sw.getRegistrations ? sw.getRegistrations() : Promise.resolve([]);
    return g.then(function (rs) {
      return Promise.all((rs || []).filter(function (r) { return r && swMine(r.scope, location.href); })
        .map(function (r) { return r.unregister(); }));
    }).then(swClear).then(function () { state.swOn = false; state.swReg = null; }, function (e) {
      state.swOn = false; state.swErr = reason(e);
    });
  }
  // once per page load for each flag value (a build that turns the worker off while the page is open still counts)
  function swCheck(ix) {
    var sw = swApi(), want = ix.flags.sw === true ? "on" : ix.flags.sw === false ? "off" : "";
    if (!sw || !want || state.swDone === want) return;
    state.swDone = want;
    if (want === "off") { swOff(sw); return; }
    sw.register("sw.js", { scope: "./", updateViaCache: "none" }).then(function (reg) {
      state.swOn = true; state.swErr = ""; state.swReg = reg || null;
    }, function (e) { state.swOn = false; state.swErr = reason(e); });
  }
  // back in the app: ask the browser to look for a new sw.js now (a kill switch then reaches the phone at once)
  function swUpdate() {
    var r = state.swReg;
    if (!r || typeof r.update !== "function" || now() - state.swUpdAt < 60000) return;
    state.swUpdAt = now();
    try { Promise.resolve(r.update()).then(null, function () {}); } catch (e) { /* offline */ }
  }
  // After an index read from the network (and when the worker takes over the page): tell the worker the files of the
  // current build. It deletes the others and fetches the ones it lacks of the root names and of the names this page
  // opened (offline, the Home Screen icon then shows those pages). Once per build per page load.
  function swSoon(ms) {
    var sw = swApi();
    if (!sw || !sw.controller || !state.index || state.index.flags.sw !== true) return;
    if (state.swTimer) clearTimeout(state.swTimer);
    state.swTimer = setTimeout(function () { state.swTimer = null; swSync(); }, ms);
  }
  function swFile(o, f) { if (typeof f === "string" && /^[0-9a-f]{40}\.bin$/.test(f)) o[f] = 1; }
  function swSync() {
    var sw = swApi(), ix = state.index;
    if (!sw || !sw.controller || !ix || ix.flags.sw !== true || state.offline || state.swSynced === ix.built_at)
      return Promise.resolve(false);
    var subs = Object.keys(ix.subs).sort();
    return Promise.all(subs.map(loadSub)).then(function (js) {
      if (state.index !== ix || state.offline || !sw.controller) return false;   // a newer index: its own sync follows
      var keep = {}, warm = {};
      Object.keys(ix.files).forEach(function (n) { var f = ix.files[n] && ix.files[n].file; swFile(keep, f); swFile(warm, f); });
      subs.forEach(function (p, i) {
        swFile(keep, ix.subs[p].file); swFile(warm, ix.subs[p].file);
        var s = js[i] && js[i].files ? js[i].files : {};
        Object.keys(s).forEach(function (n) { var f = s[n] && s[n].file; swFile(keep, f); if (own(state.swSeen, n)) swFile(warm, f); });
      });
      var k = Object.keys(keep); if (!k.length) return false;
      sw.controller.postMessage({ type: "prune", v: 1, built_at: ix.built_at, keep: k, warm: Object.keys(warm) });
      state.swSynced = ix.built_at; return true;
    }, function () { return false; });      // a sub-index that did not load: no prune this time
  }
  // the kill switch's worker reloads the page itself; where it cannot, it asks (at most once a minute per tab)
  function swKilled() {
    state.swOn = false; state.swReg = null;
    if (state.swKilled || state.phase === "unlock") return;
    state.swKilled = true;
    var k = "cbbhub.swkill", t = 0;
    try { t = +sessionStorage.getItem(k) || 0; } catch (e) { t = 0; }
    if (now() - t < 60000) return;
    try { sessionStorage.setItem(k, String(now())); } catch (e) { /* private browsing */ }
    hardReload();
  }
  function onSwMessage(e) {   // the prune hook: the service worker reports the old copies it removed
    var m = (e && e.data) || {};
    if (m.type === "pruned") {
      state.pruned = { files: +m.files || 0, bytes: +m.bytes || 0, warmed: +m.warmed || 0, built_at: String(m.built_at || ""), at: now() };
      notes();
    }
    if (m.type === "offline") setOffline(!!m.on);
    if (m.type === "killed") swKilled();
  }
  if (typeof navigator !== "undefined" && navigator.serviceWorker && navigator.serviceWorker.addEventListener) {
    navigator.serviceWorker.addEventListener("message", onSwMessage);
    navigator.serviceWorker.addEventListener("controllerchange", function () { swSoon(1500); });
  }
  function setOffline(on) { if (state.offline !== on) { state.offline = on; notes(); } }

  // ---- Back (UX3): the pages seen in this session, kept in sessionStorage "cbbhub.nav" = {stack: [{h, y}], cur} ----
  // h = a route without "#" (at most 300 characters), y = the scroll position when it was left; the stack keeps 30.
  // navStep(state, ev) is pure (HUB.navStep, unit tests): ev = {to, from, y, back, up}.
  //   the first page of the session, or ev without from (a redraw: start, Refresh, Try again)  -> cur = to
  //   (a tap or the browser's back: cur = from first, the left page's real hash)
  //   to == cur                                     -> nothing
  //   ev.back, or to == the stack's top             -> pop; restore = its y (our Back, the browser's or Android's back)
  //   ev.up (Back with an empty stack: the parent)  -> cur = to, nothing pushed
  //   otherwise (a tap on a link or a tab)          -> push {h: from, y}; cur = to
  // from = the left page's real hash (the hashchange event's oldURL: it carries Sim's and Game Day's replaceState
  // edits); y = the scroll position read before route() scrolls to the top.
  var NAV_KEY = "cbbhub.nav", NAV_CAP = 30, nav = null, navPending = null, navView = null, navParentSet = null;
  function navClean(s) {
    var st = [], cur = null, ok = function (h) { return typeof h === "string" && h.length <= 300; };
    if (s && typeof s === "object") {
      if (Array.isArray(s.stack)) s.stack.forEach(function (x) {
        if (x && ok(x.h)) st.push({ h: x.h, y: Math.max(0, Math.round(+x.y || 0)) });
      });
      if (ok(s.cur)) cur = s.cur;
    }
    return { stack: st.slice(-NAV_CAP), cur: cur };
  }
  function navStep(s0, ev) {
    var s = navClean(s0), e = ev || {}, to = String(e.to == null ? "" : e.to).slice(0, 300);
    var top = s.stack.length ? s.stack[s.stack.length - 1] : null;
    if (s.cur === null || (e.from == null && !e.back && !e.up)) return { state: { stack: s.stack, cur: to }, restore: null };
    // the left page's real hash wins over cur: Sim and Game Day rewrite theirs by replaceState (no hashchange), so a
    // tap on that view's own tab (to == the stale cur) must still push the page that was shown
    if (e.from != null && !e.back && !e.up) s.cur = String(e.from).slice(0, 300);
    if (to === s.cur) return { state: s, restore: null };
    if (top && (e.back || top.h === to)) return { state: { stack: s.stack.slice(0, -1), cur: to }, restore: top.y };
    if (e.up) return { state: { stack: s.stack, cur: to }, restore: null };
    var from = String(e.from).slice(0, 300), y = Math.max(0, Math.round(+e.y || 0));
    var st = from === to ? s.stack : s.stack.concat([{ h: from, y: y }]);
    return { state: { stack: st.slice(-NAV_CAP), cur: to }, restore: null };
  }
  function navRead() {
    if (nav) return nav;
    var s = null;
    try { s = JSON.parse(window.sessionStorage.getItem(NAV_KEY) || "null"); } catch (e) { s = null; }
    nav = navClean(s);
    return nav;
  }
  function navWrite() { try { window.sessionStorage.setItem(NAV_KEY, JSON.stringify(nav)); } catch (e) { /* memory only */ } }
  function curHash() { return String(location.hash || "").replace(/^#/, "").slice(0, 300); }
  function scrollNow() { return Math.max(0, Math.round(window.scrollY || window.pageYOffset || 0)); }
  // the route Back opens with an empty stack: HUB.parentIs (set by the page while it draws; a page that sets it from a
  // callback checks first that it is still the page shown), else
  // VIEWS[name].parent(arg), else the view's tab when the route has an argument; null: none
  function navParent() {
    var p = navParentSet;
    if (p == null && navView && own(VIEWS, navView.name)) {
      var v = VIEWS[navView.name];
      if (typeof v.parent === "function") { try { p = v.parent(navView.arg); } catch (e) { p = null; } }
      else if (navView.arg) {
        var t = tabs().filter(function (x) { return x.name === navView.name; })[0]; p = t ? t.href : null;
      }
    }
    p = typeof p === "string" ? p.replace(/^#/, "") : null;
    return p !== null && p !== curHash() ? p : null;
  }
  function navShow() {
    var b = $("back"); if (!b) return;
    var s = navRead(), cur = curHash();
    b.hidden = !(s.stack.some(function (x) { return x.h !== cur; }) || navParent() !== null);
  }
  // called by route(): one step for the page about to draw; returns the scroll position to restore (or null)
  function navOnRoute(ev, name, arg) {
    var r = navStep(navRead(), { to: curHash(), from: ev && ev.from, y: ev && ev.y, back: ev && ev.back, up: ev && ev.up });
    nav = r.state; navWrite();
    navView = { name: name, arg: arg }; navParentSet = null;
    navShow();
    return r.restore;
  }
  function parentIs(h) {
    navParentSet = typeof h === "string" && h.length <= 300 ? h.replace(/^#/, "") : null;
    navShow();
  }
  function navBack() {
    var s = navRead(), cur = curHash();
    while (s.stack.length && s.stack[s.stack.length - 1].h === cur) s.stack.pop();   // no hashchange would fire
    if (s.stack.length) {
      navPending = { back: true, t: now() }; location.hash = "#" + s.stack[s.stack.length - 1].h; return;
    }
    var p = navParent();
    if (p !== null) {
      navPending = { up: true, t: now() };
      try { location.replace("#" + p); } catch (e) { location.hash = "#" + p; }
    } else navShow();
  }
  function onHash(e) {
    var p = navPending && now() - navPending.t < 3000 ? navPending : null, old = e && e.oldURL ? String(e.oldURL) : null;
    navPending = null;
    var i = old === null ? -1 : old.indexOf("#");
    route({ nav: { from: old === null ? (navRead().cur || "") : (i < 0 ? "" : old.slice(i + 1)), y: scrollNow(),
                   back: !!(p && p.back), up: !!(p && p.up) } });
  }
  function navScroll(y) {
    var go = function () { try { window.scrollTo(0, y); } catch (e) { /* no window */ } };
    if (typeof requestAnimationFrame === "function") requestAnimationFrame(go); else setTimeout(go, 0);
  }
  function ensureBack() {
    if (typeof document === "undefined" || !document.querySelector || $("back")) return;
    var bar = document.querySelector("#top .bar"); if (!bar) return;
    var b = document.createElement("button");
    b.id = "back"; b.type = "button"; b.className = "backbtn"; b.hidden = true;
    b.setAttribute("aria-label", "Back to the previous page"); b.textContent = "\u2039 Back";
    b.addEventListener("click", navBack);
    bar.insertBefore(b, bar.firstChild);
  }
  function hideBack() { var b = $("back"); if (b) b.hidden = true; }
  try { if (typeof history !== "undefined" && "scrollRestoration" in history) history.scrollRestoration = "manual"; }
  catch (e) { /* kept */ }

  // ---- team logos (UX3): the phone loads ESPN's logo image at view time; nothing is stored or published by us ----
  // The map logos/teams (R/lib_a26.R logo_teams) = {v: 1, mode: "espn" | "test" | "off", t: {slug: {i, a, c, b}}}:
  // i = ESPN's logo id (absent when off), a = abbreviation, c / b = badge colour / text colour (#rrggbb). HUB.logo.html
  // gives an <img> (espn: ESPN's image server, the dark logo in dark mode; test: data: images only, an even id loads,
  // an odd id is broken), else the badge (40 px: the abbreviation on the team colour) or, at 20 px, the colour dot.
  // One capture listener turns a failed image into the next try: the dark logo -> the light one -> the badge.
  var LOGO = { map: null, p: null, ix: null }, LOGO_HOST = "https://a.espncdn.com/combiner/i?img=/i/teamlogos/ncaa/";
  var LOGO_OK = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=";
  var LOGO_BAD = "data:image/png;base64,AA==";
  // the badge / dot colours when the map has none (#rrggbb), built from "#" + digits so that no string literal reads
  // as a '#<route>' link to tests/test_contract.R's route-root scan
  var LOGO_C = { dot: "#" + "64748b", bg: "#" + "475569", fg: "#" + "ffffff", ink: "#" + "000000" };
  function hex6(c, d) { return /^#[0-9a-fA-F]{6}$/.test(String(c || "")) ? String(c) : d; }
  // WCAG 2 contrast of two #rrggbb colours; the badge text colour is b only when it reads on c (>= 4.5:1, the bar for
  // 12.5 px bold text), else white or black, whichever contrasts more (one of them always reaches 4.58:1). The build
  // (R/lib_a26.R logo_ink) ships readable pairs already; this covers the page's own colour (no map) too.
  function logoLum(h) {
    var v = [1, 3, 5].map(function (i) {
      var x = parseInt(h.substr(i, 2), 16) / 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2];
  }
  function logoContrast(a, b) { var x = logoLum(a), y = logoLum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); }
  function logoInk(c, b) {
    if (logoContrast(c, b) >= 4.5) return b;
    return logoContrast(c, LOGO_C.fg) >= logoContrast(c, LOGO_C.ink) ? LOGO_C.fg : LOGO_C.ink;
  }
  function darkMode() {
    try { return !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches); } catch (e) { return false; }
  }
  function logoUse(m) {
    LOGO.map = m && typeof m === "object" && m.v === 1 && m.t && typeof m.t === "object" ? m : null;
    return LOGO.map;
  }
  // the map is read once per index (a Refresh or a new build reads it again); a failed or empty read is not kept, so
  // the next page tries again
  function logoLoad() {
    var ix = state.index;
    if (!LOGO.p || LOGO.ix !== ix) {
      LOGO.ix = ix;
      var p = Promise.resolve(ix ? data("logos/teams") : null).then(logoUse, function () { return logoUse(null); })
        .then(function (m) { if (!m && LOGO.p === p) LOGO.p = null; return m; });
      LOGO.p = p;
    }
    return LOGO.p;
  }
  function logoUrl(mode, id, dark) {
    if (mode === "test") return dark || id % 2 ? LOGO_BAD : LOGO_OK;
    return LOGO_HOST + (dark ? "500-dark/" : "500/") + id + ".png&h=80&w=80";
  }
  function logoBadge(z, a, c, b) {
    if (z < 40) return '<span class="tlogo-dot" style="background:' + hex6(c, LOGO_C.dot) + '"></span>';
    var bg = hex6(c, LOGO_C.bg);
    return '<span class="tlogo tlogo-40 tbadge" style="background:' + bg + ";color:" + logoInk(bg, hex6(b, LOGO_C.fg)) +
      '" aria-hidden="true">' + esc(String(a || "").slice(0, 5)) + "</span>";
  }
  function logoHtml(slug, team, size, color) {
    var m = LOGO.map, e = m && own(m.t, slug) && m.t[slug] && typeof m.t[slug] === "object" ? m.t[slug] : null;
    var z = +size >= 30 ? 40 : 20, nm = String(team == null ? "" : team);
    var a = (e ? String(e.a || "") : nm.replace(/[^A-Za-z ]/g, "").split(/\s+/).map(function (w) { return w.charAt(0); }).join(""))
      .replace(/[^A-Za-z0-9&]/g, "").slice(0, 5).toUpperCase();
    var c = hex6(e && e.c, hex6(color, LOGO_C.bg)), b = hex6(e && e.b, LOGO_C.fg);
    var id = e && typeof e.i === "number" && isFinite(e.i) && e.i > 0 && e.i < 1e7 ? Math.round(e.i) : null;
    if (id === null || !(m.mode === "espn" || m.mode === "test")) return logoBadge(z, a, c, b);
    var dark = darkMode(), u = logoUrl(m.mode, id, false), src = dark ? logoUrl(m.mode, id, true) : u;
    return '<span class="tlogo tlogo-' + z + '" data-a="' + esc(a) + '" data-c="' + c + '" data-b="' + b + '" data-z="' + z + '"' +
      (dark ? ' data-u2="' + esc(u) + '"' : "") + '><img class="tlogo-img" src="' + esc(src) + '" width="' + z + '" height="' + z +
      '" alt="' + esc(nm + " logo") + '" loading="lazy" decoding="async" referrerpolicy="no-referrer"></span>';
  }
  function logoFailed(e) {
    var t = e && e.target;
    if (!t || t.tagName !== "IMG" || !/(^|\s)tlogo-img(\s|$)/.test(String(t.className || ""))) return;
    var sp = t.parentNode; if (!sp || !sp.getAttribute) return;
    var u2 = sp.getAttribute("data-u2");
    if (u2) { sp.removeAttribute("data-u2"); t.setAttribute("src", u2); return; }
    var w = document.createElement("span");
    w.innerHTML = logoBadge(+sp.getAttribute("data-z") || 20, sp.getAttribute("data-a"), sp.getAttribute("data-c"),
      sp.getAttribute("data-b"));
    if (w.firstChild && sp.parentNode) sp.parentNode.replaceChild(w.firstChild, sp);
  }
  if (typeof document !== "undefined" && document.addEventListener) document.addEventListener("error", logoFailed, true);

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
    // UX3: on a narrow phone the row may scroll sideways: the page's own tab is kept in view
    var a = $("tabs").querySelector("a.on");
    if (a && a.scrollIntoView) { try { a.scrollIntoView({ block: "nearest", inline: "nearest" }); } catch (e) { /* old browser */ } }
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
    var restore = navOnRoute(opt.nav, name, arg);     // UX3: Back's history step; a scroll position to restore or null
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
      if (ok && restore != null) navScroll(restore);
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
    loadIndex().then(function () { state.cache = {}; state.note = ""; header(); route({ keepScroll: true }); },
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
  // SIMOU m8: the phone follows each publish. An app left open (or on the Home Screen) since the morning reads the
  // root index again whenever it comes back to the front, at most every 15 s and one read at a time
  // (visibilitychange and pageshow often fire together), and at once when the connection comes back after an
  // offline read. The index read itself decides the offline banner (loadIndex).
  function onVisible() {
    if (document.visibilityState === "hidden" || !state.keys || !state.index || now() - state.lastIndexAt < 15000) return;
    if (state.visP) return;
    swUpdate();
    var before = state.index.built_at;
    var p = state.visP = loadIndex().then(function (ix) {
      state.note = ""; header();
      if (ix.built_at !== before) onRebuild(before, ix); else notes();
    }, function (e) { if (e && e.kind === "fetch") setOffline(true); header(); });
    var clr = function () { if (state.visP === p) state.visP = null; };
    p.then(clr, function (e) { clr(); throw e; });
    return p;
  }
  function onOnline() { if (state.offline) { state.lastIndexAt = 0; onVisible(); } }
  function start() {
    stopBootTimer();
    header();
    if (!state.started) {      // listeners are added once per page load, not again after Lock + unlock
      state.started = true;
      window.addEventListener("hashchange", onHash);     // UX3: the event carries the left page (Back's history)
      var b = $("refresh"); if (b) b.addEventListener("click", refresh);
      document.addEventListener("visibilitychange", onVisible);
      window.addEventListener("pageshow", function (e) { if (e && e.persisted) onVisible(); });
      window.addEventListener("online", onOnline);
    }
    persist();
    route();
  }
  function boot() {
    ensureBack();
    setPhase("boot"); startBootTimer(); state.t0 = now();
    fetch("crypto.json?t=" + now(), { cache: "no-store" }).then(function (r) {
      if (!r.ok) throw fail("fetch", "HTTP " + r.status + " for crypto.json", r.status);
      if (offlineCopy(r)) setOffline(true);      // the worker's last copy (the index read decides again)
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
        yn(state.swOn) + (state.swErr ? " (" + state.swErr + ")" : "") + ", controls this page " + yn(!!(swApi() && swApi().controller)) +
        (state.pruned ? ", pruned " + state.pruned.files + " files, fetched " + (state.pruned.warmed || 0) : ""),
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
      return { flag: state.index ? state.index.flags.sw : null, on: state.swOn, error: state.swErr, pruned: state.pruned,
        synced: state.swSynced, offline: state.offline };
    },
    // test hooks of the service-worker side (tests/sw/page.js drives them with stand-in navigator, location, caches)
    _sw: { check: swCheck, sync: swSync, killed: swKilled, visible: onVisible, online: onOnline, refresh: refresh, start: start,
      state: function () { return state; } },
    // test hooks of the Unlock tap (UNL-1; tests/lib/harness/unit_app.js drives them with stand-in fetch and HubCrypto)
    _unlock: { params: unlockParams, attempt: unlockTry, msg: unlockMsg },
    ct: { date: centralDate, parts: ctParts, offset: offsetMin, fromCentral: fromCentral, _rule: ruleParts, _intl: intlParts },
    loadLabels: loadLabels, now: now, version: 2,
    navStep: navStep, parentIs: parentIs, logo: { load: logoLoad, use: logoUse, html: logoHtml, url: logoUrl }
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
    // EN3 (REVIEW_R2b G1): before the first pitch one short line (the header names the matchup): long team names never
    // push Play ball below the first 548 px of a phone. A deliberate deviation from app.R:702 ("<away> at <home>. Press
    // Play ball."; REPORT_EN3 sec. 9, pinned by tests/gameday/node_gd.js): restoring it brings G1 back
    if (!last) return '<div class="gd-last" data-k="last">Ready. Press Play ball.</div>';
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
  // the season line (ui_helpers.R:118); SB only when the team file has the batter's season count (EN3: the export ships
  // batters.csv sb_season as sb; a batter without one ends at HR, never "- SB" or "NA SB", SETTLED S10 N5)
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
// lib_lv_espn.js -- live ESPN scores on Today and the Status check "ESPN scores reachable" (package LV3, SPEC M3.2).
// THE NETWORK EXCEPTION (the app.js header rule "this site's own files only" has this one exception for data):
// ESPN's public scoreboard,
//   GET https://site.api.espn.com/apis/site/v2/sports/baseball/college-baseball/scoreboard?dates=YYYYMMDD&limit=400
// sent ONLY as a simple request: method GET, no custom header, credentials "omit" (no cookie), referrerPolicy
// "no-referrer" (no page address), cache "no-store". ESPN answers a simple GET with Access-Control-Allow-Origin: *
// and refuses the OPTIONS preflight a custom header would trigger (orchestrator check, 2026-12-22). The request
// carries the date and the list size only: nothing of this site's data leaves the phone ("limit=400", as cbb_slip
// and the automation ask, so ESPN never cuts its own list short; LVT, SETTLED S15 R4: whatever the limit, ESPN lists
// about half of D1 games, so Today says how many it covers; the others keep the build's state, which has no score
// either: the builds read the same ESPN list, REVIEW_LVT I1). index.html's CSP allows connect-src
// https://site.api.espn.com and no other outside host. No DOM here (the Node tests run it on synthetic
// JSON):
//   LVE.url(day)                the scoreboard URL of a Central date "YYYY-MM-DD" (no date: ESPN's own today)
//   LVE.norm(s)                 the name normalizer, twin of R/io.R .norm (the keys of the encrypted live/espn_map)
//   LVE.parse(json, map)        ESPN's JSON -> {events: [{id, start, state, detail, inning, away, home, away_score,
//                               home_score, away_mapped, home_mapped, neutral}]}; throws on a shape it does not know
//   LVE.match(cards, events)    cards [{key, espn_id, away, home, start}] -> {card key: {ev, swap}} (R/b_today.R's
//                               rule: the ESPN id first; then the same teams either way round; then an unmapped ESPN
//                               name by its normalized start; each event used once; among several the nearest start)
//   LVE.fetchOnce(day, f, map)  one request (f: a fetch stand-in for tests) -> Promise of parse()'s result
//   LVE.poller(opt)             every 60 s while the page is visible, none while it is hidden; on an error it backs
//                               off (2, 4, 8, then 15 min); stops when opt.alive() turns false; opt.firstAt (ms):
//                               no request before it; opt.done(res) true after an answer: it stops (every game final);
//                               opt.until (ms; LVT, S15 R5): no request at or after it, the poller stops there
//   LVE.firstAt(cards, lead)    when to start: lead ms (default 15 min) before the earliest start of a card that is
//                               not final; 0 (at once) when such a card has no start time; null when every card is
//                               final (nothing to poll)
//   LVE.last()                  this page load's last outcome {ok, at, n | why} (or null)
// Every ESPN string reaches a page as text only (HUB.esc or textContent), never as markup.
var LVE = (function () {
  "use strict";
  var BASE = "https://site.api.espn.com/apis/site/v2/sports/baseball/college-baseball/scoreboard";
  var EVERY = 60000, BACK = [120000, 240000, 480000, 900000], LEAD = 900000, LIMIT = "limit=400";
  var lastOut = null;
  function own(o, k) { return o != null && Object.prototype.hasOwnProperty.call(o, k); }
  function url(day) {
    var d = String(day == null ? "" : day).replace(/-/g, "");
    return /^\d{8}$/.test(d) ? BASE + "?dates=" + d + "&" + LIMIT : BASE + "?" + LIMIT;
  }
  var FROM = "\u00e1\u00e9\u00ed\u00f3\u00fa\u00f1\u00fc", TO = "aeiounu";
  function norm(s) {
    var x = String(s == null ? "" : s).toLowerCase();
    x = x.replace(/[\u00e1\u00e9\u00ed\u00f3\u00fa\u00f1\u00fc]/g, function (c) { return TO.charAt(FROM.indexOf(c)); });
    return x.replace(/[^a-z0-9]/g, "");
  }
  function str(v) { return v == null ? "" : String(v); }
  function num(v) {
    if (v != null && typeof v === "object") v = own(v, "value") ? v.value : v.displayValue;
    if (v == null || v === "") return null;
    var n = Number(v); return isFinite(n) ? n : null;
  }
  function parse(j, map) {
    if (!j || typeof j !== "object" || !Array.isArray(j.events)) throw new Error("ESPN's answer has no events list");
    map = map && typeof map === "object" ? map : {};
    var out = [], seen = {};
    j.events.forEach(function (e) {
      var cm = e && Array.isArray(e.competitions) ? e.competitions[0] : null;
      if (!cm || !Array.isArray(cm.competitors)) return;
      var h = null, a = null;
      cm.competitors.forEach(function (t) {
        if (t && t.homeAway === "home" && !h) h = t; else if (t && t.homeAway === "away" && !a) a = t;
      });
      var id = str(e.id);
      if (!h || !a || !id || own(seen, id)) return;
      seen[id] = true;
      var ty = (cm.status && cm.status.type) || (e.status && e.status.type) || {};
      var hn = str(h.team && h.team.displayName), an = str(a.team && a.team.displayName);
      var hk = norm(hn), ak = norm(an), hm = own(map, hk) ? map[hk] : null, am = own(map, ak) ? map[ak] : null;
      out.push({ id: id, start: str(e.date), state: str(ty.state), detail: str(ty.shortDetail),
        inning: num(cm.status && cm.status.period), away: am != null ? String(am) : an, home: hm != null ? String(hm) : hn,
        away_mapped: am != null, home_mapped: hm != null, away_score: num(a.score), home_score: num(h.score),
        neutral: cm.neutralSite === true });
    });
    return { events: out };
  }
  function nameOk(card, esp, mapped) {
    if (card === esp) return true;
    if (mapped) return false;
    var a = norm(card), b = norm(esp);
    return a.length >= 4 && b.length > 0 && (b.indexOf(a) === 0 || a.indexOf(b) === 0);
  }
  function swapOf(c, e) {
    return e.home === c.away || e.away === c.home || (e.home !== c.home && nameOk(c.away, e.home, e.home_mapped));
  }
  function ms(s) { var t = s ? Date.parse(String(s).replace(/T(\d{2}:\d{2})Z$/, "T$1:00Z")) : NaN; return isFinite(t) ? t : null; }
  function match(cards, events) {
    var out = {}, used = {}, byId = {};
    events = events || [];
    events.forEach(function (e, j) { if (!own(byId, e.id)) byId[e.id] = j; });
    var rest = [];
    (cards || []).forEach(function (c) {
      var j = c.espn_id != null && own(byId, String(c.espn_id)) ? byId[String(c.espn_id)] : -1;
      if (j >= 0 && !used[j]) { used[j] = true; out[c.key] = { ev: events[j], swap: swapOf(c, events[j]) }; }
      else if (c.away != null && c.home != null) rest.push(c);
    });
    rest.sort(function (a, b) {
      var x = ms(a.start), y = ms(b.start);
      return x == null ? (y == null ? 0 : 1) : y == null ? -1 : x - y;
    });
    [1, 2].forEach(function (rank) {
      rest.forEach(function (c) {
        if (own(out, c.key)) return;
        var best = -1, bd = Infinity, st = ms(c.start);
        events.forEach(function (e, j) {
          if (used[j]) return;
          var same = (e.home === c.home && e.away === c.away) || (e.home === c.away && e.away === c.home);
          var ok = rank === 1 ? same : (nameOk(c.away, e.away, e.away_mapped) && nameOk(c.home, e.home, e.home_mapped)) ||
            (nameOk(c.home, e.away, e.away_mapped) && nameOk(c.away, e.home, e.home_mapped));
          if (!ok) return;
          var et = ms(e.start), d = st == null || et == null ? Infinity : Math.abs(et - st);
          if (best < 0 || d < bd) { best = j; bd = d; }
        });
        if (best >= 0) { used[best] = true; out[c.key] = { ev: events[best], swap: swapOf(c, events[best]) }; }
      });
    });
    return out;
  }
  // N6 (review): a page open all day asks ESPN only from shortly before the first pitch (cards [{state, start}])
  function firstAt(cards, lead) {
    var L = lead == null ? LEAD : lead, best = null, open = false, now0 = false;
    (cards || []).forEach(function (c) {
      if (!c || c.state === "post") return;
      open = true;
      var t = ms(c.start);
      if (t == null) now0 = true; else if (best == null || t < best) best = t;
    });
    if (!open) return null;
    return now0 || best == null ? 0 : best - L;
  }
  function stamp() { return Date.now(); }
  function fetchOnce(day, f, map) {
    var F = f || function (u, o) { return fetch(u, o); };
    var p;
    // the ESPN exception (see the header): a simple GET; no custom header, no cookie, no referrer
    try { p = F(url(day), { method: "GET", mode: "cors", credentials: "omit", referrerPolicy: "no-referrer", cache: "no-store" }); }
    catch (e) { p = Promise.reject(e); }
    return Promise.resolve(p).then(function (r) {
      if (!r || !r.ok) throw new Error("ESPN answered " + (r && r.status ? "HTTP " + r.status : "nothing"));
      return r.json();
    }).then(function (j) { return parse(j, map); }).then(function (res) {
      lastOut = { ok: true, at: stamp(), n: res.events.length }; return res;
    }, function (e) {
      lastOut = { ok: false, at: stamp(), why: String((e && e.message) || e || "failed").slice(0, 120) };
      throw e;
    });
  }
  function poller(o) {
    o = o || {};
    var st = o.setTimeout || function (fn, t) { return setTimeout(fn, t); };
    var ct = o.clearTimeout || function (t) { clearTimeout(t); };
    var vis = o.visible || function () { return typeof document === "undefined" || document.visibilityState !== "hidden"; };
    var now = o.now || stamp, every = o.every || EVERY, back = o.back || BACK;
    var first = typeof o.firstAt === "number" && isFinite(o.firstAt) ? o.firstAt : 0;
    var until = typeof o.until === "number" && isFinite(o.until) ? o.until : null;
    var timer = null, fails = 0, lastAt = 0, busy = false, stopped = false, n = 0;
    function gap() { return fails ? back[Math.min(fails, back.length) - 1] : every; }
    function wait(t) { if (timer != null) ct(timer); timer = st(tick, Math.max(0, t)); }
    function dead() { if (o.alive && !o.alive()) { stop(); return true; } return stopped; }
    function tick() {
      timer = null;
      if (dead() || busy) return;
      if (until != null && now() >= until) { stop(); return; }         // LVT (R5): the latest stop
      if (!vis()) return;                               // hidden: nothing until the page is visible again
      if (!lastAt && now() < first) { wait(first - now()); return; }    // not yet: shortly before the first pitch
      busy = true; n++;
      fetchOnce(o.day, o.fetch, o.map).then(function (r) {
        busy = false; if (dead()) return;
        fails = 0; lastAt = now(); if (o.onData) o.onData(r, lastAt);
        if (o.done && o.done(r)) { stop(); return; }   // every game final: no more requests
        wait(every);
      }, function (e) {
        busy = false; if (dead()) return;
        fails++; lastAt = now(); if (o.onFail) o.onFail(e, fails);
        wait(gap());
      });
    }
    function onVis() {
      if (dead()) return;
      if (vis() && timer == null && !busy) wait(lastAt ? lastAt + gap() - now() : first - now());
    }
    function start() {
      if (o.doc && o.doc.addEventListener) o.doc.addEventListener("visibilitychange", onVis);
      wait(first - now()); return api;
    }
    function stop() {
      stopped = true; if (timer != null) ct(timer); timer = null;
      if (o.doc && o.doc.removeEventListener) o.doc.removeEventListener("visibilitychange", onVis);
    }
    var api = { start: start, stop: stop, visibility: onVis,
      state: function () {
        return { fails: fails, last_at: lastAt, stopped: stopped, pending: timer != null, busy: busy, n: n, until: until };
      } };
    return api;
  }
  return { url: url, norm: norm, parse: parse, match: match, fetchOnce: fetchOnce, poller: poller, firstAt: firstAt,
    last: function () { return lastOut; }, every: EVERY, back: BACK.slice(), lead: LEAD };
})();
;
// lib_se_core.js -- shared helpers of the season pages (package SE; view_season.js uses them). No label text lives
// here: pages carry label KEYS in their data and HUB.label resolves them (R/labels.R). ASCII only (\u escapes).
//   SE.prefix(year)          the logical-name prefix of a season ("a26" for 2026, "s27" for 2027)
//   SE.table(host, rows, cols, opt)   a sortable table drawn into host at once; tap a column title to sort
//   SE.rec(w, l, t)          "35-20" or "35-20-1";  SE.avg(.312) ".312";  SE.dateLong / SE.dateShort
//   SE.teamLink / SE.dayLink / SE.dot   links and the team colour dot (every data string escaped)
//   SE.playerLink / SE.boxLink / SE.isPid / SE.isKey / SE.ip(outs)   part 2 (SE2): player pages and box scores
//   SE.sr(v) "+16.7" / "-5.5" / "0.0" (the Sim rating, UX3); SE.ord(84) "84th";  SE.logo(slug, team, size, color) the team
//   logo (HUB.logo: ESPN image, else the badge; size 20 = the colour dot when no image); SE.logoLoad() its map (a Promise)
//   SE.page (set by view_season.js: nav, head, foot, card, msg) and SE.more (view_season_more.js: the part-2 pages)
//   SE3: SE.hasSub(prefix) (the index lists that sub-index), SE.LIVE ("2027") and SE.live() (true once the index lists
//   the s27 sub-index: the 2027 season pages exist, i.e. diamond_sim's data folder has flipped to 2027); SE.tl(d) the
//   table label line of a 2027 page (its tlabel; "" on a page without one: the 2026 archive), SE.pctw(whole) "57%"
var SE = (function () {
  "use strict";
  var H = HUB, LIVE = "2027";
  function hasSub(p) {
    var ix = H.index && H.index();
    return !!(ix && ix.subs && typeof ix.subs === "object" && Object.prototype.hasOwnProperty.call(ix.subs, p));
  }
  function live() { return hasSub(prefix(LIVE)); }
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

  // ---- UX3: the Sim rating, ordinals and team logos ----
  // a signed rating with one decimal ("+16.7", "-5.5", "0.0": never "-0.0"); a missing value is a dash
  function sr(x) {
    var v = num(x); if (v == null || !isFinite(v)) return DASH;
    var s = (Math.round(Math.abs(v) * 10) / 10).toFixed(1);
    return s === "0.0" ? s : (v > 0 ? "+" : "-") + s;
  }
  // 1st 2nd 3rd 4th ... 11th 12th 13th ... 21st 22nd 23rd ... 101st
  function ord(n) {
    var x = num(n); if (x == null || !isFinite(x)) return "";
    var v = Math.round(x);
    var t = Math.abs(v) % 100, u = Math.abs(v) % 10;
    return v + (t >= 11 && t <= 13 ? "th" : u === 1 ? "st" : u === 2 ? "nd" : u === 3 ? "rd" : "th");
  }
  // the team logo through HUB.logo (core); a core without it (an older app.js) gives the colour dot
  function logo(slug, team, size, c) { return H.logo ? H.logo.html(slug, team, size, c) : dot(c); }
  function logoLoad() { return H.logo ? H.logo.load() : Promise.resolve(null); }

  // ---- SE3: the 2027 pages ----
  // the label line over a 2027 table (the page's tlabel: early while the data date is in the early window, then the
  // season label; HUB.label judges it with sys/labels' window); "" when the page has none (the 2026 archive)
  function tl(d) {
    var t = d && d.tlabel;
    return t && typeof t === "object" ? '<p class="small se-tlab">' + H.label(t) + "</p>" : "";
  }
  // O2: a whole % made in R from the unrounded p_home ("57%"); a dash when missing
  function pctw(x) { var v = num(x); return v == null ? DASH : String(Math.round(v)) + "%"; }

  return { prefix: prefix, isDate: isDate, dateLong: dateLong, dateShort: dateShort, dateDay: dateDay,
    monthName: monthName, rec: rec, avg: avg, fix: fix, whole: whole, pct0: pct0, wpct: wpct, round: round, dot: dot,
    color: color, slugOk: slugOk, teamLink: teamLink, dayLink: dayLink, closest: closest, table: table,
    isPid: isPid, isKey: isKey, playerLink: playerLink, boxLink: boxLink, ip: ip, dateBd: dateBd, num: num,
    sr: sr, ord: ord, logo: logo, logoLoad: logoLoad, hasSub: hasSub, live: live, tl: tl, pctw: pctw, LIVE: LIVE,
    DASH: DASH, DOT: DOT };
})();
;
// view_bets.js -- Bets (package LV2): the market-check gate, the record (the rule at listed prices, and real money),
// closing-line moves, open bets, the latest results, which books carry lines, and the K props log (paper through Sun
// Mar 7, 2027: cbb_slip never stakes them; the label comes from R/labels.R). All of it read from cbb_slip's own files.
// R4 SITE2 add-on (SETTLED S18 18.3 b, HD-6 RV-B): the gate pill reads the newest LIVE market-check row only and the
// weather sparkline skips rows without a number (I-2); "Placed" shows the line, price and stake Greg got and "Real $"
// the placed bet's own result (I-3); K props of this season only, the rest counted (P-1); quarter lines (N-1).
VIEWS.bets = { tab: { label: "Bets", order: 50 }, render: function (el, arg) {
  var H = HUB, dot = " \u00b7 ";
  if (arg === "demo") return VIEWS.bets.demo(el);
  return H.data("bets").then(function (d) {
    if (!d) { el.innerHTML = '<div class="card muted">Bets are not built yet.</div>'; return; }
    // R4 SITE2 (RV-B I-2): the gate is the newest LIVE market-check row (b_bets.R live: no replay, "since" or other-season
    // look); a newer diagnostic run is named in one muted line; the weather number is drawn over the live rows that
    // have one (a row without it is left out, never drawn as 0). A file without the live flag: every row is live.
    var h = '<div class="lv">' + H.freshness("bets", d), gate = H.rows(d.gate);
    var lrows = gate.filter(function (x) { return x.live !== false; }), g = lrows.length ? lrows[lrows.length - 1] : null;
    var last = gate.length ? gate[gate.length - 1] : null;
    var res = function (v) { return v ? '<b class="' + (v === "W" ? "good" : v === "L" ? "bad" : "") + '">' + H.esc(v) + "</b>" : ""; };
    var gameCell = function (v, r) { return H.esc(r.away) + " @ " + H.esc(r.home); };
    var ln = VIEWS.bets.ln;                    // R4 SITE2 (RV-B N-1): quarter lines with 2 decimals
    h += '<div class="card"><h2>The gate (market check)</h2>';
    if (g) {
      var stop = /STOP/.test(g.verdict || ""), okk = /unpriced/.test(g.verdict || "");
      h += '<div class="row"><span class="pill lv-gatepill ' + (stop ? "bad" : okk ? "ok" : "warn") + '">' +
        (stop ? "STOP" : okk ? "GO" : "WAIT") + '</span><span class="grow">' + H.esc(g.verdict) + "</span></div>" +
        '<div class="kv lv-gap"><div><b>' + H.num(g.w, 2) + "</b><span>weather missed (1 = all)</span></div><div><b>" + H.num(g.w_t, 1) +
        "</b><span>t</span></div><div><b>" + H.num(g.n_weather, 0) + "</b><span>games with a forecast</span></div><div><b>" +
        H.pct(g.rule_roi) + "</b><span>rule at the close (" + H.num(g.rule_n, 0) + ")</span></div></div>" +
        '<div class="small muted lv-gap">Checked ' + H.esc(g.run_at) + dot + "season " + H.esc(g.season) + "</div>";
    } else h += '<p class="muted small">No reading yet: the morning run writes one each day in season.</p>';
    if (last && last.live === false) {
      var why = [last.include_replays === true || String(last.include_replays).toUpperCase() === "TRUE" ? "replays included" : "",
        last.since != null && last.since !== "" ? "since " + last.since : "",
        last.season != null && last.season !== "" ? "season " + last.season : ""].filter(Boolean).join(", ");
      h += '<div class="small muted lv-gatediag">Newest run ' + H.esc(last.run_at) + " was a diagnostic run" +
        (why ? " (" + H.esc(why) + ")" : "") + ": not the gate.</div>";
    }
    var ws = lrows.filter(function (x) { return x.w != null && x.w !== "" && isFinite(Number(x.w)); })
      .map(function (x) { return Number(x.w); });
    if (g && ws.length > 2) h += "<h3>Weather number over time</h3>" + H.sparkline(ws);
    h += "</div>";
    var kp = d.kprops, krs = kp ? H.rows(kp.rows) : [], kother = kp ? Number(kp.n_other) || 0 : 0;
    var kcard = "";
    // R4 SITE2 (RV-B P-1): only this season's K props (b_bets.R); the checks of other seasons counted in one line
    var kotherLine = kother > 0 ? '<p class="small muted lv-kother">' + kother + " K prop check" + (kother === 1 ? "" : "s") +
      " of another season (a test check) not shown.</p>" : "";
    if (d.klog_unreadable) kcard = '<div class="card"><h2>K props</h2><p class="small bad lv-kbad">The K props log could not be ' +
      "read (being rewritten, or damaged): K props are not shown.</p></div>";
    else if (!krs.length && kother) kcard = '<div class="card"><h2>K props (0 logged)</h2>' + kotherLine + "</div>";
    else if (krs.length) {
      var paper = krs.some(function (r) { return r.paper; });
      kcard = '<div class="card"><h2>K props (' + kp.n + " logged)</h2>" + (paper ? '<p class="small">' + H.label(kp.label) + "</p>" : "") +
        kotherLine +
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
    var ix0 = H.index() || {}, demoLink = ix0.subs && Object.prototype.hasOwnProperty.call(ix0.subs, "demo") ?
      '<p class="small muted lv-demolink"><a href="#bets/demo">Demo bets</a>: try this page on made-up days.</p>' : "";
    if (!d.has_ledger) {
      el.innerHTML = h + '<div class="card muted">No bets logged yet. The first slip of the season logs them.</div>' + kcard +
        demoLink + "</div>";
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
    // R4 SITE2 (RV-B I-3): "Placed" = the terms Greg got (book, line, price, stake: cbb_bet(id, ...)); "Real $" = the
    // placed bet's own result and profit (cbb_slip grades it from those terms), next to the rule's
    var cols = [{ k: "id", t: "#", sm: false }, { k: "date", t: "Date" }, { k: "away", t: "Game", f: gameCell },
      { k: "side", t: "Bet", f: function (v, r) {
        return H.esc(String(v).toUpperCase()) + " " + ln(r.bet_line) + " " + H.odds(r.price);
      } },
      { k: "book", t: "Book" }, { k: "stake", t: "$", r: true, f: function (v) { return H.money(v); } },
      { k: "placed", t: "Placed", f: function (v, r) {
        return v === "y" ? '<span class="lv-placed">' + H.esc(r.book_got) + " " +
          ln(r.line_got != null ? r.line_got : r.bet_line) + " " + H.odds(r.price_got) + " " + H.money(r.stake_got) +
          "</span>" : "";
      } }];
    var open = H.rows(d.open);
    h += '<div class="card"><h2>Open bets (' + open.length + ")</h2>" +
      (open.length ? LV.table(open, cols.concat([{ k: "close_line", t: "Close",
      r: true, f: function (v) { return v == null ? "" : ln(v); } }]), { sort: "date" }) : '<p class="muted small">None.</p>') +
      "</div>";
    var rec2 = H.rows(d.recent).reverse();
    h += '<div class="card"><h2>Latest results</h2>' + LV.table(rec2, cols.concat([{ k: "actual", t: "Final", r: true },
      { k: "innings", t: "Inn", r: true, sm: false }, { k: "result", t: "", f: res },
      { k: "profit", t: "Rule $", r: true, f: function (v) { return H.money(v); } },
      { k: "profit_got", t: "Real $", r: true, f: function (v, r) {
        return r.placed === "y" ? '<span class="lv-real">' + res(r.result_got) + " " + H.money(v) + "</span>" : "";
      } }]),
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
    el.innerHTML = h + demoLink + "</div>";
    LV.bind(el);
  });
},
// R4 SITE2 (RV-B N-1): a line with 1 decimal, 2 when it is a quarter (cbb_slip's median line: 11.25 is not 11.3)
ln: function (x) {
  var v = Number(x); if (x == null || x === "" || isNaN(v)) return HUB.num(x, 1);
  return HUB.num(v, Math.abs(v * 2 - Math.round(v * 2)) > 1e-9 ? 2 : 1);
}, demo: function (el) {
  // LV3 (SETTLED S4, critic M12): #bets/demo, built once from the demo days (R/b_bets.R build_demo_bets): each day's
  // bets as open bets and the K props log, every result, the record and the closing lines left out; every card stamped
  // with the label key "demo"
  var H = HUB, ln = VIEWS.bets.ln;
  return H.data("demo/bets").then(function (d) {
    if (!d) { el.innerHTML = '<div class="card muted">The demo is not built yet.</div>'; return; }
    var st = '<div class="lv-demo">' + H.label(d.label || "demo") + "</div>", open = H.rows(d.open), kp = d.kprops;
    var krs = kp ? H.rows(kp.rows) : [];
    var h = '<div class="lv"><div class="card lv-demo-head">' + st + '<div class="small">The bets of made-up and replayed days, ' +
      'shown as open bets: results, the record and closing lines are hidden. <a href="#today/demo">Today demo</a> \u00b7 ' +
      '<a href="#bets">Back to Bets</a></div></div>';
    h += '<div class="card">' + st + "<h2>The gate (market check)</h2>" +
      '<p class="muted small">No reading on the demo: the morning run writes one each day in season.</p></div>';
    h += '<div class="card">' + st + "<h2>Open bets (" + open.length + ")</h2>" + (open.length ? LV.table(open, [
      { k: "demo_day", t: "Demo day", sm: false }, { k: "date", t: "Date" },
      { k: "away", t: "Game", f: function (v, r) { return H.esc(r.away) + " @ " + H.esc(r.home); } },
      { k: "side", t: "Bet", f: function (v, r) {
        return H.esc(String(v).toUpperCase()) + " " + ln(r.bet_line) + " " + H.odds(r.price);
      } },
      { k: "book", t: "Book" }, { k: "stake", t: "$", r: true, f: function (v) { return H.money(v); } }], { sort: "date" }) :
      '<p class="muted small">None.</p>') + "</div>";
    if (krs.length) h += '<div class="card">' + st + "<h2>K props (" + krs.length + " logged)</h2>" +
      (krs.some(function (r) { return r.paper; }) ? '<p class="small">' + H.label(kp.label) + "</p>" : "") +
      LV.table(krs, [{ k: "date", t: "Date", sm: false }, { k: "pitcher", t: "Pitcher" },
        { k: "team", t: "Game", f: function (v, r) { return H.esc(r.team) + (r.home || r.neutral ? " vs " : " at ") + H.esc(r.opp); } },
        { k: "line", t: "K", r: true, f: function (v) { return H.num(v, 1); } },
        { k: "side", t: "", f: function (v, r) {
          if (r.paper) return '<span class="pill warn">paper</span>';
          return r.bet ? '<span class="pill bet">BET</span> ' + H.esc(v) + " " + H.money(r.stake) : "";
        } }], { limit: 100 }) + "</div>";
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
// page, and resumes once when the page shows again. Never a betting line. EN3: a 2027 matchup only once the index lists
// the 2027 league file (diamond_sim's in-season 2027 build passed the flip, PLAN 5.3); then the league picker offers "2027
// (live, teams that have played)" first (the default of a route that names no league) and "2026 final"; before that a
// 2027 route is refused exactly as before. Replays are 2026 games only.
// No autoplay (app.R): a game starts on Play ball. On a phone (below the 900 px rail breakpoint) a route that names a
// matchup, or a replay, opens with the setup form folded behind one tap (the matchup header and Play ball on the first
// screen); bare #gameday keeps the form open (SETTLED S10). An engine error mid-game stops the loop, shows an error
// card and leaves only Play ball (a new game) enabled. Labels: on the board a26_sim (2026) or s27_sim (2027: D-E7 on the
// game date d= of a "Sim this game" route, else on the league's data date); a26_replay on a replay. EN3 (REVIEW_R2b
// G1 / G2): the toggle floats right of the header so a long matchup wraps at the card's full width, the pregame
// last-play line is one short line, and a replay's rotation-guess note sits on the board (never inside the fold).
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
  // a page without a matchup form (paused, not built yet, no data date): its text, with the league picker when there
  // are two leagues (EN3; REVIEW_EN3 N1: a listed 2027 league that is not built yet can still switch to 2026), as the
  // Sim page's leagueCard; one league (before the flip): the card exactly as before EN3
  function leagueCard(el, league, html, top) {
    var two = league && leagues().length > 1;
    el.innerHTML = (top || "") + card((two ? '<div class="row"><h2 class="grow">Game Day</h2>' + leagueSelect(league) +
      "</div>" : "<h2>Game Day</h2>") + html);
    var s = q(el, "league");
    if (s) s.addEventListener("change", function () { goLeague(s.value); });
  }
  function pausedPage(el, name, d, league) {
    leagueCard(el, league, "<p>Game Day is paused until the engine check passes again.</p>", HUB.freshness(name, d));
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
    if (spec.d) o.push("d=" + spec.d);         // EN3: 2027 "Sim this game" routes only (resolve keeps d= / g= there)
    if (spec.g) o.push("g=" + spec.g);
    return "gameday/" + spec.league + "/" + spec.away + "/" + spec.home + "/" + o.join(",");
  }
  function writeRoute(S) {
    S.route = gdRoute(S.spec, S.replay);
    var h = "#" + S.route;
    try { if (location.hash !== h) history.replaceState(null, "", h); } catch (e) { /* the old route stays */ }
    if (!S.replay) HUB.store.set("gd.last", S.route);
  }
  // ---- leagues (EN3): the picker and the default, as on the Sim page -----------------------------------------------
  // HUB.fileInfo answers once the "eng" sub-index is loaded (HUB.data("eng/js") loads it)
  var LEAGUE_TEXT = { "2027": "2027 (live, teams that have played)", "2026": "2026 final" };
  function has2027() { return !!HUB.fileInfo(SimCore.names("2027").league); }
  function leagues() { return has2027() ? ["2027", "2026"] : ["2026"]; }
  function namesLeague(arg) { return /^\/*(2026|2027)(\/|$)/.test(String(arg == null ? "" : arg)); }
  function leagueSelect(cur) {                // one league (before the flip): the same select as before EN3
    var ls = leagues();
    return '<select data-k="league" aria-label="League">' + ls.map(function (l) {
      return '<option value="' + l + '"' + (ls.length > 1 && l === cur ? " selected" : "") + ">" + esc(LEAGUE_TEXT[l]) +
        "</option>";
    }).join("") + "</select>";
  }
  function goLeague(v) { if (LEAGUE_TEXT[v]) location.hash = "#gameday/" + v; }
  // the board's label: a26_sim (2026); s27_sim on the game date (d=) of a "Sim this game" route, else on the
  // league's data date (D-E7, PLAN 5.2 -- never the phone's clock)
  function boardLabel(S) {
    if (S.league !== "2027") return HUB.label("a26_sim");
    var dd = (S.LG && S.LG.league_data_date) || null;
    return HUB.label({ key: "s27_sim", date: (S.spec && S.spec.d) || dd, data_date: dd });
  }
  function setBoardLabel(S) { var e = q(S.el, "boardlbl"); if (e) e.innerHTML = boardLabel(S); }
  function refuse2027(el) {
    el.innerHTML = card("<h2>Game Day</h2><p>Game Day plays 2026 teams only. There is no 2027 game or team here before " +
      "diamond_sim's first in-season build.</p><p><a href=\"#gameday\">Set up a 2026 game</a></p>");
    emit("refused", null);
  }

  // ---- the page ---------------------------------------------------------------------------------------------------------
  function newState(el, seq, E, L, league) {
    var GE = VIEWS.gameday.engine || DiamondSim;
    var sp = HUB.store.get("gd.speed", C.DEFAULT_SPEED), ly = HUB.store.get("gd.layout", "rail");
    var S = { el: el, seq: seq, E: E, GE: GE, league: league || "2026", LG: L.LG, TL: L.TL, teams: {}, added: {}, D: null,
              spec: null,
              replay: null, g: null, m: null, running: false, resume: false, tab: "box", lastN: -1, route: null,
              open: true, failed: null,
              speed: C.SPEEDS.some(function (x) { return x.k === sp; }) ? sp : C.DEFAULT_SPEED,
              layout: C.LAYOUTS.some(function (x) { return x.k === ly; }) ? ly : "rail" };
    ST.cur = S;
    return S;
  }
  function teamName(S, slug) { var t = SimCore.teamRow(S.TL, slug); return t ? t.team : slug; }
  function freePage(el, E, r, seq) {
    var lg = r.league === "2027" ? "2027" : "2026";
    return loadLeague(lg).then(function (L) {
      if (seq !== ST.seq) return;
      if (L.missing) {
        leagueCard(el, lg, "<p>The " + (lg === "2027" ? "2027 " : "") + "engine data is not built yet.</p>");
        return;
      }
      if (L.paused) { pausedPage(el, L.name, L.d, lg); return; }
      if (lg === "2027" && !(L.LG && L.LG.league_data_date)) {     // no game without the date its label needs
        leagueCard(el, lg, "<p>The 2027 engine data has no data date. Nothing to show yet.</p>");
        return;
      }
      var S = newState(el, seq, E, L, lg), nm = SimCore.names(lg);
      S.fresh = banners(["eng/js", nm.league, nm.teams]);
      var start = r;
      if (r.page !== "run") {
        var last = HUB.store.get("gd.last", null);
        var p2 = typeof last === "string" ? SimCore.parseRoute(last.replace(/^gameday\//, "")) : null;
        start = p2 && p2.page === "run" && p2.league === lg ? p2 : r;
      }
      S.open = r.page !== "run";                // a route that names a matchup: the form starts folded (phone only)
      draw(S);
      if (!start.away || !start.home || !SimCore.teamRow(S.TL, start.away) || !SimCore.teamRow(S.TL, start.home)) {
        setOpen(S, true);
        var nt = start.away || start.home ? noTeams(S, start) : null;
        emit("ready", S, { teams: false });
        return nt;                              // the page is done once the no-team note names its team
      }
      return Promise.all([loadTeam(lg, start.away), loadTeam(lg, start.home)]).then(function (T) {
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
      var S = newState(el, seq, E, L, "2026"), nm = SimCore.names("2026");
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
    var rp = S.replay, head, under = "", form, rpnote = "";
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
        "pitch by pitch: not the real result.</p>";
      // REVIEW_R2b G2: the rotation-guess note is never inside the fold; it sits on the board under the pregame line
      // (above Play ball it would push Play ball past 548 px on a long-name replay, G1)
      if (guess.length) rpnote = '<p class="small gd-rpnote" data-k="rpnote">No starter was named for ' +
        esc(guess.join(" or ")) + ": diamond_sim's rotation guess pitches.</p>";
    } else {
      head = '<h2>Game Day</h2><p class="gd-mu" data-k="mu"></p>';
      form = leagueSelect(S.league) +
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
    // EN3 (G1): the toggle comes first and floats right (gameday.css, phone): a long matchup wraps under it at the
    // card's full width
    var setup = '<div class="gd-head">' +
      '<button type="button" class="btn small gd-sec gd-toggle" data-toggle="setup" aria-controls="gd-form" aria-expanded="' +
      (S.open ? "true" : "false") + '">' + esc(toggleText(S)) + "</button>" + '<div class="gd-headtxt">' + head + "</div></div>" +
      under +
      '<div class="small gd-note" data-k="notes"></div>' +
      '<div class="gd-form" id="gd-form" data-k="form">' + form + "</div>";
    // every Game Day number is a diamond_sim estimate: a26_sim on the board always (a replay adds a26_replay above).
    // UX3: the controls (Play ball first) come right after the line score and the last play, so Play ball is on the
    // first screen of a phone (375 x 548, long names too); the pregame numbers and the a26_sim label right under them
    // follow the speed chips.
    var board = '<div class="gd-boardtop"><div data-k="lsbox"></div><div data-k="lastbox"></div></div>' +
      '<div data-k="errbox"></div>' +
      '<div class="gd-ctl" data-k="ctl">' +
      '<button type="button" class="btn" data-act="play">Play ball</button>' +
      '<button type="button" class="btn gd-sec" data-act="pause" disabled>Pause</button>' +
      '<button type="button" class="btn gd-sec" data-act="pitch">Next pitch</button>' +
      '<button type="button" class="btn gd-sec" data-act="pa">Next at-bat</button>' +
      '<button type="button" class="btn gd-sec" data-act="half">Next half-inning</button>' +
      '<button type="button" class="btn gd-sec" data-act="final">Sim to final</button></div>' +
      '<p class="small muted gd-finalnote" data-k="finalnote" hidden>Final. Next seed (under ' +
      (S.replay ? "Replay options" : "Change matchup") + ") plays a new game.</p>" +
      '<div class="gd-speed"><span class="small muted">Speed</span><div class="chips" data-k="speed">' + C.SPEEDS.map(function (s) {
        return '<button type="button" data-speed="' + s.k + '"' + (s.k === S.speed ? ' class="on"' : "") + ">" + esc(s.label) +
          "</button>";
      }).join("") + "</div></div>" +
      '<div class="gd-pre small" data-k="pregame"></div>' + rpnote + '<p class="small gd-lbl" data-k="boardlbl">' +
      boardLabel(S) + "</p>";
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
  function note(S, text) { S.noteTok = null; var n = q(S.el, "notes"); if (n) n.textContent = text; }
  // a link naming a team the league does not have: 2027 says which team has no 2027 game yet (label no_team_game;
  // REVIEW_EN3 N5: {team} = the team's name in the 2026 team list, the slug only when that list has no such team or
  // cannot be read); 2026 as before. Returns a Promise (2027) once the note is drawn; a later note() wins.
  function noTeams(S, r) {
    if (S.league !== "2027") { note(S, "A team in the link is not in the 2026 league; pick both teams."); return null; }
    var miss = [r.away, r.home].filter(function (s) { return s && !SimCore.teamRow(S.TL, s); }), tok = S.noteTok = {};
    var put = function (TL26) {
      var n = q(S.el, "notes");
      if (S.noteTok !== tok || S.seq !== ST.seq || !n) return;
      n.innerHTML = miss.map(function (s) {
        var t = TL26 ? SimCore.teamRow(TL26, s) : null;
        return HUB.label({ key: "no_team_game", team: t && t.team ? t.team : s });
      }).join(" ") + " " + esc("Pick both teams.");
    };
    return HUB.data(SimCore.names("2026").teams).then(function (d) {
      var TL = null;
      try { TL = d && !d.paused ? SimCore.unwrap(d) : null; } catch (e) { TL = null; }
      put(TL);
    }, function () { put(null); });
  }

  // the form from a parsed route: pickers, starters, park, weather, rules, seed; then a fresh (unplayed) game
  function settle(S, parsed) {
    var spec, data = { league: S.LG, teams: S.TL, away: S.teams[S.away] || null, home: S.teams[S.home] || null };
    var o = {}; Object.keys(parsed.o || {}).forEach(function (k) { if (k !== "x") o[k] = parsed.o[k]; });
    try { spec = SimCore.resolve({ page: "run", league: S.league, away: parsed.away, home: parsed.home, o: o,
                                   ignored: parsed.ignored || [] }, data); }
    catch (e) { setOpen(S, true); note(S, "This matchup cannot be played: " + e.message); return; }
    S.spec = spec;
    setMatchup(S);
    setBoardLabel(S);                          // EN3: a 2027 label follows the game date (d=) once the spec has one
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
  // the buttons; a game stopped by an engine error (S.failed) keeps only Play ball (a new game). UX3: at the final out
  // Play ball is disabled too (a tap would replay the same seed, the same game) and a note says how to get a new game;
  // Next seed or a changed matchup or seed makes a new game and enables it again
  function controls(S) {
    var c = q(S.el, "ctl"); if (!c) return;
    var g = S.g, has = !!g, over = has && g.over, started = has && g.log.length > 0, dead = !!S.failed;
    var b = function (a) { return c.querySelector('[data-act="' + a + '"]'); };
    b("play").disabled = (!has && !S.spec) || (over && !dead);
    var fin = q(S.el, "finalnote"); if (fin) fin.hidden = !(over && !dead);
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
    if (S.spec && S.spec.d) o.d = S.spec.d;   // EN3: a "Sim this game" route keeps its game (2027 only: resolve drops
    if (S.spec && S.spec.g) o.g = S.spec.g;   // d= / g= for 2026) while its two teams stay (pickTeam drops them)
    return { p: { page: "run", league: S.league, away: S.away, home: S.home, o: o, ignored: [] }, bad: bad };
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
    return loadTeam(S.league, slug).then(function (T) {
      if (S.seq !== ST.seq) return;
      S.teams[slug] = T;
      var moved = (side === "away" ? S.away : S.home) !== slug;
      if (side === "away") S.away = slug; else S.home = slug;
      q(S.el, side + "-q").value = teamName(S, slug);
      fillStarters(S, side, null);
      if (!S.away || !S.home) { q(S.el, side + "-sp").disabled = false; return; }
      var f = fromForm(S);
      if (moved) { delete f.p.o.d; delete f.p.o.g; }   // REVIEW_EN3 N2: another team = a free matchup (data-date label)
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
      if (k === "league") { goLeague(ev.target.value); return; }      // EN3: the other league's page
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
    // UX3: Back with no earlier page in this session (Game Day has no tab): a replay -> its day page; a matchup -> the
    // Sim page of the same two teams; bare #gameday -> Sim
    parent: function (arg) {
      var a = String(arg == null ? "" : arg), m = /^replay\/(\d{4})-(\d{2})-(\d{2})(\/|$)/.exec(a);
      if (m) return "season/" + m[1] + "/day/" + m[1] + "-" + m[2] + "-" + m[3];
      if (/^\d{4}\/[a-z0-9-]+\/[a-z0-9-]+(\/|$)/.test(a)) return "sim/" + a.split("/").slice(0, 3).join("/");
      return "sim";
    },
    render: function (el, arg) {
      var seq = ++ST.seq;
      stopTimer();
      if (ST.cur) { ST.cur.running = false; ST.cur.resume = false; ST.cur = null; }
      arg = String(arg || "");
      // EN3: a 2027 route is refused as before unless the index lists the 2027 league file (known once the "eng"
      // sub-index is loaded: at once when it is, else after eng/js loads it)
      var want27 = /^2027(\/|$)/.test(arg);
      if (want27 && HUB.fileInfo("eng/js") && !has2027()) { refuse2027(el); return Promise.resolve(); }
      el.innerHTML = card('<span class="muted">Loading Game Day\u2026</span>');
      return loadEngine().then(function (E) {
        if (seq !== ST.seq) return;
        if (want27 && !has2027()) { refuse2027(el); return; }
        if (E.missing) { el.innerHTML = card("<h2>Game Day</h2><p>The simulator is not built yet.</p>"); return; }
        if (E.paused) { pausedPage(el, "eng/js", E.d); emit("paused-engine", null); return; }
        if (/^replay\//.test(arg)) return replayPage(el, E, arg, seq);
        var r = SimCore.parseRoute(arg);
        if (!namesLeague(arg)) r.league = leagues()[0];   // EN3: no league named: the first one offered
        if (r.league !== "2026" && !(r.league === "2027" && has2027())) { refuse2027(el); return; }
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
// UX3: the team page header shows the team logo (HUB.logo: ESPN image at view time, else a badge); Back with no earlier
// page in this session opens #p27 (VIEWS.p27.parent).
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
  // a game row's team (round 3): the name's text in its own span, which p27.css lifts above the other link's padding
  // (a wrapped "Away at Home": a tap on either name opens that team); outside D1: plain text, as teamLink
  function gameTeam(name, slug) {
    if (slug != null && SLUG.test(String(slug)))
      return '<a href="#p27/team/' + slug + '"><span class="p27-tx">' + e(name) + "</span></a>";
    return teamLink(name, slug);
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
  // Round 3: a date never breaks after one of its hyphens on a narrow phone ("2026-12-" / "01"): nw() puts an escaped
  // text in a no-wrap span; nwDay() does that to a checked date (YYYY-MM-DD only) inside HTML that is already escaped
  // (the label's own HTML from HUB.label; its text is unchanged)
  function nw(s) { return '<span class="p27-nw">' + e(s) + "</span>"; }
  function nwDay(html, d) { return DAY.test(String(d)) ? String(html).split(d).join(nw(d)) : html; }
  function nav(active) {
    var items = [["", "Overview"], ["date", "Schedule"], ["portal", "Portal"], ["returning", "Returning"]];
    return '<nav class="p27-nav">' + items.map(function (it) {
      return '<a href="#p27' + (it[0] ? "/" + it[0] : "") + '"' + (it[0] === active ? ' class="on"' : "") + ">" +
        it[1] + "</a>";
    }).join("") + "</nav>";
  }
  function top(name, d, active) {
    var day = dataDay(name);
    return nav(active) + H.freshness(name, d, null, { phoneDate: false }) + '<div class="p27-label small">' +
      nwDay(H.label({ key: (d && d.label) || "p27_preview", date: day }), day) + "</div>";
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
        '<p class="small muted p27-dates">PEAR data: schedule ' + nw(dt.schedule || DASH) + DOT + "rosters " +
        nw(dt.roster || "not posted") + DOT + "portal " + nw(dt.portal || "not posted") + DOT + "returning " +
        nw(dt.returning || "not posted") + (job && job.ran_at ? DOT + "PEAR's job last ran " + nw(job.ran_at) : "") +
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
      '<span class="p27-match">' + gameTeam(g.away, g.away_slug) + sc(g.away_score) + ' <span class="muted">' +
      (g.neutral ? "vs" : "at") + "</span> " + gameTeam(g.home, g.home_slug) + sc(g.home_score) + "</span>" +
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
  // Round 3 (S8 M11): Status comes right after Player, so its pill is whole in the table's first view on a 375 px phone
  // (#, Player and Status fit in the box; the other columns scroll into view).
  var ROSTER_COLS = [
    { k: "num", t: "#", r: true },
    { k: "name", t: "Player", stick: true },
    { k: "st", t: "Status", f: badge },
    { k: "pos", t: "Pos" }, { k: "cls", t: "Class" }, { k: "bt", t: "B/T" },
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
    var logos = H.logo ? H.logo.load().then(null, function () { return null; }) : null;   // UX3: the team logo map
    return Promise.all([H.data(name), searchFn(), days, logos]).then(function (r) {
      var t = r[0], has = r[1], dt = (r[2] && r[2].dates) || {}, rDay = dayOf(dt.roster), sDay = dayOf(dt.schedule);
      if (!t) { el.innerHTML = plainCard("team", "There is no 2027 page for this team."); return; }
      var ro = t.roster, gm = H.rows(t.games), c = (ro && ro.counts) || {};
      var lg = H.logo ? H.logo.html(slug, t.team, 40, null) : "";
      var h = top(name, t, "team") + '<div class="card"><h2 class="p27-team-h">' + lg + e(t.team) + '</h2><div class="small muted">' +
        e(t.conf || "") + (t.conf ? DOT : "") + gm.length + " games listed" + (ro ? DOT + "roster: " + e(ro.n) + " players" : "") +
        (t.new_d1 ? DOT + "new to D1 (not in diamond_sim's team list yet)" : "") + "</div></div>";
      if (!ro) {
        h += '<div class="card"><h2>Roster</h2><p class="p27-noroster">Roster not posted yet: PEAR has no 2027 roster ' +
          "for this team" + (rDay ? " (PEAR roster data as of " + nw(rDay) + ")" : "") + ".</p></div>";
      } else {
        h += '<div class="card"><h2>Roster</h2><div class="small muted p27-src">' + e(ro.list || "") +
          (ro.fall ? tag("fall 2026 list") : "") +
          (rDay ? (ro.list || ro.fall ? DOT : "") + "PEAR roster data as of " + nw(rDay) : "") +
          '</div><div class="chips p27-chips"><button data-s="" class="on">All ' +
          e(ro.n) + "</button>" + ["ret", "tr", "fr", "out"].map(function (k) {
            return '<button data-s="' + k + '">' + ST[k] + " " + e(c[k] == null ? 0 : c[k]) + "</button>";
          }).join("") + '</div><p class="small muted">Last season\'s line as PEAR lists it (PRV: PEAR\'s run value, ' +
          'D1 scale).</p><div id="p27-roster"></div></div>';
      }
      h += '<div class="card"><h2>Schedule</h2>' +
        (sDay ? '<div class="small muted p27-src">PEAR schedule data as of ' + nw(sDay) + "</div>" : "") +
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
    // UX3: Back with no earlier page in this session opens the 2027 landing (null on the landing itself)
    parent: function (arg) { return String(arg == null ? "" : arg).replace(/\/+$/, "") ? "p27" : null; },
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
         gameTeam: gameTeam, playerLink: playerLink, badge: badge, gameRow: gameRow, dayName: dayName, nwDay: nwDay }
  };
})();
;
// view_season.js -- the season pages (packages SE1 and SE2: the 2026 archive; SE3: the 2027 season, live). Routes:
//   #season/<year>               rankings (tap a column title to sort; a box to find a team); the engine's sim R/G and
//                                RA/G columns join in from eng/<year>/teams when the build has it (hidden otherwise)
//   #season/<year>/team/<slug>   a team: record, rating over the season, schedule and results, roster (player links);
//                                2027: also the team's next games
//   #season/<year>/day           the game days;   #season/<year>/day/<date>   one day (previous / next day; box score
//                                links; 2026: "Replay in Game Day" links when VIEWS.gameday exists and the index lists
//                                eng/2026/replay/<date>)
//   #season/<year>/standings     conference standings
//   part 2 (view_season_more.js, SE.more): #season/<year>/players, /player/<id>, /day/<date>/<game key> (a box score);
//   2026 only: /tourney, /report
// <year> is 2026 (data a26/*, R/b_a26.R: the frozen archive) or 2027 (s27/*, R/b_s27.R: built only once diamond_sim's
// data folder holds the 2027 in-season league). Before that flip every page and the tab "2026" are as SE1 / SE2 made
// them. Once the index lists the s27 sub-index (SE3): the tab becomes "Season" (#season/2027: the live season is the
// default), every season page shows the switch "2027 (live) | 2026 (final)", and every 2027 card with a table carries
// ONE label line (R3T, SETTLED S15 R3): the full early label once on a card with an estimate (ratings, ranks, the
// model's win %, Sim R/G, the Sim rating: the page's tlabel, the Sim rating's label or s27_sim, judged by HUB.label on
// the league's data date), only the data date (the page's dlabel, key s27_data) on a card of plain stats.
// Every page shows its label (a label KEY in the data, resolved by HUB.label; the texts live in R/labels.R) and the PEAR
// credit. Counts such as "the model's favourite won X of Y" are made here, in the browser, from the per-game fields;
// the model's whole % comes from the build (pf / mw, O2). ASCII only (\u escapes); every data string is escaped.
(function () {
  "use strict";
  var H = HUB, S = SE, DASH = S.DASH, DOT = S.DOT, LIVE = S.LIVE;
  var TAB = { label: "2026", order: 40, href: "#season/2026" };
  var TAB_LIVE = { label: "Season", order: 40, href: "#season/" + LIVE };
  VIEWS.season = { render: render, parent: parent };
  Object.defineProperty(VIEWS.season, "tab", { enumerable: true, configurable: true, get: function () {
    return S.live() ? TAB_LIVE : S.hasSub("a26") ? TAB : null;
  } });
  function defYear() { return S.live() ? LIVE : "2026"; }
  function is26(year) { return String(year) === "2026"; }

  function card(inner, cls) { return '<div class="card' + (cls ? " " + cls : "") + '">' + inner + "</div>"; }
  function msg(text) { return card('<p class="muted">' + H.esc(text) + "</p>"); }
  // SE3: the season switch (only once the 2027 pages exist): the same section of the other season where it has one
  // (rankings, standings, game days, players, a team, a player), else that season's rankings
  function switchTo(year) {
    var cur = typeof location !== "undefined" ? String(location.hash || "") : "";
    var p = cur.replace(/^#/, "").split("/"), sub = p[0] === "season" ? p[2] || "" : "", y = String(year), rest = "";
    if (/^(standings|players|day)$/.test(sub)) rest = "/" + sub;                 // a day: the other season's game days
    if ((sub === "team" || sub === "player") && p[3]) rest = "/" + sub + "/" + p.slice(3).join("/");
    if (/^(tourney|report)$/.test(sub) && is26(y)) rest = "/" + sub;
    return "#season/" + y + rest;
  }
  function seasonSwitch(year) {
    if (!S.live()) return "";
    return '<nav class="se-switch" aria-label="Season">' + [[LIVE, LIVE + " (live)"], ["2026", "2026 (final)"]].map(function (x) {
      var on = x[0] === String(year);
      return '<a href="' + H.esc(switchTo(x[0])) + '"' + (on ? ' class="on" aria-current="page"' : "") + ">" + H.esc(x[1]) + "</a>";
    }).join("") + "</nav>";
  }
  function nav(year, on) {
    // 2026: six sections; 2027: four once its pages exist (no 2027 bracket or report card), three before (as SE1 made it)
    var items = [["", "Rankings"], ["standings", "Standings"], ["day", "Game days"]];
    if (is26(year) || S.live()) items.push(["players", "Players"]);
    if (is26(year)) items = items.concat([["tourney", "Tournament"], ["report", "Report card"]]);
    return seasonSwitch(year) + '<nav class="se-nav" aria-label="Season pages">' + items.map(function (x) {
      return '<a href="#season/' + H.esc(year) + (x[0] ? "/" + x[0] : "") + '"' + (x[0] === on ? ' class="on"' : "") + ">" +
        H.esc(x[1]) + "</a>";
    }).join("") + "</nav>";
  }
  // freshness banners (the frozen 2026 season: no "not today's data" banner; the live 2027 season shows it when the
  // site was not built today, as Today does: review N5), then the page's label
  function head(year, on, name, d) {
    return nav(year, on) + H.freshness(name, d, null, { phoneDate: is26(year) ? false : undefined }) +
      (d && d.label ? '<p class="se-banner small">' + H.label(d.label) + "</p>" : "");
  }
  function foot(d) { return d && d.credit ? '<p class="se-credit small muted">' + H.label(d.credit) + "</p>" : ""; }
  function notBuilt(year, on, what) {
    return nav(year, on) + msg("The " + year + " " + what + " are not built yet.");
  }
  // R3T (SETTLED S15 R3): a 2027 card or table with an estimate (ratings, ranks, the model's win %, Sim R/G, the Sim
  // rating) carries the full early label ONCE (S.tl, the Sim rating's label or the sim columns' label); a card of plain
  // 2027 stats (W-L, AVG, ERA, box score, next games) only the page's dlabel (key s27_data: the league's data date
  // alone; a key in the data, the text in R/labels.R); "" on a page without one (the 2026 archive)
  function dl(d) {
    var t = d && d.dlabel;
    return t && typeof t === "object" ? '<p class="small muted se-dlab">' + H.label(t) + "</p>" : "";
  }
  S.page = { card: card, msg: msg, nav: nav, head: head, foot: foot, notBuilt: notBuilt, tl: S.tl, dl: dl };
  // UX3: the page the Back button opens when this session has no earlier page (a deep link): rankings for a team or
  // a section page, the game days for a day, the day for a box score, the leaderboards for a player (his page then
  // names his team: HUB.parentIs); null on the season home (the tab itself). SE3: the same for 2027 (player -> team
  // -> rankings), the live season being the default year once it exists
  function parent(arg) {
    var p = String(arg || "").split("/"), base = "season/" + (/^\d{4}$/.test(p[0]) ? p[0] : defYear()), sub = p[1] || "";
    if (!sub) return null;
    if (sub === "day") return p.length > 3 ? base + "/day/" + p[2] : p.length > 2 ? base + "/day" : base;
    if (sub === "player") return base + "/players";
    return base;
  }

  function render(host, arg) {
    var p = String(arg || "").split("/"), year = p[0] || defYear(), sub = p[1] || "", rest = p.slice(2).join("/");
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
  // the sim columns' label: the 2026 hindsight label, or the 2027 one (R3T, SETTLED S15 R1 / R2): the ratings as of
  // the league's data date, judged on that date too -- the same text as on Sim and Game Day (league_data_date).
  // 2027: it also stands for the Rating and Rk columns, so the rankings card carries it from the start, once (R3)
  function simLabel(year, d) {
    var t = d && d.tlabel && typeof d.tlabel === "object" ? d.tlabel : {};
    return is26(year) ? H.label("a26_sim") :
      H.label({ key: "s27_sim", date: d.data_date, data_date: t.data_date || d.data_date });
  }
  function simLab(year, d) { return '<p class="small se-simlab">' + simLabel(year, d) + "</p>"; }
  function rankings(el, year, pre) {
    var name = pre + "/teams";
    return Promise.all([H.data(name), S.logoLoad()]).then(function (z) {
      var d = z[0];
      if (!d) { el.innerHTML = notBuilt(year, "", "rankings"); return; }
      var rows = H.rows(d.teams), old = is26(year);
      el.innerHTML = head(year, "", name, d) + card("<h2>" + H.esc(year) + (old ? " final rankings" : " rankings") + "</h2>" +
        '<p class="small muted">' + (old ? "Rk and Rating: diamond_sim's final team rating." :
          "Rk and Rating: diamond_sim's " + H.esc(year) + " team rating" + (d.data_date ? " as of " +
            H.esc(S.dateShort(d.data_date)) : "") + (d.n_rated != null ? " (rank among " + S.whole(d.n_rated) +
            " rated D1 teams; this list: the " + S.whole(rows.length) + " teams that have played)" : "") + ".") +
        " Record: every " + H.esc(year) +
        " game (through " + H.esc(S.dateShort(d.games_through)) + "). Park: park factor (1.00 = average). " +
        "Tap a column title to sort.</p>" + '<div id="se-simnote">' + (old ? "" : simLab(year, d)) + "</div>" +
        '<input type="search" class="se-find" id="se-find" placeholder="Find a team or conference" autocomplete="off" ' +
        'aria-label="Find a team or conference"><p class="small muted se-count" id="se-count"></p>' +
        '<div class="tablewrap se-tw" id="se-rank"></div>') + foot(d);
      var cols = [
        { k: "rank", t: "Rk", r: true, f: S.whole },
        { k: "team", t: "Team", c: "se-name", f: function (v, r) {
          return S.logo(r.slug, v, 20, r.color) + S.teamLink(year, v, r.slug);
        } },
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
      // label sit above the table (R2b N1). 2027: eng/2027/teams (package EN3, built only after the flip as well)
      return (old || String(year) === LIVE ? simTeams(year) : Promise.resolve(null)).then(function (m) {
        if (!m) return;
        rows.forEach(function (r) { var x = m[r.slug]; r.srg = x ? x.rg : null; r.sra = x ? x.rag : null; });
        var one = function (v) { return S.fix(v, 1); };
        var c2 = cols.slice(0, 4).concat([{ k: "srg", t: "Sim R/G", r: true, d: -1, f: one }, { k: "sra", t: "Sim RA/G", r: true, f: one }],
          cols.slice(4));
        var nh = host.cloneNode(false); host.parentNode.replaceChild(nh, host); host = nh;
        t = S.table(host, cur, c2, { sort: "rank", dir: 1, cls: "se-rankings" });
        el.querySelector("#se-simnote").innerHTML = simLab(year, d) +
          '<p class="small muted se-simnote">Sim R/G and Sim RA/G, next to Rating: runs a team scores and allows per game in ' +
          "diamond_sim's engine (average park).</p>";
      });
    });
  }

  // ---- one team ----
  // SE3: a 2027 team page that does not exist -- a team with no 2027 game yet (D-E15: the 2027 league holds only teams
  // that have played) is named from the 2026 rankings when it has a 2026 page, with the no_team_game label
  function noTeam(el, year, slug) {
    var plain = function () { el.innerHTML = nav(year, null) + msg("There is no " + year + " team page for \u201c" + slug + "\u201d."); };
    if (is26(year) || !S.live() || !S.hasSub("a26")) { plain(); return; }
    return Promise.resolve(H.data("a26/teams")).then(function (a) {
      var r = a ? H.rows(a.teams).filter(function (x) { return x.slug === slug; })[0] : null;
      if (!r) { plain(); return; }
      el.innerHTML = nav(year, null) + card('<h2 class="se-team-h">' + S.logo(slug, r.team, 40, r.color) + H.esc(r.team) + "</h2>" +
        '<p class="small se-noteam">' + H.label({ key: "no_team_game", team: r.team }) + "</p>" +
        '<p class="small muted">The ' + H.esc(year) + " pages list the teams that have played a " + H.esc(year) + " game. " +
        S.teamLink("2026", r.team + "'s 2026 season page", slug) + ".</p>");
    }, plain);
  }
  function team(el, year, pre, slug) {
    if (!S.slugOk(slug)) { el.innerHTML = nav(year, null) + msg("There is no such team page."); return; }
    var name = pre + "/team/" + slug;
    return Promise.all([H.data(name), S.logoLoad()]).then(function (z) {
      var d = z[0];
      if (!d) return noTeam(el, year, slug);
      var sched = H.rows(d.sched), hit = H.rows(d.hitters), pit = H.rows(d.pitchers), tr = d.trend || {};
      var upc = d.upc ? H.rows(d.upc) : [], old = is26(year);
      var h = head(year, null, name, d);
      var facts = [H.esc(d.conf || ""), "<b>" + S.rec(d.w, d.l, d.t) + "</b>" + " overall",
        S.rec(d.cw, d.cl, d.ct) + " in conference"];
      if (d.rank != null) {
        facts.push((old ? "final rank <b>" : "rank <b>") + S.whole(d.rank) + "</b> of " +
          S.whole(d.n_rated != null ? d.n_rated : d.n_teams) + (old ? "" : " rated teams") + " (rating " + S.fix(d.rating, 2) + ")");
      }
      if (d.park != null) facts.push("park factor " + S.fix(d.park, 2));
      // R3T (S15 R3): the early label once where a card shows an estimate (the rank and rating, the rating chart, the
      // model's win %, the Sim column), else only the data date (dl)
      h += card('<h2 class="se-team-h">' + S.logo(slug, d.team, 40, d.color) + H.esc(d.team) + "</h2>" +
        '<p class="small">' + facts.join(" " + DOT + " ") + "</p>" +
        '<p class="small muted">Runs ' + S.whole(d.rf) + " scored, " + S.whole(d.ra) + " allowed.</p>" +
        (d.rank != null ? S.tl(d) : dl(d)));
      var ys = (tr.r || []).map(function (v) { return v == null ? null : +v; }), ds = tr.d || [];
      if (ys.length > 1) {
        h += card("<h2>Rating over the season</h2>" + H.svg.line([{ ys: ys, label: d.team }],
          { xs: [S.dateShort(ds[0]), S.dateShort(ds[ds.length - 1])], zero: true, title: "Rating over the season",
            fmt: function (v) { return (Math.round(v * 10) / 10).toFixed(1); } }) +
          '<p class="small muted">diamond_sim\'s team rating as of each ' + H.esc(year) + " game date (" + ys.length +
          " dates, " + H.esc(S.dateShort(ds[0])) + " to " + H.esc(S.dateShort(ds[ds.length - 1])) + "). " +
          (old ? "Final" : "Current") + " rating " + S.fix(d.rating, 2) + ".</p>" + S.tl(d));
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
        (sched.some(function (r) { return r.mw != null || r.mp != null; }) ? S.tl(d) : dl(d)) +
        '<div class="tablewrap se-tw" id="se-sched"></div><p class="small muted">Model: diamond_sim\'s pregame win % for ' +
        H.esc(d.team) + " in that game (its as-of model).</p>");
      if (!old && upc.length) {
        h += card("<h2>Next games (" + upc.length + ")</h2>" + dl(d) + '<div class="tablewrap se-tw" id="se-upc"></div>' +
          '<p class="small muted">From diamond_sim\'s list of upcoming games.</p>');
      }
      // the Sim column is the rosters' estimate: the hitters' card carries the early label (S.tl), the pitchers' card
      // the Sim rating's own label (below its table), never both on one card
      h += card("<h2>Hitters (" + hit.length + ")</h2>" + (d.rating_label ? S.tl(d) : dl(d)) +
        '<div class="tablewrap se-tw se-roster" id="se-hit"></div>');
      h += card("<h2>Pitchers (" + pit.length + ")</h2>" + (d.rating_label ? "" : dl(d)) +
        '<div class="tablewrap se-tw se-roster" id="se-pit"></div>' +
        '<p class="small muted">Season lines as the ' + H.esc(year) + " season file holds them; tap a column title to sort." +
        (d.has_prv ? " PRV is PEAR's number." : "") + (d.rating_label ? " Sim: the Sim rating (signed runs)." : "") + "</p>" +
        (d.rating_label ? '<p class="small muted se-srlab">' + H.label(d.rating_label) + "</p>" : ""));
      el.innerHTML = h + foot(d);
      var where = function (r) { return '<span class="muted">' + (r.loc === "H" ? "vs" : r.loc === "A" ? "at" : "vs (N)") + "</span> "; };
      S.table(el.querySelector("#se-sched"), sched, [
        { k: "d", t: "Date", f: function (v) { return S.dayLink(year, v); } },
        { k: "opp", t: "Opponent", c: "se-name", f: function (v, r) {
          return where(r) + S.teamLink(year, v, r.os) + (r.n > 1 ? ' <span class="muted small">(game ' + S.whole(r.n) + ")</span>" : "");
        } },
        { k: "res", t: "Result", s: function (r) { return r.rf == null ? null : r.rf - r.ra; }, d: -1, f: function (v, r) {
          if (!v) return '<span class="muted">' + DASH + "</span>";
          return '<b class="' + (v === "W" ? "good" : v === "L" ? "bad" : "") + '">' + H.esc(v) + "</b> " +
            S.whole(r.rf) + "-" + S.whole(r.ra);
        } },
        // O2: the whole % made in R from the unrounded p_home (mw); an older file without it: mp rounded here
        { k: "mp", t: "Model", r: true, d: -1, f: function (v, r) { return r.mw != null ? S.pctw(r.mw) : S.pct0(v); } },
        // UX3 leftover: the Round column stays on one line (a wrapped event name made postseason rows very tall)
        { k: "rd", t: "Round", c: "se-rd small", f: function (v, r) {
          return H.esc(v === "regular" ? (r.ev || "") : S.round(v) + (r.ev ? " " + DOT + " " + r.ev : ""));
        } }
      ], { sort: "d", dir: 1 });
      if (!old && upc.length) {
        S.table(el.querySelector("#se-upc"), upc, [
          { k: "d", t: "Date", f: function (v) { return H.esc(S.dateShort(v)); } },
          { k: "opp", t: "Opponent", c: "se-name", f: function (v, r) {
            // D-E15: an opponent with no 2027 game yet has no page and no sim; its label says so
            return where(r) + (r.ng === 1 ? H.esc(v) + ' <span class="small se-ng">' + H.label({ key: "no_team_game", team: v }) +
              "</span>" : S.teamLink(year, v, r.os)) + (r.n > 1 ? ' <span class="muted small">(game ' + S.whole(r.n) + ")</span>" : "");
          } },
          { k: "ev", t: "Event", c: "se-rd small", f: function (v) { return H.esc(v || ""); } }
        ], { sort: "d", dir: 1 });
      }
      // a player with an id has a page (#season/<year>/player/<id>: his game log, from <prefix>/plog/<slug>)
      var pname = function (v, r) { return r.id != null && S.more ? S.playerLink(year, v, r.id) : H.esc(v == null ? "" : v); };
      // UX3: the Sim column only on a page that carries the rating's label (a26, s27; never a page without it)
      var simc = d.rating_label ? [{ k: "sr", t: "Sim", r: true, d: -1, f: S.sr }] : [];
      var hc = [
        { k: "name", t: "Player", c: "se-name", f: pname }, { k: "pos", t: "Pos" }, { k: "cls", t: "Cl" }, { k: "bt", t: "B/T" },
        { k: "pa", t: "PA", r: true, d: -1, f: S.whole }].concat(simc, [
        { k: "avg", t: "AVG", r: true, d: -1, f: S.avg },
        { k: "obp", t: "OBP", r: true, d: -1, f: S.avg }, { k: "slg", t: "SLG", r: true, d: -1, f: S.avg },
        { k: "hr", t: "HR", r: true, d: -1, f: S.whole }, { k: "sb", t: "SB", r: true, d: -1, f: S.whole }]);
      var pc = [
        { k: "name", t: "Player", c: "se-name", f: pname }, { k: "role", t: "Role" }, { k: "cls", t: "Cl" }, { k: "th", t: "T" },
        { k: "gs", t: "GS", r: true, d: -1, f: S.whole }, { k: "ip", t: "IP", r: true, d: -1, f: function (v) { return S.fix(v, 1); } }
      ].concat(simc, [
        { k: "era", t: "ERA", r: true, f: function (v) { return S.fix(v, 2); } },
        { k: "k", t: "K", r: true, d: -1, f: S.whole }, { k: "bb", t: "BB", r: true, d: -1, f: S.whole }]);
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
      el.innerHTML = head(year, "day", name, d) + card("<h2>" + H.esc(year) + " game days (" + rows.length + ")</h2>" + dl(d) +
        '<p class="small muted">Tap a day for its finals.</p>' + h) + foot(d);
    });
  }

  // ---- one game day ----
  // "Replay in Game Day": only on 2026 days, when Game Day's view (package GD) exists AND the index lists
  // eng/<year>/replay/<date> (SETTLED S9); the link is the literal route #gameday/replay/<date>/<game key> (R2b M8)
  function replayDay(year, date) {
    var v = VIEWS.gameday;
    if (!is26(year) || !v || typeof v.render !== "function") return Promise.resolve(false);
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
        (games.some(function (g) { return g.ph != null; }) ? S.tl(d) : dl(d)) +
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
      // the favourite's side is fh, made in R from the unrounded p_home (a ph of 0.500 may still name the away team);
      // its whole % is pf, also made in R from the unrounded value (O2: no second rounding here)
      var fh = g.fh === 1 || g.fh === 0 ? g.fh === 1 : g.ph >= 0.5;
      model = "Model: " + H.esc(fh ? g.home : g.away) + " " + (g.pf != null ? S.pctw(g.pf) : S.pct0(fh ? g.ph : 1 - g.ph)) +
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
        " game. Rk: diamond_sim's " + (is26(year) ? "final" : "current") + " rank. Tap a column title to sort.</p>" +
        (confs.some(function (c) { return H.rows(c.teams).some(function (r) { return r.rank != null; }); }) ? S.tl(d) : dl(d)) +
        '<div id="se-confs"></div>') + foot(d);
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
// view_season_more.js -- the season pages, part 2 (package SE2; SE3: the same pages for 2027 once the s27 pages
// exist; tourney and report: 2026 only). view_season.js dispatches these routes to SE.more:
//   #season/2026/players                 leaderboards: hitters / pitchers, tap a title to sort, a box to find a player
//                                        (a26/players_hit, a26/players_pit: qualified players, the season file's lines)
//   #season/2026/player/<id>             a player: season line, game log and its rolling chart (made here, in the
//                                        browser), team link (a26/search: id -> team slug; then a26/plog/<slug>)
//   #season/2026/day/<date>/<game key>   a box score (a26/box/<date>): batting and pitching lines only; reached from a
//                                        day page, a player's game log and the tournament page
//   #season/2026/tourney                 the NCAA bracket, the College World Series, title odds before the regionals
//                                        vs real life (a26/tourney: diamond_sim's own values and wording)
//   #season/2026/report                  the model's report card (a26/report; its sample label comes by key, a26_insample)
// Every page shows its label (a KEY in the data, resolved by HUB.label; texts in R/labels.R) and the PEAR credit; on a
// 2027 page every card with a table carries ONE label line (R3T, SETTLED S15 R3): the Sim rating's label where the
// Sim rating shows (the leaderboards, the Sim rating card: the full early label once), else only the data date
// (SE.page.dl: the data date alone; the season line, the game logs, a box score).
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
          (d.has_prv ? " PRV is PEAR's number." : "") + (d.rating_label ? " Sim: the Sim rating (signed runs)." : "") + "</p>" +
          (d.rating_label ? '<p class="small muted se-srlab">' + H.label(d.rating_label) + "</p>" : P().dl(d)) +
          '<input type="search" class="se-find" id="se-pfind" placeholder="Find a player or team" autocomplete="off" ' +
          'aria-label="Find a player or team"><p class="small muted se-count" id="se-pcount"></p>' +
          '<div class="tablewrap se-tw" id="se-players"></div>') + P().foot(d);
        var pl = { k: "name", t: "Player", c: "se-name", f: function (v, r) { return S.playerLink(year, v, r.id); } };
        var tm = { k: "team", t: "Team", c: "se-name", f: function (v, r) { return S.teamLink(year, v, r.slug); } };
        // UX3: the Sim column only on a page that carries the rating's label (a26; never a page without it)
        var simc = d.rating_label ? [{ k: "sr", t: "Sim", r: true, d: -1, f: S.sr }] : [];
        var cols = hit ? [pl, tm, { k: "pos", t: "Pos" },
          { k: "pa", t: "PA", r: true, d: -1, f: S.whole }].concat(simc, [
          { k: "avg", t: "AVG", r: true, d: -1, f: S.avg }, { k: "obp", t: "OBP", r: true, d: -1, f: S.avg },
          { k: "slg", t: "SLG", r: true, d: -1, f: S.avg },
          { k: "ops", t: "OPS", r: true, d: -1, f: S.avg }, { k: "hr", t: "HR", r: true, d: -1, f: S.whole },
          { k: "rbi", t: "RBI", r: true, d: -1, f: S.whole }, { k: "sb", t: "SB", r: true, d: -1, f: S.whole },
          { k: "g", t: "G", r: true, d: -1, f: S.whole }, { k: "cls", t: "Cl" }]) :
          [pl, tm, { k: "role", t: "Role" },
          { k: "ip", t: "IP", r: true, d: -1, f: oneF }].concat(simc, [
          { k: "era", t: "ERA", r: true, f: twoF },
          { k: "whip", t: "WHIP", r: true, f: twoF }, { k: "k", t: "K", r: true, d: -1, f: S.whole },
          { k: "bb", t: "BB", r: true, f: S.whole }, { k: "w", t: "W", r: true, d: -1, f: S.whole },
          { k: "l", t: "L", r: true, f: S.whole }, { k: "sv", t: "SV", r: true, d: -1, f: S.whole },
          { k: "gs", t: "GS", r: true, d: -1, f: S.whole }, { k: "app", t: "G", r: true, d: -1, f: S.whole }, { k: "cls", t: "Cl" }]);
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
  // lab: the card's one label line (2027: the data date, S15 R3 -- batting average and ERA are plain stats; 2026: "")
  function chartCard(title, per, games, ser, note, fmt, opt, lab) {
    if (per.length < 2) return "";
    var xs = [S.dateShort((games[per[0].g] || {}).d), S.dateShort((games[per[per.length - 1].g] || {}).d)];
    // the two lines' colours are app.css variables (the key below uses the same ones: .se-k1 / .se-k2 in season.css)
    var svg = H.svg.line([{ ys: ser.to, color: "var(--accent)", label: note[0] },
      { ys: ser.last, color: "var(--warn)", label: note[1] }],
      { xs: xs, min: 0, max: opt && opt.max, title: title, fmt: fmt });
    if (!svg) return "";
    return P().card("<h2>" + H.esc(title) + "</h2>" + (lab || "") + svg +
      '<p class="small se-keys"><span class="se-key"><i class="se-k1"></i>' +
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
  // UX3: the Sim rating card -- the number (signed runs), its unit, the percentile among the qualified D1 players of
  // its kind, the label (a label KEY in the data), and why the charts below stay batting average and ERA. Nothing is
  // computed here: sr and srp come from the build (R/lib_a26.R se_sr_add).
  function thou(n) { var v = S.num(n); return v == null ? "" : String(Math.round(v)).replace(/\B(?=(\d{3})+(?!\d))/g, ","); }
  function srCard(year, d, hl, pl) {
    var has = function (r) { return !!r && S.num(r.sr) != null; }, both = has(hl) && has(pl), h = "";
    var row = function (r, hit) {
      if (!has(r)) return "";
      var nq = thou(hit ? d.sr_qh : d.sr_qp), who = hit ? "hitters" : "pitchers";
      var pc = S.num(r.srp) != null ? S.ord(r.srp) + " percentile of " + (nq ? nq + " " : "") + "qualified D1 " + who :
        "Not qualified for a percentile (fewer than " + (hit ? S.fix(d.sr_min_pa, 1) + " PA" : S.fix(d.sr_min_ip, 0) + " inning") +
        " per team game)";
      return '<div class="se-sr-row">' + (both ? '<div class="se-sr-role small">' + (hit ? "Hitting" : "Pitching") + "</div>" : "") +
        '<p class="se-sr-n"><b class="num">' + S.sr(r.sr) + "</b> <span>" +
        (hit ? "runs per 600 plate appearances vs an average D1 hitter" : "runs saved per 600 batters faced vs an average D1 pitcher") +
        "</span></p>" +
        '<p class="small se-sr-p">' + H.esc(pc) + "</p></div>";
    };
    h = row(hl, true) + row(pl, false);
    if (!h || !d.rating_label) return "";
    return P().card('<h2>Sim rating</h2>' + h + '<p class="small muted se-srlab">' + H.label(d.rating_label) + "</p>" +
      '<p class="small muted">diamond_sim keeps no day-by-day ' + H.esc(year) + " player ratings, so the charts below stay " +
      "batting average and ERA.</p>", "se-sr");
  }
  M.player = function (el, year, pre, id) {
    if (!S.isPid(id)) { noPage(el, year, "players", "There is no such player page."); return; }
    var at = typeof location !== "undefined" ? location.hash : null;      // this page's route (for the Back parent)
    return H.data(pre + "/search").then(function (s) {
      var slug = s && own(s, id) && typeof s[id] === "string" && S.slugOk(s[id]) ? s[id] : null;
      if (!slug) { noPage(el, year, "players", "There is no " + year + " player page for \u201c" + id + "\u201d."); return; }
      // UX3: Back from a deep link opens his team -- only while this page is still the one shown (a late answer must
      // not name the next page's parent)
      if (H.parentIs && (at === null || location.hash === at)) H.parentIs("season/" + year + "/team/" + slug);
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
        h += srCard(year, d, hl, pl);
        if (hl || pl) {
          var sl = "<h2>" + H.esc(year) + " season line</h2>" + P().dl(d);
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
            ["Season to date", "Last 10 games", "Hits / at-bats from the game log, game by game."], S.avg, null, P().dl(d));
        }
        if (ql.length && sum(ql, "outs") > 0) {
          h += chartCard("ERA over the season", qper, games, rolling(qper, "a", "b", 5, 27, 20),
            ["Season to date", "Last 5 appearances", "Earned runs x 27 / outs from the game log, game by game (drawn up to 20.00)."],
            twoF, { max: null }, P().dl(d));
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
          h += P().card("<h2>Batting game log (" + bper.length + " games)</h2>" + P().dl(d) + tw(plain(bl, [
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
          h += P().card("<h2>Pitching game log (" + qper.length + " games)</h2>" + P().dl(d) + tw(plain(ql, [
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
        h += P().card("<h2>" + (x[1] ? S.teamLink(year, x[1], x[2]) : "(no name)") + "</h2>" + P().dl(d) +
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
        '<a href="#season/' + H.esc(year) + '/tourney" data-jump="se-to">Omaha</a></p>' +
        (VIEWS.tourney && String(year) === "2026" ?             // R3 TS: the tournament simulator (#tourney)
          '<p class="small se-jump"><a href="#tourney/2026">Sim the whole tournament</a></p>' : ""));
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
// League picker (EN3): "2026 final" only until the index lists eng/2027/league (diamond_sim's in-season 2027 build passed
// the flip, PLAN 5.3; R/b_engine.R); then "2027 (live, teams that have played)" first and the default of a route that
// names no league, plus "2026 final". A 2027 route without 2027 engine data shows no number (PLAN 5.1). Each league
// offers its own teams only.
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

  // ---- the league picker (EN3) ------------------------------------------------------------------------------------------
  // Asked after eng/js has loaded (that loads the "eng" sub-index), so HUB.fileInfo answers at once. A listed
  // eng/2027/league (ok or paused) puts 2027 first; a paused one then says so on its own page, with this picker.
  var LEAGUE_TEXT = { "2027": "2027 (live, teams that have played)", "2026": "2026 final" };
  function leagues() { return HUB.fileInfo(SimCore.names("2027").league) ? ["2027", "2026"] : ["2026"]; }
  // a route names its league when its first part is one (bare #sim, or a route the parser did not understand: no)
  function namesLeague(arg) { return /^\/*(2026|2027)(\/|$)/.test(String(arg == null ? "" : arg)); }
  function leagueSelect(cur) {                // one league (before the flip): the same select as before EN3
    var ls = leagues();
    return '<select data-k="league" aria-label="League">' + ls.map(function (l) {
      return '<option value="' + l + '"' + (ls.length > 1 && l === cur ? " selected" : "") + ">" + esc(LEAGUE_TEXT[l]) +
        "</option>";
    }).join("") + "</select>";
  }
  function goLeague(v) { if (LEAGUE_TEXT[v]) location.hash = "#sim/" + v; }
  // a page without a matchup form (missing, paused, no data date): its text, with the picker when there are two leagues
  function leagueCard(el, league, html, top) {
    var two = leagues().length > 1;                // one league (before the flip): the page exactly as before EN3
    el.innerHTML = (top || "") + card((two ? '<div class="row"><h2 class="grow">Sim 1,000x</h2>' + leagueSelect(league) +
      "</div>" : "<h2>Sim 1,000x</h2>") + html);
    var s = q(el, "league");
    if (s) s.addEventListener("change", function () { goLeague(s.value); });
  }

  // ---- labels (keys only; the texts live in R/labels.R) ---------------------------------------------------------------
  // league "2026": a26_sim on the page and next to P(over); "2027": s27_sim (it holds the D-E7 early label, rule "ds":
  // early through 2027-03-07) once on each card of 2027 numbers -- the form, the pregame card and the results card --
  // and next to the P(over) number only the loud sim27_pover: SETTLED S15 R3 (the early label at most once per card;
  // the results card's s27_sim carries it). PLAN 5.2: the rule date is the game date for "Sim this game" (d=), else
  // the league's data date (a free matchup) -- never the phone's clock (review N2).
  function labelsFor(league, ctx) {
    ctx = ctx || {};
    if (league === "2027") {
      var dt = ctx.date || ctx.data_date || null;
      return { page: { key: "s27_sim", date: dt, data_date: ctx.data_date || null }, pover: ["sim27_pover"] };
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
  // Any league the route names goes through here; the picker offers the leagues the index lists (leagues()), and a
  // league without engine data (2027 until diamond_sim's first in-season build, PLAN 5.1) shows no number at all
  function page(el, E, r, seq) {
    return loadLeague(r.league).then(function (L) {
      if (seq !== ST.seq) return;
      if (L.missing) {
        leagueCard(el, r.league, "<p>" + (r.league === "2026" ? "The engine data is not built yet." :
          "The " + esc(r.league) + " simulator opens after diamond_sim's first in-season build. Nothing to show yet.") +
          "</p>");
        return;
      }
      if (L.paused) {
        leagueCard(el, r.league, "<p>The simulator is paused until the engine check passes again.</p>",
          HUB.freshness(L.name, L.d));
        return;
      }
      if (r.league !== "2026" && !(L.LG && L.LG.league_data_date)) {   // no number without the date its label needs
        leagueCard(el, r.league, "<p>The " + esc(r.league) + " engine data has no data date. Nothing to show yet.</p>");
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
        return start.away || start.home ? noTeams(S, start) : null;   // done once the no-team note names its team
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
      card('<div class="row"><h2 class="grow">Sim 1,000x</h2>' + leagueSelect(S.league) + "</div>" +
        '<p class="small" data-k="pagelbl">' + labels([labelsFor(S.league, labelCtx(S)).page]) + "</p>" +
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
      // EN3 (S8 M10): the chosen starter's full text wraps in a box under the label; the real select lies over it,
      // transparent, so a tap opens the phone's own picker (a select's own text cannot wrap and was cut at 375 / 390 px)
      '<label>Starting pitcher <span class="sim-spbox off" data-k="' + side + '-spbox"><span class="sim-sptext" data-k="' + side +
      '-sptext" aria-hidden="true"></span><select data-k="' + side + '-sp" disabled></select></span></label></div>';
  }
  function spText(S, side) {
    var sel = q(S.el, side + "-sp"), box = q(S.el, side + "-spbox"), tx = q(S.el, side + "-sptext");
    if (!sel || !box || !tx) return;
    var o = sel.selectedIndex >= 0 ? sel.options[sel.selectedIndex] : null;
    tx.textContent = o ? o.text : "";
    box.className = "sim-spbox" + (sel.disabled ? " off" : "");
  }
  function note(S, text) { S.noteTok = null; var n = q(S.el, "notes"); if (n) n.textContent = text; }
  // a link naming a team the league does not have: 2027 says which team has no 2027 game yet (label no_team_game;
  // REVIEW_EN3 N5: {team} = the team's name in the 2026 team list -- the 2027 league has no row to name it by -- the
  // slug only when that list has no such team or cannot be read); 2026 as before. Returns a Promise (2027) once the
  // note is drawn; a later note() wins.
  function noTeams(S, r) {
    if (S.league !== "2027") { note(S, "A team in the link is not in this league; pick both teams."); return null; }
    var miss = [r.away, r.home].filter(function (s) { return s && !SimCore.teamRow(S.TL, s); }), tok = S.noteTok = {};
    var put = function (TL26) {
      var n = q(S.el, "notes");
      if (S.noteTok !== tok || S.seq !== ST.seq || !n) return;
      n.innerHTML = labels(miss.map(function (s) {
        var t = TL26 ? SimCore.teamRow(TL26, s) : null;
        return { key: "no_team_game", team: t && t.team ? t.team : s };
      })) + " " + esc("Pick both teams.");
    };
    return HUB.data(SimCore.names("2026").teams).then(function (d) {
      var TL = null;
      try { TL = d && !d.paused ? SimCore.unwrap(d) : null; } catch (e) { TL = null; }
      put(TL);
    }, function () { put(null); });
  }

  // the form from a parsed route (or the current spec): pickers, starters, park, weather, rules, games, seed
  function settle(S, parsed) {
    var data = specData(S);
    var spec;
    try { spec = SimCore.resolve(parsed, data); } catch (e) { note(S, "This matchup cannot be simulated: " + e.message); return; }
    S.spec = spec; S.parsed = SimCore.parseRoute(spec.route.replace(/^sim\//, ""));
    var el = S.el, pl = q(el, "pagelbl");
    if (pl) pl.innerHTML = labels([labelsFor(S.league, labelCtx(S)).page]);   // EN3: d= ("Sim this game") sets the date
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
    spText(S, side);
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
      if (!S.away || !S.home) { q(S.el, side + "-sp").disabled = false; spText(S, side); return; }
      var f = fromForm(S);
      if (matchKey(S) !== before) { delete f.p.o.d; delete f.p.o.g; }   // REVIEW_EN3 N2: another team = a free matchup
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
      if (k === "league") { goLeague(ev.target.value); return; }      // EN3: the other league's page
      if (k === "away-sp" || k === "home-sp") spText(S, k.slice(0, 4));  // REVIEW_EN3 N3: also while one team is picked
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
    // SETTLED S15 R3: a 2027 card of estimates (expected runs, win %) carries the early label once (2026 as before)
    var lb = S.league === "2027" ? '<p class="small" data-k="prelbl">' + labels([labelsFor(S.league, labelCtx(S)).page]) +
      "</p>" : "";
    box.innerHTML = card("<h2>Pregame (formula)</h2>" + lb +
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
        // EN3: a route that names no league opens the first one offered (2027 once its engine data is listed)
        if (!namesLeague(arg)) r.league = leagues()[0];
        return page(el, E, r, seq);
      });
    }
  };
})();
;
// view_status.js -- Status: build problems, this site's files, today's automation slots, every step it ran, how fresh
// each input is, the site builds, what is new, and a check of this phone (with "Copy debug info"). Each input's age is
// worked out here, from its "modified" time and this phone's clock (D10), so an old page never shows a young age.
// R4 SITE2: the automation's "scores" job row, the days without an automation run / offline (auto_notes) and the
// ESPN line's tail and the credit as S16.1 says (R/labels.R).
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
    // R3T TST (S15 R7, VERIFY_RFIX NEW-1): pages paused by their OWN check (the tournament pin), not the engine's
    var pz = Array.isArray(fl.paused) ? fl.paused : [];
    if (le.length || sl0.length || eng.status === "paused" || pz.length) {
      h += '<div class="card err-card"><h2>Build problems</h2>';
      if (eng.status === "paused")
        h += '<p class="small"><b>The engine is paused</b>' + (eng.reason ? ": " + H.esc(eng.reason) : "") + ".</p>";
      if (pz.length) {
        h += '<p class="small"><b>' + (pz.length === 1 ? "1 page is paused" : pz.length + " pages are paused") +
          "</b> by " + (pz.length === 1 ? "its" : "their") + " own check (the engine is not):</p>" +
          LV.table(pz.map(function (x) { return { page: x && x.name, reason: x && x.reason }; }),
            [{ k: "page", t: "Page" }, { k: "reason", t: "Reason" }]);
      }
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
    // LV3: the engine check (the build's gate: flags.engine ok / paused / none) with the stamp it checks against
    var ec = d.engine || {}, es = eng.status || "none";
    var engLine = '<div class="small lv-eng">Engine check: <span class="pill ' +
      (es === "ok" ? "ok" : es === "paused" ? "warn" : "") + '">' +
      H.esc(es) + "</span>" + (es === "none" ? ' <span class="muted">no engine page in this build</span>' : "") +
      (eng.reason ? " " + H.esc(eng.reason) : "") + (ec.stamp_made ? " \u00b7 stamp of " + H.esc(ec.stamp_made) : "") +
      (ec.restamped_at ? " \u00b7 re-stamped " + H.esc(ec.restamped_at) : "") + "</div>";
    h += '<div class="card"><h2>This site</h2><div class="small">Built ' + H.esc(ix.built_at) + " (" + H.esc(H.ago(ix.built_at)) + ")" +
      (bad.length ? ' \u00b7 <span class="bad">not current: ' + H.esc(bad.join(", ")) + "</span>" : " \u00b7 every page current") +
      "</div>" + engLine + '<div class="small" data-out="simerr"></div>' +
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
    // R4 SITE2 (contract C-5, S17 m9): the days without an automation run and the days the laptop was on with no network
    var an = Array.isArray(d.auto_notes) ? d.auto_notes : d.auto_notes ? [d.auto_notes] : [];
    h += '<div class="card"><h2>Automation today (' + H.esc(d.today) + ")</h2>" + (sl.length ? LV.table(sl, [{ k: "slot", t: "Slot" },
      { k: "at", t: "Due" }, { k: "status", t: "", f: pill }, { k: "ran_at", t: "Ran" }, { k: "detail", t: "Detail" }]) :
      '<p class="muted small">No automation settings found.</p>') +
      an.map(function (s) { return '<p class="small warn lv-gap">' + H.esc(s) + "</p>"; }).join("") + "</div>";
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
    // LV3 (review I2): Today's "Sim this game" links could not be made in this build (today.json sim_error)
    var simErr = H.data("today").then(function (t) {
      var o = q('[data-out="simerr"]');
      if (o && t && t.sim_error) o.innerHTML = '<span class="warn">Sim links on Today could not be made</span> ' +
        '<span class="muted">(' + H.esc(t.sim_error) + "; the slip cards are not affected)</span>";
    }, function () { /* no Today file: no note */ });
    // Phone check (HUB.phone: facts about this phone; the Blob worker is started for real under the CSP)
    var yn = function (v, good) {
      var s = v === true ? "yes" : v === false ? "no" : "unknown";
      return '<span class="' + (v === good ? "good" : v === !good ? "warn" : "muted") + '">' + s + "</span>";
    };
    var why = function (s) { return s ? ' <span class="muted">' + H.esc(s) + "</span>" : ""; };
    var plural = function (n) { n = Number(n); return isFinite(n) ? (n === 1 ? "1 game" : n + " games") : ""; };
    var espnTxt = function (r) {
      if (!r) return '<span class="muted">not checked</span>';
      var at = H.timeCT(new Date(r.at).toISOString());
      // LVT (S15 R4): ESPN lists about half of D1 games; the label lv_espn_listed says so (R4 SITE2: games = "1 game" /
      // "N games", LVT O1; the tail says the others get PEAR's final at each site build, S16.1)
      return r.ok ? yn(true, true) + ' <span class="muted">' + H.label({ key: "lv_espn_listed", games: plural(r.n), time: at }) +
        "</span>" :
        yn(false, true) + ' <span class="muted">(' + H.esc(r.why + ", " + at) + ")</span>";
    };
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
        ["Key stored on this phone", yn(f.key_stored, true)],
        // LV3: one request to ESPN's public scoreboard when tapped (lib_lv_espn.js: the one outside host; it tests CORS
        // even in January, when ESPN lists no game). Not sent on its own: a Status visit makes no outside request.
        ["ESPN scores reachable", '<span data-out="espn">' + espnTxt(typeof LVE === "undefined" ? null : LVE.last()) +
          '</span> <button class="btn small lv-espn" data-act="espn">Check</button>']
      ];
      var bench = VIEWS.sim ? '<p class="small"><a href="#sim/bench">Phone speed test</a> (runs the simulator here and times it)</p>' : "";
      q("#st-phone").innerHTML = "<h2>Phone check</h2><div class=\"tablewrap\"><table class=\"phone\"><tbody>" +
        rs.map(function (r) {
          return "<tr><td>" + H.esc(r[0]) + "</td><td>" + r[1] + "</td></tr>";
        }).join("") + "</tbody></table></div>" + bench +
        '<p class="small"><button class="btn small" data-act="debug">Copy debug info</button> ' +
        '<span class="muted" data-out="debug"></span></p>' +
        '<p class="muted small">Debug info is the build time, the bundle file names and these phone facts: no data rows.</p>';
      var eb = q('[data-act="espn"]'), eo = q('[data-out="espn"]');
      if (eb) eb.onclick = function () {
        if (typeof LVE === "undefined") return;
        eb.disabled = true; eo.innerHTML = '<span class="muted">asking ESPN&hellip;</span>';
        var done = function () { eo.innerHTML = espnTxt(LVE.last()); eb.disabled = false; };
        LVE.fetchOnce(H.ct.date(), null, {}).then(done, done);
      };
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
    return Promise.all([news, phone, simErr]);
  });
} };
;
// view_today.js -- Today (packages LV2, LV3, LVT). The newest slip's BET and HELD games come first and are never paged
// away or hidden by a chip (each BET card shows the slip's own time); logged bets of the day next; then the other games,
// 30 at a time, filtered by the chips. Below: the day's K props (paper), tomorrow, yesterday's bets and finals. Before
// the season: the opening weekend from PEAR's 2027 schedule (facts only, credited) and what starts when.
// Every BET card carries data-bet = "event_id|side|bet_line|price|stake|book" (the test reconciles it with the slip).
// LV3: live ESPN scores while the page is open on today's date on the https site (lib_lv_espn.js: every 60 s while
// visible, from 15 min before the first pitch; on a failure the build's scores stay, "scores as of <time>");
// #today/demo, the demo days (every card stamped with the label key "demo", results hidden).
// LVT (SETTLED S15 R4 / R5): ESPN lists about half of D1 games, so the live line says how many (the label
// lv_live_cov in R/labels.R; k = the cards ESPN listed in its newest answer, games = the games on the page, "1 game" /
// "N games": R4 SITE2, LVT O1); the other cards keep the build's state. R4 SITE2 (S16.1, G-7): each build gives the
// cards ESPN does not list PEAR's final score ("Final (PEAR)", score_src "pear"; never a LIVE pill), one line says how
// many (lv_pear_finals; the cards ESPN lists but has not updated are counted apart, lv_pear_stale: REVIEW_SITE2 N-1),
// PEAR's finals of games with no card sit in one "Other finals (PEAR)" table, and PEAR is credited; a BET / HELD /
// logged card with PEAR's final says the bet is graded by cbb_slip from ESPN (the line goes while ESPN's live answer
// shows that card: REVIEW_SITE2 N-6). The poller
// judges "every game final", and stops, ONLY on the cards ESPN lists (before its first answer: the cards the build
// matched to an ESPN event; a card with PEAR's final and no ESPN event is never one), and stops 6 h after the last
// listed start at the latest, never later than 6 h after the Central day's end (lib_lv_espn.js until; REVIEW_LVT N1).
// R4 SITE2 (REVIEW_R3T NIT-2, R4-R13): that cap and the first start come from the cards ESPN lists too (every card
// when it lists none); a page whose every card is final (PEAR's or the build's) with none listed starts no poller. A
// card ESPN listed before (at the build or in an earlier answer) and no longer lists drops its LIVE pill and shows the
// build's own state (PEAR's final when the build gave it one). The page works on copies of the cards: the cached today
// file is never changed.
// R4 SITE2 add-on (SETTLED S18 18.3 b, HD-6 RV-B): a BET re-priced by a later slip says "(logged earlier)" and, when
// the ledger's terms differ, shows them with the cbb_bet() call for the slip's numbers (I-1); the card's ledger row is
// the one the slip names, "N more logged bets" when the game has more (I-1); placed terms with line_got on the card and
// on Yesterday's bets, a placed bet's own result and profit there (I-3); quarter lines with 2 decimals, the gap with 2
// (N-1); HELD reasons as cbb_slip's texts (N-3).
// "Sim this game" after the flip on a card that is no BET, HELD or logged-bet card (the link sits below the card's
// cbb_slip blocks and opens the Sim page; it never pre-fills a line, a temperature or a wind). LVT (NEW-1 / O8): drawn
// only while the eng sub-index lists eng/js AND eng/2027/league with status ok (the root flags.engine is not enough).
VIEWS.today = { tab: { label: "Today", order: 10 }, render: function (el, arg) {
  var H = HUB, demo = arg === "demo";
  return H.data(demo ? "demo/today" : "today").then(function (x) {
    if (!x) { el.innerHTML = '<div class="card muted">' + (demo ? "The demo is" : "Today is") + " not built yet.</div>"; return; }
    if (demo) { VIEWS.today.demoPage(el, x); return; }
    return VIEWS.today.page(el, x, {});     // LVT: a Promise while the eng sub-index loads (the route waits for it)
  });
}, demoPage: function (el, x) {
  var H = HUB, days = Array.isArray(x.days) ? x.days : [], sel = H.store.get("lv.demoDay", "");
  var pick = days.filter(function (d) { return d && d.id === sel; })[0] || days[0];
  if (!pick) { el.innerHTML = '<div class="card muted">The demo has no day.</div>'; return; }
  var head = '<div class="lv"><div class="card lv-demo-head">' + '<div class="lv-demo">' + H.label(x.label || "demo") + "</div>" +
    '<div class="small">Made-up and replayed days to try the money pages: nothing here is a live slip, and every result is ' +
    'hidden. <a href="#bets/demo">Bets demo</a> \u00b7 <a href="#today">Back to Today</a></div><div class="chips">' +
    days.map(function (d) {
      return '<button data-lv-demo="' + H.esc(d.id) + '" class="' + (d === pick ? "on" : "") + '">' + H.esc(d.title || d.id) + "</button>";
    }).join("") + "</div></div></div>";
  el.innerHTML = head + '<div class="lv-demo-day"></div>';
  Array.prototype.forEach.call(el.querySelectorAll("button[data-lv-demo]"), function (b) {
    b.onclick = function () { H.store.set("lv.demoDay", b.getAttribute("data-lv-demo")); VIEWS.today.demoPage(el, x); };
  });
  var host = el.querySelector(".lv-demo-day");
  VIEWS.today.page(host, pick, { demo: true, label: x.label || "demo" });
}, page: function (el, d, opt) {
  var H = HUB, STEP = 30;
  opt = opt || {};
  var own = function (o, k) { return o != null && Object.prototype.hasOwnProperty.call(o, k); };
  // LVT: copies of the cards (the live scores change them; the build's own card stays in base, by key)
  var base = {}, games = (d.games || []).map(function (g) {
    var c = {}; for (var k in g) if (own(g, k)) c[k] = g[k];
    if (g && g.key != null) base[g.key] = g;
    return c;
  });
  var filt = H.store.get("lv.todayFilter", "lines"), shown = STEP, extra = {}, live = null;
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
  // R4 SITE2 (LVT O1): a game count as "1 game" / "N games" for the labels
  function plural(n) { n = Number(n); return isFinite(n) ? (n === 1 ? "1 game" : n + " games") : ""; }
  // R4 SITE2 (RV-B N-1): a line or a total with 1 decimal, 2 when it is a quarter (cbb_slip's consensus line is a
  // median: 11.25 must not read 11.3)
  function ln(x) {
    var v = Number(x); if (x == null || x === "" || isNaN(v)) return H.num(x, 1);
    return H.num(v, Math.abs(v * 2 - Math.round(v * 2)) > 1e-9 ? 2 : 1);
  }
  // R4 SITE2 (RV-B I-1 / I-3): one bet's terms "OVER 9.5 -110 at draftkings \u00b7 $25" (every part escaped)
  function terms(side, line, price, book, stake) {
    return H.esc(String(side == null ? "" : side).toUpperCase()) + " " + ln(line) + " " + H.odds(price) +
      (book ? " at " + H.esc(book) : "") + (stake != null ? dot + H.money(stake) : "");
  }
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
    return '<div class="lineup"><div><span>Total</span>' + ln(g.line) + "</div><div><span>Over / under</span>" +
      H.odds(g.over) + " / " + H.odds(g.under) + "</div><div><span>Fair (rule)</span>" + H.num(g.fair, 2) +
      ' <span class="' + (Math.abs(g.gap) >= 1 ? "warn" : "muted") + '">' + H.sgn(g.gap, 2) + "</span></div>" +
      "<div><span>Weather</span>" + (g.temp_f == null ? dash : H.num(g.temp_f, 0) + "\u00b0F " + H.num(g.wind_mph, 0) + " mph") +
      "</div><div><span>Books</span>" + H.num(g.books, 0) + "</div><div><span>Line seen</span>" +
      (g.seen_at ? H.esc(H.timeCT(g.seen_at)) : dash) + "</div></div>";
  }
  function ruleBlock(g) {
    var r = g.rule, at = '<span class="lv-slipat">' + H.esc(slipTime(r.at)) + "</span>";
    // R4 SITE2 (RV-B I-1): a BET an earlier slip logged and this slip re-priced (cbb_slip's new = FALSE) is marked as
    // cbb_slip prints it; never in replay (cbb_slip prints no marker there)
    var earlier = r.id != null && r.new === false && !d.replay;
    if (isBet(g)) return '<div class="rule"><span class="pill bet">BET' + (r.id != null ? " #" + H.esc(r.id) : "") + "</span> " +
      H.esc(String(r.side).toUpperCase()) + " " + ln(r.bet_line) + " " + H.odds(r.price) + " at " + H.esc(r.book) +
      dot + "EV " + H.pct(r.ev) + dot + H.money(r.stake) +
      (earlier ? ' <span class="muted small lv-earlier">(logged earlier)</span>' : "") +
      '<div class="muted small">good to ' + H.odds(r.good_to) + " there" + dot + at + "</div>" + ledgerTerms(g) + "</div>";
    // R4 SITE2 (RV-B N-3): the HELD reasons as cbb_slip's texts (b_today.R rule.why), joined by "; "
    if (isHeld(g)) return '<div class="rule"><span class="pill held">HELD</span> ' + H.esc(String(r.side).toUpperCase()) + " " +
      ln(r.bet_line) + " \u2014 " + H.esc(r.why || String(r.held || "").replace(/_/g, " ")) +
      '<div class="muted small">' + at + "</div></div>";
    return "";
  }
  // R4 SITE2 (RV-B I-1): the ledger keeps the FIRST listing's terms (cbb_bet(id) records those); when this slip's terms
  // differ and the bet is not placed yet, say so under the BET line, with the cbb_bet() call for the numbers above
  // (never in replay, like the marker)
  function ledgerTerms(g) {
    var r = g.rule, m = g.my, a = [];
    if (r.id == null || r.new === true || d.replay || !m || String(m.id) !== String(r.id) || m.placed) return "";
    if (String(r.book) !== String(m.book)) a.push('book = "' + r.book + '"');
    if (Number(r.bet_line) !== Number(m.bet_line)) a.push("line = " + r.bet_line);
    if (Number(r.price) !== Number(m.price)) a.push("price = " + r.price);
    if (Number(r.stake) !== Number(m.stake)) a.push("stake = " + r.stake);
    if (!a.length) return "";
    return '<div class="small warn lv-ledger">logged earlier as #' + H.esc(m.id) + ": " +
      terms(m.side, m.bet_line, m.price, m.book, m.stake) + " \u2014 the ledger keeps these; if you place the numbers " +
      "above, record them with " + H.esc("cbb_bet(" + [m.id].concat(a).join(", ") + ")") + "</div>";
  }
  // the ledger row of the card (R4 SITE2, RV-B I-1 / I-3): placed -> the terms Greg got (line_got included); not placed
  // -> the terms the ledger holds; "N more logged bets on this game" when the game has more than one ledger row
  function myBlock(my) {
    var res = my.placed ? (my.result_got || "") : (my.result || ""), more = Number(my.n) - 1;
    return '<div class="rule">' + (my.placed ? '<span class="pill ok">PLACED</span> ' +
      terms(my.side, my.line_got != null ? my.line_got : my.bet_line, my.price_got, my.book_got, my.stake_got) :
      '<span class="pill">logged #' + H.esc(my.id) + "</span> " + terms(my.side, my.bet_line, my.price, my.book, my.stake) +
      dot + "not placed") +
      (res ? dot + resCell(res) + " " + H.money(my.placed ? my.profit_got : my.profit) : "") +
      (my.close_line != null ? ' <span class="muted small">close ' + ln(my.close_line) + "</span>" : "") +
      (more > 0 ? '<div class="small muted lv-moreled">' + more + " more logged bet" + (more === 1 ? "" : "s") +
        ' on this game (<a href="#bets' + (opt.demo ? "/demo" : "") + '">Bets</a>)</div>' : "") + "</div>";
  }
  // the score and the state of a card: their own spans, so the live scores can change them in place
  function scoreHtml(g) {
    var on = (g.state === "in" || g.state === "post") && g.away_score != null;
    return on ? H.num(g.away_score, 0) + "\u2013" + H.num(g.home_score, 0) : "";
  }
  function whenHtml(g) {
    // LVT (R5): a card ESPN no longer lists shows the build's state without the LIVE pill (g.gone, set by liveApply)
    if (g.state === "in" && g.gone) return '<span class="lv-stale">' + H.esc(g.detail || "in progress") + "</span>";
    if (g.state === "in") return '<span class="pill live">' + H.esc(g.detail || "LIVE") + "</span>";
    if (g.state === "post") return '<span class="pill">' + H.esc(g.detail || "Final") + "</span>";
    return g.start ? H.esc(H.timeCT(g.start)) + " CT" : "";
  }
  // "Sim this game" (R/b_today.R .td_sims: after the flip, both teams in the 2027 league; never a BET / HELD / logged
  // card) or the "no sim" label of a team without a 2027 game. LVT (VERIFY_RFIX NEW-1, LV3 O8): the link is drawn only
  // while the Sim page can open the game: the eng sub-index lists eng/js (the engine) AND eng/2027/league (the 2027
  // league) with status ok. The root flags.engine is not enough: a pause of any other gated output (the tournament
  // sim's pin) sets it to paused, and a first flip build under a diamond_sim lock lists eng/2027/league "missing"
  // while it stays ok. Until the eng sub-index is loaded no link is drawn; page() loads it (H.list) and draws again.
  function engState(loaded) {                   // "ok" | "no" | "load" (the eng sub-index is not loaded yet)
    var fi = function (n) { return H.fileInfo ? H.fileInfo(n) : null; };
    var a = fi("eng/js"), b = fi("eng/2027/league");
    if (a || loaded) return a && b && a.status === "ok" && b.status === "ok" ? "ok" : "no";
    return own((H.index() || {}).subs, "eng") ? "load" : "no";
  }
  var wantSim = !opt.demo && games.some(function (g) {
    return !pinned(g) && g.sim && typeof g.sim.route === "string" && /^sim\//.test(g.sim.route);
  });
  var eng = wantSim ? engState(false) : "no", simOk = eng === "ok";
  function simBlock(g) {
    if (isBet(g) || isHeld(g) || g.my) return "";
    if (g.sim && typeof g.sim.route === "string" && /^sim\//.test(g.sim.route))
      return simOk ? '<div class="lv-sim small"><a class="lv-simlink" href="#' + H.esc(g.sim.route) + '">Sim this game</a></div>' : "";
    if (g.nosim) return '<div class="lv-sim small">' + H.label(g.nosim) + "</div>";
    return "";
  }
  function game(g) {
    var rk = function (v) { return v ? '<span class="rank">' + H.esc(v) + "</span>" : ""; };
    var attr = ' data-key="' + H.esc(g.key) + '"', c = "card game lv-game";
    if (isBet(g)) { attr += ' data-bet="' + H.esc(betKey(g)) + '"'; c += " lv-bet"; }
    else if (isHeld(g)) { attr += ' data-held="' + H.esc(heldKey(g)) + '"'; c += " lv-held"; }
    if (g.my) attr += ' data-led="' + H.esc(LV.key(g.my.id)) + '"';
    var sc = scoreHtml(g);
    var s = '<div class="' + c + '"' + attr + '><div class="row"><span class="teams grow">' + rk(g.away_rank) +
      H.esc(g.away) + (g.neutral ? " vs " : " @ ") + rk(g.home_rank) + H.esc(g.home) +
      ' <span class="score lv-sc">' + sc + "</span></span>" + '<span class="small lv-st">' + whenHtml(g) + "</span></div>";
    var where = [g.venue, g.indoor ? "indoor" : null, g.neutral ? "neutral site" : null].filter(Boolean).map(H.esc).join(dot);
    if (where || g.tv) s += '<div class="muted small">' + where + (g.tv ? (where ? dot : "") + H.esc(g.tv) : "") + "</div>";
    if (g.line != null) s += lineBlock(g);
    if (g.line_missing) s += '<div class="lv-flag small"><span class="pill warn">line row missing</span> ' +
      "the games log has no row for this game: the numbers above are the slip's own</div>";
    else if (g.line_date) s += '<div class="lv-flag small muted">line row dated ' + H.esc(g.line_date) + "</div>";
    if (g.rule) s += ruleBlock(g);
    if (g.my) s += myBlock(g.my);
    // R4 SITE2: a BET / HELD / logged card showing PEAR's final, not graded yet: the grade stays cbb_slip's (ESPN)
    if (g.score_src === "pear" && pinned(g) && !(g.my && (g.my.result || g.my.result_got)) && !opt.demo)
      s += '<div class="small muted lv-pearmoney">' + H.label("lv_pear_money") + "</div>";
    return s + simBlock(g) + "</div>";
  }
  // LVT (R4): after an ESPN answer the label lv_live_cov (k, games, time); the failure and "scores as of" texts as before
  function liveLine() {
    if (opt.demo) return "";
    var h = live && live.at ? H.label({ key: "lv_live_cov", k: live.k, games: plural(games.length),
      time: H.timeCT(new Date(live.at).toISOString()) }) :
      live && live.fail ? H.esc("ESPN's live scores could not be read (" + live.fail + "): scores as of " +
        (d.scores_as_of ? H.timeCT(d.scores_as_of) + " CT" : "the last build")) :
      d.scores_as_of ? H.esc("Scores as of " + H.timeCT(d.scores_as_of) + " CT") : "";
    return h ? '<div class="small muted lv-live">' + h + "</div>" : "";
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
    // data-lv-live: why the live scores run or not (the tests read it: on, wait, demo, replay, notday, final, nothttps,
    // late)
    h += '<div class="lv-livebox" data-lv-live="' + H.esc(liveWhy) + '">' + liveLine() + "</div>";
    // R4 SITE2 (S16.1, G-7): the games that show PEAR's final score (cards and the "Other finals" table), credited;
    // REVIEW_SITE2 N-1: the cards ESPN lists but has not updated (n_stale) are not "games ESPN does not list"
    var pf = d.pear_finals, nst = pf ? Math.max(0, Number(pf.n_stale) || 0) : 0;
    var npf = pf ? Math.max(0, (Number(pf.n_filled) || 0) - nst) + (Number(pf.n_other) || 0) : 0;
    var pat = pf && pf.as_of ? H.timeCT(pf.as_of) : "";
    if ((npf > 0 || nst > 0) && !opt.demo) h += '<div class="small muted lv-pear">' +
      (npf > 0 ? H.label({ key: "lv_pear_finals", games: plural(npf), time: pat }) : "") +
      (nst > 0 ? (npf > 0 ? dot : "") + H.label({ key: "lv_pear_stale", games: plural(nst) }) : "") +
      dot + H.label(pf.credit || "credit_pear_scores") + "</div>";
    if (d.pear_error && !opt.demo) h += '<div class="small warn lv-pearerr">PEAR\'s final scores could not be read (' +
      H.esc(d.pear_error) + "): the games ESPN does not list show no score; the slip is not affected.</div>";
    // LVT (NEW-2): a saved ESPN scoreboard of an unexpected shape was left out by the build (b_today.R espn_error)
    if (d.espn_error && !opt.demo) h += '<div class="small warn lv-espnerr">ESPN\'s saved scoreboard could not be read (' +
      H.esc(d.espn_error) + "): its scores are left out until the next build; the slip is not affected.</div>";
    // the "Sim this game" links could not be made (b_today.R: the links are best-effort; every slip card is kept)
    if (d.sim_error && !opt.demo) h += '<div class="small muted lv-simerr">Sim links could not be made (' + H.esc(d.sim_error) +
      "): the slip and the scores are not affected.</div>";
    // the ledger message names the file and, when it stays cut off or empty, how to clear it (io.R; REVIEW_R2b L1)
    if (lg.error) h += '<div class="small bad">The ledger could not be read (' + H.esc(lg.error) +
      "): your logged bets are not shown.</div>";
    if (d.klog_unreadable) h += '<div class="small bad lv-kbad">The K props log could not be read (being rewritten, or ' +
      "damaged): K props are not shown.</div>";
    if (lg.open_earlier) h += '<div class="small warn">' + lg.open_earlier + (lg.open_earlier === 1 ? " bet" : " bets") +
      ' from earlier days not graded yet (<a href="#bets' + (opt.demo ? "/demo" : "") + '">Bets</a>).</div>';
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
    if (t.src === "lines") cols.push({ k: "line", t: "Total", r: true, f: function (v) { return ln(v); } });
    return '<div class="card"><h2>Tomorrow' + dot + day(t.day) + " (" + rs.length + ")</h2>" + LV.table(pg.rows, cols) +
      pg.btn + (t.src === "pear" ? credit() : "") + "</div>";
  }
  function yesterday(y) {
    y = y || {}; var yb = H.rows(y.bets), yf = H.rows(y.finals), h = "";
    if (!yb.length && !yf.length) return "";
    h += '<div class="card"><h2>Yesterday' + dot + day(y.day) + "</h2>";
    // R4 SITE2 (RV-B I-3): a placed bet shows the terms Greg got and ITS result and profit (graded by cbb_slip from
    // line_got / price_got / stake_got), never the rule's: a push at the line he got is not shown as the rule's win;
    // the listed terms follow in grey when they differ
    var placed = function (r) { return r.placed === "y"; };
    if (yb.length) h += "<h3>Your bets</h3>" + LV.table(yb, [{ k: "id", t: "#", sm: false }, { k: "away", t: "Game", f: gameCell },
      { k: "side", t: "Bet", f: function (v, r) {
        if (!placed(r)) return H.esc(String(v).toUpperCase()) + " " + ln(r.bet_line) + " " + H.odds(r.price);
        var gl = r.line_got != null ? r.line_got : r.bet_line, gp = r.price_got != null ? r.price_got : r.price;
        var dif = Number(gl) !== Number(r.bet_line) || Number(gp) !== Number(r.price) ||
          (r.book_got && String(r.book_got) !== String(r.book));
        return '<span class="pill ok lv-yplaced">PLACED</span> ' + H.esc(String(v).toUpperCase()) + " " + ln(gl) + " " +
          H.odds(gp) + (dif ? ' <span class="muted small">(listed ' + ln(r.bet_line) + " " + H.odds(r.price) + " at " +
          H.esc(r.book) + ")</span>" : "");
      } },
      { k: "book", t: "Book", f: function (v, r) { return H.esc(placed(r) && r.book_got ? r.book_got : v); } },
      { k: "actual", t: "Final", r: true },
      { k: "result", t: "", f: function (v, r) { return resCell(placed(r) ? r.result_got : v); } },
      { k: "profit", t: "$", r: true, f: function (v, r) {
        return placed(r) ? H.money(r.profit_got) + (r.stake_got != null ? ' <span class="muted small">on ' +
          H.money(r.stake_got) + "</span>" : "") : H.money(v);
      } }]);
    if (yf.length) {
      var pg = paged("fin", yf, STEP);
      h += "<h3>Finals (" + yf.length + ")</h3>" + LV.table(pg.rows, [{ k: "away", t: "Game", f: gameCell },
        { k: "away_score", t: "Score", r: true, f: scoreCell },
        { k: "detail", t: "", sm: false }]) + pg.btn;
      // R4 SITE2: PEAR's finals among them (marked on the score: the detail column hides on a phone), credited
      if (y.credit) h += '<p class="small muted">' + H.label(y.credit) + "</p>";
    }
    return h + "</div>";
  }
  // a final's score; R4 SITE2: "PEAR" after one of PEAR's (yesterday's finals and the "Other finals" table)
  function scoreCell(v, r) {
    return H.num(r.away_score, 0) + "\u2013" + H.num(r.home_score, 0) +
      (r.src === "pear" ? ' <span class="muted small lv-pearsrc">PEAR</span>' : "");
  }
  // R4 SITE2 (G-7): PEAR's finals of the day's games that have no card, one compact table (never new cards)
  function otherFinals(rs) {
    if (!rs.length || opt.demo) return "";
    var pg = paged("pearother", rs, STEP);
    return '<div class="card lv-pearother"><h2>Other finals (PEAR) (' + rs.length + ")</h2>" +
      LV.table(pg.rows, [{ k: "away", t: "Game", f: gameCell }, { k: "away_score", t: "Score", r: true, f: scoreCell }]) +
      pg.btn + '<p class="small muted">' + H.label((d.pear_finals && d.pear_finals.credit) || "credit_pear_scores") +
      "</p></div>";
  }
  function chips(nl, n) {
    return '<div class="chips">' + [["lines", "With a total (" + nl + ")"], ["all", "All games (" + n + ")"]].map(function (c) {
      return '<button data-f="' + c[0] + '" class="' + (filt === c[0] ? "on" : "") + '">' + c[1] + "</button>";
    }).join("") + "</div>";
  }
  // the demo: every card stamped (the label key "demo"), drawn again after every redraw
  function stampCards() {
    if (!opt.demo) return;
    var st = '<div class="lv-demo">' + H.label(opt.label || "demo") + "</div>";
    Array.prototype.forEach.call(el.querySelectorAll(".card"), function (c) {
      if (!c.querySelector(".lv-demo")) c.insertAdjacentHTML("afterbegin", st);
    });
  }
  function draw() {
    var pin = games.filter(pinned), rest = games.filter(function (g) { return !pinned(g); });
    var bets = pin.filter(isBet), held = pin.filter(isHeld), mine = pin.filter(function (g) { return !isBet(g) && !isHeld(g); });
    var nl = rest.filter(function (g) { return g.line != null; }).length;
    var pool = filt === "all" ? rest : rest.filter(function (g) { return g.line != null; });
    var h = '<div class="lv">' + (opt.demo ? "" : H.freshness("today", d, "day")) + header();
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
    h += otherFinals(H.rows(d.pear_other));
    var sc = H.rows(d.schedule);
    if (sc.length) {
      var pg = paged("sched", sc, STEP);
      h += '<div class="card"><h2>The day\'s schedule (' + sc.length + ")</h2>" + LV.table(pg.rows, [{ k: "time", t: "Time" },
        { k: "away", t: "Game", f: gameCell }, { k: "conf", t: "Conf.", sm: false, f: confCell }]) + pg.btn + credit() + "</div>";
    }
    if (d.kprops) h += kprops(d.kprops);
    h += tomorrow(d.tomorrow) + yesterday(d.yesterday);
    var ix = H.index() || {};
    if (!opt.demo && ix.subs && Object.prototype.hasOwnProperty.call(ix.subs, "demo"))
      h += '<p class="small muted lv-demolink"><a href="#today/demo">Demo days</a>: try the money pages on made-up days.</p>';
    el.innerHTML = h + "</div>";
    LV.bind(el);
    stampCards();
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
  // ---- live scores (lib_lv_espn.js): only for today's date (by this phone's clock), never in replay or on the demo
  // LVT (R5): cov = the keys of the cards ESPN listed in its newest answer (null before the first answer: then the
  // cards the build matched to an ESPN event, g.espn_id). A card listed before (g.espn_id: by the build or by an earlier
  // answer) and missing now goes back to the build's own state and score, without the LIVE pill (g.gone).
  var cov = null;
  function liveApply(res) {
    var m = LVE.match(games.map(function (g) {
      return { key: g.key, espn_id: g.espn_id, away: g.away, home: g.home, start: g.start };
    }), res.events);
    var cards = el.querySelectorAll(".lv-game");
    cov = {};
    games.forEach(function (g) {
      var x = m[g.key], b = own(base, g.key) ? base[g.key] : {};
      if (x) {
        var e = x.ev;
        cov[g.key] = true; g.gone = false;
        g.state = e.state; g.detail = e.detail; g.inning = e.inning; if (!g.espn_id) g.espn_id = e.id;
        if (e.away_score != null || e.home_score != null) {
          g.away_score = x.swap ? e.home_score : e.away_score; g.home_score = x.swap ? e.away_score : e.home_score;
        }
        g.score_src = null;                // R4 SITE2 (REVIEW_SITE2 N-6): ESPN's answer, not PEAR's final, shows now
      } else if (g.espn_id != null) {
        g.state = b.state; g.detail = b.detail; g.inning = b.inning; g.away_score = b.away_score;
        g.home_score = b.home_score; g.score_src = b.score_src; g.gone = true;
      } else return;
      for (var i = 0; i < cards.length; i++) {
        if (cards[i].getAttribute("data-key") !== String(g.key)) continue;
        var s = cards[i].querySelector(".lv-sc"), w = cards[i].querySelector(".lv-st");
        var pm = cards[i].querySelector(".lv-pearmoney");
        if (s) s.innerHTML = scoreHtml(g);
        if (w) w.innerHTML = whenHtml(g);
        if (pm) pm.hidden = g.score_src !== "pear";      // the money-card line only under PEAR's final
      }
    });
  }
  function liveNote() { var b = el.querySelector(".lv-livebox"); if (b) b.innerHTML = liveLine(); }
  // every game ESPN lists is final (and it lists one at least); a card ESPN does not list never keeps the poller on.
  // R4 SITE2: with no card listed, a page whose every card is final (PEAR's final, or the build's) counts as final too
  function covered(g) { return cov ? own(cov, g.key) : g.espn_id != null; }
  function isPost(g) { return g.state === "post"; }
  function allFinal() {
    var c = games.filter(covered);
    return c.length > 0 ? c.every(isPost) : games.length > 0 && games.every(isPost);
  }
  // R4 SITE2 (REVIEW_R3T NIT-2, R4-R13): the cards the cap and the first start come from: the cards ESPN lists, every
  // card when it lists none (before ESPN's first answer: the cards the build matched to an ESPN event)
  function pollSet() { var c = games.filter(covered); return c.length ? c : games; }
  // the latest stop: 6 h after the last listed start, and never later than 6 h after the Central day's 23:59 (REVIEW_LVT
  // N1: a start a year off); no start on any of those cards: the Central day's 23:59
  function msOf(s) { var t = s ? Date.parse(String(s).replace(/T(\d{2}:\d{2})Z$/, "T$1:00Z")) : NaN; return isFinite(t) ? t : null; }
  function liveUntil() {
    var t = null, e = H.ct && H.ct.fromCentral ? H.ct.fromCentral(d.day + " 23:59") : null, H6 = 6 * 3600000;
    var end = e && isFinite(e.getTime()) ? e.getTime() : null;
    pollSet().forEach(function (g) { var x = msOf(g.start); if (x != null && (t == null || x > t)) t = x; });
    if (t == null) return end;
    return end == null ? t + H6 : Math.min(t + H6, end + H6);
  }
  // The live scores run only for today's date (by this phone's clock), never in replay or on the demo, and only on
  // the real site: the phone opens it over https (GitHub Pages); a test harness page (file://) never asks ESPN, even
  // on a day whose date is the run's own (review I3). From 15 min before the first listed pitch until every game ESPN
  // lists is final, and never 6 h or more after the last listed start ("late"; R4 SITE2: listed = pollSet()).
  function liveGate() {
    if (opt.demo) return "demo";
    if (d.replay) return "replay";
    if (typeof LVE === "undefined" || !games.length) return "none";
    if (d.day !== H.ct.date()) return "notday";
    if (allFinal()) return "final";
    if (typeof location === "undefined" || location.protocol !== "https:") return "nothttps";
    var u = liveUntil(); if (u != null && Date.now() >= u) return "late";
    var t0 = LVE.firstAt(pollSet()); return t0 && t0 > Date.now() ? "wait" : "on";
  }
  var liveWhy = liveGate();
  function alive() { return !!(el.isConnected !== false && document.body.contains(el)); }
  function startLive() {
    if (liveWhy !== "on" && liveWhy !== "wait") return;
    H.data("live/espn_map").then(function (mp) { return (mp && mp.map) || {}; }, function () { return {}; }).then(function (map) {
      if (!alive()) return;
      LVE.poller({ day: d.day, map: map, doc: document, alive: alive, firstAt: LVE.firstAt(pollSet()) || 0, done: allFinal,
        until: liveUntil(),
        onData: function (res, at) { liveApply(res); live = { at: at, k: Object.keys(cov || {}).length }; liveNote(); },
        onFail: function (e) { live = { fail: String((e && e.message) || e || "failed").slice(0, 80) }; liveNote(); } }).start();
    });
  }
  draw();
  startLive();
  // LVT (NEW-1): the eng sub-index was not loaded yet: load it, then draw the links when eng/js and eng/2027/league are
  // ok (the route waits for this Promise; a sub-index that cannot be read leaves the page without links)
  if (eng === "load") return H.list("eng").then(function () {
    if (engState(true) === "ok" && alive()) { simOk = true; draw(); }
  }, function () { /* no link */ });
} };
;
// view_tourney.js -- TS (round 3, 2026-12-22): the 2026 NCAA Tournament simulator page.
//   #tourney/2026[/sd=<seed>]   one whole simulated tournament (16 regionals, 8 super regionals, Omaha) played with the
//                               browser engine on the frozen 2026 final league, seeded: the same seed always plays the
//                               same tournament; "Next seed" plays seed + 1. A route with sd= plays at once (a link
//                               reproduces a run); after a run the route is rewritten with history.replaceState.
// Data (all encrypted, read with HUB.data): eng/2026/tourney (the bracket code: diamond_sim R/tournament.R ported, and
// its worker protocol; R/b_tourney.R), eng/js (the engine text), eng/2026/league, eng/2026/teams, the 64 field teams'
// eng/2026/team/<slug>, and a26/tourney (the archive's own tournament page: the field, the real winners, the real
// champion). The engine and the port run in a Blob worker (CSP worker-src blob:), else, when no worker starts within
// 5 s, on this thread one unit (a regional, a super, an Omaha bracket, the final) per setTimeout 0. The engine text is
// loaded here inside one function scope (window.HubTourneyRT), so the Sim page's global DiamondSim is never redefined.
// Labels are KEYS from the data (eng/2026/tourney label / credit; texts in R/labels.R). ASCII only (\u escapes);
// every data string is escaped before it reaches innerHTML; no inline handler. No tab: Back opens the 2026
// tournament page (#season/2026/tourney).
// R3T TST (2026-12-23): each game line of the cards shows its winner in bold; the paused card names no check (the
// banner gives the reason: the engine check, or the tournament code's own check, VERIFY_RFIX NEW-1).
(function () {
  "use strict";
  if (typeof VIEWS === "undefined" || typeof HUB === "undefined") return;
  var H = HUB, WAIT_MS = 5000, YEAR = "2026", NDASH = "\u2013", DOT = "\u00b7";
  var N = { code: "eng/2026/tourney", js: "eng/js", league: "eng/2026/league", teams: "eng/2026/teams", a26: "a26/tourney" };
  var ST = { rt: null, rtKey: "", workerText: "", runner: null, runnerWait: null, runnerKind: "", runnerWhy: "",
             teams: {}, job: 0, cache: {}, cacheKeys: [] };

  function esc(s) { return H.esc(s); }
  function card(html, cls) { return '<div class="card' + (cls ? " " + cls : "") + '">' + html + "</div>"; }
  function emit(state, info) {
    try { document.dispatchEvent(new CustomEvent("tourney:state", { detail: { state: state, info: info || null } })); }
    catch (e) { /* an old browser: no event */ }
  }
  function alive(el) { return !!(el && document.body && document.body.contains(el)); }
  function nowMs() { return (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now(); }
  function fileKey(n) { var f = H.fileInfo(n); return (f && f.file) || ""; }
  function unwrap(d, name) {
    if (!d || typeof d.text !== "string") throw new Error(name + " has no text");
    return JSON.parse(d.text);
  }
  function q(el, k) { return el.querySelector('[data-k="' + k + '"]'); }

  // ---- the route ----
  function parseRoute(arg) {
    var p = String(arg == null ? "" : arg).split("/"), out = { year: p[0] || YEAR, seed: null, bad: false };
    if (p.length > 1 && p[1] !== "") {
      var m = /^sd=(\d{1,10})$/.exec(p[1]);
      if (m && Number(m[1]) <= 4294967295) out.seed = Number(m[1]); else out.bad = true;
    }
    return out;
  }
  function routeOf(seed) { return "#tourney/" + YEAR + "/sd=" + seed; }

  // ---- pure HTML builders (the page and tests/test_tourney.R use them) ----
  // a card's game line "[stage ]G1: away 5, home 4" with the game's winner (team and score) in bold (R3T TST, S15:
  // VERIFY_TSHL); every part escaped
  function gameHtml(g, withStage) {
    function side(t, s) { var x = esc(t) + " " + esc(s); return t === g.winner ? "<b>" + x + "</b>" : x; }
    return (withStage ? esc(g.stage) + " " : "") + esc(g.game) + ": " + side(g.away, g.away_score) + ", " +
      side(g.home, g.home_score);
  }
  function realLine(label, real, sim) {
    if (real == null) return "";
    return '<div class="ts-real' + (real === sim ? " same" : "") + '">' + esc(label) + " <b>" + esc(real) + "</b>" +
      (real === sim ? " (the same)" : "") + "</div>";
  }
  var D = {
    regionals: function (res, info) {
      return info.regionals.map(function (R, i) {
        var w = res.regional_winners[i], gs = res.games.filter(function (g) { return g.stage === R.stage; });
        return '<div class="ts-reg"><div class="ts-rhead">' + esc(R.head) + "</div>" +
          R.teams.map(function (t, k) {
            return '<div class="ts-seed' + (t === w ? " win" : "") + '"><span class="ts-sn">' + (k + 1) + "</span>" +
              esc(t) + "</div>";
          }).join("") + realLine("Real winner:", R.real_winner, w) +
          '<div class="ts-games">' + gs.map(function (g) { return "<div>" + gameHtml(g, false) + "</div>"; }).join("") +
          "</div></div>";
      }).join("");
    },
    supers: function (res, info) {
      return info.supers.map(function (S, i) {
        var s = i + 1, st = "Super Regional (" + s + " v " + (17 - s) + ")", w = res.super_winners[i];
        var tt = [res.regional_winners[s - 1], res.regional_winners[16 - s]];
        var gs = res.games.filter(function (g) { return g.stage === st; });
        return '<div class="ts-reg"><div class="ts-rhead">' + esc("Super Regional: #" + s + " winner vs #" + (17 - s) +
          " winner") + "</div>" + tt.map(function (t) {
            return '<div class="ts-seed' + (t === w ? " win" : "") + '">' + esc(t) + "</div>";
          }).join("") + realLine("Real winner:", S.real_winner, w) +
          '<div class="ts-games">' + gs.map(function (g) { return "<div>" + gameHtml(g, false) + "</div>"; }).join("") +
          "</div></div>";
      }).join("");
    },
    cws: function (res, info) {
      var gs = res.games.filter(function (g) { return /^CWS/.test(g.stage); }), real = info.real;
      return '<div class="ts-reg ts-cws"><div class="ts-rhead">' + esc("College World Series, Omaha " + DOT +
        " simulated champion " + res.champion) + '</div><div class="ts-games">' +
        gs.map(function (g) { return "<div>" + gameHtml(g, true) + "</div>"; }).join("") + "</div>" +
        realLine("Real champion:", real.champion, res.champion) +
        (real.cws_teams.length ? '<div class="ts-real">' + esc("Real Omaha teams: " + real.cws_teams.join(", ")) + "</div>" : "") +
        "</div>";
    },
    log: function (res) {
      var h = '<table class="ts-logt"><thead><tr><th>Stage</th><th>Game</th><th>Away</th><th>Home</th>' +
        '<th class="r">Score</th><th>Winner</th></tr></thead><tbody>';
      res.games.forEach(function (g) {
        h += "<tr><td>" + esc(g.stage) + "</td><td>" + esc(g.game) + "</td><td>" + esc(g.away) + "</td><td>" + esc(g.home) +
          '</td><td class="r">' + esc(g.away_score + NDASH + g.home_score) + "</td><td>" + esc(g.winner) + "</td></tr>";
      });
      return h + "</tbody></table>";
    },
    champ: function (cmp) {
      return "Simulated champion: <b>" + esc(cmp.champion) + "</b> (real: " + esc(cmp.real_champion) + ")";
    },
    // the freshness banners of the page's outputs, each distinct text once (a failed engine check pauses four
    // outputs with one reason: one banner, not four; REVIEW_TS N2). The texts come from HUB.freshness (escaped).
    banners: function (list) {
      var seen = [];
      (list || []).forEach(function (h) { if (h && seen.indexOf(h) < 0) seen.push(h); });
      return seen.join("");
    }
  };

  // ---- loading ----
  function load() {
    var names = [N.code, N.js, N.league, N.teams, N.a26];
    return Promise.all(names.map(function (n) { return H.data(n); })).then(function (r) {
      var out = { raw: r, names: names, missing: [], paused: [] };
      names.forEach(function (n, i) {
        if (!r[i]) out.missing.push(n); else if (r[i].paused) out.paused.push(n);
      });
      if (out.missing.length || out.paused.length) return out;
      out.J = unwrap(r[0], N.code); out.E = unwrap(r[1], N.js); out.LG = unwrap(r[2], N.league);
      out.TL = unwrap(r[3], N.teams); out.A = r[4];
      return out;
    });
  }
  function banners(L) {
    return D.banners(L.names.map(function (n, i) { return H.freshness(n, L.raw[i], null, { phoneDate: false }); }));
  }
  function loadScript(text) {
    return new Promise(function (res, rej) {
      var u = URL.createObjectURL(new Blob([text], { type: "text/javascript" })), s = document.createElement("script");
      s.onload = function () { URL.revokeObjectURL(u); res(); };
      s.onerror = function () { URL.revokeObjectURL(u); rej(new Error("the tournament simulator's code did not load")); };
      s.src = u;
      document.head.appendChild(s);
    });
  }
  function loadRT(L) {
    var key = fileKey(N.js) + "|" + fileKey(N.code);
    if (ST.rt && ST.rtKey === key) return Promise.resolve(ST.rt);
    var J = L.J, E = L.E;
    var wrap = "window.HubTourneyRT = (function () {\n" + E.engine + "\n;\n" + J.core + "\n;\n" + J.worker +
      "\n;\nreturn { DiamondSim: DiamondSim, TourneyCore: TourneyCore, TourneyWorker: TourneyWorker };\n})();\n";
    return loadScript(wrap).then(function () {
      var rt = window.HubTourneyRT;
      if (!rt || !rt.DiamondSim || !rt.TourneyCore || rt.TourneyCore.VERSION !== J.version || !rt.TourneyWorker)
        throw new Error("the tournament simulator's code did not start");
      if (ST.runner) { try { ST.runner.terminate(); } catch (e) { /* gone */ } }
      ST.runner = null; ST.runnerWait = null; ST.cache = {}; ST.cacheKeys = [];
      ST.rt = rt; ST.rtKey = key; ST.workerText = E.engine + "\n;\n" + J.core + "\n;\n" + J.worker;
      return rt;
    });
  }
  function runner(rt) {
    if (ST.runner) return Promise.resolve(ST.runner);
    if (!ST.runnerWait) {
      ST.runnerWait = new Promise(function (res) {
        rt.TourneyWorker.pick(function () {
          if (typeof Worker === "undefined" || typeof Blob === "undefined" || typeof URL === "undefined") return null;
          var u = URL.createObjectURL(new Blob([ST.workerText], { type: "text/javascript" })), w = new Worker(u);
          setTimeout(function () { URL.revokeObjectURL(u); }, 30000);
          return w;
        }, function () { return rt.TourneyWorker.local(rt.DiamondSim, rt.TourneyCore); },
        function (fn, ms) { return setTimeout(fn, ms); }, WAIT_MS,
        function (w, kind, why) { ST.runner = w; ST.runnerKind = kind; ST.runnerWhy = why; res(w); });
      });
    }
    return ST.runnerWait;
  }
  function dropRunner() {
    if (ST.runner) { try { ST.runner.terminate(); } catch (e) { /* gone */ } }
    ST.runner = null; ST.runnerWait = null;
  }
  function slugList(info) {
    var out = [];
    info.field.forEach(function (r) { var s = info.slugs[r.team]; if (out.indexOf(s) < 0) out.push(s); });
    return out;
  }
  function loadTeams(slugs) {
    return Promise.all(slugs.map(function (s) {
      var n = "eng/2026/team/" + s, c = ST.teams[s];
      return H.data(n).then(function (d) {
        if (!d) throw new Error("no engine file for " + s);
        if (d.paused) throw new Error("the engine file for " + s + " is paused");
        var k = fileKey(n);
        if (!c || c.k !== k || !k) { c = { k: k, T: unwrap(d, n) }; ST.teams[s] = c; }
        return c.T;
      });
    }));
  }
  // the engine data of one run: the league file and the 64 team files (a new build of any of them = a new key)
  function dataKey(slugs) {
    return fileKey(N.league) + "|" + slugs.map(function (s) { return fileKey("eng/2026/team/" + s); }).join(",");
  }
  function remember(key, m) {
    if (!ST.cache[key]) ST.cacheKeys.push(key);
    ST.cache[key] = m;
    while (ST.cacheKeys.length > 20) delete ST.cache[ST.cacheKeys.shift()];
  }

  // ---- the page ----
  function drawTop(S) {
    var L = S.L, J = L.J, real = S.info.real;
    return banners(L) + card("<h2>2026 NCAA Tournament: sim it</h2>" +
      '<p class="small ts-label">' + H.label(J.label) + "</p>" +
      '<button class="btn ts-go" data-act="run">Sim the whole tournament</button>' +
      '<div class="ts-seedrow"><span class="small">Seed <b class="num" data-k="seed">' + esc(S.seed) + "</b></span>" +
      '<button class="btn small ts-next" data-act="next">Next seed</button></div>' +
      '<progress data-k="prog" max="1" value="0" hidden></progress>' +
      '<p class="small muted" data-k="prog-text"></p>' +
      '<p class="ts-champ" data-k="champ">' + esc("Showing what really happened. Champion: " + real.champion + ".") + "</p>" +
      '<p class="small" data-k="status"></p><p class="small muted" data-k="where"></p>' +
      '<p class="small ts-jump" data-k="jump" hidden><a href="#tourney/' + YEAR + '" data-jump="ts-r">Regionals</a> ' +
      '<a href="#tourney/' + YEAR + '" data-jump="ts-s">Super Regionals</a> <a href="#tourney/' + YEAR + '" data-jump="ts-o">' +
      'Omaha</a> <a href="#tourney/' + YEAR + '" data-jump="ts-l">Game log</a></p>', "ts-top") +
      '<div data-k="results">' + card('<p class="small muted">Press Sim the whole tournament to play all 16 regionals, the ' +
        "super regionals and Omaha with the full engine (about 140 games, a few seconds). The same seed always plays " +
        "the same tournament; the real result is shown beside each simulated one.</p>") + "</div>" +
      '<p class="small muted ts-credit">' + H.label(J.credit) + "</p>";
  }
  function busy(S, on) {
    Array.prototype.forEach.call(S.el.querySelectorAll("[data-act]"), function (b) { b.disabled = !!on; });
    var p = q(S.el, "prog"); if (p) p.hidden = !on;
  }
  function progress(S, frac, text) {
    var p = q(S.el, "prog"), t = q(S.el, "prog-text");
    if (p) p.value = Math.max(0, Math.min(1, frac || 0));
    if (t) t.textContent = text ? "Playing: " + text : "";
  }
  function failed(S, why) {
    S.running = false; busy(S, false); progress(S, 0, "");
    var t = q(S.el, "prog-text"); if (t) t.textContent = "The tournament could not be played: " + why;
    emit("run-error", { message: why });
  }
  function show(S, m, where) {
    var el = S.el, res = m.result, cmp = S.rt.TourneyCore.compare(res, S.info.real);
    S.running = false; busy(S, false); progress(S, 1, "");
    q(el, "seed").textContent = String(m.seed);
    q(el, "champ").innerHTML = D.champ(cmp);
    q(el, "status").textContent = S.rt.TourneyCore.statusText(cmp);
    var wtxt = where === "cache" ? "The same seed's tournament from this visit (the same seed always plays the same games)." :
      "Played " + m.games + " games in " + (m.secs == null ? "-" : m.secs.toFixed(1)) + " s " +
      (where === "worker" ? "on a background worker." : "on this page (" + (ST.runnerWhy || "no worker") + ").");
    if (m.unfinished) wtxt += " " + m.unfinished + " game(s) stopped at the engine's 3,000-step guard and count at their score.";
    q(el, "where").textContent = wtxt;
    q(el, "jump").hidden = false;
    Array.prototype.forEach.call(el.querySelectorAll("[data-jump]"), function (a) { a.setAttribute("href", routeOf(m.seed)); });
    q(el, "results").innerHTML =
      card('<h2 id="ts-r">Regionals</h2><div class="ts-bracket">' + D.regionals(res, S.info) + "</div>") +
      card('<h2 id="ts-s">Super Regionals</h2><div class="ts-bracket">' + D.supers(res, S.info) + "</div>") +
      card('<h2 id="ts-o">Omaha</h2>' + D.cws(res, S.info)) +
      card('<h2 id="ts-l">Game log</h2><p class="small muted">' + esc(res.games.length + " games, seed " + m.seed +
        ". The table scrolls in its own box.") + '</p><div class="tablewrap ts-logbox" data-k="log">' + D.log(res) +
        "</div>");
    var h = routeOf(m.seed);
    try { if (location.hash !== h) history.replaceState(null, "", h); } catch (e) { /* the old route stays */ }
    emit("run-done", { seed: m.seed, where: where, games: m.games, unfinished: m.unfinished, champion: res.champion,
                       secs: m.secs, why: ST.runnerWhy, route: h });
  }
  function go(S) {
    if (S.running) return;
    var el = S.el, seq = ++ST.job, seed = S.seed, t0 = nowMs();
    S.running = true; busy(S, true); progress(S, 0, "loading the 64 teams");
    q(el, "seed").textContent = String(seed);
    emit("run-start", { seed: seed });
    var slugs = slugList(S.info), key = dataKey(slugs);
    loadTeams(slugs).then(function (teams) {
      return runner(S.rt).then(function (w) {
        if (seq !== ST.job || !alive(el)) return;
        w.onmessage = function (ev) {
          var m = ev && ev.data;
          if (!m || m.id !== seq) return;
          if (!alive(el) || seq !== ST.job) { try { w.postMessage({ cmd: "cancel", id: seq }); } catch (e) { /* gone */ } return; }
          if (m.type === "progress") progress(S, m.unit / m.units, m.next === "done" ? "" : m.next);
          else if (m.type === "done") {
            m.secs = (nowMs() - t0) / 1000;
            remember(ST.rtKey + "|" + key + "|" + m.seed, m);
            show(S, m, ST.runnerKind);
          } else if (m.type === "error") failed(S, m.message || "error");
          else if (m.type === "cancelled") failed(S, "cancelled");
        };
        w.onerror = function (e) {
          if (e && e.preventDefault) e.preventDefault();
          dropRunner();
          if (seq === ST.job && alive(el)) failed(S, "the worker stopped (" + ((e && e.message) || "error") + ")");
        };
        w.postMessage({ cmd: "run", id: seq, key: key, league: S.L.LG, teams: teams, a26: S.L.A, teamList: S.L.TL,
                        seed: seed });
      });
    }).catch(function (e) { if (alive(el)) failed(S, (e && e.message) || String(e)); });
  }
  function stopJob() {
    if (ST.runner && ST.job) { try { ST.runner.postMessage({ cmd: "cancel", id: ST.job }); } catch (e) { /* gone */ } }
    ST.job++;
  }
  function wire(S) {
    var el = S.el;
    el.querySelector('[data-act="run"]').addEventListener("click", function () { go(S); });
    el.querySelector('[data-act="next"]').addEventListener("click", function () {
      if (S.running) return;
      S.seed = (S.seed + 1) % 4294967296; go(S);
    });
    Array.prototype.forEach.call(el.querySelectorAll("[data-jump]"), function (a) {
      a.addEventListener("click", function (e) {
        var t = el.querySelector("#" + a.getAttribute("data-jump"));
        if (t && t.scrollIntoView) { e.preventDefault(); t.scrollIntoView(); }
      });
    });
  }
  function render(el, arg) {
    var r = parseRoute(arg);
    stopJob();
    if (r.year !== YEAR) {
      el.innerHTML = card("<h2>Tournament sim</h2><p>The tournament simulator plays the " + YEAR + " NCAA Tournament only.</p>");
      return;
    }
    return load().then(function (L) {
      if (L.missing.length) {
        el.innerHTML = banners(L) + card("<h2>2026 NCAA Tournament sim</h2><p>The tournament simulator is not built yet (" +
          esc(L.missing.join(", ")) + ").</p>");
        emit("missing", { names: L.missing });
        return;
      }
      if (L.paused.length) {
        // the banner above names the check (the engine's, or the tournament code's own: R3T TST, NEW-1)
        el.innerHTML = '<div class="ts">' + banners(L) + card("<h2>2026 NCAA Tournament sim</h2><p>The tournament " +
          "simulator is paused until the check named above passes.</p>") + "</div>";
        emit("paused", { names: L.paused });
        return;
      }
      return loadRT(L).then(function (rt) {
        var info = rt.TourneyCore.fieldFrom(L.A, L.TL);
        var dflt = typeof L.J.default_seed === "number" ? L.J.default_seed : rt.TourneyCore.DEFAULT_SEED;
        var S = { el: el, L: L, rt: rt, info: info, seed: r.seed == null ? dflt : r.seed, running: false };
        el.innerHTML = '<div class="ts">' + drawTop(S) + "</div>";
        wire(S);
        emit("ready", { seed: S.seed, teams: info.field.length });
        if (r.seed != null) {
          var c = ST.cache[ST.rtKey + "|" + dataKey(slugList(info)) + "|" + S.seed];
          if (c) show(S, c, "cache"); else go(S);
        }
      });
    }).catch(function (e) {
      el.innerHTML = card("<h2>2026 NCAA Tournament sim</h2><p>The tournament simulator could not start: " +
        esc((e && e.message) || String(e)) + "</p>", "err-card");
      emit("error", { message: (e && e.message) || String(e) });
    });
  }

  VIEWS.tourney = {
    render: render,
    parent: function () { return "season/" + YEAR + "/tourney"; },
    keepOnRebuild: true,
    draw: D, parseRoute: parseRoute
  };
})();
