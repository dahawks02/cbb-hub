// sw.js -- the hub's service worker: the phone keeps the last copy of the site, so the Home Screen icon opens
// without a connection (PLAN 2.6 "SW", SETTLED S3.7 / S7 M3 / S14; landed last and alone). ASCII only.
// The page registers it only when the root index says flags.sw = true and only on https: (web/js/app.js swCheck).
//
// Path classes (same origin, inside this worker's scope; every other request goes to the network untouched):
//   doc    a navigation to the scope ("./", "index.html", any query): network first (no-store, a cache-busting
//          query). A good copy is answered at once; it is KEPT only after its own app.<hash>.js and .css are kept,
//          so a phone never holds an index.html whose bundle it lacks (an upgrade never mixes shell versions).
//   live   crypto.json, d/index.bin, manifest.webmanifest, icon-180.png, icon-512.png: network first (no-store).
//          The kept copy is answered only when the network fails: no connection, HTTP 5xx, a web page in place of
//          the file (a Wi-Fi sign-in page answering 200 HTML), or no answer in 10 s (1.5 s for 30 s after a read
//          that got no answer: a hanging connection). It carries the header X-Hub-Offline: 1, and the page then
//          shows "Offline: showing the last copy". A 404 reaches the page; so does a file (or the hub's own
//          index.html) in a form this worker's checks do not know: answered as it is, never kept or marked.
//   asset  app.<10 hex>.js / .css: cache first (content addressed: they never change).
//   data   d/<40 hex>.bin: cache first, kept only when the SHA-1 of its bytes is its name (every encrypted file of
//          the hub is named so); pruned to the current index's files on a message from the page.
// A reply that fails its check is never kept; it still reaches the page as it is (the page's own MAC check decides).
// Any error inside this worker falls back to a plain network fetch: a worker bug must never break the site.
//
// Caches: CacheStorage is shared by every site on this host (other GitHub Pages repos), so every cache name starts
// with this worker's own prefix "cbbhub:<scope path>:" and no other cache is ever touched.
//   "<prefix>shell-v<SW_VERSION>"  index.html, its bundle, the live files   (bump SW_VERSION with every change here)
//   "<prefix>data-v<DATA_VERSION>" the encrypted data files                 (kept across worker versions)
// tests/test_sw.R pins the md5 of this file for each SW_VERSION: an edit without a new SW_VERSION fails the suite.
// A new worker fills its own shell cache at install, all or nothing (index.html last), and deletes older caches of
// the prefix only at activate; an install that cannot read the site fails, and the old worker keeps serving. A
// worker of the same version as a complete shell cache (an edit without the bump) does not fill it again.
//
// Kill switch: when the build ships this file after the line "self.HUB_SW_OFF = true;" (config.R sw = FALSE, or
// hub_sw_off() in hub.R), the phone installs it at its next update check (the page also asks for one when it comes
// back to the front); it deletes every cache of the prefix, unregisters itself and reloads the open pages from the
// network. A worker whose own sw.js answers 404 next to a good index.html does the same (no worker is published).
//
// Messages from the page:
//   {type: "prune", v: 1, built_at, keep: ["<sha1>.bin", ...], warm: [...]}  keep the data files listed (and fetch
//       the warm ones not kept yet), delete every other data file and every app.<hash> file the kept index.html
//       does not load -> {type: "pruned", v: 1, built_at, files, bytes, warmed, shell_files, kept}
//   {type: "ping"} -> {type: "pong", v: SW_VERSION, off}
(function () {
  "use strict";
  var SW_VERSION = 1, DATA_VERSION = 1;
  var OFF = self.HUB_SW_OFF === true;
  var NET_MS = typeof self.HUB_SW_NET_MS === "number" ? self.HUB_SW_NET_MS : 10000;   // the tests use a short wait
  var NET_FAST = Math.min(NET_MS, typeof self.HUB_SW_NET_FAST_MS === "number" ? self.HUB_SW_NET_FAST_MS : 1500);
  var DOWN_MS = typeof self.HUB_SW_DOWN_MS === "number" ? self.HUB_SW_DOWN_MS : 30000;
  var SC = new URL((self.registration && self.registration.scope) || "./", self.location.href);
  var ORIGIN = SC.origin, PATH = SC.pathname.replace(/[^\/]*$/, ""), BASE = ORIGIN + PATH;
  var PREFIX = "cbbhub:" + PATH + ":";
  var SHELL = PREFIX + "shell-v" + SW_VERSION, DATA = PREFIX + "data-v" + DATA_VERSION;
  var DOC = "index.html";
  var RX_ASSET = /^app\.[0-9a-f]{10}\.(js|css)$/, RX_DATA = /^d\/([0-9a-f]{40})\.bin$/, RX_FILE = /^[0-9a-f]{40}\.bin$/;
  var NEED = ["crypto.json", "d/index.bin"];       // with index.html and its bundle: what a new worker must read
  var WARM_MAX = 400;                               // data files fetched for one prune message, at most
  var dec = new TextDecoder("utf-8"), enc = new TextEncoder();
  var chain = Promise.resolve(), inflight = {}, lastScriptCheck = 0, downUntil = 0;

  // ---- small helpers ----
  function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function key(rel) { return BASE + rel; }
  function relOf(url) {                  // the path inside the scope, or null (another host, outside the scope)
    var u; try { u = new URL(url); } catch (e) { return null; }
    if (u.origin !== ORIGIN || u.pathname.indexOf(PATH) !== 0) return null;
    return u.pathname.slice(PATH.length);
  }
  function bust(rel) { return key(rel) + "?sw=" + Date.now(); }
  function text(u) { try { return dec.decode(u); } catch (e) { return ""; } }
  function json(u) { try { return JSON.parse(text(u)); } catch (e) { return null; } }
  function starts(u, s) {
    if (u.length < s.length) return false;
    for (var i = 0; i < s.length; i++) if (u[i] !== s.charCodeAt(i)) return false;
    return true;
  }
  function hex(b) { var s = ""; for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? "0" : "") + b[i].toString(16); return s; }
  function bytesOf(r) { return r.arrayBuffer().then(function (b) { return new Uint8Array(b); }); }
  function typeOf(rel) {
    if (rel === "" || /\.html$/.test(rel)) return "text/html; charset=utf-8";
    if (/\.js$/.test(rel)) return "text/javascript; charset=utf-8";
    if (/\.css$/.test(rel)) return "text/css; charset=utf-8";
    if (/\.json$/.test(rel)) return "application/json";
    if (/\.webmanifest$/.test(rel)) return "application/manifest+json";
    if (/\.png$/.test(rel)) return "image/png";
    return "application/octet-stream";
  }
  function respond(u, type, status, extra) {
    var h = new Headers({ "Content-Type": type });
    if (extra) Object.keys(extra).forEach(function (k) { h.set(k, extra[k]); });
    return new Response(u, { status: status || 200, headers: h });
  }
  function put(cache, rel, u, extra) {
    return caches.open(cache).then(function (c) { return c.put(key(rel), respond(u, typeOf(rel), 200, extra)); });
  }
  function get(cache, rel) { return caches.open(cache).then(function (c) { return c.match(key(rel)); }); }
  // fetch with a deadline: a Response, or null (no connection, or no answer in time). After a read that got no
  // answer at all (a hanging connection, a crowded ballpark), the next reads wait only NET_FAST for DOWN_MS, so the
  // kept index.html, crypto.json and d/index.bin come in about 13 s (inside the page's 20-s boot timer), not 30 s;
  // an answer in time ends the short waits. ms: a fixed wait (the install always waits the full time).
  function net(url, opt, ms) {
    var wait = ms || (Date.now() < downUntil ? NET_FAST : NET_MS);
    return new Promise(function (res) {
      var done = false, t = setTimeout(function () {
        if (!done) { done = true; downUntil = Date.now() + DOWN_MS; res(null); }
      }, wait);
      Promise.resolve().then(function () { return fetch(url, opt); }).then(function (r) {
        if (!done) { done = true; clearTimeout(t); downUntil = 0; res(r || null); }
      }, function () { if (!done) { done = true; clearTimeout(t); res(null); } });
    });
  }
  function queue(job) {                  // the cache writes that must not interleave (keep a page, prune)
    var p = chain.then(job);
    chain = p.then(function () {}, function () {});
    return p;
  }
  function ours() {                      // this worker's caches (the prefix), and the ones of older versions
    return caches.keys().then(function (ks) { return ks.filter(function (k) { return String(k).indexOf(PREFIX) === 0; }); });
  }
  // the caches of other versions of this prefix: at activate every other one (this worker is the newest now); on a
  // prune only OLDER ones (a newer worker may be filling its own cache while this one still serves)
  function verOf(k) { var m = /-v(\d+)$/.exec(k); return m ? +m[1] : -1; }
  function dropOld(olderOnly) {
    return ours().then(function (ks) {
      return Promise.all(ks.filter(function (k) {
        if (k === SHELL || k === DATA) return false;
        if (!olderOnly) return true;
        var mine = k.indexOf(PREFIX + "shell-") === 0 ? SW_VERSION : k.indexOf(PREFIX + "data-") === 0 ? DATA_VERSION : null;
        return mine !== null && verOf(k) >= 0 && verOf(k) < mine;
      }).map(function (k) { return caches.delete(k); }));
    });
  }

  // ---- checks: is this reply the hub's own file? ----
  // index.html -> the bundle it loads ([js, css]), or null when the text is not the hub's page (a Wi-Fi sign-in page
  // never names an app.<hash> bundle). tests/test_sw.R checks this against a built index.html.
  function shellOf(html) {
    var js = /\ssrc="(app\.[0-9a-f]{10}\.js)"/.exec(html), css = /\shref="(app\.[0-9a-f]{10}\.css)"/.exec(html);
    return js && css ? [js[1], css[1]] : null;
  }
  function png(u) { return u.length > 8 && starts(u, "\u0089PNG"); }
  var LIVE = {
    "crypto.json": function (u) { var j = json(u); return !!j && typeof j.salt === "string" && typeof j.kdf === "string"; },
    "d/index.bin": function (u) { return u.length >= 52 && starts(u, "CBH1"); },
    "manifest.webmanifest": function (u) { var j = json(u); return !!j && typeof j.name === "string"; },
    "icon-180.png": png, "icon-512.png": png
  };
  function assetOk(u) {                  // a bundle file: not empty and not an HTML page
    if (!u.length) return false;
    var head = text(u.subarray(0, 64)).replace(/^\s+/, "");
    return head.charAt(0) !== "<";
  }
  // a web page (a Wi-Fi sign-in page) in place of a live file: served as HTML, or it starts with an HTML tag. A live
  // file that fails its check and is NOT a web page is the hub's file in a form this worker does not know: it
  // reaches the page as it is (never the old copy: after a passphrase change an old crypto.json could not unlock).
  function htmlish(u, r) {
    var ct = (r && r.headers && r.headers.get("Content-Type")) || "";
    if (/text\/html/i.test(ct)) return true;
    return /^<(!doctype|html|head|body|meta|title|script)\b/i.test(text(u.subarray(0, 256)).replace(/^\s+/, ""));
  }
  // the hub's own page (its title and brand say CBB Hub) whose bundle shellOf cannot read: a sign-in page never is
  function hubPage(html) { return html.indexOf("CBB Hub") >= 0; }
  function dataOk(u, name) {             // an encrypted file whose SHA-1 is its name
    if (u.length < 52 || !starts(u, "CBH1")) return Promise.resolve(false);
    return crypto.subtle.digest("SHA-1", u).then(function (b) { return hex(new Uint8Array(b)) === name; }, function () { return false; });
  }

  // ---- network reads of content-addressed files: one read per file at a time, and the file is kept before the
  // next caller looks (two callers never read it twice) ----
  // -> {u: the checked bytes, kept: true/false} | {nb, st, ct: the network's own reply, not kept} | {} (no
  // connection). The result is shared by every caller of the same moment: answer() makes each its own Response.
  function once(rel, cache, read, extra) {
    if (inflight[rel]) return inflight[rel];
    var p = read().then(function (x) {
      if (!x.u) return x;
      return put(cache, rel, x.u, extra ? extra(x.u) : null).then(function () { x.kept = true; return x; },
        function () { x.kept = false; return x; });
    }).then(null, function () { return {}; });
    inflight[rel] = p;
    var clr = function () { delete inflight[rel]; };
    p.then(clr, clr);
    return p;
  }
  function asIs(u, st, ct) { return { nb: u, st: st, ct: ct }; }
  function answer(x, rel) {              // a fresh Response for each caller (one Response has one body only)
    return x.u ? respond(x.u, typeOf(rel), 200) : x.nb ? respond(x.nb, x.ct, x.st) : Response.error();
  }
  function readAsset(rel) {
    return once(rel, SHELL, function () {
      return fetch(key(rel), { credentials: "same-origin" }).then(function (r) {
        return bytesOf(r).then(function (u) {
          if (r.ok && assetOk(u)) return { u: u };
          return asIs(u, r.status, r.headers.get("Content-Type") || typeOf(rel));
        });
      });
    });
  }
  function sizeOf(u) { return { "X-Hub-Bytes": String(u.length) }; }
  function readData(rel, name) {
    return once(rel, DATA, function () {
      return fetch(key(rel), { credentials: "same-origin" }).then(function (r) {
        return bytesOf(r).then(function (u) {
          if (!r.ok) return asIs(u, r.status, r.headers.get("Content-Type") || "text/plain");
          return dataOk(u, name).then(function (ok) { return ok ? { u: u } : asIs(u, r.status, typeOf(rel)); });
        });
      });
    }, sizeOf);
  }
  // a content-addressed bundle file from an older shell cache of this prefix (a new worker then reads less)
  function fromOld(rel) {
    return ours().then(function (ks) {
      var old = ks.filter(function (k) { return k !== SHELL && k.indexOf(PREFIX + "shell-") === 0; });
      var next = function (i) {
        if (i >= old.length) return null;
        return caches.open(old[i]).then(function (c) { return c.match(key(rel)); }).then(function (r) {
          return r ? bytesOf(r) : next(i + 1);
        });
      };
      return next(0);
    });
  }
  // make sure a bundle file is in the shell cache -> true / false
  function keepAsset(rel, useOld) {
    return get(SHELL, rel).then(function (h) {
      if (h) return true;
      return (useOld ? fromOld(rel) : Promise.resolve(null)).then(function (u) {
        return u ? put(SHELL, rel, u).then(function () { return true; }) : readAsset(rel).then(function (x) { return !!x.kept; });
      });
    });
  }

  // ---- the kept copy of a doc or live file, marked as the offline copy ----
  function kept(rel) {
    return get(SHELL, rel).then(function (r) {
      if (!r) return null;
      return bytesOf(r).then(function (u) { return respond(u, typeOf(rel), 200, { "X-Hub-Offline": "1" }); });
    }, function () { return null; });
  }
  function keptOr(rel, r) { return kept(rel).then(function (k) { return k || r || Response.error(); }); }

  // ---- doc: index.html ----
  // keep a new index.html only once its whole bundle is kept (the previous one stays until then)
  function keepDoc(html, sh) {
    return queue(function () {
      return Promise.all(sh.map(function (a) { return keepAsset(a, false); })).then(function (ok) {
        if (ok.indexOf(false) >= 0) return false;
        return put(SHELL, DOC, enc.encode(html)).then(function () { return true; });
      });
    });
  }
  function onDoc(e) {
    return net(bust(DOC), { cache: "no-store", credentials: "same-origin" }).then(function (r) {
      if (!r) return keptOr(DOC, null);
      return bytesOf(r).then(function (u) {
        var copy = respond(u, r.headers.get("Content-Type") || typeOf(DOC), r.status);
        if (r.status >= 500) return keptOr(DOC, copy);
        if (!r.ok) return copy;                          // a real answer (404): the page shows it
        var html = text(u), sh = shellOf(html);
        // a page whose bundle this worker cannot read: the hub's own page (in a new form) is answered as it is and
        // never kept; anything else (a Wi-Fi sign-in page) gets the last copy
        if (!sh) return hubPage(html) ? copy : keptOr(DOC, copy);
        var later = keepDoc(html, sh).then(function () { return scriptCheck(); });
        if (e && e.waitUntil) e.waitUntil(later);
        return respond(u, typeOf(DOC), 200);
      });
    });
  }
  // the site no longer ships a worker (its sw.js answers 404 next to a good index.html): remove this one
  function scriptCheck() {
    if (OFF || Date.now() - lastScriptCheck < 600000) return Promise.resolve(false);
    lastScriptCheck = Date.now();
    return fetch(bust("sw.js"), { method: "HEAD", cache: "no-store", credentials: "same-origin" }).then(function (r) {
      return r && r.status === 404 && !r.redirected ? kill().then(function () { return true; }) : false;
    }, function () { return false; });
  }

  // ---- live files ----
  function onLive(req, rel) {
    return net(req.url, { cache: "no-store", credentials: "same-origin" }).then(function (r) {
      if (!r) return keptOr(rel, null);
      if (r.status >= 500) return keptOr(rel, r);
      if (!r.ok) return r;                               // a real answer (404): the page says so
      return bytesOf(r).then(function (u) {
        var copy = respond(u, r.headers.get("Content-Type") || typeOf(rel), r.status);
        if (!LIVE[rel](u)) return htmlish(u, r) ? keptOr(rel, copy) : copy;   // a sign-in page / a new form (see htmlish)
        return put(SHELL, rel, u).then(function () { return respond(u, typeOf(rel), 200); }, function () { return copy; });
      });
    });
  }

  // ---- content-addressed files ----
  function onAsset(rel) {
    return get(SHELL, rel).then(function (h) {
      if (h) return h;
      return readAsset(rel).then(function (x) { return answer(x, rel); });
    });
  }
  function onData(rel, name) {
    return get(DATA, rel).then(function (h) {
      if (h) return h;
      return readData(rel, name).then(function (x) { return answer(x, rel); });
    });
  }

  function onFetch(e) {
    var req = e.request;
    if (!req || req.method !== "GET") return;
    if (req.headers && req.headers.get && req.headers.get("range")) return;
    var rel = relOf(req.url); if (rel === null) return;
    var kind = null, m = null;
    if (req.mode === "navigate") kind = rel === "" || rel === DOC ? "doc" : null;
    else if (own(LIVE, rel)) kind = "live";
    else if (RX_ASSET.test(rel)) kind = "asset";
    else if ((m = RX_DATA.exec(rel))) kind = "data";
    if (!kind) return;
    var p;
    try {
      p = kind === "doc" ? onDoc(e) : kind === "live" ? onLive(req, rel) : kind === "asset" ? onAsset(rel) : onData(rel, m[1]);
    } catch (err) { p = Promise.reject(err); }
    e.respondWith(Promise.resolve(p).then(function (r) { return r || fetch(req); }, function () { return fetch(req); }));
  }

  // ---- install / activate: all or nothing, older caches go only after this worker is complete ----
  function precache() {
    return net(bust(DOC), { cache: "no-store", credentials: "same-origin" }, NET_MS).then(function (r) {
      if (!r || !r.ok) throw new Error("index.html could not be read");
      return bytesOf(r);
    }).then(function (u) {
      var html = text(u), sh = shellOf(html);
      if (!sh) throw new Error("index.html is not the hub's page");
      return Promise.all(sh.map(function (a) { return keepAsset(a, true); })).then(function (ok) {
        if (ok.indexOf(false) >= 0) throw new Error("the app bundle could not be read");
        return Promise.all(Object.keys(LIVE).map(function (rel) {
          return net(bust(rel), { cache: "no-store", credentials: "same-origin" }, NET_MS).then(function (r2) {
            if (!r2 || !r2.ok) return false;
            return bytesOf(r2).then(function (b) { return LIVE[rel](b) ? put(SHELL, rel, b).then(function () { return true; }) : false; });
          }).then(function (ok2) { return ok2 || NEED.indexOf(rel) < 0; });
        }));
      }).then(function (ok) {
        if (ok.indexOf(false) >= 0) throw new Error("crypto.json or the index could not be read");
        return put(SHELL, DOC, u);                       // last: a shell cache holds index.html only with its bundle
      });
    });
  }
  function kill() {
    return ours().then(function (ks) { return Promise.all(ks.map(function (k) { return caches.delete(k); })); })
      .then(function () { return self.registration && self.registration.unregister ? self.registration.unregister() : false; })
      .then(function () { return self.clients.matchAll({ type: "window" }); })   // the pages this worker controls
      .then(function (cs) {
        return Promise.all((cs || []).map(function (c) {
          var u = String(c.url || ""); if (relOf(u) === null) return null;
          var tell = function () { try { c.postMessage({ type: "killed" }); } catch (x) { /* gone */ } };
          if (typeof c.navigate !== "function") { tell(); return null; }
          var i = u.indexOf("#"), at = i < 0 ? "" : u.slice(i), b = (i < 0 ? u : u.slice(0, i)).split("?")[0];
          return Promise.resolve().then(function () { return c.navigate(b + "?r=" + Date.now() + at); }).then(null, tell);
        }));
      }).then(function () { return true; }, function () { return false; });
  }
  // this version's shell cache already holds index.html (put last, so with its bundle): a worker of the SAME version
  // is active (sw.js changed without a new SW_VERSION; tests/test_sw.R forbids that, this is the second guard). It
  // is not filled again: an older worker's prune could delete what this install put. The next navigation renews it.
  function complete() { return get(SHELL, DOC).then(function (r) { return !!r; }, function () { return false; }); }
  self.addEventListener("install", function (e) {
    var fill = OFF ? Promise.resolve() : complete().then(function (has) { return has ? null : precache(); });
    e.waitUntil(fill.then(function () { return self.skipWaiting(); }));
  });
  self.addEventListener("activate", function (e) {
    e.waitUntil(OFF ? kill() : dropOld().then(function () { return self.clients.claim(); }));
  });
  if (!OFF) self.addEventListener("fetch", onFetch);

  // ---- prune (a message from the page) ----
  function isFile(f) { return typeof f === "string" && RX_FILE.test(f); }
  function warmUp(list) {
    var n = 0, i = 0;
    var next = function () {
      if (i >= list.length || i >= WARM_MAX) return Promise.resolve(n);
      var f = list[i++], rel = "d/" + f;
      return get(DATA, rel).then(function (h) {
        if (h) return null;
        return readData(rel, f.slice(0, 40)).then(function (x) { if (x.kept) n++; });
      }).then(next, next);
    };
    return next();
  }
  function shellTidy() {                 // the bundle files the kept index.html does not load
    return get(SHELL, DOC).then(function (r) { return r ? bytesOf(r) : null; }).then(function (u) {
      var sh = u ? shellOf(text(u)) : null;
      if (!sh) return 0;
      return caches.open(SHELL).then(function (c) {
        return c.keys().then(function (ks) {
          var gone = ks.filter(function (k) { var rel = relOf(k.url); return rel && RX_ASSET.test(rel) && sh.indexOf(rel) < 0; });
          return Promise.all(gone.map(function (k) { return c.delete(k); })).then(function () { return gone.length; });
        });
      });
    }).then(function (n) { return dropOld(true).then(function () { return n; }); });
  }
  function prune(m) {
    var keep = Array.isArray(m.keep) ? m.keep : null, warm = Array.isArray(m.warm) ? m.warm : [];
    if (m.v !== 1 || !keep || !keep.length || !keep.every(isFile) || !warm.every(isFile))
      return Promise.resolve({ type: "prune-refused", v: 1, why: "not a prune list this worker reads" });
    var K = {}; keep.forEach(function (f) { K[f] = 1; });
    return queue(function () {
      return warmUp(warm.filter(function (f) { return own(K, f); })).then(function (warmed) {
        return caches.open(DATA).then(function (c) {
          return c.keys().then(function (ks) {
            var files = 0, bytes = 0;
            return Promise.all(ks.map(function (k) {
              var rel = relOf(k.url), mm = rel === null ? null : RX_DATA.exec(rel);
              if (!mm || own(K, mm[1] + ".bin")) return null;
              return c.match(k).then(function (r) {
                bytes += (r && +r.headers.get("X-Hub-Bytes")) || 0;
                return c.delete(k);
              }).then(function (d) { if (d) files++; });
            })).then(shellTidy).then(function (sh) {
              return { type: "pruned", v: 1, built_at: String(m.built_at || ""), files: files, bytes: bytes, warmed: warmed,
                shell_files: sh, kept: keep.length };
            });
          });
        });
      });
    });
  }
  self.addEventListener("message", function (e) {
    var m = (e && e.data) || {}, src = e && e.source;
    var reply = function (x) { try { if (src && src.postMessage) src.postMessage(x); } catch (err) { /* the page is gone */ } };
    if (m.type === "ping") { reply({ type: "pong", v: SW_VERSION, off: OFF }); return; }
    if (OFF || m.type !== "prune") return;
    var p = prune(m).then(reply, function (err) {
      reply({ type: "prune-failed", v: 1, error: String((err && err.message) || err).slice(0, 200) });
    });
    if (e.waitUntil) e.waitUntil(p);
  });
})();
