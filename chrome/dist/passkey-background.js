/* Authenticator Passkey background service.
 * Depends on: dist/passkey-crypto.js (globalThis.AuthPasskeyCrypto).
 * Standalone WebAuthn software-authenticator: request routing, popup
 * confirmation windows, encrypted storage in chrome.storage.local.
 */
(function () {
  'use strict';
  if (globalThis.AuthPasskeyBg) return;
  globalThis.AuthPasskeyBg = true;

  var STORE_KEY = 'AuthPasskeys';
  var SETTINGS_KEY = 'AuthPasskeySettings';
  var POPUP_W = 372;
  var POPUP_H = 300;
  var pending = new Map();   // requestId -> { resolve, windowId, type, origin, publicKey }

  function cryptoApi() { return globalThis.AuthPasskeyCrypto; }

  /* ---------- diagnostics (see about:debugging console) ---------- */
  var PKLOG = '[Auth-Passkey]';
  var EXT_VERSION = '1.6.42';
  var selfTestState = 'pending';
  var registeredDynIds = [];
  var dynRegError = '';
  var lastCreate = null;
  var lastPopupKind = '';   // which windows.create type actually worked
  var lastWinSize = '';     // size the platform ACTUALLY returned, e.g. 372x731   // last create ceremony we answered (see diag bundle)
  var logRing = [];  function pklog() {
    var line = null;
    try {
      line = Array.prototype.map.call(arguments, function (a) {
        if (a instanceof Error) return a.stack || a.message;
        try { return typeof a === 'string' ? a : JSON.stringify(a); }
        catch (e) { return String(a); }
      }).join(' ');
      console.log(PKLOG, line);
    } catch (e) {}
    if (line !== null) {
      logRing.push(new Date().toISOString().slice(11, 19) + ' ' + line.slice(0, 500));
      if (logRing.length > 200) logRing = logRing.slice(-200);
      try {
        var o = {}; o.AuthPasskeyDebug = logRing;
        chrome.storage.local.set(o, function () { void chrome.runtime.lastError; });
      } catch (e2) {}
    }
  }
  function selfTest() {
    // Runs once at startup: proves the crypto engine can do a full
    // create+assert round-trip in THIS browser profile. If it fails,
    // registrations will fail too — the message tells why.
    try {
      var C = cryptoApi();
      if (!C) { selfTestState = 'SKIP: no crypto engine'; pklog('self-test SKIP: no crypto engine'); return; }
      var credId = new Uint8Array(16);
      crypto.getRandomValues(credId);
      var chal = C.toB64u(crypto.getRandomValues(new Uint8Array(32)));
      C.createPasskey(credId, {
        origin: 'https://localhost',
        publicKey: {
          challenge: chal, rp: { id: 'localhost', name: 'self-test' },
          user: { id: C.toB64u(new Uint8Array([1, 2, 3])), name: 't', displayName: 't' },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          attestation: 'none'
        }
      }, { uvPerformed: true }).then(function (made) {
        var chal2 = C.toB64u(crypto.getRandomValues(new Uint8Array(32)));
        C.getAssertion(
          { origin: 'https://localhost', publicKey: { challenge: chal2, rpId: 'localhost' } },
          { credIdB64u: made.credIdB64u, pubJwk: made.pubJwk, privJwk: made.privJwk, userIdB64u: made.userIdB64u },
          { uvPerformed: true }).then(function () {
          selfTestState = 'OK (ES256 alg=' + made.alg + ')';
          pklog('self-test OK (ES256 create+assert round-trip, alg=' + made.alg + ')');
        }, function (e) { selfTestState = 'ASSERT FAIL: ' + ((e && (e.message || e.stack)) || e); pklog('self-test ASSERT FAIL:', e && (e.stack || e.message || e)); });
      }, function (e) { selfTestState = 'CREATE FAIL: ' + ((e && (e.message || e.stack)) || e); pklog('self-test CREATE FAIL:', e && (e.stack || e.message || e)); });
    } catch (e) { selfTestState = 'THREW: ' + ((e && e.message) || e); try { pklog('self-test THREW:', e); } catch (e2) {} }
  }
  try { selfTest(); } catch (e) {}
  try { ensureDynamicRegistration(); } catch (e) {}

  /* Belt-and-suspenders for the MAIN-world interceptor (world:"MAIN"
   * static entry above): ALSO register both scripts dynamically with
   * persistAcrossSessions. Whichever path the browser honors wins; the
   * scripts themselves are idempotent (window.__authPkMain /
   * AuthPasskeyRelay guards), so double registration is harmless.
   * NOTE: neither path injects without host permission — see the
   * passkeyPermState/passkeyGrantSite flow + popup banner. */
  function ensureDynamicRegistration(force) {
    if (!(chrome.scripting && chrome.scripting.registerContentScripts)) { dynRegError = 'scripting API unavailable'; return; }
    var want = [
      { id: 'authpk-main-world', matches: ['https://*/*', 'http://*/*'],
        excludeMatches: ['https://pass.proton.me/*'],
        js: ['webauthn.js'], runAt: 'document_start', allFrames: true,
        world: 'MAIN', persistAcrossSessions: true },
      { id: 'authpk-relay', matches: ['https://*/*', 'http://*/*'],
        js: ['dist/passkey-content.js'], runAt: 'document_start',
        allFrames: true, persistAcrossSessions: true }
    ];
    var doRegister = function (list, verb) {
      try {
        var out = chrome.scripting.registerContentScripts(list);
        if (out && typeof out.then === 'function') {
          out.then(function () {
            registeredDynIds = want.map(function (s) { return s.id; });
            pklog('dynamic registration ' + verb + ':', list.map(function (s) { return s.id; }).join(','));
          },
            function (e) { dynRegError = 'FAIL: ' + ((e && (e.message || e.stack)) || e); pklog('dynamic registration FAIL:', e && (e.message || e)); });
        } else {
          registeredDynIds = want.map(function (s) { return s.id; });
          pklog('dynamic registration requested:', list.map(function (s) { return s.id; }).join(','));
        }
      } catch (e) { dynRegError = 'THREW: ' + ((e && e.message) || e); pklog('dynamic registration THREW:', e && (e.message || e)); }
    };
    // force=true (after a fresh grant): unregister first so the new
    // origin permission is picked up, then register again. Firefox only
    // applies content-script matches at registration time.
    if (force && chrome.scripting.unregisterContentScripts) {
      pklog('dynamic registration: force re-register after grant');
      callAsync(function () {
        return chrome.scripting.unregisterContentScripts.apply(chrome.scripting, arguments);
      }, [{ ids: want.map(function (s) { return s.id; }) }]).then(function () {
        doRegister(want, 're-registered OK');
      });
      return;
    }
    callAsync(function () {
      return chrome.scripting.getRegisteredContentScripts.apply(chrome.scripting, arguments);
    }, []).then(function (existing) {
      var have = {};
      (existing || []).forEach(function (s) { if (s && s.id) have[s.id] = s; });
      var missing = want.filter(function (s) { return !have[s.id]; });
      // A script registered by an older build can carry a different shape
      // (allFrames / world / runAt), and registration is the only moment
      // Firefox reads it — so refresh those ids instead of skipping them.
      var stale = want.filter(function (s) {
        var cur = have[s.id];
        if (!cur) return false;
        return cur.allFrames !== s.allFrames ||
          (cur.world || 'ISOLATED') !== (s.world || 'ISOLATED') ||
          (cur.runAt || '') !== (s.runAt || '') ||
          (cur.js || []).join(',') !== s.js.join(',');
      });
      if (!missing.length && !stale.length) {
        registeredDynIds = want.map(function (s) { return s.id; });
        pklog('dynamic registration: already present'); return;
      }
      var toAdd = missing.concat(stale);
      if (stale.length && chrome.scripting.unregisterContentScripts) {
        pklog('dynamic registration: refreshing', stale.map(function (s) { return s.id; }).join(','));
        callAsync(function () {
          return chrome.scripting.unregisterContentScripts.apply(chrome.scripting, arguments);
        }, [{ ids: stale.map(function (s) { return s.id; }) }]).then(function () {
          doRegister(toAdd, 'refreshed OK');
        }, function () { doRegister(toAdd, 'refreshed OK'); });
        return;
      }
      doRegister(toAdd, 'OK');
    });
  }

  /* ---------- promise/callback compat (Firefox chrome.* is callback-style) ---------- */
  function callAsync(fn, args, timeoutMs) {
    return new Promise(function (resolve) {
      var done = false;
      var finish = function (v) { if (!done) { done = true; resolve(v); } };
      var out = null;
      try {
        out = fn.apply(null, args.concat([function () { finish({ cb: Array.prototype.slice.call(arguments) }); }]));
      } catch (e) { finish(null); return; }
      if (out && typeof out.then === 'function') {
        out.then(function (v) { finish({ p: v }); }, function () { finish(null); });
      }
      setTimeout(function () { finish(null); }, timeoutMs || 10000);
    }).then(function (r) {
      if (!r) return null;
      if (typeof r === 'object' && r !== null && 'p' in r) return r.p;
      if (r.cb) return r.cb.length ? r.cb[0] : null;
      return null;
    });
  }
  function winCreate(opts) {
    return callAsync(function () {
      return chrome.windows.create.apply(chrome.windows, arguments);
    }, [opts]).then(function (w) {
      if (!w || !Number.isInteger(w.id)) return null;
      /* Record what the platform actually gave us, not what we asked for.
       * "asked 372x300, got 372x731" is the difference between a CSS bug and
       * Firefox ignoring the requested height outright. */
      lastWinSize = (w.width || '?') + 'x' + (w.height || '?');
      return w.id;
    });
  }
  function winUpdate(id, opts) {
    try {
      var out = chrome.windows.update(id, opts, function () { void chrome.runtime.lastError; });
      if (out && typeof out.catch === 'function') out.catch(function () {});
    } catch (e) {}
  }
  /* windows.update() is advisory in practice: the first call after create()
   * often lands while the window is still being laid out and is silently
   * dropped, which is how the dialog ended up in a ~700px frame no matter
   * what height we asked for. Read the height back and re-apply until it
   * sticks (or we run out of attempts), and log the outcome so the
   * diagnostics page can answer "why is this window still huge". */
  function applyHeight(winId, wantH, attempt) {
    winUpdate(winId, { height: wantH });
    if (attempt >= 3) return;
    setTimeout(function () {
      try {
        chrome.windows.get(winId, function (w) {
          if (chrome.runtime.lastError || !w) return;
          var got = Number(w.height) || 0;
          if (got && Math.abs(got - wantH) <= 8) return;
          pklog('fitWindow retry ' + attempt + ': wanted ' + wantH + ' got ' + got);
          applyHeight(winId, wantH, attempt + 1);
        });
      } catch (e) {}
    }, 170);
  }

  /* ---------- storage ---------- */
  function localGet(keys) {
    return new Promise(function (res) {
      try { chrome.storage.local.get(keys, function (r) { res(chrome.runtime.lastError ? {} : (r || {})); }); }
      catch (e) { res({}); }
    });
  }
  function localSet(obj) {
    return new Promise(function (res) {
      try { chrome.storage.local.set(obj, function () { res(!chrome.runtime.lastError); }); }
      catch (e) { res(false); }
    });
  }
  function sessionGet(keys) {
    return new Promise(function (res) {
      try {
        if (!chrome.storage.session) return res({});
        chrome.storage.session.get(keys, function (r) { res(chrome.runtime.lastError ? {} : (r || {})); });
      } catch (e) { res({}); }
    });
  }
  function syncGetAll() {
    return new Promise(function (res) {
      try { chrome.storage.sync.get(null, function (r) { res(chrome.runtime.lastError ? {} : (r || {})); }); }
      catch (e) { res({}); }
    });
  }
  function loadStore() {
    return localGet([STORE_KEY]).then(function (r) {
      var v = r && r[STORE_KEY];
      return Array.isArray(v) ? v : [];
    });
  }
  function saveStore(list) {
    var o = {}; o[STORE_KEY] = list;
    return localSet(o);
  }
  // fallbackPolicy: 'auto' (default — hand the ceremony to the browser /
  // other passkey extensions when we cannot answer) | 'exclusive' (never
  // auto-forward; only an explicit "Continue in browser" click or a
  // disabled site may reach the browser chain).
  function normPolicy(v) { return v === 'exclusive' ? 'exclusive' : 'auto'; }
  function loadSettings() {
    return localGet([SETTINGS_KEY]).then(function (r) {
      var s = (r && r[SETTINGS_KEY]) || {};
      return { enabled: s.enabled !== false,
        disabledSites: Array.isArray(s.disabledSites) ? s.disabledSites : [],
        fallbackPolicy: normPolicy(s.fallbackPolicy) };
    });
  }
  function saveSettings(s) {
    var o = {}; o[SETTINGS_KEY] = s;
    return localSet(o);
  }
  // The interceptor needs this before ANY ceremony; keep a memory copy so
  // passkeySettings/ping answers never wait on disk.
  var cachedPolicy = 'auto';
  try {
    localGet([SETTINGS_KEY]).then(function (r) {
      var s = r && r[SETTINGS_KEY];
      cachedPolicy = normPolicy(s && s.fallbackPolicy);
    });
    chrome.storage.onChanged.addListener(function (changes, area) {
      if (area === 'local' && changes && changes[SETTINGS_KEY]) {
        var s = changes[SETTINGS_KEY].newValue;
        cachedPolicy = normPolicy(s && s.fallbackPolicy);
      }
    });
  } catch (e) {}
  function policyBlock(reason) {
    // In exclusive mode every AUTOMATIC hand-off becomes NotAllowedError;
    // explicit user/site opt-outs still forward (see callers).
    return cachedPolicy === 'exclusive'
      ? { error: 'NotAllowedError', reason: reason || 'auto' }
      : { fallback: true, reason: reason || 'auto' };
  }
  function hostOf(url) {
    try { return new URL(url).hostname.toLowerCase().replace(/\.$/, ''); }
    catch (e) { return ''; }
  }
  /* ---------- active-tab site access (the #1 "nothing happens" cause) --- */
  function activeTabUrl() {
    // Callback style: works in Chrome + Firefox MV3 event pages.
    return new Promise(function (res) {
      try {
        chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
          if (chrome.runtime.lastError) { res(''); return; }
          var t = tabs && tabs[0];
          res((t && t.url) || '');
        });
      } catch (e) { res(''); }
    });
  }
  function originOf(u) {
    try { return new URL(u).origin + '/*'; } catch (e) { return ''; }
  }
  function hasSiteAccess(url) {
    return new Promise(function (res) {
      var pat = originOf(url);
      if (!pat) { res(false); return; }
      try {
        chrome.permissions.contains({ origins: [pat] }, function (ok) {
          res(!(chrome.runtime.lastError) && !!ok);
        });
      } catch (e) { res(false); }
    });
  }
  function requestSiteAccess(url) {
    return new Promise(function (res) {
      var pat = originOf(url);
      if (!pat) { res(false); return; }
      try {
        // From the popup, activeTab already grants this tab, so the
        // request resolves without an extra scary prompt in most cases.
        chrome.permissions.request({ origins: [pat] }, function (ok) {
          res(!(chrome.runtime.lastError) && !!ok);
        });
      } catch (e) { res(false); }
    });
  }
  function sameOrSub(domain, rpId) {
    domain = String(domain || '').toLowerCase(); rpId = String(rpId || '').toLowerCase();
    return !!domain && !!rpId && (domain === rpId || domain.endsWith('.' + rpId));
  }

  /* ---------- effective-domain binding (Public Suffix List) ---------- */
  // A rpId must never be a public suffix: with the plain suffix rule alone,
  // rpId "com" matches page host "bank.com" and the credential then asserts on
  // every *.com site. browser.publicSuffix (Firefox 153+, needs the manifest
  // permission) gives the registrable domain; dist/passkey-psl.js carries the
  // same answer offline for builds where that API does not exist.
  var pslApi = (function () {
    try {
      if (typeof browser !== 'undefined' && browser.publicSuffix &&
        typeof browser.publicSuffix.getDomain === 'function') return browser.publicSuffix;
      if (typeof chrome !== 'undefined' && chrome.publicSuffix &&
        typeof chrome.publicSuffix.getDomain === 'function') return chrome.publicSuffix;
    } catch (e) {}
    return null;
  })();
  var pslLocal = (function () {
    try {
      var L = globalThis.__authPkPsl;
      return (L && typeof L.getDomain === 'function') ? L : null;
    } catch (e) { return null; }
  })();
  var regCache = Object.create(null);
  function registrable(host) {
    host = String(host || '').toLowerCase().replace(/\.$/, '');
    if (!host) return Promise.resolve(null);
    if (host.indexOf('.') < 0 || /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.charAt(0) === '[') {
      return Promise.resolve(host); // localhost / single-label / IP host
    }
    if (host in regCache) return Promise.resolve(regCache[host]);
    if (pslApi) return new Promise(function (res) {
      var settle = function (v) { regCache[host] = v; res(v); };
      try {
        var r = pslApi.getDomain(host);
        if (r && typeof r.then === 'function') {
          r.then(function (v) { settle(typeof v === 'string' && v ? v.toLowerCase() : null); },
            function () { settle(null); });
        } else settle(typeof r === 'string' && r ? r.toLowerCase() : null);
      } catch (e) { settle(null); }
    });
    if (pslLocal) {
      var v = null;
      try { v = pslLocal.getDomain(host) || null; } catch (e) { v = null; }
      regCache[host] = v;
      return Promise.resolve(v);
    }
    return Promise.resolve(host); // no list at all: plain suffix rule
  }
  function rpIdAllowed(pageHost, rpId) {
    if (!sameOrSub(pageHost, rpId)) return Promise.resolve(false);
    if (!pslApi && !pslLocal) return Promise.resolve(true);
    return Promise.all([registrable(pageHost), registrable(rpId)]).then(function (a) {
      return !!(a[0] && a[1] && a[0] === a[1]);
    });
  }
  var PSL_PROBES = ['com', 'webauthn.io', 'login.webauthn.io', 'bank.co.uk',
    'foo.ck', 'bar.www.ck', 'github.io', 'user.github.io'];
  var pslState = 'pending';
  function pslSelfTest() {
    var eng = pslApi ? 'api' : (pslLocal ? 'bundled' : 'none');
    if (eng === 'none') {
      pslState = 'no PSL engine (publicSuffix permission absent and no bundled list)' +
        ' — rpId keeps the plain suffix rule';
      pklog('psl self-test:', pslState);
      return;
    }
    Promise.all(PSL_PROBES.map(registrable)).then(function (got) {
      pslState = 'PSL ' + eng + ': ';
      for (var i = 0; i < PSL_PROBES.length; i++) {
        pslState += (i ? ' | ' : '') + PSL_PROBES[i] + '->' + got[i];
      }
      if (pslApi && pslLocal) {
        var cmp = 0, mism = 0;
        for (var k = 0; k < PSL_PROBES.length; k++) {
          if (PSL_PROBES[k].indexOf('.') < 0) continue; // registrable() short-circuits these
          var b = null;
          try { b = pslLocal.getDomain(PSL_PROBES[k]) || null; } catch (e) { b = 'threw'; }
          cmp++; if (b !== got[k]) mism++;
        }
        pslState += ' | bundled vs API: ' + mism + '/' + cmp + ' differ';
      }
      if (pslLocal) pslState += ' | bundled ' + pslLocal.rules + ' rules (' + pslLocal.snapshot + ')';
      pklog(pslState);
    }, function (e) {
      pslState = 'PSL self-test THREW ' + ((e && (e.message || e)) || e);
      pklog(pslState);
    });
  }
  function rpIdOf(kind, msg, pageHost) {
    var pk = (msg && msg.publicKey) || {};
    if (kind === 'create') return (pk.rp && pk.rp.id) || pageHost;
    return pk.rpId || pageHost;
  }

  /* ---------- lock / encryption ---------- */
  function vaultHasKeys() {
    return Promise.all([localGet(null), syncGetAll()]).then(function (arr) {
      for (var i = 0; i < arr.length; i++) {
        var bag = arr[i] || {};
        for (var k in bag) {
          if (!Object.prototype.hasOwnProperty.call(bag, k)) continue;
          var v = bag[k];
          if (!v || typeof v !== 'object') continue;
          if (v.dataType === 'Key' && v.id && v.salt) return true;
          if (k === 'key' && v.enc && v.hash) return true;
        }
      }
      return false;
    });
  }
  function lockState() {
    return Promise.all([vaultHasKeys(), sessionGet(['cachedPassphrase', 'cachedKeyId'])]).then(function (r) {
      var hasKeys = r[0], sess = r[1] || {};
      return { locked: !!(hasKeys && !sess.cachedPassphrase), passphrase: sess.cachedPassphrase || null };
    });
  }
  function b64e(bytes) {
    var s = '', i; for (i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }
  function b64d(s) {
    var bin = atob(String(s)), out = new Uint8Array(bin.length), i;
    for (i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function encPriv(privJwk, prfSecretB64u, passphrase) {
    var salt = new Uint8Array(16), iv = new Uint8Array(12);
    crypto.getRandomValues(salt); crypto.getRandomValues(iv);
    var data = new TextEncoder().encode(JSON.stringify({ priv: privJwk, prf: prfSecretB64u || null }));
    return crypto.subtle.importKey('raw', new TextEncoder().encode(String(passphrase)), 'PBKDF2', false, ['deriveKey'])
      .then(function (base) {
        return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: salt, iterations: 120000, hash: 'SHA-256' },
          base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
      })
      .then(function (key) { return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, data); })
      .then(function (ct) {
        return { enc: 'aes-gcm-pbkdf2', salt: b64e(salt), iv: b64e(iv), data: b64e(new Uint8Array(ct)) };
      });
  }
  function decPriv(blob, passphrase) {
    if (!blob || blob.enc !== 'aes-gcm-pbkdf2') return Promise.resolve(null);
    var salt = b64d(blob.salt), iv = b64d(blob.iv), data = b64d(blob.data);
    return crypto.subtle.importKey('raw', new TextEncoder().encode(String(passphrase)), 'PBKDF2', false, ['deriveKey'])
      .then(function (base) {
        return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: salt, iterations: 120000, hash: 'SHA-256' },
          base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      })
      .then(function (key) { return crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, data); })
      .then(function (pt) { return JSON.parse(new TextDecoder().decode(pt)); })
      .catch(function () { return null; });
  }

  /* ---------- passkey records ---------- */
  function guidBytes() {
    var h = crypto.randomUUID().replace(/-/g, ''), out = new Uint8Array(16), i;
    for (i = 0; i < 16; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }
  // Friendly device label stored with each passkey (Proton-style "Device").
  function detectDevice() {
    try {
      var ua = navigator.userAgent || '';
      var m;
      if ((m = /Firefox\/([\d.]+)/.exec(ua))) return 'Firefox ' + m[1].replace(/\.$/, '');
      if ((m = /Edg\/([\d.]+)/.exec(ua))) return 'Edge ' + m[1].replace(/\.$/, '');
      if ((m = /OPR\/([\d.]+)/.exec(ua))) return 'Opera ' + m[1].replace(/\.$/, '');
      if ((m = /Chrome\/([\d.]+)/.exec(ua))) return 'Chrome ' + m[1].replace(/\.$/, '');
      if ((m = /Version\/([\d.]+).*Safari/.exec(ua))) return 'Safari ' + m[1].replace(/\.$/, '');
      return (ua.split(' ')[0] || 'Unknown').slice(0, 40);
    } catch (e) { return 'Unknown'; }
  }
  function publicView(r) {
    return { id: r.id, rpId: r.rpId, origin: r.origin || '', label: r.label || r.rpId,
      username: r.username || '', displayName: r.displayName || '', createdAt: r.createdAt || 0,
      keyId: r.credId || '', device: r.device || '' };
  }
  /* Short, comparable fingerprint of a credential id: enough to see whether
   * the site is asking for a key we hold, without dumping 200 chars of
   * base64 into a 400px window. */
  function fingerprint(id) {
    try {
      var C = cryptoApi();
      var bytes = C.fromB64(String(id));
      return C.toB64u(bytes).slice(0, 9) + '… ' + bytes.length + 'B';
    } catch (e) {
      return '?' + String(id).slice(0, 9);
    }
  }
  /* Why this is not a plain === compare.
   * A credential belongs to the rpId it was REGISTERED under. An older build
   * resolved that rpId from the page hostname, so Google keys created on
   * accounts.google.com were stored with rpId "accounts.google.com" instead
   * of "google.com". An exact lookup for "google.com" then found NOTHING:
   * the confirm window showed an empty list, the "Sign in" button was hidden
   * (setEmptyMode), and keys that were sitting right there looked lost.
   * So: match on the effective domain as well, and when the stored rpId is
   * only a SUBDOMAIN of the requested one, re-bind the record to the request
   * rpId. The key pair is untouched, so the signature becomes valid again
   * (rpIdHash is derived from the stored rpId at assertion time).
   */
  function matchList(rpId, allowIds) {
    var C = cryptoApi();
    return loadStore().then(function (all) {
      var list = [], stale = [];
      all.forEach(function (r) {
        if (!r || typeof r.rpId !== 'string' || !r.rpId) return;
        if (r.rpId === rpId || sameOrSub(rpId, r.rpId)) { list.push(r); return; }
        if (sameOrSub(r.rpId, rpId)) { list.push(r); stale.push(r); }
      });
      if (allowIds && allowIds.length) {
        var set = {}, usable = 0;
        allowIds.forEach(function (id) {
          try { set[C.normB64u(id)] = 1; usable++; } catch (e) {}
        });
        // Narrow only when the ids could actually be normalized. A single
        // un-normalizable id used to empty the set and hide every key.
        if (usable) {
          list = list.filter(function (r) {
            try { return !!set[C.normB64u(r.credId)]; } catch (e) { return false; }
          });
        }
      }
      if (!stale.length) return list;
      return registrable(rpId).then(function (reg) {
        if (!reg || reg !== rpId) return list;   // only collapse onto a registrable domain
        return Promise.all(stale.map(function (r) {
          return registrable(r.rpId).then(function (own) {
            if (own === rpId) r.rpId = rpId;
          }, function () {});
        })).then(function () {
          var fixed = stale.filter(function (r) { return r.rpId === rpId; }).length;
          if (!fixed) return list;
          pklog('matchList: re-bound ' + fixed + ' key(s) to rpId ' + rpId);
          return saveStore(all).then(function () { return list; }, function () { return list; });
        });
      });
    });
  }

  /* ---------- popup windows ---------- */
  function sameChallenge(a, b) {
    try { return cryptoApi().normB64u(a) === cryptoApi().normB64u(b); }
    catch (e) { return a === b; }
  }
  // A page may fire the same ceremony twice (double click). The second call
  // joins the first popup instead of opening another one or falling back.
  // FIX v2: also require the first request to be recent (<120s) so a stale
  // dead entry can never swallow a fresh user attempt.
  // Returns the pending map KEY (requestId) of the first request.
  function findDuplicate(type, origin, challenge) {
    var foundKey = null;
    pending.forEach(function (rec, key) {
      if (!foundKey && !rec.joinOf && rec.type === type && rec.origin === origin && rec.publicKey &&
          (Date.now() - (rec.createdAt || 0)) < 120000 &&
          sameChallenge(rec.publicKey.challenge, challenge)) foundKey = key;
    });
    return foundKey;
  }
  function isFirefox() {
    try { return /Firefox\//.test(navigator.userAgent || ''); } catch (e) { return false; }
  }
  function openPopup(type, requestId) {
    var url = chrome.runtime.getURL('view/passkey.html?type=' + encodeURIComponent(type) + '&requestId=' + encodeURIComponent(requestId));
    // FIX: Firefox's windows.create rejects type 'popup' for extension pages
    // in MV3 in some channels. Fall back through other window types.
    /* 'popup' first: it is the only type whose width/height Firefox honours
     * consistently. 'detached_panel' (the old first choice) and 'panel' open
     * at the platform default and ignore the size we pass, which is exactly
     * how the confirm window ended up 700px tall around a 250px card. If
     * 'popup' is rejected on a channel, the chain falls through as before. */
    var kinds = ['popup', 'detached_panel', 'panel', null];
    var p = Promise.resolve(null);
    kinds.forEach(function (k) {
      p = p.then(function (winId) {
        if (Number.isInteger(winId)) return winId;
        var opts = { url: url, width: POPUP_W, height: POPUP_H, focused: true };
        if (k) opts.type = k;
        return winCreate(opts).then(function (id) {
          /* Which window type we actually got decides whether width/height
           * are honoured at all: panels open at the platform default and
           * ignore both. Log it so the diagnostics page can answer
           * "why is this window 700px tall" without guessing. */
          if (Number.isInteger(id)) lastPopupKind = (k || 'default') + ' asked ' + POPUP_W + 'x' + POPUP_H + ' got ' + (lastWinSize || '?');
          pklog('openPopup kind=' + (k || 'default') + ' -> ' + (Number.isInteger(id) ? 'id ' + id : 'REJECTED'));
          return id;
        });
      });
    });
    return p.then(function (winId) {
      if (Number.isInteger(winId)) {
        // Belt and braces: create() is advisory for some types, update() is not.
        winUpdate(winId, { focused: true, width: POPUP_W, height: POPUP_H });
      }
      return winId;
    });
  }
  function closeWindow(id) {
    if (!Number.isInteger(id)) return Promise.resolve();
    try {
      var out = chrome.windows.remove(id);
      if (out && typeof out.catch === 'function') out.catch(function () {});
    } catch (e) {}
    return Promise.resolve();
  }
  function windowAlive(winId, cb) {
    // Callback style works in both Chrome + Firefox.
    try {
      chrome.windows.get(winId, function () {
        if (chrome.runtime.lastError) cb(false);
        else cb(true);
      });
    } catch (e) { cb(false); }
  }
  /* ---------- presentation: in-page embed first, window as fallback ----
   * Like Proton Pass, the confirm UI normally appears INSIDE the page as a
   * fixed iframe (view/passkey.html?embed=1) — no popup/panel window. The
   * relay in the ORIGINATING frame (sender tab+frame) hosts the iframe.
   * If that channel is missing (frame gone, older relay), fall back to the
   * classic window so a ceremony never dies silently. */
  function embedTargetOf(sender) {
    try {
      var tabId = sender && sender.tab && sender.tab.id;
      if (!Number.isInteger(tabId)) return null;
      return { tabId: tabId, frameId: Number.isInteger(sender.frameId) ? sender.frameId : 0 };
    } catch (e) { return null; }
  }
  function tabsSend(target, msg) {
    return new Promise(function (res) {
      if (!target || !Number.isInteger(target.tabId)) { res(null); return; }
      var done = false;
      var finish = function (v) { if (!done) { done = true; res(v); } };
      try {
        chrome.tabs.sendMessage(target.tabId, msg,
          { frameId: Number.isInteger(target.frameId) ? target.frameId : 0 },
          function (r) { finish(chrome.runtime.lastError || r === undefined ? null : r); });
      } catch (e) { finish(null); }
      setTimeout(function () { finish(null); }, 1500);
    });
  }
  function presentRequest(rec, type, requestId) {
    if (rec.embedTarget) {
      return tabsSend(rec.embedTarget, { action: 'passkeyEmbedOpen', requestId: requestId, type: type })
        .then(function (r) {
          if (r && r.ok) { rec.embed = true; pklog('embed confirm open', requestId); return null; }
          return openPopup(type, requestId); // no relay listener -> window
        });
    }
    return openPopup(type, requestId);
  }
  function closePresent(rec, requestId) {
    if (rec) {
      if (rec.embed && rec.embedTarget) {
        tabsSend(rec.embedTarget, { action: 'passkeyEmbedClose', requestId: requestId });
      }
      closeWindow(rec.windowId);
    }
  }
  // Shared window-presentation path (initial fallback + embed-failed retry).
  function attachWindowWatch(rec, requestId, winId, resolve) {
    rec.windowId = winId;
    if (!Number.isInteger(winId)) {
      if (pending.has(requestId)) {
        pending.delete(requestId);
        try { resolve({ cancelled: true }); } catch (e) {}
      }
      return;
    }
    try { winUpdate(winId, { focused: true }); } catch (e) {}
    var timer = setInterval(function () {
      windowAlive(winId, function (alive) {
        if (alive) return;
        clearInterval(timer);
        if (pending.has(requestId)) {
          pending.delete(requestId);
          try { resolve({ cancelled: true }); } catch (e) {}
        }
      });
    }, 1000);
    rec.timer = timer;
  }
  function waitForResponse(type, requestId, origin, publicKey, dupOfKey, clientToken, sender) {
    return new Promise(function (resolve) {
      if (dupOfKey) {
        // Join the already-open popup: resolve with the same credential.
        var first = pending.get(dupOfKey);
        if (first && !first.joinOf) {
          var origResolve = first.resolve;
          first.resolve = function (v) {
            pending.delete(requestId);
            try { origResolve(v); } catch (e) {}
            resolve(v);
          };
          pending.set(requestId, { resolve: resolve, windowId: first.windowId, type: type, origin: origin, publicKey: publicKey, joinOf: dupOfKey, createdAt: Date.now(), clientToken: clientToken, embed: first.embed, embedTarget: first.embedTarget });
          try { if (Number.isInteger(first.windowId)) winUpdate(first.windowId, { focused: true }); } catch (e) {}
          return;
        }
      }
      pending.set(requestId, { resolve: resolve, windowId: null, type: type, origin: origin,
        publicKey: publicKey, createdAt: Date.now(), clientToken: clientToken,
        embed: false, embedTarget: embedTargetOf(sender) });
      var rec0 = pending.get(requestId);
      presentRequest(rec0, type, requestId).then(function (winId) {
        var rec = pending.get(requestId);
        if (!rec) return;
        if (rec.embed) return; // in-page iframe: no window watchdog needed
        attachWindowWatch(rec, requestId, winId, resolve);
      });
    });
  }
  function settle(requestId, value) {
    var rec = pending.get(requestId);
    if (!rec) return false;
    // Joiners pointed at this request get the same answer (they chain
    // through first.resolve already, but resolve them explicitly too).
    var joinResolves = [];
    pending.forEach(function (r, k) {
      if (r.joinOf === requestId) { joinResolves.push(r.resolve); pending.delete(k); }
    });
    // Conditional ceremonies registered by clientToken die with it too.
    var condResolves = [];
    pending.forEach(function (r, k) {
      if (r.condOf === requestId) { condResolves.push(r.resolve); pending.delete(k); }
    });
    pending.delete(requestId);
    if (rec.timer) { try { clearInterval(rec.timer); } catch (e) {} }
    closePresent(rec, requestId);
    try { rec.resolve(value); } catch (e) {}
    joinResolves.forEach(function (fn) { try { fn(value); } catch (e) {} });
    condResolves.forEach(function (fn) { try { fn(value); } catch (e) {} });
    return true;
  }
  // Abort a ceremony by clientToken (page AbortSignal) or requestId.
  function abortByClient(clientToken) {
    var hit = false;
    pending.forEach(function (rec, key) {
      if (rec.clientToken === clientToken || key === clientToken) {
        pending.delete(key);
        if (rec.timer) { try { clearInterval(rec.timer); } catch (e) {} }
        closePresent(rec, key);
        try { rec.resolve({ error: 'AbortError' }); } catch (e) {}
        hit = true;
      }
    });
    return hit;
  }
  try {
    chrome.windows.onRemoved.addListener(function (id) {
      pending.forEach(function (rec, key) {
        if (rec.windowId === id) { pending.delete(key); rec.resolve({ cancelled: true }); }
      });
    });
  } catch (e) {}

  /* ---------- validation ---------- */
  function senderOrigin(sender) {
    var u = (sender && sender.url) || (sender && sender.tab && sender.tab.url) || '';
    if (!u || u === 'null') return null;
    try {
      var p = new URL(u);
      if (p.protocol !== 'https:' && !(p.protocol === 'http:' && p.hostname === 'localhost')) return null;
      return { origin: p.origin, host: p.hostname.toLowerCase() };
    } catch (e) { return null; }
  }
  function isOwnPage(sender) {
    // Extension pages: moz-extension://<uuid>/view/*.html — never a website.
    try {
      var u = (sender && sender.url) || '';
      if (!u) return false;
      var base = '';
      try { base = chrome.runtime.getURL('view/popup.html'); } catch (e) { return false; }
      var scheme = base.split('://')[0];
      return u.indexOf(scheme + '://') === 0;
    } catch (e) { return false; }
  }
  function validReq(kind, body, ctx) {
    if (!body || typeof body !== 'object' || !body.publicKey || typeof body.publicKey !== 'object') return false;
    if (typeof body.origin !== 'string' || body.origin !== ctx.origin) return false;
    var pk = body.publicKey;
    if (typeof pk.challenge !== 'string' || !pk.challenge) return false;
    if (kind === 'create') {
      if (!pk.user || typeof pk.user !== 'object' || typeof pk.user.id !== 'string') return false;
      var rp = pk.rp;
      if (rp !== undefined && (typeof rp !== 'object' || !rp)) return false;
      var rpId = (rp && typeof rp.id === 'string') ? rp.id : undefined;
      if (rpId !== undefined && !sameOrSub(ctx.host, rpId)) return false;
      return true;
    }
    var rpId2 = pk.rpId;
    if (rpId2 !== undefined && (typeof rpId2 !== 'string' || !sameOrSub(ctx.host, rpId2))) return false;
    return true;
  }

  /* ---------- flows ---------- */
  function prfInputsOf(pk, credIdB64u) {
    var C = cryptoApi();
    var prf = pk && pk.extensions && pk.extensions.prf;
    if (!prf) return null;
    var bag = null, k;
    // prf.evalByCredential is keyed by the base64url credential id, and sites
    // that send allowCredentials (SimpleWebAuthn / Bitwarden style) usually put
    // the salts ONLY there — reading just .prf.eval silently dropped PRF output.
    if (prf.evalByCredential && credIdB64u) {
      var map = prf.evalByCredential;
      if (map[credIdB64u]) bag = map[credIdB64u];
      else {
        var want = String(credIdB64u).replace(/=+$/, '');
        for (k in map) {
          if (Object.prototype.hasOwnProperty.call(map, k) &&
            String(k).replace(/=+$/, '') === want) { bag = map[k]; break; }
        }
      }
    }
    if (!bag) bag = prf.eval || null;
    if (!bag || !bag.first) return null;
    try {
      var out = { first: C.fromB64(bag.first) };
      if (bag.second) out.second = C.fromB64(bag.second);
      return out;
    } catch (e) { return null; }
  }

  /* SPKI (DER) of a stored public JWK, base64url. This is what
   * AuthenticatorAttestationResponse.getPublicKey() and
   * RegistrationResponseJSON.publicKey must return. Resolves to null when
   * the platform cannot export it — the credential is still usable. */
  function spkiOf(jwk) {
    try {
      if (!jwk || !jwk.kty) return Promise.resolve(null);
      var alg = jwk.kty === 'RSA' ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }
        : (jwk.kty === 'OKP' ? { name: 'Ed25519' } : { name: 'ECDSA', namedCurve: 'P-256' });
      return crypto.subtle.importKey('jwk', jwk, alg, true, ['verify'])
        .then(function (key) { return crypto.subtle.exportKey('spki', key); })
        .then(function (buf) { return cryptoApi().toB64u(new Uint8Array(buf)); })
        .catch(function () { return null; });
    } catch (e) { return Promise.resolve(null); }
  }

  function finalizeCreate(requestId, answer) {
    var rec = pending.get(requestId);
    if (!rec) { pklog('finalizeCreate: unknown request', requestId); return Promise.resolve({ success: false }); }
    var C = cryptoApi();
    if (answer && answer.useBrowser) { pklog('finalizeCreate: user chose browser', requestId); settle(requestId, { fallback: true, reason: 'user' }); return Promise.resolve({ success: true }); }
    if (!answer || !answer.approved) { pklog('finalizeCreate: cancelled', requestId); settle(requestId, { cancelled: true }); return Promise.resolve({ success: true }); }
    pklog('finalizeCreate: approved', requestId, 'origin=', rec.origin);
    var idBytes = guidBytes();
    var credIdB64u = C.toB64u(idBytes);
    var pk = rec.publicKey || {};
    var enablePrf = !!(pk.extensions && pk.extensions.prf);
    var inputs = prfInputsOf(pk);
    return lockState().then(function (ls) {
      return C.createPasskey(idBytes, { origin: rec.origin, publicKey: pk },
        { uvPerformed: true, enablePrf: enablePrf, prfInputs: inputs })
        .then(function (made) {
          var enc2 = ls.passphrase
            ? encPriv(made.privJwk, made.prfSecretB64u, ls.passphrase)
            : Promise.resolve(null);
          return enc2.then(function (blob) {
              var stored = {
                id: crypto.randomUUID().toUpperCase(), credId: credIdB64u, rpId: made.rpId,
                origin: rec.origin, label: String(answer.label || made.rpId),
                username: String(answer.username || made.userName || ''),
                displayName: made.userDisplayName || '',
                userId: made.userIdB64u, pubJwk: made.pubJwk, createdAt: Date.now(),
                device: detectDevice(),
                privJwk: blob || { enc: 'none', jwk: made.privJwk },
                prfSecret: blob ? null : (made.prfSecretB64u || null)
              };
              var cred = { id: credIdB64u, rawId: credIdB64u, alg: made.alg,
                clientDataJSON: made.clientDataB64u, attestationObject: made.attObjB64u };
              /* This credential IS discoverable (empty-allowCredentials get
               * works), so say so. See webauthn.js getClientExtensionResults. */
              cred.credProps = { rk: true };
              if (made.prfResults) {
                var r = { first: C.toB64u(new Uint8Array(made.prfResults.first)) };
                if (made.prfResults.second) r.second = C.toB64u(new Uint8Array(made.prfResults.second));
                cred.extensions = { prf: { results: r } };
              }
              // WebAuthn L3 RegistrationResponseJSON.publicKey is the SPKI of
              // the freshly created credential. Sites do read it (some use it
              // as the account key), so it must not be omitted.
              return spkiOf(made.pubJwk).then(function (spki) {
                if (spki) cred.publicKey = spki;
                var saveP = answer.replaceId
                  ? loadStore().then(function (all) {
                      return saveStore(all.filter(function (x) { return x.id !== answer.replaceId; }).concat([stored]));
                    })
                  : loadStore().then(function (all) { return saveStore(all.concat([stored])); });
                return saveP.then(function (saved) {
                  // Never hand back a credential that was not persisted: the
                  // site would record it as registered while the key is gone.
                  if (saved === false) {
                    pklog('finalizeCreate: STORAGE FAILED, credential not persisted', rec.origin);
                    settle(requestId, { error: 'storage-failed' });
                    return;
                  }
                  /* Recorded for view/diag.html: "did a create ceremony
                   * actually reach us, and what did we hand back?". When a
                   * site says it has no passkey, this is the difference
                   * between 'we never saw the request' and 'we answered and
                   * the site dropped it'. */
                  lastCreate = { at: Date.now(), origin: rec.origin, rpId: made.rpId,
                    credIdLen: idBytes.length, ok: true, error: null };
                  settle(requestId, { credential: cred });
                });
              });
            });
        })
        .catch(function (e) {
          pklog('finalizeCreate CRYPTO FAIL:', e && (e.stack || e.message || e),
            'algs=', JSON.stringify((pk.pubKeyCredParams || []).map(function (p) { return p && p.alg; })));
          lastCreate = { at: Date.now(), origin: rec.origin, rpId: null,
            credIdLen: 0, ok: false, error: String((e && e.message) || 'create failed').slice(0, 160) };
          settle(requestId, { error: (e && e.message) || 'create failed' });
        });
    });
  }

  function finalizeGet(requestId, answer) {
    var rec = pending.get(requestId);
    if (!rec) return Promise.resolve({ success: false });
    var C = cryptoApi();
    if (answer && answer.useBrowser) { settle(requestId, { fallback: true, reason: 'user' }); return Promise.resolve({ success: true }); }
    if (!answer || !answer.passkeyId) { settle(requestId, { cancelled: true }); return Promise.resolve({ success: true }); }
    return Promise.all([loadStore(), lockState()]).then(function (arr) {
      var all = arr[0], ls = arr[1];
      var r = null;
      for (var i = 0; i < all.length; i++) if (all[i].id === answer.passkeyId) { r = all[i]; break; }
      if (!r) { settle(requestId, { error: 'Passkey not found' }); return { success: true }; }
      /* The stored credential is the authority: it can only ever be used
       * under the rpId it was registered with. A get that OMITS
       * publicKey.rpId is normal (the default is the origin's effective
       * domain) and must not be compared against the page hostname —
       * accounts.google.com vs google.com rejected every Google sign-in
       * with "RpId mismatch" even though the signature was valid. */
      var reqRpId = ((rec.publicKey || {}).rpId) || null;
      if (reqRpId && r.rpId !== reqRpId) {
        pklog('finalizeGet: rpId mismatch, request=', reqRpId, 'credential=', r.rpId);
        settle(requestId, { error: 'RpId mismatch' });
        return { success: true };
      }
      var inputs = prfInputsOf(rec.publicKey || {}, r.credId);
      var withSecrets = function (privJwk, prfSecretB64u) {
        var stored = { credIdB64u: r.credId, rpId: r.rpId, pubJwk: r.pubJwk, privJwk: privJwk,
          userIdB64u: r.userId || null, prfSecretB64u: prfSecretB64u || null };
        return C.getAssertion({ origin: rec.origin, publicKey: rec.publicKey }, stored,
            { uvPerformed: true, includeBEBS: true, prfInputs: inputs })
          .then(function (a) {
            var cred = { id: a.idB64u, rawId: a.idB64u, clientDataJSON: a.clientDataB64u,
              authenticatorData: a.authDataB64u, signature: a.sigB64u, userHandle: a.userHandleB64u };
            if (a.prfResults) {
              // base64url, matching what the create path emits and what
              // webauthn.js expects to hand back as an ArrayBuffer.
              cred.prfResults = { first: C.toB64u(new Uint8Array(a.prfResults.first)) };
              if (a.prfResults.second) cred.prfResults.second = C.toB64u(new Uint8Array(a.prfResults.second));
            }
            settle(requestId, { credential: cred });
          })
          .catch(function (e) {
            pklog('finalizeGet ASSERT FAIL:', e && (e.stack || e.message || e));
            settle(requestId, { error: (e && e.message) || 'assert failed' });
          });
      };
      if (r.privJwk && r.privJwk.enc === 'none') {
        return withSecrets(r.privJwk.jwk, r.prfSecret || null).then(function () { return { success: true }; });
      }
      if (!ls.passphrase) { settle(requestId, { error: 'locked' }); return { success: true }; }
      return decPriv(r.privJwk, ls.passphrase).then(function (plain) {
        if (!plain) { settle(requestId, { error: 'locked' }); return { success: true }; }
        return withSecrets(plain.priv, plain.prf).then(function () { return { success: true }; });
      });
    });
  }

  // Direct assertion for a conditional ceremony that was already
  // registered: builds the credential and resolves the stored resolver
  // without any popup window.
  function finalizeGetDirect(requestKey, rec, passkeyId) {
    var C = cryptoApi();
    return Promise.all([loadStore(), lockState()]).then(function (arr) {
      var all = arr[0], ls = arr[1];
      var r = null;
      for (var i = 0; i < all.length; i++) if (all[i].id === passkeyId) { r = all[i]; break; }
      var done = function (v) {
        pending.delete(requestKey);
        try { rec.resolve(v); } catch (e) {}
        return { success: true };
      };
      if (!r) return done({ error: 'Passkey not found' });
      /* Same rule as finalizeGet(): the credential's own rpId is the
       * authority, and an omitted publicKey.rpId is normal. This is the
       * inline-pick path (clicking a row in the floating picker), so it hit
       * the identical "RpId mismatch" wall on Google. */
      var reqRpId = ((rec.publicKey || {}).rpId) || null;
      if (reqRpId && r.rpId !== reqRpId) {
        pklog('finalizeGetDirect: rpId mismatch, request=', reqRpId, 'credential=', r.rpId);
        return done({ error: 'RpId mismatch' });
      }
      var inputs = prfInputsOf(rec.publicKey || {}, r.credId);
      var withSecrets = function (privJwk, prfSecretB64u) {
        var stored = { credIdB64u: r.credId, rpId: r.rpId, pubJwk: r.pubJwk, privJwk: privJwk,
          userIdB64u: r.userId || null, prfSecretB64u: prfSecretB64u || null };
        return C.getAssertion({ origin: rec.origin, publicKey: rec.publicKey }, stored,
            { uvPerformed: true, includeBEBS: true, prfInputs: inputs })
          .then(function (a) {
            var cred = { id: a.idB64u, rawId: a.idB64u, clientDataJSON: a.clientDataB64u,
              authenticatorData: a.authDataB64u, signature: a.sigB64u, userHandle: a.userHandleB64u };
            if (a.prfResults) {
              // base64url, matching what the create path emits and what
              // webauthn.js expects to hand back as an ArrayBuffer.
              cred.prfResults = { first: C.toB64u(new Uint8Array(a.prfResults.first)) };
              if (a.prfResults.second) cred.prfResults.second = C.toB64u(new Uint8Array(a.prfResults.second));
            }
            pklog('conditional assertion done', requestKey);
            return done({ credential: cred });
          })
          .catch(function (e) {
            pklog('conditional ASSERT FAIL:', e && (e.stack || e.message || e));
            return done({ error: (e && e.message) || 'assert failed' });
          });
      };
      if (r.privJwk && r.privJwk.enc === 'none') {
        return withSecrets(r.privJwk.jwk, r.prfSecret || null);
      }
      if (!ls.passphrase) return done({ error: 'locked' });
      return decPriv(r.privJwk, ls.passphrase).then(function (plain) {
        if (!plain) return done({ error: 'locked' });
        return withSecrets(plain.priv, plain.prf);
      });
    });
  }

  /* ---------- message router ---------- */
  var api = (typeof browser !== 'undefined' && browser.runtime) ? browser : chrome;
  function route(msg, sender, respond) {
    if (!msg || typeof msg.action !== 'string' || msg.action.indexOf('passkey') !== 0) return;
    var action = msg.action;
    pklog('router hit', action, 'sender=', (sender && sender.url) || '?');
    if (action === 'passkeySettings') {
      loadSettings().then(function (s) {
        var out = { enabled: s.enabled !== false && s.disabledSites.indexOf(hostOf(msg.url || '')) < 0,
          policy: s.fallbackPolicy };
        pklog('router answer', action, JSON.stringify(out));
        respond(out);
      });
      return true;
    }
    // Read/write the fallback policy (gear panel in the Passkeys tab and
    // on the manager page). Own pages only — a website must not flip the
    // extension into (or out of) exclusive mode.
    if (action === 'passkeyPrefs') {
      if (!ownPageOrPopup(sender)) { respond({ success: false }); return; }
      loadSettings().then(function (s) {
        if (msg.set !== undefined) {
          s.fallbackPolicy = normPolicy(msg.set);
          cachedPolicy = s.fallbackPolicy;
          return saveSettings(s).then(function () {
            pklog('prefs: fallbackPolicy =', s.fallbackPolicy);
            respond({ success: true, policy: s.fallbackPolicy });
          });
        }
        respond({ success: true, policy: s.fallbackPolicy, enabled: s.enabled !== false,
          disabledSites: s.disabledSites });
      });
      return true;
    }
    if (action === 'passkeyDisableSite') {
      loadSettings().then(function (s) {
        var host = hostOf(msg.origin || '');
        if (host && s.disabledSites.indexOf(host) < 0) s.disabledSites.push(host);
        saveSettings(s).then(function () { respond({ success: true }); });
      });
      return true;
    }
  // NOTE: passkeyPermState/passkeyGrantSite/passkeyDiagBundle and
  // passkeyRefreshRegistration are deliberately NOT behind a strict
  // isOwnPage gate: the POPUP (and its banner button) is an own page
  // anyway (moz-extension://), and strict scheme checks broke the banner
  // in some Firefox channels. Management of stored keys
  // (list/rename/delete) stays own-page-only.
  function ownPageOrPopup(sender) {
    if (isOwnPage(sender)) return true;
    // Popup contexts sometimes report sender.url empty/tab-only; allow when
    // the tab itself is an extension page.
    try {
      var u = (sender && sender.url) || (sender && sender.tab && sender.tab.url) || '';
      if (u && u.indexOf('moz-extension://') === 0) return true;
    } catch (e) {}
    return false;
  }
  // One-shot diagnostics bundle for view/diag.html (own pages only).
    if (action === 'passkeyDiagBundle') {
      if (!ownPageOrPopup(sender)) { respond({ __err: 'forbidden' }); return; }
      var bundle = { version: EXT_VERSION, alive: true };
      var dynState = 'unknown';
      try {
        var regged = (typeof registeredDynIds !== 'undefined' && registeredDynIds) ? registeredDynIds.join(',') : '';
        dynState = regged ? ('registered: ' + regged) : (dynRegError || 'not attempted / unsupported');
      } catch (e) { dynState = 'err:' + String((e && e.message) || e); }
      bundle.dynReg = dynState;
      bundle.selfTest = selfTestState;
      Promise.all([loadStore(), localGet(['AuthPasskeyDebug', 'bgLoadError', 'AuthPasskeyBgFatal']), hasSiteAccess('https://webauthn.io/')])
        .then(function (arr) {
          bundle.nKeys = (arr[0] || []).length;
          /* Which rpId each stored key actually carries. Without this the
           * report cannot answer "why is the list empty for google.com". */
          var rpMap = {};
          (arr[0] || []).forEach(function (r) {
            if (!r || typeof r.rpId !== 'string') return;
            rpMap[r.rpId] = (rpMap[r.rpId] || 0) + 1;
          });
          bundle.keysByRpId = rpMap;
          bundle.lastCreate = lastCreate;
          bundle.popupKind = lastPopupKind || 'not opened yet';
          bundle.ring = arr[1] && arr[1].AuthPasskeyDebug;
          bundle.bgLoadError = (arr[1] && arr[1].bgLoadError) || '';
          bundle.bgFatal = (arr[1] && arr[1].AuthPasskeyBgFatal) || '';
          bundle.shim = globalThis.__authPkShim || 'ABSENT';
          bundle.psl = pslState;
          bundle.hasAccess = arr[2];
          bundle.nPending = pending.size;
          var pend = [];
          pending.forEach(function (r, k) {
            pend.push({ key: k, type: r.type, origin: r.origin, ageSec: Math.round((Date.now() - (r.createdAt || Date.now())) / 1000) });
          });
          bundle.pendingList = pend;
          if (chrome.scripting && chrome.scripting.getRegisteredContentScripts) {
            callAsync(function () {
              return chrome.scripting.getRegisteredContentScripts.apply(chrome.scripting, arguments);
            }, []).then(function (existing) {
              bundle.scripts = (existing || []).map(function (s) {
                return { id: s.id, matches: s.matches, runAt: s.runAt, world: s.world, allFrames: s.allFrames, persist: s.persistAcrossSessions };
              });
              callAsync(function () {
                return chrome.permissions.getAll.apply(chrome.permissions, arguments);
              }, []).then(function (all) {
                bundle.perms = all;
                respond(bundle);
              });
            });
          } else {
            bundle.scripts = 'scripting API unavailable (MV2-style background?)';
            callAsync(function () {
              return chrome.permissions.getAll.apply(chrome.permissions, arguments);
            }, []).then(function (all) {
              bundle.perms = all;
              respond(bundle);
            });
          }
        });
      return true;
    }
    // One-click site access: activeTab is already granted in the popup,
    // so chrome.permissions.request() succeeds without a scary prompt.
    if (action === 'passkeyPermState') {
      activeTabUrl().then(function (u) {
        var host = hostOf(u || '');
        hasSiteAccess(u || '').then(function (has) {
          respond({ hasAccess: !!has, tabUrl: u || '', tabHost: host || '' });
        });
      });
      return true;
    }
    if (action === 'passkeyGrantSite') {
      activeTabUrl().then(function (u) {
        var host = hostOf(u || '');
        if (!host) { respond({ granted: false }); return; }
        requestSiteAccess(u).then(function (granted) {
          pklog('grant site', host, granted ? 'GRANTED' : 'DENIED');
          respond({ granted: !!granted });
        });
      });
      return true;
    }
    // Re-run dynamic content-script registration on demand (e.g. right
    // after the user grants a site from the popup) and report the result.
    if (action === 'passkeyRefreshRegistration') {
      if (!ownPageOrPopup(sender)) { respond({ success: false }); return; }
      ensureDynamicRegistration(true);
      respond({ success: true }); return;
    }
    if (action === 'passkeyMatch') {
      if (typeof msg.rpId !== 'string' && typeof msg.host !== 'string') { respond({ success: false, locked: false, passkeys: [] }); return; }
      var ctx = senderOrigin(sender);
      var host = ctx ? ctx.host : String(msg.host || '').toLowerCase();
      // The ceremony's rpId when it has one; otherwise the origin's effective
      // domain, which is the spec default. NEVER the bare hostname: a Google
      // credential lives under "google.com" while the page is
      // accounts.google.com, so a hostname lookup finds nothing.
      var resolveRp = (typeof msg.rpId === 'string' && msg.rpId)
        ? Promise.resolve(msg.rpId)
        : registrable(host);
      resolveRp.then(function (rpId) {
        if (!rpId || !host || !sameOrSub(host, rpId)) { respond({ success: false, locked: false, passkeys: [] }); return; }
        rpIdAllowed(host, rpId).then(function (okRp) {
          if (!okRp) { pklog('passkeyMatch REJECTED: rpId is not the effective domain', rpId); respond({ success: false, locked: false, passkeys: [] }); return; }
          lockState().then(function (ls) {
            if (ls.locked) { pklog('passkeyMatch: vault locked, rpId=', rpId); respond({ success: true, locked: true, passkeys: [] }); return; }
            matchList(rpId, msg.allowCredentialIds).then(function (list) {
              // The one line that answers "did the extension see the request?"
              // on the diagnostics page: which rpId the page asked for and how
              // many stored keys matched it.
              pklog('passkeyMatch rpId=', rpId, 'from', host, '->', list.length, 'key(s)');
              respond({ success: true, locked: false, rpId: rpId, passkeys: list.map(publicView) });
            });
          });
        });
      });
      return true;
    }
    if (action === 'passkeyCreate' || action === 'passkeyGet') {
      var kindName = (action === 'passkeyCreate') ? 'create' : 'get';
      var ctx2 = senderOrigin(sender);
      if (!ctx2 || !validReq(kindName, msg, ctx2)) {
        pklog(action, 'REJECTED by validReq/senderOrigin');
        respond(policyBlock('invalid')); return;
      }
      rpIdAllowed(ctx2.host, rpIdOf(kindName, msg, ctx2.host)).then(function (okRp2) {
        if (!okRp2) {
          pklog(action, 'REJECTED: rpId is not the effective domain', rpIdOf(kindName, msg, ctx2.host));
          respond(policyBlock('rp-id')); return;
        }
        loadSettings().then(function (s) {
          // Explicit opt-outs (extension off / site on the Never-ask list)
          // ALWAYS forward — the user already chose the browser chain.
          if (s.enabled === false || s.disabledSites.indexOf(ctx2.host) >= 0) { respond({ fallback: true, reason: 'disabled' }); return; }
          pklog(action, 'from', ctx2.origin);
          // PRIORITY: the extension always answers first — never hand the
          // ceremony to the browser while we can show our own popup.
          // A same-challenge retry (page double-fire) joins the open popup.
          var kind = (action === 'passkeyCreate') ? 'create' : 'authenticate';
          var dup = findDuplicate(kind, ctx2.origin, msg.publicKey.challenge);
          var reqId = (action === 'passkeyCreate' ? 'cr-' : 'gt-') + Math.random().toString(36).slice(2) + Date.now().toString(36);
          waitForResponse(kind, reqId, ctx2.origin, msg.publicKey, dup || undefined, msg.clientToken, sender).then(respond);
        });
      });
      return true;
    }
    if (action === 'passkeyConditional') {
      // Conditional mediation: NO popup. Register the ceremony and resolve
      // it only when the user picks via inline selection (passkeyInlinePick)
      // or when the page aborts. Never fall back silently.
      var ctx3 = senderOrigin(sender);
      if (!ctx3 || !validReq('get', msg, ctx3)) { respond(policyBlock('invalid')); return; }
      var rpId3 = rpIdOf('get', msg, ctx3.host);
      rpIdAllowed(ctx3.host, rpId3).then(function (okRp3) {
        if (!okRp3) { pklog('passkeyConditional REJECTED: rpId', rpId3); respond(policyBlock('rp-id')); return; }
        loadSettings().then(function (s) {
          if (s.enabled === false || s.disabledSites.indexOf(ctx3.host) >= 0) { respond({ fallback: true, reason: 'disabled' }); return; }
          pklog('conditional claim rpId=', rpId3, 'from', ctx3.host);
          var reqId3 = 'cd-' + Math.random().toString(36).slice(2) + Date.now().toString(36);
          var idleTimer = null;
          pending.set(reqId3, { resolve: function (v) {
            if (idleTimer) { try { clearTimeout(idleTimer); } catch (e) {} }
            pending.delete(reqId3);
            respond(v);
          }, windowId: null,
            type: 'conditional', origin: ctx3.origin, publicKey: msg.publicKey,
            clientToken: msg.clientToken, createdAt: Date.now(), conditional: true });
          pklog('conditional registered', reqId3, ctx3.origin);
          // Safety net: a conditional ceremony the user never reaches (no
          // focus on the autofill field, frame torn down) must not leave the
          // page promise hanging forever — hand it back to the browser.
          idleTimer = setTimeout(function () {
            if (pending.delete(reqId3)) { pklog('conditional idle fallback', reqId3); respond(policyBlock('conditional-idle')); }
          }, 300000);
          // No immediate response: the MAIN-world promise stays pending until
          // inline pick / abort. Keep the message channel open-safe by
          // responding asynchronously through the stored resolver.
        });
      });
      return true;
    }
    if (action === 'passkeyInlinePick') {
      // Inline credential selection (from autofill popup or page UI).
      var rec4 = null, key4 = null;
      pending.forEach(function (r, k) {
        if (!rec4 && r.conditional && r.clientToken === msg.clientToken) { rec4 = r; key4 = k; }
      });
      if (!rec4) { respond({ success: false }); return; }
      pending.delete(key4);
      finalizeGetDirect(key4, rec4, msg.passkeyId).then(respond);
      return true;
    }
    // Exclusive-policy empty state: the user clicked "Continue with
    // browser" in the inline picker — an EXPLICIT hand-off (reason:'user'),
    // allowed even when fallbackPolicy is 'exclusive'.
    if (action === 'passkeyInlineContinue') {
      var rec5 = null;
      pending.forEach(function (r) {
        if (!rec5 && r.conditional && r.clientToken === msg.clientToken) rec5 = r;
      });
      if (!rec5) { respond({ success: false }); return; }
      try { rec5.resolve({ fallback: true, reason: 'user' }); } catch (e) {}
      respond({ success: true });
      return true;
    }
    // The in-page confirm iframe never became ready (strict page CSP
    // frame-src, load error, slow extension page …): swap to the classic
    // window so a saved-passkey sign-in is never left hanging/erroring.
    // Sent by the relay's ready-handshake watchdog; only honored for a
    // request that is currently embed-presented.
    if (action === 'passkeyEmbedFailed') {
      var recF = pending.get(msg.requestId);
      if (recF && recF.embed && !Number.isInteger(recF.windowId)) {
        recF.embed = false;
        pklog('embed not ready -> window fallback', msg.requestId);
        openPopup(recF.type, msg.requestId).then(function (winId) {
          var recF2 = pending.get(msg.requestId);
          if (!recF2 || recF2.embed) return;
          attachWindowWatch(recF2, msg.requestId, winId, recF2.resolve);
        });
        respond({ success: true }); return true;
      }
      respond({ success: false }); return true;
    }
    if (action === 'passkeyAbort') {
      abortByClient(msg.requestToken || msg.clientToken);
      respond({ success: true }); return;
    }
    if (action === 'passkeyRequestData') {
      var rec = pending.get(msg.requestId);
      if (!rec) { respond(null); return; }
      var pk = rec.publicKey || {};
      /* THIS is the list the confirm window renders. Deriving it from
       * hostOf(origin) meant a Google request (page accounts.google.com,
       * credential google.com) produced an EMPTY list: the window said "No
       * passkey for this site", the user could not sign in, and Google fell
       * through to its create-passkey upsell. Resolve the same way the
       * assertion does: the request's rpId, else the origin's eTLD+1. */
      var rpBase = rec.type === 'create'
        ? ((pk.rp && typeof pk.rp.id === 'string' && pk.rp.id) || null)
        : (typeof pk.rpId === 'string' && pk.rpId ? pk.rpId : null);
      var rpP = rpBase ? Promise.resolve(rpBase) : registrable(hostOf(rec.origin));
      rpP.then(function (rpId) {
        // No rpId at all (unusual origin): fall back to the host instead of
        // answering null, which the window rendered as "Request expired".
        rpId = rpId || hostOf(rec.origin);
        if (!rpId) { respond(null); return; }
        lockState().then(function (ls) {
          var allowIds = rec.type === 'create' ? null
            : ((pk.allowCredentials || []).map(function (c) { return c && c.id; }));
          matchList(rpId, allowIds)
            .then(function (list) {
              /* Empty state must be self-explaining. "No passkey for this
               * site" over a store that holds three Google keys is the most
               * expensive message in this extension — it sent the user
               * hunting for a data-loss bug that was a lookup bug. Send the
               * numbers along so the window can say what it actually saw. */
              return loadStore().then(function (all) {
                var byRp = {}, sameRp = [], noCredId = 0;
                (all || []).forEach(function (r) {
                  if (!r || typeof r.rpId !== 'string') return;
                  byRp[r.rpId] = (byRp[r.rpId] || 0) + 1;
                  if (r.rpId !== rpId && !sameOrSub(r.rpId, rpId)) return;
                  if (!r.credId) { noCredId++; return; }
                  sameRp.push(fingerprint(r.credId));
                });
                return { byRp: byRp, total: (all || []).length, sameRp: sameRp, noCredId: noCredId };
              }, function () { return { byRp: {}, total: 0, sameRp: [], noCredId: 0 }; }).then(function (store) {
                /* The one comparison that settles "keys are there but the
                 * site still says no": WHAT ID did the site ask for, and
                 * WHAT ids do we hold. Without both, every guess is a
                 * wasted round trip. */
                var asked = (allowIds || []).map(fingerprint);
                respond({ type: rec.type, requestId: msg.requestId, origin: rec.origin, rpId: rpId,
                  host: hostOf(rec.origin),
                  locked: ls.locked,
                  policy: cachedPolicy,
                  diag: { requestedRpId: rpId, host: hostOf(rec.origin),
                    allowCount: allowIds ? allowIds.length : 0,
                    allowIds: asked,
                    storedTotal: store.total, storedRpIds: store.byRp,
                    storedIds: store.sameRp, noCredId: store.noCredId },
                  publicKey: rec.type === 'create'
                    ? { rpName: (pk.rp && pk.rp.name) || rpId, userName: (pk.user && pk.user.name) || '', userDisplay: (pk.user && pk.user.displayName) || '' }
                    : { mediation: pk.mediation },
                  passkeys: list.map(publicView) });
              });
            });
        });
      });
      return true;
    }
    /* The confirm window opens at a fixed size because windows.create needs
     * one, but the card is ~230px for a single key and ~400px for five.
     * window.resizeTo() is unreliable on extension-created windows in
     * Firefox, so the page reports its content height and we resize the
     * window we own. Without this the leftover space showed as a band of
     * empty page above and below the dialog. */
    if (action === 'passkeyFitWindow') {
      if (!isOwnPage(sender)) { respond({ success: false }); return; }
      var chromeH = Math.max(0, Math.min(Number(msg.chromeH) || 0, 120));
      var wantH = Math.ceil(Number(msg.height) || 0) + chromeH;
      if (!(wantH > 0)) { respond({ success: false }); return; }
      var maxH = Math.round((screen && screen.availHeight ? screen.availHeight : 900) * 0.92);
      wantH = Math.max(240, Math.min(wantH, maxH));
      /* windowId is assigned in openPopup().then(), which can land AFTER the
       * page has measured itself. Giving up on the first attempt is why the
       * window kept its default height: the answer was always "no window
       * id yet". Retry for ~1.2s instead. */
      var fitTries = 0;
      var fitNow = function () {
        var r = pending.get(msg.requestId);
        if (r && Number.isInteger(r.windowId)) {
          applyHeight(r.windowId, wantH, 0);
          respond({ success: true, height: wantH });
          return;
        }
        if (++fitTries > 10) { respond({ success: false, reason: 'no-window' }); return; }
        setTimeout(fitNow, 120);
      };
      fitNow();
      return true;
    }
    if (action === 'passkeyPopupResponse') {
      var b = msg.body || {};
      if (rec2pending(msg)) return true;
      respond({ success: false }); return;
    }
    if (action === 'passkeyDelete' || action === 'passkeyList' || action === 'passkeyRename' ||
        action === 'passkeyExport' || action === 'passkeyImport') {
      // SECURITY: only the extension's own pages may read or manage stored
      // keys — the export contains PRIVATE key material.
      if (!isOwnPage(sender)) {
        respond(action === 'passkeyList'
          ? { success: false, locked: false, passkeys: [] }
          : { success: false });
        return;
      }
    }
    if (action === 'passkeyDelete') {
      loadStore().then(function (all) {
        saveStore(all.filter(function (x) { return x.id !== msg.id; })).then(function () { respond({ success: true }); });
      });
      return true;
    }
    if (action === 'passkeyList') {
      Promise.all([loadStore(), lockState()]).then(function (arr) {
        var all = arr[0] || [], ls = arr[1] || {};
        var list = all.slice().sort(function (a, b) { return (b.createdAt || 0) - (a.createdAt || 0); });
        respond({ success: true, locked: !!ls.locked, passkeys: list.map(publicView), version: EXT_VERSION });
      });
      return true;
    }
    if (action === 'passkeyRename') {
      if (typeof msg.id !== 'string') { respond({ success: false }); return; }
      loadStore().then(function (all) {
        var changed = false;
        all.forEach(function (x) {
          if (x.id === msg.id) {
            if (typeof msg.label === 'string' && msg.label.trim()) { x.label = msg.label.trim().slice(0, 120); changed = true; }
            if (typeof msg.username === 'string') { x.username = msg.username.trim().slice(0, 120); changed = true; }
          }
        });
        if (!changed) { respond({ success: false }); return; }
        saveStore(all).then(function () { respond({ success: true }); });
      });
      return true;
    }
    /* ---------- backup / restore ----------
     * The OTP backup (Drive/Dropbox/OneDrive) and the OTP export only ever
     * carry OTPStorage, so passkeys were silently absent from every restore
     * path. These two actions give them their own, explicit round trip.
     * The payload holds private key material in exactly the shape it is
     * stored in — if the vault has a passphrase, that material stays
     * AES-GCM/PBKDF2 wrapped and is useless without it.
     */
    if (action === 'passkeyExport') {
      loadStore().then(function (all) {
        respond({
          success: true,
          count: all.length,
          version: EXT_VERSION,
          exportedAt: new Date().toISOString(),
          json: JSON.stringify({
            format: 'authenticator-passkeys',
            version: 1,
            extension: EXT_VERSION,
            exportedAt: new Date().toISOString(),
            records: all
          }, null, 2)
        });
      }, function () { respond({ success: false }); });
      return true;
    }
    if (action === 'passkeyImport') {
      var parsed = null;
      try { parsed = JSON.parse(String(msg.json || '')); } catch (e) { parsed = null; }
      var incoming = parsed && parsed.format === 'authenticator-passkeys' && Array.isArray(parsed.records)
        ? parsed.records : (Array.isArray(parsed) ? parsed : null);
      if (!incoming) { respond({ success: false, error: 'unrecognised-file' }); return; }
      Promise.all([loadStore(), lockState()]).then(function (arr) {
        var all = arr[0], ls = arr[1] || {};
        // The vault we are importing INTO decides how key material must be
        // stored, not the file we came from.
        var passphrase = ls.passphrase || null;
        var byCred = {};
        all.forEach(function (r) { try { byCred[String(r.credId)] = r; } catch (e) {} });
        var ids = {};
        all.forEach(function (r) { ids[String(r.id)] = 1; });
        var added = 0, skipped = 0, invalid = 0, locked = 0, rewrapped = 0;

        function build(raw, privBlob, prf) {
          var rec = {
            id: (typeof raw.id === 'string' && raw.id && !ids[raw.id]) ? raw.id : crypto.randomUUID().toUpperCase(),
            credId: raw.credId,
            rpId: raw.rpId,
            origin: typeof raw.origin === 'string' ? raw.origin : '',
            label: typeof raw.label === 'string' && raw.label ? raw.label.slice(0, 120) : raw.rpId,
            username: typeof raw.username === 'string' ? raw.username.slice(0, 120) : '',
            displayName: typeof raw.displayName === 'string' ? raw.displayName : '',
            userId: typeof raw.userId === 'string' ? raw.userId : null,
            pubJwk: raw.pubJwk || null,
            createdAt: Number(raw.createdAt) || Date.now(),
            device: typeof raw.device === 'string' ? raw.device : '',
            privJwk: privBlob,
            prfSecret: typeof prf === 'string' ? prf : (typeof raw.prfSecret === 'string' ? raw.prfSecret : null)
          };
          ids[rec.id] = 1;
          byCred[rec.credId] = rec;
          return rec;
        }

        // Normalise one incoming record to this vault. Resolves to the record
        // to store, or null when the record is unusable and was counted.
        function normalise(raw) {
          if (!raw || typeof raw !== 'object') { invalid++; return Promise.resolve(null); }
          if (typeof raw.credId !== 'string' || !raw.credId) { invalid++; return Promise.resolve(null); }
          if (typeof raw.rpId !== 'string' || !raw.rpId) { invalid++; return Promise.resolve(null); }
          if (!raw.privJwk || typeof raw.privJwk !== 'object') { invalid++; return Promise.resolve(null); }
          // Same credential already here: keep the local copy (it may carry
          // a newer label) and never overwrite a working key.
          if (byCred[raw.credId]) { skipped++; return Promise.resolve(null); }

          var priv = raw.privJwk;
          var isPlain = priv.enc === 'none' && priv.jwk && typeof priv.jwk === 'object';
          var isWrapped = priv.enc === 'aes-gcm-pbkdf2';

          // Plaintext key material, passphrase vault: wrap it so the private
          // key is not left unprotected on disk.
          if (isPlain && passphrase) {
            return encPriv(priv.jwk, raw.prfSecret || null, passphrase).then(function (blob) {
              rewrapped++;
              return build(raw, blob, raw.prfSecret || null);
            });
          }
          // Wrapped, and this vault has a passphrase: re-wrap with a fresh
          // salt+iv when the current passphrase opens it, otherwise keep the
          // blob and flag the record as locked.
          if (isWrapped && passphrase) {
            return decPriv(priv, passphrase).then(function (plain) {
              if (!plain) { locked++; return build(raw, priv, raw.prfSecret || null); }
              return encPriv(plain.priv, plain.prf, passphrase).then(function (blob) {
                rewrapped++;
                return build(raw, blob, plain.prf || null);
              });
            });
          }
          // Wrapped, but this vault has no passphrase to open it with: keep
          // the record (never drop data) and let the UI explain that it needs
          // the original passphrase before it can be used.
          if (isWrapped) { locked++; return Promise.resolve(build(raw, priv, raw.prfSecret || null)); }
          // Plaintext into a vault without a passphrase: already the right shape.
          if (isPlain) return Promise.resolve(build(raw, priv, raw.prfSecret || null));
          // Unknown shape: keep it, but it will not authenticate.
          locked++;
          return Promise.resolve(build(raw, priv, raw.prfSecret || null));
        }

        Promise.all(incoming.map(normalise)).then(function (records) {
          records.forEach(function (rec) { if (rec) { all.push(rec); added++; } });
          var out = { success: true, added: added, skipped: skipped, invalid: invalid,
            locked: locked, rewrapped: rewrapped, total: all.length };
          if (!added) { respond(out); return; }
          saveStore(all).then(function (okSaved) {
            out.success = okSaved !== false;
            respond(out);
          });
        });
      }, function () { respond({ success: false }); });
      return true;
    }
    function rec2pending(m) {
      var r2 = pending.get(m.requestId);
      if (!r2) { respond({ success: false }); return true; }
      // Ack immediately so the popup can close; the credential work
      // continues in the background and settles the page promise.
      // (Previously the ack only came after crypto+storage finished —
      // if the popup closed first, the page got {cancelled:true}.)
      if (r2.type === 'create') { finalizeCreate(m.requestId, m.body || {}); respond({ success: true }); return true; }
      finalizeGet(m.requestId, m.body || {}); respond({ success: true }); return true;
    }
  }
  // Firefox MV3 only delivers an asynchronous reply when the listener
  // RETURNS the promise. With the MV2 style (sendResponse from a later tick
  // + `return true`) the answer is dropped: the router logs show respond()
  // firing while the sender receives undefined — which is exactly what made
  // every ceremony fall back to the browser with no visible reaction.
  function onMsg(msg, sender, respond) {
    var settled = false, value, resolveOuter;
    var p = new Promise(function (r) { resolveOuter = r; });
    var answer = function (v) {
      if (settled) return;
      settled = true;
      value = v;
      try { resolveOuter(v); } catch (e) {}
      // Fire the MV2 callback as well: Firefox accepts whichever lands first and
      // ignores the extra call, so the reply survives both mechanisms.
      try { respond(v); } catch (e2) {}
    };
    var kept = false;
    try {
      kept = route(msg, sender, answer) === true;
    } catch (e) {
      pklog('router THREW', e && (e.message || e));
    }
    if (!kept) return;
    /* Firefox MV3 resolves a returned Promise; Chrome MV3 ignores returned
       Promises and needs `return true` to keep the reply channel open for
       sendResponse(). Sending only the Promise made every passkey* reply
       arrive as undefined in Chrome (empty Passkeys tab, broken create/get
       and manager page). */
    var isFirefox = false;
    try { isFirefox = typeof browser !== 'undefined' && !!(browser.runtime && typeof browser.runtime.getBrowserInfo === 'function'); } catch (e) {}
    return isFirefox ? p : true;
  }
  // background-mshim.js lets this listener through untouched; without the shim
  // the legacy async listeners settle the port first and swallow our answer.
  onMsg.__authPkOwn = true;
  globalThis.__authPkRouter = onMsg;
  try { pslSelfTest(); } catch (e) {}
  try {
    chrome.runtime.onMessage.addListener(onMsg);
    pklog('listener registered', EXT_VERSION,
      'hasListener=', !!(chrome.runtime.onMessage.hasListener && chrome.runtime.onMessage.hasListener(onMsg)),
      'shim=', globalThis.__authPkShim || 'ABSENT');
  } catch (e) { pklog('listener register FAILED', e && (e.message || e)); }
})();
