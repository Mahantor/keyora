/* Authenticator Passkey — MAIN-world WebAuthn interceptor.
 *
 * Runs DIRECTLY in the page's JS realm (manifest content_scripts world:"MAIN",
 * like Proton Pass). No sandbox, no script-tag injection, no cloneInto,
 * no CustomEvent bridging — the exact chain that was silently failing.
 *
 * Transport to the extension: window.postMessage <-> the ISOLATED relay
 * (dist/passkey-content.js) which forwards to the background service.
 *
 * Protocol (same-document postMessage):
 *   page -> relay : {source:'auth-pk', kind:'ping'|'create'|'get'|'abort',
 *                    token, payload}
 *   relay -> page : {source:'auth-pk-resp', token, kind, body}
 */
(function () {
  'use strict';
  if (window.__authPkMain) return;
  window.__authPkMain = { version: '1.6.35' };

  function mark(name, value) {
    try {
      var apply = function () {
        try { document.documentElement.dataset[name] = value || '1'; } catch (e) {}
      };
      if (document.documentElement) apply();
      else document.addEventListener('DOMContentLoaded', apply, { once: true });
    } catch (e) {}
  }
  mark('authpkMain', '1');

  var Cc = window.navigator && window.navigator.credentials;
  var PkCred = window.PublicKeyCredential;
  var DomEx = window.DOMException || Error;
  if (!Cc || typeof Cc.create !== 'function' || typeof Cc.get !== 'function') {
    mark('authpkError', 'no-credentials-api');
    return;
  }
  var CcProto = Object.getPrototypeOf(Cc); // CredentialsContainer.prototype
  var createDesc = CcProto && Object.getOwnPropertyDescriptor(CcProto, 'create');
  var getDesc = CcProto && Object.getOwnPropertyDescriptor(CcProto, 'get');
  var nativeCreateFn = (createDesc && createDesc.value) || Cc.create;
  var nativeGetFn = (getDesc && getDesc.value) || Cc.get;
  var nativeCreate = Cc.create.bind(Cc);
  var nativeGet = Cc.get.bind(Cc);
  var nativeCondMedFn = PkCred && PkCred.isConditionalMediationAvailable;
  var nativeUserVerifyingFn = PkCred && PkCred.isUserVerifyingPlatformAuthenticatorAvailable;
  var nativeCondMediation = nativeCondMedFn ? nativeCondMedFn.bind(PkCred) : null;
  var nativeUserVerifying = nativeUserVerifyingFn
    ? nativeUserVerifyingFn.bind(PkCred) : null;

  /* ---------- looking native ---------- */
  // Detection is a single call away: sites compare
  // Function.prototype.toString.call(navigator.credentials.create) with
  // "[native code]", and some check whether the method is an own property of the
  // *instance* rather than of CredentialsContainer.prototype. Both are closed.
  var fnToStr = Function.prototype.toString;
  var fakeSrc = (typeof WeakMap === 'function') ? new WeakMap() : null;
  function hidePatched(fn, orig, name) {
    if (!fn || typeof fn !== 'function') return;
    try { Object.defineProperty(fn, 'name', { value: name, configurable: true }); } catch (e) {}
    if (orig) {
      try { Object.defineProperty(fn, 'length', { value: orig.length, configurable: true }); } catch (e) {}
      if (fakeSrc) { try { fakeSrc.set(fn, fnToStr.call(orig)); } catch (e) {} }
    }
  }
  function shieldToString() {
    if (!fakeSrc) return;
    var shield = function toString() {
      var target = this;
      if (fakeSrc.has(target)) return fakeSrc.get(target);
      return fnToStr.apply(target, arguments);
    };
    try { fakeSrc.set(shield, fnToStr.call(Function.prototype.toString)); } catch (e) {}
    try {
      Object.defineProperty(Function.prototype, 'toString', {
        value: shield, writable: true, enumerable: false, configurable: true
      });
    } catch (e) {}
  }

  /* ---------- base64url ---------- */
  function b64u(bytes) {
    var s = '', i;
    for (i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }
  function unb64(s) {
    s = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s), out = new Uint8Array(bin.length), i;
    for (i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }
  function isBuf(v) {
    return v instanceof ArrayBuffer || (typeof SharedArrayBuffer !== 'undefined' && v instanceof SharedArrayBuffer);
  }
  function isView(v) {
    return ArrayBuffer.isView(v);
  }
  /* ---------- WebAuthn L3 JSON serialization (toJSON) ----------
   * Sites (e.g. Google's passkeys-demo) serialize credentials with
   * JSON.stringify(cred) / cred.toJSON() — PublicKeyCredential.toJSON is
   * Baseline 2025 (RegistrationResponseJSON / AuthenticationResponseJSON).
   * Native credentials inherit it from the prototype; ours must expose the
   * same instance-level shape or the page throws "toJSON is not a
   * function". Buffers become base64url strings, nothing else changes. */
  function jsonSafe(v) {
    if (isBuf(v)) return b64u(new Uint8Array(v));
    if (isView(v)) return b64u(new Uint8Array(v.buffer, v.byteOffset, v.byteLength));
    if (Array.isArray(v)) {
      var a = [], i;
      for (i = 0; i < v.length; i++) a.push(jsonSafe(v[i]));
      return a;
    }
    if (v && typeof v === 'object') {
      var o = {}, k;
      for (k in v) {
        if (Object.prototype.hasOwnProperty.call(v, k)) {
          var s = jsonSafe(v[k]);
          if (s !== undefined) o[k] = s;
        }
      }
      return o;
    }
    if (v === null) return null;
    var t = typeof v;
    return (t === 'string' || t === 'number' || t === 'boolean') ? v : undefined;
  }
  function extJson(results) {
    return (results && typeof results === 'object') ? jsonSafe(results) : {};
  }
  // publicKey options -> JSON-safe transport (buffers become base64url).
  // 'signal' (AbortSignal) must NEVER cross postMessage; it is handled here.
  function enc(v) {
    if (v === null || v === undefined) return v;
    if (isBuf(v)) return b64u(new Uint8Array(v));
    if (isView(v)) return b64u(new Uint8Array(v.buffer, v.byteOffset, v.byteLength));
    if (Array.isArray(v)) return v.map(enc);
    if (typeof v === 'object') {
      var t = Object.prototype.toString.call(v);
      if (t !== '[object Object]') return undefined; // AbortSignal, etc.
      var o = {}, k;
      for (k in v) {
        if (k === 'signal') continue;
        var e = enc(v[k]);
        if (e !== undefined) o[k] = e;
      }
      return o;
    }
    return (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') ? v : undefined;
  }

  /* ---------- relay transport ---------- */
  var pending = {}; // token -> {resolveKind handlers}
  var relayReady = null;
  // Fallback policy learned from the relay's ping: 'auto' (hand off to the
  // browser when we cannot answer) | 'exclusive' (NEVER auto-forward to the
  // browser / other passkey extensions — only reason:'user'|'disabled'
  // bodies may reach them). A timed-out ping leaves it at 'auto' (fail-open).
  var pagePolicy = 'auto';
  /* Foreign patches absorbed from later claimants (e.g. Proton Pass
   * exportFunction-ing create/get onto the credentials INSTANCE, which
   * shadows any prototype patch). Unreachable while our trap is on top;
   * auto-mode fallback may hand off to them, exclusive mode never does. */
  var underCreate = null, underGet = null;
  window.addEventListener('message', function (ev) {
    // Same note as the relay: do not gate on ev.source identity across
    // the MAIN/ISOLATED realm boundary. Token + namespace is the routing.
    var d = ev.data;
    if (!d || d.source !== 'auth-pk-resp' || typeof d.token !== 'string') return;
    var p = pending[d.token];
    if (!p) return;
    delete pending[d.token];
    p(d);
  });
  function token16() {
    var b = new Uint8Array(8);
    (window.crypto || crypto).getRandomValues(b);
    var s = '', i;
    for (i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
    return s;
  }
  function askRelay(kind, payload, ms) {
    return new Promise(function (resolve) {
      var token = token16();
      var timer = setTimeout(function () {
        if (pending[token]) { delete pending[token]; resolve(null); }
      }, ms || 3000);
      pending[token] = function (d) {
        clearTimeout(timer);
        resolve(d);
      };
      try {
        window.postMessage({ source: 'auth-pk', kind: kind, token: token, payload: payload }, '*');
      } catch (e) {
        clearTimeout(timer);
        delete pending[token];
        resolve(null);
      }
    });
  }
  function pingRelay() {
    if (!relayReady) {
      relayReady = askRelay('ping', {}, 1500).then(function (d) {
        var ok = !!(d && d.body && d.body.ready);
        if (ok && d.body.policy) {
          pagePolicy = (d.body.policy === 'exclusive') ? 'exclusive' : 'auto';
        }
        // Do NOT cache a negative answer: the relay may simply not be
        // injected yet (late frame). Next ceremony retries the ping.
        if (!ok) relayReady = null;
        return ok;
      });
    }
    return relayReady;
  }

  /* ---------- credential reconstruction ---------- */
  function buildCreateCred(c) {
    var attObj = unb64(c.attestationObject);
    var u8 = new Uint8Array(attObj), authData = new ArrayBuffer(0);
    try {
      var needle = [104, 97, 117, 116, 104, 68, 97, 116, 97]; // 'authData'
      outer: for (var t = 0; t <= u8.length - needle.length; t++) {
        for (var j = 0; j < needle.length; j++) {
          if (u8[t + j] !== needle[j]) continue outer;
        }
        // CBOR major type 2 (byte string) head: short form, then 1/2/4-byte lengths.
        var head = t + needle.length, ai = u8[head] & 31, len = 0, off = head + 1;
        if (ai < 24) len = ai;
        else if (ai === 24) { len = u8[off]; off += 1; }
        else if (ai === 25) { len = (u8[off] << 8) | u8[off + 1]; off += 2; }
        else if (ai === 26) { len = ((u8[off] * 16777216) + (u8[off + 1] << 16) + (u8[off + 2] << 8) + u8[off + 3]); off += 4; }
        if ((u8[head] >> 5) === 2 && len > 0) authData = u8.slice(off, off + len).buffer;
        break;
      }
    } catch (e) {}
    var resp = Object.create(AuthenticatorAttestationResponse.prototype);
    Object.defineProperties(resp, {
      clientDataJSON: { value: unb64(c.clientDataJSON), enumerable: true },
      attestationObject: { value: attObj, enumerable: true },
      getTransports: { value: function () { return (c.transports || ['internal']); } },
      getAuthenticatorData: { value: function () { return authData; } },
      // Spec: the DER SPKI of the new credential, or null when the
      // authenticator cannot produce it. The background exports it from the
      // generated JWK, so this is a real value now.
      getPublicKey: { value: function () { return c.publicKey ? unb64(c.publicKey) : null; } },
      getPublicKeyAlgorithm: { value: function () { return (typeof c.alg === 'number') ? c.alg : -7; } }
    });
    var cred = Object.create(PublicKeyCredential.prototype);
    Object.defineProperties(cred, {
      id: { value: c.id, enumerable: true },
      type: { value: 'public-key', enumerable: true },
      rawId: { value: unb64(c.rawId), enumerable: true },
      authenticatorAttachment: { value: 'cross-platform', enumerable: true },
      response: { value: resp, enumerable: true },
      getClientExtensionResults: {
        value: function () {
          var out = {};
          try {
            if (c.extensions && c.extensions.prf) {
              out.prf = { enabled: true };
              if (c.extensions.prf.results) {
                out.prf.results = { first: unb64(c.extensions.prf.results.first) };
                if (c.extensions.prf.results.second) out.prf.results.second = unb64(c.extensions.prf.results.second);
              }
            }
            /* credProps.rk: whether the credential is DISCOVERABLE. This
             * authenticator is: it can answer a get() with an empty
             * allowCredentials list, which is exactly what a passkey
             * sign-in does. Omitting the extension made the response claim
             * nothing about discoverability, and RPs that gate passkey
             * creation on credProps.rk (Google among them) can treat the
             * credential as a plain second factor and drop it. */
            if (c.credProps) out.credProps = { rk: !!c.credProps.rk };
          } catch (e) {}
          return out;
        }
      },
      // RegistrationResponseJSON (spec §5.1 toJSON). publicKey is an
      // OPTIONAL member and is omitted only when the authenticator could not
      // export the SPKI.
      toJSON: {
        value: function () {
          var resp = {
            clientDataJSON: c.clientDataJSON || '',
            authenticatorData: b64u(new Uint8Array(authData)),
            transports: (c.transports && c.transports.length) ? c.transports.slice() : ['internal'],
            publicKeyAlgorithm: (typeof c.alg === 'number') ? c.alg : -7,
            attestationObject: c.attestationObject || ''
          };
          if (c.publicKey) resp.publicKey = c.publicKey;
          return {
            id: c.id,
            rawId: c.rawId,
            response: resp,
            authenticatorAttachment: 'cross-platform',
            clientExtensionResults: extJson(this.getClientExtensionResults()),
            type: 'public-key'
          };
        },
        enumerable: false, configurable: true, writable: true
      }
    });
    return cred;
  }
  function buildGetCred(c) {
    var resp = Object.create(AuthenticatorAssertionResponse.prototype);
    Object.defineProperties(resp, {
      clientDataJSON: { value: unb64(c.clientDataJSON), enumerable: true },
      authenticatorData: { value: unb64(c.authenticatorData), enumerable: true },
      signature: { value: unb64(c.signature), enumerable: true },
      userHandle: { value: c.userHandle ? unb64(c.userHandle) : null, enumerable: true }
    });
    var cred = Object.create(PublicKeyCredential.prototype);
    Object.defineProperties(cred, {
      id: { value: c.id, enumerable: true },
      type: { value: 'public-key', enumerable: true },
      rawId: { value: unb64(c.rawId), enumerable: true },
      authenticatorAttachment: { value: 'cross-platform', enumerable: true },
      response: { value: resp, enumerable: true },
      getClientExtensionResults: {
        value: function () {
          var out = {};
          try {
            if (c.prfResults) {
              out.prf = { results: { first: unb64(c.prfResults.first) } };
              if (c.prfResults.second) out.prf.results.second = unb64(c.prfResults.second);
            }
          } catch (e) {}
          return out;
        }
      },
      // AuthenticationResponseJSON (spec §5.1 toJSON). userHandle is an
      // OPTIONAL member — omitted when the authenticator returned null.
      toJSON: {
        value: function () {
          var resp = {
            clientDataJSON: c.clientDataJSON || '',
            authenticatorData: c.authenticatorData || '',
            signature: c.signature || ''
          };
          if (c.userHandle) resp.userHandle = c.userHandle;
          return {
            id: c.id,
            rawId: c.rawId,
            response: resp,
            authenticatorAttachment: 'cross-platform',
            clientExtensionResults: extJson(this.getClientExtensionResults()),
            type: 'public-key'
          };
        },
        enumerable: false, configurable: true, writable: true
      }
    });
    return cred;
  }
  function abortErr() {
    try { return new DomEx('The operation was aborted.', 'AbortError'); }
    catch (e) { var x = new Error('The operation was aborted.'); x.name = 'AbortError'; return x; }
  }
  // WebAuthn spec: refusing/cancelling a ceremony is NotAllowedError
  // (AbortError is reserved for the page's own AbortSignal).
  function notAllowedErr() {
    try { return new DomEx('The operation was aborted.', 'NotAllowedError'); }
    catch (e) { var x = new Error('The operation was aborted.'); x.name = 'NotAllowedError'; return x; }
  }
  function rejectWith(raw, reject) {
    if (raw === 'AbortError') { reject(abortErr()); return; }
    if (raw === 'NotAllowedError') { reject(notAllowedErr()); return; }
    reject(new Error(String(raw)));
  }
  // A {fallback} body means "the extension step aside". Under 'exclusive'
  // policy only EXPLICIT hand-offs (user clicked Continue in browser, or
  // the site is on the Never-ask list) may proceed to the browser chain;
  // everything else rejects with NotAllowedError so the request never
  // reaches other passkey extensions.
  function applyFallback(kind, options, resolve, reject, body) {
    var reason = (body && body.reason) || '';
    var explicit = (reason === 'user' || reason === 'disabled');
    if (pagePolicy === 'exclusive' && !explicit) { reject(notAllowedErr()); return; }
    guardNative(kind, options).then(resolve, reject);
  }
  /* Depth guard for every hand-off down the foreign/native chain.
   * Absorbed wrappers (or a pathological re-wrap) could call back into our
   * patch; the fallback call carries a __pkAuthDown marker on a CLONED
   * options object so re-entry escapes straight to the load-time native,
   * while a concurrent, independent ceremony (fresh options) still gets our
   * full handling. The depth cap is the final backstop. */
  var chainDepth = 0;
  function markDown(o) {
    try {
      var c = {};
      for (var k in o) {
        if (Object.prototype.hasOwnProperty.call(o, k)) c[k] = o[k];
      }
      c.__pkAuthDown = 1;
      return c;
    } catch (e) { return o; }
  }
  function pickFallbackFn(kind) {
    var under = (kind === 'create') ? underCreate : underGet;
    var ours = (kind === 'create') ? patchedCreate : patchedGet;
    if (typeof under === 'function' && under !== ours) return { fn: under, marked: true };
    return { fn: (kind === 'create') ? nativeCreate : nativeGet, marked: false };
  }
  function guardNative(kind, options, escape) {
    if (chainDepth >= 3) {
      return Promise.reject(pagePolicy === 'exclusive'
        ? notAllowedErr() : new Error('WebAuthn interceptor chain loop'));
    }
    chainDepth++;
    var target = escape
      ? { fn: (kind === 'create') ? nativeCreate : nativeGet, marked: false }
      : pickFallbackFn(kind);
    var arg = (target.marked && options && typeof options === 'object')
      ? markDown(options) : options;
    var p;
    try {
      p = target.fn(arg);
    } catch (e) {
      chainDepth = Math.max(0, chainDepth - 1);
      return Promise.reject(e);
    }
    var done = function () { chainDepth = Math.max(0, chainDepth - 1); };
    return Promise.resolve(p).then(function (v) { done(); return v; },
      function (e) { done(); throw e; });
  }
  // publicKey.timeout is the RP's hint for the AUTHENTICATOR, not a budget
  // for the user approval dialog. Handing the ceremony to the browser just
  // because the popup sat open would replace our credential list with the
  // empty native one, so only a lost message channel may expire it.
  var CEREMONY_CEILING = 300000;

  /* ---------- patched create ---------- */
  var patchedCreate = async function (options) {
    if (options && options.__pkAuthDown) return guardNative('create', options, true);
    if (!options || !options.publicKey) return guardNative('create', options);
    if (!(await pingRelay())) return guardNative('create', options);
    if (options.signal && options.signal.aborted) throw abortErr();

    var token = token16();
    var payload = {
      publicKey: enc(options.publicKey),
      origin: window.location.origin
    };
    var ceremony = new Promise(function (resolve, reject) {
      var timer = null;
      var ms = CEREMONY_CEILING;
      var cleanup = function () {
        if (timer) clearTimeout(timer);
        delete pending[token];
        if (options.signal) {
          try { options.signal.removeEventListener('abort', onAbort); } catch (e) {}
        }
      };
      var onAbort = function () {
        cleanup();
        try { window.postMessage({ source: 'auth-pk', kind: 'abort', token: token }, '*'); } catch (e) {}
        reject(abortErr());
      };
      timer = setTimeout(function () {
        cleanup();
        // Lost channel: 'auto' hands the ceremony to the browser, but
        // 'exclusive' must never leak it to other passkey extensions.
        if (pagePolicy === 'exclusive') { reject(notAllowedErr()); return; }
        guardNative('create', options).then(resolve, reject);
      }, ms);
      pending[token] = function (d) {
        cleanup();
        var body = (d && d.body) || {};
        if (body.fallback) { applyFallback('create', options, resolve, reject, body); }
        else if (body.cancelled) { reject(notAllowedErr()); }
        else if (body.error) { rejectWith(body.error, reject); }
        else if (body.credential) {
          try { resolve(buildCreateCred(body.credential)); }
          catch (e) { reject(e); }
        }
        else { applyFallback('create', options, resolve, reject, body); }
      };
      try {
        window.postMessage({ source: 'auth-pk', kind: 'create', token: token, payload: payload }, '*');
      } catch (e) {
        cleanup();
        guardNative('create', options).then(resolve, reject);
      }
      if (options.signal) {
        if (options.signal.aborted) { onAbort(); return; }
        try { options.signal.addEventListener('abort', onAbort); } catch (e) {}
      }
    });
    return ceremony;
  };

  /* ---------- patched get ---------- */
  var patchedGet = async function (options) {
    if (options && options.__pkAuthDown) return guardNative('get', options, true);
    if (!options || !options.publicKey) return guardNative('get', options);
    if (!(await pingRelay())) return guardNative('get', options);
    if (options.signal && options.signal.aborted) throw abortErr();

    var token = token16();
    var isConditional = options.mediation === 'conditional';
    var payload = {
      publicKey: enc(options.publicKey),
      origin: window.location.origin,
      mediation: options.mediation
    };
    var ceremony = new Promise(function (resolve, reject) {
      var timer = null;
      var cleanup = function () {
        if (timer) clearTimeout(timer);
        delete pending[token];
        if (options.signal) {
          try { options.signal.removeEventListener('abort', onAbort); } catch (e) {}
        }
      };
      var onAbort = function () {
        cleanup();
        try { window.postMessage({ source: 'auth-pk', kind: 'abort', token: token }, '*'); } catch (e) {}
        reject(abortErr());
      };
      if (!isConditional) {
        // Non-conditional: 'auto' falls back to the browser if the channel
        // dies; 'exclusive' rejects instead of leaking to other extensions.
        timer = setTimeout(function () {
          cleanup();
          if (pagePolicy === 'exclusive') { reject(notAllowedErr()); return; }
          guardNative('get', options).then(resolve, reject);
        }, CEREMONY_CEILING);
      }
      // Conditional mediation intentionally has NO timeout: it stays
      // pending until the user picks a credential or the page aborts,
      // exactly like the native implementation. The relay answers with
      // {fallback:true} right away when this site has no stored key.
      var onResp;
      onResp = function (d) {
        var body = (d && d.body) || {};
        if (body.fallback) { cleanup(); applyFallback('get', options, resolve, reject, body); }
        else if (body.cancelled) { cleanup(); reject(notAllowedErr()); }
        else if (body.error) { cleanup(); rejectWith(body.error, reject); }
        else if (body.credential) {
          cleanup();
          try { resolve(buildGetCred(body.credential)); }
          catch (e) { reject(e); }
        }
        else if (isConditional) { pending[token] = onResp; /* keep pending until abort */ }
        else { cleanup(); applyFallback('get', options, resolve, reject, body); }
      };
      pending[token] = onResp;
      try {
        window.postMessage({ source: 'auth-pk', kind: 'get', token: token, payload: payload }, '*');
      } catch (e) {
        cleanup();
        guardNative('get', options).then(resolve, reject);
      }
      if (options.signal) {
        if (options.signal.aborted) { onAbort(); return; }
        try { options.signal.addEventListener('abort', onAbort); } catch (e) {}
      }
    });
    return ceremony;
  };

  /* ---------- feature detection: extension can always do it ---------- */
  if (PkCred) {
    try {
      PkCred.isConditionalMediationAvailable = function () {
        return pingRelay().then(function (ok) { return ok ? true : (nativeCondMediation ? nativeCondMediation() : false); });
      };
      hidePatched(PkCred.isConditionalMediationAvailable, nativeCondMedFn, 'isConditionalMediationAvailable');
    } catch (e) {}
    try {
      PkCred.isUserVerifyingPlatformAuthenticatorAvailable = function () {
        return pingRelay().then(function (ok) { return ok ? true : (nativeUserVerifying ? nativeUserVerifying() : false); });
      };
      hidePatched(PkCred.isUserVerifyingPlatformAuthenticatorAvailable, nativeUserVerifyingFn,
        'isUserVerifyingPlatformAuthenticatorAvailable');
    } catch (e) {}
  }

  hidePatched(patchedCreate, nativeCreateFn, 'create');
  hidePatched(patchedGet, nativeGetFn, 'get');
  shieldToString();

  /* ---------- priority traps (instance + prototype + statics) ----------
   * Proton Pass and friends use exportFunction(..., {defineAs:'create'}) to
   * place their patch as an OWN property on the navigator.credentials
   * INSTANCE, which shadows any prototype patch — the exact reason this
   * extension used to lose the first call. Strategy:
   *   get  -> always our stable patched fn (we stay outermost),
   *   set  -> absorb the foreign fn as our auto-mode fallback layer.
   * A later Object.defineProperty over our (configurable) accessor is
   * reclaimed by ensureChainTop: burst-rechecked right after install and
   * before every user gesture, so a user-driven ceremony can never observe
   * the foreign patch as the top. */
  function setUnder(kind, fn) {
    if (kind === 'create') underCreate = fn;
    else if (kind === 'get') underGet = fn;
    // 'static-*' absorptions are discarded: statics funnel into the
    // container handlers, whose own under-layer already covers fallback.
  }
  function absPrev(target, name, kind, ourFn) {
    try {
      var d = Object.getOwnPropertyDescriptor(target, name);
      if (!d) return;
      var prev = null;
      if (typeof d.value === 'function') prev = d.value;
      else if (typeof d.get === 'function') {
        try { prev = d.get.call(target); } catch (e) { prev = null; }
      }
      if (prev && prev !== ourFn) setUnder(kind, prev);
    } catch (e) {}
  }
  function installTrap(target, name, ourFn, kind) {
    if (!target || !ourFn) return;
    absPrev(target, name, kind, ourFn);
    var g = function () { return ourFn; };
    g.__pkTrap = name;
    var s = function (v) {
      if (typeof v === 'function' && v !== ourFn) setUnder(kind, v);
    };
    var enumer = true;
    try {
      var old = Object.getOwnPropertyDescriptor(target, name);
      if (old) enumer = !!old.enumerable;
    } catch (e) {}
    try {
      Object.defineProperty(target, name, {
        get: g, set: s, enumerable: enumer, configurable: true
      });
    } catch (e) {
      try {
        Object.defineProperty(target, name, {
          value: ourFn, writable: true, enumerable: enumer, configurable: true
        });
      } catch (e2) {
        try { delete target[name]; } catch (e3) {}
        try {
          Object.defineProperty(target, name, {
            get: g, set: s, enumerable: enumer, configurable: true
          });
        } catch (e4) {}
      }
    }
  }
  function trapTop(target, name, ourFn, kind) {
    if (!target || !ourFn) return;
    try {
      var d = Object.getOwnPropertyDescriptor(target, name);
      if (d && typeof d.get === 'function' && d.get.__pkTrap === name) return;
    } catch (e) {}
    installTrap(target, name, ourFn, kind);
  }
  function ensureChainTop() {
    // Instance FIRST: its own property shadows the prototype.
    trapTop(Cc, 'create', patchedCreate, 'create');
    trapTop(Cc, 'get', patchedGet, 'get');
    trapTop(CcProto, 'create', patchedCreate, 'create');
    trapTop(CcProto, 'get', patchedGet, 'get');
    if (PkCred && patchedStaticCreate) trapTop(PkCred, 'create', patchedStaticCreate, 'static-create');
    if (PkCred && patchedStaticGet) trapTop(PkCred, 'get', patchedStaticGet, 'static-get');
  }

  /* ---------- static PublicKeyCredential.create/get ----------
   * Sites that call the static methods bypass CredentialsContainer
   * entirely; without this patch those ceremonies would never reach us.
   * The static API takes the publicKey options directly (plus optional
   * signal), so wrap them back into container shape for the SAME patched
   * handlers. Silently skipped where a browser doesn't implement them. */
  var staticCreateFn = null, staticGetFn = null;
  var patchedStaticCreate = null, patchedStaticGet = null;
  try {
    if (PkCred && typeof PkCred.create === 'function') staticCreateFn = PkCred.create;
    if (PkCred && typeof PkCred.get === 'function') staticGetFn = PkCred.get;
  } catch (e) {}
  if (staticCreateFn) {
    patchedStaticCreate = function (options) {
      if (!options || typeof options !== 'object') {
        return Promise.resolve().then(function () { return staticCreateFn.call(PkCred, options); });
      }
      var container = { publicKey: options };
      try { if (options.signal) container.signal = options.signal; } catch (e) {}
      return patchedCreate(container);
    };
    hidePatched(patchedStaticCreate, staticCreateFn, 'create');
  }
  if (staticGetFn) {
    patchedStaticGet = function (options) {
      if (!options || typeof options !== 'object') {
        return Promise.resolve().then(function () { return staticGetFn.call(PkCred, options); });
      }
      var container = { publicKey: options };
      try { if (options.signal) container.signal = options.signal; } catch (e) {}
      return patchedGet(container);
    };
    hidePatched(patchedStaticGet, staticGetFn, 'get');
  }

  // Initial install: absorb whatever already sits on the instance/prototype
  // (a foreign extension that injected BEFORE us) as our under-layer, then
  // put our traps on top of both.
  installTrap(Cc, 'create', patchedCreate, 'create');
  installTrap(Cc, 'get', patchedGet, 'get');
  installTrap(CcProto, 'create', patchedCreate, 'create');
  installTrap(CcProto, 'get', patchedGet, 'get');
  ensureChainTop(); // statics + anything missed

  try {
    // Burst first (foreign document_start scripts land within these
    // windows), then keep re-asserting; user gestures re-assert too —
    // ceremonies are always user-driven, so the top is ours before the
    // first call.
    [0, 50, 150, 400, 800, 1500, 3000].forEach(function (t) { setTimeout(ensureChainTop, t); });
    setInterval(ensureChainTop, 2000);
    document.addEventListener('visibilitychange', function () {
      if (!document.hidden) ensureChainTop();
    });
    ['pointerdown', 'keydown', 'focusin'].forEach(function (ev) {
      document.addEventListener(ev, function () { ensureChainTop(); }, true);
    });
    // Page navigation: abort every pending ceremony so the background can
    // settle (and tear down an embedded confirm iframe) instead of leaking
    // a zombie request.
    window.addEventListener('pagehide', function () {
      var t;
      for (t in pending) {
        if (!Object.prototype.hasOwnProperty.call(pending, t)) continue;
        try { window.postMessage({ source: 'auth-pk', kind: 'abort', token: t }, '*'); } catch (e) {}
      }
    });
  } catch (e) {}

  try {
    patchedCreate.__authPkPatched = true;
    patchedGet.__authPkPatched = true;
  } catch (e) {}
  mark('authpkIntercepted', '1');
})();
