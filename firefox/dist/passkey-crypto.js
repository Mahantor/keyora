/* Authenticator Passkey crypto engine.
 * Software WebAuthn authenticator (ES256 P-256 / RS256, attestation none|packed-self, PRF).
 * Exposes globalThis.AuthPasskeyCrypto = { createPasskey, getAssertion, evaluatePrf, toB64u, fromB64, normB64u }.
 */
(function () {
  'use strict';
  if (globalThis.AuthPasskeyCrypto) return;

  var te = new TextEncoder();
  var AAGUID = new Uint8Array([65, 117, 116, 104, 80, 97, 115, 115, 107, 101, 121, 48, 49, 0, 0, 0]);
  var ES256 = -7, RS256 = -257, ED25519 = -8;

  function concat() {
    var total = 0, i;
    for (i = 0; i < arguments.length; i++) total += arguments[i].length;
    var out = new Uint8Array(total), off = 0;
    for (i = 0; i < arguments.length; i++) { out.set(arguments[i], off); off += arguments[i].length; }
    return out;
  }
  function toB64(bytes) {
    var s = '', i;
    for (i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }
  function toB64u(bytes) {
    return toB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }
  function fromB64(s) {
    s = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s), out = new Uint8Array(bin.length), i;
    for (i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function normB64u(v) {
    if (typeof v === 'string') return toB64u(fromB64(v));
    var b = (v instanceof Uint8Array) ? v : new Uint8Array(v);
    return toB64u(b);
  }
  function sha256Bytes(data) {
    return crypto.subtle.digest('SHA-256', data).then(function (d) { return new Uint8Array(d); });
  }
  function cborText(s) {
    var b = te.encode(s);
    if (b.length <= 23) return concat(new Uint8Array([0x60 | b.length]), b);
    if (b.length <= 255) return concat(new Uint8Array([0x78, b.length]), b);
    return concat(new Uint8Array([0x79, (b.length >> 8) & 255, b.length & 255]), b);
  }
  function cborInt(n) {
    var t = n < 0 ? 0x20 : 0x00, v = n < 0 ? -1 - n : n;
    if (v <= 23) return new Uint8Array([t | v]);
    if (v <= 255) return new Uint8Array([t | 0x18, v]);
    return new Uint8Array([t | 0x19, (v >> 8) & 255, v & 255]);
  }
  function cborBstr(b) {
    if (b.length <= 23) return concat(new Uint8Array([0x40 | b.length]), b);
    if (b.length <= 255) return concat(new Uint8Array([0x58, b.length]), b);
    return concat(new Uint8Array([0x59, (b.length >> 8) & 255, b.length & 255]), b);
  }
  function pad32(b) {
    if (b.length === 32) return b;
    var out = new Uint8Array(32);
    out.set(b, 32 - b.length);
    return out;
  }
  function coseEc2(jwk) {
    var x = pad32(fromB64(jwk.x)), y = pad32(fromB64(jwk.y));
    return new Uint8Array([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32].concat(Array.from(x), [0x22, 0x58, 32], Array.from(y)));
  }
  function coseRsa(jwk) {
    return concat(new Uint8Array([0xa4]), new Uint8Array([1, 3]), new Uint8Array([3]),
      cborInt(RS256), new Uint8Array([0x20]), cborBstr(fromB64(jwk.n)),
      new Uint8Array([0x21]), cborBstr(fromB64(jwk.e)));
  }
  function buildAttNone(authData) {
    return concat(new Uint8Array([0xa3]), cborText('fmt'), cborText('none'),
      cborText('attStmt'), new Uint8Array([0xa0]), cborText('authData'), cborBstr(authData));
  }
  function buildAttPacked(authData, alg, sig) {
    var stmt = concat(new Uint8Array([0xa2]), cborText('alg'), cborInt(alg), cborText('sig'), cborBstr(sig));
    return concat(new Uint8Array([0xa3]), cborText('fmt'), cborText('packed'),
      cborText('attStmt'), stmt, cborText('authData'), cborBstr(authData));
  }
  function derInt(b) {
    var i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    var n = b.slice(i);
    if (n[0] & 0x80) { var e = new Uint8Array(n.length + 1); e[0] = 0; e.set(n, 1); n = e; }
    return concat(new Uint8Array([2, n.length]), n);
  }
  function ecdsaRawToDer(raw) {
    if (raw.length !== 64) throw new Error('Unexpected ECDSA signature length');
    var r = derInt(raw.slice(0, 32)), s = derInt(raw.slice(32, 64));
    return concat(new Uint8Array([0x30, r.length + s.length]), r, s);
  }
  function keyGenParams(alg) {
    if (alg === ED25519) return { name: 'Ed25519' };
    return alg === RS256
      ? { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }
      : { name: 'ECDSA', namedCurve: 'P-256' };
  }
  function keyImportParams(alg) {
    if (alg === ED25519) return { name: 'Ed25519' };
    return alg === RS256 ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } : { name: 'ECDSA', namedCurve: 'P-256' };
  }
  function coseEd25519(jwk) {
    // COSE_Key for OKP Ed25519: {1:kty=1(OKP), 3:alg=-8(EdDSA), -1:crv=6(Ed25519), -2:x}
    var x = fromB64(jwk.x);
    return concat(new Uint8Array([0xa4]), new Uint8Array([1, 1]), new Uint8Array([3]), cborInt(ED25519),
      cborInt(-1), cborInt(6), cborInt(-2), cborBstr(x));
  }
  function pickAlg(params) {
    if (params && params.length) {
      var ed = null;
      for (var i = 0; i < params.length; i++) {
        if (params[i] && params[i].type === 'public-key' &&
            (params[i].alg === ES256 || params[i].alg === RS256)) return params[i].alg;
        // Ed25519 (-8) remember as last resort (webauthn.io offers it first).
        if (params[i] && params[i].type === 'public-key' && params[i].alg === ED25519) ed = ED25519;
      }
      if (ed !== null) return ed;
      throw new Error('No supported algorithm (ES256, RS256, Ed25519) in pubKeyCredParams');
    }
    return ES256;
  }
  function isDerSig(b) {
    return b.length >= 8 && b[0] === 0x30 && b[1] === (b.length - 2) && b[2] === 0x02;
  }
  function signWith(key, data, alg) {
    if (alg === RS256) return crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, key, data)
      .then(function (s) { return new Uint8Array(s); });
    if (alg === ED25519) return crypto.subtle.sign({ name: 'Ed25519' }, key, data)
      .then(function (s) { return new Uint8Array(s); });
    return crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, data)
      .then(function (s) {
        var b = new Uint8Array(s);
        if (b.length === 64 && !isDerSig(b)) return ecdsaRawToDer(b);
        return b;
      });
  }
  function evaluatePrf(secretBytes, input) {
    var inp = (input instanceof Uint8Array) ? input : new Uint8Array(input);
    return sha256Bytes(concat(te.encode('WebAuthn PRF\0'), inp)).then(function (msg) {
      return crypto.subtle.importKey('raw', secretBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    }).then(function (key) {
      return sha256Bytes(concat(te.encode('WebAuthn PRF\0'), inp)).then(function (msg) {
        return crypto.subtle.sign('HMAC', key, msg);
      });
    });
  }

  /* The WebAuthn default rpId is the origin's REGISTRABLE DOMAIN (eTLD+1),
   * not its hostname: for accounts.google.com that is google.com. Using the
   * hostname bound credentials to the subdomain, and no RP ever accepts a
   * credential registered under the wrong rpId. */
  function effectiveRpId(origin) {
    var host = '';
    try { host = new URL(origin).hostname.toLowerCase().replace(/\.$/, ''); } catch (e) {}
    if (!host) return '';
    try {
      var L = globalThis.__authPkPsl;
      var d = (L && typeof L.getDomain === 'function') ? L.getDomain(host) : null;
      if (typeof d === 'string' && d) return d.toLowerCase();
    } catch (e) {}
    return host;
  }
  function rpIdFromCreate(req, origin) {
    if (req && req.publicKey && req.publicKey.rp && typeof req.publicKey.rp.id === 'string') return req.publicKey.rp.id;
    return effectiveRpId(origin);
  }

  async function createPasskey(credIdBytes, req, opts) {
    opts = opts || {};
    var pk = req.publicKey || {};
    var alg = pickAlg(pk.pubKeyCredParams);
    var rpId = rpIdFromCreate(req, req.origin);
    var rpHash = await sha256Bytes(te.encode(rpId));
    var kp = await crypto.subtle.generateKey(keyGenParams(alg), true, ['sign', 'verify']);
    var pubJwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
    var privJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
    var credId = (credIdBytes instanceof Uint8Array) ? credIdBytes : new Uint8Array(credIdBytes);
    var credIdB64u = toB64u(credId);
    var cose = (alg === RS256) ? coseRsa(pubJwk) : (alg === ED25519 ? coseEd25519(pubJwk) : coseEc2(pubJwk));
    var uv = pk.authenticatorSelection && pk.authenticatorSelection.userVerification ? pk.authenticatorSelection.userVerification : 'preferred';
    var flags = 0x01;
    if (uv === 'required' || (uv === 'preferred' && opts.uvPerformed)) flags |= 0x04;
    flags |= 0x40 | 0x08 | 0x10;
    var credIdLen = new Uint8Array([(credId.length >> 8) & 255, credId.length & 255]);
    var attested = concat(AAGUID, credIdLen, credId, cose);
    var authData = concat(rpHash, new Uint8Array([flags]), new Uint8Array([0, 0, 0, 0]), attested);
    var clientData = { type: 'webauthn.create', challenge: normB64u(pk.challenge), origin: req.origin, crossOrigin: false };
    var clientBytes = te.encode(JSON.stringify(clientData));
    var attFmt = pk.attestation || 'none';
    var attObj;
    if (attFmt === 'none' || attFmt === 'indirect') {
      attObj = buildAttNone(authData);
    } else {
      var clientHash = await sha256Bytes(clientBytes);
      var sig = await signWith(kp.privateKey, concat(authData, clientHash), alg);
      attObj = buildAttPacked(authData, alg, sig);
    }
    var userIdB64u = null;
    try {
      if (pk.user && pk.user.id != null) {
        userIdB64u = (typeof pk.user.id === 'string') ? normB64u(pk.user.id) : toB64u(new Uint8Array(pk.user.id));
      }
    } catch (e) { userIdB64u = null; }
    var prfSecret = null, prfSecretB64u = null, prfResults = null;
    if (opts.enablePrf) {
      prfSecret = new Uint8Array(32);
      crypto.getRandomValues(prfSecret);
      prfSecretB64u = toB64u(prfSecret);
      if (opts.prfInputs && opts.prfInputs.first) {
        prfResults = { first: await evaluatePrf(prfSecret, opts.prfInputs.first) };
        if (opts.prfInputs.second) prfResults.second = await evaluatePrf(prfSecret, opts.prfInputs.second);
      }
    }
    return {
      alg: alg, rpId: rpId, credIdB64u: credIdB64u,
      clientDataB64u: toB64u(clientBytes), attObjB64u: toB64u(attObj),
      pubJwk: pubJwk, privJwk: privJwk, userIdB64u: userIdB64u,
      userName: (pk.user && pk.user.name) || '', userDisplayName: (pk.user && pk.user.displayName) || '',
      prfSecretB64u: prfSecretB64u, prfResults: prfResults
    };
  }

  async function getAssertion(req, stored, opts) {
    opts = opts || {};
    var pk = req.publicKey || {};
    /* A credential is bound to the rpId it was REGISTERED under, and a get
     * request usually carries no publicKey.rpId at all. Prefer the stored
     * rpId: falling back to the page hostname produced rpIdHash
     * SHA-256("accounts.google.com") for a credential registered under
     * "google.com", so the RP rejected every assertion (signature valid,
     * rpIdHash wrong) and fell through to its create-passkey upsell. */
    var reqRpId = (typeof pk.rpId === 'string' && pk.rpId) ? pk.rpId : null;
    var storedRpId = (stored && typeof stored.rpId === 'string' && stored.rpId) ? stored.rpId : null;
    if (reqRpId && storedRpId && reqRpId !== storedRpId) {
      throw new Error('rpId mismatch: request says ' + reqRpId +
        ', credential is bound to ' + storedRpId);
    }
    var rpId = storedRpId || reqRpId || effectiveRpId(req.origin);
    var rpHash = await sha256Bytes(te.encode(rpId));
    var uv = pk.userVerification || 'preferred';
    var flags = 0x01;
    if (uv === 'required' || (uv === 'preferred' && opts.uvPerformed)) flags |= 0x04;
    if (opts.includeBEBS !== false) flags |= 0x08 | 0x10;
    var authData = concat(rpHash, new Uint8Array([flags]), new Uint8Array([0, 0, 0, 0]));
    var clientData = { type: 'webauthn.get', challenge: normB64u(pk.challenge), origin: req.origin, crossOrigin: false };
    var clientBytes = te.encode(JSON.stringify(clientData));
    var clientHash = await sha256Bytes(clientBytes);
    var alg = ES256;
    if (stored.pubJwk) {
      if (stored.pubJwk.kty === 'RSA') alg = RS256;
      else if (stored.pubJwk.kty === 'OKP') alg = ED25519;
    }
    var privKey = await crypto.subtle.importKey('jwk', stored.privJwk, keyImportParams(alg), false, ['sign']);
    var sig = await signWith(privKey, concat(authData, clientHash), alg);
    var prfResults = null;
    if (opts.prfInputs && opts.prfInputs.first && stored.prfSecretB64u) {
      var secret = fromB64(stored.prfSecretB64u);
      prfResults = { first: await evaluatePrf(secret, opts.prfInputs.first) };
      if (opts.prfInputs.second) prfResults.second = await evaluatePrf(secret, opts.prfInputs.second);
    }
    return {
      idB64u: stored.credIdB64u, rpId: rpId,
      clientDataB64u: toB64u(clientBytes), authDataB64u: toB64u(authData), sigB64u: toB64u(sig),
      userHandleB64u: stored.userIdB64u || null, prfResults: prfResults
    };
  }

  globalThis.AuthPasskeyCrypto = {
    AAGUID: AAGUID, ES256: ES256, RS256: RS256,
    createPasskey: createPasskey, getAssertion: getAssertion, evaluatePrf: evaluatePrf,
    toB64u: toB64u, fromB64: fromB64, normB64u: normB64u
  };
})();
