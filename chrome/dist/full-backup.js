/* Keyring full-vault backup / restore.
 *
 * One JSON file carries every persistent item the extension keeps:
 *   - all one-time-code entries (plain, HOTP, custom period/digits,
 *     encrypted EncOTPStorage records, password-vault Key records),
 *   - all passkeys (AuthPasskeys),
 *   - all settings (UserSettings, AuthPasskeySettings, other storage keys),
 *   - any other persistent key in chrome.storage.sync / chrome.storage.local.
 *
 * Only ephemeral diagnostic logs (AuthPasskeyDebug/BgFatal*) are skipped and
 * storage.session (cached passphrase) is never included.
 *
 * Format:
 *   { format: "keyring-backup", version: 2, exportedAt, counts, sync, local }
 * Version 1 files written by older builds use the same sync/local shape and
 * are accepted as-is.
 *
 * Restoring writes every key from the file back into the storage area it
 * came from. Keys already present are overwritten by the backup's values;
 * keys that are not in the file stay where they are (so an older backup
 * cannot wipe newer entries).
 */

(function () {
  'use strict';
  if (globalThis.__keyringFullBackup) return;

  var FORMAT = 'keyring-backup';
  var VERSION = 2;
  var SKIP = {
    AuthPasskeyDebug: 1,
    AuthPasskeyBgFatal: 1,
    AuthPasskeyBgFatalList: 1
  };
  var NON_ENTRIES = {
    UserSettings: 1,
    AuthPasskeys: 1,
    AuthPasskeySettings: 1,
    AuthPasskeyDebug: 1,
    AuthPasskeyBgFatal: 1,
    AuthPasskeyBgFatalList: 1
  };

  /* Optional password protection for the backup file.
   * The encrypted envelope is portable between Firefox and Chrome: PBKDF2
   * (HMAC-SHA-256) derives a 256-bit AES-GCM key from the user's password and
   * the ciphertext authenticates the envelope format/version as AAD. */
  var ENC_FORMAT = 'keyring-backup-encrypted';
  var ENC_VERSION = 1;
  var ENC_KDF_ITERATIONS = 600000;
  var ENC_AAD = 'keyring-backup-encrypted:v1';
  var ENC_MIN_PASSWORD = 6;

  var cache = null;
  var readyPromise = null;

  function area(name) {
    try {
      if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage[name]) {
        return chrome.storage[name];
      }
    } catch (e) {}
    try {
      if (typeof browser !== 'undefined' && browser.storage && browser.storage[name]) {
        return browser.storage[name];
      }
    } catch (e) {}
    return null;
  }

  function lastError() {
    try {
      return (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.lastError) || null;
    } catch (e) { return null; }
  }

  function getAll(name) {
    return new Promise(function (resolve) {
      var a = area(name);
      if (!a) { resolve({}); return; }
      try {
        a.get(null, function (r) {
          if (lastError()) { resolve({}); return; }
          resolve(r && typeof r === 'object' ? r : {});
        });
      } catch (e) { resolve({}); }
    });
  }

  function setAll(name, obj) {
    return new Promise(function (resolve) {
      var a = area(name);
      if (!a) { resolve({ ok: false, error: 'storage.' + name + ' is unavailable' }); return; }
      var data = obj || {};
      if (!Object.keys(data).length) { resolve({ ok: true }); return; }
      try {
        a.set(data, function () {
          var err = lastError();
          if (err) resolve({ ok: false, error: String(err.message || err) });
          else resolve({ ok: true });
        });
      } catch (e) {
        resolve({ ok: false, error: String((e && e.message) || e) });
      }
    });
  }

  var UNSAFE_KEYS = { '__proto__': 1, 'constructor': 1, 'prototype': 1 };
  var MAX_KEYS = 5000;
  var MAX_JSON_CHARS = 25 * 1024 * 1024;

  function clean(obj) {
    var out = {};
    Object.keys(obj || {}).forEach(function (k) {
      if (!Object.prototype.hasOwnProperty.call(SKIP, k)) {
        if (Object.prototype.hasOwnProperty.call(UNSAFE_KEYS, k)) return;
        out[k] = obj[k];
      }
    });
    return out;
  }

  /* A backup file is untrusted input: keep only JSON value kinds, refuse
     absurd sizes, and refuse names that would rewrite a prototype. */
  function safeArea(obj) {
    var out = {};
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return out;
    var keys = Object.keys(obj);
    if (keys.length > MAX_KEYS) keys = keys.slice(0, MAX_KEYS);
    keys.forEach(function (k) {
      if (Object.prototype.hasOwnProperty.call(SKIP, k)) return;
      if (Object.prototype.hasOwnProperty.call(UNSAFE_KEYS, k)) return;
      var v = obj[k];
      var t = typeof v;
      if (t !== 'object' && t !== 'string' && t !== 'number' && t !== 'boolean') return;
      out[k] = v;
    });
    return out;
  }

  function looksLikeEntry(v) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
    if (v.dataType === 'Key') return false;
    if (v.dataType === 'OTPStorage' || v.dataType === 'EncOTPStorage') return true;
    if ('secret' in v || 'data' in v) {
      /* legacy {enc,hash} key wrapper is not an entry */
      if ('enc' in v && 'hash' in v && !('secret' in v) && !('data' in v)) return false;
      return true;
    }
    return false;
  }

  function countEntriesArea(obj) {
    return Object.keys(obj || {}).filter(function (k) {
      return !Object.prototype.hasOwnProperty.call(NON_ENTRIES, k) && looksLikeEntry(obj[k]);
    }).length;
  }

  function countEntries(sync, local) {
    return countEntriesArea(sync) + countEntriesArea(local);
  }

  function countPasskeys(local) {
    var list = local && local.AuthPasskeys;
    if (Array.isArray(list)) return list.length;
    if (list && typeof list === 'object') return Object.keys(list).length;
    return 0;
  }

  function countSettings(local, sync) {
    var keys = {};
    [local, sync].forEach(function (obj) {
      Object.keys(obj || {}).forEach(function (k) {
        if (k === 'UserSettings' || k === 'AuthPasskeySettings') keys[k] = 1;
      });
    });
    return Object.keys(keys).length;
  }

  function buildPayload(sync, local) {
    sync = clean(sync);
    local = clean(local);
    return {
      format: FORMAT,
      version: VERSION,
      exportedAt: new Date().toISOString(),
      counts: {
        entries: countEntries(sync, local),
        passkeys: countPasskeys(local),
        settings: countSettings(local, sync)
      },
      sync: sync,
      local: local
    };
  }

  function collect() {
    return Promise.all([getAll('sync'), getAll('local')]).then(function (both) {
      var payload = buildPayload(both[0], both[1]);
      cache = { sync: payload.sync, local: payload.local };
      return payload;
    });
  }

  function ready() {
    if (!readyPromise) {
      readyPromise = collect().catch(function () {
        readyPromise = null;
        return null;
      });
    }
    return readyPromise;
  }

  function snapshotForExport() {
    if (!cache) return null;
    return buildPayload(cache.sync, cache.local);
  }

  function isFullBackup(data) {
    return !!(data && typeof data === 'object' &&
      data.format === FORMAT &&
      data.sync && typeof data.sync === 'object' && !Array.isArray(data.sync) &&
      data.local && typeof data.local === 'object' && !Array.isArray(data.local));
  }

  function applyDetailed(data) {
    if (!data || typeof data !== 'object') {
      return Promise.resolve({ ok: false, error: 'not a backup payload' });
    }
    var sync = safeArea(data.sync);
    var local = safeArea(data.local);
    return Promise.all([setAll('sync', sync), setAll('local', local)]).then(function (results) {
      var ok = results[0].ok && results[1].ok;
      if (!ok) {
        var err = results.map(function (r) { return r.error; }).filter(Boolean).join('; ');
        return { ok: false, error: err || 'write failed' };
      }
      /* refresh the cached snapshot used by the popup download links */
      return collect().then(function () { return { ok: true }; }, function () { return { ok: true }; });
    });
  }

  function apply(data) {
    return applyDetailed(data).then(function (r) { return r.ok; });
  }

  function stamp() {
    var d = new Date();
    var p = function (n) { return (n < 10 ? '0' : '') + n; };
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) +
      '_' + p(d.getHours()) + p(d.getMinutes());
  }

  function download(payload) {
    var promise = payload ? Promise.resolve(payload) : collect();
    return promise.then(function (data) {
      var json = JSON.stringify(data, null, 2);
      var name = 'keyring-backup-' + stamp() + '.json';
      try {
        var blob = new Blob([json], { type: 'application/json' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = name;
        a.style.display = 'none';
        document.body.appendChild(a);
        a.click();
        setTimeout(function () {
          try { URL.revokeObjectURL(url); } catch (e) {}
          try { a.remove(); } catch (e) {}
        }, 1500);
      } catch (e) {}
      return { filename: name, payload: data };
    });
  }

  function describe(data) {
    var sync = (data && data.sync) || {};
    var local = (data && data.local) || {};
    var nEntries = countEntries(sync, local);
    var nPasskeys = countPasskeys(local);
    var when = data && data.exportedAt ? new Date(data.exportedAt).toLocaleString() : 'unknown date';
    return { entries: nEntries, passkeys: nPasskeys, when: when };
  }

  /* ---------- optional password encryption ---------- */

  function i18nMsg(key, fallback) {
    try {
      var api = (typeof browser !== 'undefined' && browser.i18n) ||
        (typeof chrome !== 'undefined' && chrome.i18n);
      if (api && api.getMessage) {
        var s = api.getMessage(key);
        if (s) return s;
      }
    } catch (e) {}
    return fallback;
  }

  function cryptoApi() {
    try {
      var c = globalThis.crypto || (typeof window !== 'undefined' && window.crypto);
      if (c && c.subtle) return c;
    } catch (e) {}
    return null;
  }

  function utf8Encode(s) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(s);
    var esc = unescape(encodeURIComponent(s));
    var out = new Uint8Array(esc.length);
    for (var i = 0; i < esc.length; i++) out[i] = esc.charCodeAt(i);
    return out;
  }

  function utf8Decode(bytes) {
    if (typeof TextDecoder !== 'undefined') return new TextDecoder().decode(bytes);
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return decodeURIComponent(escape(s));
  }

  function bytesToB64(bytes) {
    var bin = '';
    var step = 0x8000;
    for (var i = 0; i < bytes.length; i += step) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + step, bytes.length)));
    }
    return btoa(bin);
  }

  function b64ToBytes(str) {
    var bin = atob(str);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function deriveBackupKey(password, saltBytes, iterations) {
    var c = cryptoApi();
    if (!c) return Promise.reject(new Error('WebCrypto is not available in this page'));
    return c.subtle.importKey('raw', utf8Encode(password), { name: 'PBKDF2' }, false, ['deriveKey'])
      .then(function (baseKey) {
        return c.subtle.deriveKey(
          { name: 'PBKDF2', salt: saltBytes, iterations: iterations, hash: 'SHA-256' },
          baseKey,
          { name: 'AES-GCM', length: 256 },
          false,
          ['encrypt', 'decrypt']
        );
      });
  }

  function isEncryptedBackup(data) {
    return !!(data && typeof data === 'object' &&
      data.format === ENC_FORMAT && data.version === ENC_VERSION &&
      data.kdf && typeof data.kdf === 'object' &&
      data.cipher && typeof data.cipher === 'object' &&
      typeof data.data === 'string' && data.data.length > 0);
  }

  function encryptPayload(payload, password) {
    if (!isFullBackup(payload)) return Promise.reject(new Error('not a keyring-backup payload'));
    if (typeof password !== 'string' || !password.length) return Promise.reject(new Error('password is required'));
    var c = cryptoApi();
    if (!c) return Promise.reject(new Error('WebCrypto is not available in this page'));
    var salt = new Uint8Array(16);
    var iv = new Uint8Array(12);
    c.getRandomValues(salt);
    c.getRandomValues(iv);
    var plainBytes = utf8Encode(JSON.stringify(payload));
    return deriveBackupKey(password, salt, ENC_KDF_ITERATIONS).then(function (key) {
      return c.subtle.encrypt(
        { name: 'AES-GCM', iv: iv, additionalData: utf8Encode(ENC_AAD), tagLength: 128 },
        key,
        plainBytes
      );
    }).then(function (cipherBuf) {
      return {
        format: ENC_FORMAT,
        version: ENC_VERSION,
        exportedAt: new Date().toISOString(),
        kdf: {
          name: 'PBKDF2',
          hash: 'SHA-256',
          iterations: ENC_KDF_ITERATIONS,
          salt: bytesToB64(salt)
        },
        cipher: {
          name: 'AES-GCM',
          iv: bytesToB64(iv),
          tagLength: 128
        },
        data: bytesToB64(new Uint8Array(cipherBuf))
      };
    });
  }

  function decryptEnvelope(envelope, password) {
    if (!isEncryptedBackup(envelope)) {
      return Promise.reject(new Error('not an encrypted keyring-backup file'));
    }
    if (typeof password !== 'string' || !password.length) {
      return Promise.reject(new Error('password is required'));
    }
    var c = cryptoApi();
    if (!c) return Promise.reject(new Error('WebCrypto is not available in this page'));
    var kdf = envelope.kdf || {};
    var cipher = envelope.cipher || {};
    var iterations = Number(kdf.iterations);
    if (kdf.name !== 'PBKDF2' || kdf.hash !== 'SHA-256' ||
        !isFinite(iterations) || iterations < 1000 || iterations > 10000000 ||
        cipher.name !== 'AES-GCM') {
      return Promise.reject(new Error('unsupported encryption parameters'));
    }
    var salt, iv, data;
    try {
      salt = b64ToBytes(String(kdf.salt || ''));
      iv = b64ToBytes(String(cipher.iv || ''));
      data = b64ToBytes(String(envelope.data || ''));
    } catch (e) {
      return Promise.reject(new Error('corrupted encrypted backup'));
    }
    if (salt.length < 8 || iv.length < 12 || !data.length) {
      return Promise.reject(new Error('corrupted encrypted backup'));
    }
    return deriveBackupKey(password, salt, iterations).then(function (key) {
      return c.subtle.decrypt(
        { name: 'AES-GCM', iv: iv, additionalData: utf8Encode(ENC_AAD), tagLength: 128 },
        key,
        data
      );
    }).then(function (plainBuf) {
      var payload;
      try {
        payload = JSON.parse(utf8Decode(new Uint8Array(plainBuf)));
      } catch (e) {
        throw new Error('corrupted encrypted backup');
      }
      if (!isFullBackup(payload)) {
        throw new Error('decrypted data is not a keyring-backup payload');
      }
      return payload;
    }, function () {
      throw new Error('wrong password or corrupted backup');
    });
  }

  /* Modal password dialog shared by all pages. */
  var dialogSeq = 0;
  function openPasswordDialog(opts) {
    opts = opts || {};
    return new Promise(function (resolve) {
      if (typeof document === 'undefined' || !document.body) { resolve(null); return; }
      var dialogId = 'kr-fb-pw-' + (++dialogSeq);
      var overlay = document.createElement('div');
      overlay.className = 'kr-fb-overlay';
      overlay.id = 'kr-fb-pw-dialog';
      overlay.setAttribute('role', 'dialog');
      overlay.setAttribute('aria-modal', 'true');
      var box = document.createElement('form');
      box.className = 'kr-fb-dialog';
      box.setAttribute('novalidate', 'novalidate');

      var title = document.createElement('div');
      title.className = 'kr-fb-dialog-title';
      title.textContent = opts.title || '';
      box.appendChild(title);

      if (opts.message) {
        var msgEl = document.createElement('div');
        msgEl.className = 'kr-fb-dialog-msg';
        msgEl.textContent = opts.message;
        box.appendChild(msgEl);
      }

      var inputs = {};
      var firstInput = null;
      (opts.fields || []).forEach(function (f) {
        var label = document.createElement('label');
        label.className = 'kr-fb-field';
        var lab = document.createElement('span');
        lab.className = 'kr-fb-field-label';
        lab.textContent = f.label || '';
        var input = document.createElement('input');
        input.type = f.type || 'password';
        input.className = 'kr-fb-input';
        input.id = dialogId + '-' + f.key;
        input.setAttribute('data-kr-fb-field', f.key);
        input.autocomplete = f.autocomplete || (f.type === 'text' ? 'off' : 'current-password');
        input.setAttribute('spellcheck', 'false');
        input.setAttribute('autocapitalize', 'off');
        if (f.placeholder) input.placeholder = f.placeholder;
        label.appendChild(lab);
        label.appendChild(input);
        box.appendChild(label);
        inputs[f.key] = input;
        if (!firstInput) firstInput = input;
      });

      var error = document.createElement('div');
      error.className = 'kr-fb-dialog-error';
      error.id = 'kr-fb-dialog-error';
      error.setAttribute('role', 'alert');
      box.appendChild(error);

      var actions = document.createElement('div');
      actions.className = 'kr-fb-dialog-actions';
      var cancelBtn = document.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.className = 'kr-fb-btn kr-fb-btn-secondary';
      cancelBtn.id = 'kr-fb-dialog-cancel';
      cancelBtn.textContent = opts.cancelLabel || i18nMsg('backup_encrypt_cancel', 'Cancel');
      var okBtn = document.createElement('button');
      okBtn.type = 'submit';
      okBtn.className = 'kr-fb-btn kr-fb-btn-primary';
      okBtn.id = 'kr-fb-dialog-ok';
      okBtn.textContent = opts.submitLabel || 'OK';
      actions.appendChild(cancelBtn);
      actions.appendChild(okBtn);
      box.appendChild(actions);
      overlay.appendChild(box);

      Object.keys(inputs).forEach(function (k) {
        inputs[k].addEventListener('input', function () { error.textContent = ''; });
      });

      var done = false;
      function finish(value) {
        if (done) return;
        done = true;
        try { document.removeEventListener('keydown', onKey, true); } catch (e) {}
        try { overlay.remove(); } catch (e) {}
        resolve(value);
      }
      function onKey(ev) {
        if (done) return;
        if (ev.key === 'Escape') { ev.preventDefault(); finish(null); }
      }
      cancelBtn.addEventListener('click', function () { finish(null); });
      overlay.addEventListener('mousedown', function (ev) {
        if (ev.target === overlay) finish(null);
      });
      box.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (done || okBtn.disabled) return;
        var values = {};
        Object.keys(inputs).forEach(function (k) { values[k] = inputs[k].value; });
        var check;
        try { check = opts.validate ? opts.validate(values) : null; }
        catch (e) { check = String((e && e.message) || e); }
        var oldOk = okBtn.textContent;
        okBtn.disabled = true;
        cancelBtn.disabled = true;
        if (opts.busyLabel) okBtn.textContent = opts.busyLabel;
        Promise.resolve(check).then(function (err) {
          if (done) return;
          if (err) {
            error.textContent = String(err);
            okBtn.disabled = false;
            cancelBtn.disabled = false;
            okBtn.textContent = oldOk;
            var empty = null;
            (opts.fields || []).forEach(function (f) {
              var input = inputs[f.key];
              if (!input.value && !empty) empty = input;
            });
            var target = empty || firstInput;
            if (target) {
              target.focus();
              try { target.select(); } catch (e) {}
            }
            return;
          }
          finish(values);
        }, function (e) {
          if (done) return;
          error.textContent = String((e && e.message) || e);
          okBtn.disabled = false;
          cancelBtn.disabled = false;
          okBtn.textContent = oldOk;
        });
      });

      document.body.appendChild(overlay);
      document.addEventListener('keydown', onKey, true);
      setTimeout(function () {
        if (done) return;
        if (firstInput) {
          firstInput.focus();
          try { firstInput.select(); } catch (e) {}
        }
      }, 0);
    });
  }

  function askNewPassword() {
    return openPasswordDialog({
      title: i18nMsg('backup_encrypt_title', 'Password-protected backup'),
      message: i18nMsg('backup_encrypt_info', 'Optional: encrypt the backup file with a password. You will need the same password to restore it.'),
      fields: [
        { key: 'pw', label: i18nMsg('backup_encrypt_password', 'Password'), autocomplete: 'new-password' },
        { key: 'pw2', label: i18nMsg('backup_encrypt_confirm', 'Confirm password'), autocomplete: 'new-password' }
      ],
      submitLabel: i18nMsg('backup_encrypt_encrypt', 'Encrypt and download'),
      busyLabel: i18nMsg('backup_encrypt_encrypting', 'Encrypting\u2026'),
      cancelLabel: i18nMsg('backup_encrypt_cancel', 'Cancel'),
      validate: function (v) {
        if (typeof v.pw !== 'string' || v.pw.length < ENC_MIN_PASSWORD) {
          return i18nMsg('backup_encrypt_too_short', 'Password must be at least 6 characters.');
        }
        if (v.pw !== v.pw2) {
          return i18nMsg('backup_encrypt_mismatch', 'Passwords do not match.');
        }
        return null;
      }
    }).then(function (v) { return v ? v.pw : null; });
  }

  function askExistingPassword(envelope) {
    var unlocked = null;
    return openPasswordDialog({
      title: i18nMsg('backup_encrypt_unlock_title', 'Encrypted backup'),
      message: i18nMsg('backup_encrypt_unlock_info', 'Enter the password that was used to encrypt this backup file.'),
      fields: [
        { key: 'pw', label: i18nMsg('backup_encrypt_password', 'Password'), autocomplete: 'current-password' }
      ],
      submitLabel: i18nMsg('backup_encrypt_unlock', 'Unlock'),
      busyLabel: i18nMsg('backup_encrypt_decrypting', 'Decrypting\u2026'),
      cancelLabel: i18nMsg('backup_encrypt_cancel', 'Cancel'),
      validate: function (v) {
        if (!v.pw) return i18nMsg('backup_encrypt_need_password', 'Enter the backup password.');
        return decryptEnvelope(envelope, v.pw).then(function (payload) {
          unlocked = payload;
          return null;
        }, function () {
          unlocked = null;
          return i18nMsg('backup_encrypt_wrong', 'Wrong password or corrupted backup file.');
        });
      }
    }).then(function (v) { return v ? unlocked : null; });
  }

  function triggerDownloadText(text, name, type) {
    try {
      var blob = new Blob([text], { type: type || 'application/json' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = name;
      a.style.display = 'none';
      document.body.appendChild(a);
      a.click();
      setTimeout(function () {
        try { URL.revokeObjectURL(url); } catch (e) {}
        try { a.remove(); } catch (e) {}
      }, 1500);
    } catch (e) {}
  }

  function exportEncrypted(payload, password) {
    var p = payload ? Promise.resolve(payload) : collect();
    return p.then(function (data) {
      return encryptPayload(data, password).then(function (envelope) {
        var json = JSON.stringify(envelope, null, 2);
        try {
          globalThis.__keyringLastEncryptedJson = json;
          globalThis.__keyringLastEncryptedEnvelope = envelope;
          globalThis.__keyringLastPayload = data;
        } catch (e) {}
        var name = 'keyring-backup-' + stamp() + '-encrypted.json';
        try { globalThis.__keyringLastEncryptedFilename = name; } catch (e) {}
        triggerDownloadText(json, name);
        return { filename: name, envelope: envelope, payload: data };
      });
    });
  }

  function downloadEncryptedWithPassword(password) {
    return collect().then(function (data) {
      return exportEncrypted(data, password);
    });
  }

  function downloadEncryptedFlow() {
    return collect().then(function (data) {
      return askNewPassword().then(function (pw) {
        if (!pw) return { ok: false, cancelled: true };
        return exportEncrypted(data, pw).then(function (res) {
          return { ok: true, filename: res.filename, payload: data, envelope: res.envelope };
        });
      });
    }).then(null, function (e) {
      return { ok: false, error: String((e && e.message) || e) };
    });
  }

  function confirmAndApply(data) {
    if (isEncryptedBackup(data)) {
      return askExistingPassword(data).then(function (payload) {
        if (!payload) return { ok: false, cancelled: true };
        return confirmAndApply(payload);
      });
    }
    if (!isFullBackup(data)) {
      return Promise.resolve({ ok: false, error: 'not a keyring-backup file' });
    }
    var info = describe(data);
    var go = window.confirm(
      'Restore this backup?\n\n' +
      'Exported: ' + info.when + '\n' +
      'One-time codes: ' + info.entries + '\n' +
      'Passkeys: ' + info.passkeys + '\n' +
      'Settings: included\n\n' +
      'Keys already on this device are overwritten by the ones in the file. ' +
      'Entries that are not in the file stay where they are.'
    );
    if (!go) return Promise.resolve({ ok: false, cancelled: true });
    return applyDetailed(data).then(function (r) {
      if (r && r.ok) return { ok: true, info: info };
      return r;
    });
  }

  function handleBackupObject(data) {
    if (isFullBackup(data) || isEncryptedBackup(data)) return confirmAndApply(data);
    return Promise.resolve({ ok: false, error: 'not a keyring-backup file' });
  }

  /* ---------- popup Backup page: encrypted download + in-window import ---------- */

  function readFileText(file) {
    if (file && typeof file.text === 'function') return file.text();
    return new Promise(function (resolve, reject) {
      try {
        var fr = new FileReader();
        fr.onload = function () { resolve(String(fr.result || '')); };
        fr.onerror = function () { reject(new Error('could not read file')); };
        fr.readAsText(file);
      } catch (e) { reject(e); }
    });
  }

  function findImportLink(box) {
    var anchors = box.querySelectorAll('a');
    for (var i = 0; i < anchors.length; i++) {
      var href = anchors[i].getAttribute('href') || '';
      if (/(^|\/)import\.html(?:[?#]|$)/.test(href)) return anchors[i];
    }
    return null;
  }

  function mountPopupImportUI(box) {
    var link = findImportLink(box);
    if (!link || link.getAttribute('data-kr-fb-import') === '1') return;
    link.setAttribute('data-kr-fb-import', '1');
    link.setAttribute('role', 'button');
    link.removeAttribute('target');
    link.setAttribute('title', i18nMsg('import_backup', 'Import Backup'));

    var input = document.getElementById('kr-fb-import-file');
    if (!input) {
      input = document.createElement('input');
      input.type = 'file';
      input.id = 'kr-fb-import-file';
      input.accept = '.json,application/json,text/plain';
      input.style.display = 'none';
      input.setAttribute('aria-hidden', 'true');
      document.body.appendChild(input);
    }

    var status = document.getElementById('kr-fb-import-state');
    if (!status) {
      status = document.createElement('div');
      status.id = 'kr-fb-import-state';
      status.className = 'kr-fb-status';
      status.setAttribute('role', 'status');
      status.setAttribute('aria-live', 'polite');
      if (link.parentNode) link.parentNode.insertBefore(status, link.nextSibling);
    }

    function setStatus(text, kind) {
      status.textContent = text || '';
      status.className = 'kr-fb-status' + (kind ? ' ' + kind : '');
    }

    link.addEventListener('click', function (ev) {
      ev.preventDefault();
      ev.stopPropagation();
      try { input.value = ''; } catch (e) {}
      try { input.click(); } catch (e) {}
    }, true);

    input.addEventListener('change', function () {
      var file = input.files && input.files[0];
      try { input.value = ''; } catch (e) {}
      if (!file) return;
      setStatus(i18nMsg('backup_restore_reading', 'Reading backup\u2026'));
      readFileText(file).then(function (text) {
        var data;
        try {
          data = JSON.parse(String(text || ''));
        } catch (e) {
          setStatus(i18nMsg('backup_restore_invalid', 'This file is not a valid backup.'), 'bad');
          return;
        }
        if (!isFullBackup(data) && !isEncryptedBackup(data)) {
          setStatus(i18nMsg('backup_restore_invalid', 'This file is not a valid backup.'), 'bad');
          return;
        }
        return confirmAndApply(data).then(function (res) {
          if (!res || res.cancelled) { setStatus(''); return; }
          if (!res.ok) {
            setStatus((res && res.error) || i18nMsg('backup_restore_failed', 'Restore failed.'), 'bad');
            return;
          }
          var info = res.info || describe(data);
          var msg = i18nMsg('backup_restore_done', 'Backup restored') +
            ': ' + info.entries + ' ' + i18nMsg('backup_restore_codes', 'codes') +
            ', ' + info.passkeys + ' ' + i18nMsg('backup_restore_passkeys', 'passkeys');
          try { globalThis.__keyringLastRestoreResult = { ok: true, info: info }; } catch (e) {}
          setStatus(msg, 'ok');
          try { document.dispatchEvent(new CustomEvent('keyring-backup-restored', { detail: { info: info } })); } catch (e) {}
          setTimeout(function () {
            try {
              if (globalThis.__keyringNoPopupReload) return;
              location.reload();
            } catch (e) {}
          }, 900);
        });
      }).then(null, function (e) {
        setStatus(String((e && e.message) || e) || i18nMsg('backup_restore_failed', 'Restore failed.'), 'bad');
      });
    });
  }

  function mountPopupBackupUI() {
    if (typeof document === 'undefined') return;
    var box = document.getElementById('infoContent');
    if (!box) return;
    var links = box.querySelectorAll('a[download]');
    var importLink = findImportLink(box);
    if (!links.length && !importLink) return;
    /* Legacy builds rendered a second "password-protected" link that exported
       the same unencrypted snapshot. Hide it; the password box below replaces it. */
    for (var i = 1; i < links.length; i++) links[i].style.display = 'none';
    try { mountPopupImportUI(box); } catch (e) {}
    if (document.getElementById('kr-fb-enc-box')) return;

    var wrap = document.createElement('div');
    wrap.id = 'kr-fb-enc-box';
    wrap.className = 'kr-fb-box';

    var title = document.createElement('div');
    title.className = 'kr-fb-box-title';
    title.textContent = i18nMsg('backup_encrypt_title', 'Password-protected backup');
    wrap.appendChild(title);

    var info = document.createElement('div');
    info.className = 'kr-fb-box-info';
    info.textContent = i18nMsg('backup_encrypt_info', 'Optional: encrypt the backup file with a password. You will need the same password to restore it.');
    wrap.appendChild(info);

    var pw = document.createElement('input');
    pw.type = 'password';
    pw.id = 'kr-fb-enc-pw';
    pw.className = 'kr-fb-input';
    pw.autocomplete = 'new-password';
    pw.placeholder = i18nMsg('backup_encrypt_password', 'Password');
    pw.setAttribute('aria-label', pw.placeholder);
    pw.setAttribute('spellcheck', 'false');
    wrap.appendChild(pw);

    var pw2 = document.createElement('input');
    pw2.type = 'password';
    pw2.id = 'kr-fb-enc-pw2';
    pw2.className = 'kr-fb-input';
    pw2.autocomplete = 'new-password';
    pw2.placeholder = i18nMsg('backup_encrypt_confirm', 'Confirm password');
    pw2.setAttribute('aria-label', pw2.placeholder);
    pw2.setAttribute('spellcheck', 'false');
    wrap.appendChild(pw2);

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.id = 'kr-fb-enc-download';
    btn.className = 'button kr-fb-btn';
    btn.textContent = i18nMsg('download_enc_backup', 'Download Password-Protected Backup');
    wrap.appendChild(btn);

    var status = document.createElement('div');
    status.id = 'kr-fb-enc-state';
    status.className = 'kr-fb-status';
    status.setAttribute('role', 'status');
    status.setAttribute('aria-live', 'polite');
    wrap.appendChild(status);

    function setStatus(text, kind) {
      status.textContent = text || '';
      status.className = 'kr-fb-status' + (kind ? ' ' + kind : '');
    }
    function fail(text) { setStatus(text, 'bad'); }
    pw.addEventListener('input', function () { setStatus(''); });
    pw2.addEventListener('input', function () { setStatus(''); });
    btn.addEventListener('click', function () {
      var a = pw.value;
      var b = pw2.value;
      if (!a || a.length < ENC_MIN_PASSWORD) {
        fail(i18nMsg('backup_encrypt_too_short', 'Password must be at least 6 characters.'));
        pw.focus();
        return;
      }
      if (a !== b) {
        fail(i18nMsg('backup_encrypt_mismatch', 'Passwords do not match.'));
        pw2.focus();
        return;
      }
      btn.disabled = true;
      setStatus(i18nMsg('backup_encrypt_encrypting', 'Encrypting\u2026'));
      downloadEncryptedWithPassword(a).then(function (res) {
        btn.disabled = false;
        pw.value = '';
        pw2.value = '';
        setStatus(i18nMsg('backup_encrypt_saved', 'Encrypted backup saved') +
          (res && res.filename ? ': ' + res.filename : ''), 'ok');
      }, function (e) {
        btn.disabled = false;
        fail(String((e && e.message) || e));
      });
    });

    box.appendChild(wrap);
  }

  function installPopupBackupObserver() {
    if (typeof document === 'undefined' || typeof MutationObserver === 'undefined') return;
    var path = '';
    try { path = String((typeof location !== 'undefined' && location.pathname) || ''); } catch (e) {}
    if (!/\/popup\.html$/.test(path)) return;
    var scheduled = false;
    function scan() {
      scheduled = false;
      try { mountPopupBackupUI(); } catch (e) {}
    }
    function schedule() {
      if (scheduled) return;
      scheduled = true;
      setTimeout(scan, 0);
    }
    function start() {
      try { mountPopupBackupUI(); } catch (e) {}
      try {
        var mo = new MutationObserver(schedule);
        mo.observe(document.documentElement, { childList: true, subtree: true });
      } catch (e) {}
      setTimeout(scan, 300);
    }
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', start, { once: true });
    } else {
      start();
    }
  }

  /* Some older exports stored the UI scale as a fraction (1 = 100%, 0.8 = 80%)
     instead of a percentage (100 = 100%).  Restoring such a backup used to make
     the popup render at 1% scale ("tiny square").  Normalize every value to a
     sane percentage before it is applied. */
  function normalizeZoom(value) {
    var n = Number(value);
    if (!isFinite(n) || n <= 0) return 100;
    if (n <= 2) n = n * 100;
    n = Math.round(n);
    if (n < 20) n = 20;
    if (n > 200) n = 200;
    return n;
  }

  /* Keep the synchronous export link in the popup fresh while the popup is open. */
  try {
    var st = (typeof chrome !== 'undefined' && chrome.storage) ||
      (typeof browser !== 'undefined' && browser.storage);
    if (st && st.onChanged && st.onChanged.addListener) {
      st.onChanged.addListener(function (changes, areaName) {
        if (!cache || (areaName !== 'sync' && areaName !== 'local')) return;
        var target = cache[areaName];
        if (!target) return;
        Object.keys(changes || {}).forEach(function (k) {
          if (Object.prototype.hasOwnProperty.call(SKIP, k)) return;
          var c = changes[k];
          if (!c) return;
          if (Object.prototype.hasOwnProperty.call(c, 'newValue')) target[k] = c.newValue;
          else delete target[k];
        });
      });
    }
  } catch (e) {}

  var api = {
    format: FORMAT,
    version: VERSION,
    ready: ready,
    collect: collect,
    apply: apply,
    applyDetailed: applyDetailed,
    applyJsonText: function (text) {
      var data;
      var raw = String(text || '');
      if (raw.length > MAX_JSON_CHARS) return Promise.resolve({ ok: false, error: 'backup file is too large' });
      try { data = JSON.parse(raw); } catch (e) {
        return Promise.resolve({ ok: false, error: 'invalid JSON' });
      }
      if (!isFullBackup(data)) {
        return Promise.resolve({ ok: false, error: 'not a keyring-backup file' });
      }
      return applyDetailed(data);
    },
    confirmAndApply: confirmAndApply,
    handleBackupObject: handleBackupObject,
    download: download,
    exportEncrypted: exportEncrypted,
    downloadEncryptedWithPassword: downloadEncryptedWithPassword,
    downloadEncryptedFlow: downloadEncryptedFlow,
    encryptPayload: encryptPayload,
    decryptEnvelope: decryptEnvelope,
    isEncryptedBackup: isEncryptedBackup,
    mountPopupBackupUI: mountPopupBackupUI,
    describe: describe,
    countEntries: countEntries,
    countPasskeys: countPasskeys,
    snapshotForExport: snapshotForExport,
    isFullBackup: isFullBackup,
    encryptedFormat: ENC_FORMAT,
    encryptedVersion: ENC_VERSION,
    kdfIterations: ENC_KDF_ITERATIONS,
    normalizeZoom: normalizeZoom
  };

  globalThis.__keyringFullBackup = api;
  try { globalThis.__keyringNormalizeZoom = normalizeZoom; } catch (e) {}
  try { ready(); } catch (e) {}
  try { installPopupBackupObserver(); } catch (e) {}
})();
