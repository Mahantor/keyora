/* Whole-vault backup UI for view/passkeys.html.
 *
 * Uses dist/full-backup.js (loaded before this script) so this page, the
 * popup Backup page and the Import Backup page all read and write the same
 * keyring-backup file: every one-time code, every passkey and all settings.
 */

(function () {
  'use strict';

  var FB = globalThis.__keyringFullBackup;
  if (!FB) return;

  /* Test seam and compatibility with the previous module. */
  window.__keyringBackup = {
    format: FB.format,
    collect: FB.collect,
    apply: FB.apply,
    applyDetailed: FB.applyDetailed,
    isFullBackup: FB.isFullBackup,
    isEncryptedBackup: FB.isEncryptedBackup
  };

  function status(text, bad) {
    var el = document.getElementById('bk-all-state');
    if (!el) return;
    el.textContent = text;
    el.style.color = bad ? '#f0616d' : '';
  }

  function plural(n, word) {
    return n + ' ' + word + (n === 1 ? '' : 's');
  }

  function exportAll() {
    status('Collecting\u2026');
    FB.download().then(function (res) {
      var p = res.payload;
      status('Saved ' + plural(p.counts.entries, 'code') + ', ' +
        plural(p.counts.passkeys, 'passkey') + ' and all settings \u2014 ' + res.filename);
    }).catch(function (e) {
      status('Backup failed: ' + ((e && e.message) || e), true);
    });
  }

  function exportEncryptedAll() {
    status('Collecting\u2026');
    FB.downloadEncryptedFlow().then(function (res) {
      if (!res || res.ok === false) {
        if (res && res.cancelled) {
          status('Backup cancelled.');
        } else {
          status('Backup failed: ' + ((res && res.error) || 'unknown error'), true);
        }
        return;
      }
      var p = res.payload;
      status('Saved password-protected backup with ' + plural(p.counts.entries, 'code') + ', ' +
        plural(p.counts.passkeys, 'passkey') + ' and all settings \u2014 ' + res.filename);
    }).catch(function (e) {
      status('Backup failed: ' + ((e && e.message) || e), true);
    });
  }

  var MAX_FILE_BYTES = 30 * 1024 * 1024; /* refuse absurd files before reading them */

  function importAll(file) {
    if (file && typeof file.size === 'number' && file.size > MAX_FILE_BYTES) {
      status('That backup file is too large.', true);
      return;
    }
    var reader = new FileReader();
    reader.onerror = function () { status('Could not read that file.', true); };
    reader.onload = function () {
      var data;
      try {
        data = JSON.parse(String(reader.result));
      } catch (e) {
        status('That file is not valid JSON.', true);
        return;
      }
      if (!FB.isFullBackup(data) && !FB.isEncryptedBackup(data)) {
        status('That is not a ' + FB.format + ' file.', true);
        return;
      }
      status('Reading backup\u2026');
      FB.confirmAndApply(data).then(function (r) {
        if (r && r.ok) {
          var info = r.info || FB.describe(data);
          status('Restored ' + plural(info.entries, 'code') + ', ' +
            plural(info.passkeys, 'passkey') + ' and all settings. Reopen the popup to see them.');
        } else if (r && r.cancelled) {
          status('Restore cancelled.');
        } else {
          status('Restore failed: ' + ((r && r.error) || 'unknown error'), true);
        }
      }).catch(function (e) {
        status('Restore failed: ' + ((e && e.message) || e), true);
      });
    };
    reader.readAsText(file);
  }

  function mount() {
    var row = document.querySelector('.pk-backup');
    if (!row || document.getElementById('bk-all')) return;

    var wrap = document.createElement('div');
    wrap.className = 'pk-backup';
    wrap.id = 'bk-all';
    wrap.style.marginTop = '8px';

    var exp = document.createElement('button');
    exp.type = 'button';
    exp.className = 'pk-btn';
    exp.id = 'bk-all-export';
    exp.textContent = 'Back up everything\u2026';
    exp.title = 'One file with all one-time codes, passkeys and settings';

    var expEnc = document.createElement('button');
    expEnc.type = 'button';
    expEnc.className = 'pk-btn';
    expEnc.id = 'bk-all-export-enc';
    expEnc.textContent = 'Encrypted backup\u2026';
    expEnc.title = 'One password-protected file with all one-time codes, passkeys and settings';

    var imp = document.createElement('button');
    imp.type = 'button';
    imp.className = 'pk-btn';
    imp.id = 'bk-all-import';
    imp.textContent = 'Restore everything\u2026';
    imp.title = 'Restore all one-time codes, passkeys and settings from a backup file';

    var file = document.createElement('input');
    file.type = 'file';
    file.accept = 'application/json,.json';
    file.id = 'bk-all-file';
    file.className = 'hidden';

    var state = document.createElement('span');
    state.className = 'pk-backup-state';
    state.id = 'bk-all-state';
    state.setAttribute('role', 'status');
    state.setAttribute('aria-live', 'polite');

    exp.addEventListener('click', exportAll);
    expEnc.addEventListener('click', exportEncryptedAll);
    imp.addEventListener('click', function () { file.click(); });
    file.addEventListener('change', function () {
      if (file.files && file.files[0]) importAll(file.files[0]);
      file.value = '';
    });

    wrap.appendChild(exp);
    wrap.appendChild(expEnc);
    wrap.appendChild(imp);
    wrap.appendChild(file);
    wrap.appendChild(state);
    row.parentNode.insertBefore(wrap, row.nextSibling);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mount, { once: true });
  } else {
    mount();
  }
})();
