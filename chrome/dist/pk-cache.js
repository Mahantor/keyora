/* Passkey cache for the code backup.
 *
 * accounts/exportData is built by a synchronous getter, so the file export
 * cannot read chrome.storage.local at the moment it runs. This keeps the two
 * passkey keys in memory, refreshed whenever they change, so the patched
 * getExport() can fold them into the same backup file the codes live in.
 */

(function () {
  'use strict';

  var KEYS = ['AuthPasskeys', 'AuthPasskeySettings'];

  function load() {
    try {
      chrome.storage.local.get(KEYS, function (v) {
        if (chrome.runtime.lastError) return;
        var list = v && v.AuthPasskeys;
        globalThis.__keyringPk = Array.isArray(list) ? list : [];
        globalThis.__keyringPkSettings = (v && v.AuthPasskeySettings) || null;
      });
    } catch (e) {
      globalThis.__keyringPk = globalThis.__keyringPk || [];
    }
  }

  load();

  try {
    chrome.storage.onChanged.addListener(function (changes, area) {
      if (area !== 'local') return;
      if (changes.AuthPasskeys || changes.AuthPasskeySettings) load();
    });
  } catch (e) { /* the one read is enough to start with */ }
})();
