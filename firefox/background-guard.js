/* Background crash guard — must be the FIRST background script.
 *
 * Firefox MV3 gives background.scripts NO importScripts (verified on 157:
 * "importScripts is not defined"), so the files can only be listed in the
 * manifest. It also runs them in a worker-flavoured context: an uncaught
 * error or rejected promise that escapes after start-up destroys the whole
 * background context, and every onMessage listener with it. The passkey
 * relay then gets no answer to `passkeySettings`, tells the MAIN-world
 * interceptor to fall back, and the user sees "nothing happens" on save.
 *
 * So: record the offender (view/diag.html shows it), and keep the context
 * alive by marking the error handled.
 */
'use strict';

(function () {
  var KEY = 'AuthPasskeyBgFatal';
  var seen = [];

  function remember(where, detail) {
    var line = where + ': ' + detail;
    seen.push(line);
    if (seen.length > 12) seen.shift();
    try {
      var o = {};
      o[KEY] = line;
      chrome.storage.local.set(o);
      var l = {};
      l[KEY + 'List'] = seen;
      chrome.storage.local.set(l);
    } catch (e) {}
    try { console.error('[Auth-BG] ' + line); } catch (e2) {}
  }

  function detailOf(ev) {
    if (!ev) return 'unknown';
    if (ev.reason) {
      return String((ev.reason.stack || ev.reason.message) || ev.reason).slice(0, 500);
    }
    return String(ev.message || ev.type || 'error') +
      ' @ ' + (ev.filename || '?') + ':' + (ev.lineno || '?') + ':' + (ev.colno || '?');
  }

  self.addEventListener('error', function (ev) {
    remember('uncaught', detailOf(ev));
    if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
    return true;
  }, true);

  self.addEventListener('unhandledrejection', function (ev) {
    remember('rejection', detailOf(ev));
    if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
    return true;
  }, true);

  self.onerror = function (msg, file, line, col) {
    remember('onerror', String(msg) + ' @ ' + file + ':' + line + ':' + col);
    return true; // handled: keep the background context alive
  };
  self.onunhandledrejection = function (ev) {
    remember('onrejection', detailOf(ev));
    if (ev && typeof ev.preventDefault === 'function') ev.preventDefault();
    return true;
  };
})();
