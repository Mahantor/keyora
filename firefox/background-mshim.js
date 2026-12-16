/* Firefox message-port guard.
 *
 * Firefox 157 delivers a runtime reply from whichever onMessage listener first
 * settles the port — and a listener that returns a Promise settles it even when
 * that Promise resolves to undefined. The legacy bundles (dist/background.js,
 * dist/google-totp-background.js) are async listeners, so they registered later
 * and stole every passkey* reply: the router logged its answer while the sender
 * received nothing, which made every ceremony fall back silently.
 *
 * Load this first. It wraps listeners registered after it so they step aside
 * for passkey* messages; the passkey router marks itself exempt.
 */
(function () {
  var om = chrome.runtime.onMessage;
  var orig = om.addListener;
  function exempt(fn) {
    return !!(fn && (fn.__authPkOwn || fn === globalThis.__authPkRouter));
  }
  function wrap(fn) {
    if (exempt(fn)) return fn;
    return function (msg, sender, respond) {
      var action = (msg && typeof msg.action === 'string') ? msg.action : '';
      if (action.indexOf('passkey') === 0) return undefined;
      return fn(msg, sender, respond);
    };
  }
  try {
    om.addListener = function (fn) { return orig.call(om, wrap(fn)); };
    globalThis.__authPkShim = (om.addListener === orig) ? 'readonly' : 'installed';
  } catch (e) {
    globalThis.__authPkShim = 'readonly:' + String((e && e.message) || e);
  }
})();
