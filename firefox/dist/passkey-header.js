/* Adds a Passkeys entry point to the main popup header (works with the
 * compiled Vue UI).
 *
 * The popup normally already exposes passkeys as a tab inside #codes
 * (dist/passkey-list.js builds #passkey-section > .pk-tabs). Injecting a
 * second header button on top of that pushed the header past the 320px
 * popup width and truncated the "Authenticator" wordmark to "Authentic".
 * The header button is therefore a *fallback*: it is only added when the
 * tab row never shows up (for example if the compiled list failed to
 * mount), and we give the list a grace period to appear first.
 */
(function () {
  'use strict';
  if (globalThis.AuthPasskeyHeader) return;
  globalThis.AuthPasskeyHeader = true;

  var SVG = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="color:inherit"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>';

  // 100 ms ticks; the list mounts long before this elapses.
  var GRACE = 40;
  var GIVE_UP = 300;

  function openManager() {
    // Prefer the in-popup Passkeys tab (no new window). Fall back to the
    // full manager page only if the popup list is not present.
    try {
      var sec = document.getElementById('passkey-section');
      if (sec && globalThis.AuthPasskeyList && typeof globalThis.AuthPasskeyList.showTab === 'function') {
        globalThis.AuthPasskeyList.showTab('passkeys');
        try { sec.scrollIntoView({ block: 'nearest' }); } catch (e) {}
        return;
      }
    } catch (e) {}
    var url = null;
    try { url = chrome.runtime.getURL('view/passkeys.html'); } catch (e2) { return; }
    try {
      if (chrome.tabs && chrome.tabs.create) { chrome.tabs.create({ url: url }); return; }
    } catch (e3) {}
    try { window.open(url, '_blank'); } catch (e4) {}
  }

  // The popup's own Passkeys tab. When this exists the header button is
  // redundant, so we must not add it.
  function hasTabRow() {
    try {
      if (document.getElementById('passkey-section')) return true;
      if (document.querySelector('#codes .pk-tabs')) return true;
      if (document.querySelector('.pk-tab')) return true;
    } catch (e) {}
    return false;
  }

  function mount() {
    if (document.getElementById('i-passkey')) return true;
    var bar = document.querySelector('.header > div');
    if (!bar) return false;
    var btn = document.createElement('div');
    btn.className = 'icon';
    btn.id = 'i-passkey';
    btn.title = 'Passkeys';
    btn.setAttribute('role', 'button');
    btn.setAttribute('tabindex', '0');
    btn.innerHTML = SVG;
    btn.addEventListener('click', function (e) { e.preventDefault(); e.stopPropagation(); openManager(); });
    btn.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openManager(); }
    });
    bar.insertBefore(btn, bar.firstChild);
    return true;
  }

  var tries = 0;
  var observer = null;

  function retire() {
    if (timer) clearInterval(timer);
    if (observer) { try { observer.disconnect(); } catch (e) {} observer = null; }
  }

  var timer = setInterval(function () {
    tries++;
    try {
      // The tab row wins: stop watching, never add a header button.
      if (hasTabRow()) { retire(); return; }
      if (tries > GRACE && mount()) { retire(); return; }
    } catch (e) {}
    if (tries > GIVE_UP) retire();
  }, 100);

  try {
    observer = new MutationObserver(function () {
      try {
        if (hasTabRow()) { retire(); return; }
        if (tries > GRACE) { if (mount()) retire(); }
      } catch (e) {}
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });
  } catch (e) {}
})();
