/* Authenticator Passkey — ISOLATED relay (thin, Proton-style).
 *
 * The MAIN-world interceptor (webauthn.js) talks to this relay via
 * window.postMessage (same-document). This relay forwards to the
 * background service via chrome.runtime and routes answers back.
 * It has no crypto, no validation beyond origin sanity — validation
 * lives in the background (senderOrigin/validReq).
 */
(function () {
  'use strict';
  if (globalThis.AuthPasskeyRelay) return;
  globalThis.AuthPasskeyRelay = true;

  // Presence marker in the SHARED DOM, for diagnostics only: it proves this
  // relay was injected (host permission granted). It cannot prove anything
  // about the page realm, because documentElement is shared by both worlds.
  try {
    var markRelay = function () {
      try { document.documentElement.dataset.authpkRelay = '1'; } catch (e) {}
    };
    if (document.documentElement) markRelay();
    else document.addEventListener('DOMContentLoaded', markRelay, { once: true });
  } catch (e) {}

  function sameOrigin(ev) {
    // NOTE: ev.source === window is unreliable here: the MAIN-world page
    // and this ISOLATED relay live in different JS realms, and Firefox
    // Xray wrappers can break the identity check. The 'auth-pk' namespace
    // plus origin check is sufficient (same fix Proton applies: they never
    // gate on ev.source identity across realms).
    try {
      if (ev.origin && ev.origin !== window.location.origin) return false;
      return true;
    } catch (e) { return false; }
  }
  function msg(action, body) {
    return new Promise(function (res) {
      try {
        chrome.runtime.sendMessage(Object.assign({ action: action }, body || {}), function (r) {
          res(chrome.runtime.lastError ? null : r);
        });
      } catch (e) { res(null); }
    });
  }
  function reply(token, kind, body) {
    try {
      window.postMessage({ source: 'auth-pk-resp', token: token, kind: kind, body: body || {} }, '*');
    } catch (e) {}
  }

  /* Fallback policy cache. 'auto' (default) hands the ceremony to the
   * browser when we cannot answer; 'exclusive' never auto-forwards — only
   * an explicit "Continue in browser" (reason:'user') or a site the user
   * disabled (reason:'disabled') may reach the browser/other extensions.
   * Kept here so `ping` can answer BEFORE the first settings round-trip. */
  var cachedPolicy = 'auto';
  function autoBlock(reason) {
    if (cachedPolicy === 'exclusive') return { error: 'NotAllowedError', reason: reason || 'auto' };
    return { fallback: true, reason: reason || 'auto' };
  }
  function noteSettings(s) {
    if (s && (s.policy === 'auto' || s.policy === 'exclusive')) cachedPolicy = s.policy;
  }
  try {
    msg('passkeySettings', { url: location.href }).then(noteSettings);
    chrome.storage.onChanged.addListener(function (changes, area) {
      if (area === 'local' && changes && changes.AuthPasskeySettings) {
        var nv = changes.AuthPasskeySettings.newValue;
        if (nv && nv.fallbackPolicy) cachedPolicy = (nv.fallbackPolicy === 'exclusive') ? 'exclusive' : 'auto';
      }
    });
  } catch (e) {}

  // Inject webauthn.js as a classic <script> tag UNCONDITIONALLY, in
  // addition to the static/dynamic world:"MAIN" entry.
  // WHY not gated on the dataset.authpkMain marker: documentElement is
  // SHARED by both realms, so a world:"MAIN" entry the browser silently
  // ran in the ISOLATED world still sets the marker while the PAGE realm
  // stays unpatched — the exact silent failure mode. The tag always lands
  // in the page realm, and webauthn.js is idempotent per realm
  // (window.__authPkMain), so running it twice is a no-op.
  var mainInjectTries = 0;
  function injectMainScript() {
    try {
      var mount = document.head || document.documentElement;
      if (!mount) {
        if (mainInjectTries++ < 100) setTimeout(injectMainScript, 50);
        return;
      }
      var s = document.createElement('script');
      s.src = chrome.runtime.getURL('webauthn.js');
      s.async = false;
      s.setAttribute('data-authpk-main', '1');
      mount.appendChild(s);
      s.onload = function () { try { s.remove(); } catch (e) {} };
      s.onerror = function () { try { s.remove(); } catch (e) {} };
    } catch (e) {}
  }
  try { injectMainScript(); } catch (e) {}

  /* ---------- inline autofill picker for conditional ceremonies ----------
   * Conditional mediation has no browser dialog an extension can reuse,
   * so the credential list is rendered here, anchored to the input the
   * site marked with autocomplete="... webauthn". Selecting a row sends
   * passkeyInlinePick, which settles the pending conditional ceremony in
   * the background; that answer travels back through the ORIGINAL
   * passkeyConditional reply below.
   */
  var cond = null; // { token, items, rpId }

  // The rpId the SITE asked for. Google serves sign-in from
  // accounts.google.com but starts the ceremony with rpId "google.com";
  // matching on location.hostname made every stored key invisible.
  function ceremonyRpId(p) {
    try {
      var r = p && p.publicKey && p.publicKey.rpId;
      if (typeof r === 'string' && r) return r;
    } catch (e) {}
    // Do NOT fall back to the hostname: the spec default is the origin's
    // effective domain, and the background resolves it from the host we send
    // (a Google credential lives under google.com, not accounts.google.com).
    return '';
  }
  var ui = null;   // { host, box }

  function isWebauthnInput(el) {
    try {
      if (!el || el.tagName !== 'INPUT' || el.disabled || el.readOnly) return false;
      var parts = String(el.getAttribute('autocomplete') || '').toLowerCase().split(/\s+/);
      return parts.indexOf('webauthn') >= 0;
    } catch (e) { return false; }
  }
  function findWebauthnInput() {
    try {
      var els = document.querySelectorAll('input[autocomplete]');
      for (var i = 0; i < els.length; i++) {
        if (isWebauthnInput(els[i])) return els[i];
      }
    } catch (e) {}
    return null;
  }
  // A claimed conditional ceremony must be REACHABLE.
  //  - a webauthn field is focused  -> anchor the picker to it (unchanged)
  //  - the page has such a field    -> wait for focus (ordinary autofill)
  //  - the page has NO such field   -> float the picker in the corner.
  // The last case is Google's "Use your passkey to confirm it's really you"
  // screen: no input, so the old code claimed the ceremony and displayed
  // nothing — no suggestion and no browser fallback.
  function surface() {
    var ae = document.activeElement;
    if (isWebauthnInput(ae)) { showUi(ae); return; }
    if (findWebauthnInput()) return;
    showUi(null);
  }
  function ensureUi() {
    try {
      if (ui && ui.host.isConnected) return ui;
      var old = document.getElementById('authpk-inline');
      if (old) old.remove();
      var host = document.createElement('div');
      host.id = 'authpk-inline';
      // Same stacking-context rule as openEmbed(): without it the picker is
      // painted under the site's own scrim. .box re-enables pointer events.
      host.style.cssText =
        'all:initial;position:fixed;inset:0;z-index:2147483647;pointer-events:none';
      var root = host.attachShadow({ mode: 'closed' });
        /* Keyora suggestion card: dark glass surface with a soft blue/teal
         * glow, a brand mark + account-choice subtitle, circular account
         * avatars, clear selected state and a compact keyboard footer.
         * Everything is scoped to this shadow root so the host page's CSS
         * (and CSP) cannot leak into it. */
        /* The shadow root cannot see the extension's @font-face, so the
         * bundled MiSans face is declared here too. The URL has to be absolute
         * (getURL) because @font-face inside a shadow root resolves against
         * the host page, not the extension. If the page's CSP blocks it the
         * stack below falls through to the system UI font. */
        root.innerHTML = '<style>' +
        '@font-face{font-family:"MiSans";' +
        'src:url("' + chrome.runtime.getURL('fonts/MiSans.woff2') + '") format("woff2");' +
        'font-weight:100 900;font-style:normal;font-display:swap}' +
        '.box,.box *{box-sizing:border-box}' +
        '.box{position:fixed;top:14px;right:14px;left:auto;z-index:2147483646;' +
        'pointer-events:auto;width:min(372px,calc(100vw - 28px));' +
        'max-height:min(460px,calc(100vh - 28px));display:none;flex-direction:column;' +
        'box-sizing:border-box;overflow:hidden;' +
        'font-family:"MiSans",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;' +
        'font-size:13px;line-height:1.35;text-align:left;direction:ltr;color:#eef3fb;' +
        'background:radial-gradient(120% 95% at 0% 0%,rgba(78,134,255,.20),transparent 56%),' +
        'radial-gradient(95% 80% at 100% 100%,rgba(60,205,193,.12),transparent 62%),' +
        'linear-gradient(160deg,rgba(24,32,47,.97),rgba(12,17,27,.985));' +
        'border:1px solid rgba(148,163,184,.20);border-radius:18px;' +
        'box-shadow:inset 0 1px 0 rgba(255,255,255,.08),0 24px 60px -18px rgba(0,0,0,.75),0 8px 24px -8px rgba(0,0,0,.55);' +
        'backdrop-filter:blur(18px) saturate(1.25);-webkit-backdrop-filter:blur(18px) saturate(1.25);' +
        'animation:pkIn .2s cubic-bezier(.22,1,.36,1)}' +
        '@keyframes pkIn{from{opacity:0;transform:translateY(-8px) scale(.98)}' +
        'to{opacity:1;transform:none}}' +
        '.box.open{display:flex}' +
        '.hd{display:flex;align-items:center;gap:11px;padding:13px 14px 12px;flex:none;' +
        'border-bottom:1px solid rgba(148,163,184,.12)}' +
        '.mark{width:34px;height:34px;border-radius:11px;flex:none;display:grid;place-items:center;' +
        'background:linear-gradient(140deg,#3b6cf6,#2ab5ad);' +
        'box-shadow:inset 0 1px 0 rgba(255,255,255,.32),0 6px 16px -4px rgba(59,108,246,.6)}' +
        '.mark svg{width:22px;height:22px;display:block}' +
        '.hcol{min-width:0;display:flex;flex-direction:column;gap:1px}' +
        '.ht{font-size:14px;font-weight:700;letter-spacing:-.01em;color:#f4f7fc;line-height:1.2}' +
        '.hs{font-size:11px;font-weight:500;color:#94a3b8;line-height:1.25}' +
        '.hh{margin-left:auto;display:flex;align-items:center;gap:6px;max-width:142px;' +
        'padding:4px 9px;border-radius:999px;border:1px solid rgba(148,163,184,.16);' +
        'background:rgba(148,163,184,.08);font-size:10.5px;font-weight:600;color:#a9b7ca;' +
        'white-space:nowrap;overflow:hidden}' +
        '.hh::before{content:"";width:6px;height:6px;border-radius:50%;flex:none;' +
        'background:#3ddc97;box-shadow:0 0 0 2px rgba(61,220,151,.16)}' +
        '.hh span{overflow:hidden;text-overflow:ellipsis}' +
        '.lst{padding:7px 8px 8px;overflow:auto;flex:1 1 auto;overscroll-behavior:contain;' +
        'scrollbar-width:thin;scrollbar-color:rgba(148,163,184,.32) transparent}' +
        '.lst::-webkit-scrollbar{width:8px}' +
        '.lst::-webkit-scrollbar-track{background:transparent}' +
        '.lst::-webkit-scrollbar-thumb{background:rgba(148,163,184,.28);border-radius:999px;' +
        'border:2px solid transparent;background-clip:content-box}' +
        '.lst::-webkit-scrollbar-thumb:hover{background:rgba(148,163,184,.45);' +
        'border:2px solid transparent;background-clip:content-box}' +
        '.row{display:flex;align-items:center;gap:11px;padding:8px 9px;border-radius:12px;' +
        'border:1px solid transparent;cursor:pointer;outline:none;position:relative;' +
        'transition:background .14s ease,border-color .14s ease,transform .14s ease}' +
        '.row + .row{margin-top:2px}' +
        '.row:hover{background:rgba(148,163,184,.10);border-color:rgba(148,163,184,.14)}' +
        '.row.sel{background:linear-gradient(90deg,rgba(76,141,255,.22),rgba(76,141,255,.08));' +
        'border-color:rgba(110,168,255,.34);box-shadow:inset 2px 0 0 #6ea8ff}' +
        '.row:active{transform:scale(.995)}' +
        '.row:focus-visible{border-color:rgba(110,168,255,.55);box-shadow:0 0 0 2px rgba(76,141,255,.22)}' +
        '.av{width:38px;height:38px;border-radius:50%;flex:none;display:grid;place-items:center;' +
        'font-size:14px;font-weight:700;color:#fff;letter-spacing:.01em;' +
        'box-shadow:inset 0 1px 0 rgba(255,255,255,.34),0 4px 10px -2px rgba(0,0,0,.35);' +
        'border:1.5px solid rgba(255,255,255,.14)}' +
        '.meta{min-width:0;flex:1;display:flex;flex-direction:column;gap:2px}' +
        '.t{font-size:13.5px;font-weight:650;line-height:1.25;color:#f2f6fc;white-space:nowrap;' +
        'overflow:hidden;text-overflow:ellipsis}' +
        '.u{font-size:11.5px;font-weight:500;line-height:1.3;color:#93a2b7;white-space:nowrap;' +
        'overflow:hidden;text-overflow:ellipsis}' +
        '.u.hide{display:none}' +
        '.chev{width:16px;height:16px;flex:none;color:#8fa0b6;opacity:.5;' +
        'transition:opacity .14s ease,transform .14s ease,color .14s ease}' +
        '.row:hover .chev,.row.sel .chev{opacity:.95;color:#8db8ff;transform:translateX(2px)}' +
        '.empty{padding:22px 16px 18px;text-align:center;display:flex;flex-direction:column;align-items:center;gap:6px}' +
        '.empty-ico{width:46px;height:46px;border-radius:50%;display:grid;place-items:center;margin-bottom:4px;' +
        'background:rgba(76,141,255,.14);border:1px solid rgba(110,168,255,.25);color:#7fb1ff}' +
        '.empty-ico svg{width:22px;height:22px}' +
        '.empty-title{font-size:13.5px;font-weight:700;color:#eef3fb}' +
        '.empty .msg{font-size:11.5px;line-height:1.5;color:#93a2b7;margin:0 0 8px;max-width:250px}' +
        '.go{width:100%;padding:10px 14px;border-radius:11px;border:none;cursor:pointer;font:inherit;' +
        'font-size:12.5px;font-weight:700;color:#fff;' +
        'background:linear-gradient(135deg,#4c8dff,#356ef0);' +
        'box-shadow:inset 0 1px 0 rgba(255,255,255,.22),0 8px 18px -6px rgba(76,141,255,.55);' +
        'transition:filter .14s ease,transform .14s ease}' +
        '.go:hover{filter:brightness(1.08)}' +
        '.go:active{transform:translateY(1px)}' +
        '.ft{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 14px 9px;' +
        'border-top:1px solid rgba(148,163,184,.10);font-size:10.5px;color:#7f8ea3;flex:none;' +
        'background:rgba(8,12,20,.25)}' +
        '.ft-l{display:flex;align-items:center;gap:5px;font-weight:600;letter-spacing:.01em;color:#93a2b7}' +
        '.ft-l svg{width:12px;height:12px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}' +
        '.ft-k{display:flex;align-items:center;gap:4px;white-space:nowrap}' +
        '.box.is-empty .ft-k{display:none}' +
        'kbd{display:inline-grid;place-items:center;min-width:16px;height:16px;padding:0 4px;border-radius:4px;' +
        'font:inherit;font-size:9.5px;font-weight:700;color:#a9b7ca;background:rgba(148,163,184,.12);' +
        'border:1px solid rgba(148,163,184,.16)}' +
        '@media(prefers-reduced-motion:reduce){.box{animation:none}.row,.chev,.go{transition:none}}' +
        '</style><div class="box" id="b" role="dialog" aria-label="Passkey suggestion">' +
        '<div class="hd"><span class="mark">' + MARK_SVG + '</span>' +
        '<span class="hcol"><span class="ht">Passkey</span><span class="hs" id="hs">Choose an account to continue</span></span>' +
        '<span class="hh"><span id="hh"></span></span></div>' +
        '<div class="lst" id="lst" role="listbox" aria-label="Saved passkeys"></div>' +
        '<div class="ft"><span class="ft-l">' + LOCK_SVG + 'Keyora Passkey</span>' +
        '<span class="ft-k"><kbd>&uarr;</kbd><kbd>&darr;</kbd><kbd>&#8629;</kbd></span></div></div>';
      (document.documentElement || document.body).appendChild(host);
      ui = { host: host, box: root.getElementById('b'), root: root,
        list: root.getElementById('lst'), hh: root.getElementById('hh'),
        hs: root.getElementById('hs') };
      // mousedown is suppressed so picking a row does not blur the field
      // (which would dismiss the list before the click lands).
      root.addEventListener('mousedown', function (ev) { ev.preventDefault(); }, true);
      root.addEventListener('click', function (ev) {
        var t = ev.target;
        var cont = t && t.closest ? t.closest('[data-act="continue"]') : null;
        if (cont) {
          ev.preventDefault(); ev.stopPropagation();
          continueBrowser();
          return;
        }
        var row = t && t.closest ? t.closest('.row') : null;
        if (row) {
          ev.preventDefault(); ev.stopPropagation();
          pickRow(Number(row.getAttribute('data-i')));
        }
      }, true);
      return ui;
    } catch (e) { return null; }
  }
  var KEY_SVG = '<svg viewBox="0 0 24 24"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>';
  /* Keyora mark: white disc, cyan arc and dark keyhole (matches the toolbar icon). */
  var MARK_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="8.6" fill="#f6f9ff"/>' +
    '<path d="M12 3.4a8.6 8.6 0 1 1-7.2 3.9" fill="none" stroke="#5fe3ff" stroke-width="2.2" stroke-linecap="round"/>' +
    '<circle cx="12" cy="10.3" r="2.15" fill="#1c2b58"/>' +
    '<path d="M12 11.5v4.3" fill="none" stroke="#1c2b58" stroke-width="2.2" stroke-linecap="round"/>' +
    '</svg>';
  var LOCK_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true">' +
    '<rect x="4" y="10.5" width="16" height="10" rx="3"/>' +
    '<path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/></svg>';
  var CHEV_SVG = '<svg class="chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
    'stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<path d="M9 6l6 6-6 6"/></svg>';
  var EMPTY_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" ' +
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<circle cx="8" cy="15" r="4"/><path d="M10.8 12.2L20 3m-3.5 3.5l2.6 2.6M14 9l1.8 1.8"/>' +
    '<path d="M3.5 3.5l17 17" opacity=".55"/></svg>';
  /* Deterministic, on-brand avatar tint per site. Deliberately NOT a favicon
   * fetch: asking a third party for the icon would leak the list of sites the
   * user signs in to. Eight curated hues rather than a free-running hue, so a
   * list still looks designed instead of confetti.
   *
   * The seed is djb2 (`h*33 ^ c`, then `% palette.length`). The first version
   * hashed `h*31 + c` mod 360 and THEN took `% 6`, which threw most of the
   * entropy away: "Nima — laptop" and "GitHub" landed on the same hue, so a
   * three-row list showed two identical avatars. Taking the modulus of the
   * full 32-bit hash spreads those two onto different hues. */
  /* Cool, muted hues only. The previous set carried a pink and a purple that
   * fought the single blue accent — on a dark card they read as leftovers from
   * the old lavender palette. Each pair is a shallow same-hue gradient, so a
   * tile still has depth without looking like a two-colour badge. */
  var AV_PALETTE = [['#4c8dff', '#3d78e0'], ['#3f9bd6', '#3287bd'], ['#2fb6a3', '#259b8b'],
    ['#35c48a', '#28a874'], ['#5f7ce0', '#4c67c6'], ['#7f8ea3', '#6b7a8f'],
    ['#d9a44b', '#c08f3c'], ['#c2685f', '#a9554d']];
  function avSeed(s) {
    var h = 5381;
    s = String(s || '');
    for (var i = 0; i < s.length; i++) h = (Math.imul(h, 33) ^ s.charCodeAt(i)) >>> 0;
    return h;
  }
  function avGradient(s) {
    var p = AV_PALETTE[avSeed(s) % AV_PALETTE.length];
    return 'linear-gradient(135deg,' + p[0] + ',' + p[1] + ')';
  }
  function avInitial(s) {
    s = String(s || '').trim();
    return s ? s.charAt(0).toUpperCase() : '?';
  }
  function renderRows() {
    if (!ui) return;
    var host = ui.list || ui.box;
    if (!cond.items.length) {
      // Exclusive-mode empty state: no automatic hand-off to the browser —
      // the user must click "Continue with browser" (reason:'user').
      if (ui.box) ui.box.classList.add('is-empty');
      if (ui.hs) ui.hs.textContent = 'No matching passkey';
      host.innerHTML =
        '<div class="empty"><div class="empty-ico">' + EMPTY_SVG + '</div>' +
        '<div class="empty-title">No passkey found</div>' +
        '<div class="msg">No passkey saved for this site.</div>' +
        '<button class="go" type="button" data-act="continue">Continue with browser</button></div>';
      return;
    }
    if (ui.box) ui.box.classList.remove('is-empty');
    if (ui.hs) ui.hs.textContent = 'Choose an account to continue';
    var html = '';
    for (var i = 0; i < cond.items.length; i++) {
      html += '<div class="row' + (i === cond.sel ? ' sel' : '') + '" data-i="' + i + '" role="option" aria-selected="' +
        (i === cond.sel ? 'true' : 'false') + '">' +
        '<div class="av" aria-hidden="true"></div><div class="meta"><div class="t"></div><div class="u"></div></div>' +
        CHEV_SVG + '</div>';
    }
    host.innerHTML = html;
    var rows = host.children;
    for (var j = 0; j < rows.length; j++) {
      var p2 = cond.items[j];
      var nm = p2.label || p2.rpId || '';
      var uname = p2.username || p2.displayName || '';
      rows[j].querySelector('.t').textContent = nm;
      var uEl = rows[j].querySelector('.u');
      uEl.textContent = uname;
      if (!uname) uEl.classList.add('hide');
      rows[j].setAttribute('aria-label', uname ? (nm + ' — ' + uname) : nm);
      var av = rows[j].querySelector('.av');
      if (av) {
        /* Seed the tile from the ACCOUNT, not the site. In a conditional
         * picker every row is the same rpId, so a site-seeded tint gave a
         * column of identical avatars — the one thing that differs between
         * rows was the only thing not encoded. */
        var avKey = p2.username || p2.displayName || nm;
        av.textContent = avInitial(avKey);
        av.style.background = avGradient(avKey + '|' + nm);
      }
    }
  }
  function showUi(el) {
    // ONLY while a conditional ceremony requested by the site is pending
    // (`cond` exists). Focus on a webauthn field alone never opens it.
    if (!cond) return;
    if (!cond.items.length && !cond.empty) return;
    var u = ensureUi();
    if (!u) return;
    cond.anchor = el;
    try { if (u.hh) u.hh.textContent = location.host || ''; } catch (e) {}
    renderRows();
    u.box.classList.add('open');
    refreshCandidates();
  }
  function hideUi() {
    if (ui) { try { ui.box.classList.remove('open'); } catch (e) {} }
    if (cond) { cond.anchor = null; }
  }
  function clearCond(token) {
    if (cond && (!token || cond.token === token)) { cond = null; hideUi(); }
  }
  function pickRow(i) {
    if (!cond || !cond.items[i]) return;
    var token = cond.token, id = cond.items[i].id;
    hideUi();
    msg('passkeyInlinePick', { clientToken: token, passkeyId: id }).then(function (r) {
      if (!r || r.success === false) clearCond(token); // ceremony already gone
    });
  }
  // Explicit one-time hand-off from the empty state (exclusive mode).
  // Settles the pending conditional ceremony with {fallback, reason:'user'}
  // so MAIN forwards to the browser chain exactly when the user clicked.
  function continueBrowser() {
    if (!cond) return;
    var token = cond.token;
    hideUi();
    msg('passkeyInlineContinue', { clientToken: token }).then(function (r) {
      if (!r || r.success === false) clearCond(token);
    });
  }
  function refreshCandidates() {
    if (!cond) return;
    msg('passkeyMatch', { rpId: cond.rpId || window.location.hostname, allowCredentialIds: [] }).then(function (r) {
      var list = (r && r.passkeys) || [];
      // An empty refresh means the keys vanished mid-ceremony. Keep the
      // list the ceremony was claimed with: dropping it would leave the
      // page promise hanging, while picking answers with a clear error.
      if (!cond || !list.length) return;
      cond.items = list;
      cond.sel = 0;
      // renderRows() is a no-op while no panel exists, so this also covers the
      // floating (anchor-less) picker used on pages with no webauthn field.
      renderRows();
    });
  }
  document.addEventListener('focusin', function (ev) {
    if (!cond) return;
    if (isWebauthnInput(ev.target)) { showUi(ev.target); return; }
    if (ui && ui.host.contains(ev.target)) return;
    if (cond.anchor && ev.target !== cond.anchor) hideUi();
  }, true);
  document.addEventListener('keydown', function (ev) {
    if (!cond || !cond.anchor || ev.target !== cond.anchor) return;
    var k = ev.key;
    if (k === 'ArrowDown' || k === 'ArrowUp') {
      ev.preventDefault(); ev.stopPropagation();
      var n = cond.items.length;
      cond.sel = ((cond.sel || 0) + (k === 'ArrowDown' ? 1 : n - 1)) % n;
      renderRows();
    } else if (k === 'Enter') {
      ev.preventDefault(); ev.stopPropagation();
      pickRow(cond.sel || 0);
    } else if (k === 'Escape') {
      hideUi();
    }
  }, true);
  document.addEventListener('pointerdown', function (ev) {
    if (!ui || !cond || !cond.anchor) return;
    if (ui.host.contains(ev.target)) return;
    if (ev.target !== cond.anchor) hideUi();
  }, true);

  window.addEventListener('message', function (ev) {
    if (!sameOrigin(ev)) return;
    var d = ev.data;
    if (!d || d.source !== 'auth-pk' || typeof d.token !== 'string') return;
    var token = d.token, kind = d.kind, p = d.payload || {};

    if (kind === 'ping') { reply(token, 'ping', { ready: true, policy: cachedPolicy }); return; }
    if (kind === 'abort') {
      clearCond(token);
      msg('passkeyAbort', { requestToken: token }).catch(function () {});
      return;
    }
    if (kind === 'create') {
      clearCond();
      // One settings check only; background decides popup/fallback.
      msg('passkeySettings', { url: window.location.href }).then(function (s) {
        // s === null means the extension itself is unreachable: fail OPEN
        // (never brick the web because our background died).
        if (!s) { reply(token, 'create', { fallback: true, reason: 'unavailable' }); return; }
        noteSettings(s);
        // Site explicitly disabled (Never ask) or extension off: always forward.
        if (s.enabled === false) { reply(token, 'create', { fallback: true, reason: 'disabled' }); return; }
        msg('passkeyCreate', { origin: p.origin || window.location.origin, publicKey: p.publicKey, clientToken: token }).then(function (r) {
          reply(token, 'create', r || autoBlock('unavailable'));
        });
      });
      return;
    }
    if (kind === 'get') {
      clearCond();
      msg('passkeySettings', { url: window.location.href }).then(function (s) {
        if (!s) { reply(token, 'get', { fallback: true, reason: 'unavailable' }); return; }
        noteSettings(s);
        if (s.enabled === false) { reply(token, 'get', { fallback: true, reason: 'disabled' }); return; }
        if (p.mediation === 'conditional') {
          // Only claim a conditional ceremony when this site actually has
          // a stored key — otherwise (auto policy) hand it straight back so
          // the user's own browser passkeys still show up in autofill.
          // In exclusive policy we CLAIM it anyway and show the inline
          // empty state with an explicit "Continue with browser" button.
          var cRp = ceremonyRpId(p);
          msg('passkeyMatch', { rpId: cRp, host: window.location.hostname,
            allowCredentialIds: [] }).then(function (m) {
            var list = (m && m.passkeys) || [];
            if (!list.length) {
              if (cachedPolicy !== 'exclusive') {
                reply(token, 'get', { fallback: true, reason: 'auto' });
                return;
              }
              cond = { token: token, items: [], sel: 0, anchor: null, empty: true,
                rpId: (m && m.rpId) || cRp };
              msg('passkeyConditional', { origin: p.origin || window.location.origin, publicKey: p.publicKey, clientToken: token }).then(function (r) {
                if (r && (r.credential || r.error || r.fallback)) {
                  clearCond(token);
                  reply(token, 'get', r);
                }
              });
              surface();
              return;
            }
            cond = { token: token, items: list, sel: 0, anchor: null,
              rpId: (m && m.rpId) || cRp };
            msg('passkeyConditional', { origin: p.origin || window.location.origin, publicKey: p.publicKey, clientToken: token }).then(function (r) {
              if (r && (r.credential || r.error || r.fallback)) {
                clearCond(token);
                reply(token, 'get', r);
              }
              // else: stays pending — the inline picker or an abort settles it.
            });
            surface();
          });
          return;
        }
        msg('passkeyGet', { origin: p.origin || window.location.origin, publicKey: p.publicKey, clientToken: token }).then(function (r) {
          reply(token, 'get', r || autoBlock('unavailable'));
        });
      });
      return;
    }
  });

  /* ---------- embedded confirm window (in-page, Proton-style) ----------
   * The background asks the ORIGINATING frame to present the confirm UI as
   * a fixed iframe of view/passkey.html?embed=1 — no popup/panel window is
   * opened. Shadow DOM keeps the page from styling/clickjacking the
   * wrapper; the extension document inside keeps full chrome.* access. */
  var embeds = {}; // requestId -> host element
  var embedFrames = {}; // requestId -> iframe (sized from the document inside)
  var embedWatch = {}; // requestId -> ready-handshake timeout id
  function clearEmbedWatch(requestId) {
    if (requestId && embedWatch[requestId]) {
      clearTimeout(embedWatch[requestId]);
      delete embedWatch[requestId];
    }
  }
  function clearAllEmbedWatches() {
    var k;
    for (k in embedWatch) {
      if (Object.prototype.hasOwnProperty.call(embedWatch, k)) {
        clearTimeout(embedWatch[k]);
        delete embedWatch[k];
      }
    }
  }
  // passkey.html?embed=1 posts this once its script runs. A strict page CSP
  // (frame-src) or a failed iframe load means NO ready — see the watchdog.
  try {
    window.addEventListener('message', function (ev) {
      try {
        var d = ev.data;
        if (!d || d.source !== 'auth-pk-embed-ready' || typeof d.requestId !== 'string') return;
        var o = ev.origin || '';
        if (o !== window.location.origin && o.indexOf('moz-extension:') !== 0) return;
        clearEmbedWatch(d.requestId);
      } catch (e) {}
    });
  } catch (e) {}
  /* The panel used to be a fixed 728px tall slab, so a 230px dialog sat in
   * the middle of half a screen of empty surface — the "extra margin" the
   * user kept reporting. The document inside knows its own height; take it
   * from there and let the panel hug the content, like Proton's dropdown. */
  try {
    window.addEventListener('message', function (ev) {
      try {
        var d = ev.data;
        if (!d || d.source !== 'auth-pk-embed-size' || typeof d.requestId !== 'string') return;
        var o = ev.origin || '';
        if (o !== window.location.origin && o.indexOf('moz-extension:') !== 0) return;
        var f = embedFrames[d.requestId];
        if (!f) return;
        var h = Math.ceil(Number(d.height) || 0);
        if (!(h > 0)) return;
        var max = (window.innerHeight || 900) - 16;
        f.style.height = Math.min(h, max) + 'px';
      } catch (e) {}
    });
  } catch (e) {}
  function embedSrc(requestId, type) {
    return chrome.runtime.getURL('view/passkey.html') +
      '?type=' + encodeURIComponent(type || 'authenticate') +
      '&requestId=' + encodeURIComponent(requestId) +
      '&embed=1';
  }
  function removeAllEmbeds() {
    var k;
    clearAllEmbedWatches();
    embedFrames = {};
    for (k in embeds) {
      if (Object.prototype.hasOwnProperty.call(embeds, k)) {
        try { embeds[k].remove(); } catch (e) {}
        delete embeds[k];
      }
    }
    try {
      var els = document.querySelectorAll('[data-authpk-embed]');
      for (var i = 0; i < els.length; i++) {
        try { els[i].remove(); } catch (e2) {}
      }
    } catch (e) {}
  }
  function openEmbed(requestId, type) {
    if (!requestId) return false;
    removeAllEmbeds(); // one confirm dialog at a time — newest wins
    try {
      var host = document.createElement('div');
      host.setAttribute('data-authpk-embed', requestId);
      // The host must own a stacking context at the top of the page, or the
      // children's z-index competes with the site's own overlays and Google's
      // sign-in scrim paints over the panel (greyed out + unclickable).
      // pointer-events is re-enabled on .ct/.bd inside the shadow root.
      host.style.cssText =
        'all:initial;position:fixed;inset:0;z-index:2147483647;pointer-events:none';
      var root = host.attachShadow({ mode: 'closed' });
      root.innerHTML =
        '<style>' +
        /* Toolbar-popup behaviour: a compact panel in the TOP-RIGHT corner
         * (where the extension popup appears when the icon is clicked) —
         * no full-screen dim; an invisible catcher dismisses on outside
         * click exactly like clicking away from the real popup. */
        '.ct{position:fixed;inset:0;z-index:1;background:transparent;' +
        'pointer-events:auto}' +
        '.bd{position:fixed;top:8px;right:8px;left:auto;' +
        'width:min(400px,calc(100vw - 16px));z-index:2;pointer-events:auto;' +
        'animation:bp .22s cubic-bezier(.2,.7,.3,1)}' +
        '@keyframes bp{from{opacity:0;transform:translateX(44px)}to{opacity:1;transform:none}}' +
        /* Height comes from the document inside (auth-pk-embed-size); 240px is
         * only the pre-handshake placeholder so the first paint is not a slab. */
        'iframe{display:block;width:100%;height:240px;' +
        'border:0;border-radius:16px;background:transparent;' +
        'box-shadow:0 18px 50px rgba(0,0,0,.4),0 0 0 1px rgba(255,255,255,.14)}' +
        '@media(prefers-reduced-motion:reduce){.bd{animation:none}}' +
        '</style><div class="ct" data-ct="1"></div>' +
        '<div class="bd"><iframe' +
        ' allow="publickey-credentials-get; publickey-credentials-create"></iframe></div>';
      var iframe = root.querySelector('iframe');
      iframe.src = embedSrc(requestId, type);
      embedFrames[requestId] = iframe;
      var ct = root.querySelector('[data-ct]');
      if (ct) {
        ct.addEventListener('click', function () {
          // Click-away = same as closing the toolbar popup: cancel.
          msg('passkeyPopupResponse', { requestId: requestId, body: { approved: false } })
            .then(function () { closeEmbed(requestId); },
              function () { closeEmbed(requestId); });
        });
      }
      (document.documentElement || document.body).appendChild(host);
      embeds[requestId] = host;
      // Ready handshake: if the iframe never confirms (page CSP frame-src
      // blocked it, load error, …) tear it down and tell the background to
      // open the classic window — a saved-passkey sign-in must not hang.
      var tid = setTimeout(function () {
        if (embedWatch[requestId] !== tid) return;
        delete embedWatch[requestId];
        closeEmbed(requestId);
        msg('passkeyEmbedFailed', { requestId: requestId });
      }, 800);
      embedWatch[requestId] = tid;
      return true;
    } catch (e) { return false; }
  }
  function closeEmbed(requestId) {
    clearEmbedWatch(requestId);
    if (requestId) delete embedFrames[requestId];
    var h = requestId && embeds[requestId];
    if (h) {
      delete embeds[requestId];
      try { h.remove(); } catch (e) {}
      return;
    }
    try {
      var els = document.querySelectorAll('[data-authpk-embed]');
      for (var i = 0; i < els.length; i++) {
        if (!requestId || els[i].getAttribute('data-authpk-embed') === requestId) {
          try { els[i].remove(); } catch (e2) {}
        }
      }
    } catch (e) {}
  }
  try {
    chrome.runtime.onMessage.addListener(function (m, sender, respond) {
      try {
        if (sender && sender.id && sender.id !== chrome.runtime.id) return;
      } catch (e) {}
      if (!m || typeof m.action !== 'string') return;
      if (m.action === 'passkeyEmbedOpen') {
        respond({ ok: openEmbed(m.requestId, m.type) });
        return false;
      }
      if (m.action === 'passkeyEmbedClose') {
        closeEmbed(m.requestId);
        respond({ ok: true });
        return false;
      }
    });
  } catch (e) {}
})();
