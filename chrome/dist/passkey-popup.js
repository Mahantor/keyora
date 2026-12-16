/* Authenticator Passkey popup logic for view/passkey.html (glass UI) */
(function () {
  'use strict';
  var qs = new URLSearchParams(location.search);
  var type = qs.get('type') || 'authenticate';
  var requestId = qs.get('requestId') || '';
  // embed=1: presented by the relay as an in-page iframe (no popup window).
  // The overlay wrapper owns the backdrop/outer shadow; skip window.close().
  var embed = qs.get('embed') === '1';
  if (embed) {
    try { document.body.classList.add('embed'); } catch (e) {}
    try { document.documentElement.classList.add('embed'); } catch (e) {}
    // Ready handshake: tell the relay's host document that the iframe
    // actually executed (a CSP-blocked iframe never posts this — the relay
    // then falls back to the classic window via passkeyEmbedFailed).
    try {
      parent.postMessage({ source: 'auth-pk-embed-ready', requestId: requestId }, '*');
    } catch (e) {}
  }

  var $ = function (id) { return document.getElementById(id); };
  var loading = $('loading'), main = $('main'), title = $('title'), subtitle = $('subtitle'),
    originEl = $('origin'), originFullEl = $('originFull'), favEl = $('favicon'),
    createBox = $('createBox'), authBox = $('authBox'),
    labelEl = $('label'), userEl = $('username'), existing = $('existing'), replaceBox = $('replaceBox'),
    pick = $('pick'), err = $('err'), lockedBox = $('lockedBox'),
    emptyState = $('emptyState'), emptyMsg = $('emptyMsg'), emptyDiag = $('emptyDiag'),
    diagToggle = $('diagToggle'), dupWarn = $('dupWarn'),
    okBtn = $('ok'), browserBtn = $('browser'), cancelBtn = $('cancel'), neverBtn = $('never');

  var data = null, selected = null, replaceId = null, busy = false;

  function send(msg) {
    return new Promise(function (res) {
      try { chrome.runtime.sendMessage(msg, function (r) { res(chrome.runtime.lastError ? null : r); }); }
      catch (e) { res(null); }
    });
  }
  function showErr(m) {
    err.textContent = m; err.classList.remove('hidden');
    fitWindow();
  }

  /* The window is opened at a fixed size, but the content is ~250px in the
   * one-key case and ~400px when a site lists five accounts. Whatever the
   * difference, it showed up as a band of empty page above and below the
   * card. Ask the window manager to fit the card instead. */
  var fitTimer = null;
  function cardHeight() {
    var card = document.querySelector('.pk-card');
    if (!card) return 0;
    return Math.ceil(card.getBoundingClientRect().height);
  }
  function measureAndSend() {
    var h = cardHeight();
    if (!h) return;
    if (embed) {
      /* The relay's panel is drawn at whatever height we report. Without
       * this the iframe kept a placeholder height and the dialog floated in
       * a slab of empty surface — the "extra margin" around the box. */
      try {
        parent.postMessage({ source: 'auth-pk-embed-size', requestId: requestId, height: h }, '*');
      } catch (e) {}
      return;
    }
    try {
      // The window belongs to the background, and window.resizeTo() is a
      // no-op on extension-created windows in Firefox — so ask the owner.
      send({ action: 'passkeyFitWindow', requestId: requestId, height: h,
        // outerHeight-innerHeight is the title bar; clamp it so a bogus value
        // can never ask for a window far taller than the card needs.
        chromeH: Math.min(48, Math.max(0, window.outerHeight - window.innerHeight)) });
    } catch (e) {}
  }
  function fitWindow() {
    if (fitTimer) { try { clearTimeout(fitTimer); } catch (e) {} }
    // Twice: once now, once after fonts have settled and the layout is final.
    fitTimer = setTimeout(function () { fitTimer = null; measureAndSend(); }, 40);
    setTimeout(measureAndSend, 450);
  }

  if (embed) {
    /* Any later reflow (details expanded, error banner, a longer key list)
     * has to resize the panel too. We observe the CARD, never the iframe, so
     * this can never feed its own output back in as input. */
    try {
      var cardEl = document.querySelector('.pk-card');
      if (cardEl && typeof ResizeObserver === 'function') {
        new ResizeObserver(function () { measureAndSend(); }).observe(cardEl);
      }
    } catch (e) {}
    setTimeout(measureAndSend, 0);
  }

  function hostOf(o) { try { return new URL(o).hostname; } catch (e) { return o; } }
  function initial(s) {
    s = String(s || '?').trim();
    return (s[0] || '?').toUpperCase();
  }

  // Per-name avatar tint — the same palette and hash as the in-page picker
  // (passkey-content.js: avGradient/AV_PALETTE), so one passkey is the same
  // colour in the picker, the confirm card and the manager. Painting every
  // row the brand violet made a three-item list look like one row copied
  // three times.
  // Per-name avatar tint — the same palette and hash as the in-page picker
  // (passkey-content.js: avGradient/AV_PALETTE), so one passkey is the same
  // colour in the picker, the confirm card and the manager. Painting every
  // row the brand violet made a three-item list look like one row copied
  // three times.
  var AV_PALETTE = [['#7c5cff', '#5b3ff0'], ['#4f8cff', '#2f66e0'], ['#2fb6a3', '#1c9184'],
    ['#4cb96a', '#2f9450'], ['#f0a24b', '#d9822b'], ['#e5659b', '#c93f78'],
    ['#6b7bd6', '#4a58b8'], ['#a06bd6', '#7d4bb8']];
  function avTint(s) {
    var h = 5381; s = String(s || '');
    for (var i = 0; i < s.length; i++) h = (Math.imul(h, 33) ^ s.charCodeAt(i)) >>> 0;
    var p = AV_PALETTE[h % AV_PALETTE.length];
    return 'linear-gradient(135deg,' + p[0] + ',' + p[1] + ')';
  }

  // Site favicon. extension_pages CSP used to block external images; the
  // manifest now allows img-src from google's favicon service only. Any
  // failure just hides the <img> (the green dot + host text remain).
  function loadFavicon(host) {
    if (!favEl || !host) return;
    favEl.addEventListener('error', function () { favEl.classList.add('hidden'); }, { once: true });
    favEl.src = 'https://www.google.com/s2/favicons?domain=' + encodeURIComponent(host) + '&sz=64';
  }

  function itemNode(p, showAvatar) {
    var d = document.createElement('div');
    d.className = 'pk-item'; d.tabIndex = 0;
    var av = document.createElement('div');
    av.className = 'av';
    av.textContent = initial(p.label || p.rpId);
    /* No inline tint: the row icon is a flat lavender tile now, styled by
     * .pk-item .av — Proton Pass's .pass-item-icon uses a single
     * --interaction-weak fill rather than a per-item colour. */
    var meta = document.createElement('div');
    meta.className = 'meta';
    var t = document.createElement('div');
    t.className = 't'; t.textContent = p.label || p.rpId;
    /* The row used to print the account twice: Google sets the passkey
     * label to the signed-in address AND passes the same string as the
     * username. Show the address once, and use the second line for the
     * site so a list of three Google accounts stays readable. */
    var label = p.label || p.rpId || '';
    var uname = p.username || p.displayName || '';
    var sub = (uname && uname !== label) ? uname : (p.rpId && p.rpId !== label ? p.rpId : '');
    var u = document.createElement('div');
    u.className = 'u'; u.textContent = sub;
    if (!sub) u.classList.add('hidden');
    meta.appendChild(t); meta.appendChild(u);
    if (showAvatar !== false) d.appendChild(av);
    d.appendChild(meta);
    return d;
  }

  /* Rows here are not selectable any more: each one carries its own Update
   * action, the way Proton's "Save passkey" sheet does it. That also removes
   * the stale-selection bug where a row clicked earlier could become the
   * replacement target after the username had already changed. */
  function renderExisting(list) {
    existing.innerHTML = '';
    if (!list.length) { replaceBox.classList.add('hidden'); return; }
    replaceBox.classList.remove('hidden');
    list.forEach(function (p) {
      var d = itemNode(p);
      d.classList.remove('sel');
      d.classList.add('readonly');
      d.tabIndex = -1;
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'pk-update';
      btn.textContent = 'Update';
      btn.addEventListener('click', function (ev) {
        try { ev.preventDefault(); ev.stopPropagation(); } catch (e) {}
        if (busy || !data) return;
        replaceId = p.id;   // the key the new credential overwrites
        confirm();
      });
      d.appendChild(btn);

      /* Delete in place. Two clicks on purpose: a passkey is unrecoverable
       * once removed, so the × arms itself (turns into a red "Delete" pill)
       * and only the second click calls the background. It disarms after 4s. */
      var del = document.createElement('button');
      del.type = 'button';
      del.className = 'pk-delkey';
      del.title = 'Delete this passkey';
      del.setAttribute('aria-label', 'Delete this passkey');
      var X_SVG = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4 4l8 8M12 4l-8 8"/></svg>';
      del.innerHTML = X_SVG;
      var armed = false, armTimer = null;
      function disarm() {
        armed = false;
        if (armTimer) { clearTimeout(armTimer); armTimer = null; }
        del.classList.remove('armed');
        del.innerHTML = X_SVG;
        del.title = 'Delete this passkey';
      }
      del.addEventListener('click', function (ev) {
        try { ev.preventDefault(); ev.stopPropagation(); } catch (e) {}
        if (busy || !data) return;
        if (!armed) {
          armed = true;
          del.classList.add('armed');
          del.textContent = 'Delete';
          del.title = 'Click again to delete';
          armTimer = setTimeout(disarm, 4000);
          return;
        }
        if (armTimer) { clearTimeout(armTimer); armTimer = null; }
        del.disabled = true;
        del.textContent = '…';
        send({ action: 'passkeyDelete', id: p.id }).then(function (r) {
          if (!r || !r.success) {
            del.disabled = false;
            disarm();
            showErr('Could not delete that passkey.');
            return;
          }
          // Drop it from the local view, then let refreshCreate decide whether
          // the warning and the list should disappear entirely.
          if (data && data.passkeys) {
            data.passkeys = data.passkeys.filter(function (x) { return x.id !== p.id; });
          }
          refreshCreate();
        }, function () {
          del.disabled = false;
          disarm();
          showErr('Could not delete that passkey.');
        });
      });
      d.appendChild(del);

      existing.appendChild(d);
    });
  }

  /* ---------- create form: name follows the username ----------
   * The name used to be prefilled with the site name ("Google"), which is
   * useless in a vault holding five Google keys — the address is what tells
   * the accounts apart. And the old form listed EVERY passkey for the site
   * on every create, burying the only thing worth knowing (you are about to
   * make a second key for an account that already has one). Now the list
   * appears only for an actual duplicate, with a warning above it. */
  var nameTouched = false;
  function normUser(s) { return String(s || '').trim().toLowerCase(); }
  function duplicatesFor(u) {
    var want = normUser(u);
    if (!want) return [];
    return ((data && data.passkeys) || []).filter(function (p) {
      return normUser(p.username || p.displayName) === want;
    });
  }
  function refreshCreate() {
    var u = userEl.value;
    // Keep the name in step with the username until the user edits it.
    // Only mirror a non-empty value: clearing the username should not wipe
    // the name the user is about to save.
    if (!nameTouched && u.trim()) labelEl.value = u.trim();
    var dups = duplicatesFor(u);
    // Never carry a replacement target across edits: replaceId is set only
    // inside the Update handler, immediately before confirm().
    replaceId = null;
    renderExisting(dups);
    if (dupWarn) {
      if (dups.length) {
        dupWarn.textContent = 'This site already has a passkey for ' + u.trim() +
          '. Choose Update to replace it, or create a new one.';
        dupWarn.classList.remove('hidden');
      } else {
        dupWarn.textContent = '';
        dupWarn.classList.add('hidden');
      }
    }
    /* With duplicates on screen, "create another" must not read as the
       recommended action sitting under three Update buttons — demote it. */
    okBtn.textContent = dups.length ? 'Create new passkey' : 'Create passkey';
    okBtn.classList.toggle('primary', !dups.length);
    okBtn.classList.toggle('soft', dups.length > 0);
    fitWindow();
  }

  function setEmptyMode(on, exclusive) {
    // No stored key for this site: promote "Continue in browser" to the
    // primary action (this is the EXPLICIT reason:'user' hand-off — the
    // only way requests reach the browser chain when policy is exclusive).
    if (on) {
      pick.classList.add('hidden');
      if (emptyState) emptyState.classList.remove('hidden');
      var d = (data && data.diag) || {};
      // Two very different failures used to share one useless sentence:
      //   a) this site has no key at all
      //   b) keys exist, but the site asked for a specific credential id
      //      that is not among them (a different registration).
      var mismatch = (d.allowCount > 0) && ((d.storedTotal || 0) > 0);
      var head = emptyState ? emptyState.querySelector('b') : null;
      if (head) {
        head.textContent = mismatch
          ? 'This site asked for a passkey you don’t have'
          : 'No passkey for this site in Authenticator';
      }
      if (emptyMsg) {
        if (mismatch) {
          emptyMsg.textContent = 'The ' + (d.storedTotal || 0) + ' key(s) saved for ' + (d.requestedRpId || 'this site') +
            ' don’t match the one this site is asking for. Delete the stale ones in Saved passkeys, then add a new passkey.';
        } else if (exclusive) {
          emptyMsg.textContent = 'No request will go to the browser or other passkey extensions automatically. ' +
            'Continue once here, or cancel and create a passkey in Authenticator first.';
        } else {
          emptyMsg.textContent = 'Continue once in the browser — another passkey provider may open — ' +
            'or cancel and create a passkey here first.';
        }
      }
      renderDiag();
      okBtn.classList.add('hidden');
      okBtn.disabled = true;
      browserBtn.classList.add('promote');
      browserBtn.textContent = 'Use browser instead';
    } else {
      if (emptyState) emptyState.classList.add('hidden');
      if (emptyDiag) emptyDiag.classList.add('hidden');
      if (diagToggle) diagToggle.classList.add('hidden');
      pick.classList.remove('hidden');
      okBtn.classList.remove('hidden');
      browserBtn.classList.remove('promote');
      browserBtn.textContent = 'Use browser instead';
    }
  }

  /* The empty state used to be a dead end: "No passkey for this site" over a
   * vault holding five Google keys is not an explanation, it is a bug report
   * waiting to happen. Show the exact comparison — the id the site asked for
   * against the ids we hold — so a mismatch is visible instead of inferred. */
  function renderDiag() {
    if (!emptyDiag) return;
    var d = data && data.diag;
    if (!d) { emptyDiag.classList.add('hidden'); return; }
    var ids = d.storedRpIds || {};
    var names = Object.keys(ids).sort();
    var L = [];
    L.push('looked for: ' + d.requestedRpId + '   (page ' + (d.host || '?') + ')');
    L.push('stored keys: ' + (d.storedTotal || 0));
    if (names.length) {
      L.push('by site: ' + names.map(function (k) { return k + ' ×' + ids[k]; }).join(', '));
    }
    if (d.allowCount) {
      L.push('site asked for: ' + (d.allowIds || []).join(', '));
      if (d.storedIds && d.storedIds.length) L.push('keys for this site: ' + d.storedIds.join(', '));
      if (d.noCredId) L.push('records missing a key id: ' + d.noCredId);
    }
    emptyDiag.textContent = L.join('\n');
    /* Collapsed by default. Printing the ids inline made the "no passkey"
     * case the TALLEST state of the dialog — the exact opposite of what the
     * user needs there, which is a small, calm "here is what to do next". */
    emptyDiag.classList.add('hidden');
    if (diagToggle) {
      diagToggle.classList.remove('hidden');
      diagToggle.textContent = 'Show details';
      diagToggle.setAttribute('aria-expanded', 'false');
    }
  }

  function toggleDiag() {
    if (!emptyDiag) return;
    var open = emptyDiag.classList.contains('hidden');
    emptyDiag.classList.toggle('hidden', !open);
    if (diagToggle) {
      diagToggle.textContent = open ? 'Hide details' : 'Show details';
      diagToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    fitWindow();
  }
  if (diagToggle) diagToggle.addEventListener('click', toggleDiag);

  function renderPick(list) {
    pick.innerHTML = '';
    if (!list.length) {
      setEmptyMode(true, data && data.policy === 'exclusive');
      return;
    }
    setEmptyMode(false);
    list.forEach(function (p, i) {
      var d = itemNode(p);
      d.classList.add(i === 0 ? 'sel' : '');
      if (i === 0) selected = p.id;
      var choose = function () {
        selected = p.id;
        Array.prototype.forEach.call(pick.children, function (c) { c.classList.remove('sel'); });
        d.classList.add('sel');
      };
      d.addEventListener('click', function () { if (!busy) { choose(); } });
      d.addEventListener('keydown', function (ev) { if (!busy && (ev.key === 'Enter' || ev.key === ' ')) { ev.preventDefault(); choose(); confirm(); } });
      d.addEventListener('dblclick', function () { if (!busy) { choose(); confirm(); } });
      pick.appendChild(d);
    });
  }

  function answer(body) {
    return send({ action: 'passkeyPopupResponse', requestId: requestId, body: body });
  }
  var closeTimer = null;
  function done() {
    // The background settles the request and closes this window itself.
    // Never self-close: closing early would cancel the crypto work still
    // running in the background (race that broke registration).
    try {
      var btns = document.querySelectorAll('button');
      for (var i = 0; i < btns.length; i++) btns[i].disabled = true;
      okBtn.textContent = 'Working…';
    } catch (e) {}
    if (closeTimer) return;
    if (!embed) {
      // Standalone window: self-close as a backstop (background closes it
      // at settle). In an iframe window.close() is a no-op anyway — the
      // background's passkeyEmbedClose removes us.
      closeTimer = setTimeout(function () { try { window.close(); } catch (e) {} }, 15000);
    }
  }

  function confirm() {
    if (busy || !data) return;
    busy = true; okBtn.disabled = true;
    var p;
    if (data.type === 'create') {
      var label = labelEl.value.trim() || userEl.value.trim() || data.publicKey.rpId;
      p = answer({ approved: true, label: label, username: userEl.value.trim(), replaceId: replaceId });
    } else {
      if (!selected) { busy = false; okBtn.disabled = false; showErr('Select a passkey first.'); return; }
      p = answer({ passkeyId: selected });
    }
    Promise.resolve(p).then(function () { done(); }, function (e) {
      busy = false; okBtn.disabled = false;
      showErr((e && e.message) || 'Failed. Please try again.');
    });
  }

  okBtn.addEventListener('click', confirm);
  browserBtn.addEventListener('click', function () { if (!busy) { busy = true; answer({ useBrowser: true }).then(done, done); } });
  cancelBtn.addEventListener('click', function () { if (!busy) { busy = true; answer({ approved: false }).then(done, done); } });
  neverBtn.addEventListener('click', function () {
    if (busy || !data) return;
    busy = true;
    send({ action: 'passkeyDisableSite', origin: data.origin }).then(function () {
      return answer({ useBrowser: true });
    }).then(done, done);
  });
  // Typing a username re-evaluates the duplicate warning live.
  userEl.addEventListener('input', refreshCreate);
  // Once the name is edited by hand it stops mirroring the username.
  labelEl.addEventListener('input', function () { nameTouched = true; });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && !busy) { busy = true; answer({ approved: false }).then(done, done); }
    if (e.key === 'Enter' && data && data.type === 'create' && document.activeElement !== okBtn && !busy) confirm();
  });

  if (!requestId) {
    loading.innerHTML = '';
    showErr('Missing request. Close and retry.');
    return;
  }
  send({ action: 'passkeyRequestData', requestId: requestId }).then(function (r) {
    loading.classList.add('hidden');
    main.classList.remove('hidden');
    if (!r) { showErr('Request expired. Close and retry.'); okBtn.disabled = true; return; }
    data = r;
    var host = hostOf(r.origin);
    if (originEl) originEl.textContent = host;
    if (originFullEl) originFullEl.textContent = r.origin;
    loadFavicon(host);
    if (r.locked) lockedBox.classList.remove('hidden');
    if (r.type === 'create') {
      title.textContent = 'Create a passkey';
      subtitle.textContent = 'Stored locally in Authenticator.';
      subtitle.classList.remove('hidden');
      createBox.classList.remove('hidden');
      userEl.value = r.publicKey.userName || '';
      nameTouched = false;
      replaceId = null;
      labelEl.value = userEl.value.trim() || r.publicKey.rpName || r.rpId;
      okBtn.textContent = 'Create passkey';
      refreshCreate();
      setTimeout(function () {
        try {
          if (!userEl.value) { userEl.focus(); return; }
          labelEl.focus(); labelEl.select();
        } catch (e) {}
      }, 50);
    } else {
      title.textContent = 'Sign in with your passkey';
      subtitle.textContent = '';
      subtitle.classList.add('hidden');
      authBox.classList.remove('hidden');
      okBtn.textContent = 'Sign in';
      renderPick(r.passkeys || []);
      fitWindow();
      var first = pick.querySelector('.pk-item');
      if (first) setTimeout(function () { try { first.focus(); } catch (e) {} }, 50);
      else if (emptyState && !emptyState.classList.contains('hidden')) {
        setTimeout(function () { try { browserBtn.focus(); } catch (e) {} }, 50);
      }
    }
  });
})();
