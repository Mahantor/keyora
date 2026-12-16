/* Renders saved passkeys inside the main popup (#codes list area),
 * reusing the exact same row markup/classes as TOTP entries
 * (.entry / .avatar / .issuer / .code / .sector) so all existing
 * themes (normal/dark/accessibility/simple/compact/flat) apply.
 *
 * Row layout (mirrors EntryComponent grid):
 *   avatar | issuer(label)  | sector(key icon, replaces TOTP timer)
 *   avatar | account        | sector
 *   avatar | code("passkey")| sector
 * Click = open manager page. Keyboard: Enter/Space.
 * Search box filters these rows too.
 */
(function () {
  'use strict';
  if (globalThis.AuthPasskeyList) return;

  /* The popup's first-paint gate (dist/boot-gate.js) waits on this flag, so
   * the window never shows a tab bar reading "Passkeys" and then have the
   * count appear on the next frame. */
  var listReady = false;
  window.__authpkList = {
    isReady: function () { return listReady; }
  };

  var api = {
    showTab: function (which) {
      activeTab = (which === 'passkeys') ? 'passkeys' : 'totp';
      editingId = null;
      mgrEdit = false;
      try {
        if (tabEls) {
          tabEls.totp.classList.toggle('pk-tab-active', activeTab === 'totp');
          tabEls.pk.classList.toggle('pk-tab-active', activeTab === 'passkeys');
        }
      } catch (e) {}
      refresh();
    },
    getTab: function () { return activeTab; }
  };
  globalThis.AuthPasskeyList = api;

  // Clean key badge: 1 tooth, no center dot, generous 24-unit canvas so the
  // strokes never tangle at 22px inside a 42px badge.
  // Passkey badge glyph, drawn for 1x legibility: one ring bow, one straight
  // shaft, two short teeth. Horizontal (no diagonals, which alias into a
  // smudge at 20-24px), thinner stroke, and no keyhole dot — the shape is four
  // strokes with white space between them and nothing else.
  // Passkey badge glyph, drawn for 1x legibility. Reduced to three shapes —
  // ring bow, straight shaft, one notch near the tip — with a heavier stroke
  // (2.2) so the silhouette survives at 22px. The earlier diagonal key with a
  // keyhole and two teeth turned into a smudge at this size.
  // Passkey badge glyph: a vertical key — ring bow at the bottom, straight
  // shaft up, two teeth to the right. Vertical suits a round badge (tall and
  // narrow fills the circle evenly) and, unlike a diagonal key, every stroke
  // lands on a pixel axis, so it stays crisp at 20-24px.
  // Passkey badge glyph — vertical key: ring bow at the bottom, straight shaft
  // up, two teeth to the right. Chosen over the diagonal key because at 22-24px
  // a vertical, axis-aligned shape keeps clean strokes and clear gaps between
  // the shaft and the teeth; the diagonal version smudged.
  // Passkey badge glyph (candidate C, vertical): bow at the bottom, straight
  // shaft up, two teeth on the right. Vertical rather than diagonal because a
  // 45-degree key aliases into a blur at 20-24px; strokes are axis-aligned and
  // heavy enough (2.1) to hold the silhouette at 1x.
  // Passkey badge glyph (candidate C, vertical) drawn as a FILLED silhouette.
  // Outlined 2px strokes at 20-24px blur into a smudge whatever their weight;
  // solid shapes keep a hard edge at 1x, so the key is a donut bow, a shaft and
  // two teeth cut out of one solid figure.
  // Passkey badge glyph, candidate C (vertical key), tuned for 1x:
  //   - axis-aligned strokes only (a 45-degree key blurs at 20-24px);
  //   - the whole drawing is centred on the 24 grid, because teeth on one side
  //     pull the visual mass right of centre;
  //   - only three strokes (bow, shaft, two well-spaced teeth) at 2.2, which is
  //     ~2px on screen.
  // Passkey badge glyph, candidate C (vertical key) at its readable minimum.
  // At ~16px of drawn height a key can only carry four elements before the
  // teeth merge into a blob, so this is: bow (r 3.6, visible hole), shaft, and
  // ONE tooth near the tip. Strokes are 2.2 units (~2px at 26px render) and
  // the bounding box is centred on the 24 grid.
  // Passkey badge glyph, candidate C (vertical key). Drawn for the 48px badge:
  // bow sitting on the shaft's axis (not offset like a letter "b"), one clear
  // tooth near the tip, axis-aligned strokes at 2.3 (~2.3px at 30px render).
  // Passkey badge glyph, candidate C (vertical key) — bow on TOP.
  // A vertical key with the bow at the bottom reads as a lowercase "b" at badge
  // size; flipping it keeps the vertical form and reads as a key. One tooth
  // near the tip, axis-aligned strokes at 2.3 (~2.3px at 30px render).
  // Passkey badge glyph — fingerprint (option D2 chosen by the user).
  // Nested arcs with a gap on the lower right, so it reads as a print rather
  // than as a letter or a wifi symbol, and it cannot be confused with the
  // countdown ring used by one-time-code cards.
  var KEY_SVG = '<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" style="pointer-events:none">'
    + '<path d="M12 4.4a7.6 7.6 0 0 1 7.6 7.6"/>'
    + '<path d="M12 8.2a3.8 3.8 0 0 1 3.8 3.8"/>'
    + '<path d="M12 12a.4.4 0 0 1 .4.4v4"/>'
    + '<path d="M4.4 12A7.6 7.6 0 0 1 12 4.4"/>'
    + '<path d="M8.2 12A3.8 3.8 0 0 1 12 8.2"/>'
    + '<path d="M8.2 12v3.8a3.8 3.8 0 0 0 3.8 3.8"/>'
    + '<path d="M15.8 12v3.8a3.8 3.8 0 0 1-3.4 3.8"/>'
    + '</svg>';
  var TRASH_SVG = '<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="pointer-events:none"><path d="M3 6h18"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>';
  var PENCIL_SVG = '<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="pointer-events:none"><path d="M17 3a2.83 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5L17 3z"/></svg>';
  var CLOSE_SVG = '<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" style="pointer-events:none"><path d="M6 6l12 12"/><path d="M18 6L6 18"/></svg>';
  var sectionEl = null, rowsEl = null, hintEl = null, tabEls = null;
  var cache = [];
  var searchTerm = '';
  var activeTab = 'totp'; // 'totp' | 'passkeys'
  var editingId = null;
  var mgrEdit = false; // false = detail view (Proton-style), true = rename editor
  var extVersion = '';

  function send(msg) {
    return new Promise(function (res) {
      try { chrome.runtime.sendMessage(msg, function (r) { res(chrome.runtime.lastError ? null : r); }); }
      catch (e) { res(null); }
    });
  }
  function hue(str) {
    var h = 0;
    str = String(str || '?');
    for (var i = 0; i < str.length; i++) h = (31 * h + str.charCodeAt(i)) >>> 0;
    return h % 360;
  }
  function initial(str) {
    str = String(str || '?').trim();
    return (str[0] || '?').toUpperCase();
  }
  function openManager() {
    var url = null;
    try { url = chrome.runtime.getURL('view/passkeys.html'); } catch (e) { return; }
    try {
      if (chrome.tabs && chrome.tabs.create) { chrome.tabs.create({ url: url }); return; }
    } catch (e) {}
    try { window.open(url, '_blank'); } catch (e) {}
  }
  function hostOf(o) { try { return new URL(o).hostname; } catch (e) { return String(o || ''); } }

  function matchSearch(p) {
    if (!searchTerm) return true;
    var hay = ((p.label || '') + ' ' + (p.rpId || '') + ' ' + (p.username || '') + ' ' + (p.origin || '')).toLowerCase();
    return hay.indexOf(searchTerm) >= 0;
  }

  function buildRow(p) {
    var a = document.createElement('a');
    a.className = 'entry passkey-entry';
    a.setAttribute('role', 'button');
    a.setAttribute('tabindex', '0');
    a.setAttribute('data-x-role', 'passkey-entry');
    a.setAttribute('data-pk-id', String(p.id || ''));
    a.setAttribute('title',
      (p.label || p.rpId) + (hostOf(p.origin || '') ? ' · ' + hostOf(p.origin || '') : '') + ' — click for actions');
    if (!matchSearch(p)) a.setAttribute('notSearched', '');

    var avatar = document.createElement('div');
    avatar.className = 'avatar';
    avatar.style.setProperty('--av-h', String(hue(p.label || p.rpId)));
    avatar.textContent = initial(p.label || p.rpId);

    var sector = document.createElement('div');
    sector.className = 'sector passkey-sector';
    sector.innerHTML = KEY_SVG;

    var issuer = document.createElement('div');
    issuer.className = 'issuer';
    issuer.textContent = (p.label || p.rpId || '').split('::')[0];

    // The OTP row's .code slot is a 30px monospace line for a 6-digit code.
    // Dropping the word "PASSKEY" into it produced a giant label that ate
    // the row and made every passkey look like a broken TOTP entry.
    //
    // A chip in the title line was the next attempt, but the title cell is
    // only ~94px wide (56px avatar + 76px actions column in a 320px popup),
    // so the chip pushed the site name out of view: "google.com" rendered as
    // "google.c…" and the chip itself was clipped. The tab label already says
    // "Passkeys" and the row already carries a key glyph — the chip was
    // saying it a third time at the cost of the one piece of information the
    // row exists to show. Removed.

    // Same anatomy as an OTP card: the bottom-left slot that holds the code
    // for a TOTP entry holds the relying party here, in the monospace face but
    // at a calmer size — so both tabs share one rhythm and the key glyph lands
    // exactly where the countdown ring sits.
    var code = document.createElement('div');
    code.className = 'code passkey-code';
    // The relying party is the short form of the same fact (google.com vs
    // myaccount.google.com) and fits the card's value line at a calm size.
    var host = hostOf(p.origin || p.rpId || '');
    code.textContent = p.rpId || host;
    code.title = host;

    // Secondary line: the human name when the label is just the mailbox, then
    // the username; never the same string twice.
    var secondary = '';
    var label = String(p.label || p.rpId || '').split('::')[0];
    var name = typeof p.displayName === 'string' ? p.displayName.trim() : '';
    var user = typeof p.username === 'string' ? p.username.trim() : '';
    if (name && name.toLowerCase() !== label.toLowerCase()) secondary = name;
    else if (user && user.toLowerCase() !== label.toLowerCase()) secondary = user;

    var account = document.createElement('div');
    account.className = 'issuer account';
    account.textContent = secondary;
    if (!secondary) account.style.display = 'none';

    a.appendChild(avatar);
    a.appendChild(sector);
    a.appendChild(issuer);
    a.appendChild(code);
    a.appendChild(account);

    // Corner cluster: [✎ edit] [🗑 delete], top-right of the card.
    var ren = document.createElement('button');
    ren.type = 'button';
    ren.className = 'pk-ren';
    ren.title = 'Edit name';
    ren.setAttribute('aria-label', 'Edit passkey "' + (p.label || p.rpId) + '"');
    ren.innerHTML = PENCIL_SVG;
    ren.addEventListener('click', function (e) {
      e.preventDefault(); e.stopPropagation();
      editingId = p.id;
      mgrEdit = true; // straight to the rename editor (in place)
      render();
      focusRow(p.id, true);
    });
    ren.addEventListener('keydown', function (e) { e.stopPropagation(); });
    a.appendChild(ren);

    var del = document.createElement('button');
    del.type = 'button';
    del.className = 'pk-del';
    del.title = 'Delete passkey';
    del.setAttribute('aria-label', 'Delete passkey "' + (p.label || p.rpId) + '"');
    del.innerHTML = TRASH_SVG;
    del.addEventListener('click', function (e) {
      e.preventDefault(); e.stopPropagation();
      deletePasskey(p, a);
    });
    del.addEventListener('keydown', function (e) { e.stopPropagation(); });
    a.appendChild(del);

    // Click the row body -> Proton-style DETAIL card opens IN PLACE, directly
    // under this row (view mode). Click again to close. Corner buttons have
    // their own handlers (stopPropagation) and never reach here.
    var open = function (e) {
      if (e) { e.preventDefault(); e.stopPropagation(); }
      if (editingId === p.id) {
        editingId = null; mgrEdit = false;
      } else {
        editingId = p.id; mgrEdit = false; // view details first
      }
      render();
      focusRow(p.id, false);
    };
    a.addEventListener('click', open);
    a.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') open(e);
    });
    if (editingId === p.id) {
      a.classList.add('passkey-selected');
      a.setAttribute('aria-expanded', 'true');
    }
    return a;
  }

  // Keep keyboard/mouse focus sensible after the rows are re-rendered:
  // scroll just the clicked row into view and either focus the rename input
  // or return focus to the row button.
  function focusRow(id, focusInput) {
    if (!rowsEl) return;
    try {
      var sel = '[data-pk-id="' + String(id || '').replace(/["\\]/g, '') + '"]';
      var row = rowsEl.querySelector(sel);
      if (!row) return;
      // Scroll the wrapper (row + open card) into view, not just the row, so
      // an expansion opened near the bottom of the popup is fully revealed.
      var scroller = (row.parentNode && row.parentNode.classList && row.parentNode.classList.contains('pk-row'))
        ? row.parentNode : row;
      scroller.scrollIntoView({ block: 'nearest' });
      if (focusInput) {
        var inp = row.parentNode && row.parentNode.querySelector('.pk-expand input');
        if (inp) { inp.focus(); inp.select(); return; }
      }
      try { row.focus({ preventScroll: true }); } catch (e) { row.focus(); }
    } catch (e) {}
  }

  function closeExpansion(id) {
    editingId = null;
    mgrEdit = false;
    render();
    focusRow(id, false);
  }

  /* Proton-style detail: the same fields Proton Pass shows for a passkey —
   * Username, Domain, Key, Created at, Device (+ the Authenticator version). */
  function fmtCreated(ts) {
    try {
      return new Date(ts).toLocaleString(undefined,
        { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
    } catch (e) { return ''; }
  }
  function buildDetail(p) {
    var d = document.createElement('div');
    d.className = 'pk-detail';
    var fields = [
      ['Username', p.username || p.displayName || '', false],
      ['Domain', p.rpId || hostOf(p.origin || ''), false],
      ['Key', p.keyId || '', true],
      ['Created at', p.createdAt ? fmtCreated(p.createdAt) : '', false],
      ['Device', p.device || '', false],
      ['Version', extVersion || '', false]
    ];
    for (var i = 0; i < fields.length; i++) {
      var f = document.createElement('div');
      f.className = 'f';
      var kk = document.createElement('span');
      kk.className = 'k'; kk.textContent = fields[i][0];
      var vv = document.createElement('span');
      vv.className = 'v' + (fields[i][2] ? ' mono' : '');
      vv.textContent = fields[i][1] || '—';
      if (fields[i][0] === 'Key' && fields[i][1]) vv.title = fields[i][1];
      f.appendChild(kk); f.appendChild(vv);
      d.appendChild(f);
    }
    return d;
  }

  function deletePasskey(p, card) {
    if (!card) return;
    // Only one pending confirmation at a time (in-card strip replaces the
    // browser-sized native confirm() so it fits the popup window).
    var scope = document.getElementById('passkey-section') || document;
    var prev = scope.querySelector('.pk-confirm');
    if (prev) { try { prev.remove(); } catch (e) {} }
    var bar = buildConfirmBar(p, function (yesBtn) {
      yesBtn.disabled = true;
      send({ action: 'passkeyDelete', id: p.id }).then(function (r) {
        if (r && r.success) {
          cache = cache.filter(function (x) { return x.id !== p.id; });
          if (editingId === p.id) { editingId = null; mgrEdit = false; }
          render();
        } else { yesBtn.disabled = false; }
      });
    });
    card.appendChild(bar);
  }
  function buildConfirmBar(p, onYes) {
    var bar = document.createElement('div');
    bar.className = 'pk-confirm';
    bar.setAttribute('role', 'alertdialog');
    bar.setAttribute('aria-label', 'Confirm delete');
    var msg = document.createElement('span');
    msg.className = 'msg';
    msg.textContent = 'Delete “' + String(p.label || p.rpId) + '”?';
    var yes = document.createElement('button');
    yes.type = 'button'; yes.className = 'pk-cbtn pk-cyes'; yes.textContent = 'Delete';
    var no = document.createElement('button');
    no.type = 'button'; no.className = 'pk-cbtn pk-cno'; no.textContent = 'Cancel';
    bar.appendChild(msg); bar.appendChild(yes); bar.appendChild(no);
    no.addEventListener('click', function (e) {
      e.preventDefault(); e.stopPropagation();
      try { bar.remove(); } catch (err) {}
    });
    yes.addEventListener('click', function (e) {
      e.preventDefault(); e.stopPropagation();
      onYes(yes);
    });
    bar.addEventListener('click', function (e) { e.stopPropagation(); });
    bar.addEventListener('keydown', function (e) {
      e.stopPropagation();
      if (e.key === 'Escape') { try { bar.remove(); } catch (err) {} }
    });
    setTimeout(function () { try { no.focus(); } catch (e) {} }, 0);
    return bar;
  }

  /* In-place detail / rename card, rendered inside the clicked row's
   * .pk-row wrapper right below that row (never at the end of the list).
   * The ✕ button in the top-right corner collapses it back to the plain row. */
  function buildExpansion(p) {
    var box = document.createElement('div');
    box.className = 'pk-edit pk-expand';
    box.setAttribute('data-pk-expand', String(p.id || ''));
    box.setAttribute('role', 'region');
    box.setAttribute('aria-label', 'Passkey details');

    var head = document.createElement('div');
    head.className = 'pk-edit-head';
    var h = document.createElement('div');
    h.className = 'pk-edit-title';
    var x = document.createElement('button');
    x.type = 'button';
    x.className = 'pk-close';
    x.title = 'Close';
    x.setAttribute('aria-label', 'Close passkey details');
    x.innerHTML = CLOSE_SVG;
    x.addEventListener('click', function (e) {
      e.preventDefault(); e.stopPropagation();
      closeExpansion(p.id);
    });
    x.addEventListener('keydown', function (e) { e.stopPropagation(); });
    head.appendChild(h);
    head.appendChild(x);
    box.appendChild(head);

    box.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape') {
        ev.stopPropagation();
        closeExpansion(p.id);
      }
    });

    if (!mgrEdit) {
      /* ---- view mode: Proton-style details + actions ---- */
      h.textContent = (p.label || p.rpId) + ' — details';
      box.appendChild(buildDetail(p));
      var row2 = document.createElement('div');
      row2.className = 'pk-edit-row';
      var renBtn = document.createElement('button');
      renBtn.type = 'button';
      renBtn.className = 'pk-btn';
      renBtn.textContent = 'Rename';
      var del = document.createElement('button');
      del.type = 'button';
      del.className = 'pk-btn pk-danger';
      del.textContent = 'Delete';
      row2.appendChild(renBtn);
      row2.appendChild(del);
      box.appendChild(row2);

      renBtn.addEventListener('click', function (e) {
        e.stopPropagation();
        mgrEdit = true;
        render();
        focusRow(p.id, true);
      });
      del.addEventListener('click', function (e) {
        e.stopPropagation();
        // Same in-card confirmation strip as the corner 🗑 — no native dialog.
        var rowEl = null;
        try {
          rowEl = document.querySelector('#passkey-section [data-pk-id="' +
            String(p.id).replace(/["\\]/g, '') + '"]');
        } catch (err) {}
        if (rowEl) { deletePasskey(p, rowEl); return; }
        del.disabled = true;
        send({ action: 'passkeyDelete', id: p.id }).then(function (r) {
          if (r && r.success) {
            cache = cache.filter(function (x2) { return x2.id !== p.id; });
            editingId = null; mgrEdit = false;
            render();
          } else { del.disabled = false; }
        });
      });
      return box;
    }

    /* ---- edit mode: rename editor ---- */
    h.textContent = (p.label || p.rpId) + ' — rename';
    var row1 = document.createElement('div');
    row1.className = 'pk-edit-row';
    var inp = document.createElement('input');
    inp.type = 'text';
    inp.maxLength = 120;
    inp.value = p.label || p.rpId;
    inp.setAttribute('aria-label', 'Passkey name');
    var sv = document.createElement('button');
    sv.type = 'button';
    sv.className = 'pk-btn';
    sv.textContent = 'Save';
    row1.appendChild(inp);
    row1.appendChild(sv);
    var rowB = document.createElement('div');
    rowB.className = 'pk-edit-row';
    var back = document.createElement('button');
    back.type = 'button';
    back.className = 'pk-btn';
    back.textContent = 'Cancel';
    rowB.appendChild(back);
    box.appendChild(row1);
    box.appendChild(rowB);

    inp.addEventListener('keydown', function (ev) {
      ev.stopPropagation();
      if (ev.key === 'Enter') sv.click();
      if (ev.key === 'Escape') {
        mgrEdit = false;
        render();
        focusRow(p.id, false);
      }
    });
    sv.addEventListener('click', function (e) {
      e.stopPropagation();
      var v = inp.value.trim();
      if (!v) return;
      sv.disabled = true;
      send({ action: 'passkeyRename', id: p.id, label: v }).then(function (r) {
        if (r && r.success) {
          p.label = v;
          mgrEdit = false; // back to details with the new name
          render();
          focusRow(p.id, false);
        } else { sv.disabled = false; }
      });
    });
    back.addEventListener('click', function (e) {
      e.stopPropagation();
      mgrEdit = false;
      render();
      focusRow(p.id, false);
    });
    return box;
  }

  function setTotpVisible(visible) {
    // Hide the compiled-Vue TOTP entries while the Passkeys tab is active.
    // We cannot touch Vue internals; CSS class on #codes does the job.
    try {
      var codes = document.getElementById('codes');
      if (codes) codes.classList.toggle('pk-show-passkeys', !visible);
    } catch (e) {}
  }

  function render() {
    if (!rowsEl) return;
    rowsEl.innerHTML = '';
    setTotpVisible(activeTab === 'totp');
    sectionEl.classList.toggle('pk-tab-passkeys', activeTab === 'passkeys');
    var badge = document.getElementById('passkey-count');
    if (badge) badge.textContent = cache.length ? String(cache.length) : '';
    if (activeTab === 'totp') {
      rowsEl.style.display = 'none';
      if (hintEl) hintEl.style.display = 'none';
      return;
    }
    rowsEl.style.display = '';
    if (!cache.length) {
      editingId = null; mgrEdit = false;
      hintEl.style.display = '';
      hintEl.textContent = 'No passkeys yet — they will appear here after you create one.';
      return;
    }
    var vis = cache.filter(matchSearch);
    if (!vis.length) {
      editingId = null; mgrEdit = false;
      hintEl.style.display = '';
      hintEl.textContent = 'No passkey matches the search.';
      return;
    }
    hintEl.style.display = 'none';
    vis.forEach(function (p) {
      var isOpen = editingId === p.id;
      var wrap = document.createElement('div');
      wrap.className = 'pk-row' + (isOpen ? ' pk-row-open' : '');
      wrap.setAttribute('data-pk-row', String(p.id || ''));
      wrap.appendChild(buildRow(p));
      if (isOpen) wrap.appendChild(buildExpansion(p));
      rowsEl.appendChild(wrap);
    });
    if (editingId && mgrEdit) focusRow(editingId, true);
  }

  function refresh() {
    send({ action: 'passkeyList' }).then(function (r) {
      cache = (r && r.success && Array.isArray(r.passkeys)) ? r.passkeys : [];
      if (r && r.version) extVersion = r.version;
      render();
      listReady = true;
    });
  }

  function mountSection() {
    if (sectionEl) return true;
    /* Report "not yet" honestly. This used to return true when #codes was
       still missing, which made boot() claim success on a container that did
       not exist — the only reason the old code needed a 250 ms retry loop. */
    if (!document.getElementById('codes')) return false;
    var codes = document.getElementById('codes');
    sectionEl = document.createElement('div');
    sectionEl.id = 'passkey-section';
    sectionEl.setAttribute('aria-label', 'Passkeys');

    // Tab bar: [ One-time codes | Passkeys (n) ] — same pill language as
    // the rest of the popup, fully separated from the TOTP list.
    var tabs = document.createElement('div');
    tabs.className = 'pk-tabs';
    tabs.setAttribute('role', 'tablist');
    var tabTotp = document.createElement('button');
    tabTotp.type = 'button';
    tabTotp.className = 'pk-tab pk-tab-active';
    tabTotp.setAttribute('role', 'tab');
    tabTotp.textContent = 'One-time codes';
    var tabPk = document.createElement('button');
    tabPk.type = 'button';
    tabPk.className = 'pk-tab';
    tabPk.setAttribute('role', 'tab');
    var tabPkLabel = document.createElement('span');
    tabPkLabel.textContent = 'Passkeys ';
    var badge = document.createElement('span');
    badge.className = 'passkey-count';
    badge.id = 'passkey-count';
    tabPk.appendChild(tabPkLabel);
    tabPk.appendChild(badge);
    tabs.appendChild(tabTotp);
    tabs.appendChild(tabPk);

    // ⚙ gear: fallback-policy panel (exclusive = never auto-forward
    // passkey requests to the browser / other passkey extensions).
    var gear = document.createElement('button');
    gear.type = 'button';
    gear.className = 'pk-gear';
    gear.id = 'pk-gear';
    gear.title = 'Passkey request settings';
    gear.setAttribute('aria-label', 'Passkey request settings');
    gear.setAttribute('aria-expanded', 'false');
    gear.innerHTML = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" ' +
      'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="pointer-events:none">' +
      '<circle cx="12" cy="12" r="3"/>' +
      '<path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.01a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>';
    tabs.appendChild(gear);

    // ⇅ Backup / restore. passkeys are absent from the OTP backup and the OTP
    // export, so they need their own round trip — and the only page that
    // implements it is view/passkeys.html. The popup used to rely on a button
    // injected into the header by dist/passkey-header.js, which had to go
    // because it overflowed the 320px header. Put the entry point where the
    // passkeys actually are.
    var backupBtn = document.createElement('button');
    backupBtn.type = 'button';
    backupBtn.className = 'pk-gear pk-backup-btn';
    backupBtn.id = 'pk-backup-btn';
    backupBtn.title = 'Back up / restore passkeys';
    backupBtn.setAttribute('aria-label', 'Back up / restore passkeys');
    backupBtn.innerHTML = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" ' +
      'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="pointer-events:none">' +
      '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>' +
      '<path d="M7 10l5 5 5-5"/><path d="M12 15V3"/></svg>';
    backupBtn.addEventListener('click', function (e) {
      e.preventDefault();
      e.stopPropagation();
      openManager();
    });
    tabs.appendChild(backupBtn);

    // Preferences panel (hidden until the gear is pressed).
    var prefsEl = document.createElement('div');
    prefsEl.className = 'pk-prefs hidden';
    prefsEl.id = 'pk-prefs';
    prefsEl.innerHTML =
      '<div class="pk-prefs-title">Passkey request handling</div>' +
      '<label class="pk-prefs-row" for="pk-exclusive">' +
      '<input type="checkbox" id="pk-exclusive" />' +
      '<span class="pk-prefs-body">' +
      '<b>Exclusive — priority to Authenticator</b>' +
      '<small>Never send passkey requests automatically to the browser or other ' +
      'passkey extensions. If no passkey matches, you get a one-time ' +
      '“Continue in browser” choice instead.</small>' +
      '</span></label>' +
      '<div class="pk-prefs-state" id="pk-prefs-state"></div>';
    var prefsLoaded = false;
    function prefsState(text, ok) {
      var el = document.getElementById('pk-prefs-state');
      if (!el) return;
      el.textContent = text || '';
      el.classList.toggle('bad', ok === false);
      if (text && ok !== false) {
        clearTimeout(prefsState.t);
        prefsState.t = setTimeout(function () { el.textContent = ''; }, 1600);
      }
    }
    function loadPrefs() {
      send({ action: 'passkeyPrefs' }).then(function (r) {
        if (!r || !r.success) { prefsState('Could not load settings.', false); return; }
        var cb = document.getElementById('pk-exclusive');
        if (cb) cb.checked = (r.policy === 'exclusive');
        prefsLoaded = true;
      });
    }
    gear.addEventListener('click', function (e) {
      e.stopPropagation();
      var open = prefsEl.classList.contains('hidden');
      prefsEl.classList.toggle('hidden', !open);
      gear.classList.toggle('pk-gear-on', open);
      gear.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (open && !prefsLoaded) loadPrefs();
    });
    prefsEl.addEventListener('change', function (e) {
      var t = e.target;
      if (!t || t.id !== 'pk-exclusive') return;
      var want = t.checked ? 'exclusive' : 'auto';
      prefsState('Saving…');
      send({ action: 'passkeyPrefs', set: want }).then(function (r) {
        if (r && r.success) prefsState('Saved ✓');
        else { prefsState('Save failed.', false); t.checked = (want !== 'exclusive'); }
      });
    });
    prefsEl.addEventListener('click', function (e) { e.stopPropagation(); });

    var selectTab = function (which) {
      activeTab = which;
      editingId = null;
      mgrEdit = false;
      tabTotp.classList.toggle('pk-tab-active', which === 'totp');
      tabPk.classList.toggle('pk-tab-active', which === 'passkeys');
      render();
    };
    tabTotp.addEventListener('click', function (e) { e.stopPropagation(); selectTab('totp'); });
    tabPk.addEventListener('click', function (e) { e.stopPropagation(); selectTab('passkeys'); });

    hintEl = document.createElement('div');
    hintEl.className = 'passkey-hint';
    hintEl.style.display = 'none';

    rowsEl = document.createElement('div');
    rowsEl.className = 'passkey-rows';

    sectionEl.appendChild(tabs);
    sectionEl.appendChild(prefsEl);
    sectionEl.appendChild(hintEl);
    sectionEl.appendChild(rowsEl);
    // Tab switcher [One-time codes | Passkeys | ⚙] sits at the TOP of the
    // list area (above the TOTP entries), not buried below a long TOTP list.
    if (codes.firstChild) codes.insertBefore(sectionEl, codes.firstChild);
    else codes.appendChild(sectionEl);
    tabEls = { totp: tabTotp, pk: tabPk };
    return true;
  }

  function hookSearch() {
    var input = document.getElementById('searchInput');
    if (!input || input.__pkHooked) return;
    input.__pkHooked = true;
    input.addEventListener('input', function () {
      searchTerm = (input.value || '').trim().toLowerCase();
      render();
    });
  }

  function boot() {
    if (!mountSection()) return false;
    hookSearch();
    refresh();
    // Never hold the first paint hostage to a background round trip.
    setTimeout(function () { listReady = true; }, 300);
    return true;
  }

  // Mount in the SAME FRAME the container appears.
  //
  // This used to poll every 250 ms, and kept calling boot() for four ticks
  // before stopping — so the tab bar landed a quarter of a second after the
  // popup was already on screen, and each extra tick fired another
  // passkeyList round trip. Because the bar is inserted ABOVE the search box
  // and the code list, its late arrival shoved both of them down: the
  // "everything loads in pieces" the popup showed on open.
  //
  // A MutationObserver callback runs as a microtask, i.e. after Vue inserts
  // #codes but BEFORE the browser paints, so the bar is part of the very
  // first frame. The rAF loop only covers the sliver of time before the
  // observer's first callback.
  var booted = false;
  function tryBoot() {
    if (booted) return true;
    if (!document.getElementById('codes')) return false;
    try { booted = boot(); } catch (e) { booted = false; }
    return booted;
  }
  if (!tryBoot()) {
    var mo = new MutationObserver(function () {
      if (tryBoot()) mo.disconnect();
    });
    try { mo.observe(document.documentElement, { childList: true, subtree: true }); } catch (e) {}
    (function tick(n) {
      if (tryBoot() || n > 90) return;
      requestAnimationFrame(function () { tick(n + 1); });
    })(0);
    /* If the popup's own tree never shows up, stop watching instead of
     * holding an observer for the life of the window. */
    setTimeout(function () { try { mo.disconnect(); } catch (e) {} }, 5000);
  }
  try {
    chrome.storage.onChanged.addListener(function (changes, area) {
      if (area === 'local' && changes && changes.AuthPasskeys) refresh();
    });
  } catch (e) {}
  document.addEventListener('visibilitychange', function () { if (!document.hidden) refresh(); });
  window.addEventListener('focus', refresh);
})();
