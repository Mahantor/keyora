/* Authenticator Passkey management page logic (view/passkeys.html, glass UI) */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var loading = $('loading'), main = $('main'), list = $('list'),
    q = $('q'), locked = $('locked'), err = $('err'),
    gear = $('gear'), prefs = $('pk-prefs'), countEl = $('count');
  var all = [], busy = false, prefsLoaded = false, extVersion = '';

  function hostOf(o) { try { return new URL(o).hostname; } catch (e) { return String(o || ''); } }
  function fmtCreated(ts) {
    try {
      return new Date(ts).toLocaleString(undefined,
        { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
    } catch (e) { return fmtDate(ts); }
  }

  function send(msg) {
    return new Promise(function (res) {
      try { chrome.runtime.sendMessage(msg, function (r) { res(chrome.runtime.lastError ? null : r); }); }
      catch (e) { res(null); }
    });
  }
  function showErr(m) { err.textContent = m; err.classList.remove('hidden'); }
  function hideErr() { err.classList.add('hidden'); }
  function fmtDate(ts) {
    try { return new Date(ts).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }); }
    catch (e) { return ''; }
  }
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
  function keySvg() {
    return '<svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>';
  }
  var TRASH_SVG = '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" ' +
    'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="pointer-events:none">' +
    '<path d="M3 6h18"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>' +
    '<path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>';
  var PENCIL_SVG = '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" ' +
    'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="pointer-events:none">' +
    '<path d="M17 3a2.83 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5L17 3z"/></svg>';

  /* Proton-style detail: the same fields Proton Pass shows for a passkey —
   * Username, Domain, Key, Created at, Device (+ the Authenticator version). */
  function buildDetail(p, withClose) {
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
    if (withClose) {
      var acts = document.createElement('div');
      acts.className = 'pk-detail-acts';
      var cl = document.createElement('button');
      cl.type = 'button'; cl.className = 'pk-btn'; cl.textContent = 'Close';
      cl.addEventListener('click', function (e) {
        e.preventDefault(); e.stopPropagation();
        try { d.remove(); } catch (err) {}
      });
      acts.appendChild(cl);
      d.appendChild(acts);
    }
    return d;
  }
  function toggleDetail(p, card) {
    var open = card.querySelector('.pk-detail');
    var others = list.querySelectorAll('.pk-detail');
    var i;
    if (open) { try { open.remove(); } catch (e) {} return; }
    for (i = 0; i < others.length; i++) { try { others[i].remove(); } catch (e) {} }
    // Don't stack detail on top of an open rename editor.
    var eds = list.querySelectorAll('.pk-editor');
    for (i = 0; i < eds.length; i++) { try { eds[i].remove(); } catch (e) {} }
    card.appendChild(buildDetail(p, true));
  }

  function deletePasskey(p, card) {
    if (busy || !card) return;
    // Only one pending confirmation at a time.
    var prev = list.querySelector('.pk-confirm');
    if (prev) { try { prev.remove(); } catch (e) {} }
    var bar = buildConfirmBar(p, function (yesBtn) {
      busy = true;
      yesBtn.disabled = true;
      send({ action: 'passkeyDelete', id: p.id }).then(function (r) {
        busy = false;
        if (r && r.success) { all = all.filter(function (x) { return x.id !== p.id; }); render(); }
        else { showErr('Delete failed.'); yesBtn.disabled = false; }
      });
    });
    card.appendChild(bar);
  }
  /* In-card confirm strip (replaces the browser-sized native confirm()). */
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
    // Safe default focus: Cancel (Enter must never delete by accident).
    setTimeout(function () { try { no.focus(); } catch (e) {} }, 0);
    return bar;
  }

  /* ---- ⚙ preferences (fallback policy) ---- */
  function prefsState(text, ok) {
    var el = $('pk-prefs-state');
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
      var cb = $('pk-exclusive');
      if (cb) cb.checked = (r.policy === 'exclusive');
      prefsLoaded = true;
    });
  }
  if (gear && prefs) {
    gear.addEventListener('click', function () {
      var open = prefs.classList.contains('hidden');
      prefs.classList.toggle('hidden', !open);
      gear.classList.toggle('on', open);
      gear.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (open && !prefsLoaded) loadPrefs();
    });
    prefs.addEventListener('change', function (e) {
      var t = e.target;
      if (!t || t.id !== 'pk-exclusive') return;
      var want = t.checked ? 'exclusive' : 'auto';
      prefsState('Saving…');
      send({ action: 'passkeyPrefs', set: want }).then(function (r) {
        if (r && r.success) prefsState('Saved ✓');
        else { prefsState('Save failed.', false); t.checked = (want !== 'exclusive'); }
      });
    });
  }

  /* ---- backup / restore ----
   * Passkeys live in chrome.storage.local under their own key and are not
   * part of the OTP backup (Drive/Dropbox/OneDrive) or the OTP export, so
   * without this they could never be restored after a profile reset.
   * The file contains private key material — it is written in exactly the
   * shape it is stored in, so a passphrase-protected vault stays encrypted.
   */
  var bkExport = $('bk-export'), bkImport = $('bk-import'), bkFile = $('bk-file'), bkState = $('bk-state');
  function bkMsg(text, bad) {
    if (!bkState) return;
    bkState.textContent = text || '';
    bkState.classList.toggle('bad', bad === true);
    if (text && bad !== true) {
      clearTimeout(bkMsg.t);
      bkMsg.t = setTimeout(function () { bkState.textContent = ''; }, 5000);
    }
  }
  if (bkExport) {
    bkExport.addEventListener('click', function () {
      if (busy) return;
      busy = true; bkExport.disabled = true;
      bkMsg('Preparing…');
      send({ action: 'passkeyExport' }).then(function (r) {
        busy = false; bkExport.disabled = false;
        if (!r || !r.success) { bkMsg('Export failed.', true); return; }
        if (!r.count) { bkMsg('Nothing to export yet.', true); return; }
        try {
          var blob = new Blob([r.json], { type: 'application/json' });
          var url = URL.createObjectURL(blob);
          var a = document.createElement('a');
          a.href = url;
          a.download = 'authenticator-passkeys-' + new Date().toISOString().slice(0, 10) + '.json';
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(function () { try { URL.revokeObjectURL(url); } catch (e) {} }, 30000);
          bkMsg('Backed up ' + r.count + ' passkey' + (r.count === 1 ? '' : 's') + ' — keep this file safe, it holds your keys.');
        } catch (e) { bkMsg('Could not save the file.', true); }
      });
    });
  }
  if (bkImport) {
    bkImport.addEventListener('click', function () {
      if (busy || !bkFile) return;
      bkFile.value = '';
      bkFile.click();
    });
  }
  if (bkFile) {
    bkFile.addEventListener('change', function () {
      var f = bkFile.files && bkFile.files[0];
      if (!f) return;
      busy = true; if (bkImport) bkImport.disabled = true;
      bkMsg('Reading…');
      var reader = new FileReader();
      reader.onerror = function () {
        busy = false; if (bkImport) bkImport.disabled = false;
        bkMsg('Could not read the file.', true);
      };
      reader.onload = function () {
        send({ action: 'passkeyImport', json: String(reader.result || '') }).then(function (r) {
          busy = false; if (bkImport) bkImport.disabled = false;
          if (!r || !r.success) { bkMsg('Restore failed — that is not a passkey backup file.', true); return; }
          if (!r.added) {
            bkMsg(r.skipped
              ? 'Already up to date — ' + r.skipped + ' passkey(s) were present.'
              : 'No usable passkeys found in that file.', !r.skipped);
            return;
          }
          var msg = 'Restored ' + r.added +
            (r.skipped ? ', skipped ' + r.skipped + ' already present' : '') + '.';
          if (r.rewrapped) msg += ' Re-encrypted ' + r.rewrapped + ' for this vault.';
          // These records imported fine but their key material is still
          // wrapped with a passphrase this vault does not have, so they will
          // not authenticate until it is unlocked with the original one.
          if (r.locked) {
            bkMsg(msg + ' ' + r.locked + ' of them are still locked by the original ' +
              'passphrase — unlock the vault with that passphrase to use them.', true);
          } else {
            bkMsg(msg);
          }
          send({ action: 'passkeyList' }).then(function (l) {
            if (l && l.success) { all = l.passkeys || []; extVersion = l.version || extVersion; render(); }
          });
        });
      };
      reader.readAsText(f);
    });
  }

  function render() {
    hideErr();
    list.innerHTML = '';
    if (countEl) {
      countEl.textContent = all.length ? String(all.length) : '';
      countEl.classList.toggle('hidden', !all.length);
    }
    var term = (q.value || '').trim().toLowerCase();
    var items = all.filter(function (p) {
      if (!term) return true;
      return ((p.label || '') + ' ' + (p.rpId || '') + ' ' + (p.username || '') + ' ' + (p.origin || '')).toLowerCase().indexOf(term) >= 0;
    });
    if (!items.length) {
      var e = document.createElement('div');
      e.className = 'pk-empty-list';
      if (all.length) {
        e.textContent = 'No passkey matches your search.';
      } else {
        e.innerHTML = '<div style="font-size:34px;margin-bottom:8px;opacity:.7">' + keySvg().replace('<svg', '<svg width="34" height="34" style="stroke:#6d4aff"') + '</div>' +
          'No passkeys yet. Create one on a site that offers <b>Create passkey</b>, e.g. webauthn.io.';
      }
      list.appendChild(e);
      return;
    }
    items.forEach(function (p) {
      var row = document.createElement('div');
      row.className = 'prow';
      var av = document.createElement('div');
      av.className = 'av'; av.textContent = initial(p.label || p.rpId);
      av.style.background = avTint(p.label || p.rpId);
      var info = document.createElement('div');
      info.className = 'info';
      var t = document.createElement('div');
      t.className = 't'; t.textContent = p.label || p.rpId;
      var s = document.createElement('div');
      s.className = 's'; s.textContent = (p.username ? p.username + '  ·  ' : '') + (p.rpId || '');
      var d = document.createElement('div');
      d.className = 'd'; d.textContent = (p.origin || '') + (p.createdAt ? '  ·  ' + fmtDate(p.createdAt) : '');
      info.appendChild(t); info.appendChild(s); info.appendChild(d);
      // Corner cluster: [✎ edit] [🗑 delete], top-right of the card.
      var eb = document.createElement('button');
      eb.type = 'button';
      eb.className = 'pk-ren';
      eb.title = 'Rename passkey';
      eb.setAttribute('aria-label', 'Rename passkey "' + (p.label || p.rpId) + '"');
      eb.innerHTML = PENCIL_SVG;
      var xb = document.createElement('button');
      xb.type = 'button';
      xb.className = 'pk-del';
      xb.title = 'Delete passkey';
      xb.setAttribute('aria-label', 'Delete passkey "' + (p.label || p.rpId) + '"');
      xb.innerHTML = TRASH_SVG;
      row.appendChild(av); row.appendChild(info);
      row.appendChild(eb); row.appendChild(xb);
      list.appendChild(row);

      // Clicking the card body (not a button/editor) toggles the detail
      // view — the Proton-style "inspect this passkey" panel.
      row.addEventListener('click', function (e) {
        try {
          if (e.target && e.target.closest &&
            e.target.closest('button, input, .pk-editor, .pk-confirm, .pk-detail')) return;
        } catch (err) {}
        toggleDetail(p, row);
      });

      eb.addEventListener('click', function (e) {
        e.preventDefault(); e.stopPropagation();
        // Close any open detail before editing.
        var det = list.querySelectorAll('.pk-detail');
        for (var i = 0; i < det.length; i++) { try { det[i].remove(); } catch (err) {}
        }
        if (busy) return;
        var eds = list.querySelectorAll('.pk-editor');
        for (var j = 0; j < eds.length; j++) { try { eds[j].remove(); } catch (err2) {} }
        var ed = document.createElement('div');
        ed.className = 'pk-editor';
        var inp = document.createElement('input');
        inp.type = 'text'; inp.maxLength = 120; inp.value = p.label || p.rpId;
        var sv = document.createElement('button'); sv.textContent = 'Save'; sv.type = 'button'; sv.className = 'pk-btn';
        var cc = document.createElement('button'); cc.textContent = 'Cancel'; cc.type = 'button'; cc.className = 'pk-btn';
        ed.appendChild(inp); ed.appendChild(sv); ed.appendChild(cc);
        info.appendChild(ed);
        inp.focus(); inp.select();
        cc.addEventListener('click', function (e2) { e2.stopPropagation(); ed.remove(); });
        inp.addEventListener('keydown', function (ev) { ev.stopPropagation(); if (ev.key === 'Enter') sv.click(); if (ev.key === 'Escape') ed.remove(); });
        sv.addEventListener('click', function (e2) {
          e2.stopPropagation();
          var v = inp.value.trim();
          if (!v || busy) { ed.remove(); return; }
          busy = true; sv.disabled = true;
          send({ action: 'passkeyRename', id: p.id, label: v }).then(function (r) {
            busy = false;
            if (r && r.success) { p.label = v; render(); }
            else { showErr('Rename failed.'); ed.remove(); }
          });
        });
      });
      xb.addEventListener('click', function (e) {
        e.preventDefault(); e.stopPropagation();
        deletePasskey(p, row);
      });
    });
  }

  q.addEventListener('input', render);
  send({ action: 'passkeyList' }).then(function (r) {
    loading.classList.add('hidden');
    main.classList.remove('hidden');
    if (!r || !r.success) { showErr('Could not load passkeys.'); return; }
    all = r.passkeys || [];
    extVersion = r.version || '';
    if (r.locked) locked.classList.remove('hidden');
    render();
  });
})();
