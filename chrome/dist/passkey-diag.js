/* Diagnostics page logic (view/diag.html). Runs inside the extension,
 * so it has chrome.* APIs: reads the log ring, content-script
 * registrations, host permissions and its own injection markers.
 */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var summary = $('summary'), ring = $('ring'), scripts = $('scripts'),
    perms = $('perms'), markers = $('markers'),
    refreshBtn = $('refresh'), copyBtn = $('copy'), copied = $('copied');

  function send(msg) {
    return new Promise(function (res) {
      try { chrome.runtime.sendMessage(msg, function (r) { res(chrome.runtime.lastError ? { __err: String(chrome.runtime.lastError.message || chrome.runtime.lastError) } : r); }); }
      catch (e) { res({ __err: String((e && e.message) || e) }); }
    });
  }
  function esc(v) {
    try { return JSON.stringify(v, null, 1); }
    catch (e) { return String(v); }
  }
  function load() {
    summary.textContent = 'loading…';
    ring.textContent = 'loading…';
    scripts.textContent = 'loading…';
    perms.textContent = 'loading…';
    markers.textContent = 'loading…';
    send({ action: 'passkeyDiagBundle' }).then(function (b) {
      if (!b || b.__err) {
        summary.textContent = 'BACKGROUND UNREACHABLE: ' + ((b && b.__err) || 'no response') +
          '\n=> background script is not running. Check about:debugging Errors.';
        ring.textContent = '(unavailable)';
        scripts.textContent = '(unavailable)';
        perms.textContent = '(unavailable)';
      } else {
        var lines = [];
        lines.push('version: ' + (b.version || '?'));
        lines.push('background: ' + (b.alive ? 'ALIVE' : 'DEAD?'));
        lines.push('selfTest: ' + (b.selfTest || 'unknown'));
        lines.push('dynamicRegistration: ' + (b.dynReg || 'unknown'));
        lines.push('bgLoadError: ' + (b.bgLoadError || 'none'));
        lines.push('bgFatal: ' + (b.bgFatal || 'none'));
        lines.push('messageShim: ' + (b.shim || 'ABSENT (legacy listeners may steal replies)'));
        lines.push('rpIdDomainCheck: ' + (b.psl || 'unknown'));
        lines.push('hostAccess(webauthn.io): ' + (b.hasAccess === true ? 'YES' : b.hasAccess === false ? 'NO' : '?'));
        lines.push('popupWindow: ' + (b.popupKind || 'n/a'));
        lines.push('storedPasskeys: ' + (b.nKeys == null ? '?' : b.nKeys));
        if (b.keysByRpId && Object.keys(b.keysByRpId).length) {
          lines.push('keysByRpId: ' + Object.keys(b.keysByRpId).sort().map(function (k) {
            return k + '=' + b.keysByRpId[k];
          }).join(', '));
        }
        /* Did a create ceremony ever reach the background, and what did we
         * answer? If this is null after a failed registration, the site
         * never called us and the browser made the passkey itself. */
        if (b.lastCreate) {
          var lc = b.lastCreate;
          lines.push('lastCreate: ' + (lc.ok ? 'ANSWERED' : 'FAILED') +
            ' at ' + new Date(lc.at).toISOString().slice(11, 19) +
            ' origin=' + lc.origin + ' rpId=' + (lc.rpId || '?') +
            ' credId=' + lc.credIdLen + 'B' + (lc.error ? ' error=' + lc.error : ''));
        } else {
          lines.push('lastCreate: NONE — no create ceremony has reached the background');
        }
        lines.push('pendingCeremonies: ' + (b.nPending == null ? '?' : b.nPending));
        summary.textContent = lines.join('\n');
        ring.textContent = (b.ring && b.ring.length) ? b.ring.join('\n') : '(empty — background produced no logs yet)';
        scripts.textContent = esc(b.scripts || '(n/a)');
        perms.textContent = esc(b.perms || '(n/a)');
      }
      var d = document.documentElement.dataset || {};
      markers.textContent = JSON.stringify({
        userAgent: navigator.userAgent,
        url: location.href,
        relayMarker: d.authpkRelay || null
      }, null, 1);
    });
  }
  refreshBtn.addEventListener('click', load);

  /* ---------- Google TOTP detection probe ----------
   * Runs exactly the lookup the popup performs against the active tab, so
   * "the popup shows every account" can be narrowed down to: wrong tab,
   * content script missing, or nothing detected on the page.
   */
  var totpEl = $('totp'), totpBtn = $('checktotp');
  function totpReport(out) {
    if (totpEl) totpEl.textContent = JSON.stringify(out, null, 1);
  }
  function probeTotp() {
    var helper = globalThis.AuthenticatorGoogleTotp;
    totpReport({ status: 'checking…' });
    if (!helper) { totpReport({ status: 'FAIL', why: 'dist/google-totp-common.js did not load' }); return; }
    chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
      var tab = tabs && tabs[0];
      if (chrome.runtime.lastError || !tab || !tab.id) {
        totpReport({ status: 'FAIL', why: 'no active tab', lastError: chrome.runtime.lastError ? String(chrome.runtime.lastError.message || chrome.runtime.lastError) : null });
        return;
      }
      var out = {
        activeTabUrl: tab.url || '(url hidden — host access not granted for this tab)',
        stage: null,
        detectedEmail: null,
        detectedFrom: null,
        candidates: [],
        contentScriptAnswered: false,
        injectedOnDemand: false,
        remembered: null,
        note: ''
      };
      var finish = function (r) {
        out.contentScriptAnswered = !!r;
        out.stage = r ? !!r.stage : null;
        out.detectedEmail = (r && r.email) || null;
        out.detectedFrom = (r && r.source) || null;
        out.candidates = (r && Array.isArray(r.candidates)) ? r.candidates : [];
        if (!r) {
          out.note = 'The content script did not answer. The page may be restricted, or host access for it is disabled.';
        } else if (!out.stage) {
          out.note = 'This tab is not asking for a one-time code. Open the 2FA / "enter your code" step and press Check again.';
        } else if (!out.detectedEmail && !out.candidates.length) {
          out.note = 'The page does not show the account. The popup will use the address remembered from the sign-in step, if it has one.';
        } else {
          out.note = 'Detection OK. Opening the popup on this tab should list exactly one account.';
        }
        chrome.runtime.sendMessage({ action: 'accountMemory', tabId: tab.id }, function (remembered) {
          if (!chrome.runtime.lastError && remembered) out.remembered = remembered;
          totpReport(out);
        });
      };
      chrome.tabs.sendMessage(tab.id, { action: 'googleTotpContext' }, { frameId: 0 }, function (r) {
        if (!chrome.runtime.lastError && r) { finish(r); return; }
        out.note = 'Content script did not answer — injecting it now…';
        totpReport(out);
        try {
          chrome.scripting.executeScript(
            { target: { tabId: tab.id, frameIds: [0] }, files: ['dist/google-totp-common.js', 'dist/google-totp-content.js'] },
            function () {
              out.injectedOnDemand = true;
              var injErr = chrome.runtime.lastError;
              if (injErr) {
                out.note = 'Injection FAILED: ' + String(injErr.message || injErr) +
                  ' — the extension most likely lacks host access for this page.';
                totpReport(out);
                return;
              }
              chrome.tabs.sendMessage(tab.id, { action: 'googleTotpContext' }, { frameId: 0 }, function (r2) {
                finish(r2);
                if (out.injectedOnDemand && !out.contentScriptAnswered) {
                  out.note = 'Injected, but still no answer — the page may be blocking scripts.';
                  totpReport(out);
                }
              });
            });
        } catch (e) {
          out.note = 'Injection threw: ' + String((e && e.message) || e);
          totpReport(out);
        }
      });
    });
  }
  if (totpBtn) totpBtn.addEventListener('click', probeTotp);
  copyBtn.addEventListener('click', function () {
    var all = ['== SUMMARY ==', summary.textContent, '', '== LOG RING ==', ring.textContent,
      '', '== CONTENT SCRIPTS ==', scripts.textContent, '', '== PERMISSIONS ==', perms.textContent,
      '', '== MARKERS ==', markers.textContent,
      '', '== GOOGLE TOTP DETECTION ==', totpEl ? totpEl.textContent : '(n/a)'].join('\n');
    var done = function () { copied.style.display = ''; setTimeout(function () { copied.style.display = 'none'; }, 1500); };
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(all).then(done, done);
      else done();
    } catch (e) { done(); }
  });
  load();
})();
