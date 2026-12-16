/* Authenticator — detected-account context, popup side.
 *
 * Asks the content script of the active tab (any http(s) page, not only
 * Google) which account the page is signing in, keeps the answer on the Vuex
 * `accounts` module as `googleTotpIdentity`/`googleTotpEmail`, and mirrors a
 * short version onto <html data-auth-gt-*> for the injected badge
 * (dist/google-totp-badge.js) and view/diag.html.
 *
 * A value only becomes active when it is either strong evidence or matches a
 * saved entry; otherwise the popup keeps its normal behaviour.  This is what
 * stops "support@…" or a masked recovery address from hiding the real codes.
 */
(() => {
  const helper = globalThis.AuthenticatorGoogleTotp;
  let store = null;
  let generation = 0;
  let stopped = false;
  const injected = new Set();
  const detached = new URLSearchParams(location.search).has("googleTotp");
  let sourceId = null;
  // A first open has to inject the content script and ask again, which can
  // take longer than a tab that already runs it — keep the budget generous.
  const CONTEXT_TIMEOUT = 4000;
  const MEMORY_TIMEOUT = 1500;
  const FA = /^fa(?:-|$)/.test(String(document.documentElement.lang || "").toLowerCase());
  const NOT_DETECTED = FA ? "حساب تشخیص داده نشد" : "Account not detected";

  const mirror = (display, source, failed) => {
    try {
      const root = document.documentElement;
      root.dataset.authGtEmail = display || "";
      root.dataset.authGtSource = source || "";
      root.dataset.authGtFailed = failed ? "1" : "";
    } catch { /* ignore */ }
  };

  /* Tabs that can answer "which account is this page signing in?".
   *
   * The toolbar panel is anchored to one window, and Firefox's idea of
   * `currentWindow` is usually that window — but not when the window is a
   * `window.open` popup (a site's "Sign in with Google" window) or when focus
   * moved on.  In those cases the panel used to look at the wrong tab, report
   * nothing and never fill the code.  `authTab()` scans the windows for a
   * Google sign-in tab so there is always a fallback, preferring popup windows
   * and the focused one. */
  const queryTabs = chrome.tabs.query.bind(chrome.tabs);
  const usable = tab => !!tab && Number.isInteger(tab.id) && typeof tab.url === "string" && /^https?:/i.test(tab.url);

  /* The tab of the focused `window.open` popup window. That is the "smaller
   * window" a site's "Sign in with Google" button opens: the panel is anchored
   * to it, but tabs.query({currentWindow}) does not always name it. */
  const focusedPopupTab = async () => {
    let windows = [];
    try {
      windows = await chrome.windows.getAll({ populate: true });
    } catch {
      return null;
    }
    for (const window of windows) {
      if (!window.focused || window.type !== "popup") continue;
      for (const tab of window.tabs || []) {
        if (tab.active && usable(tab) && /^https?:/i.test(tab.url)) return tab;
      }
    }
    return null;
  };

  /* A Google sign-in tab in the focused window: the page that can name the
   * account. Only the focused window counts, so a Google window left open in
   * the background never hijacks an ordinary page. */
  const authTab = async () => {
    let windows = [];
    try {
      windows = await chrome.windows.getAll({ populate: true });
    } catch {
      return null;
    }
    const found = [];
    for (const window of windows) {
      if (!window.focused) continue;
      for (const tab of window.tabs || []) {
        if (!tab.active || !usable(tab) || !helper.route(tab.url)) continue;
        found.push({ tab, window });
      }
    }
    if (!found.length) return null;
    found.sort((a, b) =>
      (b.window.type === "popup" ? 1 : 0) - (a.window.type === "popup" ? 1 : 0) ||
      (b.tab.lastAccessed || 0) - (a.tab.lastAccessed || 0));
    return found[0].tab;
  };

  /* Resolution order matters:
   *   1. the page the panel is already on, when it is a Google sign-in page;
   *   2. the focused popup window (the "smaller window" case);
   *   3. the panel's own window;
   *   4. any focused Google sign-in tab.
   * Before this, only step 3 was consulted, which is why a Google popup
   * window looked like "no account detected" to the extension. */
  const activeTab = async () => {
    let tab = null;
    try {
      tab = (await queryTabs({ active: true, currentWindow: true }))[0] || null;
    } catch {
      tab = null;
    }
    if (usable(tab) && helper.route(tab.url)) return tab;
    const popup = await focusedPopupTab();
    if (popup) return popup;
    if (usable(tab) && /^https?:/i.test(tab.url)) return tab;
    const auth = await authTab();
    return auth || (usable(tab) ? tab : null);
  };

  const selectedTab = async () => {
    if (!detached) return activeTab();
    let windowId = null;
    try {
      const window = await chrome.windows.getCurrent();
      windowId = window && window.id;
    } catch {
      return sourceId !== null ? { id: sourceId } : null;
    }
    if (!Number.isInteger(windowId)) return null;
    let result = null;
    try {
      result = await chrome.runtime.sendMessage({ action: "googleTotpSource", windowId });
    } catch {
      return sourceId !== null ? { id: sourceId } : null;
    }
    const tab = result && result.status === "bound" ? result.tab : null;
    if (tab && Number.isInteger(tab.id)) sourceId = tab.id;
    return tab;
  };

  const context = tab => new Promise(resolve => {
    try {
      chrome.tabs.sendMessage(tab.id, { action: "googleTotpContext" }, { frameId: 0 }, result => {
        resolve(chrome.runtime.lastError ? null : result);
      });
    } catch {
      resolve(null);
    }
  });

  const recall = tabId => new Promise(resolve => {
    let timer = null;
    try {
      timer = setTimeout(() => resolve(null), MEMORY_TIMEOUT);
      chrome.runtime.sendMessage({ action: "accountMemory", tabId }, result => {
        clearTimeout(timer);
        timer = null;
        resolve(chrome.runtime.lastError ? null : result);
      });
    } catch {
      if (timer) clearTimeout(timer);
      resolve(null);
    }
  });

  const normalizeContext = result => {
    if (!result || typeof result !== "object") return null;
    const identity = helper.normalizeIdentity({
      stage: result.stage !== false,
      trusted: result.trusted === true,
      origin: location.origin,
      candidates: Array.isArray(result.candidates) ? result.candidates : []
    });
    return {
      stage: result.stage === true,
      trusted: result.trusted === true,
      // undefined on ordinary sites: "not a Google page", so never gated.
      challenge: result.challenge === false ? false : true,
      identity,
      source: typeof result.source === "string" ? result.source : ""
    };
  };

  const memoryIdentity = memory => {
    if (!memory || !memory.identity) return null;
    const candidates = [];
    const source = typeof memory.source === "string" && memory.source ? memory.source : "remembered from the sign-in step";
    if (memory.identity.email) candidates.push({ type: "email", value: memory.identity.email, score: 80, source });
    if (memory.identity.handle) candidates.push({ type: "handle", value: memory.identity.handle, score: 76, source });
    return helper.normalizeIdentity({ stage: true, trusted: false, candidates });
  };

  const mergeIdentity = (identity, remembered, trusted) => {
    if (!remembered) return identity;
    const candidates = [];
    if (identity && Array.isArray(identity.candidates)) candidates.push(...identity.candidates);
    if (remembered.candidates) candidates.push(...remembered.candidates);
    return helper.normalizeIdentity({
      stage: true,
      trusted: trusted === true || !!(identity && identity.trusted),
      candidates
    });
  };

  /* Applies a context to the store (when it exists), to the <html> mirror and
   * returns the shape the store initializer expects. */
  const apply = context => {
    let identity = context && context.identity ? context.identity : null;
    let failed = !!(identity && identity.failed);
    let active = false;
    let display = "";
    let source = (context && context.source) || "";

    if (identity) {
      if (failed) {
        active = true;
        display = NOT_DETECTED;
        source = "";
      } else if (store) {
        const state = store.state.accounts;
        const picked = helper.selectEntry(state.entries, identity, state.siteName);
        active = !!picked.entry || helper.confident(identity);
        const candidate = picked.candidate || helper.topCandidate(identity);
        display = active && candidate ? candidate.value : "";
        if (active && candidate && candidate.source) source = candidate.source;
      } else {
        active = helper.confident(identity);
        const candidate = helper.topCandidate(identity);
        display = active && candidate ? candidate.value : "";
      }
    }

    /* A 2FA page where the account could not be identified, on a site with
     * more than one saved account, is exactly the case that used to show two
     * codes at once.  Say "not detected" and let the user reveal the list. */
    if (!active && context && context.stage && context.challenge !== false && store &&
        store.state.menu && store.state.menu.smartFilter === true) {
      const state = store.state.accounts;
      const related = helper.siteEntries(state.entries, state.siteName);
      if (related.length > 1) {
        identity = helper.normalizeIdentity({ stage: true, trusted: false, failed: true });
        failed = true;
        active = true;
        display = NOT_DETECTED;
        source = "";
      }
    }

    if (store) {
      store.state.accounts.googleTotpIdentity = active ? identity : null;
      store.state.accounts.googleTotpEmail = active && !failed ? display : null;
    }
    mirror(active ? display : "", active ? source : "", active && failed);
    return active ? { email: display, identity, source, failed } : { email: null, identity: null, source: "", failed: false };
  };

  const readContext = async () => {
    const version = ++generation;
    let timer = null;
    const lookup = async () => {
      const tab = await selectedTab();
      if (!Number.isInteger(tab?.id)) return null;
      if (tab.url && !/^https?:/i.test(tab.url)) return null;
      let result = await context(tab);
      if (!result && !injected.has(`${tab.id}:${tab.url}`) && version === generation && !stopped) {
        injected.add(`${tab.id}:${tab.url}`);
        try {
          await chrome.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, files: ["dist/google-totp-common.js", "dist/google-totp-content.js"] });
        } catch { /* host access denied or a restricted page */ }
        result = await context(tab);
      }
      const active = await selectedTab();
      if (active?.id !== tab.id) return null;

      let info = normalizeContext(result);
      // The account chip is often painted a beat after the challenge screen.
      // One short retry avoids declaring "not detected" too early.
      if (info && info.stage && info.trusted && !info.identity) {
        await new Promise(resolve => setTimeout(resolve, 300));
        const retry = await context(tab);
        if (retry) info = normalizeContext(retry) || info;
      }
      const stage = !!(info && info.stage) || !!(tab.url && helper.route(tab.url));
      const trusted = !!(info && info.trusted) || !!(tab.url && helper.route(tab.url));
      let identity = info && info.identity ? info.identity : null;
      let source = info ? info.source : "";

      // The previous step of the sign-in flow is the best source when this
      // page does not show the address at all (common on 2FA screens).
      if (stage && (!identity || !helper.confident(identity))) {
        const remembered = memoryIdentity(await recall(tab.id));
        if (remembered) {
          identity = mergeIdentity(identity, remembered, trusted);
          if (!source) source = remembered.source || "";
        }
      }
      // A Google challenge that yields no address at all: filter to nothing
      // with a clear "not detected" strip instead of falling back to the
      // site filter, which would list every Google account at once.
      if (stage && trusted && !identity && info && info.stage && info.trusted && info.challenge !== false) {
        identity = helper.normalizeIdentity({ stage: true, trusted: true, failed: true });
      }
      if (!stage || !identity) return { stage, identity: null, source: "" };
      return { stage, identity, source };
    };

    const found = await Promise.race([
      lookup().catch(() => null),
      new Promise(resolve => { timer = setTimeout(() => resolve(null), CONTEXT_TIMEOUT); })
    ]);
    clearTimeout(timer);
    if (version !== generation || stopped) return null;
    try {
      return apply(found);
    } catch {
      return null;
    }
  };

  const refresh = () => {
    if (stopped) return;
    if (store) {
      store.state.accounts.googleTotpIdentity = null;
      store.state.accounts.googleTotpEmail = null;
    }
    mirror("", "");
    void readContext();
  };

  const changed = (message, sender) => {
    if (message?.action !== "googleTotpContextChanged" || sender.id !== chrome.runtime.id || sender.frameId !== 0 || !Number.isInteger(sender.tab?.id)) return;
    if (Object.keys(message).some(key => !["action", "email"].includes(key)) || (message.email !== null && helper.email(message.email) !== message.email)) return;
    try {
      const url = new URL(sender.url);
      if (url.protocol !== "https:" && url.protocol !== "http:") return;
      if (sender.tab.url !== sender.url) return;
      if (message.email !== null && !helper.route(sender.url)) return;
    } catch {
      return;
    }
    if (detached && sourceId !== sender.tab.id) return;
    selectedTab().then(tab => {
      if (tab?.id === sender.tab.id && tab.url === sender.url) refresh();
    }).catch(() => {});
  };

  const updated = (id, info, tab) => {
    if ((detached ? id === sourceId : tab.active) && (info.url || info.status === "loading" || info.status === "complete")) refresh();
  };
  const activated = () => { if (!detached) refresh(); };
  const removed = id => { if (id === sourceId) refresh(); };

  chrome.runtime.onMessage.addListener(changed);
  chrome.tabs.onRemoved.addListener(removed);
  chrome.tabs.onActivated.addListener(activated);
  chrome.tabs.onUpdated.addListener(updated);

  /* The compiled popup resolves its own "active tab" (the target for autofill
   * and for the code-copy path) with chrome.tabs.query({active, currentWindow}).
   * Inside a "Sign in with Google" popup window that answer can be the wrong
   * window, and then the code was never typed into the page.  Routing that one
   * query shape through activeTab() fixes both paths at once; every other
   * query is untouched. */
  try {
    chrome.tabs.query = function (info, callback) {
      const single = !!info && info.active === true && info.currentWindow === true &&
        !info.windowId && !info.url && !info.title && !info.lastFocusedWindow;
      if (!single) return queryTabs(info, callback);
      // Never answer with less than the platform did: if our resolution finds
      // nothing, hand back exactly what chrome.tabs.query would have returned.
      const result = Promise.resolve(queryTabs(info)).then(async native => {
        const tab = await activeTab();
        return tab ? [tab] : (Array.isArray(native) ? native : []);
      });
      if (typeof callback === "function") {
        result.then(tabs => callback(tabs), () => callback([]));
        return undefined;
      }
      return result;
    };
  } catch { /* chrome.tabs.query is not writable in this build: fall back */ }

  globalThis.AuthenticatorGoogleTotpPopup = Object.freeze({
    readContext,
    detached,
    // Read by dist/google-totp-badge.js.
    detected: () => {
      try {
        const root = document.documentElement;
        return { email: root.dataset.authGtEmail || "", source: root.dataset.authGtSource || "" };
      } catch {
        return { email: "", source: "" };
      }
    },
    attach(value, instance) {
      store = value;
      const editable = node => node instanceof Element && (node.isContentEditable || !!node.closest('input, textarea, select, [contenteditable]:not([contenteditable="false"]), [role="textbox"]'));
      const search = () => {
        const state = store.state;
        if (stopped || state.accounts.shouldShowPassphrase || !state.accounts.initComplete || store.getters["style/isMenuShown"] || state.style.style.isEditing || state.style.style.qrfadein || state.style.style.qrfadeout) return null;
        if ([...document.querySelectorAll('dialog[open], [role="dialog"], [aria-modal="true"]')].some(node => node.getClientRects().length)) return null;
        const input = document.getElementById("searchInput");
        return input && !input.disabled && !input.readOnly && input.getClientRects().length ? input : null;
      };
      const focusSearch = () => {
        if (editable(document.activeElement) || !window.getSelection()?.isCollapsed) return;
        search()?.focus({ preventScroll: true });
      };
      const keydown = event => {
        if (event.defaultPrevented || event.ctrlKey || event.altKey || event.metaKey || event.isComposing || event.keyCode === 229 || [...event.key].length !== 1 || editable(event.target) || editable(document.activeElement) || !window.getSelection()?.isCollapsed) return;
        const input = search();
        if (!input) return;
        event.preventDefault();
        input.focus({ preventScroll: true });
        input.setRangeText(event.key, input.selectionStart ?? input.value.length, input.selectionEnd ?? input.value.length, "end");
        input.dispatchEvent(new Event("input", { bubbles: true }));
      };
      instance.$nextTick(focusSearch);
      document.addEventListener("keydown", keydown);
      void readContext();
      window.addEventListener("pagehide", () => {
        stopped = true;
        generation++;
        chrome.runtime.onMessage.removeListener(changed);
        chrome.tabs.onRemoved.removeListener(removed);
        chrome.tabs.onActivated.removeListener(activated);
        chrome.tabs.onUpdated.removeListener(updated);
        document.removeEventListener("keydown", keydown);
        store = null;
      }, { once: true });
    }
  });
})();
