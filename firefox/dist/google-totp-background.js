(() => {
  const helper = globalThis.AuthenticatorGoogleTotp;
  let revision = 0;
  const cache = new Map();
  const sources = new Map();
  const bindings = new Map();
  const unavailable = { status: "unavailable" };

  /* Remembered sign-in identity, keyed by tab id.  Only values that were
   * typed into a login/identifier field are stored, they expire, and they
   * are only handed back to the popup when it is looking at a page that is
   * actually asking for a code on the same registrable domain. */
  const MEMORY_KEY = "authAccountMemory";
  const MEMORY_TTL = 20 * 60 * 1000;
  const MEMORY_LIMIT = 64;

  const hostOf = value => {
    try { return new URL(value).hostname.toLowerCase(); } catch { return ""; }
  };
  const siteDomain = host => {
    const normalized = String(host || "").toLowerCase();
    if (!normalized) return "";
    try {
      const domain = globalThis.__authPkPsl?.getDomain?.(normalized);
      if (domain) return domain;
    } catch { /* fall through */ }
    const labels = normalized.split(".").filter(Boolean);
    return labels.length >= 2 ? labels.slice(-2).join(".") : labels.join(".");
  };
  const readMemory = async () => {
    try {
      const stored = await chrome.storage.session.get(MEMORY_KEY);
      const value = stored && stored[MEMORY_KEY];
      return value && typeof value === "object" ? value : {};
    } catch {
      return {};
    }
  };
  const writeMemory = async value => {
    try { await chrome.storage.session.set({ [MEMORY_KEY]: value }); } catch { /* quota or no session storage */ }
  };
  const pruneMemory = value => {
    const now = Date.now();
    let changed = false;
    for (const key of Object.keys(value)) {
      const item = value[key];
      if (!item || !Number.isInteger(item.at) || now - item.at > MEMORY_TTL) {
        delete value[key];
        changed = true;
      }
    }
    const keys = Object.keys(value);
    if (keys.length > MEMORY_LIMIT) {
      keys.sort((a, b) => (value[a].at || 0) - (value[b].at || 0));
      for (const key of keys.slice(0, keys.length - MEMORY_LIMIT)) delete value[key];
      changed = true;
    }
    return changed;
  };
  const remember = async (message, sender) => {
    const identity = message && message.identity;
    if (!identity || typeof identity !== "object") return { ok: false };
    let email = null;
    let handle = null;
    if (identity.type === "email") email = helper.email(identity.value);
    else if (identity.type === "handle" && typeof identity.value === "string") {
      handle = identity.value.normalize("NFKC").trim().slice(0, 64);
      if (handle.length < 2 || !/[a-z0-9]/i.test(handle)) handle = null;
    }
    if (!email && !handle) return { ok: false };
    if (sender.id !== chrome.runtime.id || (sender.frameId !== undefined && sender.frameId !== 0) || !Number.isInteger(sender.tab?.id)) return { ok: false };
    const memory = await readMemory();
    pruneMemory(memory);
    memory[sender.tab.id] = {
      email,
      handle,
      source: typeof identity.source === "string" ? identity.source.slice(0, 80) : "",
      host: hostOf(sender.url),
      at: Date.now()
    };
    await writeMemory(memory);
    return { ok: true };
  };
  const memory = async (message, sender) => {
    if (!Number.isInteger(message.tabId) || sender.id !== chrome.runtime.id) return null;
    let tab;
    try { tab = await chrome.tabs.get(message.tabId); } catch { return null; }
    if (!tab || !/^https?:/i.test(tab.url || "")) return null;
    const stored = await readMemory();
    pruneMemory(stored);
    const item = stored[message.tabId];
    if (!item || Date.now() - item.at > MEMORY_TTL) return null;
    const host = hostOf(tab.url);
    if (!host || !item.host || siteDomain(host) !== siteDomain(item.host)) return null;
    return {
      identity: { email: item.email || null, handle: item.handle || null },
      source: item.source || "remembered from the sign-in step",
      at: item.at
    };
  };

  const close = id => { if (Number.isInteger(id)) void chrome.windows.remove(id).catch(() => {}); };
  const discard = (record, removeWindow = true) => {
    if (sources.get(record.tabId) === record) sources.delete(record.tabId);
    bindings.delete(record.nonce);
    record.cancelled = true;
    clearTimeout(record.timer);
    if (removeWindow) close(record.windowId);
  };
  const validSender = sender => sender.id === chrome.runtime.id && sender.frameId === 0 && Number.isInteger(sender.tab?.id) && helper.route(sender.url) && helper.route(sender.tab.url);
  const popupTab = async (id, windowId, url) => {
    try {
      const tab = await chrome.tabs.get(id);
      if (tab.windowId !== windowId || !helper.route(tab.url)) return null;
      await chrome.windows.get(windowId);
      return tab;
    } catch {
      return null;
    }
  };
  const live = async record => {
    if (record.cancelled || Date.now() >= record.expires) return null;
    const tab = await popupTab(record.tabId, record.sourceWindowId, record.url);
    return !record.cancelled && Date.now() < record.expires ? tab : null;
  };
  const open = async sender => {
    const id = sender.tab.id;
    let record = sources.get(id);
    if (record && (record.url !== sender.url || Date.now() >= record.expires)) {
      discard(record);
      record = null;
    }
    if (!record) {
      if (sources.size >= 32) return unavailable;
      record = { tabId: id, sourceWindowId: sender.tab.windowId, url: sender.url, nonce: crypto.randomUUID(), expires: Date.now() + 900000, cancelled: false };
      sources.set(id, record);
      bindings.set(record.nonce, record);
      record.timer = setTimeout(() => discard(record), 900000);
      record.ready = (async () => {
        try {
          if (!await live(record)) throw new Error();
          const window = await chrome.windows.create({ url: chrome.runtime.getURL(`view/popup.html?popup=true&googleTotp=${record.nonce}`), type: "popup", width: 360, height: 640 });
          record.windowId = window.id;
          if (!await live(record)) throw new Error();
          return true;
        } catch {
          discard(record);
          return false;
        }
      })();
    }
    if (!await record.ready || !await live(record)) {
      discard(record);
      return unavailable;
    }
    try {
      await chrome.windows.update(record.windowId, { focused: true });
      return record.cancelled ? unavailable : { status: "opened" };
    } catch {
      discard(record);
      return unavailable;
    }
  };
  const source = async (message, sender) => {
    if (sender.id !== chrome.runtime.id || !helper.popup(sender.url) || sender.frameId !== undefined && sender.frameId !== 0 || !Number.isInteger(message.windowId) || Object.keys(message).some(key => !["action", "windowId"].includes(key))) return unavailable;
    let nonce = null;
    try {
      nonce = new URL(sender.url).searchParams.get("googleTotp");
    } catch {
      return unavailable;
    }
    const record = bindings.get(nonce);
    if (!record || sender.url !== chrome.runtime.getURL(`view/popup.html?popup=true&googleTotp=${record.nonce}`) || !await record.ready || record.windowId !== message.windowId) return unavailable;
    try {
      const window = await chrome.windows.get(record.windowId, { populate: true });
      const own = window.tabs?.find(tab => tab.url === sender.url);
      if (!own || sender.tab && (sender.tab.id !== own.id || sender.tab.windowId !== record.windowId)) return unavailable;
      const tab = await live(record);
      if (tab) return { status: "bound", tab: { id: tab.id, windowId: tab.windowId, url: tab.url } };
    } catch {}
    discard(record);
    return unavailable;
  };
  chrome.storage.onChanged.addListener(() => {
    revision++;
    cache.clear();
  });
  chrome.tabs.onRemoved.addListener(id => {
    cache.delete(id);
    const record = sources.get(id);
    if (record) discard(record);
    void (async () => {
      const stored = await readMemory();
      if (!stored || stored[id] === undefined) return;
      delete stored[id];
      await writeMemory(stored);
    })();
  });
  chrome.tabs.onUpdated.addListener((id, info) => {
    if (info.url || info.status === "loading") {
      cache.delete(id);
      const record = sources.get(id);
      if (record) discard(record);
    }
  });
  chrome.tabs.onDetached.addListener(id => {
    const record = sources.get(id);
    if (record) discard(record);
  });
  chrome.windows.onRemoved.addListener(id => {
    for (const record of sources.values()) {
      if (record.windowId === id) discard(record, false);
      else if (record.sourceWindowId === id) discard(record);
    }
  });
  globalThis.AuthenticatorGoogleTotpBackground = Object.freeze({
    install(lookup) {
      chrome.runtime.onMessage.addListener((message, sender, respond) => {
        if (!message) return;
        if (message.action === "accountRemember") {
          remember(message, sender).then(respond, () => respond({ ok: false }));
          return true;
        }
        if (message.action === "accountMemory") {
          memory(message, sender).then(respond, () => respond(null));
          return true;
        }
        if (message.action === "googleTotpSource") {
          source(message, sender).then(respond, () => respond(unavailable));
          return true;
        }
        if (message.action === "googleTotpContextChanged") {
          if (sender.id === chrome.runtime.id && sender.frameId === 0 && Number.isInteger(sender.tab?.id) && message.email === null && !helper.route(sender.url)) {
            const record = sources.get(sender.tab.id);
            if (record) discard(record);
          }
          return;
        }
        if (!["googleTotpMatch", "googleTotpOpen", "googleTotpPopupAvailable"].includes(message.action)) return;
        if (!validSender(sender)) {
          respond(unavailable);
          return;
        }
        if (message.action !== "googleTotpMatch") {
          if (Object.keys(message).length !== 1 || !Number.isInteger(sender.tab.windowId)) {
            respond(unavailable);
            return;
          }
          const run = async () => {
            if (!await popupTab(sender.tab.id, sender.tab.windowId, sender.url)) return unavailable;
            return message.action === "googleTotpOpen" ? open(sender) : { status: "popup" };
          };
          run().then(respond, () => respond(unavailable));
          return true;
        }
        if (!helper.email(message.email) || Object.keys(message).some(key => !["action", "email"].includes(key))) {
          respond(unavailable);
          return;
        }
        const email = helper.email(message.email);
        const id = sender.tab.id;
        const current = revision;
        let saved = cache.get(id);
        if (!saved || saved.email !== email || Date.now() - saved.time >= 15000) {
          if (cache.size >= 64) cache.delete(cache.keys().next().value);
          saved = { email, time: Date.now(), result: Promise.resolve().then(() => lookup(email)) };
          cache.set(id, saved);
        }
        saved.result.then(result => {
          if (revision !== current) return respond(unavailable);
          if (result.status === "match" && Number.isSafeInteger(result.count) && result.count > 0) respond({ status: "match", count: result.count, email });
          else respond({ status: result.status === "locked" ? "locked" : "none" });
        }, () => respond(unavailable));
        return true;
      });
    }
  });
})();
