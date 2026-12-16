/* Authenticator — page account context content script.
 *
 * Runs in the top frame of every http(s) page (see manifest.json) and on
 * demand through chrome.scripting when the popup opens. It answers the
 * popup's question "which account is this page signing in?" and remembers
 * the address that was entered on the previous step of the same tab, so the
 * detached popup and the next pages can reuse it.
 *
 * Detection is deliberately evidence-based instead of "first e-mail in the
 * document". Google's sign-in DOM is obfuscated; other sites have wildly
 * different 2FA screens, and many of them show a support address, a masked
 * recovery address or a footer next to the real account. Every candidate is
 * therefore scored, and the popup additionally checks the candidates against
 * the saved entries (dist/google-totp-common.js). A low-confidence address
 * that matches nothing never hides the saved codes.
 *
 * Nothing is sent off the machine. The remembered address is kept in
 * chrome.storage.session by dist/google-totp-background.js and expires.
 */
(() => {
  if (window.top !== window) return;
  if (!/^https?:$/.test(location.protocol)) return;
  if (globalThis.AuthenticatorGoogleTotpContent) return;
  const helper = globalThis.AuthenticatorGoogleTotp;
  if (!helper) return;
  globalThis.AuthenticatorGoogleTotpContent = true;

  const GOOGLE_ORIGIN = "https://accounts.google.com";
  const MAX_TEXT_NODES = 4000;
  const MAX_ATTRIBUTE_NODES = 800;
  const SCAN_MIN_INTERVAL = 250;

  let currentEmail = null;
  let currentUrl = "";
  let timer = null;
  let scanning = false;
  let lastScanAt = 0;
  let lastContext = null;
  let lastRemembered = "";
  let poll = null;

  let button = null;
  let buttonGeneration = 0;
  let checkedUrl = "";

  const isGoogle = () => location.origin === GOOGLE_ORIGIN;
  // Any page of Google's sign-in flow (identifier, password, chooser, TOTP …).
  const googleAuth = () => isGoogle() && helper.route(location.href);
  // Only the second-factor step, where one code is the answer.
  const googleChallenge = () => isGoogle() && helper.challenge(location.href);

  /* ------------------------------------------------------- DOM helpers */

  const visible = node => {
    if (!node || !node.isConnected) return false;
    try {
      if (node.closest('[hidden], [aria-hidden="true"], [inert]')) return false;
      if (!node.getClientRects().length) return false;
      const style = getComputedStyle(node);
      return style.display !== "none" && style.visibility !== "hidden" && style.visibility !== "collapse";
    } catch {
      return false;
    }
  };

  const blockedZone = node => {
    try {
      return node.closest('footer, nav, aside, [role="contentinfo"], [role="navigation"], [hidden], [aria-hidden="true"], [inert], script, style, noscript, a, button, [role="button"]');
    } catch {
      return null;
    }
  };

  /* Attribute holders (account chips) are often buttons or links, so the
   * attribute scan only rejects the regions that are never the account. */
  const distantZone = node => {
    try {
      return node.closest('footer, nav, aside, [role="contentinfo"], [role="navigation"], [hidden], [aria-hidden="true"], [inert], script, style, noscript');
    } catch {
      return null;
    }
  };

  const textOf = value => (typeof value === "string" ? value.trim() : "");

  const inputKind = input => {
    return [
      input.getAttribute("name"), input.getAttribute("id"), input.getAttribute("placeholder"),
      input.getAttribute("aria-label"), input.getAttribute("data-testid"), input.getAttribute("autocomplete")
    ].filter(Boolean).join(" ").toLowerCase();
  };

  const NOISE_KIND = /(zip|postal|postcode|coupon|promo|discount|captcha|newsletter|search|phone|mobile)/i;
  const OTP_KIND = /(otp|totp|one.?time|2fa|mfa|two.?factor|authenticator|verification|verif(?:y|ication)?|security.?code|sms.?code|login.?code|auth.?code)/i;

  const numericish = input => {
    const mode = (input.getAttribute("inputmode") || "").toLowerCase();
    const type = (input.getAttribute("type") || "text").toLowerCase();
    return mode === "numeric" || mode === "tel" || type === "tel" || type === "number";
  };

  const findOtpInput = () => {
    const inputs = document.querySelectorAll("input");
    const single = [];
    const plausible = [];
    for (const input of inputs) {
      const type = (input.getAttribute("type") || "text").toLowerCase();
      if (type === "hidden" || type === "password" || type === "file" || type === "checkbox" || type === "radio") continue;
      if (!visible(input)) continue;
      const autocomplete = (input.getAttribute("autocomplete") || "").toLowerCase();
      if (autocomplete === "one-time-code" || autocomplete === "onetimecode") return input;
      const kind = inputKind(input);
      if (NOISE_KIND.test(kind)) continue;
      if (OTP_KIND.test(kind)) return input;
      const maxlength = parseInt(input.getAttribute("maxlength") || "0", 10);
      if (numericish(input) && maxlength >= 4 && maxlength <= 8) return input;
      if (numericish(input) && /^\d{4,8}$/.test(input.getAttribute("pattern") || "")) return input;
      if (maxlength === 1) single.push(input);
      else if (type === "text" || type === "tel" || type === "number") plausible.push(input);
    }
    if (single.length >= 4 && single.length <= 8 && single.some(numericish)) {
      return single[0];
    }
    /* Some 2FA screens render a plain text field with no helpful name or
     * length attribute. Only consult the page text when there is an input
     * that could plausibly be a code field, so a newsletter page that talks
     * about "verification codes" does not count as a 2FA page. */
    if (!plausible.length) return null;
    if (!/signin|sign-in|login|log-in|auth|account|verify|challenge|2fa|mfa/i.test(location.pathname + location.search) &&
        !document.querySelector('input[type="password"]')) return null;
    let hint = "";
    try {
      const main = document.querySelector('main, [role="main"]') || document.body;
      hint = main ? main.innerText.slice(0, 30000) : "";
    } catch {
      hint = "";
    }
    if (!/(authenticator app|two[- ]factor|2[- ]step|verification code|one[- ]time (?:code|password))/i.test(hint)) return null;
    for (const input of plausible) {
      if (!visible(input) || NOISE_KIND.test(inputKind(input))) continue;
      const maxlength = parseInt(input.getAttribute("maxlength") || "0", 10);
      if (numericish(input) || (maxlength >= 4 && maxlength <= 8)) return input;
    }
    return null;
  };

  const loginContext = otpFound => {
    if (isGoogle()) return true;
    if (otpFound) return true;
    if (document.querySelector('input[type="password"]')) return true;
    return /signin|sign-in|login|log-in|auth|account|verify|challenge/i.test(location.pathname + location.search);
  };

  /* -------------------------------------------------------- candidates */

  const isNoiseAddress = (address, score, source) => {
    if (!address) return true;
    if (/@(?:google\.com|gstatic\.com|googleusercontent\.com|w3\.org|schema\.org|example\.(?:com|org|net))$/i.test(address)) return true;
    const local = address.slice(0, address.lastIndexOf("@"));
    const generic = /^(?:noreply|no-reply|donotreply|do-not-reply|support|help|privacy|legal|abuse|postmaster|webmaster|info|contact|hello|sales|billing|security)$/i.test(local);
    // A support/help address in prose or an aria-label is never the account;
    // a value typed into the e-mail field very well can be.
    if (generic && !/field|attribute|chip/i.test(source || "")) return true;
    return false;
  };

  const createBag = () => {
    const map = new Map();
    const add = (type, value, score, source) => {
      let normalized = null;
      if (type === "email") {
        // "j***@gmail.com" is a mask, not a mailbox; it has its own type.
        if (typeof value !== "string" || value.indexOf("*") >= 0) return;
        normalized = helper.email(value);
      }
      else if (type === "masked") normalized = helper.maskedEmail(value);
      else if (type === "handle") {
        if (typeof value !== "string") return;
        normalized = value.normalize("NFKC").trim().toLowerCase();
        if (normalized.length < 2 || normalized.length > 64) return;
        if (!/^[a-z0-9._@+-]+$/i.test(normalized) || !/[a-z0-9]/i.test(normalized)) return;
        if (helper.email(normalized) || /^\+?\d{5,}$/.test(normalized)) return;
        if (/^(?:username|user|email|login|account|your.?name|name|identifier)$/i.test(normalized)) return;
      }
      if (!normalized) return;
      if (type === "email" && isNoiseAddress(normalized, score, source)) return;
      const key = type + ":" + normalized;
      const previous = map.get(key);
      if (previous) {
        if (score > previous.score) { previous.score = score; previous.source = source; }
        return;
      }
      map.set(key, { type, value: normalized, score, source });
    };
    const addEmails = (value, score, source) => {
      for (const address of helper.emailsIn(value, 4)) add("email", address, score, source);
    };
    const addMasked = (value, score, source) => {
      for (const pattern of helper.maskedEmailsIn(value, 3)) add("masked", pattern, score, source);
    };
    const addText = (value, score, source) => {
      if (typeof value !== "string" || value.indexOf("@") < 0) return;
      addEmails(value, score, source);
      addMasked(value, Math.max(0, score - 12), source);
    };
    const list = () => [...map.values()]
      .filter(item => item.score >= 35)
      .sort((a, b) =>
        b.score - a.score ||
        ({ email: 3, masked: 2, handle: 1 }[b.type] - { email: 3, masked: 2, handle: 1 }[a.type]) ||
        (a.value < b.value ? -1 : a.value > b.value ? 1 : 0))
      .slice(0, 16);
    return { add, addEmails, addMasked, addText, list };
  };

  /* ------------------------------------------------------------ scanners */

  const scanTextNodes = (root, score, source, bag, limit = MAX_TEXT_NODES) => {
    if (!root) return;
    let walker;
    try {
      walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
        acceptNode(node) {
          const value = node.nodeValue;
          if (!value || value.length < 5 || value.indexOf("@") < 0) return NodeFilter.FILTER_REJECT;
          const parent = node.parentElement;
          if (!parent || blockedZone(parent) || !visible(parent)) return NodeFilter.FILTER_REJECT;
          return NodeFilter.FILTER_ACCEPT;
        }
      });
    } catch {
      return;
    }
    let count = 0;
    let node;
    while ((node = walker.nextNode()) && count < limit) {
      count++;
      bag.addText(node.nodeValue, score, source);
    }
  };

  const scanAttributes = (bag) => {
    let nodes;
    try {
      nodes = document.querySelectorAll('[data-email], [data-account], [data-user-email], [data-identifier], [data-profile-identifier], [aria-label]');
    } catch {
      return;
    }
    let count = 0;
    for (const node of nodes) {
      if (++count > MAX_ATTRIBUTE_NODES) break;
      if (!visible(node) || distantZone(node)) continue;
      const attributes = ["data-email", "data-account", "data-user-email", "data-identifier", "data-profile-identifier", "aria-label"];
      for (const attribute of attributes) {
        const value = textOf(node.getAttribute(attribute));
        if (!value || value.indexOf("@") < 0) continue;
        const score = attribute === "aria-label"
          ? (/account|signed|logged|profile|user/i.test(value) ? 84 : 74)
          : 88;
        bag.addText(value, score, attribute === "aria-label" ? "aria-label" : "profile attribute");
      }
    }
  };

  const scanInputs = (bag, form) => {
    let inputs;
    try {
      inputs = document.querySelectorAll("input");
    } catch {
      return;
    }
    for (const input of inputs) {
      const type = (input.getAttribute("type") || "text").toLowerCase();
      if (type === "file" || type === "checkbox" || type === "radio" || type === "submit" || type === "button" || type === "search") continue;
      // Hidden inputs routinely carry the account identifier across steps.
      const raw = textOf(input.value) || textOf(input.getAttribute("value"));
      if (!raw || raw.length > 254) continue;
      const kind = inputKind(input);
      const near = !!form && form.contains(input);
      const emailLike = type === "email" || /email|e-mail|identifier|account/.test(kind);
      const userLike = /username|user|login/.test(kind);
      if (emailLike || userLike) {
        const address = helper.email(raw);
        if (address) {
          bag.add("email", address, near ? 100 : 92, emailLike ? "email field" : "account field");
        } else if (userLike && raw.length <= 64) {
          bag.add("handle", raw, near ? 88 : 72, "username field");
        }
      }
    }
  };

  const nearContainer = (otp) => {
    let node = otp;
    for (let depth = 0; node && depth < 6; depth++, node = node.parentElement) {
      if (node.matches && node.matches('form, [role="dialog"], main, section, article')) return node;
    }
    return otp.parentElement?.parentElement?.parentElement || otp;
  };

  const scanUrl = (bag) => {
    try {
      const url = new URL(location.href);
      for (const key of ["email", "e", "identifier", "login", "user", "username", "account"]) {
        const value = url.searchParams.get(key);
        if (!value) continue;
        bag.addEmails(value, 55, "page URL");
        const address = helper.email(value);
        if (!address && /^[a-z0-9._+-]{2,64}$/i.test(value)) bag.add("handle", value, 50, "page URL");
      }
      for (const part of url.pathname.split("/")) {
        if (!part || part.indexOf("@") < 0) continue;
        try { bag.addEmails(decodeURIComponent(part), 48, "page URL"); } catch { /* ignore */ }
      }
    } catch { /* ignore */ }
  };

  /* ------------------------------------------------- Google challenge */

  const scanGoogleFields = (bag) => {
    for (const node of document.querySelectorAll('input[type="email"], input[name="identifier"], input[name="Email"], input[name="email"], input[autocomplete="username"], #identifierId')) {
      bag.addText(textOf(node.value), 88, "Google sign-in field");
      bag.addText(textOf(node.getAttribute("value")), 84, "Google sign-in field");
    }
  };

  const scanGoogle = (bag) => {
    for (const node of document.querySelectorAll("[data-profile-identifier], [data-identifier], [data-email], [data-user-email], [data-account]")) {
      const score = 92;
      for (const attribute of ["data-profile-identifier", "data-identifier", "data-email", "data-user-email", "data-account"]) {
        bag.addText(textOf(node.getAttribute(attribute)), score, "Google account chip");
      }
      if (visible(node)) bag.addText(node.textContent, 84, "Google account chip");
    }
    for (const node of document.querySelectorAll('[jsname="af8ijd"], [aria-label*="Google Account"], [aria-label*="Switch account"], [aria-label*="Change account"]')) {
      if (!visible(node) || distantZone(node)) continue;
      bag.addText(textOf(node.getAttribute("aria-label")), 90, "Google account chip");
      bag.addText(node.textContent, 86, "Google account chip");
    }
    scanGoogleFields(bag);
    scanAttributes(bag);
    scanTextNodes(document.querySelector('main, [role="main"], #yDmH0d') || document.body, 58, "Google page text", bag);
  };

  /* ----------------------------------------------------- generic page */

  const genericCandidates = (otp) => {
    const bag = createBag();
    const form = otp.closest("form");
    let container = nearContainer(otp);
    // "Enter the code we sent to x@y" is usually one or two boxes above the
    // input; walk up a little so a heading outside the form is included. The
    // score drops with distance, which keeps a support address in a large
    // main area from being treated as the account on its own.
    const scores = [94, 88, 78, 70];
    for (let depth = 0; container && depth < scores.length; depth++) {
      if (container === document.body) break;
      scanTextNodes(container, scores[depth], depth < 2 ? "code page text" : "page text", bag, depth === 0 ? 1200 : 800);
      container = container.parentElement;
    }
    scanInputs(bag, form);
    scanAttributes(bag);
    scanUrl(bag);
    scanTextNodes(document.querySelector('main, [role="main"]') || document.body, 56, "page text", bag);
    return bag.list();
  };

  /* --------------------------------------------------- remembering */

  const strongIdentity = (candidates) => {
    for (const candidate of candidates) {
      // Remember values that came from a field/attribute, not incidental
      // prose: a stale "support@…" or a previous account's footer address
      // must not survive into the next page's sign-in.
      if (/page text/i.test(candidate.source)) continue;
      if (candidate.type === "email" && candidate.score >= 84) return candidate;
      if (candidate.type === "handle" && candidate.score >= 80) return candidate;
    }
    return null;
  };

  const remember = (candidates, otpFound) => {
    if (!loginContext(otpFound)) return;
    const candidate = strongIdentity(candidates);
    if (!candidate) return;
    const key = candidate.type + ":" + candidate.value;
    if (key === lastRemembered) return;
    lastRemembered = key;
    try {
      chrome.runtime.sendMessage({
        action: "accountRemember",
        identity: { type: candidate.type, value: candidate.value, source: candidate.source }
      }, () => { void chrome.runtime.lastError; });
    } catch { /* extension context went away */ }
  };

  /* ------------------------------------------------------- extraction */

  const topEmail = (candidates) => {
    for (const candidate of candidates) if (candidate.type === "email") return candidate.value;
    return null;
  };

  const makeContext = (stage, trusted, candidates) => {
    const top = candidates[0] || null;
    return {
      stage,
      trusted,
      // Distinguishes "Google sign-in page" from "the TOTP step"; the popup
      // only hides every entry on the latter.  Left undefined on other sites
      // so their "fail closed" behaviour is unchanged.
      challenge: isGoogle() ? googleChallenge() : undefined,
      origin: location.origin,
      at: Date.now(),
      candidates,
      email: topEmail(candidates),
      source: top ? top.source : ""
    };
  };

  const extract = () => {
    if (isGoogle()) {
      const bag = createBag();
      if (googleAuth()) {
        // Identifier / password / chooser / TOTP: all of them name the account.
        scanGoogle(bag);
        scanAttributes(bag);
        const candidates = bag.list();
        // The visible chip already answers the popup. Only an actual field
        // value is worth remembering for the next step.
        remember(candidates.filter(candidate => /sign-in field/i.test(candidate.source)), true);
        // `trusted` is reserved for the TOTP step: it is the only page allowed
        // to hide every entry when no account can be named.
        return googleChallenge()
          ? makeContext(true, true, candidates)
          : makeContext(true, false, candidates);
      }
      scanGoogleFields(bag);
      const candidates = bag.list();
      remember(candidates, false);
      return makeContext(false, false, []);
    }
    const otp = findOtpInput();
    if (!otp) {
      const bag = createBag();
      scanInputs(bag, null);
      remember(bag.list(), false);
      return makeContext(false, false, []);
    }
    const candidates = genericCandidates(otp);
    remember(candidates, true);
    return makeContext(true, false, candidates);
  };

  /* ------------------------------------------------ floating button */

  const removeButton = () => {
    buttonGeneration++;
    button?.remove();
    button = null;
    checkedUrl = "";
  };

  const access = () => {
    if (!googleChallenge()) {
      removeButton();
      return;
    }
    if (checkedUrl === location.href) return;
    checkedUrl = location.href;
    const url = checkedUrl;
    const version = ++buttonGeneration;
    try {
      chrome.runtime.sendMessage({ action: "googleTotpPopupAvailable" }, result => {
        if (chrome.runtime.lastError || version !== buttonGeneration || location.href !== url || !googleChallenge() || button) {
          if (version === buttonGeneration && location.href === url) checkedUrl = "";
          return;
        }
        if (result?.status !== "popup") {
          checkedUrl = "";
          return;
        }
        button = document.createElement("button");
        button.type = "button";
        button.textContent = "Authenticator";
        button.style.cssText = "position:fixed;bottom:16px;right:16px;z-index:2147483647;padding:8px 12px;border:1px solid #747775;border-radius:8px;background:#fff;color:#1f1f1f;font:14px system-ui;cursor:pointer;";
        button.addEventListener("click", event => {
          if (!event.isTrusted || !googleChallenge() || button.disabled) return;
          event.preventDefault();
          event.stopPropagation();
          const clicked = button;
          clicked.disabled = true;
          try {
            chrome.runtime.sendMessage({ action: "googleTotpOpen" }, () => {
              void chrome.runtime.lastError;
              clicked.disabled = false;
            });
          } catch {
            clicked.disabled = false;
          }
        });
        document.documentElement.append(button);
      });
    } catch { /* ignore */ }
  };

  /* --------------------------------------------------------- publishing */

  const publish = email => {
    if (email === currentEmail && location.href === currentUrl) return;
    currentEmail = email;
    currentUrl = location.href;
    try {
      chrome.runtime.sendMessage({ action: "googleTotpContextChanged", email }, () => { void chrome.runtime.lastError; });
    } catch { /* ignore */ }
  };

  /* ------------------------------------------------------ scan loop */

  const scan = (force) => {
    if (scanning) return;
    const now = Date.now();
    if (!force && now - lastScanAt < SCAN_MIN_INTERVAL) return;
    scanning = true;
    lastScanAt = now;
    try {
      const context = extract();
      lastContext = context;
      if (googleAuth()) {
        publish(context.email);
        access();
      } else if (isGoogle()) {
        removeButton();
        publish(null);
      }
    } catch {
      /* a page mutating under us must never break the rest of the page */
    } finally {
      scanning = false;
    }
  };

  function schedule() {
    // Debounce: read the field once the user stops typing, not halfway
    // through an address.
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = null;
      scan(true);
    }, 200);
  }

  let lastUrl = location.href;
  const checkUrl = () => {
    const changed = location.href !== lastUrl;
    if (changed) lastUrl = location.href;
    // Ordinary pages are event-driven: input/change/page-show plus the live
    // request from the popup. Only SPA navigation and Google's sign-in flow
    // need a periodic refresh here.
    if (!changed && !isGoogle()) return;
    scan(changed);
  };

  const startPolling = () => {
    clearInterval(poll);
    poll = setInterval(checkUrl, 1200);
  };

  /* -------------------------------------------------------- message API */

  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (message?.action !== "googleTotpContext") return;
    if (sender.id !== chrome.runtime.id) return;
    if (sender.frameId !== undefined && sender.frameId !== 0) return;
    if (!helper.toolPage(sender.url) || (sender.tab && !helper.toolPage(sender.tab.url))) return;
    try {
      respond(extract());
    } catch {
      respond({ stage: false, trusted: false, candidates: [], email: null, source: "" });
    }
  });

  window.addEventListener("popstate", () => scan(true));
  window.addEventListener("hashchange", () => scan(true));
  window.addEventListener("pageshow", () => scan(true));
  window.addEventListener("pagehide", () => {
    clearTimeout(timer);
    timer = null;
    clearInterval(poll);
    removeButton();
    if (isGoogle()) publish(null);
  });
  document.addEventListener("visibilitychange", () => { if (!document.hidden) scan(true); });
  document.addEventListener("input", schedule, true);
  document.addEventListener("change", schedule, true);
  document.addEventListener("focusout", schedule, true);
  if (window.navigation) {
    try { window.navigation.addEventListener("currententrychange", () => scan(true)); } catch { /* ignore */ }
  }

  scan(true);
  startPolling();
})();
