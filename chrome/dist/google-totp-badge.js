/* Authenticator — "which account was detected" strip.
 *
 * The compiled popup cannot be extended from the outside, so this script
 * reads the value dist/google-totp-popup.js mirrors onto
 * <html data-auth-gt-email> and rebuilds the filter strip (#filter, the
 * upstream "Show all entries" row) into something that actually answers the
 * question the user has when the popup opens:
 *
 *   which account did you detect, and what is being hidden because of it?
 *
 * It is purely presentational. Filtering itself lives in the Vuex getters
 * and in dist/google-totp-popup.js; this script never touches the store, and
 * the strip keeps upstream's own click handler (click anywhere = clear the
 * filter and show every entry).
 */
(() => {
  if (globalThis.AuthenticatorGoogleTotpBadge) return;
  globalThis.AuthenticatorGoogleTotpBadge = true;

  const LEAD = "authgt-lead";
  const FOOT = "authgt-foot";
  const ON = "authgt-on";
  const FA = /^fa(?:-|$)/.test(String(document.documentElement.lang || "").toLowerCase());
  const faDigits = value => String(value).replace(/[0-9]/g, digit => "۰۱۲۳۴۵۶۷۸۹"[Number(digit)]);
  const L = {
    hidden: n => FA ? faDigits(n) + " پنهان" : (n === 1 ? "1 hidden" : n + " hidden"),
    notDetected: FA ? "تشخیص نشد" : "not detected",
    noCode: FA ? "بدون کد" : "no saved code",
    allShown: FA ? "همهٔ کدها" : "All entries shown",
    showAll: FA ? "نمایش همه" : "Show all entries",
    titleFailed: FA
      ? "حساب این صفحه تشخیص داده نشد. برای دیدن همهٔ کدها کلیک کن."
      : "Could not detect the account on this page. Click to show every entry.",
    titleDetected: (email, source) => FA
      ? "حساب تشخیص‌داده‌شده: " + email + ". فقط همین حساب نمایش داده می‌شود — برای دیدن همه کلیک کن."
      : "Detected account " + email + (source ? " (via " + source + ")" : "") + ". Only this account is listed — click to show every entry.",
    titleNoCode: (email, source) => FA
      ? "برای این حساب (" + email + ") کدی ذخیره نشده. برای دیدن همهٔ کدها کلیک کن."
      : "No saved code matches " + email + (source ? " (via " + source + ")" : "") + " — click to show every entry.",
    titleAll: (email, source) => FA
      ? "حساب تشخیص‌داده‌شده: " + email + ". همهٔ کدها نمایش داده می‌شوند."
      : "Detected account " + email + (source ? " (via " + source + ")" : "") + ". All entries are shown."
  };

  const read = () => {
    try {
      const root = document.documentElement;
      return {
        email: root.dataset.authGtEmail || "",
        source: root.dataset.authGtSource || "",
        failed: root.dataset.authGtFailed === "1"
      };
    } catch {
      return { email: "", source: "", failed: false };
    }
  };

  // Rows the CSS is hiding right now. #codes.filter .entry[filtered] is the
  // rule that does the hiding, so counting the attribute matches what the
  // user sees without having to reach into Vue.
  const rows = () => {
    try {
      const codes = document.getElementById("codes");
      if (!codes) return null;
      return {
        codes,
        filtering: codes.classList.contains("filter"),
        total: codes.querySelectorAll(".entry").length,
        hidden: codes.querySelectorAll(".entry[filtered]").length
      };
    } catch {
      return null;
    }
  };

  const restore = strip => {
    const original = strip.dataset.authgtLabel;
    strip.classList.remove(ON);
    if (original !== undefined) {
      strip.textContent = original;
      delete strip.dataset.authgtLabel;
    }
  };

  const restructure = strip => {
    if (strip.querySelector("." + LEAD)) return;
    // Stash upstream's localised text so we can put it back verbatim when
    // the account context goes away.
    if (strip.dataset.authgtLabel === undefined) {
      strip.dataset.authgtLabel = (strip.textContent || "").trim();
    }
    strip.textContent = "";

    const lead = document.createElement("span");
    lead.className = LEAD;
    const dot = document.createElement("span");
    dot.className = "authgt-dot";
    dot.setAttribute("aria-hidden", "true");
    const email = document.createElement("span");
    email.className = "authgt-email";
    lead.appendChild(dot);
    lead.appendChild(email);

    const foot = document.createElement("span");
    foot.className = FOOT;
    const count = document.createElement("span");
    count.className = "authgt-count";
    const hint = document.createElement("span");
    hint.className = "authgt-hint";
    hint.textContent = strip.dataset.authgtLabel || L.showAll;
    foot.appendChild(count);
    foot.appendChild(hint);

    strip.appendChild(lead);
    strip.appendChild(foot);
    strip.classList.add(ON);
  };

  const setText = (node, value) => {
    if (node && node.textContent !== value) node.textContent = value;
  };

  const paint = () => {
    const strip = document.getElementById("filter");
    if (!strip) return;
    const { email, source, failed } = read();

    if (!email) {
      if (strip.classList.contains(ON)) restore(strip);
      return;
    }

    restructure(strip);

    const emailEl = strip.querySelector(".authgt-email");
    setText(emailEl, email);

    const info = rows();
    const filtering = !!(info && info.filtering);
    const n = filtering ? info.hidden : 0;
    const total = info ? info.total : 0;
    const allHidden = filtering && total > 0 && n >= total;

    const countEl = strip.querySelector(".authgt-count");
    const hintEl = strip.querySelector(".authgt-hint");
    const label = failed ? L.notDetected : !filtering ? "" : allHidden ? L.noCode : n > 0 ? L.hidden(n) : "";
    setText(countEl, label);
    if (countEl) countEl.hidden = label === "";
    setText(hintEl, !filtering ? L.allShown : strip.dataset.authgtLabel || L.showAll);

    const title = failed
      ? L.titleFailed
      : !filtering
        ? L.titleAll(email, source)
        : allHidden
          ? L.titleNoCode(email, source)
          : L.titleDetected(email, source);
    if (strip.title !== title) strip.title = title;
    if (strip.getAttribute("aria-label") !== title) strip.setAttribute("aria-label", title);
  };

  // Vue rewrites #filter's text child on re-render, which drops our spans, so
  // keep repainting. 250 ms is well under the 1 s code tick and costs nothing.
  let tries = 0;
  const timer = setInterval(() => {
    tries++;
    try { paint(); } catch { /* ignore */ }
    if (tries > 1440) clearInterval(timer);
  }, 250);

  try {
    new MutationObserver(() => { try { paint(); } catch { /* ignore */ } })
      .observe(document.documentElement, {
        subtree: true,
        childList: true,
        attributes: true,
        attributeFilter: ["data-auth-gt-email", "data-auth-gt-source", "data-auth-gt-failed"]
      });
  } catch { /* ignore */ }

  paint();
})();
