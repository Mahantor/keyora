/* Authenticator — UI shell bootstrap.
 *
 * Runs in the popup document before the stylesheets paint. Sets the document
 * language/direction from the browser UI locale and opts into the glass
 * styles (css/glass.css). Kept tiny and side-effect-free otherwise.
 */
(() => {
  try {
    const root = document.documentElement;
    let language = "";
    try {
      if (typeof chrome !== "undefined" && chrome.i18n && chrome.i18n.getUILanguage) {
        language = chrome.i18n.getUILanguage() || "";
      }
    } catch { /* not an extension context */ }
    if (!language) {
      try { language = navigator.language || ""; } catch { language = ""; }
    }
    language = String(language || "en").toLowerCase();
    const rtl = /^(?:ar|fa|he|ur|ps|ckb|sd|dv|ku|ug|yi)(?:-|$)/.test(language);
    root.lang = language || "en";
    root.dir = rtl ? "rtl" : "ltr";
    root.dataset.ui = "glass";
    root.dataset.tone = "dark";
  } catch {
    try {
      document.documentElement.dataset.ui = "glass";
    } catch { /* ignore */ }
  }
})();
