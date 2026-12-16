/* Chrome MV3 service worker for the Authenticator fork.
 *
 * The Firefox build lists these eight files in manifest background.scripts[]
 * and they all share one long-lived page. Chrome runs a single service worker
 * instead, so the same files are pulled in with importScripts in the exact
 * order the Firefox manifest uses. background-guard.js and background-mshim.js
 * are Firefox MV2-compat shims and are intentionally left out.
 *
 * Order matters: the passkey runtime and the Google-TOTP runtime both register
 * their chrome.runtime.onMessage listeners from inside their own file, and the
 * core engine (dist/background.js) expects both to be present on first use.
 */

importScripts(
  "dist/passkey-crypto.js",
  "dist/passkey-psl.js",
  "dist/passkey-background.js",
  "dist/google-totp-common.js",
  "dist/google-totp-background.js",
  "dist/background.js"
);
