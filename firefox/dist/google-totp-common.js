/* Authenticator — page account context helpers.
 *
 * Loaded by the popup page, by the content script (declarative and
 * on-demand injection) and by the background bundle. Kept dependency-free and
 * side-effect-free apart from the frozen global below.
 *
 * The job of this file is to answer one question as precisely as possible:
 * "which of the saved entries belongs to the account this page is signing
 * in?"  Two pieces of evidence are combined:
 *
 *   - candidates found in the page (dist/google-totp-content.js ranks them),
 *     e.g. an account chip, an e-mail input, or the "code sent to …" line;
 *   - the saved entries themselves, which are used to break ties.  A value
 *     that is visible on the page but does not match any entry is a much
 *     weaker signal than one that matches exactly one account.
 *
 * The old code filtered by e-mail alone and could therefore keep two
 * entries when an account was stored twice, and when detection failed the
 * popup fell back to the upstream "smart filter", which lists every account
 * whose issuer looks like the site.  Both produced the "two accounts at
 * once" result.  resolveHashes() below deliberately returns at most one
 * entry: the best match for the detected account.
 */
(() => {
  if (globalThis.AuthenticatorGoogleTotp) return;

  const MAX_EMAIL = 254;
  const EMAIL_VALUE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i;
  const EMAIL_SCAN = /[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+/gi;
  const MASKED_SCAN = /[a-z0-9.*+_%'-]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+/gi;
  const SERVICE_DOMAIN = /@(?:google\.com|googlemail\.com|gstatic\.com|googleusercontent\.com|w3\.org|schema\.org|example\.(?:com|org|net))$/i;
  const GENERIC_LOCAL = /^(?:noreply|no-reply|donotreply|do-not-reply|support|help|privacy|legal|abuse|postmaster|webmaster|info|contact|hello|sales|billing|security)$/i;

  /* ---------------------------------------------------------------- email */

  const email = value => {
    if (typeof value !== "string" || value.length > MAX_EMAIL) return null;
    const normalized = value.trim().toLowerCase();
    return EMAIL_VALUE.test(normalized) ? normalized : null;
  };

  const emailsIn = (value, limit = 8) => {
    if (typeof value !== "string" || value.length > 2048 || value.indexOf("@") < 0) return [];
    const found = [];
    const seen = new Set();
    const re = new RegExp(EMAIL_SCAN.source, "gi");
    let match;
    while ((match = re.exec(value)) && found.length < limit) {
      const address = email(match[0]);
      if (address && !seen.has(address)) { seen.add(address); found.push(address); }
    }
    return found;
  };

  const maskedEmail = value => {
    if (typeof value !== "string" || value.length > MAX_EMAIL) return null;
    const normalized = value.trim().toLowerCase();
    if (!normalized.includes("*") || normalized.indexOf("@") < 0) return null;
    const parts = normalized.split("@");
    if (parts.length !== 2) return null;
    const local = parts[0];
    const domain = parts[1];
    if (!local || local.length > 64 || !domain || domain.length > 253) return null;
    if (!/^[a-z0-9.*+_%'-]+$/.test(local) || !/[a-z0-9]/.test(local)) return null;
    if (!EMAIL_VALUE.test("x@" + domain)) return null;
    return local + "@" + domain;
  };

  const maskedEmailsIn = (value, limit = 4) => {
    if (typeof value !== "string" || value.length > 2048 || value.indexOf("@") < 0) return [];
    const found = [];
    const seen = new Set();
    const re = new RegExp(MASKED_SCAN.source, "gi");
    let match;
    while ((match = re.exec(value)) && found.length < limit) {
      const pattern = maskedEmail(match[0]);
      if (pattern && !seen.has(pattern)) { seen.add(pattern); found.push(pattern); }
    }
    return found;
  };

  /* Gmail treats dots and +tags as the same mailbox, and Google still hands
   * out googlemail.com addresses.  Comparing the canonical form lets an
   * entry saved as "first.last+work@gmail.com" match a page that shows
   * "firstlast@googlemail.com". */
  const canonicalEmail = value => {
    const address = email(value);
    if (!address) return null;
    let local = address.slice(0, address.lastIndexOf("@"));
    let domain = address.slice(address.lastIndexOf("@") + 1);
    if (domain === "googlemail.com") domain = "gmail.com";
    if (domain === "gmail.com") {
      local = local.split("+")[0].replace(/\./g, "");
    }
    return local + "@" + domain;
  };

  const escapeRegExp = value => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

  /* "j***@gmail.com" -> regex that matches the saved mailbox.  Only the
   * local part may contain wildcards; a pattern with no literal character
   * there was already rejected by maskedEmail(). */
  const maskedPattern = value => {
    const pattern = maskedEmail(value);
    if (!pattern) return null;
    let local = pattern.slice(0, pattern.lastIndexOf("@"));
    let domain = pattern.slice(pattern.lastIndexOf("@") + 1);
    if (domain === "googlemail.com") domain = "gmail.com";
    if (domain === "gmail.com") local = local.replace(/\./g, "");
    const source = local.split("*").map(escapeRegExp).join("[^@]*");
    try { return new RegExp("^" + source + "@" + escapeRegExp(domain) + "$", "i"); } catch { return null; }
  };

  const maskedMatch = (pattern, address) => {
    const re = maskedPattern(pattern);
    if (!re) return false;
    const canonical = canonicalEmail(address);
    return !!canonical && re.test(canonical);
  };

  /* ------------------------------------------------------------ page logic */

  /* Every page of Google's sign-in flow, not just the TOTP step.
   *
   * The reason: a site's "Sign in with Google" button opens a small popup
   * window at /v3/signin/identifier (or the account chooser).  While route()
   * only matched /challenge/totp the popup treated that window as an ordinary
   * page, so the account was never identified there and the code could not be
   * offered.  The flow moves through several URLs on the same origin:
   *
   *   /v3/signin/identifier, /v3/signin/challenge/pwd, /v3/signin/challenge/totp,
   *   /v3/signin/rejected, /signin/v2/..., /accountchooser, /ServiceLogin,
   *   /o/oauth2/...  and the /gsi/ iframe entry point.
   *
   * route() answers "is this a Google sign-in page?" (stage/trusted);
   * challenge() below answers the narrower "is this the TOTP step?", which is
   * the only place allowed to fail closed and hide every entry.
   */
  const route = value => {
    try {
      const url = new URL(value);
      if (url.origin !== "https://accounts.google.com") return false;
      const path = url.pathname || "/";
      if (/\/challenge\/totp(?:\/|$)/.test(path)) return true;
      if (/^\/v\d+\/signin(?:\/|$)/.test(path)) return true;
      if (/^\/signin(?:\/|$)/.test(path)) return true;
      if (/^\/ServiceLogin(?:\/|$)/i.test(path)) return true;
      if (/^\/accountchooser(?:\/|$)/i.test(path)) return true;
      if (/^\/o\/oauth2(?:\/|$)/.test(path)) return true;
      if (/^\/gsi(?:\/|$)/.test(path)) return true;
      return false;
    } catch {
      return false;
    }
  };

  /* The second-factor step: this is where exactly one code is wanted, so this
   * is where "not detected" is better than listing every Google account. */
  const challenge = value => {
    try {
      const url = new URL(value);
      if (url.origin !== "https://accounts.google.com") return false;
      return /\/challenge\/totp(?:\/|$)/.test(url.pathname || "/");
    } catch {
      return false;
    }
  };

  const popup = value => {
    try {
      const url = new URL(value);
      return url.href.split(/[?#]/)[0] === chrome.runtime.getURL("view/popup.html");
    } catch {
      return false;
    }
  };

  /* The diagnostics page asks the same question as the popup; it must be
   * allowed to talk to the content script as well. */
  const toolPage = value => {
    try {
      const href = new URL(value).href.split(/[?#]/)[0];
      return href === chrome.runtime.getURL("view/popup.html") || href === chrome.runtime.getURL("view/diag.html");
    } catch {
      return false;
    }
  };

  /* Issuer strings that identify a Google account entry: "Google",
   * "Gmail", "Google Authenticator", "Google::work" (the extension stores
   * the raw issuer, sometimes with a "::" suffix). */
  const googleIssuer = value => {
    if (typeof value !== "string") return false;
    const issuer = value.split("::")[0].trim().toLowerCase().replace(/\s+/g, " ");
    return /\b(google|gmail|googlemail)\b/.test(issuer);
  };

  const issuerKey = value => {
    if (typeof value !== "string") return "";
    return value.split("::")[0].replace(/[^0-9a-z]/gi, "").toLowerCase();
  };

  /* The `account` field normally holds the bare mailbox, but imports that
   * kept the raw otpauth label can carry "Google:user@gmail.com" or even
   * "Name <user@gmail.com>".  Accept all of those shapes. */
  const accountEmail = value => {
    if (typeof value !== "string") return null;
    const direct = email(value);
    if (direct) return direct;
    const list = emailsIn(value, 1);
    if (list.length) return list[0];
    const colon = value.lastIndexOf(":");
    return colon >= 0 ? email(value.slice(colon + 1)) : null;
  };

  const isOtpEntry = entry =>
    !!entry && entry.secret !== null && (entry.type === 1 || entry.type === 5);

  const siteParts = value => {
    if (Array.isArray(value)) {
      return [String(value[0] || "").toLowerCase(), String(value[1] || "").toLowerCase(), String(value[2] || "").toLowerCase()];
    }
    if (typeof value === "string") {
      let host = "";
      try { host = new URL(value).hostname; } catch { host = value; }
      host = String(host || "").toLowerCase();
      const labels = host.split(".");
      const label = labels.length > 1 ? labels[labels.length - 2] : labels[0];
      return ["", label || "", host];
    }
    return ["", "", ""];
  };

  /* Same loose issuer/site association upstream uses for the smart filter,
   * but case-normalised.  It is only used to rank candidates inside the
   * resolver, never to pull an unrelated account in. */
  const issuerRelatedToSite = (issuer, siteName) => {
    if (typeof issuer !== "string") return false;
    const parts = issuer.split("::");
    const key = issuerKey(issuer);
    if (!key) return false;
    const site = siteParts(siteName);
    const title = site[0];
    const label = site[1];
    const host = site[2];
    if (parts.length > 1 && host && host.includes(parts[1].trim().toLowerCase())) return true;
    if (title && title.includes(key)) return true;
    if (label && key.includes(label)) return true;
    return false;
  };

  /* ---------------------------------------------------------- candidates */

  const TYPE_RANK = { email: 3, masked: 2, handle: 1 };

  const normalizeCandidate = candidate => {
    if (!candidate || typeof candidate !== "object") return null;
    const type = candidate.type;
    let value = null;
    if (type === "email") value = email(candidate.value);
    else if (type === "masked") value = maskedEmail(candidate.value);
    else if (type === "handle") {
      if (typeof candidate.value !== "string") return null;
      value = candidate.value.normalize("NFKC").trim().toLowerCase();
      if (value.length < 2 || value.length > 64 || !/[a-z0-9]/i.test(value) || email(value)) return null;
    }
    if (!value) return null;
    const score = Number.isFinite(candidate.score) ? Math.max(0, Math.min(100, candidate.score)) : 0;
    return {
      type,
      value,
      score,
      source: typeof candidate.source === "string" ? candidate.source.slice(0, 80) : ""
    };
  };

  const normalizeIdentity = value => {
    if (!value || typeof value !== "object") return null;
    /* A trusted page (the Google challenge) that shows no address at all is
     * still a useful signal: it means "filter, but nothing matched".  That
     * is better than falling back to the site filter and listing two Google
     * accounts.  It is never produced for ordinary pages. */
    if (value.failed === true) {
      return {
        stage: true,
        trusted: value.trusted === true,
        failed: true,
        origin: typeof value.origin === "string" ? value.origin : "",
        candidates: [],
        source: "",
        at: Number.isFinite(value.at) ? value.at : Date.now()
      };
    }
    const raw = Array.isArray(value.candidates) ? value.candidates.slice(0, 32) : [];
    const candidates = [];
    const seen = new Set();
    for (const item of raw) {
      const candidate = normalizeCandidate(item);
      if (!candidate) continue;
      const key = candidate.type + ":" + candidate.value;
      if (seen.has(key)) continue;
      seen.add(key);
      candidates.push(candidate);
    }
    // Read contexts produced by older builds only carried `email`.
    if (!candidates.length && typeof value.email === "string") {
      const candidate = normalizeCandidate({ type: "email", value: value.email, score: 60 });
      if (candidate) candidates.push(candidate);
    }
    if (!candidates.length) return null;
    candidates.sort((a, b) =>
      b.score - a.score ||
      TYPE_RANK[b.type] - TYPE_RANK[a.type] ||
      (a.value < b.value ? -1 : a.value > b.value ? 1 : 0));
    return {
      stage: value.stage !== false,
      trusted: value.trusted === true,
      origin: typeof value.origin === "string" ? value.origin : "",
      candidates,
      source: typeof value.source === "string" ? value.source : candidates[0].source,
      at: Number.isFinite(value.at) ? value.at : Date.now()
    };
  };

  const topCandidate = value => {
    const identity = normalizeIdentity(value);
    return identity ? identity.candidates[0] : null;
  };

  /* A detected e-mail is only trusted to hide every entry when it came from
   * a strong source (an input/attribute on the OTP page) or from a Google
   * challenge page, which is a controlled layout.  Merely seeing an address
   * in the body text is not enough to hide a different saved account. */
  const confident = identity => {
    const value = normalizeIdentity(identity);
    if (!value) return false;
    if (value.failed) return true;
    if (value.trusted) return true;
    return value.candidates.some(candidate => candidate.score >= 80);
  };

  /* ------------------------------------------------------------ matching */

  const entryCandidates = entries => {
    if (!Array.isArray(entries)) return [];
    return entries.filter(entry => isOtpEntry(entry));
  };

  /* Entries the upstream smart filter would consider "for this site".  Used
   * only to decide whether an undetected account would leave the popup with
   * two or more plausible rows (in which case it is better to say "not
   * detected" than to show both). */
  const siteEntries = (entries, siteName) => {
    return entryCandidates(entries).filter(entry => issuerRelatedToSite(entry.issuer, siteName));
  };

  const emailCanonical = entry => canonicalEmail(accountEmail(entry.account));

  const googleRelated = entry =>
    googleIssuer(entry.issuer) || issuerKey(entry.issuer) === "";

  const bareAccount = entry => String(entry.account || "").normalize("NFKC").trim().toLowerCase();

  const candidateMatches = (entry, candidate, site) => {
    if (candidate.type === "email") {
      const canonical = canonicalEmail(candidate.value);
      const address = emailCanonical(entry);
      if (address) return address === canonical;
      // Some imports left a bare username in `account` while the page shows
      // the full mailbox.  Only allow that when the issuer belongs to this
      // site, otherwise every "john" entry would match john@anywhere.
      const local = canonical ? canonical.slice(0, canonical.lastIndexOf("@")) : "";
      return !!local && bareAccount(entry) === local && issuerRelatedToSite(entry.issuer, site);
    }
    if (candidate.type === "masked") {
      return maskedMatch(candidate.value, accountEmail(entry.account));
    }
    if (candidate.type === "handle") {
      if (bareAccount(entry) === candidate.value) return issuerRelatedToSite(entry.issuer, site);
      const address = emailCanonical(entry);
      return !!address && address.slice(0, address.lastIndexOf("@")) === candidate.value && issuerRelatedToSite(entry.issuer, site);
    }
    return false;
  };

  const candidateAllowed = (entry, candidate, site, trusted) => {
    if (candidate.type === "handle") return true;
    if (trusted) return googleRelated(entry);
    if (!issuerKey(entry.issuer)) return true;
    return issuerRelatedToSite(entry.issuer, site);
  };

  const quality = (entry, candidate, site) => {
    let score = 0;
    if (issuerRelatedToSite(entry.issuer, site)) score += 8;
    if (site[1] && issuerKey(entry.issuer) === site[1]) score += 6;
    if (entry.pinned) score += 4;
    if (entry.type === 1) score += 2;
    if (candidate.type === "email" && emailCanonical(entry) === canonicalEmail(candidate.value)) score += 2;
    return score;
  };

  const chooseBest = (matches, candidate, site) => {
    return matches
      .map((entry, index) => ({ entry, index, score: quality(entry, candidate, site) }))
      .sort((a, b) =>
        b.score - a.score ||
        a.index - b.index ||
        (String(a.entry.issuer) < String(b.entry.issuer) ? -1 : String(a.entry.issuer) > String(b.entry.issuer) ? 1 : 0))
      .map(item => item.entry)[0] || null;
  };

  /* Returns the single best entry for the detected account, or null.
   *
   * The first pass only accepts entries whose issuer is associated with
   * the current site.  On a normal site that keeps a Google/GitHub entry
   * that happens to use the same mailbox out of the result.  If that finds
   * nothing there is a second pass without the site restriction, because
   * an exact mailbox match is still strong evidence (e.g. an entry whose
   * issuer was never filled in).
   */
  const select = (entries, identity, siteName) => {
    const value = normalizeIdentity(identity);
    const list = entryCandidates(entries);
    if (!value || !list.length) return { entry: null, candidate: null };
    const site = siteParts(siteName);
    for (const candidate of value.candidates) {
      let matches = list.filter(entry =>
        candidateMatches(entry, candidate, site) && candidateAllowed(entry, candidate, site, value.trusted));
      if (!matches.length && !value.trusted && candidate.type !== "handle") {
        matches = list.filter(entry => candidateMatches(entry, candidate, site));
      }
      if (matches.length) {
        return { entry: chooseBest(matches, candidate, site), candidate };
      }
    }
    return { entry: null, candidate: null };
  };

  const selectEntry = (entries, identity, siteName) => select(entries, identity, siteName);

  /* Hash list consumed by the popup's Vuex getter.  At most one entry. */
  const resolveHashes = (entries, identity, siteName) => {
    const picked = select(entries, identity, siteName);
    return picked.entry && picked.entry.hash != null ? [picked.entry.hash] : [];
  };

  const filterActive = (entries, identity, siteName) => {
    const value = normalizeIdentity(identity);
    if (!value) return false;
    if (value.failed) return true;
    const picked = select(entries, value, siteName);
    return !!picked.entry || confident(value);
  };

  const displayCandidate = (entries, identity, siteName) => {
    const value = normalizeIdentity(identity);
    if (!value) return null;
    const picked = select(entries, value, siteName);
    return picked.candidate || value.candidates[0] || null;
  };

  /* --------------------------------------------------------- legacy API */

  const matches = (entries, value) => {
    const account = email(value);
    if (!account || !Array.isArray(entries)) return [];
    const canonical = canonicalEmail(account);
    return entries.filter(entry =>
      isOtpEntry(entry) && googleIssuer(entry.issuer) && emailCanonical(entry) === canonical);
  };

  const matchesLoose = (entries, value) => {
    const account = email(value);
    if (!account || !Array.isArray(entries)) return [];
    const canonical = canonicalEmail(account);
    return entries.filter(entry => {
      if (!isOtpEntry(entry) || emailCanonical(entry) !== canonical) return false;
      return typeof entry.issuer !== "string" || entry.issuer.trim() === "";
    });
  };

  const resolve = (entries, value, siteName) => {
    const strict = matches(entries, value);
    if (strict.length) {
      const identity = { stage: true, trusted: true, candidates: [{ type: "email", value: email(value), score: 100 }] };
      const picked = selectEntry(entries, identity, siteName);
      return { entries: picked.entry ? [picked.entry] : [], strict: true };
    }
    const loose = matchesLoose(entries, value);
    return { entries: loose.length ? [loose[0]] : [], strict: false };
  };

  globalThis.AuthenticatorGoogleTotp = Object.freeze({
    email,
    emailsIn,
    maskedEmail,
    maskedEmailsIn,
    canonicalEmail,
    maskedMatch,
    route,
    challenge,
    popup,
    toolPage,
    googleIssuer,
    issuerKey,
    issuerRelatedToSite,
    accountEmail,
    isOtpEntry,
    siteEntries,
    matches,
    matchesLoose,
    resolve,
    normalizeIdentity,
    normalizeCandidate,
    topCandidate,
    confident,
    selectEntry,
    resolveHashes,
    filterActive,
    displayCandidate
  });
})();
