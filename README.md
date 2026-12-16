# Keyora — Codes &amp; Passkeys

**One-time codes and passkeys in a single vault.** Keyora is a dark-themed browser extension for Firefox and Chromium that keeps your TOTP/HOTP codes and your WebAuthn passkeys side by side, with full-vault backup and restore.

It is a fork of the [Authenticator](https://github.com/Authenticator-Extension/Authenticator) extension (MIT) with a rebuilt card-style interface, passkey support, whole-vault backups and a Chrome build that shares the exact same front end as the Firefox one.

[![Latest release](https://img.shields.io/github/v/release/Mahantor/keyora)](https://github.com/Mahantor/keyora/releases)

---

## Screenshots

| One-time codes | Passkeys |
|:---:|:---:|
| ![](screenshots/01-codes.png) | ![](screenshots/02-passkeys.png) |

| Backup &amp; restore | Settings | Passkey manager |
|:---:|:---:|:---:|
| ![](screenshots/04-backup.png) | ![](screenshots/03-menu.png) | ![](screenshots/05-passkeys-manager.png) |

*(Screenshots use demo data.)*

---

## Features

### One-time codes
- TOTP, HOTP, Steam and hex codes, with per-code countdown ring and number.
- Add accounts by QR scan, `otpauth://` link or manual entry; drag to reorder; pin favourites.
- Search across issuer and account; keyboard-first navigation (`/` to search).
- Issuer logos and avatars; live code copy on click.

### Passkeys
- Create and use WebAuthn passkeys (including the PRF extension) from the same popup.
- Passkeys tab with a saved-passkeys manager: search, rename, edit, delete.
- Per-site enable/disable and a fallback policy.
- Fingerprint button on each passkey card to sign in at the matching site.

### Backup &amp; restore
- **Download Backup File** — a complete `keyring-backup` JSON of every storage area: one-time codes, settings, passkeys and passkey settings.
- **Restore** from that file in one step; passkeys are written back into the vault.
- **Password-protected backup** — optional AES-GCM envelope: PBKDF2-SHA256 (600,000 iterations), random 16-byte salt, 12-byte IV, authenticated encryption.
- **Back up everything / Restore everything** buttons on the passkeys manager for whole-vault operations.
- The same backup format is used by the Firefox and Chrome builds, so a backup taken in one can be restored in the other.

### Google sign-in helper
- Detects Google account pickers and the Google sign-in popup window, reads the account from the page and fills the matching code — including the small OAuth popup that other authenticators miss.

### No servers, no telemetry
- No update server, no analytics, no remote logging.
- All data stays in `chrome.storage`; nothing is uploaded anywhere.

---

## Install

Grab the files from [Releases](../../releases):

| Browser | File | How |
|---|---|---|
| Firefox | `keyora-firefox-<version>.xpi` | `about:debugging` → **This Firefox** → **Load Temporary Add-on…** → choose the `.xpi`, or set `xpinstall.signatures.required=false` in `about:config` and install it permanently (the manifest carries a fixed Gecko ID, so updates and storage stay attached to it). |
| Chrome / Chromium / ShardX | `keyora-chrome-<version>.zip` | Unzip, then `chrome://extensions` → Developer mode → **Load unpacked** → select the unzipped folder. |

Each release also ships `SHA256SUMS.txt`.

> The Chrome manifest keeps a fixed `key`, so the extension ID — and therefore the codes already stored by an earlier install — stays the same.

---

## Build

Everything is packed by one script with the Python standard library only:

```bash
python3 scripts/build.py
```

It reads the version from each `manifest.json` and writes:

```
dist/keyora-firefox-<version>.xpi    # manifest.json first, CRC-checked after writing
dist/keyora-chrome-<version>.zip
dist/SHA256SUMS.txt
```

### GitHub Actions

`.github/workflows/build.yml` runs on every push and pull request:

1. checks out the repository,
2. runs `python3 scripts/build.py`,
3. uploads the `.xpi`, `.zip` and `SHA256SUMS.txt` as workflow artifacts,
4. when a tag matching `v*` is pushed, creates a GitHub **Release** named after the tag and attaches those files to it.

To cut a release:

```bash
git tag v1.6.81
git push origin v1.6.81
```

---

## Repository layout

```
firefox/     Firefox build (MV3 manifest, shared front end)
chrome/      Chrome / Chromium build (MV3 manifest, sw.js service worker)
scripts/     build.py — packs both builds
.github/     build.yml — CI build + release
screenshots/ README images
```

The two builds share the same `css/`, `view/`, `dist/` front end, `_locales/` and icons. Only `manifest.json` and the background entry point (`sw.js` for Chrome) differ, which keeps the interface pixel-identical between browsers.

---

## Security notes

- **Backups are plain JSON by default.** They contain your OTP secrets and passkey private keys in clear text. Keep them offline and delete them after restoring. Use the password-protected option (or your vault passphrase) when you need to store a backup somewhere you do not fully trust.
- **Passkeys live in `chrome.storage.local`.** They are protected by the extension sandbox; lock the vault with a passphrase if you want them encrypted at rest on a shared machine.
- **Permissions.** The extension needs access to all sites for two capabilities that are inherently page-wide: filling codes into login forms, and acting as a WebAuthn authenticator on any origin. No permission is used for anything else.
- **No remote code.** Scripts, styles and fonts are bundled; the content security policy only allows `wasm-unsafe-eval` for the Argon2 WASM cipher and inline styles for the UI.

Found a problem? Please open an issue (do not paste real secrets into it).

---

## Credits &amp; license

- Based on [Authenticator](https://github.com/Authenticator-Extension/Authenticator) — MIT, © 2017 Authenticator Extension.
- Bundled UI font: MiSans.
- Passkey support and the card interface are additions of this fork.

MIT — see [LICENSE](LICENSE).
