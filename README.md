<h1>
  <img src="assets/icons/icon-192.png" width="48" height="48" alt="" align="top">
  JWT Decoder
</h1>

Decode, verify and create JSON Web Tokens in your browser: tokens, secrets and keys never leave your device.

**[Try it live →](https://xitas.github.io/jwt-decode/)**

[![Tests](https://github.com/xitas/jwt-decode/actions/workflows/test.yml/badge.svg)](https://github.com/xitas/jwt-decode/actions/workflows/test.yml)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-555555)](LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/hero-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/media/hero-light.png">
  <img src="docs/media/hero-light.png" alt="JWT Decoder in Decode mode: the sample token in its three colored parts, the status saying the signature is verified, and the decoded header and payload.">
</picture>

<p align="center">
  <img src="docs/media/demo.gif" width="800" alt="A short demo: loading the Weak secret example, its two High security findings, switching to Encode, picking the OpenID Connect template and ES256, generating a key pair, then Open in Decode showing ✓ Verified.">
</p>

## Features

**Decoding**
- Paste a token, with or without a `Bearer ` prefix or line breaks, and read its header and payload with syntax highlighting.
- The token is shown in its three parts, each with its own color and underline style.
- The JSON is shown exactly as written, so very large numbers keep every digit and repeated keys are marked, not dropped.
- Clear errors for a wrong number of parts, bad Base64URL, bad UTF-8 and invalid JSON.
- Copy the header or payload.

**Verification and key formats**
- Signature checks for `HS`, `RS`, `PS` and `ES` with 256, 384 or 512 bits, and `EdDSA` (Ed25519), with the browser's Web Crypto.
- Secrets as text, Base64 (standard or URL-safe) or hex; public keys as PEM (SPKI or PKCS#1), X.509 certificates, JWKs or key sets (JWKS), with the key picked by `kid`.
- What was understood from the key: its type, size or curve, its JWK thumbprint, and the public key in the other format (PEM or JWK) to copy.

**Security checks**
- Each finding is marked ⛔ High, ⚠ Medium or ⓘ Info, with a plain explanation; the most important ones also show in the status line. See the [table](#security-checks).
- Check the token at another moment, or with an allowed clock difference.

**Claim explanations**
- Every claim, grouped as Registered, OpenID Connect, OAuth and Other, with a short description of each known one.
- Times (`exp`, `nbf`, `iat`, `auth_time` and others) as readable dates such as "in 2 hours", with expired and not yet active marked.
- Hover over or tab to a known name in the decoded JSON for a tooltip saying what it means and which spec defines it.

**Nested tokens and JWE**
- A claim that holds a token, or a payload marked `cty: "JWT"`, opens in place with a breadcrumb back, up to 5 levels deep.
- Encrypted tokens (JWE): the protected header, explained, and the size of each part. The contents stay encrypted.

**Encode mode**
- Write the header and payload as JSON, checked as you type, with the line and column of any error.
- Templates for an OpenID Connect ID token and an OAuth access token (RFC 9068), with times relative to now.
- Buttons that set `iat`, `nbf` or `exp` and a random `jti`, changing only that claim. Numbers stay exactly as typed.
- Sign with any algorithm above, or `none` for testing, with a warning. Generate a strong secret, or a key pair shown as PEM, JWK and a one-key JWKS whose `kid` is its thumbprint.
- **Open in Decode** passes the token and the public key (never the private key) to Decode, where it shows as ✓ Verified.

**Offline and install**
- Works offline after the first visit, and can be installed, with shortcuts to Decode and Encode. The installed app opens `.jwt` and `.txt` files. See [Install and offline use](#install-and-offline-use).

**Themes**
- Light and dark, following your system or chosen with the switch at the top. Monochrome, with color only for the token's parts and the JSON.

## Supported algorithms and key formats

| Algorithm | Verify with (Decode) | Sign with (Encode) |
| --- | --- | --- |
| `HS256`, `HS384`, `HS512` | A secret as text, Base64, Base64URL or hex, or an `oct` JWK | A secret, or a generated one as long as the hash |
| `RS256`, `RS384`, `RS512` | RSA public key: PEM (SPKI or PKCS#1), X.509 certificate, JWK or JWKS | PKCS#8 PEM or private JWK, or a generated 2048-bit pair |
| `PS256`, `PS384`, `PS512` | As for `RS` | As for `RS` |
| `ES256`, `ES384`, `ES512` | EC public key on P-256, P-384 or P-521: PEM, certificate, JWK or JWKS | PKCS#8 PEM or private JWK, or a generated pair on the right curve |
| `EdDSA` (Ed25519) | Ed25519 public key: PEM, certificate, JWK or JWKS, where the browser supports Ed25519 | PKCS#8 PEM or private JWK, or a generated pair, where supported |
| `none` | Nothing to verify: flagged High | Allowed for testing, with a warning |
| Others (`ES256K`, Ed448 and more) | Decoded and checked, but not verified | Not offered |
| JWE (encrypted) | Header and part sizes only; never asks for a key | Not offered |

The Decode key box refuses private keys. Private keys are accepted only in Encode mode, and only kept in memory.

## Security checks

| Check | Level |
| --- | --- |
| Algorithm `none` | ⛔ High |
| `none` in disguise (`None`, `NONE` and so on) | ⛔ High |
| Two `alg`, `kid`, `crit` or `b64` values (the token is not verified at all) | ⛔ High |
| A well-known example secret | ⛔ High |
| A secret shorter than the hash (for example under 32 bytes for `HS256`) | ⛔ High |
| A public key used as an HMAC secret (algorithm confusion) | ⛔ High |
| A payload field that looks like it holds a password, key or other secret | ⛔ High |
| Card numbers in the payload (checked with the Luhn algorithm) | ⛔ High |
| An RSA key under 2048 bits | ⛔ High |
| An EC key on the wrong curve for the algorithm | ⛔ High |
| JWE with `RSA1_5` key protection | ⛔ High |
| Other repeated keys in the header or payload | ⚠ Medium |
| No `alg` in the header | ⚠ Medium |
| No `exp`, so the token never expires | ⚠ Medium |
| A time claim that isn't a number, is too large to be exact, or looks like milliseconds | ⚠ Medium |
| `nbf` after `exp`, `exp` before `iat`, or `iat` in the future | ⚠ Medium |
| A very long lifetime | ⚠ Medium |
| A key address (`jku`, `x5u`) or a key carried in the header (`jwk`, `x5c`); none is ever fetched | ⚠ Medium |
| A `kid` that isn't text | ⚠ Medium |
| `crit`, or a `crit` that isn't a list of header names | ⚠ Medium |
| JWE with no `alg` or `enc`, or with compression (`zip`) | ⚠ Medium |
| The `kid` the token names, for matching a key | ⓘ Info |

The checks look for common problems. They don't prove a token is safe.

## Keyboard shortcuts

Everything works with the keyboard alone. There are no single-key shortcuts, so nothing clashes with typing.

| Where | Keys | What they do |
| --- | --- | --- |
| Anywhere | Tab, Shift+Tab | Move between boxes and buttons |
| Buttons, links and boxes to open | Enter or Space | Press the button, or open and close a box |
| Decode / Encode switch | ← → | Switch mode |
| Decode / Encode switch | Home, End | First or last mode |
| Load sample button | Enter or Space | Open the menu, with the first example focused |
| Load sample menu | ↑ ↓, Home, End | Move between examples |
| Load sample menu | Enter | Load the example |
| Load sample menu | Escape | Close the menu and return to its button |
| A known name in the decoded JSON | Tab to it | Show what it means |
| A tooltip | Escape | Hide it |
| Update message | Tab to Reload or Not now | Reload into the new version, or keep working |

## Privacy

- **Everything runs in the browser.** Decoding, signature checks, the security checks and signing all happen on your device. The page loads only its own files, uses your system's fonts, and makes no other requests.
- **Tokens, secrets and keys are never saved, sent or kept across reloads.** They live only in the page's memory. Closing the tab, **Clear keys** in Encode mode, and reloading into a new version all forget them; nothing is put in storage to survive a reload.
- **The only stored value is your theme choice**, in local storage under `jwt-decode.theme`.
- **The service worker caches only the app's own files**: the page, its styles and scripts, the icons and the manifest. It never sees or caches a token, secret or key, and caches nothing else.
- **There are no share links and no share target.** A share link or a shared token would put the token in the page address, and so in your browser history, server logs and anywhere the link is pasted. Copy the token itself instead.
- The page never fetches anything a token points to, such as `jku` or `x5u` addresses.

## Limitations

- **Ed448** keys are recognised but not verified: browsers' Web Crypto doesn't support Ed448. Nor are other algorithms such as `ES256K`.
- **EdDSA** (Ed25519) needs a browser whose Web Crypto supports it; elsewhere the page says it can't check the signature, and Encode mode doesn't offer it.
- **Certificates** are used only for their public key. The page shows who a certificate is for, who issued it and when it is valid, but doesn't check the certificate chain or whether it is trusted.
- **JWE contents are not decrypted.** The page shows an encrypted token's header and part sizes, and never asks for the private key needed to decrypt it.
- **Signature checks need a secure page**: `https`, `localhost` or a file opened from disk. They work on GitHub Pages.
- Checks read time claims with the browser's `JSON.parse`, so a time beyond 2^53 is flagged as too large to be exact, though it is shown with every digit.

## Browser support

Current versions of Chrome, Edge, Firefox and Safari. Every release is tested in Chromium and Firefox, on Windows and Linux, over `http` and from `file://`.

| Feature | Where |
| --- | --- |
| Decode, verify, security checks, Encode | All current browsers |
| `EdDSA` (Ed25519) | Browsers whose Web Crypto supports Ed25519; current Chrome, Edge and Firefox do |
| Offline use | All current browsers, over `https` (not from `file://`) |
| Install app | Chrome and Edge on desktop and Android; on iPhone and iPad, Share, then Add to Home Screen |
| Opening `.jwt` and `.txt` files | The installed app in Chrome and Edge on desktop |

## Install and offline use

Opened at [xitas.github.io/jwt-decode](https://xitas.github.io/jwt-decode/), the page keeps its own files in your browser after the first visit, so it works without a connection: decoding, every key format, signature checks, Encode with key generation, the samples, nested tokens and JWE.

- **Install:** choose **Install app** at the top, where your browser offers it (Chrome and Edge on desktop and Android). On iPhone and iPad, tap Share, then Add to Home Screen.
- **Shortcuts:** right-click or long-press the installed app's icon for **Decode a token** and **Encode a token**.
- **Opening files:** in the installed app on desktop Chrome and Edge, open a `.jwt` or `.txt` file with JWT Decoder. Its text is read in memory and decoded exactly like a paste.
- **Updates:** when a new version is ready, the page says so, with **Reload** and **Not now**. It never reloads by itself. Reloading clears the token and keys on the page: they are never kept, not even for a reload.
- **What is kept:** only the app's own files (the page, styles, scripts, icons and manifest), in a cache named `jwt-decode.offline.<version>`, and your theme choice. Never tokens, secrets or keys. There is no share target, so a token is never put in the page address.
- Opened from disk (`file://`), the page works the same but without offline use or installing.

**To remove the app and its cache:**

- Installed app on desktop Chrome or Edge: open it, then choose the menu (⋮) and **Uninstall JWT Decoder**. On Android, long-press the icon and choose **Uninstall** or **Remove**. On iPhone and iPad, long-press the icon and choose **Remove App**.
- The cache: in Chrome or Edge, open the page, then DevTools (F12), **Application**, **Storage**, and **Clear site data**. Or in the browser's settings, delete the site data for `xitas.github.io`. Note that `xitas.github.io` also hosts other apps, whose data this removes too; DevTools' **Application**, **Cache storage** lets you delete only the caches starting with `jwt-decode.`, and **Service workers** lets you unregister the one for `/jwt-decode/`.

## Development

The page itself needs nothing installed: open `index.html`, or serve the folder. The tests and the scripts in `tools/` need Node 22 or later.

```bash
git clone https://github.com/xitas/jwt-decode.git
cd jwt-decode
npm install
npx playwright install chromium firefox   # once, for the browser tests
```

| Command | What it does |
| --- | --- |
| `npm test` | Unit tests in Node, for everything that has no access to the page. A few seconds. |
| `npm run test:slow` | Thousands of random tokens, and every key type against every algorithm, checked against [jose](https://github.com/panva/jose). |
| `npm run test:browser` | Browser tests in Chromium and Firefox, over `http` and from `file://`. Add `-- --project=chromium` for one browser. |
| `npm run serve` | Serves the site at `http://127.0.0.1:8000/`, and at `/jwt-decode/` as on GitHub Pages, with case-sensitive paths. |
| `npm run build-sw` | Writes each app file's hash and a new cache version into `sw.js`. |
| `npm run icons` | Draws the app icons and writes their `<head>` links. |
| `npm run og-image` | Draws `og-image.png`, the link preview. |
| `npm run readme-media` | Takes the README's screenshots and demo GIF with Playwright. |

**After changing any file the page loads, run `npm run build-sw`** and commit `sw.js`. Otherwise visitors would keep the old files, and `tests/unit/sw.test.js` fails until you do.

**Linux in Docker.** To run every suite on Linux, as CI does, on a copy of the folder:

```bash
docker run --rm --ipc=host -e HOME=/root -e CI=1 -v "$PWD:/src:ro" mcr.microsoft.com/playwright:v1.65.2-noble bash -c '
  mkdir /work && cd /src && tar --exclude=./node_modules --exclude=./test-results -cf - . | tar -xf - -C /work && cd /work
  npm ci && npm test && npm run test:slow && npx playwright test'
```

On Windows in Git Bash, put `MSYS_NO_PATHCONV=1` before `docker run`. The image tag must match `@playwright/test` in `package-lock.json`; a unit test checks the CI workflow uses the same one.

**Time limits.** The suites must stay fast, and these are checked at every step:

| Suite | Limit |
| --- | --- |
| `npm test` | Under 15 seconds |
| `npm run test:slow` | Under 5 minutes |
| `npm run test:browser` on Windows | Under 5 minutes |
| Each CI job | Under 5 minutes |

GitHub Actions runs the unit tests on Node 22 and 24, the slow tests, and the browser tests per browser in the Playwright image, on each push and pull request (`.github/workflows/test.yml`). See [docs/testing.md](docs/testing.md) for the fixtures, the recorded baseline and how to compare two versions of the page.

## Project structure

```
.
├── index.html            # Page markup; loads the scripts below in order
├── manifest.webmanifest  # Installing: name, icons, shortcuts, files it opens
├── sw.js                 # Service worker: keeps the app's own files for offline use
├── og-image.png          # Link preview, made by tools/make-og-image.js
├── robots.txt, sitemap.xml
├── assets/
│   ├── css/style.css     # Styles, light and dark
│   ├── icons/            # App icons, made by tools/make-icons.js
│   └── js/
│       ├── base64url.js  # B64: Base64URL to bytes and back
│       ├── jwt.js        # Jwt: split a token and decode its header and payload
│       ├── json.js       # JsonText: show JSON exactly as written, every digit kept
│       ├── registry.js   # Registry: what known claim and header names mean
│       ├── encode.js     # Encode: Encode mode's JSON text: check, compact, templates, claim buttons
│       ├── claims.js     # Claims: claim names, readable times, expired or not yet active
│       ├── keys.js       # Keys: every kind of key: PEM, certificates, JWK, JWKS, private keys for Encode
│       ├── checks.js     # Checks: warnings about risky tokens
│       ├── highlight.js  # Highlight: escaped JSON syntax highlighting
│       ├── verify.js     # Verify: signatures, signing and key generation (Web Crypto)
│       ├── pwa.js        # Pwa: rules for offline use, shortcuts and opened files
│       ├── theme.js      # Theme: the System / Light / Dark switch
│       ├── pwa-view.js   # PwaView: offline use, the update message, Install app
│       └── app.js        # The page UI
├── tests/                # Unit tests (Node), slow tests and browser tests (Playwright)
├── tools/                # Local server, icon, preview, media and service worker scripts
├── docs/                 # docs/testing.md, and the README's pictures in docs/media
└── LICENSE
```

The scripts are plain scripts, not modules, so the page also works when opened straight from disk. Each one defines a single global, such as `Jwt` or `Claims`. Everything except `app.js`, `theme.js` and `pwa-view.js` has no access to the page, so it can be tested in Node.

## Contributing

Bug reports and ideas are welcome: [open an issue](https://github.com/xitas/jwt-decode/issues). Please never paste a real token, secret or private key into an issue; make a test one in Encode mode instead.

For a change, open an issue first to talk it over. Pull requests should keep to how the project works:

- Plain HTML, CSS and JavaScript, no frameworks, no build step and nothing loaded from other sites.
- Nothing about a token or key is ever saved or sent.
- Small commits, each with its tests; `npm test` and the related browser tests pass before each one; `npm run build-sw` after changing app files.
- Never commit a private key, not even a test one: tests make their keys at run time.


## License

This project is free to use for personal and other non-commercial purposes. Commercial use needs permission first: to ask, [open an issue on GitHub](https://github.com/xitas/jwt-decode/issues). The full terms are in the [LICENSE](LICENSE) file (PolyForm Noncommercial License 1.0.0).
