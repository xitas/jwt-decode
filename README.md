# JWT Decoder

A JSON Web Token decoder built with plain HTML, CSS and JavaScript. Paste a token to read its header, payload and claims, and check its signature, or make your own test tokens in Encode mode. No frameworks, no build step, and your tokens and keys never leave your browser.

**Live demo:** [https://xitas.github.io/jwt-decode/](https://xitas.github.io/jwt-decode/)

## Features

- **Decode** the header and payload with syntax highlighting
- **Color-coded token:** header, payload and signature are shown in different colors
- **Claims explained:** every claim, grouped as Registered, OpenID Connect, OAuth and Other, with a short description of each known one; all known times (`exp`, `nbf`, `iat`, `auth_time`, `updated_at` and others) as readable dates such as "in 2 hours", and lists such as `scope` and `roles` as lists
- **Tooltips:** hover over or tab to a known name in the decoded header or payload to read what it means and which spec defines it
- **Nested tokens:** a claim that holds a token, or a payload marked `cty: "JWT"`, opens in place with a breadcrumb back, up to 5 levels deep
- **Expiry status** that tells you if a token is expired or not active yet
- **Security checks**, each marked High, Medium or Info with a short explanation. They look for:
  - algorithm `none`, and `none` in disguise (`None`, `NONE`)
  - repeated fields; a token with two `alg`, `kid`, `crit` or `b64` values is not verified at all
  - short or well-known HMAC secrets, and a public key used as an HMAC secret (algorithm confusion)
  - header fields that point to keys (`jku`, `x5u`, `jwk`, `x5c`, `kid`) and `crit`
  - missing, contradicting or very long-lived times, and times in milliseconds
  - passwords, API keys or card numbers readable in the payload
  - RSA keys under 2048 bits and EC keys on the wrong curve
- **Verify the signature** for `HS`, `RS`, `PS` and `ES` algorithms with 256, 384 or 512 bits, and `EdDSA` (Ed25519)
- **Encrypted tokens (JWE):** the protected header with descriptions and the size of each part; the contents stay encrypted, and the page never asks for a private key
- **Helpful errors:** wrong number of parts, bad Base64URL, bad UTF-8 and invalid JSON
- **Copy** the decoded header or payload
- **Keys in many forms:** PEM public keys (SPKI or PKCS#1), X.509 certificates, JWKs and key sets (JWKS), with the key picked by `kid`; Ed25519 for `EdDSA`
- **Key details:** the key's type, size or curve and its JWK thumbprint, and the public key in the other format (PEM or JWK) to copy
- Accepts a pasted `Bearer ` prefix and tokens split over several lines
- **Encode mode:** write the header and payload as JSON, with errors shown by line and column, and sign the token in your browser:
  - templates for an OpenID Connect ID token and an OAuth access token (RFC 9068), with times relative to now
  - buttons that set `iat`, `nbf` or `exp` (in 15 minutes, 1 hour or 1 day) and a random `jti`, changing only that claim
  - numbers stay exactly as typed, however large
  - every algorithm above, and `none` for testing, with a warning
  - a generated strong secret, or a generated key pair shown as PEM, JWK and a one-key JWKS whose `kid` is its thumbprint
  - **Open in Decode** passes the token and the public key (never the private key) to Decode, where it shows as verified
- **Light and dark** themes: follow your system setting, or pick one with the switch at the top
- **Install it and use it offline**, with shortcuts to Decode and Encode; the installed app opens `.jwt` and `.txt` files

## Project structure

```
.
├── index.html            # Page markup; loads the scripts below in order
├── manifest.webmanifest  # Installing: name, icons, shortcuts, files it opens
├── sw.js                 # Service worker: keeps the app's own files for offline use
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
│       ├── checks.js     # Checks: warnings about risky tokens
│       ├── keys.js       # Keys: every kind of key: PEM, certificates, JWK, JWKS, private keys for Encode
│       ├── highlight.js  # Highlight: escaped JSON syntax highlighting
│       ├── verify.js     # Verify: signatures, signing and key generation (Web Crypto)
│       ├── pwa.js        # Pwa: rules for offline use, shortcuts and opened files
│       ├── theme.js      # Theme: the System / Light / Dark switch
│       ├── pwa-view.js   # PwaView: offline use, the update message, Install app
│       └── app.js        # The page UI
├── tests/                # Unit tests (Node), slow tests and browser tests (Playwright)
├── tools/                # Local server, icon and service worker scripts, test helpers
├── docs/                 # Developer notes, see docs/testing.md
└── LICENSE
```

The scripts are plain scripts, not modules, so the page also works when opened straight from disk. Each one defines a single global, such as `Jwt` or `Claims`. Everything except `app.js`, `theme.js` and `pwa-view.js` has no access to the page, so it can be tested in Node.

## Getting started

No installation needed. You can use the [live demo](https://xitas.github.io/jwt-decode/) or run it locally.

1. Clone the repository:
   ```bash
   git clone https://github.com/xitas/jwt-decode.git
   cd jwt-decode
   ```
2. Open `index.html` in your browser.

Optionally, serve it locally:

```bash
python3 -m http.server 8000
```

Then visit `http://localhost:8000`.

## Usage

1. Paste a token into **Encoded token**, or open **Load sample** and pick the clean sample or one of the risky examples.
2. Read the header, payload and standard claims on the right.
3. To check the signature, enter the key under **Verify signature**:
   - For `HS256`, `HS384` and `HS512`, enter the shared secret. Choose its **Secret encoding**: Text (exactly as typed), Base64 (standard or URL-safe, with or without `=` padding) or Hex.
   - For `RS`, `PS`, `ES` and `EdDSA` algorithms, paste the public key: a PEM (`BEGIN PUBLIC KEY` or `BEGIN RSA PUBLIC KEY`), a certificate, a JWK, or a key set (JWKS). From a key set the page picks the key by the token's `kid`, or tries every key that fits, and says which one it used.
   - Below the key box the page shows what it understood, and offers the public key in the other format to copy.

4. Read the **Security checks**. Change **Allowed clock difference** or **Check at** to see how the token behaves with some clock difference, or at another moment. Neither is saved.

To make a token, switch to **Encode**:

1. Pick a template, or write the header and payload yourself. The claim buttons set times and a `jti` without touching the rest of the text.
2. Choose the **Algorithm**. The header's `alg` follows it.
3. Enter a secret or generate one (`HS`), or paste a private key (PKCS#8 PEM or a private JWK) or generate a key pair (`RS`, `PS`, `ES`, `EdDSA`). Use test keys only. **Clear keys** forgets them; closing the tab does too.
4. Copy the token, or choose **Open in Decode** to see it decoded and verified.

The sample token is created in your browser and signed with a strong secret made for that load (32 random bytes, shown as Base64), so you can try the signature check right away.

## Running tests

The page itself needs nothing installed. The tests need Node 22 or later:

```bash
npm install
npx playwright install chromium firefox   # once, for the browser tests
npm test                                  # unit tests, a few seconds
npm run test:slow                         # fuzzing and every key type against every algorithm
npm run test:browser                      # Chromium and Firefox, over http and file://
```

A bug that is found but not fixed yet is recorded as a test that is expected to fail: a `todo` unit test, or `test.fail()` in a browser test. These are reported but do not fail the run. There are none at the moment. GitHub Actions runs every suite on each push and pull request (`.github/workflows/test.yml`). See [docs/testing.md](docs/testing.md) for the fixtures, the recorded baseline and how to compare two versions of the page.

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

## How it works

- A JWT has three Base64URL parts separated by dots: `header.payload.signature`. The page decodes the first two and parses them as JSON.
- Signatures are checked with the browser's built-in Web Crypto API (`crypto.subtle`). No library is used.
- `ES` signatures are in the raw format JWTs use, which Web Crypto accepts directly.
- The token and key are only kept in memory while the page is open. They are never saved or sent. The only thing the page stores is your theme choice, in your browser's local storage.
- The page makes no requests to other sites. It uses your system's fonts.

## Notes

- **Decoding is not verifying.** Anyone can create a token that decodes fine. Only a successful signature check shows it was signed with the key you expect.
- **The security checks don't prove a token is safe.** They look for common problems only.
- The page never fetches anything a token points to, such as `jku` or `x5u` addresses, and never tries to guess a token's secret: it only checks the secret you type.
- Private keys are accepted only in Encode mode's key box, and only kept in memory while the page is open. The Decode key box rejects keys that look private. Use test keys only.
- Certificates are only used for their public key. The page shows who they are for, who issued them and when they are valid, but doesn't check the certificate chain or whether a certificate is trusted.
- PKCS#1 keys and certificates are converted in the browser; nothing is sent anywhere.
- `EdDSA` tokens are verified with Ed25519 keys where the browser's Web Crypto supports them; elsewhere, and for Ed448, the page says it can't check them. Algorithms such as `ES256K` can be decoded but not verified here.
- Signature checks need a secure page. They work on `https`, on `localhost` and on GitHub Pages.
- The header and payload are shown exactly as written in the token, so very large numbers keep every digit. Checks use the browser's `JSON.parse`, so a time claim beyond 2^53 is flagged as too large to be exact.

## License

This project is free to use for personal and other non-commercial purposes. Commercial use needs permission first: to ask, [open an issue on GitHub](https://github.com/xitas/jwt-decode/issues). The full terms are in the [LICENSE](LICENSE) file (PolyForm Noncommercial License 1.0.0).
