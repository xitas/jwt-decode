# Testing

The app itself has no dependencies. The tests use Node (22 or later) and Playwright, installed with:

```bash
npm install
npx playwright install chromium firefox
```

| Command | What it runs |
| --- | --- |
| `npm test` | Unit tests for everything in `assets/js` except `app.js`, in Node. A few seconds. |
| `npm run test:slow` | Thousands of random tokens, and every key type against every algorithm. |
| `npm run test:browser` | Browser tests in Chromium and Firefox. Add `-- --project=chromium` for one browser. |
| `npm run serve` | Serves the site at `http://127.0.0.1:8000/` and, as on GitHub Pages, at `/jwt-decode/`. Paths are case-sensitive, as on GitHub Pages. |
| `npm run build-sw` | Writes each app file's hash and a new cache version into `sw.js`. Run it after changing any file the page loads; `tests/unit/sw.test.js` fails until you do. |
| `npm run icons` | Draws the app icons from `tools/make-icons.js` and writes their `<head>` links. Then run `npm run build-sw`. |

The browser tests block the service worker, so every test sees the files as they are on disk. Only `offline.spec.js` (going offline and reloading), `update.spec.js` (publishing a new version into a served copy of the site) and `install.spec.js` (installability, Install app, shortcuts and opened files) let it run, and they open the app at `/jwt-decode/`, as on GitHub Pages.

## Fixtures and the baseline

- `tests/fixtures/cases.js` builds the sample tokens and keys: valid HS, RS, PS and ES tokens, expired and not-yet-active tokens, malformed tokens, and wrong, private and certificate keys. RS, PS, ES and EdDSA keys, JWKs, key sets and certificates (`tests/fixtures/x509.js`) are generated in memory on every run, so no private key is ever committed; a unit test fails if any file in the repository contains one. All times are relative to a fixed moment, and the browser tests freeze the page clock at it.
- `tests/fixtures/baseline.json` records what the page shows for each case, with signatures from generated keys replaced by `[signature]`. The browser tests and several unit tests compare against it. When a change to what the page shows is intended, re-record it with `node tools/capture.js --baseline`.

## Proving a refactor changes nothing

```bash
node tools/capture.js scratch/before                                   # on the old version
node tools/capture.js scratch/after --cases scratch/before/cases.json  # on the new version, same keys
node tools/compare.js scratch/before scratch/after
```

`capture.js` records every case in Chromium and Firefox over http and `file://`, and takes screenshots in light and dark mode at desktop and 390 px phone width. Screenshots show the signatures, so the second run reuses the first run's cases (`cases.json` contains the generated private keys, so keep it under `scratch/`, which is not committed). `compare.js` checks that every recorded state is identical and every screenshot matches pixel for pixel.
