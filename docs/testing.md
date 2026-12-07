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
| `npm run serve` | Serves the site at `http://127.0.0.1:8000/`. Paths are case-sensitive, as on GitHub Pages. |

## Fixtures and the baseline

- `tests/fixtures/cases.json` holds sample tokens and keys: valid HS, RS, PS and ES tokens, expired and not-yet-active tokens, malformed tokens, and wrong, private and certificate keys. All times are relative to a fixed moment, and the browser tests freeze the page clock at it. `node tools/make-fixtures.js` regenerates them with new keys (it needs `openssl`).
- `tests/fixtures/baseline.json` records what the page shows for each case. The browser tests and several unit tests compare against it. When a change to what the page shows is intended, re-record it with `node tools/capture.js --baseline`.

## Proving a refactor changes nothing

```bash
node tools/capture.js scratch/before   # on the old version
node tools/capture.js scratch/after    # on the new version
node tools/compare.js scratch/before scratch/after
```

`capture.js` records every case in Chromium and Firefox over http and `file://`, and takes screenshots in light and dark mode at desktop and 390 px phone width. `compare.js` checks that every recorded state is identical and every screenshot matches pixel for pixel.
