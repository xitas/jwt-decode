// The page loads plain scripts in order, each defining one global. Run them
// the same way here, in one shared global scope without require or module.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { JS } = require('./helpers.js');

const ROOT = path.join(JS, '..', '..');
// [file, global, pure]: pure files have no DOM access and run in Node.
const ORDER = [
  ['base64url.js', 'B64', true], ['jwt.js', 'Jwt', true], ['json.js', 'JsonText', true], ['registry.js', 'Registry', true], ['encode.js', 'Encode', true], ['claims.js', 'Claims', true], ['keys.js', 'Keys', true],
  ['checks.js', 'Checks', true], ['highlight.js', 'Highlight', true], ['verify.js', 'Verify', true],
  ['pwa.js', 'Pwa', true], ['theme.js', 'Theme', false], ['pwa-view.js', 'PwaView', false], ['app.js', null, false]
];
const PURE = ORDER.filter(([, , pure]) => pure);
const HTML = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');

test('index.html loads every script in order with defer, with relative paths', () => {
  const html = HTML;
  const tags = [...html.matchAll(/<script\b([^>]*)><\/script>/g)].map((m) => m[1]);
  assert.deepStrictEqual(tags.map((t) => /src="([^"]+)"/.exec(t)[1]), ORDER.map(([f]) => 'assets/js/' + f));
  for (const t of tags) {
    assert.match(t, /\bdefer\b/);
    assert.doesNotMatch(t, /type="module"/);
  }
  assert.match(html, /<link rel="stylesheet" href="assets\/css\/style\.css">/);
  // Paths must match the files' exact case, as GitHub Pages is case-sensitive.
  for (const [f] of ORDER) assert.ok(fs.readdirSync(JS).includes(f), f);
});

test('pure scripts each add exactly one global when run as classic scripts', () => {
  const base = { atob, btoa, TextEncoder, TextDecoder, crypto, console };
  const ctx = vm.createContext({ ...base });
  const seen = new Set(Object.keys(ctx));
  for (const [file, name] of PURE) {
    vm.runInContext(fs.readFileSync(path.join(JS, file), 'utf8'), ctx, { filename: file });
    const added = Object.keys(ctx).filter((k) => !seen.has(k));
    assert.deepStrictEqual(added, [name], file);
    added.forEach((k) => seen.add(k));
  }
  assert.strictEqual(ctx.Jwt.decode('x.y').error, 'A JWT has 3 parts separated by dots, but this has 2.');
});

test('the page links nothing outside the site', () => {
  const html = HTML;
  // The one absolute address allowed: the canonical link to the site itself, which is never loaded.
  const canonical = '<link rel="canonical" href="https://xitas.github.io/jwt-decode/">';
  assert.equal(html.split(canonical).length, 2, 'one canonical link');
  const urls = [...html.replace(canonical, '').matchAll(/\s(?:href|src)="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(urls.length > 0);
  for (const u of urls) assert.doesNotMatch(u, /^(https?:)?\/\//, u);
  const css = fs.readFileSync(path.join(ROOT, 'assets', 'css', 'style.css'), 'utf8');
  assert.doesNotMatch(css, /@import|url\(/);
});

test('pure scripts do not touch the DOM or storage', () => {
  for (const [file, name] of PURE) {
    const src = fs.readFileSync(path.join(JS, file), 'utf8');
    assert.doesNotMatch(src, /\b(document|window|localStorage|sessionStorage|fetch|XMLHttpRequest)\b/, name);
  }
});

test('only the theme choice is ever stored, under a key starting with "jwt-decode."', () => {
  const sources = ORDER.map(([f]) => [f, fs.readFileSync(path.join(JS, f), 'utf8')]).concat([['index.html', HTML]]);
  for (const [file, src] of sources) {
    assert.doesNotMatch(src, /sessionStorage|indexedDB|document\.cookie|caches\./, file);
    const uses = src.match(/localStorage\.\w+\([^)]*\)/g) || [];
    if (file !== 'theme.js' && file !== 'index.html') assert.deepStrictEqual(uses, [], file);
    // Every key literal used for storage starts with "jwt-decode.".
    for (const k of src.match(/\bKEY = '[^']*'/g) || []) assert.match(k, /^KEY = 'jwt-decode\./, file);
    for (const u of uses) {
      // The old shared key "theme" may only be read, once, to carry a choice over; never written or removed.
      const legacyRead = file === 'index.html' && u === "localStorage.getItem('theme')";
      assert.ok(legacyRead || /^localStorage\.(getItem|setItem)\(KEY\b/.test(u), file + ': ' + u);
    }
  }
});

test('the theme is set by an inline script before the stylesheet loads', () => {
  const head = HTML.slice(0, HTML.indexOf('</head>'));
  const script = head.indexOf('<script>');
  assert.ok(script > 0 && script < head.indexOf('<link rel="stylesheet"'));
  assert.match(head.slice(script), /setAttribute\('data-theme', t\)/);
  assert.match(head.slice(script), /var KEY = 'jwt-decode\.theme';/);
  assert.match(fs.readFileSync(path.join(JS, 'theme.js'), 'utf8'), /const KEY = 'jwt-decode\.theme';/);
});

test('only verify.js uses Web Crypto, and nothing uses alert, confirm or prompt', () => {
  for (const [file] of ORDER) {
    const src = fs.readFileSync(path.join(JS, file), 'utf8');
    if (file !== 'verify.js') assert.doesNotMatch(src, /crypto\.subtle/, file);
    // The one allowed: the browser's own install offer, BeforeInstallPromptEvent.prompt(), after a click on Install app.
    const calls = src.match(/[\w.]*\b(alert|confirm|prompt)\s*\(/g) || [];
    assert.deepStrictEqual(calls.filter((c) => !(file === 'pwa-view.js' && c === 'offer.prompt(')), [], file);
  }
});
