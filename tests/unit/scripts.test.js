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
const ORDER = [
  ['base64url.js', 'B64'], ['jwt.js', 'Jwt'], ['claims.js', 'Claims'], ['checks.js', 'Checks'],
  ['keys.js', 'Keys'], ['highlight.js', 'Highlight'], ['verify.js', 'Verify'], ['app.js', null]
];

test('index.html loads every script in order with defer, with relative paths', () => {
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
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
  for (const [file, name] of ORDER.filter(([, n]) => n)) {
    vm.runInContext(fs.readFileSync(path.join(JS, file), 'utf8'), ctx, { filename: file });
    const added = Object.keys(ctx).filter((k) => !seen.has(k));
    assert.deepStrictEqual(added, [name], file);
    added.forEach((k) => seen.add(k));
  }
  assert.strictEqual(ctx.Jwt.decode('x.y').error, 'A JWT has 3 parts separated by dots, but this has 2.');
});

test('the page links nothing outside the site', () => {
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  const urls = [...html.matchAll(/\s(?:href|src)="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(urls.length > 0);
  for (const u of urls) assert.doesNotMatch(u, /^(https?:)?\/\//, u);
  const css = fs.readFileSync(path.join(ROOT, 'assets', 'css', 'style.css'), 'utf8');
  assert.doesNotMatch(css, /@import|url\(/);
});

test('pure scripts do not touch the DOM or storage', () => {
  for (const [file, name] of ORDER.filter(([, n]) => n)) {
    const src = fs.readFileSync(path.join(JS, file), 'utf8');
    assert.doesNotMatch(src, /\b(document|window|localStorage|sessionStorage|fetch|XMLHttpRequest)\b/, name);
  }
});

test('only verify.js uses Web Crypto, and nothing uses alert, confirm or prompt', () => {
  for (const [file] of ORDER) {
    const src = fs.readFileSync(path.join(JS, file), 'utf8');
    if (file !== 'verify.js') assert.doesNotMatch(src, /crypto\.subtle/, file);
    assert.doesNotMatch(src, /\b(alert|confirm|prompt)\s*\(/, file);
  }
});
