// The README: its pictures exist (the hero in both themes, the demo GIF under
// 4 MB), every npm script is described, and every section is there.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { PNG } = require('pngjs');

const ROOT = path.join(__dirname, '..', '..');
const README = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');

test('the README\'s pictures are there: a hero for each GitHub theme and a demo GIF under 4 MB', () => {
  assert.match(README, /<source media="\(prefers-color-scheme: dark\)" srcset="docs\/media\/hero-dark\.png">/);
  assert.match(README, /<source media="\(prefers-color-scheme: light\)" srcset="docs\/media\/hero-light\.png">/);
  for (const theme of ['light', 'dark']) {
    const png = PNG.sync.read(fs.readFileSync(path.join(ROOT, `docs/media/hero-${theme}.png`)));
    assert.equal(`${png.width}x${png.height}`, '2560x1720', theme);
  }
  const gif = fs.readFileSync(path.join(ROOT, 'docs/media/demo.gif'));
  assert.equal(gif.subarray(0, 6).toString(), 'GIF89a');
  assert.ok(gif.length < 4 * 1024 * 1024, `${gif.length} bytes`);
  for (const m of README.matchAll(/(?:src|srcset)="([^"]+)"/g)) assert.ok(fs.existsSync(path.join(ROOT, m[1])), m[1]);
});

test('every npm script is described', () => {
  const scripts = Object.keys(JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).scripts);
  for (const s of scripts) assert.ok(README.includes(s === 'test' ? '`npm test`' : '`npm run ' + s + '`'), s);
});

test('every section is there, with the badges and the live link', () => {
  const headings = [...README.matchAll(/^## (.+)$/gm)].map((m) => m[1]);
  assert.deepEqual(headings, ['Features', 'Supported algorithms and key formats', 'Security checks', 'Keyboard shortcuts', 'Privacy',
    'Limitations', 'Browser support', 'Install and offline use', 'Development', 'Project structure', 'Contributing', 'License']);
  assert.match(README, /\*\*\[Try it live →\]\(https:\/\/xitas\.github\.io\/jwt-decode\/\)\*\*/);
  assert.match(README, /actions\/workflows\/test\.yml\/badge\.svg/);
  assert.match(README, /license-PolyForm%20Noncommercial%201\.0\.0/);
  assert.match(README, /npm run build-sw/);
});
