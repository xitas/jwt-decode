// The app manifest (manifest.webmanifest): valid JSON with the names, scope,
// colors from the light theme, every icon present at its stated size, the two
// shortcuts, the files the installed app opens, and no share target.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { PNG } = require('pngjs');
const Pwa = require('../../assets/js/pwa.js');

const ROOT = path.join(__dirname, '..', '..');
const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.webmanifest'), 'utf8'));
const css = fs.readFileSync(path.join(ROOT, 'assets/css/style.css'), 'utf8');
const SITE = 'https://xitas.github.io/jwt-decode/manifest.webmanifest';

test('names, description, start_url and scope (relative: /jwt-decode/ on GitHub Pages), standalone', () => {
  assert.equal(manifest.name, 'JWT Decoder');
  assert.equal(manifest.short_name, 'JWT Decoder');
  assert.ok(manifest.short_name.length <= 12);
  assert.ok(manifest.description.length > 30 && manifest.description.length < 200);
  assert.equal(manifest.id, './');
  assert.equal(manifest.start_url, './');
  assert.equal(manifest.scope, './');
  assert.equal(new URL(manifest.scope, SITE).href, 'https://xitas.github.io/jwt-decode/');
  assert.equal(new URL(manifest.start_url, SITE).href, 'https://xitas.github.io/jwt-decode/');
  assert.equal(manifest.display, 'standalone');
  const strings = JSON.stringify(manifest).match(/"(src|url|action|start_url|scope|id)":"[^"]*"/g);
  for (const s of strings) assert.doesNotMatch(s, /:"(\/|https?:)/, s);
});

test('the colors match the light theme', () => {
  const lightBg = /:root \{[^}]*--bg: (#[0-9a-f]{6});/.exec(css)[1];
  assert.equal(manifest.background_color, lightBg);
  assert.equal(manifest.theme_color, lightBg);
});

test('every icon is there, a PNG of the size it says, with "any" and "maskable" at 192 and 512', () => {
  const icons = manifest.icons.concat(...manifest.shortcuts.map((s) => s.icons || []));
  for (const icon of icons) {
    const file = path.join(ROOT, icon.src);
    assert.ok(fs.existsSync(file), icon.src);
    assert.equal(icon.type, 'image/png');
    const png = PNG.sync.read(fs.readFileSync(file));
    assert.equal(`${png.width}x${png.height}`, icon.sizes, icon.src);
  }
  assert.deepEqual(manifest.icons.map((i) => `${i.purpose} ${i.sizes}`), ['any 192x192', 'any 512x512', 'maskable 192x192', 'maskable 512x512']);
});

test('the shortcuts open Decode and Encode', () => {
  assert.deepEqual(manifest.shortcuts.map((s) => s.name), ['Decode a token', 'Encode a token']);
  assert.deepEqual(manifest.shortcuts.map((s) => Pwa.launchMode(s.url)), ['decode', 'encode']);
  for (const s of manifest.shortcuts) assert.ok(new URL(s.url, SITE).href.startsWith('https://xitas.github.io/jwt-decode/?'), s.url);
});

test('the installed app opens .jwt and .txt files, each read as a token', () => {
  assert.equal(manifest.file_handlers.length, 1);
  const { action, accept } = manifest.file_handlers[0];
  assert.equal(action, './');
  assert.deepEqual(accept, { 'application/jwt': ['.jwt'], 'text/plain': ['.txt'] });
  for (const [type, exts] of Object.entries(accept)) {
    for (const ext of exts) assert.equal(Pwa.fileProblem({ name: 'token' + ext, type, size: 500 }), null, `${type} ${ext}`);
  }
  assert.deepEqual(manifest.launch_handler, { client_mode: 'focus-existing' });
});

test('no share target: a shared token would land in the page address, and so in history', () => {
  assert.equal(manifest.share_target, undefined);
  assert.doesNotMatch(JSON.stringify(manifest), /share_target|protocol_handlers|url_handlers/);
  // Only the keys checked here: anything new has to be added on purpose.
  assert.deepEqual(Object.keys(manifest).sort(), ['background_color', 'description', 'display', 'file_handlers', 'icons', 'id',
    'launch_handler', 'name', 'scope', 'short_name', 'shortcuts', 'start_url', 'theme_color']);
});
