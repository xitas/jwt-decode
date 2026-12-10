// The app's icons (tools/make-icons.js): every file is present and current,
// the 16 px favicon is sharp (each unit of the mark a whole pixel), the
// maskable icons keep the mark inside the safe zone, favicon.svg has a dark
// mode version, and index.html links them.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { PNG } = require('pngjs');
const icons = require('../../tools/make-icons.js');

const ROOT = path.join(__dirname, '..', '..');
const read = (name) => fs.readFileSync(path.join(ROOT, icons.DIR, name));
const hex = (d, i) => '#' + [d[i], d[i + 1], d[i + 2]].map((v) => v.toString(16).padStart(2, '0')).join('');

/** The images inside an .ico file: [{ size, png }]. */
function icoImages(buf) {
  assert.equal(buf.readUInt16LE(2), 1, 'an icon file');
  const out = [];
  for (let i = 0; i < buf.readUInt16LE(4); i++) {
    const e = 6 + 16 * i;
    const start = buf.readUInt32LE(e + 12);
    out.push({ size: buf.readUInt8(e) || 256, png: buf.subarray(start, start + buf.readUInt32LE(e + 8)) });
  }
  return out;
}

/** The mark's units that are filled: a 14 × 10 grid of 0 and 1, from its path data. */
function markGrid() {
  const on = Array.from({ length: icons.MARK.height }, () => Array(icons.MARK.width).fill(0));
  for (const m of icons.markPath().matchAll(/M(\d+) (\d+)h(\d+)v(\d+)h-\d+z/g)) {
    const [x, y, w, h] = m.slice(1).map(Number);
    for (let j = y; j < y + h; j++) for (let i = x; i < x + w; i++) on[j][i] = 1;
  }
  return on;
}

test('every icon file is there, the right size, and the same as the script makes', () => {
  const sizes = { 'apple-touch-icon.png': 180, 'icon-192.png': 192, 'icon-512.png': 512, 'maskable-192.png': 192, 'maskable-512.png': 512 };
  const built = icons.build();
  assert.deepEqual(Object.keys(built).sort(), fs.readdirSync(path.join(ROOT, icons.DIR)).sort(), 'no other files in assets/icons');
  for (const [name, data] of Object.entries(built)) {
    const committed = read(name);
    if (name.endsWith('.svg')) {
      assert.equal(committed.toString('utf8').replace(/\r\n/g, '\n'), data.toString('utf8'), `${name}: run npm run icons`);
    } else if (name.endsWith('.png')) {
      const a = PNG.sync.read(committed);
      const b = PNG.sync.read(data);
      assert.equal(`${a.width}x${a.height}`, `${sizes[name]}x${sizes[name]}`, name);
      // The same picture (a little rounding allowed between platforms).
      let worst = 0;
      for (let i = 0; i < a.data.length; i++) worst = Math.max(worst, Math.abs(a.data[i] - b.data[i]));
      assert.ok(worst <= 2, `${name} differs from what the script makes (by ${worst}): run npm run icons`);
    }
  }
  const ico = icoImages(read('favicon.ico'));
  assert.deepEqual(ico.map((i) => i.size), [16, 32, 48]);
  for (const { size, png } of ico) assert.equal(PNG.sync.read(Buffer.from(png)).width, size);
});

test('the 16 px favicon is sharp: every pixel is exactly the tile or the mark color', () => {
  const { png } = icoImages(read('favicon.ico')).find((i) => i.size === 16);
  const img = PNG.sync.read(Buffer.from(png));
  const { x: ox, y: oy } = icons.LAYOUTS.favicon;
  const on = markGrid();
  let marked = 0;
  for (let y = 0; y < icons.MARK.height; y++) {
    for (let x = 0; x < icons.MARK.width; x++) {
      const i = ((y + oy) * 16 + (x + ox)) * 4;
      assert.equal(hex(img.data, i), on[y][x] ? icons.COLORS.mark : icons.COLORS.tile, `pixel ${x + ox},${y + oy}`);
      assert.equal(img.data[i + 3], 255);
      marked += on[y][x];
    }
  }
  // Three bars of 2 × 10 and two dots of 2 × 2: header.payload.signature.
  assert.equal(marked, 3 * 20 + 2 * 4);
  // The mark stays clear of the tile's rounded corners.
  const { radius } = icons.LAYOUTS.favicon;
  assert.ok(oy >= radius && oy + icons.MARK.height <= 16 - radius);
});

test('the maskable icons keep the whole mark inside the safe zone, and are full bleed', () => {
  const { grid, x, y, radius } = icons.LAYOUTS.maskable;
  assert.equal(radius, 0);
  const c = grid / 2;
  const corners = [[x, y], [x + icons.MARK.width, y], [x, y + icons.MARK.height], [x + icons.MARK.width, y + icons.MARK.height]];
  for (const [px, py] of corners) assert.ok(Math.hypot(px - c, py - c) < 0.4 * grid, `${px},${py}`);
  // The mark is centred.
  assert.equal(x * 2 + icons.MARK.width, grid);
  assert.equal(y * 2 + icons.MARK.height, grid);
  const img = PNG.sync.read(read('maskable-512.png'));
  for (const i of [0, (511 * 512) * 4, 511 * 4]) assert.equal(hex(img.data, i), icons.COLORS.tile, 'corners are filled');
});

test('favicon.svg is monochrome, with a dark mode version', () => {
  const svg = read('favicon.svg').toString('utf8');
  assert.match(svg, /@media \(prefers-color-scheme:dark\)\{\.tile\{fill:#e8e8e8\}\.mark\{fill:#1c1c1c\}\}/);
  const colors = new Set(svg.match(/#[0-9a-f]{6}/g));
  assert.deepEqual([...colors].sort(), Object.values(icons.COLORS).sort());
  // Grays only: red, green and blue equal in every color.
  for (const col of colors) assert.ok(col.slice(1, 3) === col.slice(3, 5) && col.slice(3, 5) === col.slice(5, 7), col);
  assert.doesNotMatch(svg, /<script|href=/);
});

test('index.html links the icons with relative paths, as the script writes them', () => {
  assert.equal(icons.currentLinks(ROOT), icons.headLinks());
  for (const m of icons.headLinks().matchAll(/href="([^"]+)"/g)) {
    assert.ok(!m[1].startsWith('/'), m[1]);
    assert.ok(fs.existsSync(path.join(ROOT, m[1])), m[1]);
  }
});
