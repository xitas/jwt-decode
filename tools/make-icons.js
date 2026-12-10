#!/usr/bin/env node
'use strict';
/*
 * Makes the app's icons and writes their <head> links between the app-icon
 * markers in index.html. The files are committed; run this again after
 * changing the design:
 *
 *     node tools/make-icons.js        (or: npm run icons)
 *
 * Then run `npm run build-sw`, since the icons are part of what the service
 * worker keeps for offline use.
 *
 * The design echoes a token's header.payload.signature: three bars joined by
 * two dots, "▮.▮.▮", on a 14 × 10 unit grid (bars 2 units wide, dots 2 × 2,
 * 1-unit gaps). In the favicon each unit is exactly one pixel at 16 px, so it
 * stays sharp. Monochrome, from the light theme: a white mark on the dark gray
 * used for text and solid buttons. favicon.svg swaps them in dark mode, so it
 * stands out on a dark tab bar.
 *
 * Files (assets/icons/):
 *   favicon.ico            16, 32 and 48 px (PNG inside)
 *   favicon.svg            any size, with the dark mode version
 *   apple-touch-icon.png   180 px, square (iOS rounds the corners itself)
 *   icon-192.png, icon-512.png           rounded tile, for "any" use
 *   maskable-192.png, maskable-512.png   full bleed, the mark inside the safe zone
 */
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const DIR = 'assets/icons/';

// The light theme's --fg and --bg, and the dark theme's --fg and --bg for favicon.svg.
const COLORS = {
  tile: '#232323',
  mark: '#ffffff',
  darkTile: '#e8e8e8',
  darkMark: '#1c1c1c',
};

const MARK = { width: 14, height: 10 };

/** The mark: bar, dot, bar, dot, bar. The dots sit on the baseline, like the dots in a token. */
function markPath() {
  const rect = (x, y, w, h) => `M${x} ${y}h${w}v${h}h-${w}z`;
  return [rect(0, 0, 2, 10), rect(3, 8, 2, 2), rect(6, 0, 2, 10), rect(9, 8, 2, 2), rect(12, 0, 2, 10)].join(' ');
}

/**
 * The layouts, in grid units: the canvas is `grid` units wide, the mark
 * starts at (x, y), and the tile's corner radius is `radius` (0: full bleed).
 * - favicon: 16 units, so one unit is one pixel at 16 px.
 * - "any" icons: a rounded tile with more room around the mark.
 * - apple: full bleed (iOS adds the corners).
 * - maskable: full bleed, the mark's corners (√(7² + 5²) ≈ 8.6 units from
 *   the centre) inside the safe zone, a circle of 40% of 28 = 11.2 units.
 */
const LAYOUTS = {
  favicon: { grid: 16, x: 1, y: 3, radius: 3 },
  tile: { grid: 20, x: 3, y: 5, radius: 4 },
  apple: { grid: 20, x: 3, y: 5, radius: 0 },
  maskable: { grid: 28, x: 7, y: 9, radius: 0 },
};

function svgFor(layout, { dark = false } = {}) {
  const { grid, x, y, radius } = LAYOUTS[layout];
  const tile = `<rect class="tile" width="${grid}" height="${grid}"${radius ? ` rx="${radius}"` : ''}/>`;
  const style = `.tile{fill:${COLORS.tile}}.mark{fill:${COLORS.mark}}` +
    (dark ? `@media (prefers-color-scheme:dark){.tile{fill:${COLORS.darkTile}}.mark{fill:${COLORS.darkMark}}}` : '');
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${grid} ${grid}"><style>${style}</style>` +
    `${tile}<path class="mark" transform="translate(${x} ${y})" d="${markPath()}"/></svg>\n`;
}

/** An SVG drawn at `size` px, as PNG bytes (resvg, a development dependency). */
function png(svg, size) {
  const { Resvg } = require('@resvg/resvg-js');
  // resvg doesn't apply <style> rules reliably: the light colors as fill attributes.
  const plain = svg
    .replace(/<style>.*?<\/style>/, '')
    .replace('class="tile"', `fill="${COLORS.tile}"`)
    .replace('class="mark"', `fill="${COLORS.mark}"`);
  return Buffer.from(new Resvg(plain, { fitTo: { mode: 'width', value: size } }).render().asPng());
}

/** An .ico file holding PNG images (read by every current browser and Windows). */
function ico(images) {
  const header = Buffer.alloc(6 + 16 * images.length);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2); // 1: icon
  header.writeUInt16LE(images.length, 4);
  let offset = header.length;
  images.forEach(({ size, data }, i) => {
    const e = 6 + 16 * i;
    header.writeUInt8(size >= 256 ? 0 : size, e);
    header.writeUInt8(size >= 256 ? 0 : size, e + 1);
    header.writeUInt8(0, e + 2);      // no palette
    header.writeUInt8(0, e + 3);
    header.writeUInt16LE(1, e + 4);   // planes
    header.writeUInt16LE(32, e + 6);  // bits per pixel
    header.writeUInt32LE(data.length, e + 8);
    header.writeUInt32LE(offset, e + 12);
    offset += data.length;
  });
  return Buffer.concat([header, ...images.map((i) => i.data)]);
}

/** Every icon file: { name: Buffer }. */
function build() {
  const favicon = svgFor('favicon');
  const tile = svgFor('tile');
  return {
    'favicon.ico': ico([16, 32, 48].map((size) => ({ size, data: png(favicon, size) }))),
    'favicon.svg': Buffer.from(svgFor('favicon', { dark: true })),
    'apple-touch-icon.png': png(svgFor('apple'), 180),
    'icon-192.png': png(tile, 192),
    'icon-512.png': png(tile, 512),
    'maskable-192.png': png(svgFor('maskable'), 192),
    'maskable-512.png': png(svgFor('maskable'), 512),
  };
}

const START = '<!-- app-icon: written by tools/make-icons.js -->';
const END = '<!-- /app-icon -->';

/** The <head> links. Relative paths: the site lives in a folder on GitHub Pages. */
function headLinks() {
  return [
    START,
    `<link rel="icon" href="${DIR}favicon.ico" sizes="32x32">`,
    `<link rel="icon" href="${DIR}favicon.svg" type="image/svg+xml">`,
    `<link rel="apple-touch-icon" href="${DIR}apple-touch-icon.png">`,
    END,
  ].map((l) => '  ' + l).join('\n');
}

const readHtml = (root) => fs.readFileSync(path.join(root, 'index.html'), 'utf8').replace(/\r\n/g, '\n');

/** The links block as it is in index.html now. */
function currentLinks(root = ROOT) {
  const html = readHtml(root);
  const a = html.lastIndexOf('\n', html.indexOf(START)) + 1;
  const b = html.indexOf(END);
  if (a <= 0 || b < a) throw new Error('index.html has no app-icon markers');
  return html.slice(a, b + END.length);
}

function writeAll(root = ROOT) {
  fs.mkdirSync(path.join(root, DIR), { recursive: true });
  for (const [name, data] of Object.entries(build())) {
    fs.writeFileSync(path.join(root, DIR, name), data);
    console.log(DIR + name);
  }
  const html = readHtml(root);
  fs.writeFileSync(path.join(root, 'index.html'), html.replace(currentLinks(root), headLinks()));
  console.log('index.html: <head> links written');
}

module.exports = { DIR, COLORS, MARK, LAYOUTS, markPath, svgFor, png, ico, build, headLinks, currentLinks };

if (require.main === module) writeAll();
