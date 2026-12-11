#!/usr/bin/env node
'use strict';
/*
 * Makes og-image.png, the 1200 × 630 picture shown when a link to JWT Decoder
 * is shared (Open Graph and Twitter cards). The file is committed; run this
 * again after changing the design:
 *
 *     node tools/make-og-image.js        (or: npm run og-image)
 *
 * Monochrome like the app's light theme: the app icon, the name, a tagline
 * and an example token in its three colored parts, each with the same
 * underline style as in the app (header solid, payload dashed, signature
 * dotted). The token is obviously fake ("not-a-real-user") and is signed
 * with an ES256 key made for this run and thrown away, so its signature
 * differs every time the picture is made; nothing secret is ever stored.
 *
 * og-image.png is for link previews only: the service worker doesn't keep it
 * (tools/build-sw.js lists only what the app itself loads).
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const icons = require('./make-icons.js');

const ROOT = path.join(__dirname, '..');
const FILE = 'og-image.png';
const WIDTH = 1200;
const HEIGHT = 630;

// The light theme's colors (assets/css/style.css), and its token part colors.
const C = {
  bg: '#f4f4f4', surface: '#ffffff', fg: '#232323', muted: '#5c5c5c', line: '#dcdcdc',
  head: '#b45309', pay: '#7a3bb0', sig: '#1d5fa8'
};
const FONT = '\'Segoe UI\', Roboto, \'Helvetica Neue\', Arial, sans-serif';
const MONO = 'Consolas, \'DejaVu Sans Mono\', \'Liberation Mono\', monospace';

// The example: plainly not a real token.
const HEADER = { alg: 'ES256', typ: 'JWT', kid: 'example-key' };
const PAYLOAD = { sub: 'not-a-real-user', name: 'Example Token', note: 'for display only', iat: 1767225600, exp: 1767229200 };

const b64 = (s) => Buffer.from(s).toString('base64url');

/* The example token, signed with a P-256 key made now and never kept. */
function exampleToken() {
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const input = b64(JSON.stringify(HEADER)) + '.' + b64(JSON.stringify(PAYLOAD));
  const sig = crypto.sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return input + '.' + sig.toString('base64url');
}

// Where the token goes: a card, with every character placed by hand so each
// part's underline is exactly as long as the part, whatever the font.
const CARD = { x: 64, y: 222, width: 1072, height: 288 };
const TEXT = { x: 96, y: 300, size: 22, advance: 13, lineHeight: 44, columns: 74 };

/* The token as lines of { text, part, start } runs: part 0, 1, 2 for header, payload, signature; 'dot' for the dots. */
function tokenLines(token) {
  const chars = [];
  token.split('.').forEach((p, i) => {
    if (i) chars.push({ ch: '.', part: 'dot' });
    for (const ch of p) chars.push({ ch, part: i });
  });
  const lines = [];
  for (let i = 0; i < chars.length; i += TEXT.columns) {
    const runs = [];
    chars.slice(i, i + TEXT.columns).forEach((c, col) => {
      const last = runs[runs.length - 1];
      if (last && last.part === c.part) last.text += c.ch;
      else runs.push({ text: c.ch, part: c.part, start: col });
    });
    lines.push(runs);
  }
  return lines;
}

const PART = [
  { color: C.head, dash: '' },
  { color: C.pay, dash: ' stroke-dasharray="7 5"' },
  { color: C.sig, dash: ' stroke-dasharray="2 4"', width: 2.5 }
];

function tokenSvg(token) {
  return tokenLines(token).map((runs, row) => {
    const y = TEXT.y + row * TEXT.lineHeight;
    return runs.map((r) => {
      const xs = Array.from(r.text, (_, i) => TEXT.x + (r.start + i) * TEXT.advance).join(' ');
      if (r.part === 'dot') return `<text x="${xs}" y="${y}" fill="${C.muted}">${r.text}</text>`;
      const p = PART[r.part];
      const x1 = TEXT.x + r.start * TEXT.advance;
      const x2 = x1 + r.text.length * TEXT.advance;
      return `<text x="${xs}" y="${y}" fill="${p.color}">${r.text}</text>` +
        `<line x1="${x1}" y1="${y + 7}" x2="${x2}" y2="${y + 7}" stroke="${p.color}" stroke-width="${p.width || 2}"${p.dash}/>`;
    }).join('');
  }).join('');
}

/* A legend like the app's: the three part names in their colors and underline styles. */
function legendSvg(y) {
  let x = TEXT.x;
  return ['Header', 'Payload', 'Signature'].map((name, i) => {
    const p = PART[i];
    const w = name.length * 11;
    const out = `<text x="${x}" y="${y}" font-family="${FONT}" font-size="20" fill="${p.color}">${name}</text>` +
      `<line x1="${x}" y1="${y + 6}" x2="${x + w}" y2="${y + 6}" stroke="${p.color}" stroke-width="${p.width || 2}"${p.dash}/>`;
    x += w + 36;
    return out;
  }).join('');
}

/* The whole picture as SVG, for a given token. */
function svg(token = exampleToken()) {
  const icon = icons.svgFor('tile')
    .replace(/<style>.*?<\/style>/, '')
    .replace('class="tile"', `fill="${icons.COLORS.tile}"`)
    .replace('class="mark"', `fill="${icons.COLORS.mark}"`)
    .replace('<svg ', '<svg x="64" y="56" width="104" height="104" ')
    .trim();
  const lines = tokenLines(token).length;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${WIDTH}" height="${HEIGHT}" viewBox="0 0 ${WIDTH} ${HEIGHT}" font-family="${FONT}">` +
    `<rect width="${WIDTH}" height="${HEIGHT}" fill="${C.bg}"/>` +
    icon +
    `<text x="196" y="118" font-size="62" font-weight="700" fill="${C.fg}">JWT Decoder</text>` +
    `<text x="198" y="158" font-size="27" fill="${C.muted}">Decode, verify and create JSON Web Tokens in your browser.</text>` +
    `<rect x="${CARD.x + 0.5}" y="${CARD.y + 0.5}" width="${CARD.width - 1}" height="${CARD.height - 1}" rx="14" fill="${C.surface}" stroke="${C.line}"/>` +
    `<text x="${TEXT.x}" y="${CARD.y + 40}" font-size="19" font-weight="600" fill="${C.muted}">EXAMPLE TOKEN (NOT REAL, SIGNED WITH A THROWAWAY KEY)</text>` +
    `<g font-family="${MONO}" font-size="${TEXT.size}">${tokenSvg(token)}</g>` +
    legendSvg(TEXT.y + lines * TEXT.lineHeight + 8) +
    `<text x="64" y="562" font-size="22" fill="${C.muted}">Security checks · Every key format · Encode and sign · Nested tokens and JWE · Works offline</text>` +
    `<text x="64" y="596" font-size="22" font-weight="600" fill="${C.fg}">xitas.github.io/jwt-decode · Tokens and keys never leave your device</text>` +
    '</svg>\n';
}

/* The PNG. Fonts come from the system (Segoe UI and Consolas on Windows). */
function png(token) {
  const { Resvg } = require('@resvg/resvg-js');
  const r = new Resvg(svg(token), { font: { loadSystemFonts: true, defaultFontFamily: 'Segoe UI' }, fitTo: { mode: 'original' } });
  return Buffer.from(r.render().asPng());
}

module.exports = { FILE, WIDTH, HEIGHT, C, CARD, TEXT, HEADER, PAYLOAD, exampleToken, tokenLines, svg, png };

if (require.main === module) {
  fs.writeFileSync(path.join(ROOT, FILE), png());
  console.log(FILE);
}
