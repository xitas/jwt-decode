#!/usr/bin/env node
/*
 * Compares two folders written by tools/capture.js: every recorded state must
 * be identical, and every screenshot must match pixel for pixel. Also checks
 * that file:// and http show the same thing within each folder.
 *
 * Usage: node tools/compare.js <before-dir> <after-dir>
 */
'use strict';

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

/* Decode a PNG (8-bit, non-interlaced, as browsers write them) to raw pixels. */
function pngPixels(buf) {
  let pos = 8;
  let width = 0; let height = 0; let channels = 0;
  const idat = [];
  while (pos < buf.length) {
    const len = buf.readUInt32BE(pos);
    const type = buf.toString('latin1', pos + 4, pos + 8);
    const data = buf.subarray(pos + 8, pos + 8 + len);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      if (data[8] !== 8 || data[12] !== 0) throw new Error('unsupported PNG');
      channels = { 0: 1, 2: 3, 4: 2, 6: 4 }[data[9]];
    } else if (type === 'IDAT') idat.push(data);
    pos += 12 + len;
  }
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const stride = width * channels;
  const px = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    const f = raw[y * (stride + 1)];
    for (let x = 0; x < stride; x++) {
      const v = raw[y * (stride + 1) + 1 + x];
      const a = x >= channels ? px[y * stride + x - channels] : 0;
      const b = y > 0 ? px[(y - 1) * stride + x] : 0;
      const c = x >= channels && y > 0 ? px[(y - 1) * stride + x - channels] : 0;
      let p;
      if (f === 0) p = 0;
      else if (f === 1) p = a;
      else if (f === 2) p = b;
      else if (f === 3) p = (a + b) >> 1;
      else { const q = a + b - c; const pa = Math.abs(q - a); const pb = Math.abs(q - b); const pc = Math.abs(q - c); p = pa <= pb && pa <= pc ? a : pb <= pc ? b : c; }
      px[y * stride + x] = (v + p) & 255;
    }
  }
  return { width, height, channels, px };
}

function samePixels(a, b) {
  if (a.equals(b)) return true;
  const pa = pngPixels(a); const pb = pngPixels(b);
  return pa.width === pb.width && pa.height === pb.height && pa.channels === pb.channels && pa.px.equals(pb.px);
}

function diffStates(a, b) {
  const out = [];
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
    if (JSON.stringify(a[k]) !== JSON.stringify(b[k])) out.push(k);
  }
  return out;
}

function main() {
  const [before, after] = process.argv.slice(2);
  if (!before || !after) throw new Error('Usage: node tools/compare.js <before-dir> <after-dir>');
  let failures = 0; let checked = 0;
  const fail = (msg) => { failures++; console.log('DIFFERENT: ' + msg); };

  const jsons = fs.readdirSync(before).filter((f) => f.endsWith('.json') && f !== 'cases.json');
  for (const f of jsons) {
    const a = JSON.parse(fs.readFileSync(path.join(before, f), 'utf8'));
    const bFile = path.join(after, f);
    if (!fs.existsSync(bFile)) { fail(f + ' missing after'); continue; }
    const b = JSON.parse(fs.readFileSync(bFile, 'utf8'));
    const d = diffStates(a, b);
    checked += Object.keys(a).length;
    if (d.length) fail(f + ': ' + d.join(', '));
  }
  for (const dir of [before, after]) {
    for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('-server.json'))) {
      const other = f.replace('-server', '-file');
      if (!fs.existsSync(path.join(dir, other))) continue;
      const d = diffStates(JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')), JSON.parse(fs.readFileSync(path.join(dir, other), 'utf8')));
      if (d.length) fail(dir + ': ' + f + ' vs ' + other + ': ' + d.join(', '));
    }
  }

  const shotsA = path.join(before, 'shots');
  let shots = 0;
  if (fs.existsSync(shotsA)) {
    for (const f of fs.readdirSync(shotsA)) {
      const bFile = path.join(after, 'shots', f);
      if (!fs.existsSync(bFile)) { fail('shots/' + f + ' missing after'); continue; }
      shots++;
      if (!samePixels(fs.readFileSync(path.join(shotsA, f)), fs.readFileSync(bFile))) fail('shots/' + f);
    }
  }

  console.log('Compared ' + checked + ' recorded states in ' + jsons.length + ' files and ' + shots + ' screenshots: ' +
    (failures ? failures + ' difference(s).' : 'all identical.'));
  process.exit(failures ? 1 : 0);
}

main();
