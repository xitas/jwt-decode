// Generated cases shared by the slow suite (thousands of cases) and the unit
// suite (a quick sample of each).
'use strict';

const assert = require('node:assert');
const crypto = require('crypto');
const { load } = require('../unit/helpers.js');
const B64 = load('base64url.js');
const Jwt = load('jwt.js');
const Checks = load('checks.js');
const Highlight = load('highlight.js');
const Verify = load('verify.js');

/* Small seeded random generator so failures can be reproduced. */
function rng(seed) {
  let s = seed >>> 0;
  return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 2 ** 32; };
}

const NASTY = ['<', '>', '&', '"', '\\', ' ', '\u0000', 'é', '🚀', '</span>', '<script>', '&lt;', ' ', '\n', ':', '"k":', 'true', 'null', '-1e9'];

function randomValue(r, depth) {
  const k = Math.floor(r() * (depth > 2 ? 5 : 7));
  if (k === 0) return Math.floor(r() * 3) === 0 ? null : r() < 0.5;
  if (k === 1) return (r() - 0.5) * 10 ** Math.floor(r() * 15);
  if (k <= 3) return Array.from({ length: Math.floor(r() * 6) }, () => NASTY[Math.floor(r() * NASTY.length)]).join('');
  if (k === 4) return Math.floor(r() * 2e12);
  if (k === 5) return Array.from({ length: Math.floor(r() * 4) }, () => randomValue(r, depth + 1));
  const o = {};
  for (let i = Math.floor(r() * 5); i > 0; i--) o[randomValue(r, 9) + ''] = randomValue(r, depth + 1);
  return o;
}

function randomToken(r) {
  const part = (v) => B64.fromBytes(new TextEncoder().encode(JSON.stringify(v)));
  const raw = () => B64.fromBytes(Uint8Array.from({ length: Math.floor(r() * 40) }, () => Math.floor(r() * 256)));
  const obj = () => { const o = {}; for (let i = Math.floor(r() * 6); i > 0; i--) o[randomValue(r, 9) + ''] = randomValue(r, 1); return o; };
  const piece = () => { const k = r(); return k < 0.85 ? part(obj()) : k < 0.92 ? part(randomValue(r, 0)) : raw(); };
  const count = r() < 0.85 ? 3 : 1 + Math.floor(r() * 5);
  let t = Array.from({ length: count }, (_, i) => (i === 2 ? raw() : piece())).join('.');
  if (r() < 0.1) t = t.slice(0, Math.floor(r() * t.length)) + '!' + t.slice(1);
  if (r() < 0.1) t = 'Bearer ' + t;
  return t;
}

/* Decode n random tokens: never throw, and highlighted output is only spans and escaped text. */
function fuzz(n, seed) {
  const r = rng(seed);
  let decoded = 0;
  for (let i = 0; i < n; i++) {
    const t = randomToken(r);
    const d = Jwt.decode(t);
    if (d.empty) continue;
    if (d.error) { assert.strictEqual(typeof d.error, 'string', t); continue; }
    decoded++;
    Checks.warnings(d).forEach((w) => assert.strictEqual(typeof w, 'string'));
    for (const v of [d.header, d.payload]) {
      const html = Highlight.json(JSON.stringify(v, null, 2));
      assert.ok(!/<(?!\/?span\b)/.test(html), t);
      assert.strictEqual(html.replace(/<\/?span[^>]*>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&'), JSON.stringify(v, null, 2), t);
    }
  }
  return decoded;
}

/* Every key type against every algorithm: matching pairs verify, others never throw anything but a UserError. */
const ALGS = ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512'];
const KEY_TYPES = {
  'rsa-2048': () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }),
  'rsa-3072': () => crypto.generateKeyPairSync('rsa', { modulusLength: 3072 }),
  'P-256': () => crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }),
  'P-384': () => crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' }),
  'P-521': () => crypto.generateKeyPairSync('ec', { namedCurve: 'P-521' }),
  ed25519: () => crypto.generateKeyPairSync('ed25519')
};
const CURVE_FOR = { ES256: 'P-256', ES384: 'P-384', ES512: 'P-521' };

function signFor(alg, input, privateKey) {
  const hash = 'sha' + alg.slice(2);
  if (alg.startsWith('RS')) return crypto.sign(hash, input, privateKey);
  if (alg.startsWith('PS')) return crypto.sign(hash, input, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: Number(alg.slice(2)) / 8 });
  return crypto.sign(hash, input, { key: privateKey, dsaEncoding: 'ieee-p1363' });
}

async function keyMatrix(types) {
  let checked = 0;
  const pairs = Object.fromEntries(types.map((t) => [t, KEY_TYPES[t]()]));
  for (const alg of ALGS) {
    const header = B64.fromBytes(Buffer.from(JSON.stringify({ alg })));
    const payload = B64.fromBytes(Buffer.from('{"sub":"x"}'));
    const input = Buffer.from(header + '.' + payload);
    if (alg.startsWith('HS')) {
      const secret = crypto.randomBytes(32).toString('hex');
      const sig = crypto.createHmac('sha' + alg.slice(2), secret).update(input).digest();
      const d = Jwt.decode(header + '.' + payload + '.' + B64.fromBytes(sig));
      assert.strictEqual(await Verify.checkSignature(d, secret, false), true, alg);
      assert.strictEqual(await Verify.checkSignature(d, secret + '!', false), false, alg);
      checked += 2;
      continue;
    }
    for (const [signType, signer] of Object.entries(pairs)) {
      let sig;
      try { sig = signFor(alg, input, signer.privateKey); } catch (e) { continue; }
      const d = Jwt.decode(header + '.' + payload + '.' + B64.fromBytes(sig));
      for (const [keyType, kp] of Object.entries(pairs)) {
        const pem = kp.publicKey.export({ type: 'spki', format: 'pem' });
        const matches = signType === keyType && (alg[0] !== 'E' || CURVE_FOR[alg] === keyType) && !(alg[0] !== 'E' && keyType[0] !== 'r');
        let out;
        try { out = await Verify.checkSignature(d, pem, false); } catch (e) {
          assert.ok(e instanceof B64.UserError, alg + ' ' + signType + '/' + keyType + ': ' + e);
          out = 'error';
        }
        if (matches) assert.strictEqual(out, true, alg + ' with ' + keyType);
        else assert.notStrictEqual(out, true, alg + ' signed by ' + signType + ' verified with ' + keyType);
        checked++;
      }
    }
  }
  return checked;
}

module.exports = { fuzz, keyMatrix, KEY_TYPES };
