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
const JsonText = load('json.js');
const Verify = load('verify.js');

/* Small seeded random generator so failures can be reproduced. */
function rng(seed) {
  let s = seed >>> 0;
  return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 2 ** 32; };
}

const NASTY = ['<', '>', '&', '"', '\\', '\u2028', '\u0000', 'é', '🚀', '</span>', '<script>', '&lt;', ' ', '\n', ':', '"k":', 'true', 'null', '-1e9'];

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
    Checks.findings(d, {}).forEach((f) => assert.ok(typeof f.text === 'string' && Checks.LEVELS.includes(f.level)));
    // Formatting the text as written never changes a value.
    for (const [json, v] of [[d.json.header, d.header], [d.json.payload, d.payload]]) {
      assert.deepStrictEqual(JSON.parse(JsonText.format(JsonText.parse(json))), v, t);
    }
    for (const v of [d.header, d.payload]) {
      const html = Highlight.json(JSON.stringify(v, null, 2));
      assert.ok(!/<(?!\/?span\b)/.test(html), t);
      assert.strictEqual(html.replace(/<\/?span[^>]*>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&'), JSON.stringify(v, null, 2), t);
    }
  }
  return decoded;
}

/* Characters that are likely to break a parser: separators, padding, other alphabets, whitespace, control and non-ASCII. */
const BREAKERS = ['.', '..', '=', '+', '/', '-', '_', ' ', '\n', '\t', '\u0000', '%', '\\', '"', '{', '}', 'é', '🚀', '\ud800', 'Bearer ', 'eyJ'];

/*
 * Damage a valid token: cut it, drop, repeat, swap or insert characters, or
 * mix parts. A third of the time only the signature is damaged, so the token
 * still decodes and the signature check gets broken input too.
 */
function breakToken(r, token) {
  const pick = (list) => list[Math.floor(r() * list.length)];
  if (r() < 0.35 && token.split('.').length === 3) {
    const [h, p, s] = token.split('.');
    const cut = Math.floor(r() * (s.length + 1));
    const sigs = [s.slice(0, cut), s.slice(0, cut) + pick(['A', '-', '_', 'AA', 'AAA']) + s.slice(cut), s.slice(cut) + s.slice(0, cut), ''];
    return h + '.' + p + '.' + pick(sigs);
  }
  const at = () => Math.floor(r() * (token.length + 1));
  let t = token;
  for (let i = 1 + Math.floor(r() * 3); i > 0; i--) {
    const k = Math.floor(r() * 7);
    const p = at();
    if (k === 0) t = t.slice(0, p);
    else if (k === 1) t = t.slice(0, p) + t.slice(p + 1 + Math.floor(r() * 5));
    else if (k === 2) t = t.slice(0, p) + pick(BREAKERS) + t.slice(p);
    else if (k === 3) t = t.slice(0, p) + String.fromCharCode(Math.floor(r() * 0x3000)) + t.slice(p + 1);
    else if (k === 4) t = t.slice(p) + t.slice(0, p);
    else if (k === 5) t = t.split('.').reverse().join('.');
    else t = t + '.' + t.slice(0, p);
  }
  return t;
}

/*
 * Decode n broken tokens: Jwt.decode never throws, decoded ones give string
 * warnings and safe highlighting, and every signature check either answers or
 * rejects with a UserError. Returns how many decoded.
 */
async function fuzzBroken(n, seed, tokens, key) {
  const r = rng(seed);
  let decoded = 0;
  for (let i = 0; i < n; i++) {
    const t = breakToken(r, tokens[i % tokens.length]);
    let d;
    try { d = Jwt.decode(t); } catch (e) { assert.fail('decode threw ' + e + ' for ' + JSON.stringify(t)); }
    if (d.empty || d.error) continue;
    decoded++;
    Checks.findings(d, {}).forEach((f) => assert.ok(typeof f.text === 'string' && Checks.LEVELS.includes(f.level)));
    // Formatting the text as written never changes a value.
    for (const [json, v] of [[d.json.header, d.header], [d.json.payload, d.payload]]) {
      assert.deepStrictEqual(JSON.parse(JsonText.format(JsonText.parse(json))), v, t);
    }
    for (const v of [d.header, d.payload]) {
      const html = Highlight.json(JSON.stringify(v, null, 2));
      assert.ok(!/<(?!\/?span\b)/.test(html), t);
    }
    try {
      const ok = await Verify.checkSignature(d, key, r() < 0.2);
      assert.strictEqual(typeof ok, 'boolean');
    } catch (e) {
      assert.ok(e instanceof B64.UserError, 'checkSignature threw ' + e + ' for ' + JSON.stringify(t));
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

module.exports = { fuzz, fuzzBroken, keyMatrix, KEY_TYPES };
