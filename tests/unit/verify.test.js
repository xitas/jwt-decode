// Node has the same Web Crypto API as browsers, so the checks run here too.
// The browser tests cover Web Crypto in Chromium and Firefox.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const vm = require('vm');
const { JS, load, fixtures, baseline } = require('./helpers.js');
const { jwt } = require('../fixtures/cases.js');
const B64 = load('base64url.js');
const Jwt = load('jwt.js');
const Verify = load('verify.js');
const Keys = load('keys.js');
const Checks = load('checks.js');

const OK = 'Signature verified. The token was signed with this key and has not been changed.';
const BAD = 'Invalid signature. The key does not match, or the token was changed.';

/* What the page would show: OK, BAD, or the UserError message. */
/* encoding: true for Base64 (as the old checkbox was), or an encoding name; default text. */
async function result(d, key, encoding) {
  const e = encoding === true ? 'base64' : encoding || 'text';
  try { return Verify.resultText(await Verify.checkDetailed(d, key, e)); } catch (e) { return e instanceof B64.UserError ? e.message : 'unexpected: ' + e; }
}

/* A right and a wrong key for every algorithm, made fresh for this run. */
function keysFor() {
  const gen = (type, opts) => crypto.generateKeyPairSync(type, opts);
  const rsa = [gen('rsa', { modulusLength: 2048 }), gen('rsa', { modulusLength: 2048 })];
  const ec = (curve) => [gen('ec', { namedCurve: curve }), gen('ec', { namedCurve: curve })];
  const curves = { 256: ec('P-256'), 384: ec('P-384'), 512: ec('P-521') };
  const pub = (k) => k.publicKey.export({ type: 'spki', format: 'pem' });
  const out = {};
  for (const bits of ['256', '384', '512']) {
    out['HS' + bits] = { sign: 'secret-' + bits, right: 'secret-' + bits, wrong: 'secret-' + bits + '!' };
    for (const kind of ['RS', 'PS']) out[kind + bits] = { sign: rsa[0].privateKey, right: pub(rsa[0]), wrong: pub(rsa[1]) };
    out['ES' + bits] = { sign: curves[bits][0].privateKey, right: pub(curves[bits][0]), wrong: pub(curves[bits][1]) };
  }
  return out;
}
const KEYS = keysFor();
const CLAIMS = { sub: 'user', exp: 1780000000 };

const swap = (token, i, part) => token.split('.').map((p, j) => (j === i ? part : p)).join('.');
const encode = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

for (const [alg, k] of Object.entries(KEYS)) {
  test(alg + ': right key, wrong key, changed payload, changed header, empty signature', async () => {
    const token = jwt({ alg, typ: 'JWT' }, CLAIMS, k.sign);
    assert.strictEqual(await result(Jwt.decode(token), k.right), OK, 'right key');
    assert.strictEqual(await result(Jwt.decode(token), k.wrong), BAD, 'wrong key');
    assert.strictEqual(await result(Jwt.decode(swap(token, 1, encode({ ...CLAIMS, sub: 'admin' }))), k.right), BAD, 'changed payload');
    assert.strictEqual(await result(Jwt.decode(swap(token, 0, encode({ alg, typ: 'JWS' }))), k.right), BAD, 'changed header');
    assert.strictEqual(await result(Jwt.decode(swap(token, 2, '')), k.right), 'This token has no signature to check.', 'empty signature');
  });
}

test('ES signatures must be in the raw JOSE format, not DER', async () => {
  const k = KEYS.ES256;
  const token = jwt({ alg: 'ES256' }, CLAIMS, k.sign);
  const [h, p] = token.split('.');
  const derSig = crypto.sign('sha256', Buffer.from(h + '.' + p), k.sign).toString('base64url');
  assert.strictEqual(await result(Jwt.decode(h + '.' + p + '.' + derSig), k.right), BAD);
});

test('every fixture with a key gives the result the page showed', async () => {
  for (const c of fixtures.cases) {
    const d = Jwt.decode(c.token);
    if (!d.header || !(c.key || '').trim()) continue;
    // For alg none, unsupported algorithms, b64 false and repeated critical fields the page explains instead of checking.
    if (!['secret', 'public'].includes(Keys.kind(d.header.alg)) || Checks.verifyRefusal(d) || Checks.verifyUnsupported(d)) continue;
    assert.strictEqual(await result(d, c.key, c.encoding), baseline[c.name].verify.text, c.name);
  }
});

test('HS secrets: used exactly as typed, or as Base64URL when ticked', async () => {
  const raw = crypto.randomBytes(32);
  const token = jwt({ alg: 'HS256' }, CLAIMS, raw);
  const b64 = raw.toString('base64url');
  assert.strictEqual(await result(Jwt.decode(token), b64, true), OK);
  assert.strictEqual(await result(Jwt.decode(token), '  ' + b64 + '\n', true), OK, 'trimmed when Base64URL');
  assert.strictEqual(await result(Jwt.decode(token), b64, false), BAD, 'not decoded when unticked');
  const spaced = jwt({ alg: 'HS256' }, CLAIMS, ' secret ');
  assert.strictEqual(await result(Jwt.decode(spaced), ' secret ', false), OK);
  assert.strictEqual(await result(Jwt.decode(spaced), 'secret', false), BAD, 'not trimmed when typed');
  assert.strictEqual(await result(Jwt.decode(token), 'not base64!', true), 'The secret is not valid Base64. Use A-Z, a-z, 0-9 and + / or - _, with = only at the end.');
});

test('a Base64 secret may be standard or URL-safe, with or without padding', async () => {
  // These bytes encode with both + and / in standard Base64, and need padding.
  const raw = Buffer.from([0xfb, 0xff, 0xbf, 0xfe, 0x01]);
  const token = Jwt.decode(jwt({ alg: 'HS256' }, CLAIMS, raw));
  const standard = raw.toString('base64');
  assert.strictEqual(standard, '+/+//gE=');
  for (const secret of [standard, standard.replace(/=+$/, ''), raw.toString('base64url'), raw.toString('base64url') + '=', '+/+/\n/gE=']) {
    assert.strictEqual(await result(token, secret, true), OK, secret);
  }
  assert.strictEqual(await result(token, '+/+//gE==', true), 'The secret is not valid Base64. Use A-Z, a-z, 0-9 and + / or - _, with = only at the end.');
});

test('a public key for the wrong kind of algorithm is explained', async () => {
  const rsToken = Jwt.decode(jwt({ alg: 'RS256' }, CLAIMS, KEYS.RS256.sign));
  const esToken = Jwt.decode(jwt({ alg: 'ES256' }, CLAIMS, KEYS.ES256.sign));
  assert.strictEqual(await result(rsToken, KEYS.ES256.right), 'This key cannot be used with RS256. Check that the key type matches the algorithm.');
  assert.strictEqual(await result(esToken, KEYS.RS256.right), 'This key cannot be used with ES256. Check that the key type matches the algorithm.');
  // An EC key on another curve is explained before Web Crypto sees it, as browsers disagree about it.
  assert.strictEqual(await result(esToken, KEYS.ES384.right), 'This key is on curve P-384, but ES256 needs P-256.');
  const es512 = Jwt.decode(jwt({ alg: 'ES512' }, CLAIMS, KEYS.ES512.sign));
  assert.strictEqual(await result(es512, KEYS.ES256.right), 'This key is on curve P-256, but ES512 needs P-521.');
});

test('unsupported or missing algorithms, and bad signatures', async () => {
  const d = (alg, sig) => ({ header: { alg }, parts: ['a', 'b', sig] });
  assert.strictEqual(await result(d('ES256K', 'c2ln'), 'k'), 'Signature checks are not supported for alg "ES256K". Supported: HS, RS, PS and ES with 256, 384 or 512, and EdDSA.');
  assert.match(await result(d('none', ''), 'k'), /not supported for alg "none"/);
  assert.match(await result(d(undefined, 'c2ln'), 'k'), /not supported for alg "undefined"/);
  assert.match(await result(d(256, 'c2ln'), 'k'), /not supported for alg "256"/);
  assert.strictEqual(await result(d('HS256', 'a'), 'k'), 'The signature is not valid Base64URL text.');
});

test('without Web Crypto (an insecure page) the check explains why', async () => {
  const ctx = vm.createContext({ atob, btoa, TextEncoder, TextDecoder });
  for (const f of ['base64url.js', 'keys.js', 'verify.js']) vm.runInContext(fs.readFileSync(JS + '/' + f, 'utf8'), ctx);
  const d = { header: { alg: 'HS256' }, parts: ['a', 'b', 'c2ln'] };
  await assert.rejects(ctx.Verify.checkSignature(d, 'k', false), { message: 'Signature checks need a secure page (https or localhost).' });
  // The sample still loads, with a placeholder signature.
  const unsigned = await ctx.Verify.makeSample();
  assert.match(unsigned.token, /\.c2FtcGxlLXNpZ25hdHVyZQ$/);
  assert.strictEqual(unsigned.key, '');
});

test('every sample in the menu shows the problem it is named after', async () => {
  assert.deepStrictEqual(Verify.SAMPLE_KINDS, ['clean', 'none-disguised', 'weak-secret', 'key-confusion', 'contradicting-times', 'duplicate-alg']);
  const expected = {
    clean: { ids: [], verify: OK },
    'none-disguised': { ids: ['none-disguised'], verify: null },
    'weak-secret': { ids: ['secret-example', 'secret-short'], verify: OK },
    'key-confusion': { ids: ['key-confusion'], verify: OK },
    'contradicting-times': { ids: ['nbf-after-exp', 'exp-before-iat', 'iat-future'], verify: OK },
    'duplicate-alg': { ids: ['duplicate-critical', 'alg-none'], verify: null }
  };
  for (const kind of Verify.SAMPLE_KINDS) {
    const s = await Verify.makeSample(kind);
    const d = Jwt.decode(s.token);
    assert.ok(d.header, kind);
    const ids = Checks.findings(d, { key: s.key, keyEncoding: s.encoding }).map((f) => f.id);
    assert.deepStrictEqual(ids.sort(), expected[kind].ids.slice().sort(), kind);
    if (expected[kind].verify) assert.strictEqual(await result(d, s.key, s.encoding), expected[kind].verify, kind);
  }
  // Duplicate alg: refused before any check; none in disguise: no signature.
  assert.match(Checks.verifyRefusal(Jwt.decode((await Verify.makeSample('duplicate-alg')).token)), /two alg values/);
  assert.strictEqual((await Verify.makeSample('none-disguised')).token.split('.')[2], '');
  await assert.rejects(Verify.makeSample('nope'), /unknown sample/);
});

test('the sample is signed with a strong secret made for each load, and has no findings', async () => {
  const sample = await Verify.makeSample();
  const d = Jwt.decode(sample.token);
  assert.deepStrictEqual(d.header, { alg: 'HS256', typ: 'JWT' });
  assert.strictEqual(d.payload.exp - d.payload.iat, 3600);
  assert.strictEqual(d.payload.nbf, d.payload.iat);
  assert.strictEqual(sample.encoding, 'base64');
  assert.strictEqual(B64.anyToBytes(sample.key).length, 32);
  assert.strictEqual(await result(d, sample.key, true), OK);
  assert.strictEqual(await result(d, sample.key + '!', true), 'The secret is not valid Base64. Use A-Z, a-z, 0-9 and + / or - _, with = only at the end.');
  assert.strictEqual(await result(d, sample.key, false), BAD, 'the Base64 text itself is not the secret');
  // A new secret each time.
  const again = await Verify.makeSample();
  assert.notStrictEqual(again.key, sample.key);
  assert.notStrictEqual(again.token.split('.')[2], sample.token.split('.')[2]);
  // It opens with no problems found.
  assert.deepStrictEqual(Checks.findings(d, { key: sample.key, keyEncoding: 'base64' }), []);
});
