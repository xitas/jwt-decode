// JWKs: reading every supported type, refusing private and mismatched keys,
// and converting between JWK and SPKI. All keys are generated here.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { load } = require('./helpers.js');
const { jwt } = require('../fixtures/cases.js');
const B64 = load('base64url.js');
const Jwt = load('jwt.js');
const Keys = load('keys.js');
const Verify = load('verify.js');

const gen = (type, opts) => crypto.generateKeyPairSync(type, opts);
const PAIRS = {
  RSA: gen('rsa', { modulusLength: 2048 }),
  'P-256': gen('ec', { namedCurve: 'P-256' }),
  'P-384': gen('ec', { namedCurve: 'P-384' }),
  'P-521': gen('ec', { namedCurve: 'P-521' }),
  Ed25519: gen('ed25519'),
  Ed448: gen('ed448')
};
const pubJwk = (name) => PAIRS[name].publicKey.export({ format: 'jwk' });
const privJwk = (name) => PAIRS[name].privateKey.export({ format: 'jwk' });
const spki = (name) => new Uint8Array(PAIRS[name].publicKey.export({ type: 'spki', format: 'der' }));
const ALG_FOR = { RSA: 'RS256', 'P-256': 'ES256', 'P-384': 'ES384', 'P-521': 'ES512', Ed25519: 'EdDSA', Ed448: 'EdDSA' };

const text = (o) => JSON.stringify(o);
const UserError = B64.UserError;

test('JWK to SPKI gives exactly the bytes Node writes, for RSA, EC and OKP keys', () => {
  for (const name of Object.keys(PAIRS)) {
    assert.deepStrictEqual(Keys.jwkToSpki(pubJwk(name)), spki(name), name);
  }
});

test('SPKI to JWK gives exactly the public JWK Node writes, and round-trips', () => {
  for (const name of Object.keys(PAIRS)) {
    assert.deepStrictEqual(Keys.spkiToJwk(spki(name)), pubJwk(name), name);
    assert.deepStrictEqual(Keys.jwkToSpki(Keys.spkiToJwk(spki(name))), spki(name), name);
  }
  // RSA keys with an odd-sized modulus and leading zero bytes round-trip too.
  const odd = gen('rsa', { modulusLength: 1025 });
  const der = new Uint8Array(odd.publicKey.export({ type: 'spki', format: 'der' }));
  assert.deepStrictEqual(Keys.jwkToSpki(Keys.spkiToJwk(der)), der);
  assert.strictEqual(Keys.spkiToJwk(Uint8Array.of(1, 2, 3)), null);
});

test('readJwk: public RSA and EC keys for their algorithms', () => {
  for (const [name, alg] of [['RSA', 'RS256'], ['RSA', 'PS512'], ['P-256', 'ES256'], ['P-384', 'ES384'], ['P-521', 'ES512']]) {
    const k = Keys.readJwk(pubJwk(name), alg);
    assert.deepStrictEqual(k.spki, spki(name), name + ' ' + alg);
  }
  const r = Keys.readKey(text({ ...pubJwk('RSA'), kid: 'k1', alg: 'RS256', use: 'sig', key_ops: ['verify'] }), 'RS256');
  assert.strictEqual(r.source, 'jwk');
  assert.strictEqual(r.keys.length, 1);
  assert.strictEqual(r.keys[0].kid, 'k1');
  assert.deepStrictEqual(r.keys[0].spki, spki('RSA'));
});

test('readJwk: an oct key is an HMAC secret in "k"', () => {
  const secret = crypto.randomBytes(32);
  const k = Keys.readJwk({ kty: 'oct', k: secret.toString('base64url') }, 'HS256');
  assert.deepStrictEqual(Buffer.from(k.secret), secret);
  assert.throws(() => Keys.readJwk({ kty: 'oct' }, 'HS256'), { message: 'This oct JWK needs "k" as Base64URL text.' });
  assert.throws(() => Keys.readJwk({ kty: 'oct', k: 'a+b' }, 'HS256'), /needs "k" as Base64URL text/);
  assert.ok(Keys.isSecretJwk(text({ kty: 'oct', k: 'AAAA' })));
  assert.ok(Keys.isSecretJwk(' ' + text({ keys: [{ kty: 'oct', k: 'AAAA' }] })));
  for (const t of [text(pubJwk('RSA')), 'secret', '{not json', '{"keys":[]}', 'null']) assert.ok(!Keys.isSecretJwk(t), t);
});

test('readJwk: private keys are refused like private PEM keys, naming the private fields', () => {
  assert.throws(() => Keys.readJwk(privJwk('RSA'), 'RS256'),
    { message: 'That looks like a private key: the JWK has private fields (d, p, q, dp, dq, qi). Paste the public key instead.' });
  for (const name of ['P-256', 'Ed25519']) assert.throws(() => Keys.readJwk(privJwk(name), ALG_FOR[name]), /private fields \(d\)/, name);
  // Any one private field is enough.
  for (const f of Keys.PRIVATE_FIELDS) {
    assert.throws(() => Keys.readJwk({ ...pubJwk('RSA'), [f]: 'AAAA' }, 'RS256'), (e) => e instanceof UserError && e.message.includes('(' + f + ')'), f);
  }
});

test('readJwk: a key type, curve, alg, use or key_ops that conflicts with the token is explained', () => {
  const cases = [
    [pubJwk('P-256'), 'RS256', 'This is an EC key, but RS256 needs an RSA key.'],
    [pubJwk('RSA'), 'ES256', 'This is an RSA key, but ES256 needs an EC key.'],
    [pubJwk('RSA'), 'HS256', 'This is an RSA key, but HS256 needs a secret (oct) key.'],
    [{ kty: 'oct', k: 'AAAA' }, 'RS256', 'This is a secret (oct) key, but RS256 needs an RSA key.'],
    [pubJwk('P-384'), 'ES256', 'This key is on curve P-384, but ES256 needs P-256.'],
    [{ ...pubJwk('RSA'), alg: 'RS512' }, 'RS256', 'This key is marked for "RS512" (its "alg"), but the token uses RS256.'],
    [{ ...pubJwk('RSA'), use: 'enc' }, 'RS256', 'This key is marked for encryption (its "use"), not for checking signatures.'],
    [{ ...pubJwk('RSA'), use: 'other' }, 'RS256', 'This key is marked for "other" (its "use"), not for checking signatures.'],
    [{ ...pubJwk('RSA'), key_ops: ['encrypt'] }, 'RS256', 'This key\'s "key_ops" don\'t include "verify", so it isn\'t for checking signatures.'],
    [{ ...pubJwk('RSA'), key_ops: 'verify' }, 'RS256', /"key_ops" don't include "verify"/]
  ];
  for (const [jwk, alg, message] of cases) {
    assert.throws(() => Keys.readJwk(jwk, alg), (e) => e instanceof UserError && (message instanceof RegExp ? message.test(e.message) : e.message === message), alg + ' ' + JSON.stringify(jwk).slice(0, 60));
  }
  // Matching alg, use "sig" and key_ops with verify are fine; letter case matters in JWKs.
  assert.ok(Keys.readJwk({ ...pubJwk('RSA'), alg: 'RS256', use: 'sig', key_ops: ['sign', 'verify'] }, 'RS256').spki);
  assert.throws(() => Keys.readJwk({ ...pubJwk('RSA'), alg: 'rs256' }, 'RS256'), /marked for "rs256"/);
  assert.throws(() => Keys.readJwk({ ...pubJwk('RSA'), kty: 'rsa' }, 'RS256'), /This is a "rsa" key, but RS256 needs an RSA key\./);
});

test('readJwk: missing or broken fields, and unsupported types and curves', () => {
  assert.throws(() => Keys.readJwk({ kty: 'RSA', e: 'AQAB' }, 'RS256'), { message: 'This RSA JWK needs "n" as Base64URL text.' });
  assert.throws(() => Keys.readJwk({ ...pubJwk('P-256'), x: 'AAAA' }, 'ES256'), { message: 'This EC JWK\'s "x" and "y" should be 32 bytes each for P-256.' });
  assert.throws(() => Keys.readJwk({ kty: 'EC', crv: 'secp256k1', x: 'AA', y: 'AA' }, 'ES256'), /curve secp256k1, but ES256 needs P-256/);
  assert.throws(() => Keys.jwkToSpki({ kty: 'EC', crv: 'secp256k1', x: 'AA', y: 'AA' }), /can't use EC keys on curve "secp256k1"/);
  assert.throws(() => Keys.jwkToSpki({ kty: 'OKP', crv: 'X25519', x: 'AA' }), /can't use OKP keys on curve "X25519"/);
  assert.throws(() => Keys.jwkToSpki({ kty: 'XYZ' }), /can't use JWKs of type "XYZ"/);
  for (const bad of [null, [], 'x', {}, { kty: 5 }]) assert.throws(() => Keys.readJwk(bad, 'RS256'), { message: 'A JWK must be a JSON object with a "kty" field.' });
  assert.throws(() => Keys.readKey('{"kty":', 'RS256'), { message: 'The key looks like JSON, but it isn\'t valid JSON.' });
});

test('signatures verify with JWKs of every supported kind', async () => {
  const claims = { sub: 'x' };
  for (const [name, alg] of [['RSA', 'RS256'], ['RSA', 'PS384'], ['P-256', 'ES256'], ['P-384', 'ES384'], ['P-521', 'ES512']]) {
    const d = Jwt.decode(jwt({ alg }, claims, PAIRS[name].privateKey));
    assert.deepStrictEqual(await Verify.checkDetailed(d, text(pubJwk(name))), { ok: true, used: 'the key', tried: 1 }, name + ' ' + alg);
  }
  const secret = crypto.randomBytes(48);
  const hs = Jwt.decode(jwt({ alg: 'HS384' }, claims, secret));
  assert.strictEqual(await Verify.checkSignature(hs, text({ kty: 'oct', k: secret.toString('base64url') })), true);
  assert.strictEqual(await Verify.checkSignature(hs, text({ kty: 'oct', k: crypto.randomBytes(48).toString('base64url') })), false);
  // A public RSA JWK typed as an HS secret is read as text, as a server confused this way would.
  const confused = Jwt.decode(jwt({ alg: 'HS256' }, claims, text(pubJwk('RSA'))));
  assert.strictEqual(await Verify.checkSignature(confused, text(pubJwk('RSA'))), true);
});
