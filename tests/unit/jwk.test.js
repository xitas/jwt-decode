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
    assert.deepStrictEqual(await Verify.checkDetailed(d, text(pubJwk(name))), { ok: true, used: 'the key', tried: 1, set: false, note: '' }, name + ' ' + alg);
  }
  const secret = crypto.randomBytes(48);
  const hs = Jwt.decode(jwt({ alg: 'HS384' }, claims, secret));
  assert.strictEqual(await Verify.checkSignature(hs, text({ kty: 'oct', k: secret.toString('base64url') })), true);
  assert.strictEqual(await Verify.checkSignature(hs, text({ kty: 'oct', k: crypto.randomBytes(48).toString('base64url') })), false);
  // A public RSA JWK typed as an HS secret is read as text, as a server confused this way would.
  const confused = Jwt.decode(jwt({ alg: 'HS256' }, claims, text(pubJwk('RSA'))));
  assert.strictEqual(await Verify.checkSignature(confused, text(pubJwk('RSA'))), true);
});

/* ---------- Key sets (JWKS) ---------- */

const rsa2 = gen('rsa', { modulusLength: 2048 });
const SET = { keys: [
  { ...pubJwk('P-256'), kid: 'ec-1' },
  { ...pubJwk('RSA'), kid: 'rsa-1', use: 'sig' },
  { ...rsa2.publicKey.export({ format: 'jwk' }), kid: 'rsa-2' },
  { ...pubJwk('RSA'), kid: 'rsa-enc', use: 'enc' }
] };
const labels = (r) => r.keys.map((k) => k.label);

test('key set: the key whose kid matches the token is used', () => {
  const r = Keys.readKey(text(SET), 'RS256', 'rsa-2');
  assert.strictEqual(r.source, 'jwks');
  assert.deepStrictEqual(labels(r), ['the key with kid "rsa-2"']);
  assert.strictEqual(r.note, '');
  assert.deepStrictEqual(Keys.readKey(text(SET), 'ES256', 'ec-1').keys[0].spki, spki('P-256'));
});

test('key set: a matching kid whose key doesn\'t fit is explained', () => {
  assert.throws(() => Keys.readKey(text(SET), 'RS256', 'ec-1'), { message: 'The key with kid "ec-1" can\'t check this token. This is an EC key, but RS256 needs an RSA key.' });
  assert.throws(() => Keys.readKey(text(SET), 'RS256', 'rsa-enc'), /kid "rsa-enc" can't check this token\. This key is marked for encryption/);
});

test('key set: with no kid, or no match, every key that fits is tried', () => {
  const none = Keys.readKey(text(SET), 'RS256');
  assert.deepStrictEqual(labels(none), ['the key with kid "rsa-1"', 'the key with kid "rsa-2"']);
  assert.strictEqual(none.note, 'The token has no kid, so the 2 keys that fit RS256 were tried.');
  const miss = Keys.readKey(text(SET), 'RS256', 'gone');
  assert.deepStrictEqual(labels(miss), ['the key with kid "rsa-1"', 'the key with kid "rsa-2"']);
  assert.strictEqual(miss.note, 'No key in this set has kid "gone", so the 2 keys that fit RS256 were tried.');
  const one = Keys.readKey(text(SET), 'ES256', 'gone');
  assert.strictEqual(one.note, 'No key in this set has kid "gone", so the one key that fits ES256 was used.');
  assert.strictEqual(Keys.readKey(text(SET), 'ES256').note, '', 'one key fits: nothing to say');
  // Keys without a kid are named by their position.
  const anon = Keys.readKey(text({ keys: [pubJwk('P-256'), pubJwk('RSA')] }), 'RS256');
  assert.deepStrictEqual(labels(anon), ['key 2 of 2']);
});

test('key set: none fits, empty sets, and private keys are explained', () => {
  assert.throws(() => Keys.readKey(text(SET), 'ES384'), { message: 'None of the 4 keys in this set fits ES384.' });
  assert.throws(() => Keys.readKey(text(SET), 'ES384', 'x'), { message: 'No key in this set has kid "x", and none of its 4 keys fits ES384.' });
  assert.throws(() => Keys.readKey('{"keys":[]}', 'RS256'), { message: 'This key set (JWKS) has no keys.' });
  assert.throws(() => Keys.readKey(text({ keys: [pubJwk('RSA'), { ...privJwk('P-256'), kid: 'oops' }] }), 'RS256'),
    { message: 'That looks like a private key: the key with kid "oops" in this set has private fields (d). Paste the public keys instead.' });
  assert.throws(() => Keys.readKey(text({ keys: [null, 5] }), 'RS256'), /None of the 2 keys in this set fits RS256\./);
});

test('key set: verifying says which key was used', async () => {
  const d = Jwt.decode(jwt({ alg: 'RS256', kid: 'rsa-2' }, { sub: 'x' }, rsa2.privateKey));
  assert.deepStrictEqual(await Verify.checkDetailed(d, text(SET)), { ok: true, used: 'the key with kid "rsa-2"', tried: 1, set: true, note: '' });
  // Without a kid both RSA keys are tried, and the second one matches.
  const noKid = Jwt.decode(jwt({ alg: 'RS256' }, { sub: 'x' }, rsa2.privateKey));
  const r = await Verify.checkDetailed(noKid, text(SET));
  assert.deepStrictEqual([r.ok, r.used, r.tried], [true, 'the key with kid "rsa-2"', 2]);
  // A key set for a token none of its keys signed.
  const other = Jwt.decode(jwt({ alg: 'RS256' }, { sub: 'x' }, gen('rsa', { modulusLength: 2048 }).privateKey));
  assert.deepStrictEqual(await Verify.checkDetailed(other, text(SET)), { ok: false, used: null, tried: 2, set: true, note: 'The token has no kid, so the 2 keys that fit RS256 were tried.' });
  // Secret (oct) keys in a set work for HS tokens.
  const secret = crypto.randomBytes(32);
  const hs = Jwt.decode(jwt({ alg: 'HS256', kid: 's2' }, { sub: 'x' }, secret));
  const octSet = text({ keys: [{ kty: 'oct', kid: 's1', k: crypto.randomBytes(32).toString('base64url') }, { kty: 'oct', kid: 's2', k: secret.toString('base64url') }] });
  assert.strictEqual((await Verify.checkDetailed(hs, octSet)).used, 'the key with kid "s2"');
});

test('the verify box wording for single keys and key sets', () => {
  assert.strictEqual(Verify.resultText({ ok: true, set: false }), 'Signature verified. The token was signed with this key and has not been changed.');
  assert.strictEqual(Verify.resultText({ ok: false, set: false }), 'Invalid signature. The key does not match, or the token was changed.');
  assert.strictEqual(Verify.resultText({ ok: true, set: true, used: 'key 2 of 3', note: 'The token has no kid, so the 2 keys that fit RS256 were tried.' }),
    'Signature verified with key 2 of 3 in the key set. The token was signed with this key and has not been changed. The token has no kid, so the 2 keys that fit RS256 were tried.');
  assert.strictEqual(Verify.resultText({ ok: false, set: true, tried: 2, note: '' }), 'Invalid signature. None of the 2 keys tried matches, or the token was changed.');
  assert.strictEqual(Verify.resultText({ ok: false, set: true, tried: 1, note: '' }), 'Invalid signature. The key does not match, or the token was changed.');
});

/* ---------- Thumbprints and summaries ---------- */

// RFC 7638, section 3.1.
const RFC7638_JWK = {
  kty: 'RSA',
  n: '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw',
  e: 'AQAB',
  alg: 'RS256',
  kid: '2011-04-29'
};

test('thumbprint: RFC 7638\'s example gives its published value', async () => {
  assert.strictEqual(Keys.thumbprintInput(RFC7638_JWK), '{"e":"AQAB","kty":"RSA","n":"' + RFC7638_JWK.n + '"}');
  assert.strictEqual(await Verify.thumbprint(RFC7638_JWK), 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs');
});

test('thumbprint: only the required members, in order, for each key type', async () => {
  assert.strictEqual(Keys.thumbprintInput({ kty: 'EC', y: 'Y', x: 'X', crv: 'P-256', kid: 'k', use: 'sig' }), '{"crv":"P-256","kty":"EC","x":"X","y":"Y"}');
  assert.strictEqual(Keys.thumbprintInput({ x: 'X', crv: 'Ed25519', kty: 'OKP' }), '{"crv":"Ed25519","kty":"OKP","x":"X"}');
  assert.strictEqual(Keys.thumbprintInput({ k: 'K', kty: 'oct' }), '{"k":"K","kty":"oct"}');
  for (const bad of [null, {}, { kty: 'RSA', n: 'n' }, { kty: 'XYZ' }]) assert.strictEqual(Keys.thumbprintInput(bad), null);
  // The same key gives the same thumbprint whether it came as PEM or JWK, with or without extra members.
  const fromPem = Keys.publicJwk(Keys.readKey(pubPemText('RSA'), 'RS256').keys[0]);
  assert.strictEqual(await Verify.thumbprint(fromPem), await Verify.thumbprint({ ...pubJwk('RSA'), kid: 'x', alg: 'RS256' }));
});

function pubPemText(name) { return PAIRS[name].publicKey.export({ type: 'spki', format: 'pem' }); }

test('keySummary: type, size or curve, and where the key came from', () => {
  const s = (text, alg) => { const r = Keys.readKey(text, alg); return Keys.keySummary(r.keys[0], r.source); };
  assert.strictEqual(s(pubPemText('RSA'), 'RS256'), 'RSA public key, 2048 bits, from a PEM (SPKI) public key');
  assert.strictEqual(s(PAIRS.RSA.publicKey.export({ type: 'pkcs1', format: 'pem' }), 'RS256'), 'RSA public key, 2048 bits, converted from a PKCS#1 RSA public key');
  assert.strictEqual(s(text(pubJwk('P-384')), 'ES384'), 'EC public key on curve P-384, from a JWK');
  assert.strictEqual(s(text(pubJwk('Ed25519')), 'EdDSA'), 'Ed25519 public key, from a JWK');
  assert.strictEqual(Keys.keySummary({ secret: new Uint8Array(32) }), 'HMAC secret, 32 bytes');
  assert.strictEqual(Keys.keySummary({ secret: new Uint8Array(1) }), 'HMAC secret, 1 byte');
});

test('publicJwk never carries private fields, and is null for secrets', () => {
  assert.deepStrictEqual(Keys.publicJwk({ spki: spki('P-256') }), pubJwk('P-256'));
  assert.deepStrictEqual(Keys.publicJwk({ jwk: { ...pubJwk('RSA'), kid: 'a' }, spki: spki('RSA') }), { ...pubJwk('RSA'), kid: 'a' });
  assert.deepStrictEqual(Object.keys(Keys.publicJwk({ jwk: { ...privJwk('RSA') }, spki: spki('RSA') })).sort(), ['e', 'kty', 'n']);
  assert.strictEqual(Keys.publicJwk({ secret: new Uint8Array(32) }), null);
});

/* ---------- Converting between PEM and JWK ---------- */

test('conversions: PEM to JWK, JWK to PEM, and both from PKCS#1 or a certificate', () => {
  const { makeCertificate } = require('../fixtures/x509.js');
  const conv = (t, alg) => { const r = Keys.readKey(t, alg); return Keys.conversions(r.keys[0], r.source); };
  for (const [name, alg] of [['RSA', 'RS256'], ['P-521', 'ES512'], ['Ed25519', 'EdDSA']]) {
    const fromPem = conv(pubPemText(name), alg);
    assert.deepStrictEqual(fromPem.map((c) => c.label), ['As JWK'], name);
    assert.deepStrictEqual(JSON.parse(fromPem[0].text), pubJwk(name), name);
    const fromJwk = conv(text(pubJwk(name)), alg);
    assert.deepStrictEqual(fromJwk.map((c) => c.label), ['As PEM (SPKI)'], name);
    assert.strictEqual(fromJwk[0].text, pubPemText(name), name);
    // Round trips: PEM to JWK and back, and JWK to PEM and back.
    assert.strictEqual(conv(fromPem[0].text, alg)[0].text, pubPemText(name), name + ' PEM, JWK, PEM');
    assert.deepStrictEqual(JSON.parse(conv(fromJwk[0].text, alg)[0].text), pubJwk(name), name + ' JWK, PEM, JWK');
  }
  const both = conv(PAIRS.RSA.publicKey.export({ type: 'pkcs1', format: 'pem' }), 'RS256');
  assert.deepStrictEqual(both.map((c) => c.label), ['As PEM (SPKI)', 'As JWK']);
  assert.strictEqual(both[0].text, pubPemText('RSA'));
  assert.deepStrictEqual(conv(makeCertificate(PAIRS['P-256']).pem, 'ES256').map((c) => c.label), ['As PEM (SPKI)', 'As JWK']);
});

test('conversions: never for secrets, key sets or private keys', () => {
  assert.deepStrictEqual(Keys.conversions({ secret: new Uint8Array(32) }, 'text'), []);
  assert.deepStrictEqual(Keys.conversions(Keys.readKey(text({ kty: 'oct', k: 'AAAA' }), 'HS256').keys[0], 'jwk'), []);
  const set = Keys.readKey(text({ keys: [pubJwk('RSA')] }), 'RS256');
  assert.deepStrictEqual(Keys.conversions(set.keys[0], set.source), []);
  assert.deepStrictEqual(Keys.conversions(null, 'pem'), []);
  // A private key never gets this far: it is refused when read.
  assert.throws(() => Keys.readKey(text(privJwk('RSA')), 'RS256'), /private/);
  assert.throws(() => Keys.readKey(PAIRS.RSA.privateKey.export({ type: 'pkcs8', format: 'pem' }), 'RS256'), /private/);
  // A JWK's converted PEM holds only the public key, whatever else the JWK had.
  const extra = Keys.readKey(text({ ...pubJwk('RSA'), kid: 'a', alg: 'RS256' }), 'RS256');
  assert.strictEqual(Keys.conversions(extra.keys[0], extra.source)[0].text, pubPemText('RSA'));
});
