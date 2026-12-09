// Encode mode's keys: private keys only here, generated keys and secrets,
// and the kid from a key's thumbprint. Keys are generated at run time.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { load } = require('./helpers.js');
const B64 = load('base64url.js');
const Keys = load('keys.js');
const Verify = load('verify.js');

const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const ed = crypto.generateKeyPairSync('ed25519');
const pem = (k) => k.privateKey.export({ type: 'pkcs8', format: 'pem' });
const jwk = (k) => JSON.stringify(k.privateKey.export({ format: 'jwk' }));

test('private keys are refused in Decode, but accepted in Encode', () => {
  for (const [pair, alg] of [[rsa, 'RS256'], [ec, 'ES256'], [ed, 'EdDSA']]) {
    for (const text of [pem(pair), jwk(pair)]) {
      assert.throws(() => Keys.readKey(text, alg), (e) => e instanceof B64.UserError && /private/.test(e.message), alg);
      assert.ok(Keys.readPrivateKey(text, alg).info, alg);
    }
  }
  assert.deepStrictEqual(Keys.readPrivateKey(pem(rsa), 'PS384').info, { type: 'RSA', bits: 2048 });
  assert.deepStrictEqual(Keys.readPrivateKey(jwk(ec), 'ES256').info, { type: 'EC', curve: 'P-256' });
});

test('readPrivateKey explains public keys, other formats and mismatches', () => {
  const r = (text, alg) => { try { Keys.readPrivateKey(text, alg); return 'ok'; } catch (e) { return e.message; } };
  assert.strictEqual(r('', 'RS256'), 'Paste a private key, or generate a key pair.');
  assert.strictEqual(r(rsa.publicKey.export({ type: 'spki', format: 'pem' }), 'RS256'), 'That is a public key. Signing needs the private key ("BEGIN PRIVATE KEY").');
  assert.strictEqual(r(JSON.stringify(rsa.publicKey.export({ format: 'jwk' })), 'RS256'), 'That JWK is a public key. Signing needs the private key, which has a "d" field.');
  assert.match(r(rsa.privateKey.export({ type: 'pkcs1', format: 'pem' }), 'RS256'), /^This is an older private key format\. Convert it to PKCS#8/);
  assert.match(r(ec.privateKey.export({ type: 'sec1', format: 'pem' }), 'ES256'), /^This is an older private key format/);
  assert.match(r(rsa.privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'x' }), 'RS256'), /protected with a password/);
  assert.strictEqual(r(pem(ec), 'RS256'), 'This is an EC key, but RS256 needs an RSA key.');
  assert.strictEqual(r(pem(rsa), 'ES256'), 'This is an RSA key, but ES256 needs an EC key on P-256.');
  assert.strictEqual(r(pem(ec), 'ES384'), 'This key is on curve P-256, but ES384 needs P-384.');
  assert.strictEqual(r(pem(ed), 'ES256'), 'This is an Ed25519 key, but ES256 needs an EC key on P-256.');
  assert.strictEqual(r(JSON.stringify({ ...ec.privateKey.export({ format: 'jwk' }), alg: 'ES384' }), 'ES256'), 'This key is marked for "ES384" (its "alg"), but you chose ES256.');
  assert.strictEqual(r(JSON.stringify({ ...ec.privateKey.export({ format: 'jwk' }), key_ops: ['verify'] }), 'ES256'), 'This key\'s "key_ops" don\'t include "sign".');
  assert.strictEqual(r('{"keys":[]}', 'RS256'), 'A JWK must be a JSON object with a "kty" field.');
  assert.strictEqual(r('{"kty":"RSA","keys":[]}', 'RS256'), 'That is a key set. Paste one private JWK to sign with.');
  assert.strictEqual(r('-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----', 'RS256'), 'The private key could not be read. Check that it was copied completely.');
  assert.strictEqual(r('just text', 'RS256'), 'Paste a private key that starts with "-----BEGIN PRIVATE KEY-----", or a private JWK.');
});

test('signingNeeds: what each algorithm signs with', () => {
  assert.deepStrictEqual(Keys.signingNeeds('HS512'), { kind: 'secret' });
  assert.deepStrictEqual(Keys.signingNeeds('PS256'), { kind: 'RSA' });
  assert.deepStrictEqual(Keys.signingNeeds('ES512'), { kind: 'EC', curve: 'P-521' });
  assert.deepStrictEqual(Keys.signingNeeds('EdDSA'), { kind: 'OKP', curve: 'Ed25519' });
  assert.deepStrictEqual(Keys.signingNeeds('none'), { kind: 'none' });
  assert.strictEqual(Keys.signingNeeds('ES256K'), null);
});

test('generated secrets have as many bytes as the hash, and differ each time', () => {
  for (const [alg, n] of [['HS256', 32], ['HS384', 48], ['HS512', 64]]) {
    const s = Verify.generateSecret(alg);
    assert.strictEqual(B64.toBytes(s).length, n, alg);
    assert.notStrictEqual(s, Verify.generateSecret(alg));
  }
});

test('uuid gives version 4 UUIDs', () => {
  const ids = new Set(Array.from({ length: 50 }, () => Verify.uuid()));
  assert.strictEqual(ids.size, 50);
  for (const id of ids) assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
});

test('generated key pairs: private as PKCS#8 and JWK, public as PEM and JWK, the kid is the thumbprint', async () => {
  for (const [alg, info] of [['RS256', { type: 'RSA', bits: 2048 }], ['ES384', { type: 'EC', curve: 'P-384' }], ['EdDSA', { type: 'OKP', curve: 'Ed25519' }]]) {
    const kp = await Verify.generateKeyPair(alg);
    assert.match(kp.privatePem, /^-----BEGIN PRIVATE KEY-----\n/);
    assert.match(kp.publicPem, /^-----BEGIN PUBLIC KEY-----\n/);
    assert.deepStrictEqual(Keys.readPrivateKey(kp.privatePem, alg).info, info, alg);
    assert.deepStrictEqual(Keys.readPrivateKey(JSON.stringify(kp.privateJwk), alg).info.type, info.type);
    assert.ok('d' in kp.privateJwk && !('d' in kp.publicJwk));
    assert.deepStrictEqual(Keys.spkiToJwk(Keys.pemToDer(kp.publicPem)), kp.publicJwk);
    // The public key comes from either private form, and its thumbprint matches Node's own computation.
    const fromPem = await Verify.publicJwkOf(Keys.readPrivateKey(kp.privatePem, alg), alg);
    assert.deepStrictEqual(fromPem, kp.publicJwk);
    const members = Object.keys(kp.publicJwk).sort();
    const expected = crypto.createHash('sha256').update(JSON.stringify(Object.fromEntries(members.map((m) => [m, kp.publicJwk[m]])))).digest('base64url');
    assert.strictEqual(await Verify.thumbprint(kp.publicJwk), expected);
  }
});

test('signing keeps the header and payload bytes exactly as given', async () => {
  const secret = crypto.randomBytes(32);
  const header = '{"alg":"HS256","kid":"\\u00e9"}';
  const payload = '{"big":12345678901234567890,"n":1.50}';
  const token = await Verify.sign(header, payload, 'HS256', { secret });
  const [h, p, s] = token.split('.');
  assert.strictEqual(Buffer.from(h, 'base64url').toString(), header);
  assert.strictEqual(Buffer.from(p, 'base64url').toString(), payload);
  assert.strictEqual(s, crypto.createHmac('sha256', secret).update(h + '.' + p).digest('base64url'));
  assert.strictEqual(await Verify.sign(header, payload, 'none', null), h + '.' + p + '.');
  await assert.rejects(Verify.sign(header, payload, 'RS256', { pkcs8: Uint8Array.of(1, 2, 3) }), /can't be used to sign with RS256/);
});
