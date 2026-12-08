// EdDSA: Ed25519 signatures where Web Crypto supports them, and a clear
// message where it doesn't or for Ed448. Keys are generated here.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const vm = require('vm');
const { JS, load } = require('./helpers.js');
const { makeCertificate } = require('../fixtures/x509.js');
const B64 = load('base64url.js');
const Jwt = load('jwt.js');
const Keys = load('keys.js');
const Verify = load('verify.js');

const ed = crypto.generateKeyPairSync('ed25519');
const ed448 = crypto.generateKeyPairSync('ed448');
const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

/* A token signed with an EdDSA key (Ed25519 and Ed448 sign the message itself, no hash). */
function edToken(alg, pair, payload = { sub: 'x' }) {
  const input = enc({ alg, typ: 'JWT' }) + '.' + enc(payload);
  return Jwt.decode(input + '.' + crypto.sign(null, Buffer.from(input), pair.privateKey).toString('base64url'));
}
const pem = (pair) => pair.publicKey.export({ type: 'spki', format: 'pem' });
const jwk = (pair) => JSON.stringify(pair.publicKey.export({ format: 'jwk' }));
const NO_EDDSA = "This browser can't check EdDSA signatures.";

test('Node\'s Web Crypto supports Ed25519, as current browsers do', async () => {
  assert.strictEqual(await Verify.ed25519Supported(), true);
});

test('EdDSA verifies with an Ed25519 key as PEM, JWK or certificate', async () => {
  const d = edToken('EdDSA', ed);
  for (const key of [pem(ed), jwk(ed), makeCertificate(ed).pem]) {
    assert.strictEqual(await Verify.checkSignature(d, key), true, key.slice(0, 30));
  }
  // The newer alg name "Ed25519" works the same way.
  assert.strictEqual(await Verify.checkSignature(edToken('Ed25519', ed), jwk(ed)), true);
});

test('EdDSA: the wrong key, a changed payload and an empty signature', async () => {
  const d = edToken('EdDSA', ed);
  assert.strictEqual(await Verify.checkSignature(d, pem(crypto.generateKeyPairSync('ed25519'))), false);
  const changed = Jwt.decode(d.parts[0] + '.' + enc({ sub: 'admin' }) + '.' + d.parts[2]);
  assert.strictEqual(await Verify.checkSignature(changed, pem(ed)), false);
  await assert.rejects(Verify.checkSignature(Jwt.decode(d.parts[0] + '.' + d.parts[1] + '.'), pem(ed)), { message: 'This token has no signature to check.' });
});

test('EdDSA with an RSA or EC key, or a JWK of the wrong type, is explained', async () => {
  const d = edToken('EdDSA', ed);
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  await assert.rejects(Verify.checkSignature(d, pem(rsa)), { message: 'This key cannot be used with EdDSA. EdDSA needs an Ed25519 public key.' });
  await assert.rejects(Verify.checkSignature(d, jwk(rsa)), { message: 'This is an RSA key, but EdDSA needs an OKP (Ed25519 or Ed448) key.' });
  // The fully specified alg must match the curve.
  await assert.rejects(Verify.checkSignature(edToken('Ed25519', ed), jwk(ed448)), { message: 'This key is on curve Ed448, but Ed25519 needs Ed25519.' });
  // A private OKP key is refused.
  await assert.rejects(Verify.checkSignature(d, JSON.stringify(ed.privateKey.export({ format: 'jwk' }))), /private fields \(d\)/);
});

test('Ed448 keys and the Ed448 alg get a clear message instead of failing', async () => {
  const d = edToken('EdDSA', ed448);
  await assert.rejects(Verify.checkSignature(d, pem(ed448)), { message: "This browser can't check EdDSA signatures made with Ed448 keys." });
  await assert.rejects(Verify.checkSignature(d, jwk(ed448)), { message: "This browser can't check EdDSA signatures made with Ed448 keys." });
  await assert.rejects(Verify.checkSignature(edToken('Ed448', ed448), pem(ed448)), { message: "This browser can't check EdDSA signatures made with Ed448 keys." });
});

test('a browser without Ed25519 in Web Crypto says so, and other algorithms still work', async () => {
  // Web Crypto with Ed25519 taken out, as in an older browser.
  const subtle = {
    importKey: (format, key, algorithm, ...rest) => (algorithm.name === 'Ed25519' ? Promise.reject(new Error('NotSupportedError')) : crypto.subtle.importKey(format, key, algorithm, ...rest)),
    verify: (...a) => crypto.subtle.verify(...a)
  };
  const ctx = vm.createContext({ atob, btoa, TextEncoder, TextDecoder, crypto: { subtle, getRandomValues: (a) => crypto.getRandomValues(a) } });
  for (const f of ['base64url.js', 'keys.js', 'verify.js']) vm.runInContext(fs.readFileSync(JS + '/' + f, 'utf8'), ctx);
  assert.strictEqual(await ctx.Verify.ed25519Supported(), false);
  await assert.rejects(ctx.Verify.checkSignature(edToken('EdDSA', ed), pem(ed)), { message: NO_EDDSA });
  const secret = crypto.randomBytes(32);
  const input = enc({ alg: 'HS256' }) + '.' + enc({ sub: 'x' });
  const hs = Jwt.decode(input + '.' + crypto.createHmac('sha256', secret).update(input).digest('base64url'));
  assert.strictEqual(await ctx.Verify.checkSignature(hs, secret.toString('hex'), 'hex'), true);
});

test('OKP JWKs convert to and from SPKI', () => {
  for (const pair of [ed, ed448]) {
    const der = new Uint8Array(pair.publicKey.export({ type: 'spki', format: 'der' }));
    assert.deepStrictEqual(Keys.jwkToSpki(pair.publicKey.export({ format: 'jwk' })), der);
    assert.deepStrictEqual(Keys.spkiToJwk(der), pair.publicKey.export({ format: 'jwk' }));
  }
  assert.throws(() => Keys.readJwk({ kty: 'OKP', crv: 'Ed25519', x: 'AAAA' }, 'EdDSA'), (e) => e instanceof B64.UserError && /should be 32 bytes for Ed25519/.test(e.message));
});
