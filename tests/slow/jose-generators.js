// An independent check of Encode mode with jose: tokens the app makes verify
// in jose, and tokens jose makes verify in the app. Shared by the slow suite
// (every algorithm, every key form) and the unit suite (one per family).
'use strict';

const assert = require('node:assert');
const crypto = require('crypto');
const jose = require('jose');
const { load } = require('../unit/helpers.js');
const Jwt = load('jwt.js');
const Keys = load('keys.js');
const Verify = load('verify.js');
const Encode = load('encode.js');

const ALGS = ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'];
const B64 = (b) => Buffer.from(b).toString('base64url');

/* The payload, with a number too large for JSON.parse to keep exactly, typed with spaces. */
const PAYLOAD = '{\n  "sub": "user-1",\n  "big": 12345678901234567890,\n  "ratio": 1.50,\n  "exp": 4102444800\n}';

/*
 * One algorithm in both directions. keyForm is how the private key is given
 * to the app ("pem" or "jwk"); for HS, the secret's encoding ("text",
 * "base64" or "hex"). Returns the number of checks made.
 */
async function roundTrip(alg, keyForm) {
  const header = Encode.compact('{ "alg": "' + alg + '", "typ": "JWT" }');
  const payload = Encode.compact(PAYLOAD);
  let checks = 0;

  if (alg.startsWith('HS')) {
    const bytes = crypto.randomBytes(Number(alg.slice(2)) / 8);
    const text = keyForm === 'hex' ? bytes.toString('hex') : keyForm === 'base64' ? bytes.toString('base64') : B64(bytes).slice(0, 40);
    const secret = Keys.secretBytes(text, keyForm === 'hex' || keyForm === 'base64' ? keyForm : 'text');
    // The app signs; jose verifies.
    const token = await Verify.sign(header, payload, alg, { secret });
    const { protectedHeader } = await jose.compactVerify(token, secret);
    assert.strictEqual(protectedHeader.alg, alg);
    // The payload bytes are exactly the compact text: the large number is kept.
    assert.strictEqual(Buffer.from(token.split('.')[1], 'base64url').toString(), payload);
    // jose signs; the app verifies.
    const fromJose = await new jose.SignJWT({ sub: 'x' }).setProtectedHeader({ alg }).sign(secret);
    assert.strictEqual(await Verify.checkSignature(Jwt.decode(fromJose), text, keyForm === 'hex' || keyForm === 'base64' ? keyForm : 'text'), true, alg);
    return checks + 3;
  }

  // A key pair made by the app.
  const kp = await Verify.generateKeyPair(alg);
  const privateText = keyForm === 'jwk' ? JSON.stringify(kp.privateJwk) : kp.privatePem;
  const token = await Verify.sign(header, payload, alg, Keys.readPrivateKey(privateText, alg));
  for (const pub of [await jose.importSPKI(kp.publicPem, alg), await jose.importJWK(kp.publicJwk, alg)]) {
    const { protectedHeader } = await jose.compactVerify(token, pub);
    assert.strictEqual(protectedHeader.alg, alg);
    checks++;
  }
  assert.strictEqual(Buffer.from(token.split('.')[1], 'base64url').toString(), payload);
  // The app's own public key and thumbprint agree with jose's.
  const pubJwk = await Verify.publicJwkOf(Keys.readPrivateKey(privateText, alg), alg);
  assert.deepStrictEqual(pubJwk, kp.publicJwk);
  assert.strictEqual(await Verify.thumbprint(pubJwk), await jose.calculateJwkThumbprint(kp.publicJwk, 'sha256'));
  checks += 2;

  // A key pair made by jose: jose signs, the app verifies with PEM and JWK.
  const opts = alg === 'EdDSA' ? { crv: 'Ed25519', extractable: true } : { extractable: true };
  const j = await jose.generateKeyPair(alg, opts);
  const fromJose = await new jose.SignJWT({ sub: 'x' }).setProtectedHeader({ alg }).sign(j.privateKey);
  const d = Jwt.decode(fromJose);
  assert.strictEqual(await Verify.checkSignature(d, await jose.exportSPKI(j.publicKey)), true, alg + ' PEM');
  assert.strictEqual(await Verify.checkSignature(d, JSON.stringify(await jose.exportJWK(j.publicKey))), true, alg + ' JWK');
  // The app signs with jose's private key, too.
  const pkcs8 = await jose.exportPKCS8(j.privateKey);
  const again = await Verify.sign(header, payload, alg, Keys.readPrivateKey(pkcs8, alg));
  await jose.compactVerify(again, j.publicKey);
  return checks + 3;
}

/* Tokens with alg none: the app makes them, and jose reads them as unsecured JWTs. */
async function unsecured() {
  const token = await Verify.sign(Encode.compact('{"alg": "none"}'), Encode.compact(PAYLOAD), 'none', null);
  assert.ok(token.endsWith('.'));
  const { payload } = jose.UnsecuredJWT.decode(token);
  assert.strictEqual(payload.sub, 'user-1');
  return 1;
}

module.exports = { ALGS, roundTrip, unsecured };
