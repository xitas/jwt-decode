'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { load, baseline, byName } = require('./helpers.js');
const B64 = load('base64url.js');
const Keys = load('keys.js');

test('reads an SPKI public key to its DER bytes', () => {
  const pem = byName('rs256 valid').key;
  const der = crypto.createPublicKey(pem).export({ type: 'spki', format: 'der' });
  assert.deepStrictEqual(Buffer.from(Keys.pemToDer(pem)), der);
  assert.deepStrictEqual(Buffer.from(Keys.pemToDer('junk before\n' + pem.replace(/\n/g, '\r\n') + 'after')), der);
});

test('rejects private keys, certificates, PKCS#1 and broken keys with the shown message', () => {
  for (const name of ['private key', 'certificate', 'pkcs1 public key', 'not a pem key', 'broken pem body']) {
    assert.throws(() => Keys.pemToDer(byName(name).key), (e) => e instanceof B64.UserError && e.message === baseline[name].verify.text, name);
  }
  assert.throws(() => Keys.pemToDer('-----BEGIN EC PRIVATE KEY-----'), /private key/);
});

test('supported algorithms and curves', () => {
  for (const a of ['HS256', 'RS384', 'PS512', 'ES256']) assert.ok(Keys.ALG.test(a), a);
  for (const a of ['none', 'EdDSA', 'ES256K', 'HS1024', 'hs256', 'RS256 ']) assert.ok(!Keys.ALG.test(a), a);
  assert.deepStrictEqual(Keys.CURVES, { 256: 'P-256', 384: 'P-384', 512: 'P-521' });
});
