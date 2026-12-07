// Node has the same Web Crypto API as browsers, so the checks run here too.
// The browser tests cover Web Crypto in Chromium and Firefox.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load, fixtures, baseline } = require('./helpers.js');
const B64 = load('base64url.js');
const Jwt = load('jwt.js');
const Verify = load('verify.js');

const OK = 'Signature verified. The token was signed with this key and has not been changed.';
const BAD = 'Invalid signature. The key does not match, or the token was changed.';

async function result(d, key, b64) {
  try { return (await Verify.checkSignature(d, key, b64)) ? OK : BAD; } catch (e) { return e instanceof B64.UserError ? e.message : 'unexpected: ' + e; }
}

test('every fixture with a key gives the result the page showed', async () => {
  for (const c of fixtures.cases) {
    const d = Jwt.decode(c.token);
    if (!d.header || !(c.key || '').trim()) continue;
    assert.strictEqual(await result(d, c.key, !!c.b64), baseline[c.name].verify.text, c.name);
  }
});

test('explains tokens it cannot check', async () => {
  const d = (alg, sig) => ({ header: { alg }, parts: ['a', 'b', sig] });
  assert.match(await result(d(undefined, 'c2ln'), 'k'), /not supported for alg "undefined"/);
  assert.strictEqual(await result(d('HS256', ''), 'k'), 'This token has no signature to check.');
  assert.strictEqual(await result(d('HS256', 'a'), 'k'), 'The signature is not valid Base64URL text.');
});

test('the sample token is signed with the sample secret and valid for an hour', async () => {
  const d = Jwt.decode(await Verify.makeSample());
  assert.strictEqual(d.header.alg, 'HS256');
  assert.strictEqual(d.payload.exp - d.payload.iat, 3600);
  assert.ok(await Verify.checkSignature(d, Verify.SAMPLE_SECRET, false));
  assert.ok(!(await Verify.checkSignature(d, Verify.SAMPLE_SECRET + 'x', false)));
});
