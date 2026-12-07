// Known bugs, recorded as todo tests. Each test states the correct behaviour,
// so it fails today; node --test reports it as a todo without failing the run.
// When a bug is fixed, remove the `todo` option so the test guards the fix.
// Bugs that need a real page are in tests/browser/known-bugs.spec.js.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load } = require('./helpers.js');
const { jwt } = require('../fixtures/cases.js');
const Jwt = load('jwt.js');
const Checks = load('checks.js');
const Claims = load('claims.js');
const Verify = load('verify.js');

const enc = (s) => Buffer.from(s).toString('base64url');
const NOW = Date.UTC(2026, 5, 1, 12, 0, 0);

test('a secret in standard Base64 (+, / or =) is accepted when "Base64URL encoded" is ticked',
  { todo: 'standard Base64 secrets are rejected as not valid Base64URL' }, async () => {
    // These bytes encode to a string with both + and / in standard Base64.
    const raw = Buffer.from([0xfb, 0xff, 0xbf, 0xfe, 0x01]);
    const standard = raw.toString('base64');
    assert.match(standard, /[+/=]/);
    const d = Jwt.decode(jwt({ alg: 'HS256' }, { sub: 'x' }, raw));
    assert.strictEqual(await Verify.checkSignature(d, standard, true), true);
  });

test('numbers above 2^53 keep all their digits',
  { todo: 'JSON.parse rounds them, so 12345678901234567890 shows as 12345678901234567000' }, () => {
    const d = Jwt.decode(enc('{"alg":"HS256"}') + '.' + enc('{"id":12345678901234567890}') + '.');
    assert.match(JSON.stringify(d.payload), /12345678901234567890/);
  });

test('duplicate keys in the header or payload are warned about',
  { todo: 'JSON.parse keeps the last value silently, so a second alg or exp goes unnoticed' }, () => {
    for (const [header, payload] of [
      ['{"alg":"HS256","alg":"none"}', '{"exp":1780000000}'],
      ['{"alg":"HS256"}', '{"exp":1780000000,"exp":1990000000}']
    ]) {
      const d = Jwt.decode(enc(header) + '.' + enc(payload) + '.');
      assert.ok(Checks.warnings(d).some((w) => /duplicate|more than once/i.test(w)), header + ' ' + payload);
    }
  });

test('just "Bearer" shows the empty state',
  { todo: 'the input is trimmed before the prefix is removed, so it reads as a one-part token' }, () => {
    for (const s of ['Bearer', 'Bearer ', ' bearer\n']) assert.deepStrictEqual(Jwt.decode(s), { empty: true }, JSON.stringify(s));
  });

test('relative times round down, so they never sound later than they are',
  { todo: 'Math.round makes 2.5 hours "in 3 hours" and 59 minutes 59 seconds "in 60 minutes"' }, () => {
    const r = (sec) => Claims.relative(NOW + sec * 1000, NOW);
    assert.strictEqual(r(2.5 * 3600), 'in 2 hours');
    assert.strictEqual(r(3599), 'in 59 minutes');
    assert.strictEqual(r(59.6), 'in 59 seconds');
    assert.strictEqual(r(-(23.6 * 3600)), '23 hours ago');
  });

test('a signature whose length is 1 more than a multiple of 4 is rejected when decoding',
  { todo: 'decode only checks the characters; the page then throws while counting its bytes' }, () => {
    const d = Jwt.decode(enc('{"alg":"HS256"}') + '.' + enc('{"sub":"x"}') + '.abcde');
    assert.strictEqual(d.error, 'The signature is not valid Base64URL text.');
  });

test('text that is not UTF-8 is reported as such, not as bad Base64URL',
  { todo: 'a UTF-8 decoding failure gives the "not valid Base64URL text" message' }, () => {
    const badUtf8 = Buffer.from([0x7b, 0xff, 0xfe, 0x7d]).toString('base64url');
    assert.match(Jwt.decode(badUtf8 + '.' + enc('{}') + '.').error, /UTF-8/);
  });

test('a quick check that the todo inputs really are what they claim', () => {
  assert.strictEqual(Buffer.from([0xfb, 0xff, 0xbf, 0xfe, 0x01]).toString('base64'), '+/+//gE=');
  assert.ok(12345678901234567890 > Number.MAX_SAFE_INTEGER);
});
