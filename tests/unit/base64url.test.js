'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load } = require('./helpers.js');
const B64 = load('base64url.js');

test('round-trips bytes, without padding and with URL-safe characters', () => {
  for (let n = 0; n < 40; n++) {
    const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 97 + n * 31) & 255);
    const s = B64.fromBytes(bytes);
    assert.strictEqual(s, Buffer.from(bytes).toString('base64url'));
    assert.deepStrictEqual(B64.toBytes(s), bytes);
  }
  assert.strictEqual(B64.fromBytes(Uint8Array.of(0xfb, 0xff)), '-_8');
});

test('rejects text that is not Base64URL with a UserError', () => {
  for (const bad of ['a', 'abcde', 'ab+c', 'ab/c', 'ab=c', 'abc==', ' ab', 'é']) {
    assert.throws(() => B64.toBytes(bad), B64.UserError, bad);
  }
  assert.ok(new B64.UserError('x') instanceof Error);
  assert.deepStrictEqual(B64.toBytes(''), new Uint8Array(0));
});
