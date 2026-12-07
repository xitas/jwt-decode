'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load } = require('./helpers.js');
const B64 = load('base64url.js');

const ALL_BYTES = Uint8Array.from({ length: 256 }, (_, i) => i);

test('round-trips every byte value and every length up to 64', () => {
  assert.deepStrictEqual(B64.toBytes(B64.fromBytes(ALL_BYTES)), ALL_BYTES);
  for (let n = 0; n <= 64; n++) {
    const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 97 + n * 31) & 255);
    const s = B64.fromBytes(bytes);
    assert.strictEqual(s, Buffer.from(bytes).toString('base64url'), 'length ' + n);
    assert.deepStrictEqual(B64.toBytes(s), bytes, 'length ' + n);
  }
});

test('writes the URL alphabet, never + / or padding', () => {
  const s = B64.fromBytes(ALL_BYTES);
  assert.match(s, /^[A-Za-z0-9_-]+$/);
  assert.strictEqual(B64.fromBytes(Uint8Array.of(0xfb, 0xff)), '-_8');
  assert.strictEqual(B64.fromBytes(Uint8Array.of(0xfb, 0xff, 0xbf)), '-_-_');
  assert.strictEqual(B64.fromBytes(new Uint8Array(0)), '');
});

test('reads the URL alphabet and rejects the standard one', () => {
  assert.deepStrictEqual(B64.toBytes('-_-_'), Uint8Array.of(0xfb, 0xff, 0xbf));
  assert.throws(() => B64.toBytes('+/+/'), B64.UserError);
  assert.throws(() => B64.toBytes('ab+c'), B64.UserError);
  assert.throws(() => B64.toBytes('ab/c'), B64.UserError);
});

test('rejects padding', () => {
  for (const s of ['YQ==', 'YWI=', 'YQ=', '=', 'ab=c']) assert.throws(() => B64.toBytes(s), B64.UserError, s);
  assert.deepStrictEqual(B64.toBytes('YQ'), Uint8Array.of(0x61));
  assert.deepStrictEqual(B64.toBytes('YWI'), Uint8Array.of(0x61, 0x62));
});

test('length mod 4: 0, 2 and 3 are valid, 1 never is', () => {
  for (let len = 0; len <= 13; len++) {
    const s = 'A'.repeat(len);
    if (len % 4 === 1) assert.throws(() => B64.toBytes(s), B64.UserError, 'length ' + len);
    else assert.strictEqual(B64.toBytes(s).length, Math.floor(len * 3 / 4), 'length ' + len);
  }
});

test('rejects whitespace, dots and non-ASCII characters', () => {
  for (const s of [' abc', 'abc ', 'ab\ncd', 'ab.c', 'é', 'abc\u0000', '日本']) {
    assert.throws(() => B64.toBytes(s), (e) => e instanceof B64.UserError && e.message === 'not valid Base64URL', JSON.stringify(s));
  }
});

test('anyToBytes reads standard Base64 and Base64URL, padded or not', () => {
  const bytes = ALL_BYTES.slice(0, 200);
  for (let n = 0; n <= 20; n++) {
    const b = bytes.slice(0, n);
    for (const s of [Buffer.from(b).toString('base64'), Buffer.from(b).toString('base64url'), Buffer.from(b).toString('base64').replace(/=+$/, '')]) {
      assert.deepStrictEqual(B64.anyToBytes(s), b, s);
    }
  }
  assert.deepStrictEqual(B64.anyToBytes(' YWJj\nZGVm '), new TextEncoder().encode('abcdef'));
});

test('anyToBytes rejects wrong padding, a length of 4n+1 and other characters', () => {
  for (const s of ['YQ=', 'YQ===', 'YWI==', 'YWJj=', '=', 'Y', 'abcde', 'ab!c', 'ab=c', 'é']) {
    assert.throws(() => B64.anyToBytes(s), B64.UserError, s);
  }
});

test('UserError is an Error', () => {
  const e = new B64.UserError('shown to the user');
  assert.ok(e instanceof Error);
  assert.strictEqual(e.message, 'shown to the user');
});
