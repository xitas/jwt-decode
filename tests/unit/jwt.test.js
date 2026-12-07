'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load, fixtures, baseline, byName } = require('./helpers.js');
const Jwt = load('jwt.js');

test('decodes header and payload, and keeps the parts', () => {
  const c = byName('hs256 valid');
  const d = Jwt.decode(c.token);
  assert.deepStrictEqual(d.header, { alg: 'HS256', typ: 'JWT' });
  assert.strictEqual(d.payload.sub, 'user_1234');
  assert.deepStrictEqual(d.parts, c.token.split('.'));
  assert.strictEqual(d.token, c.token);
});

test('removes a Bearer prefix and line breaks', () => {
  const clean = byName('hs256 valid').token;
  assert.strictEqual(Jwt.decode(byName('bearer prefix').token).token, clean);
  assert.strictEqual(Jwt.decode(byName('split over lines').token).token, clean);
  assert.strictEqual(Jwt.decode('BEARER\t' + clean).token, clean);
});

test('every fixture gives the error or success the page showed', () => {
  for (const c of fixtures.cases) {
    const d = Jwt.decode(c.token);
    const shown = baseline[c.name].status;
    if (shown.state === 'empty') assert.deepStrictEqual(d, { empty: true }, c.name);
    else if (shown.state === 'invalid') assert.deepStrictEqual(d, { error: shown.msg }, c.name);
    else assert.ok(d.header && d.payload, c.name);
  }
});

test('explains each kind of malformed token', () => {
  const e = (t) => Jwt.decode(t).error;
  const h = Buffer.from('{"alg":"HS256"}').toString('base64url');
  const p = Buffer.from('{"sub":"x"}').toString('base64url');
  assert.match(e('a.b.c.d.e'), /encrypted token \(JWE\)/);
  assert.strictEqual(e('abc'), 'A JWT has 3 parts separated by dots, but this has 1.');
  assert.strictEqual(e('a.b.c.d'), 'A JWT has 3 parts separated by dots, but this has 4.');
  assert.strictEqual(e('!!.' + p + '.'), 'The header is not valid Base64URL text.');
  assert.strictEqual(e(h + '.' + Buffer.from([0xff, 0xfe]).toString('base64url') + '.'), 'The payload is not valid Base64URL text.');
  assert.strictEqual(e(Buffer.from('"str"').toString('base64url') + '.' + p + '.'), 'The header must be a JSON object.');
  assert.strictEqual(e(h + '.' + Buffer.from('null').toString('base64url') + '.'), 'The payload must be a JSON object of claims.');
  assert.strictEqual(e(h + '.' + Buffer.from('{').toString('base64url') + '.'), 'The payload decodes to text that is not valid JSON.');
  assert.strictEqual(e(h + '.' + p + '.a=b'), 'The signature is not valid Base64URL text.');
  assert.deepStrictEqual(Jwt.decode(''), { empty: true });
  // Current behaviour: the input is trimmed before the prefix is removed,
  // so a bare "Bearer " is read as a one-part token.
  assert.strictEqual(e('Bearer '), 'A JWT has 3 parts separated by dots, but this has 1.');
});

test('isObject accepts only plain objects', () => {
  assert.ok(Jwt.isObject({}));
  for (const v of [null, [], 'x', 1, true, undefined]) assert.ok(!Jwt.isObject(v), String(v));
});
