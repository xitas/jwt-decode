'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load, fixtures, baseline, byName } = require('./helpers.js');
const Jwt = load('jwt.js');

const enc = (s) => Buffer.from(s).toString('base64url');
const H = enc('{"alg":"HS256"}');
const P = enc('{"sub":"x"}');
const error = (t) => Jwt.decode(t).error;

test('decodes header and payload, and keeps the parts', () => {
  const c = byName('hs256 valid');
  const d = Jwt.decode(c.token);
  assert.deepStrictEqual(d.header, { alg: 'HS256', typ: 'JWT' });
  assert.strictEqual(d.payload.sub, 'user_1234');
  assert.deepStrictEqual(d.parts, c.token.split('.'));
  assert.strictEqual(d.token, c.token);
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

test('part count errors, and five parts are recognised as JWE', () => {
  assert.strictEqual(error('abc'), 'A JWT has 3 parts separated by dots, but this has 1.');
  assert.strictEqual(error(H + '.' + P), 'A JWT has 3 parts separated by dots, but this has 2.');
  assert.strictEqual(error('a.b.c.d'), 'A JWT has 3 parts separated by dots, but this has 4.');
  assert.strictEqual(error('a.b.c.d.e.f'), 'A JWT has 3 parts separated by dots, but this has 6.');
  // Five parts are an encrypted token: its header is read (see jwe.test.js).
  assert.strictEqual(Jwt.decode(byName('jwe five parts').token).jwe, true);
  assert.strictEqual(error('....'), "The encrypted token's header decodes to text that is not valid JSON.");
});

test('bad Base64URL in the header or payload', () => {
  assert.strictEqual(error('!!.' + P + '.'), 'The header is not valid Base64URL text.');
  assert.strictEqual(error('a.' + P + '.'), 'The header is not valid Base64URL text.');
  assert.strictEqual(error(H + '.ab+c.'), 'The payload is not valid Base64URL text.');
  assert.strictEqual(error(H + '.' + P + '=.'), 'The payload is not valid Base64URL text.');
});

test('bytes that are not UTF-8 get their own message', () => {
  for (const bytes of [[0x7b, 0xff, 0xfe, 0x7d], [0x7b, 0xc3, 0x7d], [0x7b, 0xed, 0xa0, 0x80, 0x7d]]) {
    const bad = Buffer.from(bytes).toString('base64url');
    assert.strictEqual(error(bad + '.' + P + '.'), "The header decodes to bytes that aren't valid UTF-8 text.", bad);
    assert.strictEqual(error(H + '.' + bad + '.'), "The payload decodes to bytes that aren't valid UTF-8 text.", bad);
  }
});

test('invalid JSON', () => {
  for (const json of ['{', '{"a":1,}', "{'a':1}", 'undefined', '']) {
    assert.strictEqual(error(enc(json) + '.' + P + '.'), 'The header decodes to text that is not valid JSON.', json);
    assert.strictEqual(error(H + '.' + enc(json) + '.'), 'The payload decodes to text that is not valid JSON.', json);
  }
});

test('a header or payload that is not an object', () => {
  for (const json of ['"str"', '[]', '[{}]', 'null', '42', 'true']) {
    assert.strictEqual(error(enc(json) + '.' + P + '.'), 'The header must be a JSON object.', json);
    assert.strictEqual(error(H + '.' + enc(json) + '.'), 'The payload must be a JSON object of claims.', json);
  }
});

test('the header is checked before the payload', () => {
  assert.strictEqual(error('!!.!!.'), 'The header is not valid Base64URL text.');
  assert.strictEqual(error(enc('[]') + '.!!.'), 'The header must be a JSON object.');
});

test('bad signature characters, while an empty signature is allowed', () => {
  for (const sig of ['ab+c', 'ab/c', 'abc=', 'é']) {
    assert.strictEqual(error(H + '.' + P + '.' + sig), 'The signature is not valid Base64URL text.', sig);
  }
  const d = Jwt.decode(H + '.' + P + '.');
  assert.deepStrictEqual(d.parts, [H, P, '']);
});

test('a signature of length 4n+1 is rejected, other lengths are not', () => {
  for (const sig of ['a', 'abcde', 'abcdefghi']) assert.strictEqual(error(H + '.' + P + '.' + sig), 'The signature is not valid Base64URL text.', sig);
  for (const sig of ['ab', 'abc', 'abcd', 'abcdef']) assert.strictEqual(error(H + '.' + P + '.' + sig), undefined, sig);
});

test('a Bearer prefix is removed in any case, with any whitespace after it', () => {
  const clean = byName('hs256 valid').token;
  for (const prefix of ['Bearer ', 'bearer ', 'BEARER\t', 'Bearer   ', '  Bearer \n', 'bEaReR\r\n']) {
    assert.strictEqual(Jwt.decode(prefix + clean).token, clean, JSON.stringify(prefix));
  }
  assert.strictEqual(Jwt.decode(byName('bearer prefix').token).token, clean);
  // Only a leading prefix is removed: anywhere else the word is token text.
  assert.strictEqual(Jwt.decode(clean + ' Bearer x').parts[2], clean.split('.')[2] + 'Bearerx');
  assert.match(error('Token ' + clean), /^The header /);
});

test('whitespace and line breaks anywhere are removed', () => {
  const clean = byName('hs256 valid').token;
  assert.strictEqual(Jwt.decode(byName('split over lines').token).token, clean);
  const spaced = clean.split('').join(' \t\r\n'.charAt(clean.length % 4));
  assert.strictEqual(Jwt.decode(spaced).token, clean);
  assert.strictEqual(Jwt.decode('\n\n' + clean + '\r\n').token, clean);
});

test('empty and whitespace-only input is empty, not an error', () => {
  for (const s of ['', ' ', '\n\t\r ', ' ']) assert.deepStrictEqual(Jwt.decode(s), { empty: true }, JSON.stringify(s));
});

test('just "Bearer" is empty too, but a word that starts with it is not a prefix', () => {
  for (const s of ['Bearer', 'Bearer ', ' bearer\n', 'BEARER\t']) assert.deepStrictEqual(Jwt.decode(s), { empty: true }, JSON.stringify(s));
  assert.strictEqual(Jwt.decode('Bearerx').error, 'A JWT has 3 parts separated by dots, but this has 1.');
});

test('parsePart and isObject', () => {
  assert.deepStrictEqual(Jwt.parsePart(enc('{"a":[1]}'), 'header'), { a: [1] });
  assert.throws(() => Jwt.parsePart('!', 'thing'), { message: 'The thing is not valid Base64URL text.' });
  assert.ok(Jwt.isObject({}));
  for (const v of [null, [], 'x', 1, true, undefined]) assert.ok(!Jwt.isObject(v), String(v));
});
