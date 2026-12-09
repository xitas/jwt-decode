// Nested tokens: a token inside a claim, or as the payload (cty "JWT").
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { load } = require('./helpers.js');
const { jwt } = require('../fixtures/cases.js');
const Jwt = load('jwt.js');
const Checks = load('checks.js');

const enc = (s) => Buffer.from(s).toString('base64url');
const SECRET = 'k'.repeat(32);
const inner = jwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'inner', exp: 2e9 }, SECRET);

/* A token whose payload is the given text, as written, with header cty "JWT". */
function ctyToken(text, header = { alg: 'HS256', cty: 'JWT' }) {
  const input = enc(JSON.stringify(header)) + '.' + enc(text);
  return input + '.' + crypto.createHmac('sha256', SECRET).update(input).digest('base64url');
}

test('looksLikeToken: real tokens, signed and encrypted', () => {
  assert.ok(Jwt.looksLikeToken(inner));
  assert.ok(Jwt.looksLikeToken('  ' + inner + '\n'));
  assert.ok(Jwt.looksLikeToken(enc('{"alg":"none"}') + '.' + enc('{}') + '.'), 'unsigned');
  assert.ok(Jwt.looksLikeToken(enc('{"alg":"RSA-OAEP","enc":"A256GCM"}') + '.a.b.c.d'), 'JWE');
});

test('looksLikeToken: values that only look like tokens', () => {
  for (const v of ['1.2.3', 'a.b.c', 'www.example.com', 'v1.2.3-beta', 'abc.def.ghi', enc('{"typ":"JWT"}') + '.e30.', enc('[1]') + '.e30.', enc('"x"') + '.e30.',
    enc('{"alg":5}') + '.e30.', enc('{"alg":"HS256"}') + '.e30', enc('{"alg":"HS256"}') + '.e30.a.b', enc('{"alg":"HS256"}') + '.e30.a+b', 'x'.repeat(100), '', null, 42, { alg: 'x' }]) {
    assert.strictEqual(Jwt.looksLikeToken(v), false, JSON.stringify(v));
  }
  // Bytes that aren't UTF-8 in the header.
  assert.strictEqual(Jwt.looksLikeToken(Buffer.from([0xff, 0xfe]).toString('base64url') + '.e30.'), false);
});

test('nestedTokens: top-level claims holding a token, by name', () => {
  const d = Jwt.decode(jwt({ alg: 'HS256' }, { sub: 'x', id_token: inner, access_token: ' ' + inner + ' ', version: '1.2.3', nested: { id_token: inner } }, SECRET));
  assert.deepStrictEqual(Jwt.nestedTokens(d), [{ label: 'id_token', token: inner }, { label: 'access_token', token: inner }]);
  assert.deepStrictEqual(Jwt.nestedTokens(Jwt.decode(inner)), []);
});

test('cty "JWT": the payload is the inner token', () => {
  const d = Jwt.decode(ctyToken(inner));
  assert.strictEqual(d.innerToken, inner);
  assert.deepStrictEqual(d.payload, {});
  assert.deepStrictEqual(Jwt.nestedTokens(d), [{ label: 'payload', token: inner }]);
  assert.strictEqual(Jwt.decode(ctyToken(inner, { alg: 'HS256', cty: 'jwt' })).innerToken, inner, 'cty is case-insensitive');
  // No missing-exp warning about the outer payload, which is a token, not claims.
  assert.ok(!Checks.findings(d, {}).some((f) => f.id === 'no-exp'));
  // cty "JWT" with an ordinary JSON payload is read as claims.
  assert.deepStrictEqual(Jwt.decode(ctyToken('{"sub":"x"}')).payload, { sub: 'x' });
  // Text that only looks like a token is not taken as one.
  assert.strictEqual(Jwt.decode(ctyToken('a.b.c')).error, 'The payload decodes to text that is not valid JSON.');
});

test('the 5-level limit', () => {
  assert.strictEqual(Jwt.MAX_DEPTH, 5);
  // Six tokens, each inside the next.
  let t = inner;
  for (let i = 0; i < 6; i++) t = jwt({ alg: 'HS256' }, { level: i, inner: t }, SECRET);
  let depth = 0;
  for (let d = Jwt.decode(t); Jwt.nestedTokens(d).length; d = Jwt.decode(Jwt.nestedTokens(d)[0].token)) depth++;
  assert.strictEqual(depth, 6, 'detection itself goes all the way down');
  // The page opens at most 5 levels: from the pasted token (depth 0) down to depth 5.
  assert.deepStrictEqual([0, 1, 2, 3, 4, 5, 6].map(Jwt.canOpenAt), [true, true, true, true, true, false, false]);
});
