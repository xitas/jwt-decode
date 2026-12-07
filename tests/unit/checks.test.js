'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load, fixtures, baseline } = require('./helpers.js');
const Jwt = load('jwt.js');
const Checks = load('checks.js');

const w = (header, payload) => Checks.warnings({ header, payload });
const OK = { exp: 1780000000 };

const NO_ALG = 'The header has no "alg" value, so the signing algorithm is unknown.';
const NONE = 'This token is unsecured: its algorithm is "none", so it has no signature. Never trust it for authentication.';
const NO_EXP = 'There is no "exp" claim, so this token never expires.';
const notNumber = (k, type) => 'The "' + k + '" claim should be a number of seconds, but it is ' + type + '.';
const millis = (k) => 'The "' + k + '" claim looks like milliseconds. JWT times are in seconds.';

test('every fixture gives the warnings the page showed', () => {
  for (const c of fixtures.cases) {
    const d = Jwt.decode(c.token);
    if (!d.header) continue;
    assert.deepStrictEqual(Checks.warnings(d), baseline[c.name].warnings, c.name);
  }
});

test('no warnings for a normal token', () => {
  assert.deepStrictEqual(w({ alg: 'HS256' }, { exp: 1780000000, nbf: 1770000000, iat: 1770000000 }), []);
});

test('missing or non-string alg', () => {
  for (const header of [{}, { alg: '' }, { alg: 5 }, { alg: null }, { alg: ['HS256'] }]) {
    assert.deepStrictEqual(w(header, OK), [NO_ALG], JSON.stringify(header));
  }
});

test('alg none in any case', () => {
  for (const alg of ['none', 'None', 'NONE', 'nOnE']) assert.deepStrictEqual(w({ alg }, OK), [NONE], alg);
  assert.deepStrictEqual(w({ alg: 'none ' }, OK), []);
});

test('no exp claim', () => {
  assert.deepStrictEqual(w({ alg: 'HS256' }, {}), [NO_EXP]);
  assert.deepStrictEqual(w({ alg: 'HS256' }, { exp: undefined }), [notNumber('exp', 'undefined')]);
});

test('time claims that are not numbers', () => {
  const cases = [['1780000000', 'string'], [null, 'object'], [{}, 'object'], [true, 'boolean'], [NaN, 'number'], [Infinity, 'number']];
  for (const k of ['exp', 'nbf', 'iat']) {
    for (const [v, type] of cases) {
      const warnings = w({ alg: 'HS256' }, { ...OK, [k]: v });
      assert.deepStrictEqual(warnings, [notNumber(k, type)], k + '=' + String(v));
    }
  }
});

test('time claims in milliseconds, above 1e11 only', () => {
  for (const k of ['exp', 'nbf', 'iat']) {
    assert.deepStrictEqual(w({ alg: 'HS256' }, { ...OK, [k]: 1780000000000 }), [millis(k)], k);
    assert.deepStrictEqual(w({ alg: 'HS256' }, { ...OK, [k]: 1e11 }), [], k + ' at 1e11');
    assert.deepStrictEqual(w({ alg: 'HS256' }, { ...OK, [k]: 1e11 + 1 }), [millis(k)], k + ' just above 1e11');
  }
});

test('several warnings come in a fixed order', () => {
  assert.deepStrictEqual(w({ alg: 'none' }, { nbf: 'soon', iat: 1780000000000 }), [NONE, NO_EXP, notNumber('nbf', 'string'), millis('iat')]);
  assert.deepStrictEqual(w({}, { exp: 2e12, nbf: 2e12, iat: 2e12 }), [NO_ALG, millis('exp'), millis('nbf'), millis('iat')]);
});
