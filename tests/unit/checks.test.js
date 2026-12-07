'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load, fixtures, baseline } = require('./helpers.js');
const Jwt = load('jwt.js');
const Checks = load('checks.js');

test('every fixture gives the warnings the page showed', () => {
  for (const c of fixtures.cases) {
    const d = Jwt.decode(c.token);
    if (!d.header) continue;
    assert.deepStrictEqual(Checks.warnings(d), baseline[c.name].warnings, c.name);
  }
});

test('warns about alg, missing exp and bad time values', () => {
  const w = (header, payload) => Checks.warnings({ header, payload });
  assert.deepStrictEqual(w({ alg: 'HS256' }, { exp: 1 }), []);
  assert.match(w({}, { exp: 1 })[0], /no "alg"/);
  assert.match(w({ alg: 5 }, { exp: 1 })[0], /no "alg"/);
  assert.match(w({ alg: 'NONE' }, { exp: 1 })[0], /unsecured/);
  assert.match(w({ alg: 'HS256' }, {})[0], /no "exp"/);
  assert.match(w({ alg: 'HS256' }, { exp: null })[0], /should be a number of seconds, but it is object/);
  assert.match(w({ alg: 'HS256' }, { exp: 1, iat: 2e11 })[0], /"iat" claim looks like milliseconds/);
});
