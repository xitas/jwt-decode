'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load, fixtures } = require('./helpers.js');
const Claims = load('claims.js');

const NOW = fixtures.fixedNow;
const S = NOW / 1000;

test.beforeEach((t) => t.mock.timers.enable({ apis: ['Date'], now: NOW }));

test('relative wording for past and future times', () => {
  const r = (sec) => Claims.relative(NOW + sec * 1000);
  assert.strictEqual(r(0), 'just now');
  assert.strictEqual(r(0.5), 'just now');
  assert.strictEqual(r(1), 'in 1 second');
  assert.strictEqual(r(-45), '45 seconds ago');
  assert.strictEqual(r(90), 'in 2 minutes');
  assert.strictEqual(r(-3600), '1 hour ago');
  assert.strictEqual(r(2.5 * 3600), 'in 3 hours');
  assert.strictEqual(r(-2 * 86400), '2 days ago');
  assert.strictEqual(r(90 * 86400), 'in 3 months');
  assert.strictEqual(r(-800 * 86400), '2 years ago');
});

test('timeInfo gives UTC, local and relative text, or null for impossible dates', () => {
  const info = Claims.timeInfo(S - 86400);
  assert.strictEqual(info.utc, '2026-05-31T12:00:00Z');
  assert.strictEqual(info.rel, '1 day ago');
  assert.strictEqual(typeof info.local, 'string');
  assert.strictEqual(Claims.timeInfo(1e20), null);
});

test('timeStatus: expired, not yet active or active', () => {
  assert.strictEqual(Claims.timeStatus({ exp: S }), 'expired');
  assert.strictEqual(Claims.timeStatus({ exp: S + 1 }), 'active');
  assert.strictEqual(Claims.timeStatus({ nbf: S + 1 }), 'notyet');
  assert.strictEqual(Claims.timeStatus({ nbf: S }), 'active');
  assert.strictEqual(Claims.timeStatus({ exp: S - 1, nbf: S + 1 }), 'expired');
  assert.strictEqual(Claims.timeStatus({ exp: String(S - 1) }), 'active');
  assert.strictEqual(Claims.timeStatus({}), 'active');
});

test('isNum and claim names', () => {
  assert.ok(Claims.isNum(0));
  for (const v of [NaN, Infinity, '1', null]) assert.ok(!Claims.isNum(v));
  assert.deepStrictEqual(Claims.NAMES.map(([k]) => k), ['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti']);
});
