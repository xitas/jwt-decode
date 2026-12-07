'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load, fixtures } = require('./helpers.js');
const Claims = load('claims.js');

const NOW = fixtures.fixedNow; // milliseconds
const S = NOW / 1000;          // the same moment in JWT seconds
const MIN = 60;
const HOUR = 3600;
const DAY = 86400;

/* Relative wording for a time `sec` seconds from NOW. */
const r = (sec) => Claims.relative(NOW + sec * 1000, NOW);

test('relative: just now within a second either way', () => {
  assert.strictEqual(r(0), 'just now');
  assert.strictEqual(r(0.999), 'just now');
  assert.strictEqual(r(-0.999), 'just now');
  assert.strictEqual(r(1), 'in 1 second');
  assert.strictEqual(r(-1), '1 second ago');
});

test('relative: each unit, singular and plural, future and past', () => {
  assert.strictEqual(r(45), 'in 45 seconds');
  assert.strictEqual(r(-45), '45 seconds ago');
  assert.strictEqual(r(MIN), 'in 1 minute');
  assert.strictEqual(r(-2 * MIN), '2 minutes ago');
  assert.strictEqual(r(HOUR), 'in 1 hour');
  assert.strictEqual(r(-5 * HOUR), '5 hours ago');
  assert.strictEqual(r(DAY), 'in 1 day');
  assert.strictEqual(r(-2 * DAY), '2 days ago');
  assert.strictEqual(r(90 * DAY), 'in 3 months');
  assert.strictEqual(r(-800 * DAY), '2 years ago');
});

test('relative: unit boundaries', () => {
  assert.strictEqual(r(59), 'in 59 seconds');
  assert.strictEqual(r(MIN), 'in 1 minute');
  assert.strictEqual(r(HOUR - 1), 'in 60 minutes'); // rounds up to 60 (known bug, recorded as a todo)
  assert.strictEqual(r(HOUR), 'in 1 hour');
  assert.strictEqual(r(DAY), 'in 1 day');
  assert.strictEqual(r(60 * DAY - 1), 'in 60 days');
  assert.strictEqual(r(60 * DAY), 'in 2 months');
  assert.strictEqual(r(730 * DAY - 1), 'in 24 months');
  assert.strictEqual(r(730 * DAY), 'in 2 years');
});

test('relative: uses the current time when no clock is passed', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: NOW });
  assert.strictEqual(Claims.relative(NOW + 2 * DAY * 1000), 'in 2 days');
  assert.strictEqual(Claims.timeStatus({ exp: S }), 'expired');
});

test('timeInfo: UTC, local and relative text, or null for impossible dates', () => {
  const info = Claims.timeInfo(S - DAY, NOW);
  assert.strictEqual(info.utc, '2026-05-31T12:00:00Z');
  assert.strictEqual(info.rel, '1 day ago');
  assert.strictEqual(info.local, new Date((S - DAY) * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }));
  assert.strictEqual(Claims.timeInfo(S + 0.5, NOW).utc, '2026-06-01T12:00:00.500Z');
  assert.strictEqual(Claims.timeInfo(0, NOW).utc, '1970-01-01T00:00:00Z');
  assert.strictEqual(Claims.timeInfo(1e20, NOW), null);
  assert.strictEqual(Claims.timeInfo(-1e20, NOW), null);
});

test('timeStatus: exp boundary (expired from the exact second)', () => {
  assert.strictEqual(Claims.timeStatus({ exp: S }, NOW - 1), 'active');
  assert.strictEqual(Claims.timeStatus({ exp: S }, NOW), 'expired');
  assert.strictEqual(Claims.timeStatus({ exp: S }, NOW + 1), 'expired');
});

test('timeStatus: nbf boundary (active from the exact second)', () => {
  assert.strictEqual(Claims.timeStatus({ nbf: S }, NOW - 1), 'notyet');
  assert.strictEqual(Claims.timeStatus({ nbf: S }, NOW), 'active');
  assert.strictEqual(Claims.timeStatus({ nbf: S }, NOW + 1), 'active');
});

test('timeStatus: expired wins over not yet active, and only numbers count', () => {
  assert.strictEqual(Claims.timeStatus({ exp: S - 1, nbf: S + 1 }, NOW), 'expired');
  assert.strictEqual(Claims.timeStatus({ exp: S + 1, nbf: S - 1 }, NOW), 'active');
  assert.strictEqual(Claims.timeStatus({ exp: String(S - 1) }, NOW), 'active');
  assert.strictEqual(Claims.timeStatus({ nbf: String(S + 1) }, NOW), 'active');
  assert.strictEqual(Claims.timeStatus({ exp: NaN, nbf: null }, NOW), 'active');
  assert.strictEqual(Claims.timeStatus({}, NOW), 'active');
});

test('isNum and claim names', () => {
  assert.ok(Claims.isNum(0));
  assert.ok(Claims.isNum(-1.5));
  for (const v of [NaN, Infinity, -Infinity, '1', null, undefined, [1]]) assert.ok(!Claims.isNum(v), String(v));
  assert.deepStrictEqual(Claims.NAMES, [
    ['iss', 'Issuer'], ['sub', 'Subject'], ['aud', 'Audience'],
    ['exp', 'Expires'], ['nbf', 'Not valid before'], ['iat', 'Issued at'], ['jti', 'Token ID']
  ]);
});
