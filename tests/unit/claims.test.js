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

test('relative: never rounds up, at every unit boundary', () => {
  assert.strictEqual(r(59.9), 'in 59 seconds');
  assert.strictEqual(r(MIN), 'in 1 minute');
  assert.strictEqual(r(2 * MIN - 1), 'in 1 minute');
  assert.strictEqual(r(HOUR - 1), 'in 59 minutes');
  assert.strictEqual(r(HOUR), 'in 1 hour');
  assert.strictEqual(r(DAY - 1), 'in 23 hours 59 minutes');
  assert.strictEqual(r(DAY), 'in 1 day');
  assert.strictEqual(r(7 * DAY - 1), 'in 6 days 23 hours');
  assert.strictEqual(r(7 * DAY), 'in 7 days');
  assert.strictEqual(r(60 * DAY - 1), 'in 59 days');
  assert.strictEqual(r(60 * DAY), 'in 2 months');
  assert.strictEqual(r(730 * DAY - 1), 'in 24 months');
  assert.strictEqual(r(730 * DAY), 'in 2 years');
  assert.strictEqual(r(-(23.6 * HOUR)), '23 hours 36 minutes ago');
});

test('relative: two units where the second one matters', () => {
  assert.strictEqual(r(2.5 * HOUR), 'in 2 hours 30 minutes');
  assert.strictEqual(r(2 * HOUR + 59), 'in 2 hours');
  assert.strictEqual(r(HOUR + MIN), 'in 1 hour 1 minute');
  assert.strictEqual(r(-(DAY + 5 * HOUR)), '1 day 5 hours ago');
  assert.strictEqual(r(3 * DAY + 30 * MIN), 'in 3 days');
  assert.strictEqual(r(10 * DAY + 5 * HOUR), 'in 10 days');
});

test('relative: counts from the current whole second', () => {
  // A token made during this second that expires in an hour says "in 1 hour".
  const madeAt = Math.floor((NOW + 400) / 1000);
  assert.strictEqual(Claims.relative((madeAt + HOUR) * 1000, NOW + 999), 'in 1 hour');
  assert.strictEqual(Claims.relative((madeAt + HOUR) * 1000, NOW + 1000), 'in 59 minutes');
  assert.strictEqual(Claims.relative(madeAt * 1000, NOW + 999), 'just now');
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

test('timeStatus: the allowed clock difference moves both boundaries, exactly', () => {
  const SKEW = 300;
  // Still active until exp + 5 minutes; expired from that exact second.
  assert.strictEqual(Claims.timeStatus({ exp: S }, NOW + SKEW * 1000 - 1, SKEW), 'active');
  assert.strictEqual(Claims.timeStatus({ exp: S }, NOW + SKEW * 1000, SKEW), 'expired');
  // Already active from nbf - 5 minutes.
  assert.strictEqual(Claims.timeStatus({ nbf: S }, NOW - SKEW * 1000 - 1, SKEW), 'notyet');
  assert.strictEqual(Claims.timeStatus({ nbf: S }, NOW - SKEW * 1000, SKEW), 'active');
  // No difference by default.
  assert.strictEqual(Claims.timeStatus({ exp: S }, NOW), 'expired');
  assert.strictEqual(Claims.timeStatus({ exp: S }, NOW, 0), 'expired');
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
