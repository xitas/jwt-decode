'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { fuzz, fuzzBroken } = require('./generators.js');
const { build, HS_SECRET } = require('../fixtures/cases.js');

test('20,000 random tokens decode safely', () => {
  let decoded = 0;
  for (let seed = 1; seed <= 4; seed++) decoded += fuzz(5000, seed);
  assert.ok(decoded > 10000, 'only ' + decoded + ' tokens decoded');
});

test('10,000 broken tokens never throw, and signature checks fail cleanly', async () => {
  const tokens = build().cases.map((c) => c.token);
  let decoded = 0;
  for (let seed = 1; seed <= 4; seed++) decoded += await fuzzBroken(2500, seed, tokens, HS_SECRET);
  assert.ok(decoded > 2500, 'only ' + decoded + ' broken tokens decoded');
});
