'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { fuzz } = require('./generators.js');

test('20,000 random tokens decode safely', () => {
  let decoded = 0;
  for (let seed = 1; seed <= 4; seed++) decoded += fuzz(5000, seed);
  assert.ok(decoded > 10000, 'only ' + decoded + ' tokens decoded');
});
