'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { seeds, fuzzDer } = require('./der-generators.js');

test('20,000 damaged and random DER inputs never crash or hang the key and certificate readers', () => {
  const base = seeds();
  let read = 0;
  for (let seed = 1; seed <= 4; seed++) read += fuzzDer(5000, seed, base);
  assert.ok(read > 1500, 'only ' + read + ' damaged inputs were still read');
});
