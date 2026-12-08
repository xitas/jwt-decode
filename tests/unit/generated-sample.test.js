// A quick sample of the generated cases in tests/slow.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { fuzz, fuzzBroken, keyMatrix } = require('../slow/generators.js');
const { fixtures } = require('./helpers.js');
const { HS_SECRET } = require('../fixtures/cases.js');

test('300 random tokens decode safely', () => {
  assert.ok(fuzz(300, 99) > 150);
});

test('300 broken tokens never throw', async () => {
  assert.ok(await fuzzBroken(300, 99, fixtures.cases.map((c) => c.token), HS_SECRET) > 60);
});

test('RS, PS and ES keys against every algorithm', async () => {
  assert.ok(await keyMatrix(['rsa-2048', 'P-256']) > 20);
});

test('500 damaged DER inputs never crash the key and certificate readers', () => {
  const { fuzzDer } = require('../slow/der-generators.js');
  assert.ok(fuzzDer(500, 7) > 20, 'some damaged inputs should still be read');
});
