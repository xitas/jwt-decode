// A quick sample of the generated cases in tests/slow.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { fuzz, keyMatrix } = require('../slow/generators.js');

test('300 random tokens decode safely', () => {
  assert.ok(fuzz(300, 99) > 150);
});

test('RS, PS and ES keys against every algorithm', async () => {
  assert.ok(await keyMatrix(['rsa-2048', 'P-256']) > 20);
});
