'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { keyMatrix, KEY_TYPES } = require('./generators.js');

test('every key type against every algorithm', async () => {
  assert.ok(await keyMatrix(Object.keys(KEY_TYPES)) > 100);
});
