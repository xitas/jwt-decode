'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { ALGS, roundTrip, unsecured } = require('./jose-generators.js');

test('every algorithm and key form, both ways, against jose', async () => {
  let checks = await unsecured();
  for (const alg of ALGS) {
    const forms = alg.startsWith('HS') ? ['text', 'base64', 'hex'] : ['pem', 'jwk'];
    for (const form of forms) checks += await roundTrip(alg, form);
  }
  assert.ok(checks > 100, checks + ' checks');
});
