// A quick sample of the jose check in tests/slow: one algorithm per family.
'use strict';

const test = require('node:test');
const { roundTrip, unsecured } = require('../slow/jose-generators.js');

for (const [alg, form] of [['HS256', 'base64'], ['RS256', 'pem'], ['PS256', 'jwk'], ['ES256', 'pem'], ['EdDSA', 'jwk']]) {
  test(alg + ' tokens made by the app verify in jose, and the other way round', () => roundTrip(alg, form));
}

test('alg none tokens are read by jose as unsecured', () => unsecured());
