// The fixture tokens are what the browser baseline was recorded from, so
// check they are what their names say before trusting any comparison.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { fixtures, baseline, byName } = require('./helpers.js');

const { fixedNow, cases } = fixtures;

test('fixture names are unique and all have a baseline entry', () => {
  const names = cases.map((c) => c.name);
  assert.strictEqual(new Set(names).size, names.length);
  for (const n of names) assert.ok(baseline[n], 'no baseline for ' + n);
  assert.ok(baseline['initial sample']);
});

test('valid fixtures have correct signatures', () => {
  for (const name of ['rs256 valid', 'ps384 valid', 'es256 valid', 'es512 valid', 'hs256 valid']) {
    const c = byName(name);
    const [h, p, s] = c.token.split('.');
    const alg = JSON.parse(Buffer.from(h, 'base64url')).alg;
    const hash = 'sha' + alg.slice(2);
    const input = Buffer.from(h + '.' + p);
    const sig = Buffer.from(s, 'base64url');
    let ok;
    if (alg.startsWith('HS')) ok = crypto.timingSafeEqual(crypto.createHmac(hash, c.key).update(input).digest(), sig);
    else if (alg.startsWith('PS')) ok = crypto.verify(hash, input, { key: c.key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: Number(alg.slice(2)) / 8 }, sig);
    else if (alg.startsWith('ES')) ok = crypto.verify(hash, input, { key: c.key, dsaEncoding: 'ieee-p1363' }, sig);
    else ok = crypto.verify(hash, input, c.key, sig);
    assert.ok(ok, name);
  }
});

test('only cases signed with generated keys have their signature masked', () => {
  for (const c of cases) {
    if (!c.signature) continue;
    assert.strictEqual(c.signature, c.token.split('.')[2], c.name);
    // RS, PS and ES keys are generated each run; so is the public key the key-confusion token is signed with.
    const alg = JSON.parse(Buffer.from(c.token.split('.')[0], 'base64url')).alg;
    assert.ok(/^(RS|PS|ES|EdDSA)/.test(alg) || c.name === 'key confusion', c.name);
  }
  assert.ok(!byName('hs256 valid').signature);
});

test('time fixtures are relative to the frozen clock', () => {
  const exp = (n) => JSON.parse(Buffer.from(byName(n).token.split('.')[1], 'base64url')).exp;
  assert.ok(exp('expired') * 1000 < fixedNow);
  assert.ok(exp('hs256 valid') * 1000 > fixedNow);
  assert.ok(exp('times in milliseconds') > 1e11);
});
