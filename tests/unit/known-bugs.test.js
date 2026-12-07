// Known bugs, recorded as todo tests. Each test states the correct behaviour,
// so it fails today; node --test reports it as a todo without failing the run.
// When a bug is fixed, remove the `todo` option so the test guards the fix.
// Bugs that need a real page would go in a browser test with test.fail().
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load } = require('./helpers.js');
const Jwt = load('jwt.js');
const Checks = load('checks.js');

const enc = (s) => Buffer.from(s).toString('base64url');

test('duplicate keys in the header or payload are warned about',
  { todo: 'JSON.parse keeps the last value silently, so a second alg or exp goes unnoticed' }, () => {
    for (const [header, payload] of [
      ['{"alg":"HS256","alg":"none"}', '{"exp":1780000000}'],
      ['{"alg":"HS256"}', '{"exp":1780000000,"exp":1990000000}']
    ]) {
      const d = Jwt.decode(enc(header) + '.' + enc(payload) + '.');
      assert.ok(Checks.warnings(d).some((w) => /duplicate|more than once/i.test(w)), header + ' ' + payload);
    }
  });
