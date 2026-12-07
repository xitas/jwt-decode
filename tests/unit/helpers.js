'use strict';

const path = require('path');

const JS = path.join(__dirname, '..', '..', 'assets', 'js');
const load = (name) => require(path.join(JS, name));

// Keys are generated once per test file; see tests/fixtures/cases.js.
const fixtures = require('../fixtures/cases.js').build();
const baseline = require('../fixtures/baseline.json');
const byName = (n) => {
  const c = fixtures.cases.find((x) => x.name === n);
  if (!c) throw new Error('no fixture ' + n);
  return c;
};

module.exports = { JS, load, fixtures, baseline, byName };
