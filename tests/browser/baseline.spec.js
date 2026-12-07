// Every fixture case must show exactly what tests/fixtures/baseline.json
// recorded. Re-record with `node tools/capture.js --baseline` only when a
// change to the page is intended.
'use strict';

const { test, expect } = require('@playwright/test');
const { fixtures, openApp, enterCase, readState } = require('./capture.js');
const baseline = require('../fixtures/baseline.json');

test('every sample token shows what the baseline recorded', async ({ page }) => {
  await openApp(page, '/');
  expect(await readState(page)).toEqual(baseline['initial sample']);
  for (const c of fixtures.cases) {
    await enterCase(page, c);
    expect(await readState(page), c.name).toEqual(baseline[c.name]);
  }
});
