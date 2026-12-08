// Every fixture case must show exactly what tests/fixtures/baseline.json
// recorded. Re-record with `node tools/capture.js --baseline` only when a
// change to the page is intended.
'use strict';

const { test, expect } = require('@playwright/test');
const { build, openApp, enterCase, readState } = require('./capture.js');
const baseline = require('../fixtures/baseline.json');

test('every sample token shows what the baseline recorded', async ({ page }) => {
  await openApp(page, '/');
  // The sample is signed with a new random secret on each load: mask its signature.
  const signature = (await page.inputValue('#token')).split('.')[2];
  expect(await readState(page, { signature })).toEqual(baseline['initial sample']);
  for (const c of build().cases) {
    await enterCase(page, c);
    expect(await readState(page, c), c.name).toEqual(baseline[c.name]);
  }
});
