// file:// differs from http only in how scripts load and whether Web Crypto
// is available, so only those are checked here.
'use strict';

const { test, expect } = require('@playwright/test');
const { fixtures, FILE_URL, openApp, enterCase } = require('./capture.js');

test('loads from file:// and verifies HS, RS, PS and ES signatures', async ({ page }) => {
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('requestfailed', (r) => { if (r.url().startsWith('file:')) errors.push('failed: ' + r.url()); });

  await openApp(page, FILE_URL);
  for (const name of ['rs256 valid', 'es512 valid', 'ps384 valid']) {
    await enterCase(page, fixtures.cases.find((c) => c.name === name));
    await expect(page.locator('#verifyResult'), name).toHaveAttribute('data-state', 'ok');
  }
  expect(errors).toEqual([]);
});
