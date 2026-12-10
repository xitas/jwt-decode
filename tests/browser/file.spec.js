// file:// differs from http only in how scripts load and whether Web Crypto
// is available, so only those are checked here.
'use strict';

const { test, expect } = require('@playwright/test');
const { build, FILE_URL, openApp, enterCase } = require('./capture.js');

test('loads from file:// with no service worker, console errors or external requests, and verifies HS, RS, PS and ES', async ({ page }) => {
  const errors = [];
  page.on('pageerror', (e) => errors.push('page error: ' + e.message));
  page.on('console', (m) => { if (m.type() === 'error') errors.push('console: ' + m.text()); });
  page.on('requestfailed', (r) => errors.push('failed: ' + r.url()));
  page.on('request', (r) => { if (!r.url().startsWith('file:')) errors.push('external request: ' + r.url()); });

  const { cases } = build();
  await openApp(page, FILE_URL); // waits for the HS sample to verify
  expect(await page.evaluate(() => [typeof B64, typeof Jwt, typeof Claims, typeof Checks, typeof Keys, typeof Highlight, typeof Verify, !!window.crypto.subtle]))
    .toEqual(['object', 'object', 'object', 'object', 'object', 'object', 'object', true]);
  for (const name of ['rs256 valid', 'ps384 valid', 'es256 valid', 'es512 valid', 'eddsa valid']) {
    await enterCase(page, cases.find((c) => c.name === name));
    await expect(page.locator('#verifyResult'), name).toHaveAttribute('data-state', 'ok');
  }
  // Encode mode signs with Web Crypto too: a generated key pair, checked in Decode.
  expect(await page.evaluate(() => typeof Encode)).toBe('object');
  await page.locator('#tabEncode').click();
  await page.locator('#encAlg').selectOption('PS256');
  await page.getByRole('button', { name: 'Generate a key pair' }).click();
  await expect(page.locator('#encResult')).toHaveText('Signed with PS256.');
  await page.locator('#encOpen').click();
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'verified');
  // No service worker from disk, skipped quietly.
  expect(await page.evaluate(async () => {
    try {
      return !!(navigator.serviceWorker && (navigator.serviceWorker.controller || await navigator.serviceWorker.getRegistration()));
    } catch (e) {
      return false;
    }
  })).toBe(false);
  expect(errors).toEqual([]);
});
