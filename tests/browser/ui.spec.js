// Clicks, keyboard, copying, layout at phone width and outgoing requests.
'use strict';

const { test, expect } = require('@playwright/test');
const { openApp } = require('./capture.js');

const ALLOWED_HOSTS = ['127.0.0.1:4173', 'fonts.googleapis.com', 'fonts.gstatic.com'];

test('buttons work by keyboard and copy shows feedback', async ({ page, context, browserName }) => {
  const hosts = new Set();
  page.on('request', (r) => hosts.add(new URL(r.url()).host));
  if (browserName === 'chromium') await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await openApp(page, '/');

  // Clear by keyboard empties both fields and puts focus back in the token box.
  await page.locator('#btnClear').focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'empty');
  await expect(page.locator('#token')).toBeFocused();
  await expect(page.locator('#token')).toHaveValue('');
  await expect(page.locator('#key')).toHaveValue('');
  await expect(page.locator('#headerOut .placeholder')).toHaveText('The decoded header appears here.');

  // Load sample works by keyboard, then Tab moves through the controls in page order.
  await page.locator('#btnSample').focus();
  await page.keyboard.press('Space');
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'ok');
  await page.keyboard.press('Tab');
  await expect(page.locator('#btnClear')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.locator('#token')).toBeFocused();

  await page.locator('#copyHeader').click();
  await expect(page.locator('#copyHeader')).toHaveText('Copied');
  if (browserName === 'chromium') {
    expect(JSON.parse(await page.evaluate(() => navigator.clipboard.readText()))).toEqual({ alg: 'HS256', typ: 'JWT' });
  }
  await expect(page.locator('#copyHeader')).toHaveText('Copy');

  // Editing the key re-checks the signature.
  await page.locator('#key').fill('wrong');
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'bad');

  expect([...hosts].filter((h) => !ALLOWED_HOSTS.includes(h))).toEqual([]);
});

test('fits a 390 px phone screen without sideways scrolling', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await openApp(page, '/');
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});
