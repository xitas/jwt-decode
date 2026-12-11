// Normal use logs nothing: no console errors or warnings, and no page errors,
// in either theme and either mode, from file:// and over http (with the
// service worker running, as on the live site).
'use strict';

const { test, expect } = require('@playwright/test');
const { build, openApp, enterCase, FILE_URL } = require('./capture.js');

const { cases } = build();
const byName = (n) => cases.find((c) => c.name === n);

/* Everything the console and the page report, as text. */
function listen(page) {
  const messages = [];
  page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') messages.push(m.type() + ': ' + m.text()); });
  page.on('pageerror', (e) => messages.push('page error: ' + e.message));
  return messages;
}

async function normalUse(page) {
  for (const theme of ['light', 'dark']) {
    await page.locator(`[data-theme-choice="${theme}"]`).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
    // Decode: the samples, a pasted token with its key, a tooltip, a nested token and JWE.
    await page.locator('#tabDecode').click();
    await page.locator('#btnSample').click();
    await page.getByRole('menuitem', { name: 'Key confusion' }).click();
    await expect(page.locator('#findings li[data-level="high"]').first()).toBeVisible();
    await enterCase(page, byName('key set picked by kid'));
    await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'ok');
    await page.locator('#headerOut .tip').first().hover();
    await enterCase(page, byName('nested id_token'));
    await page.getByRole('button', { name: 'Decode the token in id_token' }).click();
    await expect(page.locator('#crumbs')).toBeVisible();
    await enterCase(page, byName('jwe five parts'));
    await expect(page.locator('#status')).toHaveAttribute('data-state', 'jwe');
    // Encode: a template, a generated key pair, then back to Decode.
    await page.locator('#tabEncode').click();
    await page.getByRole('button', { name: 'OAuth access token (RFC 9068)' }).click();
    await page.locator('#encAlg').selectOption('PS256');
    await page.getByRole('button', { name: 'Generate a key pair' }).click();
    await expect(page.locator('#encResult')).toHaveText('Signed with PS256.');
    await page.locator('#encOpen').click();
    await expect(page.locator('#status')).toHaveAttribute('data-state', 'verified');
  }
  await page.locator('[data-theme-choice="system"]').click();
}

test('from file://, normal use logs no errors or warnings', async ({ page }) => {
  const messages = listen(page);
  await openApp(page, FILE_URL);
  await normalUse(page);
  expect(messages).toEqual([]);
});

test.describe('over http', () => {
  test.use({ serviceWorkers: 'allow' });
  test('normal use logs no errors or warnings, with the service worker running', async ({ page }) => {
    const messages = listen(page);
    await openApp(page, '/jwt-decode/');
    await page.waitForFunction(() => !!navigator.serviceWorker.controller, null, { timeout: 30000 });
    await normalUse(page);
    // And again after a reload, served by the service worker.
    await page.reload();
    await page.waitForFunction(() => document.getElementById('verifyResult').dataset.state === 'ok');
    await normalUse(page);
    expect(messages).toEqual([]);
  });
});
