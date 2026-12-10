// Updates: a copy of the site is served at /jwt-decode/, the app is opened,
// then a new version is "published" into the copy. The page says so with
// Reload and Not now, warns that reloading clears the token and keys, and
// never reloads by itself. After Reload, no token, secret or key is back,
// none was ever written to storage, and the old version's cache is gone.
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test, expect } = require('@playwright/test');
const { startServer } = require('../../tools/serve.js');
const build = require('../../tools/build-sw.js');
const { build: buildCases } = require('./capture.js');

// These tests are about the service worker, so they let it run (it's blocked
// by default; see playwright.config.js).
test.use({ serviceWorkers: 'allow' });

let dir;
let site;
test.beforeEach(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'jwt-decode-update-'));
  for (const f of build.files().concat(['sw.js'])) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.copyFileSync(path.join(build.ROOT, f), path.join(dir, f));
  }
  site = await startServer({ root: dir });
});
test.afterEach(async () => {
  await site.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

/* Record every localStorage and sessionStorage write, across reloads. */
async function recordStorage(page) {
  const writes = [];
  await page.exposeFunction('__storageWrite', (area, key, value) => { writes.push({ area, key, value }); });
  await page.addInitScript(() => {
    const set = Storage.prototype.setItem;
    Storage.prototype.setItem = function (key, value) {
      window.__storageWrite(this === window.sessionStorage ? 'session' : 'local', key, String(value));
      return set.call(this, key, value);
    };
  });
  return writes;
}

const ready = (page) => page.waitForFunction(() => document.getElementById('verifyResult').dataset.state !== 'idle' && document.getElementById('token').value);

test('a new version is offered, never loads by itself, and Reload keeps no token or key', async ({ page }) => {
  test.slow();
  const errors = [];
  page.on('pageerror', (e) => errors.push(String(e)));
  const writes = await recordStorage(page);
  await page.goto(site.url + 'jwt-decode/');
  await ready(page);
  await page.waitForFunction(() => !!navigator.serviceWorker.controller, null, { timeout: 30000 });
  await expect(page.locator('#updateBar')).toBeHidden(); // nothing on the first visit
  const oldCaches = await page.evaluate(() => caches.keys());

  // A token and its key in Decode, and a secret in Encode.
  const c = buildCases().cases.find((x) => x.name === 'rs256 valid');
  await page.locator('#token').fill(c.token);
  await page.locator('#key').fill(c.key);
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'ok');
  await page.locator('#tabEncode').click();
  await page.locator('#encSecret').fill('a secret typed in Encode, 32 bytes!');
  await expect(page.locator('#encResult')).toHaveText('Signed with HS256.');
  await page.evaluate(() => { window.__samePage = true; });

  // Publish a new version into the copy, and have the page look for it.
  fs.appendFileSync(path.join(dir, 'assets/js/theme.js'), '\n// a new version\n');
  expect(build.writeBlock(dir)).toBe(true);
  await page.evaluate(() => navigator.serviceWorker.getRegistration().then((r) => r.update()));
  const bar = page.getByRole('status').filter({ hasText: 'A new version is available.' });
  await expect(bar).toBeVisible({ timeout: 30000 });
  await expect(bar).toHaveText(/A new version is available\. Reloading clears the token and keys on this page\./);
  await expect(bar.getByRole('button', { name: 'Reload' })).toBeVisible();
  // The new version is installed and waiting, and the page is the same one.
  await page.waitForFunction(() => navigator.serviceWorker.getRegistration().then((r) => !!r.waiting));
  expect(await page.evaluate(() => window.__samePage)).toBe(true);
  await expect(page.locator('#encSecret')).toHaveValue('a secret typed in Encode, 32 bytes!');

  // Not now: the message goes, focus goes back, and everything stays as it was.
  await page.locator('#encSecret').focus();
  await bar.getByRole('button', { name: 'Not now' }).focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#updateBar')).toBeHidden();
  await expect(page.locator('#encSecret')).toBeFocused();
  expect(await page.evaluate(() => window.__samePage)).toBe(true);
  await expect(page.locator('#token')).toHaveValue(c.token);

  // Looking again (as when the page comes back into view) offers it again; Reload loads the new version once.
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  await expect(bar).toBeVisible();
  await Promise.all([page.waitForEvent('load'), bar.getByRole('button', { name: 'Reload' }).click()]);
  await ready(page);
  expect(await page.evaluate(() => window.__samePage)).toBeUndefined();
  await expect(page.locator('#updateBar')).toBeHidden();

  // Nothing came back: not the token, its key, or the Encode secret.
  await expect(page.locator('#token')).not.toHaveValue(c.token);
  await expect(page.locator('#key')).not.toHaveValue(c.key);
  await page.locator('#tabEncode').click();
  await expect(page.locator('#encSecret')).toHaveValue('');
  // No storage write but the theme, ever, and nothing in sessionStorage.
  expect(writes.filter((w) => !(w.area === 'local' && w.key === 'jwt-decode.theme'))).toEqual([]);
  expect(await page.evaluate(() => [sessionStorage.length, Object.keys(localStorage)])).toEqual([0, ['jwt-decode.theme']]);

  // Only the new version's cache is left.
  const newCaches = await page.evaluate(() => caches.keys());
  expect(newCaches).toHaveLength(1);
  expect(newCaches[0]).toMatch(/^jwt-decode\.offline\./);
  expect(oldCaches).not.toContain(newCaches[0]);
  expect(errors).toEqual([]);
});
