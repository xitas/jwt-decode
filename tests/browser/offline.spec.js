// Offline use over the local server, at /jwt-decode/ as on GitHub Pages:
// after one visit the service worker has kept the app's files, so with the
// connection off and the page reloaded, everything still works: Decode with
// every key format and Web Crypto check, the samples, tooltips, nested
// tokens, JWE, and Encode with key generation. The cache only ever holds the
// app's own files, and nothing is stored but the theme.
'use strict';

const { test, expect } = require('@playwright/test');
const { build, openApp, enterCase } = require('./capture.js');
const sw = require('../../tools/build-sw.js');

// These tests are about the service worker, so they let it run (it's blocked
// by default; see playwright.config.js).
test.use({ serviceWorkers: 'allow' });

const { cases } = build();
const byName = (n) => cases.find((c) => c.name === n);
// While offline, the browser itself may log a file it couldn't fetch; that's expected.
const OFFLINE_FETCH = /Failed to load resource|NS_ERROR_OFFLINE|ERR_INTERNET_DISCONNECTED/;

/* The addresses kept in the caches, as paths within the app's folder. */
const cached = (page) => page.evaluate(async () => {
  const files = [];
  for (const name of await caches.keys()) {
    for (const req of await (await caches.open(name)).keys()) files.push(new URL(req.url).pathname);
  }
  return { names: await caches.keys(), files: files.sort() };
});

test('offline: Decode with every key format, samples, tooltips, nested tokens, JWE and Encode', async ({ page, context }) => {
  test.slow();
  const errors = [];
  const external = [];
  page.on('pageerror', (e) => errors.push('page error: ' + e.message));
  page.on('console', (m) => { if (m.type() === 'error') errors.push('console: ' + m.text()); });
  page.on('request', (r) => { if (!r.url().startsWith('http://127.0.0.1:4173/jwt-decode/')) external.push(r.url()); });

  await openApp(page, '/jwt-decode/');
  await page.waitForFunction(() => !!navigator.serviceWorker.controller, null, { timeout: 30000 });
  expect(await page.evaluate(() => navigator.serviceWorker.getRegistration().then((r) => new URL(r.scope).pathname))).toBe('/jwt-decode/');
  await context.setOffline(true);
  await page.reload();
  await page.waitForFunction(() => document.getElementById('verifyResult').dataset.state === 'ok');
  expect(await page.evaluate(() => navigator.onLine)).toBe(false);

  // Every key format, checked with Web Crypto.
  for (const name of ['hs256 valid', 'hs512 valid with base64url secret', 'hs384 valid with hex secret', 'rs256 valid', 'ps384 valid',
    'es256 valid', 'es512 valid', 'eddsa valid', 'eddsa with a jwk', 'certificate with the right key', 'pkcs1 public key', 'key set picked by kid']) {
    await enterCase(page, byName(name));
    await expect(page.locator('#verifyResult'), name).toHaveAttribute('data-state', 'ok');
  }
  await expect(page.locator('#keyDetails .thumbprint').first()).not.toHaveText('...');

  // A tooltip on a known name.
  await page.locator('#headerOut .tip').first().hover();
  await expect(page.locator('#headerOut .tooltip').first()).toBeVisible();

  // JWE: its header and part sizes.
  await enterCase(page, byName('jwe five parts'));
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'jwe');

  // A nested token opens in place.
  await enterCase(page, byName('nested id_token'));
  await page.getByRole('button', { name: 'Decode the token in id_token' }).click();
  await expect(page.locator('#crumbs')).toBeVisible();
  await expect(page.locator('#partsOf')).toHaveText('Parts of: id_token');

  // A sample from the menu, signed in the browser.
  await page.locator('#btnSample').click();
  await page.getByRole('menuitem', { name: 'Clean sample' }).click();
  await expect(page.locator('#crumbs')).toBeHidden();
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'verified');

  // Encode: a generated key pair, then checked in Decode.
  await page.locator('#tabEncode').click();
  await page.getByRole('button', { name: 'OpenID Connect ID token' }).click();
  await page.locator('#encAlg').selectOption('ES384');
  await page.getByRole('button', { name: 'Generate a key pair' }).click();
  await expect(page.locator('#encResult')).toHaveText('Signed with ES384.');
  await page.locator('#encOpen').click();
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'verified');

  // The cache holds the app's own files and nothing else, under a "jwt-decode." name.
  const { names, files } = await cached(page);
  expect(names).toEqual([expect.stringMatching(/^jwt-decode\.offline\.[0-9a-f]{12}$/)]);
  expect(files).toEqual(sw.files().map((f) => '/jwt-decode/' + f).sort());
  // Nothing stored but the theme.
  expect(await page.evaluate(async () => ({
    local: Object.keys(localStorage),
    session: sessionStorage.length,
    databases: indexedDB.databases ? (await indexedDB.databases()).map((d) => d.name) : []
  }))).toEqual({ local: ['jwt-decode.theme'], session: 0, databases: [] });
  expect(errors.filter((e) => !OFFLINE_FETCH.test(e))).toEqual([]);
  expect(external).toEqual([]);
});
