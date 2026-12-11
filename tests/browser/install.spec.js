// Installing the app (over the local server, at /jwt-decode/): Chrome reports
// it installable, the Install app button (and the iPhone tip), the manifest's
// shortcuts, and .jwt files opened with the installed app through launchQueue,
// decoded with the same checks as a paste. From file:// there is no manifest,
// no Install app and no console errors.
'use strict';

const { test, expect } = require('@playwright/test');
const { build, openApp, FILE_URL } = require('./capture.js');

// Installing needs the service worker, so these tests let it run (it's
// blocked by default; see playwright.config.js).
test.use({ serviceWorkers: 'allow' });

const APP = '/jwt-decode/';
const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1';
const { cases } = build();

function watchErrors(page) {
  const errors = [];
  page.on('pageerror', (e) => errors.push('page error: ' + e.message));
  page.on('console', (m) => { if (m.type() === 'error') errors.push('console: ' + m.text()); });
  return errors;
}

/* Stand in for the browser's launchQueue: the test hands launches to the page's consumer, as Chrome would. */
function fakeLaunchQueue() {
  Object.defineProperty(window, 'launchQueue', { configurable: true, value: { setConsumer(fn) { window.__launchConsumer = fn; } } });
}

/* Open a file with the "installed app". */
const launchFile = (page, name, type, text) => page.evaluate(([n, t, body]) => {
  const file = new File([body], n, { type: t });
  window.__launchConsumer({ files: [{ kind: 'file', name: n, getFile: async () => file }] });
}, [name, type, text]);

test('Chrome reports the app as installable, with its manifest read without errors', async ({ page, context, browserName }) => {
  test.skip(browserName !== 'chromium', 'Chrome’s installability check');
  const errors = watchErrors(page);
  await openApp(page, APP);
  const cdp = await context.newCDPSession(page);
  const manifest = await cdp.send('Page.getAppManifest');
  expect(manifest.url).toMatch(/\/jwt-decode\/manifest\.webmanifest$/);
  expect(manifest.errors).toEqual([]);
  // Chrome checks the manifest, the icons and the service worker; it can take a moment.
  await expect.poll(async () => (await cdp.send('Page.getInstallabilityErrors')).installabilityErrors, { timeout: 15000 }).toEqual([]);
  expect(errors).toEqual([]);
});

test('Install app appears when the browser offers installing, and goes once installed', async ({ page }) => {
  const errors = watchErrors(page);
  await openApp(page, APP);
  const button = page.getByRole('button', { name: 'Install app' });
  await expect(button).toBeHidden(); // until the browser offers it
  const prevented = await page.evaluate(() => {
    const e = new Event('beforeinstallprompt', { cancelable: true });
    e.prompt = () => { window.__prompted = true; };
    e.userChoice = Promise.resolve({ outcome: 'accepted' });
    window.dispatchEvent(e);
    return e.defaultPrevented;
  });
  expect(prevented).toBe(true); // the page's own button instead of the banner
  await expect(button).toBeVisible();
  await button.focus();
  await page.keyboard.press('Enter');
  expect(await page.evaluate(() => window.__prompted)).toBe(true);
  await page.evaluate(() => window.dispatchEvent(new Event('appinstalled')));
  await expect(button).toBeHidden();
  await expect(page.locator('#appNote')).toHaveText('JWT Decoder is installed.');
  // Focus doesn't vanish with the button.
  await expect(page.locator('[data-theme-choice][aria-pressed="true"]')).toBeFocused();
  expect(errors).toEqual([]);
});

test('installed (standalone), there is no Install app; on iPhone it says how to install', async ({ page, browser }) => {
  await page.addInitScript(() => {
    const real = window.matchMedia.bind(window);
    window.matchMedia = (q) => (/display-mode:\s*standalone/.test(q) ? { matches: true, media: q, addEventListener() {}, removeEventListener() {} } : real(q));
  });
  await openApp(page, APP);
  await page.evaluate(() => {
    const e = new Event('beforeinstallprompt', { cancelable: true });
    e.prompt = () => {};
    e.userChoice = Promise.resolve({ outcome: 'dismissed' });
    window.dispatchEvent(e);
  });
  await expect(page.getByRole('button', { name: 'Install app' })).toBeHidden();

  const context = await browser.newContext({ userAgent: IPHONE, viewport: { width: 390, height: 844 } });
  const phone = await context.newPage();
  await openApp(phone, APP);
  await phone.getByRole('button', { name: 'Install app' }).click();
  await expect(phone.locator('#appNote')).toHaveText('Tap Share, then Add to Home Screen.');
  await context.close();
});

test('the shortcuts open Decode and Encode, and leave no ?mode= in the address', async ({ page }) => {
  await openApp(page, APP + '?mode=encode');
  await expect(page.locator('#tabEncode')).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#encodeView')).toBeVisible();
  await expect(page.locator('#encHeader')).toHaveValue(/"alg": "HS256"/);
  expect(new URL(page.url()).search).toBe('');
  expect(new URL(page.url()).pathname).toBe(APP);

  await openApp(page, APP + '?mode=decode');
  await expect(page.locator('#tabDecode')).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#decodeView')).toBeVisible();
  expect(new URL(page.url()).search).toBe('');
});

test('a .jwt file opened with the installed app is decoded like a paste; other files are refused', async ({ page }) => {
  const errors = watchErrors(page);
  await page.addInitScript(fakeLaunchQueue);
  await openApp(page, APP);
  await page.waitForFunction(() => typeof window.__launchConsumer === 'function');
  await page.locator('#tabEncode').click();

  // A shortcut used while the app is open switches the mode.
  await page.evaluate(() => window.__launchConsumer({ files: [], targetURL: location.origin + '/jwt-decode/?mode=decode' }));
  await expect(page.locator('#tabDecode')).toHaveAttribute('aria-selected', 'true');
  await page.locator('#tabEncode').click();

  // The token from the file, with a Bearer prefix and a line break as a paste may have, opens in Decode.
  const c = cases.find((x) => x.name === 'none in disguise');
  await launchFile(page, 'access.jwt', '', 'Bearer ' + c.token + '\n');
  await expect(page.locator('#tabDecode')).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#token')).toHaveValue('Bearer ' + c.token + '\n');
  await expect(page.locator('#token')).toBeFocused();
  await expect(page.locator('#status .pill')).toHaveText('Decoded');
  // The start-up sample's secret, unchanged, isn't used for this token.
  await expect(page.locator('#key')).toHaveValue('');
  // The same checks as a paste: the disguised "none" is flagged.
  await expect(page.locator('#status .alert')).toContainText('a disguised "none"');
  await expect(page.locator('#findings li[data-level="high"]').first()).toBeVisible();
  await expect(page.locator('#appNote')).toBeEmpty();

  // A .txt file works too; an image and a huge file are refused with a message, and the token stays.
  await launchFile(page, 'token.txt', 'text/plain', cases.find((x) => x.name === 'hs256 valid').token);
  await expect(page.locator('#headerOut')).toContainText('HS256');
  const before = await page.locator('#token').inputValue();
  await launchFile(page, 'photo.png', 'image/png', 'not a token');
  await expect(page.locator('#appNote')).toHaveText('Only .jwt and .txt files can be opened. Open a file holding one token.');
  await expect(page.locator('#appNote')).toHaveAttribute('data-kind', 'error');
  await launchFile(page, 'huge.jwt', '', 'x'.repeat(1024 * 1024 + 1));
  await expect(page.locator('#appNote')).toHaveText('That file is over 1 MB, too big to hold a token.');
  await expect(page.locator('#token')).toHaveValue(before);

  // Files are read in memory only: nothing is stored but the theme.
  expect(await page.evaluate(async () => ({
    local: Object.keys(localStorage),
    session: sessionStorage.length,
    databases: indexedDB.databases ? (await indexedDB.databases()).map((d) => d.name) : []
  }))).toEqual({ local: ['jwt-decode.theme'], session: 0, databases: [] });
  expect(errors).toEqual([]);
});

test('from file:// there is no manifest, no Install app, and no console errors', async ({ browser }) => {
  const context = await browser.newContext({ userAgent: IPHONE });
  const page = await context.newPage();
  const errors = watchErrors(page);
  await openApp(page, FILE_URL);
  await expect(page.locator('link[rel="manifest"]')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Install app' })).toBeHidden();
  expect(errors).toEqual([]);
  await context.close();
});
