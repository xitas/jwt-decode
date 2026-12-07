// Known bugs that need a real page, recorded with test.fail(): each test
// states the correct behaviour, so it fails today and Playwright counts that
// as expected. When a bug is fixed the test passes, which Playwright reports
// as an error: then remove test.fail() so the test guards the fix.
// Bugs in pure logic are in tests/unit/known-bugs.test.js.
'use strict';

const { test, expect } = require('@playwright/test');
const { FIXED_NOW } = require('../fixtures/cases.js');
const { build, openApp, enterCase } = require('./capture.js');

const { cases } = build();
const byName = (n) => cases.find((c) => c.name === n);
const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

// This is page logic, the same in every browser, so one browser is enough.
test.skip(({ browserName }) => browserName !== 'chromium', 'checked in Chromium only');

test('the three token parts are told apart by more than color', async ({ page }) => {
  test.fail(true, 'the parts differ only by color, which some people cannot see');
  await openApp(page, '/');
  const labelled = await page.evaluate(() => {
    const parts = document.getElementById('parts');
    const spans = ['h', 'p', 'g'].map((c) => parts.querySelector('span.' + c));
    const named = spans.every((s) => s.title || s.getAttribute('aria-label') || s.getAttribute('aria-describedby'));
    const words = /header/i.test(parts.innerText) && /payload/i.test(parts.innerText) && /signature/i.test(parts.innerText);
    return named || words;
  });
  expect(labelled).toBe(true);
});

test('a signature whose length is 1 more than a multiple of 4 shows an error', async ({ page }) => {
  test.fail(true, 'the page throws "not valid Base64URL" and keeps showing the previous status');
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  // No frozen clock here: Playwright's clock swallows errors thrown in timers.
  await page.goto('/');
  await page.waitForFunction(() => document.getElementById('verifyResult').dataset.state === 'ok');
  await page.evaluate(() => { document.getElementById('status').dataset.state = 'capture-pending'; });
  // Wait for either outcome of the update: an error, or a new status.
  const done = Promise.race([
    page.waitForEvent('pageerror'),
    page.waitForFunction(() => document.getElementById('status').dataset.state !== 'capture-pending')
  ]);
  await page.locator('#token').fill(enc({ alg: 'HS256' }) + '.' + enc({ sub: 'x' }) + '.abcde');
  await done;
  expect(errors).toEqual([]);
  expect(await page.locator('#status').getAttribute('data-state')).toBe('invalid');
});

test('clicking Copy twice still turns the button back to "Copy"', async ({ page, context }) => {
  test.fail(true, 'the second click saves "Copied" as the label to restore');
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.clock.install({ time: FIXED_NOW });
  await page.goto('/');
  await page.waitForFunction(() => document.getElementById('verifyResult').dataset.state === 'ok');
  await page.locator('#copyHeader').click();
  await expect(page.locator('#copyHeader')).toHaveText('Copied');
  await page.locator('#copyHeader').click();
  await page.clock.runFor(5000); // past every label timer
  expect(await page.locator('#copyHeader').textContent()).toBe('Copy');
});

test('an algorithm that cannot be verified is not described as a secret', async ({ page }) => {
  test.fail(true, 'for EdDSA, none and other unsupported algorithms the box says "Secret"');
  await openApp(page, '/');
  await enterCase(page, byName('unsupported alg'));
  expect(await page.locator('#keyLabel').textContent()).not.toBe('Secret');
  expect(await page.locator('#keyHint').textContent()).not.toContain('The secret is used exactly as typed');
});

test('the status does not say the signature is unchecked after it was verified', async ({ page }) => {
  test.fail(true, 'the status always ends "The signature is not checked unless you enter a key."');
  await openApp(page, '/');
  await enterCase(page, byName('hs256 valid'));
  expect(await page.locator('#verifyResult').getAttribute('data-state')).toBe('ok');
  expect(await page.locator('#status .msg').textContent()).not.toContain('not checked unless you enter a key');
});
