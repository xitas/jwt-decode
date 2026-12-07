// Known bugs that need a real page, recorded with test.fail(): each test
// states the correct behaviour, so it fails today and Playwright counts that
// as expected. When a bug is fixed the test passes, which Playwright reports
// as an error: then remove test.fail() so the test guards the fix.
// Bugs in pure logic are in tests/unit/known-bugs.test.js.
'use strict';

const { test, expect } = require('@playwright/test');
const { openApp } = require('./capture.js');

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
