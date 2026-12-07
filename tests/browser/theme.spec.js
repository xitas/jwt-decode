// The System / Light / Dark switch: it follows the system by default and as
// it changes, remembers only the theme, and is applied before the first paint.
'use strict';

const { test, expect } = require('@playwright/test');
const { build, openApp, enterCase } = require('./capture.js');

const theme = (page) => page.evaluate(() => document.documentElement.getAttribute('data-theme'));
const pressed = (page) => page.locator('.theme-switch [aria-pressed="true"]').getAttribute('data-theme-choice');
const colorScheme = (page) => page.evaluate(() => getComputedStyle(document.documentElement).colorScheme);
const themeColor = (page) => page.evaluate(() => [
  document.querySelector('meta[name="theme-color"]').content,
  getComputedStyle(document.documentElement).getPropertyValue('--bg').trim()
]);

test('System follows live changes; Light and Dark are remembered and applied before paint', async ({ page }) => {
  // Record the theme at the moment <body> is created, before anything is drawn.
  await page.addInitScript(() => {
    new MutationObserver((list, obs) => {
      if (document.body) {
        window.themeAtFirstBody = document.documentElement.getAttribute('data-theme');
        obs.disconnect();
      }
    }).observe(document, { childList: true, subtree: true });
  });

  await page.emulateMedia({ colorScheme: 'light' });
  await openApp(page, '/');
  expect(await pressed(page)).toBe('system');
  expect(await theme(page)).toBe('light');
  expect(await colorScheme(page)).toBe('light');
  await page.emulateMedia({ colorScheme: 'dark' });
  await expect.poll(() => theme(page)).toBe('dark');
  expect(await colorScheme(page)).toBe('dark');
  const [meta, bg] = await themeColor(page);
  expect(meta).toBe(bg);

  // Light by keyboard, then reload: it sticks, even though the system is dark.
  await page.locator('[data-theme-choice="light"]').focus();
  await page.keyboard.press('Enter');
  expect(await theme(page)).toBe('light');
  expect(await pressed(page)).toBe('light');
  expect(await page.evaluate(() => ({ ...localStorage }))).toEqual({ 'jwt-decode.theme': 'light' });
  await page.reload();
  expect(await page.evaluate(() => window.themeAtFirstBody)).toBe('light');
  expect(await pressed(page)).toBe('light');
  expect(await colorScheme(page)).toBe('light');
  const [meta2, bg2] = await themeColor(page);
  expect(meta2).toBe(bg2);
  expect(meta2).not.toBe(meta);

  // Dark, then System again, which follows the system (and is stored as "system").
  await page.locator('[data-theme-choice="dark"]').click();
  await page.emulateMedia({ colorScheme: 'light' });
  expect(await theme(page)).toBe('dark');
  await page.locator('[data-theme-choice="system"]').click();
  expect(await theme(page)).toBe('light');
  expect(await page.evaluate(() => ({ ...localStorage }))).toEqual({ 'jwt-decode.theme': 'system' });

  // The switch has a name and each button says what it does.
  await expect(page.locator('.theme-switch')).toHaveAttribute('aria-label', 'Color theme');
  await expect(page.locator('[data-theme-choice="dark"]')).toHaveAccessibleName('Use the dark color theme');
});

test('tokens and keys are never stored', async ({ page }) => {
  await openApp(page, '/');
  await page.locator('[data-theme-choice="dark"]').click();
  const c = build().cases.find((x) => x.name === 'rs256 valid');
  await enterCase(page, c);
  await page.locator('#copyPayload').click();
  const stored = await page.evaluate(() => ({ local: { ...localStorage }, session: { ...sessionStorage }, cookie: document.cookie }));
  expect(stored).toEqual({ local: { 'jwt-decode.theme': 'dark' }, session: {}, cookie: '' });
});

test('a choice under the old shared "theme" key is carried over once and never removed', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'light' });
  await page.goto('/');
  // Pretend this is a first visit by someone who chose Dark before the key was renamed.
  await page.evaluate(() => { localStorage.clear(); localStorage.setItem('theme', 'dark'); });
  await page.reload();
  expect(await theme(page)).toBe('dark');
  expect(await pressed(page)).toBe('dark');
  expect(await page.evaluate(() => ({ ...localStorage }))).toEqual({ theme: 'dark', 'jwt-decode.theme': 'dark' });

  // Choosing System sticks, even though the old key (perhaps another app's) still says dark.
  await page.locator('[data-theme-choice="system"]').click();
  await page.reload();
  expect(await theme(page)).toBe('light');
  expect(await page.evaluate(() => ({ ...localStorage }))).toEqual({ theme: 'dark', 'jwt-decode.theme': 'system' });

  // Another app's value that is not a theme choice is left alone and not carried over.
  await page.evaluate(() => { localStorage.clear(); localStorage.setItem('theme', 'solarized'); });
  await page.reload();
  expect(await page.evaluate(() => ({ ...localStorage }))).toEqual({ theme: 'solarized', 'jwt-decode.theme': 'system' });
});
