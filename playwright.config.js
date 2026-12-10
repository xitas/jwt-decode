// Browser tests: only what needs a real page (loading, clicks, keyboard,
// copying, layout and Web Crypto in each browser). Pure logic is unit tested.
'use strict';

const { defineConfig, devices } = require('@playwright/test');

const PORT = 4173;

module.exports = defineConfig({
  testDir: 'tests/browser',
  fullyParallel: true,
  workers: process.env.CI ? 2 : '50%',
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? 'github' : 'list',
  use: {
    baseURL: 'http://127.0.0.1:' + PORT + '/',
    locale: 'en-US',
    timezoneId: 'UTC',
    // Kept in test-results/ only when a test fails; CI uploads them.
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    // The service worker would serve kept files: only the offline, update and
    // install tests allow it, with test.use({ serviceWorkers: 'allow' }).
    serviceWorkers: 'block'
  },
  webServer: {
    command: 'node tools/serve.js ' + PORT,
    url: 'http://127.0.0.1:' + PORT + '/',
    reuseExistingServer: !process.env.CI
  },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'] } },
    { name: 'firefox', use: { ...devices['Desktop Firefox'] } }
  ]
});
