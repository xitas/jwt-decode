/*
 * Shared helpers for the browser tests and tools/capture.js: open the page
 * with a frozen clock, feed it a fixture case, and record everything it shows.
 *
 * The recorded state is used to prove refactors change nothing: it is compared
 * with tests/fixtures/baseline/<browser>.json.
 */
'use strict';

const path = require('path');
const { pathToFileURL } = require('url');
const fixtures = require('../fixtures/cases.json');

const ROOT = path.resolve(__dirname, '..', '..');
const FILE_URL = pathToFileURL(path.join(ROOT, 'index.html')).href;
const CONTEXT_OPTIONS = { locale: 'en-US', timezoneId: 'UTC' };

/* Open the page with Date frozen at fixtures.fixedNow and wait for the sample token to verify. */
async function openApp(page, url) {
  await page.clock.setFixedTime(fixtures.fixedNow);
  await page.goto(url);
  await page.waitForFunction(() => document.getElementById('verifyResult').dataset.state === 'ok');
}

/*
 * Enter a case's token and key, then wait until the page has finished:
 * the status and verify result are first marked as pending, and every update
 * overwrites both, so no fixed sleep is needed.
 */
async function enterCase(page, c) {
  await page.evaluate((c) => {
    const $ = (id) => document.getElementById(id);
    $('status').dataset.state = 'capture-pending';
    $('verifyResult').dataset.state = 'capture-pending';
    $('key').value = c.key || '';
    $('b64').checked = !!c.b64;
    $('token').value = c.token;
    $('token').dispatchEvent(new Event('input', { bubbles: true }));
  }, c);
  await page.waitForFunction(() =>
    document.getElementById('status').dataset.state !== 'capture-pending' &&
    document.getElementById('verifyResult').dataset.state !== 'capture-pending');
}

/* Everything the page shows, as plain data. */
function readState(page) {
  return page.evaluate(() => {
    const $ = (id) => document.getElementById(id);
    return {
      status: { state: $('status').dataset.state, pill: $('status').querySelector('.pill').textContent, msg: $('status').querySelector('.msg').textContent },
      warnings: $('warnings').hidden ? [] : Array.from($('warnings').children, (li) => li.textContent),
      parts: $('parts').hidden ? null : $('parts').innerHTML,
      header: $('headerOut').innerHTML,
      payload: $('payloadOut').innerHTML,
      signature: $('sigOut').innerHTML,
      sigMeta: $('sigMeta').textContent,
      claims: $('claimsPane').hidden ? null : $('claims').innerHTML,
      verify: {
        alg: $('verifyAlg').textContent,
        label: $('keyLabel').textContent,
        placeholder: $('key').placeholder,
        hint: $('keyHint').textContent,
        b64Shown: !$('b64row').hidden,
        state: $('verifyResult').dataset.state,
        text: $('verifyResult').textContent
      },
      main: document.querySelector('main').outerHTML
    };
  });
}

/* Record the initial sample and every fixture case on one page. */
async function captureAll(page, url) {
  await openApp(page, url);
  const out = { 'initial sample': await readState(page) };
  for (const c of fixtures.cases) {
    await enterCase(page, c);
    out[c.name] = await readState(page);
  }
  return out;
}

module.exports = { fixtures, FILE_URL, CONTEXT_OPTIONS, openApp, enterCase, readState, captureAll };
