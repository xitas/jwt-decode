/*
 * Shared helpers for the browser tests and tools/capture.js: open the page
 * with a frozen clock, feed it a fixture case, and record everything it shows.
 *
 * The recorded state is used to prove refactors change nothing: it is compared
 * with tests/fixtures/baseline.json. Signatures made with keys generated for
 * the run are replaced by "[signature]" so recordings are the same every run.
 */
'use strict';

const path = require('path');
const { pathToFileURL } = require('url');
const { FIXED_NOW, build, maskSignature } = require('../fixtures/cases.js');

const ROOT = path.resolve(__dirname, '..', '..');
const FILE_URL = pathToFileURL(path.join(ROOT, 'index.html')).href;
const CONTEXT_OPTIONS = { locale: 'en-US', timezoneId: 'UTC' };

/* Open the page with Date frozen at FIXED_NOW and wait for the sample token to verify. */
async function openApp(page, url) {
  await page.clock.setFixedTime(FIXED_NOW);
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
    $('secretEncoding').value = c.encoding || 'text';
    $('token').value = c.token;
    $('token').dispatchEvent(new Event('input', { bubbles: true }));
  }, c);
  // Also wait for key details that are still being worked out (thumbprints).
  await page.waitForFunction(() =>
    document.getElementById('status').dataset.state !== 'capture-pending' &&
    document.getElementById('verifyResult').dataset.state !== 'capture-pending' &&
    !document.querySelector('[data-pending]'));
}

/* Everything the page shows, as plain data, with the case's random signature masked. */
async function readState(page, c) {
  const state = await page.evaluate(() => {
    const $ = (id) => document.getElementById(id);
    return {
      status: {
        state: $('status').dataset.state, pill: $('status').querySelector('.pill').textContent, msg: $('status').querySelector('.msg').textContent,
        alerts: Array.from($('status').querySelectorAll('.alert'), (a) => a.textContent)
      },
      // Each finding as "level: text"; the note shown when there are none, as it is.
      findings: Array.from($('findings').children, (li) => (li.dataset.level ? li.dataset.level + ': ' + li.querySelector('.text').textContent : li.textContent)),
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
        encodingShown: !$('encodingRow').hidden,
        encoding: $('secretEncoding').value,
        state: $('verifyResult').dataset.state,
        text: $('verifyResult').textContent
      },
      // Values that differ for every generated key (thumbprints, converted
      // keys) are marked data-random and replaced, so recordings compare.
      keyDetails: (() => {
        const d = $('keyDetails').cloneNode(true);
        d.querySelectorAll('[data-random]').forEach((n) => { n.textContent = '[random]'; });
        return d.hidden ? null : d.textContent;
      })(),
      main: (() => {
        const m = document.querySelector('main').cloneNode(true);
        m.querySelectorAll('[data-random]').forEach((n) => { n.textContent = '[random]'; });
        return m.outerHTML;
      })()
    };
  });
  return maskSignature(state, c && c.signature);
}

/* Record the initial sample and every case on one page. */
async function captureAll(page, url, cases) {
  await openApp(page, url);
  // The sample is signed with a new random secret on each load, so mask its signature too.
  const sampleSignature = (await page.inputValue('#token')).split('.')[2];
  const out = { 'initial sample': await readState(page, { signature: sampleSignature }) };
  for (const c of cases) {
    await enterCase(page, c);
    out[c.name] = await readState(page, c);
  }
  return out;
}

module.exports = { build, FILE_URL, CONTEXT_OPTIONS, openApp, enterCase, readState, captureAll };
