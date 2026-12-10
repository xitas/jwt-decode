// Encode mode, driven the way a person would. The JSON text work, signing and
// key reading are unit tested (encode.test.js, sign.test.js, jose); these
// check the page wiring and Web Crypto in each browser.
'use strict';

const { test, expect } = require('@playwright/test');
const { openApp } = require('./capture.js');

const b64json = (part) => Buffer.from(part, 'base64url').toString();

async function openEncode(page) {
  await openApp(page, '/');
  await page.locator('#tabEncode').click();
  await expect(page.locator('#encodeView')).toBeVisible();
  await expect(page.locator('#decodeView')).toBeHidden();
}

/* Waits for a made token and returns it. */
async function madeToken(page) {
  await expect(page.locator('#encResult')).toHaveAttribute('data-state', /^(ok|info)$/);
  await expect(page.locator('#encCopy')).toBeEnabled();
  // The parts and dots, without the hidden part names read to screen readers.
  return page.locator('#encParts').evaluate((n) => Array.from(n.querySelectorAll('.h, .dot, .p, .g'), (s) => s.textContent).join(''));
}

test('template, generated key pair, kid, helpers, then Open in Decode shows Verified', async ({ page, context, browserName }) => {
  if (browserName === 'chromium') await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await openApp(page, '/');
  // The mode switch works from the keyboard: arrow keys move between the tabs.
  await page.locator('#tabDecode').focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.locator('#tabEncode')).toBeFocused();
  await expect(page.locator('#tabEncode')).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#encodeView')).toBeVisible();

  await page.getByRole('button', { name: 'OpenID Connect ID token' }).click();
  await page.locator('#encAlg').selectOption('ES384');
  await expect(page.locator('#encHeader')).toHaveValue(/"alg": "ES384"/);
  await expect(page.locator('#encResult')).toHaveText('Paste a private key, or generate a key pair.');
  await page.getByRole('button', { name: 'Generate a key pair' }).click();
  await expect(page.locator('#encKey')).toHaveValue(/^-----BEGIN PRIVATE KEY-----/);
  await expect(page.locator('#encKeyInfo')).toContainText('Understood: EC private key on P-384.');
  await expect(page.locator('#encKeyInfo summary')).toHaveText(['Private key (PEM)', 'Private key (JWK)', 'Public key (PEM)', 'Public key (JWK)', 'Public key set (JWKS)']);
  const thumb = await page.locator('#encKeyInfo .thumbprint').innerText();
  // The one-key JWKS has the thumbprint as its kid.
  await page.locator('#encKeyInfo summary', { hasText: 'Public key set (JWKS)' }).click();
  const jwks = JSON.parse(await page.locator('#encKeyInfo details[open] pre').innerText());
  expect(jwks.keys).toHaveLength(1);
  expect(jwks.keys[0]).toMatchObject({ kty: 'EC', crv: 'P-384', kid: thumb, alg: 'ES384' });
  expect(jwks.keys[0].d).toBeUndefined();
  await page.locator('#encKid').check();
  await expect(page.locator('#encHeader')).toHaveValue(new RegExp('"kid": "' + thumb + '"'));

  // A claim helper changes only its claim; a big number stays exactly as typed.
  await page.locator('#encPayload').fill('{\n  "big": 12345678901234567890123,\n  "exp": 1\n}');
  await page.getByRole('button', { name: 'exp = now + 15 min' }).click();
  const now = Math.floor(Date.parse('2026-06-01T12:00:00Z') / 1000);
  await expect(page.locator('#encPayload')).toHaveValue('{\n  "big": 12345678901234567890123,\n  "exp": ' + (now + 900) + '\n}');
  await expect(page.locator('#encResult')).toHaveText('Signed with ES384.');
  const token = await madeToken(page);
  expect(b64json(token.split('.')[1])).toBe('{"big":12345678901234567890123,"exp":' + (now + 900) + '}');
  expect(JSON.parse(b64json(token.split('.')[0]))).toEqual({ alg: 'ES384', typ: 'JWT', kid: thumb });
  // The same checks as Decode: only a note about the kid.
  await expect(page.locator('#encFindings li')).toHaveCount(1);
  await expect(page.locator('#encFindings li[data-level="info"]')).toContainText('kid "' + thumb + '"');
  await page.locator('#encCopy').click();
  await expect(page.locator('#encCopy')).toHaveText('Copied');
  if (browserName === 'chromium') expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(token);

  // Decode gets the token and the public key, never the private one.
  await page.locator('#encOpen').click();
  await expect(page.locator('#decodeView')).toBeVisible();
  await expect(page.locator('#tabDecode')).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#token')).toHaveValue(token);
  await expect(page.locator('#key')).toHaveValue(/^-----BEGIN PUBLIC KEY-----/);
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'verified');
  await expect(page.locator('#status .pill')).toHaveText('Verified');
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'ok');
});

test('HS with a generated secret, weak secrets warned, and editor errors with line and column', async ({ page }) => {
  await openEncode(page);
  await page.locator('#encAlg').selectOption('HS384');
  await expect(page.locator('#encResult')).toHaveText('Enter a secret, or generate one.');
  await page.locator('#encSecret').fill('secret');
  await expect(page.locator('#encSecretWarn')).toContainText('well-known example value');
  await expect(page.locator('#encSecretWarn')).toContainText('6 bytes long, but HS384 needs at least 48');
  await page.getByRole('button', { name: 'Generate a strong secret' }).click();
  await expect(page.locator('#encSecretEncoding')).toHaveValue('base64');
  await expect(page.locator('#encSecretWarn')).toBeHidden();
  await expect(page.locator('#encResult')).toHaveText('Signed with HS384.');
  await madeToken(page);

  // Errors give the line and column; repeated keys and a different alg are warned.
  await page.locator('#encHeader').fill('{\n  "alg": "HS384",\n  "typ" "JWT"\n}');
  await expect(page.locator('#encHeaderMsg')).toHaveText('Line 3, column 9: Expected ":" after the key, but found "\\"".');
  await expect(page.locator('#encHeader')).toHaveAttribute('aria-invalid', 'true');
  await expect(page.locator('#encResult')).toHaveText('Fix the JSON in the header to make a token.');
  await expect(page.locator('#encCopy')).toBeDisabled();
  await page.locator('#encHeader').fill('{"alg":"HS256","alg":"HS384"}');
  await expect(page.locator('#encHeaderMsg')).toHaveAttribute('data-state', 'warn');
  await expect(page.locator('#encHeaderMsg')).toContainText('The header has 2 alg values.');
  await page.locator('#encHeader').fill('{"alg":"HS384","typ":"JWT"}');
  await expect(page.locator('#encHeaderMsg')).toHaveText('Valid JSON.');

  // A hand-edited alg: Match the header chooses it, when the page can sign with it.
  await page.locator('#encHeader').fill('{"alg":"HS512","typ":"JWT"}');
  await expect(page.locator('#encHeaderMsg')).toContainText('The header\'s alg is "HS512", but the token is signed with HS384.');
  const match = page.getByRole('button', { name: 'Match the header: sign with HS512' });
  await match.focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#encAlg')).toHaveValue('HS512');
  await expect(page.locator('#encAlg')).toBeFocused();
  await expect(page.locator('#encHeaderMsg')).toHaveText('Valid JSON.');
  await expect(page.locator('#encResult')).toHaveText('Signed with HS512.');
  await page.locator('#encHeader').fill('{"alg":"ES256K"}');
  await expect(page.locator('#encHeaderMsg')).toHaveText('The header\'s alg is "ES256K", but the token is signed with HS512. This page can\'t sign with it.');
  await expect(match).toHaveCount(0);
  await page.locator('#encHeader').fill('{"alg":"HS384","typ":"JWT"}');
  await page.locator('#encAlg').selectOption('HS384');

  await page.locator('#encOpen').click();
  await expect(page.locator('#secretEncoding')).toHaveValue('base64');
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'verified');
});

test('none: a warning, an empty signature, and the checks say so', async ({ page }) => {
  await openEncode(page);
  await page.locator('#encAlg').selectOption('none');
  await expect(page.locator('#encNoneWarn')).toBeVisible();
  await expect(page.locator('#encNoneWarn')).toHaveText('Tokens with alg none have no signature. A server must never accept them.');
  await expect(page.locator('#encSecretBox')).toBeHidden();
  await expect(page.locator('#encKeyBox')).toBeHidden();
  const token = await madeToken(page);
  expect(token.endsWith('.')).toBe(true);
  expect(JSON.parse(b64json(token.split('.')[0])).alg).toBe('none');
  await expect(page.locator('#encFindings li[data-level="high"]')).not.toHaveCount(0);
});

test('Clear keys, and closing the page, forget every key', async ({ page }) => {
  await openEncode(page);
  await page.locator('#encAlg').selectOption('RS256');
  await page.getByRole('button', { name: 'Generate a key pair' }).click();
  await madeToken(page);
  await page.getByRole('button', { name: 'Clear keys' }).click();
  await expect(page.locator('#encKey')).toHaveValue('');
  await expect(page.locator('#encKeyInfo')).toBeHidden();
  await expect(page.locator('#encCopy')).toBeDisabled();
  await expect(page.locator('#encParts')).toHaveText('The token appears here.');
  await expect(page.locator('#encResult')).toHaveText('Keys cleared. Paste a private key, or generate a key pair.');

  await page.locator('#encAlg').selectOption('HS256');
  await page.getByRole('button', { name: 'Generate a strong secret' }).click();
  await page.locator('#encOpen').click();
  await expect(page.locator('#key')).not.toHaveValue('');
  await page.evaluate(() => window.dispatchEvent(new Event('pagehide')));
  await expect(page.locator('#key')).toHaveValue('');
  await expect(page.locator('#encSecret')).toHaveValue('');
});

test('nothing is stored after encoding with every kind of key', async ({ page }) => {
  await openEncode(page);
  const algs = ['HS256', 'RS256', 'PS512', 'ES256', 'ES512', 'none'];
  if (await page.locator('#encAlg option[value="EdDSA"]').count()) algs.push('EdDSA');
  for (const alg of algs) {
    await page.locator('#encAlg').selectOption(alg);
    if (alg.startsWith('HS')) await page.getByRole('button', { name: 'Generate a strong secret' }).click();
    else if (alg !== 'none') await page.getByRole('button', { name: 'Generate a key pair' }).click();
    await expect(page.locator('#encResult')).toHaveText(alg === 'none' ? 'Made a token with no signature (alg none).' : 'Signed with ' + alg + '.');
  }
  // A pasted private JWK as well.
  await page.locator('#encAlg').selectOption('ES256');
  await page.getByRole('button', { name: 'Generate a key pair' }).click();
  await page.locator('#encKeyInfo summary', { hasText: 'Private key (JWK)' }).click();
  const jwk = await page.locator('#encKeyInfo details[open] pre').innerText();
  await page.locator('#encKey').fill(jwk);
  await expect(page.locator('#encResult')).toHaveText('Signed with ES256.');
  await page.locator('#encOpen').click();
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'verified');

  const stored = await page.evaluate(async () => ({
    local: Object.keys(localStorage),
    session: sessionStorage.length,
    cookie: document.cookie,
    databases: indexedDB.databases ? (await indexedDB.databases()).map((d) => d.name) : [],
    caches: typeof caches === 'undefined' ? [] : await caches.keys()
  }));
  expect(stored).toEqual({ local: ['jwt-decode.theme'], session: 0, cookie: '', databases: [], caches: [] });
});
