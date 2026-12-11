// One flow per area of the page, driven the way a person would: typing,
// clicking and the keyboard. Details of every message are covered by the
// unit tests and baseline.spec.js; these check the page wiring in each browser.
'use strict';

const { test, expect } = require('@playwright/test');
const { build, openApp } = require('./capture.js');

const { cases } = build();
const byName = (n) => cases.find((c) => c.name === n);
const ALLOWED_HOSTS = ['127.0.0.1:4173']; // the page itself: no external requests at all

test('paste and decode: header, payload, claims, parts and signature', async ({ page }) => {
  const hosts = new Set();
  page.on('request', (r) => hosts.add(new URL(r.url()).host));
  await openApp(page, '/');

  const c = byName('rs256 valid');
  await page.locator('#key').fill('');
  await page.locator('#token').fill('');
  await page.locator('#token').focus();
  await page.keyboard.insertText('Bearer ' + c.token);

  await expect(page.locator('#status')).toHaveAttribute('data-state', 'ok');
  await expect(page.locator('#status .pill')).toHaveText('Decoded');
  await expect(page.locator('#headerOut')).toContainText('"alg": "RS256"', { useInnerText: true }); // visible text, without tooltips
  await expect(page.locator('#headerOut .k').first()).toHaveText('"alg"');
  await expect(page.locator('#payloadOut')).toContainText('"sub": "user_1234"', { useInnerText: true }); // visible text, without tooltips
  await expect(page.locator('#parts span.h')).toHaveText(c.token.split('.')[0]);
  await expect(page.locator('#parts span.g')).toHaveText(c.token.split('.')[2]);
  await expect(page.locator('#sigOut')).toHaveText(c.token.split('.')[2]);
  // The parts differ by more than color: underline style, a legend, and names for screen readers.
  const styles = await page.evaluate(() => ['h', 'p', 'g'].map((k) => getComputedStyle(document.querySelector('#parts span.' + k)).textDecorationStyle));
  expect(new Set(styles).size).toBe(3);
  await expect(page.locator('#decodeView .parts-legend')).toBeVisible();
  await expect(page.locator('#decodeView .parts-legend')).toHaveText('Header Payload Signature');
  await expect(page.locator('#parts .sr-only')).toHaveText(['Header: ', 'Payload: ', 'Signature: ']);
  expect(await page.locator('#parts').evaluate((el) => el.textContent.startsWith('Header: ' + el.querySelector('.h').textContent))).toBe(true);
  await expect(page.locator('#sigMeta')).toHaveText('256 bytes');
  // Each <dt> is the label followed by the claim name in <code>.
  await expect(page.locator('#claims .claims-group')).toHaveText(['Registered', 'OpenID Connect', 'Other']);
  await expect(page.locator('#claims dl').first().locator('dt')).toHaveText(['Issueriss', 'Subjectsub', 'Audienceaud', 'Expiresexp', 'Not valid beforenbf', 'Issued atiat', 'Token IDjti']);
  await expect(page.locator('#claims dd').nth(2).locator('li')).toHaveText(['my-app', 'admin-api']);
  await expect(page.locator('#keyLabel')).toHaveText('Public key (PEM or JWK)');
  await expect(page.locator('#verifyAlg')).toHaveText('alg: RS256');
  await expect(page.locator('#encodingRow')).toBeHidden();
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'idle');

  expect([...hosts].filter((h) => !ALLOWED_HOSTS.includes(h))).toEqual([]);
});

test('sample and Clear, by mouse and keyboard', async ({ page }) => {
  await openApp(page, '/');
  // The panes, invisible until the sample is drawn (so nothing jumps), are shown.
  await expect(page.locator('html')).not.toHaveAttribute('data-starting');
  await expect(page.locator('#decodeView .layout')).toHaveCSS('visibility', 'visible');
  // A strong secret made for this load: 32 random bytes as Base64URL.
  await expect(page.locator('#key')).toHaveValue(/^[A-Za-z0-9_-]{43}$/);
  await expect(page.locator('#secretEncoding')).toHaveValue('base64');
  await expect(page.locator('#findings')).toHaveText('No problems found.');
  await expect(page.locator('#payloadOut')).toContainText('"name": "Amina Rauf"', { useInnerText: true }); // visible text, without tooltips

  // Clear by keyboard empties both fields and puts focus back in the token box.
  await page.locator('#btnClear').focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'empty');
  await expect(page.locator('#status .msg')).toHaveText('Paste a token on the left to begin.');
  await expect(page.locator('#token')).toBeFocused();
  await expect(page.locator('#token')).toHaveValue('');
  await expect(page.locator('#key')).toHaveValue('');
  await expect(page.locator('#headerOut .placeholder')).toHaveText('The decoded header appears here.');
  await expect(page.locator('#parts')).toBeHidden();
  await expect(page.locator('#claimsPane')).toBeHidden();
  await expect(page.locator('#verifyResult')).toHaveText('Decode a token first, then enter a key to check the signature.');

  // Load sample by keyboard: Space opens the menu on its first item, the
  // arrow keys move, Enter picks; focus returns to the button.
  await page.locator('#btnSample').focus();
  await page.keyboard.press('Space');
  await expect(page.locator('#sampleMenu')).toBeVisible();
  await expect(page.locator('#btnSample')).toHaveAttribute('aria-expanded', 'true');
  await expect(page.locator('[data-sample="clean"]')).toBeFocused();
  await page.keyboard.press('ArrowDown');
  await expect(page.locator('[data-sample="none-disguised"]')).toBeFocused();
  await page.keyboard.press('ArrowUp');
  await page.keyboard.press('Enter');
  await expect(page.locator('#sampleMenu')).toBeHidden();
  await expect(page.locator('#btnSample')).toBeFocused();
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'ok');
  await expect(page.locator('#key')).toHaveValue(/^[A-Za-z0-9_-]{43}$/);
  await page.keyboard.press('Tab');
  await expect(page.locator('#btnClear')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.locator('#token')).toBeFocused();

  // Clear by mouse, then the sample again by mouse.
  await page.locator('#btnClear').click();
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'empty');
  await page.locator('#btnSample').click();
  await page.locator('[data-sample="clean"]').click();
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'ok');
  await expect(page.locator('#secretEncoding')).toHaveValue('base64');

  // Escape, or a click elsewhere, closes the menu without loading anything.
  await page.locator('#btnSample').click();
  await page.keyboard.press('Escape');
  await expect(page.locator('#sampleMenu')).toBeHidden();
  await expect(page.locator('#btnSample')).toBeFocused();
  await page.locator('#btnSample').click();
  await page.locator('h1').click();
  await expect(page.locator('#sampleMenu')).toBeHidden();
  await expect(page.locator('#btnSample')).toHaveAttribute('aria-expanded', 'false');
});

/*
 * Paste text into the token box as a person would: a real Ctrl+V in Chromium,
 * a paste input event in Firefox (whose clipboard Playwright can't fill).
 */
async function pasteToken(page, browserName, context, text) {
  await page.locator('#token').fill('');
  await page.locator('#token').focus();
  if (browserName === 'chromium') {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.evaluate((t) => navigator.clipboard.writeText(t), text);
    await page.keyboard.press('ControlOrMeta+V');
  } else {
    await page.locator('#token').evaluate((box, t) => {
      box.value = t;
      box.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertFromPaste', data: t }));
    }, text);
  }
}

test('a pasted token is not checked against the sample\'s leftover secret, but a key the user changed stays', async ({ page, context, browserName }) => {
  await openApp(page, '/');
  const sampleKey = await page.locator('#key').inputValue();
  const other = byName('hs256 valid').token;

  // Typing in the token box (changing the sample) keeps the key: the check then fails, as it should.
  await page.locator('#token').press('End');
  await page.keyboard.type('x');
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'bad');
  await expect(page.locator('#key')).toHaveValue(sampleKey);

  // Pasting another token while the key box still holds the sample's secret: the key box is cleared.
  await pasteToken(page, browserName, context, other);
  await expect(page.locator('#key')).toHaveValue('');
  await expect(page.locator('#verifyResult')).toHaveText('Enter a key to check the signature.');
  await expect(page.locator('#status .pill')).not.toHaveText('Signature invalid');

  // A key the user typed or changed is never cleared, even if it started as the sample's.
  await page.locator('#btnSample').click();
  await page.getByRole('menuitem', { name: 'Clean sample' }).click();
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'verified');
  await page.locator('#key').press('End');
  await page.keyboard.press('Backspace');
  const changed = await page.locator('#key').inputValue();
  await pasteToken(page, browserName, context, other);
  await expect(page.locator('#key')).toHaveValue(changed);
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'bad');
  // Changing only the encoding counts as a change too.
  await page.locator('#btnSample').click();
  await page.getByRole('menuitem', { name: 'Clean sample' }).click();
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'verified');
  await page.locator('#secretEncoding').selectOption('text');
  await pasteToken(page, browserName, context, other);
  await expect(page.locator('#key')).not.toHaveValue('');
});

test('pasting a key set (JWKS) picks the key by kid and says which one', async ({ page }) => {
  await openApp(page, '/');
  const c = byName('key set picked by kid'); // an RS256 token with kid "rsa-1"
  await page.locator('#token').fill(c.token);
  await page.locator('#key').fill(c.key);
  await expect(page.locator('#verifyResult')).toHaveText('Signature verified with the key with kid "rsa-1" in the key set. The token was signed with this key and has not been changed.');
  // What was understood: the set, the key used and its thumbprint.
  const details = page.locator('#keyDetails');
  await expect(details).toContainText('Key set (JWKS) with 3 keys. Used for this token:');
  await expect(details).toContainText('The key with kid "rsa-1": RSA public key, 2048 bits.');
  await expect(details.locator('.thumbprint')).toHaveText(/^[A-Za-z0-9_-]{43}$/);

  // A kid that is the key's own thumbprint is pointed out.
  const crypto = require('crypto');
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const thumb = crypto.createHash('sha256').update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest('base64url');
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const input = enc({ alg: 'ES256', kid: thumb }) + '.' + enc({ sub: 'x' });
  const sig = crypto.sign('sha256', Buffer.from(input), { key: pair.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  await page.locator('#token').fill(input + '.' + sig);
  await page.locator('#key').fill(JSON.stringify(jwk));
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'ok');
  await expect(details).toContainText('Understood: EC public key on curve P-256, from a JWK.');
  await expect(details.locator('.thumbprint')).toHaveText(thumb);
  await expect(details).toContainText("This matches the token's kid.");
  await page.locator('#token').fill(c.token);

  // A set whose keys don't fit is explained.
  const ecOnly = JSON.stringify({ keys: [JSON.parse(c.key).keys[0]] });
  await page.locator('#key').fill(ecOnly);
  await expect(page.locator('#verifyResult')).toHaveText('No key in this set has kid "rsa-1", and none of its 1 key fits RS256.');
});

test('a PKCS#1 key is converted, described and offered as PEM and JWK to copy', async ({ page, context, browserName }) => {
  if (browserName === 'chromium') await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await openApp(page, '/');
  const c = byName('pkcs1 public key');
  await page.locator('#token').fill(c.token);
  await page.locator('#key').fill(c.key);
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'ok');
  const details = page.locator('#keyDetails');
  await expect(details).toContainText('Understood: RSA public key, 2048 bits, converted from a PKCS#1 RSA public key.');
  await expect(details.locator('.convert summary')).toHaveText(['As PEM (SPKI)', 'As JWK']);

  // Open "As JWK" by keyboard and copy it.
  const expected = require('crypto').createPublicKey(c.key).export({ format: 'jwk' });
  const jwkBox = details.locator('.convert').nth(1);
  await jwkBox.locator('summary').focus();
  await page.keyboard.press('Enter');
  await expect(jwkBox.locator('pre')).toBeVisible();
  expect(JSON.parse(await jwkBox.locator('pre').textContent())).toEqual(expected);
  await jwkBox.locator('button').click();
  await expect(jwkBox.locator('button')).toHaveText('Copied');
  if (browserName === 'chromium') expect(JSON.parse(await page.evaluate(() => navigator.clipboard.readText()))).toEqual(expected);

  // Never for a secret.
  await page.locator('#token').fill(byName('hs256 valid').token);
  await page.locator('#secretEncoding').selectOption('text'); // the sample's was Base64
  await page.locator('#key').fill('k'.repeat(40));
  await expect(details).toHaveText('Understood: HMAC secret, 40 bytes.');
  await expect(details.locator('.convert')).toHaveCount(0);
});

test('known keys explain themselves in a tooltip, by mouse and by keyboard', async ({ page }) => {
  await openApp(page, '/');
  const exp = page.locator('#payloadOut .tip', { hasText: '"exp"' });
  const tooltip = page.locator('#' + await exp.getAttribute('aria-describedby'));
  await expect(tooltip).toBeHidden();
  await expect(tooltip).toHaveAttribute('role', 'tooltip');
  await expect(tooltip).toHaveText('Expires: When the token stops being valid. Source: RFC 7519 (JSON Web Token).');

  // Mouse: shown on hover, hidden with Escape, shown again on the next hover.
  await exp.hover();
  await expect(tooltip).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(tooltip).toBeHidden();
  await page.locator('h1').hover();
  await exp.hover();
  await expect(tooltip).toBeVisible();
  // Scrolling hides it rather than moving it along; the next hover shows it again.
  await page.evaluate(() => { document.getElementById('payloadOut').dispatchEvent(new Event('scroll')); });
  await expect(tooltip).toBeHidden();
  await page.locator('h1').hover();
  await exp.hover();
  await expect(tooltip).toBeVisible();
  await page.locator('h1').hover();

  // Keyboard: Tab reaches the keys, focus shows the tooltip, Escape hides it.
  const alg = page.locator('#headerOut .tip', { hasText: '"alg"' });
  await alg.focus();
  await expect(alg).toBeFocused();
  const algTip = page.locator('#' + await alg.getAttribute('aria-describedby'));
  await expect(algTip).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(algTip).toBeHidden();
  await page.keyboard.press('Tab');
  await expect(page.locator('#headerOut .tip', { hasText: '"typ"' })).toBeFocused();
  await expect(page.locator('#headerOut .tooltip', { hasText: /^Type:/ })).toBeVisible();

  // Screen readers get the description from aria-describedby.
  await expect(alg).toHaveAccessibleDescription(/^Algorithm: How the token is signed/);
  // Unknown names have no tooltip and are not tab stops.
  await expect(page.locator('#payloadOut .k', { hasText: '"role"' })).not.toHaveAttribute('tabindex', '0');
});

test('the claims table groups every claim, with descriptions, dates and lists', async ({ page }) => {
  await openApp(page, '/');
  await page.locator('#token').fill(byName('oidc and oauth claims').token);
  const claims = page.locator('#claims');
  await expect(claims.locator('.claims-group')).toHaveText(['Registered', 'OpenID Connect', 'OAuth', 'Other']);
  const group = (i) => claims.locator('dl').nth(i);
  await expect(group(0).locator('dt code')).toHaveText(['iss', 'sub', 'aud', 'exp', 'iat']);
  await expect(group(1).locator('dt code')).toHaveText(['auth_time', 'updated_at', 'email', 'email_verified', 'given_name', 'amr']);
  await expect(group(2).locator('dt code')).toHaveText(['scope', 'roles', 'client_id']);
  await expect(group(3).locator('dt')).toHaveText(['tenant', 'features']);
  // Known claims have a label and a description; unknown ones only their name and value.
  const row = (name) => claims.locator('dt', { has: page.locator('code', { hasText: new RegExp('^' + name + '$') }) }).locator('xpath=following-sibling::dd[1]');
  await expect(row('client_id').locator('.about')).toHaveText('The OAuth client the token was issued to.');
  await expect(row('tenant')).toHaveText('acme');
  await expect(row('features')).toHaveText('{"beta":true}');
  // Every time claim is a date, read at the clock settings.
  await expect(row('auth_time')).toContainText('Jun 1, 2026, 10:00:00 AM');
  await expect(row('auth_time').locator('.sub')).toHaveText('2026-06-01T10:00:00Z · 2 hours ago');
  await expect(row('updated_at').locator('.sub')).toHaveText('2026-05-02T12:00:00Z · 30 days ago');
  await page.locator('#checkAt').fill('2026-06-01T11:00:00');
  await expect(row('auth_time').locator('.sub')).toHaveText('2026-06-01T10:00:00Z · 1 hour ago');
  // Lists: scope split on spaces, roles and amr from arrays.
  await expect(row('scope').locator('li')).toHaveText(['openid', 'profile', 'email']);
  await expect(row('roles').locator('li')).toHaveText(['admin', 'editor']);
  await expect(row('amr').locator('li')).toHaveText(['pwd', 'otp']);
});

test('a nested token opens in place, with a breadcrumb back, at most 5 levels deep', async ({ page }) => {
  await openApp(page, '/');
  const crumbs = page.locator('#crumbs');
  const outer = byName('nested id_token');
  await page.locator('#token').fill(outer.token);
  await expect(crumbs).toBeHidden();
  await expect(page.locator('#partsOf')).toHaveText('Parts of: pasted token');
  // Only the real token gets a button, not the version number that looks like one.
  await expect(page.locator('#claims .open-nested')).toHaveCount(1);
  await page.locator('#claims .open-nested').click();
  await expect(crumbs).toBeVisible();
  await expect(crumbs.locator('li')).toHaveText(['Outer token', 'id_token']);
  await expect(crumbs.locator('[aria-current]')).toBeFocused();
  // The coloured parts are the open token's, and say so.
  await expect(page.locator('#partsOf')).toHaveText('Parts of: id_token');
  await expect(page.locator('#parts')).toHaveAccessibleName('Parts of: id_token');
  // Everything now applies to the inner token, including the key box and the checks.
  await expect(page.locator('#payloadOut')).toContainText('"sub": "user_1234"', { useInnerText: true });
  await page.locator('#secretEncoding').selectOption('text');
  await page.locator('#key').fill(byName('hs256 valid').key);
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'ok');
  await expect(page.locator('#token')).toHaveValue(outer.token); // the pasted token is untouched
  // Back to the outer token by the breadcrumb, by keyboard.
  await crumbs.locator('button', { hasText: 'Outer token' }).focus();
  await page.keyboard.press('Enter');
  await expect(crumbs).toBeHidden();
  await expect(page.locator('#payloadOut')).toContainText('"sub": "outer"', { useInnerText: true });
  await expect(page.locator('#partsOf')).toHaveText('Parts of: pasted token');

  // cty "JWT": the payload itself is the token.
  await page.locator('#token').fill(byName('nested cty jwt').token);
  await expect(page.locator('#openPayload')).toBeVisible();
  await page.locator('#openPayload').click();
  await expect(crumbs.locator('li')).toHaveText(['Outer token', 'payload']);
  await expect(page.locator('#claims dt code').first()).toHaveText('iss');

  // Six tokens inside each other: the page opens five levels, then stops offering.
  const crypto = require('crypto');
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const sign = (h, p) => { const i = enc(h) + '.' + enc(p); return i + '.' + crypto.createHmac('sha256', 'k'.repeat(32)).update(i).digest('base64url'); };
  let t = sign({ alg: 'HS256' }, { level: 6 });
  for (let level = 5; level >= 0; level--) t = sign({ alg: 'HS256' }, { level, inner: t });
  await page.locator('#token').fill(t);
  for (let i = 1; i <= 5; i++) await page.locator('#claims .open-nested').click();
  await expect(crumbs.locator('li')).toHaveCount(6);
  await expect(page.locator('#claims dd').first()).toHaveText('5');
  await expect(page.locator('#claims .open-nested')).toHaveCount(0);
  // Typing in the token box goes back to the pasted token.
  await page.locator('#token').fill(byName('hs256 valid').token);
  await expect(crumbs).toBeHidden();
});

test('an encrypted token (JWE) shows its header, part sizes and checks, and asks for no key', async ({ page }) => {
  await openApp(page, '/');
  await page.locator('#token').fill(byName('jwe rsa1_5 with zip and kid').token);
  const status = page.locator('#status');
  await expect(status.locator('.pill')).toHaveText('Encrypted');
  await expect(status.locator('.msg')).toHaveText("This token is encrypted. Its contents can't be read without the recipient's private key, and this page never asks for one.");
  // The protected header, with descriptions.
  await expect(page.locator('#headerOut')).toContainText('"enc": "A128CBC-HS256"', { useInnerText: true });
  const enc = page.locator('#headerOut .tip', { hasText: '"enc"' });
  await enc.focus();
  await expect(page.locator('#' + await enc.getAttribute('aria-describedby'))).toHaveText(/^Content encryption: .* Source: RFC 7516 \(JSON Web Encryption\)\.$/);
  // The size of each part.
  await expect(page.locator('#payloadOut')).toHaveText('Encrypted key: 256 bytes\nInitialization vector (IV): 16 bytes\nCiphertext: 1,234 bytes\nAuthentication tag: 16 bytes', { useInnerText: true });
  // No key is asked for, and nothing else pretends to be readable.
  await expect(page.locator('#key')).toBeHidden();
  await expect(page.locator('#verifyResult')).toHaveText('This token is encrypted, so it has no signature to check here.');
  await expect(page.locator('#claimsPane')).toBeHidden();
  // The header checks.
  const findings = page.locator('#findings li[data-level]');
  await expect(findings.locator('.text')).toContainText([/RSA1_5, an outdated method/, /kid\) contains characters/, /compressed before encryption \(zip\)/, /key set address \(jku\)/]);
  await expect(findings.first().locator('.level')).toHaveText('High');
});

test('the risky examples in the sample menu each show their problem', async ({ page }) => {
  await openApp(page, '/');
  const pick = async (kind) => {
    await page.locator('#btnSample').click();
    await page.locator('[data-sample="' + kind + '"]').click();
  };
  const findings = page.locator('#findings');

  await pick('none-disguised');
  await expect(page.locator('#status .alert')).toHaveText([/^The algorithm is "NoNe", a disguised "none"/]);
  await expect(page.locator('#verifyResult')).toHaveText('This token has no signature.');

  await pick('weak-secret');
  await expect(page.locator('#key')).toHaveValue('secret');
  await expect(findings).toContainText('The secret is a well-known example value');
  await expect(findings).toContainText('The secret is 6 bytes long, but HS256 needs at least 32.');
  // It verifies, but with a secret anyone could guess that means nothing.
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'unsafe');
  await expect(page.locator('#status .pill')).toHaveText('Verified, but unsafe');
  expect(await page.locator('#status .pill').evaluate((e) => getComputedStyle(e, '::before').content)).toContain('⚠');

  await pick('key-confusion'); // makes an RSA key in the browser
  await expect(page.locator('#key')).toHaveValue(/^-----BEGIN PUBLIC KEY-----/);
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'ok');
  await expect(page.locator('#status .alert')).toHaveText([/algorithm confusion attack/]);
  await expect(page.locator('#status .pill')).toHaveText('Verified, but unsafe');
  await expect(page.locator('#status .msg')).toContainText('The signature matches this key, but anyone could have made it: see Security checks.');

  await pick('contradicting-times');
  await expect(findings).toContainText('becomes valid (nbf) only after it expires (exp)');
  await expect(findings).toContainText('expires (exp) before it was issued (iat)');

  await pick('duplicate-alg');
  await expect(page.locator('#verifyResult')).toHaveText(/^This token has two alg values, so it can't be verified safely\./);

  await pick('clean');
  await expect(findings).toHaveText('No problems found.');
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'ok');
  await expect(page.locator('#status .pill')).toHaveText('Verified');
});

test('Copy puts the pretty JSON on the clipboard and shows feedback', async ({ page, context, browserName }) => {
  if (browserName === 'chromium') await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await openApp(page, '/');

  await page.locator('#copyHeader').click();
  await expect(page.locator('#copyHeader')).toHaveText('Copied');
  if (browserName === 'chromium') {
    // The Windows clipboard turns line breaks into CRLF.
    const text = await page.evaluate(() => navigator.clipboard.readText());
    expect(text.replace(/\r\n/g, '\n')).toBe('{\n  "alg": "HS256",\n  "typ": "JWT"\n}');
  }
  await expect(page.locator('#copyHeader')).toHaveText('Copy');

  await page.locator('#copyPayload').focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#copyPayload')).toHaveText('Copied');
  if (browserName === 'chromium') {
    expect(JSON.parse(await page.evaluate(() => navigator.clipboard.readText())).name).toBe('Amina Rauf');
  }

  // Clicking twice quickly still returns to "Copy".
  await page.locator('#copyHeader').click();
  await page.locator('#copyHeader').click();
  await expect(page.locator('#copyHeader')).toHaveText('Copied');
  await expect(page.locator('#copyHeader')).toHaveText('Copy');

  // With nothing decoded there is nothing to copy.
  await page.locator('#btnClear').click();
  await page.locator('#copyHeader').click();
  await expect(page.locator('#copyHeader')).toHaveText('Copy');
});

test('verify box: secrets, Base64URL secrets and every kind of public key (Web Crypto)', async ({ page }) => {
  await openApp(page, '/');
  const token = page.locator('#token');
  const key = page.locator('#key');
  const result = page.locator('#verifyResult');
  await page.locator('#secretEncoding').selectOption('text'); // the sample's secret is Base64; these secrets are text

  async function check(name, keyText, state, text) {
    const c = byName(name);
    await token.fill(c.token);
    await key.fill(keyText === undefined ? c.key : keyText);
    await expect(result, name).toHaveAttribute('data-state', state);
    if (text) await expect(result, name).toContainText(text);
  }

  await check('hs256 valid', undefined, 'ok');
  // The status line says what the check found.
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'verified');
  await expect(page.locator('#status .pill')).toHaveText('Verified');
  // A 28-byte secret verifies, but is too short for HS256.
  await check('short secret', undefined, 'ok');
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'unsafe');
  await expect(page.locator('#status .pill')).toHaveText('Verified, but unsafe');
  await check('rs256 valid', undefined, 'ok');
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'verified');
  await expect(page.locator('#status .pill')).toHaveText('Verified');
  await expect(page.locator('#status .msg')).toHaveText('The token is well formed and expires in 2 hours 30 minutes. The signature is verified with this key.');
  await check('hs256 valid', 'wrong', 'bad');
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'bad');
  await expect(page.locator('#status .pill')).toHaveText('Signature invalid');
  await expect(page.locator('#status .msg')).toContainText('The signature does not match this key.');
  await check('expired', undefined, 'ok');
  await expect(page.locator('#status .pill')).toHaveText('Expired');
  await expect(page.locator('#status .msg')).toContainText('The signature is verified with this key.');
  await key.fill('');
  await expect(page.locator('#status .msg')).toContainText('The signature is not checked unless you enter a key.');
  await expect(page.locator('#keyLabel')).toHaveText('Secret');

  // The Secret encoding choice re-checks as soon as it changes, by mouse or keyboard.
  const encoding = page.locator('#secretEncoding');
  const raw = Buffer.from(byName('hs512 valid with base64url secret').key, 'base64url');
  await check('hs512 valid with base64url secret', undefined, 'bad'); // read as text
  await encoding.selectOption('base64');
  await expect(result).toHaveAttribute('data-state', 'ok');
  await encoding.selectOption('text');
  await expect(result).toHaveAttribute('data-state', 'bad');
  // Standard Base64 with padding, and hex, work too.
  await encoding.selectOption('base64');
  await key.fill(raw.toString('base64'));
  await expect(result).toHaveAttribute('data-state', 'ok');
  await encoding.selectOption('hex');
  await key.fill(raw.toString('hex').toUpperCase().replace(/(..)/g, '$1:').slice(0, -1));
  await expect(result).toHaveAttribute('data-state', 'ok');
  // Each encoding explains bad input.
  await key.fill('abc');
  await expect(result).toHaveText('The hex secret has an odd number of digits. Each byte is two hex digits.');
  await encoding.selectOption('base64');
  await key.fill('not base64!');
  await expect(result).toHaveText(/^The secret is not valid Base64\./);
  await expect(page.locator('label[for="secretEncoding"]')).toHaveText('Secret encoding');
  await encoding.selectOption('text');

  for (const name of ['rs256 valid', 'ps384 valid', 'es256 valid', 'es512 valid']) await check(name, undefined, 'ok');
  // EdDSA with an Ed25519 JWK (Web Crypto support is found at run time); Ed448 is explained.
  await check('eddsa with a jwk', undefined, 'ok');
  await expect(page.locator('#keyLabel')).toHaveText('Public key (PEM or JWK)');
  await check('ed448 key', undefined, 'info', "This browser can't check EdDSA signatures made with Ed448 keys.");
  await check('wrong rsa key', undefined, 'bad');
  await check('tampered payload', undefined, 'bad');
  await check('ec key for rs token', undefined, 'info', 'cannot be used with RS256');
  await check('private key', undefined, 'info', 'looks like a private key');
  await check('certificate', undefined, 'info', 'This key cannot be used with RS256'); // the certificate holds an EC key
  await check('certificate with the right key', undefined, 'ok');
  await expect(page.locator('#keyDetails')).toContainText("Certificate for CN=auth.example.com, O=Example, C=US, issued by CN=Example CA, C=US, valid from 2026-01-01T00:00:00Z to 2036-01-01T00:00:00Z. This page doesn't check the certificate chain or whether the certificate is trusted.");
  await check('pkcs1 public key', undefined, 'ok'); // converted from PKCS#1 in the browser

  // Emptying the key goes back to the prompt.
  await key.fill('');
  await expect(result).toHaveText('Enter a key to check the signature.');

  // No key box where a key cannot help: alg none, EdDSA and a missing alg.
  for (const [name, text] of [
    ['alg none', 'This token has no signature.'],
    ['unsupported alg', "Signature checks aren't available for this algorithm here."],
    ['no alg in header', "Signature checks aren't available for this algorithm here."]
  ]) {
    await token.fill(byName(name).token);
    await expect(result, name).toHaveText(text);
    await expect(key, name).toBeHidden();
    await expect(page.locator('#keyLabel'), name).toBeHidden();
    await expect(page.locator('#encodingRow'), name).toBeHidden();
  }
  await token.fill(byName('hs256 valid').token);
  await expect(key).toBeVisible();
  await expect(page.locator('#keyLabel')).toHaveText('Secret');
});

test('errors and warnings are shown, and cleared by a good token', async ({ page }) => {
  await openApp(page, '/');
  const token = page.locator('#token');
  // No key: this flow is about the token itself, not the sample's (short, well-known) secret.
  await page.locator('#key').fill('');

  await token.fill(byName('bad base64url').token);
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'invalid');
  await expect(page.locator('#status .pill')).toHaveText('Invalid');
  await expect(page.locator('#status .msg')).toHaveText('The header is not valid Base64URL text.');
  await expect(page.locator('#headerOut .placeholder')).toHaveText('Fix the token to see the header.');
  await expect(page.locator('#payloadOut .placeholder')).toHaveText('Fix the token to see the payload.');
  await expect(page.locator('#parts')).toBeHidden();
  await expect(page.locator('#claimsPane')).toBeHidden();
  await expect(page.locator('#findings')).toHaveText('Fix the token to run the checks.');

  await token.fill(byName('jwe damaged header').token);
  await expect(page.locator('#status .msg')).toHaveText("The encrypted token's header decodes to text that is not valid JSON.");

  await token.fill(byName('times in milliseconds').token);
  await expect(page.locator('#findings li[data-level]')).toHaveCount(3);
  await expect(page.locator('#findings li .text').first()).toHaveText('The "exp" claim looks like milliseconds. JWT times are in seconds.');

  await token.fill(byName('alg none').token);
  await expect(page.locator('#findings li .text')).toHaveText([/algorithm is "none"/]);
  await expect(page.locator('#findings li .level')).toHaveText(['High']);
  await expect(page.locator('#sigOut .placeholder')).toHaveText('This token has no signature.');
  await expect(page.locator('#sigMeta')).toHaveText('empty');

  await token.fill(byName('expired').token);
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'warn');
  await expect(page.locator('#status .pill')).toHaveText('Expired');
  await expect(page.locator('#claims .tag.bad')).toHaveText('Expired');
  await expect(page.locator('#findings')).toHaveText('No problems found.');

  await token.fill(byName('not yet active').token);
  await expect(page.locator('#status .pill')).toHaveText('Not active yet');
  await expect(page.locator('#claims .tag.wait')).toHaveText('Not active yet');

  // Large numbers show every digit, and a time claim too large to be exact says so.
  await token.fill(byName('large numbers').token);
  await expect(page.locator('#payloadOut')).toContainText('"id": 12345678901234567890', { useInnerText: true }); // visible text, without tooltips
  await expect(page.locator('#payloadOut')).toContainText('"ratio": 1.50', { useInnerText: true }); // visible text, without tooltips
  await expect(page.locator('#findings li .text')).toHaveText([/"exp" claim, 99999999999999999999, is too large to be exact/]);
  await expect(page.locator('#claims dd').nth(1)).toHaveText(/^99999999999999999999Too large to be exact/);

  // Duplicate keys are warned about by name and marked where they appear.
  // (The last alg is "none", which hides the key box, so clear the key first.)
  await page.locator('#key').fill('');
  await token.fill(byName('duplicate keys').token);
  await expect(page.locator('#findings li .text').first()).toHaveText("This token has two alg values, so it can't be verified safely. Different libraries would read different ones.");
  await expect(page.locator('#status .alert')).toHaveText(["This token has two alg values, so it can't be verified safely. Different libraries would read different ones."]);
  await expect(page.locator('#headerOut .k.dup')).toHaveText(['"alg"', '"alg"']);
  await expect(page.locator('#payloadOut .k.dup')).toHaveCount(5);
  await expect(page.locator('#headerOut .k.dup').first()).toHaveAttribute('title', /Duplicate key/);

  await token.fill(byName('hs256 valid').token);
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'ok');
  await expect(page.locator('#findings')).toHaveText('No problems found.');
  await expect(page.locator('#status .alert')).toHaveCount(0);
});

test('an error never leaves the previous token on screen', async ({ page }) => {
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  // No frozen clock here: Playwright's clock would hide errors thrown in timers.
  await page.goto('/');
  await page.waitForFunction(() => document.getElementById('verifyResult').dataset.state === 'ok');
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

  // A signature of length 4n+1 is an error found while decoding.
  await page.locator('#token').fill(enc({ alg: 'HS256' }) + '.' + enc({ sub: 'x' }) + '.abcde');
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'invalid');
  await expect(page.locator('#status .msg')).toHaveText('The signature is not valid Base64URL text.');
  await expect(page.locator('#parts')).toBeHidden();

  // A failure while showing a good token also resets everything.
  await page.locator('#btnSample').click();
  await page.locator('[data-sample="clean"]').click();
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'ok');
  await page.evaluate(() => { window.Highlight.json = () => { throw new Error('simulated failure'); }; });
  await page.locator('#token').fill(byName('rs256 valid').token);
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'invalid');
  await expect(page.locator('#status .msg')).toHaveText('This token could not be read.');
  await expect(page.locator('#headerOut .placeholder')).toHaveText('Fix the token to see the header.');
  await expect(page.locator('#claimsPane')).toBeHidden();
  await expect(page.locator('#verifyResult')).toHaveText('Decode a token first, then enter a key to check the signature.');
  expect(errors).toEqual([]);
});

test('a token with two alg values is never verified, even with the right secret', async ({ page }) => {
  await openApp(page, '/');
  const crypto = require('crypto');
  const enc = (s) => Buffer.from(s).toString('base64url');
  const input = enc('{"alg":"HS256","alg":"HS256"}') + '.' + enc('{"sub":"x"}');
  // Sign with the sample's own secret, which is still in the key box.
  const secret = Buffer.from(await page.inputValue('#key'), 'base64url');
  const token = input + '.' + crypto.createHmac('sha256', secret).update(input).digest('base64url');
  const refusal = "This token has two alg values, so it can't be verified safely. Different libraries would read different ones.";

  await page.locator('#token').fill(token);
  await expect(page.locator('#verifyResult')).toHaveText(refusal);
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'info');
  await expect(page.locator('#status .msg')).toContainText("Its signature can't be verified safely.");
  await expect(page.locator('#status')).not.toHaveAttribute('data-state', 'verified');

  // Also when the last alg is "none", which would otherwise just say there is no signature.
  await page.locator('#token').fill(byName('duplicate keys').token);
  await expect(page.locator('#verifyResult')).toHaveText(refusal);
});

test('Security checks list findings by level, with words and icons, and important ones in the status', async ({ page }) => {
  await openApp(page, '/');
  const crypto = require('crypto');
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const input = enc({ alg: 'HS256', kid: 'key-1', jku: 'https://keys.example/jwks.json' }) + '.' + enc({ sub: 'x', exp: 1780400000, api_key: 'abc123' });
  const token = input + '.' + crypto.createHmac('sha256', 'secret').update(input).digest('base64url');
  const items = page.locator('#findings li[data-level]');

  await page.locator('#secretEncoding').selectOption('text'); // the sample's secret is Base64; this one is text
  await page.locator('#token').fill(token);
  await page.locator('#key').fill('secret');
  await expect(page.locator('#verifyResult')).toHaveAttribute('data-state', 'ok');
  // Most serious first; the level is a word, with its own icon.
  await expect(items.locator('.level')).toHaveText(['High', 'High', 'High', 'Medium', 'Info']);
  await expect(items.locator('.text')).toHaveText([
    'The secret is a well-known example value, so anyone could sign tokens with it.',
    /^The secret is 6 bytes long, but HS256 needs at least 32\./,
    /^The payload field "api_key" looks like it holds a password, key or other secret\./,
    /^The header gives a key set address \(jku\): "https:\/\/keys\.example\/jwks\.json"\..*This page never fetches anything\.$/,
    /^The header names its key: kid "key-1"\./
  ]);
  const icons = await items.locator('.level').evaluateAll((els) => els.map((e) => getComputedStyle(e, '::before').content));
  expect(new Set(icons).size).toBe(3);
  expect(icons.every((c) => c && c !== 'none')).toBe(true);
  await expect(page.locator('#findings')).not.toContainText('abc123');
  await expect(page.locator('#decodeView .checks')).toContainText("These checks look for common problems. They don't prove a token is safe.");
  // None of these is important enough for the status line.
  await expect(page.locator('#status .alert')).toHaveCount(0);

  // A public key as the secret is: it appears in the status line too, even though the signature is checked.
  await page.locator('#key').fill(byName('rs256 valid').key);
  await expect(page.locator('#status .alert')).toHaveText([/^The secret looks like a public key\..*algorithm confusion attack/]);
  await expect(items.first().locator('.level')).toHaveText('High');

  // A token without problems.
  await page.locator('#key').fill('');
  await page.locator('#token').fill(byName('es256 valid').token);
  await expect(page.locator('#findings')).toHaveText('No problems found.');
  await expect(page.locator('#status .alert')).toHaveCount(0);
});

test('Allowed clock difference and Check at change every time result, and are not saved', async ({ page }) => {
  await openApp(page, '/'); // the clock is frozen at 2026-06-01 12:00:00 UTC
  await page.locator('#key').fill('');
  const status = page.locator('#status');
  // Expires at 14:30:00.
  await page.locator('#token').fill(byName('hs256 valid').token);
  await expect(status).toHaveAttribute('data-state', 'ok');

  // Check one minute after it expires: expired, and the status says when it was checked.
  await page.locator('#checkAt').fill('2026-06-01T14:31:00');
  await expect(status.locator('.pill')).toHaveText('Expired');
  await expect(status.locator('.msg')).toHaveText(/^Checked at Jun 1, 2026, 2:31:00 PM: This token expired 1 minute ago/);
  await expect(page.locator('#claims .tag.bad')).toHaveText('Expired');

  // Allow two minutes of clock difference: not expired any more.
  await page.locator('#skew').selectOption('120');
  await expect(status.locator('.pill')).toHaveText('Decoded');
  await expect(page.locator('#claims .tag.bad')).toHaveCount(0);

  // An iat in the future depends on both settings too.
  await page.locator('#token').fill(byName('times contradict').token); // issued at 14:00
  await page.locator('#skew').selectOption('0');
  await page.locator('#checkAt').fill('2026-06-01T13:59:00');
  await expect(page.locator('#findings')).toContainText('issued (iat) 1 minute after the time it is checked at.');
  await page.locator('#skew').selectOption('120'); // within two minutes: fine
  await expect(page.locator('#findings')).not.toContainText('after the time it is checked at');
  await page.locator('#checkAt').fill('2026-06-01T13:57:59'); // 2 minutes 1 second early
  await expect(page.locator('#findings')).toContainText('issued (iat) 2 minutes after the time it is checked at, beyond the allowed clock difference.');

  // Now goes back to the current time.
  await page.locator('#token').fill(byName('hs256 valid').token);
  await page.locator('#checkNow').click();
  await expect(page.locator('#checkAt')).toHaveValue('');
  await expect(status.locator('.msg')).toHaveText(/^The token is well formed and expires in 2 hours 30 minutes\./);

  // Neither setting is stored.
  expect(Object.keys(await page.evaluate(() => ({ ...localStorage })))).toEqual(['jwt-decode.theme']);
});

test('fits a 390 px phone screen without sideways scrolling', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await openApp(page, '/');
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.locator('#token').fill(byName('es512 valid').token);
  await expect(page.locator('#status')).toHaveAttribute('data-state', 'ok');
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});
