/*
 * Signature checks and the signed sample token, using the browser's Web
 * Crypto API (crypto.subtle). All Web Crypto calls live in this file.
 * Global: Verify. No DOM access, loaded in Node by the unit tests.
 * Needs: B64, Keys.
 */
var Verify = (function (B64, Keys) {
  'use strict';

  const UserError = B64.UserError;
  const enc = new TextEncoder();

  /* Resolves to true or false, or rejects with a UserError explaining why it could not check. */
  async function checkSignature(d, keyText, secretIsB64) {
    const alg = d.header.alg;
    const m = Keys.ALG.exec(typeof alg === 'string' ? alg : '');
    if (!m) throw new UserError('Signature checks are not supported for alg "' + alg + '". Supported: HS, RS, PS and ES with 256, 384 or 512.');
    if (typeof crypto === 'undefined' || !crypto || !crypto.subtle) throw new UserError('Signature checks need a secure page (https or localhost).');

    const type = m[1];
    const bits = m[2];
    const hash = 'SHA-' + bits;
    const data = enc.encode(d.parts[0] + '.' + d.parts[1]);
    let sig;
    try { sig = B64.toBytes(d.parts[2]); } catch (e) { throw new UserError('The signature is not valid Base64URL text.'); }
    if (!sig.length) throw new UserError('This token has no signature to check.');

    try {
      if (type === 'HS') {
        let raw;
        try { raw = secretIsB64 ? B64.anyToBytes(keyText) : enc.encode(keyText); } catch (e) { throw new UserError('The secret is not valid Base64 text.'); }
        const key = await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash }, false, ['verify']);
        return crypto.subtle.verify('HMAC', key, sig, data);
      }
      const der = Keys.pemToDer(keyText);
      if (type === 'RS') {
        const key = await crypto.subtle.importKey('spki', der, { name: 'RSASSA-PKCS1-v1_5', hash }, false, ['verify']);
        return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sig, data);
      }
      if (type === 'PS') {
        const key = await crypto.subtle.importKey('spki', der, { name: 'RSA-PSS', hash }, false, ['verify']);
        return crypto.subtle.verify({ name: 'RSA-PSS', saltLength: Number(bits) / 8 }, key, sig, data);
      }
      // Browsers disagree about a key on another curve: Chromium refuses it,
      // Firefox imports it and reports a bad signature. Say why, the same everywhere.
      const info = Keys.describe(der);
      if (info && info.type === 'EC' && info.curve !== Keys.CURVES[bits]) {
        throw new UserError('This key is on curve ' + info.curve + ', but ' + alg + ' needs ' + Keys.CURVES[bits] + '.');
      }
      const key = await crypto.subtle.importKey('spki', der, { name: 'ECDSA', namedCurve: Keys.CURVES[bits] }, false, ['verify']);
      return crypto.subtle.verify({ name: 'ECDSA', hash }, key, sig, data);
    } catch (e) {
      if (e instanceof UserError) throw e;
      throw new UserError('This key cannot be used with ' + alg + '. Check that the key type matches the algorithm.');
    }
  }

  /*
   * A sample token valid for an hour, signed with a strong secret made for
   * this load only: 32 random bytes, shown as Base64URL. Returns
   * { token, key, b64 } so the page can fill in the secret and the check
   * works right away, with no findings.
   */
  async function makeSample() {
    const now = Math.floor(Date.now() / 1000);
    const header = { alg: 'HS256', typ: 'JWT' };
    const payload = {
      iss: 'https://auth.example.com',
      sub: 'user_8142',
      aud: 'my-app',
      name: 'Amina Rauf',
      role: 'editor',
      scope: ['read', 'write'],
      iat: now,
      nbf: now,
      exp: now + 3600,
      jti: 'a7c1e5d2-90b4-4c3e-8f21-6d5b7e0c1a44'
    };
    const part = (o) => B64.fromBytes(enc.encode(JSON.stringify(o)));
    const signingInput = part(header) + '.' + part(payload);
    try {
      const secret = crypto.getRandomValues(new Uint8Array(32));
      const key = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(signingInput)));
      return { token: signingInput + '.' + B64.fromBytes(sig), key: B64.fromBytes(secret), b64: true };
    } catch (e) {
      // No Web Crypto (an insecure page): still show a sample, just unsigned.
      return { token: signingInput + '.' + B64.fromBytes(enc.encode('sample-signature')), key: '', b64: false };
    }
  }

  return { checkSignature, makeSample };
})(typeof B64 !== 'undefined' ? B64 : require('./base64url.js'),
  typeof Keys !== 'undefined' ? Keys : require('./keys.js'));

if (typeof module !== 'undefined' && module.exports) module.exports = Verify;
