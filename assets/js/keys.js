/*
 * Supported algorithms and reading PEM public keys.
 * Global: Keys. Pure: no DOM access, loaded in Node by the unit tests.
 * Needs: B64 (for UserError).
 */
var Keys = (function (B64) {
  'use strict';

  const UserError = B64.UserError;

  const ALG = /^(HS|RS|PS|ES)(256|384|512)$/;
  const CURVES = { 256: 'P-256', 384: 'P-384', 512: 'P-521' };

  /*
   * What the verify box should ask for, given the header's alg:
   * "secret" (HS), "public" (RS, PS, ES), "none" (alg none: there is no
   * signature) or "unsupported" (EdDSA, a missing alg and anything else).
   */
  function kind(alg) {
    if (typeof alg !== 'string') return 'unsupported';
    if (alg.toLowerCase() === 'none') return 'none';
    const m = ALG.exec(alg);
    if (!m) return 'unsupported';
    return m[1] === 'HS' ? 'secret' : 'public';
  }

  /*
   * Returns the DER bytes of a "BEGIN PUBLIC KEY" (SPKI) PEM. Private keys,
   * certificates and PKCS#1 keys are rejected with a message saying what to
   * paste instead.
   */
  function pemToDer(pem) {
    if (/PRIVATE KEY/.test(pem)) throw new UserError('That looks like a private key. Paste the public key instead, which starts with "-----BEGIN PUBLIC KEY-----".');
    if (/BEGIN CERTIFICATE/.test(pem)) throw new UserError('That is a certificate. Paste the public key from it instead (for example with: openssl x509 -pubkey -noout).');
    if (/BEGIN RSA PUBLIC KEY/.test(pem)) throw new UserError('That is an older PKCS#1 key. Convert it to the "BEGIN PUBLIC KEY" format (for example with: openssl rsa -RSAPublicKey_in -pubout).');
    const m = /-----BEGIN PUBLIC KEY-----([\s\S]*?)-----END PUBLIC KEY-----/.exec(pem);
    if (!m) throw new UserError('Paste a public key that starts with "-----BEGIN PUBLIC KEY-----".');
    try {
      const bin = atob(m[1].replace(/\s+/g, ''));
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    } catch (e) {
      throw new UserError('The public key could not be read. Check that it was copied completely.');
    }
  }

  return { ALG, CURVES, kind, pemToDer };
})(typeof B64 !== 'undefined' ? B64 : require('./base64url.js'));

if (typeof module !== 'undefined' && module.exports) module.exports = Keys;
