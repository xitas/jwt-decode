/*
 * Base64URL to bytes and back, as used by every part of a JWT.
 * Global: B64. Pure: no DOM access, loaded in Node by the unit tests.
 *
 * Also defines UserError, the error type whose message is safe to show on
 * the page. It lives here because this is the first script loaded and the
 * first one that throws it.
 */
var B64 = (function () {
  'use strict';

  class UserError extends Error {}

  function toBytes(s) {
    if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new UserError('not valid Base64URL');
    let b = s.replace(/-/g, '+').replace(/_/g, '/');
    while (b.length % 4) b += '=';
    const bin = atob(b);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  /*
   * Lenient reading for secrets people paste: standard Base64 or Base64URL,
   * with or without padding, ignoring whitespace. Tokens themselves must use
   * toBytes, as JWTs are always unpadded Base64URL.
   */
  function anyToBytes(s) {
    const m = /^([A-Za-z0-9+/_-]*)(={0,2})$/.exec(s.replace(/\s+/g, ''));
    if (!m || (m[2] && (m[1].length + m[2].length) % 4 !== 0)) throw new UserError('not valid Base64');
    return toBytes(m[1].replace(/\+/g, '-').replace(/\//g, '_'));
  }

  function fromBytes(bytes) {
    let bin = '';
    bytes.forEach((b) => { bin += String.fromCharCode(b); });
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  return { UserError, toBytes, anyToBytes, fromBytes };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = B64;
