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

  function fromBytes(bytes) {
    let bin = '';
    bytes.forEach((b) => { bin += String.fromCharCode(b); });
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  return { UserError, toBytes, fromBytes };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = B64;
