/*
 * Warnings about risky tokens: no or "none" algorithm, no expiry, and times
 * that are not numbers or look like milliseconds.
 * Global: Checks. Pure: no DOM access, loaded in Node by the unit tests.
 * Needs: Claims.
 */
var Checks = (function (Claims) {
  'use strict';

  const isNum = Claims.isNum;

  /* d is a decoded token from Jwt.decode. Returns a list of messages. */
  function warnings(d) {
    const out = [];
    const alg = typeof d.header.alg === 'string' ? d.header.alg : '';
    if (!alg) out.push('The header has no "alg" value, so the signing algorithm is unknown.');
    if (alg.toLowerCase() === 'none') out.push('This token is unsecured: its algorithm is "none", so it has no signature. Never trust it for authentication.');
    if (!('exp' in d.payload)) out.push('There is no "exp" claim, so this token never expires.');
    ['exp', 'nbf', 'iat'].forEach((k) => {
      if (!(k in d.payload)) return;
      const v = d.payload[k];
      if (!isNum(v)) out.push('The "' + k + '" claim should be a number of seconds, but it is ' + (typeof v) + '.');
      else if (v > 1e11) out.push('The "' + k + '" claim looks like milliseconds. JWT times are in seconds.');
    });
    return out;
  }

  return { warnings };
})(typeof Claims !== 'undefined' ? Claims : require('./claims.js'));

if (typeof module !== 'undefined' && module.exports) module.exports = Checks;
