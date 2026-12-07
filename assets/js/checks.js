/*
 * Warnings about risky tokens: duplicate keys, no or "none" algorithm, no
 * expiry, and times that are not numbers, are too large to be exact or look
 * like milliseconds.
 * Global: Checks. Pure: no DOM access, loaded in Node by the unit tests.
 * Needs: Claims, JsonText.
 */
var Checks = (function (Claims, JsonText) {
  'use strict';

  const isNum = Claims.isNum;
  const COUNT = { 2: 'two', 3: 'three', 4: 'four', 5: 'five' };

  /* "The payload has two exp values. ..." for each key that appears more than once. */
  function duplicateWarnings(json, part) {
    return JsonText.duplicates(JsonText.parse(json)).map((dup) =>
      'The ' + part + ' has ' + (COUNT[dup.count] || dup.count) + ' ' + dup.name + ' values. Different libraries may read different ones.');
  }

  /* d is a decoded token from Jwt.decode. Returns a list of messages. */
  function warnings(d) {
    const out = d.json ? duplicateWarnings(d.json.header, 'header').concat(duplicateWarnings(d.json.payload, 'payload')) : [];
    // The payload's values as written, to quote numbers that JSON.parse rounded.
    const written = d.json ? JsonText.topLevel(JsonText.parse(d.json.payload)) : {};
    const alg = typeof d.header.alg === 'string' ? d.header.alg : '';
    if (!alg) out.push('The header has no "alg" value, so the signing algorithm is unknown.');
    if (alg.toLowerCase() === 'none') out.push('This token is unsecured: its algorithm is "none", so it has no signature. Never trust it for authentication.');
    if (!('exp' in d.payload)) out.push('There is no "exp" claim, so this token never expires.');
    ['exp', 'nbf', 'iat'].forEach((k) => {
      if (!(k in d.payload)) return;
      const v = d.payload[k];
      if (!isNum(v)) out.push('The "' + k + '" claim should be a number of seconds, but it is ' + (typeof v) + '.');
      else if (Claims.tooLarge(v)) out.push('The "' + k + '" claim, ' + (written[k] || String(v)) + ', is too large to be exact, so time checks read it as ' + String(v) + '.');
      else if (v > 1e11) out.push('The "' + k + '" claim looks like milliseconds. JWT times are in seconds.');
    });
    return out;
  }

  return { warnings };
})(typeof Claims !== 'undefined' ? Claims : require('./claims.js'),
  typeof JsonText !== 'undefined' ? JsonText : require('./json.js'));

if (typeof module !== 'undefined' && module.exports) module.exports = Checks;
