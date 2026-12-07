/*
 * Security checks on a decoded token. Each check is a pure function that
 * returns findings: { id, level, text }, where level is "high", "medium" or
 * "info" and text is one plain line. A finding with status: true is too
 * important to miss, so the page also shows it in the status line.
 *
 * These checks look for common problems. They never prove a token is safe,
 * and the page never says so.
 *
 * Global: Checks. Pure: no DOM access, loaded in Node by the unit tests.
 * Needs: Claims, JsonText.
 */
var Checks = (function (Claims, JsonText) {
  'use strict';

  const isNum = Claims.isNum;
  const COUNT = { 2: 'two', 3: 'three', 4: 'four', 5: 'five' };
  const count = (n) => COUNT[n] || String(n);
  const LEVELS = ['high', 'medium', 'info'];
  const finding = (id, level, text, status) => (status ? { id, level, text, status: true } : { id, level, text });

  /* Header fields that decide how a signature is checked. */
  const CRITICAL_FIELDS = ['alg', 'kid', 'crit', 'b64'];

  const headerDuplicates = (d) => (d.json ? JsonText.duplicates(JsonText.parse(d.json.header)) : []);

  /*
   * Why a token must not be verified at all, or null. A header that repeats a
   * field deciding how to verify it means different libraries would check it
   * in different ways, so no answer here could be trusted.
   */
  function verifyRefusal(d) {
    const dup = headerDuplicates(d).find((x) => CRITICAL_FIELDS.includes(x.name));
    if (!dup) return null;
    return 'This token has ' + count(dup.count) + ' ' + dup.name + " values, so it can't be verified safely. Different libraries would read different ones.";
  }

  /* Keys that appear more than once. Repeated critical header fields are the most serious. */
  function duplicates(d) {
    if (!d.json) return [];
    const out = [];
    for (const dup of headerDuplicates(d)) {
      if (CRITICAL_FIELDS.includes(dup.name)) {
        out.push(finding('duplicate-critical', 'high', 'This token has ' + count(dup.count) + ' ' + dup.name + " values, so it can't be verified safely. Different libraries would read different ones.", true));
      } else {
        out.push(finding('duplicate-key', 'medium', 'The header has ' + count(dup.count) + ' ' + dup.name + ' values. Different libraries may read different ones.'));
      }
    }
    for (const dup of JsonText.duplicates(JsonText.parse(d.json.payload))) {
      out.push(finding('duplicate-key', 'medium', 'The payload has ' + count(dup.count) + ' ' + dup.name + ' values. Different libraries may read different ones.'));
    }
    return out;
  }

  /*
   * A missing algorithm, "none", or "none" in disguise: None, NONE, nOnE or
   * " none " are used to slip past libraries that only reject the exact
   * lower-case word, so the token is accepted with no signature at all.
   */
  function algorithm(d) {
    const alg = typeof d.header.alg === 'string' ? d.header.alg : '';
    if (!alg) return [finding('no-alg', 'medium', 'The header has no "alg" value, so the signing algorithm is unknown.')];
    if (alg === 'none') return [finding('alg-none', 'high', 'This token is unsecured: its algorithm is "none", so it has no signature. Never trust it for authentication.')];
    if (alg.trim().toLowerCase() === 'none') {
      return [finding('none-disguised', 'high', 'The algorithm is ' + JSON.stringify(alg) + ', a disguised "none". It is used to trick libraries into accepting a token with no signature.', true)];
    }
    return [];
  }

  /* No expiry, and time claims that are not plain numbers of seconds. */
  function timeValues(d) {
    const out = [];
    if (!('exp' in d.payload)) out.push(finding('no-exp', 'medium', 'There is no "exp" claim, so this token never expires.'));
    // The payload's values as written, to quote numbers that JSON.parse rounded.
    const written = d.json ? JsonText.topLevel(JsonText.parse(d.json.payload)) : {};
    for (const k of ['exp', 'nbf', 'iat']) {
      if (!(k in d.payload)) continue;
      const v = d.payload[k];
      if (!isNum(v)) out.push(finding('time-not-number', 'medium', 'The "' + k + '" claim should be a number of seconds, but it is ' + (typeof v) + '.'));
      else if (Claims.tooLarge(v)) out.push(finding('time-too-large', 'medium', 'The "' + k + '" claim, ' + (written[k] || String(v)) + ', is too large to be exact, so time checks read it as ' + String(v) + '.'));
      else if (v > 1e11) out.push(finding('time-milliseconds', 'medium', 'The "' + k + '" claim looks like milliseconds. JWT times are in seconds.'));
    }
    return out;
  }

  const ALL = [duplicates, algorithm, timeValues];

  /*
   * Every finding for a decoded token, most serious first; within a level, in
   * the order the checks run. ctx holds what the person entered (see each check).
   */
  function findings(d, ctx) {
    const out = [];
    for (const check of ALL) out.push(...check(d, ctx || {}));
    return out.map((f, i) => [f, i]).sort((a, b) => LEVELS.indexOf(a[0].level) - LEVELS.indexOf(b[0].level) || a[1] - b[1]).map(([f]) => f);
  }

  return { LEVELS, CRITICAL_FIELDS, verifyRefusal, duplicates, algorithm, timeValues, findings };
})(typeof Claims !== 'undefined' ? Claims : require('./claims.js'),
  typeof JsonText !== 'undefined' ? JsonText : require('./json.js'));

if (typeof module !== 'undefined' && module.exports) module.exports = Checks;
