/*
 * Standard claims and times: names for display, readable dates, "in 2 hours"
 * wording, and whether a token is expired or not active yet.
 * Global: Claims. Pure: no DOM access, loaded in Node by the unit tests.
 */
var Claims = (function () {
  'use strict';

  const isNum = (v) => typeof v === 'number' && isFinite(v);

  const NAMES = [
    ['iss', 'Issuer'], ['sub', 'Subject'], ['aud', 'Audience'],
    ['exp', 'Expires'], ['nbf', 'Not valid before'], ['iat', 'Issued at'], ['jti', 'Token ID']
  ];

  /* now (milliseconds) defaults to the current time; tests pass a fixed clock. */
  function relative(ms, now = Date.now()) {
    const diff = ms - now;
    const abs = Math.abs(diff) / 1000;
    if (abs < 1) return 'just now';
    let n; let u;
    if (abs < 60) { n = Math.round(abs); u = 'second'; }
    else if (abs < 3600) { n = Math.round(abs / 60); u = 'minute'; }
    else if (abs < 86400) { n = Math.round(abs / 3600); u = 'hour'; }
    else if (abs < 86400 * 60) { n = Math.round(abs / 86400); u = 'day'; }
    else if (abs < 86400 * 730) { n = Math.round(abs / 86400 / 30.44); u = 'month'; }
    else { n = Math.round(abs / 86400 / 365.25); u = 'year'; }
    const text = n + ' ' + u + (n === 1 ? '' : 's');
    return diff >= 0 ? 'in ' + text : text + ' ago';
  }

  function timeInfo(seconds, now = Date.now()) {
    const d = new Date(seconds * 1000);
    if (isNaN(d.getTime())) return null;
    return {
      local: d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }),
      utc: d.toISOString().replace('.000Z', 'Z'),
      rel: relative(seconds * 1000, now)
    };
  }

  function timeStatus(payload, now = Date.now()) {
    if (isNum(payload.exp) && now >= payload.exp * 1000) return 'expired';
    if (isNum(payload.nbf) && now < payload.nbf * 1000) return 'notyet';
    return 'active';
  }

  return { isNum, NAMES, relative, timeInfo, timeStatus };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = Claims;
