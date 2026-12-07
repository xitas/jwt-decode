/*
 * Standard claims and times: names for display, readable dates, "in 2 hours"
 * wording, and whether a token is expired or not active yet.
 * Global: Claims. Pure: no DOM access, loaded in Node by the unit tests.
 */
var Claims = (function () {
  'use strict';

  const isNum = (v) => typeof v === 'number' && isFinite(v);

  /* Beyond 2^53 a number cannot be held exactly, so JSON.parse has rounded it. */
  const tooLarge = (v) => isNum(v) && Math.abs(v) > Number.MAX_SAFE_INTEGER;

  const NAMES = [
    ['iss', 'Issuer'], ['sub', 'Subject'], ['aud', 'Audience'],
    ['exp', 'Expires'], ['nbf', 'Not valid before'], ['iat', 'Issued at'], ['jti', 'Token ID']
  ];

  const MIN = 60;
  const HOUR = 3600;
  const DAY = 86400;
  const unit = (n, name) => n + ' ' + name + (n === 1 ? '' : 's');
  const two = (a, aName, b, bName) => unit(a, aName) + (b ? ' ' + unit(b, bName) : '');

  /*
   * "in 2 hours 30 minutes" or "3 days ago". Every unit is rounded down, so a
   * time never sounds later (or longer ago) than it is. Two units are shown
   * where the second one matters: hours with minutes, and days with hours
   * under a week. Months are 30 days and years 365.
   *
   * JWT times are whole seconds, so `now` (milliseconds, defaulting to the
   * current time; tests pass a fixed clock) is counted to the whole second.
   * A token that expires in an hour therefore says "in 1 hour", not
   * "in 59 minutes", during its first second.
   */
  function relative(ms, now = Date.now()) {
    const diff = ms / 1000 - Math.floor(now / 1000);
    const s = Math.floor(Math.abs(diff));
    if (s < 1) return 'just now';
    const text = duration(s);
    return diff >= 0 ? 'in ' + text : text + ' ago';
  }

  /* A length of time in seconds as words, rounded down, like "2 hours 30 minutes" (see relative). */
  function duration(seconds) {
    const s = Math.floor(Math.abs(seconds));
    if (s < MIN) return unit(s, 'second');
    if (s < HOUR) return unit(Math.floor(s / MIN), 'minute');
    if (s < DAY) return two(Math.floor(s / HOUR), 'hour', Math.floor((s % HOUR) / MIN), 'minute');
    if (s < 7 * DAY) return two(Math.floor(s / DAY), 'day', Math.floor((s % DAY) / HOUR), 'hour');
    if (s < 60 * DAY) return unit(Math.floor(s / DAY), 'day');
    if (s < 730 * DAY) return unit(Math.floor(s / (30 * DAY)), 'month');
    return unit(Math.floor(s / (365 * DAY)), 'year');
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

  /*
   * skew is the allowed clock difference in seconds: a token counts as
   * expired from exp + skew, and as active from nbf - skew.
   */
  function timeStatus(payload, now = Date.now(), skew = 0) {
    if (isNum(payload.exp) && now >= (payload.exp + skew) * 1000) return 'expired';
    if (isNum(payload.nbf) && now < (payload.nbf - skew) * 1000) return 'notyet';
    return 'active';
  }

  return { isNum, tooLarge, NAMES, relative, duration, timeInfo, timeStatus };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = Claims;
