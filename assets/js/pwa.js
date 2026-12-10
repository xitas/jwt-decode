/*
 * The app as an installed, offline app: the decisions, without the page.
 * - canUseServiceWorker: only over https or on this computer (localhost).
 *   Opened from disk (file://) there is none, quietly.
 * - launchMode: the manifest's shortcuts (?mode=decode, ?mode=encode).
 * - fileProblem: whether a file opened with the installed app can be read as
 *   a token (.jwt or .txt, at most MAX_FILE_BYTES). Its text is then handled
 *   exactly like a paste, in memory only.
 * - isIOS: iPhone and iPad, where installing is Share, Add to Home Screen.
 * Pure: no page access. No global other than Pwa.
 */
var Pwa = (function () {
  'use strict';

  const LOCAL_HOSTS = /^(localhost|127\.0\.0\.1|\[::1\])$/;

  /* Whether to register the service worker, from the page's address and the browser's support. */
  function canUseServiceWorker(loc, supported) {
    if (!supported || !loc) return false;
    return loc.protocol === 'https:' || (loc.protocol === 'http:' && LOCAL_HOSTS.test(loc.hostname));
  }

  const MODES = ['decode', 'encode'];

  /* The mode a shortcut opens (?mode=decode or ?mode=encode), or null. Only the query is read. */
  function launchMode(address) {
    if (typeof address !== 'string') return null;
    const hash = address.indexOf('#');
    const before = hash < 0 ? address : address.slice(0, hash);
    const q = before.indexOf('?');
    if (q < 0) return null;
    const mode = new URLSearchParams(before.slice(q + 1)).get('mode');
    return MODES.includes(mode) ? mode : null;
  }

  // A token is rarely more than a few kilobytes; nested ones and JWE a little more.
  const MAX_FILE_BYTES = 1024 * 1024;
  const NAMES = /\.(jwt|txt)$/i;
  const TYPES = /^(application\/jwt|text\/plain)$/i;

  /* Why a file can't be opened as a token, or null when it can: { name, type, size }. */
  function fileProblem(file) {
    if (!file || typeof file.name !== 'string') return 'That file couldn\'t be opened.';
    const type = typeof file.type === 'string' ? file.type.split(';')[0].trim() : '';
    if (!NAMES.test(file.name) && !TYPES.test(type)) return 'Only .jwt and .txt files can be opened. Open a file holding one token.';
    if (!(file.size <= MAX_FILE_BYTES)) return 'That file is over 1 MB, too big to hold a token.';
    return null;
  }

  /* iPhone and iPad (an iPad says it is a Mac, but has a touch screen). */
  function isIOS(userAgent, platform, maxTouchPoints) {
    return /iPad|iPhone|iPod/.test(userAgent || '') || (platform === 'MacIntel' && maxTouchPoints > 1);
  }

  return { canUseServiceWorker, MODES, launchMode, MAX_FILE_BYTES, fileProblem, isIOS };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = Pwa;
