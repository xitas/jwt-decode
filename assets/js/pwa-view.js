/*
 * Offline use (page UI).
 * - Registers the service worker (sw.js) over https or on localhost, with a
 *   relative address and scope, so on GitHub Pages it is /jwt-decode/sw.js
 *   for /jwt-decode/. Opened from disk (file://) it does nothing, quietly,
 *   and the page works as before, just without offline use.
 * Nothing here ever sees a token, secret or key.
 * Needs: Pwa. Global: PwaView.
 */
var PwaView = (function () {
  'use strict';

  // Reading navigator.serviceWorker can throw where storage is blocked (Firefox), so only `in` here.
  const supported = () => 'serviceWorker' in navigator;

  function registerWorker() {
    if (!Pwa.canUseServiceWorker(location, supported())) return;
    let sw;
    try {
      sw = navigator.serviceWorker;
    } catch (e) {
      return;
    }
    sw.register('sw.js', { scope: './' }).catch(() => { /* no offline use; everything else works */ });
  }

  function init() {
    registerWorker();
  }

  return { init };
})();
