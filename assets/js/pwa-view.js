/*
 * Offline use and updates (page UI).
 * - Registers the service worker (sw.js) over https or on localhost, with a
 *   relative address and scope, so on GitHub Pages it is /jwt-decode/sw.js
 *   for /jwt-decode/. Opened from disk (file://) it does nothing, quietly,
 *   and the page works as before, just without offline use.
 * - When a new version is ready, says so with Reload and Not now, and that
 *   reloading clears the token and keys. Nothing reloads by itself. Tokens
 *   and keys are never kept for the reload: the page empties its boxes first.
 * Nothing here ever sees a token, secret or key.
 * Needs: Pwa. Global: PwaView.
 */
var PwaView = (function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  let els = null;
  let hooks = {};
  let waitingWorker = null;
  let reloading = false;
  let lastFocus = null; // where the user was before reaching the update message

  // Reading navigator.serviceWorker can throw where storage is blocked (Firefox), so only `in` here.
  const supported = () => 'serviceWorker' in navigator;

  /* ---------- A new version is ready ---------- */
  function showUpdate(worker) {
    waitingWorker = worker;
    if (!els.bar.hidden) return;
    els.bar.hidden = false;
    // Set after showing, so screen readers announce it.
    els.text.textContent = 'A new version is available.';
    els.warn.textContent = 'Reloading clears the token and keys on this page.';
  }

  function hideUpdate() {
    const hadFocus = els.bar.contains(document.activeElement);
    els.bar.hidden = true;
    els.text.textContent = els.warn.textContent = '';
    if (hadFocus && lastFocus && lastFocus.isConnected) lastFocus.focus();
  }

  function reloadForUpdate() {
    els.reload.disabled = true;
    // Nothing is kept: the boxes are emptied, so not even the browser can bring them back.
    if (hooks.clearAll) hooks.clearAll();
    if (!waitingWorker) { location.reload(); return; }
    reloading = true;
    // The new version takes over; controllerchange then reloads the page.
    waitingWorker.postMessage({ type: 'skip-waiting' });
  }

  function registerWorker() {
    if (!Pwa.canUseServiceWorker(location, supported())) return;
    let sw;
    try {
      sw = navigator.serviceWorker;
    } catch (e) {
      return;
    }
    sw.register('sw.js', { scope: './' }).then((reg) => {
      // A new version waits; it's offered only when this page already runs on an older one.
      const offer = (w) => { if (w && sw.controller) showUpdate(w); };
      offer(reg.waiting);
      reg.addEventListener('updatefound', () => {
        const w = reg.installing;
        if (w) w.addEventListener('statechange', () => { if (w.state === 'installed') offer(w); });
      });
      // Look for a new version now and then, and when the page comes back into view.
      const check = () => reg.update().then(() => offer(reg.waiting), () => {});
      setInterval(check, 60 * 60 * 1000);
      document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') check(); });
    }).catch(() => { /* no offline use; everything else works */ });
    sw.addEventListener('controllerchange', () => {
      if (reloading) location.reload();
    });
  }

  /* hooks.clearAll(): empty every token and key box on the page. */
  function init(options) {
    hooks = options || {};
    els = { bar: $('updateBar'), text: $('updateText'), warn: $('updateWarn'), reload: $('updateReload'), later: $('updateLater') };
    document.addEventListener('focusin', (e) => { if (!els.bar.contains(e.target)) lastFocus = e.target; });
    els.reload.addEventListener('click', reloadForUpdate);
    els.later.addEventListener('click', hideUpdate);
    registerWorker();
  }

  return { init };
})();
