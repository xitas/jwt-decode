/*
 * Offline use and updates (page UI).
 * - Registers the service worker (sw.js) over https or on localhost, with a
 *   relative address and scope, so on GitHub Pages it is /jwt-decode/sw.js
 *   for /jwt-decode/. Opened from disk (file://) it does nothing, quietly,
 *   and the page works as before, just without offline use.
 * - When a new version is ready, says so with Reload and Not now, and that
 *   reloading clears the token and keys. Nothing reloads by itself. Tokens
 *   and keys are never kept for the reload: the page empties its boxes first.
 * - Install app, where the browser offers installing (hidden once
 *   installed); on iPhone and iPad it says how (Share, Add to Home Screen).
 * - The installed app's shortcuts (?mode=decode, ?mode=encode), and .jwt and
 *   .txt files opened with it (launchQueue): read in memory and handed to
 *   Decode, which treats the text exactly like a paste.
 * The service worker never sees a token, secret or key, and there is no
 * share target: it would put a shared token in the page address.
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

  function note(text, kind) {
    els.note.textContent = text;
    els.note.dataset.kind = kind || 'info';
  }

  /* ---------- Install app ---------- */
  let installPrompt = null;
  const IOS_TIP = 'Tap Share, then Add to Home Screen.';
  const overHttp = () => /^https?:$/.test(location.protocol);
  const isInstalled = () => (window.matchMedia && matchMedia('(display-mode: standalone)').matches) || navigator.standalone === true;
  const isIOS = () => Pwa.isIOS(navigator.userAgent, navigator.platform, navigator.maxTouchPoints);

  function syncInstall() {
    const wasFocused = document.activeElement === els.install;
    els.install.hidden = !overHttp() || isInstalled() || !(installPrompt || isIOS());
    // Focus doesn't vanish with the button.
    if (wasFocused && els.install.hidden) document.querySelector('[data-theme-choice][aria-pressed="true"]').focus();
  }

  async function installApp() {
    if (installPrompt) {
      const offer = installPrompt;
      installPrompt = null; // each offer can be used once
      try {
        offer.prompt(); // the browser's own install dialog
        await offer.userChoice;
      } catch (e) { /* closed */ }
      syncInstall();
      return;
    }
    if (isIOS()) note(IOS_TIP);
  }

  function initInstall() {
    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault(); // the page's own button instead of the browser's banner
      installPrompt = e;
      syncInstall();
    });
    window.addEventListener('appinstalled', () => {
      installPrompt = null;
      syncInstall();
      note('JWT Decoder is installed.', 'ok');
    });
    els.install.addEventListener('click', installApp);
    syncInstall();
  }

  /* ---------- Shortcuts, and files opened with the installed app ---------- */
  let startupHref = null; // the shortcut this page was opened with, already applied

  function startupMode() {
    const mode = Pwa.launchMode(location.href);
    if (!mode) return;
    startupHref = location.href;
    // Drop ?mode= from the address: the mode isn't kept.
    try {
      history.replaceState(history.state, '', location.pathname);
    } catch (e) { /* not allowed here */ }
    hooks.setMode(mode);
  }

  /* A file's text, read in memory only, goes to Decode like a paste. */
  async function openFile(handle) {
    let file = null;
    try { file = await handle.getFile(); } catch (e) { /* unreadable */ }
    const problem = Pwa.fileProblem(file);
    if (problem) { note(problem, 'error'); return; }
    let text;
    try { text = await file.text(); } catch (e) { note('That file couldn\'t be opened.', 'error'); return; }
    note('');
    hooks.openToken(text);
  }

  function initLaunchQueue() {
    const queue = window.launchQueue;
    if (!queue || typeof queue.setConsumer !== 'function') return;
    queue.setConsumer((params) => {
      if (!params) return;
      if (params.files && params.files.length) { openFile(params.files[0]); return; }
      // A shortcut used while the app is open (launch_handler: focus-existing).
      // The launch that opened this page was handled already.
      if (params.targetURL && params.targetURL === startupHref) { startupHref = null; return; }
      startupHref = null;
      const mode = Pwa.launchMode(params.targetURL);
      if (mode) hooks.setMode(mode);
    });
  }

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

  /*
   * hooks.clearAll(): empty every token and key box on the page.
   * hooks.setMode(mode): show Decode or Encode.
   * hooks.openToken(text): decode text as if it was pasted.
   */
  function init(options) {
    hooks = options || {};
    els = {
      bar: $('updateBar'), text: $('updateText'), warn: $('updateWarn'), reload: $('updateReload'), later: $('updateLater'),
      install: $('installApp'), note: $('appNote')
    };
    document.addEventListener('focusin', (e) => { if (!els.bar.contains(e.target)) lastFocus = e.target; });
    els.reload.addEventListener('click', reloadForUpdate);
    els.later.addEventListener('click', hideUpdate);
    startupMode();
    initInstall();
    initLaunchQueue();
    registerWorker();
  }

  return { init };
})();
