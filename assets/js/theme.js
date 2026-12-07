/*
 * The System / Light / Dark switch. Page UI, like app.js.
 * Global: Theme.
 *
 * The choice is kept in localStorage under "jwt-decode.theme" ("system",
 * "light" or "dark"). All apps on xitas.github.io share one localStorage, so
 * every key starts with "jwt-decode.". It is the only thing the page ever
 * stores: never tokens, keys or anything decoded. The inline script in
 * index.html applies the stored choice before the page is drawn; this file
 * keeps it up to date.
 */
var Theme = (function () {
  'use strict';

  const KEY = 'jwt-decode.theme';
  const CHOICES = ['system', 'light', 'dark'];
  const media = window.matchMedia('(prefers-color-scheme: dark)');
  const buttons = Array.from(document.querySelectorAll('[data-theme-choice]'));

  /* The saved choice, or "system" when nothing is saved or storage is blocked. */
  function stored() {
    let v = null;
    try { v = localStorage.getItem(KEY); } catch (e) { /* storage blocked */ }
    return v === 'light' || v === 'dark' ? v : 'system';
  }

  /* "light" or "dark" for a choice, following the system for "system". */
  function resolve(choice) {
    return choice === 'system' ? (media.matches ? 'dark' : 'light') : choice;
  }

  function apply(choice) {
    const root = document.documentElement;
    root.setAttribute('data-theme', resolve(choice));
    // The browser UI color follows the page background of the active theme.
    let meta = document.querySelector('meta[name="theme-color"]');
    if (!meta) {
      meta = document.createElement('meta');
      meta.name = 'theme-color';
      document.head.appendChild(meta);
    }
    meta.content = getComputedStyle(root).getPropertyValue('--bg').trim();
    buttons.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.themeChoice === choice)));
  }

  function set(choice) {
    if (!CHOICES.includes(choice)) return;
    // System is stored too, rather than removing the key, so the one-time
    // move from the old "theme" key in index.html never runs again.
    try {
      localStorage.setItem(KEY, choice);
    } catch (e) { /* storage blocked: the choice lasts until the page closes */ }
    apply(choice);
  }

  buttons.forEach((b) => b.addEventListener('click', () => set(b.dataset.themeChoice)));

  // With System chosen, follow the system setting as it changes.
  media.addEventListener('change', () => { if (stored() === 'system') apply('system'); });

  // Another tab changed the choice.
  window.addEventListener('storage', (e) => { if (e.key === KEY || e.key === null) apply(stored()); });

  apply(stored());

  return { stored, resolve, set };
})();
