/*
 * JWT Decoder: service worker. Keeps the app's own files so it works offline.
 * Registered by assets/js/pwa-view.js over https or on localhost only;
 * opened from disk (file://) there is none.
 *
 * It never sees tokens, secrets or keys: they are only ever in the page's
 * memory, never in an address or a request. It only serves the files listed
 * below, and caches nothing else, all of them when this version installs.
 *
 * The list, with a hash of each file's contents, is written by
 * tools/build-sw.js (npm run build-sw); a unit test fails if a file changed
 * without it.
 *
 * - The files are kept in a cache named after the version. Every cache name
 *   starts with "jwt-decode.": all apps on xitas.github.io share one origin.
 *   Other versions' caches are deleted when a new version activates; other
 *   apps' caches are never touched.
 * - A new version waits until the user clicks Reload in the page (the
 *   "skip-waiting" message): nothing reloads by itself.
 */
'use strict';

// <files> written by tools/build-sw.js; do not edit by hand
var VERSION = "f8d99f3b7dca";
var FILES = {
  "index.html": "9bdf711a8b4b7e9e",
  "manifest.webmanifest": "3a4e260b000f08b3",
  "assets/css/style.css": "291a6f724fdffe2b",
  "assets/js/app.js": "0651737dc812fc6b",
  "assets/js/base64url.js": "c54d0ca215b87df2",
  "assets/js/checks.js": "d15f6285b650ab34",
  "assets/js/claims.js": "0ddc5ac89ba8c7f7",
  "assets/js/encode.js": "0c1aa8237c92d5b1",
  "assets/js/highlight.js": "58908063a87c1ab1",
  "assets/js/json.js": "6ca15942a30f3c87",
  "assets/js/jwt.js": "45ef4de17521dabe",
  "assets/js/keys.js": "58ff6d12afe1cd93",
  "assets/js/pwa-view.js": "c592aff1d9aa3b5a",
  "assets/js/pwa.js": "1ddf759e70c261eb",
  "assets/js/registry.js": "a4b52a18bb221c5e",
  "assets/js/theme.js": "bd78d84fef2c4230",
  "assets/js/verify.js": "1eff10ba1cdffe5d",
  "assets/icons/apple-touch-icon.png": "58e4335c3c733bb3",
  "assets/icons/favicon.ico": "d323f8761e5e8229",
  "assets/icons/favicon.svg": "4cb2d9abac6ada91",
  "assets/icons/icon-192.png": "df90721d296b705d",
  "assets/icons/icon-512.png": "d1201c20b40d2590",
  "assets/icons/maskable-192.png": "87f05ac5bf4b48d6",
  "assets/icons/maskable-512.png": "01d31e460053dc44"
};
// </files>

var PREFIX = 'jwt-decode.offline.';
var CACHE = PREFIX + VERSION;
var SCOPE = self.registration.scope; // https://xitas.github.io/jwt-decode/
var INDEX = SCOPE + 'index.html';

self.addEventListener('install', function (event) {
  // Each file is fetched fresh (the hash in the query gets past HTTP caches)
  // and kept under its plain address.
  event.waitUntil(caches.open(CACHE).then(function (cache) {
    return Promise.all(Object.keys(FILES).map(function (file) {
      return fetch(new Request(SCOPE + file + '?v=' + FILES[file], { cache: 'no-cache' })).then(function (response) {
        if (!response.ok) throw new Error('Could not fetch ' + file);
        return cache.put(SCOPE + file, response);
      });
    }));
  }));
});

self.addEventListener('activate', function (event) {
  // Only this app's caches from other versions go.
  event.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (k) {
      return k.indexOf(PREFIX) === 0 && k !== CACHE;
    }).map(function (k) { return caches.delete(k); }));
  }).then(function () { return self.clients.claim(); }));
});

self.addEventListener('message', function (event) {
  // The page asks the waiting version to take over, after the user clicked Reload.
  if (event.data && event.data.type === 'skip-waiting') self.skipWaiting();
});

self.addEventListener('fetch', function (event) {
  var req = event.request;
  if (req.method !== 'GET') return;
  var url = new URL(req.url);
  if (url.origin !== self.location.origin || url.href.indexOf(SCOPE) !== 0) return;
  var file = decodeURIComponent(url.pathname.slice(new URL(SCOPE).pathname.length));

  // The page itself, with any query (the manifest's shortcuts): the kept index.html.
  if (req.mode === 'navigate' && (file === '' || file === 'index.html')) {
    event.respondWith(caches.match(INDEX, { cacheName: CACHE }).then(function (kept) {
      return kept || fetch(req);
    }));
    return;
  }
  if (Object.prototype.hasOwnProperty.call(FILES, file)) {
    event.respondWith(caches.match(SCOPE + file, { cacheName: CACHE }).then(function (kept) {
      return kept || fetch(req);
    }));
  }
  // Anything else goes to the network as usual, and is never kept.
});
