#!/usr/bin/env node
/*
 * Minimal static file server for local testing. No dependencies.
 *
 * Paths are matched case-sensitively even on Windows and macOS, because
 * GitHub Pages is case-sensitive: a wrong-case path that works locally on a
 * case-insensitive disk would 404 once deployed.
 *
 * The site is served at / and, as on GitHub Pages, at /jwt-decode/, so the
 * service worker's scope can be checked there.
 *
 * Usage: node tools/serve.js [port]   (default 8000)
 * startServer({ root, port }) serves another folder (port 0: a free one);
 * the update tests publish a new version into a copy of the site.
 */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const MOUNT = '/jwt-decode';
const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/plain; charset=utf-8'
};

/* Resolve a URL path to a file under root, checking each segment's exact case. */
function resolveExact(root, urlPath) {
  const segments = urlPath.split('/').filter(Boolean);
  let dir = root;
  for (const seg of segments) {
    if (seg === '..' || seg === '.' || seg.startsWith('.')) return null;
    let names;
    try { names = fs.readdirSync(dir); } catch (e) { return null; }
    if (!names.includes(seg)) return null;
    dir = path.join(dir, seg);
  }
  try {
    if (fs.statSync(dir).isDirectory()) {
      if (!fs.readdirSync(dir).includes('index.html')) return null;
      return path.join(dir, 'index.html');
    }
  } catch (e) { return null; }
  return dir;
}

function handler(root) {
  return (req, res) => {
    let urlPath;
    try { urlPath = decodeURIComponent(new URL(req.url, 'http://x').pathname); } catch (e) { urlPath = null; }
    if (urlPath === MOUNT) {
      res.writeHead(301, { Location: MOUNT + '/' });
      res.end();
      return;
    }
    if (urlPath && urlPath.startsWith(MOUNT + '/')) urlPath = urlPath.slice(MOUNT.length);
    const file = urlPath && resolveExact(root, urlPath);
    if (!file) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
      return;
    }
    res.writeHead(200, {
      'Content-Type': TYPES[path.extname(file).toLowerCase()] || 'application/octet-stream',
      'Cache-Control': 'no-store'
    });
    fs.createReadStream(file).pipe(res);
  };
}

/* Serve root on 127.0.0.1: resolves to { url, close() }. */
function startServer({ root = ROOT, port = 0 } = {}) {
  return new Promise((resolve) => {
    const server = http.createServer(handler(path.resolve(root)));
    server.listen(port, '127.0.0.1', () => {
      resolve({
        url: 'http://127.0.0.1:' + server.address().port + '/',
        close: () => new Promise((done) => { server.closeAllConnections(); server.close(() => done()); })
      });
    });
  });
}

module.exports = { startServer, ROOT, MOUNT };

if (require.main === module) {
  const port = Number(process.argv[2] || process.env.PORT || 8000);
  startServer({ port }).then(({ url }) => console.log('Serving ' + ROOT + ' at ' + url + ' and ' + url + MOUNT.slice(1) + '/'));
}
