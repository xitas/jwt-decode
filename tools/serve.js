#!/usr/bin/env node
/*
 * Minimal static file server for local testing. No dependencies.
 *
 * Paths are matched case-sensitively even on Windows and macOS, because
 * GitHub Pages is case-sensitive: a wrong-case path that works locally on a
 * case-insensitive disk would 404 once deployed.
 *
 * Usage: node tools/serve.js [port]   (default 8000)
 */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const PORT = Number(process.argv[2] || process.env.PORT || 8000);
const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/plain; charset=utf-8'
};

/* Resolve a URL path to a file, checking each segment's exact case. */
function resolveExact(urlPath) {
  const segments = urlPath.split('/').filter(Boolean);
  let dir = ROOT;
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

const server = http.createServer((req, res) => {
  let urlPath;
  try { urlPath = decodeURIComponent(new URL(req.url, 'http://x').pathname); } catch (e) { urlPath = null; }
  const file = urlPath && resolveExact(urlPath);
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
});

server.listen(PORT, '127.0.0.1', () => {
  console.log('Serving ' + ROOT + ' at http://127.0.0.1:' + PORT + '/');
});
