// Fails if any file in the repository holds a private key. Test keys are
// generated at run time (tests/fixtures/cases.js) and must never be committed.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.join(__dirname, '..', '..');
const SKIP_DIRS = new Set(['.git', 'node_modules', 'scratch', 'screenshots', 'test-results', 'playwright-report']);

/* The files git tracks, plus untracked ones not ignored; without git, every file outside SKIP_DIRS. */
function repoFiles() {
  try {
    const out = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    return out.split('\0').filter(Boolean).filter((f) => fs.existsSync(path.join(ROOT, f)));
  } catch (e) {
    const files = [];
    const walk = (dir) => {
      for (const ent of fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })) {
        const rel = path.posix.join(dir, ent.name);
        if (ent.isDirectory()) { if (!SKIP_DIRS.has(ent.name)) walk(rel); } else files.push(rel);
      }
    };
    walk('');
    return files;
  }
}

/*
 * A PEM private key block with a body, or a JWK with a private field. The
 * body may follow real line breaks or escaped ones (\n, \r\n) when the key
 * sits inside a JSON or JavaScript string.
 */
const PEM_PRIVATE = /-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----(?:\s|\\[rn])*[A-Za-z0-9+/=]{32,}/;
const JWK_PRIVATE = /"(d|p|q|dp|dq|qi)"\s*:\s*"[A-Za-z0-9_-]{16,}"/;

function findKeys(text) {
  const found = [];
  if (PEM_PRIVATE.test(text)) found.push('PEM private key');
  if (/"kty"\s*:/.test(text) && JWK_PRIVATE.test(text)) found.push('JWK private key');
  return found;
}

test('the checks catch PEM and JWK private keys, but not code that mentions them', () => {
  const crypto = require('crypto');
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.deepStrictEqual(findKeys(privateKey.export({ type: 'pkcs8', format: 'pem' })), ['PEM private key']);
  assert.deepStrictEqual(findKeys(privateKey.export({ type: 'sec1', format: 'pem' })), ['PEM private key']);
  assert.deepStrictEqual(findKeys(JSON.stringify({ key: privateKey.export({ type: 'pkcs8', format: 'pem' }).replace(/\n/g, '\r\n') })), ['PEM private key']);
  assert.deepStrictEqual(findKeys(JSON.stringify(privateKey.export({ format: 'jwk' }))), ['JWK private key']);
  assert.deepStrictEqual(findKeys("if (/PRIVATE KEY/.test(pem)) throw new UserError('-----BEGIN PRIVATE KEY-----')"), []);
});

test('no file in the repository contains a private key', () => {
  const files = repoFiles();
  assert.ok(files.length > 10, 'found only ' + files.length + ' files');
  const hits = [];
  for (const f of files) {
    const buf = fs.readFileSync(path.join(ROOT, f));
    if (buf.includes(0)) continue; // binary
    for (const what of findKeys(buf.toString('utf8'))) hits.push(f + ': ' + what);
  }
  assert.deepStrictEqual(hits, []);
});
