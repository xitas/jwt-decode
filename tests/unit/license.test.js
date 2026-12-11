// The license: LICENSE is the PolyForm Noncommercial License 1.0.0, word for
// word, after its "Required Notice" line; package.json names it by its SPDX
// id; and nothing calls this project open source or gives it another license.
// Other licenses (MIT and so on) appear only for development dependencies.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8').replace(/\r\n/g, '\n');
// SHA-256 of the official text (github.com/polyformproject/polyform-licenses, tag 1.0.0, PolyForm-Noncommercial-1.0.0.md).
const OFFICIAL_SHA256 = 'c0ea4a896d2c8c394b29f9427589996db826cd501c512279ff0ed3ef48fabbe5';

test('LICENSE is the unmodified PolyForm Noncommercial License 1.0.0, after its Required Notice', () => {
  const text = read('LICENSE');
  const [notice, blank, ...body] = text.split('\n');
  assert.equal(notice, 'Required Notice: Copyright (c) 2026 xitas');
  assert.equal(blank, '');
  assert.equal(crypto.createHash('sha256').update(body.join('\n')).digest('hex'), OFFICIAL_SHA256);
});

test('package.json and its lock name the license by its SPDX id', () => {
  assert.equal(JSON.parse(read('package.json')).license, 'PolyForm-Noncommercial-1.0.0');
  const lock = JSON.parse(read('package-lock.json'));
  assert.equal(lock.packages[''].license, 'PolyForm-Noncommercial-1.0.0');
  // Every other license in the lock belongs to a development dependency.
  for (const [name, p] of Object.entries(lock.packages)) if (name && p.license) assert.ok(p.dev, name);
});

test('nothing calls this project open source or gives it another license', () => {
  // The project's files: from git, or, in a copy without .git (as in Docker), by walking the folder.
  let list;
  try {
    list = execFileSync('git', ['ls-files'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).split('\n');
  } catch (e) {
    const walk = (dir) => fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true }).flatMap((d) => {
      const rel = dir ? dir + '/' + d.name : d.name;
      if (d.isDirectory()) return /^(node_modules|test-results|scratch|playwright-report|\.\w+)$/.test(d.name) ? [] : walk(rel);
      return [rel];
    });
    list = walk('');
  }
  const files = list.filter((f) => f && !/^package-lock\.json$|^CLAUDE\.md$|\.(png|ico|gif)$/.test(f) && f !== 'tests/unit/license.test.js');
  for (const f of files) {
    const text = fs.readFileSync(path.join(ROOT, f), 'utf8');
    assert.doesNotMatch(text, /open[ -]source/i, f);
    assert.doesNotMatch(text, /\b(MIT|Apache|GPL|BSD) licen[cs]e\b|"license": "(MIT|Apache|ISC|BSD)/i, f);
  }
  assert.match(read('README.md'), /PolyForm Noncommercial License 1\.0\.0/);
});
