// The installed app's rules (assets/js/pwa.js): the shortcuts' modes, which
// files can be opened as a token, and iPhone and iPad.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const Pwa = require('../../assets/js/pwa.js');

test('launchMode reads ?mode=decode or ?mode=encode from the query only', () => {
  assert.equal(Pwa.launchMode('https://xitas.github.io/jwt-decode/?mode=encode'), 'encode');
  assert.equal(Pwa.launchMode('./?mode=decode'), 'decode');
  assert.equal(Pwa.launchMode('/jwt-decode/index.html?x=1&mode=encode'), 'encode');
  for (const a of ['./', './?mode=Encode', './?mode=sign', './#?mode=encode', '', null, undefined, 42]) {
    assert.equal(Pwa.launchMode(a), null, String(a));
  }
});

test('fileProblem: .jwt and .txt files up to 1 MB can be opened as a token', () => {
  const file = (name, type, size = 300) => ({ name, type, size });
  assert.equal(Pwa.fileProblem(file('token.jwt', '')), null);
  assert.equal(Pwa.fileProblem(file('token.JWT', 'application/octet-stream')), null);
  assert.equal(Pwa.fileProblem(file('id.txt', 'text/plain')), null);
  assert.equal(Pwa.fileProblem(file('no-extension', 'application/jwt')), null);
  assert.equal(Pwa.fileProblem(file('notes', 'text/plain; charset=utf-8')), null);
  assert.equal(Pwa.fileProblem(file('token.jwt', '', Pwa.MAX_FILE_BYTES)), null);
  assert.equal(Pwa.fileProblem(file('token.jwt', '', Pwa.MAX_FILE_BYTES + 1)), 'That file is over 1 MB, too big to hold a token.');
  assert.equal(Pwa.fileProblem(file('photo.png', 'image/png')), 'Only .jwt and .txt files can be opened. Open a file holding one token.');
  assert.equal(Pwa.fileProblem(file('key.pem', '')), 'Only .jwt and .txt files can be opened. Open a file holding one token.');
  assert.equal(Pwa.fileProblem(null), 'That file couldn\'t be opened.');
  assert.equal(Pwa.fileProblem({ name: 'x.jwt' }), 'That file is over 1 MB, too big to hold a token.', 'no size: refused');
});

test('isIOS: iPhone, iPad (also when it says it is a Mac), not other systems', () => {
  assert.equal(Pwa.isIOS('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)', 'iPhone', 5), true);
  assert.equal(Pwa.isIOS('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', 'MacIntel', 5), true);
  assert.equal(Pwa.isIOS('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', 'MacIntel', 0), false);
  assert.equal(Pwa.isIOS('Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Win32', 0), false);
  assert.equal(Pwa.isIOS('', '', 0), false);
});
