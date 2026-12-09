// Encrypted tokens (JWE): reading the protected header and part sizes, and
// the checks that can run on the header alone.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load, byName } = require('./helpers.js');
const Jwt = load('jwt.js');
const Checks = load('checks.js');

const b64 = (s) => Buffer.from(s).toString('base64url');
const jwe = (header, sizes = [256, 12, 100, 16]) => [typeof header === 'string' ? b64(header) : b64(JSON.stringify(header))]
  .concat(sizes.map((n, i) => b64(Buffer.alloc(n, i + 1)))).join('.');
const ids = (d) => Checks.findings(d, {}).map((f) => f.id);

test('the protected header and the size of each part are read', () => {
  const d = Jwt.decode(jwe({ alg: 'RSA-OAEP-256', enc: 'A256GCM', kid: 'k1', zip: 'DEF' }));
  assert.strictEqual(d.jwe, true);
  assert.deepStrictEqual(d.header, { alg: 'RSA-OAEP-256', enc: 'A256GCM', kid: 'k1', zip: 'DEF' });
  assert.deepStrictEqual(d.sizes, { encryptedKey: 256, iv: 12, ciphertext: 100, tag: 16 });
  assert.deepStrictEqual(d.payload, {}, 'the contents are not readable');
  assert.strictEqual(d.parts.length, 5);
  // The RFC 7516 example in the fixtures.
  const rfc = Jwt.decode(byName('jwe five parts').token);
  assert.deepStrictEqual(rfc.header, { alg: 'RSA-OAEP', enc: 'A256GCM' });
  assert.deepStrictEqual(rfc.sizes, { encryptedKey: 256, iv: 12, ciphertext: 63, tag: 16 });
});

test('the sizes as the page shows them, including parts that are empty or broken', () => {
  assert.strictEqual(Jwt.jweSizesText({ encryptedKey: 256, iv: 12, ciphertext: 1234, tag: 1 }),
    'Encrypted key: 256 bytes\nInitialization vector (IV): 12 bytes\nCiphertext: 1,234 bytes\nAuthentication tag: 1 byte');
  const d = Jwt.decode([b64('{"alg":"dir","enc":"A128GCM"}'), '', b64('iv'), 'not+b64', 'abcde'].join('.'));
  assert.deepStrictEqual(d.sizes, { encryptedKey: 0, iv: 2, ciphertext: null, tag: null });
  assert.match(Jwt.jweSizesText(d.sizes), /Ciphertext: not valid Base64URL\nAuthentication tag: not valid Base64URL$/);
});

test('damaged headers are explained', () => {
  assert.strictEqual(Jwt.decode('!!.a.b.c.d').error, "The encrypted token's header is not valid Base64URL text.");
  assert.strictEqual(Jwt.decode(Buffer.from([0xff, 0xfe]).toString('base64url') + '.a.b.c.d').error, "The encrypted token's header decodes to bytes that aren't valid UTF-8 text.");
  assert.strictEqual(Jwt.decode(jwe('{"alg":')).error, "The encrypted token's header decodes to text that is not valid JSON.");
  assert.strictEqual(Jwt.decode(jwe('["RSA-OAEP"]')).error, "The encrypted token's header must be a JSON object.");
  assert.strictEqual(Jwt.decode(byName('jwe damaged header').token).error, "The encrypted token's header decodes to text that is not valid JSON.");
});

test('checks: RSA1_5 and zip are flagged, and a missing alg or enc', () => {
  assert.deepStrictEqual(ids(Jwt.decode(jwe({ alg: 'RSA-OAEP', enc: 'A256GCM' }))), []);
  const old = Checks.findings(Jwt.decode(jwe({ alg: 'RSA1_5', enc: 'A128CBC-HS256' })), {});
  assert.deepStrictEqual(old.map((f) => [f.id, f.level]), [['jwe-rsa1_5', 'high']]);
  assert.match(old[0].text, /RSA1_5, an outdated method with known attacks/);
  assert.deepStrictEqual(Checks.findings(Jwt.decode(jwe({ alg: 'dir', enc: 'A256GCM', zip: 'DEF' })), {}).map((f) => [f.id, f.level]), [['jwe-zip', 'medium']]);
  assert.deepStrictEqual(ids(Jwt.decode(jwe({ enc: 'A256GCM' }))), ['jwe-no-alg']);
  assert.deepStrictEqual(ids(Jwt.decode(jwe({ alg: 'dir' }))), ['jwe-no-enc']);
  assert.deepStrictEqual(ids(Jwt.decode(jwe({ alg: 'rsa1_5', enc: 'A256GCM' }))), [], 'alg names are case-sensitive');
});

test('checks: the same kid, key address, crit and duplicate checks as signed tokens', () => {
  const f = ids(Jwt.decode(jwe({ alg: 'RSA-OAEP', enc: 'A256GCM', kid: "1' OR '1'='1", jku: 'https://x.example/k', x5u: 'https://x.example/c', jwk: { kty: 'RSA' }, crit: ['exp'] })));
  assert.deepStrictEqual(f.sort(), ['crit', 'header-jku', 'header-jwk', 'header-x5u', 'kid-injection'].sort());
  assert.deepStrictEqual(ids(Jwt.decode(jwe('{"alg":"RSA-OAEP","enc":"A256GCM","alg":"dir"}'))), ['duplicate-critical']);
  // Payload checks don't run: there is no readable payload.
  assert.ok(!ids(Jwt.decode(jwe({ alg: 'RSA-OAEP', enc: 'A256GCM' }))).includes('no-exp'));
});

test('a claim holding an encrypted token can be opened too', () => {
  const inner = jwe({ alg: 'RSA-OAEP', enc: 'A256GCM' });
  assert.ok(Jwt.looksLikeToken(inner));
  const outer = Jwt.decode(b64('{"alg":"none"}') + '.' + b64(JSON.stringify({ secret_box: inner })) + '.');
  assert.deepStrictEqual(Jwt.nestedTokens(outer), [{ label: 'secret_box', token: inner }]);
});
