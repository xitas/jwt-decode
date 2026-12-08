'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { load, baseline, byName } = require('./helpers.js');
const B64 = load('base64url.js');
const Keys = load('keys.js');

const PRIVATE = 'That looks like a private key. Paste the public key instead, which starts with "-----BEGIN PUBLIC KEY-----".';
const CERT = 'That is a certificate. Paste the public key from it instead (for example with: openssl x509 -pubkey -noout).';
const NOT_PEM = 'Paste a public key that starts with "-----BEGIN PUBLIC KEY-----".';
const BROKEN = 'The public key could not be read. Check that it was copied completely.';

const rejects = (pem, message) => assert.throws(() => Keys.pemToDer(pem), (e) => e instanceof B64.UserError && e.message === message);

const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
const der = (k) => k.publicKey.export({ type: 'spki', format: 'der' });
const pem = (k) => k.publicKey.export({ type: 'spki', format: 'pem' });

test('reads RSA and EC public keys to their DER bytes', () => {
  assert.deepStrictEqual(Buffer.from(Keys.pemToDer(pem(rsa))), der(rsa));
  assert.deepStrictEqual(Buffer.from(Keys.pemToDer(pem(ec))), der(ec));
});

test('tolerates CRLF, indentation, missing line breaks and text around the key', () => {
  const p = pem(rsa);
  const body = p.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, '');
  for (const variant of [
    p.replace(/\n/g, '\r\n'),
    p.split('\n').map((l) => '   ' + l).join('\n'),
    '-----BEGIN PUBLIC KEY-----' + body + '-----END PUBLIC KEY-----',
    'Here is my key:\n' + p + '\nthanks'
  ]) {
    assert.deepStrictEqual(Buffer.from(Keys.pemToDer(variant)), der(rsa));
  }
});

test('the first public key wins when two are pasted', () => {
  assert.deepStrictEqual(Buffer.from(Keys.pemToDer(pem(ec) + pem(rsa))), der(ec));
});

test('private keys are rejected in every format', () => {
  rejects(rsa.privateKey.export({ type: 'pkcs8', format: 'pem' }), PRIVATE);
  rejects(rsa.privateKey.export({ type: 'pkcs1', format: 'pem' }), PRIVATE);
  rejects(ec.privateKey.export({ type: 'sec1', format: 'pem' }), PRIVATE);
  rejects(rsa.privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'x' }), PRIVATE);
  // Even next to a public key: a private key must never be accepted.
  rejects(pem(rsa) + rsa.privateKey.export({ type: 'pkcs8', format: 'pem' }), PRIVATE);
  rejects('-----BEGIN OPENSSH PRIVATE KEY-----', PRIVATE);
});

test('certificates get a conversion hint', () => {
  rejects(byName('certificate').key, CERT);
});

test('PKCS#1 RSA public keys are converted to SPKI in the browser', () => {
  for (const bits of [1024, 2048, 3072]) {
    const pair = bits === 2048 ? rsa : crypto.generateKeyPairSync('rsa', { modulusLength: bits });
    const pkcs1 = pair.publicKey.export({ type: 'pkcs1', format: 'pem' });
    const spki = new Uint8Array(pair.publicKey.export({ type: 'spki', format: 'der' }));
    assert.deepStrictEqual(Keys.readPem(pkcs1), { source: 'pkcs1', spki }, bits + ' bits');
    assert.deepStrictEqual(Keys.pkcs1ToSpki(new Uint8Array(pair.publicKey.export({ type: 'pkcs1', format: 'der' }))), spki);
    assert.deepStrictEqual(Keys.readKey(pkcs1, 'RS256').source, 'pkcs1');
  }
  // A PKCS#1 block with anything but two integers is broken.
  const bad = Keys.toPem(Uint8Array.of(0x30, 0x03, 0x02, 0x01, 0x05), 'RSA PUBLIC KEY');
  assert.throws(() => Keys.readPem(bad), { message: BROKEN });
  assert.throws(() => Keys.readPem(Keys.toPem(Uint8Array.of(0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x03, 0x00), 'RSA PUBLIC KEY')), { message: BROKEN }, 'extra bytes');
  assert.throws(() => Keys.readPem('-----BEGIN RSA PUBLIC KEY-----\n$$$\n-----END RSA PUBLIC KEY-----'), { message: BROKEN });
  // A private PKCS#1 key is still refused.
  assert.throws(() => Keys.readPem(rsa.privateKey.export({ type: 'pkcs1', format: 'pem' })), /private key/);
});

test('text that is not a PEM key, or a broken one', () => {
  for (const s of ['', 'just text', '-----BEGIN PUBLIC KEY-----\nMIIB', 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA']) rejects(s, NOT_PEM);
  rejects('-----BEGIN PUBLIC KEY-----\nMIIB$$$\n-----END PUBLIC KEY-----', BROKEN);
  rejects('-----BEGIN PUBLIC KEY-----\nMIIB-_\n-----END PUBLIC KEY-----', BROKEN);
  assert.deepStrictEqual(Keys.pemToDer('-----BEGIN PUBLIC KEY----------END PUBLIC KEY-----'), new Uint8Array(0));
});

test('the messages match what the page showed', () => {
  for (const [name, message] of [['private key', PRIVATE], ['certificate', CERT], ['not a pem key', NOT_PEM], ['broken pem body', BROKEN]]) {
    assert.strictEqual(baseline[name].verify.text, message, name);
    rejects(byName(name).key, message);
  }
});

test('kind: what the verify box asks for', () => {
  for (const a of ['HS256', 'HS384', 'HS512']) assert.strictEqual(Keys.kind(a), 'secret', a);
  for (const a of ['RS256', 'PS384', 'ES512']) assert.strictEqual(Keys.kind(a), 'public', a);
  for (const a of ['none', 'None', 'NONE']) assert.strictEqual(Keys.kind(a), 'none', a);
  for (const a of ['EdDSA', 'ES256K', 'HS1024', 'hs256', '', ' none', undefined, null, 256, ['HS256']]) assert.strictEqual(Keys.kind(a), 'unsupported', String(a));
});

test('describe: key type, RSA size and EC curve from the public key', () => {
  const der = (k) => new Uint8Array(k.publicKey.export({ type: 'spki', format: 'der' }));
  const gen = (t, o) => crypto.generateKeyPairSync(t, o);
  assert.deepStrictEqual(Keys.describe(der(rsa)), { type: 'RSA', bits: 2048 });
  assert.deepStrictEqual(Keys.describe(der(gen('rsa', { modulusLength: 1024 }))), { type: 'RSA', bits: 1024 });
  assert.deepStrictEqual(Keys.describe(der(gen('rsa-pss', { modulusLength: 2048 }))), { type: 'RSA', bits: 2048 });
  assert.deepStrictEqual(Keys.describe(der(ec)), { type: 'EC', curve: 'P-384' });
  assert.deepStrictEqual(Keys.describe(der(gen('ec', { namedCurve: 'secp256k1' }))), { type: 'EC', curve: 'secp256k1' });
  assert.deepStrictEqual(Keys.describe(der(gen('ed25519'))), { type: 'OKP', curve: 'Ed25519' });
  assert.deepStrictEqual(Keys.describe(der(gen('ed448'))), { type: 'OKP', curve: 'Ed448' });
  assert.deepStrictEqual(Keys.describe(der(gen('x25519'))), { type: 'other' });
});

test('describe: broken or cut-off keys give null, never an error or a wrong answer', () => {
  const full = new Uint8Array(rsa.publicKey.export({ type: 'spki', format: 'der' }));
  for (let len = 0; len < full.length; len++) assert.strictEqual(Keys.describe(full.slice(0, len)), null, 'cut at ' + len);
  for (const bytes of [[], [0x30], [0x30, 0x84, 0xff, 0xff, 0xff, 0xff], [0x02, 0x01, 0x00], Array(40).fill(0x30)]) {
    assert.strictEqual(Keys.describe(Uint8Array.from(bytes)), null, JSON.stringify(bytes));
  }
});

test('secretBytes: text exactly as typed, as UTF-8', () => {
  assert.deepStrictEqual(Buffer.from(Keys.secretBytes(' a b ', 'text')), Buffer.from(' a b '));
  assert.deepStrictEqual(Buffer.from(Keys.secretBytes('é', 'text')), Buffer.from([0xc3, 0xa9]));
  assert.deepStrictEqual(Buffer.from(Keys.secretBytes('x')), Buffer.from('x'), 'text by default');
  assert.deepStrictEqual(Keys.SECRET_ENCODINGS, ['text', 'base64', 'hex']);
});

test('secretBytes: Base64, standard or URL-safe, padded or not', () => {
  const raw = Buffer.from([0xfb, 0xff, 0xbf, 0xfe, 0x01]);
  for (const s of [raw.toString('base64'), raw.toString('base64url'), raw.toString('base64').replace(/=+$/, ''), ' +/+/\n/gE= ']) {
    assert.deepStrictEqual(Buffer.from(Keys.secretBytes(s, 'base64')), raw, s);
  }
  for (const s of ['not base64!', 'abcde', '+/+//gE==', 'YQ===']) {
    assert.throws(() => Keys.secretBytes(s, 'base64'), { message: 'The secret is not valid Base64. Use A-Z, a-z, 0-9 and + / or - _, with = only at the end.' }, s);
  }
});

test('secretBytes: hex pairs, ignoring spaces, colons and a leading 0x, in any letter case', () => {
  for (const s of ['00ff10Ab', '00 FF 10 ab', '00:ff:10:ab', '0x00ff10ab', '0X00FF10AB', ' 00ff\n10ab ']) {
    assert.deepStrictEqual(Array.from(Keys.secretBytes(s, 'hex')), [0x00, 0xff, 0x10, 0xab], s);
  }
  assert.throws(() => Keys.secretBytes('00fg', 'hex'), { message: 'The secret is not valid hex. Use only the digits 0-9 and the letters a-f.' });
  assert.throws(() => Keys.secretBytes('0x0x00', 'hex'), /not valid hex/);
  assert.throws(() => Keys.secretBytes('abc', 'hex'), { message: 'The hex secret has an odd number of digits. Each byte is two hex digits.' });
});

test('secretBytes: an empty secret and an unknown encoding are explained', () => {
  for (const [s, e] of [['', 'text'], ['0x', 'hex'], [' : ', 'hex'], ['', 'base64']]) {
    assert.throws(() => Keys.secretBytes(s, e), { message: 'The secret is empty.' }, JSON.stringify([s, e]));
  }
  assert.throws(() => Keys.secretBytes('x', 'latin1'), { message: 'Unknown secret encoding "latin1".' });
  assert.throws(() => Keys.secretBytes('zz', 'hex'), B64.UserError, 'messages are safe to show');
});

test('toPem writes DER as PEM in 64-character lines, which pemToDer reads back', () => {
  const der = new Uint8Array(rsa.publicKey.export({ type: 'spki', format: 'der' }));
  const pem = Keys.toPem(der, 'PUBLIC KEY');
  assert.strictEqual(pem, rsa.publicKey.export({ type: 'spki', format: 'pem' }));
  assert.deepStrictEqual(Keys.pemToDer(pem), der);
  assert.strictEqual(Keys.toPem(Uint8Array.of(1, 2, 3), 'X'), '-----BEGIN X-----\nAQID\n-----END X-----\n');
});

test('supported algorithms and curves', () => {
  for (const kind of ['HS', 'RS', 'PS', 'ES']) {
    for (const bits of ['256', '384', '512']) assert.deepStrictEqual(Keys.ALG.exec(kind + bits).slice(1), [kind, bits]);
  }
  for (const a of ['none', 'EdDSA', 'ES256K', 'HS1024', 'HS', 'hs256', 'RS256 ', ' RS256', 'RSA256']) assert.strictEqual(Keys.ALG.exec(a), null, a);
  assert.deepStrictEqual(Keys.CURVES, { 256: 'P-256', 384: 'P-384', 512: 'P-521' });
});
