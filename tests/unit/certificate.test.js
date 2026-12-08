// X.509 certificates: taking out the public key and describing the
// certificate. Certificates are made at run time (tests/fixtures/x509.js)
// and cross-checked with Node's own reader.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { load } = require('./helpers.js');
const { jwt } = require('../fixtures/cases.js');
const { makeCertificate } = require('../fixtures/x509.js');
const B64 = load('base64url.js');
const Jwt = load('jwt.js');
const Keys = load('keys.js');
const Verify = load('verify.js');

const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const ed = crypto.generateKeyPairSync('ed25519');
const spki = (k) => new Uint8Array(k.publicKey.export({ type: 'spki', format: 'der' }));
const UNREADABLE = 'The certificate could not be read. Check that it was copied completely.';

test('the public key comes out of RSA, EC and Ed25519 certificates, as Node reads it', () => {
  for (const pair of [rsa, ec, ed]) {
    const c = makeCertificate(pair);
    const node = new crypto.X509Certificate(c.der);
    const ours = Keys.readCertificate(new Uint8Array(c.der));
    assert.deepStrictEqual(ours.spki, spki(pair));
    assert.deepStrictEqual(Buffer.from(ours.spki), node.publicKey.export({ type: 'spki', format: 'der' }));
    const pem = Keys.readPem(c.pem);
    assert.strictEqual(pem.source, 'cert');
    assert.deepStrictEqual(pem.spki, spki(pair));
  }
});

test('subject, issuer and validity are described, for every string type and both time formats', () => {
  const ca = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
  const c = makeCertificate(rsa, {
    subject: [['CN', 'api.example.com'], ['O', 'Zoë & Co'], ['OU', '日本', 0x1e], ['C', 'GB'], ['E', 'ops@example.com', 0x16]],
    issuer: [['CN', 'Example CA'], ['C', 'US']],
    issuerKey: ca.privateKey,
    notBefore: new Date(Date.UTC(2049, 11, 31, 23, 59, 59)),
    notAfter: new Date(Date.UTC(2050, 0, 1, 0, 0, 0))
  });
  const node = new crypto.X509Certificate(c.der);
  assert.ok(node.verify(ca.publicKey), 'a real certificate, signed by the CA key');
  const r = Keys.readCertificate(new Uint8Array(c.der));
  assert.strictEqual(r.subject, 'CN=api.example.com, O=Zoë & Co, OU=日本, C=GB, E=ops@example.com');
  assert.strictEqual(r.issuer, 'CN=Example CA, C=US');
  assert.strictEqual(r.notBefore, '2049-12-31T23:59:59Z', 'UTCTime, before 2050');
  assert.strictEqual(r.notAfter, '2050-01-01T00:00:00Z', 'GeneralizedTime, from 2050');
  const g = Keys.readCertificate(new Uint8Array(makeCertificate(ec, { generalized: true }).der));
  assert.strictEqual(g.notBefore, '2026-01-01T00:00:00Z');
  assert.strictEqual(Keys.certificateSummary(r),
    "Certificate for CN=api.example.com, O=Zoë & Co, OU=日本, C=GB, E=ops@example.com, issued by CN=Example CA, C=US, valid from 2049-12-31T23:59:59Z to 2050-01-01T00:00:00Z. This page doesn't check the certificate chain or whether the certificate is trusted.");
});

test('the committed public test certificate is read', () => {
  const pem = fs.readFileSync(path.join(__dirname, '..', 'fixtures', 'certificate.pem'), 'utf8');
  const r = Keys.readPem(pem);
  assert.strictEqual(r.cert.subject, 'CN=jwt-decode test');
  assert.deepStrictEqual(Keys.describe(r.spki), { type: 'EC', curve: 'P-256' });
});

test('names with control characters and long values are shown safely', () => {
  const long = 'x'.repeat(400);
  const r = Keys.readCertificate(new Uint8Array(makeCertificate(ec, { subject: [['CN', 'a\u0000b\nc'], ['O', long]] }).der));
  assert.ok(r.subject.startsWith('CN=a b c, O=xxx'));
  assert.ok(r.subject.length <= 300 && r.subject.endsWith('...'));
});

test('signatures verify with the key from a certificate', async () => {
  const c = makeCertificate(rsa);
  const d = Jwt.decode(jwt({ alg: 'RS256' }, { sub: 'x' }, rsa.privateKey));
  assert.strictEqual(await Verify.checkSignature(d, c.pem), true);
  const e = Jwt.decode(jwt({ alg: 'ES256' }, { sub: 'x' }, ec.privateKey));
  assert.strictEqual(await Verify.checkSignature(e, makeCertificate(ec).pem), true);
  assert.strictEqual(Keys.readKey(c.pem, 'RS256').keys[0].cert.subject, 'CN=test.example, O=Test Org, C=US');
});

test('broken and cut-off certificates are explained, never crash', () => {
  const der = new Uint8Array(makeCertificate(rsa).der);
  for (let len = 0; len < der.length; len += 7) {
    assert.throws(() => Keys.readCertificate(der.slice(0, len)), (e) => e instanceof B64.UserError && e.message === UNREADABLE, 'cut at ' + len);
  }
  assert.throws(() => Keys.readCertificate(Uint8Array.of(...der, 0)), { message: UNREADABLE }, 'extra bytes');
  assert.throws(() => Keys.readPem('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----'), { message: UNREADABLE });
  assert.throws(() => Keys.readPem('-----BEGIN CERTIFICATE-----\n$$$\n-----END CERTIFICATE-----'), /could not be read/);
});
