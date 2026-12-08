/*
 * Makes X.509 certificates for tests, at run time, so no certificate's
 * private key is ever committed. Node can read certificates but not write
 * them, so this builds one with its own small DER encoder (separate from the
 * code under test) and signs it with a Node key. The result is a real,
 * self-consistent certificate that Node's X509Certificate reads.
 */
'use strict';

const crypto = require('crypto');

function tlv(tag, body) {
  const len = body.length;
  const head = len < 0x80 ? [len] : len < 0x100 ? [0x81, len] : [0x82, len >> 8, len & 0xff];
  return Buffer.concat([Buffer.from([tag, ...head]), body]);
}
const seq = (...items) => tlv(0x30, Buffer.concat(items));
const oid = (hex) => tlv(0x06, Buffer.from(hex, 'hex'));

const NAME_OID = { CN: '550403', O: '55040a', OU: '55040b', C: '550406', E: '2a864886f70d010901' };
/* String types: 0x0c UTF8String, 0x13 PrintableString, 0x1e BMPString (UTF-16 big-endian). */
function stringValue(text, type) {
  if (type === 0x1e) {
    const b = Buffer.alloc(text.length * 2);
    for (let i = 0; i < text.length; i++) b.writeUInt16BE(text.charCodeAt(i), i * 2);
    return tlv(0x1e, b);
  }
  return tlv(type, Buffer.from(text, type === 0x0c ? 'utf8' : 'latin1'));
}
/* A Name from [[attribute, value, stringType?], ...], one attribute per set. */
const name = (parts) => seq(...parts.map(([a, v, type]) => tlv(0x31, seq(oid(NAME_OID[a]), stringValue(v, type || (a === 'C' ? 0x13 : 0x0c))))));

/* UTCTime before 2050, GeneralizedTime from 2050, as RFC 5280 asks, unless forced. */
function time(date, generalized) {
  const iso = date.toISOString().replace(/[-:T]/g, '').slice(0, 14);
  return generalized || date.getUTCFullYear() >= 2050 ? tlv(0x18, Buffer.from(iso + 'Z')) : tlv(0x17, Buffer.from(iso.slice(2) + 'Z'));
}

const SIGN = {
  rsa: { alg: seq(oid('2a864886f70d01010b'), Buffer.from([0x05, 0x00])), hash: 'sha256' }, // sha256WithRSAEncryption
  ec: { alg: seq(oid('2a8648ce3d040302')), hash: 'sha256' },                               // ecdsa-with-SHA256
  ed25519: { alg: seq(oid('2b6570')), hash: null }
};

/*
 * A certificate for keyPair (from crypto.generateKeyPairSync), self-signed
 * unless issuerKey is given. Options: subject and issuer as name parts,
 * notBefore and notAfter as Dates, generalized to force GeneralizedTime.
 * Returns { pem, der }.
 */
function makeCertificate(keyPair, options = {}) {
  const subject = options.subject || [['CN', 'test.example'], ['O', 'Test Org'], ['C', 'US']];
  const issuer = options.issuer || subject;
  const signer = options.issuerKey || keyPair.privateKey;
  const kind = signer.asymmetricKeyType === 'ed25519' ? 'ed25519' : signer.asymmetricKeyType === 'ec' ? 'ec' : 'rsa';
  const tbs = seq(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),                     // version 3
    tlv(0x02, crypto.randomBytes(8).fill(0x01, 0, 1)),          // serial number, positive
    SIGN[kind].alg,
    name(issuer),
    seq(time(options.notBefore || new Date(Date.UTC(2026, 0, 1)), options.generalized), time(options.notAfter || new Date(Date.UTC(2036, 0, 1)), options.generalized)),
    name(subject),
    keyPair.publicKey.export({ type: 'spki', format: 'der' })
  );
  const signature = crypto.sign(SIGN[kind].hash, tbs, signer);
  const der = seq(tbs, SIGN[kind].alg, tlv(0x03, Buffer.concat([Buffer.from([0]), signature])));
  const pem = '-----BEGIN CERTIFICATE-----\n' + der.toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '') + '\n-----END CERTIFICATE-----\n';
  return { pem, der };
}

module.exports = { makeCertificate };
