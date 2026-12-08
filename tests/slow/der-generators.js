// Damaged DER for fuzzing the key and certificate readers in keys.js. Shared
// by the slow suite (thousands of inputs) and the unit suite (a sample).
'use strict';

const assert = require('node:assert');
const crypto = require('crypto');
const { load } = require('../unit/helpers.js');
const { makeCertificate } = require('../fixtures/x509.js');
const B64 = load('base64url.js');
const Keys = load('keys.js');

function rng(seed) {
  let s = seed >>> 0;
  return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 2 ** 32; };
}

/* Valid DER to start from: certificates, SPKI and PKCS#1 keys of every type. */
function seeds() {
  const pairs = [
    crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }),
    crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }),
    crypto.generateKeyPairSync('ec', { namedCurve: 'P-521' }),
    crypto.generateKeyPairSync('ed25519')
  ];
  const out = [];
  for (const p of pairs) {
    out.push(new Uint8Array(p.publicKey.export({ type: 'spki', format: 'der' })));
    out.push(new Uint8Array(makeCertificate(p).der));
  }
  out.push(new Uint8Array(pairs[0].publicKey.export({ type: 'pkcs1', format: 'der' })));
  return out;
}

/* Damage DER bytes: flip bits, change, drop, repeat or insert bytes, cut, or break length bytes. */
function damage(r, der) {
  let b = Array.from(der);
  for (let n = 1 + Math.floor(r() * 4); n > 0; n--) {
    const at = Math.floor(r() * (b.length + 1));
    const k = Math.floor(r() * 7);
    if (k === 0 && b.length) b[at % b.length] ^= 1 << Math.floor(r() * 8);
    else if (k === 1 && b.length) b[at % b.length] = Math.floor(r() * 256);
    else if (k === 2) b.splice(at, 1 + Math.floor(r() * 8));
    else if (k === 3) b.splice(at, 0, ...b.slice(at, at + 1 + Math.floor(r() * 16)));
    else if (k === 4) b = b.slice(0, at);
    else if (k === 5) b.splice(at, 0, Math.floor(r() * 256));
    else if (b.length > 1) b[1 + (at % (b.length - 1))] = [0x80, 0x84, 0xff, 0x7f, 0x00][Math.floor(r() * 5)]; // a length byte
  }
  return Uint8Array.from(b);
}

/* Random bytes, often starting like a DER sequence so the reader goes further. */
function randomDer(r) {
  const b = Uint8Array.from({ length: Math.floor(r() * 200) }, () => Math.floor(r() * 256));
  if (b.length > 2 && r() < 0.7) { b[0] = 0x30; b[1] = r() < 0.5 ? 0x81 : b.length - 2; }
  return b;
}

/*
 * Feeds n damaged or random inputs to every DER reader. Each must answer or
 * throw a UserError, never anything else, and never take long (a hang
 * guard). Returns how many inputs were still read as something.
 */
function fuzzDer(n, seed, base) {
  const r = rng(seed);
  const all = base || seeds();
  let read = 0;
  let slowest = 0;
  for (let i = 0; i < n; i++) {
    const der = r() < 0.8 ? damage(r, all[i % all.length]) : randomDer(r);
    const start = process.hrtime.bigint();
    const info = Keys.parseSpki(der);
    assert.ok(info === null || typeof info.type === 'string');
    Keys.describe(der);
    Keys.spkiToJwk(der);
    for (const f of [() => Keys.readCertificate(der), () => Keys.pkcs1ToSpki(der), () => Keys.readPem(Keys.toPem(der, 'CERTIFICATE')), () => Keys.readPem(Keys.toPem(der, 'RSA PUBLIC KEY'))]) {
      try { f(); read++; } catch (e) {
        if (!(e instanceof B64.UserError)) assert.fail('threw ' + e + ' for ' + Buffer.from(der).toString('hex').slice(0, 200));
      }
    }
    slowest = Math.max(slowest, Number(process.hrtime.bigint() - start) / 1e6);
  }
  assert.ok(slowest < 250, 'one input took ' + slowest.toFixed(1) + ' ms');
  return read;
}

module.exports = { seeds, damage, randomDer, fuzzDer };
