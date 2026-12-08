/*
 * Supported algorithms and reading PEM public keys.
 * Global: Keys. Pure: no DOM access, loaded in Node by the unit tests.
 * Needs: B64 (for UserError).
 */
var Keys = (function (B64) {
  'use strict';

  const UserError = B64.UserError;

  const ALG = /^(HS|RS|PS|ES)(256|384|512)$/;
  const CURVES = { 256: 'P-256', 384: 'P-384', 512: 'P-521' };

  /*
   * What the verify box should ask for, given the header's alg:
   * "secret" (HS), "public" (RS, PS, ES), "none" (alg none: there is no
   * signature) or "unsupported" (EdDSA, a missing alg and anything else).
   */
  function kind(alg) {
    if (typeof alg !== 'string') return 'unsupported';
    if (alg.toLowerCase() === 'none') return 'none';
    const m = ALG.exec(alg);
    if (!m) return 'unsupported';
    return m[1] === 'HS' ? 'secret' : 'public';
  }

  /*
   * Returns the DER bytes of a "BEGIN PUBLIC KEY" (SPKI) PEM. Private keys,
   * certificates and PKCS#1 keys are rejected with a message saying what to
   * paste instead.
   */
  function pemToDer(pem) {
    if (/PRIVATE KEY/.test(pem)) throw new UserError('That looks like a private key. Paste the public key instead, which starts with "-----BEGIN PUBLIC KEY-----".');
    if (/BEGIN CERTIFICATE/.test(pem)) throw new UserError('That is a certificate. Paste the public key from it instead (for example with: openssl x509 -pubkey -noout).');
    if (/BEGIN RSA PUBLIC KEY/.test(pem)) throw new UserError('That is an older PKCS#1 key. Convert it to the "BEGIN PUBLIC KEY" format (for example with: openssl rsa -RSAPublicKey_in -pubout).');
    const m = /-----BEGIN PUBLIC KEY-----([\s\S]*?)-----END PUBLIC KEY-----/.exec(pem);
    if (!m) throw new UserError('Paste a public key that starts with "-----BEGIN PUBLIC KEY-----".');
    try {
      const bin = atob(m[1].replace(/\s+/g, ''));
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    } catch (e) {
      throw new UserError('The public key could not be read. Check that it was copied completely.');
    }
  }

  /* Object identifiers (as hex DER bytes) for key types and named curves. */
  const OID = {
    '2a864886f70d010101': 'RSA',      // rsaEncryption
    '2a864886f70d01010a': 'RSA',      // RSASSA-PSS
    '2a8648ce3d0201': 'EC'            // id-ecPublicKey
  };
  const CURVE_OID = {
    '2a8648ce3d030107': 'P-256',
    '2b81040022': 'P-384',
    '2b81040023': 'P-521',
    '2b8104000a': 'secp256k1'
  };

  /*
   * Reads just enough of an SPKI public key (DER bytes from pemToDer) to say
   * what it is: { type: 'RSA', bits }, { type: 'EC', curve } or
   * { type: 'other' }. Returns null for anything it cannot read. Every length
   * is checked against the bytes, so a broken key cannot read past the end.
   */
  function describe(der) {
    const hex = (from, to) => Array.from(der.slice(from, to), (b) => b.toString(16).padStart(2, '0')).join('');
    // One DER element at pos: its tag and where its contents start and end.
    const read = (pos, tag, limit) => {
      if (pos + 2 > limit || der[pos] !== tag) throw new Error('unexpected element');
      let len = der[pos + 1];
      let start = pos + 2;
      if (len & 0x80) {
        const n = len & 0x7f;
        if (n < 1 || n > 4 || start + n > limit) throw new Error('bad length');
        len = 0;
        for (let i = 0; i < n; i++) len = len * 256 + der[start + i];
        start += n;
      }
      if (start + len > limit) throw new Error('too long');
      return { start, end: start + len };
    };
    try {
      const spki = read(0, 0x30, der.length);
      const algorithm = read(spki.start, 0x30, spki.end);
      const oid = read(algorithm.start, 0x06, algorithm.end);
      const type = OID[hex(oid.start, oid.end)];
      if (type === 'EC') {
        const curve = read(oid.end, 0x06, algorithm.end);
        return { type: 'EC', curve: CURVE_OID[hex(curve.start, curve.end)] || 'unknown' };
      }
      if (type === 'RSA') {
        const bits = read(algorithm.end, 0x03, spki.end);
        const rsa = read(bits.start + 1, 0x30, bits.end); // skip the "unused bits" byte
        const n = read(rsa.start, 0x02, rsa.end);
        let s = n.start;
        while (s < n.end && der[s] === 0) s++; // leading zero bytes keep the number positive
        if (s === n.end) return null;
        return { type: 'RSA', bits: (n.end - s - 1) * 8 + der[s].toString(2).length };
      }
      return { type: 'other' };
    } catch (e) {
      return null;
    }
  }

  /* How an HMAC secret can be written in the key box. */
  const SECRET_ENCODINGS = ['text', 'base64', 'hex'];

  /*
   * The bytes of an HMAC secret. "text": exactly as typed, as UTF-8, spaces
   * included. "base64": standard or URL-safe, padded or not, whitespace
   * ignored. "hex": pairs of hex digits; spaces, colons and a leading 0x are
   * ignored. Throws a UserError saying what is wrong.
   */
  function secretBytes(text, encoding) {
    let bytes;
    if (encoding === 'base64') {
      try { bytes = B64.anyToBytes(text); } catch (e) {
        throw new UserError('The secret is not valid Base64. Use A-Z, a-z, 0-9 and + / or - _, with = only at the end.');
      }
    } else if (encoding === 'hex') {
      const t = text.replace(/[\s:]+/g, '').replace(/^0x/i, '');
      if (!/^[0-9a-f]*$/i.test(t)) throw new UserError('The secret is not valid hex. Use only the digits 0-9 and the letters a-f.');
      if (t.length % 2) throw new UserError('The hex secret has an odd number of digits. Each byte is two hex digits.');
      bytes = new Uint8Array(t.length / 2);
      for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(t.substr(i * 2, 2), 16);
    } else if (encoding === 'text' || encoding === undefined) {
      bytes = new TextEncoder().encode(text);
    } else {
      throw new UserError('Unknown secret encoding "' + encoding + '".');
    }
    if (!bytes.length) throw new UserError('The secret is empty.');
    return bytes;
  }

  /* DER bytes as PEM text with the given label, for example "PUBLIC KEY", in lines of 64 characters. */
  function toPem(der, label) {
    let bin = '';
    der.forEach((b) => { bin += String.fromCharCode(b); });
    const body = btoa(bin).replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
    return '-----BEGIN ' + label + '-----\n' + body + '\n-----END ' + label + '-----\n';
  }

  return { ALG, CURVES, SECRET_ENCODINGS, kind, secretBytes, pemToDer, describe, toPem };
})(typeof B64 !== 'undefined' ? B64 : require('./base64url.js'));

if (typeof module !== 'undefined' && module.exports) module.exports = Keys;
