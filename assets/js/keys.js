/*
 * Supported algorithms, and reading keys: HMAC secrets, PEM public keys and
 * JWKs. Everything is turned into SPKI (the "BEGIN PUBLIC KEY" format) bytes
 * for Web Crypto, or secret bytes for HMAC.
 * Global: Keys. Pure: no DOM access, loaded in Node by the unit tests.
 * Needs: B64 (Base64URL and UserError).
 */
var Keys = (function (B64) {
  'use strict';

  const UserError = B64.UserError;

  const ALG = /^(HS|RS|PS|ES)(256|384|512)$/;
  const CURVES = { 256: 'P-256', 384: 'P-384', 512: 'P-521' };
  /* EdDSA, and the newer names that also fix the curve (RFC 9864). */
  const EDDSA = /^(EdDSA|Ed25519|Ed448)$/;

  /*
   * What the verify box should ask for, given the header's alg:
   * "secret" (HS), "public" (RS, PS, ES, EdDSA), "none" (alg none: there is
   * no signature) or "unsupported" (ES256K, a missing alg and anything else).
   */
  function kind(alg) {
    if (typeof alg !== 'string') return 'unsupported';
    if (alg.toLowerCase() === 'none') return 'none';
    if (EDDSA.test(alg)) return 'public';
    const m = ALG.exec(alg);
    if (!m) return 'unsupported';
    return m[1] === 'HS' ? 'secret' : 'public';
  }

  /* ---------- DER: the binary format of keys and certificates ---------- */

  /*
   * One DER element at pos, which must end by limit: { tag, start, end }
   * where start and end bound its contents. Throws on anything that doesn't
   * fit. Every read moves forward and is checked against the bytes, so bad
   * input can neither read past the end nor loop.
   */
  function derRead(der, pos, limit) {
    if (pos + 2 > limit) throw new Error('DER: too short');
    const tag = der[pos];
    let len = der[pos + 1];
    let start = pos + 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n < 1 || n > 4 || start + n > limit) throw new Error('DER: bad length');
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + der[start + i];
      start += n;
    }
    if (start + len > limit) throw new Error('DER: too long');
    return { tag, start, end: start + len };
  }

  /* Like derRead, but the element must have this tag. */
  function derExpect(der, pos, limit, tag) {
    const el = derRead(der, pos, limit);
    if (el.tag !== tag) throw new Error('DER: expected tag ' + tag + ', found ' + el.tag);
    return el;
  }

  /* A DER element with this tag around these content bytes. */
  function derWrite(tag, content) {
    const len = content.length;
    let head;
    if (len < 0x80) head = [tag, len];
    else if (len < 0x100) head = [tag, 0x81, len];
    else if (len < 0x10000) head = [tag, 0x82, len >> 8, len & 0xff];
    else head = [tag, 0x83, len >> 16, (len >> 8) & 0xff, len & 0xff];
    const out = new Uint8Array(head.length + len);
    out.set(head, 0);
    out.set(content, head.length);
    return out;
  }

  function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  }

  const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const fromHex = (hex) => Uint8Array.from(hex.match(/../g), (h) => parseInt(h, 16));

  /* A positive DER INTEGER: no extra leading zeros, and one zero byte if the top bit is set. */
  function derUint(bytes) {
    let s = 0;
    while (s < bytes.length - 1 && bytes[s] === 0) s++;
    const b = bytes.slice(s);
    return derWrite(0x02, b[0] & 0x80 ? concat(Uint8Array.of(0), b) : b);
  }

  /* The bytes of a positive INTEGER's value, without leading zeros. */
  function uintBytes(der, el) {
    let s = el.start;
    while (s < el.end - 1 && der[s] === 0) s++;
    return der.slice(s, el.end);
  }

  /* Object identifiers (as hex DER bytes) for key types and named curves. */
  const OID = {
    RSA: '2a864886f70d010101',     // rsaEncryption
    RSA_PSS: '2a864886f70d01010a', // RSASSA-PSS
    EC: '2a8648ce3d0201',          // id-ecPublicKey
    Ed25519: '2b6570',
    Ed448: '2b6571'
  };
  const CURVE_OID = { 'P-256': '2a8648ce3d030107', 'P-384': '2b81040022', 'P-521': '2b81040023', secp256k1: '2b8104000a' };
  const CURVE_BY_OID = Object.fromEntries(Object.entries(CURVE_OID).map(([k, v]) => [v, k]));
  /* Bytes in each coordinate of an EC point, and in an OKP public key. */
  const COORD_BYTES = { 'P-256': 32, 'P-384': 48, 'P-521': 66 };
  const OKP_BYTES = { Ed25519: 32, Ed448: 57 };

  /*
   * Reads an SPKI public key: { type: 'RSA', bits, n, e } (n and e as bytes),
   * { type: 'EC', curve, x, y } (curve is 'unknown' if it isn't named here,
   * and x and y are missing for a compressed point), { type: 'OKP', curve, x }
   * or { type: 'other' }. Returns null for anything it cannot read.
   */
  function parseSpki(der) {
    try {
      const spki = derExpect(der, 0, der.length, 0x30);
      if (spki.end !== der.length) return null;
      const algorithm = derExpect(der, spki.start, spki.end, 0x30);
      const oid = derExpect(der, algorithm.start, algorithm.end, 0x06);
      const oidHex = toHex(der.slice(oid.start, oid.end));
      const bits = derExpect(der, algorithm.end, spki.end, 0x03);
      if (der[bits.start] !== 0) return null; // "unused bits" must be 0 for keys
      const key = der.slice(bits.start + 1, bits.end);
      if (oidHex === OID.RSA || oidHex === OID.RSA_PSS) {
        const rsa = derExpect(key, 0, key.length, 0x30);
        const n = derExpect(key, rsa.start, rsa.end, 0x02);
        const e = derExpect(key, n.end, rsa.end, 0x02);
        const nb = uintBytes(key, n);
        if (nb.length === 1 && nb[0] === 0) return null;
        return { type: 'RSA', bits: (nb.length - 1) * 8 + nb[0].toString(2).length, n: nb, e: uintBytes(key, e) };
      }
      if (oidHex === OID.EC) {
        const curveEl = derExpect(der, oid.end, algorithm.end, 0x06);
        const curve = CURVE_BY_OID[toHex(der.slice(curveEl.start, curveEl.end))] || 'unknown';
        const size = COORD_BYTES[curve];
        if (size && key[0] === 4 && key.length === 1 + 2 * size) return { type: 'EC', curve, x: key.slice(1, 1 + size), y: key.slice(1 + size) };
        return { type: 'EC', curve };
      }
      if (oidHex === OID.Ed25519 || oidHex === OID.Ed448) {
        const curve = oidHex === OID.Ed25519 ? 'Ed25519' : 'Ed448';
        if (key.length !== OKP_BYTES[curve]) return null;
        return { type: 'OKP', curve, x: key };
      }
      return { type: 'other' };
    } catch (e) {
      return null;
    }
  }

  /* What an SPKI key is, without its numbers: { type, bits } or { type, curve }, or null. */
  function describe(der) {
    const k = parseSpki(der);
    if (!k) return null;
    if (k.type === 'RSA') return { type: 'RSA', bits: k.bits };
    if (k.type === 'EC' || k.type === 'OKP') return { type: k.type, curve: k.curve };
    return { type: 'other' };
  }

  /* ---------- PEM ---------- */

  const PRIVATE_PEM = 'That looks like a private key. Paste the public key instead, which starts with "-----BEGIN PUBLIC KEY-----".';

  const BROKEN_PEM = 'The public key could not be read. Check that it was copied completely.';

  /* The DER bytes inside the first PEM block with this label, or null if there is none. */
  function pemBlock(pem, label) {
    const m = new RegExp('-----BEGIN ' + label + '-----([\\s\\S]*?)-----END ' + label + '-----').exec(pem);
    if (!m) return null;
    try {
      const bin = atob(m[1].replace(/\s+/g, ''));
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    } catch (e) {
      throw new UserError(BROKEN_PEM);
    }
  }

  /*
   * An SPKI key from a PKCS#1 RSAPublicKey (the "BEGIN RSA PUBLIC KEY"
   * format): the same numbers, wrapped with the RSA algorithm identifier.
   * Checks that it is exactly two INTEGERs; throws a UserError if not.
   */
  function pkcs1ToSpki(der) {
    try {
      const seq = derExpect(der, 0, der.length, 0x30);
      const n = derExpect(der, seq.start, seq.end, 0x02);
      const e = derExpect(der, n.end, seq.end, 0x02);
      if (seq.end !== der.length || e.end !== seq.end) throw new Error('extra bytes');
    } catch (err) {
      throw new UserError(BROKEN_PEM);
    }
    const algorithm = derWrite(0x30, concat(derWrite(0x06, fromHex(OID.RSA)), Uint8Array.of(0x05, 0x00)));
    return derWrite(0x30, concat(algorithm, derWrite(0x03, concat(Uint8Array.of(0), der))));
  }

  /* ---------- X.509 certificates ---------- */

  /* Names for the parts of a certificate's subject and issuer, by OID. */
  const NAME_OID = {
    '550403': 'CN', '550406': 'C', '550407': 'L', '550408': 'ST', '55040a': 'O', '55040b': 'OU', '550405': 'serialNumber',
    '2a864886f70d010901': 'E', '0992268993f22c640119': 'DC'
  };
  const MAX_NAME = 300;

  /* An OID in dotted form, like "1.2.840.113549", for names this page doesn't know. */
  function oidText(bytes) {
    if (!bytes.length) return '?';
    const out = [Math.min(2, Math.floor(bytes[0] / 40)), bytes[0] - 40 * Math.min(2, Math.floor(bytes[0] / 40))];
    let v = 0;
    for (let i = 1; i < bytes.length; i++) {
      v = v * 128 + (bytes[i] & 0x7f);
      if (!(bytes[i] & 0x80)) { out.push(v); v = 0; }
    }
    return out.join('.');
  }

  /* A string value in a name, by its DER string type. */
  function stringText(der, el) {
    const b = der.slice(el.start, el.end);
    if (el.tag === 0x0c) return new TextDecoder('utf-8').decode(b);                    // UTF8String
    if (el.tag === 0x1e) {                                                              // BMPString: UTF-16, big-endian
      let s = '';
      for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode(b[i] * 256 + b[i + 1]);
      return s;
    }
    if ([0x13, 0x14, 0x16, 0x1a, 0x1c].includes(el.tag)) return String.fromCharCode(...b); // Printable, Teletex, IA5, Visible, Universal (as Latin-1)
    return '#' + toHex(b);
  }

  /* A subject or issuer Name as text, like "CN=example.com, O=Example, C=US". */
  function nameText(der, name) {
    const parts = [];
    for (let pos = name.start; pos < name.end;) {
      const set = derExpect(der, pos, name.end, 0x31);
      for (let p = set.start; p < set.end;) {
        const pair = derExpect(der, p, set.end, 0x30);
        const oid = derExpect(der, pair.start, pair.end, 0x06);
        const value = derRead(der, oid.end, pair.end);
        const hex = toHex(der.slice(oid.start, oid.end));
        parts.push((NAME_OID[hex] || oidText(der.slice(oid.start, oid.end))) + '=' + stringText(der, value));
        p = pair.end;
      }
      pos = set.end;
    }
    // Control characters are shown as spaces, and very long names are shortened.
    const text = parts.join(', ').replace(/[\u0000-\u001f\u007f]/g, ' ');
    return text.length > MAX_NAME ? text.slice(0, MAX_NAME - 3) + '...' : text || '(empty)';
  }

  /* A UTCTime or GeneralizedTime as ISO 8601 text in UTC, like "2026-06-01T12:00:00Z". */
  function timeText(der, el) {
    const s = String.fromCharCode(...der.slice(el.start, el.end));
    let m;
    if (el.tag === 0x17 && (m = /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/.exec(s))) {
      const yy = Number(m[1]);
      return (yy < 50 ? 2000 + yy : 1900 + yy) + '-' + m[2] + '-' + m[3] + 'T' + m[4] + ':' + m[5] + ':' + (m[6] || '00') + 'Z';
    }
    if (el.tag === 0x18 && (m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.\d+)?Z$/.exec(s))) {
      return m[1] + '-' + m[2] + '-' + m[3] + 'T' + m[4] + ':' + m[5] + ':' + m[6] + 'Z';
    }
    throw new Error('DER: bad time');
  }

  /*
   * Reads an X.509 certificate (DER): { spki, subject, issuer, notBefore,
   * notAfter }. Only what is needed to take out the public key and describe
   * the certificate; it does not check the signature, the chain or whether
   * it is trusted. Throws a UserError for anything it cannot read.
   */
  function readCertificate(der) {
    try {
      const cert = derExpect(der, 0, der.length, 0x30);
      if (cert.end !== der.length) throw new Error('extra bytes');
      const tbs = derExpect(der, cert.start, cert.end, 0x30);
      let p = tbs.start;
      if (derRead(der, p, tbs.end).tag === 0xa0) p = derRead(der, p, tbs.end).end; // [0] version
      p = derExpect(der, p, tbs.end, 0x02).end;                                     // serial number
      p = derExpect(der, p, tbs.end, 0x30).end;                                     // signature algorithm
      const issuer = derExpect(der, p, tbs.end, 0x30);
      const validity = derExpect(der, issuer.end, tbs.end, 0x30);
      const notBefore = derRead(der, validity.start, validity.end);
      const notAfter = derRead(der, notBefore.end, validity.end);
      const subject = derExpect(der, validity.end, tbs.end, 0x30);
      const keyInfo = derExpect(der, subject.end, tbs.end, 0x30);
      const spki = der.slice(subject.end, keyInfo.end);
      if (!parseSpki(spki)) throw new Error('bad key');
      return {
        spki,
        subject: nameText(der, subject),
        issuer: nameText(der, issuer),
        notBefore: timeText(der, notBefore),
        notAfter: timeText(der, notAfter)
      };
    } catch (e) {
      throw new UserError('The certificate could not be read. Check that it was copied completely.');
    }
  }

  /* A short description of a certificate, which says plainly what is not checked. */
  function certificateSummary(cert) {
    return 'Certificate for ' + cert.subject + ', issued by ' + cert.issuer + ', valid from ' + cert.notBefore + ' to ' + cert.notAfter +
      ". This page doesn't check the certificate chain or whether the certificate is trusted.";
  }

  /*
   * A PEM public key: { source, spki }. source is "pem" for "BEGIN PUBLIC
   * KEY" (SPKI) or "pkcs1" for "BEGIN RSA PUBLIC KEY", converted to SPKI
   * here, or "cert" for "BEGIN CERTIFICATE", with { cert } describing the
   * certificate the key was taken from. Private keys are refused with a
   * message saying what to paste instead.
   */
  function readPem(pem) {
    if (/PRIVATE KEY/.test(pem)) throw new UserError(PRIVATE_PEM);
    const certDer = pemBlock(pem, 'CERTIFICATE');
    if (certDer) {
      const cert = readCertificate(certDer);
      return { source: 'cert', spki: cert.spki, cert };
    }
    const spki = pemBlock(pem, 'PUBLIC KEY');
    if (spki) return { source: 'pem', spki };
    const pkcs1 = pemBlock(pem, 'RSA PUBLIC KEY');
    if (pkcs1) return { source: 'pkcs1', spki: pkcs1ToSpki(pkcs1) };
    throw new UserError('Paste a public key that starts with "-----BEGIN PUBLIC KEY-----".');
  }

  /* The SPKI bytes of a PEM public key (see readPem). */
  const pemToDer = (pem) => readPem(pem).spki;

  /* DER bytes as PEM text with the given label, for example "PUBLIC KEY", in lines of 64 characters. */
  function toPem(der, label) {
    let bin = '';
    der.forEach((b) => { bin += String.fromCharCode(b); });
    const body = btoa(bin).replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
    return '-----BEGIN ' + label + '-----\n' + body + '\n-----END ' + label + '-----\n';
  }

  /* ---------- JWK ---------- */

  const PRIVATE_FIELDS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'];

  /* A Base64URL JWK field as bytes, or a UserError naming the field. */
  function jwkBytes(jwk, field, what) {
    const v = jwk[field];
    let bytes;
    try { bytes = typeof v === 'string' && v ? B64.toBytes(v) : null; } catch (e) { bytes = null; }
    if (!bytes) throw new UserError('This ' + what + ' JWK needs "' + field + '" as Base64URL text.');
    return bytes;
  }

  /* An SPKI key from the public fields of an RSA, EC or OKP JWK. Checks the fields; throws a UserError. */
  function jwkToSpki(jwk) {
    if (jwk.kty === 'RSA') {
      const rsa = derWrite(0x30, concat(derUint(jwkBytes(jwk, 'n', 'RSA')), derUint(jwkBytes(jwk, 'e', 'RSA'))));
      return derWrite(0x30, concat(derWrite(0x30, concat(derWrite(0x06, fromHex(OID.RSA)), Uint8Array.of(0x05, 0x00))), derWrite(0x03, concat(Uint8Array.of(0), rsa))));
    }
    if (jwk.kty === 'EC') {
      const size = COORD_BYTES[jwk.crv];
      if (!size) throw new UserError('This page can\'t use EC keys on curve ' + JSON.stringify(jwk.crv) + '. It supports P-256, P-384 and P-521.');
      const x = jwkBytes(jwk, 'x', 'EC');
      const y = jwkBytes(jwk, 'y', 'EC');
      if (x.length !== size || y.length !== size) throw new UserError('This EC JWK\'s "x" and "y" should be ' + size + ' bytes each for ' + jwk.crv + '.');
      const algorithm = derWrite(0x30, concat(derWrite(0x06, fromHex(OID.EC)), derWrite(0x06, fromHex(CURVE_OID[jwk.crv]))));
      return derWrite(0x30, concat(algorithm, derWrite(0x03, concat(Uint8Array.of(0, 4), x, y))));
    }
    if (jwk.kty === 'OKP') {
      const size = OKP_BYTES[jwk.crv];
      if (!size) throw new UserError('This page can\'t use OKP keys on curve ' + JSON.stringify(jwk.crv) + '. It supports Ed25519 and Ed448.');
      const x = jwkBytes(jwk, 'x', 'OKP');
      if (x.length !== size) throw new UserError('This OKP JWK\'s "x" should be ' + size + ' bytes for ' + jwk.crv + '.');
      return derWrite(0x30, concat(derWrite(0x30, derWrite(0x06, fromHex(OID[jwk.crv]))), derWrite(0x03, concat(Uint8Array.of(0), x))));
    }
    throw new UserError('This page can\'t use JWKs of type ' + JSON.stringify(jwk.kty) + '.');
  }

  /* The public JWK for an SPKI key ({ kty, ... } with only the public fields), or null if it can't be written as one. */
  function spkiToJwk(der) {
    const k = parseSpki(der);
    if (!k) return null;
    if (k.type === 'RSA') return { kty: 'RSA', n: B64.fromBytes(k.n), e: B64.fromBytes(k.e) };
    if (k.type === 'EC' && k.x) return { kty: 'EC', crv: k.curve, x: B64.fromBytes(k.x), y: B64.fromBytes(k.y) };
    if (k.type === 'OKP') return { kty: 'OKP', crv: k.curve, x: B64.fromBytes(k.x) };
    return null;
  }

  const KTY_NAME = { RSA: 'an RSA key', EC: 'an EC key', OKP: 'an OKP (Ed25519 or Ed448) key', oct: 'a secret (oct) key' };

  /*
   * Why this JWK can't check a token signed with alg, or null if it can:
   * a different key type or curve, or an alg, use or key_ops that says it is
   * for something else.
   */
  function jwkMismatch(jwk, alg) {
    const m = ALG.exec(alg) || (EDDSA.test(alg) ? [alg, 'Ed'] : []);
    const need = { HS: 'oct', RS: 'RSA', PS: 'RSA', ES: 'EC', Ed: 'OKP' }[m[1]];
    if (need && jwk.kty !== need) return 'This is ' + (KTY_NAME[jwk.kty] || 'a ' + JSON.stringify(jwk.kty) + ' key') + ', but ' + alg + ' needs ' + KTY_NAME[need] + '.';
    if (m[1] === 'Ed' && alg !== 'EdDSA' && jwk.crv !== alg) return 'This key is on curve ' + jwk.crv + ', but ' + alg + ' needs ' + alg + '.';
    if (m[1] === 'ES' && jwk.crv !== CURVES[m[2]]) return 'This key is on curve ' + jwk.crv + ', but ' + alg + ' needs ' + CURVES[m[2]] + '.';
    if (jwk.alg !== undefined && jwk.alg !== alg) return 'This key is marked for ' + JSON.stringify(jwk.alg) + ' (its "alg"), but the token uses ' + alg + '.';
    if (jwk.use !== undefined && jwk.use !== 'sig') return 'This key is marked for ' + (jwk.use === 'enc' ? 'encryption' : JSON.stringify(jwk.use)) + ' (its "use"), not for checking signatures.';
    if (jwk.key_ops !== undefined && !(Array.isArray(jwk.key_ops) && jwk.key_ops.includes('verify'))) return 'This key\'s "key_ops" don\'t include "verify", so it isn\'t for checking signatures.';
    return null;
  }

  /*
   * One JWK, checked for the token's alg: { jwk, spki } for a public key, or
   * { jwk, secret } for an oct key (an HMAC secret in "k"). Private keys,
   * missing or broken fields and keys meant for something else are refused
   * with a UserError.
   */
  function readJwk(jwk, alg) {
    if (jwk === null || typeof jwk !== 'object' || Array.isArray(jwk) || typeof jwk.kty !== 'string') {
      throw new UserError('A JWK must be a JSON object with a "kty" field.');
    }
    if (jwk.kty !== 'oct') {
      const priv = PRIVATE_FIELDS.filter((f) => f in jwk);
      if (priv.length) throw new UserError('That looks like a private key: the JWK has private fields (' + priv.join(', ') + '). Paste the public key instead.');
    }
    const problem = jwkMismatch(jwk, alg);
    if (problem) throw new UserError(problem);
    if (jwk.kty === 'oct') return { jwk, secret: jwkBytes(jwk, 'k', 'oct') };
    return { jwk, spki: jwkToSpki(jwk) };
  }

  /* ---------- Key sets (JWKS) ---------- */

  const plural = (n, word) => n + ' ' + word + (n === 1 ? '' : 's');

  /*
   * Picks the keys to try from a key set ({ "keys": [...] }) for a token's
   * alg and kid: { keys, note }. A key whose kid matches is used; with no kid
   * or no match, every key that fits the algorithm is tried, and the note
   * says so. Each key is labelled by its kid or its position.
   */
  function readKeySet(set, alg, kid) {
    const list = set.keys;
    if (!list.length) throw new UserError('This key set (JWKS) has no keys.');
    const label = (jwk, i) => (jwk && typeof jwk.kid === 'string' ? 'the key with kid ' + JSON.stringify(jwk.kid) : 'key ' + (i + 1) + ' of ' + list.length);
    // A private key anywhere in the set is refused, as for a single key.
    list.forEach((jwk, i) => {
      const priv = jwk && typeof jwk === 'object' && jwk.kty !== 'oct' ? PRIVATE_FIELDS.filter((f) => f in jwk) : [];
      if (priv.length) throw new UserError('That looks like a private key: ' + label(jwk, i) + ' in this set has private fields (' + priv.join(', ') + '). Paste the public keys instead.');
    });
    const entries = list.map((jwk, i) => {
      const entry = { label: label(jwk, i), kid: jwk && typeof jwk.kid === 'string' ? jwk.kid : undefined };
      try { return { ...entry, ...readJwk(jwk, alg) }; } catch (e) {
        if (!(e instanceof UserError)) throw e;
        return { ...entry, error: e.message };
      }
    });
    const fits = entries.filter((e) => !e.error);
    if (typeof kid === 'string') {
      const byKid = entries.filter((e) => e.kid === kid);
      if (byKid.length) {
        const ok = byKid.filter((e) => !e.error);
        if (!ok.length) throw new UserError('The key with kid ' + JSON.stringify(kid) + ' can\'t check this token. ' + byKid[0].error);
        return { keys: ok, note: '' };
      }
      if (!fits.length) throw new UserError('No key in this set has kid ' + JSON.stringify(kid) + ', and none of its ' + plural(list.length, 'key') + ' fits ' + alg + '.');
      return { keys: fits, note: 'No key in this set has kid ' + JSON.stringify(kid) + ', so ' + (fits.length === 1 ? 'the one key that fits ' + alg + ' was used.' : 'the ' + fits.length + ' keys that fit ' + alg + ' were tried.') };
    }
    if (!fits.length) throw new UserError('None of the ' + plural(list.length, 'key') + ' in this set fits ' + alg + '.');
    return { keys: fits, note: fits.length > 1 ? 'The token has no kid, so the ' + fits.length + ' keys that fit ' + alg + ' were tried.' : '' };
  }

  /* ---------- Reading what was pasted ---------- */

  /*
   * The text in the key box, read for a token's alg and kid: { source, keys:
   * [{ label, kid, jwk?, spki?, secret? }], note }. source is "pem", "jwk" or
   * "jwks", "pkcs1" for an RSA PUBLIC KEY PEM or "cert" for a certificate
   * (the key then has { cert }, see readCertificate). Throws a UserError saying
   * what is wrong.
   */
  function readKey(text, alg, kid) {
    const t = text.trim();
    if (t.startsWith('{')) {
      let value;
      try { value = JSON.parse(t); } catch (e) { throw new UserError('The key looks like JSON, but it isn\'t valid JSON.'); }
      if (value && Array.isArray(value.keys)) return { source: 'jwks', total: value.keys.length, ...readKeySet(value, alg, kid) };
      const key = readJwk(value, alg);
      return { source: 'jwk', keys: [{ label: 'the key', kid: typeof value.kid === 'string' ? value.kid : undefined, ...key }], note: '' };
    }
    const pem = readPem(text);
    return { source: pem.source, keys: [{ label: 'the key', spki: pem.spki, cert: pem.cert }], note: '' };
  }

  /* True if the text is a JWK or JWK set holding a secret (oct) key, which an HS token reads as a key rather than as text. */
  function isSecretJwk(text) {
    const t = text.trim();
    if (!t.startsWith('{')) return false;
    try {
      const v = JSON.parse(t);
      return v !== null && (v.kty === 'oct' || (Array.isArray(v.keys) && v.keys.some((k) => k && k.kty === 'oct')));
    } catch (e) {
      return false;
    }
  }

  /* ---------- Private keys, for Encode mode only ---------- */

  /*
   * What signing with alg needs: { kind: 'secret' } for HS, { kind: 'none' },
   * or { kind: 'RSA' | 'EC' | 'OKP', curve? }. null for algorithms this page
   * can't sign with.
   */
  function signingNeeds(alg) {
    if (alg === 'none') return { kind: 'none' };
    if (alg === 'EdDSA') return { kind: 'OKP', curve: 'Ed25519' };
    const m = ALG.exec(alg);
    if (!m) return null;
    if (m[1] === 'HS') return { kind: 'secret' };
    if (m[1] === 'ES') return { kind: 'EC', curve: CURVES[m[2]] };
    return { kind: 'RSA' };
  }

  /* What a PKCS#8 private key (DER) is: { type: 'RSA', bits }, { type: 'EC', curve } or { type: 'OKP', curve }, or null. */
  function parsePkcs8(der) {
    try {
      const top = derExpect(der, 0, der.length, 0x30);
      if (top.end !== der.length) return null;
      const version = derExpect(der, top.start, top.end, 0x02);
      const algorithm = derExpect(der, version.end, top.end, 0x30);
      const oid = derExpect(der, algorithm.start, algorithm.end, 0x06);
      const oidHex = toHex(der.slice(oid.start, oid.end));
      const key = derExpect(der, algorithm.end, top.end, 0x04);
      if (oidHex === OID.RSA || oidHex === OID.RSA_PSS) {
        const rsa = derExpect(der, key.start, key.end, 0x30);
        const v = derExpect(der, rsa.start, rsa.end, 0x02);
        const n = uintBytes(der, derExpect(der, v.end, rsa.end, 0x02));
        return { type: 'RSA', bits: (n.length - 1) * 8 + n[0].toString(2).length };
      }
      if (oidHex === OID.EC) {
        const curve = derExpect(der, oid.end, algorithm.end, 0x06);
        return { type: 'EC', curve: CURVE_BY_OID[toHex(der.slice(curve.start, curve.end))] || 'unknown' };
      }
      if (oidHex === OID.Ed25519) return { type: 'OKP', curve: 'Ed25519' };
      if (oidHex === OID.Ed448) return { type: 'OKP', curve: 'Ed448' };
      return { type: 'other' };
    } catch (e) {
      return null;
    }
  }

  /* Why a private key of this type can't sign with alg, or null if it can. */
  function signingMismatch(info, alg) {
    const need = signingNeeds(alg);
    const name = { RSA: 'an RSA key', EC: 'an EC key', OKP: 'an ' + (info.curve || 'OKP') + ' key' }[info.type] || 'a key of a type this page doesn\'t know';
    if (need.kind !== info.type) return 'This is ' + name + ', but ' + alg + ' needs ' + { RSA: 'an RSA key', EC: 'an EC key on ' + need.curve, OKP: 'an Ed25519 key' }[need.kind] + '.';
    if (need.curve && info.curve !== need.curve) return 'This key is on curve ' + info.curve + ', but ' + alg + ' needs ' + need.curve + '.';
    return null;
  }

  /*
   * A private key for signing with alg, in Encode mode only:
   * { pkcs8, info } for a "BEGIN PRIVATE KEY" PEM, or { jwk, info } for a
   * private JWK. Public keys, password-protected keys and older formats are
   * explained. The Decode key box never calls this: it refuses private keys.
   */
  function readPrivateKey(text, alg) {
    const t = text.trim();
    if (!t) throw new UserError('Paste a private key, or generate a key pair.');
    if (t.startsWith('{')) {
      let jwk;
      try { jwk = JSON.parse(t); } catch (e) { throw new UserError('The key looks like JSON, but it isn\'t valid JSON.'); }
      if (jwk === null || typeof jwk !== 'object' || Array.isArray(jwk) || typeof jwk.kty !== 'string') throw new UserError('A JWK must be a JSON object with a "kty" field.');
      if (Array.isArray(jwk.keys)) throw new UserError('That is a key set. Paste one private JWK to sign with.');
      if (typeof jwk.d !== 'string') throw new UserError('That JWK is a public key. Signing needs the private key, which has a "d" field.');
      if (jwk.alg !== undefined && jwk.alg !== alg) throw new UserError('This key is marked for ' + JSON.stringify(jwk.alg) + ' (its "alg"), but you chose ' + alg + '.');
      if (jwk.use !== undefined && jwk.use !== 'sig') throw new UserError('This key is marked for ' + (jwk.use === 'enc' ? 'encryption' : JSON.stringify(jwk.use)) + ' (its "use"), not for signing.');
      if (jwk.key_ops !== undefined && !(Array.isArray(jwk.key_ops) && jwk.key_ops.includes('sign'))) throw new UserError('This key\'s "key_ops" don\'t include "sign".');
      const info = jwk.kty === 'RSA' ? { type: 'RSA', bits: jwkBytes(jwk, 'n', 'RSA').length * 8 } : { type: jwk.kty, curve: jwk.crv };
      const problem = signingMismatch(info, alg);
      if (problem) throw new UserError(problem);
      return { jwk, info };
    }
    if (/BEGIN ENCRYPTED PRIVATE KEY/.test(t)) throw new UserError('This private key is protected with a password. Remove the password first, for example with: openssl pkcs8 -topk8 -nocrypt -in key.pem');
    if (/BEGIN (RSA|EC) PRIVATE KEY/.test(t)) throw new UserError('This is an older private key format. Convert it to PKCS#8 ("BEGIN PRIVATE KEY"), for example with: openssl pkcs8 -topk8 -nocrypt -in key.pem');
    if (/BEGIN (PUBLIC KEY|RSA PUBLIC KEY|CERTIFICATE)/.test(t)) throw new UserError('That is a public key. Signing needs the private key ("BEGIN PRIVATE KEY").');
    const der = pemBlock(t, 'PRIVATE KEY');
    if (!der) throw new UserError('Paste a private key that starts with "-----BEGIN PRIVATE KEY-----", or a private JWK.');
    const info = parsePkcs8(der);
    if (!info) throw new UserError('The private key could not be read. Check that it was copied completely.');
    const problem = signingMismatch(info, alg);
    if (problem) throw new UserError(problem);
    return { pkcs8: der, info };
  }

  /* ---------- Describing keys ---------- */

  /*
   * The JSON a JWK thumbprint (RFC 7638) hashes: only the required public
   * members, in lexicographic order, with no spaces. null for other types.
   */
  function thumbprintInput(jwk) {
    const members = { RSA: ['e', 'kty', 'n'], EC: ['crv', 'kty', 'x', 'y'], OKP: ['crv', 'kty', 'x'], oct: ['k', 'kty'] }[jwk && jwk.kty];
    if (!members || members.some((m) => typeof jwk[m] !== 'string')) return null;
    return '{' + members.map((m) => JSON.stringify(m) + ':' + JSON.stringify(jwk[m])).join(',') + '}';
  }

  const SOURCE_TEXT = {
    pem: 'from a PEM (SPKI) public key',
    pkcs1: 'converted from a PKCS#1 RSA public key',
    cert: 'taken from a certificate',
    jwk: 'from a JWK',
    jwks: 'from a key set (JWKS)'
  };

  /*
   * What a read key is, in words: "RSA public key, 2048 bits",
   * "EC public key on curve P-256", "Ed25519 public key" or
   * "HMAC secret, 32 bytes". source (as from readKey) adds where it came from.
   */
  function keySummary(key, source) {
    let what;
    if (key.secret) {
      what = 'HMAC secret, ' + key.secret.length + ' byte' + (key.secret.length === 1 ? '' : 's');
    } else {
      const info = describe(key.spki) || { type: 'other' };
      if (info.type === 'RSA') what = 'RSA public key, ' + info.bits + ' bits';
      else if (info.type === 'EC') what = 'EC public key on curve ' + info.curve;
      else if (info.type === 'OKP') what = info.curve + ' public key';
      else what = 'Public key of a type this page doesn\'t know';
    }
    return what + (SOURCE_TEXT[source] ? ', ' + SOURCE_TEXT[source] : '');
  }

  /* The public JWK for a read key, for thumbprints and conversion: its own JWK if it came as one, or made from its SPKI. */
  function publicJwk(key) {
    if (key.secret) return null;
    const own = key.jwk ? Object.fromEntries(Object.entries(key.jwk).filter(([k]) => !PRIVATE_FIELDS.includes(k))) : null;
    return own || spkiToJwk(key.spki);
  }

  /*
   * The public key in the other format, to copy: [{ label, text }]. A PEM
   * key is offered as a JWK, a JWK as a PEM, and a PKCS#1 key or a
   * certificate's key as both. Never for HMAC secrets or key sets; private
   * keys are refused before this.
   */
  function conversions(key, source) {
    if (!key || key.secret || source === 'jwks' || source === 'text') return [];
    const jwk = spkiToJwk(key.spki);
    const asJwk = jwk ? [{ label: 'As JWK', text: JSON.stringify(jwk, null, 2) }] : [];
    const asPem = [{ label: 'As PEM (SPKI)', text: toPem(key.spki, 'PUBLIC KEY') }];
    if (source === 'jwk') return asPem;
    if (source === 'pem') return asJwk;
    return asPem.concat(asJwk); // pkcs1, cert
  }

  /* ---------- HMAC secrets ---------- */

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

  return {
    ALG, CURVES, EDDSA, SECRET_ENCODINGS, PRIVATE_FIELDS, kind, secretBytes,
    derRead, derWrite, parseSpki, describe, pkcs1ToSpki, readCertificate, certificateSummary, readPem, pemToDer, toPem,
    jwkToSpki, spkiToJwk, jwkMismatch, readJwk, readKeySet, readKey, isSecretJwk, thumbprintInput, keySummary, publicJwk, conversions, signingNeeds, parsePkcs8, readPrivateKey
  };
})(typeof B64 !== 'undefined' ? B64 : require('./base64url.js'));

if (typeof module !== 'undefined' && module.exports) module.exports = Keys;
