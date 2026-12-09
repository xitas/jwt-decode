/*
 * Signature checks and the signed sample token, using the browser's Web
 * Crypto API (crypto.subtle). All Web Crypto calls live in this file.
 * Global: Verify. No DOM access, loaded in Node by the unit tests.
 * Needs: B64, Keys.
 */
var Verify = (function (B64, Keys) {
  'use strict';

  const UserError = B64.UserError;
  const enc = new TextEncoder();

  /*
   * What the verify box says about a result from checkDetailed. With a key
   * set, it says which key was used and how the keys were chosen.
   */
  function resultText(r) {
    const note = r.set && r.note ? ' ' + r.note : '';
    if (r.ok && r.set) return 'Signature verified with ' + r.used + ' in the key set. The token was signed with this key and has not been changed.' + note;
    if (r.ok) return 'Signature verified. The token was signed with this key and has not been changed.';
    if (r.set) return 'Invalid signature. ' + (r.tried > 1 ? 'None of the ' + r.tried + ' keys tried matches' : 'The key does not match') + ', or the token was changed.' + note;
    return 'Invalid signature. The key does not match, or the token was changed.';
  }

  /* The JWK thumbprint (RFC 7638, SHA-256) of a public JWK, as Base64URL, or null for keys it doesn't cover. */
  async function thumbprint(jwk) {
    const input = Keys.thumbprintInput(jwk);
    if (!input || typeof crypto === 'undefined' || !crypto.subtle) return null;
    return B64.fromBytes(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(input))));
  }

  /* Resolves to true or false, or rejects with a UserError explaining why it could not check. */
  const NO_EDDSA = "This browser can't check EdDSA signatures";

  /* An Ed25519 public key from RFC 8032's first test vector, to see if Web Crypto can import one. */
  const ED25519_TEST_KEY = new Uint8Array([
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
  ]);
  let ed25519Support = null;

  /* Whether this browser's Web Crypto can check Ed25519 signatures. Found out once, at run time. */
  function ed25519Supported() {
    if (!ed25519Support) {
      ed25519Support = crypto.subtle.importKey('raw', ED25519_TEST_KEY, { name: 'Ed25519' }, false, ['verify']).then(() => true, () => false);
    }
    return ed25519Support;
  }

  /*
   * Checks the token's signature with the key text: { ok, used, tried, set,
   * note }, where used names the key that verified it, tried is how many
   * keys were tried, set says whether the key text was a key set (JWKS) and
   * note how its keys were chosen. Rejects with a
   * UserError explaining why it could not check. encoding: how an HMAC
   * secret is written, see Keys.secretBytes (default "text").
   */
  async function checkDetailed(d, keyText, encoding) {
    const alg = d.header.alg;
    const isEd = typeof alg === 'string' && Keys.EDDSA.test(alg);
    const m = isEd ? [alg, 'Ed', ''] : Keys.ALG.exec(typeof alg === 'string' ? alg : '');
    if (!m) throw new UserError('Signature checks are not supported for alg "' + alg + '". Supported: HS, RS, PS and ES with 256, 384 or 512, and EdDSA.');
    if (typeof crypto === 'undefined' || !crypto || !crypto.subtle) throw new UserError('Signature checks need a secure page (https or localhost).');
    if (alg === 'Ed448' || (isEd && !(await ed25519Supported()))) throw new UserError(NO_EDDSA + (alg === 'Ed448' ? ' made with Ed448 keys.' : '.'));

    const type = m[1];
    const bits = m[2];
    const hash = 'SHA-' + bits;
    const data = enc.encode(d.parts[0] + '.' + d.parts[1]);
    let sig;
    try { sig = B64.toBytes(d.parts[2]); } catch (e) { throw new UserError('The signature is not valid Base64URL text.'); }
    if (!sig.length) throw new UserError('This token has no signature to check.');

    /* One key (secret bytes, or SPKI bytes) against the signature. */
    async function verifyWith(key) {
      if (type === 'HS') {
        const k = await crypto.subtle.importKey('raw', key.secret, { name: 'HMAC', hash }, false, ['verify']);
        return crypto.subtle.verify('HMAC', k, sig, data);
      }
      const der = key.spki;
      if (type === 'Ed') {
        const info = Keys.describe(der);
        if (info && info.type === 'OKP' && info.curve === 'Ed448') throw new UserError(NO_EDDSA + ' made with Ed448 keys.');
        if (!info || info.type !== 'OKP') throw new UserError('This key cannot be used with ' + alg + '. EdDSA needs an Ed25519 public key.');
        const k = await crypto.subtle.importKey('spki', der, { name: 'Ed25519' }, false, ['verify']);
        return crypto.subtle.verify({ name: 'Ed25519' }, k, sig, data);
      }
      if (type === 'RS') {
        const k = await crypto.subtle.importKey('spki', der, { name: 'RSASSA-PKCS1-v1_5', hash }, false, ['verify']);
        return crypto.subtle.verify('RSASSA-PKCS1-v1_5', k, sig, data);
      }
      if (type === 'PS') {
        const k = await crypto.subtle.importKey('spki', der, { name: 'RSA-PSS', hash }, false, ['verify']);
        return crypto.subtle.verify({ name: 'RSA-PSS', saltLength: Number(bits) / 8 }, k, sig, data);
      }
      // Browsers disagree about a key on another curve: Chromium refuses it,
      // Firefox imports it and reports a bad signature. Say why, the same everywhere.
      const info = Keys.describe(der);
      if (info && info.type === 'EC' && info.curve !== Keys.CURVES[bits]) {
        throw new UserError('This key is on curve ' + info.curve + ', but ' + alg + ' needs ' + Keys.CURVES[bits] + '.');
      }
      const k = await crypto.subtle.importKey('spki', der, { name: 'ECDSA', namedCurve: Keys.CURVES[bits] }, false, ['verify']);
      return crypto.subtle.verify({ name: 'ECDSA', hash }, k, sig, data);
    }

    // An HS secret is the text itself, unless it is a JWK holding an oct key.
    const read = type === 'HS' && !Keys.isSecretJwk(keyText)
      ? { source: 'secret', keys: [{ label: 'the secret', secret: Keys.secretBytes(keyText, encoding || 'text') }], note: '' }
      : Keys.readKey(keyText, alg, d.header.kid);
    const keys = read.keys;
    const done = (ok, used) => ({ ok, used, tried: keys.length, set: read.source === 'jwks', note: read.note });
    for (const key of keys) {
      let ok;
      try {
        ok = await verifyWith(key);
      } catch (e) {
        if (keys.length > 1) continue; // in a key set, try the next key
        if (e instanceof UserError) throw e;
        throw new UserError('This key cannot be used with ' + alg + '. Check that the key type matches the algorithm.');
      }
      if (ok) return done(true, key.label);
    }
    return done(false, null);
  }

  /*
   * What the verify box says about a result from checkDetailed. With a key
   * set, it says which key was used and how the keys were chosen.
   */
  function resultText(r) {
    const note = r.set && r.note ? ' ' + r.note : '';
    if (r.ok && r.set) return 'Signature verified with ' + r.used + ' in the key set. The token was signed with this key and has not been changed.' + note;
    if (r.ok) return 'Signature verified. The token was signed with this key and has not been changed.';
    if (r.set) return 'Invalid signature. ' + (r.tried > 1 ? 'None of the ' + r.tried + ' keys tried matches' : 'The key does not match') + ', or the token was changed.' + note;
    return 'Invalid signature. The key does not match, or the token was changed.';
  }

  /* The JWK thumbprint (RFC 7638, SHA-256) of a public JWK, as Base64URL, or null for keys it doesn't cover. */
  async function thumbprint(jwk) {
    const input = Keys.thumbprintInput(jwk);
    if (!input || typeof crypto === 'undefined' || !crypto.subtle) return null;
    return B64.fromBytes(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(input))));
  }

  /* Resolves to true or false, or rejects with a UserError explaining why it could not check. */
  async function checkSignature(d, keyText, encoding) {
    return (await checkDetailed(d, keyText, encoding)).ok;
  }

  /* The sample's claims, valid for an hour from now. */
  function sampleClaims(now) {
    return {
      iss: 'https://auth.example.com',
      sub: 'user_8142',
      aud: 'my-app',
      name: 'Amina Rauf',
      role: 'editor',
      scope: ['read', 'write'],
      iat: now,
      nbf: now,
      exp: now + 3600,
      jti: 'a7c1e5d2-90b4-4c3e-8f21-6d5b7e0c1a44'
    };
  }

  /* Header and payload JSON text, as written, to a signing input. */
  const signingInput = (header, payload) => B64.fromBytes(enc.encode(header)) + '.' + B64.fromBytes(enc.encode(payload));

  async function hmac(secretBytes, input) {
    const key = await crypto.subtle.importKey('raw', secretBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return B64.fromBytes(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(input))));
  }

  /* Signed with a strong secret made for this load only: 32 random bytes, shown as Base64URL. */
  async function strong(header, payload) {
    const secret = crypto.getRandomValues(new Uint8Array(32));
    const input = signingInput(header, payload);
    return { token: input + '.' + await hmac(secret, input), key: B64.fromBytes(secret), encoding: 'base64' };
  }

  /*
   * The samples in the Load sample menu, all made here in the browser. Each
   * returns { token, key, encoding } so the page can fill in the key too. "clean"
   * has no findings; the others each show a problem the checks find.
   */
  const SAMPLES = {
    clean: (now) => strong(JSON.stringify({ alg: 'HS256', typ: 'JWT' }), JSON.stringify(sampleClaims(now))),
    'none-disguised': async (now) => ({
      token: signingInput(JSON.stringify({ alg: 'NoNe', typ: 'JWT' }), JSON.stringify(sampleClaims(now))) + '.', key: '', encoding: 'text'
    }),
    'weak-secret': async (now) => {
      const input = signingInput(JSON.stringify({ alg: 'HS256', typ: 'JWT' }), JSON.stringify(sampleClaims(now)));
      return { token: input + '.' + await hmac(enc.encode('secret'), input), key: 'secret', encoding: 'text' };
    },
    // HS256 signed with an RSA public key as the secret: it verifies, which is the problem.
    'key-confusion': async (now) => {
      const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
      const pem = Keys.toPem(new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey)), 'PUBLIC KEY');
      const input = signingInput(JSON.stringify({ alg: 'HS256', typ: 'JWT' }), JSON.stringify(sampleClaims(now)));
      return { token: input + '.' + await hmac(enc.encode(pem), input), key: pem, encoding: 'text' };
    },
    'contradicting-times': (now) => strong(JSON.stringify({ alg: 'HS256', typ: 'JWT' }),
      JSON.stringify({ ...sampleClaims(now), iat: now + 7200, nbf: now + 3 * 86400, exp: now + 3600 })),
    // Written by hand: JSON.stringify can't repeat a key.
    'duplicate-alg': (now) => strong('{"alg":"HS256","typ":"JWT","alg":"none"}', JSON.stringify(sampleClaims(now)))
  };

  /*
   * A sample token from the menu (default "clean"). Without Web Crypto (an
   * insecure page) the clean sample is still shown, just unsigned.
   */
  async function makeSample(kind) {
    const now = Math.floor(Date.now() / 1000);
    const make = SAMPLES[kind || 'clean'];
    if (!make) throw new Error('unknown sample ' + kind);
    try {
      return await make(now);
    } catch (e) {
      const input = signingInput(JSON.stringify({ alg: 'HS256', typ: 'JWT' }), JSON.stringify(sampleClaims(now)));
      return { token: input + '.' + B64.fromBytes(enc.encode('sample-signature')), key: '', encoding: 'text' };
    }
  }

  /* ---------- Signing, for Encode mode ---------- */

  /* The Web Crypto algorithm for importing and using a key with a JWT alg. */
  function webAlgorithm(alg) {
    const bits = alg.slice(2);
    const hash = 'SHA-' + bits;
    if (alg === 'EdDSA') return { importAs: { name: 'Ed25519' }, use: { name: 'Ed25519' } };
    if (alg.startsWith('HS')) return { importAs: { name: 'HMAC', hash }, use: { name: 'HMAC' } };
    if (alg.startsWith('RS')) return { importAs: { name: 'RSASSA-PKCS1-v1_5', hash }, use: { name: 'RSASSA-PKCS1-v1_5' } };
    if (alg.startsWith('PS')) return { importAs: { name: 'RSA-PSS', hash }, use: { name: 'RSA-PSS', saltLength: Number(bits) / 8 } };
    return { importAs: { name: 'ECDSA', namedCurve: Keys.CURVES[bits] }, use: { name: 'ECDSA', hash } };
  }

  /* A CryptoKey for signing: from { secret } (bytes), { pkcs8 } (DER) or { jwk }, as from Keys.readPrivateKey. */
  async function importSigningKey(key, alg, extractable) {
    const w = webAlgorithm(alg);
    try {
      if (key.secret) return await crypto.subtle.importKey('raw', key.secret, w.importAs, false, ['sign']);
      if (key.pkcs8) return await crypto.subtle.importKey('pkcs8', key.pkcs8, w.importAs, !!extractable, ['sign']);
      const jwk = Object.fromEntries(Object.entries(key.jwk).filter(([k]) => !['alg', 'use', 'key_ops', 'kid'].includes(k)));
      return await crypto.subtle.importKey('jwk', jwk, w.importAs, !!extractable, ['sign']);
    } catch (e) {
      throw new UserError('This key can\'t be used to sign with ' + alg + '. Check that it was copied completely.');
    }
  }

  /*
   * Signs a token: header and payload are compact JSON text (see
   * Encode.compact), used exactly as given. key as for importSigningKey;
   * none for alg "none", which has an empty signature. Returns the token.
   */
  async function sign(header, payload, alg, key) {
    const input = B64.fromBytes(enc.encode(header)) + '.' + B64.fromBytes(enc.encode(payload));
    if (alg === 'none') return input + '.';
    if (typeof crypto === 'undefined' || !crypto || !crypto.subtle) throw new UserError('Signing needs a secure page (https or localhost).');
    if (alg === 'EdDSA' && !(await ed25519Supported())) throw new UserError("This browser can't make EdDSA signatures.");
    const k = await importSigningKey(key, alg, false);
    const sig = await crypto.subtle.sign(webAlgorithm(alg).use, k, enc.encode(input));
    return input + '.' + B64.fromBytes(new Uint8Array(sig));
  }

  /* The public JWK of a private key (only its public fields), for the public key, kid and thumbprint. */
  async function publicJwkOf(key, alg) {
    const k = await importSigningKey(key, alg, true);
    const jwk = await crypto.subtle.exportKey('jwk', k);
    // Only the public members: no private fields, and none of Web Crypto's key_ops, ext or alg.
    const members = { RSA: ['kty', 'n', 'e'], EC: ['kty', 'crv', 'x', 'y'], OKP: ['kty', 'crv', 'x'] }[jwk.kty] || [];
    return Object.fromEntries(members.filter((m) => m in jwk).map((m) => [m, jwk[m]]));
  }

  /*
   * A new key pair for alg, made in the browser: { privatePem, privateJwk,
   * publicPem, publicJwk }. RSA keys are 2048 bits; EC keys are on the
   * algorithm's curve; EdDSA uses Ed25519.
   */
  async function generateKeyPair(alg) {
    const w = webAlgorithm(alg);
    const params = alg.startsWith('RS') || alg.startsWith('PS')
      ? { ...w.importAs, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }
      : w.importAs;
    const pair = await crypto.subtle.generateKey(params, true, ['sign', 'verify']);
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
    const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
    const strip = (jwk) => Object.fromEntries(Object.entries(jwk).filter(([k]) => !['alg', 'ext', 'key_ops', 'use'].includes(k)));
    return {
      privatePem: Keys.toPem(pkcs8, 'PRIVATE KEY'),
      privateJwk: strip(await crypto.subtle.exportKey('jwk', pair.privateKey)),
      publicPem: Keys.toPem(spki, 'PUBLIC KEY'),
      publicJwk: Keys.spkiToJwk(spki)
    };
  }

  /* A strong random secret for an HS algorithm: as many bytes as its hash, as Base64URL text. */
  function generateSecret(alg) {
    return B64.fromBytes(crypto.getRandomValues(new Uint8Array(Number(alg.slice(2)) / 8)));
  }

  /* A random UUID (version 4), for jti. */
  function uuid() {
    if (crypto.randomUUID) return crypto.randomUUID();
    const b = crypto.getRandomValues(new Uint8Array(16));
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const h = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
    return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20);
  }

  return { SAMPLE_KINDS: Object.keys(SAMPLES), ed25519Supported, thumbprint, checkDetailed, resultText, checkSignature, makeSample, sign, publicJwkOf, generateKeyPair, generateSecret, uuid };
})(typeof B64 !== 'undefined' ? B64 : require('./base64url.js'),
  typeof Keys !== 'undefined' ? Keys : require('./keys.js'));

if (typeof module !== 'undefined' && module.exports) module.exports = Verify;
