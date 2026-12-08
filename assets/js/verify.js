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

  /* Resolves to true or false, or rejects with a UserError explaining why it could not check. */
  /*
   * Checks the token's signature with the key text: { ok, used, tried },
   * where used names the key that verified it (useful when a key set holds
   * several) and tried is how many keys were tried. Rejects with a
   * UserError explaining why it could not check. encoding: how an HMAC
   * secret is written, see Keys.secretBytes (default "text").
   */
  async function checkDetailed(d, keyText, encoding) {
    const alg = d.header.alg;
    const m = Keys.ALG.exec(typeof alg === 'string' ? alg : '');
    if (!m) throw new UserError('Signature checks are not supported for alg "' + alg + '". Supported: HS, RS, PS and ES with 256, 384 or 512.');
    if (typeof crypto === 'undefined' || !crypto || !crypto.subtle) throw new UserError('Signature checks need a secure page (https or localhost).');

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
    const keys = type === 'HS' && !Keys.isSecretJwk(keyText)
      ? [{ label: 'the secret', secret: Keys.secretBytes(keyText, encoding || 'text') }]
      : Keys.readKey(keyText, alg).keys;
    for (const key of keys) {
      let ok;
      try {
        ok = await verifyWith(key);
      } catch (e) {
        if (keys.length > 1) continue; // in a key set, try the next key
        if (e instanceof UserError) throw e;
        throw new UserError('This key cannot be used with ' + alg + '. Check that the key type matches the algorithm.');
      }
      if (ok) return { ok: true, used: key.label, tried: keys.length };
    }
    return { ok: false, used: null, tried: keys.length };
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

  return { SAMPLE_KINDS: Object.keys(SAMPLES), checkDetailed, checkSignature, makeSample };
})(typeof B64 !== 'undefined' ? B64 : require('./base64url.js'),
  typeof Keys !== 'undefined' ? Keys : require('./keys.js'));

if (typeof module !== 'undefined' && module.exports) module.exports = Verify;
