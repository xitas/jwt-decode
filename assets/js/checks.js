/*
 * Security checks on a decoded token. Each check is a pure function that
 * returns findings: { id, level, text }, where level is "high", "medium" or
 * "info" and text is one plain line. A finding with status: true is too
 * important to miss, so the page also shows it in the status line.
 *
 * These checks look for common problems. They never prove a token is safe,
 * and the page never says so.
 *
 * Global: Checks. Pure: no DOM access, loaded in Node by the unit tests.
 * Needs: B64, Claims, JsonText, Keys.
 */
var Checks = (function (B64, Claims, JsonText, Keys) {
  'use strict';

  const isNum = Claims.isNum;
  const COUNT = { 2: 'two', 3: 'three', 4: 'four', 5: 'five' };
  const count = (n) => COUNT[n] || String(n);
  const LEVELS = ['high', 'medium', 'info'];
  /*
   * Findings that make a verified signature meaningless, because anyone could
   * have made it: the page then says "Verified, but unsafe".
   */
  const UNSAFE_VERIFY = ['key-confusion', 'secret-example', 'secret-short', 'rsa-weak'];
  const finding = (id, level, text, status) => {
    const f = { id, level, text };
    if (status) f.status = true;
    if (UNSAFE_VERIFY.includes(id)) f.unsafeVerify = true;
    return f;
  };

  /* Header fields that decide how a signature is checked. */
  const CRITICAL_FIELDS = ['alg', 'kid', 'crit', 'b64'];

  const headerDuplicates = (d) => (d.json ? JsonText.duplicates(JsonText.parse(d.json.header)) : []);

  /*
   * Why a token must not be verified at all, or null. A header that repeats a
   * field deciding how to verify it means different libraries would check it
   * in different ways, so no answer here could be trusted.
   */
  function verifyRefusal(d) {
    const dup = headerDuplicates(d).find((x) => CRITICAL_FIELDS.includes(x.name));
    if (!dup) return null;
    return 'This token has ' + count(dup.count) + ' ' + dup.name + " values, so it can't be verified safely. Different libraries would read different ones.";
  }

  /* Keys that appear more than once. Repeated critical header fields are the most serious. */
  function duplicates(d) {
    if (!d.json) return [];
    const out = [];
    for (const dup of headerDuplicates(d)) {
      if (CRITICAL_FIELDS.includes(dup.name)) {
        out.push(finding('duplicate-critical', 'high', 'This token has ' + count(dup.count) + ' ' + dup.name + " values, so it can't be verified safely. Different libraries would read different ones.", true));
      } else {
        out.push(finding('duplicate-key', 'medium', 'The header has ' + count(dup.count) + ' ' + dup.name + ' values. Different libraries may read different ones.'));
      }
    }
    for (const dup of JsonText.duplicates(JsonText.parse(d.json.payload))) {
      out.push(finding('duplicate-key', 'medium', 'The payload has ' + count(dup.count) + ' ' + dup.name + ' values. Different libraries may read different ones.'));
    }
    return out;
  }

  /*
   * A missing algorithm, "none", or "none" in disguise: None, NONE, nOnE or
   * " none " are used to slip past libraries that only reject the exact
   * lower-case word, so the token is accepted with no signature at all.
   */
  function algorithm(d) {
    const alg = typeof d.header.alg === 'string' ? d.header.alg : '';
    if (!alg) return [finding('no-alg', 'medium', 'The header has no "alg" value, so the signing algorithm is unknown.')];
    if (alg === 'none') return [finding('alg-none', 'high', 'This token is unsecured: its algorithm is "none", so it has no signature. Never trust it for authentication.')];
    if (alg.trim().toLowerCase() === 'none') {
      return [finding('none-disguised', 'high', 'The algorithm is ' + JSON.stringify(alg) + ', a disguised "none". It is used to trick libraries into accepting a token with no signature.', true)];
    }
    return [];
  }

  /* No expiry, and time claims that are not plain numbers of seconds. */
  function timeValues(d) {
    if (d.innerToken) return []; // the payload is another token, which has its own claims
    const out = [];
    if (!('exp' in d.payload)) out.push(finding('no-exp', 'medium', 'There is no "exp" claim, so this token never expires.'));
    // The payload's values as written, to quote numbers that JSON.parse rounded.
    const written = d.json ? JsonText.topLevel(JsonText.parse(d.json.payload)) : {};
    for (const k of ['exp', 'nbf', 'iat']) {
      if (!(k in d.payload)) continue;
      const v = d.payload[k];
      if (!isNum(v)) out.push(finding('time-not-number', 'medium', 'The "' + k + '" claim should be a number of seconds, but it is ' + (typeof v) + '.'));
      else if (Claims.tooLarge(v)) out.push(finding('time-too-large', 'medium', 'The "' + k + '" claim, ' + (written[k] || String(v)) + ', is too large to be exact, so time checks read it as ' + String(v) + '.'));
      else if (v > 1e11) out.push(finding('time-milliseconds', 'medium', 'The "' + k + '" claim looks like milliseconds. JWT times are in seconds.'));
    }
    return out;
  }

  /* Shortest secret each HS algorithm needs: as many bytes as its hash. */
  const SECRET_BYTES = { HS256: 32, HS384: 48, HS512: 64 };

  /*
   * Example secrets from docs, tutorials and this page's own sample. Checked
   * against what the person typed only; this page never tries to guess a
   * token's secret. Compared ignoring letter case and surrounding spaces.
   */
  const EXAMPLE_SECRETS = [
    'secret', 'your-256-bit-secret', 'your-384-bit-secret', 'your-512-bit-secret',
    'changeme', 'change-me', 'change_me', 'password', 'passw0rd', '123456', '12345678',
    'mysecret', 'my-secret', 'my_secret', 'secretkey', 'secret-key', 'secret_key',
    'jwt-secret', 'jwt_secret', 'jwtsecret', 'supersecret', 'super-secret', 'test', 'demo-secret'
  ];

  /*
   * ctx.key is the text in the key box, ctx.keyEncoding how the secret is
   * written (see Keys.secretBytes). Only for HS tokens with a secret entered.
   */
  function secretStrength(d, ctx) {
    const alg = d.header.alg;
    if (Keys.kind(alg) !== 'secret' || !ctx.key || !ctx.key.trim()) return [];
    const out = [];
    if (EXAMPLE_SECRETS.includes(ctx.key.trim().toLowerCase())) {
      out.push(finding('secret-example', 'high', 'The secret is a well-known example value, so anyone could sign tokens with it.'));
    }
    let bytes;
    try { bytes = Keys.secretBytes(ctx.key, ctx.keyEncoding || 'text').length; } catch (e) { return out; } // the verify box explains
    const need = SECRET_BYTES[alg];
    if (bytes < need) {
      out.push(finding('secret-short', 'high', 'The secret is ' + bytes + ' byte' + (bytes === 1 ? '' : 's') + ' long, but ' + alg + ' needs at least ' + need + '. A short secret can be found by trying many values offline.'));
    }
    return out;
  }

  /* A PEM block (public key, certificate or any other key), or a JWK or JWK set. */
  function looksLikeKey(text) {
    const t = text.trim();
    if (/-----BEGIN [A-Z0-9 ]+-----/i.test(t)) return true;
    if (!t.startsWith('{')) return false;
    let v;
    try { v = JSON.parse(t); } catch (e) { return false; }
    // An oct JWK is an HMAC secret, so it is not a public key.
    const isJwk = (o) => o !== null && typeof o === 'object' && typeof o.kty === 'string' && o.kty !== 'oct';
    return isJwk(v) || (v !== null && Array.isArray(v.keys) && v.keys.some(isJwk));
  }

  /*
   * An HS token checked with a public key as its "secret": the algorithm
   * confusion attack. A server that verifies HS tokens with its public key
   * can be fooled by anyone, because the public key is public.
   */
  function keyConfusion(d, ctx) {
    if (Keys.kind(d.header.alg) !== 'secret' || !ctx.key || !looksLikeKey(ctx.key)) return [];
    return [finding('key-confusion', 'high', 'The secret looks like a public key. With an HS algorithm, anyone who has that key can sign tokens a server will accept if it uses its public key as the secret (an algorithm confusion attack).', true)];
  }

  const quote = (v) => { const s = JSON.stringify(v); return s.length > 80 ? s.slice(0, 77) + '..."' : s; };

  /* Characters used in path traversal and injection attacks: ../ or ..\, quotes, ;, |, backticks, $(, NUL, line breaks, SQL comments. */
  const KID_ATTACK = /\.\.[/\\]|['"`;|]|\$\(|%00|[\u0000\r\n]|--/;

  /*
   * Header fields that say where the key comes from. None of them can be
   * trusted on their own, because the token chose them. This page never
   * fetches anything they point to.
   */
  function keyFields(d) {
    const h = d.header;
    const out = [];
    const never = ' This page never fetches anything.';
    if ('jku' in h) out.push(finding('header-jku', 'medium', 'The header gives a key set address (jku): ' + quote(h.jku) + '. The token chose this address itself, so a server must only use it if it is on its own allow list.' + never));
    if ('x5u' in h) out.push(finding('header-x5u', 'medium', 'The header gives a certificate address (x5u): ' + quote(h.x5u) + '. The token chose this address itself, so a server must only use it if it is on its own allow list.' + never));
    if ('jwk' in h) out.push(finding('header-jwk', 'medium', 'The header carries its own key (jwk). A key inside the token proves nothing on its own: anyone can sign a token and include their key.'));
    if ('x5c' in h) out.push(finding('header-x5c', 'medium', 'The header carries its own certificate chain (x5c). It proves nothing unless the chain is checked against a certificate the server already trusts.'));
    if ('kid' in h) {
      if (typeof h.kid !== 'string') out.push(finding('kid-not-string', 'medium', 'The key name (kid) should be text, but it is ' + (h.kid === null ? 'null' : typeof h.kid) + '.'));
      else if (KID_ATTACK.test(h.kid)) out.push(finding('kid-injection', 'high', "The key name (kid) contains characters used in path or injection attacks, such as ../, quotes or ;. A server that puts kid into a file path or database query could be tricked."));
      else out.push(finding('header-kid', 'info', 'The header names its key: kid ' + quote(h.kid) + '. The server picks its own key by this name.' + never));
    }
    return out;
  }

  const B64_FALSE = "This token sets b64 to false, so its payload was signed without Base64URL encoding. This page can't verify such tokens.";

  /* Why this page can't check the signature of an otherwise ordinary token, or null. */
  function verifyUnsupported(d) {
    return d.header.b64 === false ? B64_FALSE : null;
  }

  /*
   * crit lists header fields a library must understand to accept the token.
   * This page understands none of the extensions it might name, and b64: false
   * changes what is signed.
   */
  function critical(d) {
    const h = d.header;
    const out = [];
    if ('crit' in h) {
      const list = h.crit;
      if (!Array.isArray(list) || !list.length || !list.every((x) => typeof x === 'string')) {
        out.push(finding('crit-invalid', 'medium', 'The crit field should be a list of header field names, so a correct library must reject this token.'));
      } else {
        out.push(finding('crit', 'medium', 'The header marks these fields as critical (crit): ' + list.map(quote).join(', ') + ". A correct library must reject a token with critical fields it doesn't understand."));
      }
    }
    if (h.b64 === false) out.push(finding('b64-false', 'medium', B64_FALSE));
    return out;
  }

  /* Longest lifetime (iat to exp) before it is called very long: a year. */
  const LONG_LIFETIME = 365 * 86400;

  /*
   * Times that contradict each other, or the check time. ctx.now is the
   * check time in milliseconds (default now) and ctx.skew the allowed clock
   * difference in seconds (default 0). Times that are not plain seconds are
   * left out: timeValues already flags them, and they would give nonsense here.
   */
  function timeOrder(d, ctx) {
    const now = ctx.now === undefined ? Date.now() : ctx.now;
    const skew = ctx.skew || 0;
    const t = {};
    for (const k of ['exp', 'nbf', 'iat']) {
      const v = d.payload[k];
      if (isNum(v) && !Claims.tooLarge(v) && v <= 1e11) t[k] = v;
    }
    const out = [];
    if ('nbf' in t && 'exp' in t && t.nbf > t.exp) out.push(finding('nbf-after-exp', 'medium', 'The token becomes valid (nbf) only after it expires (exp), so it is never valid.'));
    if ('exp' in t && 'iat' in t && t.exp < t.iat) out.push(finding('exp-before-iat', 'medium', 'The token expires (exp) before it was issued (iat).'));
    if ('iat' in t && t.iat * 1000 > now + skew * 1000) {
      out.push(finding('iat-future', 'medium', 'The token says it was issued (iat) ' + Claims.duration(t.iat - now / 1000) + ' after the time it is checked at' + (skew ? ', beyond the allowed clock difference' : '') + '.'));
    }
    if ('exp' in t && 'iat' in t && t.exp - t.iat > LONG_LIFETIME) {
      out.push(finding('long-lifetime', 'medium', 'The token is valid for ' + Claims.duration(t.exp - t.iat) + ' (from iat to exp). A long-lived token stays useful to anyone who steals it.'));
    }
    return out;
  }

  /* The Luhn checksum card numbers carry. digits is a string of 0-9. */
  function luhn(digits) {
    let sum = 0;
    for (let i = 0; i < digits.length; i++) {
      let n = Number(digits[digits.length - 1 - i]);
      if (i % 2 === 1) { n *= 2; if (n > 9) n -= 9; }
      sum += n;
    }
    return digits.length > 0 && sum % 10 === 0;
  }

  /* 13 to 19 digits, optionally grouped with spaces or dashes, that pass the Luhn check. */
  function looksLikeCard(v) {
    if (typeof v !== 'string' && !(typeof v === 'number' && Number.isSafeInteger(v))) return false;
    const s = String(v).trim();
    if (!/^\d[\d -]*\d$/.test(s)) return false;
    const digits = s.replace(/[ -]/g, '');
    return digits.length >= 13 && digits.length <= 19 && luhn(digits);
  }

  /*
   * Field names that suggest secrets, compared in lower case without
   * punctuation, so "API-Key", "api_key" and "apiKey" all match. Broad words
   * match anywhere in a name; short ones only the whole name, so "classname"
   * is not taken for "ssn".
   */
  const SECRET_WORDS = ['password', 'passwd', 'passphrase', 'secret', 'apikey', 'privatekey', 'accesskey', 'creditcard', 'cardnumber'];
  const SECRET_NAMES = ['pwd', 'pass', 'ssn', 'socialsecuritynumber', 'cvv', 'cvc', 'pin', 'refreshtoken'];
  const secretName = (key) => {
    const k = key.toLowerCase().replace(/[^a-z0-9]/g, '');
    return SECRET_NAMES.includes(k) || SECRET_WORDS.some((w) => k.includes(w));
  };

  /*
   * Data in the payload that anyone holding the token can read: JWTs are
   * only encoded, not encrypted. Names the field, never its value.
   */
  function sensitiveData(d) {
    const out = [];
    const why = ' Anyone who has the token can read its payload: it is only encoded, not encrypted.';
    const walk = (v, path) => {
      if (Array.isArray(v)) { v.forEach((x, i) => walk(x, path + '[' + i + ']')); return; }
      if (v !== null && typeof v === 'object') {
        for (const [k, x] of Object.entries(v)) {
          const name = path ? path + '.' + k : k;
          const empty = x === null || x === '' || typeof x === 'boolean';
          if (secretName(k) && !empty) out.push(finding('payload-secret', 'high', 'The payload field ' + quote(name) + ' looks like it holds a password, key or other secret.' + why));
          else walk(x, name);
        }
        return;
      }
      if (looksLikeCard(v)) out.push(finding('payload-card', 'high', 'The payload field ' + quote(path) + ' holds what looks like a card number.' + why));
    };
    walk(d.payload, '');
    return out;
  }

  /* Smallest RSA key that is still considered safe. */
  const RSA_MIN_BITS = 2048;

  /*
   * Weak public keys: RSA under 2048 bits, or an EC key on a different curve
   * than the ES algorithm uses. Only for RS, PS and ES tokens with a key entered.
   */
  function keyStrength(d, ctx) {
    const alg = d.header.alg;
    if (Keys.kind(alg) !== 'public' || !ctx.key) return [];
    let info;
    try { info = Keys.describe(Keys.readKey(ctx.key, alg, d.header.kid).keys[0].spki); } catch (e) { return []; } // the verify box explains keys it can't read
    if (!info) return [];
    if (info.type === 'RSA' && /^(RS|PS)/.test(alg) && info.bits < RSA_MIN_BITS) {
      return [finding('rsa-weak', 'high', 'The RSA key is ' + info.bits + ' bits. Keys under ' + RSA_MIN_BITS + ' bits can be broken; use ' + RSA_MIN_BITS + ' bits or more.')];
    }
    if (info.type === 'EC' && /^ES/.test(alg)) {
      const need = Keys.CURVES[alg.slice(2)];
      if (info.curve !== need) return [finding('ec-curve', 'high', 'The key is on curve ' + info.curve + ', but ' + alg + ' needs ' + need + '. A correct library must reject it.')];
    }
    return [];
  }

  /*
   * Encrypted tokens (JWE): only the protected header can be checked. Flags
   * the outdated RSA1_5 key protection, compression (zip), and a missing alg
   * or enc. The kid, key address and crit checks are shared with signed tokens.
   */
  function encryption(d) {
    const h = d.header;
    const out = [];
    if (typeof h.alg !== 'string' || !h.alg) out.push(finding('jwe-no-alg', 'medium', 'The header has no "alg", so it doesn\'t say how the content key is protected.'));
    else if (h.alg === 'RSA1_5') out.push(finding('jwe-rsa1_5', 'high', 'The content key is protected with RSA1_5, an outdated method with known attacks (Bleichenbacher\'s). RSA-OAEP should be used instead.'));
    if (typeof h.enc !== 'string' || !h.enc) out.push(finding('jwe-no-enc', 'medium', 'The header has no "enc", so it doesn\'t say how the contents are encrypted.'));
    if ('zip' in h) out.push(finding('jwe-zip', 'medium', 'The contents were compressed before encryption (zip). The size of compressed data can give away what it holds, so compression is best avoided.'));
    return out;
  }

  const ALL = [duplicates, algorithm, timeValues, secretStrength, keyConfusion, keyFields, critical, timeOrder, sensitiveData, keyStrength];
  /* For an encrypted token only the header can be checked. */
  const JWE_CHECKS = [duplicates, encryption, keyFields, critical];

  /*
   * Every finding for a decoded token, most serious first; within a level, in
   * the order the checks run. ctx holds what the person entered (see each check).
   */
  function findings(d, ctx) {
    const out = [];
    for (const check of d.jwe ? JWE_CHECKS : ALL) out.push(...check(d, ctx || {}));
    return out.map((f, i) => [f, i]).sort((a, b) => LEVELS.indexOf(a[0].level) - LEVELS.indexOf(b[0].level) || a[1] - b[1]).map(([f]) => f);
  }

  return { LEVELS, UNSAFE_VERIFY, CRITICAL_FIELDS, SECRET_BYTES, EXAMPLE_SECRETS, verifyRefusal, duplicates, algorithm, timeValues, secretStrength, looksLikeKey, keyConfusion, keyFields, critical, verifyUnsupported, LONG_LIFETIME, timeOrder, luhn, looksLikeCard, sensitiveData, RSA_MIN_BITS, keyStrength, encryption, findings };
})(typeof B64 !== 'undefined' ? B64 : require('./base64url.js'),
  typeof Claims !== 'undefined' ? Claims : require('./claims.js'),
  typeof JsonText !== 'undefined' ? JsonText : require('./json.js'),
  typeof Keys !== 'undefined' ? Keys : require('./keys.js'));

if (typeof module !== 'undefined' && module.exports) module.exports = Checks;
