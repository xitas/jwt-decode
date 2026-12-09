/*
 * Splits a pasted token into its parts and decodes the header and payload.
 * Global: Jwt. Pure: no DOM access, loaded in Node by the unit tests.
 * Needs: B64.
 */
var Jwt = (function (B64) {
  'use strict';

  const UserError = B64.UserError;

  const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

  /* Returns { value, json }: the parsed value, and the JSON text as written, for display. */
  function readPart(text, name) {
    let bytes;
    try {
      bytes = B64.toBytes(text);
    } catch (e) {
      throw new UserError('The ' + name + ' is not valid Base64URL text.');
    }
    let json;
    try {
      json = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch (e) {
      throw new UserError('The ' + name + " decodes to bytes that aren't valid UTF-8 text.");
    }
    try {
      return { value: JSON.parse(json), json };
    } catch (e) {
      throw new UserError('The ' + name + ' decodes to text that is not valid JSON.');
    }
  }

  const parsePart = (text, name) => readPart(text, name).value;

  /*
   * Returns { empty: true }, { error: message } or { token, parts, header,
   * payload, json }, where json holds the header and payload JSON text as
   * written in the token. For an encrypted token (five parts), see decodeJwe.
   * A pasted "Bearer " prefix and line breaks are removed first.
   */
  function decode(raw) {
    // "Bearer" on its own counts too, so pasting just the prefix shows the empty state.
    const t = raw.trim().replace(/^bearer(?:\s+|$)/i, '').replace(/\s+/g, '');
    if (!t) return { empty: true };
    const parts = t.split('.');
    if (parts.length === 5) return decodeJwe(t, parts);
    if (parts.length !== 3) return { error: 'A JWT has 3 parts separated by dots, but this has ' + parts.length + '.' };
    try {
      const h = readPart(parts[0], 'header');
      const header = h.value;
      if (!isObject(header)) return { error: 'The header must be a JSON object.' };
      // cty "JWT": the payload is another token, not claims (a nested JWT).
      if (typeof header.cty === 'string' && header.cty.toUpperCase() === 'JWT') {
        const inner = payloadText(parts[1]);
        if (inner !== null && looksLikeToken(inner)) {
          if (!/^[A-Za-z0-9_-]*$/.test(parts[2]) || parts[2].length % 4 === 1) return { error: 'The signature is not valid Base64URL text.' };
          return { token: t, parts, header, payload: {}, json: { header: h.json, payload: '{}' }, innerToken: inner.trim() };
        }
      }
      const p = readPart(parts[1], 'payload');
      const payload = p.value;
      if (!isObject(payload)) return { error: 'The payload must be a JSON object of claims.' };
      // A length of 4n+1 can never be Base64URL, whatever the characters.
      if (!/^[A-Za-z0-9_-]*$/.test(parts[2]) || parts[2].length % 4 === 1) return { error: 'The signature is not valid Base64URL text.' };
      return { token: t, parts, header, payload, json: { header: h.json, payload: p.json } };
    } catch (e) {
      if (e instanceof UserError) return { error: e.message };
      throw e;
    }
  }

  const JWE_PARTS = ['encryptedKey', 'iv', 'ciphertext', 'tag'];

  /*
   * An encrypted token (JWE, five parts): only its protected header can be
   * read. Returns { token, jwe: true, parts, header, payload: {}, json, sizes },
   * where sizes gives the bytes in the encrypted key, IV, ciphertext and tag
   * (null for a part that isn't Base64URL), or { error } for a bad header.
   */
  function decodeJwe(t, parts) {
    let h;
    try { h = readPart(parts[0], "encrypted token's header"); } catch (e) {
      if (e instanceof UserError) return { error: e.message };
      throw e;
    }
    if (!isObject(h.value)) return { error: "The encrypted token's header must be a JSON object." };
    const sizes = {};
    JWE_PARTS.forEach((name, i) => {
      const p = parts[i + 1];
      sizes[name] = /^[A-Za-z0-9_-]*$/.test(p) && p.length % 4 !== 1 ? B64.toBytes(p).length : null;
    });
    return { token: t, jwe: true, parts, header: h.value, payload: {}, json: { header: h.json, payload: '{}' }, sizes };
  }

  /* The size of each part of an encrypted token, one per line, as the page shows them. */
  function jweSizesText(sizes) {
    const bytes = (n) => (n === null ? 'not valid Base64URL' : n.toLocaleString('en-US') + ' byte' + (n === 1 ? '' : 's'));
    return [
      'Encrypted key: ' + bytes(sizes.encryptedKey),
      'Initialization vector (IV): ' + bytes(sizes.iv),
      'Ciphertext: ' + bytes(sizes.ciphertext),
      'Authentication tag: ' + bytes(sizes.tag)
    ].join(String.fromCharCode(10));
  }

  /* A part's bytes as UTF-8 text, or null if it isn't Base64URL or UTF-8. */
  function payloadText(part) {
    try { return new TextDecoder('utf-8', { fatal: true }).decode(B64.toBytes(part)); } catch (e) { return null; }
  }

  /* How many tokens deep the page opens nested tokens. */
  const MAX_DEPTH = 5;
  /* Whether a token open at depth (0 for the pasted one) may open a token inside it. */
  const canOpenAt = (depth) => depth < MAX_DEPTH;

  /*
   * Whether a value is a token, not only shaped like one: three (or five,
   * for JWE) Base64URL parts whose header decodes to a JSON object with an
   * "alg" (or "enc") text field. Version numbers and dotted names don't count.
   */
  function looksLikeToken(value) {
    if (typeof value !== 'string') return false;
    const t = value.trim();
    if (t.length > 100000 || !/^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]*){2}$|^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]*){4}$/.test(t)) return false;
    const text = payloadText(t.split('.')[0]);
    if (text === null) return false;
    let header;
    try { header = JSON.parse(text); } catch (e) { return false; }
    return isObject(header) && (typeof header.alg === 'string' || typeof header.enc === 'string');
  }

  /*
   * Tokens inside a decoded token that the page can open: [{ label, token }].
   * The payload itself when the header says cty "JWT", and any top-level
   * claim whose text value is a token (labelled by the claim's name).
   */
  function nestedTokens(d) {
    const out = [];
    if (d.innerToken) out.push({ label: 'payload', token: d.innerToken });
    for (const [name, value] of Object.entries(d.payload || {})) {
      if (looksLikeToken(value)) out.push({ label: name, token: value.trim() });
    }
    return out;
  }

  return { isObject, parsePart, decode, MAX_DEPTH, canOpenAt, looksLikeToken, nestedTokens, jweSizesText };
})(typeof B64 !== 'undefined' ? B64 : require('./base64url.js'));

if (typeof module !== 'undefined' && module.exports) module.exports = Jwt;
