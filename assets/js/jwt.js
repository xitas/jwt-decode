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
   * Returns { empty: true }, { error: message } or { token, parts, header, payload, json },
   * where json holds the header and payload JSON text as written in the token.
   * A pasted "Bearer " prefix and line breaks are removed first.
   */
  function decode(raw) {
    // "Bearer" on its own counts too, so pasting just the prefix shows the empty state.
    const t = raw.trim().replace(/^bearer(?:\s+|$)/i, '').replace(/\s+/g, '');
    if (!t) return { empty: true };
    const parts = t.split('.');
    if (parts.length === 5) return { error: 'This looks like an encrypted token (JWE) with five parts. Only signed tokens (JWS) with three parts can be decoded here.' };
    if (parts.length !== 3) return { error: 'A JWT has 3 parts separated by dots, but this has ' + parts.length + '.' };
    try {
      const h = readPart(parts[0], 'header');
      const header = h.value;
      if (!isObject(header)) return { error: 'The header must be a JSON object.' };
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

  return { isObject, parsePart, decode };
})(typeof B64 !== 'undefined' ? B64 : require('./base64url.js'));

if (typeof module !== 'undefined' && module.exports) module.exports = Jwt;
