/*
 * Splits a pasted token into its parts and decodes the header and payload.
 * Global: Jwt. Pure: no DOM access, loaded in Node by the unit tests.
 * Needs: B64.
 */
var Jwt = (function (B64) {
  'use strict';

  const UserError = B64.UserError;

  const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

  function parsePart(text, name) {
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
      return JSON.parse(json);
    } catch (e) {
      throw new UserError('The ' + name + ' decodes to text that is not valid JSON.');
    }
  }

  /*
   * Returns { empty: true }, { error: message } or { token, parts, header, payload }.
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
      const header = parsePart(parts[0], 'header');
      if (!isObject(header)) return { error: 'The header must be a JSON object.' };
      const payload = parsePart(parts[1], 'payload');
      if (!isObject(payload)) return { error: 'The payload must be a JSON object of claims.' };
      // A length of 4n+1 can never be Base64URL, whatever the characters.
      if (!/^[A-Za-z0-9_-]*$/.test(parts[2]) || parts[2].length % 4 === 1) return { error: 'The signature is not valid Base64URL text.' };
      return { token: t, parts, header, payload };
    } catch (e) {
      if (e instanceof UserError) return { error: e.message };
      throw e;
    }
  }

  return { isObject, parsePart, decode };
})(typeof B64 !== 'undefined' ? B64 : require('./base64url.js'));

if (typeof module !== 'undefined' && module.exports) module.exports = Jwt;
