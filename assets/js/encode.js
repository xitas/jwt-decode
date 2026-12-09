/*
 * Encode mode's text work: checking the header and payload JSON as typed,
 * making it compact without parsing numbers, editing one claim in place,
 * and the templates. Signing is in verify.js.
 * Global: Encode. Pure: no DOM access, loaded in Node by the unit tests.
 */
var Encode = (function () {
  'use strict';

  const SPACE = ' \t\n\r';
  const MAX_NESTING = 200;

  /*
   * Reads JSON text strictly, as JSON.parse would accept it, remembering
   * where each top-level member is. Returns { ok: true, members } where
   * members are [{ key, keyStart, valueStart, valueEnd }], or
   * { ok: false, message, offset, line, column } for the first problem,
   * with line and column counted from 1. The text must be a JSON object.
   */
  function check(text) {
    let i = 0;
    const members = [];
    const fail = (message) => { const e = new Error(message); e.offset = i; throw e; };
    const skip = () => { while (i < text.length && SPACE.includes(text[i])) i++; };
    const show = (c) => (c === undefined ? 'end' : JSON.stringify(c));

    function string() {
      const start = i;
      i++;
      for (;;) {
        if (i >= text.length) fail('A string is not closed with ".');
        const c = text[i];
        if (c === '"') { i++; return text.slice(start, i); }
        if (c === '\\') {
          const n = text[i + 1];
          if (n !== undefined && '"\\/bfnrt'.includes(n)) i += 2;
          else if (n === 'u' && /^[0-9a-fA-F]{4}$/.test(text.substr(i + 2, 4))) i += 6;
          else fail('A string has a bad escape after \\.');
          continue;
        }
        if (c < ' ') fail('A string has a line break or control character; write it as an escape such as \\n.');
        i++;
      }
    }

    const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
    function number() {
      NUMBER.lastIndex = i;
      const m = NUMBER.exec(text);
      if (!m) fail('A number is not written the JSON way.');
      i += m[0].length;
      if (i < text.length && /[0-9.eE+\-]/.test(text[i])) fail('A number is not written the JSON way.');
    }

    function value(depth) {
      if (depth > MAX_NESTING) fail('The JSON is nested too deeply.');
      skip();
      const c = text[i];
      if (c === '{') return object(depth);
      if (c === '[') return array(depth);
      if (c === '"') return string();
      if (c === '-' || (c >= '0' && c <= '9')) return number();
      for (const word of ['true', 'false', 'null']) {
        if (text.startsWith(word, i)) { i += word.length; return undefined; }
      }
      return fail(c === undefined ? 'The JSON ends too early.' : 'Expected a value, but found ' + show(c) + '.');
    }

    function object(depth) {
      i++;
      skip();
      if (text[i] === '}') { i++; return; }
      for (;;) {
        skip();
        if (text[i] !== '"') fail('Expected a key in double quotes, but found ' + show(text[i]) + '.');
        const keyStart = i;
        const keyRaw = string();
        skip();
        if (text[i] !== ':') fail('Expected ":" after the key, but found ' + show(text[i]) + '.');
        i++;
        skip();
        const valueStart = i;
        value(depth + 1);
        if (depth === 0) members.push({ key: JSON.parse(keyRaw), keyStart, valueStart, valueEnd: i });
        skip();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === '}') { i++; return; }
        fail('Expected "," or "}", but found ' + show(text[i]) + '.');
      }
    }

    function array(depth) {
      i++;
      skip();
      if (text[i] === ']') { i++; return; }
      for (;;) {
        value(depth + 1);
        skip();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === ']') { i++; return; }
        fail('Expected "," or "]", but found ' + show(text[i]) + '.');
      }
    }

    try {
      skip();
      if (text[i] !== '{') fail('It must be a JSON object, starting with "{".');
      object(0);
      skip();
      if (i < text.length) fail('There is more text after the closing "}".');
      return { ok: true, members };
    } catch (e) {
      if (typeof e.offset !== 'number') throw e;
      const before = text.slice(0, e.offset);
      const line = before.split('\n').length;
      const column = e.offset - before.lastIndexOf('\n');
      return { ok: false, message: e.message, offset: e.offset, line, column };
    }
  }

  /*
   * JSON text without the whitespace outside strings. Nothing is parsed, so
   * numbers, escapes and key order stay exactly as typed. Only for text that
   * check accepts.
   */
  function compact(text) {
    let out = '';
    let inString = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (inString) {
        out += c;
        if (c === '\\') out += text[++i];
        else if (c === '"') inString = false;
      } else if (c === '"') {
        inString = true;
        out += c;
      } else if (!SPACE.includes(c)) {
        out += c;
      }
    }
    return out;
  }

  /*
   * The text with one top-level member set to literal (JSON text, such as
   * 1780000000 or "abc"), changing nothing else. An existing member's value
   * is replaced (the last one, which JSON.parse uses, if it is repeated); a
   * new one is added at the end, indented like the first. Returns null if
   * the text isn't a valid JSON object.
   */
  function setMember(text, name, literal) {
    const r = check(text);
    if (!r.ok) return null;
    const existing = r.members.filter((m) => m.key === name).pop();
    if (existing) return text.slice(0, existing.valueStart) + literal + text.slice(existing.valueEnd);
    const entry = JSON.stringify(name) + ': ' + literal;
    const close = text.lastIndexOf('}');
    if (!r.members.length) {
      const open = text.indexOf('{');
      return text.slice(0, open) + '{\n  ' + entry + '\n}' + text.slice(close + 1);
    }
    const first = r.members[0];
    const last = r.members[r.members.length - 1];
    const lineStart = text.lastIndexOf('\n', first.keyStart);
    const sameLine = lineStart < text.indexOf('{');
    const separator = sameLine ? ', ' : ',\n' + text.slice(lineStart + 1, first.keyStart);
    return text.slice(0, last.valueEnd) + separator + entry + text.slice(last.valueEnd);
  }

  /*
   * The claim helpers: each sets one claim, from now (seconds) and, for jti,
   * a fresh UUID. Returns the new payload text, or null if it isn't valid JSON.
   */
  const HELPERS = {
    'iat-now': { label: 'iat = now', claim: 'iat', value: (now) => String(now) },
    'nbf-now': { label: 'nbf = now', claim: 'nbf', value: (now) => String(now) },
    'exp-15m': { label: 'exp = now + 15 min', claim: 'exp', value: (now) => String(now + 15 * 60) },
    'exp-1h': { label: 'exp = now + 1 hour', claim: 'exp', value: (now) => String(now + 3600) },
    'exp-1d': { label: 'exp = now + 1 day', claim: 'exp', value: (now) => String(now + 86400) },
    jti: { label: 'New jti', claim: 'jti', value: (now, uuid) => JSON.stringify(uuid) }
  };

  function applyHelper(text, id, now, uuid) {
    const h = HELPERS[id];
    if (!h) throw new Error('unknown helper ' + id);
    return setMember(text, h.claim, h.value(now, uuid));
  }

  const pretty = (o) => JSON.stringify(o, null, 2);

  /*
   * The templates, with example values and times relative to now (seconds):
   * { header, payload } as JSON text. The page sets the header's alg to the
   * chosen algorithm afterwards. Example values follow the specs' examples.
   */
  const TEMPLATES = {
    blank: { label: 'Blank', make: () => ({ header: { alg: 'HS256', typ: 'JWT' }, payload: {} }) },
    oidc: {
      label: 'OpenID Connect ID token',
      make: (now) => ({
        header: { alg: 'RS256', typ: 'JWT' },
        payload: {
          iss: 'https://login.example.com', sub: '248289761001', aud: 's6BhdRkqt3', exp: now + 3600, iat: now,
          auth_time: now - 60, nonce: 'n-0S6_WzA2Mj', name: 'Jane Doe', given_name: 'Jane', family_name: 'Doe',
          email: 'janedoe@example.com', email_verified: true
        }
      })
    },
    oauth: {
      label: 'OAuth access token (RFC 9068)',
      make: (now, uuid) => ({
        header: { alg: 'RS256', typ: 'at+jwt' },
        payload: {
          iss: 'https://login.example.com', exp: now + 3600, aud: 'https://api.example.com', sub: '5ba552d67',
          client_id: 's6BhdRkqt3', iat: now, jti: uuid, scope: 'openid profile email'
        }
      })
    }
  };

  function template(id, now, uuid) {
    const t = TEMPLATES[id];
    if (!t) throw new Error('unknown template ' + id);
    const { header, payload } = t.make(now, uuid);
    return { header: pretty(header), payload: pretty(payload) };
  }

  return { check, compact, setMember, HELPERS, applyHelper, TEMPLATES, template };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = Encode;
