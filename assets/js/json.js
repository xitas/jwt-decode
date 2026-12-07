/*
 * Reads JSON as written in the token, so it can be shown exactly: numbers
 * keep every digit (JSON.parse rounds anything beyond 2^53) and keys stay in
 * their written order. Only text that JSON.parse has already accepted is
 * passed in, so this reader does not need to report syntax errors.
 * Global: JsonText. Pure: no DOM access, loaded in Node by the unit tests.
 */
var JsonText = (function () {
  'use strict';

  const LITERAL = /-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null/y;

  /*
   * A tree of the text: { type: 'object', members: [{ key, keyRaw, value }] },
   * { type: 'array', items: [...] }, or { type: 'string' | 'number' | 'literal', raw }.
   */
  function parse(text) {
    let i = 0;
    const skip = () => { while (i < text.length && ' \t\n\r'.includes(text[i])) i++; };
    const expect = (c) => {
      skip();
      if (text[i] !== c) throw new Error('JsonText: expected ' + c + ' at ' + i);
      i++;
    };

    function string() {
      const start = i;
      i++;
      while (i < text.length && text[i] !== '"') i += text[i] === '\\' ? 2 : 1;
      i++;
      return text.slice(start, i);
    }

    function value() {
      skip();
      const c = text[i];
      if (c === '{') {
        i++;
        const members = [];
        skip();
        if (text[i] === '}') { i++; return { type: 'object', members }; }
        for (;;) {
          skip();
          const keyRaw = string();
          expect(':');
          members.push({ key: JSON.parse(keyRaw), keyRaw, value: value() });
          skip();
          if (text[i++] === '}') return { type: 'object', members };
        }
      }
      if (c === '[') {
        i++;
        const items = [];
        skip();
        if (text[i] === ']') { i++; return { type: 'array', items }; }
        for (;;) {
          items.push(value());
          skip();
          if (text[i++] === ']') return { type: 'array', items };
        }
      }
      if (c === '"') return { type: 'string', raw: string() };
      LITERAL.lastIndex = i;
      const m = LITERAL.exec(text);
      if (!m) throw new Error('JsonText: unexpected text at ' + i);
      i += m[0].length;
      return { type: /^[-\d]/.test(m[0]) ? 'number' : 'literal', raw: m[0] };
    }

    const tree = value();
    skip();
    if (i !== text.length) throw new Error('JsonText: text after the value');
    return tree;
  }

  /*
   * Pretty text laid out like JSON.stringify(value, null, 2), but with numbers
   * exactly as written and keys in written order. Strings are written the way
   * JSON.stringify writes them, so escapes like é read as é.
   */
  function format(tree) {
    const out = (node, indent) => {
      const inner = indent + '  ';
      if (node.type === 'object') {
        if (!node.members.length) return '{}';
        return '{\n' + node.members.map((m) => inner + JSON.stringify(m.key) + ': ' + out(m.value, inner)).join(',\n') + '\n' + indent + '}';
      }
      if (node.type === 'array') {
        if (!node.items.length) return '[]';
        return '[\n' + node.items.map((v) => inner + out(v, inner)).join(',\n') + '\n' + indent + ']';
      }
      if (node.type === 'string') return JSON.stringify(JSON.parse(node.raw));
      return node.raw;
    };
    return out(tree, '');
  }

  /* The written text of each top-level member's value; for a repeated key, the last one, as JSON.parse reads it. */
  function topLevel(tree) {
    const map = {};
    if (tree.type === 'object') for (const m of tree.members) map[m.key] = m.value.raw;
    return map;
  }

  return { parse, format, topLevel };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = JsonText;
