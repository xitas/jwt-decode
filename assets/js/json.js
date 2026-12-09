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

  /* How many times each key appears in an object. A Map, so keys like "__proto__" are safe. */
  function keyCounts(members) {
    const counts = new Map();
    for (const m of members) counts.set(m.key, (counts.get(m.key) || 0) + 1);
    return counts;
  }

  /*
   * Pretty text laid out like JSON.stringify(value, null, 2), but with numbers
   * exactly as written, keys in written order and repeated keys kept. Strings
   * are written the way JSON.stringify writes them, so escapes like é
   * read as é. Returns { text, marks, keys }: marks are [start, end] offsets
   * in text of every key that appears more than once in its object, and keys
   * lists every key as { start, name, depth }, where depth 1 is the top level.
   */
  function layout(tree) {
    let text = '';
    const marks = [];
    const keys = [];
    const walk = (node, indent, depth) => {
      const inner = indent + '  ';
      if (node.type === 'object' || node.type === 'array') {
        const list = node.type === 'object' ? node.members : node.items;
        const [open, close] = node.type === 'object' ? ['{', '}'] : ['[', ']'];
        if (!list.length) { text += open + close; return; }
        const counts = node.type === 'object' ? keyCounts(list) : null;
        text += open + '\n';
        list.forEach((item, i) => {
          text += inner;
          if (counts) {
            const key = JSON.stringify(item.key);
            if (counts.get(item.key) > 1) marks.push([text.length, text.length + key.length]);
            keys.push({ start: text.length, name: item.key, depth: depth + 1 });
            text += key + ': ';
            walk(item.value, inner, depth + 1);
          } else {
            walk(item, inner, depth + 1);
          }
          text += i < list.length - 1 ? ',\n' : '\n';
        });
        text += indent + close;
      } else {
        text += node.type === 'string' ? JSON.stringify(JSON.parse(node.raw)) : node.raw;
      }
    };
    walk(tree, '', 0);
    return { text, marks, keys };
  }

  const format = (tree) => layout(tree).text;

  /*
   * Every key that appears more than once in the same object:
   * [{ name, count }], where name is the key with its path, like "exp" or "user.id".
   */
  function duplicates(tree) {
    const out = [];
    const walk = (node, path) => {
      if (node.type === 'object') {
        const counts = keyCounts(node.members);
        for (const [key, count] of counts) if (count > 1) out.push({ name: path ? path + '.' + key : key, count });
        const seen = new Set();
        for (const m of node.members) {
          if (seen.has(m.key)) continue; // describe each nested path once
          seen.add(m.key);
          for (const n of node.members.filter((x) => x.key === m.key)) walk(n.value, path ? path + '.' + m.key : m.key);
        }
      } else if (node.type === 'array') {
        node.items.forEach((v, i) => walk(v, path + '[' + i + ']'));
      }
    };
    walk(tree, '');
    return out;
  }

  /* The written text of each top-level member's value; for a repeated key, the last one, as JSON.parse reads it. */
  function topLevel(tree) {
    const map = {};
    if (tree.type === 'object') for (const m of tree.members) map[m.key] = m.value.raw;
    return map;
  }

  return { parse, layout, format, duplicates, topLevel };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = JsonText;
