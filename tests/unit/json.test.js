'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load, fixtures } = require('./helpers.js');
const JsonText = load('json.js');
const Jwt = load('jwt.js');

const fmt = (text) => JsonText.format(JsonText.parse(text));

test('lays out JSON like JSON.stringify(value, null, 2) for every fixture', () => {
  for (const c of fixtures.cases) {
    const d = Jwt.decode(c.token);
    if (!d.json || c.name === 'large numbers' || c.name === 'duplicate keys') continue; // written differently on purpose
    assert.strictEqual(fmt(d.json.header), JSON.stringify(d.header, null, 2), c.name);
    assert.strictEqual(fmt(d.json.payload), JSON.stringify(d.payload, null, 2), c.name);
  }
});

test('numbers above 2^53 keep all their digits', () => {
  const out = fmt('{"id":12345678901234567890,"neg":-98765432109876543210}');
  assert.match(out, /"id": 12345678901234567890,/);
  assert.match(out, /"neg": -98765432109876543210\n/);
  // JSON.parse would have rounded it.
  assert.doesNotMatch(JSON.stringify(JSON.parse('{"id":12345678901234567890}')), /12345678901234567890/);
});

test('every number appears exactly as written', () => {
  for (const n of ['0', '-0', '1.0', '1.50', '2E+3', '2e-3', '-0.000001e-1', '1e400', '123456789.123456789123']) {
    assert.strictEqual(fmt('{"n":' + n + '}'), '{\n  "n": ' + n + '\n}', n);
    assert.strictEqual(fmt('[' + n + ']'), '[\n  ' + n + '\n]', n);
  }
});

test('strings read as JSON.stringify writes them, keys keep their written order', () => {
  assert.strictEqual(fmt('{"b":"\\u00e9\\/x","1":"\\"q\\""}'), '{\n  "b": "é/x",\n  "1": "\\"q\\""\n}');
  assert.strictEqual(fmt('{"\\u0061":true}'), '{\n  "a": true\n}');
});

test('nesting, empty containers and whitespace in the source', () => {
  const src = ' { "a" : [ 1 , { } , [ ] , { "b" : null } ] ,\n\t"c" : { } } ';
  assert.strictEqual(fmt(src), JSON.stringify(JSON.parse(src), null, 2));
  assert.strictEqual(fmt('{}'), '{}');
  assert.strictEqual(fmt('[]'), '[]');
  assert.strictEqual(fmt('"x"'), '"x"');
  assert.strictEqual(fmt('false'), 'false');
});

test('duplicate keys are kept, in written order', () => {
  assert.strictEqual(fmt('{"exp":1,"exp":2}'), '{\n  "exp": 1,\n  "exp": 2\n}');
});

test('topLevel gives each top-level value as written, the last one for a repeated key', () => {
  assert.deepStrictEqual(JsonText.topLevel(JsonText.parse('{"a":1.0,"b":"x","a":12345678901234567890,"c":[1]}')),
    { a: '12345678901234567890', b: '"x"', c: undefined });
  assert.deepStrictEqual(JsonText.topLevel(JsonText.parse('[1]')), {});
});

test('parse refuses text JSON.parse would refuse in the places it checks', () => {
  for (const bad of ['{"a" 1}', '{"a":1} x', 'nul', '{"a":+1}']) assert.throws(() => JsonText.parse(bad), /JsonText/, bad);
});

test('layout marks every key that appears more than once in its object', () => {
  const { text, marks } = JsonText.layout(JsonText.parse('{"a":1,"b":{"a":2},"a":3}'));
  assert.strictEqual(text, '{\n  "a": 1,\n  "b": {\n    "a": 2\n  },\n  "a": 3\n}');
  // Both top-level "a" keys, not the single "a" inside "b".
  assert.deepStrictEqual(marks.map(([s, e]) => text.slice(s, e)), ['"a"', '"a"']);
  assert.deepStrictEqual(marks.map(([s]) => s), [text.indexOf('"a"'), text.lastIndexOf('"a"')]);
  assert.deepStrictEqual(JsonText.layout(JsonText.parse('{"a":1,"b":2}')).marks, []);
});

test('duplicates names each repeated key with its path, once', () => {
  const dups = (t) => JsonText.duplicates(JsonText.parse(t));
  assert.deepStrictEqual(dups('{"exp":1,"exp":2}'), [{ name: 'exp', count: 2 }]);
  assert.deepStrictEqual(dups('{"u":{"id":1,"id":2,"id":3}}'), [{ name: 'u.id', count: 3 }]);
  assert.deepStrictEqual(dups('{"l":[{"k":1,"k":2},{"k":3}]}'), [{ name: 'l[0].k', count: 2 }]);
  assert.deepStrictEqual(dups('{"u":{"a":1,"a":1},"u":{"a":1,"a":1}}'), [{ name: 'u', count: 2 }, { name: 'u.a', count: 2 }, { name: 'u.a', count: 2 }]);
  assert.deepStrictEqual(dups('{"__proto__":1,"__proto__":2,"constructor":3}'), [{ name: '__proto__', count: 2 }]);
  assert.deepStrictEqual(dups('{"a":1,"b":[1,1]}'), []);
  assert.deepStrictEqual(dups('[{"x":1,"x":2}]'), [{ name: '[0].x', count: 2 }]);
});

test('layout lists every key with its offset and depth', () => {
  const { text, keys } = JsonText.layout(JsonText.parse('{"a":1,"b":{"c":[{"d":2}]}}'));
  assert.deepStrictEqual(keys.map((k) => [k.name, k.depth, text.slice(k.start, k.start + k.name.length + 2)]), [
    ['a', 1, '"a"'], ['b', 1, '"b"'], ['c', 2, '"c"'], ['d', 4, '"d"']
  ]);
  assert.deepStrictEqual(JsonText.layout(JsonText.parse('[1]')).keys, []);
});
