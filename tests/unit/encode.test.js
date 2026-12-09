// Encode mode's text work: checking, compacting, editing in place, templates.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load } = require('./helpers.js');
const Encode = load('encode.js');

test('check accepts exactly what JSON.parse accepts, for objects', () => {
  const good = ['{}', ' { } ', '{"a":1}', '{"a":[1,{"b":null}],"c":"\\u00e9\\n","d":-0.5e+10,"e":true}', '{\n  "big": 12345678901234567890\n}'];
  for (const t of good) {
    assert.deepStrictEqual(Encode.check(t).ok, true, t);
    JSON.parse(t);
  }
  const bad = ['', '[]', '"x"', '{', '{"a"}', '{"a":}', '{"a":1,}', "{'a':1}", '{"a":01}', '{"a":1.}', '{"a":+1}', '{"a":"\\x"}', '{"a":"line\nbreak"}', '{"a":1} x', '{a:1}', '{"a":NaN}', '{"a":tru}'];
  for (const t of bad) {
    assert.strictEqual(Encode.check(t).ok, false, JSON.stringify(t));
    assert.throws(() => { const v = JSON.parse(t); if (typeof v !== 'object' || Array.isArray(v) || v === null) throw new Error('not an object'); }, undefined, t);
  }
});

test('check gives the line and column of the first problem, with a plain message', () => {
  assert.deepStrictEqual(Encode.check('{\n  "a": 1,\n  "b": \n}'), { ok: false, message: 'Expected a value, but found "}".', offset: 20, line: 4, column: 1 });
  const r = Encode.check('{\n  "a": 1\n  "b": 2\n}');
  assert.deepStrictEqual([r.line, r.column, r.message], [3, 3, 'Expected "," or "}", but found "\\"".']);
  assert.deepStrictEqual(Encode.check('{"a": 1').message, 'Expected "," or "}", but found end.');
  assert.deepStrictEqual(Encode.check('').message, 'It must be a JSON object, starting with "{".');
  assert.deepStrictEqual(Encode.check('{"a": 1} }').message, 'There is more text after the closing "}".');
  assert.deepStrictEqual(Encode.check('{"a": 01}').message, 'A number is not written the JSON way.');
  assert.deepStrictEqual(Encode.check('{"a": "x').message, 'A string is not closed with ".');
  assert.strictEqual(Encode.check('{"a":' + '['.repeat(300) + ']'.repeat(300) + '}').message, 'The JSON is nested too deeply.');
});

test('compact removes whitespace outside strings only, and keeps numbers exactly as typed', () => {
  assert.strictEqual(Encode.compact('{\n  "a" : 12345678901234567890,\n  "b": 1.50,\n  "c": 2E+3\n}'), '{"a":12345678901234567890,"b":1.50,"c":2E+3}');
  assert.strictEqual(Encode.compact('{ "s": "a  b\\t\\"c\\" \\\\ ", "u": "\\u00e9" }'), '{"s":"a  b\\t\\"c\\" \\\\ ","u":"\\u00e9"}');
  assert.strictEqual(Encode.compact('{"k": {"x": [ 1 , 2 ] } }'), '{"k":{"x":[1,2]}}');
  // The compact text means the same as the original.
  const t = '{\n  "a": [1, {"b": "x y"}],\n  "c": -0.0\n}';
  assert.deepStrictEqual(JSON.parse(Encode.compact(t)), JSON.parse(t));
});

test('setMember replaces a value in place, keeping everything else as typed', () => {
  const t = '{\n  "iss": "me",\n  "exp":   1,\n  "big": 12345678901234567890\n}';
  assert.strictEqual(Encode.setMember(t, 'exp', '1780000000'), '{\n  "iss": "me",\n  "exp":   1780000000,\n  "big": 12345678901234567890\n}');
  assert.strictEqual(Encode.setMember('{"exp":{"nested":[1,2]},"x":1}', 'exp', '5'), '{"exp":5,"x":1}');
  // A repeated key: the last one, which JSON.parse reads, is changed.
  assert.strictEqual(Encode.setMember('{"exp":1,"exp":2}', 'exp', '3'), '{"exp":1,"exp":3}');
  // Only top-level members.
  assert.strictEqual(Encode.setMember('{"o":{"exp":1}}', 'exp', '2'), '{"o":{"exp":1}, "exp": 2}');
});

test('setMember adds a missing member at the end, indented like the others', () => {
  assert.strictEqual(Encode.setMember('{\n  "iss": "me"\n}', 'exp', '5'), '{\n  "iss": "me",\n  "exp": 5\n}');
  assert.strictEqual(Encode.setMember('{\n    "iss": "me"\n}', 'exp', '5'), '{\n    "iss": "me",\n    "exp": 5\n}');
  assert.strictEqual(Encode.setMember('{"iss":"me"}', 'exp', '5'), '{"iss":"me", "exp": 5}');
  assert.strictEqual(Encode.setMember('{}', 'exp', '5'), '{\n  "exp": 5\n}');
  assert.strictEqual(Encode.setMember('  {  }  ', 'jti', '"x"'), '  {\n  "jti": "x"\n}  ');
  assert.strictEqual(Encode.setMember('{"a": "b"}', 'we"ird', '1'), '{"a": "b", "we\\"ird": 1}');
  assert.strictEqual(Encode.setMember('{"a": }', 'exp', '1'), null, 'invalid JSON is left alone');
});

test('claim helpers set iat, nbf, exp and jti from now', () => {
  const now = 1780000000;
  const p = '{\n  "sub": "x"\n}';
  assert.strictEqual(Encode.applyHelper(p, 'iat-now', now), '{\n  "sub": "x",\n  "iat": 1780000000\n}');
  assert.strictEqual(Encode.applyHelper(p, 'nbf-now', now), '{\n  "sub": "x",\n  "nbf": 1780000000\n}');
  assert.strictEqual(Encode.applyHelper(p, 'exp-15m', now), '{\n  "sub": "x",\n  "exp": 1780000900\n}');
  assert.strictEqual(Encode.applyHelper(p, 'exp-1h', now), '{\n  "sub": "x",\n  "exp": 1780003600\n}');
  assert.strictEqual(Encode.applyHelper(p, 'exp-1d', now), '{\n  "sub": "x",\n  "exp": 1780086400\n}');
  assert.strictEqual(Encode.applyHelper(p, 'jti', now, '1b4e28ba-2fa1-11d2-883f-0016d3cca427'), '{\n  "sub": "x",\n  "jti": "1b4e28ba-2fa1-11d2-883f-0016d3cca427"\n}');
  // Twice: the value is replaced, not added again.
  assert.strictEqual(Encode.applyHelper(Encode.applyHelper(p, 'exp-1h', now), 'exp-1d', now), '{\n  "sub": "x",\n  "exp": 1780086400\n}');
  assert.throws(() => Encode.applyHelper(p, 'nope', now), /unknown helper/);
});

test('templates: valid JSON objects, with times relative to now', () => {
  const now = 1780000000;
  for (const id of Object.keys(Encode.TEMPLATES)) {
    const t = Encode.template(id, now, 'uuid-1');
    assert.ok(Encode.check(t.header).ok && Encode.check(t.payload).ok, id);
    assert.strictEqual(typeof JSON.parse(t.header).alg, 'string', id);
  }
  assert.deepStrictEqual(JSON.parse(Encode.template('blank', now).payload), {});
  const oidc = JSON.parse(Encode.template('oidc', now).payload);
  assert.deepStrictEqual([oidc.iat, oidc.exp, oidc.auth_time], [now, now + 3600, now - 60]);
  for (const k of ['iss', 'sub', 'aud', 'nonce', 'email']) assert.ok(k in oidc, k);
  const at = Encode.template('oauth', now, 'uuid-1');
  assert.strictEqual(JSON.parse(at.header).typ, 'at+jwt', 'RFC 9068 asks for typ at+jwt');
  const atp = JSON.parse(at.payload);
  for (const k of ['iss', 'exp', 'aud', 'sub', 'client_id', 'iat', 'jti']) assert.ok(k in atp, k);
  assert.strictEqual(atp.jti, 'uuid-1');
  assert.ok(at.payload.includes('\n  "iss"'), 'pretty, two-space indent');
  assert.throws(() => Encode.template('nope', now), /unknown template/);
});
