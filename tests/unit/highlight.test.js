'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load, fixtures, baseline } = require('./helpers.js');
const Jwt = load('jwt.js');
const Highlight = load('highlight.js');

test('every fixture is highlighted exactly as the page showed it', () => {
  for (const c of fixtures.cases) {
    const d = Jwt.decode(c.token);
    if (!d.header) continue;
    // The baseline holds the <pre> contents, which wrap the output in <code>.
    assert.strictEqual('<code>' + Highlight.json(JSON.stringify(d.header, null, 2)) + '</code>', baseline[c.name].header, c.name);
    assert.strictEqual('<code>' + Highlight.json(JSON.stringify(d.payload, null, 2)) + '</code>', baseline[c.name].payload, c.name);
  }
});

test('marks keys, strings, numbers, booleans and null', () => {
  assert.strictEqual(Highlight.json('{"a": "b", "n": -1.5e3, "t": true, "z": null}'),
    '{<span class="k">"a"</span>: <span class="s">"b"</span>, <span class="k">"n"</span>: <span class="n">-1.5e3</span>, ' +
    '<span class="k">"t"</span>: <span class="b">true</span>, <span class="k">"z"</span>: <span class="z">null</span>}');
});

test('escapes HTML so decoded text can never become markup', () => {
  const out = Highlight.json(JSON.stringify({ '<b>': '<img src=x onerror=alert(1)>&amp;' }));
  assert.ok(!/<(?!\/?span\b)/.test(out), out);
  assert.match(out, /&lt;img src=x onerror=alert\(1\)&gt;&amp;amp;/);
  assert.strictEqual(Highlight.escape('<a&b>'), '&lt;a&amp;b&gt;');
});
