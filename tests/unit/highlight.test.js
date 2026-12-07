'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load, fixtures, baseline } = require('./helpers.js');
const Jwt = load('jwt.js');
const Highlight = load('highlight.js');
const JsonText = load('json.js');

const pretty = (v) => JSON.stringify(v, null, 2);

/* Turn highlighted HTML back into text, as a browser would show it. */
const toText = (html) => html.replace(/<\/?span[^>]*>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');

/* The only tags allowed are the highlighter's own spans, properly paired. */
function assertOnlySpans(html) {
  const tags = html.match(/<[^>]*>/g) || [];
  let depth = 0;
  for (const t of tags) {
    if (/^<span class="[kbszn]">$/.test(t)) depth++;
    else if (t === '</span>') depth--;
    else assert.fail('unexpected tag ' + t + ' in ' + html);
    assert.ok(depth >= 0 && depth <= 1, 'spans nested or unbalanced in ' + html);
  }
  assert.strictEqual(depth, 0);
}

test('every fixture is highlighted exactly as the page showed it', () => {
  for (const c of fixtures.cases) {
    const d = Jwt.decode(c.token);
    if (!d.header) continue;
    // The page formats the JSON as written (JsonText); the baseline holds the <pre> contents, which wrap it in <code>.
    const shown = (json) => '<code>' + Highlight.json(JsonText.format(JsonText.parse(json))) + '</code>';
    assert.strictEqual(shown(d.json.header), baseline[c.name].header, c.name);
    assert.strictEqual(shown(d.json.payload), baseline[c.name].payload, c.name);
  }
});

test('marks keys, strings, numbers, booleans and null', () => {
  assert.strictEqual(Highlight.json('{"a": "b", "n": -1.5e3, "t": true, "f": false, "z": null}'),
    '{<span class="k">"a"</span>: <span class="s">"b"</span>, <span class="k">"n"</span>: <span class="n">-1.5e3</span>, ' +
    '<span class="k">"t"</span>: <span class="b">true</span>, <span class="k">"f"</span>: <span class="b">false</span>, ' +
    '<span class="k">"z"</span>: <span class="z">null</span>}');
  assert.strictEqual(Highlight.json(pretty({ list: [1, 'x'] })),
    '{\n  <span class="k">"list"</span>: [\n    <span class="n">1</span>,\n    <span class="s">"x"</span>\n  ]\n}');
});

test('words and numbers inside strings stay part of the string', () => {
  const html = Highlight.json(pretty({ 'true': 'null 42 false', '1': '"quoted": 2' }));
  assert.strictEqual(html,
    '{\n  <span class="k">"1"</span>: <span class="s">"\\"quoted\\": 2"</span>,\n  <span class="k">"true"</span>: <span class="s">"null 42 false"</span>\n}');
});

test('<script>, quotes, & and </span> in keys and values come out escaped', () => {
  const nasty = ['<script>alert(1)</script>', '</span><img src=x onerror=alert(1)>', '"><b>', '&amp; & &lt;', '\\"</span>"', '<span class="k">'];
  for (const s of nasty) {
    for (const value of [{ [s]: 'v' }, { k: s }, { k: [s, { [s]: s }] }]) {
      const text = pretty(value);
      const html = Highlight.json(text);
      assertOnlySpans(html);
      assert.strictEqual(toText(html), text, s);
    }
  }
  const html = Highlight.json(pretty({ '<script>': '</span>&' }));
  assert.match(html, /&lt;script&gt;/);
  assert.match(html, /&lt;\/span&gt;&amp;/);
});

test('escape replaces &, < and > only', () => {
  assert.strictEqual(Highlight.escape('<a href="x">&amp;</a>'), '&lt;a href="x"&gt;&amp;amp;&lt;/a&gt;');
  assert.strictEqual(Highlight.escape("it's"), "it's");
});
