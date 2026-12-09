'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { load, fixtures, baseline } = require('./helpers.js');
const Jwt = load('jwt.js');
const Highlight = load('highlight.js');
const JsonText = load('json.js');
const Registry = load('registry.js');

const pretty = (v) => JSON.stringify(v, null, 2);

/* Turn highlighted HTML back into text, as a browser would show it. */
const toText = (html) => html.replace(/<\/?span[^>]*>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');

/* The only tags allowed are the highlighter's own spans, properly paired. */
function assertOnlySpans(html) {
  const tags = html.match(/<[^>]*>/g) || [];
  let depth = 0;
  for (const t of tags) {
    const ok = /^<span class="[kbszn]">$/.test(t) || /^<span class="k dup" title="[^"<>]*">$/.test(t) ||
      /^<span class="k( dup)? tip"( title="[^"<>]*")? tabindex="0" aria-describedby="[^"<>]*">$/.test(t) ||
      /^<span class="tooltip" role="tooltip" id="[^"<>]*">$/.test(t);
    if (ok) depth++;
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
    const shown = (json, kind, prefix) => { const l = JsonText.layout(JsonText.parse(json)); return '<code>' + Highlight.json(l.text, l.marks, Registry.tooltips(l.keys, kind, prefix)) + '</code>'; };
    assert.strictEqual(shown(d.json.header, 'header', 'tip-h-'), baseline[c.name].header, c.name);
    // With cty "JWT" the payload is another token, shown as plain text.
    // An encrypted token shows the size of each part instead.
    const payload = d.jwe ? '<code>' + Jwt.jweSizesText(d.sizes) + '</code>'
      : d.innerToken ? '<code>' + Highlight.escape(d.innerToken) + '</code>' : shown(d.json.payload, 'claim', 'tip-p-');
    assert.strictEqual(payload, baseline[c.name].payload, c.name);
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

test('marked keys are flagged as duplicates, escaped like any key', () => {
  const text = JSON.stringify({ '<a>': 1, '<b>': 2 }, null, 2).replace('<b>', '<a>');
  const first = text.indexOf('"<a>"');
  const second = text.indexOf('"<a>"', first + 1);
  const html = Highlight.json(text, [[first, first + 5], [second, second + 5]]);
  assertOnlySpans(html);
  assert.strictEqual((html.match(/class="k dup"/g) || []).length, 2);
  assert.match(html, /<span class="k dup" title="Duplicate key: different libraries may read different values">"&lt;a&gt;"<\/span>: <span class="n">1<\/span>/);
  assert.strictEqual(Highlight.json(text), Highlight.json(text, []));
  assert.doesNotMatch(Highlight.json(text), /dup/);
});

test('escape replaces &, < and > only', () => {
  assert.strictEqual(Highlight.escape('<a href="x">&amp;</a>'), '&lt;a href="x"&gt;&amp;amp;&lt;/a&gt;');
  assert.strictEqual(Highlight.escape("it's"), "it's");
});

test('known keys get a focusable span described by a tooltip', () => {
  const tips = new Map([[4, { id: 'tip-p-0', text: 'Expires: When the token stops being valid. Source: RFC 7519.' }]]);
  const html = Highlight.json('{\n  "exp": 1,\n  "x": 2\n}', [], tips);
  assertOnlySpans(html);
  assert.strictEqual(html, '{\n  <span class="k tip" tabindex="0" aria-describedby="tip-p-0">"exp"</span><span class="tooltip" role="tooltip" id="tip-p-0">Expires: When the token stops being valid. Source: RFC 7519.</span>: <span class="n">1</span>,\n  <span class="k">"x"</span>: <span class="n">2</span>\n}');
  // A duplicate key with a description gets both.
  const both = Highlight.json('{\n  "a": 1,\n  "a": 2\n}', [[4, 7], [14, 17]], new Map([[4, { id: 't0', text: 'x' }]]));
  assert.match(both, /<span class="k dup tip" title="Duplicate key[^"]*" tabindex="0" aria-describedby="t0">"a"<\/span><span class="tooltip"/);
  assertOnlySpans(both);
});

test('tooltip text and ids are escaped', () => {
  const html = Highlight.json('{\n  "k": 1\n}', [], new Map([[4, { id: 'a"><b x="', text: '<img src=x onerror=alert(1)> & "q"' }]]));
  assertOnlySpans(html);
  assert.match(html, /id="a&quot;&gt;&lt;b x=&quot;"/);
  assert.match(html, />&lt;img src=x onerror=alert\(1\)&gt; &amp; "q"<\/span>/);
});

test('Registry.tooltips: known top-level keys only, with unique ids', () => {
  const l = JsonText.layout(JsonText.parse('{"exp":1,"custom":{"exp":2},"email":"a","constructor":3}'));
  const tips = Registry.tooltips(l.keys, 'claim', 'tip-p-');
  assert.deepStrictEqual([...tips.values()].map((t) => t.id), ['tip-p-0', 'tip-p-2']);
  assert.deepStrictEqual([...tips.keys()].map((start) => l.text.slice(start, start + 7)), ['"exp": ', '"email"']);
  assert.strictEqual(tips.get(l.keys[0].start).text, 'Expires: When the token stops being valid. Source: RFC 7519 (JSON Web Token).');
  const h = JsonText.layout(JsonText.parse('{"alg":"RS256","x5t#S256":"a","zzz":1}'));
  assert.deepStrictEqual([...Registry.tooltips(h.keys, 'header', 'tip-h-').values()].map((t) => t.text.split(':')[0]), ['Algorithm', 'Certificate thumbprint (SHA-256)']);
});
