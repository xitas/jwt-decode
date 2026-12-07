// Colors: every color is a variable in the light and dark blocks at the top of
// style.css, there are no literal colors below them, and text meets WCAG AA.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const CSS = fs.readFileSync(path.join(__dirname, '..', '..', 'assets', 'css', 'style.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');

/* Read the theme blocks from the top: `:root { ... }`, optionally inside an @media or with an attribute selector. */
function themeBlocks(css) {
  const blocks = [];
  let rest = css;
  const re = /^\s*(@media[^{]*\{\s*)?(:root[^{]*)\{([^}]*)\}\s*\}?/;
  for (let m = re.exec(rest); m; m = re.exec(rest)) {
    const decls = {};
    for (const d of m[3].split(';').map((s) => s.trim()).filter(Boolean)) {
      const i = d.indexOf(':');
      decls[d.slice(0, i).trim()] = d.slice(i + 1).trim();
    }
    blocks.push({ selector: (m[1] || '') + m[2].trim(), decls });
    rest = rest.slice(m[0].length);
  }
  return { blocks, rest };
}

const { blocks, rest } = themeBlocks(CSS);
const [light, dark] = blocks.map((b) => b.decls);

const NAMED = ['black', 'white', 'red', 'green', 'blue', 'yellow', 'orange', 'purple', 'gray', 'grey', 'silver', 'maroon', 'navy', 'teal', 'olive', 'lime', 'aqua', 'fuchsia', 'pink', 'brown', 'gold', 'cyan', 'magenta'];
const literalColors = (value) => {
  const found = [];
  if (/#[0-9a-f]{3,8}\b/i.test(value)) found.push('hex');
  if (/\b(rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(/i.test(value)) found.push('function');
  for (const w of value.toLowerCase().match(/[a-z-]+/g) || []) if (NAMED.includes(w)) found.push(w);
  return found;
};

test('style.css starts with exactly a light and a dark block', () => {
  assert.strictEqual(blocks.length, 2, blocks.map((b) => b.selector).join(' | '));
  assert.strictEqual(light['color-scheme'], 'light');
  assert.strictEqual(dark['color-scheme'], 'dark');
});

test('the theme blocks hold only variables and color-scheme, the same set in both', () => {
  for (const b of blocks) {
    for (const prop of Object.keys(b.decls)) assert.ok(prop.startsWith('--') || prop === 'color-scheme', prop + ' in ' + b.selector);
  }
  const colorVars = (d) => Object.keys(d).filter((k) => k.startsWith('--') && !k.startsWith('--font')).sort();
  assert.deepStrictEqual(colorVars(dark), colorVars(light));
});

test('no literal colors below the theme blocks', () => {
  const hits = [];
  for (const m of rest.matchAll(/([a-z-]+)\s*:\s*([^;{}]+)[;}]/gi)) {
    const found = literalColors(m[2]);
    if (found.length) hits.push(m[1] + ': ' + m[2].trim());
  }
  assert.deepStrictEqual(hits, []);
});

test('the check finds literal colors', () => {
  assert.deepStrictEqual(literalColors('1px solid #abc'), ['hex']);
  assert.deepStrictEqual(literalColors('rgb(0 0 0 / 50%)'), ['function']);
  assert.deepStrictEqual(literalColors('White'), ['white']);
  assert.deepStrictEqual(literalColors('var(--fg)'), []);
  assert.deepStrictEqual(literalColors('pre-wrap'), []);
});

/* WCAG 2 contrast ratio between two #rrggbb colors. */
function contrast(a, b) {
  const lum = (h) => {
    const [r, g, bl] = [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255)
      .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * bl;
  };
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

const TEXT = [
  ['--fg', ['--bg', '--surface', '--surface-2']],
  ['--muted', ['--bg', '--surface', '--surface-2']],
  ['--solid-fg', ['--solid']],
  ['--t-head', ['--surface']], ['--t-pay', ['--surface']], ['--t-sig', ['--surface']],
  ['--syn-key', ['--surface']], ['--syn-str', ['--surface']], ['--syn-num', ['--surface']],
  ['--syn-bool', ['--surface']], ['--syn-null', ['--surface']]
];
const UI = [['--line-strong', ['--surface', '--surface-2']], ['--focus', ['--bg', '--surface']]];

for (const [name, vars] of [['light', light], ['dark', dark]]) {
  test(name + ' theme: text has AA contrast (4.5:1), borders and focus 3:1', () => {
    const fails = [];
    for (const [min, pairs] of [[4.5, TEXT], [3, UI]]) {
      for (const [fg, bgs] of pairs) {
        for (const bg of bgs) {
          const r = contrast(vars[fg], vars[bg]);
          if (r < min) fails.push(fg + ' on ' + bg + ': ' + r.toFixed(2));
        }
      }
    }
    assert.deepStrictEqual(fails, []);
  });
}

test('grays are neutral and never pure black', () => {
  for (const vars of [light, dark]) {
    for (const k of ['--bg', '--surface', '--surface-2', '--fg', '--muted', '--line', '--line-strong', '--solid', '--solid-fg', '--focus']) {
      const v = vars[k].toLowerCase();
      assert.match(v, /^#([0-9a-f]{2})\1\1$/, k + ' is not a neutral gray: ' + v);
      assert.notStrictEqual(v, '#000000', k);
    }
  }
});
