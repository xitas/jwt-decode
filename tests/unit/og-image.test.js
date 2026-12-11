// The link preview (og-image.png, made by tools/make-og-image.js) and the
// page's sharing and search details: the Open Graph and Twitter tags, the
// canonical link, the WebApplication structured data, robots.txt and
// sitemap.xml.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { PNG } = require('pngjs');
const og = require('../../tools/make-og-image.js');

const ROOT = path.join(__dirname, '..', '..');
const SITE = 'https://xitas.github.io/jwt-decode/';
const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
const json = (part) => JSON.parse(Buffer.from(part, 'base64url').toString());

test('og-image.png is 1200 × 630, and shows all three token part colors', () => {
  const png = PNG.sync.read(fs.readFileSync(path.join(ROOT, og.FILE)));
  assert.equal(`${png.width}x${png.height}`, '1200x630');
  assert.equal(`${og.WIDTH}x${og.HEIGHT}`, '1200x630');
  // Text depends on the fonts on the machine, so count pixels of each part's exact color instead.
  const count = (hex) => {
    const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
    let n = 0;
    for (let i = 0; i < png.data.length; i += 4) if (png.data[i] === r && png.data[i + 1] === g && png.data[i + 2] === b) n++;
    return n;
  };
  for (const part of ['head', 'pay', 'sig']) assert.ok(count(og.C[part]) > 1000, part);
  assert.ok(count(og.C.bg) > 200000, 'the light page color');
});

test('the example token is plainly fake, signed with a throwaway ES256 key, and fits its card', () => {
  const token = og.exampleToken();
  const [h, p, s] = token.split('.');
  assert.deepEqual(json(h), og.HEADER);
  assert.deepEqual(json(p), og.PAYLOAD);
  assert.equal(og.PAYLOAD.sub, 'not-a-real-user');
  assert.equal(Buffer.from(s, 'base64url').length, 64, 'a raw P-256 signature');
  assert.notEqual(og.exampleToken().split('.')[2], s, 'a new key every time: nothing is kept');
  // The lines put back together are the token, each within the card.
  const lines = og.tokenLines(token);
  assert.equal(lines.map((runs) => runs.map((r) => r.text).join('')).join(''), token);
  for (const runs of lines) assert.ok(runs.reduce((n, r) => n + r.text.length, 0) <= og.TEXT.columns);
  assert.ok(og.TEXT.x + og.TEXT.columns * og.TEXT.advance <= og.CARD.x + og.CARD.width - 32);
  // Every part keeps its color and underline style in the picture.
  const svg = og.svg(token);
  assert.match(svg, new RegExp(`stroke="${og.C.head}" stroke-width="2"/>`));
  assert.match(svg, new RegExp(`stroke="${og.C.pay}" stroke-width="2" stroke-dasharray="7 5"`));
  assert.match(svg, new RegExp(`stroke="${og.C.sig}" stroke-width="2.5" stroke-dasharray="2 4"`));
  assert.match(svg, /NOT REAL, SIGNED WITH A THROWAWAY KEY/);
  assert.doesNotMatch(svg, /PRIVATE KEY|"d":/);
});

const meta = (attr, name) => {
  const m = new RegExp(`<meta ${attr}="${name}" content="([^"]*)">`).exec(html);
  return m && m[1];
};

test('link preview tags: Open Graph, the Twitter card and the canonical link', () => {
  assert.match(html, new RegExp(`<link rel="canonical" href="${SITE}">`));
  assert.equal(meta('property', 'og:type'), 'website');
  assert.equal(meta('property', 'og:url'), SITE);
  assert.equal(meta('property', 'og:title'), 'JWT Decoder: decode, verify and create JSON Web Tokens');
  assert.ok(meta('property', 'og:description').length > 80);
  assert.equal(meta('property', 'og:image'), SITE + og.FILE);
  assert.equal(meta('property', 'og:image:type'), 'image/png');
  assert.equal(meta('property', 'og:image:width'), '1200');
  assert.equal(meta('property', 'og:image:height'), '630');
  assert.ok(meta('property', 'og:image:alt').length > 40);
  assert.equal(meta('name', 'twitter:card'), 'summary_large_image');
});

test('WebApplication structured data', () => {
  const m = /<script type="application\/ld\+json">([\s\S]*?)<\/script>/.exec(html);
  const data = JSON.parse(m[1]);
  assert.equal(data['@context'], 'https://schema.org');
  assert.equal(data['@type'], 'WebApplication');
  assert.equal(data.name, 'JWT Decoder');
  assert.equal(data.url, SITE);
  assert.equal(data.image, SITE + og.FILE);
  assert.equal(data.license, 'https://polyformproject.org/licenses/noncommercial/1.0.0/');
  assert.ok(Array.isArray(data.featureList) && data.featureList.length >= 5);
});

test('robots.txt and sitemap.xml point to the site', () => {
  const robots = fs.readFileSync(path.join(ROOT, 'robots.txt'), 'utf8');
  assert.match(robots, /^User-agent: \*\r?\nAllow: \//);
  assert.match(robots, new RegExp(`Sitemap: ${SITE}sitemap\\.xml`));
  const sitemap = fs.readFileSync(path.join(ROOT, 'sitemap.xml'), 'utf8');
  assert.match(sitemap, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
  assert.deepEqual([...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map((x) => x[1]), [SITE]);
  assert.match(sitemap, /<lastmod>\d{4}-\d{2}-\d{2}<\/lastmod>/);
});
