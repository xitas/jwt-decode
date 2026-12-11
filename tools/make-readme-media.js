#!/usr/bin/env node
'use strict';
/*
 * Takes the README's pictures with Playwright (a development dependency),
 * from the page opened from disk. Only Playwright's own pages are captured.
 *
 *     node tools/make-readme-media.js        (or: npm run readme-media)
 *
 *   docs/media/hero-light.png, docs/media/hero-dark.png   the sample, verified, in each theme
 *   docs/media/demo.gif   a risky example → its security checks → Encode, the
 *                         OpenID Connect template → generate a key pair →
 *                         Open in Decode → "✓ Verified"
 *
 * The files are committed. They are for the README only: the service worker
 * doesn't keep them (tools/build-sw.js lists only what the app loads).
 */
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { PNG } = require('pngjs');
const gif = require('./gif.js');

const ROOT = path.join(__dirname, '..');
const OUT = path.join(ROOT, 'docs', 'media');
const URL_ = pathToFileURL(path.join(ROOT, 'index.html')).href;
const MAX_GIF_BYTES = 4 * 1024 * 1024;

/* A pointer that follows the mouse, since screenshots don't show the real one. */
function addPointer() {
  const make = () => {
    const p = document.createElement('div');
    p.id = '__pointer';
    p.style.cssText = 'position:fixed;left:-40px;top:-40px;width:22px;height:30px;z-index:2147483647;pointer-events:none;';
    p.innerHTML = '<svg width="22" height="30" viewBox="0 0 22 30"><path d="M2 2v22l6-6 4 9 4-2-4-9h8z" fill="#232323" stroke="#ffffff" stroke-width="2" stroke-linejoin="round"/></svg>';
    document.body.appendChild(p);
    addEventListener('mousemove', (e) => { p.style.left = e.clientX - 2 + 'px'; p.style.top = e.clientY - 2 + 'px'; }, true);
  };
  if (document.body) make(); else addEventListener('DOMContentLoaded', make);
}

const verified = (page) => page.waitForFunction(() => document.getElementById('status').dataset.state === 'verified', null, { timeout: 20000 });

async function heroes(browser) {
  for (const theme of ['light', 'dark']) {
    const context = await browser.newContext({ viewport: { width: 1280, height: 860 }, deviceScaleFactor: 2, colorScheme: theme, reducedMotion: 'reduce' });
    const page = await context.newPage();
    await page.goto(URL_);
    await verified(page);
    await page.waitForFunction(() => !document.querySelector('[data-pending]'));
    await page.evaluate(() => { document.activeElement && document.activeElement.blur(); window.scrollTo(0, 0); });
    await page.screenshot({ path: path.join(OUT, `hero-${theme}.png`) });
    console.log(`docs/media/hero-${theme}.png`);
    await context.close();
  }
}

async function demo(browser) {
  const context = await browser.newContext({ viewport: { width: 960, height: 640 }, deviceScaleFactor: 1, colorScheme: 'light', reducedMotion: 'reduce' });
  const page = await context.newPage();
  await page.addInitScript(addPointer);
  await page.goto(URL_);
  await verified(page);
  await page.waitForSelector('#__pointer');
  const frames = [];
  const shot = async (delay) => frames.push({ pixels: PNG.sync.read(await page.screenshot()), delay });
  let at = { x: 480, y: 320 };
  const moveTo = async (locator, delay = 60) => {
    const box = await locator.boundingBox();
    const to = { x: box.x + box.width / 2, y: box.y + box.height / 2 };
    const steps = 6;
    for (let i = 1; i <= steps; i++) {
      await page.mouse.move(at.x + ((to.x - at.x) * i) / steps, at.y + ((to.y - at.y) * i) / steps);
      await shot(delay);
    }
    at = to;
  };
  const scrollTo = async (locator, block = 'center') => {
    await locator.evaluate((el, b) => el.scrollIntoView({ block: b }), block);
    await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
  };

  await page.mouse.move(at.x, at.y);
  await shot(1200);
  // Load a risky example: the weak secret.
  await moveTo(page.locator('#btnSample'));
  await page.locator('#btnSample').click();
  await shot(700);
  const weak = page.getByRole('menuitem', { name: 'Weak secret' });
  await moveTo(weak);
  await weak.click();
  await page.waitForSelector('#findings li[data-level="high"]');
  await shot(2000);
  // Its security checks.
  await scrollTo(page.locator('#findings'));
  at = { x: 480, y: 320 };
  await page.mouse.move(at.x, at.y);
  await shot(2600);
  // Switch to Encode.
  await scrollTo(page.locator('header.top'), 'start');
  await shot(400);
  const tab = page.locator('#tabEncode');
  await moveTo(tab);
  await tab.click();
  await shot(1000);
  // Start from the OpenID Connect template.
  const tpl = page.getByRole('button', { name: 'OpenID Connect ID token' });
  await moveTo(tpl);
  await tpl.click();
  await shot(1400);
  // Choose ES256 and generate a key pair.
  const alg = page.locator('#encAlg');
  await scrollTo(alg);
  await moveTo(alg);
  await alg.selectOption('ES256');
  await shot(800);
  const gen = page.getByRole('button', { name: 'Generate a key pair' });
  await moveTo(gen);
  await gen.click();
  await page.waitForFunction(() => document.getElementById('encResult').textContent === 'Signed with ES256.');
  await shot(1600);
  // The token, then Open in Decode.
  const open = page.locator('#encOpen');
  await scrollTo(open);
  await shot(1400);
  await moveTo(open);
  await open.click();
  await verified(page);
  await scrollTo(page.locator('header.top'), 'start');
  await page.mouse.move(480, 320);
  await shot(3200);
  await context.close();

  // MEDIA_FRAMES=<folder>: also save each frame as a PNG, to look at the demo step by step.
  if (process.env.MEDIA_FRAMES) {
    frames.forEach((f, i) => fs.writeFileSync(path.join(process.env.MEDIA_FRAMES, 'frame-' + String(i).padStart(2, '0') + '.png'), PNG.sync.write(f.pixels)));
  }
  const file = gif.encode(frames);
  if (file.length > MAX_GIF_BYTES) throw new Error(`demo.gif is ${file.length} bytes, over 4 MB`);
  fs.writeFileSync(path.join(OUT, 'demo.gif'), file);
  console.log(`docs/media/demo.gif: ${frames.length} frames, ${(file.length / 1024 / 1024).toFixed(2)} MB`);
}

async function main() {
  const { chromium } = require('@playwright/test');
  fs.mkdirSync(OUT, { recursive: true });
  const browser = await chromium.launch();
  try {
    await heroes(browser);
    await demo(browser);
  } finally {
    await browser.close();
  }
}

module.exports = { MAX_GIF_BYTES };

if (require.main === module) main().catch((e) => { console.error(e); process.exit(1); });
