#!/usr/bin/env node
/*
 * Records what the page shows for every fixture case, plus screenshots, so two
 * versions of the app can be compared exactly (see tools/compare.js).
 *
 * Writes <out>/<browser>-<mode>.json for Chromium and Firefox, over http and
 * file://, and <out>/shots/*.png for a few screens in light and dark mode at
 * desktop and 390 px phone width.
 *
 * Keys are generated for each run, so signatures differ between runs. The
 * recordings mask them, but screenshots show them: the run also writes the
 * cases it used to <out>/cases.json, and --cases reuses them so two runs can
 * be compared pixel for pixel. <out> should be under scratch/, which is not
 * committed, because cases.json holds the generated private keys.
 *
 * Usage: node tools/capture.js <out-dir> [--no-shots] [--cases <file>]
 *        node tools/capture.js --baseline   (rewrites tests/fixtures/baseline.json;
 *        Chromium and Firefox must show the same thing, so one file covers both)
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const { chromium, firefox } = require('@playwright/test');
const { build, FILE_URL, CONTEXT_OPTIONS, openApp, enterCase, captureAll } = require('../tests/browser/capture.js');

const PORT = 4174;
const SERVER_URL = 'http://127.0.0.1:' + PORT + '/';
const SCREENS = ['initial sample', 'expired', 'bad base64url', 'es512 valid'];
const SIZES = { desktop: { width: 1280, height: 800 }, phone: { width: 390, height: 844 } };

async function main() {
  const args = process.argv.slice(2);
  const baseline = args.includes('--baseline');
  const shots = !baseline && !args.includes('--no-shots');
  const casesAt = args.indexOf('--cases');
  // The output folder is the first argument that is neither a flag nor the --cases file.
  const out = baseline ? null : args.find((a, i) => !a.startsWith('--') && !(casesAt >= 0 && i === casesAt + 1));
  if (!out && !baseline) throw new Error('Usage: node tools/capture.js <out-dir> [--no-shots] [--cases <file>] | --baseline');
  const cases = casesAt >= 0 ? JSON.parse(fs.readFileSync(args[casesAt + 1], 'utf8')) : build().cases;
  if (out) {
    fs.mkdirSync(out, { recursive: true });
    fs.writeFileSync(path.join(out, 'cases.json'), JSON.stringify(cases, null, 2) + '\n');
  }
  const recorded = {};

  const server = spawn(process.execPath, [path.join(__dirname, 'serve.js'), String(PORT)], { stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise((resolve) => server.stdout.once('data', resolve));

  try {
    for (const [name, type] of [['chromium', chromium], ['firefox', firefox]]) {
      const browser = await type.launch();
      try {
        const modes = baseline ? [['server', SERVER_URL]] : [['server', SERVER_URL], ['file', FILE_URL]];
        for (const [mode, url] of modes) {
          const context = await browser.newContext(CONTEXT_OPTIONS);
          const state = await captureAll(await context.newPage(), url, cases);
          await context.close();
          recorded[name] = state;
          if (baseline) continue;
          const file = path.join(out, name + '-' + mode + '.json');
          fs.writeFileSync(file, JSON.stringify(state, null, 2) + '\n');
          console.log('Wrote ' + file);
        }
        if (shots) await screenshots(browser, name, path.join(out, 'shots'), cases);
      } finally {
        await browser.close();
      }
    }
  } finally {
    server.kill();
  }

  if (baseline) {
    const text = JSON.stringify(recorded.chromium, null, 2) + '\n';
    if (text !== JSON.stringify(recorded.firefox, null, 2) + '\n') throw new Error('Chromium and Firefox differ; baseline not written.');
    const file = path.join(__dirname, '..', 'tests', 'fixtures', 'baseline.json');
    fs.writeFileSync(file, text);
    console.log('Wrote ' + file);
  }
}

async function screenshots(browser, name, dir, cases) {
  fs.mkdirSync(dir, { recursive: true });
  for (const scheme of ['light', 'dark']) {
    for (const [size, viewport] of Object.entries(SIZES)) {
      const context = await browser.newContext({ ...CONTEXT_OPTIONS, colorScheme: scheme, viewport });
      const page = await context.newPage();
      await openApp(page, SERVER_URL);
      for (const screen of SCREENS) {
        const c = cases.find((x) => x.name === screen);
        if (c) await enterCase(page, c);
        await page.evaluate(() => document.fonts.ready);
        const file = path.join(dir, [name, scheme, size, screen.replace(/\W+/g, '-')].join('_') + '.png');
        await page.screenshot({ path: file, fullPage: true });
      }
      await context.close();
    }
  }
  console.log('Wrote screenshots for ' + name + ' to ' + dir);
}

main().catch((e) => { console.error(e); process.exit(1); });
