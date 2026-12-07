// Keeps the CI workflow in step with the project.
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const workflow = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'test.yml'), 'utf8');

test('the Playwright Docker image matches the installed @playwright/test', () => {
  const lock = require(path.join(ROOT, 'package-lock.json'));
  const version = lock.packages['node_modules/@playwright/test'].version;
  const images = workflow.match(/mcr\.microsoft\.com\/playwright:v[\d.]+/g);
  assert.deepStrictEqual(images, ['mcr.microsoft.com/playwright:v' + version]);
});

test('every job has a time limit of 5 minutes or less', () => {
  const jobs = workflow.slice(workflow.indexOf('\njobs:')).split(/\n  (?=[a-z-]+:\r?\n)/).slice(1);
  assert.ok(jobs.length >= 3);
  for (const job of jobs) {
    const m = /timeout-minutes: (\d+)/.exec(job);
    assert.ok(m && Number(m[1]) <= 5, 'no 5-minute limit in job ' + job.split(':')[0]);
  }
});
