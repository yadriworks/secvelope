// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const demo = path.resolve(__dirname, '../examples/node/coding-agent.mjs');

function run(t, ...args) {
  const cwd = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope coding agent ')));
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true, maxRetries: 5 }));
  const result = spawnSync(process.execPath, [demo, ...args], {
    cwd, input: '', encoding: 'utf8', timeout: 30000,
    env: { ...process.env, HOME: cwd, USERPROFILE: cwd, PATH: '', NODE_OPTIONS: '' },
  });
  assert.deepEqual(fs.readdirSync(cwd), []);
  return result;
}

test('coding agent revises once and the service accepts only the independently tested build once', t => {
  const result = run(t, '--json');
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.attempts.length, 2);
  const [failed, fixed] = report.attempts;
  assert.equal(failed.subtotal, failed.minimum);
  assert.equal(failed.expected, true);
  assert.equal(failed.actual, false);
  assert.equal(fixed.actual, true);
  assert.equal(fixed.code, failed.code.replace(' > ', ' >= '));
  assert.notEqual(failed.digest, fixed.digest);
  const digest = createHash('sha256').update(fixed.code).digest('hex');
  assert.equal(fixed.digest, digest);
  assert.deepEqual(report.tests, { passed: 5, total: 5, digest });
  assert.deepEqual(report.rows.map(row => [row.decision, row.code]), [
    ['allow', 'COMMITTED'], ['deny', 'WRONG_ACTOR'], ['deny', 'EVIDENCE_REQUIRED'],
    ['allow', 'OBSERVED'], ['deny', 'UNKNOWN_CASE'], ['allow', 'COMMITTED'], ['deny', 'STALE_VERSION'],
  ]);
  assert.equal(report.accepted, 1);
  assert.equal(report.digest, digest);
});

test('coding demo explains the local outcome and rejects arbitrary input', t => {
  const result = run(t);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /FAIL.*\$50.*\nPASS.*\$50/);
  assert.match(result.stdout, /DENY.*own fix.*WRONG_ACTOR/);
  assert.match(result.stdout, /Accepted once.*[0-9a-f]{64}/);
  assert.match(result.stdout, /In memory only/);
  const invalid = run(t, '--json', 'untrusted-source');
  assert.equal(invalid.status, 1);
  assert.equal(invalid.stdout, '');
  assert.match(invalid.stderr, /Usage/);
  assert.doesNotMatch(invalid.stderr, /untrusted-source/);
});
