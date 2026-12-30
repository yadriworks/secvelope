// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Defensive local evidence collector. It runs each suite from the fixed list
// of existing benign regression tests with the Node test runner (fixed
// arguments, no shell, bounded output and time), reduces the TAP summary to a
// single status and emits ONLY a JSON array of fixed-schema records on stdout.
// Raw test output is never forwarded. Anything incomplete, malformed or
// mismatched is not a pass. This is not a qualification claim.
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { SCHEMA, TEST_LIST } = require('../test/kernel-redteam/runner.js');

const TIMEOUT_MS = 120000;
const MAX_BUFFER = 4 * 1024 * 1024;
const ROOT = path.join(__dirname, '..');
const SUMMARY_RE = /^# (tests|suites|pass|fail|cancelled|skipped|todo) (\d+)$/;
const NOT_OK_RE = /^\s*not ok\b/;
const DIRECTIVE_RE = /^\s*(?:not )?ok\b.*#\s*(?:skip|todo)\b/i;

/**
 * Classify a spawnSync result carrying Node TAP on stdout.
 * @param {object} result spawnSync-style result.
 * @returns {'pass'|'fail'|'skip'} 'skip' means incomplete (skipped/TODO).
 */
function classify(result) {
  if (result === null || typeof result !== 'object') return 'fail';
  if (result.error || result.signal || result.status !== 0) return 'fail';
  if (typeof result.stdout !== 'string' || result.stdout.length === 0) return 'fail';
  const counts = new Map();
  let notOk = false;
  let directive = false;
  for (const line of result.stdout.split(/\r?\n/)) {
    const m = SUMMARY_RE.exec(line);
    if (m !== null) {
      if (counts.has(m[1])) return 'fail'; // duplicate summary line
      const n = Number(m[2]);
      if (!Number.isSafeInteger(n)) return 'fail';
      counts.set(m[1], n);
      continue;
    }
    if (DIRECTIVE_RE.test(line)) directive = true;
    if (NOT_OK_RE.test(line)) notOk = true;
  }
  for (const key of ['tests', 'pass', 'fail', 'cancelled', 'skipped', 'todo']) {
    if (!counts.has(key)) return 'fail';
  }
  if (notOk || counts.get('fail') !== 0 || counts.get('cancelled') !== 0) return 'fail';
  if (counts.get('skipped') !== 0 || counts.get('todo') !== 0 || directive) return 'skip';
  const total = counts.get('tests');
  if (total === 0 || counts.get('pass') !== total) return 'fail';
  return 'pass';
}

function runOne(id) {
  const result = spawnSync(
    process.execPath,
    ['--test', '--test-reporter=tap', path.join('test', id + '.test.js')],
    {
      cwd: ROOT,
      encoding: 'utf8',
      shell: false,
      timeout: TIMEOUT_MS,
      maxBuffer: MAX_BUFFER,
      stdio: ['ignore', 'pipe', 'ignore'],
      // Minimal environment: no live or credential flags are forwarded.
      env: { PATH: process.env.PATH, HOME: process.env.HOME, TMPDIR: process.env.TMPDIR },
    },
  );
  return classify(result);
}

function main() {
  const records = [];
  let ok = true;
  for (const id of TEST_LIST) {
    const status = runOne(id);
    if (status !== 'pass') ok = false;
    records.push({ schema: SCHEMA, test: id, status, at: Date.now() });
  }
  process.stdout.write(JSON.stringify(records) + '\n');
  return ok ? 0 : 1;
}

if (require.main === module) process.exitCode = main();

module.exports = { classify };
