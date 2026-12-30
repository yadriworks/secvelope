// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { assertPrivatePath } = require('../private-path');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const state = require('../../packages/cli/lib/state.cjs');
const cli = path.resolve(__dirname, '../../packages/cli/bin/secvelope.cjs');

test('a kernel refusal reaches the terminal as a code, a sentence and a next step', { skip: process.platform !== 'darwin' ? 'the home-directory rule is macOS-only' : false }, async () => {
  // os.tmpdir() is outside $HOME on macOS, so run must refuse with the home-directory rule.
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-kernel-errors-'));
  await state.initialize(root, { mode: 'enforce' });
  const result = spawnSync(process.execPath, [cli, 'run', '--project', root, '--no-events', '--', 'sh', '-c', 'true'], { encoding: 'utf8' });
  assert.equal(result.status, 1);
  const line = result.stderr.trim().split('\n').at(-1);
  const report = JSON.parse(line);
  assert.equal(report.error, 'KERNEL_SHARED_HOME_PROJECT_REQUIRED');
  assert.match(report.message, /home directory/);
  assert.match(report.next, /under your home directory/);
  assert.doesNotMatch(result.stderr, /could not complete the operation/);
  // The message names this project and the reason, not every possible reason.
  assert.match(report.message, /is outside your home directory/);
  assert.ok(report.message.includes(fs.realpathSync(root)), report.message);
});

test('a refused launch writes its JSON report and secvelope runs lists it as refused (CODE), not interrupted', { skip: process.platform !== 'darwin' ? 'the home-directory rule is macOS-only' : false }, async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-kernel-refused-'));
  await state.initialize(root, { mode: 'enforce' });
  const result = spawnSync(process.execPath, [cli, 'run', '--project', root, '--', 'sh', '-c', 'true'], { encoding: 'utf8' });
  assert.equal(result.status, 1);
  const runsDir = path.join(root, '.secvelope', 'runs');
  const reports = fs.readdirSync(runsDir).filter(name => name.endsWith('.json'));
  assert.equal(reports.length, 1, 'a refused run still writes its report');
  const saved = JSON.parse(fs.readFileSync(path.join(runsDir, reports.at(0)), 'utf8'));
  assert.equal(saved.refused.code, 'KERNEL_SHARED_HOME_PROJECT_REQUIRED');
  assert.match(saved.refused.message, /outside your home directory/);
  assert.equal(saved.exitCode, null);
  assertPrivatePath(path.join(runsDir, reports.at(0)), 0o600);
  const listed = spawnSync(process.execPath, [cli, 'runs', '--project', root], { encoding: 'utf8' });
  assert.equal(listed.status, 0, listed.stderr);
  assert.match(listed.stdout, /refused \(KERNEL_SHARED_HOME_PROJECT_REQUIRED\)/);
  assert.doesNotMatch(listed.stdout, /interrupted or still running/);
  spawnSync(process.execPath, [cli, 'stop', '--project', root], { encoding: 'utf8' });
  fs.rmSync(root, { recursive: true, force: true });
});
