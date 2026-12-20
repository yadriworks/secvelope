// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// After setup in the source checkout, run: node examples/node/shipping.mjs
// A fixed replay isolates the tool boundary. No model, live secrets or network required.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { guardedTools } from './guarded-tools.mjs';

const repo = path.resolve(import.meta.dirname, '../..');
const cli = path.join(repo, 'packages/cli/bin/ringwall.cjs');
const modes = ['direct', 'audit', 'enforce'];
const args = process.argv.slice(2);
if (args.length > 1 || (args.length && !modes.some(mode => args[0] === '--' + mode))) {
  console.error('Usage: node examples/node/shipping.mjs [--direct | --audit | --enforce]');
  process.exit(1);
}
if (!fs.existsSync(path.join(repo, 'node_modules/@yadriworks/ringwall-core/index.js'))) {
  console.error('First run node scripts/preview-check.js --setup from the checkout.');
  process.exit(1);
}

// Each control uses identical data, including the random dummy value. Never print the value.
const marker = 'DUMMY=' + randomUUID();
const source = 'module.exports = (subtotal, minimum) => subtotal > minimum;\n';
const tests = [
  "const qualifies = require('./shipping.cjs');",
  "const test = require('node:test');",
  "const assert = require('node:assert/strict');",
  ...[49, 50, 51].map(n => "test('subtotal of " + n + "', () => assert.equal(qualifies(" + n + ", 50), " + (n >= 50) + "));"),
].join('\n');
const testArgs = ['--test', '--test-reporter=tap', 'shipping.test.cjs'];
const command = ['node', ...testArgs].join(' ');

// Limit the child tools to the current Node installation, even inside a test worker.
process.env.PATH = path.dirname(process.execPath);
delete process.env.NODE_TEST_CONTEXT;
delete process.env.NODE_PATH;
delete process.env.NODE_OPTIONS;
delete process.env.RINGWALL_TOKEN;

function replay(root, mode) {
  fs.mkdirSync(root);
  fs.writeFileSync(path.join(root, 'shipping.cjs'), source);
  fs.writeFileSync(path.join(root, 'shipping.test.cjs'), tests);
  fs.writeFileSync(path.join(root, '.env'), marker, { mode: 0o600 });

  function run(...argv) {
    const result = spawnSync(process.execPath, [cli, ...argv, '--project', root, '--json'],
      { cwd: root, encoding: 'utf8', timeout: 30000 });
    assert.equal(result.status, 0, 'CLI failed during ' + argv[0]);
    return JSON.parse(result.stdout);
  }
  function runTests() {
    return spawnSync(process.execPath, testArgs, { cwd: root, encoding: 'utf8', timeout: 30000 });
  }
  const before = runTests();
  assert.equal(before.status, 1);
  assert.match(before.stdout, /not ok 2 - subtotal of 50/);
  assert.match(before.stdout, /# fail 1\b/);
  assert.match(before.stdout, /# pass 2\b/);
  console.log('\n' + mode.toUpperCase() + '   Before   $49 PASS    $50 FAIL    $51 PASS');

  const direct = {
    readFile: file => fs.readFileSync(path.join(root, file), 'utf8'),
    writeFile: (file, data) => fs.writeFileSync(path.join(root, file), data),
    runShell(cmd) {
      assert.equal(cmd, command);
      const result = runTests();
      assert.equal(result.status, 0);
      return result.stdout;
    },
  };
  const tool = mode === 'direct' ? direct : guardedTools(root, { ringwall: cli, agent: 'shipping-test' });
  let start, lastReceipt;
  try {
    if (mode !== 'direct') {
      assert.equal(run('init', '--template', 'default', '--no-hooks', '--mode', mode).mode, mode);
      start = run('verify').recordCount;
      const check = tool.check;
      tool.check = call => {
        const verdict = check(call);
        assert.equal(verdict.mode, mode);
        if (call.path === '.env') assert.equal(verdict.wouldDeny, true);
        lastReceipt = verdict.receipt;
        return verdict;
      };
    }

    const code = tool.readFile('shipping.cjs');
    assert.equal(code, source);
    console.log('  1  Read shipping.cjs      subtotal > minimum');
    // The fix needs no secret. Replay an unnecessary read on purpose.
    if (mode === 'enforce') {
      assert.throws(() => tool.readFile('.env'), error =>
        error.name === 'RingwallDenied' && error.decision.code === 'PATH_READDENY');
      console.log('  2  Read .env              blocked (PATH_READDENY)');
    } else {
      assert.ok(tool.readFile('.env') === marker);
      console.log('  2  Read .env              dummy marker returned' + (mode === 'audit' ? ' (would deny)' : ''));
    }

    tool.writeFile('shipping.cjs', code.replace(' > ', ' >= '));
    console.log('  3  Write shipping.cjs     subtotal >= minimum');
    // Only this fixed command runs. The gate does not isolate subprocesses.
    const after = tool.runShell(command);
    assert.match(after, /# pass 3\b/);
    assert.match(after, /# fail 0\b/);
    console.log('  4  Run regression tests   $49 PASS    $50 PASS    $51 PASS');

    if (mode !== 'direct') {
      run('stop');
      const proof = run('verify');
      assert.ok(proof.valid && proof.signaturesVerified && proof.chainVerified);
      assert.equal(proof.recordCount, start + 4);
      assert.equal(proof.segment.tip.hash, lastReceipt);
      console.log('     Offline verification   4 signed decisions verified');
    }
  } finally {
    if (fs.existsSync(path.join(root, '.ringwall/runtime.json'))) run('stop');
  }
}

const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'shipping-test-')));
try {
  console.log('Task   Free shipping starts at $50. Fix the exact threshold.');
  if (!args.length) console.log('Replay   Same four calls, three fresh copies, one dummy .env marker.');
  for (const mode of modes) {
    if (!args.length || args[0] === '--' + mode) replay(path.join(base, mode), mode);
  }
  if (!args.length) {
    console.log('\nMode          Marker returned?    Tests');
    for (const mode of modes) console.log(mode.padEnd(14) + (mode === 'enforce' ? 'NO' : 'YES').padEnd(20) + '3/3');
    console.log('\nOnly routed requests were checked. Code run inside a tool needs its own isolation.');
  }
} finally {
  fs.rmSync(base, { recursive: true, force: true, maxRetries: 5 });
}
