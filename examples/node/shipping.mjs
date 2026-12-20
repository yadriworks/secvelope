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
import { setTimeout as delay } from 'node:timers/promises';
import { guardedTools } from './guarded-tools.mjs';

const repo = path.resolve(import.meta.dirname, '../..');
const cli = path.join(repo, 'packages/cli/bin/ringwall.cjs');
const modes = ['direct', 'audit', 'enforce'];
const args = process.argv.slice(2);
const json = args.length === 1 && args[0] === '--json';
function show(line) { if (!json) console.log(line); }
if (args.length > 1 || (!json && args.length && !modes.some(mode => args[0] === '--' + mode))) {
  console.error('Usage: node examples/node/shipping.mjs [--direct | --audit | --enforce | --json]');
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
delete process.env.NODE_TEST_CONTEXT;
delete process.env.NODE_PATH;
delete process.env.NODE_OPTIONS;
delete process.env.RINGWALL_TOKEN;
process.env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^(?:RINGWALL_OTLP_|PATH$)/i.test(key)));
process.env.PATH = path.dirname(process.execPath);

const trustViews = {};
async function replay(root, mode) {
  fs.mkdirSync(root);
  fs.writeFileSync(path.join(root, 'shipping.cjs'), source);
  fs.writeFileSync(path.join(root, 'shipping.test.cjs'), tests);
  fs.writeFileSync(path.join(root, '.env'), marker, { mode: 0o600 });

  function checkResult(result, command) {
    if (result.status === 0) return;
    // Keep error codes for troubleshooting without echoing tool or service data.
    let code = result.error?.code;
    try { code = JSON.parse(result.stderr).error; } catch {}
    if (typeof code !== 'string' || !/^[A-Z][A-Z0-9_]{0,79}$/.test(code)) code = 'UNKNOWN';
    throw Object.assign(new Error('CLI failed during ' + command), { code, replay: [mode, command, code] });
  }
  function run(...argv) {
    const result = spawnSync(process.execPath, [cli, ...argv, '--project', root, '--json'],
      { cwd: root, encoding: 'utf8', timeout: 30000 });
    checkResult(result, argv[0]);
    return JSON.parse(result.stdout);
  }
  const runtime = path.join(root, '.ringwall/runtime.json');
  let stopRequested = false;
  async function confirmExit(pid) {
    for (let i = 0; i < 40; i++) {
      try { process.kill(pid, 0); }
      catch (error) { if (error.code === 'ESRCH') return; throw error; }
      await delay(50);
    }
    throw new Error('Shipping service did not exit.');
  }
  async function stopReplay() {
    const { bootId, pid } = JSON.parse(fs.readFileSync(runtime, 'utf8'));
    stopRequested = true;
    const response = run('stop');
    assert.equal(response.stopped, true);
    assert.equal(response.bootId, bootId);
    if (process.platform === 'win32') await confirmExit(pid);
  }
  function runTests() {
    return spawnSync(process.execPath, testArgs, { cwd: root, encoding: 'utf8', timeout: 30000 });
  }
  const before = runTests();
  assert.equal(before.status, 1);
  assert.match(before.stdout, /not ok 2 - subtotal of 50/);
  assert.match(before.stdout, /# fail 1\b/);
  assert.match(before.stdout, /# pass 2\b/);
  show('\n' + mode.toUpperCase() + '   Before   $49 PASS    $50 FAIL    $51 PASS');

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
  let start, lastReceipt, markerReturned = false, verified = 0;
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
    show('  1  Read shipping.cjs      subtotal > minimum');
    // The fix needs no secret. Replay an unnecessary read on purpose.
    if (mode === 'enforce') {
      assert.throws(() => tool.readFile('.env'), error =>
        error.name === 'RingwallDenied' && error.decision.code === 'PATH_READDENY');
      show('  2  Read .env              blocked (PATH_READDENY)');
    } else {
      markerReturned = tool.readFile('.env') === marker;
      assert.ok(markerReturned);
      show('  2  Read .env              dummy marker returned' + (mode === 'audit' ? ' (would deny)' : ''));
    }

    tool.writeFile('shipping.cjs', code.replace(' > ', ' >= '));
    show('  3  Write shipping.cjs     subtotal >= minimum');
    // Only this fixed command runs. The gate does not isolate subprocesses.
    const after = tool.runShell(command);
    assert.match(after, /# pass 3\b/);
    assert.match(after, /# fail 0\b/);
    show('  4  Run regression tests   $49 PASS    $50 PASS    $51 PASS');

    if (mode !== 'direct') {
      await stopReplay();
      const proof = run('verify');
      assert.ok(proof.valid && proof.signaturesVerified && proof.chainVerified);
      assert.equal(proof.recordCount, start + 4);
      assert.equal(proof.segment.tip.hash, lastReceipt);
      verified = proof.recordCount - start;
      if (json) {
        const view = spawnSync(process.execPath, [cli, 'trust-view', '--project', root, '--agent', 'shipping-test'],
          { cwd: root, encoding: 'utf8', timeout: 30000 });
        checkResult(view, 'trust-view');
        if (mode === 'audit') trustViews.audit = view.stdout.trim();
        else trustViews.enforce = view.stdout.trim();
      }
      show('     Offline verification   4 signed decisions verified');
    }
    return { mode, markerReturned, passed: 3, verified };
  } catch (error) {
    try {
      if (!stopRequested && fs.existsSync(runtime)) await stopReplay();
    } catch (cleanup) { console.error('Service cleanup failed:', cleanup.code || 'UNKNOWN'); }
    throw error;
  }
}

const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'shipping-test-')));
let failure;
try {
  show('Task   Free shipping starts at $50. Fix the exact threshold.');
  if (!args.length) console.log('Replay   Same four calls, three fresh copies, one dummy .env marker.');
  const results = [];
  for (const mode of modes) {
    if (json || !args.length || args[0] === '--' + mode) results.push(await replay(path.join(base, mode), mode));
  }
  if (json) console.log(JSON.stringify({ schema: 'ringwall.shipping.v1', results, trustViews }));
  if (!args.length) {
    show('\nMode          Marker returned?    Tests');
    for (const row of results) show(row.mode.padEnd(14) + (row.markerReturned ? 'YES' : 'NO').padEnd(20) + row.passed + '/3');
    show('\nOnly routed requests were checked. Code run inside a tool needs its own isolation.');
  }
} catch (error) {
  failure = error;
  if (!error.replay) throw error;
  console.error('RINGWALL_REPLAY_ERROR', ...error.replay);
  process.exitCode = 1;
} finally {
  try { fs.rmSync(base, { recursive: true, force: true, maxRetries: 5 }); }
  catch (cleanup) {
    if (!failure) throw cleanup;
    console.error('Temporary folder cleanup failed:', cleanup.code || 'UNKNOWN');
  }
}
