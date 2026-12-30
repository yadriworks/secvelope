// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { wrapKernel, EXIT } = require('../packages/cli/lib/kernel-wrap.cjs');
const { runArgs, ttyOption } = require('../packages/cli/lib/kernel-launch.cjs');
const { refuse } = require('../packages/cli/lib/kernel-common.cjs');
// Offline contract fixtures only: every kernel run is an injected function, so no runtime, agent or network is touched.
// These cases pin what the wrapper and the argument builder do today. They make no claim that a confined interactive
// session works end to end; that stays in the TODO below.
const RUN_ID = 'a'.repeat(32);
const POLICY = Object.freeze({ mode: 'enforce' });
const IMAGE = 'registry.invalid/runtime@sha256:' + '0'.repeat(64);
const baseRun = Object.freeze({ name: 'session-fixture', info: { uid: 1000, gid: 1000 }, root: '/srv/p',
  mounts: { writeDirectories: [], writeFiles: [], masks: [], privateMasks: [], droppedMasks: 0 },
  state: '/srv/state', runtimeImage: IMAGE, selected: ['node-image', '/usr/local/bin/node'], args: [] });
const recorder = () => {
  const events = [];
  return { events, receipts: {
    appendKernelLaunchReceipt: async entry => { events.push(['launch', entry.runId]); },
    appendKernelExitReceipt: async entry => { events.push(['exit', entry.runId, entry.exitCode, entry.stopped]); } } };
};
const summary = Object.freeze({ backend: 'fixture', enforcementTier: 'fixture' });
const codeOf = fn => { try { fn(); } catch (error) { return error.code; } return null; };

test('SESSION-1: the terminal option accepts only an explicit true or false', () => {
  assert.equal(ttyOption(undefined), false);
  assert.equal(ttyOption(false), false);
  assert.equal(ttyOption(true), true);
  for (const bad of ['true', 1, 0, null, {}, []]) assert.equal(codeOf(() => ttyOption(bad)), 'KERNEL_ARGUMENTS_INVALID');
});
test('SESSION-2: without a terminal the container argv has no stdin or tty attachment and no tty allowance for the launcher', () => {
  for (const tty of [undefined, false]) {
    const argv = runArgs({ ...baseRun, tty });
    assert.ok(!argv.includes('--interactive') && !argv.includes('--tty') && !argv.includes('--allow-tty'));
  }
});
test('SESSION-3: with a terminal the argv attaches one pseudo-terminal and tells the launcher, keeping every other restriction', () => {
  const plain = runArgs({ ...baseRun });
  const argv = runArgs({ ...baseRun, tty: true });
  assert.equal(argv.filter(arg => arg === '--interactive').length, 1);
  assert.equal(argv.filter(arg => arg === '--tty').length, 1);
  assert.equal(argv.filter(arg => arg === '--allow-tty').length, 1);
  // The container flags come before the image, the launcher flag after it and before the plan.
  const image = argv.indexOf(IMAGE);
  assert.ok(argv.indexOf('--interactive') < image && argv.indexOf('--tty') < image);
  assert.ok(argv.indexOf('--allow-tty') > image && argv.indexOf('--allow-tty') < argv.indexOf('--plan'));
  // Adding a terminal adds exactly those three flags and removes nothing.
  assert.deepEqual(argv.filter(arg => !['--interactive', '--tty', '--allow-tty'].includes(arg)), plain);
  for (const kept of ['--network', '--cap-drop', '--read-only', '--pids-limit', '--memory', '--cpus', 'no-new-privileges']) assert.ok(argv.includes(kept), kept);
  assert.equal(argv.at(argv.indexOf('--network') + 1), 'none');
  assert.equal(argv.at(argv.indexOf('--cap-drop') + 1), 'ALL');
});
test('SESSION-4: an invalid terminal value is refused before an argv is produced', () => {
  assert.equal(codeOf(() => runArgs({ ...baseRun, tty: 'yes' })), 'KERNEL_ARGUMENTS_INVALID');
});
test('SESSION-5: a terminal request against an injected backend that cannot provide one is refused with no launch and no receipt', async () => {
  const { events, receipts } = recorder();
  let launches = 0;
  // The injected backend declares itself unable: it refuses any terminal request before it would launch anything.
  // Whether the wrapper or the backend raises the refusal is not pinned; only the unsupported result is.
  const unableBackend = async request => {
    if (request.tty === true) refuse('KERNEL_TTY_UNSUPPORTED');
    launches += 1;
    return { exitCode: 0 };
  };
  const outcome = await wrapKernel({ project: '/srv/p', policy: POLICY, argv: ['/usr/bin/true'], runId: RUN_ID, tty: true, receipts, runKernel: unableBackend });
  assert.equal(launches, 0);
  assert.deepEqual(events, []);
  assert.equal(outcome.refused.code, 'KERNEL_TTY_UNSUPPORTED');
  assert.equal(outcome.exitCode, EXIT.SETUP_FAILED);
  assert.equal(outcome.kernel, null);
});
test('SESSION-6: with the terminal disabled, no interactive session is activated and no stdin source is handed to the backend', async () => {
  for (const extra of [{}, { tty: false }]) {
    const { events, receipts } = recorder();
    let seen = null;
    const outcome = await wrapKernel({ project: '/srv/p', policy: POLICY, argv: ['/usr/bin/true'], runId: RUN_ID, receipts, stdin: 'data', input: 'data', ...extra,
      runKernel: async request => { seen = request; return { exitCode: 0 }; } });
    assert.ok(seen, JSON.stringify(extra));
    assert.notEqual(seen.tty, true);
    assert.equal(seen.stdin, undefined);
    assert.equal(seen.input, undefined);
    assert.equal(outcome.refused, null);
    assert.equal(outcome.exitCode, 0);
    assert.deepEqual(events, []);
  }
});
test('SESSION-7: a backend that refuses before launch leaves no launch receipt and no exit receipt, and reports the backend code', async () => {
  for (const code of ['KERNEL_BACKEND_UNSUPPORTED', 'KERNEL_BACKEND_UNAVAILABLE', 'KERNEL_PLATFORM_UNSUPPORTED']) {
    const { events, receipts } = recorder();
    const outcome = await wrapKernel({ project: '/srv/p', policy: POLICY, argv: ['/usr/bin/true'], runId: RUN_ID, receipts,
      runKernel: async () => refuse(code) });
    assert.deepEqual(events, [], code);
    assert.equal(outcome.refused.code, code);
    assert.equal(outcome.exitCode, EXIT.SETUP_FAILED);
    assert.equal(outcome.kernel, null);
  }
});
test('SESSION-8: a normal run records one launch then one exit, in that order, for the same run id', async () => {
  const { events, receipts } = recorder();
  const outcome = await wrapKernel({ project: '/srv/p', policy: POLICY, argv: ['/usr/bin/true'], runId: RUN_ID, receipts,
    runKernel: async request => { await request.onLaunchReport(summary); return { exitCode: 0, kernel: summary }; } });
  assert.deepEqual(events, [['launch', RUN_ID], ['exit', RUN_ID, 0, undefined]]);
  assert.equal(outcome.exitCode, 0);
  assert.equal(outcome.refused, null);
});
test('SESSION-9: a stop request is reported as a stop with exit 137 and still closes the launch with an exit receipt', async () => {
  const { events, receipts } = recorder();
  const controller = new AbortController();
  const outcome = await wrapKernel({ project: '/srv/p', policy: POLICY, argv: ['/usr/bin/true'], runId: RUN_ID, receipts, signal: controller.signal,
    runKernel: async request => {
      await request.onLaunchReport(summary);
      controller.abort();
      assert.equal(request.signal, controller.signal);
      return { exitCode: 143, signal: 'SIGTERM', stopped: 'host-request', kernel: summary };
    } });
  assert.equal(outcome.exitCode, EXIT.KILLED);
  assert.equal(outcome.stopped, 'host-request');
  assert.deepEqual(events.map(entry => entry[0]), ['launch', 'exit']);
  assert.equal(events[1][3], 'host-request');
});
test('SESSION-10: a run that fails after launch still gets an exit receipt marked abnormal', async () => {
  const { events, receipts } = recorder();
  const outcome = await wrapKernel({ project: '/srv/p', policy: POLICY, argv: ['/usr/bin/true'], runId: RUN_ID, receipts,
    runKernel: async request => { await request.onLaunchReport(summary); refuse('KERNEL_LAUNCH_FAILED'); } });
  assert.deepEqual(events, [['launch', RUN_ID], ['exit', RUN_ID, null, 'abnormal-exit']]);
  assert.equal(outcome.exitCode, EXIT.SETUP_FAILED);
});
test('SESSION-11: no run is left without a deadline: the timeout is passed on, bounded and never unbounded', async () => {
  const { receipts } = recorder();
  let seen = null;
  await wrapKernel({ project: '/srv/p', policy: POLICY, argv: ['/usr/bin/true'], runId: RUN_ID, receipts,
    runKernel: async request => { seen = request.timeoutMs; return { exitCode: 0 }; } });
  assert.equal(seen, 30000);
  for (const timeoutMs of [0, -1, 300001, 1.5, Infinity]) {
    let called = false;
    const outcome = await wrapKernel({ project: '/srv/p', policy: POLICY, argv: ['/usr/bin/true'], runId: RUN_ID, receipts, timeoutMs,
      runKernel: async () => { called = true; return { exitCode: 0 }; } });
    assert.equal(called, false, String(timeoutMs));
    assert.equal(outcome.refused.code, 'KERNEL_BUDGET_UNSUPPORTED');
  }
});
test('SESSION-12: a policy that is not in enforce mode is refused before any launch', async () => {
  const { events, receipts } = recorder();
  let called = false;
  const outcome = await wrapKernel({ project: '/srv/p', policy: { mode: 'observe' }, argv: ['/usr/bin/true'], runId: RUN_ID, receipts,
    runKernel: async () => { called = true; return { exitCode: 0 }; } });
  assert.equal(called, false);
  assert.deepEqual(events, []);
  assert.equal(outcome.refused.code, 'KERNEL_POLICY_NOT_ENFORCED');
});
// Remaining terminal wiring (not asserted here, so these tests do not freeze it):
//  1. kernel-wrap.cjs refuses tty:true up front and does not pass a tty option to runKernel; it must forward it, and
//     accept a stdin source, only once the container tier is the selected backend.
//  2. wrapKernel has no stdin source or terminal resize relay; the command-line entry needs a way to request a session.
//  3. The native and WSL2 backends refuse a terminal and start with stdin closed; only the container argv can attach one.
//  4. Terminal hang-up or interrupt needs to be routed to the abort signal (to be confirmed when the entry is wired).
// Replace this TODO with live cases once that wiring exists and a real runtime is available to the qualification suite.
test.todo('session: an interactive agent session inside the kernel boundary');

test('the pipe-only supervisor refuses a terminal request before backend selection', async () => {
  const { runKernel } = require('../packages/cli/lib/kernel.cjs');
  const request = tty => ({ tty, get backend() { throw new Error('unexpected backend selection'); } });
  await assert.rejects(runKernel(request(true)), { code: 'KERNEL_TTY_UNSUPPORTED' });
  for (const tty of ['true', null, 1]) {
    await assert.rejects(runKernel(request(tty)), { code: 'KERNEL_ARGUMENTS_INVALID' });
  }
});
