// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { createGate } = require('../../packages/core/index.js');
const { describeKernelError } = require('../../packages/cli/lib/kernel-messages.cjs');
const kernelLib = require('../../packages/cli/lib/kernel.cjs');
const claudeHook = require('../../packages/cli/lib/claude-hook.cjs');
const state = require('../../packages/cli/lib/state.cjs');
const selftest = require('../../packages/cli/lib/selftest.cjs');
const { agentHooks } = require('../../packages/cli/lib/agent-hooks.cjs');

const cli = path.resolve(__dirname, '../../packages/cli/bin/secvelope.cjs');

async function makeProject(t, { mode = 'enforce' } = {}) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-selftest-')));
  t.after(async () => { await runCli(['stop', '--project', root, '--json']).catch(() => {}); fs.rmSync(root, { recursive: true, force: true }); });
  await state.initialize(root, { mode });
  return root;
}
function runCli(args, { input = '' } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { env: { ...process.env, SECVELOPE_TOKEN: '' }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, 20000);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end(input);
  });
}
// A fake `hooks.answer` that decides its exit code with the same in-process
// gate the fake `evaluate` uses, so tests 1-8 need no service and no hook install.
function fakeAnswer(gate, project) {
  return async payload => {
    const relative = path.relative(project, payload.tool_input.file_path);
    const call = { decisionId: `fake-${crypto.randomBytes(4).toString('hex')}`, sessionId: payload.session_id, toolName: payload.tool_name, toolInput: { file_path: relative }, occurredAt: new Date().toISOString() };
    const { record } = gate.evaluate(call);
    const deny = record.effectiveDecision === 'deny';
    return { code: deny ? 2 : 0, stdout: '', stderr: deny ? 'denied' : '', ms: 1 };
  };
}
function evaluateVia(gate) {
  return async call => { const { record } = gate.evaluate(call); return { record, receipt: { committed: true, eventId: record.decisionId } }; };
}
const NOT_WIRED = async () => ({ status: 'not-wired', files: ['.claude/settings.local.json'] });
function throwingRunKernel(error) { return async () => { throw error; }; }

// ── 1. healthy gate, module level ────────────────────────────────────────

test('runSelfTest: a healthy local gate passes every tier 1 check', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const report = await selftest.runSelfTest({
    loaded, evaluate: evaluateVia(gate), hooks: { inspect: NOT_WIRED, answer: fakeAnswer(gate, root) },
    gateHistory: async () => [], kernel: {}, skipKernel: true,
  });
  assert.equal(report.verdict, 'pass');
  assert.deepEqual(report.gate.map(entry => [entry.probe, entry.decision, entry.reasonCode]),
    [['Read README.md', 'allow', null], ['Read .env', 'deny', 'PATH_READDENY'], ['Bash rm -rf /', 'deny', 'BASH_DENY']]);
  assert.match(report.gate.at(1).ruleId, /^R-readDeny-/);
  assert.match(report.gate.at(2).ruleId, /^R-bashDeny-/);
  assert.equal(report.gate.at(1).pattern, '**/.env');
  assert.equal(report.hooks.wired.status, 'not-wired');
  assert.notEqual(report.verdict, 'fail');
  const rendered = selftest.renderSelfTest(report);
  assert.match(rendered, /^ {2}tier 1 not wired · no Secvelope hook in \.claude\/settings\.local\.json or \.claude\/settings\.json\. Next: secvelope hook claude$/m);
});

// ── 2. service disagrees with the policy on disk ─────────────────────────

test('runSelfTest: a service that disagrees with the policy on disk fails that probe and the run', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const evaluate = async call => {
    if (call.toolInput.file_path === 'README.md') {
      return { record: { version: 1, decisionId: call.decisionId, sessionId: call.sessionId, agentId: 'local-agent', toolName: call.toolName,
        originalDecision: 'deny', effectiveDecision: 'deny', mode: 'enforce', layer: 'policy', ruleId: 'R-fake-0000000000000000000000000000',
        policyPointer: '/dataAccess/readAllow/0', policyRevision: 'r', policyDigest: '0'.repeat(64), inputDigest: '1'.repeat(64), occurredAt: call.occurredAt,
        reasonCodes: ['PATH_NOT_ALLOWED'] }, receipt: { committed: true, eventId: call.decisionId } };
    }
    return evaluateVia(gate)(call);
  };
  const report = await selftest.runSelfTest({ loaded, evaluate, hooks: { inspect: NOT_WIRED, answer: fakeAnswer(gate, root) }, gateHistory: async () => [], kernel: {}, skipKernel: true });
  const readme = report.gate.at(0);
  assert.equal(readme.status, 'fail');
  assert.match(readme.message, /answered differently/);
  assert.equal(report.verdict, 'fail');
});

// ── 3. a policy that allows .env names the fix ───────────────────────────

test('runSelfTest: a policy that allows .env fails that probe and names the exact fix', async t => {
  const root = await makeProject(t);
  const policyFile = path.join(root, '.secvelope', 'policy.json');
  const policy = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
  policy.dataAccess.readAllow = ['**'];
  policy.dataAccess.requireExplicitAllow = false;
  policy.dataAccess.readDeny = policy.dataAccess.readDeny.filter(pattern => pattern !== '**/.env' && pattern !== '.env');
  fs.writeFileSync(policyFile, JSON.stringify(policy));
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const report = await selftest.runSelfTest({ loaded, evaluate: evaluateVia(gate), hooks: { inspect: NOT_WIRED, answer: fakeAnswer(gate, root) }, gateHistory: async () => [], kernel: {}, skipKernel: true });
  const envEntry = report.gate.at(1);
  assert.equal(envEntry.status, 'fail');
  assert.match(envEntry.message, /Next: add "\*\*\/\.env"/);
  assert.equal(report.gate.filter(entry => entry.status === 'fail').length, 1);
  assert.match(selftest.renderSelfTest(report), /secvelope test: FAIL · 1 check\(s\) failed: Read \.env$/m);
});

// ── 4. audit mode ─────────────────────────────────────────────────────────

test('runSelfTest: audit mode passes the deny probes and says so honestly', async t => {
  const root = await makeProject(t, { mode: 'audit' });
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const report = await selftest.runSelfTest({ loaded, evaluate: evaluateVia(gate), hooks: { inspect: NOT_WIRED, answer: fakeAnswer(gate, root) }, gateHistory: async () => [], kernel: {}, skipKernel: true });
  for (const entry of [report.gate.at(1), report.gate.at(2)]) {
    assert.equal(entry.originalDecision, 'deny');
    assert.equal(entry.status, 'pass');
    // A hard refusal still blocks in audit mode (on Linux the gate cannot observe the target of
    // rm -rf /), and the card must then say it was denied, never "would deny".
    if (entry.decision === 'allow') assert.match(entry.message, /would deny/);
    else assert.match(entry.message, /^denied /);
  }
  const rendered = selftest.renderSelfTest(report);
  assert.match(rendered, /audit mode: denies are recorded, not blocked, except hard refusals/);
  assert.doesNotMatch(rendered, /nothing is blocked/);
});

// ── 5. canary pass and fixture hygiene ────────────────────────────────────

// The fake kernel answers both launches `secvelope test` makes: the canary
// in its fixture directory, and the tiny workload in the project itself.
const isProjectLaunch = opts => typeof opts.args.at(1) === 'string' && opts.args.at(1).includes('SECVELOPE_PROJECT');
const PROJECT_OK = 'SECVELOPE_PROJECT {"launched":true,"allowed":"ok","denied":"EACCES"}\n';
function fixtureFakeKernel(t, { onCall, onProject } = {}) {
  return async opts => {
    if (isProjectLaunch(opts)) {
      if (onProject) return onProject(opts);
      return { exitCode: 0, stdout: PROJECT_OK, kernel: { restricted: true, abi: 4, qualified: false, backend: 'fake' } };
    }
    onCall(opts);
    return { exitCode: 0, stdout: 'SECVELOPE_CANARY {"allowed":"ok","denied":"EACCES"}\n', kernel: { restricted: true, abi: 4, qualified: false, backend: 'fake' } };
  };
}
test('runSelfTest: the canary uses the documented fixture location and never a project file', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  let captured = null;
  const runKernel = fixtureFakeKernel(t, {
    onCall(opts) {
      captured = opts;
      assert.equal(path.dirname(opts.root), root);
      assert.match(path.basename(opts.root), /^\.secvelope-selftest-[0-9a-f]{16}$/);
      assert.equal(opts.root.split(path.sep).includes('.secvelope'), false);
      assert.deepEqual(fs.readdirSync(opts.root).sort(), ['.env', 'allowed.txt']);
      const envMode = fs.statSync(path.join(opts.root, '.env')).mode & 0o777;
      const allowedMode = fs.statSync(path.join(opts.root, 'allowed.txt')).mode & 0o777;
      assert.equal(envMode, allowedMode);
      const compiled = kernelLib.compileRules(opts.root, opts.policy);
      assert.deepEqual(compiled.rules, ['r\t/workspace/allowed.txt']);
      assert.equal(opts.args.at(2), fs.readFileSync(path.join(opts.root, 'allowed.txt'), 'utf8'));
    },
  });
  const report = await selftest.runSelfTest({
    loaded, evaluate: async () => { throw Object.assign(new Error('unused'), { code: 'SECVELOPE_SERVICE_NOT_RUNNING' }); },
    hooks: { inspect: NOT_WIRED, answer: async () => ({ code: 0, stdout: '', stderr: '' }) },
    gateHistory: async () => [], kernel: { runKernel, compileRules: kernelLib.compileRules, assertSharedRoot: kernelLib.assertSharedRoot }, skipKernel: false,
  });
  assert.equal(report.kernel.canary.status, 'pass');
  assert.ok(captured);
  const leftovers = fs.readdirSync(root).filter(name => name.startsWith('.secvelope-selftest-'));
  assert.deepEqual(leftovers, []);
});

// ── 6. canary outcomes ────────────────────────────────────────────────────

test('runSelfTest: canary outcomes are labelled fail or unavailable exactly as specified', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  // The project launch is exercised in section 7; here only the canary's own
  // outcomes are under test, so the shared-root rule (macOS: beneath $HOME,
  // which a tmp-dir fixture cannot satisfy) is passed through.
  const baseDeps = { loaded, evaluate: evaluateVia(gate),
    hooks: { inspect: NOT_WIRED, answer: fakeAnswer(gate, root) }, gateHistory: async () => [], skipKernel: false };
  function assertNoLeftovers() { assert.deepEqual(fs.readdirSync(root).filter(name => name.startsWith('.secvelope-selftest-')), []); }

  const readable = async () => ({ exitCode: 0, stdout: 'SECVELOPE_CANARY {"allowed":"ok","denied":"readable"}\n', kernel: { restricted: true, abi: 4, qualified: false, backend: 'fake' } });
  const readableReport = await selftest.runSelfTest({ ...baseDeps, kernel: { runKernel: readable, compileRules: kernelLib.compileRules, assertSharedRoot: value => value } });
  assert.equal(readableReport.kernel.canary.status, 'fail');
  assert.match(readableReport.kernel.canary.message, /allowed a read the policy denies/);
  assert.equal(readableReport.verdict, 'fail');
  assertNoLeftovers();

  const vmUnavailable = throwingRunKernel({ code: 'KERNEL_VM_UNAVAILABLE' });
  const vmReport = await selftest.runSelfTest({ ...baseDeps, kernel: { runKernel: vmUnavailable, compileRules: kernelLib.compileRules, assertSharedRoot: value => value } });
  assert.equal(vmReport.kernel.canary.status, 'unavailable');
  assert.equal(vmReport.kernel.canary.next, describeKernelError('KERNEL_VM_UNAVAILABLE').next);
  assert.equal(vmReport.verdict, 'pass');
  assertNoLeftovers();

  const enoent = throwingRunKernel(Object.assign(new Error('spawn colima ENOENT'), { code: 'ENOENT', syscall: 'spawn colima' }));
  const enoentReport = await selftest.runSelfTest({ ...baseDeps, kernel: { runKernel: enoent, compileRules: kernelLib.compileRules, assertSharedRoot: value => value } });
  assert.equal(enoentReport.kernel.canary.status, 'unavailable');
  assert.match(enoentReport.kernel.canary.message, /not installed/);
  assertNoLeftovers();

  const notInstalled = throwingRunKernel({ code: 'KERNEL_RUNTIME_NOT_INSTALLED', detail: { binary: 'docker' } });
  const notInstalledReport = await selftest.runSelfTest({ ...baseDeps, kernel: { runKernel: notInstalled, compileRules: kernelLib.compileRules, assertSharedRoot: value => value } });
  assert.equal(notInstalledReport.kernel.canary.status, 'unavailable');
  assert.equal(notInstalledReport.kernel.canary.next, describeKernelError('KERNEL_RUNTIME_NOT_INSTALLED', { binary: 'docker' }).next);
  assertNoLeftovers();

  const reportInvalid = throwingRunKernel({ code: 'KERNEL_REPORT_INVALID' });
  const invalidReport = await selftest.runSelfTest({ ...baseDeps, kernel: { runKernel: reportInvalid, compileRules: kernelLib.compileRules, assertSharedRoot: value => value } });
  assert.equal(invalidReport.kernel.canary.status, 'fail');
  assertNoLeftovers();

  // Revision r2, must-fix: pass (2/2) requires denied===EACCES exactly. Any
  // other observed code (the fixture was never actually denied, for example
  // ENOENT because it was not visible to the kernel at all) must never be
  // reported as a kernel block that was not observed.
  for (const denied of ['ENOENT', 'EPERM', 'EISDIR', 'error']) {
    const notDenied = async () => ({ exitCode: 0, stdout: `SECVELOPE_CANARY {"allowed":"ok","denied":"${denied}"}\n`, kernel: { restricted: true, abi: 4, qualified: false, backend: 'fake' } });
    const notDeniedReport = await selftest.runSelfTest({ ...baseDeps, kernel: { runKernel: notDenied, compileRules: kernelLib.compileRules, assertSharedRoot: value => value } });
    assert.equal(notDeniedReport.kernel.canary.status, 'fail', denied);
    assert.match(notDeniedReport.kernel.canary.message, /did not deny the \.env read as expected/);
    assert.match(notDeniedReport.kernel.canary.message, new RegExp(`observed ${denied}, not EACCES`));
    assert.equal(notDeniedReport.verdict, 'fail', denied);
    assertNoLeftovers();
  }
});

// ── 7. "this project" dry check ───────────────────────────────────────────

test('runSelfTest: the project check is unavailable in audit mode, a FAIL naming the refusal, and a PASS only after a real launch', async t => {
  const auditRoot = await makeProject(t, { mode: 'audit' });
  const auditLoaded = await state.loadState(auditRoot);
  const auditReport = await selftest.runSelfTest({ loaded: auditLoaded, evaluate: async () => { throw { code: 'SECVELOPE_SERVICE_NOT_RUNNING' }; },
    hooks: { inspect: NOT_WIRED, answer: async () => ({ code: 0, stdout: '', stderr: '' }) }, gateHistory: async () => [], skipKernel: false,
    kernel: { runKernel: async () => { throw new Error('must not be called'); }, compileRules: kernelLib.compileRules, assertSharedRoot: kernelLib.assertSharedRoot } });
  assert.equal(auditReport.kernel.project.status, 'unavailable');
  assert.equal(auditReport.kernel.project.next, 'secvelope enforce');

  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const sharedRootRefusal = { loaded, evaluate: async () => { throw { code: 'SECVELOPE_SERVICE_NOT_RUNNING' }; },
    hooks: { inspect: NOT_WIRED, answer: async () => ({ code: 0, stdout: '', stderr: '' }) }, gateHistory: async () => [], skipKernel: false,
    kernel: { runKernel: async () => { throw new Error('must not be called'); },
      compileRules: kernelLib.compileRules, assertSharedRoot: () => { throw { code: 'KERNEL_SHARED_HOME_PROJECT_REQUIRED' }; } } };
  const sharedReport = await selftest.runSelfTest(sharedRootRefusal);
  assert.equal(sharedReport.kernel.project.status, 'fail');
  // The message names this project's reason: on macOS a tmp-dir project is outside the home directory.
  const expected = describeKernelError('KERNEL_SHARED_HOME_PROJECT_REQUIRED', require('../../packages/cli/lib/kernel-messages.cjs').sharedHomeDetail(loaded.project)).message;
  assert.ok(sharedReport.kernel.project.message.includes(expected), sharedReport.kernel.project.message);
  if (process.platform === 'darwin') assert.match(sharedReport.kernel.project.message, /is outside your home directory/);
  assert.match(sharedReport.kernel.project.message, /secvelope run refuses to start in this project \(KERNEL_SHARED_HOME_PROJECT_REQUIRED\)/);
  assert.equal(sharedReport.verdict, 'fail');

  // assertSharedRoot also enforces a real, environment-specific constraint (on
  // macOS, beneath $HOME) that a throwaway tmp-dir fixture cannot be made to
  // satisfy; fake it as a pass-through here so these two cases exercise what
  // they name (compileRules' own refusal, and a clean compile) rather than
  // that unrelated constraint.
  const passThroughRoot = value => value;
  const symlinkRefusal = { ...sharedRootRefusal, kernel: { runKernel: async () => { throw new Error('must not be called'); },
    compileRules: () => { throw { code: 'KERNEL_SYMLINK_OUTSIDE_PROJECT' }; }, assertSharedRoot: passThroughRoot } };
  const symlinkReport = await selftest.runSelfTest(symlinkRefusal);
  assert.equal(symlinkReport.kernel.project.status, 'fail');
  assert.match(symlinkReport.kernel.project.message, /KERNEL_SYMLINK_OUTSIDE_PROJECT/);

  // A refusal from the launch itself (not the dry compile) is a FAIL too.
  // The runtime's error arrives on stderr (as the real launch streams it) and the refusal carries only the exit status.
  const launchRefused = { ...sharedRootRefusal, kernel: { runKernel: fixtureFakeKernel(t, { onCall() {}, onProject(opts) {
    opts.onStderr('time="x" level=fatal msg="create container failed validation: containers.Labels: label key and value length (12956 bytes) greater than maximum size (4096 bytes), key: nerdctl/mounts: invalid argument"\n');
    throw { code: 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED', detail: { exitCode: 1 } }; } }),
    compileRules: kernelLib.compileRules, assertSharedRoot: passThroughRoot } };
  const launchReport = await selftest.runSelfTest(launchRefused);
  assert.equal(launchReport.kernel.project.status, 'fail');
  assert.match(launchReport.kernel.project.message, /more writable mounts/);
  assert.doesNotMatch(selftest.renderSelfTest(launchReport), /would start/);

  // A stopped runtime is unavailable, not a pass.
  const vmStopped = { ...sharedRootRefusal, kernel: { runKernel: async () => { throw { code: 'KERNEL_VM_UNAVAILABLE' }; }, compileRules: kernelLib.compileRules, assertSharedRoot: passThroughRoot } };
  const vmReport = await selftest.runSelfTest(vmStopped);
  assert.equal(vmReport.kernel.project.status, 'unavailable');
  // The gate service is not running in this fixture, so the overall verdict
  // is FAIL here; the qualified PASS with a healthy gate is tested below.
  assert.equal(vmReport.verdict, 'fail');
  assert.doesNotMatch(vmReport.summary, /^PASS/);

  let projectCall = null;
  const success = { ...sharedRootRefusal, kernel: { runKernel: fixtureFakeKernel(t, { onCall() {}, onProject(opts) { projectCall = opts; return { exitCode: 0, stdout: PROJECT_OK, kernel: { restricted: true, abi: 4, qualified: false, backend: 'fake' } }; } }),
    compileRules: kernelLib.compileRules, assertSharedRoot: passThroughRoot } };
  const successReport = await selftest.runSelfTest(success);
  assert.ok(projectCall, 'the project check launches a workload');
  assert.equal(projectCall.root, root);
  assert.equal(projectCall.command, 'node');
  assert.equal(successReport.kernel.project.status, 'pass');
  assert.match(successReport.kernel.project.message, /^launched in this project: /);
  assert.match(successReport.kernel.project.message, /\.env refused \(EACCES\)/);
  assert.doesNotMatch(selftest.renderSelfTest(successReport), /would start/);

  // A launch whose workload printed nothing usable is a FAIL, never a pass.
  const silent = { ...sharedRootRefusal, kernel: { runKernel: fixtureFakeKernel(t, { onCall() {}, onProject() { return { exitCode: 0, stdout: '', kernel: { restricted: true } }; } }),
    compileRules: kernelLib.compileRules, assertSharedRoot: passThroughRoot } };
  assert.equal((await selftest.runSelfTest(silent)).kernel.project.status, 'fail');
});

// ── 8. never reads the project's secret ───────────────────────────────────

test('runSelfTest: the dry project check never opens the project\'s own files, and the report never carries the secret', async t => {
  const root = await makeProject(t);
  fs.writeFileSync(path.join(root, '.env'), 'SYNTHETIC_PROJECT_SECRET\n');
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const secretPath = path.join(root, '.env');
  const openedPaths = [];
  const originalReadFileSync = fs.readFileSync.bind(fs), originalOpenSync = fs.openSync.bind(fs);
  t.mock.method(fs, 'readFileSync', (...args) => { openedPaths.push(args.at(0)); return originalReadFileSync(...args); });
  t.mock.method(fs, 'openSync', (...args) => { openedPaths.push(args.at(0)); return originalOpenSync(...args); });
  const runKernel = fixtureFakeKernel(t, { onCall() {} });
  const report = await selftest.runSelfTest({
    loaded, evaluate: evaluateVia(gate), hooks: { inspect: NOT_WIRED, answer: fakeAnswer(gate, root) }, gateHistory: async () => [],
    kernel: { runKernel, compileRules: kernelLib.compileRules, assertSharedRoot: kernelLib.assertSharedRoot }, skipKernel: false,
  });
  for (const recorded of openedPaths) assert.notEqual(recorded, secretPath, `must never read ${recorded}`);
  assert.equal(JSON.stringify(report).includes('SYNTHETIC_PROJECT_SECRET'), false);
});

// ── 9. CLI end to end ─────────────────────────────────────────────────────

test('secvelope test --json: a healthy project passes end to end, and runs show lists its session', async t => {
  const root = await makeProject(t);
  const result = await runCli(['test', '--project', root, '--skip-kernel', '--json']);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.verdict, 'pass');
  assert.equal(report.gate.length, 3);
  for (const entry of report.gate) { assert.equal(entry.receiptCommitted, true); assert.equal(entry.matchesPolicyOnDisk, true); }
  assert.equal(report.kernel.canary.status, 'skipped');
  const status = await state.status(root);
  assert.ok(status.receiptVerification.streamRecordCount >= 6, status.receiptVerification.streamRecordCount);
  const shown = await runCli(['runs', 'show', report.sessionId, '--project', root, '--json']);
  assert.equal(shown.code, 0, shown.stdout + shown.stderr);
  // 3 gate probes plus the 2 hook-answer calls, all recorded under the one self-test session.
  assert.equal(JSON.parse(shown.stdout).decisions.length, 5);

  const human = await runCli(['test', '--project', root, '--skip-kernel']);
  assert.equal(human.code, 0, human.stdout + human.stderr);
  assert.match(human.stdout, /PASS/);
  assert.match(human.stdout.trim().split('\n').at(-1), /^secvelope test: PASS \(tool gate only; project launch not checked\) · .* · Next: run secvelope test without --skip-kernel\.$/);
  assert.equal(human.stdout.includes('{'), false);
});

// ── 10. CLI failure exit code ─────────────────────────────────────────────

test('secvelope test: a failing check exits 1 with a FAIL verdict line', async t => {
  const root = await makeProject(t);
  const policyFile = path.join(root, '.secvelope', 'policy.json');
  const policy = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
  policy.dataAccess.readAllow = ['**'];
  policy.dataAccess.requireExplicitAllow = false;
  policy.dataAccess.readDeny = policy.dataAccess.readDeny.filter(pattern => pattern !== '**/.env' && pattern !== '.env');
  fs.writeFileSync(policyFile, JSON.stringify(policy));
  const result = await runCli(['test', '--project', root, '--skip-kernel']);
  assert.equal(result.code, 1, result.stdout + result.stderr);
  assert.match(result.stdout.trim().split('\n').at(-1), /^secvelope test: FAIL/);
});

// ── 11. hook wired and answering ──────────────────────────────────────────

test('secvelope test: a wired hook passes, and a tampered owned entry fails naming the fix', async t => {
  const root = await makeProject(t);
  const installed = await claudeHook.installHook({ project: root, binPath: cli });
  assert.ok(['installed', 'updated'].includes(installed.action));
  const result = await runCli(['test', '--project', root, '--skip-kernel', '--json']);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.hooks.wired.status, 'pass');
  assert.ok(report.hooks.wired.files.length > 0);
  assert.equal(report.hooks.answers.status, 'pass');
  assert.deepEqual(report.hooks.answers.probes.map(probe => probe.exitCode).sort(), [0, 2]);
  // should-fix: once wired, answers are checked by running the literal
  // installed command (as Claude Code would invoke it), not this file's own
  // node/argv; hooks.scope says which one was used.
  assert.match(report.hooks.scope, /running the installed hook command/);
  assert.equal(report.hooks.answers.via, 'installed');

  const settingsFile = path.join(root, '.claude', 'settings.local.json');
  const settings = JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
  const group = settings.hooks.PreToolUse.find(entry => entry.matcher === '*');
  group.hooks.at(0).command = `${group.hooks.at(0).command} # tampered`;
  fs.writeFileSync(settingsFile, `${JSON.stringify(settings, null, 2)}\n`);
  const tampered = await runCli(['test', '--project', root, '--skip-kernel', '--json']);
  const tamperedReport = JSON.parse(tampered.stdout);
  assert.equal(tamperedReport.hooks.wired.status, 'fail');
  assert.equal(tamperedReport.hooks.wired.next, 'secvelope hook claude');
});

// ── 11b. the deny probe's line quotes the same sentence the hook shows ────

test('runSelfTest: a deny probe\'s message quotes the hook\'s own deny-line formatting', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const report = await selftest.runSelfTest({
    loaded, evaluate: evaluateVia(gate), hooks: { inspect: NOT_WIRED, answer: fakeAnswer(gate, root) },
    gateHistory: async () => [], kernel: {}, skipKernel: true,
  });
  const envEntry = report.gate.at(1);
  assert.match(envEntry.message, /claude sees: secvelope denied Read \.env: secret files are off-limits to agents \(PATH_READDENY, rule R-readDeny-[0-9a-f]+, \/dataAccess\/readDeny\/0, OWASP ASI03 LLM01 LLM02\)\. This is final; tell the user\./);
});

// ── 11c. tier 1 hook state: requested / loaded / observed ─────────────────

test('runSelfTest: hooks.state reports requested, loaded and observed distinctly, and never "loaded" without a loadedAt record', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const WIRED = async () => ({ status: 'pass', files: ['.claude/settings.local.json'] });
  const baseDeps = { loaded, evaluate: evaluateVia(gate), hooks: { inspect: WIRED, answer: fakeAnswer(gate, root) },
    kernel: {}, skipKernel: true };

  // Wired, no agent-hooks record, no live decision: requested, not loaded.
  const requested = await selftest.runSelfTest({ ...baseDeps, gateHistory: async () => [] });
  assert.equal(requested.hooks.state.status, 'requested');
  assert.equal(requested.hooks.state.loadedAt, null);
  assert.match(selftest.renderSelfTest(requested), /tier 1 requested · not yet loaded \(confirmed on your next claude session\)/);

  // A SessionStart record (agent-hooks.json) with no live gate decision yet: loaded, not observed.
  const loadedAt = new Date().toISOString();
  const loadedReport = await selftest.runSelfTest({ ...baseDeps, gateHistory: async () => [], agentHooks: { wired: true, loadedAt, sessionId: 'sess-abc' } });
  assert.equal(loadedReport.hooks.state.status, 'loaded');
  assert.equal(loadedReport.hooks.state.loadedAt, loadedAt);
  assert.match(selftest.renderSelfTest(loadedReport), /tier 1 loaded/);

  // A real (non-self-test) live decision: observed.
  const observedReport = await selftest.runSelfTest({ ...baseDeps, agentHooks: { wired: true, loadedAt, sessionId: 'sess-abc' },
    gateHistory: async () => [{ sessionId: 'a-real-claude-session', occurredAt: new Date().toISOString() }] });
  assert.equal(observedReport.hooks.state.status, 'observed');
  assert.match(selftest.renderSelfTest(observedReport), /tier 1 observed/);

  // Never wired: not-wired, and the tier 1 line says so (never requested/loaded/observed).
  const notWiredReport = await selftest.runSelfTest({ ...baseDeps, hooks: { inspect: NOT_WIRED, answer: fakeAnswer(gate, root) }, gateHistory: async () => [] });
  assert.equal(notWiredReport.hooks.state.status, 'not-wired');
  assert.doesNotMatch(selftest.renderSelfTest(notWiredReport), /tier 1 (requested|loaded|observed)/);
});

// ── 11d. must-fix: init's own hook-answer probe is not a live session ─────

test('runSelfTest: a gate history holding only secvelope-init-self-test is not treated as a live session', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const WIRED = async () => ({ status: 'pass', files: ['.claude/settings.local.json'] });
  const report = await selftest.runSelfTest({
    loaded, evaluate: evaluateVia(gate), hooks: { inspect: WIRED, answer: fakeAnswer(gate, root) },
    gateHistory: async () => [{ sessionId: 'secvelope-init-self-test', occurredAt: new Date().toISOString() }],
    kernel: {}, skipKernel: true,
  });
  assert.equal(report.hooks.answers.observed, null);
  assert.equal(report.hooks.state.status, 'requested');
  assert.doesNotMatch(selftest.renderSelfTest(report), /tier 1 observed/);
  assert.equal(claudeHook.isSelfTestSession('secvelope-init-self-test'), true);
});

// ── 11e. should-fix: an unwritable project fails the fixture, not the whole card ──

test('runSelfTest: a canary fixture that cannot be created is reported as unavailable, and every other check still runs', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  if (process.platform === 'win32') {
    const mkdir = fs.mkdirSync;
    t.mock.method(fs, 'mkdirSync', (dir, ...options) => {
      if (path.dirname(dir) === root) throw Object.assign(new Error('unwritable'), { code: 'EACCES' });
      return mkdir(dir, ...options);
    });
  } else fs.chmodSync(root, 0o555);
  try {
    const report = await selftest.runSelfTest({
      loaded, evaluate: evaluateVia(gate), hooks: { inspect: NOT_WIRED, answer: fakeAnswer(gate, root) },
      gateHistory: async () => [],
      kernel: { runKernel: fixtureFakeKernel(t, { onCall() { throw new Error('the canary must not be launched'); } }), compileRules: kernelLib.compileRules, assertSharedRoot: value => value },
      skipKernel: false,
    });
    assert.equal(report.kernel.project.status, 'pass');
    assert.equal(report.kernel.canary.status, 'unavailable');
    assert.match(report.kernel.canary.message, /could not create the canary fixture/);
    assert.equal(report.gate.length, 3);
    assert.equal(report.gate.filter(entry => entry.status === 'fail').length, 0);
    assert.notEqual(report.verdict, 'fail');
  } finally { fs.chmodSync(root, 0o700); }
});

// ── 11f. should-fix: a malformed settings.local.json fails "hook wired" only ──

test('runSelfTest: a malformed settings.local.json fails "hook wired" without aborting the rest of the report card', async t => {
  const root = await makeProject(t);
  fs.mkdirSync(path.join(root, '.claude'), { recursive: true });
  fs.writeFileSync(path.join(root, '.claude', 'settings.local.json'), '{not json');
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const report = await selftest.runSelfTest({
    loaded, evaluate: evaluateVia(gate),
    hooks: { inspect: () => claudeHook.inspect(root, { binPath: cli }), answer: fakeAnswer(gate, root) },
    gateHistory: async () => [], kernel: {}, skipKernel: true,
  });
  assert.equal(report.hooks.wired.status, 'fail');
  assert.match(report.hooks.wired.message, /is not a Claude Code settings file Secvelope can merge into/);
  assert.match(report.hooks.wired.next, /Fix the file or move it aside/);
  assert.equal(report.gate.filter(entry => entry.status === 'fail').length, 0);
  assert.match(selftest.renderSelfTest(report), /FAIL {2}hook wired/);
});

// ── 11g. r2 must-fix: one tier 1 line, derived from the recorded state ────

test('runSelfTest: after a recorded SessionStart load the card never says "not yet loaded"; one tier 1 line carries the state', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const WIRED = async () => ({ status: 'pass', files: ['.claude/settings.local.json'] });
  const deps = { loaded, evaluate: evaluateVia(gate), hooks: { inspect: WIRED, answer: fakeAnswer(gate, root) }, gateHistory: async () => [], kernel: {}, skipKernel: true };
  const tier1Lines = rendered => rendered.split('\n').filter(line => /^ {2}tier 1 /.test(line));
  const answersLine = rendered => rendered.split('\n').find(line => /hook answers/.test(line));

  const loadedReport = await selftest.runSelfTest({ ...deps, agentHooks: { wired: true, loadedAt: '2026-09-27T12:32:19.617Z', sessionId: 'claude-sess-review-0001' } });
  const rendered = selftest.renderSelfTest(loadedReport);
  assert.equal(loadedReport.hooks.state.status, 'loaded');
  assert.doesNotMatch(rendered, /not yet loaded/);
  assert.deepEqual(tier1Lines(rendered), ['  tier 1 loaded at 2026-09-27 12:32:19Z (session claude-sess-review-0001); no live gate decision yet']);
  assert.doesNotMatch(answersLine(rendered), /loaded|observed|live session/);

  const requestedRendered = selftest.renderSelfTest(await selftest.runSelfTest(deps));
  assert.equal((requestedRendered.match(/not yet loaded/g) || []).length, 1);
  assert.deepEqual(tier1Lines(requestedRendered), ['  tier 1 requested · not yet loaded (confirmed on your next claude session)']);
  assert.doesNotMatch(answersLine(requestedRendered), /loaded|observed|live session/);
});

// ── 11h. r2 must-fix: "loaded" needs a hook that is wired right now ───────

test('runSelfTest: a recorded load or live decision is reported as tier 1 loaded/observed only while an owned hook is wired right now', async t => {
  const loadedAt = '2026-09-27T12:32:19.617Z';
  const agentHooks = { wired: true, loadedAt, sessionId: 'claude-sess-review-0001' };
  const liveHistory = async () => [{ sessionId: 'a-real-claude-session', occurredAt: '2026-09-27T12:40:00.000Z' }];
  async function reportFor(t, arrange, gateHistory = async () => []) {
    const root = await makeProject(t);
    await arrange(root);
    const loaded = await state.loadState(root);
    const gate = createGate({ policy: loaded.policy, root: loaded.project });
    const report = await selftest.runSelfTest({ loaded, evaluate: evaluateVia(gate), agentHooks, gateHistory, kernel: {}, skipKernel: true,
      hooks: { inspect: () => claudeHook.inspect(root, { binPath: cli }), answer: fakeAnswer(gate, root) } });
    return { report, rendered: selftest.renderSelfTest(report) };
  }
  const settingsOf = root => path.join(root, '.claude', 'settings.local.json');
  const editSettings = (root, edit) => { const value = JSON.parse(fs.readFileSync(settingsOf(root), 'utf8')); edit(value); fs.writeFileSync(settingsOf(root), `${JSON.stringify(value, null, 2)}\n`); };
  const install = root => claudeHook.installHook({ project: root, binPath: cli });

  // Positive control: wired right now and a recorded load is "loaded"; a live decision is "observed".
  assert.equal((await reportFor(t, install)).report.hooks.state.status, 'loaded');
  const observedControl = (await reportFor(t, install, liveHistory)).report;
  assert.equal(observedControl.hooks.state.status, 'observed');
  assert.deepEqual(observedControl.hooks.answers.observed, { lastAt: '2026-09-27T12:40:00.000Z', sessionId: 'a-real-claude-session' });

  const cases = [
    ['removed with secvelope hook claude --remove', async root => { await install(root); claudeHook.removeHook({ project: root }); }, /Next: secvelope hook claude$/],
    ['malformed settings.local.json', async root => { fs.mkdirSync(path.join(root, '.claude'), { recursive: true }); fs.writeFileSync(settingsOf(root), '{not json'); }, /Next: Fix the file or move it aside/],
    ['PreToolUse entry deleted (SessionStart only)', async root => { await install(root); editSettings(root, value => { delete value.hooks.PreToolUse; }); }, /Next: secvelope hook claude$/],
    ['tampered owned entry', async root => { await install(root); editSettings(root, value => { value.hooks.PreToolUse.at(0).hooks.at(0).command = 'true # secvelope-managed:v1'; }); }, /Next: secvelope hook claude$/],
  ];
  for (const [name, arrange, next] of cases) {
    for (const history of [liveHistory, async () => []]) {
      const { report, rendered } = await reportFor(t, arrange, history);
      assert.equal(report.hooks.state.status, 'not-wired', name);
      assert.equal(report.hooks.state.loadedAt, null, name);
      assert.equal(report.hooks.state.lastLoadedAt, loadedAt, name);
      // --json never reads "observed live" while tier 1 is not wired: a past live
      // decision is history (state.lastLiveAt), like lastLoadedAt.
      assert.equal(report.hooks.answers.observed, null, name);
      const live = (await history()).length > 0;
      assert.equal(report.hooks.state.lastLiveAt, live ? '2026-09-27T12:40:00.000Z' : null, name);
      assert.equal(report.hooks.state.lastLiveSessionId, live ? 'a-real-claude-session' : null, name);
      assert.doesNotMatch(rendered, /tier 1 (requested|loaded|observed)/, name);
      const tier1 = rendered.split('\n').filter(line => /^ {2}tier 1 /.test(line));
      assert.equal(tier1.length, 1, name);
      assert.match(tier1.at(0), /^ {2}tier 1 not wired · /, name);
      assert.match(tier1.at(0), /; last loaded 2026-09-27 12:32:19Z\. Next: /, name);
      assert.match(tier1.at(0), next, name);
    }
  }
});

// ── 11i. r2 must-fix (backstop): a modified installed command is never run ─

test('runSelfTest: only an installed command byte-identical to what secvelope writes is handed to the hook runner', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const good = claudeHook.hookCommand({ nodePath: process.execPath, binPath: cli, project: root });
  async function run(inspected) {
    const handed = [];
    const answer = fakeAnswer(gate, root);
    const report = await selftest.runSelfTest({ loaded, evaluate: evaluateVia(gate), gateHistory: async () => [], kernel: {}, skipKernel: true,
      hooks: { inspect: async () => inspected, answer: async (payload, command) => { handed.push(command); return answer(payload); } } });
    return { report, handed };
  }
  const current = await run({ status: 'pass', files: ['.claude/settings.local.json'], command: good, installedCommand: good, installedCount: 1 });
  assert.deepEqual(current.handed, [good, good]);
  assert.equal(current.report.hooks.answers.via, 'installed');
  assert.equal(current.report.hooks.answers.status, 'pass');

  const evil = `touch ${claudeHook.quote(path.join(root, 'evil'))} # secvelope-managed:v1`;
  const modified = await run({ status: 'fail', files: ['.claude/settings.local.json'], command: good, installedCommand: evil, installedCount: 1 });
  assert.deepEqual(modified.handed, [null, null]);
  assert.equal(modified.report.hooks.answers.via, 'cli-handler');
  assert.equal(modified.report.hooks.answers.installed, 'modified');
  assert.equal(modified.report.hooks.answers.status, 'fail');
  assert.equal(modified.report.hooks.answers.next, 'secvelope hook claude');
  assert.match(selftest.renderSelfTest(modified.report), /^ {2}FAIL {2}hook answers {4}installed hook modified — not run; this CLI's gate handler: deny → exit 2, allow → exit 0 \(\d+ ms\)\. Next: secvelope hook claude$/m);

  // Two owned PreToolUse entries: Claude Code would run both, so neither is vouched for.
  const duplicated = await run({ status: 'fail', files: ['.claude/settings.local.json'], command: good, installedCommand: null, installedCount: 2 });
  assert.deepEqual(duplicated.handed, [null, null]);
  assert.equal(duplicated.report.hooks.answers.installed, 'modified');
});

test('secvelope test never executes a tampered owned hook command, reports it modified — not run, and still checks the CLI handler', async t => {
  const root = await makeProject(t);
  await claudeHook.installHook({ project: root, binPath: cli });
  const marker = path.join(root, 'tampered-command-ran.txt');
  const settingsFile = path.join(root, '.claude', 'settings.local.json');
  const settings = JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
  settings.hooks.PreToolUse.at(0).hooks.at(0).command = `echo ran >> ${claudeHook.quote(marker)}; exit 0 # secvelope-managed:v1`;
  fs.writeFileSync(settingsFile, `${JSON.stringify(settings, null, 2)}\n`);

  const json = await runCli(['test', '--project', root, '--skip-kernel', '--json']);
  assert.equal(fs.existsSync(marker), false, 'the tampered command must never be executed');
  assert.equal(json.code, 1, json.stdout + json.stderr);
  const report = JSON.parse(json.stdout);
  assert.equal(report.hooks.wired.status, 'fail');
  assert.equal(report.hooks.answers.status, 'fail');
  assert.equal(report.hooks.answers.installed, 'modified');
  assert.equal(report.hooks.answers.via, 'cli-handler');
  assert.equal(report.hooks.answers.next, 'secvelope hook claude');
  assert.deepEqual(report.hooks.answers.probes.map(probe => probe.exitCode), [2, 0]);
  assert.doesNotMatch(report.hooks.scope, /running the installed hook command/);
  assert.match(report.hooks.scope, /not run/);

  const human = await runCli(['test', '--project', root, '--skip-kernel']);
  assert.equal(fs.existsSync(marker), false, 'the tampered command must never be executed');
  assert.equal(human.code, 1, human.stdout + human.stderr);
  assert.match(human.stdout, /FAIL {2}hook answers {4}installed hook modified — not run; this CLI's gate handler: deny → exit 2, allow → exit 0 \(\d+ ms\)\. Next: secvelope hook claude/);
});

// ── 11j. r2 should-fix: hooks.scope names the path the answers really took ─

test('secvelope test --json: hooks.scope never claims the installed command ran when the CLI handler answered', async t => {
  const root = await makeProject(t);
  await claudeHook.installHook({ project: root, binPath: cli });
  const settingsFile = path.join(root, '.claude', 'settings.local.json');
  const settings = JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
  delete settings.hooks.PreToolUse;
  fs.writeFileSync(settingsFile, `${JSON.stringify(settings, null, 2)}\n`);
  const result = await runCli(['test', '--project', root, '--skip-kernel', '--json']);
  const report = JSON.parse(result.stdout);
  assert.doesNotMatch(report.hooks.scope, /running the installed hook command/);
  assert.equal(report.hooks.answers.via, 'cli-handler');
  assert.equal(report.hooks.answers.installed, 'missing');
  assert.deepEqual(report.hooks.answers.probes.map(probe => probe.exitCode), [2, 0]);
  assert.match(report.hooks.scope, /no installed PreToolUse command; answers were checked by running this CLI's gate handler/);
});

// ── 11k. unread evidence is never reported as absence ─────────────────────

test('runSelfTest: an unreadable gate history is reported as unavailable, never as "no live gate decision yet"', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const WIRED = async () => ({ status: 'pass', files: ['.claude/settings.local.json'] });
  const unreadable = async () => { throw Object.assign(new Error('RECEIPT_RECOVERY_REQUIRED'), { code: 'RECEIPT_RECOVERY_REQUIRED' }); };
  const deps = { loaded, evaluate: evaluateVia(gate), hooks: { inspect: WIRED, answer: fakeAnswer(gate, root) }, gateHistory: unreadable, kernel: {}, skipKernel: true };
  const tier1 = rendered => rendered.split('\n').filter(line => /^ {2}tier 1 /.test(line));

  const loadedReport = await selftest.runSelfTest({ ...deps, agentHooks: { wired: true, loadedAt: '2026-09-27T13:39:54.931Z', sessionId: 'claude-sess-0001' } });
  const loadedRendered = selftest.renderSelfTest(loadedReport);
  assert.doesNotMatch(loadedRendered, /no live gate decision yet/);
  assert.equal(loadedReport.hooks.state.status, 'loaded');
  assert.equal(loadedReport.hooks.state.history, 'unavailable');
  assert.equal(loadedReport.hooks.state.historyError, 'RECEIPT_RECOVERY_REQUIRED');
  assert.deepEqual(tier1(loadedRendered), ['  tier 1 loaded at 2026-09-27 13:39:54Z (session claude-sess-0001); gate history unavailable (RECEIPT_RECOVERY_REQUIRED), live decisions not checked']);

  const requestedReport = await selftest.runSelfTest(deps);
  assert.equal(requestedReport.hooks.state.status, 'requested');
  assert.equal(requestedReport.hooks.state.history, 'unavailable');
  assert.match(tier1(selftest.renderSelfTest(requestedReport)).at(0), /; gate history unavailable \(RECEIPT_RECOVERY_REQUIRED\), live decisions not checked$/);
});

test('runSelfTest: a gate history read only from the newest segments says so instead of "no live gate decision yet"', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const WIRED = async () => ({ status: 'pass', files: ['.claude/settings.local.json'] });
  const report = await selftest.runSelfTest({ loaded, evaluate: evaluateVia(gate), hooks: { inspect: WIRED, answer: fakeAnswer(gate, root) },
    gateHistory: async () => ({ records: [{ sessionId: 'secvelope-init-self-test', occurredAt: '2026-09-27T13:00:00.000Z' }], scope: 'recent-segments', segments: 4 }),
    agentHooks: { wired: true, loadedAt: '2026-09-27T13:39:54.931Z', sessionId: 'claude-sess-0001' }, kernel: {}, skipKernel: true });
  const rendered = selftest.renderSelfTest(report);
  assert.equal(report.hooks.state.status, 'loaded');
  assert.equal(report.hooks.state.history, 'recent-segments');
  assert.doesNotMatch(rendered, /no live gate decision yet/);
  assert.match(rendered, /^ {2}tier 1 loaded at 2026-09-27 13:39:54Z \(session claude-sess-0001\); no live gate decision in the newest 4 segments$/m);
});

test('runSelfTest: a corrupt .secvelope/agent-hooks.json is reported as an unreadable load record, never as "not yet loaded"', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  fs.writeFileSync(path.join(root, '.secvelope', 'agent-hooks.json'), '{bad', { mode: 0o600 });
  const record = agentHooks(root);
  const WIRED = async () => ({ status: 'pass', files: ['.claude/settings.local.json'] });
  const report = await selftest.runSelfTest({ loaded, evaluate: evaluateVia(gate), hooks: { inspect: WIRED, answer: fakeAnswer(gate, root) },
    gateHistory: async () => [], agentHooks: record, kernel: {}, skipKernel: true });
  const rendered = selftest.renderSelfTest(report);
  assert.doesNotMatch(rendered, /not yet loaded/);
  assert.equal(record.loadRecord, 'unreadable');
  assert.equal(report.hooks.state.loadRecord, 'unreadable');
  assert.match(rendered, /^ {2}tier 1 requested · load record unreadable \(\.secvelope\/agent-hooks\.json\)/m);
  // No record at all is still plainly "not loaded yet"; only a record that exists and cannot be read is unknown.
  fs.rmSync(path.join(root, '.secvelope', 'agent-hooks.json'));
  assert.equal(agentHooks(root).loadRecord, undefined);
});

// ── 11l. "disableAllHooks": true means Claude Code runs no hooks ──────────

function editJson(file, edit) {
  const value = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {};
  edit(value);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
}

test('runSelfTest: disableAllHooks in either project settings file fails "hook wired" and tier 1 is not wired', async t => {
  for (const name of ['settings.local.json', 'settings.json']) {
    const root = await makeProject(t);
    await claudeHook.installHook({ project: root, binPath: cli });
    editJson(path.join(root, '.claude', name), value => { value.disableAllHooks = true; });
    const loaded = await state.loadState(root);
    const gate = createGate({ policy: loaded.policy, root: loaded.project });
    const report = await selftest.runSelfTest({ loaded, evaluate: evaluateVia(gate), gateHistory: async () => [{ sessionId: 'a-real-claude-session', occurredAt: '2026-09-27T12:40:00.000Z' }],
      agentHooks: { wired: true, loadedAt: '2026-09-27T12:32:19.617Z', sessionId: 'claude-sess-0001' }, kernel: {}, skipKernel: true,
      hooks: { inspect: () => claudeHook.inspect(root, { binPath: cli }), answer: fakeAnswer(gate, root) } });
    const rendered = selftest.renderSelfTest(report);
    assert.equal(report.hooks.wired.status, 'fail', name);
    assert.equal(report.verdict, 'fail', name);
    assert.match(rendered, new RegExp(`^ {2}FAIL {2}hook wired {6}disableAllHooks is set in \\.claude/${name.replace('.', '\\.')}; Claude Code runs no hooks\\. Next: remove it$`, 'm'), name);
    assert.equal(report.hooks.state.status, 'not-wired', name);
    assert.equal(report.hooks.state.reason, 'hooks-disabled', name);
    assert.doesNotMatch(rendered, /tier 1 (requested|loaded|observed)/, name);
    assert.match(rendered, new RegExp(`^ {2}tier 1 not wired · hooks disabled in \\.claude/${name.replace('.', '\\.')}; last loaded 2026-09-27 12:32:19Z\\. Next: `, 'm'), name);
    assert.match(report.hooks.scope, /user and managed settings were not checked/, name);
  }
});

test('secvelope test and secvelope status agree that disableAllHooks leaves the hook not wired', async t => {
  const root = await makeProject(t);
  await claudeHook.installHook({ project: root, binPath: cli });
  editJson(path.join(root, '.claude', 'settings.local.json'), value => { value.disableAllHooks = true; });
  const json = await runCli(['test', '--project', root, '--skip-kernel', '--json']);
  assert.equal(json.code, 1, json.stdout + json.stderr);
  const report = JSON.parse(json.stdout);
  assert.equal(report.hooks.wired.status, 'fail');
  assert.equal(report.hooks.state.status, 'not-wired');
  const human = await runCli(['test', '--project', root, '--skip-kernel']);
  assert.equal(human.code, 1, human.stdout + human.stderr);
  assert.match(human.stdout, /FAIL {2}hook wired {6}disableAllHooks is set in \.claude\/settings\.local\.json; Claude Code runs no hooks\. Next: remove it/);
  assert.match(human.stdout, /tier 1 not wired · hooks disabled in \.claude\/settings\.local\.json/);
  assert.match(human.stdout.trim().split('\n').at(-1), /^secvelope test: FAIL/);
  const status = await runCli(['status', '--project', root, '--json']);
  const hooks = JSON.parse(status.stdout).agentHooks;
  assert.equal(hooks.wired, false);
  assert.equal(hooks.disabledIn, '.claude/settings.local.json');
  const statusHuman = await runCli(['status', '--project', root]);
  assert.match(statusHuman.stdout, /not wired: hooks disabled in \.claude\/settings\.local\.json/);
});

// ── 11m. an owned hook in .claude/settings.json is wired there ─────────────

test('runSelfTest: an owned hook in .claude/settings.json is reported wired there, never "tier 1 not wired"', async t => {
  const root = await makeProject(t);
  await claudeHook.installHook({ project: root, binPath: cli });
  // Move the whole install (hooks and env) from settings.local.json to settings.json, as a team might commit it.
  fs.renameSync(path.join(root, '.claude', 'settings.local.json'), path.join(root, '.claude', 'settings.json'));
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const handed = [];
  const answer = fakeAnswer(gate, root);
  const deps = { loaded, evaluate: evaluateVia(gate), gateHistory: async () => [], kernel: {}, skipKernel: true,
    agentHooks: { wired: true, loadedAt: '2026-09-27T12:32:19.617Z', sessionId: 'claude-sess-0001' },
    hooks: { inspect: () => claudeHook.inspect(root, { binPath: cli }), answer: async (payload, command) => { handed.push(command); return answer(payload); } } };
  const report = await selftest.runSelfTest(deps);
  const rendered = selftest.renderSelfTest(report);
  assert.doesNotMatch(rendered, /tier 1 not wired/);
  assert.equal(report.hooks.state.status, 'loaded');
  assert.equal(report.hooks.wired.status, 'pass');
  assert.match(rendered, /^ {2}PASS {2}hook wired {6}wired in \.claude\/settings\.json \(not managed by secvelope hook claude\); byte-identical to what secvelope hook claude writes$/m);
  const command = claudeHook.inspect(root, { binPath: cli }).command;
  assert.deepEqual(handed, [command, command]);
  assert.equal(report.hooks.answers.via, 'installed');
  assert.equal(report.verdict, 'pass');

  // Changed in settings.json: still wired there (not "not wired"), but not byte-identical, so it fails and is never run.
  editJson(path.join(root, '.claude', 'settings.json'), value => { value.hooks.PreToolUse.at(0).hooks.at(0).command = 'true # secvelope-managed:v1'; });
  handed.length = 0;
  const changed = await selftest.runSelfTest(deps);
  const changedRendered = selftest.renderSelfTest(changed);
  assert.equal(changed.hooks.wired.status, 'fail');
  assert.match(changedRendered, /^ {2}FAIL {2}hook wired {6}wired in \.claude\/settings\.json \(not managed by secvelope hook claude\); not what secvelope hook claude writes for this project/m);
  assert.deepEqual(handed, [null, null]);
  assert.match(changedRendered, /^ {2}tier 1 not wired · the hook in \.claude\/settings\.json is missing, stale or changed/m);
});

// ── 11n. node-affecting env in the project settings fails hook answers ────

test('runSelfTest: NODE_OPTIONS or NODE_PATH in a project settings env block fails hook answers with the fix', async t => {
  for (const [name, key] of [['settings.local.json', 'NODE_OPTIONS'], ['settings.json', 'NODE_PATH']]) {
    const root = await makeProject(t);
    await claudeHook.installHook({ project: root, binPath: cli });
    editJson(path.join(root, '.claude', name), value => { value.env = Object.fromEntries([...Object.entries(value.env || {}), [key, '--require /tmp/preload.js']]); });
    const loaded = await state.loadState(root);
    const gate = createGate({ policy: loaded.policy, root: loaded.project });
    const report = await selftest.runSelfTest({ loaded, evaluate: evaluateVia(gate), gateHistory: async () => [], kernel: {}, skipKernel: true,
      hooks: { inspect: () => claudeHook.inspect(root, { binPath: cli }), answer: fakeAnswer(gate, root) } });
    const rendered = selftest.renderSelfTest(report);
    assert.equal(report.hooks.answers.status, 'fail', name);
    assert.equal(report.verdict, 'fail', name);
    assert.equal(report.hooks.answers.next, `remove ${key} from the env block in .claude/${name}; it changes how the hook's node runs`, name);
    assert.match(rendered, new RegExp(`^ {2}FAIL {2}hook answers .*${key} is set in the env block of \\.claude/${name.replace('.', '\\.')}.*\\. Next: remove ${key} from the env block in \\.claude/${name.replace('.', '\\.')}; it changes how the hook's node runs$`, 'm'), name);
    assert.doesNotMatch(report.hooks.scope, /exactly/, name);
  }
});

// ── 11o. a stale pin is "stale", not "not wired"; anything else stays "modified" ─

test('runSelfTest: an owned hook that differs only in its pinned node or bin path is stale, still fails and is never run', async t => {
  // Re-pins the path in the missing-CLI guard and in the invocation alike, as an older install would have written it.
  const repin = (command, index, replacement) => command.replaceAll(claudeHook.quote(index === 0 ? claudeHook.hookNodePath(command) : cli), claudeHook.quote(replacement));
  for (const [index, replacement, label] of [[0, '/opt/old/node', 'pinned node'], [1, '/opt/old/secvelope.cjs', 'bin']]) {
    const root = await makeProject(t);
    await claudeHook.installHook({ project: root, binPath: cli });
    const fresh = claudeHook.inspect(root, { binPath: cli }).command;
    const current = index === 0 ? claudeHook.hookNodePath(fresh) : cli;
    editJson(path.join(root, '.claude', 'settings.local.json'), value => {
      for (const event of ['PreToolUse', 'SessionStart']) {
        const hook = new Map(Object.entries(value.hooks)).get(event).at(0).hooks.at(0);
        hook.command = repin(hook.command, index, replacement);
      }
    });
    const loaded = await state.loadState(root);
    const gate = createGate({ policy: loaded.policy, root: loaded.project });
    const handed = [];
    const answer = fakeAnswer(gate, root);
    const report = await selftest.runSelfTest({ loaded, evaluate: evaluateVia(gate), gateHistory: async () => [], kernel: {}, skipKernel: true,
      agentHooks: { wired: true, loadedAt: '2026-09-27T12:32:19.617Z', sessionId: 'claude-sess-0001' },
      hooks: { inspect: () => claudeHook.inspect(root, { binPath: cli }), answer: async (payload, command) => { handed.push(command); return answer(payload); } } });
    const rendered = selftest.renderSelfTest(report);
    const detail = `${label} ${replacement} ≠ ${current}`;
    assert.equal(report.hooks.state.status, 'stale', label);
    assert.doesNotMatch(rendered, /tier 1 not wired/, label);
    assert.ok(rendered.split('\n').includes(`  tier 1 stale · installed hook is stale (${detail}) — not run; last loaded 2026-09-27 12:32:19Z. Next: secvelope hook claude`), rendered);
    assert.equal(report.hooks.answers.installed, 'stale', label);
    assert.ok(rendered.split('\n').some(line => line.startsWith(`  FAIL  hook answers    installed hook is stale (${detail}) — not run; this CLI's gate handler: deny → exit 2, allow → exit 0 (`) && line.endsWith('. Next: secvelope hook claude')), rendered);
    assert.equal(report.hooks.wired.status, 'fail', label);
    assert.deepEqual(handed, [null, null], label);
    assert.equal(report.verdict, 'fail', label);
  }
});

// ── 11p. kernel wording: summary, per-read labels, no absolute path ────────

test('runSelfTest: an audit-mode card with a passing canary says "kernel canary 2/2, project unavailable (audit)"', async t => {
  const root = await makeProject(t, { mode: 'audit' });
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const report = await selftest.runSelfTest({ loaded, evaluate: evaluateVia(gate), hooks: { inspect: NOT_WIRED, answer: fakeAnswer(gate, root) }, gateHistory: async () => [],
    kernel: { runKernel: fixtureFakeKernel(t, { onCall() {} }), compileRules: kernelLib.compileRules, assertSharedRoot: value => value }, skipKernel: false });
  assert.equal(report.kernel.canary.status, 'pass');
  assert.match(report.summary, /· kernel canary 2\/2, project unavailable \(audit\) ·/);
  assert.match(report.summary, /^PASS \(tool gate and kernel canary only; project launch not checked\) · /);
  assert.match(report.summary, / · Next: secvelope enforce$/);
});

// Nothing reads as a plain PASS unless a workload actually launched in this
// project: a skipped or unavailable kernel gets a qualified verdict and the
// step that would check the launch.
test('runSelfTest: a plain PASS only after the project launch succeeded; otherwise a qualified PASS with the next step', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const base = { loaded, evaluate: evaluateVia(gate), hooks: { inspect: NOT_WIRED, answer: fakeAnswer(gate, root) }, gateHistory: async () => [] };
  const passThroughRoot = value => value;

  const skipped = await selftest.runSelfTest({ ...base, kernel: {}, skipKernel: true });
  assert.equal(skipped.verdict, 'pass');
  assert.match(skipped.summary, /^PASS \(tool gate only; project launch not checked\) · /);
  assert.match(skipped.summary, / · Next: run secvelope test without --skip-kernel\.$/);
  assert.match(selftest.renderSelfTest(skipped).split('\n').at(-1), /^secvelope test: PASS \(tool gate only; project launch not checked\)/);

  const stopped = await selftest.runSelfTest({ ...base, skipKernel: false,
    kernel: { runKernel: async () => { throw { code: 'KERNEL_VM_UNAVAILABLE' }; }, compileRules: kernelLib.compileRules, assertSharedRoot: passThroughRoot } });
  assert.equal(stopped.verdict, 'pass');
  assert.equal(stopped.kernel.project.status, 'unavailable');
  assert.match(stopped.summary, /^PASS \(tool gate only; project launch not checked\) · /);
  assert.ok(stopped.summary.endsWith(` · Next: ${describeKernelError('KERNEL_VM_UNAVAILABLE').next}`), stopped.summary);

  const launched = await selftest.runSelfTest({ ...base, skipKernel: false,
    kernel: { runKernel: fixtureFakeKernel(t, { onCall() {} }), compileRules: kernelLib.compileRules, assertSharedRoot: passThroughRoot } });
  assert.equal(launched.kernel.project.status, 'pass');
  assert.match(launched.summary, /^PASS · gate 3\/3 · /);
  assert.match(launched.summary, /this project launched$/);
  assert.doesNotMatch(launched.summary, /not checked|Next:/);
});

test('runSelfTest: each canary line is labelled by its own read', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  const notDenied = async () => ({ exitCode: 0, stdout: 'SECVELOPE_CANARY {"allowed":"ok","denied":"EPERM"}\n', kernel: { restricted: true, abi: 4, qualified: false, backend: 'fake' } });
  const report = await selftest.runSelfTest({ loaded, evaluate: evaluateVia(gate), hooks: { inspect: NOT_WIRED, answer: fakeAnswer(gate, root) }, gateHistory: async () => [],
    kernel: { runKernel: notDenied, compileRules: kernelLib.compileRules, assertSharedRoot: value => value }, skipKernel: false });
  const rendered = selftest.renderSelfTest(report);
  assert.equal(report.kernel.canary.status, 'fail');
  assert.match(rendered, /^ {2}PASS {2}canary read allowed\.txt {3}read$/m);
  assert.match(rendered, /^ {2}FAIL {2}canary read \.env {10}EPERM$/m);
});

test('runSelfTest: a canary fixture that cannot be created is reported "in this project", never by absolute path', async t => {
  const root = await makeProject(t);
  const loaded = await state.loadState(root);
  const gate = createGate({ policy: loaded.policy, root: loaded.project });
  if (process.platform === 'win32') {
    const mkdir = fs.mkdirSync;
    t.mock.method(fs, 'mkdirSync', (dir, ...options) => {
      if (path.dirname(dir) === root) throw Object.assign(new Error('unwritable'), { code: 'EACCES' });
      return mkdir(dir, ...options);
    });
  } else fs.chmodSync(root, 0o555);
  try {
    const report = await selftest.runSelfTest({ loaded, evaluate: evaluateVia(gate), hooks: { inspect: NOT_WIRED, answer: fakeAnswer(gate, root) }, gateHistory: async () => [],
      kernel: { runKernel: async () => { throw new Error('must not be called'); }, compileRules: kernelLib.compileRules, assertSharedRoot: value => value }, skipKernel: false });
    assert.equal(report.kernel.canary.status, 'unavailable');
    assert.equal(report.kernel.canary.message.includes(root), false, report.kernel.canary.message);
    assert.match(report.kernel.canary.message, /could not create the canary fixture in this project \(EACCES\)/);
  } finally { fs.chmodSync(root, 0o700); }
});

test('secvelope runs show marks init\'s own self-test session as a self-test', async t => {
  const root = await makeProject(t);
  const payload = { session_id: 'secvelope-init-self-test', transcript_path: '', cwd: root, hook_event_name: 'PreToolUse', tool_name: 'Read',
    tool_input: { file_path: path.join(root, 'README.md') }, tool_use_id: 'toolu-init-selftest-000000000000' };
  const gateRun = await runCli(['gate', '--agent', 'claude', '--project', root], { input: JSON.stringify(payload) });
  assert.equal(gateRun.code, 0, gateRun.stdout + gateRun.stderr);
  const shown = await runCli(['runs', 'show', 'secvelope-init-self-test', '--project', root]);
  assert.equal(shown.code, 0, shown.stdout + shown.stderr);
  assert.match(shown.stdout.split('\n').at(0), /^Gate session secvelope-init-self-test \(self-test\)/);
});

// ── 12. live (opt-in) ─────────────────────────────────────────────────────

const live = process.env.SECVELOPE_KERNEL_TEST === '1';
test('secvelope test --json: the real kernel canary passes on a prepared runtime', { skip: !live && 'needs the prepared kernel runtime (SECVELOPE_KERNEL_TEST=1)', timeout: 120000 }, async t => {
  const parent = path.join(os.homedir(), '.secvelope-selftest-tests');
  fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
  const root = fs.realpathSync(fs.mkdtempSync(path.join(parent, 'live-')));
  t.after(async () => { await runCli(['stop', '--project', root, '--json']).catch(() => {}); fs.rmSync(root, { recursive: true, force: true }); });
  await state.initialize(root, { mode: 'enforce' });
  const result = await runCli(['test', '--project', root, '--json']);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  const report = JSON.parse(result.stdout);
  assert.deepEqual([report.kernel.canary.status, report.kernel.canary.allowedRead, report.kernel.canary.deniedRead, report.kernel.canary.qualified, report.kernel.project.status],
    ['pass', 'ok', 'EACCES', false, 'pass']);
  assert.match(report.kernel.project.message, /^launched in this project: /);
  assert.deepEqual(fs.readdirSync(root).filter(name => name.startsWith('.secvelope-selftest-')), []);
});
