// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A clock step, a full disk or a dead lock owner must not lock the gate, while a
// live owner, an unsafe file and an owner Secvelope cannot prove gone are still
// refused by name. Every project lives under os.tmpdir(); every service a test
// starts is stopped, and every process it spawns is killed, in t.after.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const net = require('node:net');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, execFileSync } = require('node:child_process');
const { receipts } = require('../../packages/core/index.js');
const { parseStat } = require('../../packages/core/src/store/process-identity.js');
const { startService } = require('../../packages/cli/lib/service.cjs');
const state = require('../../packages/cli/lib/state.cjs');
const { describeError } = require('../../packages/cli/lib/messages.cjs');
const { buildId } = require('../../packages/cli/lib/build-id.cjs');
const root = path.resolve(__dirname, '../..');
const cli = path.join(root, 'packages/cli/bin/secvelope.cjs');
const SKEW = path.resolve(__dirname, '../fixtures/clock-skew.cjs');
const READ = JSON.stringify({ tool: 'read', path: 'README.md' });

// Loosening commands (init --mode audit on an existing project, disconnect, hook claude --remove,
// policy accept) run only for a person at a terminal; test/presence.test.js covers that check. This
// suite tests what those commands do, so it runs them with the test-only preload that stands in for
// that person (test/helpers/human-present.cjs).
const HUMAN_PRESENT = path.join(__dirname, '..', 'helpers', 'human-present.cjs');
const loosens = args => args.includes('disconnect') || args.includes('--remove') || args.includes('accept') || (args.at(0) === 'init' && args.includes('audit'));
function run(args, { input = '', env = {}, timeoutMs = 60000 } = {}) {
  const human = loosens(args) ? ['--require', HUMAN_PRESENT] : [];
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [...human, cli, ...args], { env: { ...process.env, SECVELOPE_TOKEN: '', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('CLI_TIMEOUT')); }, timeoutMs);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end(input);
  });
}
async function check(project, env = {}) {
  const result = await run(['check', '--project', project, '--json'], { input: READ, env });
  assert.ok(result.stdout, result.stderr);
  return JSON.parse(result.stdout);
}
// A project initialized through the CLI (enforce, claude-code template, service started).
async function initProject(t) {
  const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-fault-')));
  t.after(async () => {
    await run(['stop', '--project', project, '--json']).catch(() => {});
    fs.rmSync(project, { recursive: true, force: true });
  });
  fs.writeFileSync(path.join(project, 'README.md'), '# fault fixture\n');
  const init = await run(['init', '--project', project, '--template', 'claude-code', '--no-hooks', '--mode', 'enforce', '--json']);
  assert.equal(init.code, 0, init.stderr);
  return project;
}
async function recordCount(project) {
  const result = await run(['verify', '--project', project, '--json']);
  const report = JSON.parse(result.stdout);
  assert.equal(report.valid, true, result.stdout);
  return report.recordCount;
}

test('FAULT-6: a service whose clock ran two days ahead, then a corrected clock, keeps allowing and verifying', async t => {
  const project = await initProject(t);
  assert.equal((await run(['stop', '--project', project, '--json'])).code, 0);
  const ahead = await check(project, { NODE_OPTIONS: `--require "${SKEW.split(path.sep).join('/')}"`, SECVELOPE_TEST_CLOCK_SKEW_MS: '172800000' });
  assert.equal(ahead.decision, 'allow', JSON.stringify(ahead));
  assert.equal((await run(['stop', '--project', project, '--json'])).code, 0);
  const days = fs.readdirSync(path.join(project, '.secvelope', 'store', 'receipts')).sort();
  assert.equal(days.length, 2, days.join(','));
  const before = await recordCount(project);
  for (let index = 0; index < 2; index += 1) {
    const corrected = await check(project);
    assert.equal(corrected.decision, 'allow', JSON.stringify(corrected));
  }
  assert.deepEqual(fs.readdirSync(path.join(project, '.secvelope', 'store', 'receipts')).sort(), days);
  assert.equal(await recordCount(project), before + 2);
});

// ---------------------------------------------------------------- service lock and runtime

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const stateFile = (project, name) => path.join(project, '.secvelope', name);
const readState = (project, name) => JSON.parse(fs.readFileSync(stateFile(project, name), 'utf8'));
// Replaces a state file with these bytes, private to this user as Secvelope writes it.
function plant(project, name, value) {
  fs.rmSync(stateFile(project, name), { force: true });
  fs.writeFileSync(stateFile(project, name), typeof value === 'string' ? value : `${JSON.stringify(value)}\n`, { mode: 0o600, flag: 'wx' });
}
// This host's own process identity. Linux records one in every lock; macOS, and a host without
// a usable /proc, records none (null), so a lock written there names only a PID. The tests that
// prove a reused PID or a zombie gone through /proc run only with an identity; on a host without
// one, the *m tests check what the same faults do there (the gate keeps refusing a PID that
// exists until it is gone), and test/receipts/fault-recovery.test.js FAULT-4 checks the identity
// decisions with injected probes on every host.
const OWN_IDENTITY = receipts.processIdentity.current();
const NEEDS_IDENTITY = OWN_IDENTITY === null ? 'this host records no process identity (no usable /proc); the *m tests cover it' : false;
const NEEDS_NO_IDENTITY = OWN_IDENTITY === null ? false : 'this host records a process identity; the tests above cover it';
// A process's state letter and start time: /proc where this host has it, else ps (state only).
function procState(pid) {
  // Windows reaps terminated processes without a POSIX zombie state.
  if (process.platform === 'win32') {
    process.kill(pid, 0);
    return { state: 'alive', start: null };
  }
  if (OWN_IDENTITY !== null) return parseStat(fs.readFileSync(`/proc/${pid}/stat`, 'utf8'));
  return { state: execFileSync('ps', ['-o', 'stat=', '-p', String(pid)], { encoding: 'utf8' }).trim().at(0), start: null };
}
// The identity a holder would record. Without an identity of its own this host cannot compare
// one, so a well-formed identity from another boot stands in: it is decided by the PID rule.
const STAND_IN_BOOT = '11111111-2222-4333-8444-555555555555';
function identityOf(pid, { start, namespace } = {}) {
  if (OWN_IDENTITY === null) return `linux:${STAND_IN_BOOT}:${namespace || '4026531836'}:${start || '100'}`;
  const [, boot, ownNamespace] = OWN_IDENTITY.split(':');
  return `linux:${boot}:${namespace || ownNamespace}:${start || procState(pid).start}`;
}
const otherNamespace = () => String(BigInt((OWN_IDENTITY || `linux:${STAND_IN_BOOT}:4026531836:1`).split(':').at(2)) + 1n);
const otherStart = pid => String(BigInt(procState(pid).start || '100') + 1n);
function alive(pid) {
  try { process.kill(pid, 0); } catch (_) { return false; }
  try { return procState(pid).state !== 'Z'; } catch (_) { return false; }
}
async function sleeper(t) {
  const proc = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 600000)'], { stdio: 'ignore' });
  t.after(() => { if (proc.exitCode === null && proc.signalCode === null) proc.kill('SIGKILL'); });
  await new Promise((resolve, reject) => { proc.once('spawn', resolve); proc.once('error', reject); });
  return proc.pid;
}
async function reapedPid() {
  const proc = spawn('true', [], { stdio: 'ignore' });
  await new Promise((resolve, reject) => { proc.once('exit', resolve); proc.once('error', reject); });
  return proc.pid;
}
async function zombie(t) {
  const proc = spawn('sh', ['-c', 'sleep 0.1 & echo $!; exec sleep 30'], { stdio: ['ignore', 'pipe', 'ignore'] });
  t.after(() => { if (proc.exitCode === null && proc.signalCode === null) proc.kill('SIGKILL'); });
  let out = '';
  proc.stdout.on('data', data => { out += data; });
  await pause(300);
  const pid = Number(out.trim());
  for (let attempt = 0; attempt < 40 && procState(pid).state !== 'Z'; attempt += 1) await pause(50);
  assert.equal(procState(pid).state, 'Z');
  return pid;
}
async function closedPort() {
  const server = net.createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  await new Promise(resolve => server.close(resolve));
  return port;
}
// A stopped project with runtime.json and service.lock naming `pid` (same boot id in both),
// a closed port, and the given holder fields in the lock.
async function plantService(project, pid, holder = {}) {
  const enrollmentId = readState(project, 'config.json').enrollmentId, bootId = crypto.randomUUID();
  plant(project, 'runtime.json', { version: 2, owner: 'secvelope-cli', enrollmentId, build: buildId(), port: await closedPort(), pid, bootId,
    token: crypto.randomBytes(32).toString('hex') });
  plant(project, 'service.lock', { version: 1, owner: 'secvelope-cli', enrollmentId, bootId, pid, ...holder });
  return { bootId, runtime: fs.readFileSync(stateFile(project, 'runtime.json')), lock: fs.readFileSync(stateFile(project, 'service.lock')) };
}
async function stoppedProject(t) {
  const project = await initProject(t);
  assert.equal((await run(['stop', '--project', project, '--json'])).code, 0);
  return project;
}
function refusal(result) {
  const line = result.stderr.trim().split('\n').filter(Boolean).at(-1);
  return JSON.parse(line).error;
}
async function serveOnce(project) {
  const result = await run(['serve', '--project', project, '--json'], { timeoutMs: 20000 });
  assert.equal(result.code, 1, result.stdout);
  return refusal(result);
}
// In-process: a service of this test process, closed in t.after.
async function serviceHere(t, project) {
  const handle = await startService(project);
  t.after(() => handle.close());
  return handle;
}

test('FAULT-7: a killed service whose PID now names another process is replaced by the next call', { skip: NEEDS_IDENTITY }, async t => {
  const project = await initProject(t), pid = await sleeper(t);
  const runtime = readState(project, 'runtime.json'), lock = readState(project, 'service.lock');
  assert.equal(lock.host, os.hostname()); assert.equal(lock.process, identityOf(runtime.pid));
  process.kill(runtime.pid, 'SIGKILL');
  plant(project, 'runtime.json', { ...runtime, pid });
  plant(project, 'service.lock', { ...lock, pid });
  const decision = await check(project);
  assert.equal(decision.decision, 'allow', JSON.stringify(decision));
  const replaced = readState(project, 'runtime.json');
  assert.notEqual(replaced.bootId, runtime.bootId); assert.notEqual(replaced.pid, pid); assert.notEqual(replaced.pid, runtime.pid);
  assert.equal(readState(project, 'service.lock').pid, replaced.pid);
  assert.equal(alive(pid), true);
});

test('FAULT-7: secvelope stop clears a killed service whose PID now names another process, and init starts a new one', { skip: NEEDS_IDENTITY }, async t => {
  const project = await initProject(t), pid = await sleeper(t);
  const runtime = readState(project, 'runtime.json'), lock = readState(project, 'service.lock');
  process.kill(runtime.pid, 'SIGKILL');
  plant(project, 'runtime.json', { ...runtime, pid });
  plant(project, 'service.lock', { ...lock, pid });
  const stop = await run(['stop', '--project', project, '--json']);
  assert.equal(stop.code, 0, stop.stderr);
  assert.deepEqual(JSON.parse(stop.stdout), { stopped: true, bootId: runtime.bootId, stale: true });
  assert.equal(fs.existsSync(stateFile(project, 'runtime.json')), false);
  assert.equal(fs.existsSync(stateFile(project, 'service.lock')), false);
  const init = await run(['init', '--project', project, '--template', 'claude-code', '--no-hooks', '--mode', 'enforce', '--json']);
  assert.equal(init.code, 0, init.stderr); assert.equal(JSON.parse(init.stdout).service, 'ready');
  assert.equal(alive(pid), true);
});

async function waitExit(pid) {
  for (let attempt = 0; attempt < 100 && alive(pid); attempt += 1) await pause(50);
  assert.equal(alive(pid), false, `process ${pid} still runs`);
}
test('FAULT-7m: without a process identity, a killed service whose PID now names another process keeps the gate refused, and is replaced once that process is gone', { skip: NEEDS_NO_IDENTITY }, async t => {
  const project = await initProject(t), pid = await sleeper(t);
  const runtime = readState(project, 'runtime.json'), lock = readState(project, 'service.lock');
  assert.equal(lock.host, os.hostname()); assert.equal(lock.process, null);
  process.kill(runtime.pid, 'SIGKILL');
  await waitExit(runtime.pid);
  plant(project, 'runtime.json', { ...runtime, pid });
  plant(project, 'service.lock', { ...lock, pid });
  const planted = [fs.readFileSync(stateFile(project, 'runtime.json')), fs.readFileSync(stateFile(project, 'service.lock'))];
  // Nothing tells the PID's new process from the service: it is never reclaimed, signalled or cleared.
  const denied = await check(project);
  assert.equal(denied.decision, 'deny'); assert.equal(denied.code, 'SECVELOPE_GATE_UNAVAILABLE');
  const stop = await run(['stop', '--project', project, '--json']);
  assert.equal(stop.code, 1); assert.equal(refusal(stop), 'SECVELOPE_SERVICE_UNAVAILABLE');
  assert.deepEqual([fs.readFileSync(stateFile(project, 'runtime.json')), fs.readFileSync(stateFile(project, 'service.lock'))], planted);
  assert.equal(alive(pid), true);
  // The process this test owns ends: the PID rule now proves the holder gone, and the next call replaces it.
  process.kill(pid, 'SIGKILL');
  await waitExit(pid);
  const decision = await check(project);
  assert.equal(decision.decision, 'allow', JSON.stringify(decision));
  const replaced = readState(project, 'runtime.json');
  assert.notEqual(replaced.bootId, runtime.bootId); assert.notEqual(replaced.pid, pid);
  assert.equal(readState(project, 'service.lock').pid, replaced.pid);
});

test('FAULT-8: a legacy lock and runtime naming a zombie are reclaimed', { skip: NEEDS_IDENTITY }, async t => {
  const project = await stoppedProject(t), pid = await zombie(t);
  await plantService(project, pid);
  const decision = await check(project);
  assert.equal(decision.decision, 'allow', JSON.stringify(decision));
});

test('FAULT-8m: without a process identity, a legacy lock naming a zombie is honoured until the zombie is reaped', { skip: process.platform === 'win32' ? 'no POSIX zombie state' : NEEDS_NO_IDENTITY }, async t => {
  const project = await stoppedProject(t);
  const parent = spawn('sh', ['-c', 'sleep 0.1 & echo $!; exec sleep 30'], { stdio: ['ignore', 'pipe', 'ignore'] });
  t.after(() => { if (parent.exitCode === null && parent.signalCode === null) parent.kill('SIGKILL'); });
  let out = '';
  parent.stdout.on('data', data => { out += data; });
  await pause(300);
  const pid = Number(out.trim());
  for (let attempt = 0; attempt < 40 && procState(pid).state !== 'Z'; attempt += 1) await pause(50);
  assert.equal(procState(pid).state, 'Z');
  const planted = await plantService(project, pid);
  // A PID that still exists is never shown gone without /proc: the gate keeps refusing.
  const denied = await check(project);
  assert.equal(denied.decision, 'deny'); assert.equal(denied.code, 'SECVELOPE_GATE_UNAVAILABLE');
  assert.deepEqual(fs.readFileSync(stateFile(project, 'service.lock')), planted.lock);
  // Its parent, which this test owns, ends; the zombie is reaped and the next call reclaims the lock.
  parent.kill('SIGKILL');
  for (let attempt = 0; attempt < 100; attempt += 1) { try { process.kill(pid, 0); } catch (_) { break; } await pause(50); }
  const allowed = await check(project);
  assert.equal(allowed.decision, 'allow', JSON.stringify(allowed));
});

test('FAULT-8: EPERM never escapes; only a recorded identity can prove an unsignalable holder gone', async t => {
  const project = await stoppedProject(t), pid = await sleeper(t), original = process.kill;
  const start = otherStart(pid);
  const mock = t.mock.method(process, 'kill', function kill(target, signal) {
    if (target === pid) throw Object.assign(new Error('fixture: operation not permitted'), { code: 'EPERM' });
    return original.call(process, target, signal);
  });
  // A legacy lock records no identity: EPERM leaves the holder unknown, so it is honoured.
  await plantService(project, pid);
  await assert.rejects(startService(project), error => error.code === 'SECVELOPE_SERVICE_ALREADY_RUNNING');
  await plantService(project, pid, { host: os.hostname(), process: identityOf(pid, { start }) });
  if (OWN_IDENTITY === null) {
    // This host cannot compare a recorded identity, so the PID rule decides and EPERM leaves it unknown.
    await assert.rejects(startService(project), error => error.code === 'SECVELOPE_SERVICE_ALREADY_RUNNING');
    assert.ok(mock.mock.calls.some(call => call.arguments.at(0) === pid));
    mock.mock.restore();
    assert.equal(alive(pid), true);
    return;
  }
  const handle = await serviceHere(t, project);
  assert.ok(mock.mock.calls.some(call => call.arguments.at(0) === pid));
  mock.mock.restore();
  assert.equal(readState(project, 'runtime.json').bootId, handle.bootId);
  assert.equal(alive(pid), true);
});

test('FAULT-9: a live service is never reclaimed and a plain stop is not reported stale', async t => {
  const project = await initProject(t);
  assert.equal(await serveOnce(project), 'SECVELOPE_SERVICE_ALREADY_RUNNING');
  const bootId = readState(project, 'runtime.json').bootId;
  const stop = await run(['stop', '--project', project, '--json']);
  assert.equal(stop.code, 0, stop.stderr);
  assert.deepEqual(JSON.parse(stop.stdout), { stopped: true, bootId });
});

test('FAULT-9: a live holder with its true identity is honoured by stop and by the gate', async t => {
  const project = await stoppedProject(t), pid = await sleeper(t);
  const planted = await plantService(project, pid, { host: os.hostname(), process: identityOf(pid) });
  t.after(() => { fs.rmSync(stateFile(project, 'runtime.json'), { force: true }); fs.rmSync(stateFile(project, 'service.lock'), { force: true }); });
  const stop = await run(['stop', '--project', project, '--json']);
  assert.equal(stop.code, 1); assert.equal(refusal(stop), 'SECVELOPE_SERVICE_UNAVAILABLE');
  assert.deepEqual(fs.readFileSync(stateFile(project, 'runtime.json')), planted.runtime);
  assert.deepEqual(fs.readFileSync(stateFile(project, 'service.lock')), planted.lock);
  const decision = await check(project);
  assert.equal(decision.decision, 'deny'); assert.equal(decision.code, 'SECVELOPE_GATE_UNAVAILABLE');
  assert.deepEqual(fs.readFileSync(stateFile(project, 'service.lock')), planted.lock);
  assert.equal(alive(pid), true);
});

test('FAULT-9: another namespace or another host keeps the PID rule: stop never clears it, the gate reclaims a dead PID', async t => {
  for (const kind of ['namespace', 'host']) {
    const project = await stoppedProject(t), pid = await sleeper(t), dead = await reapedPid();
    const holder = target => kind === 'namespace' ? { host: os.hostname(), process: identityOf(pid, { namespace: otherNamespace() }) } :
      { host: 'other-host', process: identityOf(target) };
    const live = await plantService(project, pid, holder(pid));
    const denied = await check(project);
    assert.equal(denied.decision, 'deny', kind); assert.equal(denied.code, 'SECVELOPE_GATE_UNAVAILABLE', kind);
    assert.deepEqual(fs.readFileSync(stateFile(project, 'service.lock')), live.lock, kind);
    const gone = await plantService(project, dead, holder(pid));
    const stop = await run(['stop', '--project', project, '--json']);
    assert.equal(stop.code, 1, kind); assert.equal(refusal(stop), 'SECVELOPE_SERVICE_UNAVAILABLE', kind);
    assert.deepEqual(fs.readFileSync(stateFile(project, 'runtime.json')), gone.runtime, kind);
    assert.deepEqual(fs.readFileSync(stateFile(project, 'service.lock')), gone.lock, kind);
    const allowed = await check(project);
    assert.equal(allowed.decision, 'allow', `${kind}: ${JSON.stringify(allowed)}`);
    assert.equal(alive(pid), true, kind);
  }
});

test('FAULT-9: a service.lock owned by another user is refused by name, never reclaimed', { skip: process.platform === 'win32' && 'requires POSIX file ownership' }, async t => {
  const project = await stoppedProject(t), dead = await reapedPid();
  await plantService(project, dead);
  const lock = stateFile(project, 'service.lock');
  t.after(() => fs.rmSync(lock, { force: true }));
  // The state inventory sees the foreign owner before the lock is read. Only root can give the
  // file to another user; otherwise this process's lstat of it reports another owner instead.
  if (process.getuid() === 0) {
    fs.chownSync(lock, 1, 1);
    assert.equal(await serveOnce(project), 'SECVELOPE_STATE_UNSAFE');
    assert.equal(fs.statSync(lock).uid, 1);
    fs.chownSync(lock, process.getuid(), process.getgid());
  } else {
    const realLstat = fs.lstatSync;
    const foreign = t.mock.method(fs, 'lstatSync', function lstat(file, ...rest) {
      const stat = realLstat.call(fs, file, ...rest);
      if (file === lock) stat.uid = process.getuid() + 1;
      return stat;
    });
    await assert.rejects(startService(project), { code: 'SECVELOPE_STATE_UNSAFE' });
    assert.ok(foreign.mock.calls.some(call => call.arguments.at(0) === lock));
    foreign.mock.restore();
  }
  assert.equal(fs.existsSync(lock), true);
  // The lock's own check, should the owner change after the inventory.
  fs.rmSync(stateFile(project, 'runtime.json'));
  const openSync = fs.openSync, lstatSync = fs.lstatSync;
  let refused = false;
  t.mock.method(fs, 'openSync', function open(file, ...rest) {
    try { return openSync.call(fs, file, ...rest); }
    catch (error) { if (file === lock && error.code === 'EEXIST') refused = true; throw error; }
  });
  t.mock.method(fs, 'lstatSync', function lstat(file, ...rest) {
    const stat = lstatSync.call(fs, file, ...rest);
    if (refused && file === lock) stat.uid = 1;
    return stat;
  });
  await assert.rejects(startService(project), { code: 'SECVELOPE_SERVICE_LOCK_UNSAFE' });
  t.mock.restoreAll();
  assert.equal(refused, true); assert.equal(fs.existsSync(lock), true);
});

// Fails the first writeFileSync to an fd that is `pick()`'s file, after writing `written`
// of its bytes with the real writeSync: a full disk.
function failWriteFile(t, pick, written) {
  const original = fs.writeFileSync;
  let fired = false;
  const mock = t.mock.method(fs, 'writeFileSync', function writeFileSync(target, data, ...rest) {
    if (!fired && typeof target === 'number') {
      const opened = fs.fstatSync(target), file = pick();
      const stat = file && fs.existsSync(file) ? fs.lstatSync(file) : null;
      if (stat && stat.dev === opened.dev && stat.ino === opened.ino) {
        fired = true;
        const bytes = Buffer.from(data), count = written(bytes.length);
        if (count > 0) fs.writeSync(target, bytes, 0, count);
        throw Object.assign(new Error('fixture: no space left on device'), { code: 'ENOSPC' });
      }
    }
    return original.call(fs, target, data, ...rest);
  });
  return { fired: () => fired, restore: () => mock.mock.restore() };
}
const halfOf = length => Math.floor(length / 2);
const runtimeTemps = project => fs.readdirSync(path.join(project, '.secvelope')).filter(name => /^runtime\.json\..+\.tmp$/.test(name));

test('FAULT-11: a full disk while writing service.lock leaves no lock behind', async t => {
  for (const written of [halfOf, () => 0]) {
    const project = await stoppedProject(t);
    const fault = failWriteFile(t, () => stateFile(project, 'service.lock'), written);
    await assert.rejects(startService(project), { code: 'ENOSPC' });
    assert.equal(fault.fired(), true); fault.restore();
    assert.equal(fs.existsSync(stateFile(project, 'service.lock')), false);
    await serviceHere(t, project);
  }
});

test('FAULT-11: a full disk on the first runtime.json write leaves neither runtime.json nor a temporary', async t => {
  for (const written of [halfOf, () => 0]) {
    const project = await stoppedProject(t);
    const fault = failWriteFile(t, () => { const name = runtimeTemps(project).at(0); return name ? path.join(project, '.secvelope', name) : null; }, written);
    await assert.rejects(startService(project), { code: 'ENOSPC' });
    assert.equal(fault.fired(), true); fault.restore();
    assert.equal(fs.existsSync(stateFile(project, 'runtime.json')), false);
    assert.deepEqual(runtimeTemps(project), []);
    assert.equal(fs.existsSync(stateFile(project, 'service.lock')), false);
    const handle = await serviceHere(t, project);
    assert.equal(readState(project, 'runtime.json').bootId, handle.bootId);
  }
});

test('FAULT-11: an empty or torn service.lock is a named refusal with a next step that works', async t => {
  for (const bytes of ['', '{']) {
    const project = await stoppedProject(t);
    plant(project, 'service.lock', bytes);
    assert.equal(await serveOnce(project), 'SECVELOPE_SERVICE_LOCK_UNSAFE');
    const denied = await check(project);
    assert.equal(denied.decision, 'deny'); assert.equal(denied.code, 'SECVELOPE_GATE_UNAVAILABLE');
    assert.ok(fs.readFileSync(stateFile(project, 'service.log'), 'utf8').includes('SECVELOPE_SERVICE_LOCK_UNSAFE'));
    assert.equal(fs.readFileSync(stateFile(project, 'service.lock'), 'utf8'), bytes);
    fs.rmSync(stateFile(project, 'service.lock'));
    const allowed = await check(project);
    assert.equal(allowed.decision, 'allow', JSON.stringify(allowed));
  }
});

// ---------------------------------------------------------------- policy lock

const POLICY_LOCK_MESSAGE = /^Another secvelope command (\(process \d+\) )?is changing the policy right now, so nothing was changed\.$/;
// One policy change: `secvelope init --mode audit` (from enforce), `secvelope enforce` (from audit),
// or state.acceptPolicy in this process.
async function changePolicy(project, how) {
  if (how === 'accept') {
    try { await state.acceptPolicy(project); return { code: 0 }; }
    catch (error) { return { code: 1, error: error.code, message: describeError(error.code, error.detail).message }; }
  }
  const args = how === 'audit' ? ['init', '--project', project, '--template', 'claude-code', '--no-hooks', '--mode', 'audit', '--json'] : ['enforce', '--project', project, '--json'];
  const result = await run(args, { human: how === 'audit' });
  if (result.code === 0) return { code: 0 };
  const line = JSON.parse(result.stderr.trim().split('\n').filter(Boolean).at(-1));
  return { code: result.code, error: line.error, message: line.message };
}
const policyMode = project => readState(project, 'policy.json').mode;

test('FAULT-10: a policy.lock whose holder is gone is reclaimed by enforce, init --mode audit and policy accept', async t => {
  const project = await initProject(t), pid = await sleeper(t), dead = await reapedPid(), host = os.hostname();
  const locks = [
    ['legacy-dead', () => ({ owner: 'secvelope-cli', pid: dead })],
    ['no-identity-dead', () => ({ owner: 'secvelope-cli', pid: dead, host, process: null })],
  ];
  // A reused PID and a zombie are proven gone only through /proc (see FAULT-10m for a host without it).
  if (OWN_IDENTITY !== null) {
    const defunct = await zombie(t);
    locks.push(['reused-pid', () => ({ owner: 'secvelope-cli', pid, host, process: identityOf(pid, { start: otherStart(pid) }) })],
      ['zombie', () => ({ owner: 'secvelope-cli', pid: defunct })]);
  }
  for (const [name, lock] of locks) {
    for (const [how, mode] of [['audit', 'audit'], ['enforce', 'enforce'], ['accept', 'enforce']]) {
      plant(project, 'policy.lock', lock());
      const result = await changePolicy(project, how);
      assert.equal(result.code, 0, `${name} ${how}: ${JSON.stringify(result)}`);
      assert.equal(fs.existsSync(stateFile(project, 'policy.lock')), false, `${name} ${how}`);
      assert.equal(policyMode(project), mode, `${name} ${how}`);
    }
  }
  assert.equal(alive(pid), true);
});

test('FAULT-10m: without a process identity, a policy.lock naming a reused PID is refused by name and nothing changes', { skip: NEEDS_NO_IDENTITY }, async t => {
  const project = await initProject(t), pid = await sleeper(t), host = os.hostname();
  const policy = fs.readFileSync(stateFile(project, 'policy.json'));
  for (const lock of [{ owner: 'secvelope-cli', pid, host, process: null }, { owner: 'secvelope-cli', pid, host, process: identityOf(pid, { start: otherStart(pid) }) }]) {
    plant(project, 'policy.lock', lock);
    for (const how of ['enforce', 'audit', 'accept']) {
      const result = await changePolicy(project, how);
      assert.equal(result.error, 'SECVELOPE_POLICY_LOCK_BUSY', `${how}: ${JSON.stringify(result)}`);
      assert.ok(result.message.includes(`(process ${pid})`), result.message);
      assert.deepEqual(fs.readFileSync(stateFile(project, 'policy.json')), policy);
    }
  }
  fs.rmSync(stateFile(project, 'policy.lock'));
  assert.equal(alive(pid), true);
});

test('FAULT-10: a held, unreadable or foreign policy.lock is refused by name and nothing changes', async t => {
  const project = await initProject(t), pid = await sleeper(t), host = os.hostname();
  const locks = [
    ['live-identity', { owner: 'secvelope-cli', pid, host, process: identityOf(pid) }, pid],
    ['legacy-live', { owner: 'secvelope-cli', pid }, pid],
    ['empty', ''],
    ['invalid-json', '{'],
    ['other-owner', { owner: 'someone-else', pid: await reapedPid() }],
    ['process-without-host', { owner: 'secvelope-cli', pid: await reapedPid(), process: identityOf(pid) }],
  ];
  const policy = fs.readFileSync(stateFile(project, 'policy.json')), accepted = fs.readFileSync(stateFile(project, 'policy-accepted.json'));
  for (const [name, lock, named] of locks) {
    plant(project, 'policy.lock', lock);
    const bytes = fs.readFileSync(stateFile(project, 'policy.lock'));
    for (const how of ['enforce', 'audit', 'accept']) {
      const result = await changePolicy(project, how);
      assert.equal(result.code, 1, `${name} ${how}`);
      assert.equal(result.error, 'SECVELOPE_POLICY_LOCK_BUSY', `${name} ${how}: ${JSON.stringify(result)}`);
      assert.match(result.message, POLICY_LOCK_MESSAGE);
      assert.equal(result.message.includes(`(process ${named})`), named !== undefined, `${name} ${how}: ${result.message}`);
      assert.deepEqual(fs.readFileSync(stateFile(project, 'policy.lock')), bytes, `${name} ${how}`);
      assert.deepEqual(fs.readFileSync(stateFile(project, 'policy.json')), policy, `${name} ${how}`);
      assert.deepEqual(fs.readFileSync(stateFile(project, 'policy-accepted.json')), accepted, `${name} ${how}`);
    }
  }
  plant(project, 'policy.lock', { owner: 'secvelope-cli', pid: await reapedPid() });
  if (process.platform === 'win32') fs.linkSync(stateFile(project, 'policy.lock'), path.join(project, 'linked-policy-lock'));
  else fs.chmodSync(stateFile(project, 'policy.lock'), 0o644);
  assert.equal((await changePolicy(project, 'enforce')).error, 'SECVELOPE_STATE_UNSAFE');
  await assert.rejects(state.acceptPolicy(project), { code: 'SECVELOPE_STATE_UNSAFE' });
  assert.equal(fs.existsSync(stateFile(project, 'policy.lock')), true);
  fs.rmSync(stateFile(project, 'policy.lock'));
  assert.equal(alive(pid), true);
});

test('FAULT-10: the busy policy lock message names the holder when known and passes the message rules', () => {
  for (const detail of [{ pid: 42 }, undefined, {}, { pid: 'x' }]) {
    const { message, next } = describeError('SECVELOPE_POLICY_LOCK_BUSY', detail);
    assert.match(message, POLICY_LOCK_MESSAGE);
    assert.ok(message.length > 20); assert.match(message, /[.!]$/); assert.ok(next.length > 10);
    assert.equal(message.includes('(process 42)'), Boolean(detail && detail.pid === 42));
    assert.match(next, /delete \.secvelope\/policy\.lock and retry\.$/);
  }
});

test('FAULT-11: a full disk while writing policy.lock leaves no lock and no change behind', async t => {
  for (const written of [halfOf, () => 0]) {
    const project = await stoppedProject(t);
    const policy = fs.readFileSync(stateFile(project, 'policy.json'));
    for (const change of [() => state.setMode(project, 'audit'), () => state.acceptPolicy(project)]) {
      const fault = failWriteFile(t, () => stateFile(project, 'policy.lock'), written);
      await assert.rejects(change(), { code: 'ENOSPC' });
      assert.equal(fault.fired(), true); fault.restore();
      assert.equal(fs.existsSync(stateFile(project, 'policy.lock')), false);
      assert.deepEqual(fs.readFileSync(stateFile(project, 'policy.json')), policy);
    }
    await state.acceptPolicy(project);
    await state.setMode(project, 'audit');
    assert.equal(policyMode(project), 'audit');
    assert.equal(fs.existsSync(stateFile(project, 'policy.lock')), false);
  }
});
