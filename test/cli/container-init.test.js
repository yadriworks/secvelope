// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// A .secvelope made by `secvelope init` while a container image is built is used later in another
// container: another hostname, another PID namespace, a fresh process numbering, and an overlay
// filesystem that copies a file up (with a new ctime) the first time it is opened for writing.
// - a runtime.json and service.lock from the build are not trusted: their token is never sent, and
//   the next check starts a fresh service that decides;
// - after init and stop, the first check of a new process records its receipt (an overlay copy-up
//   of the day file does not read as a damaged store), while a store that is really damaged still
//   requires recovery;
// - `secvelope init --for-image` leaves no runtime state behind.
// HOME is an empty temporary folder for every CLI process.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const net = require('node:net');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const state = require('../../packages/cli/lib/state.cjs');
const lockHolder = require('../../packages/cli/lib/lock-holder.cjs');
const service = require('../../packages/cli/lib/service.cjs');
const { buildId } = require('../../packages/cli/lib/build-id.cjs');
const processIdentity = require('../../packages/core/src/store/process-identity.js');
const root = path.resolve(__dirname, '../..');
const cli = path.join(root, 'packages/cli/bin/secvelope.cjs');

// Simulates an overlay filesystem's copy-up: the first open for writing of a day file that existed
// before this process started gets a new ctime (chmod to the same mode), just before the open.
const OVERLAY_PRELOAD = `'use strict';
const fs = require('node:fs');
const open = fs.openSync, copied = new Set();
const writes = fs.constants.O_WRONLY | fs.constants.O_RDWR;
fs.openSync = function (file, flags, ...rest) {
  if (typeof file === 'string' && typeof flags === 'number' && (flags & writes) && !(flags & fs.constants.O_CREAT) &&
      /[\\\\/]store[\\\\/](?:receipts|segments)[\\\\/]/.test(file) && !copied.has(file)) {
    copied.add(file);
    try { const mode = fs.lstatSync(file).mode & 0o777; fs.chmodSync(file, mode); } catch (_) { /* no such file */ }
  }
  return open.call(this, file, flags, ...rest);
};
`;

function run(args, { input = '', env = {}, home, timeoutMs = 45000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { env: { ...process.env, HOME: home, SECVELOPE_TOKEN: '', NO_COLOR: '1', ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error(`CLI_TIMEOUT ${args.join(' ')}`)); }, timeoutMs);
    child.stdout.on('data', data => { stdout += data; });
    child.stderr.on('data', data => { stderr += data; });
    child.stdin.on('error', () => {});
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    child.stdin.end(input);
  });
}
const READ = JSON.stringify({ tool: 'read', path: 'README.md' });
function lastJSON(text) {
  const line = text.trim().split('\n').reverse().find(entry => entry.startsWith('{'));
  return line ? JSON.parse(line) : null;
}
async function project(t) {
  const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-container-')));
  const dir = path.join(scratch, 'app'), home = path.join(scratch, 'home');
  fs.mkdirSync(dir); fs.mkdirSync(home);
  fs.writeFileSync(path.join(dir, 'README.md'), '# demo\n');
  t.after(async () => { await run(['stop', '--project', dir, '--json'], { home }).catch(() => {}); fs.rmSync(scratch, { recursive: true, force: true }); });
  return { dir, home, scratch };
}
async function init(t, { forImage = false } = {}) {
  const made = await project(t);
  const done = await run(['init', '--project', made.dir, '--mode', 'enforce', '--no-hooks', '--json', ...(forImage ? ['--for-image'] : [])], { home: made.home });
  assert.equal(done.code, 0, done.stderr);
  return { ...made, init: lastJSON(done.stdout) };
}
async function check(made, env = {}) {
  const result = await run(['check', '--project', made.dir, '--json'], { input: READ, home: made.home, env });
  return { ...result, decision: lastJSON(result.stdout) };
}
async function stop(made) {
  const stopped = await run(['stop', '--project', made.dir, '--json'], { home: made.home });
  assert.equal(stopped.code, 0, stopped.stderr);
}
function exitedPid() {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['-e', '']);
    child.once('error', reject);
    child.once('exit', () => resolve(child.pid));
  });
}
// A listener on a free loopback port that counts every connection made to it.
async function trap(t) {
  const seen = { connections: 0 };
  const server = net.createServer(socket => { seen.connections += 1; socket.destroy(); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  return { port: server.address().port, seen };
}
// What the build step leaves when the image is snapshotted while its service runs: a runtime.json
// naming the build's service (its pid, a token, a port) and the service.lock that service wrote.
async function bakeStaleRuntime(made, { pid, port, host, process: identity }) {
  const loaded = await state.loadState(made.dir);
  const bootId = crypto.randomUUID();
  await state.writeRuntime(made.dir, { port, pid, bootId, token: crypto.randomBytes(32).toString('hex'), build: buildId() });
  const lock = path.join(loaded.stateDir, 'service.lock');
  fs.writeFileSync(lock, `${JSON.stringify({ version: 1, owner: 'secvelope-cli', enrollmentId: loaded.config.enrollmentId, bootId, pid, host, process: identity })}\n`, { mode: 0o600 });
  fs.chmodSync(lock, 0o600);
  return bootId;
}

test('a stale runtime.json from a build container (dead pid) is not trusted; check starts a fresh service and decides', async t => {
  const made = await init(t);
  await stop(made);
  const listener = await trap(t);
  const staleBoot = await bakeStaleRuntime(made, { pid: await exitedPid(), port: listener.port, host: 'buildkitsandbox', process: null });

  const status = await run(['status', '--project', made.dir, '--json'], { home: made.home });
  assert.equal(status.code, 0, status.stderr);
  const first = await check(made);
  assert.equal(first.code, 0, first.stderr);
  assert.equal(first.decision.decision, 'allow');
  assert.match(first.decision.receipt, /^[0-9a-f]{64}$/);
  // Neither status nor check sent the stale token to whatever listens on the recorded port.
  assert.equal(listener.seen.connections, 0);
  const runtime = await state.readRuntime(made.dir);
  assert.ok(runtime, 'a fresh service published its runtime');
  assert.notEqual(runtime.bootId, staleBoot);
  assert.notEqual(runtime.port, listener.port);
});

test('secvelope stop never clears a build container\'s record: it is unavailable, untouched, and its token is not sent', async t => {
  const made = await init(t);
  await stop(made);
  const listener = await trap(t);
  await bakeStaleRuntime(made, { pid: await exitedPid(), port: listener.port, host: 'buildkitsandbox', process: null });
  const loaded = await state.loadState(made.dir);
  const runtime = path.join(loaded.stateDir, 'runtime.json'), lock = path.join(loaded.stateDir, 'service.lock');
  const before = { runtime: fs.readFileSync(runtime), lock: fs.readFileSync(lock) };
  const stopped = await run(['stop', '--project', made.dir, '--json'], { home: made.home });
  assert.equal(stopped.code, 1, stopped.stdout);
  assert.match(stopped.stdout + stopped.stderr, /SECVELOPE_SERVICE_UNAVAILABLE/);
  assert.deepEqual(fs.readFileSync(runtime), before.runtime);
  assert.deepEqual(fs.readFileSync(lock), before.lock);
  assert.equal(listener.seen.connections, 0);
  // The gate still starts a fresh service that decides.
  const first = await check(made);
  assert.equal(first.code, 0, first.stderr);
  assert.equal(first.decision.decision, 'allow');
  assert.equal(listener.seen.connections, 0);
});

test('a stale runtime.json whose pid is now another live process in another container is not trusted (Linux identity)', async t => {
  const own = processIdentity.current();
  if (!lockHolder.isIdentity(own)) { t.skip('no Linux process identity here; the rule is covered in-process below'); return; }
  const made = await init(t);
  await stop(made);
  const listener = await trap(t);
  const [, boot, namespace] = own.split(':');
  // The build's service had this test runner's PID, but in another PID namespace on another host:
  // the PID is alive here and names some other process.
  const other = `linux:${boot}:${String(BigInt(namespace) + 1n)}:12345`;
  await bakeStaleRuntime(made, { pid: process.pid, port: listener.port, host: `${os.hostname()}-build`, process: other });
  const first = await check(made);
  assert.equal(first.code, 0, first.stderr);
  assert.equal(first.decision.decision, 'allow');
  assert.equal(listener.seen.connections, 0);
  assert.ok(await state.readRuntime(made.dir), 'a fresh service published its runtime');
});

// The window the CLI test above can hit under load: check's probe reads runtime.json while the fresh
// service it started has already replaced service.lock but not yet runtime.json. The stale record's
// PID is a live process here (this test runner), so a PID-only rule would trust it; no lock names
// its boot, so its port is not dialed. The same holds while the lock is being replaced (no lock).
test('a runtime.json that service.lock does not name is never dialed, whatever its PID (platform independent)', async t => {
  const made = await init(t);
  await stop(made);
  const listener = await trap(t);
  await bakeStaleRuntime(made, { pid: process.pid, port: listener.port, host: `${os.hostname()}-build`, process: null });
  const loaded = await state.loadState(made.dir), lock = path.join(loaded.stateDir, 'service.lock');
  const fresh = { version: 1, owner: 'secvelope-cli', enrollmentId: loaded.config.enrollmentId, bootId: crypto.randomUUID(), pid: process.pid, ...lockHolder.holderFields() };
  for (const [label, bytes] of [['another boot holds the lock', `${JSON.stringify(fresh)}\n`], ['the lock is being written', ''], ['no lock', null]]) {
    fs.rmSync(lock, { force: true });
    if (bytes !== null) fs.writeFileSync(lock, bytes, { mode: 0o600, flag: 'wx' });
    await assert.rejects(service.requestService(made.dir, '/health', { timeoutMs: 2000 }), { code: 'SECVELOPE_SERVICE_NOT_RUNNING', holderGone: true }, label);
    assert.equal(listener.seen.connections, 0, label);
  }
  fs.rmSync(lock, { force: true });
  await state.clearRuntime(made.dir, (await state.readRuntime(made.dir)).bootId);
});

test('otherContainer: a holder recorded in another container is gone; one on this host keeps the PID rule', () => {
  const boot = crypto.randomUUID(), own = `linux:${boot}:4026531836:100`;
  const { otherContainer } = lockHolder;
  // Another host, another PID namespace on the same kernel: a container built from this project.
  assert.equal(otherContainer({ pid: 7, host: 'buildkitsandbox', process: `linux:${boot}:4026532999:55` }, own), true);
  // Another host, another boot: a .secvelope made on another machine.
  assert.equal(otherContainer({ pid: 7, host: 'ci-runner', process: `linux:${crypto.randomUUID()}:4026531836:55` }, own), true);
  // Another host, the same boot and PID namespace (a hostname change): the identity decides as before.
  assert.equal(otherContainer({ pid: 7, host: 'renamed', process: `linux:${boot}:4026531836:55` }, own), false);
  // The same host (sibling containers of one pod share it): the PID rule, as before.
  assert.equal(otherContainer({ pid: 7, host: os.hostname(), process: `linux:${boot}:4026532999:55` }, own), false);
  // No identity on either side (macOS, an older release, no usable /proc): the PID rule, as before.
  assert.equal(otherContainer({ pid: 7, host: 'other-mac' }, own), false);
  assert.equal(otherContainer({ pid: 7, host: 'other-mac', process: null }, own), false);
  assert.equal(otherContainer({ pid: 7, host: 'buildkitsandbox', process: `linux:${boot}:4026532999:55` }, null), false);
  // A holder that names no host is never taken for another container's.
  assert.equal(otherContainer({ pid: 7, process: `linux:${boot}:4026532999:55` }, own), false);
  // holderGone with the live PID of this test runner: another host without identity keeps it alive,
  // and secvelope stop's strict rule never reclaims another host's holder.
  assert.equal(lockHolder.holderGone({ pid: process.pid, host: 'other-mac', process: null }), false);
  assert.equal(lockHolder.holderGone({ pid: process.pid, host: 'buildkitsandbox', process: `linux:${boot}:4026532999:55` }, { strict: true }), false);
});

test('init, check, stop, then a new process on an overlay snapshot: the first check records its receipt', async t => {
  const made = await init(t);
  // A first decision, so the store holds a day file the next container appends to.
  const warm = await check(made);
  assert.equal(warm.code, 0, warm.stderr);
  await stop(made);
  // Exercise a spaced preload path even on hosts whose temp directory is plain.
  const preload = path.join(made.scratch, 'overlay copy-up.cjs');
  fs.writeFileSync(preload, OVERLAY_PRELOAD);
  const env = { NODE_OPTIONS: `--require ${JSON.stringify(preload)}` };
  const first = await check(made, env);
  assert.equal(first.code, 0, `${first.stdout}\n${first.stderr}`);
  assert.equal(first.decision.decision, 'allow');
  assert.notEqual(first.decision.code, 'RECEIPT_RECOVERY_REQUIRED');
  assert.match(first.decision.receipt, /^[0-9a-f]{64}$/);
  assert.notEqual(first.decision.receipt, warm.decision.receipt);
  await stop(made);
  const verified = await run(['verify', '--project', made.dir, '--json'], { home: made.home });
  assert.equal(verified.code, 0, verified.stderr);
});

test('a damaged store still requires recovery', async t => {
  const made = await init(t);
  const warm = await check(made);
  assert.equal(warm.code, 0, warm.stderr);
  await stop(made);
  const loaded = await state.loadState(made.dir);
  const receiptsDir = path.join(loaded.storeDir, 'receipts');
  const day = fs.readdirSync(receiptsDir).sort().at(-1);
  // A torn last line: the file no longer ends with a newline.
  const file = path.join(receiptsDir, day);
  fs.truncateSync(file, fs.statSync(file).size - 1);
  // The gate fails closed: the call is denied without a receipt, the service refuses to start on
  // that store and says why, and verify names the same code. Nothing repairs the store on its own.
  const after = await check(made);
  assert.notEqual(after.code, 0);
  assert.equal(after.decision.decision, 'deny');
  assert.equal(after.decision.receipt, null);
  assert.match(fs.readFileSync(path.join(loaded.stateDir, 'service.log'), 'utf8'), /RECEIPT_RECOVERY_REQUIRED/);
  const verified = await run(['verify', '--project', made.dir, '--json'], { home: made.home });
  assert.equal(lastJSON(verified.stdout).errorCode, 'RECEIPT_RECOVERY_REQUIRED');
  assert.equal(fs.readFileSync(file).at(-1) === 10, false, 'the torn line is left as evidence');
});

test('init --for-image leaves no runtime state, and the next process decides', async t => {
  const made = await init(t, { forImage: true });
  assert.equal(made.init.service, 'stopped');
  assert.equal(made.init.forImage, true);
  const loaded = await state.loadState(made.dir);
  for (const name of ['runtime.json', 'service.lock', 'policy.lock']) assert.equal(fs.existsSync(path.join(loaded.stateDir, name)), false, name);
  assert.equal(fs.existsSync(path.join(loaded.storeDir, '.receipt-writer.lock')), false);
  const first = await check(made);
  assert.equal(first.code, 0, first.stderr);
  assert.equal(first.decision.decision, 'allow');
});
