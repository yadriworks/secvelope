// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn, execFileSync } = require('node:child_process');
const { once } = require('node:events');
const { receipts } = require('@yadriworks/secvelope-core');
const { initialize, status, setMode, loadState, readRuntime } = require('../packages/cli/lib/state.cjs');
const { startService, requestService } = require('../packages/cli/lib/service.cjs');
const cleanups = new Map();
function project(t) {
  const folder = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-service-')));
  cleanups.set(folder, []);
  t.after(async () => { try { for (const cleanup of cleanups.get(folder)) await cleanup(); } finally { cleanups.delete(folder); fs.rmSync(folder, { recursive: true, force: true }); } });
  fs.writeFileSync(path.join(folder, 'README.md'), 'public fixture');
  fs.writeFileSync(path.join(folder, '.env'), 'synthetic-secret-value');
  fs.mkdirSync(path.join(folder, 'docs')); fs.mkdirSync(path.join(folder, 'drafts'));
  return folder;
}
function call(id, file = 'README.md') {
  return { decisionId: id, sessionId: 'test-session', toolName: 'Read', toolInput: { file_path: file }, occurredAt: '2026-09-25T12:00:00.000Z' };
}
function inventory(folder) {
  return fs.readdirSync(folder).sort().flatMap(name => {
    const file = path.join(folder, name), stat = fs.lstatSync(file);
    return stat.isDirectory() ? [[file, 'directory', stat.mode & 0o777], ...inventory(file)] : [[file, fs.readFileSync(file).toString('base64'), stat.mode & 0o777]];
  });
}
async function rawRequest(runtime, { token = runtime.token, route = '/health', method = 'GET', body, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request({ host: '127.0.0.1', port: runtime.port, path: route, method, agent: false,
      headers: { host: `127.0.0.1:${runtime.port}`, authorization: `Bearer ${token}`, 'content-type': 'application/json', ...headers } }, response => {
      const chunks = []; response.on('data', bytes => chunks.push(bytes));
      response.on('end', () => resolve({ status: response.statusCode, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) }));
    });
    request.setTimeout(5000, () => request.destroy(new Error('fixture request timeout')));
    request.on('error', reject); request.end(body);
  });
}
async function service(t, folder) {
  const handle = await startService(folder); cleanups.get(folder).push(() => handle.close()); return handle;
}
async function childService(t, folder) {
  const source = "const{startService}=require(process.argv.at(1));startService(process.argv.at(2)).then(s=>process.send({address:s.address})).catch(e=>{process.send({error:e.code});process.exitCode=1;});";
  const child = spawn(process.execPath, ['-e', source, path.resolve(__dirname, '../packages/cli/lib/service.cjs'), folder], { stdio: ['ignore', 'ignore', 'pipe', 'ipc'] });
  let stderr = ''; child.stderr.on('data', value => { stderr += value; });
  const exited = once(child, 'exit');
  cleanups.get(folder).push(async () => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); await exited; });
  const timer = setTimeout(() => child.kill('SIGKILL'), 10000);
  try {
    const ready = await Promise.race([once(child, 'message').then(values => values.at(0)), exited.then(() => { throw new Error(`child startup failed: ${stderr}`); })]);
    assert.equal(ready.error, undefined); child.disconnect();
    return { child, exited };
  } finally { clearTimeout(timer); }
}

test('init refuses a project whose drafts is a plain file, before writing any state, and succeeds once it is a directory', async t => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-layout-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  fs.writeFileSync(path.join(folder, 'drafts'), 'not a directory');
  await assert.rejects(initialize(folder), (err) => err.code === 'SECVELOPE_PROJECT_LAYOUT');
  assert.ok(!fs.existsSync(path.join(folder, '.secvelope')), 'no state may be written on refusal');
  fs.unlinkSync(path.join(folder, 'drafts'));
  const initial = await initialize(folder);
  assert.ok(initial);
  assert.ok(fs.statSync(path.join(folder, 'drafts')).isDirectory(), 'init creates the creation root');
  await initialize(folder);
  assert.ok(fs.statSync(path.join(folder, 'drafts')).isDirectory(), 're-init keeps it');
});

test('SERVICE-1: initialization verifies three signed selected-mode self-tests and preserves existing policy, keys and history on rerun', async t => {
  const folder = project(t), initial = await initialize(folder);
  assert.equal(initial.mode, 'audit'); assert.equal(initial.receiptVerification.streamRecordCount, 3); assert.equal(initial.receiptVerification.scope, "latest-segment");
  const state = await loadState(folder), authority = await receipts.keys.open({ root: state.storeDir, streamId: state.config.streamId });
  const bundle = JSON.parse((await receipts.exportBundle(authority)).toString('utf8'));
  const records = bundle.manifest.files.flatMap(file => file.records).map(row => JSON.parse(Buffer.from(JSON.parse(Buffer.from(row.rawBytes, 'base64').toString('utf8')).eventBytes, 'base64').toString('utf8')));
  assert.equal(records.length, 3);
  assert.ok(records.every(record => record.mode === 'audit' && record.sessionId === 'secvelope-synthetic-self-test'));
  assert.equal(records.at(1).originalDecision, 'deny'); assert.equal(records.at(1).effectiveDecision, 'allow');
  const policyFile = path.join(state.stateDir, 'policy.json'), policy = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
  policy.description = 'preserve owner edits'; fs.writeFileSync(policyFile, JSON.stringify(policy));
  const before = inventory(state.stateDir);
  const repeated = await initialize(folder, { mode: 'enforce' });
  assert.equal(repeated.mode, 'audit'); assert.deepEqual(inventory(state.stateDir), before);
});

test('SERVICE-2: unknown, partial, symlinked or lost-history enrollment is refused without regeneration', async t => {
  const folder = project(t), stateDir = path.join(folder, '.secvelope');
  fs.mkdirSync(stateDir, { mode: 0o700 }); fs.writeFileSync(path.join(stateDir, 'unowned'), 'keep', { mode: 0o600 });
  await assert.rejects(initialize(folder), { code: 'SECVELOPE_STATE_UNKNOWN' });
  assert.equal(fs.readFileSync(path.join(stateDir, 'unowned'), 'utf8'), 'keep');
  fs.unlinkSync(path.join(stateDir, 'unowned'));
  await assert.rejects(initialize(folder), { code: 'SECVELOPE_STATE_INCOMPLETE' });
  fs.rmdirSync(stateDir); fs.symlinkSync(path.join(folder, 'docs'), stateDir);
  await assert.rejects(initialize(folder), { code: 'SECVELOPE_STATE_UNSAFE' });
  fs.unlinkSync(stateDir); await initialize(folder);
  const state = await loadState(folder), history = path.join(state.storeDir, 'receipts');
  fs.renameSync(history, path.join(folder, 'preserved-history'));
  await assert.rejects(initialize(folder)); assert.equal(fs.existsSync(history), false);
  assert.ok(fs.readdirSync(path.join(folder, 'preserved-history')).length > 0);
});

test('SERVICE-3: real service binds numeric loopback and rejects absent/wrong-boot auth, Origin, Host and admin routes', async t => {
  const folder = project(t); await initialize(folder); const handle = await service(t, folder);
  assert.equal(handle.server.address().address, '127.0.0.1');
  const runtime = await readRuntime(folder);
  for (const token of ['', 'wrong-boot-token']) assert.equal((await rawRequest(runtime, { token })).status, 401);
  assert.equal((await rawRequest(runtime, { headers: { origin: 'https://attacker.invalid' } })).status, 403);
  assert.equal((await rawRequest(runtime, { headers: { host: 'attacker.invalid' } })).status, 403);
  assert.equal((await rawRequest(runtime, { method: 'POST', route: '/policy', body: '{}' })).status, 404);
  const health = await requestService(folder, '/health'); assert.equal(health.bootId, runtime.bootId);
  const visible = JSON.stringify(await requestService(folder, '/status')); assert.ok(!visible.includes(runtime.token));
  await assert.rejects(startService(folder), { code: 'SECVELOPE_SERVICE_ALREADY_RUNNING' });
});

test('SERVICE-4: allow and deny responses follow durable signed receipts; replay is stable and current policy takes effect', async t => {
  const folder = project(t); await initialize(folder, { mode: 'enforce' }); await service(t, folder);
  const permitted = await requestService(folder, '/evaluate', { method: 'POST', body: call('allow-1') });
  assert.equal(permitted.record.effectiveDecision, 'allow'); assert.equal(permitted.receipt.committed, true);
  const denied = await requestService(folder, '/evaluate', { method: 'POST', body: call('deny-1', '.env') });
  assert.equal(denied.record.effectiveDecision, 'deny'); assert.equal(denied.receipt.committed, true);
  const replay = await requestService(folder, '/evaluate', { method: 'POST', body: call('allow-1') });
  assert.equal(replay.receipt.duplicate, true); assert.equal(replay.receipt.hash, permitted.receipt.hash);
  const exported = await requestService(folder, '/export');
  const bytes = Buffer.from(exported.bundleBase64, 'base64');
  const report = receipts.verifyBundle(bytes, { publicKeys: exported.publicKeys, expectedContext: { streamId: exported.streamId } });
  assert.equal(report.valid, true); assert.equal(report.chainVerified, true);
  const bundle = JSON.parse(bytes.toString('utf8')); assert.equal(bundle.manifest.recordCount, 5);
  assert.ok(bundle.manifest.files.flatMap(file => file.records).some(record => record.eventId === permitted.record.decisionId && record.hash === permitted.receipt.hash));
  await setMode(folder, 'audit');
  const audited = await requestService(folder, '/evaluate', { method: 'POST', body: call('audit-1', '.env') });
  assert.equal(audited.record.originalDecision, 'deny'); assert.equal(audited.record.effectiveDecision, 'allow');
  const policyFile = path.join(folder, '.secvelope', 'policy.json'); fs.writeFileSync(policyFile, '{broken');
  await assert.rejects(requestService(folder, '/evaluate', { method: 'POST', body: call('invalid-policy') }));
});

test('SERVICE-5: oversized/malformed requests and unusable receipt storage cannot return permits or raw input', async t => {
  const folder = project(t); await initialize(folder, { mode: 'enforce' }); await service(t, folder);
  const runtime = await readRuntime(folder);
  assert.equal((await rawRequest(runtime, { route: '/evaluate', method: 'POST', body: '{secret raw malformed' })).status, 400);
  assert.equal((await rawRequest(runtime, { route: '/evaluate', method: 'POST', body: JSON.stringify({ input: 'x'.repeat(270336) }) })).status, 413);
  const state = await loadState(folder), receiptFiles = fs.readdirSync(path.join(state.storeDir, 'receipts'));
  fs.appendFileSync(path.join(state.storeDir, 'receipts', receiptFiles.at(0)), 'malformed-secret-tail\n');
  const result = await rawRequest(runtime, { route: '/evaluate', method: 'POST', body: JSON.stringify(call('uncommittable')) });
  assert.equal(result.status, 503); assert.equal(result.body.record, undefined);
  assert.ok(!JSON.stringify(result).includes('malformed-secret-tail'));
});

test('SERVICE-6: actual child service stops through authenticated route and restarts with new token while preserving history', async t => {
  const folder = project(t); await initialize(folder, { mode: 'enforce' });
  const first = await childService(t, folder), previous = await readRuntime(folder);
  await requestService(folder, '/evaluate', { method: 'POST', body: call('before-restart') });
  assert.equal((await requestService(folder, '/stop', { method: 'POST' })).stopping, true);
  assert.equal((await first.exited).at(0), 0); assert.equal(await readRuntime(folder), null);
  const second = await childService(t, folder), current = await readRuntime(folder);
  assert.notEqual(current.bootId, previous.bootId); assert.notEqual(current.token, previous.token);
  assert.equal((await rawRequest(current, { token: previous.token })).status, 401);
  const repeated = await requestService(folder, '/evaluate', { method: 'POST', body: call('before-restart') });
  assert.equal(repeated.receipt.duplicate, true); assert.equal((await status(folder)).receiptVerification.streamRecordCount, 4);
  await requestService(folder, '/stop', { method: 'POST' }); assert.equal((await second.exited).at(0), 0);
});

test('SERVICE-7: receipt fsync failure refuses permission and never exposes raw tool input', async t => {
  const folder = project(t); await initialize(folder, { mode: 'enforce' }); await service(t, folder);
  const original = fs.fsyncSync;
  fs.fsyncSync = () => { const error = new Error('synthetic private storage detail'); error.code = 'EIO'; throw error; };
  try {
    const result = await rawRequest(await readRuntime(folder), { route: '/evaluate', method: 'POST', body: JSON.stringify(call('disk-failure')) });
    assert.equal(result.status, 503); assert.equal(result.body.record, undefined); assert.ok(!JSON.stringify(result).includes('private storage'));
  } finally { fs.fsyncSync = original; }
});

test('SERVICE-8: missing service lock does not permit duplicate ownership and health cannot report a broken policy ready', async t => {
  const folder = project(t); await initialize(folder); await service(t, folder);
  const lock = path.join(folder, '.secvelope', 'service.lock'), held = fs.readFileSync(lock);
  fs.unlinkSync(lock);
  await assert.rejects(startService(folder), { code: 'SECVELOPE_SERVICE_ALREADY_RUNNING' });
  // A runtime.json no service.lock names is not asked: its token is not sent.
  await assert.rejects(requestService(folder, '/health'), { code: 'SECVELOPE_SERVICE_NOT_RUNNING', holderGone: true });
  fs.writeFileSync(lock, held, { mode: 0o600, flag: 'wx' });
  fs.writeFileSync(path.join(folder, '.secvelope', 'policy.json'), 'broken-policy');
  await assert.rejects(requestService(folder, '/health'), { code: 'SECVELOPE_STATE_INVALID' });
});

test('SERVICE-9: local client deadline bounds slow responses and does not reveal the private token', async t => {
  const folder = project(t); await initialize(folder);
  const server = http.createServer((_request, response) => { response.writeHead(200, { 'content-type': 'application/json' }); response.write('{'); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  cleanups.get(folder).push(() => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }));
  const { writeRuntime } = require('../packages/cli/lib/state.cjs');
  const bootId = '11111111-1111-1111-1111-111111111111', loaded = await loadState(folder);
  // The lock a running service holds for that boot: a record the lock does not name is never asked.
  fs.writeFileSync(path.join(loaded.stateDir, 'service.lock'), `${JSON.stringify({ version: 1, owner: 'secvelope-cli', enrollmentId: loaded.config.enrollmentId, bootId, pid: process.pid, ...require('../packages/cli/lib/lock-holder.cjs').holderFields() })}\n`, { mode: 0o600, flag: 'wx' });
  await writeRuntime(folder, { port: server.address().port, pid: process.pid, bootId, token: '1'.repeat(64) });
  await assert.rejects(requestService(folder, '/health', { timeoutMs: 100 }), { code: 'SECVELOPE_SERVICE_TIMEOUT' });
});


test('SERVICE-10: new enrollment keeps private keys and runtime credentials out of ordinary Git additions', async t => {
  const folder = project(t); await initialize(folder);
  execFileSync('git', ['init', '--quiet', folder]);
  const state = await loadState(folder);
  assert.equal(fs.readFileSync(path.join(state.stateDir, '.gitignore'), 'utf8'), '*\n');
  const ignored = execFileSync('git', ['check-ignore', '.secvelope/config.json', '.secvelope/policy.json', '.secvelope/store'], { cwd: folder, encoding: 'utf8' }).trim().split('\n');
  assert.deepEqual(ignored, ['.secvelope/config.json', '.secvelope/policy.json', '.secvelope/store']);
  execFileSync('git', ['add', '.'], { cwd: folder });
  const staged = execFileSync('git', ['ls-files'], { cwd: folder, encoding: 'utf8' });
  assert.ok(!staged.includes('.secvelope/')); assert.ok(staged.includes('README.md'));
});

test('SERVICE-11: runtime disappearance is the final shutdown fence after the owned service lock is released', async t => {
  const folder = project(t); await initialize(folder); const handle = await service(t, folder);
  const runtime = path.join(folder, '.secvelope', 'runtime.json');
  const lock = path.join(folder, '.secvelope', 'service.lock');
  const unlink = fs.unlinkSync;
  let observed = false, lockPresentAtFence = null;
  fs.unlinkSync = function (file) {
    if (file === runtime) { observed = true; lockPresentAtFence = fs.existsSync(lock); }
    return unlink.apply(this, arguments);
  };
  try { await handle.close(); } finally { fs.unlinkSync = unlink; }
  assert.equal(observed, true);
  assert.equal(lockPresentAtFence, false);
  assert.equal(await readRuntime(folder), null);
  const restarted = await service(t, folder);
  assert.notEqual(restarted.bootId, handle.bootId);
  assert.equal((await readRuntime(folder)).bootId, restarted.bootId);
});
