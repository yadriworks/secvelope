// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { fork, spawnSync } = require('node:child_process');
const core = require('@yadriworks/secvelope-core');
const { ownedRoot, inventory, decision, copyOwnedTree } = require('./storage-fixtures');
const recovery = { code: 'RECEIPT_RECOVERY_REQUIRED' };
const options = root => ({ root, streamId: 'storage-stream' });

function lockChild(t, root, mode) {
  return new Promise((resolve, reject) => {
    const child = fork(path.join(__dirname, 'storage-lock-child.js'), [root, mode], { stdio: ['ignore', 'ignore', 'pipe', 'ipc'] });
    t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); });
    child.once('error', reject); child.once('message', () => resolve(child));
  });
}
function exited(child) { return child.exitCode !== null ? Promise.resolve() : new Promise(resolve => child.once('exit', resolve)); }

test('STORE-1: root must already be canonical owned 0700 and no missing root is created', async t => {
  const parent = ownedRoot(t), missing = path.join(parent, 'missing');
  await assert.rejects(core.receipts.keys.enroll(options(missing)));
  assert.equal(fs.existsSync(missing), false);
  const target = ownedRoot(t), link = path.join(parent, 'alias'); fs.symlinkSync(target, link);
  await assert.rejects(core.receipts.keys.enroll(options(link)));
  assert.deepEqual(fs.readdirSync(target), []);
  if (process.platform !== 'win32') {
    fs.chmodSync(target, 0o755);
    await assert.rejects(core.receipts.keys.enroll(options(target)));
    fs.chmodSync(target, 0o700);
  }
  await core.receipts.keys.enroll(options(target));
});

test('STORE-2: fixed directory namespaces reject symlinks instead of following material', async t => {
  for (const relative of ['receipts', 'keys', 'keys/generation-1']) {
    const root = ownedRoot(t), outside = ownedRoot(t);
    await core.receipts.keys.enroll(options(root));
    const source = path.join(root, relative), moved = path.join(outside, 'retained');
    fs.renameSync(source, moved); fs.symlinkSync(moved, source);
    await assert.rejects(core.receipts.keys.open(options(root)), recovery);
    assert.equal(fs.lstatSync(source).isSymbolicLink(), true);
  }
});

test('STORE-3: every owned metadata/key file rejects hardlink aliases and unsafe modes', async t => {
  for (const relative of ['stream-state.json', 'keys/generation-1/manifest.json', 'keys/generation-1/ed25519-private.pem', 'keys/generation-1/ed25519-public.pem', 'keys/generation-1/hmac.bin']) {
    const root = ownedRoot(t), outside = ownedRoot(t);
    await core.receipts.keys.enroll(options(root));
    const file = path.join(root, relative), alias = path.join(outside, 'alias');
    fs.linkSync(file, alias);
    await assert.rejects(core.receipts.keys.open(options(root)), recovery);
    fs.unlinkSync(alias);
    if (process.platform !== 'win32') {
      fs.chmodSync(file, 0o644);
      await assert.rejects(core.receipts.keys.open(options(root)), recovery);
      fs.chmodSync(file, 0o600);
    }
    await core.receipts.keys.open(options(root));
  }
});

test('STORE-4: complete inventory rejects abandoned temps, unexpected entries and over-cap visits', async t => {
  for (const relative of ['.tmp-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', '.tmp-attacker', 'keys/unknown', 'keys/generation-1/extra', 'receipts/ignored.txt']) {
    const root = ownedRoot(t);
    await core.receipts.keys.enroll(options(root));
    fs.writeFileSync(path.join(root, relative), 'preserve', { mode: 0o600 });
    const before = inventory(root);
    await assert.rejects(core.receipts.keys.open(options(root)), recovery);
    assert.deepEqual(inventory(root), before);
  }
  const root = ownedRoot(t);
  await core.receipts.keys.enroll(options(root));
  const dir = path.join(root, 'receipts');
  for (let index = 0; index < 4097; index += 1) fs.writeFileSync(path.join(dir, `unexpected-${index}`), '', { mode: 0o600 });
  let visits = 0;
  const original = fs.opendirSync;
  t.mock.method(fs, 'opendirSync', function open(file, ...args) {
    const handle = original.call(fs, file, ...args);
    if (file === dir) {
      const read = handle.readSync.bind(handle);
      handle.readSync = function next() { visits += 1; return read(); };
    }
    return handle;
  });
  await assert.rejects(core.receipts.keys.open(options(root)), recovery);
  assert.equal(visits, 4097);
});

test('STORE-5: held child-process locks wait asynchronously through empty, partial and live publication', async t => {
  for (const mode of ['empty', 'partial', 'live']) {
    const root = ownedRoot(t);
    await core.receipts.keys.enroll(options(root));
    const child = await lockChild(t, root, mode);
    let timerRan = false, completed = false;
    const pending = core.receipts.keys.open(options(root)).then(value => { completed = true; return value; });
    await new Promise(resolve => setTimeout(() => { timerRan = true; resolve(); }, 50));
    assert.equal(timerRan, true); assert.equal(completed, false);
    child.send('release');
    await exited(child); await pending;
    assert.equal(fs.existsSync(path.join(root, '.receipt-writer.lock')), false);
  }
});

test('STORE-6: only a validated same-host dead child owner is reclaimed', async t => {
  const root = ownedRoot(t); await core.receipts.keys.enroll(options(root));
  const child = await lockChild(t, root, 'dead'); await exited(child);
  await core.receipts.keys.open(options(root));
  assert.equal(fs.existsSync(path.join(root, '.receipt-writer.lock')), false);
  const dir = path.join(root, '.receipt-writer.lock'); fs.mkdirSync(dir, { mode: 0o700 });
  const started = performance.now();
  await assert.rejects(core.receipts.keys.open(options(root)), { code: 'RECEIPT_LOCK_BUSY' });
  assert.ok(performance.now() - started >= 4900);
  assert.equal(fs.existsSync(dir), true);
});

test('STORE-7: FIFO, hardlinked and oversized lock owners fail before content read', async t => {
  for (const kind of [...(process.platform === 'win32' ? [] : ['fifo']), 'hardlink', 'oversize', 'extra']) {
    const root = ownedRoot(t), outside = ownedRoot(t);
    await core.receipts.keys.enroll(options(root));
    const dir = path.join(root, '.receipt-writer.lock'); fs.mkdirSync(dir, { mode: 0o700 });
    const file = path.join(dir, `owner-${'a'.repeat(32)}.json`);
    if (kind === 'fifo') {
      const result = spawnSync('mkfifo', ['-m', '600', file]); assert.equal(result.status, 0);
    } else fs.writeFileSync(file, kind === 'oversize' ? Buffer.alloc(4097) : '{}', { mode: 0o600 });
    if (kind === 'hardlink') fs.linkSync(file, path.join(outside, 'owner-alias'));
    if (kind === 'extra') fs.writeFileSync(path.join(dir, 'extra'), '', { mode: 0o600 });
    const { child } = require('./process-fixtures');
    const probe = child(t, path.resolve(__dirname, '../..'), "const core=require('@yadriworks/secvelope-core');core.receipts.keys.open({root:process.argv.at(1),streamId:'storage-stream'}).then(()=>{process.stdout.write('unexpected-authority');process.exitCode=1;}).catch(error=>process.stdout.write(error.code));", [root], 2000);
    const result = await probe.done;
    assert.equal(result.code, 0, kind); assert.equal(result.signal, null, kind);
    assert.equal(result.stdout, 'RECEIPT_RECOVERY_REQUIRED', kind);
    assert.equal(fs.existsSync(file), true);
  }
});

test('STORE-8: short reads refuse a complete-store claim; short writes are completed before enrollment', async t => {
  const root = ownedRoot(t);
  const originalWrite = fs.writeSync;
  let partialWrites = 0;
  const writeMock = t.mock.method(fs, 'writeSync', function write(fd, buffer, offset, length, ...args) {
    const shortened = Math.min(length, 7); partialWrites += 1;
    return originalWrite.call(fs, fd, buffer, offset, shortened, ...args);
  });
  await core.receipts.keys.enroll(options(root));
  assert.ok(partialWrites > 20); writeMock.mock.restore();
  const state = path.join(root, 'stream-state.json'), target = fs.statSync(state);
  const originalRead = fs.readSync;
  const readMock = t.mock.method(fs, 'readSync', function read(fd, ...args) {
    const stat = fs.fstatSync(fd);
    if (stat.ino === target.ino && stat.dev === target.dev) return 0;
    return originalRead.call(fs, fd, ...args);
  });
  await assert.rejects(core.receipts.keys.open(options(root)), recovery);
  readMock.mock.restore(); await core.receipts.keys.open(options(root));
});

test('STORE-9: receipt hardlinks and torn tails preserve evidence and reject reopened owner operations', async t => {
  const root = ownedRoot(t), outside = ownedRoot(t);
  const authority = await core.receipts.keys.enroll(options(root));
  const writer = core.receipts.createWriter(authority), ack = await writer.writeDecision(decision()); await writer.close();
  const file = path.join(root, 'receipts', ack.fileKey), alias = path.join(outside, 'receipt');
  fs.linkSync(file, alias); await assert.rejects(core.receipts.keys.open(options(root)), recovery);
  fs.unlinkSync(alias); fs.appendFileSync(file, '{"torn":');
  const before = fs.readFileSync(file);
  await assert.rejects(core.receipts.keys.open(options(root)), recovery);
  assert.deepEqual(fs.readFileSync(file), before);
});

test('STORE-10: production lock publication and release boundaries keep actual contenders outside', async t => {
  const { runtimeCopy, replaceOnce, child, until } = require('./process-fixtures');
  const program = "const core=require('@yadriworks/secvelope-core');core.receipts.keys.open({root:process.argv.at(1),streamId:'storage-stream'}).then(()=>process.stdout.write('opened')).catch(error=>{process.stderr.write(error.code);process.exitCode=1;});";
  const pauseSource = "function fixturePause(){const marker=process.argv.at(2),release=process.argv.at(3);if(!marker)return;fs.writeFileSync(marker,'paused');const deadline=Date.now()+10000;while(!fs.existsSync(release)){if(Date.now()>deadline)throw Error('private-barrier-timeout');Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,5);}}\n";
  const seams = [
    ['mkdir', "try { fs.mkdirSync(dir, { mode: 0o700 }); }\n    catch", "try { fs.mkdirSync(dir, { mode: 0o700 }); fixturePause(); }\n    catch"],
    ['exclusive-open', 'const before = fstat(fd);', "if (file.includes('.receipt-writer.lock')) fixturePause(); const before = fstat(fd);"],
    ['partial-write', 'if (!before.isFile() || before.nlink !== 1 || !ownedMode(before, mode)) fail();\n    writeAll(fd, bytes);', "if (!before.isFile() || before.nlink !== 1 || !ownedMode(before, mode)) fail();\n    if (file.includes('.receipt-writer.lock')) { fs.writeSync(fd, bytes, 0, 1); fixturePause(); writeAll(fd, bytes.subarray(1)); } else writeAll(fd, bytes);"],
    ['unlink', 'fs.unlinkSync(file); fs.rmdirSync(dir); fsyncDir(root);', 'fs.unlinkSync(file); fixturePause(); fs.rmdirSync(dir); fsyncDir(root);'],
  ];
  for (const [name, before, after] of seams) {
    const root = ownedRoot(t); await core.receipts.keys.enroll(options(root));
    const copy = runtimeCopy(t);
    replaceOnce(copy.destination, 'src/store/local-backend.js', 'const OWNED = new Map();', `const OWNED = new Map();\n${pauseSource}`);
    replaceOnce(copy.destination, 'src/store/local-backend.js', before, after);
    const marker = path.join(copy.folder, 'paused'), release = path.join(copy.folder, 'release');
    const owner = child(t, copy.folder, program, [root, marker, release]);
    await until(() => fs.existsSync(marker));
    const contender = child(t, copy.folder, program, [root]);
    let completed = false; contender.done.then(() => { completed = true; });
    await new Promise(resolve => setTimeout(resolve, 75));
    assert.equal(completed, false, name);
    fs.writeFileSync(release, 'release');
    const first = await owner.done, second = await contender.done;
    assert.equal(first.code, 0, `${name}: ${first.stderr}`);
    assert.equal(second.code, 0, `${name}: ${second.stderr}`);
    assert.equal(first.stdout, 'opened'); assert.equal(second.stdout, 'opened');
    assert.equal(fs.existsSync(path.join(root, '.receipt-writer.lock')), false);
  }
});

test('STORE-11: captured authority rejects a byte-identical replacement root inode; explicit fresh open rebinds', async t => {
  const root = ownedRoot(t), outside = ownedRoot(t);
  const authority = await core.receipts.keys.enroll(options(root));
  const oldWriter = core.receipts.createWriter(authority); t.after(() => oldWriter.close());
  await oldWriter.writeDecision(decision('before-root-replacement'));
  const before = inventory(root), identity = fs.statSync(root, { bigint: true });
  const retained = path.join(outside, 'retained-original-root');
  fs.renameSync(root, retained); copyOwnedTree(retained, root);
  const replaced = fs.statSync(root, { bigint: true });
  assert.ok(replaced.dev !== identity.dev || replaced.ino !== identity.ino);
  assert.deepEqual(inventory(root), before);
  await assert.rejects(oldWriter.writeDecision(decision('stale-root')), { code: 'RECEIPT_KEY_INCOHERENT' });
  await assert.rejects(core.receipts.keys.rotate(authority), { code: 'RECEIPT_KEY_INCOHERENT' });
  await assert.rejects(core.receipts.exportBundle(authority), { code: 'RECEIPT_KEY_INCOHERENT' });
  assert.deepEqual(inventory(root), before);
  const fresh = await core.receipts.keys.open(options(root));
  const writer = core.receipts.createWriter(fresh); t.after(() => writer.close());
  assert.equal((await writer.writeDecision(decision('explicitly-rebound-root'))).committed, true);
  assert.deepEqual(inventory(retained), before);
});

test('STORE-12: an over-cap legacy history rolls into a sealed segment instead of refusing, and replay still finds legacy receipts', async t => {
  const { nearCapacityHistory, receiptBytes } = require('./storage-fixtures');
  const root = ownedRoot(t); await core.receipts.keys.enroll(options(root));
  const fixture = nearCapacityHistory(root, 'storage-stream');
  assert.equal(fixture.files, 2); assert.ok(fixture.count > 100 && fixture.count < 10000);
  assert.ok(fixture.remaining >= 2048 && fixture.remaining < 8192);
  assert.equal(receiptBytes(root), fixture.total);
  const legacy = inventory(root).filter(([name]) => name.startsWith('receipts'));
  // The native-crypto fixture is admitted through the actual complete owner
  // verifier before a public writer is constructed; no internal seam bypass.
  const reopened = await core.receipts.keys.open(options(root));
  const writer = core.receipts.createWriter(reopened); t.after(() => writer.close());
  const fitting = await writer.writeDecision(decision('capacity-small-positive'));
  assert.equal(fitting.committed, true); assert.equal(fitting.duplicate, false); assert.equal(fitting.ordinal, 0);
  assert.deepEqual(fs.readdirSync(path.join(root, 'segments')).sort(), ['000001.seal', '000002']);
  assert.deepEqual(inventory(root).filter(([name]) => name.startsWith('receipts')), legacy);
  assert.equal(receiptBytes(root), fixture.total);
  const large = { ...decision('capacity-large-positive'), agentId: '雪'.repeat(128), toolName: '雪'.repeat(128),
    layer: 'l'.repeat(128), policyRevision: '雪'.repeat(128), policyPointer: '/' + 'x'.repeat(1023),
    reasonCodes: Array(32).fill('r'.repeat(128)) };
  const accepted = await writer.writeDecision(large);
  assert.equal(accepted.committed, true); assert.equal(accepted.duplicate, false); assert.equal(accepted.ordinal, 1);
  const before = inventory(root);
  const duplicate = await writer.writeDecision(fixture.firstRecord);
  assert.equal(duplicate.committed, true); assert.equal(duplicate.duplicate, true);
  assert.equal(duplicate.fileKey, fixture.firstKey); assert.equal(duplicate.ordinal, 0);
  assert.equal(duplicate.hash, fixture.firstLine.event.hash);
  assert.deepEqual(inventory(root), before);
  await core.receipts.keys.open(options(root));
  // The legacy fixture reaches the former aggregate 8 MiB stream ceiling; it
  // is now sealed whole, and each legacy file stays below the per-file limit.
  for (const key of fs.readdirSync(path.join(root, 'receipts'))) assert.ok(fs.statSync(path.join(root, 'receipts', key)).size < 8388608);
});
