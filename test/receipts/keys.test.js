// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const core = require('@yadriworks/secvelope-core');
const { ownedRoot, inventory, updateManifest, sha, writeJSON, decision } = require('./storage-fixtures');
const recovery = { code: 'RECEIPT_RECOVERY_REQUIRED' };

test('KEYS-1: explicit enrollment is stable, frozen and reopen preserves all generation bytes', async t => {
  const root = ownedRoot(t);
  const authority = await core.receipts.keys.enroll({ root, streamId: 'stream-one' });
  assert.deepEqual(Object.keys(authority).sort(), ['chain', 'generationBinding', 'publicKeys', 'signer', 'store', 'streamId']);
  assert.equal(Object.isFrozen(authority), true);
  assert.equal(Object.isFrozen(authority.publicKeys.keys), true);
  assert.deepEqual(Object.keys(authority.store), []);
  const first = inventory(root);
  const reopened = await core.receipts.keys.open({ root, streamId: 'stream-one' });
  const repeated = await core.receipts.keys.enroll({ root, streamId: 'stream-one' });
  assert.deepEqual(reopened.publicKeys, authority.publicKeys);
  assert.deepEqual(repeated.publicKeys, authority.publicKeys);
  assert.deepEqual(inventory(root), first);
  await assert.rejects(core.receipts.keys.enroll({ root, streamId: 'other-stream' }), recovery);
  assert.deepEqual(inventory(root), first);
});

test('KEYS-2: key factories reject caller hooks and unsupported fields without invocation', async t => {
  const root = ownedRoot(t);
  let calls = 0;
  const getter = {}; Object.defineProperty(getter, 'root', { enumerable: true, get() { calls += 1; return root; } });
  Object.defineProperty(getter, 'streamId', { enumerable: true, value: 'stream-one' });
  const proxy = new Proxy({}, { ownKeys() { calls += 1; throw Error('private-marker'); }, get() { calls += 1; throw Error('private-marker'); } });
  for (const options of [getter, proxy, { root, streamId: 'stream-one', clock() { calls += 1; } }, { root, streamId: 'stream-one', unknown: true }]) {
    await assert.rejects(core.receipts.keys.enroll(options), { code: 'RECEIPT_INPUT_INVALID' });
    await assert.rejects(core.receipts.keys.open(options), { code: 'RECEIPT_INPUT_INVALID' });
  }
  assert.equal(calls, 0); assert.deepEqual(fs.readdirSync(root), []);
});

test('KEYS-3: generation authority rejects mixed, forged and changed material before disk mutation', async t => {
  const root = ownedRoot(t), otherRoot = ownedRoot(t);
  const first = await core.receipts.keys.enroll({ root, streamId: 'stream-one' });
  const other = await core.receipts.keys.enroll({ root: otherRoot, streamId: 'stream-one' });
  const before = inventory(root);
  for (const forged of [ { ...first, store: other.store }, { ...first, generationBinding: other.generationBinding },
    { ...first, chain: other.chain }, { ...first, signer: other.signer }, { ...first, publicKeys: other.publicKeys },
    { ...first, store: {} }, { ...first, signer: new Proxy(first.signer, {}) } ]) {
    assert.throws(() => core.receipts.createWriter(forged), error => ['RECEIPT_INPUT_INVALID', 'RECEIPT_KEY_INCOHERENT'].includes(error.code));
    await assert.rejects(core.receipts.keys.rotate(forged), error => ['RECEIPT_INPUT_INVALID', 'RECEIPT_KEY_INCOHERENT'].includes(error.code));
  }
  first.chain.configure({ hashChainSecret: Buffer.alloc(32, 7) });
  assert.throws(() => core.receipts.createWriter(first), { code: 'RECEIPT_KEY_INCOHERENT' });
  assert.deepEqual(inventory(root), before);
});

test('KEYS-4: private/public pair and HMAC-derived IDs are checked after metadata hashes are updated', async t => {
  for (const kind of ['private-pair', 'hmac-id', 'retained-key']) {
    const root = ownedRoot(t);
    let authority = await core.receipts.keys.enroll({ root, streamId: 'stream-one' });
    if (kind === 'retained-key') authority = await core.receipts.keys.rotate(authority);
    if (kind === 'private-pair') {
      const privateFile = path.join(root, 'keys', 'generation-1', 'ed25519-private.pem');
      const pair = crypto.generateKeyPairSync('ed25519');
      fs.writeFileSync(privateFile, pair.privateKey.export({ format: 'pem', type: 'pkcs8' }));
      updateManifest(root, manifest => { manifest.signer.privateSha256 = sha(fs.readFileSync(privateFile)); });
    } else if (kind === 'hmac-id') updateManifest(root, manifest => { manifest.chain.keyId = 'synthetic-other-id'; });
    else updateManifest(root, manifest => { manifest.retained.chains.at(0).secretSha256 = '0'.repeat(64); });
    const before = inventory(root);
    await assert.rejects(core.receipts.keys.open({ root, streamId: 'stream-one' }), recovery);
    await assert.rejects(core.receipts.keys.enroll({ root, streamId: 'stream-one' }), recovery);
    assert.deepEqual(inventory(root), before);
  }
});

test('KEYS-5: rotation preserves history keys, stale handles fail and sixteen generations never evict', async t => {
  const root = ownedRoot(t);
  let authority = await core.receipts.keys.enroll({ root, streamId: 'stream-one' });
  const old = authority;
  for (let generation = 2; generation <= 16; generation += 1) {
    authority = await core.receipts.keys.rotate(authority);
    assert.equal(authority.publicKeys.keys.length, generation);
  }
  const before = inventory(root);
  await assert.rejects(core.receipts.keys.rotate(old), { code: 'RECEIPT_KEY_INCOHERENT' });
  await assert.rejects(core.receipts.keys.rotate(authority), { code: 'RECEIPT_LIMIT_EXCEEDED' });
  assert.deepEqual(inventory(root), before);
  assert.deepEqual((await core.receipts.keys.open({ root, streamId: 'stream-one' })).publicKeys, authority.publicKeys);
});

test('KEYS-6: sticky started state refuses erased history and open never initializes missing state', async t => {
  const root = ownedRoot(t);
  const authority = await core.receipts.keys.enroll({ root, streamId: 'stream-one' });
  const writer = core.receipts.createWriter(authority);
  const ack = await writer.writeDecision(decision()); await writer.close();
  assert.equal(ack.committed, true);
  const dayFile = path.join(root, 'receipts', ack.fileKey);
  const saved = fs.readFileSync(dayFile); fs.unlinkSync(dayFile);
  await assert.rejects(core.receipts.keys.open({ root, streamId: 'stream-one' }), recovery);
  assert.deepEqual(fs.readdirSync(path.join(root, 'receipts')), []);
  fs.writeFileSync(dayFile, saved, { mode: 0o600 });
  await core.receipts.keys.open({ root, streamId: 'stream-one' });
  fs.unlinkSync(path.join(root, 'stream-state.json'));
  const before = inventory(root);
  await assert.rejects(core.receipts.keys.open({ root, streamId: 'stream-one' }), recovery);
  assert.deepEqual(inventory(root), before);
});

test('KEYS-7: transition intent and incomplete enrolled state require recovery without repair', async t => {
  const root = ownedRoot(t);
  const authority = await core.receipts.keys.enroll({ root, streamId: 'stream-one' });
  writeJSON(path.join(root, 'keys', 'transition.json'), { type: 'ringwall-receipt-key-transition', version: 1, streamId: 'stream-one', fromGeneration: 1, toGeneration: 2, previousStateSha256: sha(fs.readFileSync(path.join(root, 'stream-state.json'))) });
  const before = inventory(root);
  await assert.rejects(core.receipts.keys.open({ root, streamId: 'stream-one' }), recovery);
  await assert.rejects(core.receipts.keys.rotate(authority), recovery);
  assert.deepEqual(inventory(root), before);
});

// Filesystem faults are injected only in this test process. Each fault fires
// at an actual owned operation; no callback/test option is added to the API.
function injectPublicationFault(t, root, generation, phase) {
  const originalOpen = fs.openSync, originalSync = fs.fsyncSync, originalRename = fs.renameSync, originalUnlink = fs.unlinkSync;
  const descriptors = new Map(); let fired = false, renamed = false, removedIntent = false;
  function fault() { fired = true; throw Object.assign(new Error('private-injected-detail'), { code: 'EIO' }); }
  const openMock = t.mock.method(fs, 'openSync', function open(file, ...args) { const fd = originalOpen.call(fs, file, ...args); descriptors.set(fd, file); return fd; });
  // On Windows fsyncDir checks identity instead of opening a directory
  // descriptor. Fault that same publication boundary at the metadata read.
  const lstat = fs.lstatSync;
  const directoryMock = process.platform === 'win32' && t.mock.method(fs, 'lstatSync', (file, ...args) => {
    if (!fired && ((phase === 'generation-directory' && file === path.join(root, 'keys', 'generation-' + generation)) ||
        (phase === 'state-directory' && renamed && file === root) ||
        (phase === 'completed-intent-directory' && removedIntent && file === path.join(root, 'keys'))) &&
        new Error().stack.includes('fsyncDir')) fault();
    return lstat(file, ...args);
  });
  const syncMock = t.mock.method(fs, 'fsyncSync', function sync(fd) {
    const file = descriptors.get(fd), dir = path.join(root, 'keys', `generation-${generation}`);
    const files = new Map([
      ['intent-file', path.join(root, 'keys', 'transition.json')], ['private-file', path.join(dir, 'ed25519-private.pem')],
      ['public-file', path.join(dir, 'ed25519-public.pem')], ['hmac-file', path.join(dir, 'hmac.bin')],
      ['manifest-file', path.join(dir, 'manifest.json')], ['generation-directory', dir],
    ]);
    const target = files.get(phase);
    if (!fired && ((target && file === target) || (phase === 'state-temp' && typeof file === 'string' && file.startsWith(path.join(root, '.tmp-'))) || (phase === 'state-directory' && renamed && file === root) || (phase === 'completed-intent-directory' && removedIntent && file === path.join(root, 'keys')))) fault();
    return originalSync.call(fs, fd);
  });
  const renameMock = t.mock.method(fs, 'renameSync', function rename(from, to) {
    if (to === path.join(root, 'stream-state.json')) {
      if (!fired && phase === 'state-rename-before') fault();
      const result = originalRename.call(fs, from, to); renamed = true;
      if (!fired && phase === 'state-rename-after') fault();
      return result;
    }
    return originalRename.call(fs, from, to);
  });
  const unlinkMock = t.mock.method(fs, 'unlinkSync', function unlink(file) {
    if (file === path.join(root, 'keys', 'transition.json')) {
      if (!fired && phase === 'intent-unlink-before') fault();
      const result = originalUnlink.call(fs, file); removedIntent = true;
      if (!fired && phase === 'intent-unlink-after') fault();
      return result;
    }
    return originalUnlink.call(fs, file);
  });
  return { fired: () => fired, restore() { if (directoryMock) directoryMock.mock.restore(); openMock.mock.restore(); syncMock.mock.restore(); renameMock.mock.restore(); unlinkMock.mock.restore(); } };
}
const publicationFaults = ['intent-file', 'private-file', 'public-file', 'hmac-file', 'manifest-file', 'generation-directory', 'state-temp', 'state-rename-before', 'state-rename-after', 'state-directory', 'intent-unlink-before', 'intent-unlink-after', 'completed-intent-directory'];

test('KEYS-8: enrollment faults retain intent or partial state and never return authority', async t => {
  for (const phase of publicationFaults) {
    const root = ownedRoot(t), fault = injectPublicationFault(t, root, 1, phase);
    await assert.rejects(core.receipts.keys.enroll({ root, streamId: 'stream-one' }), error => error.code === 'RECEIPT_STORAGE_UNAVAILABLE' && !error.message.includes('private-injected-detail'), phase);
    assert.equal(fault.fired(), true, phase); fault.restore();
    const before = inventory(root);
    if (phase === 'intent-unlink-after' || phase === 'completed-intent-directory') {
      const reopened = await core.receipts.keys.open({ root, streamId: 'stream-one' });
      assert.equal(reopened.publicKeys.keys.length, 1);
    } else await assert.rejects(core.receipts.keys.open({ root, streamId: 'stream-one' }), recovery, phase);
    assert.deepEqual(inventory(root), before, phase);
  }
});

test('KEYS-9: rotation faults never ACK a mixed generation; only complete published material can reopen', async t => {
  for (const phase of publicationFaults) {
    const root = ownedRoot(t), authority = await core.receipts.keys.enroll({ root, streamId: 'stream-one' });
    const firstManifest = fs.readFileSync(path.join(root, 'keys', 'generation-1', 'manifest.json'));
    const fault = injectPublicationFault(t, root, 2, phase);
    await assert.rejects(core.receipts.keys.rotate(authority), { code: 'RECEIPT_STORAGE_UNAVAILABLE' }, phase);
    assert.equal(fault.fired(), true, phase); fault.restore();
    assert.deepEqual(fs.readFileSync(path.join(root, 'keys', 'generation-1', 'manifest.json')), firstManifest, phase);
    const before = inventory(root);
    if (phase === 'intent-unlink-after' || phase === 'completed-intent-directory') {
      const reopened = await core.receipts.keys.open({ root, streamId: 'stream-one' });
      assert.equal(reopened.publicKeys.keys.length, 2);
      await assert.rejects(core.receipts.keys.rotate(authority), { code: 'RECEIPT_KEY_INCOHERENT' });
    } else await assert.rejects(core.receipts.keys.open({ root, streamId: 'stream-one' }), recovery, phase);
    assert.deepEqual(inventory(root), before, phase);
  }
});

test('KEYS-10: state temporary authority requires the current exact path, token and file identity', async t => {
  for (const attack of ['extra-temp', 'replaced-identity']) {
    const root = ownedRoot(t), outside = ownedRoot(t);
    const authority = await core.receipts.keys.enroll({ root, streamId: 'stream-one' });
    const state = fs.readFileSync(path.join(root, 'stream-state.json'));
    const original = fs.openSync; let injected = false;
    const mock = t.mock.method(fs, 'openSync', function open(file, ...args) {
      const fd = original.call(fs, file, ...args);
      if (!injected && typeof file === 'string' && file.startsWith(path.join(root, '.tmp-'))) {
        injected = true;
        if (attack === 'extra-temp') fs.writeFileSync(path.join(root, '.tmp-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'), 'unowned', { mode: 0o600 });
        else { fs.renameSync(file, path.join(outside, 'retained-original')); fs.writeFileSync(file, 'substitute', { mode: 0o600 }); }
      }
      return fd;
    });
    await assert.rejects(core.receipts.keys.rotate(authority), recovery, attack);
    assert.equal(injected, true, attack); mock.mock.restore();
    assert.deepEqual(fs.readFileSync(path.join(root, 'stream-state.json')), state, attack);
    const retained = inventory(root);
    await assert.rejects(core.receipts.keys.open({ root, streamId: 'stream-one' }), recovery);
    assert.deepEqual(inventory(root), retained);
  }
});
