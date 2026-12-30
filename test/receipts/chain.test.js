// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { receipts } = require('@yadriworks/secvelope-core');
const { record, ownedRoot, canonical } = require('./verification-fixtures');

test('CHAIN-1: explicit copied 32-byte secrets, bounded ring and no getter/coercion authority', () => {
  const chain = receipts.createChain();
  assert.deepEqual(Object.keys(chain), ['configure']);
  assert.equal(Object.isFrozen(chain), true);
  assert.equal(chain.configure({ hashChainSecret: Buffer.alloc(32, 1) }), undefined);
  const retired = Object.fromEntries(Array.from({ length: 15 }, (_, index) => [`retired-${index}`, Buffer.alloc(32, index + 2)]));
  assert.equal(chain.configure({ hashChainSecret: Buffer.alloc(32), keyId: 'active', retiredKeys: retired }), undefined);
  const invalid = [{ hashChainSecret: 'x'.repeat(32) }, { hashChainSecret: Buffer.alloc(31) }, { hashChainSecret: Buffer.alloc(33) },
    { hashChainSecret: Buffer.alloc(32), retiredKeys: new Map() }, { hashChainSecret: Buffer.alloc(32), extra: true },
    { hashChainSecret: Buffer.alloc(32), keyId: 'active', retiredKeys: { active: Buffer.alloc(32) } },
    { hashChainSecret: Buffer.alloc(32), retiredKeys: { ...retired, overflow: Buffer.alloc(32) } },
    { hashChainSecret: Buffer.from(new SharedArrayBuffer(32)) }];
  for (const value of invalid) assert.throws(() => chain.configure(value), { code: 'RECEIPT_INPUT_INVALID' });
  let hooks = 0;
  const get = () => { hooks += 1; throw new Error('caller'); };
  assert.throws(() => chain.configure({ get hashChainSecret() { return get(); } }), { code: 'RECEIPT_INPUT_INVALID' });
  assert.throws(() => chain.configure({ hashChainSecret: Buffer.alloc(32), retiredKeys: { get old() { return get(); } } }), { code: 'RECEIPT_INPUT_INVALID' });
  assert.throws(() => chain.configure(new Proxy({}, { ownKeys: get })), { code: 'RECEIPT_INPUT_INVALID' });
  assert.equal(hooks, 0);
});

test('CHAIN-2: configured Buffer detaches, rejected update is atomic, writer captures authority', async t => {
  const root = ownedRoot(t), authority = await receipts.keys.enroll({ root, streamId: 'stream-1' });
  const secret = fs.readFileSync(path.join(root, 'keys', 'generation-1', 'hmac.bin'));
  const chain = receipts.createChain();
  chain.configure({ hashChainSecret: secret });
  secret.fill(0);
  assert.throws(() => chain.configure({ hashChainSecret: Buffer.alloc(7) }), { code: 'RECEIPT_INPUT_INVALID' });
  const writer = receipts.createWriter({ ...authority, chain });
  chain.configure({ hashChainSecret: Buffer.alloc(32, 9) });
  const ack = await writer.writeDecision(record());
  assert.equal(ack.committed, true);
  await writer.close();
  assert.throws(() => receipts.createWriter({ ...authority, chain }), { code: 'RECEIPT_KEY_INCOHERENT' });
  const reopened = await receipts.keys.open({ root, streamId: 'stream-1' });
  assert.equal(receipts.verifyBundle(await receipts.exportBundle(reopened), {
    publicKeys: reopened.publicKeys, expectedContext: { streamId: 'stream-1' } }).valid, true);
});

test('CHAIN-3: real retained source HMAC preimage preserves empty and omitted reasons; corruption is owner-only', async t => {
  const root = ownedRoot(t), authority = await receipts.keys.enroll({ root, streamId: 'stream-1' });
  const writer = receipts.createWriter(authority);
  const first = record('empty-reasons'), second = record('no-reasons');
  delete second.reasonCodes;
  const ack = await writer.writeDecision(first);
  await writer.writeDecision(second);
  await writer.close();
  const file = path.join(root, 'receipts', ack.fileKey);
  const original = fs.readFileSync(file);
  const lines = original.toString().trimEnd().split('\n');
  const secret = fs.readFileSync(path.join(root, 'keys', 'generation-1', 'hmac.bin'));
  const keyId = `k${crypto.createHmac('sha256', secret).update('ringwall-hash-chain-key-id').digest('hex').slice(0, 16)}`;
  for (const line of lines) {
    const inner = JSON.parse(Buffer.from(JSON.parse(line).eventBytes, 'base64').toString());
    assert.equal(inner.keyId, keyId);
    const unsigned = Object.fromEntries(Object.entries(inner).filter(([key]) => key !== 'hash'));
    assert.equal(inner.hash, crypto.createHmac('sha256', secret).update(JSON.stringify(unsigned)).digest('hex'));
  }
  const lastEnvelope = JSON.parse(lines.at(-1));
  const lastEvent = JSON.parse(Buffer.from(lastEnvelope.eventBytes, 'base64').toString());
  lastEvent.hash = 'f'.repeat(64);
  const unsigned = { type: lastEnvelope.type, version: lastEnvelope.version, key_id: lastEnvelope.key_id,
    eventBytes: Buffer.from(`${JSON.stringify(lastEvent)}\n`).toString('base64') };
  const privateKey = crypto.createPrivateKey(fs.readFileSync(path.join(root, 'keys', 'generation-1', 'ed25519-private.pem')));
  const signature = `ed25519:${crypto.sign(null, Buffer.from(canonical(unsigned)), privateKey).toString('base64')}`;
  const corrupted = Buffer.from(`${lines.at(0)}\n${canonical({ ...unsigned, signature })}\n`);
  const publicProof = receipts.verifyReceipts([{ key: ack.fileKey, raw: corrupted }], { publicKeys: authority.publicKeys, expectedStreamId: 'stream-1' });
  assert.equal(publicProof.valid, true);
  assert.equal(publicProof.hmacVerified, false);
  fs.writeFileSync(file, corrupted);
  await assert.rejects(receipts.keys.open({ root, streamId: 'stream-1' }), { code: 'RECEIPT_RECOVERY_REQUIRED' });
  await assert.rejects(receipts.exportBundle(authority), { code: 'RECEIPT_RECOVERY_REQUIRED' });
  assert.deepEqual(fs.readFileSync(file), corrupted);
  fs.writeFileSync(file, original);
  assert.ok(await receipts.keys.open({ root, streamId: 'stream-1' }));
});
