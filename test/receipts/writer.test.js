// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { receipts } = require('@yadriworks/secvelope-core');
const { record, enrolled, lines } = require('./fixtures');

test('RECEIPT-WRITER-1: committed ACK is exact, stable replay retains physical bytes through reopen and rotation', async t => {
  const { folder, writer, authority } = await enrolled(t, receipts);
  const decision = record();
  const ack = await writer.writeDecision(decision);
  assert.deepEqual(Object.keys(ack).sort(), ['committed', 'duplicate', 'eventId', 'fileKey', 'hash', 'ordinal']);
  assert.ok(Object.isFrozen(ack)); assert.equal(ack.committed, true); assert.equal(ack.duplicate, false); assert.equal(ack.ordinal, 0);
  const before = lines(folder).at(0).raw;
  assert.deepEqual(await writer.writeDecision(decision), { ...ack, duplicate: true });
  await writer.close();
  const reopened = await receipts.keys.open({ root: folder, streamId: authority.streamId });
  const rotated = await receipts.keys.rotate(reopened);
  const next = receipts.createWriter(rotated); t.after(() => next.close());
  assert.deepEqual(await next.writeDecision(decision), { ...ack, duplicate: true });
  assert.deepEqual(lines(folder).at(0).raw, before);
  const second = await next.writeDecision(record('second'));
  assert.equal(second.ordinal, 1); assert.equal(lines(folder).length, 2);
});

test('RECEIPT-WRITER-2: every semantic field participates in ID conflict including optional reason presence', async t => {
  const { writer, folder } = await enrolled(t, receipts);
  const original = record(); await writer.writeDecision(original);
  const before = lines(folder).at(0).raw;
  for (const change of [{ sessionId: 'session-2' }, { agentId: 'agent-2' }, { toolName: 'Write' },
    { originalDecision: 'deny', ruleId: 'deny-rule' }, { effectiveDecision: 'deny', ruleId: 'deny-rule' },
    { mode: 'audit' }, { layer: 'risk' }, { ruleId: 'rule-2' }, { policyPointer: '' },
    { policyRevision: 'revision-2' }, { policyDigest: 'c'.repeat(64) }, { inputDigest: 'd'.repeat(64) },
    { occurredAt: '2026-09-25T00:00:00.001Z' }, { reasonCodes: ['changed'] }]) {
    await assert.rejects(writer.writeDecision({ ...original, ...change }), { code: 'RECEIPT_ID_CONFLICT' });
  }
  const absent = { ...original }; delete absent.reasonCodes;
  await assert.rejects(writer.writeDecision(absent), { code: 'RECEIPT_ID_CONFLICT' });
  assert.equal(lines(folder).length, 1); assert.deepEqual(lines(folder).at(0).raw, before);
});

test('RECEIPT-WRITER-3: input and chain are privately captured before queued work can observe caller changes', async t => {
  const { writer, folder, authority } = await enrolled(t, receipts);
  const decision = record(); decision.reasonCodes = ['original'];
  const pending = writer.writeDecision(decision);
  decision.policyRevision = 'changed'; decision.reasonCodes.push('changed');
  authority.chain.configure({ hashChainSecret: Buffer.alloc(32, 2) });
  const ack = await pending; assert.equal(ack.committed, true);
  const event = JSON.parse(Buffer.from(lines(folder).at(0).outer.eventBytes, 'base64').toString('utf8'));
  assert.equal(event.policyRevision, 'revision-1'); assert.deepEqual(event.reasonCodes, ['original']);
  assert.throws(() => receipts.createWriter(authority), { code: 'RECEIPT_KEY_INCOHERENT' });
});

test('RECEIPT-WRITER-4: count admission is synchronous, bounded at64 and releases after all terminal paths', async t => {
  const { writer, folder } = await enrolled(t, receipts);
  const pending = Array.from({ length: 64 }, (_, index) => writer.writeDecision(record(`count-${index}`)));
  let hooks = 0;
  const refused = {}; Object.defineProperty(refused, 'decisionId', { get() { hooks += 1; return 'never'; } });
  await assert.rejects(writer.writeDecision(refused), { code: 'RECEIPT_LIMIT_EXCEEDED' });
  assert.equal(hooks, 0);
  const results = await Promise.all(pending);
  assert.equal(results.length, 64); assert.equal(lines(folder).length, 64);
  assert.equal((await writer.writeDecision(record('after-capacity'))).committed, true);
  await assert.rejects(writer.writeDecision(record('bad', { inputDigest: 'invalid' })), { code: 'RECEIPT_INPUT_INVALID' });
  assert.equal((await writer.writeDecision(record('after-invalid'))).committed, true);
});

test('RECEIPT-WRITER-5: aggregate detached decision bytes have an independent256KiB limit', async t => {
  const { writer, folder } = await enrolled(t, receipts);
  const large = { agentId: 'a'.repeat(128), toolName: 't'.repeat(128), layer: 'l'.repeat(128),
    policyRevision: 'p'.repeat(128), policyPointer: '/' + 'x'.repeat(1023), reasonCodes: Array(32).fill('r'.repeat(128)) };
  const pending = [];
  let bytes = 0, count = 0;
  while (count < 64) {
    const decision = record(`byte-${count}`, large);
    const size = Buffer.byteLength(JSON.stringify(decision));
    if (bytes + size > 262144) {
      await assert.rejects(writer.writeDecision(decision), { code: 'RECEIPT_LIMIT_EXCEEDED' });
      break;
    }
    bytes += size; count += 1; pending.push(writer.writeDecision(decision));
  }
  assert.ok(count > 1 && count < 64);
  await Promise.all(pending); assert.equal(lines(folder).length, count);
  assert.equal((await writer.writeDecision(record('released-bytes', large))).committed, true);
});

test('RECEIPT-WRITER-6: close rejects all unowned calls and every later call without dropping promises', async t => {
  const { writer, folder } = await enrolled(t, receipts);
  const pending = Array.from({ length: 20 }, (_, index) => writer.writeDecision(record(`close-${index}`)));
  const outcomes = Promise.allSettled(pending);
  await writer.close();
  for (const result of await outcomes) { assert.equal(result.status, 'rejected'); assert.equal(result.reason.code, 'RECEIPT_CLOSED'); }
  assert.equal(lines(folder).length, 0);
  await assert.rejects(writer.writeDecision(record()), { code: 'RECEIPT_CLOSED' });
  await writer.close();
});

test('RECEIPT-WRITER-7: minimal composition awaits durable commit, denied calls require no post hook', async t => {
  const { writer, authority } = await enrolled(t, receipts);
  let executed = 0;
  async function dispatch(decision) {
    const ack = await writer.writeDecision(decision);
    if (decision.effectiveDecision === 'allow') executed += 1;
    return ack;
  }
  assert.equal((await dispatch(record('deny', { originalDecision: 'deny', effectiveDecision: 'deny', ruleId: 'blocked' }))).committed, true);
  assert.equal(executed, 0);
  await receipts.keys.rotate(authority);
  await assert.rejects(dispatch(record('stale')), { code: 'RECEIPT_KEY_INCOHERENT' });
  assert.equal(executed, 0);
});
