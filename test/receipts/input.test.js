// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { receipts } = require('@yadriworks/secvelope-core');
const { record, enrolled, lines } = require('./fixtures');

const invalid = { code: 'RECEIPT_INPUT_INVALID' };

test('RECEIPT-INPUT-1: getters, proxies, cycles, hidden/symbol fields and lossy values reject without hooks', async t => {
  const { writer } = await enrolled(t, receipts);
  let hooks = 0;
  const getter = record(); Object.defineProperty(getter, 'decisionId', { enumerable: true, get() { hooks += 1; return 'getter'; } });
  const hidden = record(); Object.defineProperty(hidden, 'hidden', { value: 'x' });
  const symbol = record(); Object.defineProperty(symbol, Symbol('field'), { value: 'x', enumerable: true });
  const cyclic = record(); cyclic.extra = cyclic;
  const proxy = new Proxy(record(), { get() { hooks += 1; throw Error('trap'); }, ownKeys() { hooks += 1; throw Error('trap'); } });
  const nested = record(); nested.reasonCodes = []; Object.defineProperty(nested.reasonCodes, '0', { enumerable: true, get() { hooks += 1; return 'reason'; } });
  for (const value of [getter, hidden, symbol, cyclic, proxy, nested, new Map(), new Date(), null, [],
    record('x', { extra: undefined }), record('x', { extra: NaN }), record('x', { extra: -0 }),
    record('x', { extra: () => { hooks += 1; } }), record('x', { reasonCodes: new Array(2) })]) {
    await assert.rejects(writer.writeDecision(value), invalid);
  }
  assert.equal(hooks, 0);
  assert.equal((await writer.writeDecision(record('valid-after-errors'))).committed, true);
});

test('RECEIPT-INPUT-2: closed fields, calendar, identifiers, deny rules and JSON pointers are enforced', async t => {
  const { writer } = await enrolled(t, receipts);
  for (const change of [
    { version: 2 }, { decisionId: '' }, { decisionId: 'has space' }, { sessionId: '/path' },
    { agentId: 'a\u0000b' }, { toolName: '\ud800' }, { layer: 'has space' }, { layer: '' },
    { originalDecision: 'pending' }, { effectiveDecision: 'error' }, { mode: 'ignored' },
    { originalDecision: 'deny', ruleId: null }, { effectiveDecision: 'deny', ruleId: null },
    { ruleId: 'bad rule' }, { policyRevision: '' }, { policyDigest: 'A'.repeat(64) }, { inputDigest: 'b'.repeat(63) },
    { occurredAt: '2026-02-30T00:00:00.000Z' }, { occurredAt: '0000-01-01T00:00:00.000Z' },
    { occurredAt: '2026-09-25T00:00:00Z' }, { occurredAt: '2026-09-25T00:00:00.000+00:00' },
    { policyPointer: 'not/a/pointer' }, { policyPointer: '/bad~2' }, { policyPointer: '/' + 'é'.repeat(512) },
    { reasonCodes: undefined }, { reasonCodes: ['bad code'] }, { reasonCodes: Array(33).fill('code') },
  ]) await assert.rejects(writer.writeDecision(record('bad', change)), invalid);
  const omitted = record(); delete omitted.policyPointer;
  await assert.rejects(writer.writeDecision(omitted), invalid);
  for (const [index, pointer] of ['', '/a~0b/~1', '/contains\u0000data', '/' + 'é'.repeat(511) + 'x'].entries()) {
    const result = await writer.writeDecision(record(`valid-${index}`, { policyPointer: pointer, occurredAt: '0001-01-01T00:00:00.000Z' }));
    assert.equal(result.committed, true);
  }
});

test('RECEIPT-INPUT-3: typed byte copies ignore poisoned own properties and reject proxies/foreign views', async t => {
  const { writer, folder, authority } = await enrolled(t, receipts);
  await writer.writeDecision(record());
  const raw = Buffer.from(lines(folder).at(0).raw);
  let hooks = 0;
  for (const name of ['length', 'byteLength', 'buffer', 'byteOffset', 'valueOf', 'toJSON'])
    Object.defineProperty(raw, name, { get() { hooks += 1; throw Error('poison'); } });
  const options = { publicKeys: authority.publicKeys, expectedStreamId: authority.streamId };
  const explained = receipts.explain(raw, options);
  assert.equal(explained.signatureVerified, true);
  assert.equal(explained.chainVerified, false); assert.equal(explained.chainStatus, 'not-checked');
  assert.equal(hooks, 0);
  const first = lines(folder).at(0);
  assert.equal(receipts.verifyReceipts([{ key: first.key, raw: first.raw, firstOrdinal: 0 }], options).valid, true);
  assert.equal(receipts.verifyReceipts([{ key: first.key, raw: first.raw, firstOrdinal: -0 }], options).valid, false);
  for (const value of [new Proxy(raw, { get() { hooks += 1; throw Error('trap'); } }), new Uint8Array(lines(folder).at(0).raw),
    new DataView(new ArrayBuffer(8)), Object.create(Buffer.prototype), 'text', { raw }]) {
    assert.equal(receipts.explain(value, options).signatureVerified, false);
  }
  assert.equal(hooks, 0);
});

test('RECEIPT-INPUT-4: factory and verifier option envelopes reject unknowns and never invoke accessor authority', async t => {
  const { authority, folder } = await enrolled(t, receipts);
  let hooks = 0;
  const options = { ...authority }; Object.defineProperty(options, 'store', { enumerable: true, get() { hooks += 1; return authority.store; } });
  assert.throws(() => receipts.createWriter(options), invalid);
  assert.throws(() => receipts.createWriter({ ...authority, now: () => { hooks += 1; } }), invalid);
  assert.throws(() => receipts.createWriter({ ...authority, store: {} }), invalid);
  assert.throws(() => receipts.createWriter({ ...authority, store: new Proxy(authority.store, {}) }), invalid);
  const keyOptions = { streamId: 'stream-1' }; Object.defineProperty(keyOptions, 'root', { enumerable: true, get() { hooks += 1; return folder; } });
  await assert.rejects(receipts.keys.open(keyOptions), invalid);
  await assert.rejects(receipts.keys.enroll({ root: folder, streamId: 'stream-1', extra: true }), invalid);
  assert.equal(receipts.verifyReceipts([], { publicKeys: authority.publicKeys, expectedStreamId: authority.streamId, expectedAnchor: undefined }).signaturesVerified, false);
  assert.equal(hooks, 0);
});


test('RECEIPT-INPUT-5: retagged foreign typed-array elements cannot masquerade as receipt bytes or chain secrets', () => {
  // This isolated fixture deliberately tampers with prototypes. Production
  // admission must reject the intrinsic element kind before TypedArray.set
  // can coerce its elements into different byte content.
  const source = `
const assert=require('node:assert/strict');const {receipts}=require('@yadriworks/secvelope-core');
for(const value of [new Uint16Array(16),new Float64Array(4),new Uint8ClampedArray(32)]){
 Object.setPrototypeOf(value,Buffer.prototype);
 assert.throws(()=>receipts.createChain().configure({hashChainSecret:value}),{code:'RECEIPT_INPUT_INVALID'});
}
process.stdout.write('foreign-elements-rejected');`;
  assert.equal(execFileSync(process.execPath, ['-e', source], { cwd: process.cwd(), encoding: 'utf8' }), 'foreign-elements-rejected');
});
