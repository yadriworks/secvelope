// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { receipts } = require('@yadriworks/secvelope-core');
const { fixture, record, options } = require('./verification-fixtures');

test('EXPLAIN-1: only original signed decisions render; a standalone receipt never proves its chain', () => {
  const f = fixture(), decision = record('deny-shadow', { originalDecision: 'deny', effectiveDecision: 'allow', mode: 'shadow',
    ruleId: 'rule-2', policyPointer: '/fs/readDeny/0', reasonCodes: ['POLICY_DENY'] });
  const event = f.event(decision, { previousHash: 'c'.repeat(64) }), raw = f.line(event);
  const result = receipts.explain(raw, options(f));
  assert.equal(result.valid, true);
  assert.equal(result.signatureVerified, true);
  assert.equal(result.chainVerified, false);
  assert.equal(result.chainStatus, 'not-checked');
  assert.equal(result.hmacVerified, false);
  assert.deepEqual(result.record, decision);
  assert.deepEqual(result.raw, raw);
  assert.equal(result.signature, JSON.parse(raw.toString()).signature);
  result.raw.fill(0);
  assert.deepEqual(receipts.explain(raw, options(f)).raw, raw);
  assert.equal(Object.isFrozen(result.record), true);
});

test('EXPLAIN-2: malformed, empty, wrong trust/stream and unsigned overlay never render verified fields', () => {
  const f = fixture(), raw = f.line(f.event());
  for (const value of [Buffer.alloc(0), Buffer.from('{}\n'), Buffer.from('bad'), { record: record() }, raw.toString()]) {
    const result = receipts.explain(value, options(f));
    assert.equal(result.signatureVerified, false);
    assert.equal(Object.hasOwn(result, 'record'), false);
  }
  assert.equal(receipts.explain(raw, { ...options(f), expectedStreamId: 'other' }).signatureVerified, false);
  assert.equal(receipts.explain(raw, options(fixture())).signatureVerified, false);
  assert.equal(receipts.explain(raw, { ...options(f), verified: true }).signatureVerified, false);
});

test('EXPLAIN-3: intrinsic Buffer admission ignores expandos, rejects shared/proxy/views', () => {
  const f = fixture(), raw = f.line(f.event());
  let calls = 0;
  const get = () => { calls += 1; throw new Error('caller'); };
  Object.defineProperty(raw, 'length', { get });
  Object.defineProperty(raw, 'buffer', { get });
  Object.defineProperty(raw, 'constructor', { get });
  assert.equal(receipts.explain(raw, options(f)).signatureVerified, true);
  assert.equal(calls, 0);
  const clean = f.line(f.event());
  const shared = Buffer.from(new SharedArrayBuffer(clean.length));
  shared.set(clean);
  for (const value of [shared, new Uint8Array(clean), new Proxy(clean, { get }), { valueOf: get }]) {
    assert.equal(receipts.explain(value, options(f)).signatureVerified, false);
  }
  assert.equal(calls, 0);
});
