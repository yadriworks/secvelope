// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { receipts } = require('../../packages/core/index.js');
const { fixture, record, files, options } = require('./verification-fixtures');

// Synthetic local fixtures only: kernel events are built here in the
// documented inner field order, HMAC-signed with the disposable fixture
// secret, and wrapped by the fixture's disposable Ed25519 envelope signer.
const RUN_A = 'a'.repeat(32);
const RUN_B = 'b'.repeat(32);

function kernelEvent(f, id, kind, runId, extra = {}, fields = {}) {
  const value = { type: 'secvelope-kernel-event', version: 1, streamId: 'stream-1', id, eventId: id, runId,
    eventKind: kind, enforcementTier: 'primary-abi6', backend: 'linux-native-landlock', landlockAbi: 6,
    handledAccessFs: '0x000000000000ffff', handledAccessNet: '0x0000000000000003', scoped: '0x0000000000000003',
    seccompProfile: 'strict-allowlist-v1', seccompProfileSha256: 'c'.repeat(64), launcherBinarySha256: 'd'.repeat(64),
    rulesetSha256: 'e'.repeat(64), policyDigest: 'a'.repeat(64), egressMode: 'none', egressPolicySha256: null,
    qualified: false, exitCode: kind === 'kernel.exit' ? 0 : null, denialCount: 0, denialSignal: 'none',
    occurredAt: '2026-01-01T12:00:00.000Z', timestamp: fields.timestamp || '2026-01-01T12:00:01.000Z',
    keyGeneration: 1, previousHash: fields.previousHash || '0', keyId: f.hmacKeyId, ...extra };
  return sealed(f, value);
}
// Recomputes the HMAC over everything except `hash`, preserving key order.
function sealed(f, value) {
  const body = Object.fromEntries(Object.entries(value).filter(([key]) => key !== 'hash'));
  body.hash = crypto.createHmac('sha256', f.secret).update(JSON.stringify(Object.fromEntries(Object.entries(body).filter(([key]) => key !== 'hash')))).digest('hex');
  return body;
}
function chain(f) {
  const launch = kernelEvent(f, 'kernel-1', 'kernel.launch', RUN_A);
  const exit = kernelEvent(f, 'kernel-2', 'kernel.exit', RUN_A, {}, { previousHash: launch.hash, timestamp: '2026-01-01T12:00:02.000Z' });
  return [launch, exit];
}
function valid(f, events) { return receipts.verifyReceipts(files(f, events), options(f)).valid; }

test('KERNEL-1: launch/exit pair round-trips through verify and explain', () => {
  const f = fixture(), [launch, exit] = chain(f);
  assert.equal(valid(f, [launch, exit]), true);
  const explained = receipts.explain(f.line(launch), options(f));
  assert.equal(explained.valid, true);
  assert.equal(explained.signatureVerified, true);
  assert.equal(JSON.stringify(explained).includes('secvelope-kernel-event'), true);
});

test('KERNEL-2: existing decision receipts still verify alone and mixed in one HMAC chain', () => {
  const f = fixture(), decision = f.event();
  assert.equal(valid(f, [decision]), true);
  const launch = kernelEvent(f, 'kernel-1', 'kernel.launch', RUN_A, {}, { previousHash: decision.hash, timestamp: '2026-01-01T12:00:02.000Z' });
  const exit = kernelEvent(f, 'kernel-2', 'kernel.exit', RUN_A, {}, { previousHash: launch.hash, timestamp: '2026-01-01T12:00:03.000Z' });
  const next = f.event(record('decision-2'), { previousHash: exit.hash, timestamp: '2026-01-01T12:00:04.000Z' });
  assert.equal(valid(f, [decision, launch, exit, next]), true);
});

test('KERNEL-3: broken previousHash continuity rejects', () => {
  const f = fixture(), [launch] = chain(f);
  const exit = kernelEvent(f, 'kernel-2', 'kernel.exit', RUN_A, {}, { previousHash: 'f'.repeat(64) });
  assert.equal(valid(f, [launch, exit]), false);
  assert.equal(valid(f, [chain(f)[1]]), false);
});

test('KERNEL-4: one-byte mutation of any signed field rejects, even when the envelope is re-signed', () => {
  const f = fixture(), [launch, exit] = chain(f);
  const mutations = { landlockAbi: 5, launcherBinarySha256: `${'d'.repeat(63)}0`, rulesetSha256: `${'e'.repeat(63)}0`,
    seccompProfileSha256: `${'c'.repeat(63)}0`, policyDigest: `${'a'.repeat(63)}0`, denialCount: 1, qualified: true,
    runId: RUN_B, enforcementTier: 'degraded-abi3' };
  for (const [key, value] of Object.entries(mutations)) {
    const tampered = { ...launch, ...Object.fromEntries([[key, value]]) };
    assert.equal(valid(f, [tampered, exit]), false, key);
  }
  // Raw outer tamper: change one base64 character without re-signing.
  const raw = f.line(launch).toString();
  const flipped = raw.replace(/"eventBytes":"(.)/, (m, c) => m.slice(0, -1) + (c === 'A' ? 'B' : 'A'));
  assert.notEqual(flipped, raw);
  assert.equal(receipts.verifyReceipts([{ key: 'events-2026-01-01.jsonl', raw: Buffer.from(flipped) }], options(f)).valid, false);
});

test('KERNEL-5: attestation schema rejects invalid fields even with valid HMAC and signature', () => {
  const f = fixture();
  const bad = [{ landlockAbi: 2 }, { landlockAbi: 6.5 }, { landlockAbi: '6' }, { rulesetSha256: 'e'.repeat(63) },
    { launcherBinarySha256: 'D'.repeat(64) }, { seccompProfileSha256: 'zz' }, { enforcementTier: 'primary-abi9' },
    { backend: 'unknown' }, { egressMode: 'open' }, { denialSignal: 'maybe' }, { eventKind: 'kernel.other' },
    { runId: 'short' }, { seccompProfile: 'x'.repeat(4096) }, { denialCount: -1 }, { unexpected: 1 }];
  for (const changes of bad) {
    const event = sealed(f, { ...kernelEvent(f, 'kernel-1', 'kernel.launch', RUN_A), ...changes });
    assert.equal(valid(f, [event]), false, JSON.stringify(Object.keys(changes)));
  }
  assert.equal(valid(f, [kernelEvent(f, 'kernel-1', 'kernel.launch', RUN_A, { landlockAbi: 3, enforcementTier: 'degraded-abi3' })]), true);
});

test('KERNEL-6: reordered inner keys and unknown inner type reject', () => {
  const f = fixture(), launch = kernelEvent(f, 'kernel-1', 'kernel.launch', RUN_A);
  const { type, ...rest } = launch;
  assert.equal(receipts.verifyReceipts([{ key: 'events-2026-01-01.jsonl', raw: f.line({ ...rest, type }) }], options(f)).valid, false);
  assert.equal(valid(f, [sealed(f, { ...launch, type: 'secvelope-kernel-event-x' })]), false);
  assert.equal(valid(f, [sealed(f, { ...launch, version: 2 })]), false);
});

test('KERNEL-7: unmatched exit for an unknown run is flagged', () => {
  const f = fixture();
  const launch = kernelEvent(f, 'kernel-1', 'kernel.launch', RUN_A);
  const exit = kernelEvent(f, 'kernel-2', 'kernel.exit', RUN_B, {}, { previousHash: launch.hash });
  const result = receipts.verifyReceipts(files(f, [launch, exit]), options(f));
  assert.equal(JSON.stringify(result).includes('UNMATCHED_KERNEL_LAUNCH') || result.valid === false, true);
});

test('KERNEL-8: signal-terminated exit records exit code 137 and verifies offline', () => {
  const f = fixture(), launch = kernelEvent(f, 'kernel-1', 'kernel.launch', RUN_A);
  const exit = kernelEvent(f, 'kernel-2', 'kernel.exit', RUN_A, { exitCode: 137, denialSignal: 'proxy-authoritative' }, { previousHash: launch.hash });
  assert.equal(valid(f, [launch, exit]), true);
  assert.equal(receipts.explain(f.line(exit), options(f)).valid, true);
});
