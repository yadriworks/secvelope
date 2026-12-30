// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { receipts } = require('@yadriworks/secvelope-core');
const { fixture, record, ownedRoot, position, canonical } = require('./verification-fixtures');

function bundleOptions(f) { return { publicKeys: f.publicKeys, expectedContext: { streamId: 'stream-1' } }; }

test('BUNDLE-1: independently signed whole stream reports no attested flag, public HMAC or external cut', () => {
  const f = fixture(), first = f.event(), second = f.event(record('decision-2'), { previousHash: first.hash });
  const bundle = f.bundle([{ key: 'events-2026-01-01.jsonl', events: [first, second] }]);
  const raw = f.signBundle(bundle), result = receipts.verifyBundle(raw, bundleOptions(f));
  assert.equal(result.valid, true);
  assert.equal(result.recordCount, 2);
  assert.equal(result.chainStatus, 'genesis-verified');
  assert.equal(result.hmacVerified, false);
  assert.equal(Object.hasOwn(result, 'sourceChainAttested'), false);
  assert.equal(Object.hasOwn(result, 'snapshotCutAttested'), false);
  assert.equal(result.externalCutVerified, false);
  assert.equal(result.completeness, 'unanchored');
  const start = { type: 'ringwall-receipt-start-anchor', version: 1, streamId: 'stream-1', first: position(first), previous: null };
  const cut = { type: 'ringwall-receipt-expected-cut', version: 1, streamId: 'stream-1', cutId: 'run-1', start, tip: position(second, 1), recordCount: 2 };
  assert.equal(receipts.verifyBundle(raw, { ...bundleOptions(f), expectedContext: { streamId: 'stream-1', expectedCut: cut } }).externalCutVerified, true);
  assert.equal(receipts.verifyBundle(raw, { ...bundleOptions(f), expectedContext: { streamId: 'stream-1', expectedCut: { ...cut, recordCount: 1 } } }).valid, false);
});

test('BUNDLE-2: valid replacement signatures cannot bless inconsistent redundant metadata', () => {
  const f = fixture(), event = f.event();
  const base = f.bundle([{ key: 'events-2026-01-01.jsonl', events: [event] }]);
  const mutations = [
    value => { value.manifest.recordCount = 2; },
    value => { value.manifest.streamId = 'other'; },
    value => { value.manifest.capturedAt = '2026-01-01T13:00:00.000Z'; },
    value => { value.manifest.keyGeneration = 0; },
    value => { value.manifest.tip.ordinal = 1; },
    value => { value.manifest.tip.hash = 'e'.repeat(64); },
    value => { value.manifest.files.at(0).byteLength += 1; },
    value => { value.manifest.files.at(0).sha256 = 'd'.repeat(64); },
    value => { value.manifest.files.at(0).records.at(0).rawSha256 = 'c'.repeat(64); },
    value => { value.manifest.files.at(0).records.at(0).ordinal = 1; },
    value => { value.manifest.files.at(0).records.at(0).eventId = 'other'; },
    value => { value.manifest.files.at(0).records.at(0).hash = 'b'.repeat(64); },
    value => { value.manifest.files.at(0).records.at(0).unexpected = true; },
    value => { value.manifest.files.at(0).key = 'events-2026-01-02.jsonl'; },
    value => { value.manifest.sourceChainAuthenticated = false; },
    value => { value.manifest.sourceChainContinuous = false; },
    value => { value.manifest.completeness = 'complete'; },
    value => { value.manifest.unexpected = true; },
  ];
  for (const mutate of mutations) {
    const value = JSON.parse(JSON.stringify(base));
    mutate(value);
    assert.equal(receipts.verifyBundle(f.signBundle(value), bundleOptions(f)).valid, false);
  }
  const advanced = f.event(record(), { keyGeneration: 2 });
  assert.equal(receipts.verifyBundle(f.signBundle(f.bundle([{ key: 'events-2026-01-01.jsonl', events: [advanced] }])), bundleOptions(f)).valid, false);
});

test('BUNDLE-3: no suffix, empty-file, ordering or external-anchor escape hatch', () => {
  const f = fixture(), first = f.event(), second = f.event(record('decision-2'), { previousHash: first.hash });
  const suffix = f.signBundle(f.bundle([{ key: 'events-2026-01-01.jsonl', events: [second] }]));
  assert.equal(receipts.verifyBundle(suffix, bundleOptions(f)).valid, false);
  const duplicateDay = f.signBundle(f.bundle([{ key: 'events-2026-01-01.jsonl', events: [first] }, { key: 'events-2026-01-01.jsonl', events: [second] }]));
  assert.equal(receipts.verifyBundle(duplicateDay, bundleOptions(f)).valid, false);
  const bundle = f.bundle([{ key: 'events-2026-01-01.jsonl', events: [first] }]);
  const raw = f.signBundle(bundle);
  assert.equal(receipts.verifyBundle(raw, { ...bundleOptions(f), expectedAnchor: {} }).valid, false);
  assert.equal(receipts.verifyBundle(raw, { ...bundleOptions(f), expectedContext: { streamId: 'stream-1', expectedAnchor: {} } }).valid, false);
  bundle.manifest.files.at(0).records = [];
  bundle.manifest.files.at(0).recordCount = 0;
  assert.equal(receipts.verifyBundle(f.signBundle(bundle), bundleOptions(f)).valid, false);
});

test('BUNDLE-4: exact wire and budgets reject malformed, excessive or caller-controlled inputs safely', () => {
  const f = fixture(), bundle = f.bundle([{ key: 'events-2026-01-01.jsonl', events: [f.event()] }]);
  const raw = f.signBundle(bundle);
  for (const value of [raw.toString(), Buffer.from(` ${raw.toString()}`), raw.subarray(0, raw.length - 1),
    Buffer.from(raw.toString().replace('"version":1', '"version":1,"version":1')), Buffer.alloc(16777217)]) {
    assert.equal(receipts.verifyBundle(value, bundleOptions(f)).valid, false);
  }
  let hooks = 0;
  assert.equal(receipts.verifyBundle(raw, { get publicKeys() { hooks += 1; return f.publicKeys; }, expectedContext: { streamId: 'stream-1' } }).valid, false);
  assert.equal(hooks, 0);
  const value = JSON.parse(JSON.stringify(bundle));
  value.manifest.files.at(0).records.at(0).rawBytes = 'A'.repeat(87388);
  assert.equal(receipts.verifyBundle(f.signBundle(value), bundleOptions(f)).valid, false);
  const shared = Buffer.from(new SharedArrayBuffer(raw.length));
  shared.set(raw);
  assert.equal(receipts.verifyBundle(shared, bundleOptions(f)).valid, false);
});

test('BUNDLE-5: real owner export is deterministic, detached and preserves original receipt bytes across restart', async t => {
  const root = ownedRoot(t), authority = await receipts.keys.enroll({ root, streamId: 'stream-1' });
  await assert.rejects(receipts.exportBundle(authority), { code: 'RECEIPT_RECOVERY_REQUIRED' });
  const writer = receipts.createWriter(authority);
  const ack = await writer.writeDecision(record());
  await writer.writeDecision(record('decision-deny', { originalDecision: 'deny', effectiveDecision: 'deny', ruleId: 'rule-1' }));
  await writer.close();
  const original = fs.readFileSync(path.join(root, 'receipts', ack.fileKey));
  const first = await receipts.exportBundle(authority);
  const reopened = await receipts.keys.open({ root, streamId: 'stream-1' });
  const second = await receipts.exportBundle(reopened);
  assert.deepEqual(first, second);
  const manifest = JSON.parse(second.toString()).manifest;
  const retained = Buffer.concat(manifest.files.at(0).records.map(value => Buffer.from(value.rawBytes, 'base64')));
  assert.deepEqual(retained, original);
  first.fill(0);
  assert.deepEqual(await receipts.exportBundle(reopened), second);
  assert.equal(receipts.verifyBundle(second, { publicKeys: reopened.publicKeys, expectedContext: { streamId: 'stream-1' } }).valid, true);
  const next = await receipts.keys.rotate(reopened);
  await assert.rejects(receipts.exportBundle(reopened), { code: 'RECEIPT_KEY_INCOHERENT' });
  const rotated = await receipts.exportBundle(next);
  assert.equal(receipts.verifyBundle(rotated, { publicKeys: next.publicKeys, expectedContext: { streamId: 'stream-1' } }).valid, true);
  assert.deepEqual(fs.readFileSync(path.join(root, 'receipts', ack.fileKey)), original);
});

test('BUNDLE-6: a trusted different signer cannot claim an already observed generation', () => {
  const f = fixture(), g = fixture(), first = f.event();
  const bundle = f.bundle([{ key: 'events-2026-01-01.jsonl', events: [first] }]);
  const trust = { publicKeys: { keys: [f.published, g.published] }, expectedContext: { streamId: 'stream-1' } };
  assert.equal(receipts.verifyBundle(f.signBundle(bundle), trust).valid, true);
  bundle.key_id = g.keyId;
  const wrongGenerationSigner = g.signBundle(bundle);
  assert.equal(receipts.verifyBundle(wrongGenerationSigner, trust).valid, false);
  // A rotation with no intervening receipt has no presented receipt binding
  // for that new generation; its explicit trusted-key attestation is allowed.
  bundle.manifest.keyGeneration = 2;
  assert.equal(receipts.verifyBundle(g.signBundle(bundle), trust).valid, true);
});

for (const [title, change] of [
  ['BUNDLE-7: a coherent bundle with a wrong 64-byte Ed25519 signature fails', 'signature'],
  ['BUNDLE-8: a coherent changed manifest retaining its old Ed25519 signature fails', 'manifest'],
]) test(title, () => {
  const f = fixture();
  const original = f.signBundle(f.bundle([{ key: 'events-2026-01-01.jsonl', events: [f.event()] }]));
  const bundle = JSON.parse(original.toString());
  assert.equal(receipts.verifyBundle(original, bundleOptions(f)).valid, true);
  const value = change === 'signature'
    ? { ...bundle, signature: `ed25519:${Buffer.alloc(64).toString('base64')}` }
    : { ...bundle, manifest: { ...bundle.manifest, keyGeneration: 2 } };
  // Correctly re-signing the same manifest passes every other admission,
  // identity, scope, count and continuity check.
  assert.equal(receipts.verifyBundle(f.signBundle(value), bundleOptions(f)).valid, true);
  const signature = Buffer.from(value.signature.slice(8), 'base64');
  assert.equal(signature.length, 64);
  const unsigned = { type: value.type, version: value.version, key_id: value.key_id, manifest: value.manifest };
  assert.equal(crypto.verify(null, Buffer.from(canonical(unsigned)), f.pair.publicKey, signature), false);
  const report = receipts.verifyBundle(Buffer.from(`${canonical(value)}\n`), bundleOptions(f));
  assert.equal(report.valid, false);
  assert.equal(report.signaturesVerified, false);
  assert.equal(Object.hasOwn(report, 'sourceChainAttested'), false);
  assert.equal(Object.hasOwn(report, 'snapshotCutAttested'), false);
});
