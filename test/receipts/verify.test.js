// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { receipts } = require('@yadriworks/secvelope-core');
const { fixture, record, files, options, position, canonical } = require('./verification-fixtures');

test('VERIFY-1: native signatures, observed genesis and distinct public HMAC status', () => {
  const f = fixture(), first = f.event(), second = f.event(record('decision-2'), { previousHash: first.hash });
  const result = receipts.verifyReceipts(files(f, [first, second]), options(f));
  assert.equal(result.valid, true);
  assert.equal(result.recordCount, 2);
  assert.equal(result.signaturesVerified, true);
  assert.equal(result.structuralLinksVerified, true);
  assert.equal(result.chainVerified, true);
  assert.equal(result.chainStatus, 'genesis-verified');
  assert.equal(result.hmacVerified, false);
  assert.equal(result.completeness, 'unanchored');
  assert.equal(result.externalCutVerified, false);
  assert.equal(Object.isFrozen(result), true);
});

test('VERIFY-2: no suffix trust from its own predecessor and exact caller anchor', () => {
  const f = fixture(), first = f.event(), second = f.event(record('decision-2'), { previousHash: first.hash });
  const suffix = [{ key: 'events-2026-01-01.jsonl', raw: f.line(second), firstOrdinal: 1 }];
  assert.equal(receipts.verifyReceipts(suffix, options(f)).valid, false);
  const anchor = { type: 'ringwall-receipt-start-anchor', version: 1, streamId: 'stream-1', first: position(second, 1), previous: position(first) };
  const result = receipts.verifyReceipts(suffix, { ...options(f), expectedAnchor: anchor });
  assert.equal(result.valid, true);
  assert.equal(result.chainStatus, 'anchored-verified');
  assert.equal(result.completeness, 'unanchored');
  assert.equal(receipts.verifyReceipts(suffix, { ...options(f), expectedAnchor: { ...anchor, previous: { ...position(first), ordinal: 2 } } }).valid, false);
});

test('VERIFY-3: exact trusted cut detects prefix truncation and binds both ends/count', () => {
  const f = fixture(), first = f.event(), second = f.event(record('decision-2'), { previousHash: first.hash });
  const start = { type: 'ringwall-receipt-start-anchor', version: 1, streamId: 'stream-1', first: position(first), previous: null };
  const cut = { type: 'ringwall-receipt-expected-cut', version: 1, streamId: 'stream-1', cutId: 'run-1', start, tip: position(second, 1), recordCount: 2 };
  const good = receipts.verifyReceipts(files(f, [first, second]), { ...options(f), expectedCut: cut });
  assert.equal(good.valid, true);
  assert.equal(good.externalCutVerified, true);
  assert.equal(good.completeness, 'trusted-cut');
  const prefix = files(f, [first]);
  assert.equal(receipts.verifyReceipts(prefix, options(f)).completeness, 'unanchored');
  assert.equal(receipts.verifyReceipts(prefix, { ...options(f), expectedCut: cut }).valid, false);
  assert.equal(receipts.verifyReceipts(files(f, [first, second]), { ...options(f), expectedCut: { ...cut, recordCount: 1 } }).valid, false);
  assert.equal(receipts.verifyReceipts(files(f, [first, second]), { ...options(f), expectedCut: cut,
    expectedAnchor: { ...start, previous: position(second, 1) } }).valid, false);
});

test('VERIFY-4: carry follows immediate populated day, never a reset or fork', () => {
  const f = fixture(), first = f.event();
  const second = f.event(record('decision-2'), { timestamp: '2026-01-03T00:00:00.000Z', previousHash: first.hash,
    chainCarry: { previousKey: 'events-2026-01-01.jsonl' } });
  const source = [files(f, [first]).at(0), { key: 'events-2026-01-03.jsonl', raw: f.line(second) }];
  assert.equal(receipts.verifyReceipts(source, options(f)).valid, true);
  for (const changes of [{ previousHash: '0' }, { chainCarry: { previousKey: 'events-2026-01-02.jsonl' } }, { chainCarry: null }]) {
    const bad = { ...second, ...changes };
    assert.equal(receipts.verifyReceipts([source.at(0), { key: source.at(1).key, raw: f.line(bad) }], options(f)).valid, false);
  }
  const suffix = [source.at(1)];
  const incomplete = receipts.verifyReceipts(suffix, options(f));
  assert.equal(incomplete.signaturesVerified, true);
  assert.equal(incomplete.chainStatus, 'incomplete');
  assert.equal(incomplete.chainVerified, false);
  const anchor = { type: 'ringwall-receipt-start-anchor', version: 1, streamId: 'stream-1', first: position(second, 0, source.at(1).key), previous: position(first) };
  assert.equal(receipts.verifyReceipts(suffix, { ...options(f), expectedAnchor: anchor }).valid, true);
});

test('VERIFY-5: valid signatures cannot hide deletion, order, identity, scope or file-day defects', () => {
  const f = fixture(), first = f.event(), second = f.event(record('decision-2'), { previousHash: first.hash });
  const third = f.event(record('decision-3'), { previousHash: second.hash });
  for (const events of [[first, third], [second, first], [first, first], [{ ...first, streamId: 'other' }], [first, { ...second, previousHash: 'f'.repeat(64) }]]) {
    assert.equal(receipts.verifyReceipts(files(f, events), options(f)).valid, false);
  }
  assert.equal(receipts.verifyReceipts([{ key: 'events-2026-01-02.jsonl', raw: f.line(first) }], options(f)).valid, false);
  assert.equal(receipts.verifyReceipts([files(f, [first]).at(0), files(f, [second]).at(0)], options(f)).valid, false);
  assert.equal(receipts.verifyReceipts([{ key: 'events-2026-02-30.jsonl', raw: f.line(first) }], options(f)).valid, false);
});

test('VERIFY-6: empty is not success; closed descriptor-safe input rejects without hooks', () => {
  const f = fixture(), first = f.event();
  const empty = receipts.verifyReceipts([], options(f));
  assert.equal(empty.chainStatus, 'empty');
  assert.equal(empty.signaturesVerified, false);
  assert.equal(empty.hmacVerified, false);
  let hooks = 0;
  const poison = { get publicKeys() { hooks += 1; return f.publicKeys; }, expectedStreamId: 'stream-1' };
  assert.equal(receipts.verifyReceipts(files(f, [first]), poison).valid, false);
  const file = { key: 'events-2026-01-01.jsonl', get raw() { hooks += 1; return f.line(first); } };
  assert.equal(receipts.verifyReceipts([file], options(f)).valid, false);
  assert.equal(receipts.verifyReceipts(new Proxy([], { ownKeys() { hooks += 1; return []; } }), options(f)).valid, false);
  assert.equal(receipts.verifyReceipts(files(f, [first]), { ...options(f), maxBytes: 1 }).valid, false);
  assert.equal(receipts.verifyReceipts([{ ...files(f, [first]).at(0), firstOrdinal: undefined }], options(f)).valid, false);
  assert.equal(hooks, 0);
});

test('VERIFY-7: exact 4096-file boundary retains a real continuous signed history', () => {
  const f = fixture(), source = [];
  let previous = null;
  for (let index = 0; index < 4096; index += 1) {
    const timestamp = new Date(Date.UTC(2026, 0, 1 + index)).toISOString();
    const key = `events-${timestamp.slice(0, 10)}.jsonl`;
    const fields = { timestamp, previousHash: previous ? previous.event.hash : '0' };
    if (previous) fields.chainCarry = { previousKey: previous.key };
    const event = f.event(record(`record-${index}`), fields);
    source.push({ key, raw: f.line(event) });
    previous = { event, key };
  }
  assert.ok(source.reduce((sum, file) => sum + file.raw.length, 0) < 8388608);
  const result = receipts.verifyReceipts(source, options(f));
  assert.equal(result.valid, true);
  assert.equal(result.recordCount, 4096);
  assert.equal(receipts.verifyReceipts([...source, source.at(-1)], options(f)).valid, false);
});

test('VERIFY-8: one generation binds one trusted signing/HMAC-ID pair; later unused generations may be skipped', () => {
  const f = fixture(), g = fixture(), first = f.event();
  const same = f.event(record('second'), { previousHash: first.hash });
  const changedHmac = g.event(record('second'), { previousHash: first.hash });
  const trust = { publicKeys: { keys: [f.published, g.published] }, expectedStreamId: 'stream-1' };
  const results = [];
  for (const [raw, nativeKey] of [[g.line(same), g.pair.publicKey], [f.line(changedHmac), f.pair.publicKey]]) {
    const outer = JSON.parse(raw.toString());
    const unsigned = { type: outer.type, version: outer.version, key_id: outer.key_id, eventBytes: outer.eventBytes };
    assert.equal(crypto.verify(null, Buffer.from(canonical(unsigned)), nativeKey,
      Buffer.from(outer.signature.slice(8), 'base64')), true);
    results.push(receipts.verifyReceipts([{ key: 'events-2026-01-01.jsonl', raw: Buffer.concat([f.line(first), raw]) }], trust));
  }
  assert.deepEqual(results.map(result => result.valid), [false, false]);
  assert.deepEqual(results.map(result => result.reason), ['generation', 'generation']);
  assert.equal(receipts.verifyReceipts(files(f, [first, same]), trust).valid, true);
  const advanced = g.event(record('third-generation'), { previousHash: first.hash, keyGeneration: 3 });
  assert.equal(receipts.verifyReceipts([{ key: 'events-2026-01-01.jsonl', raw: Buffer.concat([f.line(first), g.line(advanced)]) }], trust).valid, true);
});

test('VERIFY-9: a separately signed new day cannot silently restart genesis without a carry marker', () => {
  const f = fixture(), first = f.event();
  const reset = f.event(record('reset'), { timestamp: '2026-01-02T00:00:00.000Z', previousHash: '0' });
  assert.equal(Object.hasOwn(reset, 'chainCarry'), false);
  const source = [files(f, [first]).at(0), { key: 'events-2026-01-02.jsonl', raw: f.line(reset) }];
  assert.equal(receipts.verifyReceipts(source, options(f)).valid, false);
  const linked = f.event(record('linked'), { timestamp: reset.timestamp, previousHash: first.hash,
    chainCarry: { previousKey: 'events-2026-01-01.jsonl' } });
  assert.equal(receipts.verifyReceipts([source.at(0), { key: source.at(1).key, raw: f.line(linked) }], options(f)).valid, true);
});
