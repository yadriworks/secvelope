// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { receipts } = require('@yadriworks/secvelope-core');
const { fixture, record, files, options, canonical } = require('./verification-fixtures');

test('WIRE-1: every byte representation is strict; raw duplicates and reorder reject', () => {
  const f = fixture(), event = f.event(), good = f.line(event);
  assert.equal(receipts.verifyReceipts(files(f, [event]), options(f)).valid, true);
  const outer = JSON.parse(good.toString());
  const innerText = `${JSON.stringify(event)}\n`;
  const variants = [Buffer.from(good.toString().trimEnd()), Buffer.from(`${good.toString()}\n`),
    Buffer.from(` ${good.toString()}`), Buffer.from(`${JSON.stringify({ type: outer.type, ...outer })}\n`),
    Buffer.from(good.toString().replace('"version":1', '"version":1,"version":1')),
    f.envelope(Buffer.from(innerText.replace('"version":1', '"version":1,"version":1'))),
    f.envelope(Buffer.from(`${JSON.stringify({ version: 1, ...event })}\n`)),
    f.envelope(Buffer.from(innerText.replace('"version":1', '"version":1.0'))),
    f.envelope(Buffer.from(innerText.trimEnd()))];
  for (const raw of variants) assert.equal(receipts.verifyReceipts([{ key: 'events-2026-01-01.jsonl', raw }], options(f)).valid, false);
  assert.equal(receipts.verifyReceipts([{ key: 'events-2026-01-01.jsonl', raw: Buffer.from(`${canonical({ ...outer, unexpected: true })}\n`) }], options(f)).valid, false);
});

test('WIRE-2: fatal UTF-8 rejects same-byte-length replacement even with valid signature and HMAC', () => {
  const f = fixture(), event = f.event(record('unicode-1', { agentId: '\ufffd' }));
  const inner = Buffer.from(`${JSON.stringify(event)}\n`);
  const offset = inner.indexOf(Buffer.from('\ufffd'));
  assert.ok(offset >= 0);
  inner.set([0xf0, 0x9f, 0x92], offset);
  assert.throws(() => new TextDecoder('utf-8', { fatal: true }).decode(inner));
  const raw = f.envelope(inner);
  assert.equal(receipts.explain(raw, options(f)).signatureVerified, false);
  assert.equal(receipts.verifyReceipts([{ key: 'events-2026-01-01.jsonl', raw }], options(f)).valid, false);
  assert.equal(receipts.verifyReceipts(files(f, [event]), options(f)).valid, true);
});

test('WIRE-3: signed inner schema rejects deny/null rule, Unicode layer, malformed carry and times', () => {
  const f = fixture(), good = f.event();
  for (const changes of [{ originalDecision: 'deny', ruleId: null }, { effectiveDecision: 'deny', ruleId: null },
    { layer: '\u00e9' }, { reasonCodes: ['bad code'] }, { reasonCodes: Array(33).fill('R') }, { occurredAt: '0000-01-01T00:00:00.000Z' },
    { occurredAt: '2026-02-30T00:00:00.000Z' }, { agentId: 'bad\u0085' }, { policyPointer: '/bad~2' }, { extra: 1 }]) {
    assert.equal(receipts.verifyReceipts(files(f, [{ ...good, ...changes }]), options(f)).valid, false);
  }
  const carry = f.event(record(), { chainCarry: null });
  assert.equal(receipts.verifyReceipts(files(f, [carry]), options(f)).valid, false);
  const denied = f.event(record('deny-1', { originalDecision: 'deny', effectiveDecision: 'deny', ruleId: 'rule-1' }));
  assert.equal(receipts.verifyReceipts(files(f, [denied]), options(f)).valid, true);
  const old = f.event(record('old-1', { occurredAt: '0001-01-01T00:00:00.000Z' }), { timestamp: '0001-01-01T00:00:00.000Z' });
  assert.equal(receipts.verifyReceipts([{ key: 'events-0001-01-01.jsonl', raw: f.line(old) }], options(f)).valid, true);
});

test('WIRE-4: omitted and explicitly empty reasons remain distinct authoritative bytes', () => {
  const f = fixture();
  const omitted = record('omitted');
  delete omitted.reasonCodes;
  const empty = record('empty');
  const a = receipts.explain(f.line(f.event(omitted)), options(f));
  const b = receipts.explain(f.line(f.event(empty)), options(f));
  assert.equal(a.valid, true);
  assert.equal(b.valid, true);
  assert.equal(Object.hasOwn(a.record, 'reasonCodes'), false);
  assert.deepEqual(b.record.reasonCodes, []);
});

test('WIRE-5: explicit line/inner ceilings, unsupported formats and truncated tails reject', () => {
  const f = fixture(), event = f.event(), good = f.line(event);
  for (const raw of [Buffer.alloc(65537, 32), Buffer.from('{}\n'), Buffer.from('garbage\n'),
    Buffer.concat([good, good.subarray(0, good.length - 2)]), f.envelope(Buffer.alloc(32769, 32))]) {
    assert.equal(receipts.verifyReceipts([{ key: 'events-2026-01-01.jsonl', raw }], options(f)).valid, false);
  }
  assert.equal(receipts.verifyReceipts([{ key: 'events-2026-01-01.jsonl', raw: Buffer.alloc(8388609) }], options(f)).valid, false);
  assert.equal(receipts.verifyReceipts(Array(4097).fill({ key: 'events-2026-01-01.jsonl', raw: good }), options(f)).valid, false);
});
