// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { receipts } = require('@yadriworks/secvelope-core');
const { fixture, files, options, canonical } = require('./verification-fixtures');

test('SIGNER-1: native bare JWK, published JWK/JWKS and explicit SPKI PEM verify', () => {
  const f = fixture(), source = files(f, [f.event()]);
  for (const publicKeys of [f.jwk, f.published, f.publicKeys, f.pair.publicKey.export({ type: 'spki', format: 'pem' })]) {
    assert.equal(receipts.verifyReceipts(source, { ...options(f), publicKeys }).valid, true);
  }
  const wrong = fixture();
  assert.equal(receipts.verifyReceipts(source, options(wrong)).valid, false);
});

test('SIGNER-2: no private coercion, embedded trust, partial JWK or duplicate/fingerprint bypass', () => {
  const f = fixture(), source = files(f, [f.event()]);
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
  for (const publicKeys of [f.pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    f.pair.privateKey.export({ format: 'jwk' }), f.pair.publicKey, f.pair.privateKey,
    [f.published], new Map([[f.keyId, f.jwk]]), { ...f.jwk, kid: f.keyId }, { ...f.published, kid: '0'.repeat(16) },
    { ...f.jwk, d: 'secret' }, { keys: [f.published, f.published] }, { ...f.jwk, url: 'https://invalid.example/key' },
    rsa.publicKey.export({ type: 'spki', format: 'pem' })]) {
    assert.equal(receipts.verifyReceipts(source, { ...options(f), publicKeys }).valid, false);
  }
});

test('SIGNER-3: public key/proxy/getter poisoning invokes no caller code', () => {
  const f = fixture(), source = files(f, [f.event()]);
  let hooks = 0;
  const get = () => { hooks += 1; throw new Error('caller-hook'); };
  const rawKey = crypto.generateKeyPairSync('ed25519').publicKey;
  Object.defineProperty(rawKey, 'type', { get });
  const poisoned = { kty: 'OKP', crv: 'Ed25519', get x() { return get(); } };
  const proxy = new Proxy(f.jwk, { get, ownKeys: get });
  for (const publicKeys of [rawKey, poisoned, proxy]) assert.equal(receipts.verifyReceipts(source, { ...options(f), publicKeys }).valid, false);
  assert.equal(hooks, 0);
});

test('SIGNER-4: standard signature/receipt base64 and base64url JWK are distinct exact codecs', () => {
  const f = fixture(), source = files(f, [f.event()]);
  for (const x of [`${f.jwk.x}=`, ` ${f.jwk.x}`, f.jwk.x.slice(1), `${f.jwk.x}\n`, 'A'.repeat(42) + '/']) {
    assert.equal(receipts.verifyReceipts(source, { ...options(f), publicKeys: { ...f.jwk, x } }).valid, false);
  }
  const outer = JSON.parse(source.at(0).raw.toString());
  for (const signature of [outer.signature.replace(/=+$/, ''), `${outer.signature}\n`, `ed25519:${Buffer.alloc(63).toString('base64')}`, outer.signature.replace('ed25519:', 'rsa:')]) {
    const raw = Buffer.from(`${canonical({ ...outer, signature })}\n`);
    assert.equal(receipts.verifyReceipts([{ key: source.at(0).key, raw }], options(f)).valid, false);
  }
  const raw = Buffer.from(`${canonical({ ...outer, eventBytes: ` ${outer.eventBytes}` })}\n`);
  assert.equal(receipts.verifyReceipts([{ key: source.at(0).key, raw }], options(f)).valid, false);
});

test('SIGNER-5: sixteen distinct native keys are admitted, a seventeenth and DER trailers reject', () => {
  const f = fixture(), source = files(f, [f.event()]);
  const entries = [f.published, ...Array.from({ length: 15 }, () => fixture().published)];
  assert.equal(receipts.verifyReceipts(source, { ...options(f), publicKeys: { keys: entries } }).valid, true);
  assert.equal(receipts.verifyReceipts(source, { ...options(f), publicKeys: { keys: [...entries, fixture().published] } }).valid, false);
  const der = f.pair.publicKey.export({ type: 'spki', format: 'der' });
  const malformed = `-----BEGIN PUBLIC KEY-----\n${Buffer.concat([der, Buffer.from([0])]).toString('base64')}\n-----END PUBLIC KEY-----\n`;
  assert.equal(receipts.verifyReceipts(source, { ...options(f), publicKeys: malformed }).valid, false);
  const pem = f.pair.publicKey.export({ type: 'spki', format: 'pem' });
  assert.equal(receipts.verifyReceipts(source, { ...options(f), publicKeys: `${pem}${pem}` }).valid, false);
});

for (const [title, change] of [
  ['SIGNER-6: a well-shaped wrong 64-byte signature fails receipt verification and explain', 'signature'],
  ['SIGNER-7: changed valid event bytes retaining the old signature fail verification and explain', 'event'],
]) test(title, () => {
  const f = fixture(), original = f.line(f.event());
  const envelope = JSON.parse(original.toString());
  assert.equal(receipts.verifyReceipts([{ key: 'events-2026-01-01.jsonl', raw: original }], options(f)).valid, true);
  assert.equal(receipts.explain(original, options(f)).signatureVerified, true);
  const changedEvent = JSON.parse(Buffer.from(envelope.eventBytes, 'base64').toString());
  changedEvent.agentId = 'other-valid-agent';
  const value = change === 'signature'
    ? { ...envelope, signature: `ed25519:${Buffer.alloc(64).toString('base64')}` }
    : { ...envelope, eventBytes: Buffer.from(`${JSON.stringify(changedEvent)}\n`).toString('base64') };
  const resigned = f.envelope(Buffer.from(value.eventBytes, 'base64'));
  assert.equal(receipts.verifyReceipts([{ key: 'events-2026-01-01.jsonl', raw: resigned }], options(f)).valid, true);
  assert.equal(receipts.explain(resigned, options(f)).signatureVerified, true);
  const signature = Buffer.from(value.signature.slice(8), 'base64');
  assert.equal(signature.length, 64);
  const unsigned = { type: value.type, version: value.version, key_id: value.key_id, eventBytes: value.eventBytes };
  assert.equal(crypto.verify(null, Buffer.from(canonical(unsigned)), f.pair.publicKey, signature), false);
  const raw = Buffer.from(`${canonical(value)}\n`);
  const report = receipts.verifyReceipts([{ key: 'events-2026-01-01.jsonl', raw }], options(f));
  assert.equal(report.valid, false);
  assert.equal(report.signaturesVerified, false);
  const explained = receipts.explain(raw, options(f));
  assert.equal(explained.signatureVerified, false);
  assert.equal(Object.hasOwn(explained, 'record'), false);
});
