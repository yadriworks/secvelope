// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Independent test-only reference spelling. No product serializer or
// private runtime import participates in these cryptographic test vectors.
function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const entries = new Map(Object.entries(value));
  return `{${[...entries.keys()].sort().map(key => `${JSON.stringify(key)}:${canonical(entries.get(key))}`).join(',')}}`;
}
function digest(bytes) { return crypto.createHash('sha256').update(bytes).digest('hex'); }
function record(id = 'decision-1', changes = {}) {
  return { version: 1, decisionId: id, sessionId: 'session-1', agentId: 'agent-1', toolName: 'Read',
    originalDecision: 'allow', effectiveDecision: 'allow', mode: 'enforce', layer: 'file-access',
    ruleId: null, policyPointer: null, policyRevision: 'revision-1', policyDigest: 'a'.repeat(64),
    inputDigest: 'b'.repeat(64), occurredAt: '2026-01-01T12:00:00.000Z', reasonCodes: [], ...changes };
}
function fixture() {
  const pair = crypto.generateKeyPairSync('ed25519');
  const secret = crypto.randomBytes(32);
  const keyId = digest(pair.publicKey.export({ type: 'spki', format: 'der' })).slice(0, 16);
  const hmacKeyId = `k${crypto.createHmac('sha256', secret).update('ringwall-hash-chain-key-id').digest('hex').slice(0, 16)}`;
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const published = { ...jwk, kid: keyId, use: 'sig' };
  function event(decision = record(), fields = {}) {
    const value = { type: 'ringwall-decision', version: 1, streamId: 'stream-1', id: decision.decisionId,
      eventId: decision.decisionId, decisionId: decision.decisionId, sessionId: decision.sessionId,
      agentId: decision.agentId, toolName: decision.toolName, originalDecision: decision.originalDecision,
      effectiveDecision: decision.effectiveDecision, mode: decision.mode, layer: decision.layer,
      ruleId: decision.ruleId, policyPointer: decision.policyPointer, policyRevision: decision.policyRevision,
      policyDigest: decision.policyDigest, inputDigest: decision.inputDigest, occurredAt: decision.occurredAt };
    if (Object.hasOwn(decision, 'reasonCodes')) value.reasonCodes = decision.reasonCodes;
    value.timestamp = fields.timestamp || '2026-01-01T12:00:01.000Z';
    value.keyGeneration = fields.keyGeneration || 1;
    value.previousHash = fields.previousHash || '0';
    if (Object.hasOwn(fields, 'chainCarry')) value.chainCarry = fields.chainCarry;
    value.keyId = hmacKeyId;
    value.hash = crypto.createHmac('sha256', secret).update(JSON.stringify(value)).digest('hex');
    return value;
  }
  function envelope(innerBytes) {
    const unsigned = { type: 'ringwall-receipt', version: 1, key_id: keyId, eventBytes: innerBytes.toString('base64') };
    const signature = `ed25519:${crypto.sign(null, Buffer.from(canonical(unsigned)), pair.privateKey).toString('base64')}`;
    return Buffer.from(`${canonical({ ...unsigned, signature })}\n`);
  }
  function line(value) { return envelope(Buffer.from(`${JSON.stringify(value)}\n`)); }
  function signBundle(value) {
    const unsigned = { type: value.type, version: value.version, key_id: value.key_id, manifest: value.manifest };
    return Buffer.from(`${canonical({ ...unsigned, signature: `ed25519:${crypto.sign(null,
      Buffer.from(canonical(unsigned)), pair.privateKey).toString('base64')}` })}\n`);
  }
  function bundle(fileRows) {
    let tip = null, count = 0, capturedAt = null;
    const files = fileRows.map(file => {
      const records = file.events.map((value, ordinal) => {
        const raw = line(value);
        tip = { fileKey: file.key, ordinal, eventId: value.eventId, hash: value.hash };
        capturedAt = value.timestamp;
        count += 1;
        return { ordinal, eventId: value.eventId, hash: value.hash, rawSha256: digest(raw), rawBytes: raw.toString('base64') };
      });
      const joined = Buffer.concat(records.map(value => Buffer.from(value.rawBytes, 'base64')));
      return { key: file.key, byteLength: joined.length, sha256: digest(joined), recordCount: records.length, records };
    });
    return { type: 'ringwall-receipt-bundle', version: 1, key_id: keyId,
      manifest: { type: 'ringwall-receipt-manifest', version: 1, streamId: 'stream-1', keyGeneration: 1,
        capturedAt, completeness: 'snapshot-cut', sourceChainAuthenticated: true, sourceChainContinuous: true,
        files, recordCount: count, tip }, signature: '' };
  }
  return { pair, secret, keyId, hmacKeyId, jwk, published, publicKeys: { keys: [published] }, event, envelope, line, bundle, signBundle };
}
function position(event, ordinal = 0, fileKey = 'events-2026-01-01.jsonl') {
  return { fileKey, ordinal, eventId: event.eventId, hash: event.hash };
}
function options(f) { return { publicKeys: f.publicKeys, expectedStreamId: 'stream-1' }; }
function files(f, events) { return [{ key: 'events-2026-01-01.jsonl', raw: Buffer.concat(events.map(f.line)) }]; }
function ownedRoot(t) {
  const base = process.env.W0_TEST_TMPDIR || process.env.RUNNER_TEMP || os.tmpdir();
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(base, 'receipt-verification-')));
  fs.chmodSync(root, 0o700);
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
module.exports = { canonical, digest, record, fixture, position, options, files, ownedRoot };
