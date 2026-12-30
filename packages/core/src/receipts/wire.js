// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The versioned local wire format: inner Chronicle-style event (insertion
// order, HMAC preimage) wrapped in an outer signed envelope (sorted
// canonical order, Ed25519). Building and parsing share these exact rules so
// a receipt written here always round-trips through verifyReceipts/explain.
const { canonicalJSON, canonicalBytes } = require('./canonical');
const { hmacSha256 } = require('./crypto-primitives');
const { encodeStandardBase64, decodeStandardBase64 } = require('./codec');
const { signWithHandle, signerKeyId } = require('./signer');
const admission = require('./admission');
const { admitBoundedJSON } = require('../gate/input');

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const MAX_INNER_BYTES = 32768;
const MAX_OUTER_BYTES = 65536;
const INNER_ORDER = ['type', 'version', 'streamId', 'id', 'eventId', 'decisionId', 'sessionId', 'agentId',
  'toolName', 'originalDecision', 'effectiveDecision', 'mode', 'layer', 'ruleId', 'policyPointer',
  'policyRevision', 'policyDigest', 'inputDigest', 'occurredAt', 'reasonCodes', 'timestamp', 'keyGeneration',
  'previousHash', 'chainCarry', 'keyId', 'hash'];

const KERNEL_EVENT_TYPE = 'secvelope-kernel-event';
const KERNEL_INNER_ORDER = ['type', 'version', 'streamId', 'id', 'eventId', 'runId', 'eventKind',
  'enforcementTier', 'backend', 'landlockAbi', 'handledAccessFs', 'handledAccessNet', 'scoped',
  'seccompProfile', 'seccompProfileSha256', 'launcherBinarySha256', 'rulesetSha256', 'policyDigest',
  'egressMode', 'egressPolicySha256', 'qualified', 'exitCode', 'denialCount', 'denialSignal',
  'terminationReason', 'occurredAt', 'timestamp', 'keyGeneration', 'previousHash', 'chainCarry', 'keyId', 'hash'];
// Kernel payload keys copied verbatim, in order, between the identity header
// and the chain trailer.
const KERNEL_PAYLOAD_KEYS = KERNEL_INNER_ORDER.slice(KERNEL_INNER_ORDER.indexOf('eventId'),KERNEL_INNER_ORDER.indexOf('timestamp'));

function isKernelRecord(record) {
  return record !== null && typeof record === 'object' && Object.hasOwn(record, 'eventKind');
}

function buildKernelInnerEventUnsigned(fields) {
  const admitted = admission.admitKernelEventRecord(fields.record);
  if (!admitted.ok) throw Object.assign(new Error('inner-invalid'), { code: 'RECEIPT_INPUT_INVALID' });
  const record = new Map(Object.entries(admitted.value));
  const payload = KERNEL_PAYLOAD_KEYS.filter(key => record.has(key)).map(key => [key, record.get(key)]);
  const base = {};
  base.type = KERNEL_EVENT_TYPE;
  base.version = 1;
  base.streamId = fields.streamId;
  base.id = record.get('eventId');
  Object.assign(base, Object.fromEntries(payload));
  base.timestamp = fields.timestamp;
  base.keyGeneration = fields.keyGeneration;
  base.previousHash = fields.previousHash;
  if (fields.chainCarry) base.chainCarry = { previousKey: fields.chainCarry.previousKey };
  base.keyId = fields.hmacKeyId;
  return base;
}

function buildInnerEventUnsigned(fields) {
  if (isKernelRecord(fields.record)) return buildKernelInnerEventUnsigned(fields);
  const base = {};
  base.type = 'ringwall-decision';
  base.version = 1;
  base.streamId = fields.streamId;
  base.id = fields.record.decisionId;
  base.eventId = fields.record.decisionId;
  base.decisionId = fields.record.decisionId;
  base.sessionId = fields.record.sessionId;
  base.agentId = fields.record.agentId;
  base.toolName = fields.record.toolName;
  base.originalDecision = fields.record.originalDecision;
  base.effectiveDecision = fields.record.effectiveDecision;
  base.mode = fields.record.mode;
  base.layer = fields.record.layer;
  base.ruleId = fields.record.ruleId;
  base.policyPointer = fields.record.policyPointer;
  base.policyRevision = fields.record.policyRevision;
  base.policyDigest = fields.record.policyDigest;
  base.inputDigest = fields.record.inputDigest;
  base.occurredAt = fields.record.occurredAt;
  if (Object.hasOwn(fields.record, 'reasonCodes')) base.reasonCodes = [...fields.record.reasonCodes];
  base.timestamp = fields.timestamp;
  base.keyGeneration = fields.keyGeneration;
  base.previousHash = fields.previousHash;
  if (fields.chainCarry) base.chainCarry = { previousKey: fields.chainCarry.previousKey };
  base.keyId = fields.hmacKeyId;
  return base;
}

// Builds and HMAC-signs the inner event, then base64-encodes its exact
// serialized bytes (insertion order, one trailing LF) for the outer
// envelope's eventBytes field.
function buildSignedInnerEvent(fields, hmacSecret) {
  const unsigned = buildInnerEventUnsigned(fields);
  const preimage = Buffer.from(JSON.stringify(unsigned), 'utf8');
  const hash = hmacSha256(hmacSecret, preimage).toString('hex');
  const event = Object.assign({}, unsigned, { hash });
  const text = `${JSON.stringify(event)}\n`;
  const bytes = Buffer.from(text, 'utf8');
  if (bytes.length > MAX_INNER_BYTES) throw Object.assign(new Error('inner-too-large'), { code: 'RECEIPT_LIMIT_EXCEEDED' });
  const admitted = admitBoundedJSON(event, 'event');
  if (!admitted.ok) throw Object.assign(new Error('inner-invalid'), { code: 'RECEIPT_INPUT_INVALID' });
  return { event, hash, bytes };
}

function buildOuterEnvelope(innerBytes, signerHandle) {
  const keyId = signerKeyId(signerHandle);
  const eventBytes = encodeStandardBase64(innerBytes);
  const preimage = canonicalBytes({ type: 'ringwall-receipt', version: 1, key_id: keyId, eventBytes });
  const signature = `ed25519:${encodeStandardBase64(signWithHandle(signerHandle, preimage))}`;
  const envelope = { type: 'ringwall-receipt', version: 1, key_id: keyId, eventBytes, signature };
  const line = Buffer.concat([canonicalBytes(envelope), Buffer.from('\n', 'utf8')]);
  if (line.length > MAX_OUTER_BYTES) throw Object.assign(new Error('outer-too-large'), { code: 'RECEIPT_LIMIT_EXCEEDED' });
  return { envelope, line };
}

function invalidResult(errorCode) {
  return { ok: false, errorCode };
}

// Strict canonical-bytes parse of one persisted outer receipt line,
// including its trailing LF. Does not verify a signature; callers combine
// this with signature/trust checks.
function parseOuterLine(rawLine) {
  if (!Buffer.isBuffer(rawLine) || rawLine.length === 0 || rawLine.length > MAX_OUTER_BYTES) return invalidResult('shape');
  if (rawLine.at(-1) !== 0x0a) return invalidResult('shape');
  const body = rawLine.subarray(0, rawLine.length - 1);
  if (body.includes(0x0a)) return invalidResult('shape');
  let text;
  try { text = UTF8.decode(body); } catch (_) { return invalidResult('shape'); }
  if (Buffer.byteLength(text, 'utf8') !== body.length) return invalidResult('shape');
  let parsed;
  try { parsed = JSON.parse(text); } catch (_) { return invalidResult('shape'); }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return invalidResult('shape');
  const admitted = admitBoundedJSON(parsed, 'envelope');
  if (!admitted.ok) return invalidResult('shape');
  if (canonicalJSON(parsed) !== text) return invalidResult('noncanonical');
  const keys = Object.keys(parsed).sort();
  if (JSON.stringify(keys) !== JSON.stringify(['eventBytes', 'key_id', 'signature', 'type', 'version'])) return invalidResult('shape');
  if (parsed.type !== 'ringwall-receipt' || parsed.version !== 1) return invalidResult('shape');
  if (!admission.isOuterKeyId(parsed.key_id)) return invalidResult('shape');
  if (typeof parsed.signature !== 'string' || !parsed.signature.startsWith('ed25519:')) return invalidResult('shape');
  const signatureBytes = decodeStandardBase64(parsed.signature.slice('ed25519:'.length), 64);
  if (!signatureBytes || signatureBytes.length !== 64) return invalidResult('shape');
  const innerBytes = decodeStandardBase64(parsed.eventBytes, MAX_INNER_BYTES);
  if (!innerBytes) return invalidResult('shape');
  return {
    ok: true, envelope: parsed, key_id: parsed.key_id, signatureBytes, innerBytes,
    signaturePreimage: canonicalBytes({ type: parsed.type, version: parsed.version, key_id: parsed.key_id, eventBytes: parsed.eventBytes }),
  };
}

// Kernel attestation inner event: exact key order (optional terminationReason
// and chainCarry), then the shared field-level attestation validation.
function parseKernelInnerEvent(event) {
  const keys = Object.keys(event);
  const hasChainCarry = Object.hasOwn(event, 'chainCarry');
  const hasTermination = Object.hasOwn(event, 'terminationReason');
  const expectedKeys = KERNEL_INNER_ORDER.filter(key =>
    (key !== 'terminationReason' || hasTermination) && (key !== 'chainCarry' || hasChainCarry));
  if (JSON.stringify(keys) !== JSON.stringify(expectedKeys)) return invalidResult('inner-shape');
  if (event.version !== 1) return invalidResult('inner-shape');
  if (!admission.isDecisionIdGrammar(event.streamId)) return invalidResult('inner-shape');
  if (event.id !== event.eventId) return invalidResult('inner-shape');
  if (!admission.isKernelEventPayload(event)) return invalidResult('inner-shape');
  if (!admission.isValidTimestamp(event.timestamp)) return invalidResult('inner-shape');
  if (!Number.isSafeInteger(event.keyGeneration) || event.keyGeneration < 1) return invalidResult('inner-shape');
  if (!admission.isPreviousHash(event.previousHash)) return invalidResult('inner-shape');
  if (hasChainCarry) {
    if (event.chainCarry === null || typeof event.chainCarry !== 'object' || Array.isArray(event.chainCarry)) return invalidResult('inner-shape');
    const carryKeys = Object.keys(event.chainCarry);
    if (JSON.stringify(carryKeys) !== JSON.stringify(['previousKey']) || !admission.isDayKey(event.chainCarry.previousKey)) return invalidResult('inner-shape');
  }
  if (!admission.isHmacKeyId(event.keyId) || !admission.isSha256Hex(event.hash)) return invalidResult('inner-shape');
  const withoutHash = Object.fromEntries(Object.entries(event).filter(([key]) => key !== 'hash'));
  return { ok: true, event, hashPreimage: Buffer.from(JSON.stringify(withoutHash), 'utf8') };
}

// Strict parse of the decoded inner event bytes: exact insertion-order key
// list, one trailing LF, exact JSON parse/stringify round-trip.
function parseInnerEvent(innerBytes) {
  if (!Buffer.isBuffer(innerBytes) || innerBytes.length === 0 || innerBytes.length > MAX_INNER_BYTES) return invalidResult('inner-shape');
  if (innerBytes.at(-1) !== 0x0a) return invalidResult('inner-shape');
  const body = innerBytes.subarray(0, innerBytes.length - 1);
  if (body.includes(0x0a)) return invalidResult('inner-shape');
  let text;
  try { text = UTF8.decode(body); } catch (_) { return invalidResult('inner-shape'); }
  if (Buffer.byteLength(text, 'utf8') !== body.length) return invalidResult('inner-shape');
  let event;
  try { event = JSON.parse(text); } catch (_) { return invalidResult('inner-shape'); }
  if (event === null || typeof event !== 'object' || Array.isArray(event)) return invalidResult('inner-shape');
  const admitted = admitBoundedJSON(event, 'event');
  if (!admitted.ok) return invalidResult('inner-shape');
  if (JSON.stringify(event) !== text) return invalidResult('inner-noncanonical');
  if (event.type === KERNEL_EVENT_TYPE) return parseKernelInnerEvent(event);
  const keys = Object.keys(event);
  const hasReasonCodes = Object.hasOwn(event, 'reasonCodes');
  const hasChainCarry = Object.hasOwn(event, 'chainCarry');
  const expectedKeys = INNER_ORDER.filter(key =>
    (key !== 'reasonCodes' || hasReasonCodes) && (key !== 'chainCarry' || hasChainCarry));
  if (JSON.stringify(keys) !== JSON.stringify(expectedKeys)) return invalidResult('inner-shape');
  if (event.type !== 'ringwall-decision' || event.version !== 1) return invalidResult('inner-shape');
  if (!admission.isDecisionIdGrammar(event.streamId)) return invalidResult('inner-shape');
  if (![event.id, event.eventId, event.decisionId].every(value => value === event.id)) return invalidResult('inner-shape');
  if (!admission.isDecisionIdGrammar(event.id) || !admission.isDecisionIdGrammar(event.sessionId)) return invalidResult('inner-shape');
  if (!admission.isBoundedIdentityField(event.agentId) || !admission.isBoundedIdentityField(event.toolName)) return invalidResult('inner-shape');
  if (!['allow', 'deny', 'approval-required'].includes(event.originalDecision) || !['allow', 'deny', 'approval-required'].includes(event.effectiveDecision)) return invalidResult('inner-shape');
  if (!['frozen', 'enforce', 'audit', 'shadow', 'dry-run'].includes(event.mode)) return invalidResult('inner-shape');
  if (!admission.isDecisionIdGrammar(event.layer)) return invalidResult('inner-shape');
  if (event.ruleId !== null && !admission.isDecisionIdGrammar(event.ruleId)) return invalidResult('inner-shape');
  if (event.ruleId === null && (event.originalDecision === 'deny' || event.effectiveDecision === 'deny' || event.originalDecision === 'approval-required' || event.effectiveDecision === 'approval-required')) return invalidResult('inner-shape');
  if (!admission.isPolicyPointer(event.policyPointer)) return invalidResult('inner-shape');
  if (!admission.isBoundedIdentityField(event.policyRevision)) return invalidResult('inner-shape');
  if (!admission.isSha256Hex(event.policyDigest) || !admission.isSha256Hex(event.inputDigest)) return invalidResult('inner-shape');
  if (!admission.isValidTimestamp(event.occurredAt) || !admission.isValidTimestamp(event.timestamp)) return invalidResult('inner-shape');
  if (hasReasonCodes && !admission.isReasonCodes(event.reasonCodes)) return invalidResult('inner-shape');
  if (!Number.isSafeInteger(event.keyGeneration) || event.keyGeneration < 1) return invalidResult('inner-shape');
  if (!admission.isPreviousHash(event.previousHash)) return invalidResult('inner-shape');
  if (hasChainCarry) {
    if (event.chainCarry === null || typeof event.chainCarry !== 'object' || Array.isArray(event.chainCarry)) return invalidResult('inner-shape');
    const carryKeys = Object.keys(event.chainCarry);
    if (JSON.stringify(carryKeys) !== JSON.stringify(['previousKey']) || !admission.isDayKey(event.chainCarry.previousKey)) return invalidResult('inner-shape');
  }
  if (!admission.isHmacKeyId(event.keyId) || !admission.isSha256Hex(event.hash)) return invalidResult('inner-shape');
  const withoutHash = Object.fromEntries(Object.entries(event).filter(([key]) => key !== 'hash'));
  return { ok: true, event, hashPreimage: Buffer.from(JSON.stringify(withoutHash), 'utf8') };
}

module.exports = {
  MAX_INNER_BYTES, MAX_OUTER_BYTES, INNER_ORDER, KERNEL_INNER_ORDER, KERNEL_EVENT_TYPE,
  buildInnerEventUnsigned, buildSignedInnerEvent, buildOuterEnvelope,
  parseOuterLine, parseInnerEvent,
};
