// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Field grammars and bounded-JSON/buffer admission for the receipts wire
// protocol. All structural admission routes through the one reviewed
// gate/input.js helper; this module only adds W3's field-shape rules on top
// of already-admitted plain data.
const { admitBoundedJSON, admitBoundedBuffer } = require('../gate/input');

const DECISION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;
const HMAC_KEY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const OUTER_KEY_ID_RE = /^[0-9a-f]{16}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const DAY_FILE_RE = /^events-(\d{4})-(\d{2})-(\d{2})\.jsonl$/;
const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const OWNER_TOKEN_RE = /^[0-9a-f]{32}$/;

function isBoundedIdentityField(value, maxLength = 128) {
  return typeof value === 'string' && value.length >= 1 && value.length <= maxLength &&
    value.isWellFormed() && !/[\x00-\x1f\x7f-\x9f]/.test(value);
}

function isDecisionIdGrammar(value, maxLength = 128) {
  return typeof value === 'string' && value.length >= 1 && value.length <= maxLength && DECISION_ID_RE.test(value);
}

function isHmacKeyId(value) {
  return typeof value === 'string' && HMAC_KEY_ID_RE.test(value);
}

function isOuterKeyId(value) {
  return typeof value === 'string' && OUTER_KEY_ID_RE.test(value);
}

function isSha256Hex(value) {
  return typeof value === 'string' && SHA256_HEX_RE.test(value);
}

function isPreviousHash(value) {
  return value === '0' || isSha256Hex(value);
}

function isDayKey(value) {
  if (typeof value !== 'string' || !DAY_FILE_RE.test(value)) return false;
  const match = DAY_FILE_RE.exec(value);
  const year = Number(match[1]), month = Number(match[2]), day = Number(match[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  if (year === 0) return false;
  const date = new Date(`${match[1]}-${match[2]}-${match[3]}T00:00:00.000Z`);
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

function dayKeyFromTimestamp(timestamp) {
  return `events-${timestamp.slice(0, 10)}.jsonl`;
}

function isValidTimestamp(value) {
  if (typeof value !== 'string' || !TIMESTAMP_RE.test(value)) return false;
  if (value.startsWith('0000-')) return false;
  const roundtrip = new Date(value);
  return !Number.isNaN(roundtrip.getTime()) && roundtrip.toISOString() === value;
}

// RFC 6901 pointer: empty, or beginning '/' with only valid ~0/~1 escapes.
function isPolicyPointer(value) {
  if (value === null) return true;
  if (typeof value !== 'string') return false;
  if (Buffer.byteLength(value, 'utf8') > 1024) return false;
  if (value === '') return true;
  if (!value.startsWith('/')) return false;
  const tokens = value.slice(1).split('/');
  return tokens.every(token => !/~(?![01])/.test(token));
}

function isReasonCodes(value) {
  return Array.isArray(value) && value.length <= 32 && value.every(code => isDecisionIdGrammar(code));
}

function isOwnerToken(value) {
  return typeof value === 'string' && OWNER_TOKEN_RE.test(value);
}

const DECISIONS = new Set(['allow', 'deny', 'approval-required']);
const MODES = new Set(['frozen', 'enforce', 'audit', 'shadow', 'dry-run']);
const DECISION_RECORD_KEYS = ['version', 'decisionId', 'sessionId', 'agentId', 'toolName', 'originalDecision',
  'effectiveDecision', 'mode', 'layer', 'ruleId', 'policyPointer', 'policyRevision', 'policyDigest',
  'inputDigest', 'occurredAt', 'reasonCodes'];
const DECISION_RECORD_REQUIRED = new Set(['version', 'decisionId', 'sessionId', 'agentId', 'toolName',
  'originalDecision', 'effectiveDecision', 'mode', 'layer', 'ruleId', 'policyPointer', 'policyRevision',
  'policyDigest', 'inputDigest', 'occurredAt']);

// Validates the closed public DecisionRecordV1 input shape (brief section
// "W2/W4 interface"). Returns { ok:true, value } with only the fixed key
// set, or { ok:false }.
function admitDecisionRecord(raw) {
  const admitted = admitBoundedJSON(raw, 'envelope');
  if (!admitted.ok) return { ok: false };
  const value = admitted.value;
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return { ok: false };
  const keys = Object.keys(value);
  if (keys.some(key => !DECISION_RECORD_KEYS.includes(key))) return { ok: false };
  for (const required of DECISION_RECORD_REQUIRED) if (!Object.hasOwn(value, required)) return { ok: false };
  if (value.version !== 1) return { ok: false };
  if (!isDecisionIdGrammar(value.decisionId) || !isDecisionIdGrammar(value.sessionId)) return { ok: false };
  if (!isBoundedIdentityField(value.agentId) || !isBoundedIdentityField(value.toolName)) return { ok: false };
  if (!DECISIONS.has(value.originalDecision) || !DECISIONS.has(value.effectiveDecision)) return { ok: false };
  if (!MODES.has(value.mode)) return { ok: false };
  if (!isDecisionIdGrammar(value.layer)) return { ok: false };
  const requiresRule = value.originalDecision === 'deny' || value.effectiveDecision === 'deny' || value.originalDecision === 'approval-required' || value.effectiveDecision === 'approval-required';
  if (value.ruleId === null) { if (requiresRule) return { ok: false }; }
  else if (!isDecisionIdGrammar(value.ruleId)) return { ok: false };
  if (!isPolicyPointer(value.policyPointer)) return { ok: false };
  if (!isBoundedIdentityField(value.policyRevision)) return { ok: false };
  if (!isSha256Hex(value.policyDigest) || !isSha256Hex(value.inputDigest)) return { ok: false };
  if (!isValidTimestamp(value.occurredAt)) return { ok: false };
  if (Object.hasOwn(value, 'reasonCodes') && !isReasonCodes(value.reasonCodes)) return { ok: false };
  const record = {
    version: 1, decisionId: value.decisionId, sessionId: value.sessionId, agentId: value.agentId,
    toolName: value.toolName, originalDecision: value.originalDecision, effectiveDecision: value.effectiveDecision,
    mode: value.mode, layer: value.layer, ruleId: value.ruleId, policyPointer: value.policyPointer,
    policyRevision: value.policyRevision, policyDigest: value.policyDigest, inputDigest: value.inputDigest,
    occurredAt: value.occurredAt,
  };
  if (Object.hasOwn(value, 'reasonCodes')) record.reasonCodes = Object.freeze([...value.reasonCodes]);
  return { ok: true, value: Object.freeze(record) };
}

module.exports = {
  admitBoundedJSON, admitBoundedBuffer, admitDecisionRecord,
  isBoundedIdentityField, isDecisionIdGrammar, isHmacKeyId, isOuterKeyId, isSha256Hex,
  isPreviousHash, isDayKey, dayKeyFromTimestamp, isValidTimestamp, isPolicyPointer,
  isReasonCodes, isOwnerToken,
};
