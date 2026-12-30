// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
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

const KERNEL_EVENT_KINDS = new Set(['kernel.launch', 'kernel.exit']);
const KERNEL_TIERS = new Set(['primary-abi6', 'primary-abi4-5', 'degraded-abi3', 'delegated-vm-macos', 'delegated-vm-wsl2']);
const KERNEL_BACKENDS = new Set(['linux-native-landlock', 'linux-container-landlock', 'colima-container-landlock', 'wsl2-landlock']);
const KERNEL_EGRESS_MODES = new Set(['none', 'uds-proxy-allowlist']);
const KERNEL_DENIAL_SIGNALS = new Set(['kernel-native', 'proxy-authoritative', 'none']);
const KERNEL_RECORD_KEYS = ['eventId', 'runId', 'eventKind', 'enforcementTier', 'backend', 'landlockAbi',
  'handledAccessFs', 'handledAccessNet', 'scoped', 'seccompProfile', 'seccompProfileSha256',
  'launcherBinarySha256', 'rulesetSha256', 'policyDigest', 'egressMode', 'egressPolicySha256', 'qualified',
  'exitCode', 'denialCount', 'denialSignal', 'terminationReason', 'occurredAt'];
const KERNEL_RECORD_REQUIRED = KERNEL_RECORD_KEYS.filter(key => key !== 'terminationReason');
const RUN_ID_RE = /^[0-9a-f]{32}$/;
const ACCESS_MASK_RE = /^0x[0-9a-f]{16}$/;
const MAX_LANDLOCK_ABI = 255;
const MAX_DENIAL_COUNT = 2147483647;

function isRunId(value) {
  return typeof value === 'string' && RUN_ID_RE.test(value);
}

function isAccessMask(value) {
  return typeof value === 'string' && ACCESS_MASK_RE.test(value);
}

// Field-level validation shared by the public record input and the parsed
// inner event. Reads only fixed field names.
function isKernelEventPayload(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  if (!isDecisionIdGrammar(value.eventId)) return false;
  if (!isRunId(value.runId)) return false;
  if (!KERNEL_EVENT_KINDS.has(value.eventKind)) return false;
  if (!KERNEL_TIERS.has(value.enforcementTier) || !KERNEL_BACKENDS.has(value.backend)) return false;
  const abi = value.landlockAbi;
  if (!Number.isSafeInteger(abi) || abi < 3 || abi > MAX_LANDLOCK_ABI) return false;
  if (value.enforcementTier === 'primary-abi6' && abi < 6) return false;
  if (value.enforcementTier === 'primary-abi4-5' && (abi < 4 || abi > 5)) return false;
  if (value.enforcementTier === 'degraded-abi3' && abi !== 3) return false;
  if (!isAccessMask(value.handledAccessFs) || !isAccessMask(value.handledAccessNet) || !isAccessMask(value.scoped)) return false;
  if (!isBoundedIdentityField(value.seccompProfile, 64)) return false;
  if (!isSha256Hex(value.seccompProfileSha256) || !isSha256Hex(value.launcherBinarySha256)) return false;
  if (!isSha256Hex(value.rulesetSha256) || !isSha256Hex(value.policyDigest)) return false;
  if (!KERNEL_EGRESS_MODES.has(value.egressMode)) return false;
  if (value.egressMode === 'none' ? value.egressPolicySha256 !== null : !isSha256Hex(value.egressPolicySha256)) return false;
  if (value.qualified !== false) return false;
  if (!Number.isSafeInteger(value.denialCount) || value.denialCount < 0 || value.denialCount > MAX_DENIAL_COUNT) return false;
  if (!KERNEL_DENIAL_SIGNALS.has(value.denialSignal)) return false;
  if (value.eventKind === 'kernel.launch') {
    if (value.exitCode !== null || value.denialCount !== 0) return false;
    if (Object.hasOwn(value, 'terminationReason')) return false;
  } else {
    if (!Number.isSafeInteger(value.exitCode) || value.exitCode < 0 || value.exitCode > 255) return false;
    if (Object.hasOwn(value, 'terminationReason') && !isDecisionIdGrammar(value.terminationReason, 64)) return false;
  }
  return isValidTimestamp(value.occurredAt);
}

// Validates the closed kernel attestation record input. Returns
// { ok:true, value } with only the fixed key set, or { ok:false }.
function admitKernelEventRecord(raw) {
  const admitted = admitBoundedJSON(raw, 'envelope');
  if (!admitted.ok) return { ok: false };
  const value = admitted.value;
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return { ok: false };
  if (Object.keys(value).some(key => !KERNEL_RECORD_KEYS.includes(key))) return { ok: false };
  for (const required of KERNEL_RECORD_REQUIRED) if (!Object.hasOwn(value, required)) return { ok: false };
  if (!isKernelEventPayload(value)) return { ok: false };
  const entries = new Map(Object.entries(value));
  const record = Object.fromEntries(KERNEL_RECORD_KEYS.filter(key => entries.has(key)).map(key => [key, entries.get(key)]));
  return { ok: true, value: Object.freeze(record) };
}

module.exports = {
  admitBoundedJSON, admitBoundedBuffer, admitDecisionRecord,
  admitKernelEventRecord, isKernelEventPayload, isRunId, isAccessMask,
  KERNEL_RECORD_KEYS,
  isBoundedIdentityField, isDecisionIdGrammar, isHmacKeyId, isOuterKeyId, isSha256Hex,
  isPreviousHash, isDayKey, dayKeyFromTimestamp, isValidTimestamp, isPolicyPointer,
  isReasonCodes, isOwnerToken,
};
