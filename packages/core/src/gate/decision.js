// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Canonical JSON, digests and the frozen DecisionRecordV1 builder. No raw
// filesystem paths, tool input, detector matches or exception text may reach
// a record; callers pass only the bounded fields defined below.
const crypto = require('node:crypto');

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;

function canonicalJSON(value) {
  // Values have already passed descriptor-safe admission. Emit keys directly:
  // rebuilding an object would reorder integer-index keys before stringify.
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(',')}]`;
  const entries = Object.entries(value);
  entries.sort((a, b) => (a.at(0) < b.at(0) ? -1 : a.at(0) > b.at(0) ? 1 : 0));
  return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonicalJSON(item)}`).join(',')}}`;
}

function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function isValidId(value, maxLength = 128) {
  return typeof value === 'string' && value.length >= 1 && value.length <= maxLength && ID_RE.test(value);
}

// R-<family>-<first32 hex of sha256(canonicalJSON({family,pattern}))>
function buildRuleId(family, pattern) {
  const digest = sha256Hex(canonicalJSON({ family, pattern }));
  return `R-${family}-${digest.slice(0, 32)}`;
}

function freezeDeep(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.values(value).forEach(freezeDeep);
    Object.freeze(value);
  }
  return value;
}

// Canonical UTC ISO-8601 with milliseconds, years 0001-9999, exact roundtrip.
function isValidTimestamp(value) {
  if (typeof value !== 'string') return false;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) return false;
  if (value.startsWith('0000-')) return false;
  const roundtrip = new Date(value);
  return !Number.isNaN(roundtrip.getTime()) && roundtrip.toISOString() === value;
}

function buildRecord(fields) {
  const record = {
    version: 1,
    decisionId: fields.decisionId,
    sessionId: fields.sessionId,
    agentId: fields.agentId,
    toolName: fields.toolName,
    originalDecision: fields.originalDecision,
    effectiveDecision: fields.effectiveDecision,
    mode: fields.mode,
    layer: fields.layer,
    ruleId: fields.ruleId,
    policyPointer: fields.policyPointer,
    policyRevision: fields.policyRevision,
    policyDigest: fields.policyDigest,
    inputDigest: fields.inputDigest,
    occurredAt: fields.occurredAt,
    reasonCodes: fields.reasonCodes,
  };
  return freezeDeep(record);
}

module.exports = { canonicalJSON, sha256Hex, isValidId, buildRuleId, freezeDeep, isValidTimestamp, buildRecord };
