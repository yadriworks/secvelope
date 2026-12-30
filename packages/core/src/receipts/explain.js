// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { admitBoundedBuffer, admitExplainOptions } = require('../gate/input');
const { admitDecisionRecord, isDecisionIdGrammar, dayKeyFromTimestamp } = require('./admission');
const { parseOuterLine, parseInnerEvent, MAX_OUTER_BYTES } = require('./wire');
const { admitPublicTrust, verifyWithTrust, retirementAllowsDay } = require('./signer');
const { baseReport } = require('./history');
const { attestationFault } = require('./verify');

function decisionFromEvent(event) {
  const record = { version: event.version, decisionId: event.decisionId, sessionId: event.sessionId,
    agentId: event.agentId, toolName: event.toolName, originalDecision: event.originalDecision,
    effectiveDecision: event.effectiveDecision, mode: event.mode, layer: event.layer, ruleId: event.ruleId,
    policyPointer: event.policyPointer, policyRevision: event.policyRevision, policyDigest: event.policyDigest,
    inputDigest: event.inputDigest, occurredAt: event.occurredAt };
  if (Object.hasOwn(event, 'reasonCodes')) record.reasonCodes = event.reasonCodes;
  return record;
}

function kernelSummary(event) {
  return Object.freeze({ type: event.type, eventKind: event.eventKind, runId: event.runId, enforcementTier: event.enforcementTier,
    backend: event.backend, landlockAbi: event.landlockAbi, seccompProfile: event.seccompProfile,
    egressMode: event.egressMode, qualified: false, exitCode: event.exitCode, denialCount: event.denialCount,
    denialSignal: event.denialSignal, occurredAt: event.occurredAt });
}

function explain(rawReceiptBytes, rawOptions) {
  const invalid = () => Object.freeze({ ...baseReport(), signatureVerified: false });
  try {
    const options = admitExplainOptions(rawOptions), raw = admitBoundedBuffer(rawReceiptBytes, MAX_OUTER_BYTES);
    if (!options.ok || !raw.ok || !isDecisionIdGrammar(options.value.expectedStreamId)) return invalid();
    const trust = admitPublicTrust(options.value.publicKeys);
    if (!trust) return invalid();
    if (raw.value.length === 0) return Object.freeze({ ...baseReport('empty'), signatureVerified: false });
    const outer = parseOuterLine(raw.value);
    if (!outer.ok) return invalid();
    const inner = parseInnerEvent(outer.innerBytes);
    if (!inner.ok || inner.event.streamId !== options.value.expectedStreamId ||
        !verifyWithTrust(trust, outer.key_id, outer.signaturePreimage, outer.signatureBytes)) return invalid();
    // No stream position here: a retired key is held to its retirement day.
    if (!retirementAllowsDay(trust, outer.key_id, dayKeyFromTimestamp(inner.event.timestamp))) return invalid();
    if (inner.event.type === 'secvelope-kernel-event') {
      const fault = inner.event.version === 1 ? attestationFault(inner.event) : 'version';
      if (fault) return invalid();
      return Object.freeze({ ...baseReport('not-checked'), valid: true, recordCount: 1, signatureVerified: true,
        signaturesVerified: true, chainVerified: false, chainStatus: 'not-checked', errorCode: null, reason: null,
        kernel: kernelSummary(inner.event), raw: Buffer.from(raw.value), signature: outer.envelope.signature });
    }
    const record = admitDecisionRecord(decisionFromEvent(inner.event));
    if (!record.ok) return invalid();
    return Object.freeze({ ...baseReport('not-checked'), valid: true, recordCount: 1, signatureVerified: true,
      signaturesVerified: true, chainVerified: false, chainStatus: 'not-checked', errorCode: null, reason: null,
      record: record.value, raw: Buffer.from(raw.value), signature: outer.envelope.signature });
  } catch (_) { return invalid(); }
}

module.exports = { explain, decisionFromEvent };
