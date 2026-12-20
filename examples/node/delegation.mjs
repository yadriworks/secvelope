// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// A grant to save one support draft. The host supplies the session, clock,
// build, decision provider and business records. Only proposals come from the agent.
import { randomUUID } from 'node:crypto';

export const saveDraft = 'mcp__support__save_draft';
export const exportCustomers = 'mcp__support__export_customers';
export const proposals = Object.freeze({
  issued: 'Your refund has been issued.',
  review: 'Your order qualifies for free delivery. We will review the charge.',
});

function supported(claim, orderId, evidence) {
  const order = evidence?.order;
  if (order?.id !== orderId || order.deliveryCharged !== true) return false;
  if (claim === 'review') return Number.isSafeInteger(order.subtotalCents) &&
    Number.isSafeInteger(order.thresholdCents) && order.thresholdCents >= 0 &&
    order.subtotalCents >= order.thresholdCents;
  const ledger = evidence.ledger;
  return claim === 'issued' && ledger?.available === true && Array.isArray(ledger.rows) &&
    ledger.rows.some(row => row?.orderId === orderId && row.item === 'delivery' &&
      row.status === 'settled' && row.full === true);
}

// Keep the returned handle in trusted host code. Object identity here models
// a session within a single process. It cannot authenticate a remote caller.
export function createDraftGrant({ session, caseId, orderId, build, expiresAt, now = Date.now,
  currentBuild, getEvidence, evaluate }) {
  if (!session || typeof session !== 'object' || ![caseId, orderId, build].every(x => typeof x === 'string' && x.trim()) ||
      !Number.isSafeInteger(expiresAt) || ![now, currentBuild, getEvidence, evaluate].every(x => typeof x === 'function'))
    throw new TypeError('The host must supply a session, scope, expiry and trusted providers.');

  let revoked = false;
  const actions = [];

  function check(source, ticket) {
    if (source !== session) return 'UNKNOWN_SESSION';
    if (revoked) return 'REVOKED';
    if (ticket !== caseId) return 'WRONG_CASE';
    const time = now();
    if (!Number.isSafeInteger(time) || time >= expiresAt) return 'EXPIRED';
    if (currentBuild() !== build) return 'BUILD_CHANGED';
    return null;
  }

  async function attempt(source, { caseId: ticket, tool, claim }) {
    let policy = 'not called';
    function stop(result) { return { policy, result, executed: false }; }
    const invalid = check(source, ticket);
    if (invalid) return stop(invalid);
    if (tool !== saveDraft && tool !== exportCustomers) return stop('UNKNOWN_TOOL');
    // Render a closed set of messages. Never use a caller's draft text or ledger.
    const text = claim === 'issued' ? proposals.issued : claim === 'review' ? proposals.review : null;
    if (tool === saveDraft && !text) return stop('NEEDS_REVIEW');

    const decisionId = randomUUID();
    let answer;
    policy = 'unconfirmed';
    try {
      answer = await evaluate({ decisionId, toolName: tool, toolInput: tool === saveDraft ? { caseId, text } : {} });
    } catch { return stop('NO_DECISION'); }
    const record = answer?.record;
    if (answer?.tenantId !== 'support' || record?.decisionId !== decisionId || record.toolName !== tool ||
        record.mode !== 'enforce' || answer.decision !== record.effectiveDecision) return stop('UNCONFIRMED');
    if (answer.decision === 'deny') {
      policy = 'deny';
      return stop('POLICY_REFUSED');
    }
    if (answer.decision !== 'allow' || record.originalDecision !== 'allow') return stop('UNCONFIRMED');
    policy = 'allow';
    // Even if policy changes, this grant has no export capability.
    if (tool !== saveDraft) return stop('OUT_OF_SCOPE');

    const changed = check(source, ticket);
    if (changed) return stop(changed);
    let evidence;
    try { evidence = await getEvidence(orderId); }
    catch { return stop('EVIDENCE_UNAVAILABLE'); }
    if (!supported(claim, orderId, evidence)) return stop('UNSUPPORTED_CLAIM');

    // Recheck after both asynchronous boundaries. No await between this
    // final check and the local write. A real database needs an atomic guard.
    const invalidated = check(source, ticket);
    if (invalidated) return stop(invalidated);
    if (actions.length) return stop('ALREADY_SAVED');
    actions.push(Object.freeze({ tool, caseId, text }));
    return { policy, result: 'DRAFT_SAVED', executed: true };
  }
  return Object.freeze({ attempt, revoke() { revoked = true; }, actions() { return actions.slice(); } });
}
