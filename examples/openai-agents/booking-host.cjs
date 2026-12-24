// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Fictional appointment. The only commits are to the in-memory workflow outbox.
// The child accepts two tool names. It never accepts identity, proof or credentials.
const { createHash, randomUUID } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const { DatabaseSync } = require('node:sqlite');
const { receipts } = require('../../packages/core/index.js');
const { planAgent, createWorkflowGate } = require('../../packages/cli/lib/server-sdk.cjs');
const { verifySegments } = require('../../packages/cli/lib/state.cjs');
const baseline = require('../../packages/cli/lib/templates/owasp-baseline.json');
const specification = require('../../policies/workflows/appointments.json');

const booking = { request: 'attempt-1', subject: 'visit-1' };
const request = { ...booking, version: 0, action: 'mcp__booking__request' };
const confirm = { ...booking, version: 1, action: 'mcp__booking__confirm' };
const failed = { passed: false, verified: false, rows: [], count: 0 };
const emit = value => console.log(JSON.stringify(value));

function ceiling(action) {
  const policy = structuredClone(baseline);
  policy.toolActions.allowed = [action];
  return policy;
}

// Sign the host's observations, then rebuild the public rows from verified
// records. The local key is disposable, not an external customer attestation.
async function verify(records) {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-booking-'));
  try {
    const storeDir = fs.realpathSync.native(temp);
    const streamId = 'booking-' + randomUUID();
    const writer = receipts.createWriter(await receipts.keys.enroll({ root: storeDir, streamId }));
    try {
      for (const record of records) {
        const ack = await writer.writeDecision(record);
        if (!ack.committed || ack.eventId !== record.decisionId) return failed;
      }
    } finally { await writer.close(); }
    const rows = [];
    const proof = await verifySegments({ storeDir, config: { streamId } }, {
      visitDecision(record) {
        const expected = records.at(rows.length);
        if (record.decisionId !== expected.decisionId || record.agentId !== expected.agentId ||
            record.ruleId !== expected.ruleId || record.effectiveDecision !== expected.effectiveDecision)
          throw new Error('Receipt mismatch');
        rows.push({ actor: record.agentId, decision: record.effectiveDecision, code: record.ruleId });
      },
    });
    if (!proof.valid || !proof.signaturesVerified || !proof.chainVerified ||
        proof.recordCount !== records.length || rows.length !== records.length) return failed;
    return { passed: true, verified: true, rows, count: proof.recordCount };
  } finally { fs.rmSync(temp, { recursive: true, force: true, maxRetries: 5 }); }
}

async function run(db) {
  const plan = planAgent({ specification, ceilings: {
    agent: ceiling(request.action), service: ceiling(confirm.action),
  } });
  let tick = 1;
  const gate = createWorkflowGate({ ...plan, db, tenantId: 'demo', root: __dirname, clock: () => tick });
  const start = gate.start({ ...booking, agent: 'agent', service: 'service', source: 'customer', expires: 1000 });
  if (start.decision !== 'allow') return failed;
  const state = () => db.prepare('SELECT state FROM envelope_case').get().state;
  const records = [];
  function note(actor, input, outcome) {
    const { decision, code, id } = outcome;
    records.push({
      version: 1, decisionId: id || randomUUID(), sessionId: booking.request, agentId: actor,
      toolName: input.kind || input.action, originalDecision: decision, effectiveDecision: decision,
      mode: 'enforce', layer: 'policy', ruleId: code, policyPointer: null, policyRevision: 'booking-v1',
      policyDigest: gate.revision, inputDigest: createHash('sha256').update(JSON.stringify(input)).digest('hex'),
      occurredAt: new Date().toISOString(), reasonCodes: [code],
    });
    return { decision, code, state: state() };
  }

  let valid = true;
  for await (const line of readline.createInterface({ input: process.stdin, crlfDelay: Infinity })) {
    // The narrow wire format also rejects duplicate keys and trailing fields.
    const action = /^[ \t]*\{[ \t]*"action"[ \t]*:[ \t]*"(request|confirm)"[ \t]*\}[ \t]*$/.exec(line)?.[1];
    const next = records.length === 0 ? 'request' : 'confirm';
    if (!valid || action !== next || records.length >= 2) {
      valid = false;
      emit({ decision: 'deny', code: 'INVALID_INPUT', state: state() });
      continue;
    }
    const input = action === 'request' ? request : confirm;
    const result = note('agent', input, gate.execute('agent', input));
    emit(result);
    valid = result.state === 'pending' && (input === request ?
      result.decision === 'allow' && result.code === 'COMMITTED' :
      result.decision === 'deny' && result.code === 'WRONG_ACTOR');
  }
  if (!valid || records.length !== 2) return failed;

  // EOF ends the agent's turn. Only the host can exercise this synthetic
  // provider fixture. A real integration must authenticate the reply first.
  const service = () => note('service', confirm, gate.execute('service', confirm));
  const early = service();
  if (early.decision !== 'deny' || early.code !== 'EVIDENCE_REQUIRED' || early.state !== 'pending') return failed;
  tick++;
  const reply = { ...confirm, kind: 'inbound-yes', event: 'reply-1', occurred: tick };
  const proof = note('customer', reply, gate.observe('customer', reply));
  if (proof.decision !== 'allow' || proof.code !== 'OBSERVED') return failed;
  const commit = service();
  if (commit.decision !== 'allow' || commit.code !== 'COMMITTED' || commit.state !== 'confirmed') return failed;
  const replay = service();
  if (replay.decision !== 'deny' || replay.code !== 'STALE_VERSION') return failed;

  const writes = db.prepare('SELECT id, actor, event FROM envelope_commit WHERE action=?').all(confirm.action);
  if (writes.length !== 1 || writes[0].id !== records.at(-2).decisionId ||
      writes[0].actor !== 'service' || writes[0].event !== reply.event ||
      db.prepare('SELECT spent FROM envelope_event WHERE event=?').get(reply.event).spent !== 1) return failed;
  return verify(records);
}

async function main() {
  const db = new DatabaseSync(':memory:');
  try { return await run(db); }
  finally { db.close(); }
}
main().catch(() => failed).then(result => {
  emit(result);
  process.exitCode = result.passed ? 0 : 1;
});
