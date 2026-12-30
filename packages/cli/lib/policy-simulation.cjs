// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { createGate, receipts, selfProtection } = require('@yadriworks/secvelope-core');
const { readCall, toGateTool } = require('./agent-map.cjs');
const { verifySegments } = require('./state.cjs');

// Use the same project-relative paths and tool mapping as secvelope check.
// No service, tool executor, approval hook or telemetry exporter is involved.
function evaluate(gate, root, probe) {
  if (!probe || !Object.hasOwn(probe, 'call') || !Object.hasOwn(probe, 'expect') ||
      Object.keys(probe).length !== 2 || !['allow', 'deny'].includes(probe.expect)) {
    throw new TypeError('Each probe needs one call and an allow or deny expectation.');
  }
  const { call, expect } = probe;
  let parsed;
  try { parsed = readCall(call); }
  catch (error) {
    // Generic kinds unknown to secvelope check are refused before the policy gate.
    if (error.code !== 'SECVELOPE_CHECK_TOOL_UNKNOWN') throw error;
    return { row: { call: { tool: call.tool }, expect, actual: 'deny', code: error.code } };
  }
  if (!['read', 'write', 'edit', 'shell'].includes(parsed.kind) || Object.keys(parsed.fields).length !== 2)
    throw new TypeError('Use a read, write or edit path, or a shell command.');
  const { record } = gate.evaluate({
    ...toGateTool(parsed, root), decisionId: randomUUID(), sessionId: 'policy-simulation',
    occurredAt: new Date().toISOString(),
  });
  return { record, row: { call: parsed.fields, expect, actual: record.effectiveDecision, code: record.reasonCodes[0] || null } };
}

// A separate authority prevents a simulation from changing the project's
// receipts. Verify each run and discard its private key, including on failure.
async function simulatePolicy(project, policy, probes) {
  if (!Array.isArray(probes) || probes.length < 1 || probes.length > 256)
    throw new TypeError('Supply between 1 and 256 policy probes.');
  if (!['audit', 'enforce'].includes(policy?.mode))
    throw new TypeError('Only audit and enforce drafts can be simulated.');
  const root = fs.realpathSync.native(project);
  const gate = createGate({ root, policy: { ...policy, mode: 'enforce' } });
  const results = Array.from(probes, probe => evaluate(gate, root, probe));
  const rows = results.map(result => result.row);
  const records = results.filter(result => result.record);
  if (records.length) {
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-policy-simulation-'));
    try {
      const storeDir = fs.realpathSync.native(temp);
      const streamId = 'simulation-' + randomUUID();
      const writer = receipts.createWriter(await receipts.keys.enroll({ root: storeDir, streamId }));
      try {
        for (const { record } of records) {
          const ack = await writer.writeDecision(record);
          if (!ack.committed || ack.eventId !== record.decisionId) throw new Error('Simulation receipt was not committed.');
        }
      } finally { await writer.close(); }
      const proof = await verifySegments({ storeDir, config: { streamId } });
      if (!proof.valid || !proof.signaturesVerified || !proof.chainVerified || proof.recordCount !== records.length)
        throw new Error('Simulation receipts did not verify.');
    } finally { fs.rmSync(temp, { recursive: true, force: true, maxRetries: 5 }); }
  }
  const passed = rows.every(row => row.actual === row.expect && !selfProtection.isUnchecked(row.code));
  return { passed, rows };
}

module.exports = { simulatePolicy };
