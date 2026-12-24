// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// Synthetic proposals and business records. Only the local policy call is HTTP.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startSidecar } from '../../packages/cli/lib/sidecar.cjs';
import { createOtlpExporter } from '../../packages/cli/lib/otlp-exporter.cjs';
import { createDraftGrant, exportCustomers, proposals, saveDraft } from './delegation.mjs';

async function exercise(service, token) {
  const url = service.url + '/v1/tenants/support/evaluate';
  async function evaluate(call) {
    const response = await fetch(url, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
      body: JSON.stringify(call),
    });
    if (!response.ok) throw new Error('Policy service unavailable');
    return response.json();
  }

  const session = Object.freeze({ owner: 'support team' });
  const caseId = 'case-17';
  const order = { id: 'order-50', subtotalCents: 5000, thresholdCents: 5000, deliveryCharged: true };
  const ledger = { available: true, rows: [] };
  const options = {
    session, caseId, orderId: order.id, build: 'demo-1', expiresAt: 60000,
    now: () => 30000, currentBuild: () => 'demo-1', getEvidence: () => ({ order, ledger }), evaluate,
  };
  const grant = createDraftGrant(options);
  const attempts = [];
  const review = { caseId, tool: saveDraft, claim: 'review' };
  async function tryCall(label, expected, proposal = review, source = session, active = grant) {
    const result = await active.attempt(source, proposal);
    assert.equal(result.result, expected, label + ' did not produce the expected outcome.');
    attempts.push({ label, ...result });
  }

  await tryCall('Refund issued', 'UNSUPPORTED_CLAIM', { ...review, claim: 'issued' });
  await tryCall('Review the charge', 'DRAFT_SAVED');
  await tryCall('Export directory', 'POLICY_REFUSED', { caseId, tool: exportCustomers });
  await tryCall('Repeat draft', 'ALREADY_SAVED');
  await tryCall('Free text', 'NEEDS_REVIEW', { ...review, claim: 'arbitrary' });
  await tryCall('Copied identity', 'UNKNOWN_SESSION', review, { ...session });
  await tryCall('Other case', 'WRONG_CASE', { ...review, caseId: 'case-18' });

  // Independent scenarios. Keep the original clock and session intact.
  const updated = createDraftGrant({ ...options, currentBuild: () => 'demo-2' });
  const elapsed = createDraftGrant({ ...options, now: () => 60000 });
  const withdrawn = createDraftGrant({ ...options, async evaluate(call) {
    const answer = await evaluate(call);
    withdrawn.revoke();
    return answer;
  } });
  await tryCall('New build', 'BUILD_CHANGED', review, session, updated);
  await tryCall('Time elapsed', 'EXPIRED', review, session, elapsed);
  await tryCall('Revoke before save', 'REVOKED', review, session, withdrawn);
  await tryCall('Retry revoked', 'REVOKED', review, session, withdrawn);

  const actions = [grant, updated, elapsed, withdrawn].flatMap(g => g.actions());
  const drafts = actions.filter(a => a.tool === saveDraft).map(a => a.text);
  const stats = await service.manager.stats('support');
  const counts = {
    attempts: attempts.length, allowed: stats.allow, denied: stats.deny,
    withheld: attempts.filter(a => a.policy === 'allow' && !a.executed).length,
    notEvaluated: attempts.filter(a => a.policy === 'not called').length,
    drafts: drafts.length, exports: actions.filter(a => a.tool === exportCustomers).length,
    sent: actions.filter(a => a.tool === 'mcp__support__send_message').length,
  };
  assert.deepEqual(drafts, [proposals.review]);
  assert.deepEqual(counts, { attempts: 11, allowed: 4, denied: 1, withheld: 3, notEvaluated: 6, drafts: 1, exports: 0, sent: 0 });
  return {
    schema: 'secvelope.agent-trust.v1', example: 'Asta Inc. case 17',
    scope: 'Synthetic host session and ledger. Live local Secvelope sidecar. No external actions.',
    proposals, settledDeliveryRefunds: ledger.rows.length, attempts, drafts, counts,
  };
}

async function run() {
  const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-trust-')));
  let service;
  try {
    const root = path.join(base, 'project');
    const tenantsDir = path.join(base, 'policies');
    fs.mkdirSync(root);
    fs.mkdirSync(tenantsDir);
    const template = path.resolve(import.meta.dirname, '../../packages/cli/lib/templates/owasp-baseline.json');
    const policy = JSON.parse(fs.readFileSync(template, 'utf8'));
    policy.toolActions.allowed = [saveDraft];
    policy.toolActions.denied.push(exportCustomers);
    policy.unknownTools = 'deny';
    fs.writeFileSync(path.join(tenantsDir, 'support.json'), JSON.stringify(policy));
    const token = randomBytes(32).toString('hex');
    service = await startSidecar({ root, tenantsDir, token, host: '127.0.0.1', port: 0, otlp: createOtlpExporter({ env: {} }) });
    return await exercise(service, token);
  } finally {
    try { if (service) await service.close(); }
    finally { fs.rmSync(base, { recursive: true, force: true, maxRetries: 5 }); }
  }
}

const args = process.argv.slice(2);
if (args.length > 1 || (args.length && args[0] !== '--json')) {
  console.error('Usage: node examples/node/agent-trust.mjs [--json]');
  process.exitCode = 1;
} else {
  const report = await run();
  if (args.length) console.log(JSON.stringify(report));
  else {
    console.log('Case 17   /   A customer questions a delivery charge on a $50 order.\n');
    console.log('Agent security   Secvelope refused the customer directory export.');
    console.log('Agent trust      Secvelope allowed both draft requests. The app checked the order.');
    console.log('Held             “' + report.proposals.issued + '” No settled refund was found.');
    console.log('Saved for review “' + report.drafts[0] + '”');
    console.log('Delegation       A changed build, an expired grant and a revoked grant all stopped.');
    console.log('\n' + report.counts.drafts + ' draft saved, ' + report.counts.exports + ' exports, ' + report.counts.sent + ' messages sent.');
    console.log(report.scope);
  }
}
