// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Synthetic vectors exercise the public gate and inherited W1 pattern utility.
// They do not claim equivalence with an installed host or a separate engine.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const fixtures = require('./equivalence-vectors.json');
function rootFor(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gate-equivalence-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function call(gate, item) {
  return gate.evaluate({ decisionId: item.id, sessionId: 'fixture-session', toolName: item.tool,
    toolInput: item.input, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
}
module.exports = function registerEquivalence(core, test) {
  test('EQUIVALENCE-1: canonical pattern vectors and actual path decisions preserve positive and deny controls', async t => {
    const root = rootFor(t);
    for (const vector of fixtures.patternVectors) await t.test(vector.id, () => {
      assert.equal(core.glob.globMatch(vector.input, vector.pattern, vector.options), vector.match);
      if (!vector.options.commandMode) {
        const gate = core.createGate({ root, policy: { agentId: 'fixture-agent', mode: 'enforce', identity: { role: 'fixture-role' },
          dataAccess: { readAllow: ['**/*'], readDeny: [vector.pattern] }, toolActions: {} } });
        const record = call(gate, { id: vector.id, tool: 'Read', input: { file_path: vector.input } });
        assert.equal(record.originalDecision, vector.match ? 'deny' : 'allow');
        assert.equal(record.effectiveDecision, record.originalDecision);
        if (vector.match) assert.equal(record.policyPointer, '/dataAccess/readDeny/0');
      }
    });
  });
  test('EQUIVALENCE-2: deny-first decisions use the public gate with an explicit admitted policy', async t => {
    const root = rootFor(t), gate = core.createGate({ root, policy: fixtures.decisionPolicy });
    for (const item of fixtures.decisionCases) await t.test(item.id, () => {
      const record = call(gate, item);
      assert.equal(record.originalDecision, item.expected); assert.equal(record.effectiveDecision, item.expected);
      if (item.expected === 'deny') assert.ok(record.ruleId);
      if (item.expectedRuleId) assert.equal(record.ruleId, item.expectedRuleId);
    });
  });
  test('EQUIVALENCE-3: unproven inheritance changes reject; literal-member narrowing evaluates all admitted decisions', async t => {
    const root = rootFor(t);
    assert.throws(() => core.loadPolicy(fixtures.rejectedChild, { resolveParent: () => fixtures.strictParent }), /POLICY_INVALID/);
    const changedRole = { ...fixtures.validChild, identity: { ...fixtures.validChild.identity, role: 'unproved-role' } };
    assert.throws(() => core.loadPolicy(changedRole, { resolveParent: () => fixtures.validParent }), /POLICY_INVALID/);
    const changedAllow = { ...fixtures.validChild, dataAccess: { ...fixtures.validChild.dataAccess, writeAllow: ['records/output/new/**'] } };
    assert.throws(() => core.loadPolicy(changedAllow, { resolveParent: () => fixtures.validParent }), /POLICY_INVALID/);
    const policy = core.loadPolicy(fixtures.validChild, { resolveParent: name => name === 'parent' ? fixtures.validParent : undefined });
    assert.deepEqual(policy.identity.environmentScope, ['staging']);
    assert.deepEqual(policy.dataAccess.readAllow, ['records/**']);
    assert.deepEqual(policy.dataAccess.writeAllow, ['records/output/trades/**']);
    assert.deepEqual(policy.toolActions.bash.allow, ['git status']);
    for (const pattern of ['**/credentials*', '**/.env*', '**/secrets*']) assert.ok(policy.dataAccess.readDeny.includes(pattern));
    for (const pattern of ['rm -rf *', 'sudo *', 'curl *']) assert.ok(policy.toolActions.bash.deny.includes(pattern));
    const gate = core.createGate({ root, policy, environment: 'staging' });
    for (const item of fixtures.inheritanceCases) await t.test(item.id, () => {
      const record = call(gate, item); assert.equal(record.originalDecision, item.expected); assert.equal(record.effectiveDecision, item.expected);
      if (item.expectedRuleId) assert.equal(record.ruleId, item.expectedRuleId);
    });
    await t.test(fixtures.scopeCase.id, () => {
      const record = call(core.createGate({ root, policy, environment: fixtures.scopeCase.environment }), fixtures.scopeCase);
      assert.equal(record.effectiveDecision, fixtures.scopeCase.expected); assert.equal(record.ruleId, 'IDENTITY_ENVIRONMENT_SCOPE');
    });
  });
};
