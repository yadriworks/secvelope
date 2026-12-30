// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('@yadriworks/secvelope-core');

function tmpRoot(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gate-layers-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function nowIso() { return new Date().toISOString(); }
function gateWith(root, layers) {
  return core.createGate({ policy: { agentId: 'a', mode: 'enforce', identity: { role: 'r' }, dataAccess: { readAllow: ['**/*'] }, toolActions: {} }, root, layers });
}
function evaluate(gate) {
  return gate.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: { file_path: 'package.json' }, occurredAt: nowIso() });
}

test('LAYERS-1: a null return from every layer is an authoritative no-denial', t => {
  const root = tmpRoot(t);
  const gate = gateWith(root, { riskReader: () => null, tighteningReader: () => null });
  assert.equal(evaluate(gate).record.effectiveDecision, 'allow');
});

test('LAYERS-2: a well-formed {decision:"deny",ruleId,reasonCode} denies', t => {
  const root = tmpRoot(t);
  const gate = gateWith(root, { riskReader: () => ({ decision: 'deny', ruleId: 'risk-1', reasonCode: 'HIGH_RISK' }) });
  const out = evaluate(gate);
  assert.equal(out.record.effectiveDecision, 'deny');
  assert.equal(out.record.layer, 'riskReader');
});

test('LAYERS-3: undefined, a thrown error, and a thenable are each a hard LAYER_UNAVAILABLE deny', t => {
  const root = tmpRoot(t);
  for (const bad of [
    () => undefined,
    () => { throw new Error('boom'); },
    () => Promise.resolve(null),
    () => ({ then() {} }),
  ]) {
    const gate = gateWith(root, { riskReader: bad });
    assert.equal(evaluate(gate).record.ruleId, 'LAYER_UNAVAILABLE');
  }
});

test('LAYERS-4: a getter-bearing or unknown-key result is a hard deny, not a quiet skip', t => {
  const root = tmpRoot(t);
  const withGetter = {};
  Object.defineProperty(withGetter, 'decision', { get() { return 'deny'; }, enumerable: true, configurable: true });
  withGetter.ruleId = 'r'; withGetter.reasonCode = 'r';
  const gate1 = gateWith(root, { riskReader: () => withGetter });
  assert.equal(evaluate(gate1).record.ruleId, 'LAYER_UNAVAILABLE');

  const gate2 = gateWith(root, { riskReader: () => ({ decision: 'allow', ruleId: 'r', reasonCode: 'r' }) });
  assert.equal(evaluate(gate2).record.ruleId, 'LAYER_UNAVAILABLE');

  const gate3 = gateWith(root, { riskReader: () => ({ decision: 'deny', ruleId: 'r', reasonCode: 'r', extra: 1 }) });
  assert.equal(evaluate(gate3).record.ruleId, 'LAYER_UNAVAILABLE');
});

test('LAYERS-5: fixed order is rateLimiter, riskReader, tighteningReader, beaconReader', t => {
  const root = tmpRoot(t);
  const calls = [];
  const gate = gateWith(root, {
    beaconReader: () => { calls.push('beaconReader'); return { decision: 'deny', ruleId: 'b', reasonCode: 'B' }; },
    rateLimiter: () => { calls.push('rateLimiter'); return null; },
    riskReader: () => { calls.push('riskReader'); return null; },
    tighteningReader: () => { calls.push('tighteningReader'); return null; },
  });
  evaluate(gate);
  assert.deepEqual(calls, ['rateLimiter', 'riskReader', 'tighteningReader', 'beaconReader']);
});

test('LAYERS-6: an unknown layer name is rejected at construction', t => {
  const root = tmpRoot(t);
  assert.throws(() => gateWith(root, { unknownLayer: () => null }), /GATE_CONFIG_INVALID/);
});

test('LAYERS-7: a hard layer failure never becomes an effective allow, even in audit mode', t => {
  const root = tmpRoot(t);
  const gate = core.createGate({
    policy: { agentId: 'a', mode: 'audit', identity: { role: 'r' }, dataAccess: { readAllow: ['**/*'] }, toolActions: {} },
    root, layers: { riskReader: () => undefined },
  });
  assert.equal(evaluate(gate).record.effectiveDecision, 'deny');
});

test('LAYERS-8: hostile then getters and proxy traps are never invoked and remain hard failures in all modes', t => {
  const root = tmpRoot(t); let calls = 0;
  const getter = { decision: 'deny', ruleId: 'safe-id', reasonCode: 'SAFE' };
  Object.defineProperty(getter, 'then', { enumerable: true, get() { calls += 1; throw new Error('private-result-marker'); } });
  const proxy = new Proxy({}, { get() { calls += 1; throw new Error('private-proxy-marker'); } });
  for (const mode of ['enforce', 'audit', 'shadow', 'dry-run']) for (const result of [getter, proxy]) {
    const gate = core.createGate({ policy: { agentId: 'a', mode, identity: { role: 'r' }, dataAccess: { readAllow: ['**/*'] }, toolActions: {} },
      root, layers: { riskReader: () => result } });
    const output = evaluate(gate);
    assert.equal(output.record.originalDecision, 'deny'); assert.equal(output.record.effectiveDecision, 'deny');
    assert.equal(output.record.ruleId, 'LAYER_UNAVAILABLE'); assert.ok(!JSON.stringify(output).includes('private-'));
  }
  assert.equal(calls, 0);
});

test('LAYERS-9: a layer denial preserves its supplied rule identifier independently from the reason code', t => {
  const root = tmpRoot(t);
  const output = evaluate(gateWith(root, { riskReader: () => ({ decision: 'deny', ruleId: 'risk-123', reasonCode: 'HIGH_RISK' }) }));
  assert.equal(output.record.ruleId, 'risk-123'); assert.deepEqual(output.record.reasonCodes, ['HIGH_RISK']);
  assert.equal(output.record.policyPointer, null);
  for (const invalid of [true, 1, {}, null]) assert.throws(() => gateWith(root, { riskReader: invalid }), /GATE_CONFIG_INVALID/);
});

test('LAYERS-10: callbacks and records share one immutable observation digest; retargeting changes that digest', t => {
  const root = tmpRoot(t); fs.writeFileSync(path.join(root, 'one.txt'), 'a'); fs.writeFileSync(path.join(root, 'two.txt'), 'b');
  fs.symlinkSync('one.txt', path.join(root, 'alias'));
  const contexts = [];
  const gate = gateWith(root, { riskReader: fact => { contexts.push(fact); return null; } });
  const call = { decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: { file_path: 'alias' }, occurredAt: '2026-09-25T00:00:00.000Z' };
  const first = gate.evaluate(call).record;
  assert.equal(first.inputDigest, contexts.at(0).inputDigest);
  assert.deepEqual(contexts.at(0).observations.map(fact => fact.request.kind), ['project-root', 'target']);
  assert.ok(Object.isFrozen(contexts.at(0))); assert.ok(Object.isFrozen(contexts.at(0).toolInput));
  assert.throws(() => { contexts.at(0).observations.at(1).result.resolved = 'altered'; }, TypeError);
  const again = gate.evaluate({ ...call, decisionId: 'different', occurredAt: '2026-09-26T00:00:00.000Z' }).record;
  assert.equal(first.inputDigest, again.inputDigest, 'identity/time are outside the input preimage');
  fs.unlinkSync(path.join(root, 'alias')); fs.symlinkSync('two.txt', path.join(root, 'alias'));
  const changed = gate.evaluate(call).record;
  assert.notEqual(first.inputDigest, changed.inputDigest, 'different used canonical facts are committed');
  assert.equal(changed.inputDigest, contexts.at(-1).inputDigest);
  assert.ok(!JSON.stringify(changed).includes(root));
});

test('LAYERS-11: pattern rule identifiers survive array reorder and point to the actual first matching effective entry', t => {
  const root = tmpRoot(t);
  const records = [];
  for (const readDeny of [['secret.txt', '*.json'], ['*.json', 'secret.txt', 'secret.txt']]) {
    const gate = core.createGate({ policy: { agentId: 'a', mode: 'enforce', identity: { role: 'r' }, dataAccess: { readAllow: ['**/*'], readDeny }, toolActions: {} }, root });
    records.push(gate.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: { file_path: 'secret.txt' }, occurredAt: nowIso() }).record);
  }
  assert.equal(records.at(0).ruleId, records.at(1).ruleId);
  assert.match(records.at(0).ruleId, /^R-readDeny-[a-f0-9]{32}$/);
  const expectedId = require('node:crypto').createHash('sha256').update(JSON.stringify({ family: 'readDeny', pattern: 'secret.txt' })).digest('hex').slice(0, 32);
  assert.equal(records.at(0).ruleId, `R-readDeny-${expectedId}`);
  assert.equal(records.at(0).policyPointer, '/dataAccess/readDeny/0');
  assert.equal(records.at(1).policyPointer, '/dataAccess/readDeny/1');
  assert.notEqual(records.at(0).policyDigest, records.at(1).policyDigest);
});

test('LAYERS-12: frozen records report original and effective denial and never invoke layers', t => {
  const root = tmpRoot(t); let calls = 0;
  const gate = core.createGate({ policy: { agentId: 'a', mode: 'frozen', identity: { role: 'r' }, dataAccess: { readAllow: ['**/*'] }, toolActions: {} },
    root, layers: { riskReader: () => { calls += 1; return null; } } });
  const output = evaluate(gate);
  assert.equal(output.record.originalDecision, 'deny'); assert.equal(output.record.effectiveDecision, 'deny');
  assert.equal(output.record.ruleId, 'POLICY_FROZEN'); assert.equal(output.record.policyPointer, '/mode');
  assert.match(output.reason, /^Denied/); assert.equal(calls, 0);
});


test('LAYERS-13: distinct policy patterns with a forced hash collision fail construction', t => {
  const root = tmpRoot(t), crypto = require('node:crypto'), original = crypto.createHash;
  crypto.createHash = () => ({ update() { return this; }, digest() { return '0'.repeat(64); } });
  try {
    assert.throws(() => core.createGate({ root, policy: { agentId: 'a', identity: { role: 'r' },
      dataAccess: { readDeny: ['one', 'two'] }, toolActions: {} } }), /GATE_POLICY_INVALID/);
  } finally { crypto.createHash = original; }
  const gate = core.createGate({ root, policy: { agentId: 'a', mode: 'enforce', identity: { role: 'r' },
    dataAccess: { readAllow: ['**/*'], readDeny: ['one', 'two'] }, toolActions: {} } });
  assert.equal(evaluate(gate).record.effectiveDecision, 'allow');
});
