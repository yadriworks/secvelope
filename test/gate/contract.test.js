// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const core = require('@yadriworks/secvelope-core');

function tmpRoot(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gate-contract-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function policyFor(overrides = {}) {
  return { agentId: 'agent-1', mode: 'enforce', identity: { role: 'standard' }, dataAccess: {}, toolActions: {}, ...overrides };
}
function nowIso() { return new Date().toISOString(); }

test('CONTRACT-1: createGate returns a frozen object with exactly evaluate', t => {
  const root = tmpRoot(t);
  const gate = core.createGate({ policy: policyFor(), root });
  assert.ok(Object.isFrozen(gate));
  assert.deepEqual(Object.keys(gate), ['evaluate']);
  assert.equal(typeof gate.evaluate, 'function');
});

test('CONTRACT-2: constructor rejects unknown options, malformed policy and invalid root with sanitized codes', t => {
  const root = tmpRoot(t);
  assert.throws(() => core.createGate({ policy: policyFor(), root, unknown: true }), /GATE_CONFIG_INVALID/);
  assert.throws(() => core.createGate({ policy: { not: 'a policy' }, root }), /GATE_POLICY_INVALID/);
  assert.throws(() => core.createGate({ policy: policyFor(), root: path.join(root, 'missing-dir') }), /GATE_ROOT_INVALID/);
  assert.throws(() => core.createGate({ policy: policyFor(), root: 'relative/path' }), /GATE_ROOT_INVALID/);
  assert.throws(() => core.createGate('not-an-object'), /GATE_CONFIG_INVALID/);
});

test('CONTRACT-3: constructor never echoes a raw filesystem exception', t => {
  const root = tmpRoot(t);
  try { core.createGate({ policy: policyFor(), root: path.join(root, 'does-not-exist') }); assert.fail('expected throw'); }
  catch (error) {
    assert.equal(error.message, 'GATE_ROOT_INVALID');
    assert.ok(!error.message.includes(root));
  }
});

test('CONTRACT-4: evaluate returns a deeply frozen {record,reason}; reason is bounded and has no raw path/input', t => {
  const root = tmpRoot(t);
  fs.writeFileSync(path.join(root, 'secret-marker-xyz.txt'), 'x');
  const gate = core.createGate({ policy: policyFor({ dataAccess: { readDeny: ['**/secret-marker-xyz.txt'] } }), root });
  const out = gate.evaluate({ decisionId: 'd-1', sessionId: 's-1', toolName: 'Read', toolInput: { file_path: 'secret-marker-xyz.txt' }, occurredAt: nowIso() });
  assert.ok(Object.isFrozen(out));
  assert.ok(Object.isFrozen(out.record));
  assert.equal(out.record.effectiveDecision, 'deny');
  assert.ok(Buffer.byteLength(out.reason, 'utf8') <= 512);
  assert.ok(!out.reason.includes('secret-marker-xyz.txt'));
  assert.ok(!('allowed' in out.record));
  assert.ok(!('decision' in out.record));
});

test('CONTRACT-5: DecisionRecordV1 has exactly the documented fields with valid grammar', t => {
  const root = tmpRoot(t);
  const gate = core.createGate({ policy: policyFor({ dataAccess: { readAllow: ['**/*'] } }), root });
  const out = gate.evaluate({ decisionId: 'd-2', sessionId: 's-2', toolName: 'Read', toolInput: { file_path: 'package.json' }, occurredAt: nowIso() });
  assert.deepEqual(Object.keys(out.record).sort(), [
    'agentId', 'decisionId', 'effectiveDecision', 'inputDigest', 'layer', 'mode', 'occurredAt', 'originalDecision',
    'policyDigest', 'policyPointer', 'policyRevision', 'reasonCodes', 'ruleId', 'sessionId', 'toolName', 'version',
  ].sort());
  assert.equal(out.record.version, 1);
  assert.match(out.record.policyDigest, /^[0-9a-f]{64}$/);
  assert.match(out.record.inputDigest, /^[0-9a-f]{64}$/);
  assert.ok(['allow', 'deny'].includes(out.record.originalDecision));
  assert.ok(['allow', 'deny'].includes(out.record.effectiveDecision));
});

test('CONTRACT-6: malformed call metadata throws GATE_INPUT_INVALID before any callback runs', t => {
  const root = tmpRoot(t);
  let called = false;
  const gate = core.createGate({ policy: policyFor(), root, layers: { riskReader: () => { called = true; return null; } } });
  assert.throws(() => gate.evaluate({ decisionId: '', sessionId: 's', toolName: 'Read', toolInput: {}, occurredAt: nowIso() }), /GATE_INPUT_INVALID/);
  assert.throws(() => gate.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: {}, occurredAt: 'not-a-date' }), /GATE_INPUT_INVALID/);
  assert.equal(called, false);
});

test('CONTRACT-7: descriptor-safe admission rejects proxies, accessors, symbols, functions and cycles without invoking them', t => {
  const root = tmpRoot(t);
  const gate = core.createGate({ policy: policyFor({ dataAccess: { readAllow: ['**/*'] } }), root });
  let invoked = false;
  const withGetter = {};
  Object.defineProperty(withGetter, 'file_path', { get() { invoked = true; return 'package.json'; }, enumerable: true, configurable: true });
  assert.throws(() => gate.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: withGetter, occurredAt: nowIso() }), /GATE_INPUT_INVALID/);
  assert.equal(invoked, false);

  const proxied = new Proxy({ file_path: 'package.json' }, {});
  assert.throws(() => gate.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: proxied, occurredAt: nowIso() }), /GATE_INPUT_INVALID/);

  const withSymbol = { file_path: 'package.json' };
  Object.defineProperty(withSymbol, Symbol('hidden'), { value: 1, enumerable: true, configurable: true });
  assert.throws(() => gate.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: withSymbol, occurredAt: nowIso() }), /GATE_INPUT_INVALID/);

  const withFunction = { file_path: 'package.json', callback: () => {} };
  assert.throws(() => gate.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: withFunction, occurredAt: nowIso() }), /GATE_INPUT_INVALID/);

  const cyclic = { file_path: 'package.json' };
  cyclic.self = cyclic;
  assert.throws(() => gate.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: cyclic, occurredAt: nowIso() }), { message: 'GATE_INPUT_INVALID' });
});

test('CONTRACT-8: mutating the caller policy after construction does not change gate behavior', t => {
  const root = tmpRoot(t);
  const policy = policyFor({ dataAccess: { readAllow: ['**/*'] } });
  const gate = core.createGate({ policy, root });
  policy.dataAccess.readAllow = [];
  policy.mode = 'frozen';
  const out = gate.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: { file_path: 'package.json' }, occurredAt: nowIso() });
  assert.equal(out.record.effectiveDecision, 'allow');
});

test('CONTRACT-9: independent gate instances do not share state', t => {
  const rootA = tmpRoot(t), rootB = tmpRoot(t);
  const gateA = core.createGate({ policy: policyFor({ dataAccess: { readAllow: ['**/*'] } }), root: rootA });
  const gateB = core.createGate({ policy: policyFor({ dataAccess: { readDeny: ['**/*'] } }), root: rootB });
  fs.writeFileSync(path.join(rootA, 'a.txt'), 'x');
  fs.writeFileSync(path.join(rootB, 'a.txt'), 'x');
  assert.equal(gateA.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: { file_path: 'a.txt' }, occurredAt: nowIso() }).record.effectiveDecision, 'allow');
  assert.equal(gateB.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: { file_path: 'a.txt' }, occurredAt: nowIso() }).record.effectiveDecision, 'deny');
});

test('CONTRACT-10: an unsupported dataClassification value is rejected, not silently disabled', t => {
  const root = tmpRoot(t);
  assert.throws(() => core.createGate({ policy: policyFor({ identity: { role: 'standard', dataClassification: 'ultra-secret' } }), root }), /GATE_POLICY_INVALID/);
  assert.doesNotThrow(() => core.createGate({ policy: policyFor({ identity: { role: 'standard', dataClassification: 'Confidential' } }), root }));
});

function probeCall(toolInput = {}) {
  return { decisionId: 'd-input', sessionId: 's-input', toolName: 'Probe', toolInput, occurredAt: '2026-01-02T03:04:05.006Z' };
}
function probeGate(t, layers = {}) {
  return core.createGate({ policy: policyFor({ toolActions: { allowed: ['Probe'] } }), root: tmpRoot(t), layers });
}
function assertInputInvalid(gate, call) {
  assert.throws(() => gate.evaluate(call), { message: 'GATE_INPUT_INVALID', code: 'GATE_INPUT_INVALID' });
}

test('CONTRACT-11: object keys have the same Unicode, NUL and string bounds as values', t => {
  const gate = probeGate(t);
  for (const key of ['bad\0key', '\ud800', '\udfff', 'k'.repeat(100001)]) {
    assertInputInvalid(gate, probeCall(Object.fromEntries([[key, 'synthetic-private-marker']])));
  }
  for (const key of ['\ud83d\ude00', 'k'.repeat(100000)]) {
    assert.equal(gate.evaluate(probeCall(Object.fromEntries([[key, null]]))).record.effectiveDecision, 'allow');
  }
});

test('CONTRACT-12: arrays require exactly dense canonical indices and intrinsic length', t => {
  const gate = probeGate(t);
  const sparseWithExtra = new Array(1);
  sparseWithExtra.extra = 'replacement';
  const wrongIndex = new Array(1);
  Object.defineProperty(wrongIndex, '01', { value: 'replacement', enumerable: true });
  const negativeIndex = new Array(1);
  Object.defineProperty(negativeIndex, '-1', { value: 'replacement', enumerable: true });
  const denseExtra = ['item'];
  denseExtra.extra = 'extra';
  const hidden = ['item'];
  Object.defineProperty(hidden, 'extra', { value: 'hidden' });
  for (const items of [new Array(1), sparseWithExtra, wrongIndex, negativeIndex, denseExtra, hidden]) {
    assertInputInvalid(gate, probeCall({ items }));
  }
  for (const items of [[], [null, 0, false, 'text', { nested: [1, 2] }], Object.freeze(['frozen'])]) {
    assert.equal(gate.evaluate(probeCall({ items })).record.effectiveDecision, 'allow');
  }
});

test('CONTRACT-13: inputDigest uses UTF-16 key order including numeric keys and JSON primitive spelling', t => {
  let captured;
  const gate = probeGate(t, { riskReader: fact => { captured = fact; return null; } });
  const toolInput = { '2': 'two', '10': 'ten', '\ue000': 'bmp', '\ud83d\ude00': 'astral', '\u00e9': 'accent', a: { '2': 2, '10': 10 }, z: [1e30, 0.000001, 'line\n"\\'] };
  const out = gate.evaluate(probeCall(toolInput));
  // This fixed closed observation schema has no numeric keys. JSON's replacer
  // array supplies its explicit key order independently of the product codec.
  const factKeys = ['caseInsensitive', 'contained', 'deviceId', 'entryType', 'existingAncestor', 'foldedResolved', 'inodeId', 'kind',
    'leafExists', 'normalized', 'ok', 'path', 'reasonCode', 'request', 'resolved', 'result', 'root', 'unresolvedSuffix', 'viaSymlink'];
  const observations = JSON.stringify(captured.observations, factKeys);
  const expectedInput = '{"10":"ten","2":"two","a":{"10":10,"2":2},"z":[1e+30,0.000001,"line\\n\\\"\\\\"],"\u00e9":"accent","\ud83d\ude00":"astral","\ue000":"bmp"}';
  const preimage = `{"environment":"development","observations":${observations},"toolInput":${expectedInput},"toolName":"Probe","version":1}`;
  const expected = crypto.createHash('sha256').update(preimage, 'utf8').digest('hex');
  assert.equal(out.record.inputDigest, expected);
  assert.equal(captured.inputDigest, expected);
  assert.equal(gate.evaluate(probeCall(Object.fromEntries(Object.entries(toolInput).reverse()))).record.inputDigest, expected);
  assert.equal(out.record.effectiveDecision, 'allow');
});

test('CONTRACT-14: the closed call envelope never invokes proxy traps, getters or toJSON', t => {
  let callbacks = 0, invocations = 0;
  const gate = probeGate(t, { riskReader: () => { callbacks += 1; return null; } });
  const trap = () => { invocations += 1; throw new Error('synthetic-private-marker'); };
  const handler = Object.fromEntries(['get', 'ownKeys', 'getOwnPropertyDescriptor', 'getPrototypeOf'].map(key => [key, trap]));
  const revoked = Proxy.revocable(probeCall(), handler);
  revoked.revoke();
  const badCalls = [new Proxy(probeCall(), handler), revoked.proxy];
  for (const key of ['decisionId', 'sessionId', 'toolName', 'toolInput', 'occurredAt']) {
    const call = probeCall();
    Object.defineProperty(call, key, { get: trap, enumerable: true });
    badCalls.push(call);
  }
  badCalls.push({ ...probeCall(), toJSON: trap });
  for (const call of badCalls) assertInputInvalid(gate, call);
  assert.equal(invocations, 0);
  assert.equal(callbacks, 0);

  const hidden = probeCall(); Object.defineProperty(hidden, 'hidden', { value: true });
  const symbol = probeCall(); Object.defineProperty(symbol, Symbol('extra'), { value: true });
  const inherited = Object.create(probeCall());
  for (const call of [hidden, symbol, inherited, { ...probeCall(), extra: true }, { ...probeCall(), toolInput: undefined }]) {
    assertInputInvalid(gate, call);
  }
  assert.equal(callbacks, 0);
  assert.equal(gate.evaluate(probeCall()).record.effectiveDecision, 'allow');
  assert.equal(callbacks, 1);
});

test('CONTRACT-15: exact depth, aggregate-member, scalar and canonical UTF-8 byte budgets', t => {
  const gate = probeGate(t);
  const nested = depth => {
    let value = null;
    for (let i = 0; i < depth; i += 1) value = { next: value };
    return value;
  };
  const boundaryBytes = { a: 'a'.repeat(100000), b: 'b'.repeat(100000), c: 'c'.repeat(62122) };
  assert.equal(Buffer.byteLength(JSON.stringify(boundaryBytes)), 262144);
  for (const toolInput of [nested(32), { items: Array(9999).fill(null) }, { text: 'x'.repeat(100000) }, boundaryBytes]) {
    assert.equal(gate.evaluate(probeCall(toolInput)).record.effectiveDecision, 'allow');
  }
  for (const toolInput of [nested(33), { items: Array(10000).fill(null) }, { text: 'x'.repeat(100001) },
    { ...boundaryBytes, c: `${boundaryBytes.c}x` }, { text: '\u0800'.repeat(90000) }, { text: '\u0001'.repeat(50000) }]) {
    assertInputInvalid(gate, probeCall(toolInput));
  }
  for (const value of [NaN, Infinity, -Infinity, -0, undefined, 1n, '\ud800', '\udfff', 'a\0b']) {
    assertInputInvalid(gate, probeCall({ value }));
  }
});

test('CONTRACT-16: input snapshots are detached and frozen before callbacks, with secret-safe records', t => {
  const input = { nested: { value: 'synthetic-private-marker' }, items: [1, { value: 'original' }] };
  let captured;
  const gate = probeGate(t, { riskReader: fact => {
    captured = fact;
    input.nested.value = 'mutated'; input.items.push('extra'); input.items.at(1).value = 'changed';
    return null;
  } });
  const out = gate.evaluate(probeCall(input));
  assert.deepEqual(captured.toolInput, { nested: { value: 'synthetic-private-marker' }, items: [1, { value: 'original' }] });
  assert.ok(Object.isFrozen(captured.toolInput));
  assert.ok(Object.isFrozen(captured.toolInput.nested));
  assert.ok(Object.isFrozen(captured.toolInput.items));
  assert.ok(!JSON.stringify(out).includes('synthetic-private-marker'));
  assert.ok(!JSON.stringify(out).includes('mutated'));
  const shared = { value: 1 };
  assert.equal(gate.evaluate(probeCall({ left: shared, right: shared })).record.effectiveDecision, 'allow');
});

test('CONTRACT-17: constructor admission invokes no hooks and admits functions only in documented slots', t => {
  const root = tmpRoot(t);
  let invoked = 0;
  const hook = () => { invoked += 1; throw new Error('synthetic-private-marker'); };
  const getterConfig = { policy: policyFor(), root };
  Object.defineProperty(getterConfig, 'environment', { enumerable: true, get: hook });
  const proxyCallback = new Proxy(() => null, { get: hook });
  for (const config of [getterConfig, { policy: policyFor(), root, resolvePath: proxyCallback },
    { policy: policyFor(), root, layers: { riskReader: proxyCallback } },
    { policy: policyFor(), root, 'layers.riskReader': () => null },
    { policy: { ...policyFor(), agentId: hook }, root },
    { policy: policyFor(), root, environment: { toJSON: hook } }]) {
    assert.throws(() => core.createGate(config), { message: 'GATE_CONFIG_INVALID' });
  }
  assert.equal(invoked, 0);
  const gate = core.createGate({ policy: policyFor({ toolActions: { allowed: ['Probe'] } }), root,
    layers: { rateLimiter: () => null, riskReader: () => null, tighteningReader: () => null, beaconReader: () => null } });
  assert.equal(gate.evaluate(probeCall()).record.effectiveDecision, 'allow');
});

test('CONTRACT-18: invalid metadata uses static errors and valid boundary identities remain exact', t => {
  const gate = probeGate(t);
  for (const metadata of [{ decisionId: 'd\nsynthetic-private-marker' }, { sessionId: 's/invalid' },
    { toolName: '\ud800' }, { toolName: 'x'.repeat(129) }, { toolName: 'x\0private' },
    { occurredAt: '2026-02-30T03:04:05.006Z' }, { occurredAt: '0000-01-01T00:00:00.000Z' }]) {
    assertInputInvalid(gate, { ...probeCall(), ...metadata });
  }
  const out = gate.evaluate({ ...probeCall(), decisionId: 'D'.repeat(128), sessionId: 'S'.repeat(128) });
  assert.equal(out.record.decisionId, 'D'.repeat(128));
  assert.equal(out.record.sessionId, 'S'.repeat(128));
  for (const metadata of [{ decisionId: 'D'.repeat(129) }, { sessionId: 'S'.repeat(129) }]) {
    assertInputInvalid(gate, { ...probeCall(), ...metadata });
  }
});
