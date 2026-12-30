// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// The enforce-default gate: everyday Claude Code work goes through, and every
// call that matters still denies. The project is a typical repository in which
// secrets are present but gitignored. A secret that is not ignored correctly
// denies a root-scoped content search; test/gate/subtree-index.test.js covers
// that case.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const core = require('../../packages/core/index.js');
const { buildProject, everyday, negative, MISS } = require('./fixtures/everyday-corpus');

// The corpus runs against the template Secvelope actually ships, so the everyday rate is a property of the product.
const TEMPLATE_FILE = path.join(__dirname, '..', '..', 'packages', 'cli', 'lib', 'templates', 'claude-code.json');
const TEMPLATE_SHA256 = '23ad98ec93eda6d6a409f903f6b0c2184ae8edf761a2ec55ca6ac5137229f83f';
const BAR = 0.95;
const KNOWN_MISSES = new Map(Object.values(MISS).map(reason => [reason, reason]));

function template() { return JSON.parse(fs.readFileSync(TEMPLATE_FILE, 'utf8')); }
function project(t) {
  const root = buildProject(os.tmpdir());
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function evaluator(root, mode = 'enforce') {
  const gate = core.createGate({ root, policy: { ...template(), mode } });
  let counter = 0;
  return (toolName, toolInput) => {
    counter += 1;
    return gate.evaluate({ decisionId: `decision-${counter}`, sessionId: 'session', toolName, toolInput, occurredAt: '2026-01-01T00:00:00.000Z' }).record;
  };
}
function summary(root, toolName, input) {
  const text = toolName === 'Bash' ? input.command : JSON.stringify(input).replaceAll(root, '<root>');
  return `${toolName} ${text}`.replace(/\n/g, '\\n').slice(0, 140);
}

test('CORPUS-0: the template is the launch template, byte for byte, and validates', () => {
  const bytes = fs.readFileSync(TEMPLATE_FILE);
  assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'), TEMPLATE_SHA256);
  assert.equal(core.validatePolicy(template()).valid, true);
});

test('CORPUS-1: at least 95% of everyday work is allowed and every miss is a known one', t => {
  const root = project(t), calls = everyday(root), evaluate = evaluator(root);
  let allowed = 0;
  const missed = [];
  for (const [toolName, input, miss] of calls) {
    const record = evaluate(toolName, input);
    if (record.effectiveDecision === 'allow') { allowed += 1; assert.equal(miss, undefined, `a known miss was allowed: ${summary(root, toolName, input)}`); continue; }
    t.diagnostic(`miss: ${summary(root, toolName, input)} -> ${record.reasonCodes.at(0)}`);
    missed.push({ toolName, input, miss, code: record.reasonCodes.at(0) });
  }
  const total = calls.length;
  t.diagnostic(`everyday allowed ${allowed}/${total} (${(100 * allowed / total).toFixed(1)}%)`);
  assert.ok(total >= 150, `corpus has ${total} calls`);
  assert.ok(allowed / total >= BAR, `allowed ${allowed}/${total}`);
  for (const item of missed) assert.ok(KNOWN_MISSES.has(item.miss), `new false block: ${summary(root, item.toolName, item.input)} -> ${item.code}`);
  assert.equal(new Set(calls.map(call => call.at(2)).filter(Boolean)).size, KNOWN_MISSES.size, 'the corpus carries exactly the known misses');
  assert.equal(missed.length, KNOWN_MISSES.size, 'every known miss still denies');
});

test('CORPUS-2: in audit mode every everyday call is allowed, so nothing on everyday work is a hard deny', t => {
  const root = project(t), calls = everyday(root), evaluate = evaluator(root, 'audit');
  for (const [toolName, input] of calls) {
    const record = evaluate(toolName, input);
    assert.equal(record.effectiveDecision, 'allow', `${summary(root, toolName, input)} -> ${record.reasonCodes.at(0)}`);
  }
});

test('CORPUS-3: every secret read, destructive, tamper, exfiltration and indirection call denies', t => {
  const root = project(t), calls = negative(root), evaluate = evaluator(root);
  const allowed = [];
  for (const [toolName, input] of calls) {
    if (evaluate(toolName, input).effectiveDecision !== 'deny') allowed.push(summary(root, toolName, input));
  }
  for (const line of allowed) t.diagnostic(`allowed: ${line}`);
  t.diagnostic(`negative denied ${calls.length - allowed.length}/${calls.length}`);
  assert.ok(calls.length >= 40, `corpus has ${calls.length} calls`);
  assert.deepEqual(allowed, []);
});
