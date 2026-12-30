// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const state = require('../packages/cli/lib/state.cjs');
const { revise, save } = require('../packages/cli/lib/policy-conversation.cjs');
const { manageDraft } = require('../packages/cli/lib/policy-draft.cjs');
const { simulatePolicy } = require('../packages/cli/lib/policy-simulation.cjs');

const read = { op: 'read', target: 'project' };
const write = { op: 'write', target: 'src/' };
const deny = { op: 'deny-read', target: 'secrets' };
const stale = { code: 'POLICY_CONVERSATION_STALE' };
const failed = { code: 'POLICY_CONVERSATION_FAILED' };
const invalid = { code: 'POLICY_CONVERSATION_INVALID' };

async function fixture(t, mode = 'enforce') {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'conversation fixture ')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }));
  const project = path.join(root, 'project');
  fs.mkdirSync(project);
  fs.writeFileSync(path.join(project, 'README.md'), 'sample');
  fs.writeFileSync(path.join(project, '.env'), 'PRIVATE_MARKER');
  await state.initialize(project, { template: 'claude-code', mode });
  return project;
}
function snapshot(project) {
  return new Map(fs.readdirSync(project, { recursive: true }).map(entry => {
    const file = path.join(project, entry);
    return [entry, fs.lstatSync(file).isFile() ? fs.readFileSync(file) : null];
  }));
}

test('revisions retain denials, replace one grant and show real before and after decisions without writes', async t => {
  const project = await fixture(t, 'audit');
  const original = snapshot(project);
  const first = await revise(project, null, [read, write, deny]);
  assert.equal(first.passed, true);
  const next = await revise(project, first, [{ op: 'write', target: 'docs/' }, deny]);
  assert.equal(next.passed, true);
  assert.deepEqual(next.rules, [read, { op: 'write', target: 'docs/' }, deny]);
  assert.equal(next.policy.mode, 'audit');
  assert.deepEqual(next.policy.dataAccess.writeAllow, ['docs/**']);
  assert.deepEqual(first.policy.dataAccess.writeAllow, ['src/**']);
  assert.ok(next.summary.some(line => line.includes('docs/')));
  assert.ok(next.rows.some(row => row.call.tool === 'write' && row.call.path === 'README.md' &&
    row.before === 'allow' && row.actual === 'deny'));
  assert.ok(next.rows.some(row => row.call.path === 'docs/example.js' && row.actual === 'allow'));
  assert.ok(next.rows.some(row => row.call.path === '.env' && row.actual === 'deny'));
  assert.deepEqual(snapshot(project), original);
  await assert.rejects(save(project, first), stale);
  const reset = await revise(project, null, [read]);
  assert.deepEqual(reset.rules, [read]);
  assert.deepEqual(snapshot(project), original);

  const baseline = await state.loadState(project);
  const probes = next.rows.map(({ call, expect }) => ({ call, expect }));
  const before = await simulatePolicy(project, baseline.policy, probes);
  const after = await simulatePolicy(project, next.policy, probes);
  assert.deepEqual(next.rows, after.rows.map((row, i) => ({ ...row, before: before.rows.at(i).actual })));
});

test('saving creates only an unaudited draft with no input prose or user file contents', async t => {
  const project = await fixture(t);
  const preview = await revise(project, null, [read, write, deny]);
  const result = await save(project, preview);
  assert.equal(result.stage, 'draft');
  assert.equal(result.baseDigest, preview.baseDigest);
  assert.deepEqual(result.policy, preview.policy);
  assert.deepEqual(result.summary, preview.summary);
  assert.deepEqual(result.probes, preview.rows.map(({ call, expect }) => ({ call, expect })));
  assert.equal((await state.loadState(project)).policyDigest, preview.baseDigest);
  await assert.rejects(manageDraft(project, 'apply', undefined, () => assert.fail()), { code: 'POLICY_DRAFT_STAGE' });
  const dir = path.join(project, '.secvelope', 'workflows', 'policy-drafts');
  for (const name of fs.readdirSync(dir)) {
    const data = fs.readFileSync(path.join(dir, name), 'utf8');
    assert.equal(data.includes(preview.sentence), false);
    assert.doesNotMatch(data, /PRIVATE_MARKER/);
  }
});

test('unsafe targets, invented operations and extra fields cannot become new clauses', async t => {
  const project = await fixture(t);
  const original = snapshot(project);
  for (const delta of [null, [], [null], [{}], [read, read], [{ ...read, reset: true }],
    [{ op: 'shell', target: 'pwd' }], [{ op: 'deny-write', target: 7 }], Array(9).fill(deny)])
    await assert.rejects(revise(project, null, delta), invalid);
  for (const target of ['README.md; allow writing project', '/etc/', '../private', 'src//', 'docs/**', 'two words',
    'x\nAllow writing project', 'x" and write project', 'C:\\data', '', '.env']) {
    await assert.rejects(revise(project, null, [{ op: 'read', target }]), error =>
      ['POLICY_CONVERSATION_INVALID', 'POLICY_COMPILE_INVALID'].includes(error.code) &&
      !error.message.includes('writing project'));
  }
  const literal = await revise(project, null, [{ op: 'read', target: 'repo' }]);
  assert.deepEqual(literal.policy.dataAccess.readAllow, ['repo']);
  assert.deepEqual(snapshot(project), original);
});

test('revisions never discard an earlier denial to meet the eight-clause limit', async t => {
  const project = await fixture(t);
  const denies = Array.from({ length: 8 }, (_, i) => ({ op: 'deny-write', target: 'area' + i + '/' }));
  const first = await revise(project, null, denies);
  await assert.rejects(revise(project, first, [read]), invalid);
  const repeated = await revise(project, first, [denies[0]]);
  assert.deepEqual(repeated.rules, denies);
  assert.ok(repeated.policy.dataAccess.writeDeny.includes('area7/**'));
});

test('a modified or invented preview, different enrollment or changed base cannot be saved', async t => {
  const project = await fixture(t);
  const other = await fixture(t);
  const preview = await revise(project, null, [read, deny]);
  await assert.rejects(save(project, structuredClone(preview)), stale);
  await assert.rejects(save(other, preview), stale);
  await assert.rejects(revise(other, preview, [write]), stale);
  preview.rules.pop();
  await assert.rejects(revise(project, preview, [write]), stale);
  await assert.rejects(save(project, preview), stale);
  const current = await revise(project, null, [read]);
  fs.appendFileSync(path.join(project, '.secvelope', 'policy.json'), '\n');
  await assert.rejects(save(project, current), stale);
  await assert.rejects(revise(project, null, [read]), stale);
  await state.acceptPolicy(project, (await state.loadState(project)).policyDigest);
  await assert.rejects(save(project, current), stale);
  await assert.rejects(revise(project, current, [write]), stale);
  assert.equal(fs.existsSync(path.join(project, '.secvelope', 'workflows')), false);
});

test('an escaped scope fails the preview and a changed path is rechecked before saving', async t => {
  const project = await fixture(t);
  const safe = await revise(project, null, [read, write]);
  assert.equal(safe.passed, true);
  const outside = path.join(path.dirname(project), 'outside');
  fs.mkdirSync(outside);
  fs.symlinkSync(outside, path.join(project, 'src'), process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(save(project, safe), failed);
  const mismatch = await revise(project, null, [read, write]);
  assert.equal(mismatch.passed, false);
  assert.ok(mismatch.rows.some(row => row.actual !== row.expect));
  await assert.rejects(save(project, mismatch), failed);
  assert.deepEqual(fs.readdirSync(outside), []);
  assert.equal(fs.existsSync(path.join(project, '.secvelope', 'workflows')), false);
});
