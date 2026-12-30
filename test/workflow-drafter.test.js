// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const state = require('../packages/cli/lib/state.cjs');
const workflow = require('../packages/cli/lib/workflow.cjs');
const { compileWorkflowDraft } = require('../packages/cli/lib/workflow-drafter.cjs');

const choices = ['appointments', 'voice', 'data-pipeline', 'support', 'coding'].map(name =>
  JSON.parse(fs.readFileSync(path.resolve(__dirname, '../policies/workflows', name + '.json'), 'utf8')));
const [appointment, voice] = choices;
const proposal = { autonomy: 'bounded', selections: [0, 1] };
const grants = appointment.catalogue.map(item => item.function.action);
const invalid = { code: 'WORKFLOW_DRAFT_INVALID' };

async function projectFor(t, allowedTools = [], mode = 'enforce') {
  const project = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope workflow draft ')));
  t.after(() => fs.rmSync(project, { recursive: true, force: true, maxRetries: 5 }));
  await state.initialize(project, { allowedTools, mode });
  return state.loadState(project);
}

test('standalone drafts display owner actions, independent evidence, expiry and a closed terminal', () => {
  const result = compileWorkflowDraft(proposal, choices, null);
  assert.equal(result.autonomy, 'bounded');
  assert.equal(result.ready, false);
  assert.match(result.blockers[0], /project/);
  assert.deepEqual(result.specification, appointment);
  assert.deepEqual(JSON.parse(JSON.stringify(result)), result);
  assert.deepEqual(result.policiesByState, [
    { state: 'draft', default: 'deny', actions: [{ action: grants[0], actor: 'agent', to: 'pending', requires: null }] },
    { state: 'pending', default: 'deny', actions: [{ action: grants[1], actor: 'service', to: 'confirmed',
      requires: { event: 'inbound-yes', maxAgeMs: 600000 } }] },
    { state: 'confirmed', default: 'deny', actions: [] },
  ]);
  assert.deepEqual(compileWorkflowDraft({ ...proposal, selections: [1, 0] }, choices), result);
  assert.notEqual(result.specification.catalogue[0], appointment.catalogue[0]);
});

test('flattened indices select later catalogues without importing unselected actions', () => {
  for (const [index, spec] of choices.entries()) {
    const next = { ...proposal, selections: [2 * index, 2 * index + 1] };
    assert.deepEqual(compileWorkflowDraft(next, choices).specification, spec);
  }
  const { id, initial, catalogue } = voice;
  assert.deepEqual(compileWorkflowDraft(proposal, [{ id, initial, catalogue }]).specification, voice);
});

test('a branch may be omitted only when all selected paths still reach original terminals', () => {
  const branch = structuredClone(appointment);
  branch.catalogue.push(
    { description: 'Open a review', function: {
      from: 'draft', to: 'review', actor: 'agent', action: 'mcp__booking__review', requires: null } },
    { description: 'Close the reviewed request', function: {
      from: 'review', to: 'closed', actor: 'service', action: 'mcp__booking__close',
      requires: { event: 'reviewed', maxAgeMs: 1000 } } });
  const select = selections => compileWorkflowDraft({ ...proposal, selections }, [branch]);
  assert.deepEqual(select([0, 1]).specification, appointment);
  assert.deepEqual(select([2, 3]).machine.envelopes.map(row => row.state), ['draft', 'review', 'closed']);
  assert.equal(select([0, 1, 2, 3]).machine.envelopes.length, 5);
  for (const indexes of [[0], [1], [0, 1, 2], [0, 1, 3], [0, 2, 3]])
    assert.throws(() => select(indexes), invalid);
});

test('unknown, duplicate and mixed selections cannot supply permissions or expand autonomy', () => {
  for (const selections of [null, '0', [], [0, 0, 1], [0, 1, 2, 3], [0, 3], [0, 1, 999],
    [0, '1'], [0, -1], [0, 0.5], [0, false], [0, NaN], [0, null], Array(33).fill(0)])
    assert.throws(() => compileWorkflowDraft({ ...proposal, selections }, choices), invalid);
  for (const autonomy of ['unbounded', 'unclear', 'unrecognised private value']) {
    assert.throws(() => compileWorkflowDraft({ ...proposal, autonomy }, choices), error => {
      assert.equal(error.code, invalid.code);
      assert.match(error.message, /stopping point/);
      assert.doesNotMatch(error.message, /private value/);
      return true;
    });
  }
  for (const bad of [null, {}, { ...proposal, actor: 'service' }, { ...proposal, policy: {} },
    { ...proposal, requires: null }, { autonomy: 'bounded' }])
    assert.throws(() => compileWorkflowDraft(bad, choices), invalid);
});

test('validate every owner graph including unselected edges and malformed proof declarations', () => {
  const badChoices = [[], null, [appointment, appointment], [{ ...voice, initial: 'missing' }],
    [{ ...appointment, features: ['unknown'] }], [{ ...appointment, extra: 'discarded' }]];
  for (const edit of [
    { to: 'open' }, { to: 'queued' }, { actor: 'caller' },
    { requires: { event: 'yes' } }, { requires: { event: 'yes', maxAgeMs: 0 } },
    { action: '*' }, { action: { toString: null } }, { action: 'unknown_tool' }, { ignored: true },
  ]) {
    const bad = structuredClone(voice);
    Object.assign(bad.catalogue[1].function, edit);
    badChoices.push([appointment, bad]);
  }
  const ambiguous = structuredClone(voice);
  ambiguous.catalogue[1].description = ambiguous.catalogue[0].description.toUpperCase() + '.';
  badChoices.push([ambiguous]);
  for (const catalogues of badChoices)
    assert.throws(() => compileWorkflowDraft(proposal, catalogues), invalid);
});

test('a missing grant or unaccepted policy yields blockers without changing the project', async t => {
  const loaded = await projectFor(t, [grants[0]]);
  const result = compileWorkflowDraft(proposal, choices, loaded);
  assert.equal(result.ready, false);
  assert.ok(result.blockers.some(reason => reason.includes(grants[1])));
  assert.ok(!result.blockers.some(reason => reason.includes(grants[0])));
  assert.equal(fs.existsSync(path.join(loaded.stateDir, 'workflows')), false);
  assert.equal((await state.loadState(loaded.project)).policyDigest, loaded.policyDigest);
  const audit = await projectFor(t, grants, 'audit');
  assert.equal(compileWorkflowDraft(proposal, choices, audit).ready, false);
  fs.appendFileSync(path.join(loaded.stateDir, 'policy.json'), '\n');
  const changed = compileWorkflowDraft(proposal, choices, await state.loadState(loaded.project));
  assert.equal(changed.ready, false);
  assert.ok(changed.blockers.some(reason => reason.includes('accept')));
});

test('a ready draft matches the actual project planner without activating it', async t => {
  const loaded = await projectFor(t, grants);
  const draft = compileWorkflowDraft(proposal, choices, loaded);
  assert.equal(draft.ready, true);
  assert.deepEqual(draft.blockers, []);
  assert.equal(fs.existsSync(path.join(loaded.stateDir, 'workflows')), false);
  const planned = await workflow.manage(loaded.project, 'plan', draft.specification);
  assert.deepEqual(planned.machine, draft.machine);
  assert.equal(planned.stage, 'draft');
  assert.equal(planned.active, false);
  assert.equal((await state.loadState(loaded.project)).policyDigest, loaded.policyDigest);
});
