// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { preview } = require('../packages/cli/lib/workflow-preview.cjs');
const { makeBundle, validateBundle, stageBundle } = require('../packages/cli/lib/workflow-bundle.cjs');
const state = require('../packages/cli/lib/state.cjs');
const workflow = require('../packages/cli/lib/workflow.cjs');

const invalid = { code: 'WORKFLOW_BUNDLE_INVALID' };
const copy = value => JSON.parse(JSON.stringify(value));
const tools = bundle => bundle.specification.catalogue.map(item => item.function.action);
async function example(t, allowedTools = [], mode = 'enforce') {
  const project = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'workflow bundle ')));
  t.after(() => fs.rmSync(project, { recursive: true, force: true, maxRetries: 5 }));
  await state.initialize(project, { mode, allowedTools });
  return project;
}
async function ownerPreview() {
  const choice = copy((await preview({ template: 'appointments' })).specification);
  choice.id = 'owner-appointments';
  choice.catalogue[1].function.requires.maxAgeMs = 12345;
  return preview({ choice, model: 'fixture', text: 'PRIVATE_MARKER' }, {
    proposeWorkflow: async () => ({ autonomy: 'bounded', selections: [0, 1] }),
  });
}
// A portable digest is public. Semantic validation must survive a recomputed one.
function redigest(bundle) {
  const { digest, ...body } = bundle;
  return { ...body, digest: createHash('sha256').update(JSON.stringify(body)).digest('hex') };
}

test('portable bundles round trip all five templates without private or project-specific fields', async () => {
  for (const template of ['voice', 'coding', 'data-pipeline', 'support', 'appointments']) {
    const report = await preview({ template });
    const bundle = makeBundle(report);
    assert.deepEqual(Object.keys(bundle), ['format', 'source', 'specification', 'machine', 'policiesByState', 'digest']);
    assert.equal(bundle.format, 'secvelope-workflow-v1');
    assert.equal(bundle.source, 'template');
    assert.match(bundle.digest, /^[0-9a-f]{64}$/);
    assert.deepEqual(validateBundle(copy(bundle)), bundle);
    assert.deepEqual(bundle, redigest(bundle));
    assert.deepEqual(bundle.policiesByState, report.policiesByState);
    assert.deepEqual(makeBundle({ ...report, ready: true, blockers: [] }), bundle);
  }
  const owner = makeBundle(await ownerPreview());
  assert.equal(owner.source, 'owner');
  assert.doesNotMatch(JSON.stringify(owner), /PRIVATE_MARKER/);
  assert.deepEqual(validateBundle(copy(owner)), owner);
});

test('unbound designs and partial or modified files never become plans, even with a new digest', async () => {
  const report = await preview({ template: 'voice' });
  const original = makeBundle(report);
  for (const bad of [null, {}, { ...report, stage: 'needs-review' }, { ...report, autonomy: 'unbounded' },
    { ...report, active: true }, { ...report, source: 'unbound' }, { ...report, machine: null }])
    assert.throws(() => makeBundle(bad), invalid);
  for (const bad of [null, {}, 'text', report, { ...original, digest: '0'.repeat(64) }])
    assert.throws(() => validateBundle(bad), invalid);
  for (const change of [
    b => { b.format = 'other'; }, b => { b.source = 'unbound'; }, b => { b.ready = true; },
    b => { b.specification.catalogue.pop(); }, b => { b.specification.features.pop(); },
    b => { b.machine.envelopes[0].actions[0].actor = 'service'; },
    b => { b.policiesByState[1].default = 'allow'; },
    b => { b.policiesByState[1].actions[0].requires.maxAgeMs++; },
    b => { b.policiesByState.at(-1).actions.push(b.policiesByState[0].actions[0]); },
    b => { b.specification.catalogue[0].function.hidden = true; },
  ]) {
    const bad = copy(original);
    change(bad);
    assert.throws(() => validateBundle(redigest(bad)), invalid);
  }
});

test('reject unknown or altered template bindings, cycles and service transitions without evidence', async () => {
  const bundle = makeBundle(await ownerPreview());
  assert.throws(() => validateBundle(redigest({ ...bundle, source: 'template' })), invalid);
  const impersonation = copy(bundle);
  impersonation.source = 'template';
  impersonation.machine.id = impersonation.specification.id = 'appointments';
  assert.throws(() => validateBundle(redigest(impersonation)), invalid);
  for (const edit of [{ requires: null }, { to: 'draft' }, { requires: { event: 'yes', maxAgeMs: 0 } }]) {
    const bad = copy(bundle);
    Object.assign(bad.specification.catalogue[1].function, edit);
    Object.assign(bad.machine.envelopes[1].actions[0], edit);
    Object.assign(bad.policiesByState[1].actions[0], edit);
    assert.throws(() => validateBundle(redigest(bad)), invalid);
  }
});

test('missing grants and audit mode leave the existing project and portable file alone', async t => {
  const bundle = makeBundle(await ownerPreview());
  for (const project of [await example(t, tools(bundle).slice(0, 1)), await example(t, tools(bundle), 'audit')]) {
    const file = path.join(project, 'saved.json');
    const bytes = JSON.stringify(bundle);
    fs.writeFileSync(file, bytes);
    const base = await state.loadState(project);
    const result = await stageBundle(project, JSON.parse(fs.readFileSync(file, 'utf8')));
    assert.equal(result.ready, false);
    assert.equal(result.active, false);
    assert.equal(result.stage, 'blocked');
    assert.equal(result.version, undefined);
    assert.ok(result.blockers.some(text => text.includes(base.policy.mode === 'audit' ? 'enforce' : tools(bundle)[1])));
    assert.equal(fs.existsSync(path.join(base.stateDir, 'workflows')), false);
    assert.equal((await state.loadState(project)).policyDigest, base.policyDigest);
    assert.equal(fs.readFileSync(file, 'utf8'), bytes);
  }
});

test('an unaccepted policy or an invalid bundle cannot create workflow state', async t => {
  const bundle = makeBundle(await preview({ template: 'voice' }));
  const project = await example(t, tools(bundle));
  await assert.rejects(stageBundle(project, { ...bundle, active: true }), invalid);
  fs.appendFileSync(path.join(project, '.secvelope', 'policy.json'), '\n');
  const result = await stageBundle(project, bundle);
  assert.equal(result.stage, 'blocked');
  assert.ok(result.blockers.some(text => text.includes('accept')));
  assert.equal(fs.existsSync(path.join(project, '.secvelope', 'workflows')), false);
});

test('staging honours existing review stages and reports an active identical plan without replacing newer drafts', async t => {
  const bundle = makeBundle(await ownerPreview());
  const project = await example(t, tools(bundle));
  const base = await state.loadState(project);
  const result = await stageBundle(project, bundle);
  assert.deepEqual(result, { id: bundle.specification.id, digest: bundle.digest, ready: true, blockers: [],
    stage: 'draft', active: false, version: 1 });
  assert.deepEqual(await stageBundle(project, bundle), result);
  await assert.rejects(workflow.manage(project, 'confirm'));
  await workflow.manage(project, 'confirm', undefined, () => true);
  assert.equal((await stageBundle(project, bundle)).stage, 'reviewed');
  for (const operation of ['audit', 'simulate']) assert.equal((await workflow.manage(project, operation)).passed, true);
  await workflow.manage(project, 'enforce', undefined, () => true);
  const active = await stageBundle(project, bundle);
  assert.equal(active.stage, 'enforced');
  assert.equal(active.active, true);
  const newer = copy(bundle.specification);
  newer.catalogue[1].function.requires.maxAgeMs++;
  assert.equal((await workflow.manage(project, 'plan', newer)).version, 2);
  assert.deepEqual(await stageBundle(project, bundle), active);
  const latest = await workflow.manage(project, 'show');
  assert.equal(latest.version, 2);
  assert.equal(latest.stage, 'draft');
  assert.equal(latest.active, false);
  assert.equal((await state.loadState(project)).policyDigest, base.policyDigest);
});
