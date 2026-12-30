// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const templates = require('./standards/workflows.json');
const { compileWorkflowDraft } = require('./workflow-drafter.cjs');
const { planAgent } = require('./server-sdk.cjs');
const state = require('./state.cjs');
const workflow = require('./workflow.cjs');

const format = 'secvelope-workflow-v1';
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
function invalid() {
  throw Object.assign(new Error('Use a complete bound workflow bundle. Review the owner catalogue or regenerate the bundle.'),
    { code: 'WORKFLOW_BUNDLE_INVALID' });
}

// The digest detects edits. It cannot authenticate an owner or authorise a
// project grant. Rebuild both views of the graph instead of trusting the file.
function rebuild(input, loaded = null) {
  try {
    const { source, specification } = input;
    if (source !== 'template' && source !== 'owner') invalid();
    const choice = source === 'template' ? templates.find(t => t.id === specification.id) : specification;
    if (!choice || !isDeepStrictEqual(specification, choice)) invalid();
    const selections = choice.catalogue.map((_, i) => i);
    const draft = compileWorkflowDraft({ autonomy: 'bounded', selections }, [choice], loaded);
    if (!isDeepStrictEqual(specification, draft.specification) ||
        !isDeepStrictEqual(input.machine, draft.machine) ||
        !isDeepStrictEqual(input.policiesByState, draft.policiesByState)) invalid();
    for (const row of draft.machine.envelopes) {
      for (const action of row.actions) {
        if (action.actor === 'service' && !action.requires) invalid();
      }
    }
    const body = { format, source, specification: draft.specification,
      machine: draft.machine, policiesByState: draft.policiesByState };
    return { bundle: { ...body, digest: digest(body) }, draft };
  } catch { invalid(); }
}

function makeBundle(report) {
  if (report?.stage !== 'preview' || report.schemaVersion !== 1 || report.autonomy !== 'bounded' || report.active !== false)
    invalid();
  // Never export local readiness, policy contents, model input or approval state.
  return rebuild(report).bundle;
}

function validateBundle(input) {
  const { bundle } = rebuild(input);
  if (!isDeepStrictEqual(input, bundle)) invalid();
  return bundle;
}

async function stageBundle(project, input) {
  // Copy the validated data before awaiting project I/O. The project planner
  // performs its own final policy check and never accepts grants from a bundle.
  const bundle = validateBundle(input);
  const loaded = await state.loadState(project);
  const { draft } = rebuild(bundle, loaded);
  const { specification, ready, blockers } = draft;
  const result = { id: specification.id, digest: bundle.digest, ready, blockers };
  if (!ready) return { ...result, stage: 'blocked', active: false };
  try {
    const { stage, active, version } = await workflow.manage(loaded.project, 'plan', specification);
    return { ...result, stage, active, version };
  } catch (error) {
    // The active plan can precede a newer draft. Never replace that draft
    // or imply a second activation. Match the verified project plan identity.
    if (error.workflowMessage !== 'An older plan cannot replace a later review.') throw error;
    const report = await workflow.trust(loaded.project);
    const plan = planAgent({ specification, ceilings: { agent: loaded.policy, service: loaded.policy } });
    const expected = digest([1, loaded.config.enrollmentId, loaded.policyDigest, specification, plan]);
    if (!report.verified || report.active?.digest !== expected) throw error;
    return { ...result, stage: 'enforced', active: true, version: report.active.version };
  }
}

module.exports = { makeBundle, validateBundle, stageBundle };
