// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

// A proposal selects indices only. All names, roles, evidence requirements
// and transitions come from the owner's catalogue. This performs no writes.
const { compile, describe, exact } = require('./envelope/compiler.js');
const { planAgent } = require('./server-sdk.cjs');
const { policyChanged } = require('./state.cjs');

function invalid(message) {
  throw Object.assign(new Error(message), { code: 'WORKFLOW_DRAFT_INVALID' });
}
const badCatalogue = 'Supply a valid owner catalogue with unique descriptions and reachable actions.';
const incomplete = 'Select a complete path from the initial state to an original terminal. Include every required step.';

function machineFor(specification, message) {
  try { return compile(describe(specification)); }
  catch { invalid(message); }
}

function terminals(machine) {
  const graph = new Map(machine.envelopes.map(row => [row.state, row.actions]));
  const visiting = new Set(), done = new Set(), ends = new Set();
  function visit(state) {
    if (visiting.has(state)) invalid('Choose a bounded workflow without cycles.');
    if (done.has(state)) return;
    visiting.add(state);
    const actions = graph.get(state);
    if (!actions.length) ends.add(state);
    for (const action of actions) visit(action.to);
    visiting.delete(state);
    done.add(state);
  }
  visit(machine.initial);
  return ends;
}

function checkChoice(choice) {
  const keys = ['id', 'initial', 'catalogue'];
  if (!exact(choice, keys) && !exact(choice, [...keys, 'features'])) invalid(badCatalogue);
  const { id, initial, catalogue } = choice;
  if (!Array.isArray(catalogue) || !catalogue.length || catalogue.length > 512) invalid(badCatalogue);
  const features = [];
  for (const item of catalogue) {
    if (typeof item?.description !== 'string' || /[\p{Cc}\p{Cf}]/u.test(item.description) ||
        typeof item.function?.action !== 'string' ||
        !/^mcp__[a-zA-Z0-9_-]+__[a-zA-Z0-9_-]+$/.test(item.function.action)) invalid(badCatalogue);
    features.push(item.description);
  }
  // Validate the full graph first. A proposal must never turn an intermediate
  // state into a terminal by omitting the service's evidence-gated action.
  const ends = terminals(machineFor({ id, initial, catalogue, features }, badCatalogue));
  if (Object.hasOwn(choice, 'features')) {
    const existing = machineFor(choice, badCatalogue);
    for (const name of terminals(existing)) if (!ends.has(name)) invalid(badCatalogue);
  }
  return ends;
}

function planBlockers(loaded, specification) {
  if (!loaded) return ['Load an initialised project to check its accepted policy and tool grants.'];
  const policy = loaded.policy;
  const blockers = [];
  if (policyChanged(loaded) || !/^[a-f0-9]{64}$/.test(loaded.policyDigest) || !loaded.config?.enrollmentId)
    blockers.push('Review and accept the current project policy before planning.');
  if (policy?.mode !== 'enforce') blockers.push('Planning requires an enforce policy.');
  const grants = policy?.toolActions?.allowed;
  const actions = new Set(specification.catalogue.map(item => item.function.action));
  for (const action of actions) {
    if (!Array.isArray(grants) || !grants.includes(action)) blockers.push('Missing explicit project grant for ' + action + '.');
  }
  if (!blockers.length) {
    try { planAgent({ specification, ceilings: { agent: policy, service: policy } }); }
    catch { blockers.push('The project policy cannot support this workflow plan. Review the policy and tool grants.'); }
  }
  return blockers;
}

function compileWorkflowDraft(proposal, choices, loaded = null) {
  if (!exact(proposal, ['autonomy', 'selections'])) invalid('Supply only an autonomy choice and catalogue selections.');
  if (proposal.autonomy === 'unbounded') invalid('Unbounded autonomy cannot be drafted. Choose explicit actions and a stopping point.');
  if (proposal.autonomy !== 'bounded') invalid('Clarify the permitted actions and stopping point before drafting a bounded workflow.');
  const selected = proposal.selections;
  if (!Array.isArray(selected) || !selected.length || selected.length > 32)
    invalid('Choose between 1 and 32 actions from a single owner catalogue.');
  const indexes = new Set();
  for (const index of selected) {
    if (!Number.isSafeInteger(index) || index < 0 || indexes.has(index))
      invalid('Select each catalogue action once using its zero-based index.');
    indexes.add(index);
  }
  if (!Array.isArray(choices) || !choices.length) invalid(badCatalogue);

  // Use catalogue order rather than the order supplied by the proposer.
  const seen = new Set();
  let offset = 0, specification, originalEnds;
  for (const choice of choices) {
    const ends = checkChoice(choice);
    if (seen.has(choice.id)) invalid('Use a unique identifier for each owner catalogue.');
    seen.add(choice.id);
    const catalogue = choice.catalogue.filter((item, index) => indexes.has(offset + index));
    offset += choice.catalogue.length;
    if (!catalogue.length) continue;
    if (specification) invalid('Choose one workflow at a time. Do not combine catalogues.');
    specification = { id: choice.id, initial: choice.initial, features: catalogue.map(item => item.description),
      catalogue: structuredClone(catalogue) };
    originalEnds = ends;
  }
  if (!specification || specification.catalogue.length !== indexes.size)
    invalid('Select only actions that exist in the supplied catalogues.');
  const machine = machineFor(specification, incomplete);
  for (const end of terminals(machine)) if (!originalEnds.has(end)) invalid(incomplete);
  const policiesByState = machine.envelopes.map(({ state, actions }) => ({ state, default: 'deny', actions }));
  // Ready means eligible to plan. A plan still needs human review, audit,
  // simulation and promotion, with policy enforcement at the trusted writer.
  const blockers = planBlockers(loaded, specification);
  return { autonomy: 'bounded', specification, machine, policiesByState, ready: !blockers.length, blockers };
}

module.exports = { compileWorkflowDraft, checkChoice };
