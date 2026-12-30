// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { explainRequirement } = require('./envelope/compiler.js');
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { compile, describe } = require('./envelope/compiler.js');
const { compileWorkflowDraft, checkChoice } = require('./workflow-drafter.cjs');
const local = require('./workflow-model.cjs');

const templates = JSON.parse(fs.readFileSync(path.join(__dirname, 'standards', 'workflows.json'), 'utf8'));
function invalid(message) {
  throw Object.assign(new Error(message), { code: 'WORKFLOW_DRAFT_INVALID' });
}

// A design has no catalogue, MCP bindings or importable workflow specification.
// Even a plausible model response cannot be passed directly to workflow plan.
function sketch(definition) {
  let machine;
  try { machine = compile(definition); }
  catch { invalid('The model proposed an invalid machine. Describe the steps and stopping point again.'); }
  if (definition.functions.length > 32) invalid('Split this design into shorter workflows.');
  const graph = new Map(machine.envelopes.map(row => [row.state, row.actions]));
  const visiting = new Set(), done = new Set();
  function visit(name) {
    if (visiting.has(name)) invalid('The proposed workflow has a loop. Specify a stopping condition.');
    if (done.has(name)) return;
    visiting.add(name);
    for (const edge of graph.get(name)) {
      if (/^mcp__/i.test(edge.action) || (edge.actor === 'service' && !edge.requires) ||
          (edge.requires && edge.requires.maxAgeMs > 86400000))
        invalid('Specify independent service evidence valid for at most one day and use abstract action names.');
      visit(edge.to);
    }
    visiting.delete(name);
    done.add(name);
  }
  visit(machine.initial);
  return { autonomy: 'bounded', machine, ready: false,
    policiesByState: machine.envelopes.map(({state, actions}) => ({state, default:'deny', actions})),
    blockers: ['Design only. Review the proposed actors, evidence and time limits. Bind each action in an owner catalogue before planning.'] };
}

// A model can confuse unrelated jobs that share a verb like "publish".
// Require explicit domain evidence before offering a bundled specification.
// These conservative cues never grant access or override an owner catalogue.
const domains = new Map([
  ['appointments', /\b(appointments?|bookings?|calendar|reservations?|scheduling)\b/i],
  ['coding', /\b(builds?|code|coding|ci|patch(es)?|software|commits?|pull requests?|tests?|testing)\b/i],
  ['data-pipeline', /\b(datasets?|data|etl|pipeline|tables?)\b/i],
  ['support', /\b(refunds?|reimbursements?)\b/i],
  ['voice', /\b(calls?|callers?|voice|handoffs?|phone|transfer)\b/i],
]);

async function preview({ model, text, choice, template, loaded }, provider = local) {
  const choices = choice ? [choice] : template ? templates.filter(item => item.id === template) : templates;
  if (!choices.length) invalid('Choose appointments, coding, data-pipeline, support or voice.');
  if (choice) {
    // A reviewed specification can restrict a larger catalogue. Never offer
    // excluded functions to the model, even when the base grants them.
    checkChoice(choice);
    try {
      const { functions } = describe(choice);
      const catalogue = functions.map((fn, i) => ({ description: choice.features.at(i), function: fn }));
      choices.splice(0, 1, { ...choice, catalogue });
    } catch { invalid('Supply a valid reviewed workflow specification.'); }
  }
  if (!model && (!template || text || choice)) invalid('Select an installed local model or use a template without a description.');
  const openRequest = model && /\b(unbounded|unrestricted|unlimited|without limits|forever|indefinitely|any tools?|whatever it takes|open[ -]ended)\b/i.test(text);
  const vague = model && /^(?:please )?(?:manage|handle|automate|run|take care of) (?:my |the )?[\w -]{1,32}[.!]?$/i.test(text.trim()) && text.trim().split(/\s+/).length <= 4;
  const proposal = vague ? {autonomy:'unclear',selections:[]} : openRequest ? {autonomy:'unbounded',selections:[]} : model ? await provider.proposeWorkflow(model, text, choices) :
    { autonomy: 'bounded', selections: choices.at(0).catalogue.map((_, i) => i) };
  if (proposal.autonomy === 'unbounded' || proposal.autonomy === 'unclear') {
    const open = proposal.autonomy === 'unbounded';
    return { stage:'needs-review', active:false, autonomy:proposal.autonomy, ready:false,
      blockers:[open ? 'Open-ended work has no safe stopping point. Describe one finite task and who accepts the result.' :
        'Clarify what the agent may do, who verifies the outcome and when it must stop.'] };
  }
  const selected = choices.flatMap(item => item.catalogue.map(() => item.id)).at(proposal.selections?.at(0));
  const novel = proposal.autonomy === 'bounded' && (proposal.selections?.length === 0 ||
    (model && !choice && domains.has(selected) && !domains.get(selected).test(text)));
  const report = novel ? sketch(await provider.proposeDesign(model, text)) :
    compileWorkflowDraft(proposal, choices, loaded);
  const source = novel ? 'unbound' : choice ? 'owner' : 'template';
  const bundle = { schemaVersion:1, source, ...report };
  const digest = createHash('sha256').update(JSON.stringify(bundle)).digest('hex');
  return { stage:'preview', active:false, digest, ...bundle };
}

function render(report, out, bundle = false) {
  const lines = ['Autonomy · ' + report.autonomy + '   |   Preview only · no change to active policy'];
  if (report.machine) {
    lines.push('Workflow · ' + report.machine.id + '   |   Start · ' + report.machine.initial,
      'Preview SHA-256 · ' + report.digest,
      report.source === 'unbound' ? 'Unbound design · every action and evidence requirement needs review.' :
        'Check that the selected steps match your request. Unlisted actions are denied in every state.');
    for (const row of report.policiesByState) {
      if (!row.actions.length) lines.push('  ' + row.state + ' · STOP · no actions');
      for (const edge of row.actions) {
        const proof = edge.requires ? ' · needs ' + explainRequirement(edge.requires) + ' within ' + edge.requires.maxAgeMs / 1000 + 's' : '';
        lines.push('  ' + row.state + ' → ' + edge.to + '   ' + edge.actor + ' only · ' + edge.action + proof);
      }
    }
  }
  for (const message of report.blockers) lines.push('  ' + message);
  if (report.ready) lines.push('Eligible for planning. Review, audit, simulation and approval are still required.');
  if (bundle) lines.push('Saved state machine and per-state policies in ' + out + '.');
  else if (out) lines.push('Saved workflow specification to ' + out + '. Review the file before planning.' +
    (report.ready ? ' Run secvelope workflow plan --policy ' + out : ' Resolve the blockers first.'));
  else if (report.specification) lines.push('Use --bundle agent.json to save the machine and state policies. Review the generated file before planning.');
  return lines.join('\n');
}

module.exports = { preview, render };
