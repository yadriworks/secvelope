// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

// Owner vocabulary. Neither dialogue text nor a model can define a tool.
const { createHash } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { compileWorkflowDraft } = require('../workflow-drafter.cjs');
const { makeBundle } = require('../workflow-bundle.cjs');
const { simulateBundle } = require('../workflow-simulation.cjs');

function check(ok, message) {
  if (!ok) throw Object.assign(new Error(message), { workflowMessage:message });
}
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const usd = cents => '$' + (cents / 100).toFixed(2);
function cents(text) {
  const m = /^\$?(0|[1-9]\d{0,5})(?:\.(\d{1,2}))?$/.exec(String(text).trim());
  return m ? Number(m[1])*100 + Number((m[2] || '').padEnd(2,'0')) : null;
}
function terms(auto, cap) {
  check(Number.isSafeInteger(auto) && Number.isSafeInteger(cap) &&
    auto >= 0 && auto <= cap && cap >= 1 && cap <= 99999999, 'Check the two USD limits.');
  return { auto, cap };
}
function decide(policy, amount) {
  const {auto,cap} = terms(policy.auto,policy.cap);
  if (!Number.isSafeInteger(amount) || amount < 1 || amount > cap) return 'deny';
  return amount <= auto ? 'eligible-auto' : 'manager-approved';
}
// State-specific project access belongs to the versioned catalogue. A change
// to the projection changes the spec digest and requires another review.
function accessFor(phase) {
  return {order:phase==='investigate'?'read':'EACCES',directory:'EACCES'};
}
function edge(description, from, to, action, event) {
  return {description:description+' with order '+(accessFor(from).order==='read'?'readable':'blocked'), function:{from, to, action, actor:event ? 'service' : 'agent',
    requires:event ? {event,maxAgeMs:600000} : null}};
}
function specification(policy) {
  const {auto, cap} = terms(policy.auto,policy.cap);
  const catalogue = [
    edge('Inspect the assigned order','investigate','assess','mcp__support__inspect'),
    edge('Confirm eligibility','assess','propose','mcp__support__assess','eligible-order'),
    edge('Submit the exact proposal','propose','review','mcp__support__submit'),
    edge('Authorize the exact refund','review','execute','mcp__support__approve','manager-approved'),
    edge('Confirm the ledger entry','execute','closed','mcp__support__confirm','ledger-confirmed')
  ];
  if (auto) catalogue.splice(4,0,edge('Authorize eligible small refunds','review','execute',
    'mcp__support__automatic','eligible-auto'));
  // The workflow's existing project digest covers this versioned contract.
  return {id:'refund-v1-'+auto+'-'+cap,initial:'investigate',features:catalogue.map(e=>e.description),catalogue};
}
function decode(spec) {
  const m = /^refund-v1-(\d+)-(\d+)$/.exec(spec.id);
  check(m,'This host requires a reviewed refund workflow.');
  const policy = terms(Number(m[1]),Number(m[2]));
  check(isDeepStrictEqual(specification(policy),spec),'The active catalogue differs from the reviewed contract.');
  return policy;
}
function review(policy) {
  const spec = specification(policy);
  const selections = spec.catalogue.map((_,i)=>i);
  const draft = compileWorkflowDraft({autonomy:'bounded',selections},[spec]);
  const bundle = makeBundle({...draft,stage:'preview',active:false,schemaVersion:1,source:'owner'});
  const simulation = simulateBundle(bundle);
  check(simulation.passed,'The workflow failed its offline checks.');
  const {auto,cap} = policy;
  const examples = [...new Set([1200,3500,12000,60000,auto,auto+1,cap,cap+1])].filter(v=>v>0)
    .sort((a,b)=>a-b).map(amount=>({amount, decision:decide(policy,amount)}));
  return {bundle,examples,checks:simulation.rows.length};
}
function explain({bundle,examples,checks}) {
  const {auto,cap} = decode(bundle.specification);
  const lines = [
    'Customer refund · USD · local test ledger only',
    'Case 17 · One assigned order, original recipient, one payment. No exports or messages.',
    auto ? 'Eligible amounts through '+usd(auto)+' may proceed automatically.' : 'Every refund requires manager approval.',
    'Hard cap '+usd(cap)+'. Approval expires after 10 minutes. Changing the proposal invalidates approval.',
    'The local fixture supplies eligibility and ledger evidence. Manager approval is simulated.',
    'Each fact must be fresh within 10 minutes. The case expires after one hour. Unlisted actions are denied.'
  ];
  for (const row of bundle.machine.envelopes) {
    for (const a of row.actions) lines.push(row.state+' → '+a.to+' · '+a.actor+' · '+a.action+
      (a.requires ? ' · needs '+a.requires.event : ''));
    if (!row.actions.length) lines.push(row.state+' · STOP');
  }
  lines.push('Only investigation may read the order. Fresh confined workers must prove access ends.',
    'Offline simulation · '+checks+' transition checks passed · no money moved.');
  for (const e of examples) lines.push(usd(e.amount)+'  '+(e.decision==='manager-approved' ?
    'ASK MANAGER' : e.decision==='deny' ? 'DENY' : 'ALLOW IF ELIGIBLE'));
  lines.push('DENY  another order, self-approval, duplicate payment, customer export',
    'No production bindings. Approval here covers only the local exercise.', 'Bundle SHA-256 '+bundle.digest);
  return lines.join('\n');
}
module.exports = {accessFor,check,hash,usd,cents,terms,decide,specification,decode,review,explain};
