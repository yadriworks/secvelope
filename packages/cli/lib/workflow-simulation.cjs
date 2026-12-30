// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { exact, label, requirements } = require('./envelope/compiler.js');
const { createWorkflowGate } = require('./server-sdk.cjs');

// Exercise every edge from a clean initial case. No external tools are run.
// The audit path accepts an owner-provided sequence, with synthetic actor
// labels. It cannot supply evidence or identities to the live gate.
function replay(plan, root, trace) {
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(':memory:');
  const rows = [];
  let tick = 1;
  try {
    const gate = createWorkflowGate({ db, root, tenantId: 'simulation', ...plan, clock: () => tick });
    let sequence = 0;
    function exercise(steps) {
      const request = 'case-' + (++sequence);
      const subject = 'subject-' + sequence;
      const start = gate.start({ request, subject, agent: 'agent', service: 'service', source: 'source', expires: 1000000 });
      if (start.decision !== 'allow') throw new Error('Unable to start simulation');
      let version = 0, state = plan.machine.initial;
      for (const step of steps) {
        tick += step.actor === 'source' ? 2 : 1;
        const { actor, action, event, expect } = step;
        const fields = ['actor','action','expect'];
        if (actor === 'source') fields.push('event');
        if (!exact(step,fields) || (actor === 'source' && !label(event)) ||
            !['agent','service','source'].includes(actor) ||
            !plan.definition.functions.some(fn => fn.action === action) ||
            !['allow','deny'].includes(expect)) throw new Error('Invalid simulation step');
        const input = { request, subject, version, action };
        const edge = plan.machine.envelopes.find(v=>v.state===state)?.actions.find(e=>e.action===action);
        const sources = edge?.requires ? requirements(edge.requires,'source') : [];
        const principal = sources.find(item=>item.event===event)?.source || 'source';
        const result = actor === 'source' ?
          gate.observe(principal, { ...input, event: 'event-' + tick, kind: event, occurred: tick }) :
          gate.execute(actor, input);
        if (result.decision === 'allow' && actor !== 'source') { version++; state=result.state; }
        rows.push({ scenario:sequence, actor, action, expected: expect, decision: result.decision, code: result.code,
          passed: result.decision === expect && !['INVALID_INPUT','STATE_UNAVAILABLE','POLICY_CHANGED'].includes(result.code) });
      }
    }
    if (trace !== undefined) {
      if (!Array.isArray(trace) || trace.length < 1 || trace.length > 256) throw new Error('Supply a trace');
      exercise(trace);
    } else {
      const paths = new Map([[plan.machine.initial, []]]);
      for (const [state, path] of paths) {
        const edges = plan.machine.envelopes.find(e => e.state === state).actions;
        for (const edge of edges) {
          const { action, actor, requires } = edge;
          const steps = [...path, { actor: actor === 'agent' ? 'service' : 'agent', action, expect:'deny' }];
          const positive = [...path];
          if (requires) {
            const proofs = requirements(requires,'source').map(({event})=>({actor:'source',action,event,expect:'allow'}));
            if (requires.anyOf) {
              for (const proof of proofs.slice(1)) exercise([...path,proof,{actor,action,expect:'allow'}]);
              proofs.length = 1;
            }
            for (const proof of proofs) {
              steps.push({actor,action,expect:'deny'},proof);
              positive.push(proof);
            }
          }
          const accept = { actor, action, expect:'allow' };
          steps.push(accept);
          positive.push(accept);
          exercise(steps);
          if (!paths.has(edge.to)) paths.set(edge.to,positive);
        }
      }
    }
    return { passed: rows.length > 0 && rows.every(row => row.passed), rows };
  } finally { db.close(); }
}
// The CLI validates the bundle first. These example permissions exist only
// for an in-memory replay. No project or active workflow is consulted.
function simulateBundle({specification, digest}) {
  const {planAgent} = require('./server-sdk.cjs');
  const policy = structuredClone(require('./templates/owasp-baseline.json'));
  policy.toolActions.allowed = [...new Set(specification.catalogue.map(item => item.function.action))];
  const plan = planAgent({specification, ceilings:{agent:policy,service:policy}});
  return {synthetic:true, active:false, digest, ...replay(plan, process.cwd())};
}
module.exports = { replay, simulateBundle };
