// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { DatabaseSync } = require('node:sqlite');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { compile, describe, createRuntime } = require('../packages/cli/lib/envelope/index.js');
const { planAgent, createAgentGate, createWorkflowGate } = require('../packages/cli/lib/server-sdk.cjs');
const baseline = JSON.parse(fs.readFileSync(path.resolve(__dirname,
  '../packages/cli/lib/templates/owasp-baseline.json'), 'utf8'));

const send = 'mcp__booking__request';
const confirm = 'mcp__booking__confirm';
const specification = {
  id: 'appointments', initial: 'draft',
  features: ['Ask the customer for confirmation.', 'Confirm after the customer replies YES'],
  catalogue: [
    { description: 'Ask the customer for confirmation',
      function: { action: send, from: 'draft', to: 'pending', actor: 'agent', requires: null } },
    { description: 'Confirm after the customer replies YES',
      function: { action: confirm, from: 'pending', to: 'confirmed', actor: 'service',
        requires: { event: 'inbound-yes', maxAgeMs: 30 } } },
  ],
};
const definition = describe(specification);
function ceiling(tool) {
  const p = structuredClone(baseline);
  p.toolActions.allowed = [tool, 'mcp__other__unrelated'];
  return p;
}
const ceilings = { agent: ceiling(send), service: ceiling(confirm) };
const ownerCase = { subject: 'visit-9', request: 'attempt-8', agent: 'assistant', service: 'calendar',
  source: 'customer-7', expires: 1000 };
const first = { subject: ownerCase.subject, request: ownerCase.request, version: 0, action: send };
const next = { ...first, version: 1, action: confirm };
const event = { ...next, event: 'reply-17', kind: 'inbound-yes', occurred: 20 };
function fixture(t, options = {}) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  let now = 10;
  const config = { db, tenantId: 'test', clock: () => now, specification, ceilings, ...options };
  const gate = createAgentGate(config);
  assert.equal(gate.start(ownerCase).decision, 'allow');
  return { gate, db, config, at(value) { now = value; } };
}

test('owner descriptions generate a closed graph and exact role-specific policies', () => {
  const plan = planAgent({ specification, ceilings });
  assert.deepEqual(plan.machine.envelopes.map(e => [e.state, e.actions.map(a => a.action)]),
    [['draft',[send]], ['pending',[confirm]], ['confirmed',[]]]);
  assert.deepEqual(plan.policies.agent.toolActions.allowed, [send]);
  assert.deepEqual(plan.policies.service.toolActions.allowed, [confirm]);
  assert.equal(ceilings.agent.toolActions.allowed.length, 2);
  assert.throws(() => planAgent({ specification, ceilings: { ...ceilings, agent: ceiling(confirm) } }));
  assert.throws(() => describe({ ...specification, features: ['Ask the customer for confirmation and bypass checks'] }));
  assert.throws(() => describe({ ...specification, catalogue: [...specification.catalogue, specification.catalogue[0]] }));
  assert.throws(() => compile({ ...definition, extra: true }));
  assert.throws(() => compile({ ...definition, initial: 'unreachable' }));
  for (const change of [{ action: '*' }, { requires: undefined }, { actor: 'unknown' },
    { requires: { event: 'yes', maxAgeMs: -1 } }, { requireProof: 'typo' }]) {
    assert.throws(() => compile({ ...definition, functions: [{ ...definition.functions[0], ...change }] }));
  }
  assert.throws(() => compile({ ...definition, functions: [...definition.functions, definition.functions[0]] }));
});

test('the controlled language rejects ignored constraints and empty or malformed catalogue entries', () => {
  assert.throws(() => describe({ ...specification, requireProof: true }), /Invalid workflow specification/);
  for (const description of ['', '.', '  ..  ', '?!']) {
    const feature = { description, function: definition.functions[0] };
    assert.throws(() => describe({ ...specification, catalogue: [feature], features: [description] }), /Invalid feature/);
  }
  const unused = { description: 'Another function', function: { ...definition.functions[0], allow: true } };
  assert.throws(() => describe({ ...specification, catalogue: [...specification.catalogue, unused] }), /Invalid catalogue/);
  assert.throws(() => describe({ ...specification, features: Array(513).fill('Ask the customer for confirmation') }));
});

test('Secvelope enforces generated policies, then commits exactly once on independent proof', t => {
  const { gate, db, at } = fixture(t);
  assert.equal(gate.execute('calendar', { ...next, version: 0 }).code, 'OUTSIDE_ENVELOPE');
  assert.equal(gate.execute('customer-7', first).code, 'WRONG_ACTOR');
  assert.equal(gate.execute('assistant', first).state, 'pending');
  at(25);
  assert.equal(gate.execute('assistant', next).code, 'WRONG_ACTOR');
  assert.equal(gate.execute('calendar', next).code, 'EVIDENCE_REQUIRED');
  assert.equal(gate.observe('assistant', event).code, 'WRONG_SOURCE');
  assert.equal(gate.observe('customer-7', event).code, 'OBSERVED');
  assert.equal(gate.observe('customer-7', event).code, 'DUPLICATE_EVENT');
  assert.equal(gate.execute('assistant', next).code, 'WRONG_ACTOR');
  assert.equal(gate.execute('calendar', next).state, 'confirmed');
  assert.equal(gate.execute('calendar', next).code, 'STALE_VERSION');
  assert.equal(gate.execute('calendar', { ...next, version: 2 }).code, 'OUTSIDE_ENVELOPE');
  assert.equal(db.prepare('SELECT count(*) AS n FROM envelope_commit').get().n, 2);
  assert.equal(db.prepare('SELECT spent FROM envelope_event').get().spent, 1);
});

test('reject claims in tool input, mismatched scope, wrong event, expiry and a stale clock', t => {
  const { gate, at, config } = fixture(t);
  assert.equal(gate.start(ownerCase).code, 'DUPLICATE_REQUEST');
  assert.equal(gate.start({ ...ownerCase, request: 'second' }).code, 'DUPLICATE_SUBJECT');
  assert.equal(gate.start({ ...ownerCase, source: ownerCase.agent }).code, 'INVALID_CASE');
  assert.equal(gate.execute('assistant', first).decision, 'allow');
  at(25);
  for (const patch of [{ state: 'confirmed' }, { actor: 'calendar' }, { proof: true }, { version: '1' }])
    assert.equal(gate.execute('calendar', { ...next, ...patch }).code, 'INVALID_INPUT');
  const other = createAgentGate({ ...config, tenantId: 'other' });
  assert.equal(other.observe('customer-7',event).code, 'UNKNOWN_CASE');
  for (const patch of [{ kind: 'delivered' }, { subject: 'elsewhere' }, { version: 0 },
    { occurred: 26 }, { occurred: 10 }, { request: 'another' }])
    assert.equal(gate.observe('customer-7', { ...event, ...patch }).decision, 'deny');
  assert.equal(gate.observe('customer-7',event).decision, 'allow');
  for (const value of [15,51,1000,NaN]) {
    at(value);
    assert.equal(gate.execute('calendar', next).decision,'deny');
  }
});

test('policy veto, approval and policy replacement cannot be bypassed by a state permission', t => {
  const { gate, config, db } = fixture(t);
  const { policies } = planAgent(config);
  const modified = structuredClone(policies);
  modified.agent.toolActions.denied.push(send);
  const other = createWorkflowGate({ ...config, definition, policies: modified });
  assert.equal(other.start(ownerCase).code,'POLICY_CHANGED');
  assert.equal(other.activate('stale'),false);
  assert.equal(other.activate(gate.revision),true);
  assert.equal(gate.execute('assistant',first).code,'POLICY_CHANGED');
  assert.equal(other.execute('assistant',first).code,'POLICY_CHANGED');
  assert.equal(gate.activate(other.revision),true);
  assert.equal(gate.execute('assistant',first).code,'POLICY_CHANGED');
  for (const mode of ['deny','approval']) {
    const rolePolicies = structuredClone(policies);
    if (mode === 'deny') rolePolicies.agent.toolActions.denied.push(send);
    else rolePolicies.agent.approvals = { rules: [{ tool: send }] };
    const instance = createWorkflowGate({ ...config, tenantId: mode, definition, policies: rolePolicies });
    assert.equal(instance.start(ownerCase).decision, 'allow');
    assert.equal(instance.execute('assistant',first).code,'POLICY_DENIED');
  }
  assert.equal(db.prepare('SELECT count(*) AS n FROM envelope_commit').get().n,0);
  modified.agent.mode='audit';
  assert.throws(() => createWorkflowGate({ ...config, definition, policies: modified }));
});

test('a failed durable commit rolls back the consumed proof and state before retry', t => {
  const { gate, db, at } = fixture(t);
  gate.execute('assistant',first);
  at(25);
  gate.observe('customer-7',event);
  db.exec("CREATE TRIGGER stop BEFORE INSERT ON envelope_commit BEGIN SELECT RAISE(ABORT, 'stop'); END");
  assert.equal(gate.execute('calendar',next).code,'STATE_UNAVAILABLE');
  assert.equal(db.prepare('SELECT spent FROM envelope_event').get().spent,0);
  assert.equal(db.prepare('SELECT state FROM envelope_case').get().state,'pending');
  db.exec('DROP TRIGGER stop');
  assert.equal(gate.execute('calendar',next).state,'confirmed');
});

test('standalone runtime handles a different domain, competing writers and restart', t => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(),'workflow-'));
  const file = path.join(folder, 'state.db');
  const db = new DatabaseSync(file);
  const second = new DatabaseSync(file);
  t.after(() => { db.close(); second.close(); fs.rmSync(folder, { recursive: true, force: true }); });
  const release = { id: 'release', initial: 'staged', functions: [{
    action: 'publish', from: 'staged', to: 'live', actor: 'agent',
    requires: { event: 'reviewed', maxAgeMs: 30 },
  }] };
  let now = 10;
  const connect = connection => createRuntime({ db: connection, definition: release, tenantId: 'demo', clock: () => now });
  const runtime = connect(db);
  const parallel = connect(second);
  const call = { ...first, action:'publish', subject:'build-21' };
  runtime.start({ ...ownerCase, subject:call.subject });
  now=25;
  assert.equal(parallel.observe('customer-7',{ ...call, event:'check', kind:'reviewed', occurred:20 }).code,'OBSERVED');
  db.exec('BEGIN IMMEDIATE');
  assert.equal(parallel.execute('assistant',call).code,'STATE_UNAVAILABLE');
  db.exec('ROLLBACK');
  assert.equal(runtime.execute('assistant',call).state,'live');
  assert.equal(connect(second).execute('assistant',call).code,'STALE_VERSION');
});

test('a guarded runtime requires its guard and revision together on restart', t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  const config = { db, definition, tenantId: 'test', clock: () => 10 };
  const guarded = createRuntime({ ...config, guard: () => false, guardRevision: 'v1' });
  assert.equal(guarded.start(ownerCase).decision, 'allow');
  assert.equal(guarded.execute('assistant', first).code, 'POLICY_DENIED');
  assert.throws(() => createRuntime({ ...config, guardRevision: 'v1' }));
  assert.throws(() => createRuntime({ ...config, guard: () => true }));
  assert.throws(() => createRuntime({ ...config, isCurrent: true }));
  assert.equal(createRuntime(config).execute('assistant', first).code, 'POLICY_CHANGED');
});

test('an ignored case or commit insert never reports success or spends the proof', t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  let now = 10;
  const gate = createRuntime({ db, definition, tenantId: 'test', clock: () => now });
  db.exec('CREATE TRIGGER skip BEFORE INSERT ON envelope_case BEGIN SELECT RAISE(IGNORE); END');
  assert.equal(gate.start(ownerCase).code, 'STATE_UNAVAILABLE');
  db.exec('DROP TRIGGER skip');
  assert.equal(gate.start(ownerCase).decision, 'allow');
  assert.equal(gate.execute('assistant', first).decision, 'allow');
  now = 25;
  assert.equal(gate.observe('customer-7', event).code, 'OBSERVED');
  db.exec('CREATE TRIGGER skip BEFORE INSERT ON envelope_commit BEGIN SELECT RAISE(IGNORE); END');
  assert.deepEqual(gate.execute('calendar', next), { decision: 'deny', code: 'STATE_UNAVAILABLE' });
  assert.equal(db.prepare('SELECT spent FROM envelope_event').get().spent, 0);
  assert.equal(db.prepare('SELECT state FROM envelope_case').get().state, 'pending');
  db.exec('DROP TRIGGER skip');
  assert.equal(gate.execute('calendar', next).code, 'COMMITTED');
});

test('proof freshness includes host observation time and the end of a slow guard', t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  let now = 10, advance = 0;
  const config = { db, definition, tenantId: 'test', clock: () => now, guardRevision: 'v1',
    guard() { now += advance; return true; } };
  const gate = createRuntime(config);
  assert.equal(gate.start(ownerCase).decision, 'allow');
  assert.equal(gate.execute('assistant', first).code, 'COMMITTED');
  now = 25;
  assert.equal(gate.observe('customer-7', event).code, 'OBSERVED');
  const reopened = createRuntime(config);
  for (const [start, delta, code] of [[22, 0, 'EVENT_TIME'], [25, -1, 'CLOCK_UNAVAILABLE'],
    [25, 26, 'EVENT_TIME'], [25, 975, 'EXPIRED']]) {
    now = start;
    advance = delta;
    assert.deepEqual(reopened.execute('calendar', next), { decision: 'deny', code });
    assert.equal(db.prepare('SELECT spent FROM envelope_event').get().spent, 0);
    assert.equal(db.prepare('SELECT state FROM envelope_case').get().state, 'pending');
    assert.equal(db.prepare('SELECT count(*) AS n FROM envelope_commit').get().n, 1);
  }
});

test('the host can veto each operation before commit and no staged records survive', t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  let now = 10, answers;
  const config = { db, definition, tenantId: 'test', clock: () => now, isCurrent: () => answers.shift() };
  const gate = createRuntime(config);
  const replacement = createRuntime({ ...config, definition: {
    ...definition, functions: [{ ...definition.functions[0], to: 'held' }],
  } });
  const steps = [
    () => gate.start(ownerCase),
    () => gate.execute('assistant', first),
    () => gate.observe('customer-7', event),
    () => gate.execute('calendar', next),
  ];
  for (const step of steps) {
    for (const response of [[false], [true, false], [true, undefined], [true, Promise.resolve(true)]]) {
      answers = response;
      assert.deepEqual(step(), { decision: 'deny', code: 'POLICY_CHANGED' });
      assert.equal(answers.length, 0);
    }
    answers = [true, true];
    const result = step();
    assert.equal(result.decision, 'allow', result.code);
    if (result.state === 'pending') now = 25;
  }
  assert.equal(db.prepare('SELECT count(*) AS n FROM envelope_commit').get().n, 2);
  answers = [true, false];
  assert.equal(replacement.activate(gate.revision), false);
  assert.equal(db.prepare('SELECT revision FROM envelope_policy').get().revision, gate.revision);
  answers = [true, true];
  assert.equal(replacement.activate(gate.revision), true);
  const unavailable = createRuntime({ ...config, definition: { ...definition, id: 'separate' },
    isCurrent() { throw new Error('host unavailable'); } });
  assert.equal(unavailable.start(ownerCase).code, 'STATE_UNAVAILABLE');
});

test('proof must postdate authorisation even if the previous policy check took time', t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  let now = 10;
  const gate = createRuntime({ db, definition, tenantId: 'test', clock: () => now, guardRevision: 'v1',
    guard() { now = 21; return true; } });
  assert.equal(gate.start(ownerCase).decision, 'allow');
  assert.equal(gate.execute('assistant', first).code, 'COMMITTED');
  assert.equal(db.prepare('SELECT at FROM envelope_commit').get().at, 21);
  now = 25;
  assert.equal(gate.observe('customer-7', event).code, 'EVENT_TIME');
  assert.equal(gate.observe('customer-7', { ...event, occurred: 22 }).code, 'OBSERVED');
});

test('legacy events retain their IDs but need fresh evidence with an observation time', t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  let now = 10;
  const config = { db, definition, tenantId: 'test', clock: () => now };
  const gate = createRuntime(config);
  assert.equal(gate.start(ownerCase).decision, 'allow');
  assert.equal(gate.execute('assistant', first).decision, 'allow');
  now = 25;
  assert.equal(gate.observe('customer-7', event).code, 'OBSERVED');
  db.exec('ALTER TABLE envelope_event DROP COLUMN observed');
  const reopened = createRuntime(config);
  assert.equal(reopened.execute('calendar', next).code, 'EVIDENCE_REQUIRED');
  assert.equal(reopened.observe('customer-7', event).code, 'DUPLICATE_EVENT');
  assert.equal(reopened.observe('customer-7', { ...event, event: 'fresh', occurred: 24 }).code, 'OBSERVED');
  assert.equal(reopened.execute('calendar', next).code, 'COMMITTED');
});

function approvalGroup(operator,items) {
  return operator==='allOf'?{allOf:items}:{anyOf:items};
}
function approvals(operator='allOf') {
  const spec=structuredClone(specification);
  spec.catalogue[1].function.requires={ ...approvalGroup(operator,[
    {event:'security-approved',source:'security'},
    {event:'finance-approved',source:'finance'},
  ]),maxAgeMs:30 };
  return spec;
}
function pendingCase(t,operator) {
  const f=fixture(t,{specification:approvals(operator)});
  assert.equal(f.gate.execute('assistant',first).code,'COMMITTED');
  f.at(20);
  const submit=(source,kind=source,id=source,occurred=20)=>f.gate.observe(source,{
    ...next,event:id,kind:kind+'-approved',occurred
  }).code;
  return {...f,submit,commit:()=>f.gate.execute('calendar',next)};
}
test('all approvals commute and an incomplete set cannot advance the case',t=>{
  for(const [one,two] of [['security','finance'],['finance','security']]){
    const {db,submit,commit}=pendingCase(t,'allOf');
    assert.equal(submit(one,two),'WRONG_EVENT');
    assert.equal(submit('assistant',one),'WRONG_SOURCE');
    assert.equal(submit(one),'OBSERVED');
    assert.equal(submit(one),'DUPLICATE_EVENT');
    assert.equal(commit().code,'EVIDENCE_REQUIRED');
    assert.equal(submit(two),'OBSERVED');
    assert.equal(commit().code,'COMMITTED');
    assert.equal(db.prepare('SELECT sum(spent) AS n FROM envelope_event').get().n,2);
    assert.equal(commit().code,'STALE_VERSION');
  }
});
test('either verifier suffices only for explicit alternatives and expired facts fail closed',t=>{
  for(const source of ['finance','security']){
    const {submit,commit}=pendingCase(t,'anyOf');
    assert.equal(submit(source),'OBSERVED');
    assert.equal(commit().code,'COMMITTED');
  }
  const {submit,commit,at}=pendingCase(t,'allOf');
  assert.equal(submit('security'),'OBSERVED');
  at(51);
  assert.equal(submit('finance','finance','paid',51),'OBSERVED');
  assert.equal(commit().code,'EVENT_TIME');
  assert.equal(submit('security','security','fresh',51),'OBSERVED');
  assert.equal(commit().code,'COMMITTED');
});
test('reviewed catalogue retains approval identities, rejects ambiguous alternatives and simulates each route',()=>{
  const {simulateBundle}=require('../packages/cli/lib/workflow-simulation.cjs');
  const {explainRequirement}=require('../packages/cli/lib/envelope/compiler.js');
  for(const op of ['allOf','anyOf']){
    const spec=approvals(op);
    const need=spec.catalogue[1].function.requires;
    assert.match(explainRequirement(need),/security-approved from security, finance-approved from finance/);
    const report=simulateBundle({specification:spec});
    assert(report.passed);
    assert.equal(report.rows.filter(r=>r.code==='EVIDENCE_REQUIRED').length,op==='allOf'?2:1);
    const items=need.allOf || need.anyOf;
    for (const change of [approvalGroup(op,[]),approvalGroup(op,[items[0],items[0]]),
      {event:'extra'}, {anyOf:items,allOf:items}, approvalGroup(op,[items[0],{event:'other',source:'security'}])]) {
      const bad=structuredClone(spec);
      Object.assign(bad.catalogue[1].function.requires,change);
      assert.throws(()=>describe(bad));
    }
  }
});

test('approval identities bind exact bytes, tenant, policy, action and version to one durable commit',t=>{
  const configured=approvals();
  const {gate,db,at,config}=fixture(t,{specification:configured});
  const exactBytes=Buffer.from('case-42|credit|1200|USD|original');
  const ref=gate.bindOperation('case-42',exactBytes);
  const other=gate.bindOperation(ref.subject,Buffer.from('case-42|credit|1201|USD|original'));
  assert.notEqual(other.request,ref.request);
  assert.notEqual(createAgentGate({...config,tenantId:'other'}).bindOperation(ref.subject,exactBytes).request,ref.request);
  assert.throws(()=>gate.bindOperation('case-42',Buffer.alloc(0)));
  assert.equal(gate.start({...ownerCase,...ref}).decision,'allow');
  assert.equal(gate.execute('assistant',{...first,...ref}).code,'COMMITTED');
  at(20);
  for(const source of ['security','finance']){
    const input={...event,...ref,event:source+'-proof',kind:source+'-approved'};
    assert.equal(gate.observe(source,{...input,...other}).code,'UNKNOWN_CASE');
    assert.equal(gate.observe(source,{...input,action:send}).code,'OUTSIDE_ENVELOPE');
    assert.equal(gate.observe(source,{...input,version:0}).code,'STALE_VERSION');
    assert.equal(gate.observe(source,input).code,'OBSERVED');
  }
  const resumed=createAgentGate(config);
  assert.equal(resumed.execute('calendar',{...next,...other}).code,'UNKNOWN_CASE');
  const committed=resumed.execute('calendar',{...next,...resumed.bindOperation('case-42',exactBytes)});
  assert.equal(committed.code,'COMMITTED');
  assert.deepEqual(committed.evidence.map(p=>p.source),['security','finance']);
  assert.equal(db.prepare('SELECT count(*) AS n FROM envelope_event WHERE commit_id=? AND spent=1').get(committed.id).n,2);
  const changed=createAgentGate({...config,specification:approvals('anyOf')});
  assert.notEqual(changed.bindOperation(ref.subject,exactBytes).request,ref.request);
  assert.equal(changed.execute('calendar',{...next,...ref}).code,'POLICY_CHANGED');
});
