// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const state = require('../packages/cli/lib/state.cjs');
const workflow = require('../packages/cli/lib/workflow.cjs');
const { replay } = require('../packages/cli/lib/workflow-simulation.cjs');
const { planAgent } = require('../packages/cli/lib/server-sdk.cjs');
const read = name => JSON.parse(fs.readFileSync(path.resolve(__dirname,'../policies/workflows',name+'.json'),'utf8'));
const spec = read('appointments');
const tools = spec.catalogue.map(item=>item.function.action);
const [request,confirm] = tools;
async function setup(t, grants = tools) {
  const project = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'ringwall workflow ')));
  t.after(()=>fs.rmSync(project,{recursive:true,force:true}));
  await state.initialize(project,{mode:'enforce',allowedTools:grants});
  const manage = (op, data, consent) => workflow.manage(project,op,data,consent);
  return { project, manage };
}
test('the default project does not acquire grants from a workflow template', async t => {
  const { project, manage } = await setup(t,[]);
  const before = await state.loadState(project);
  await assert.rejects(manage('plan',spec),{code:'OUTSIDE_CEILING'});
  assert.equal((await state.loadState(project)).policyDigest,before.policyDigest);
  await assert.rejects(workflow.apply(project,'execute','agent',{}));
});
test('all five templates generate constrained policies and pass with reviewed grants', async t => {
  const { project } = await setup(t);
  const base = (await state.loadState(project)).policy;
  for (const name of ['appointments','coding','voice','support','data-pipeline']) {
    const specification = read(name);
    const policy = structuredClone(base);
    policy.toolActions.allowed.push(...specification.catalogue.map(item => item.function.action));
    const plan = planAgent({specification,ceilings:{agent:policy,service:policy}});
    assert.equal(replay(plan,project).passed,true);
    assert.equal(plan.machine.envelopes.length,3);
  }
});
test('candidate versions are repeatable, require review and cannot skip a stage', async t => {
  const {manage} = await setup(t);
  const draft = await manage('plan',spec);
  assert.deepEqual(await manage('plan',spec),draft);
  assert.equal(draft.stage,'draft');
  for(const op of ['audit','simulate','enforce','confirm']) await assert.rejects(manage(op));
  await assert.rejects(manage('confirm',undefined,()=>false));
  await manage('confirm',undefined,text=>text.includes(draft.digest));
  const changed = structuredClone(spec);
  changed.catalogue[1].function.requires.maxAgeMs = 1;
  const next = await manage('plan',changed);
  assert.notEqual(next.digest,draft.digest);
  assert.equal(next.version,2);
  assert.equal(next.stage,'draft');
  await assert.rejects(manage('audit'));
});
async function reviewed(t) {
  const { manage,project } = await setup(t);
  await manage('plan',spec);
  await manage('confirm',undefined,()=>true);
  return { manage,project };
}
test('a failed second audit invalidates the first, a successful run is signed and cannot activate itself',async t=>{
  const {manage,project} = await reviewed(t);
  const audit = await manage('audit');
  assert.equal(audit.passed,true);
  assert.equal(audit.stage,'audited');
  const wrong = await manage('audit',[{ action:confirm, actor:'agent', expect:'allow' }]);
  assert.equal(wrong.passed,false);
  await assert.rejects(manage('simulate'));
  assert.equal((await manage('audit',[{action:request,actor:'agent',expect:'allow'}])).passed,true);
  const report = await manage('simulate');
  assert.equal(report.stage,'tested');
  await assert.rejects(manage('enforce',undefined,()=>false));
  await assert.rejects(workflow.apply(project,'execute','agent',{}));
  const checked = await workflow.trust(project);
  assert.equal(checked.verified,true);
  assert.equal(checked.active,null);
  assert.ok(checked.stats.audit > 0 && checked.stats.wouldBlock > 0);
  assert.equal(checked.stats.allowed,0);
});
async function live(t) {
  const data = await reviewed(t);
  await data.manage('audit');
  await data.manage('simulate');
  const report = await data.manage('enforce',undefined,()=>true);
  assert.equal(report.active,true);
  const execute = (op,person,input) => workflow.apply(data.project,op,person,input);
  await execute('start',null,{ subject:'case', request:'attempt', agent:'agent', service:'writer', source:'customer', expires:Date.now()+60000 });
  return { ...data,execute };
}
const first = {subject:'case',request:'attempt',version:0,action:request};
test('a reviewed project rejects self-confirmation, commits once and verifies scoped receipts',async t=>{
  const {project,execute,manage} = await live(t);
  assert.equal((await execute('execute','agent',first)).state,'pending');
  const second = {...first,version:1,action:confirm};
  assert.equal((await execute('execute','agent',second)).code,'WRONG_ACTOR');
  assert.equal((await execute('execute','writer',second)).code,'EVIDENCE_REQUIRED');
  const proof = {...second,event:'message-7',kind:'inbound-yes',occurred:Date.now()};
  assert.equal((await execute('observe','customer',proof)).code,'OBSERVED');
  assert.equal((await execute('execute','writer',second)).state,'confirmed');
  assert.equal((await execute('execute','writer',second)).code,'STALE_VERSION');
  const edited = structuredClone(spec);
  edited.catalogue[1].function.requires.maxAgeMs = 30000;
  assert.equal((await manage('plan',edited)).active,false);
  const report = await workflow.trust(project);
  assert.equal(report.verified,true);
  assert.equal(report.active.version,1);
  assert.equal(report.stats.allowed,2);
  assert.equal(report.stats.blocked,3);
  assert.equal(report.executionVerified,false);
  assert.equal((await workflow.trust(project,report.cut)).verified,true);
  const changed = {...report.cut, tip:{...report.cut.tip, hash:'0'.repeat(64)}};
  assert.equal((await workflow.trust(project,changed)).verified,false);
  fs.appendFileSync(path.join(project,'.ringwall','policy.json'),'\n');
  await assert.rejects(execute('execute','agent',first));
  assert.equal((await workflow.trust(project)).verified,false);
});
test('a lost signature withholds dispatch and Trust View flags the unmatched local commit',async t=>{
  const {project,execute} = await live(t);
  const dir = path.join(project,'.ringwall','workflows','history');
  const keys = path.join(dir,'keys');
  const parked = path.join(dir,'keys-test');
  fs.renameSync(keys,parked);
  try {
    const result = await execute('execute','agent',first);
    assert.equal(result.decision,'deny');
    assert.equal(result.code,'RECEIPT_UNAVAILABLE');
    assert.ok(result.reconcile);
  } finally { fs.renameSync(parked,keys); }
  const later = { ...first,version:1,action:confirm,event:'another',kind:'inbound-yes',occurred:Date.now() };
  assert.equal((await execute('observe','customer',later)).decision,'deny');
  const report = await workflow.trust(project);
  assert.equal(report.verified,false);
  assert.equal(report.pendingReceipts,1);
  assert.equal(report.stats,undefined);
});
test('an incomplete trace and a conditional approval cannot turn missing arguments into permission',async t=>{
  const {manage,project} = await reviewed(t);
  for(const step of [{actor:'source',action:confirm,expect:'deny'},
    {actor:'agent',action:request,expect:'allow',override:true}]) {
    await assert.rejects(manage('audit',[step]));
    assert.equal((await manage('show')).stage,'reviewed');
  }
  const policy = structuredClone((await state.loadState(project)).policy);
  policy.toolActions.argumentRules = [{tool:request,argument:'amount',action:'approval-required',maxAmount:10}];
  const plan = planAgent({specification:spec,ceilings:{agent:policy,service:policy}});
  assert.throws(()=>replay(plan,project),{code:'WORKFLOW_ARGUMENTS_REQUIRED'});
});
