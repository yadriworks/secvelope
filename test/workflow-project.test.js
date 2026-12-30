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
const { replay } = require('../packages/cli/lib/workflow-simulation.cjs');
const { planAgent } = require('../packages/cli/lib/server-sdk.cjs');
const read = name => JSON.parse(fs.readFileSync(path.resolve(__dirname,'../policies/workflows',name+'.json'),'utf8'));
const spec = read('appointments');
const tools = spec.catalogue.map(item=>item.function.action);
const [request,confirm] = tools;
async function setup(t, grants = tools) {
  const project = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'secvelope workflow ')));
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
  fs.appendFileSync(path.join(project,'.secvelope','policy.json'),'\n');
  await assert.rejects(execute('execute','agent',first));
  assert.equal((await workflow.trust(project)).verified,false);
});
test('unavailable history stops the writer before mutating state',async t=>{
  const {project,execute} = await live(t);
  const dir = path.join(project,'.secvelope','workflows','history');
  const keys = path.join(dir,'keys');
  const parked = path.join(dir,'keys-test');
  fs.renameSync(keys,parked);
  try {
    const result = await execute('execute','agent',first);
    assert.equal(result.decision,'deny');
    assert.equal(result.code,'HISTORY_UNVERIFIED');
  } finally { fs.renameSync(parked,keys); }
  assert.equal((await execute('execute','agent',first)).state,'pending');
});
test('restoring an earlier signed history prevents progress even when database acknowledgements survive',async t=>{
  const {project,execute} = await live(t);
  const dir = path.join(project,'.secvelope','workflows','history');
  const saved = path.join(project,'before');
  fs.cpSync(dir,saved,{recursive:true});
  if (process.platform !== 'win32') {
    for (const file of ['', ...fs.readdirSync(dir,{recursive:true})])
      fs.chmodSync(path.join(saved,file),fs.statSync(path.join(dir,file)).mode & 0o777);
  }
  assert.equal((await execute('execute','agent',first)).state,'pending');
  fs.renameSync(dir,path.join(project,'after'));
  fs.renameSync(saved,dir);
  const later = { ...first,version:1,action:confirm,event:'another',kind:'inbound-yes',occurred:Date.now() };
  assert.equal((await execute('observe','customer',later)).code,'HISTORY_UNVERIFIED');
  assert.equal((await execute('execute','writer',{...first,version:1,action:confirm})).code,'HISTORY_UNVERIFIED');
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
test('a missing acknowledgement after signing holds dispatch and prevents subsequent progress',async t=>{
  const { project,execute } = await live(t);
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(path.join(project,'.secvelope','workflows','state.sqlite'));
  try {
    db.exec("CREATE TRIGGER skip_ack BEFORE INSERT ON workflow_signed BEGIN SELECT RAISE(IGNORE); END");
  } finally { db.close(); }
  const result = await execute('execute','agent',first);
  assert.equal(result.code,'RECEIPT_UNAVAILABLE');
  assert.equal(result.decision,'deny');
  assert.ok(result.reconcile);
  const report = await workflow.trust(project);
  assert.equal(report.verified,false);
  assert.equal(report.pendingReceipts,1);
  assert.equal((await execute('execute','writer',{...first,version:1,action:confirm})).code,'HISTORY_UNVERIFIED');
});
test('restoring the application database alone cannot replay a previously signed transition',async t=>{
  const { project,execute } = await live(t);
  const db = path.join(project,'.secvelope','workflows','state.sqlite');
  const backup = path.join(project,'before.db');
  fs.copyFileSync(db,backup);
  assert.equal((await execute('execute','agent',first)).state,'pending');
  fs.copyFileSync(backup,db);
  assert.equal((await workflow.trust(project)).verified,false);
  assert.equal((await execute('execute','agent',first)).code,'HISTORY_UNVERIFIED');
});

const guided = require('../packages/cli/lib/guided/catalogue.cjs');
const { dialogue } = require('../packages/cli/lib/guided/dialogue.cjs');
const { install } = require('../packages/cli/lib/guided/command.cjs');
const { run: runSample } = require('../packages/cli/lib/guided/host.cjs');
const { contract,session,observations } = require('../packages/cli/lib/guided/ledger.cjs');

function sandbox(t) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'refund-example-')));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  return root;
}
async function sample(t, auto=0) {
  const project = sandbox(t);
  const report = guided.review(guided.terms(auto,50000));
  const active = await install(project,report,()=>true);
  const binding = contract(active.digest,1200);
  const launch = async (_,phase)=>({phase,order:phase==='investigate'?'read':'EACCES',directory:'EACCES'});
  return {project,binding,store:session(project,binding),options:{amount:1200,launch,manager:()=>true}};
}

test('guided thresholds are exact and the catalogue cannot grant extras',()=>{
  const policy = guided.terms(5000,50000);
  assert.deepEqual([0,1,5000,5001,50000,50001].map(v=>guided.decide(policy,v)),
    ['deny','eligible-auto','eligible-auto','manager-approved','manager-approved','deny']);
  for (const text of ['50.001','1e3','-1','0.009','10 and 100']) assert.equal(guided.cents(text),null);
  const candidate = guided.specification(policy);
  candidate.catalogue[0].function.action='mcp__support__export';
  assert.throws(()=>guided.decode(candidate),/differs/);
});
test('the local model selects a job only, edits keep other answers and ambiguous changes fail closed',async()=>{
  const answers = ['Protect my agent','It handles refunds','local','inspect','local','local',
    'Refunds above $50 require manager approval','Never refund more than $500',
    'change cap to $100','change cap to $1','/test','101','/save'];
  const lines = [];
  const report = await dialogue({input:()=>answers.shift(),print:s=>lines.push(s),model:'local',
    propose:(_,goal)=>goal==='It handles refunds'});
  assert.deepEqual(guided.decode(report.bundle.specification),guided.terms(5000,10000));
  assert.ok(lines.some(s=>s.includes('Invalid limit')));
  assert.ok(lines.some(s=>s.includes('$101.00 · deny')));
  await assert.rejects(dialogue({input:()=>'/quit',print:()=>{}}),/Nothing was saved/);
});
test('setup cancellation saves nothing and existing projects stay intact',async t=>{
  const project = sandbox(t);
  const review = guided.review(guided.terms(0,50000));
  await install(project,review,()=>false);
  assert.deepEqual(fs.readdirSync(project),[]);
  await assert.rejects(install(project,review,command=>command!=='workflow enforce'),/confirm/);
  assert.equal((await workflow.trust(project)).active,null);
  await assert.rejects(install(project,review,()=>true),/empty/);
});
test('no dispatch before manager proof, wrong case, replay, crash recovery and one ledger record',async t=>{
  const {project,binding,store,options}=await sample(t);
  const {subject,request,digest}=binding;
  await assert.rejects(runSample(project,{...options,amount:1201}),/original/);
  await assert.rejects(runSample(project,{...options,manager:()=>false}),/Manager approval/);
  const row=await store.inspect();
  assert.equal(row.state,'review');
  const approve={subject,request,version:row.version,action:'mcp__support__approve'};
  const perform=input=>workflow.apply(project,'execute','service',input,digest);
  assert.equal((await perform(approve)).code,'EVIDENCE_REQUIRED');
  assert.equal((await perform({...approve,subject:'different'})).code,'UNKNOWN_CASE');
  await assert.rejects(store.deliver(),/execution grant/);
  await assert.rejects(runSample(project,{...options,afterDelivery(){throw new Error('interrupted');}}),/interrupted/);
  const [one,two]=await Promise.all([store.deliver(),store.deliver()]);
  assert.equal(one,two);
  const result=await runSample(project,options);
  assert.equal(result.refunds.length,1);
  assert.equal(result.refunds[0].commit_id,one);
  assert.equal((await perform(approve)).code,'STALE_VERSION');
  assert.equal((await perform({...approve,version:(await store.inspect()).version})).code,'OUTSIDE_ENVELOPE');
  const history=await workflow.trust(project,undefined,observations);
  assert.equal(history.sample.workers.length,3);
  assert.equal(history.executionVerified,false);
  assert.equal(history.verified,true);
});
test('automatic approval respects the threshold and retries do not rerun closed workers',async t=>{
  const {project,options}=await sample(t,1200);
  options.manager=()=>assert.fail('unexpected manager');
  const report=await runSample(project,options);
  assert.equal(report.refunds.length,1);
  assert.ok(report.decisions.some(r=>r.outcome==='WRONG_ACTOR'));
  assert.ok(report.decisions.some(r=>r.outcome==='OUTSIDE_ENVELOPE'));
  assert.deepEqual((await runSample(project,{...options,launch:()=>assert.fail('second launch')})).refunds,report.refunds);
});
test('lost kernel evidence suspends dispatch, including a second caller and restart',async t=>{
  const {project,options}=await sample(t);
  const launch=async()=>{
    await assert.rejects(runSample(project,options),/no exit evidence/);
    throw new Error('worker lost');
  };
  await assert.rejects(runSample(project,{...options,launch}),/worker lost/);
  await assert.rejects(runSample(project,options),/no exit evidence/);
  const report=await workflow.trust(project,undefined,observations);
  assert.deepEqual(report.sample.refunds,[]);
  assert.equal(report.sample.workers[0].report,null);
});

test('interrupted credits reconcile once, with no repeated callback or duplicate after partial restore', async t=>{
  const {project,binding,options}=await sample(t);
  let callbacks=0;
  const afterDelivery=()=>{ callbacks++;throw new Error('lost acknowledgement'); };
  await assert.rejects(runSample(project,{...options,afterDelivery}),/lost acknowledgement/);
  const before=await workflow.trust(project,undefined,observations);
  assert.equal(before.sample.delivery,'confirmed');
  const report=await runSample(project,{...options,afterDelivery});
  assert.deepEqual(report.refunds,before.sample.refunds);
  assert(report.decisions.some(d=>d.outcome==='RECONCILED'));
  assert.equal(callbacks,1);
  await workflow.withActive(project,binding.digest,({db})=>db.exec('UPDATE sample_refund SET cents=99'));
  assert.equal((await workflow.trust(project,undefined,observations)).sample.delivery,'conflict');
  await assert.rejects(runSample(project,options),/reconciliation/);
  await workflow.withActive(project,binding.digest,({db})=>db.exec('DELETE FROM sample_refund'));
  assert.equal((await workflow.trust(project,undefined,observations)).sample.delivery,'missing');
  await assert.rejects(runSample(project,options),/reconciliation/);
  assert.equal(callbacks,1);
});
