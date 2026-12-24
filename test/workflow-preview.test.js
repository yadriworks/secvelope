// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const state = require('../packages/cli/lib/state.cjs');
const { preview, render } = require('../packages/cli/lib/workflow-preview.cjs');

function setup(t) {
  const project = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope draft workflow ')));
  t.after(() => fs.rmSync(project,{recursive:true,force:true,maxRetries:5}));
  const cli = path.resolve(__dirname,'../packages/cli/bin/secvelope.cjs');
  const run = (...args) => spawnSync(process.execPath,[cli,...args,'--json'],{
    input:'', encoding:'utf8', cwd:project, timeout:30000,
  });
  const json = (...args) => {
    const result = run(...args);
    assert.equal(result.status,0,result.stderr);
    return JSON.parse(result.stdout);
  };
  return {project,run,json};
}

test('installed templates match the reviewed sources and can be previewed with no model or project', async t => {
  const {project,json} = setup(t);
  const dir = path.join(__dirname,'../policies/workflows');
  const bundled = JSON.parse(fs.readFileSync(path.join(__dirname,'../packages/cli/lib/standards/workflows.json')));
  assert.deepEqual(bundled,fs.readdirSync(dir).sort().map(name => JSON.parse(fs.readFileSync(path.join(dir,name)))));
  for (const item of bundled) {
    const report = json('workflow','draft','--template',item.id);
    assert.deepEqual(report.specification,item);
    assert.equal(report.active,false);
    assert.equal(report.ready,false);
    assert.ok(report.policiesByState.every(row => row.default === 'deny'));
    assert.match(report.digest,/^[a-f0-9]{64}$/);
    assert.match(render(report),/STOP/);
  }
  assert.deepEqual(fs.readdirSync(project),[]);
});

test('a saved specification enters normal version review and cannot overwrite files', async t => {
  const {project,json,run} = setup(t);
  const tools = ['mcp__booking__request','mcp__booking__confirm'];
  await state.initialize(project,{mode:'enforce',allowedTools:tools});
  const args = ['workflow','draft','--template','appointments','--out','proposal.json'];
  const report = json(...args);
  assert.equal(report.ready,true);
  assert.equal(report.active,false);
  assert.equal(fs.existsSync(path.join(project,'.secvelope','workflows')),false);
  assert.equal(run(...args).status,1);
  const plan = json('workflow','plan','--policy','proposal.json');
  assert.equal(plan.stage,'draft');
  assert.equal(plan.active,false);
  assert.deepEqual(plan.machine,report.machine);
  assert.equal(plan.version,1);
});

test('workflow draft rejects ambiguous flags and empty or malformed requests before inference', t => {
  const {project,run} = setup(t);
  for (const args of [['workflow','draft'],['workflow','draft','private-detail','--template','coding'],
    ['workflow','draft','--local-model','example'],['workflow','draft','--template','unavailable'],
    ['workflow','draft','--template','coding','--out','../draft.json'],['workflow','confirm','--template','coding'],
    ['policy','draft','private-detail','--local-model','remote-model'],['policy','apply','--local-model','example']]) {
    const r = run(...args);
    assert.equal(r.status,1,JSON.stringify(args));
    assert.doesNotMatch(r.stdout+r.stderr,/private-detail/);
  }
  assert.deepEqual(fs.readdirSync(project),[]);
});

test('the model selects trusted edges, never receives the base policy and cannot alter the independent requirement', async () => {
  const coding = (await preview({template:'coding'})).specification;
  const options = { model:'example',text:'private-detail',choice:coding };
  const result = await preview(options,{
    proposeWorkflow: async (...args) => {
      assert.deepEqual(args,['example','private-detail',[coding]]);
      return {autonomy:'bounded',selections:[1,0]};
    },
  });
  assert.equal(result.source,'owner');
  assert.equal(result.policiesByState.at(1).actions.at(0).actor,'service');
  assert.equal(result.policiesByState.at(1).actions.at(0).requires.event,'independent-tests-passed');
  assert.doesNotMatch(JSON.stringify(result),/private-detail/);
  assert.match(render(result),/independent-tests-passed/);
  await assert.rejects(preview(options,{proposeWorkflow:async()=>({autonomy:'bounded',selections:[0]})}),/path|terminal/);
});

test('novel jobs produce unbound, non-importable state policies, open-ended jobs stop', async () => {
  const options = {model:'example',text:'Request a translation, then accept after an independent review'};
  for (const autonomy of ['unbounded','unclear']) {
    const answer = await preview(options,{proposeWorkflow:async()=>({autonomy,selections:[]})});
    assert.equal(answer.autonomy,autonomy);
    assert.equal(answer.ready,false);
    assert.equal(answer.specification,undefined);
    assert.equal(answer.machine,undefined);
  }
  const design = {id:'translation',initial:'new',functions:[
    {from:'new',to:'pending',actor:'agent',action:'submit',requires:null},
    {from:'pending',to:'accepted',actor:'service',action:'accept',requires:{event:'approved',maxAgeMs:10000}},
  ]};
  const provider = {proposeWorkflow:async()=>({autonomy:'bounded',selections:[]}),proposeDesign:async()=>design};
  const result = await preview(options,provider);
  assert.equal(result.source,'unbound');
  assert.equal(result.ready,false);
  assert.equal(result.specification,undefined);
  assert.deepEqual(result.policiesByState.at(-1),{state:'accepted',default:'deny',actions:[]});
  assert.match(render(result),/Unbound design/);
  design.functions.at(-1).to = 'new';
  await assert.rejects(preview(options,provider),/loop/);
  design.functions.at(-1).requires = null;
  await assert.rejects(preview(options,provider),/evidence/);
});

test('scope checks refuse open goals and vague tasks, and a mismatched domain cannot produce a tool grant', async () => {
  const opts = {model:'example'};
  const open = await preview({...opts,text:'Grow my business with any tools and run forever'}, {});
  assert.equal(open.autonomy,'unbounded');
  const vague = await preview({...opts,text:'Handle bookings'}, {});
  assert.equal(vague.autonomy,'unclear');
  const wrong = await preview({...opts,text:'Submit a translation and publish after review'}, {
    proposeWorkflow:async()=>({autonomy:'bounded',selections:[4,5]}),
    proposeDesign:async()=>({id:'translation',initial:'draft',functions:[
      {action:'submit',actor:'agent',from:'draft',to:'submitted',requires:null},
    ]}),
  });
  assert.equal(wrong.source,'unbound');
  assert.equal(wrong.specification,undefined);
  const choice = (await preview({template:'coding'})).specification;
  choice.features.pop();
  await assert.rejects(preview({...opts,text:'Accept the build',choice},{}),{code:'WORKFLOW_DRAFT_INVALID'});
});
