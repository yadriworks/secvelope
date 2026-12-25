// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {spawnSync} = require('node:child_process');
const state = require('../packages/cli/lib/state.cjs');
const {chat} = require('../packages/cli/lib/policy-chat.cjs');
const {manageDraft} = require('../packages/cli/lib/policy-draft.cjs');

async function fixture(t) {
  const project = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope chat ')));
  t.after(() => fs.rmSync(project,{recursive:true, force:true, maxRetries:5}));
  await state.initialize(project,{mode:'enforce',template:'claude-code'});
  const original = await state.loadState(project);
  const asked = [], output = [];
  const rules = new Map([
    ['Read the project',[{op:'read',target:'project'}]],
    ['Edit src/',[{op:'write',target:'src/'}]],
    ['Exclude src/private/',[{op:'deny-write',target:'src/private/'}]],
    ['Only read README.md',[{op:'read',target:'README.md'}]],
  ]);
  const session = (...lines) => chat({project,model:'example',input:async()=>lines.shift(),
    print:line=>output.push(line),propose:async(...args)=>{
      asked.push(args);
      const answer = rules.get(args.at(1));
      if (!answer) throw Object.assign(new Error('private-input'),{code:'POLICY_MODEL_UNCLEAR'});
      return answer;
    }});
  return {project, original, asked, output, session};
}

test('chat sends the latest turn only, retains exclusions, and saves an inactive version requiring full review', async t => {
  const {project,original,asked,output,session} = await fixture(t);
  const draft = await session('Read the project','Edit src/','Exclude src/private/','/show','/save');
  assert.deepEqual(asked,[['example','Read the project'],['example','Edit src/'],['example','Exclude src/private/']]);
  assert.equal(draft.stage,'draft');
  assert.ok(draft.policy.dataAccess.writeDeny.includes('src/private/**'));
  assert.deepEqual(draft.policy.dataAccess.writeAllow,['src/**']);
  assert.match(output.join('\n'),/ALLOW → DENY/);
  assert.equal((await state.loadState(project)).policyDigest,original.policyDigest);
  await assert.rejects(manageDraft(project,'apply'),{code:'POLICY_DRAFT_STAGE'});
});

test('undo restores a verified preview and reset starts a new one',async t=>{
  const {session} = await fixture(t);
  const first = await session('Read the project','Edit src/','/undo','/save');
  assert.ok(first.policy.toolActions.denied.includes('Write'));
  const next = await session('Edit src/','/reset','Only read README.md','/save');
  assert.deepEqual(next.policy.dataAccess.readAllow,['README.md']);
  assert.equal(next.version,first.version+1);
});

test('an unrecognised constraint or read-only change cannot silently save an earlier edit grant',async t=>{
  const {session,project,asked,output} = await fixture(t);
  assert.equal(await session('Edit src/','Make it read-only','/save','/quit'),null);
  assert.equal(await session('Read the project','private-input','/save'),null);
  assert.equal(await session('/apply','/save','/quit'),null);
  assert.equal(asked.length,3);
  assert.doesNotMatch(output.join('\n'),/private-input/);
  assert.match(output.join('\n'),/rejected/);
  assert.equal(fs.existsSync(path.join(project,'.secvelope','workflows')),false);
});

test('model chat refuses scripts and does not use the workflow drafter or accept an output path',async t=>{
  const {project} = await fixture(t);
  const cli=path.resolve(__dirname,'../packages/cli/bin/secvelope.cjs');
  for(const args of [['policy','chat'],['policy','chat','--json'],['policy','chat','--out','policy.json'],
    ['policy','draft','--local-model','example','--out','policy.json']]){
    const result=spawnSync(process.execPath,[cli,...args],{input:'private-input',encoding:'utf8',cwd:project,timeout:15000});
    assert.equal(result.status,1,result.stderr);
    assert.doesNotMatch(result.stdout+result.stderr,/private-input/);
  }
  assert.equal(fs.existsSync(path.join(project,'policy.json')),false);
  const result=spawnSync(process.execPath,[cli,'policy','--help'],{encoding:'utf8',cwd:project});
  assert.match(result.stdout,/policy chat --local-model/);
  assert.match(result.stdout,/ollama pull/);
});

test('guided answers produce one reviewed request, and cancellation sends nothing',async t=>{
  const {session,asked,output,project,original}=await fixture(t);
  await session('/guide','project','/cancel','/quit');
  assert.equal(asked.length,0);
  const lines=['/guide','project','../src/','src/','data/, production/','/show','/save'];
  const draft=await chat({project,model:'example',input:async()=>lines.shift(),print:line=>output.push(line),
    propose:async(model,message)=>{
      asked.push(message);
      return [{op:'read',target:'project'},{op:'write',target:'src/'},{op:'deny-read',target:'secrets'},
        {op:'deny-read',target:'data/'},{op:'deny-read',target:'production/'}];
    }});
  assert.deepEqual(asked,['The agent may read the project, edit only src/, never read secrets, never read data/, never read production/']);
  assert.equal(draft.stage,'draft');
  assert.deepEqual(draft.policy.dataAccess.writeAllow,['src/**']);
  assert.ok(draft.policy.dataAccess.readDeny.includes('data/**'));
  assert.equal((await state.loadState(project)).policyDigest,original.policyDigest);
});

test('a translation error gives specific feedback and leaves the last good preview untouched',async t=>{
  const {project,output}=await fixture(t);
  const lines=['Read the project','Edit src/ if approved','/save','/show','/quit'];
  const model={destination:'test',request:async()=>({rules:[{op:'read',target:'project'}]})};
  await chat({project,model,input:async()=>lines.shift(),print:line=>output.push(line)});
  assert.match(output.join('\n'),/Clause 1.*condition/);
  assert.match(output.join('\n'),/last request was rejected/);
  assert.match(output.join('\n'),/Closed without saving/);
});
