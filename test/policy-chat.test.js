// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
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

const {design, choose, localModels} = require('../packages/cli/lib/policy-designer.cjs');
const noConnection = () => assert.fail('Unexpected provider access.');
function ui(lines, extra = {}) {
  const output = [];
  return { output, input:async()=>lines.shift(), print:line=>output.push(line),
    provider:noConnection, discover:noConnection, ...extra };
}

test('designer handles three offline checkout turns, inactive save and pending cancellation',async t=>{
  const {project,original}=await fixture(t);
  const io=ui(['2','Read the project, edit only src/, and never read secrets.',
    'Never read customer-data/ and never read production/.',
    'Never edit src/generated/, never edit src/auth/, and never edit src/billing/.','/show','/save']);
  const draft=await design({project,...io});
  assert.equal(draft.stage,'draft');
  assert.equal(io.output.filter(line=>line.includes('Any changes?')).length,3);
  assert.ok(io.output.join(' ').includes(original.policyDigest));
  assert.equal(io.output.join(' ').includes('local Ollama'),false);
  await manageDraft(project,'audit');
  const result=await manageDraft(project,'simulate');
  assert.equal(result.passed,true);
  assert.equal(result.rows.length,10);
  assert.equal(result.rows.filter(r=>r.actual==='deny').length,8);
  const cancel=ui(['']);
  assert.equal(await design({project,...cancel}),null);
  assert.match(cancel.output.join(' '),/Inactive draft v1 · simulated/);
  assert.equal((await manageDraft(project,'show')).digest,draft.digest);
  assert.equal((await state.loadState(project)).policyDigest,original.policyDigest);
});

test('designer requires a choice and makes no implicit fallback on unavailable local models',async()=>{
  for(const answer of ['',undefined,'/quit']) assert.equal(await choose(ui([answer])),null);
  const io=ui(['1','2'],{discover:async()=>[]});
  assert.equal((await choose(io)).model,null);
  assert.match(io.output.join(' '),/ollama list/);
  assert.deepEqual(await choose(ui(['1','1'],{discover:async()=>['qwen3:1.7b']})),{model:'qwen3:1.7b'});
});

test('hosted choices name the destination and require consent before translation',async t=>{
  const {project,original}=await fixture(t);
  for(const [key,kind] of [['3','openai'],['4','claude'],['5','openai-compatible'],['6','llama']]){
    let requests=0;
    const provider=opts=>{
      assert.equal(opts.provider,kind);
      return {destination:'https://example.invalid',request:()=>{requests++;return {rules:[{op:'read',target:'project'}]};}};
    };
    const base=[key,'model',...(key==='5'?['https://example.invalid/v1']:[])];
    const cancelled=ui([...base,'yes','Read the project'],{provider});
    assert.equal(await design({project,...cancelled}),null);
    assert.match(cancelled.output.join(' '),/example.invalid.*Charges may apply/);
    assert.equal(requests,0);
    await design({project,...ui([...base,'connect','Read the project','/quit'],{provider})});
    assert.equal(requests,1);
  }
  assert.equal((await state.loadState(project)).policyDigest,original.policyDigest);
});

test('discovery is loopback only, bounded, ignores remote aliases and does not follow redirects',async t=>{
  const http=require('node:http');
  let hits=0;
  const server=http.createServer((req,res)=>{
    hits++;
    assert.equal(req.url,'/api/tags');
    assert.equal(req.headers.authorization,undefined);
    if(hits===1) return res.end(JSON.stringify({models:[
      {name:'qwen3:1.7b'},{name:'unsafe\u001b'},{name:'remote-test'},
      {name:'model',remote_host:'other'},{name:'qwen3:1.7b'},{name:'llama3.2:3b'}]}));
    if(hits===2) return res.writeHead(302,{Location:'/next'}).end();
    if(hits===3) return res.end('x'.repeat(300000));
    res.end('bad json');
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(()=>server.close());
  const port=server.address().port;
  assert.deepEqual(await localModels(port),['qwen3:1.7b','llama3.2:3b']);
  for(let i=0;i<3;i++)assert.deepEqual(await localModels(port),[]);
  assert.equal(hits,4);
});

test('designer stops if the accepted policy changed outside the project review flow',async t=>{
  const {project}=await fixture(t);
  fs.appendFileSync(path.join(project,'.secvelope','policy.json'),' ');
  await assert.rejects(design({project,...ui(['1'])}),{code:'POLICY_CHANGED_OUTSIDE_SECVELOPE'});
});

test('a pipe cannot drive the interactive policy designer or create a draft',async t=>{
  const {project,original}=await fixture(t);
  const cli=path.resolve(__dirname,'../packages/cli/bin/secvelope.cjs');
  const result=spawnSync(process.execPath,[cli,'policy'],{
    cwd:project,encoding:'utf8',input:'2\nEdit src/\n/save\n',timeout:15000});
  assert.equal(result.status,1);
  assert.doesNotMatch(result.stdout,/Choose a translator/);
  assert.equal((await state.loadState(project)).policyDigest,original.policyDigest);
  await assert.rejects(manageDraft(project,'show'),{code:'POLICY_DRAFT_MISSING'});
});

test('designer preserves a stale draft and refuses to rebase it on a changed active policy',async t=>{
  const {project}=await fixture(t);
  await manageDraft(project,'draft','Read the project');
  const initial=await manageDraft(project,'show');
  const before=fs.readFileSync(path.join(project,'.secvelope','policy.json'));
  await state.setMode(project,'audit');
  await assert.rejects(design({project,...ui(['2'])}),{code:'SECVELOPE_STATE_CONFLICT'});
  await state.setMode(project,'enforce');
  assert.deepEqual(fs.readFileSync(path.join(project,'.secvelope','policy.json')),before);
  assert.equal((await manageDraft(project,'show')).digest,initial.digest);
});

test('a later accepted rule and /show cannot hide a missing exclusion',async t=>{
  const {project,session,output}=await fixture(t);
  const missed='Keep Claude out of customer-data/ and never let the agent read files under production/.';
  assert.equal(await session('Read the project',missed,'Edit src/','/show','/save','/quit'),null);
  assert.match(output.join(' '),/Saving is paused/);
  assert.equal(fs.existsSync(path.join(project,'.secvelope','workflows')),false);
  const draft=await session('Read the project',missed,'Edit src/','/offline','/save');
  assert.deepEqual(draft.policy.dataAccess.writeAllow,['src/**']);
  for(const dir of ['customer-data','production'])assert.ok(draft.policy.dataAccess.readDeny.includes(dir+'/**'));
});
test('invalid instructions need explicit removal and cannot grant offline privileges',async t=>{
  const {session,output}=await fixture(t);
  assert.equal(await session('Read the project','unknown condition','/offline','/show','/save','/quit'),null);
  assert.equal((await session('Read the project','unknown condition','/discard','/save')).stage,'draft');
  assert.match(output.join(' '),/Dropped one rejected instruction/);
  assert.doesNotMatch(output.join(' '),/unknown condition/);
});

test('a bare protection goal starts a local job interview without becoming a grant',async t=>{
  const {project,original,asked,output,session}=await fixture(t);
  const goal='I want to protect my agent and avoid any wrongful actions.';
  assert.equal(await session(goal,'code','project','/cancel','/quit'),null);
  assert.match(output.join(' '),/What job.*What can the agent read/);
  assert.equal(await session('/start','refund'),null);
  assert.match(output.join(' '),/workflow guide/);
  assert.deepEqual(asked,[]);
  assert.equal((await state.loadState(project)).policyDigest,original.policyDigest);
  const lines=[goal,'code','project','src/','customer-data/, production/','/save'];
  const saved=await chat({project,model:null,propose:require('../packages/cli/lib/policy-model.cjs').localRules,input:async()=>lines.shift(),print:()=>{}});
  assert.equal(saved.stage,'draft');
  assert.deepEqual(saved.policy.dataAccess.writeAllow,['src/**']);
  for(const name of ['customer-data','production']) assert(saved.policy.dataAccess.readDeny.includes(name+'/**'));
  assert.equal((await state.loadState(project)).policyDigest,original.policyDigest);
});
test('an opening with extra conditions is never stripped down to a broad grant',async t=>{
  const {session,asked,output}=await fixture(t);
  const message='Protect my agent and never access payroll/';
  assert.equal(await session(message,'/start','/quit'),null);
  assert.equal(asked[0][1],message);
  assert.doesNotMatch(output.join(' '),/What job should/);
});

test('owner test handoff refuses the whole mixed turn and preserves the approved policy', async t => {
  const {session,asked,output,project,original} = await fixture(t);
  const draft = await session('Read the project','Edit src/','Allow npm test and edit any file','/save','/discard','/show','/save');
  assert.equal(draft.stage,'draft');
  assert.equal(asked.length,2);
  const text = output.join('\n');
  assert.match(text,/secvelope run -- npm test/);
  assert.match(text,/Stop if confinement is unavailable/);
  assert.match(text,/independent workflow evidence/);
  assert.match(text,/Saving is paused/);
  assert.equal((await state.loadState(project)).policyDigest,original.policyDigest);
});
