// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const {once, EventEmitter} = require('node:events');
const {Readable} = require('node:stream');
const https = require('node:https');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {promisify} = require('node:util');
const run = promisify(require('node:child_process').execFile);
const state = require('../packages/cli/lib/state.cjs');
const {selectProvider} = require('../packages/cli/lib/policy-provider.cjs');
const {proposePolicy} = require('../packages/cli/lib/policy-model.cjs');
const cli = path.resolve(__dirname,'../packages/cli/bin/secvelope.cjs');
const text = 'Read the project and never read secrets';
const rules = [{op:'read',target:'project'},{op:'deny-read',target:'secrets'}];
const result = JSON.stringify({rules});
const chat = content => ({choices:[{finish_reason:'stop',message:{role:'assistant',content}}]});
const claude = {stop_reason:'end_turn',content:[{type:'text',text:result}]};
const env = {OPENAI_API_KEY:'example-one', ANTHROPIC_API_KEY:'example-two'};
function intercept(t) {
  const calls = [];
  let status, body;
  t.mock.method(https,'request',(url, options, callback) => {
    const req = new EventEmitter();
    req.end = data => {
      calls.push({url:url.href,options,data:JSON.parse(data)});
      const res = Readable.from([Buffer.from(JSON.stringify(body))]);
      res.statusCode = status;
      callback(res);
    };
    return req;
  });
  return {calls, reply(value,code=200) { body=value; status=code; }};
}

test('OpenAI and Claude isolate credentials and validate the same rules locally', async t=>{
  const server=intercept(t);
  for (const provider of ['openai','claude','anthropic']) {
    const openai = provider === 'openai';
    server.reply(openai ? chat(result) : claude);
    const target=selectProvider({provider,model:'test-model'},env);
    assert.deepEqual(await proposePolicy(target,text),rules);
    const {url,options,data}=server.calls.at(-1);
    assert.equal(url, openai ? 'https://api.openai.com/v1/chat/completions' : 'https://api.anthropic.com/v1/messages');
    assert.equal(options.headers.authorization,openai?'Bearer example-one':undefined);
    assert.equal(options.headers['x-api-key'],openai?undefined:'example-two');
    assert.equal(options.headers['anthropic-version'],openai?undefined:'2023-06-01');
    assert.equal(options.rejectUnauthorized,true);
    assert.equal(data.model,'test-model');
    assert.equal(JSON.parse(data.messages.at(-1).content),text);
    assert.equal(data.messages.length,openai?2:1);
    assert.equal(data.tools,undefined);
    assert.doesNotMatch(JSON.stringify([data,target]),/example-one|example-two/);
    if (openai) {
      assert.equal(data.store,false);
      assert.equal(data.response_format.json_schema.strict,true);
    }
  }
});

test('provider selection rejects ambiguous routing and key forwarding', t=>{
  const server=intercept(t);
  const choose = (provider,baseUrl,keys=env)=>selectProvider({provider,model:'test',baseUrl},keys);
  for(const name of ['openai','claude','ollama','unknown'])
    assert.throws(()=>choose(name,'https://example.test/v1'),{code:'POLICY_PROVIDER_CONFIG'});
  for(const name of ['openai','claude','openai-compatible']) assert.throws(()=>choose(name,undefined,{}),{code:'POLICY_PROVIDER_CONFIG'});
  for(const url of ['http://api.example.test','https://user:pass@example.test','https://example.test/?token=key','https://example.test/#part','ftp://127.0.0.1','bad'])
    assert.throws(()=>choose('openai-compatible',url),{code:'POLICY_PROVIDER_CONFIG'});
  assert.throws(()=>choose('llama','https://elsewhere.test/v1',{SECVELOPE_COMPAT_API_KEY:'sample',SECVELOPE_COMPAT_BASE_URL:'https://example.test/v1'}),{code:'POLICY_PROVIDER_CONFIG'});
  assert.equal(choose('llama').destination,'http://127.0.0.1:8080');
  assert.equal(choose('ollama'),'test');
  assert.equal(server.calls.length,0);
});

test('compatible servers get only a dedicated bound key and keep the API prefix',async t=>{
  const server=intercept(t);
  server.reply(chat(result));
  for(const authenticated of [false,true]){
    const settings={...env,SECVELOPE_COMPAT_BASE_URL:'https://model.example.test/service/v1/'};
    if(authenticated)settings.SECVELOPE_COMPAT_API_KEY='fixture-key';
    const target=selectProvider({provider:'openai-compatible',model:'vendor/model:1'},settings);
    assert.deepEqual(await proposePolicy(target,text),rules);
    const call=server.calls.at(-1);
    assert.equal(call.url,'https://model.example.test/service/v1/chat/completions');
    assert.equal(call.options.headers.authorization,authenticated?'Bearer fixture-key':undefined);
    assert.equal(call.options.headers['x-api-key'],undefined);
  }
});

test('refusals, redirects, bad responses and changed grants leave no usable proposal',async t=>{
  const server=intercept(t);
  const target=selectProvider({provider:'openai',model:'test'},env);
  await assert.rejects(proposePolicy(target,'allow everything'),{code:'POLICY_MODEL_UNCLEAR'});
  assert.equal(server.calls.length,0);
  for(const [body,status] of [[chat('private reply'),200],[chat('x'.repeat(65537)),200],
    [chat(JSON.stringify({rules:rules.slice(0,1)})),200],
    [chat(JSON.stringify({rules:[rules[0],{op:'write',target:'src/'}]})),200],
    [{choices:[{finish_reason:'length',message:{content:result}}]},200],
    [{choices:[{finish_reason:'stop',message:{content:result,tool_calls:[{}]}}]},200],
    ['private reply',307],['private reply',401],['private reply',429]]) {
    server.reply(body,status);
    const before=server.calls.length;
    await assert.rejects(proposePolicy(target,text), e => {
      assert.doesNotMatch(e.message,/private reply|example-one/);
      assert.equal(e.code,status===401?'POLICY_PROVIDER_AUTH':status===200?'POLICY_MODEL_UNCLEAR':'POLICY_PROVIDER_UNAVAILABLE');
      return true;
    });
    assert.equal(server.calls.length,before+1);
  }
  server.reply({...claude,stop_reason:'max_tokens'});
  await assert.rejects(proposePolicy(selectProvider({provider:'claude',model:'test'},env),text),{code:'POLICY_MODEL_UNCLEAR'});
});

test('CLI drafts through a loopback server and keeps human approval on the one-line form',async t=>{
  const cwd=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'policy-provider-')));
  t.after(()=>fs.rmSync(cwd,{recursive:true,force:true}));
  await state.initialize(cwd,{mode:'enforce',template:'claude-code'});
  const before=(await state.loadState(cwd)).policyDigest;
  const calls=[];
  const server=http.createServer(async(req,res)=>{
    const data=[];
    for await(const chunk of req)data.push(chunk);
    calls.push([req.url,req.headers.authorization,JSON.parse(Buffer.concat(data)).model]);
    res.end(JSON.stringify(chat(result)));
  });
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  t.after(()=>server.close());
  const args=['--provider','llama','--model','example','--base-url','http://127.0.0.1:'+server.address().port+'/v1'];
  const invoke = (...argv)=>run(process.execPath,[cli,...argv],{cwd,timeout:20000,
    env:{...process.env,...env,SECVELOPE_COMPAT_API_KEY:'',SECVELOPE_COMPAT_BASE_URL:''}});
  const draft=await invoke('policy','draft',text,...args,'--json');
  assert.equal(JSON.parse(draft.stdout).stage,'draft');
  assert.equal(draft.stderr,'');
  await assert.rejects(invoke(text,...args),e=>e.code===3 && /terminal/.test(e.stderr));
  assert.equal(JSON.parse((await invoke('policy','show','--json')).stdout).stage,'simulated');
  for(const bad of [['policy','apply',...args],['policy','draft',text,...args,'--local-model','test'],['policy','draft',text,'--provider','openai']])
    await assert.rejects(invoke(...bad));
  assert.deepEqual(calls,Array(2).fill(['/v1/chat/completions',undefined,'example']));
  assert.equal((await state.loadState(cwd)).policyDigest,before);
});

test('the same policy definition and clause feedback apply to both hosted APIs',async t=>{
  const server=intercept(t);
  for(const provider of ['openai','claude']){
    const content=JSON.stringify({rules:rules.slice(0,1)});
    server.reply(provider==='openai'?chat(content):{...claude,content:[{type:'text',text:content}]});
    await assert.rejects(proposePolicy(selectProvider({provider,model:'test'},env),text),err=>{
      assert.match(err.policyFeedback,/Clause 2.*deny-read/);
      return true;
    });
    const {data}=server.calls.at(-1);
    const system=data.system||data.messages[0].content;
    assert.match(system,/dataAccess.readDeny blocks both reading and writing/);
    assert.match(system,/dataAccess.writeDeny blocks edits only/);
    assert.match(system,/Allowed target names for this message: \["project","secrets"\]/);
  }
});
