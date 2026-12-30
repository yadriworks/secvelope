// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const Ajv = require('ajv');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { validatePolicy, loadPolicy, glob } = require('@yadriworks/secvelope-core');
const schema = require('@yadriworks/secvelope-core/schema.json');
const editor = new Ajv().compile(schema);
const base = () => ({agentId:'fixture',identity:{role:'reader'},dataAccess:{},toolActions:{}});
function parity(policy, expected) { assert.equal(validatePolicy(policy).valid,expected,JSON.stringify(policy).slice(0,100));assert.equal(editor(policy),expected,JSON.stringify(editor.errors)); }
test('SCHEMA-1: required sections, exact version, enums and default omission', () => {
  parity(base(),true);
  for(const key of ['agentId','identity','dataAccess','toolActions']) parity(Object.fromEntries(Object.entries(base()).filter(([k])=>k!==key)),false);
  for(const version of [1,'1',null,false,'',Infinity]) parity({...base(),schemaVersion:version},false);
  parity({...base(),schemaVersion:'1.0'},true);
  for(const mode of ['frozen','enforce','audit','shadow','dry-run']) parity({...base(),mode},true);
  for(const mode of ['',null,'permit',3]) parity({...base(),mode},false);
  parity({...base(),unknownTools:'allow'},false);parity({...base(),subprocessPolicy:'allow'},false);
  const policy=base(),before=JSON.stringify(policy);assert.deepEqual(validatePolicy(policy),{valid:true,errors:[],warnings:[]});assert.equal(JSON.stringify(policy),before);
  const loaded=loadPolicy(policy);assert.deepEqual(loaded.identity.environmentScope,['development']);assert.equal(loaded.mode,'audit');assert.equal(loaded.dataAccess.requireExplicitAllow,true);assert.equal(loaded.unknownTools,'deny');
});
test('SCHEMA-2: every supported object is closed and correctly typed', () => {
  for(const value of [null,[],true,3,'policy']) parity(value,false);
  parity({...base(),typo:true},false);
  for(const key of ['identity','dataAccess','toolActions']) {
    for(const value of [null,[],false]) parity({...base(),...Object.fromEntries([[key,value]])},false);
    const before=new Map(Object.entries(base())).get(key);parity({...base(),...Object.fromEntries([[key,{...before,typo:true}]])},false);
  }
  for(const key of ['bash','api','edit']) {
    parity({...base(),toolActions:Object.fromEntries([[key,{typo:[]} ]])},false);
    parity({...base(),toolActions:Object.fromEntries([[key,[]]])},false);
  }
  parity({...base(),contentGuardrails:{provider:'local'}},true);
  for(const guard of [{},{provider:'remote'},{provider:'local',allowOverride:true}]) parity({...base(),contentGuardrails:guard},false);
  assert.match(validatePolicy({...base(),unsupportedAI:{allowOverride:true}}).errors.join(' '),/unknown field in schema/);
  assert.match(validatePolicy({...base(),extends:'parent'}).errors.join(' '),/unresolved inheritance/);
});
test('SCHEMA-2B: contentGuardrails takes optional per-family actions from a fixed list, never a pattern', () => {
  for(const guard of [{provider:'local',injection:'deny'},{provider:'local',unsafe:'audit'},{provider:'local',pii:'egress'},{provider:'local',pii:'deny'},{provider:'local',pii:'audit'},
    {provider:'local',injection:'deny',unsafe:'deny',pii:'egress'},{provider:'local',injection:'audit',unsafe:'audit',pii:'audit'}]) parity({...base(),contentGuardrails:guard},true);
  for(const guard of [{injection:'deny'},{provider:'local',injection:'egress'},{provider:'local',unsafe:'egress'},{provider:'local',pii:'allow'},{provider:'local',pii:'off'},
    {provider:'local',pii:true},{provider:'local',pii:['deny']},{provider:'local',pii:{patterns:['x']}},{provider:'local',injection:null},{provider:'local',secrets:'deny'},
    {provider:'local',pii:'DENY'},{provider:'remote',pii:'deny'}]) parity({...base(),contentGuardrails:guard},false);
  // Loading fills in no family: a policy keeps its own form ({provider:'local'} alone is the original, deny-everything form).
  assert.deepEqual(loadPolicy({...base(),contentGuardrails:{provider:'local'}}).contentGuardrails,{provider:'local'});
  assert.deepEqual(loadPolicy({...base(),contentGuardrails:{provider:'local',pii:'egress'}}).contentGuardrails,{provider:'local',pii:'egress'});
  // The editor schema and the admission rules agree on the closed object.
  assert.deepEqual(schema.properties.contentGuardrails.properties,{provider:{const:'local'},injection:{enum:['deny','audit']},unsafe:{enum:['deny','audit']},pii:{enum:['deny','egress','audit']}});
  assert.equal(schema.properties.contentGuardrails.additionalProperties,false);
});
test('SCHEMA-3: identity values and explicit empty scopes reject', () => {
  for(const scope of [[],null,'development',[3],['']]) parity({...base(),identity:{role:'reader',environmentScope:scope}},false);
  for(const authority of ['read-only','monitor-only','advisory-only','analyst','deploy-uat-only','standard']) parity({...base(),identity:{role:'reader',authorityLevel:authority}},true);
  parity({...base(),identity:{role:'reader',authorityLevel:'operator'}},false);
  parity({...base(),identity:{role:'reader',allowedPersonas:['fixture'],dataClassification:'internal'}},true);
  parity({...base(),identity:{role:'reader',allowedPersonas:'fixture'}},false);
  parity({...base(),identity:{role:'reader',dataClassification:[]}},false);
});
test('SCHEMA-3B: dataAccess.allowCreate accepts only booleans and defaults to false', () => {
  parity({...base(),dataAccess:{allowCreate:true}},true);
  parity({...base(),dataAccess:{allowCreate:false}},true);
  for(const value of ['true','1',1,0,null,[],{}]) parity({...base(),dataAccess:{allowCreate:value}},false);
  assert.equal(loadPolicy(base()).dataAccess.allowCreate,false);
  assert.equal(loadPolicy({...base(),dataAccess:{allowCreate:true}}).dataAccess.allowCreate,true);
  assert.equal(loadPolicy({...base(),dataAccess:{allowCreate:false}}).dataAccess.allowCreate,false);
});
test('SCHEMA-4: exact UTF-16 limits agree with an unmodified standard editor validator', () => {
  for(const pattern of ['x'.repeat(201),'x'.repeat(2048),'😀'.repeat(1024),'x'.repeat(2046)+'😀','😀'+'x'.repeat(2046)]) parity({...base(),dataAccess:{readDeny:[pattern]}},true);
  for(const pattern of ['', '\0','\ud800','\udc00','x'.repeat(2049),'😀'.repeat(1025),'x'.repeat(2047)+'😀','😀'+'x'.repeat(2047)]) parity({...base(),dataAccess:{readDeny:[pattern]}},false);
  for(let astral=0;astral<=1025;astral++) {
    const bmp=Math.max(0,2048-2*astral);
    for(const extra of [-1,0,1]) {
      const left='a'.repeat(Math.max(0,bmp+extra)),right='😀'.repeat(astral);
      for(const pattern of [left+right,right+left]) parity({...base(),dataAccess:{readDeny:[pattern]}},pattern.length>0&&pattern.length<=2048);
    }
  }
  parity({...base(),dataAccess:{readDeny:Array(1)}},false);
});
test('SCHEMA-5: every shipped template validates in runtime and editor', () => {
  const folder=path.resolve(__dirname,'../../policies/templates');const files=fs.readdirSync(folder).filter(name=>name.endsWith('.json'));assert.equal(files.length,3);
  const examples=new Map([['starter.json',['src/example.js','src/result.js']],['coding-agent.json',['test/example.test.js','src/result.js']],['data-pipeline.json',['input/example.json','output/result.json']]]);
  for(const file of files) {
    const value=JSON.parse(fs.readFileSync(path.join(folder,file),'utf8'));parity(value,true);assert.equal(validatePolicy(loadPolicy(value)).valid,true);
    assert.deepEqual(value.contentGuardrails,{provider:'local',injection:'deny',unsafe:'deny',pii:'egress'},file);
    const pair=examples.get(file);assert.ok(pair);
    assert.notEqual(glob.matchAny(pair.at(0),value.dataAccess.readAllow),null);
    assert.notEqual(glob.matchAny(pair.at(1),value.dataAccess.writeAllow),null);
    for(const outside of ['/outside/file','../outside/file']) {
      assert.equal(glob.matchAny(outside,value.dataAccess.readAllow),null);
      assert.equal(glob.matchAny(outside,value.dataAccess.writeAllow),null);
    }
    for(const secret of ['.env','.env.local','src/credentials.json','src/secrets.txt']) {
      assert.notEqual(glob.matchAny(secret,value.dataAccess.readDeny),null);
      assert.notEqual(glob.matchAny(secret,value.dataAccess.writeDeny),null);
    }
    for(const command of ['rm -rf .','sudo sh','chmod 777 .','chown root .']) assert.notEqual(glob.matchAny(command,value.toolActions.bash.deny,{commandMode:true}),null);
    assert.equal(value.mode,'audit');assert.equal(value.unknownTools,'deny');assert.equal(value.subprocessPolicy,'deny');
  }
});
test('SCHEMA-6: exported editor customization cannot change runtime admission', () => {
  // Each order gets a fresh module cache: poisoning before the core import is
  // distinct from modifying a schema object after validation has initialized.
  for(const first of [true,false]) {
    const script="const assert=require('node:assert/strict');"+(first?"const core=require('@yadriworks/secvelope-core');":"")+
      "const editor=require('@yadriworks/secvelope-core/schema.json'); editor.properties.unrecognizedControl={type:'boolean'}; editor.properties.identity.required=[];"+
      (first?"":"const core=require('@yadriworks/secvelope-core');")+
      "const policy={agentId:'fixture',identity:{role:'reader'},dataAccess:{},toolActions:{},unrecognizedControl:true}; assert.equal(core.validatePolicy(policy).valid,false); assert.throws(()=>core.loadPolicy(policy),{code:'POLICY_INVALID'}); assert.equal(core.validatePolicy({agentId:'fixture',identity:{},dataAccess:{},toolActions:{}}).valid,false);";
    execFileSync(process.execPath,['-e',script],{cwd:process.cwd(),timeout:3000});
  }
});
test('SCHEMA-NEW28: an unknown field is named plainly, never as an upsell, and a near miss gets a suggestion', () => {
  const unknown = validatePolicy({...base(),unsupportedAI:{allowOverride:true}}).errors.join(' ');
  assert.match(unknown, /unknown field in schema/);
  assert.doesNotMatch(unknown, /commercial/);
  assert.match(validatePolicy({...base(),dataAcess:{}}).errors.join(' '), /did you mean "dataAccess"\?/);
  const value = validatePolicy({...base(),schemaVersion:'9.9'}).errors.join(' ');
  assert.match(value, /unsupported value; expected "1\.0"/);
  assert.doesNotMatch(value, /commercial/);
});
test('SCHEMA-NEW28: no user-facing message in the packages steers a free user to a commercial edition', () => {
  const walk = dir => fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    if (entry.name === 'node_modules') return [];
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? walk(full) : /\.(?:js|cjs)$/.test(entry.name) ? [full] : [];
  });
  const offenders = walk(path.join(__dirname, '../../packages')).filter(file => /commercial edition|commercial policy authority/i.test(fs.readFileSync(file, 'utf8')));
  assert.deepEqual(offenders, []);
});
test('SCHEMA-7: dataAccess.agentState is false or a closed project-bound object with one enabled absolute root', () => {
  const agent = agentState => ({...base(),dataAccess:{agentState}});
  const setting = {project:'/srv/project',tasks:'/srv/base/claude-501/-srv-project',projects:'/srv/account/.claude/projects/-srv-project',plans:'/srv/account/.claude/plans'};
  parity(agent(false),true);parity(agent(setting),true);
  for(const name of ['tasks','projects','plans']) parity(agent({project:setting.project,...Object.fromEntries([[name,new Map(Object.entries(setting)).get(name)]])}),true);
  parity(agent({...setting,tasks:false,projects:false}),true);
  for(const value of [true,null,'on',0,[],{},{project:'/srv/project'},{...setting,tasks:false,projects:false,plans:false},{tasks:setting.tasks},{...setting,extra:'/x'}]) parity(agent(value),false);
  for(const bad of ['relative/path','/','/srv/','//srv','/srv//x','/srv/./x','/srv/../x','/srv/$HOME','/srv/${HOME}','/srv/<project>','/srv/*','/srv/x?','/srv/[x]','/srv/~','/srv/x\\y','/srv/%41','/srv/\u0007','/srv/\ud800',true,1,['/srv/x'],null])
    for(const name of ['project','tasks','plans']) parity(agent({...setting,...Object.fromEntries([[name,bad]])}),false);
  for(const good of ['/srv/.hidden/x','/srv/x..y/z','/srv/😀/x','/srv/a b/c']) parity(agent({...setting,tasks:good}),true);
  // A fragment may disable single roots without repeating the project; a complete policy may not.
  const {validateFragment}=require('../../packages/core/src/policy/schema.js');
  assert.equal(validateFragment({dataAccess:{agentState:{tasks:false}}}).valid,true);
  assert.equal(validateFragment({dataAccess:{agentState:{tasks:'relative'}}}).valid,false);
  assert.equal(validatePolicy(agent({tasks:false})).valid,false);
  // Absent stays absent after loading; false stays false.
  assert.equal(Object.hasOwn(loadPolicy(base()).dataAccess,'agentState'),false);
  assert.equal(loadPolicy(agent(false)).dataAccess.agentState,false);
  assert.deepEqual(loadPolicy(agent(setting)).dataAccess.agentState,setting);
});
