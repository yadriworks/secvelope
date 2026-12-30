// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { loadPolicy } = require('@yadriworks/secvelope-core');
const base = () => ({agentId:'parent',mode:'enforce',identity:{role:'reader',environmentScope:['development','test'],authorityLevel:'read-only'},dataAccess:{readAllow:['src/**'],readDeny:['**/.env'],requireExplicitAllow:true},toolActions:{allowed:['Read'],bash:{allow:['cat *'],deny:['rm *']},api:{allow:['GET *'],deny:['DELETE *']},edit:{allowPaths:['src/**'],denyPaths:['secrets/**']}}});
const resolve = child => loadPolicy({extends:'parent',agentId:'child',...child},{resolveParent:()=>base()});
test('INHERIT-1: explicit empty is deny-all, omitted inherits, widening is refused', () => {
  assert.deepEqual(resolve({}).dataAccess.readAllow,['src/**']);
  assert.deepEqual(resolve({dataAccess:{readAllow:[]}}).dataAccess.readAllow,[]);
  assert.throws(()=>resolve({dataAccess:{readAllow:['**']}}),{code:'POLICY_INVALID'});
  assert.throws(()=>resolve({dataAccess:{readAllow:['src/narrow/**']}}),{code:'POLICY_INVALID'});
  assert.deepEqual(resolve({dataAccess:{readAllow:['src/**']}}).dataAccess.readAllow,['src/**']);
  assert.throws(()=>loadPolicy({extends:'parent',dataAccess:{writeAllow:['out/**']}},{resolveParent:()=>base()}),{code:'POLICY_INVALID'});
});
test('INHERIT-2: denies and every supported tool control survive composition', () => {
  const result=resolve({dataAccess:{readDeny:[]},toolActions:{bash:{deny:['sudo *']},api:{deny:[]},edit:{denyPaths:[]}}});
  assert.deepEqual(result.dataAccess.readDeny,['**/.env']);assert.deepEqual(result.toolActions.bash.deny,['rm *','sudo *']);
  assert.deepEqual(result.toolActions.api.allow,['GET *']);assert.deepEqual(result.toolActions.api.deny,['DELETE *']);
  assert.deepEqual(result.toolActions.edit.allowPaths,['src/**']);assert.deepEqual(result.toolActions.edit.denyPaths,['secrets/**']);assert.equal(result.dataAccess.requireExplicitAllow,true);
  for(const section of [{bash:{allow:['*']}},{api:{allow:['*']}},{edit:{allowPaths:['**']}},{allowed:['Bash']}]) assert.throws(()=>resolve({toolActions:section}),{code:'POLICY_INVALID'});
});
test('INHERIT-3: requirements, scopes, modes and security selectors cannot weaken', () => {
  assert.throws(()=>resolve({dataAccess:{requireExplicitAllow:false}}),{code:'POLICY_INVALID'});
  assert.deepEqual(resolve({identity:{environmentScope:['test','production']}}).identity.environmentScope,['test']);
  assert.throws(()=>resolve({identity:{environmentScope:['production']}}),{code:'POLICY_INVALID'});
  assert.equal(resolve({mode:'audit'}).mode,'enforce');assert.equal(resolve({mode:'frozen'}).mode,'frozen');
  assert.equal(resolve({unknownTools:'audit',subprocessPolicy:'audit'}).unknownTools,'deny');
  assert.throws(()=>resolve({identity:{authorityLevel:'standard'}}),{code:'POLICY_INVALID'});
  assert.throws(()=>resolve({identity:{role:'writer'}}),{code:'POLICY_INVALID'});
});
test('INHERIT-4: fragments, missing parents, cycles and depth have explicit refusals', () => {
  assert.throws(()=>loadPolicy({extends:'parent'}),{code:'POLICY_INVALID'});
  for(const parent of [null,[],false,{...base(),typo:true}]) assert.throws(()=>loadPolicy({extends:'parent'},{resolveParent:()=>parent}),{code:'POLICY_INVALID'});
  assert.throws(()=>loadPolicy({extends:'a'},{resolveParent:id=>({extends:id})}),{code:'POLICY_INVALID'});
  assert.throws(()=>loadPolicy({extends:'0'},{resolveParent:id=>({extends:String(Number(id)+1)})}),{code:'POLICY_INVALID'});
  assert.throws(()=>loadPolicy({extends:'parent'},{resolveParent:()=>Promise.resolve(base())}),{code:'POLICY_INVALID'});
});
test('INHERIT-5: parent and child stay untouched and result is deeply frozen', () => {
  const parent=base(),child={extends:'parent',agentId:'child',description:'fixture'};const before=JSON.stringify([parent,child]);const result=loadPolicy(child,{resolveParent:()=>parent});assert.equal(JSON.stringify([parent,child]),before);assert.equal(result.agentId,'child');assert.ok(!Object.hasOwn(result,'extends'));assert.ok(Object.isFrozen(result.toolActions.bash.allow));assert.throws(()=>result.dataAccess.readDeny.push('**'));
});
test('INHERIT-6: five policy levels succeed and six levels refuse', () => {
  const chain = levels => {
    const parents = new Map();
    for(let i=1;i<levels;i++) parents.set(String(i),i===levels-1?base():{extends:String(i+1)});
    return loadPolicy({extends:'1'},{resolveParent:id=>parents.get(id)});
  };
  assert.deepEqual(chain(5).dataAccess.readAllow,['src/**']);
  assert.throws(()=>chain(6),{code:'POLICY_INVALID'});
});
test('INHERIT-7: selectors preserve exact identity and explicit allowance can tighten', () => {
  const parent={...base(),identity:{...base().identity,allowedPersonas:['reader'],dataClassification:'internal'},dataAccess:{...base().dataAccess,requireExplicitAllow:false}};
  const inherit=child=>loadPolicy({extends:'parent',...child},{resolveParent:()=>parent});
  assert.equal(inherit({}).dataAccess.requireExplicitAllow,false);
  assert.equal(inherit({dataAccess:{requireExplicitAllow:true}}).dataAccess.requireExplicitAllow,true);
  assert.deepEqual(inherit({identity:{allowedPersonas:['reader'],dataClassification:'internal'}}).identity,parent.identity);
  for(const identity of [{allowedPersonas:[]},{allowedPersonas:['writer']},{dataClassification:'public'}]) assert.throws(()=>inherit({identity}),{code:'POLICY_INVALID'});
  for(const identity of [{allowedPersonas:['reader']},{dataClassification:'internal'}]) assert.throws(()=>resolve({identity}),{code:'POLICY_INVALID'});
  assert.throws(()=>loadPolicy({extends:'parent',dataAccess:{requireExplicitAllow:false}},{resolveParent:()=>({...base(),dataAccess:{}})}),{code:'POLICY_INVALID'});
});
test('INHERIT-8: dataAccess.agentState keeps, narrows or turns off, and never enables, moves or rebinds a root', () => {
  const setting = {project:'/srv/project',tasks:'/srv/base/claude-501/-srv-project',projects:'/srv/account/.claude/projects/-srv-project',plans:'/srv/account/.claude/plans'};
  const parentWith = agentState => ({...base(),dataAccess:{...base().dataAccess,...(agentState===undefined?{}:{agentState})}});
  const inherit = (parent, child) => loadPolicy({extends:'parent',...(child===undefined?{}:{dataAccess:{agentState:child}})},{resolveParent:()=>parentWith(parent)}).dataAccess.agentState;
  assert.deepEqual(inherit(setting),setting);
  assert.deepEqual(inherit(setting,{}),{project:setting.project,tasks:setting.tasks,projects:setting.projects,plans:setting.plans});
  assert.deepEqual(inherit(setting,{tasks:false}),{project:setting.project,projects:setting.projects,plans:setting.plans});
  assert.deepEqual(inherit(setting,{project:setting.project,plans:setting.plans}),{project:setting.project,tasks:setting.tasks,projects:setting.projects,plans:setting.plans});
  assert.equal(inherit(setting,false),false);
  // Turning every root off is off, not an empty grant.
  assert.equal(inherit(setting,{tasks:false,projects:false,plans:false}),false);
  assert.equal(inherit({project:setting.project,plans:setting.plans},{plans:false}),false);
  // Cannot enable from absent or false, change the project, add a root or move a path.
  for(const parent of [undefined,false]) {
    assert.throws(()=>inherit(parent,setting),{code:'POLICY_INVALID'});
    assert.throws(()=>inherit(parent,{project:setting.project,plans:setting.plans}),{code:'POLICY_INVALID'});
    assert.equal(inherit(parent,{tasks:false}),false);
    assert.equal(inherit(parent,false),false);
  }
  assert.throws(()=>inherit(setting,{project:'/srv/other'}),{code:'POLICY_INVALID'});
  assert.throws(()=>inherit({project:setting.project,plans:setting.plans},{tasks:setting.tasks}),{code:'POLICY_INVALID'});
  assert.throws(()=>inherit({...setting,tasks:false},{tasks:setting.tasks}),{code:'POLICY_INVALID'});
  assert.throws(()=>inherit(setting,{plans:'/srv/account/.claude/plans2'}),{code:'POLICY_INVALID'});
  assert.throws(()=>inherit(setting,{tasks:true}),{code:'POLICY_INVALID'});
  assert.throws(()=>inherit(setting,{extra:'/x'}),{code:'POLICY_INVALID'});
  // Absent in both stays absent.
  assert.equal(Object.hasOwn(resolve({}).dataAccess,'agentState'),false);
});
test('INHERIT-9: content guardrails only keep or tighten, per family; the original form is the strictest and wins', () => {
  const T={provider:'local',injection:'deny',unsafe:'deny',pii:'egress'};
  const inherit=(guard,child)=>loadPolicy({extends:'parent',agentId:'child',...child},{resolveParent:()=>({...base(),contentGuardrails:guard})});
  assert.deepEqual(inherit(T,{}).contentGuardrails,T);
  assert.deepEqual(inherit(T,{contentGuardrails:{provider:'local',injection:'audit',unsafe:'audit',pii:'audit'}}).contentGuardrails,T);
  assert.deepEqual(inherit(T,{contentGuardrails:{provider:'local',injection:'deny',unsafe:'deny',pii:'deny'}}).contentGuardrails,{...T,pii:'deny'});
  // An absent family key in the per-family form denies.
  assert.deepEqual(inherit(T,{contentGuardrails:{provider:'local',injection:'audit',unsafe:'audit'}}).contentGuardrails,{...T,pii:'deny'});
  assert.deepEqual(inherit({provider:'local',pii:'audit'},{contentGuardrails:{provider:'local',pii:'egress',injection:'audit',unsafe:'audit'}}).contentGuardrails,
    {provider:'local',injection:'deny',unsafe:'deny',pii:'egress'});
  // The original form on either side is kept: it is the strictest setting (original detector, every family denies).
  assert.deepEqual(inherit({provider:'local'},{contentGuardrails:T}).contentGuardrails,{provider:'local'});
  assert.deepEqual(inherit(T,{contentGuardrails:{provider:'local'}}).contentGuardrails,{provider:'local'});
  // Adding the guardrail under a parent without one is allowed; omitting it inherits nothing to remove.
  assert.deepEqual(resolve({contentGuardrails:T}).contentGuardrails,T);
  assert.equal(resolve({}).contentGuardrails,undefined);
  for(const guard of [{provider:'local',pii:'allow'},{provider:'remote'},{provider:'local',other:'deny'}]) assert.throws(()=>inherit(T,{contentGuardrails:guard}),{code:'POLICY_INVALID'});
});
