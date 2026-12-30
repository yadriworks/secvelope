// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { loadPolicy } = require('@yadriworks/secvelope-core');
const base=()=>({agentId:'fixture',identity:{role:'reader'},dataAccess:{},toolActions:{}});
function fixture(t) { const root=fs.mkdtempSync(path.join(os.tmpdir(),'policy-load-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));return root; }
test('LOAD-1: contained file and explicit object normalize identically',t=>{
  const root=fixture(t),input=base();fs.writeFileSync(path.join(root,'policy.json'),JSON.stringify(input));assert.deepEqual(loadPolicy('policy.json',{root}),loadPolicy(input));
  fs.symlinkSync('policy.json',path.join(root,'inside.json'));assert.deepEqual(loadPolicy('inside.json',{root}),loadPolicy(input));
});
test('LOAD-2: missing root, malformed JSON, bad bytes and oversized files never default',t=>{
  const root=fixture(t);fs.writeFileSync(path.join(root,'bad.json'),'{');fs.writeFileSync(path.join(root,'bad-utf8.json'),Buffer.from([255]));fs.writeFileSync(path.join(root,'large.json'),' '.repeat(1048577));
  for(const name of ['bad.json','bad-utf8.json','large.json','absent.json','.']) assert.throws(()=>loadPolicy(name,{root}),{code:'POLICY_LOAD_FAILED'});
  assert.throws(()=>loadPolicy('bad.json'),{code:'POLICY_LOAD_FAILED'});
  assert.throws(()=>loadPolicy('bad.json',{root:'.'}),{code:'POLICY_LOAD_FAILED'});
  fs.writeFileSync(path.join(root,'invalid.json'),'{}');assert.throws(()=>loadPolicy('invalid.json',{root}),{code:'POLICY_INVALID'});
});
test('LOAD-3: outside paths and symlink escapes are refused',t=>{
  const root=fixture(t),outside=fixture(t);fs.writeFileSync(path.join(outside,'policy.json'),JSON.stringify(base()));fs.symlinkSync(outside,path.join(root,'escape'));
  assert.throws(()=>loadPolicy(path.join(outside,'policy.json'),{root}),{code:'POLICY_LOAD_FAILED'});
  assert.throws(()=>loadPolicy('escape/policy.json',{root}),{code:'POLICY_LOAD_FAILED'});
});
test('LOAD-4: resolver is explicit, failures have stable codes and callers retain ownership',()=>{
  const child={extends:'parent',agentId:'child'};const original=JSON.stringify(child);
  const value=loadPolicy(child,{resolveParent:id=>{assert.equal(id,'parent');return base();}});assert.equal(value.agentId,'child');assert.equal(JSON.stringify(child),original);
  assert.throws(()=>loadPolicy(child,{resolveParent:()=>{throw new Error('private detail');}}),error=>error.code==='POLICY_INVALID'&&error.message==='POLICY_INVALID');
  assert.throws(()=>loadPolicy(base(),{unexpected:true}),{code:'POLICY_INVALID'});
});
test('LOAD-5: a same-inode case alias never opens policy from a distinct case sibling',t=>{
  // Controlled metadata facts exercise the public loader before its content read.
  const parent='/secvelope-case-fixture',root=parent+'/Case',outside=parent+'/CASE';
  const stat=value=>{
    const directory=['/',parent,root,parent+'/case',outside].includes(value);
    if(!directory&&value!==outside+'/policy.json')throw Object.assign(new Error('missing'),{code:'ENOENT'});
    return {dev:1,ino:[root,parent+'/case'].includes(value)?2:3,size:20,isDirectory:()=>directory,isFile:()=>!directory,isSymbolicLink:()=>value===parent+'/case'};
  };
  let opens=0;
  t.mock.method(fs,'statSync',stat);t.mock.method(fs,'lstatSync',stat);
  t.mock.method(fs.realpathSync,'native',value=>{stat(value);return value===parent+'/case'?root:value;});
  t.mock.method(fs,'openSync',()=>{opens+=1;throw new Error('unexpected content access');});
  try {
    assert.throws(()=>loadPolicy(outside+'/policy.json',{root}),{code:'POLICY_LOAD_FAILED'});
    assert.equal(opens,0,'outside policy must be rejected before content access');
  }finally{t.mock.restoreAll();}
});
