// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFileSync } = require('node:child_process');
const { canonicalPath } = require('@yadriworks/secvelope-core');
function fixture(t,lowercase=false) {
  let dir=fs.mkdtempSync(path.join(os.tmpdir(),'policy-root-'));
  if(lowercase){const renamed=path.join(path.dirname(dir),path.basename(dir).toLowerCase());if(renamed!==dir){fs.renameSync(dir,renamed);dir=renamed;}}
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));return fs.realpathSync.native(dir);
}
test('ROOT-1: explicit roots are independent and no cwd is authority', t => {
  const first=fixture(t),second=fixture(t); fs.writeFileSync(path.join(first,'value'),'a'); fs.writeFileSync(path.join(second,'value'),'b');
  assert.equal(canonicalPath('value',{root:first}).resolved,path.join(first,'value'));
  assert.equal(canonicalPath('value',{root:second}).resolved,path.join(second,'value'));
  for(const options of [undefined,{}, {root:'.'}, {root:''}, {root:3}, {root:path.join(first,'missing')}]) assert.equal(canonicalPath('value',options).reason,'root-invalid');
});
test('ROOT-2: encoded traversal, prefix siblings and symlink escapes remain outside', t => {
  const root=fixture(t),outside=fixture(t);fs.symlinkSync(outside,path.join(root,'escape'));
  assert.equal(canonicalPath('escape/new/file',{root}).contained,false);
  assert.equal(canonicalPath('%252e%252e/outside',{root}).contained,false);
  assert.equal(canonicalPath(root+'-sibling/file',{root}).contained,false);
  assert.equal(canonicalPath('new/file',{root}).contained,true);
});
test('ROOT-3: existing, missing, dangling and looping paths have distinct outcomes', t => {
  const root=fixture(t);fs.writeFileSync(path.join(root,'value'),'x');fs.symlinkSync('absent',path.join(root,'dangling'));fs.symlinkSync('loop',path.join(root,'loop'));
  assert.equal(canonicalPath('value',{root}).leafExists,true);
  assert.equal(canonicalPath('new/leaf',{root}).leafExists,false);
  assert.equal(canonicalPath('dangling',{root}).reason,'broken-symlink');
  assert.equal(canonicalPath('dangling/leaf',{root}).reason,'broken-symlink');
  assert.equal(canonicalPath('loop',{root}).reason,'broken-symlink');
  assert.equal(canonicalPath('value/child',{root}).ok,false);
});
test('ROOT-4: hostile encodings never become usable paths', t => {
  const root=fixture(t);
  for(const value of ['\0','%00','%2500','\\x00','\\u0000','\ud800','\\ud800','\u202evalue','%xy']) assert.equal(canonicalPath(value,{root}).ok,false,JSON.stringify(value));
  let encoded='%2e'; for(let i=0;i<8;i++) encoded=encodeURIComponent(encoded);
  assert.equal(canonicalPath(encoded,{root}).reason,'decode-limit');
});
test('ROOT-5: symlink parent traversal follows actual filesystem components', t => {
  const root=fixture(t),outside=fixture(t);fs.mkdirSync(path.join(outside,'nested'));
  fs.symlinkSync(path.join(outside,'nested'),path.join(root,'link'));
  fs.writeFileSync(path.join(root,'target'),'inside');fs.writeFileSync(path.join(outside,'target'),'outside');
  for(const raw of ['link/../target','link/%2e%2e/target',path.join(root,'link')+'/../target']) {
    const result=canonicalPath(raw,{root});assert.equal(result.ok,true);assert.equal(result.contained,false);
    assert.equal(result.resolved,fs.realpathSync.native(path.join(outside,'target')));
    assert.equal(result.viaSymlink,true);
  }
  assert.equal(canonicalPath('target/../target',{root}).ok,false);
  assert.equal(canonicalPath('missing/../target',{root}).ok,false);
  // Win32 normalizes '..' in an absolute path before looking up its links.
  const nativeParent=fs.realpathSync.native(path.join(root,'link')+'/..');
  assert.equal(canonicalPath('target',{root:path.join(root,'link')+'/..'}).resolved,path.join(nativeParent,'target'));
  fs.symlinkSync('link/../target',path.join(root,'nested-target'));
  const nested=canonicalPath('nested-target',{root});
  assert.equal(nested.resolved,fs.realpathSync.native(path.join(root,'nested-target')));
  const opened=fs.readFileSync(path.join(root,'nested-target'),'utf8');
  assert.equal(nested.contained,opened==='inside');
  assert.equal(fs.readFileSync(nested.resolved,'utf8'),opened);
  if(process.platform!=='win32')assert.equal(opened,'outside');
});
test('ROOT-6: cwd and environment cannot redirect an explicit root', t => {
  const root=fixture(t),outside=fixture(t);fs.writeFileSync(path.join(root,'value'),'inside');fs.writeFileSync(path.join(outside,'value'),'outside');
  const script="const assert=require('node:assert/strict');const {canonicalPath}=require(process.argv[1]);const result=canonicalPath('value',{root:process.argv[2]});assert.equal(result.resolved,process.argv[3]);assert.equal(canonicalPath('value').reason,'root-invalid');";
  execFileSync(process.execPath,['-e',script,path.resolve(__dirname,'../../packages/core'),root,path.join(root,'value')],{cwd:outside,env:{...process.env,SECVELOPE_ROOT:outside,SENTINEL_PROJECT_ROOT:outside},timeout:3000});
});
test('ROOT-7: real permission denial is not treated as a missing path', t => {
  const root=fixture(t),blocked=path.join(root,'blocked');fs.mkdirSync(blocked);fs.writeFileSync(path.join(blocked,'secret'),'secret');
  fs.chmodSync(blocked,0);
  try {
    let error;try{fs.readFileSync(path.join(blocked,'secret'));}catch(caught){error=caught;}
    if(!error){t.skip('filesystem or privileged user bypasses directory permissions');return;}
    assert.ok(['EACCES','EPERM'].includes(error.code));
    assert.equal(canonicalPath('blocked/secret',{root}).reason,'access-denied');
  } finally { fs.chmodSync(blocked,0o700); }
});
test('ROOT-8: case and normalization behavior use the actual filesystem; the policy spelling is NFC', t => {
  const root=fixture(t);fs.writeFileSync(path.join(root,'MiXeD'),'x');fs.writeFileSync(path.join(root,'caf\u00e9'),'x');
  const result=canonicalPath('mixed',{root});assert.equal(result.leafExists,fs.existsSync(path.join(root,'mixed')));
  // The decomposed spelling reaches the precomposed file only where the
  // filesystem opens it that way; elsewhere it names a distinct missing leaf.
  const nfd=canonicalPath('cafe\u0301',{root}),opens=fs.existsSync(path.join(root,'cafe\u0301'));
  assert.equal(nfd.leafExists,opens);
  assert.equal(nfd.resolved,opens?fs.realpathSync.native(path.join(root,'cafe\u0301')):path.join(root,'cafe\u0301'));
  assert.equal(nfd.normalized,'caf\u00e9');
  assert.equal(result.caseInsensitive,false);
  assert.equal(result.foldedResolved,result.resolved);
});
test('ROOT-9: alternate-case symlink identity cannot authorize a distinct case sibling', t => {
  // Controlled case-sensitive filesystem facts; ROOT-10 exercises the real host.
  const base=path.parse(process.cwd()).root, parent=path.join(base,'secvelope-case-fixture'), root=path.join(parent,'Case'), outside=path.join(parent,'CASE');
  const actual=value=>value===path.join(parent,'case')||value.startsWith(path.join(parent,'case')+path.sep)?root+value.slice((path.join(parent,'case')).length):value;
  const stat=value=>{
    const target=actual(value),directory=[base,parent,root,outside].includes(target);
    if(!directory&&![path.join(root,'value'),path.join(outside,'value')].includes(target))throw Object.assign(new Error('missing'),{code:'ENOENT'});
    return {dev:1,ino:target===root?2:target===outside?3:4,isDirectory:()=>directory,isFile:()=>!directory,isSymbolicLink:()=>false};
  };
  t.mock.method(fs,'statSync',stat);
  t.mock.method(fs,'lstatSync',value=>({...stat(value),isSymbolicLink:()=>value===path.join(parent,'case')}));
  t.mock.method(fs.realpathSync,'native',value=>{stat(value);return actual(value);});
  try {
    const denied=canonicalPath(path.join(outside,'value'),{root});
    assert.equal(denied.ok,true);
    assert.equal(denied.resolved,path.join(outside,'value'));
    assert.equal(denied.contained,false,'case sibling must remain outside despite same-inode alias');
    for(const value of [path.join(root,'value'),path.join(parent,'case','value')]){
      const allowed=canonicalPath(value,{root});
      assert.equal(allowed.contained,true);assert.equal(allowed.resolved,path.join(root,'value'));
      assert.equal(allowed.caseInsensitive,false);assert.equal(allowed.foldedResolved,allowed.resolved);
    }
  } finally {t.mock.restoreAll();}
});
test('ROOT-10: native host resolution preserves case aliases without widening containment', t => {
  const parent=fixture(t,true),root=path.join(parent,'Case');fs.mkdirSync(root);fs.writeFileSync(path.join(root,'value'),'inside');
  const lower=path.join(parent,'case'),upper=path.join(parent,'CASE');
  if(fs.existsSync(lower)){
    t.diagnostic('real filesystem: alternate case resolves to the existing directory');
    for(const spelling of [lower,upper]){
      const result=canonicalPath(spelling+'/value',{root});
      assert.equal(result.contained,true);assert.equal(result.resolved,fs.realpathSync.native(path.join(root,'value')));
      assert.equal(result.caseInsensitive,false);
    }
  }else{
    t.diagnostic('real filesystem: distinct case-sensitive sibling and symlink alias');
    fs.symlinkSync(root,lower);fs.mkdirSync(upper);fs.writeFileSync(path.join(upper,'value'),'outside');
    // The old heuristic changed the entire root spelling. Ensure this actual
    // fixture reaches that branch, rather than relying on a mixed-case parent.
    assert.equal(fs.realpathSync.native(root.toLowerCase()),root);
    const denied=canonicalPath(upper+'/value',{root});
    assert.equal(denied.ok,true);assert.equal(denied.contained,false);
    assert.equal(canonicalPath(lower+'/value',{root}).contained,true);
  }
});
test('ROOT-11: a raw decomposed name is resolved as the filesystem opens it, never as a missing NFC sibling', t => {
  const root=fixture(t),outside=fixture(t),NFD='café',NFC='café';
  fs.writeFileSync(path.join(root,'target'),'x');fs.linkSync(path.join(root,'target'),path.join(root,`${NFD}aa`));
  fs.mkdirSync(path.join(root,`${NFD}dir`));fs.writeFileSync(path.join(root,`${NFD}dir`,'leaf'),'x');
  fs.symlinkSync(outside,path.join(root,`${NFD}-out`));
  const same=(value,expected)=>{const a=fs.statSync(value),b=fs.statSync(expected);assert.equal(`${a.dev}:${a.ino}`,`${b.dev}:${b.ino}`);};
  const leaf=canonicalPath(`${NFD}aa`,{root});
  assert.equal(leaf.leafExists,true);assert.equal(leaf.contained,true);assert.equal(leaf.normalized,`${NFC}aa`);
  assert.equal(leaf.resolved,fs.realpathSync.native(path.join(root,`${NFD}aa`)));same(leaf.resolved,path.join(root,'target'));
  assert.equal(fs.statSync(leaf.resolved).nlink,2);
  const folder=canonicalPath(`${NFD}dir/leaf`,{root});
  assert.equal(folder.leafExists,true);assert.equal(folder.resolved,fs.realpathSync.native(path.join(root,`${NFD}dir`,'leaf')));
  // A missing leaf keeps the spelling the command would create; the policy spelling is NFC.
  const missing=canonicalPath(`${NFD}dir/${NFD}-new`,{root});
  assert.equal(missing.leafExists,false);assert.equal(missing.normalized,`${NFC}dir/${NFC}-new`);
  assert.equal(Buffer.from(path.basename(missing.resolved)).toString('hex'),Buffer.from(`${NFD}-new`).toString('hex'));
  // A decomposed link through a folder to outside the root stays outside.
  const escaped=canonicalPath(`${NFD}-out/record`,{root});
  assert.equal(escaped.ok,true);assert.equal(escaped.contained,false);assert.equal(escaped.viaSymlink,true);
  assert.equal(path.dirname(escaped.resolved),outside);
  if(fs.existsSync(path.join(root,`${NFC}aa`))){
    t.diagnostic('real filesystem: NFC and NFD spellings open one name');
    same(canonicalPath(`${NFC}aa`,{root}).resolved,path.join(root,'target'));
  }else{
    t.diagnostic('real filesystem: NFC and NFD spellings are distinct names');
    // Two distinct objects with normalization-equivalent names: each spelling keeps its own.
    fs.writeFileSync(path.join(root,`${NFC}aa`),'sibling');
    const nfc=canonicalPath(`${NFC}aa`,{root}),nfd=canonicalPath(`${NFD}aa`,{root});
    assert.equal(nfc.resolved,path.join(root,`${NFC}aa`));assert.equal(nfd.resolved,path.join(root,`${NFD}aa`));
    assert.notEqual(fs.statSync(nfc.resolved).ino,fs.statSync(nfd.resolved).ino);
    assert.equal(nfc.normalized,nfd.normalized);
    same(nfd.resolved,path.join(root,'target'));
    assert.equal(canonicalPath(`${NFC}-out/record`,{root}).contained,true,'an NFC spelling does not follow the decomposed link');
  }
});
test('ROOT-12: on a filesystem that keeps NFC and NFD apart, the decomposed name is the object resolved', t => {
  // Controlled filesystem facts with exact-spelling lookup (as Linux ext4 does);
  // ROOT-11 exercises the real host. Only decomposed names are stored.
  const base=path.parse(process.cwd()).root,parent=path.join(base,'secvelope-nfd-fixture'),root=path.join(parent,'root'),NFD='café',NFC='café';
  const nodes=new Map([[base,1],[parent,2],[root,3],[path.join(root,`${NFD}aa`),4],[path.join(root,`${NFD}dir`),5],[path.join(root,`${NFD}dir/paa`),4]]);
  const directories=new Set([base,parent,root,path.join(root,`${NFD}dir`)]);
  const stat=value=>{
    if(!nodes.has(value))throw Object.assign(new Error('missing'),{code:'ENOENT'});
    const directory=directories.has(value);
    return {dev:1,ino:nodes.get(value),nlink:directory?1:2,isDirectory:()=>directory,isFile:()=>!directory,isSymbolicLink:()=>false};
  };
  t.mock.method(fs,'statSync',stat);t.mock.method(fs,'lstatSync',stat);
  t.mock.method(fs.realpathSync,'native',value=>{stat(value);return value;});
  try {
    for(const [raw,resolved] of [[`${NFD}aa`,path.join(root,`${NFD}aa`)],[`${NFD}dir/paa`,path.join(root,`${NFD}dir/paa`)],[path.join(root,`${NFD}aa`),path.join(root,`${NFD}aa`)],
      [`cafe%CC%81aa`,path.join(root,`${NFD}aa`)]]){
      const result=canonicalPath(raw,{root});
      assert.equal(result.ok,true,raw);assert.equal(result.leafExists,true,raw);assert.equal(result.resolved,resolved,raw);
      assert.equal(result.contained,true,raw);assert.equal(result.normalized.normalize('NFC'),result.normalized,raw);
    }
    // The NFC spelling is a different, missing name; it never reaches the stored one.
    const nfc=canonicalPath(`${NFC}aa`,{root});
    assert.equal(nfc.leafExists,false);assert.equal(nfc.resolved,path.join(root,`${NFC}aa`));
    const below=canonicalPath(`${NFD}dir/${NFD}-new`,{root});
    assert.equal(below.leafExists,false);assert.equal(below.resolved,path.join(root,`${NFD}dir/${NFD}-new`));assert.equal(below.normalized,`${NFC}dir/${NFC}-new`);
    assert.equal(canonicalPath(`${NFC}dir/paa`,{root}).leafExists,false);
  } finally {t.mock.restoreAll();}
});
