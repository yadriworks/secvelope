// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {compileRules} = require('../packages/cli/lib/kernel.cjs');
const {fixture,policy,template,project} = require('./kernel-fixtures.js');
test('overlay delimiters fail before runtime and many writable files share one folder mount',()=>{
  const root=fixture();fs.writeFileSync(path.join(root,'drafts/a,b'),'x');
  assert.throws(()=>compileRules(root,policy()),{code:'KERNEL_PATH_INVALID'});
  fs.unlinkSync(path.join(root,'drafts/a,b'));
  for(let index=0;index<129;index++) fs.writeFileSync(path.join(root,'drafts',String(index)),'x');
  const many=compileRules(root,policy());
  assert.equal(many.writableFiles.length,131);
  assert.deepEqual(many.mounts.writeDirectories,['drafts']);
  assert.deepEqual(many.mounts.writeFiles,[]);
});
test('no read-write mount holds a denied, withheld or private file, so a second spelling of its name meets a read-only parent',()=>{
  const outside=fs.mkdtempSync(path.join(os.homedir(),'.rw-outside-'));
  const root=project({'package.json':'{}','src/a.js':'1','src/lib/b.js':'2','.env':'SECRET','secvelope.policy.json':'{}',
    ...Object.fromEntries(Array.from({length:3},(_,i)=>[`packages/p${i}/.env`,'S'])),...Object.fromEntries(Array.from({length:3},(_,i)=>[`packages/p${i}/index.js`,'1']))});
  try {
    for (let i=0;i<25;i++) { const file=path.join(outside,`o${i}`); fs.writeFileSync(file,'x',{mode:0o600}); fs.linkSync(file,path.join(root,`src/lib/o${i}.txt`)); }
    const compiled=compileRules(root,template());
    const {writeDirectories,writeFiles}=compiled.mounts;
    const inside=(rel,prefix)=>prefix===''||rel===prefix||rel.startsWith(prefix+'/');
    const guarded=['.env','secvelope.policy.json','.secvelope',...Array.from({length:25},(_,i)=>`src/lib/o${i}.txt`),...Array.from({length:3},(_,i)=>`packages/p${i}/.env`)];
    for (const rel of guarded) assert.ok(!writeDirectories.some(prefix=>inside(rel,prefix))&&!writeFiles.includes(rel),rel);
    assert.ok(!writeDirectories.includes(''));
    assert.ok(writeFiles.includes('package.json')&&writeFiles.includes('src/lib/b.js')&&writeFiles.includes('packages/p0/index.js'));
    assert.deepEqual(compiled.mounts.masks,[]);
    assert.equal(compiled.mounts.droppedMasks,0);
  } finally { fs.rmSync(root,{recursive:true,force:true}); fs.rmSync(outside,{recursive:true,force:true}); }
});
test('the template lists granted folders, masks private state and mounts writes per folder',()=>{
  const root=project({'src/a.js':'1','.env':'SECRET','.git/HEAD':'ref','.git/config':'[core]'});
  try {
    const compiled=compileRules(root,template());
    assert.ok(compiled.rules.includes('l\t/workspace'));
    assert.deepEqual(compiled.mounts.writeDirectories,['src']);
    assert.deepEqual(compiled.mounts.privateMasks,['.secvelope']);
    assert.deepEqual(compiled.mounts.masks,[]);
    assert.ok(compiled.rules.every(rule=>!/\.env$|\.git\/config$|\.secvelope/.test(rule)));
    fs.mkdirSync(path.join(root,'.venv/bin'),{recursive:true});
    fs.symlinkSync('/opt/homebrew/bin/python3.12',path.join(root,'.venv/bin/python'));
    assert.throws(()=>compileRules(root,template()),err=>err.code==='KERNEL_SYMLINK_OUTSIDE_PROJECT'&&err.detail.link==='.venv/bin/python'&&
      err.detail.target===fs.readlinkSync(path.join(root,'.venv/bin/python')).split(path.sep).join('/')&&/\.venv\/bin\/python/.test(err.publicMessage)&&/created on macOS cannot run inside the Linux sandbox/.test(err.publicNext));
    fs.rmSync(path.join(root,'.venv'),{recursive:true});
    fs.symlinkSync('../../outside',path.join(root,'src/up'));
    assert.throws(()=>compileRules(root,template()),err=>err.code==='KERNEL_SYMLINK_OUTSIDE_PROJECT'&&err.detail.link==='src/up'&&err.detail.target==='../../outside');
    fs.unlinkSync(path.join(root,'src/up'));
    // A second name outside the project cannot be checked, so the file is withheld (never readable or writable) without refusing the run.
    const outside=path.join(path.dirname(root),path.basename(root)+'-outside');
    fs.writeFileSync(outside,'OUTSIDE');fs.linkSync(outside,path.join(root,'src/linked.txt'));
    try {
      const withheld=compileRules(root,template());
      assert.deepEqual(withheld.withheld,['src/linked.txt']);
      assert.ok(withheld.rules.every(rule=>!rule.includes('src/linked.txt')));
    } finally { fs.rmSync(outside,{force:true}); }
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test('MOUNTS-2: mask lists are validated workspace-relative names; links, absent and mistyped entries are refused',()=>{
  const {planMounts}=require('../packages/cli/lib/kernel-mounts.cjs');
  const root=project({'a/.env':'S','b/c.txt':'1'});
  const run=extra=>planMounts({root,files:[],directories:new Set(['']),privateState:[],creationRoots:[],writableFiles:[],writeAllow:[],listingRoots:[],...extra});
  try {
    const ok=run({fileMasks:['b/c.txt','a/.env','a/.env'],directoryMasks:['b']});
    assert.deepEqual(ok.fileMasks,['a/.env','b/c.txt']);
    assert.deepEqual(ok.directoryMasks,['b']);
    for (const bad of ['/etc/passwd','../x','a/../a/.env','a//.env','','a\\.env','a,b'])
      assert.throws(()=>run({fileMasks:[bad]}),{code:'KERNEL_PATH_INVALID'},bad);
    assert.throws(()=>run({fileMasks:['missing']}),{code:'KERNEL_TOPOLOGY_UNSUPPORTED'});
    assert.throws(()=>run({fileMasks:['b']}),{code:'KERNEL_TOPOLOGY_UNSUPPORTED'});
    assert.throws(()=>run({directoryMasks:['a/.env']}),{code:'KERNEL_TOPOLOGY_UNSUPPORTED'});
    fs.symlinkSync('c.txt',path.join(root,'b/link'));
    assert.throws(()=>run({fileMasks:['b/link']}),{code:'KERNEL_TOPOLOGY_UNSUPPORTED'});
    assert.throws(()=>run({fileMasks:'a/.env'}),{code:'KERNEL_PATH_INVALID'});
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test('MOUNTS-1: the mount estimator admits exactly the plans that fit the runtime label and refuses one more', () => {
  const { planMounts } = require('../packages/cli/lib/kernel-mounts.cjs');
  const base = 2 * 6 + 150 + 2 * os.homedir().length + 200;
  const fit = Math.floor((3600 - base) / 168);
  const plan = count => {
    const names = Array.from({ length: count }, (_, index) => 'f' + String(index).padStart(2, '0'));
    const files = names.map(rel => ({ rel, ino: 0, nlink: 1, readDenied: false, guarded: false, read: false, write: true }));
    return { names, run: () => planMounts({ root: '/srv/p', files, directories: new Set(['']), privateState: [], creationRoots: [], writableFiles: names, writeAllow: names, listingRoots: [] }) };
  };
  const ok = plan(fit);
  assert.ok(ok.names.every(name => name.length === 3));
  assert.deepEqual(ok.run(), { writeDirectories: [], writeFiles: ok.names, masks: [], privateMasks: [], droppedMasks: 0, fileMasks: [], directoryMasks: [] });
  const over = plan(fit + 1);
  assert.throws(over.run, error => error.code === 'KERNEL_MOUNT_LIMIT' && JSON.stringify(error.detail) === JSON.stringify({ mounts: fit + 1 }));
});
