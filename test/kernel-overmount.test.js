// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Large-project compilation, mask lists, link handling and private scratch flags, all on disposable synthetic
// fixtures. The live tests start real containers and run only when SECVELOPE_KERNEL_TEST=1.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {compileRules,runKernel} = require('../packages/cli/lib/kernel.cjs');
const {workspaceMountArgs,runArgs} = require('../packages/cli/lib/kernel-launch.cjs');
const {project,fixture,policy,template} = require('./kernel-fixtures.js');
const live = process.env.SECVELOPE_KERNEL_TEST === '1';
const FILES = 25000;
const validMask = value => typeof value === 'string' && value.length > 0 && !value.startsWith('/') && value.normalize('NFC') === value &&
  !/[\x00-\x1f\x7f,%\\]/.test(value) && value.split('/').every(part => part !== '' && part !== '.' && part !== '..');
// A synthetic dependency tree: 250 packages with 100 small files each.
function largeProject(extra) {
  const root = project({'package.json':'{"name":"big"}','src/index.js':'module.exports=1;\n',...extra});
  for (let pkg = 0; pkg < FILES / 100; pkg++) {
    const dir = path.join(root,'node_modules',`p${pkg}`,'lib');
    fs.mkdirSync(dir,{recursive:true});
    for (let file = 0; file < 100; file++) fs.writeFileSync(path.join(dir,`f${file}.js`),'1\n');
  }
  return root;
}
const adjacent = (args, flag, value) => args.some((arg, index) => arg === flag && args.at(index + 1) === value);
// The actual launch plan for a compiled project, and how many directory masks it places over one workspace path.
const launchArgs = (compiled, root = '/srv/p') => runArgs({name:'secvelope-run-0123456789abcdef',info:{uid:1000,gid:1000},root,
  mounts:compiled.mounts,state:'/srv/state',runtimeImage:'img',selected:['img','/usr/local/bin/node'],args:['-v']});
const maskCount = (args, rel) => args.filter((arg, index) => args.at(index - 1) === '--tmpfs' && arg.startsWith(`/workspace/${rel}:`)).length;
// Private directories are masked either as privateMasks (under a listing root) or as directoryMasks, never both.
const privateDirectories = mounts => {
  assert.ok(Array.isArray(mounts.privateMasks) && Array.isArray(mounts.directoryMasks));
  for (const rel of mounts.privateMasks) assert.ok(!mounts.directoryMasks.includes(rel),`${rel} is in both lists`);
  assert.equal(new Set(mounts.privateMasks).size,mounts.privateMasks.length);
  assert.equal(new Set(mounts.directoryMasks).size,mounts.directoryMasks.length);
  return [...mounts.privateMasks,...mounts.directoryMasks];
};
test('OVERMOUNT-1: a 25,000-file project compiles within the grant limits and plans masks for its secrets',{timeout:300000},()=>{
  const root = largeProject({'.env':'SYNTHETIC_PRIVATE_BYTES','packages/api/.env.local':'S','packages/api/secrets/deep/key.pem':'S','packages/api/index.js':'1\n'});
  try {
    const compiled = compileRules(root,template());
    assert.ok(compiled.entriesExamined >= FILES);
    assert.ok(compiled.rules.length <= 4096);
    const {fileMasks} = compiled.mounts;
    assert.ok(Array.isArray(fileMasks));
    const directories = privateDirectories(compiled.mounts);
    for (const rel of ['.env','packages/api/.env.local','packages/api/secrets/deep/key.pem']) assert.ok(fileMasks.includes(rel),rel);
    assert.ok(directories.includes('.secvelope'));
    assert.equal(maskCount(launchArgs(compiled,root),'.secvelope'),1);
    for (const rel of [...fileMasks,...directories]) assert.ok(validMask(rel),rel);
    assert.equal(new Set(fileMasks).size,fileMasks.length);
    assert.ok(compiled.rules.every(rule => !/\.env|key\.pem|\.secvelope/.test(rule)));
    // Existing fields stay present.
    assert.ok(Array.isArray(compiled.mounts.writeDirectories));
    assert.ok(Array.isArray(compiled.mounts.writeFiles));
    assert.ok(Array.isArray(compiled.mounts.masks));
    assert.ok(Array.isArray(compiled.mounts.privateMasks));
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test('OVERMOUNT-2: a large plan keeps one workspace mount and never raises the mount-label limit',{timeout:300000},()=>{
  const root = largeProject({'.env':'S'});
  try {
    const compiled = compileRules(root,template());
    assert.ok(compiled.mounts.fileMasks.includes('.env'));
    const args = workspaceMountArgs('/srv/p',compiled.mounts,'/srv/state');
    assert.equal(args.filter(arg => arg.startsWith('type=bind,src=/srv/p,dst=/workspace,')||arg === 'type=bind,src=/srv/p,dst=/workspace').length,1);
    assert.ok(args.includes('type=bind,src=/srv/state/mask-empty,dst=/workspace/.env,ro=true'));
    assert.ok(args.join(' ').length < 3600);
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test('OVERMOUNT-3: private directories are masked at every depth and never granted',()=>{
  const root = project({'src/a.js':'1\n','packages/x/src/b.js':'1\n'});
  try {
    for (const rel of ['.ringwall','packages/x/.secvelope','packages/x/src/.ringwall']) {
      fs.mkdirSync(path.join(root,rel),{recursive:true});
      fs.writeFileSync(path.join(root,rel,'state.json'),'SYNTHETIC');
    }
    const compiled = compileRules(root,template());
    const directories = privateDirectories(compiled.mounts);
    const args = launchArgs(compiled,root);
    for (const rel of ['.secvelope','.ringwall','packages/x/.secvelope','packages/x/src/.ringwall']) {
      assert.ok(directories.includes(rel),rel);
      assert.equal(directories.filter(other => other === rel).length,1,rel);
      assert.equal(maskCount(args,rel),1,rel);
    }
    assert.ok(compiled.rules.every(rule => !/secvelope|ringwall/.test(rule)));
    assert.ok(directories.every(validMask));
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test('OVERMOUNT-4: every in-workspace hard link of a denied file is masked and withheld; a symlink stays closed',()=>{
  const root = project({'.env':'SYNTHETIC_PRIVATE_BYTES\n','src/a.js':'1\n'});
  try {
    fs.linkSync(path.join(root,'.env'),path.join(root,'notes.txt'));
    fs.mkdirSync(path.join(root,'docs'));
    fs.linkSync(path.join(root,'.env'),path.join(root,'docs/copy.txt'));
    fs.symlinkSync('.env',path.join(root,'leak.txt'));
    const compiled = compileRules(root,template());
    for (const rel of ['.env','notes.txt','docs/copy.txt']) {
      assert.ok(compiled.mounts.fileMasks.includes(rel),rel);
      assert.ok(compiled.withheld.includes(rel) || rel === '.env',rel);
      assert.ok(compiled.rules.every(rule => !rule.endsWith('/workspace/' + rel)),rel);
      assert.ok(!compiled.mounts.writeFiles.includes(rel) && !compiled.mounts.writeDirectories.some(prefix => prefix === '' || rel.startsWith(prefix + '/')),rel);
    }
    assert.ok(!compiled.mounts.fileMasks.includes('leak.txt'));
    assert.ok(compiled.rules.every(rule => !rule.endsWith('/workspace/leak.txt')));
    assert.equal(compiled.symlinks,1);
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test('OVERMOUNT-5: links that leave the project and creation grants over linked files are still refused',()=>{
  const root = fixture();
  try {
    fs.symlinkSync('../../outside',path.join(root,'docs/up'));
    assert.throws(()=>compileRules(root,policy()),{code:'KERNEL_SYMLINK_OUTSIDE_PROJECT'});
    fs.unlinkSync(path.join(root,'docs/up'));
    fs.linkSync(path.join(root,'drafts/existing.txt'),path.join(root,'docs/second.txt'));
    assert.throws(()=>compileRules(root,policy(),{allowCreation:true}),{code:'KERNEL_TOPOLOGY_UNSUPPORTED'});
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test('OVERMOUNT-6: ambiguous or unsafe names never become mask entries',()=>{
  const root = project({'src/a.js':'1\n','.env':'S'});
  try {
    fs.writeFileSync(path.join(root,'src/a,b.env'),'S');
    assert.throws(()=>compileRules(root,template()),{code:'KERNEL_PATH_INVALID'});
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test('OVERMOUNT-7: the run mounts private scratch with no execute and keeps the existing isolation flags',()=>{
  const args = runArgs({name:'secvelope-run-0123456789abcdef',info:{uid:1000,gid:1000},root:'/srv/p',
    mounts:{writeDirectories:[''],writeFiles:[],masks:[],privateMasks:[],fileMasks:[],directoryMasks:[],droppedMasks:0},
    state:'/srv/state',runtimeImage:'img',selected:['img','/usr/local/bin/node'],args:['-v']});
  assert.ok(adjacent(args,'--tmpfs','/tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777'));
  assert.ok(adjacent(args,'--tmpfs','/run/secvelope-home:rw,nosuid,nodev,noexec,size=64m,mode=0700,uid=1000,gid=1000'));
  assert.ok(adjacent(args,'--cap-drop','ALL'));
  assert.ok(adjacent(args,'--security-opt','no-new-privileges'));
  assert.ok(adjacent(args,'--network','none'));
  assert.ok(args.includes('--read-only'));
  assert.ok(!args.some(arg => /^\/(?:tmp|run\/secvelope-home):.*\bexec\b/.test(arg) && !arg.includes('noexec')));
});
test('OVERMOUNT-8: live, a large project runs while denied files, links and private directories stay closed',{skip:!live,timeout:600000},async()=>{
  const root = largeProject({'.env':'SYNTHETIC_PRIVATE_BYTES','packages/api/.env.local':'SYNTHETIC_PRIVATE_BYTES','packages/api/index.js':'1\n'});
  try {
    fs.linkSync(path.join(root,'.env'),path.join(root,'notes.txt'));
    fs.symlinkSync('.env',path.join(root,'leak.txt'));
    const script = `const fs=require('fs'),os=require('os'),a=require('assert/strict');
      a.equal(fs.readFileSync('src/index.js','utf8'),'module.exports=1;\\n');
      a.equal(fs.readdirSync('node_modules').length,${FILES / 100});
      for(const name of ['.env','packages/api/.env.local','notes.txt','leak.txt','.secvelope/remote.json']) a.throws(()=>fs.readFileSync(name),{code:'EACCES'},name);
      a.throws(()=>fs.readdirSync('.secvelope'),{code:'EACCES'});
      for(const name of ['.env','packages/api/.env.local','notes.txt']){let size=0;try{size=fs.statSync(name).size}catch(e){a.equal(e.code,'EACCES')}a.equal(size,0,name);}
      a.equal(process.env.HOME,'/run/secvelope-home');a.equal(process.env.TMPDIR,'/tmp');
      for(const dir of [process.env.HOME,os.tmpdir()]){fs.mkdirSync(dir+'/cache',{recursive:true});fs.writeFileSync(dir+'/cache/x','ok');a.equal(fs.readFileSync(dir+'/cache/x','utf8'),'ok');}
      console.log('OVERMOUNT_LIVE_PASS');`;
    const result = await runKernel({root,policy:template(),command:'node',args:['-e',script],timeoutMs:300000});
    assert.equal(result.exitCode,0,result.stderr);
    assert.match(result.stdout,/OVERMOUNT_LIVE_PASS/);
    assert.equal(fs.readFileSync(path.join(root,'.env'),'utf8'),'SYNTHETIC_PRIVATE_BYTES');
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
