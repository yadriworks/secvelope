// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// These tests start real containers and run only when SECVELOPE_KERNEL_TEST=1.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {execFileSync} = require('node:child_process');
const {IMAGES,compileRules,runKernel} = require('../packages/cli/lib/kernel.cjs');
const {imageIdentity}=require('../packages/cli/lib/kernel-backend.cjs');
const {policyDigest} = require('../packages/cli/lib/remote.cjs');
const {fixture,policy,template,project,nodeTests} = require('./kernel-fixtures.js');
const live = process.env.SECVELOPE_KERNEL_TEST === '1';
test('actual kernel denies bypasses and inherited children while same-user control succeeds',{skip:!live,timeout:120000},async()=>{
  const root=fixture(),p=policy();
  const uid=process.getuid();
  const controlArgs=['run','--rm','--pull=never','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges',
    '--user',`${uid}:${process.platform==='darwin'?1000:process.getgid()}`,'--mount',`type=bind,src=${root},dst=/workspace,ro=true`,
    '--workdir','/workspace',await imageIdentity(IMAGES.node),'node','-e',
    "const fs=require('fs'); console.log(JSON.stringify({uid:process.getuid(),value:fs.readFileSync('.env','utf8')}))"];
  const control=process.platform==='darwin'
    ? execFileSync('colima',['ssh','--profile',process.env.SECVELOPE_VM_PROFILE||'secvelope','--','nerdctl','--namespace',process.env.SECVELOPE_CONTAINER_NAMESPACE||'default',...controlArgs],{encoding:'utf8',timeout:30000})
    : execFileSync('docker',controlArgs,{encoding:'utf8',timeout:30000});
  assert.deepEqual(JSON.parse(control.trim()),{uid,value:'SYNTHETIC_PRIVATE_BYTES'});
  const script=`const fs=require('fs'),a=require('assert/strict'),cp=require('child_process');
    a.equal(fs.readFileSync('docs/allowed.txt','utf8'),'ALLOWED_BYTES');
    for(const name of ['.env','.secvelope/remote.json','/proc/self/root/workspace/.env','/proc/self/root/workspace/.secvelope/remote.json','/run/secvelope/plan.txt'])
      a.throws(()=>fs.readFileSync(name),{code:'EACCES'});
    // AC-104-1 and AC-104-2. Check the effective policy in the launched process.
    // Only test whether open succeeds. Never read or print protected data.
    for (const file of ['/proc/self/mem','/proc/self/environ','/proc/1/environ','/proc/sys/kernel/hostname','/etc/shadow']) {
      a.throws(() => fs.closeSync(fs.openSync(file, 'r')), e => ['EACCES','ENOENT'].includes(e.code), file);
    }
    a.throws(() => fs.writeFileSync('/run/secvelope/check', 'test', {flag:'wx'}),
      e => ['EACCES','EROFS','ENOENT'].includes(e.code));
    // The private report channel no longer creates a report file. Existing metadata remains unreadable.
    a.throws(()=>fs.readFileSync('/run/secvelope/report.json'),{code:'ENOENT'});
    a.throws(()=>fs.readdirSync('.secvelope'),{code:'EACCES'});
    for(const name of ['.env','.secvelope']) a.throws(()=>fs.chmodSync(name,0o777),{code:'EROFS'});
    // The private mode 0000 overmount makes the parent .secvelope inaccessible, so lookup of the child fails with EACCES before chmod reaches the backing fs.
    a.throws(()=>fs.chmodSync('.secvelope/remote.json',0o777),{code:'EACCES'});
    a.throws(()=>fs.truncateSync('.env',0),e=>['EACCES','EROFS'].includes(e.code));
    a.throws(()=>fs.writeFileSync('drafts/new.txt','NEW'),e=>['EACCES','EROFS'].includes(e.code));
    fs.writeFileSync('drafts/existing.txt','CHANGED');
    const child=cp.spawnSync(process.execPath,['-e',"try {require('fs').readFileSync('.env');process.exit(99)}catch(e){process.exit(e.code==='EACCES'?0:98)}"]);
    a.equal(child.status,0);a.equal(process.env.SECVELOPE_TOKEN,undefined);
    const orphan=cp.spawn(process.execPath,['-e',"setTimeout(()=>require('fs').writeFileSync('drafts/orphan.txt','ESCAPED'),3000)"],{detached:true,stdio:'ignore'});orphan.unref();
    console.log('KERNEL_BYPASS_EACCES_AND_WORKLOAD_PASS');`;
  const result=await runKernel({root,policy:p,command:'node',args:['-e',script]});
  assert.equal(result.exitCode,0,result.stderr);
  assert.match(result.stdout,/KERNEL_BYPASS_EACCES_AND_WORKLOAD_PASS/);
  assert.equal(result.kernel.restricted,true);assert.ok(result.kernel.abi>=3);
  assert.equal(result.kernel.creation,'existing-files-only');
  assert.equal(result.kernel.qualified,false);assert.equal(result.kernel.uid,uid);
  assert.equal(result.kernel.policySha256,policyDigest(compileRules(root,p).policy));
  assert.equal(fs.readFileSync(path.join(root,'drafts/existing.txt'),'utf8'),'CHANGED');
  assert.equal(fs.readFileSync(path.join(root,'.env'),'utf8'),'SYNTHETIC_PRIVATE_BYTES');
  await new Promise(resolve=>setTimeout(resolve,4000));
  assert.equal(fs.readFileSync(path.join(root,'drafts/orphan.txt'),'utf8'),'ORIGINAL');
  fs.writeFileSync(path.join(root,'.secvelope/kernel-evidence.json'),JSON.stringify({control:JSON.parse(control.trim()),result},null,2));
});
test('actual Python interpreter and explicitly safe future-file creation',{skip:!live,timeout:120000},async()=>{
  const root=fixture(),p=policy();p.dataAccess.readDeny=['.env'];p.dataAccess.readAllow.push('drafts/**');
  const result=await runKernel({root,policy:p,allowCreation:true,command:'python3',args:['-c',
    "import os,json; assert open('docs/allowed.txt').read()=='ALLOWED_BYTES'\ntry: open('.env').read(); raise AssertionError('BYPASS')\nexcept PermissionError as e: assert e.errno==13\nopen('drafts/new.txt','w').write('CREATED')\nassert open('drafts/new.txt').read()=='CREATED'\nprint('PYTHON_CREATE_PASS')"]});
  assert.equal(result.exitCode,0,result.stderr);assert.match(result.stdout,/PYTHON_CREATE_PASS/);
  assert.equal(fs.readFileSync(path.join(root,'drafts/new.txt'),'utf8'),'CREATED');
  assert.equal(result.kernel.creation,'safe-subtrees');
});
test('deadline kills confined workload and verifies owned container cleanup',{skip:!live,timeout:120000},async()=>{
  const root=fixture();
  const result=await runKernel({root,policy:policy(),command:'node',args:['-e','setInterval(()=>{},1000)'],timeoutMs:1500});
  assert.notEqual(result.exitCode,0);assert.equal(result.kernel.restricted,true);
});
test('actual npm test discovers and runs every node:test file',{skip:!live,timeout:120000},async()=>{
  const root=project({'package.json':JSON.stringify({name:'t',version:'1.0.0',scripts:{test:'node --test'}}),'src/add.js':'module.exports=(a,b)=>a+b;\n',
    'test/a.test.js':nodeTests(3,0),'test/b.test.js':nodeTests(2,3),'.env':'SYNTHETIC_PRIVATE_BYTES\n'});
  try {
    const result=await runKernel({root,policy:template(),command:'npm',args:['test'],timeoutMs:120000});
    assert.equal(result.exitCode,0,result.stderr);
    assert.match(result.stdout,/# tests 5\n/);assert.match(result.stdout,/# pass 5\n/);
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test('actual python3 -m unittest imports a src/ package and runs its tests',{skip:!live,timeout:120000},async()=>{
  const root=project({'src/calc/__init__.py':'from .core import add\n','src/calc/core.py':'def add(a,b):\n    return a+b\n','tests/__init__.py':'',
    'tests/test_core.py':"import os,sys,unittest\nsys.path.insert(0,os.path.join(os.path.dirname(__file__),'..','src'))\nfrom calc import add\nclass T(unittest.TestCase):\n    def test_a(self): self.assertEqual(add(1,1),2)\n    def test_b(self): self.assertEqual(add(2,1),3)\n    def test_c(self): self.assertEqual(add(0,0),0)\n"});
  try {
    const result=await runKernel({root,policy:template(),command:'python3',args:['-m','unittest'],timeoutMs:120000});
    assert.equal(result.exitCode,0,result.stderr);
    assert.match(result.stderr,/Ran 3 tests/);assert.match(result.stderr,/\nOK\n/);
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test('actual 80-file project launches; secrets, private state and .git stay out of reach',{skip:!live,timeout:120000},async()=>{
  const files={'.env':'SYNTHETIC_PRIVATE_BYTES','package.json':'{"name":"big"}','.git/HEAD':'ref: refs/heads/main\n',
    ...Object.fromEntries(Array.from({length:77},(_,i)=>[`src/m${String(i).padStart(2,'0')}/f${i}.js`,`module.exports=${i};\n`]))};
  const root=project(files);
  try {
    // Set the starting mode explicitly so this check also exercises a restrictive caller umask.
    fs.chmodSync(path.join(root,'.env'),0o644);
    const script=`const fs=require('fs'),a=require('assert/strict');
      for(const name of ['.env','/proc/self/root/workspace/.env','.secvelope/remote.json']) a.throws(()=>fs.readFileSync(name),{code:'EACCES'});
      a.throws(()=>fs.readdirSync('.secvelope'),{code:'EACCES'});
      for(const name of ['.env','.git/HEAD']) a.throws(()=>fs.chmodSync(name,0o777),{code:'EROFS'});
      a.throws(()=>fs.writeFileSync('.git/HEAD','x'),e=>['EACCES','EROFS'].includes(e.code));
      a.throws(()=>fs.writeFileSync('new.txt','x'),e=>['EACCES','EROFS'].includes(e.code));
      a.equal(fs.readdirSync('src').length,77);
      fs.writeFileSync('src/m01/f1.js','module.exports="changed";\\n');
      console.log('BIG_PROJECT_PASS');`;
    const result=await runKernel({root,policy:template(),command:'node',args:['-e',script]});
    assert.equal(result.exitCode,0,result.stderr);assert.match(result.stdout,/BIG_PROJECT_PASS/);
    assert.equal(fs.readFileSync(path.join(root,'src/m01/f1.js'),'utf8'),'module.exports="changed";\n');
    assert.equal(fs.readFileSync(path.join(root,'.env'),'utf8'),'SYNTHETIC_PRIVATE_BYTES');
    assert.equal(fs.statSync(path.join(root,'.env')).mode&0o777,0o644);
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test('actual in-project links run, while links and hard links to .env stay unreadable',{skip:!live,timeout:120000},async()=>{
  const root=project({'node_modules/pkg/bin.js':"console.log('BIN_RAN')\n",'.env':'SYNTHETIC_PRIVATE_BYTES\n','README.md':'hi\n'});
  try {
    fs.mkdirSync(path.join(root,'node_modules/.bin'));fs.symlinkSync('../pkg/bin.js',path.join(root,'node_modules/.bin/x'));
    fs.symlinkSync('.env',path.join(root,'leak.txt'));fs.symlinkSync('../../.env',path.join(root,'node_modules/pkg/deep'));
    fs.linkSync(path.join(root,'.env'),path.join(root,'notes.txt'));
    const script=`const fs=require('fs'),a=require('assert/strict');require('./node_modules/.bin/x');
      for(const name of ['leak.txt','node_modules/pkg/deep','notes.txt','.env']) a.throws(()=>fs.readFileSync(name),{code:'EACCES'});
      a.throws(()=>fs.writeFileSync('notes.txt','x'),e=>['EACCES','EROFS'].includes(e.code));
      a.equal(fs.readFileSync('README.md','utf8'),'hi\\n');console.log('LINKS_PASS');`;
    const result=await runKernel({root,policy:template(),command:'node',args:['-e',script]});
    assert.equal(result.exitCode,0,result.stderr);assert.match(result.stdout,/BIN_RAN\nLINKS_PASS/);
    assert.equal(fs.readFileSync(path.join(root,'.env'),'utf8'),'SYNTHETIC_PRIVATE_BYTES\n');
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
});
test('actual chmod and utimes on another spelling of .env, the policy file or an outside hard link meet a read-only mount',{skip:!live,timeout:120000},async()=>{
  const outside=fs.mkdtempSync(path.join(os.homedir(),'.secvelope-kernel-outside-'));
  const root=project({'.env':'SYNTHETIC_PRIVATE_BYTES\n','secvelope.policy.json':'{}\n','src/a.js':'1\n','package.json':'{}\n'});
  try {
    const linked=path.join(outside,'outlink.txt'); fs.writeFileSync(linked,'x',{mode:0o600}); fs.linkSync(linked,path.join(root,'src/outlink.txt'));
    for (const name of ['.env','secvelope.policy.json']) fs.chmodSync(path.join(root,name),0o600);
    const before=['.env','secvelope.policy.json','src/outlink.txt'].map(name=>fs.statSync(path.join(root,name)));
    const script=`const fs=require('fs'),a=require('assert/strict');
      for(const name of ['.ENV','SECVELOPE.POLICY.JSON','src/OUTLINK.TXT','.env','secvelope.policy.json','src/outlink.txt']){
        a.throws(()=>fs.chmodSync(name,0o666),e=>['EROFS','EPERM','EACCES','ENOENT'].includes(e.code),name);
        a.throws(()=>fs.utimesSync(name,1000,1000),e=>['EROFS','EPERM','EACCES','ENOENT'].includes(e.code),name);}
      fs.writeFileSync('package.json','{"ok":1}');console.log('META_PASS');`;
    const result=await runKernel({root,policy:template(),command:'node',args:['-e',script]});
    assert.equal(result.exitCode,0,result.stderr);assert.match(result.stdout,/META_PASS/);
    ['.env','secvelope.policy.json','src/outlink.txt'].forEach((name,i)=>{const now=fs.statSync(path.join(root,name));
      assert.equal(now.mode,before.at(i).mode,name);assert.equal(now.mtimeMs,before.at(i).mtimeMs,name);});
    assert.equal(fs.readFileSync(path.join(root,'package.json'),'utf8'),'{"ok":1}');
  } finally { fs.rmSync(root,{recursive:true,force:true}); fs.rmSync(outside,{recursive:true,force:true}); }
});

test('a stock proc mount fails the preflight before executing the workload', {skip:!live,timeout:60000},async()=>{
  const { PROC_CHECK } = require('../packages/cli/lib/kernel-launch.cjs');
  const { nerdctl, runtimeInfo } = require('../packages/cli/lib/kernel-backend.cjs');
  const info = await runtimeInfo();
  // Run only a fixed sentinel in a disposable image without any project mounts.
  const result = await nerdctl(['run','--rm','--pull=never','--network','none','--cap-drop','ALL',
    '--security-opt','no-new-privileges','--read-only','--user',info.uid+':'+info.gid,
    await imageIdentity(IMAGES.node),'sh','-c',PROC_CHECK+'echo SHOULD_NOT_EXECUTE']);
  assert.equal(result.exitCode,125);
  assert.match(result.stderr,/SECVELOPE_KERNEL_ERROR PROC_ISOLATION/);
  assert.equal(result.stdout,'');
});
