// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { npmInvocation } = require('../../packages/cli/lib/npm-invocation.cjs');
const npmSync = (args, options) => { const call = npmInvocation(args); return execFileSync(call.file, call.args, options); };
const core = require('@yadriworks/ringwall-core');
const { checkScaffold } = require('../../scripts/check-scaffold');
const { checkGraph } = require('../../scripts/check-require-graph');
test('PACKAGE-1: public surface contains exactly eight implemented APIs, retaining the policy and gate surface',()=>{
  assert.deepEqual(Object.keys(core).sort(),['analyzeBash','canonicalPath','createGate','glob','loadPolicy','receipts','selfProtection','validatePolicy']);assert.ok(Object.isFrozen(core));
  assert.deepEqual(Object.keys(core.glob).sort(),['compileGlobProgram','globMatch','globToRegex','matchAny','normalize']);
});
test('PACKAGE-2: isolated packed installation retains license and has zero runtime dependencies',t=>{
  const folder=fs.mkdtempSync(path.join(os.tmpdir(),'policy-pack-'));t.after(()=>fs.rmSync(folder,{recursive:true,force:true}));
  const repo=path.resolve(__dirname,'../..'),packFolder=path.join(folder,'archives'),installed=path.join(folder,'installed');fs.mkdirSync(packFolder);fs.mkdirSync(installed);
  const env={...process.env,npm_config_cache:path.join(folder,'cache'),npm_config_ignore_scripts:'true',npm_config_audit:'false',npm_config_fund:'false'};
  const packed=JSON.parse(npmSync(['pack','--ignore-scripts','--json','--pack-destination',packFolder],{cwd:path.join(repo,'packages/core'),env,encoding:'utf8',stdio:['ignore','pipe','pipe']})).at(0);
  assert.ok(packed.size<600000);assert.ok(packed.files.some(item=>item.path==='LICENSES/MIT-derived.txt'));
  assert.ok(packed.files.every(item=>['index.js','package.json','LICENSE','LICENSES/MIT-derived.txt','NOTICE','COMMERCIAL-LICENSE.md','README.md'].includes(item.path)||item.path.startsWith('src/policy/')||item.path.startsWith('src/gate/')||item.path.startsWith('src/receipts/')||item.path.startsWith('src/store/')));
  fs.writeFileSync(path.join(installed,'package.json'),JSON.stringify({name:'fixture',version:'1.0.0',private:true}));
  npmSync(['install','--offline','--ignore-scripts','--no-audit','--no-fund',path.join(packFolder,packed.filename)],{cwd:installed,env,stdio:['ignore','pipe','pipe']});
  const destination=path.join(installed,'node_modules/@yadriworks/ringwall-core');assert.equal(fs.lstatSync(destination).isSymbolicLink(),false);
  const metadata=JSON.parse(fs.readFileSync(path.join(destination,'package.json'),'utf8'));
  for(const field of ['dependencies','optionalDependencies','peerDependencies','devDependencies','scripts','bin']) assert.equal(Object.hasOwn(metadata,field),false);
  assert.equal(crypto.createHash('sha256').update(fs.readFileSync(path.join(destination,'LICENSES/MIT-derived.txt'))).digest('hex'),crypto.createHash('sha256').update(fs.readFileSync(path.join(repo,'LICENSES/MIT-derived.txt'))).digest('hex'));
  const script="const fs=require('node:fs'),http=require('node:http'),net=require('node:net'),dns=require('node:dns');for(const key of ['writeFileSync','mkdirSync','appendFileSync'])fs[key]=()=>{throw Error('import write')};http.request=net.connect=dns.lookup=()=>{throw Error('import network')};const c=require('@yadriworks/ringwall-core');const p={agentId:'fixture',identity:{role:'reader'},dataAccess:{},toolActions:{}};if(!c.validatePolicy(p).valid||!c.glob.globMatch('/.env','**/.env'))process.exit(2);process.stdout.write('packed-ok');";
  assert.equal(execFileSync(process.execPath,['-e',script],{cwd:installed,env,encoding:'utf8'}),'packed-ok');
});
test('PACKAGE-3: closed workspace contracts reject each forbidden expansion',t=>{
  const repo=path.resolve(__dirname,'../..'),folder=fs.mkdtempSync(path.join(os.tmpdir(),'policy-contract-'));t.after(()=>fs.rmSync(folder,{recursive:true,force:true}));
  const files=execFileSync('git',['ls-files','-z'],{cwd:repo,encoding:'utf8'}).split('\0').filter(Boolean);
  for(const file of files){fs.mkdirSync(path.dirname(path.join(folder,file)),{recursive:true});fs.copyFileSync(path.join(repo,file),path.join(folder,file));}
  execFileSync('git',['init','--quiet',folder]);execFileSync('git',['add','--',...files],{cwd:folder});
  assert.deepEqual(checkScaffold(folder),[]);assert.deepEqual(checkGraph(folder),[]);
  const cases=[
    {file:'.github/workflows/ci.yml',change:raw=>raw.replace('run: npm test','run: node --test test/scaffold.test.js test/gate.test.js test/receipts.test.js test/cli.test.js'),gate:checkScaffold,rule:'workflow-contract'},
    {file:'.github/workflows/ci.yml',change:raw=>raw.replace('run: npm test','run: node --test test/scaffold.test.js test/policy.test.js test/receipts.test.js test/cli.test.js'),gate:checkScaffold,rule:'workflow-contract'},
    {file:'packages/extra/package.json',content:'{}',gate:checkScaffold,rule:'unexpected-package'},
    {file:'packages/core/extra.js',content:"require('ajv');",gate:checkGraph,rule:'external-dependency'},
    {file:'test/extra.js',content:"require('unrecognized-package');",gate:checkGraph,rule:'external-dependency'},
    {file:'package.json',change:raw=>{const p=JSON.parse(raw);p.devDependencies.acorn='*';return JSON.stringify(p);},gate:checkScaffold,rule:'dependency-contract'},
    {file:'package.json',change:raw=>{const p=JSON.parse(raw);p.scripts.postinstall='node payload.js';return JSON.stringify(p);},gate:checkScaffold,rule:'lifecycle-script'},
    {file:'packages/core/extra.js',content:"require('../../scripts/check-scaffold');",gate:checkGraph,rule:'core-boundary-escape'},
    {file:'packages/core/package.json',change:raw=>{const p=JSON.parse(raw);p.dependencies={ajv:'8.20.0'};return JSON.stringify(p);},gate:checkGraph,rule:'external-runtime-dependency'},
    {file:'packages/cli/package.json',change:raw=>{const p=JSON.parse(raw);p.dependencies={'@yadriworks/ringwall-core':'*'};return JSON.stringify(p);},gate:checkGraph,rule:'external-runtime-dependency'},
    {file:'packages/cli/package.json',change:raw=>{const p=JSON.parse(raw);p.bundledDependencies=[];return JSON.stringify(p);},gate:checkScaffold,rule:'cli-package-contract'},
    {file:'packages/cli/package.json',change:raw=>{const p=JSON.parse(raw);if(p.private)delete p.private;else p.private=true;return JSON.stringify(p);},gate:checkScaffold,rule:'cli-package-contract'},
    {file:'packages/cli/package.json',change:raw=>{const p=JSON.parse(raw);delete p.publishConfig;return JSON.stringify(p);},gate:checkScaffold,rule:'cli-package-contract'},
    {file:'packages/core/package.json',change:raw=>{const p=JSON.parse(raw);delete p.private;return JSON.stringify(p);},gate:checkScaffold,rule:'core-package-contract'},
    {file:'packages/cli/package.json',change:raw=>{const p=JSON.parse(raw);p.dependencies={'@yadriworks/ringwall-core':'0.0.0'};return JSON.stringify(p);},gate:checkGraph,rule:'external-runtime-dependency'}
  ];
  for(const item of cases){
    const target=path.join(folder,item.file),before=fs.existsSync(target)?fs.readFileSync(target,'utf8'):null;
    const changed=item.change?item.change(before):item.content;assert.notEqual(changed,before,'mutation must change source');
    fs.mkdirSync(path.dirname(target),{recursive:true});fs.writeFileSync(target,changed);execFileSync('git',['add','--',item.file],{cwd:folder});
    assert.ok(item.gate(folder).some(finding=>finding.rule===item.rule),item.rule);
    if(before===null){execFileSync('git',['rm','--cached','--',item.file],{cwd:folder,stdio:'ignore'});fs.unlinkSync(target);}else fs.writeFileSync(target,before);
  }
  assert.deepEqual(checkScaffold(folder),[]);assert.deepEqual(checkGraph(folder),[]);
});
