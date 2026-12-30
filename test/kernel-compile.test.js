// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {compileRules} = require('../packages/cli/lib/kernel.cjs');
const {fixture,policy,project} = require('./kernel-fixtures.js');
const {describeKernelError} = require('../packages/cli/lib/kernel-messages.cjs');
test('compiler retains private state exclusion, explicit denies and existing grants',()=>{
  const root=fixture();
  const compiled=compileRules(root,policy());
  assert.ok(compiled.rules.includes('r\t/workspace/docs/allowed.txt'));
  assert.ok(compiled.rules.includes('w\t/workspace/drafts/existing.txt'));
  assert.ok(compiled.rules.every(rule=>!rule.includes('.env')&&!rule.includes('.secvelope')));
  assert.equal(compiled.creation,'existing-files-only');
});
test('compiler refuses alias grants and conflicting future-file creation',()=>{
  const root=fixture();
  // Any-depth denies never block creation by themselves: only an existing
  // denied file inside the subtree, or a deny covering the subtree outright, does.
  assert.equal(compileRules(root,policy(),{allowCreation:true}).creation,'safe-subtrees');
  // A write deny whose literal subtree covers the creation root contradicts the grant.
  const conflicting=policy(); conflicting.dataAccess.writeDeny=['drafts/**'];
  assert.throws(()=>compileRules(root,conflicting,{allowCreation:true}),{code:'KERNEL_CREATION_DENY_CONFLICT'});
  // An in-project link grants nothing itself: the kernel checks the file it
  // resolves to, so a link to .env compiles and .env keeps no rule.
  fs.symlinkSync('../.env',path.join(root,'docs/link'));
  const linked=compileRules(root,policy());
  assert.equal(linked.symlinks,1);
  assert.ok(linked.rules.every(rule=>!rule.includes('docs/link')&&!rule.includes('.env')));
  fs.unlinkSync(path.join(root,'docs/link'));
  // A hard link shares the inode, and kernel grants follow the inode: a second
  // name for .env is withheld under every name, never granted.
  fs.linkSync(path.join(root,'.env'),path.join(root,'docs/alias'));
  const aliased=compileRules(root,policy());
  assert.deepEqual(aliased.withheld.sort(),['.env','docs/alias']);
  assert.ok(aliased.rules.every(rule=>!rule.includes('docs/alias')&&!rule.includes('.env')));
  // Inside a creation grant every name is writable, so a hard link there is refused and named.
  fs.unlinkSync(path.join(root,'docs/alias'));
  fs.linkSync(path.join(root,'.env'),path.join(root,'drafts/alias'));
  assert.throws(()=>compileRules(root,policy(),{allowCreation:true}),err=>err.code==='KERNEL_TOPOLOGY_UNSUPPORTED'&&/drafts\/alias/.test(err.publicMessage));
});
test('creation requires an explicit disjoint subtree and does not broaden read grants',()=>{
  const root=fixture(), p=policy(); p.dataAccess.readDeny=['.env'];
  const compiled=compileRules(root,p,{allowCreation:true});
  assert.ok(compiled.rules.includes('c\t/workspace/drafts'));
  assert.ok(!compiled.rules.includes('d\t/workspace/drafts'));
  fs.mkdirSync(path.join(root,'drafts/.secvelope'));
  assert.throws(()=>compileRules(root,p,{allowCreation:true}),{code:'KERNEL_CREATION_PRIVATE_STATE_CONFLICT'});
});
test('restrictive identity and edit denials cannot acquire kernel write grants',()=>{
  const root=fixture(), p=policy();p.identity.authorityLevel='read-only';
  assert.ok(compileRules(root,p).writableFiles.length===0);
  assert.throws(()=>compileRules(root,p,{allowCreation:true}),{code:'KERNEL_AUTHORITY_READ_ONLY'});
  delete p.identity.authorityLevel;p.toolActions.edit={denyPaths:['drafts/**']};
  assert.ok(compileRules(root,p).writableFiles.length===0);
  p.identity.environmentScope=['production'];
  assert.throws(()=>compileRules(root,p),{code:'KERNEL_ENVIRONMENT_SCOPE'});
  p.identity.environmentScope=['development'];p.identity.dataClassification='internal';
  assert.throws(()=>compileRules(root,p),{code:'KERNEL_POLICY_CONTROL_UNSUPPORTED'});
});
test('content guardrails are a hook control: the kernel compiles the policy and names them as not applied',()=>{
  const root=fixture(),plain=policy();
  assert.deepEqual(compileRules(root,plain).hookOnly,[]);
  for (const contentGuardrails of [{provider:'local'},{provider:'local',injection:'deny',unsafe:'deny',pii:'egress'},{provider:'local',pii:'audit'}]) {
    const p=policy();p.contentGuardrails=contentGuardrails;
    const compiled=compileRules(root,p);
    assert.deepEqual(compiled.hookOnly,['contentGuardrails'],JSON.stringify(contentGuardrails));
    // The file rules are exactly those of the same policy without the guardrail.
    assert.deepEqual(compiled.rules,compileRules(root,plain).rules);
  }
  // Every other unsupported control still refuses, with or without the guardrail beside it.
  const persona=policy();persona.contentGuardrails={provider:'local'};persona.identity.allowedPersonas=['reviewer'];
  assert.throws(()=>compileRules(root,persona),{code:'KERNEL_POLICY_CONTROL_UNSUPPORTED'});
  const authority=policy();authority.contentGuardrails={provider:'local'};authority.identity.authorityLevel='analyst';
  assert.throws(()=>compileRules(root,authority),{code:'KERNEL_POLICY_CONTROL_UNSUPPORTED'});
  // Both shipped templates carry the guardrail and compile for the run tier.
  for (const name of ['claude-code','owasp-baseline']) {
    const template=JSON.parse(fs.readFileSync(path.join(__dirname,'../packages/cli/lib/templates',`${name}.json`),'utf8'));
    assert.ok(template.contentGuardrails,name);
    assert.deepEqual(compileRules(root,{...template,mode:'enforce'}).hookOnly,['contentGuardrails'],name);
  }
  const {describeKernelError:describe}=require('../packages/cli/lib/kernel-messages.cjs');
  assert.doesNotMatch(describe('KERNEL_POLICY_CONTROL_UNSUPPORTED').message,/content guardrails/);
});
test('double-star selectors retain core absolute-path matching and ambiguous physical spellings refuse',()=>{
  const root=fixture(),p=policy();p.dataAccess.readAllow=['**'];p.dataAccess.readDeny=[`**/${path.basename(root)}/.env`];
  assert.ok(!compileRules(root,p).rules.some(rule=>rule.endsWith('/.env')));
  fs.writeFileSync(path.join(root,'docs/encoded%2f.env'),'private');
  assert.throws(()=>compileRules(root,p),{code:'KERNEL_PATH_INVALID'});
});
test('policy field allowCreate, derived exactly as the CLI derives it, drives kernel creation grants',()=>{
  const root=fixture();
  const derive = p => p.dataAccess.allowCreate === true; // packages/cli/bin/secvelope.cjs's exact expression
  const enabled=policy(); enabled.dataAccess.allowCreate=true; enabled.dataAccess.readDeny=['.env'];
  const compiled=compileRules(root,enabled,{allowCreation:derive(enabled)});
  assert.ok(compiled.rules.includes('c\t/workspace/drafts'));
  assert.equal(compiled.creation,'safe-subtrees');
  const absent=policy(); // allowCreate never set
  const off=compileRules(root,absent,{allowCreation:derive(absent)});
  assert.ok(!off.rules.some(rule=>rule.startsWith('c\t')));
  assert.equal(off.creation,'existing-files-only');
  const explicitFalse=policy(); explicitFalse.dataAccess.allowCreate=false;
  const alsoOff=compileRules(root,explicitFalse,{allowCreation:derive(explicitFalse)});
  assert.ok(!alsoOff.rules.some(rule=>rule.startsWith('c\t')));
  assert.equal(alsoOff.creation,'existing-files-only');
});
test('creation still refuses a writeAllow pattern naming .secvelope and a writable root that does not exist',()=>{
  const root=fixture();
  const secvelopePattern=policy(); secvelopePattern.dataAccess.allowCreate=true; secvelopePattern.dataAccess.readDeny=['.env']; secvelopePattern.dataAccess.writeAllow=['.secvelope/**'];
  assert.throws(()=>compileRules(root,secvelopePattern,{allowCreation:true}),{code:'KERNEL_CREATION_PATTERN_UNSUPPORTED'});
  const missingRoot=policy(); missingRoot.dataAccess.allowCreate=true; missingRoot.dataAccess.readDeny=['.env']; missingRoot.dataAccess.writeAllow=['missing/**'];
  assert.throws(()=>compileRules(root,missingRoot,{allowCreation:true}),{code:'KERNEL_CREATION_ROOT_REQUIRED'});
});
test('creation is refused only by a deny that covers the subtree outright or by an existing denied file inside it',()=>{
  const root=fixture();
  // readAllow and writeAllow name the same literal subtree with any-depth denies:
  // nothing denied exists under drafts/, so creation compiles (files the
  // workload creates there are never name-checked; that is the accepted cost).
  const coincident=policy(); coincident.dataAccess.readAllow=['drafts/**'];
  assert.equal(compileRules(root,coincident,{allowCreation:true}).creation,'safe-subtrees');
  // An existing file the read deny names, inside the read-granted creation
  // subtree, would become readable through the subtree grant: refused, file named.
  fs.writeFileSync(path.join(root,'drafts/.env'),'SYNTHETIC');
  assert.throws(()=>compileRules(root,coincident,{allowCreation:true}),err=>err.code==='KERNEL_CREATION_DENY_CONFLICT'&&err.detail.file==='drafts/.env'&&err.detail.kind==='read');
  // With reads granted elsewhere the same file trips the WRITE deny instead.
  const p2=policy(); p2.dataAccess.writeDeny=['**/.env*'];
  assert.throws(()=>compileRules(root,p2,{allowCreation:true}),err=>err.code==='KERNEL_CREATION_DENY_CONFLICT'&&err.detail.file==='drafts/.env'&&err.detail.kind==='write');
  fs.unlinkSync(path.join(root,'drafts/.env'));
  assert.equal(compileRules(root,p2,{allowCreation:true}).creation,'safe-subtrees');
  // Without creation the coincident policy compiles as before.
  assert.equal(compileRules(root,coincident,{allowCreation:false}).creation,'existing-files-only');
  // A deny nested inside the creation root cannot cover files the workload
  // creates beneath it; it is refused rather than silently unenforced.
  const nested=policy(); nested.dataAccess.writeDeny=['drafts/private/**'];
  assert.throws(()=>compileRules(root,nested,{allowCreation:true}),err=>err.code==='KERNEL_CREATION_DENY_CONFLICT'&&err.detail.nested===true&&err.detail.pattern==='drafts/private/**');
  // A deny elsewhere is unrelated to the grant and compiles.
  const elsewhere=policy(); elsewhere.dataAccess.writeDeny=['config/**'];
  assert.equal(compileRules(root,elsewhere,{allowCreation:true}).creation,'safe-subtrees');
});
test('creation grants a writable subtree without widening reads of an unrelated readDeny path',()=>{
  const root=fixture(), p=policy();
  p.dataAccess.allowCreate=true; p.dataAccess.readDeny=['.env'];
  const compiled=compileRules(root,p,{allowCreation:true});
  assert.ok(compiled.rules.includes('c\t/workspace/drafts'));
  assert.ok(compiled.rules.every(rule=>!rule.includes('.env')));
});
test('COMPILE-1: the grant limit counts one rule per readable file plus one listing rule, and refuses past 4096', t => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-grant-limit-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'docs'));
  for (let index = 0; index < 4095; index++) fs.writeFileSync(path.join(root, 'docs', `f${index}`), 'x');
  const p = () => ({ agentId: 'grant-limit-test', mode: 'enforce', identity: { role: 'developer' },
    dataAccess: { readAllow: ['docs/**'], readDeny: ['**/.env*'], writeAllow: [], writeDeny: [] }, toolActions: { allowed: ['Read'] } });
  const compiled = compileRules(root, p());
  assert.equal(compiled.rules.length, 4096);
  assert.equal(compiled.rules.filter(rule => rule.startsWith('r\t')).length, 4095);
  assert.deepEqual(compiled.rules.filter(rule => rule.startsWith('l\t')), ['l\t/workspace/docs']);
  fs.writeFileSync(path.join(root, 'docs', 'f4095'), 'x');
  assert.throws(() => compileRules(root, p()), { code: 'KERNEL_GRANT_LIMIT' });
});
test('COMPILE-5: a clean folder past the compaction size is one directory rule; guarded, linked and writable names stay out of it', t => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-compact-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'vendor/pkg'), { recursive: true });
  fs.mkdirSync(path.join(root, 'mixed'));
  for (let index = 0; index < 9000; index++) fs.writeFileSync(path.join(root, 'vendor/pkg', `f${index}`), 'x');
  for (let index = 0; index < 50; index++) fs.writeFileSync(path.join(root, 'mixed', `f${index}`), 'x');
  fs.writeFileSync(path.join(root, 'mixed/.env'), 'SECRET');
  const p = () => ({ agentId: 'compact-test', mode: 'enforce', identity: { role: 'developer' },
    dataAccess: { readAllow: ['vendor/**', 'mixed/**'], readDeny: ['**/.env*'], writeAllow: [], writeDeny: [] }, toolActions: { allowed: ['Read'] } });
  const first = compileRules(root, p());
  assert.ok(first.rules.includes('d\t/workspace/vendor'));
  assert.ok(first.rules.every(rule => !rule.includes('/workspace/vendor/')));
  assert.ok(first.rules.every(rule => !rule.includes('.env')));
  assert.ok(!first.rules.includes('d\t/workspace/mixed') && !first.rules.includes('d\t/workspace'));
  // A second name of a file inside the folder makes the folder ineligible: the grant follows the inode.
  fs.linkSync(path.join(root, 'vendor/pkg/f0'), path.join(root, 'vendor/pkg/linked'));
  // It falls back to per-file rules, which exceed the rule limit here and refuse rather than grant.
  assert.throws(() => compileRules(root, p()), { code: 'KERNEL_GRANT_LIMIT' });
});
test('COMPILE-2: the grant limit message states the real rule count and no file count', () => {
  const d = describeKernelError('KERNEL_GRANT_LIMIT');
  assert.deepEqual(d, { message: 'The policy grants more than the kernel can hold (more than 4096 rules: one per readable or writable file, one or two per creation root, and at most one per readAllow pattern with a wildcard).', next: 'Narrow the grants.' });
  assert.doesNotMatch(d.message, /128/);
  assert.match(d.message, /more than 4096 rules/);
});
test('COMPILE-3: the compile result and its mounts keep their keys in order', t => {
  const root = fixture();
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const result = compileRules(root, policy());
  assert.deepEqual(Object.keys(result), ['rules','policy','writableFiles','creationRoots','entriesExamined','creation','hookOnly','mounts','listingRoots','symlinks','withheld']);
  assert.deepEqual(Object.keys(result.mounts), ['writeDirectories','writeFiles','masks','privateMasks','droppedMasks','fileMasks','directoryMasks']);
});
test('COMPILE-5: the literal-run prefilter decides exactly what canonical glob matching decides', t => {
  const { glob, selfProtection } = require('../packages/core/index.js');
  // Every name differs by more than letter case, so the fixture is the same on case-sensitive
  // and case-insensitive volumes; mixed-case spellings are still exercised through the deny patterns.
  const files = ['src/App/Main.txt','src/Lib/SECRET.txt','SRC-UP/x.txt','Docs/a.md','Docs/B.MD','nested/a/Key1.txt','nested/a/key2.TXT',
    'nested/a/b/Key1.txt','keys/server.pem','keys/other.PEM','top.txt','Secret.txt','a/b/SECRET-notes.txt','a/b/notes.txt',
    'src/\u00fcn\u00ef/caf\u00e9.txt','src/\u65e5\u672c.txt','src/Caf\u00c9.txt','UPPER/CASE.TXT','q/a b.txt','q/a_b-c.d.txt'];
  const p = policy();
  p.dataAccess.readAllow = ['**/*.txt','src/**','Docs/*.md','**/CASE.TXT','q/a?b.txt','keys/**'];
  p.dataAccess.readDeny = ['**/Secret*','**/*.PEM','nested/*/Key?.txt','**/caf\u00e9.txt','src/*/secret.txt','a/b/*-notes*'];
  p.dataAccess.writeAllow = [];
  const root = project(Object.fromEntries(files.map(name => [name,'x'])));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const denies = [...p.dataAccess.readDeny, '.secvelope/**', '**/.secvelope/**', '.ringwall/**', '**/.ringwall/**', ...selfProtection.projectEntries('read')];
  const hit = (name, pattern, ci) => glob.globMatch(name, pattern, { caseInsensitive: ci }) ||
    (pattern.startsWith('**/') && glob.globMatch(path.join(root, name), pattern, { caseInsensitive: ci }));
  const expected = files.filter(name => p.dataAccess.readAllow.some(pattern => hit(name, pattern, false)) && !denies.some(pattern => hit(name, pattern, true)))
    .map(name => `r\t/workspace/${name}`).sort();
  const actual = compileRules(root, p).rules.filter(rule => rule.startsWith('r\t/workspace/') && !rule.endsWith('remote.json')).sort();
  assert.deepEqual(actual, expected);
  // Denied mixed-case and nested names stay denied; allowed ones stay granted.
  for (const denied of ['Secret.txt','a/b/SECRET-notes.txt','keys/other.PEM','keys/server.pem','nested/a/Key1.txt','nested/a/key2.TXT','src/Lib/SECRET.txt','src/Caf\u00c9.txt'])
    assert.ok(!actual.includes(`r\t/workspace/${denied}`), denied);
  for (const granted of ['top.txt','src/App/Main.txt','Docs/a.md','a/b/notes.txt'])
    assert.ok(actual.includes(`r\t/workspace/${granted}`), granted);
});
test('COMPILE-6: a malformed glob pattern is refused up front even when no file could match it', () => {
  const root = fixture();
  const p = policy();
  p.dataAccess.readDeny = ['**/.env*','x'.repeat(2049)];
  assert.throws(() => compileRules(root, p));
  fs.rmSync(root, { recursive: true, force: true });
});
test('COMPILE-7: a uniformly readable and writable large folder is one b rule; mixed, linked and denied trees and small folders keep exact per-file grants', t => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-compact-b-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'dep/pkg'), { recursive: true });
  fs.mkdirSync(path.join(root, 'mixed'));
  fs.mkdirSync(path.join(root, 'small'));
  for (let index = 0; index < 9000; index++) fs.writeFileSync(path.join(root, 'dep/pkg', `f${index}`), 'x');
  for (let index = 0; index < 5; index++) fs.writeFileSync(path.join(root, 'mixed', `f${index}`), 'x');
  for (let index = 0; index < 5; index++) fs.writeFileSync(path.join(root, 'small', `f${index}`), 'x');
  const p = () => ({ agentId: 'compact-b-test', mode: 'enforce', identity: { role: 'developer' },
    dataAccess: { readAllow: ['dep/**', 'mixed/**', 'small/**'], readDeny: ['**/.env*'], writeAllow: ['dep/**', 'small/**', 'mixed/f0'], writeDeny: [] }, toolActions: { allowed: ['Read'] } });
  const first = compileRules(root, p());
  // The uniform folder is exactly one b rule, with every file still writable and no broader rights.
  assert.deepEqual(first.rules.filter(rule => rule.startsWith('b\t/workspace/dep')), ['b\t/workspace/dep']);
  assert.ok(first.rules.every(rule => !rule.includes('/workspace/dep/')));
  assert.ok(!first.rules.includes('d\t/workspace/dep'));
  assert.equal(first.writableFiles.filter(rel => rel.startsWith('dep/')).length, 9000);
  assert.ok(first.mounts.writeDirectories.includes('dep'));
  // A mixed folder (one writable file among read-only ones) is never compacted into either rule.
  assert.ok(first.rules.every(rule => !/^[bd]\t\/workspace(\/mixed)?$/.test(rule)));
  assert.ok(first.rules.includes('b\t/workspace/mixed/f0') && first.rules.includes('r\t/workspace/mixed/f1'));
  // A small folder keeps its per-file rules.
  assert.ok(first.rules.includes('b\t/workspace/small/f0') && !first.rules.includes('b\t/workspace/small'));
  // A large mixed folder (one writable file among 9000 read-only ones) is not compacted: per-file rules exceed the limit.
  for (let index = 5; index < 9000; index++) fs.writeFileSync(path.join(root, 'mixed', `f${index}`), 'x');
  assert.throws(() => compileRules(root, p()), { code: 'KERNEL_GRANT_LIMIT' });
  for (let index = 5; index < 9000; index++) fs.unlinkSync(path.join(root, 'mixed', `f${index}`));
  // A hard link, a denied name or a symlink in the folder makes it ineligible; per-file rules then exceed the limit.
  fs.linkSync(path.join(root, 'dep/pkg/f0'), path.join(root, 'dep/pkg/linked'));
  assert.throws(() => compileRules(root, p()), { code: 'KERNEL_GRANT_LIMIT' });
  fs.unlinkSync(path.join(root, 'dep/pkg/linked'));
  fs.writeFileSync(path.join(root, 'dep/pkg/.env'), 'SECRET');
  // Unlike the cases around it, this one is refused earlier, by the mount planner: the denied name sits
  // inside a writable folder, so the 9000 writable files that share it with a denied file need separate
  // mounts, which exceeds the mount-record budget. That planner runs before the grant count is checked,
  // so the first refusal here is KERNEL_MOUNT_LIMIT; the mixed and hard-link cases still hit KERNEL_GRANT_LIMIT.
  assert.throws(() => compileRules(root, p()), { code: 'KERNEL_MOUNT_LIMIT' });
  fs.unlinkSync(path.join(root, 'dep/pkg/.env'));
  fs.symlinkSync('f1', path.join(root, 'dep/pkg/sym'));
  const linked = compileRules(root, p());
  assert.equal(linked.symlinks, 1);
  assert.ok(linked.rules.includes('b\t/workspace/dep'));
});
test('COMPILE-8: a small uniformly writable tree gets per-file b rules and never a directory rule', t => {
  const root = project({ 'dep/a.js': '1', 'dep/b.js': '1' });
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const p = policy();
  p.dataAccess.readAllow = ['dep/**'];
  p.dataAccess.writeAllow = ['dep/**'];
  const compiled = compileRules(root, p);
  assert.ok(compiled.rules.includes('b\t/workspace/dep/a.js') && compiled.rules.includes('b\t/workspace/dep/b.js'));
  assert.ok(compiled.rules.every(rule => !/^[bd]\t\/workspace(\/dep)?$/.test(rule)));
  assert.deepEqual([...compiled.writableFiles].sort(), ['dep/a.js', 'dep/b.js']);
});
test('COMPILE-4: an edit allowPaths grant reaches the mount planner as one folder mount', t => {
  const root = fixture();
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const p = policy();
  p.dataAccess.writeAllow = [];
  p.toolActions.edit = { allowPaths: ['drafts/**'] };
  const compiled = compileRules(root, p);
  assert.deepEqual([...compiled.writableFiles].sort(), ['drafts/existing.txt','drafts/orphan.txt']);
  assert.deepEqual(compiled.mounts, { writeDirectories: ['drafts'], writeFiles: [], masks: [], privateMasks: [], droppedMasks: 0, fileMasks: ['.env'], directoryMasks: ['.secvelope'] });
});
