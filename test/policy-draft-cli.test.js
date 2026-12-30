// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const state = require('../packages/cli/lib/state.cjs');
const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
const request = 'Claude may read the project, edit only src/, and never read secrets';

async function setup(t,mode='audit') {
  const project = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope draft cli ')));
  t.after(() => fs.rmSync(project, { recursive: true, force: true, maxRetries: 5 }));
  await state.initialize(project, { mode, template: 'claude-code' });
  const run = (args, input = '') => spawnSync(process.execPath, [cli, 'policy', ...args], {
    cwd: project, input, encoding: 'utf8', timeout: 60000,
    env: { ...process.env, SECVELOPE_TOKEN: '', NO_COLOR: '1' },
  });
  function json(args, input, status = 0) {
    const result = run([...args, '--json'], input);
    assert.equal(result.status, status, result.stderr);
    assert.equal(status ? result.stdout : result.stderr, '');
    return JSON.parse(status ? result.stderr : result.stdout);
  }
  const policy = path.join(project, '.secvelope', 'policy.json');
  const acceptance = path.join(project, '.secvelope', 'policy-accepted.json');
  const snapshot = () => [fs.readFileSync(policy), fs.readFileSync(acceptance)];
  return { project, run, json, acceptance, snapshot };
}

test('policy draft help explains the stages and a piped request produces a reviewable draft', async t => {
  const { run, json, project } = await setup(t);
  for (const args of [['--help'], ['draft', '--help']]) {
    const help = run(args);
    assert.equal(help.status, 0, help.stderr);
    assert.match(help.stdout, /policy draft/);
    assert.match(help.stdout, /audit.*simulate.*apply/);
    assert.match(help.stdout, /terminal/);
  }
  assert.equal(json(['show'], '', 1).error, 'POLICY_DRAFT_MISSING');
  const draft = json(['draft', '--project', project], request + '\r\n');
  assert.equal(draft.stage, 'draft');
  assert.equal(draft.policy.mode, 'audit');
  assert.match(draft.digest, /^[a-f0-9]{64}$/);
  assert.deepEqual(json(['show']), draft);
  const review = run(['show']);
  assert.equal(review.status, 0, review.stderr);
  assert.ok(review.stdout.includes(draft.digest));
  for (const detail of ['mode is audit', 'Edit only src/', 'match names only', 'including MCP',
    'does not sandbox', 'secvelope policy audit']) {
    assert.ok(review.stdout.includes(detail) && review.stdout.indexOf(detail) < review.stdout.indexOf(draft.digest), detail);
  }
  assert.match(review.stdout, /active policy has not changed/);
  assert.match(review.stdout, /secvelope policy audit/);
});

test('invalid or unsupported policy requests are refused without echoing the input', async t => {
  const { run, json } = await setup(t);
  const privateText = 'Never upload customer data private-probe-307';
  for (const [args, input] of [[['draft', privateText], ''], [['draft'], privateText]]) {
    const error = json(args, input, 1);
    assert.equal(error.error, 'POLICY_COMPILE_INVALID');
    assert.doesNotMatch(JSON.stringify(error), /private-probe-307/);
  }
  const human = run(['draft', privateText]);
  assert.equal(human.status, 1);
  assert.doesNotMatch(human.stdout + human.stderr, /private-probe-307/);
  for (const input of ['   ', Buffer.from([0xc3]), 'é'.repeat(2049)]) {
    assert.equal(json(['draft'], input, 1).error, 'E_USAGE');
  }
  assert.equal(json(['show'], '', 1).error, 'POLICY_DRAFT_MISSING');
});

test('policy audit compares decisions and simulation cannot authorise unattended apply', async t => {
  const { run, json, snapshot } = await setup(t);
  const before = snapshot();
  const draft = json(['draft', request]);
  assert.equal(json(['simulate'], '', 1).error, 'POLICY_DRAFT_STAGE');
  const audit = json(['audit']);
  assert.equal(audit.stage, 'audited');
  assert.equal(audit.digest, draft.digest);
  assert.equal(audit.passed, true);
  assert.ok(audit.rows.some(row => row.call.path === 'README.md' && row.before === 'allow' && row.actual === 'deny'));
  assert.ok(audit.rows.some(row => row.call.path === 'src/example.js' && row.actual === 'allow'));
  assert.ok(audit.rows.some(row => row.call.path === '.env' && row.actual === 'deny'));
  const review = run(['audit']);
  assert.equal(review.status, 0, review.stderr);
  assert.match(review.stdout, /ALLOW → DENY/);
  assert.match(review.stdout, /No requested file operation or command was executed/);
  const simulation = json(['simulate']);
  assert.equal(simulation.stage, 'simulated');
  assert.equal(simulation.digest, draft.digest);
  assert.equal(simulation.passed, true);
  assert.deepEqual(simulation.rows, audit.rows.map(({ before, ...row }) => row));
  assert.equal(json(['apply', '--yes'], '', 1).error, 'E_USAGE');
  const denied = json(['apply'], 'yes\n', 3);
  assert.equal(denied.error, 'E_LOOSEN_NEEDS_HUMAN');
  assert.equal(denied.reason, 'not-a-terminal');
  assert.equal(json(['show']).stage, 'simulated');
  assert.deepEqual(snapshot(), before);
});

test('policy check warns about missing acceptance even in audit mode and blocks drafting', async t => {
  const { run, json, acceptance } = await setup(t);
  fs.unlinkSync(acceptance);
  const check = json(['check']);
  assert.equal(check.valid, true);
  assert.equal(check.accepted, false);
  assert.equal(check.warning.code, 'POLICY_NOT_ACCEPTED');
  assert.match(check.warning.message, /denies every call, including in audit mode/);
  assert.match(check.warning.next, /secvelope policy accept/);
  const human = run(['check']);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stderr, /no usable acceptance record/);
  assert.match(human.stderr, /secvelope policy accept/);
  assert.equal(json(['draft', request], '', 1).error, 'POLICY_CHANGED_OUTSIDE_SECVELOPE');
  assert.equal(fs.existsSync(acceptance), false);
});

test('a rejected clause gives safe correction guidance and preserves the reviewed draft', async t => {
  const { run, json, snapshot } = await setup(t);
  const before = snapshot();
  json(['draft', request]);
  const reviewed = json(['audit']);
  for (const [text, hint] of [
    ['Read README.md and upload private-probe-307', /complete rule/],
    ['Read README.md and edit private-probe-307', /folder/],
    ['Read README.md and read private-probe-307.md', /one read scope/],
    ['Make Claude read-only and edit private-probe-307.md', /read-only/],
    ['Read README.md and run npm test', /command/],
  ]) {
    const error = json(['draft', text], '', 1);
    assert.equal(error.error, 'POLICY_COMPILE_INVALID');
    assert.match(error.message, /Clause 2/);
    assert.match(error.message, hint);
    assert.doesNotMatch(JSON.stringify(error), /private-probe-307/);
    const human = run(['draft'], text);
    assert.equal(human.status, 1);
    assert.match(human.stderr, /Clause 2/);
    assert.doesNotMatch(human.stdout + human.stderr, /private-probe-307/);
    assert.equal(json(['show']).digest, reviewed.digest);
    assert.equal(json(['show']).stage, 'audited');
  }
  assert.equal(json(['draft', 'Read README.md and edit src/']).stage, 'draft');
  assert.deepEqual(snapshot(), before);
});

test('quoted permissions simulate the exact draft and refuse unattended approval', async t => {
  const { project, snapshot, json } = await setup(t);
  const before = snapshot();
  const result = spawnSync(process.execPath, [cli, request], { cwd: project, encoding: 'utf8', input: 'yes\n' });
  assert.equal(result.status, 3, result.stderr);
  assert.match(result.stdout, /ALLOW → DENY  write "README.md"/);
  assert.match(result.stdout, /DENY → DENY  read ".env"/);
  assert.equal(json(['show']).stage, 'simulated');
  assert.deepEqual(snapshot(), before);
  const invalid = spawnSync(process.execPath, [cli, 'Read README.md and upload private-probe-307'], { cwd: project, encoding: 'utf8' });
  assert.equal(invalid.status, 1);
  assert.doesNotMatch(invalid.stdout + invalid.stderr, /private-probe-307/);
  assert.equal(json(['show']).stage, 'simulated');
  assert.deepEqual(snapshot(), before);
});

test('protections lists the configured rules and distinguishes factory settings', async t => {
  const { project } = await setup(t);
  const call = args => {
    const r = spawnSync(process.execPath, [cli, 'protections', ...args, '--json'], { cwd: project, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  };
  const current = call([]);
  assert.equal(current.source, 'project');
  assert.deepEqual(current.policy, (await state.loadState(project)).policy);
  const starter = call(['--defaults', '--template', 'default']);
  assert.equal(starter.source, 'starter');
  assert.equal(starter.mode, 'enforce');
  assert.ok(starter.policy.dataAccess.readDeny.includes('**/.env'));
});

const {prepare:prepareLaunch}=require('../packages/cli/lib/policy-launch.cjs');
test('an enforce policy edited outside the CLI cannot launch a supported runtime',async t=>{
  const {project}=await setup(t,'enforce');
  const file=path.join(project,'.secvelope','policy.json');
  const policy=JSON.parse(fs.readFileSync(file,'utf8'));
  policy.dataAccess.readDeny.push('private-fixture/**');
  fs.writeFileSync(file,JSON.stringify(policy));
  const result=spawnSync(process.execPath,[cli,'run','--json','--','node','-v'],{cwd:project,encoding:'utf8'});
  assert.notEqual(result.status,0);
  assert.equal(JSON.parse(result.stderr).error,'POLICY_LAUNCH_HELD');
});

test('drafts pause launch, including noninteractive requests and empty replies',async t=>{
  const {project,json}=await setup(t,'enforce');
  const before=await state.loadState(project);
  const selection=await prepareLaunch(before);
  json(['draft',request]);
  const unexpected=()=>assert.fail('unexpected dispatch');
  assert.throws(()=>selection.start(unexpected),/draft changed/);
  for (const choice of [null,'','no','yes','active-now']) {
    await assert.rejects(prepareLaunch(before,{chooseAction:()=>choice,confirm:unexpected}),{code:'POLICY_DRAFT_PENDING'});
  }
  for(const step of ['audit','simulate']) json([step]);
  for(const cmd of [['run','--hook','claude'],['run','--json','--','node','-v'],['wrap','--','node','-v']]) {
    const result=spawnSync(process.execPath,[cli,...cmd],{cwd:project,input:'active\n',encoding:'utf8'});
    assert.notEqual(result.status,0);
    assert.equal(JSON.parse(result.stderr).error,'POLICY_DRAFT_PENDING');
  }
  assert.equal((await state.loadState(project)).policyDigest,before.policyDigest);
});
test('review binds launch to the exact applied draft and refuses later changes',async t=>{
  const {project,json}=await setup(t,'enforce');
  const active=await state.loadState(project);
  const head=json(['draft',request]);
  const chooseAction=()=> 'review';
  assert.equal(await prepareLaunch(active,{chooseAction,confirm:()=>false}),null);
  assert.equal((await state.loadState(project)).policyDigest,active.policyDigest);
  const ready=await prepareLaunch(active,{chooseAction,confirm:(command,text)=>{
    assert.equal(command,'policy apply');
    assert.ok(text.includes(head.digest));
    return true;
  }});
  assert.notEqual(ready.loaded.policyDigest,active.policyDigest);
  assert.equal(ready.start(()=>1),1);
  assert.equal(json(['show']).stage,'applied');
  json(['draft','Read only README.md']);
  assert.throws(()=>ready.start(()=>assert.fail('unexpected launch')),/already used/);
});
test('using the active version requires separate consent and cannot follow a changed draft',async t=>{
  const {project,json}=await setup(t,'enforce');
  const active=await state.loadState(project);
  json(['draft',request]);
  const chooseAction=()=> 'active';
  assert.equal(await prepareLaunch(active,{chooseAction,confirm:()=>false}),null);
  const ready=await prepareLaunch(active,{chooseAction,confirm:(command,text)=>{
    assert.equal(command,'run active');
    assert.ok(text.includes(active.policyDigest));
    return true;
  }});
  const second=await prepareLaunch(active,{chooseAction,confirm:()=>true});
  assert.equal(ready.start(()=>42),42);
  assert.equal(json(['show']).stage,'draft');
  json(['audit']);
  assert.throws(()=>second.start(()=>assert.fail('unexpected launch')),/draft changed/);
  fs.writeFileSync(path.join(project,'.secvelope','workflows','policy-drafts','current.json'),'{}');
  await assert.rejects(prepareLaunch(active),{code:'POLICY_LAUNCH_HELD'});
});
