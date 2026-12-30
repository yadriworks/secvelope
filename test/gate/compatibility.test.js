// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Documented, deliberate divergences from the private source behavior. Each
// test names the divergence so it cannot silently regress back to the
// source's more permissive behavior.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('@yadriworks/secvelope-core');

function tmpRoot(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gate-compat-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function nowIso() { return new Date().toISOString(); }

test('COMPAT-1: frozen mode always denies, even when policy would otherwise allow everything', t => {
  const root = tmpRoot(t);
  fs.writeFileSync(path.join(root, 'a.txt'), 'x');
  const gate = core.createGate({
    policy: { agentId: 'a', mode: 'frozen', identity: { role: 'r' }, dataAccess: { readAllow: ['**/*'] }, toolActions: {} }, root,
  });
  const out = gate.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: { file_path: 'a.txt' }, occurredAt: nowIso() });
  assert.equal(out.record.effectiveDecision, 'deny');
});

test('COMPAT-2: unknownTools:"audit" cannot rescue an explicit tool deny', t => {
  const root = tmpRoot(t);
  const gate = core.createGate({
    policy: {
      agentId: 'a', mode: 'enforce', identity: { role: 'r' }, dataAccess: {},
      toolActions: { denied: ['Task'] }, unknownTools: 'audit',
    }, root,
  });
  const out = gate.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Task', toolInput: {}, occurredAt: nowIso() });
  assert.equal(out.record.effectiveDecision, 'deny');
});

test('COMPAT-3: subprocessPolicy:"audit" only makes the opaque-interpreter criterion advisory; explicit path denies still block', t => {
  const root = tmpRoot(t);
  fs.writeFileSync(path.join(root, 'secret.env'), 'x');
  const gate = core.createGate({
    policy: {
      agentId: 'a', mode: 'enforce', identity: { role: 'r' },
      dataAccess: { readAllow: ['**/*'], readDeny: ['**/*.env'] }, toolActions: { bash: { allow: ['cat *', 'python *'] } }, subprocessPolicy: 'audit',
    }, root,
  });
  const out = gate.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Bash', toolInput: { command: 'cat secret.env' }, occurredAt: nowIso() });
  assert.equal(out.record.effectiveDecision, 'deny');
  assert.equal(out.record.policyPointer, '/dataAccess/readDeny/0');
  const advisory = gate.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Bash', toolInput: { command: 'python script.py' }, occurredAt: nowIso() });
  assert.equal(advisory.record.originalDecision, 'deny');
  assert.equal(advisory.record.effectiveDecision, 'allow');
  assert.equal(advisory.record.ruleId, 'SUBPROCESS_AUDIT');
  const gate2 = core.createGate({
    policy: {
      agentId: 'a', mode: 'enforce', identity: { role: 'r', authorityLevel: 'analyst' },
      dataAccess: {}, toolActions: {}, subprocessPolicy: 'audit',
    }, root,
  });
  const out2 = gate2.evaluate({ decisionId: 'd', sessionId: 's', toolName: 'Bash', toolInput: { command: 'python script.py' }, occurredAt: nowIso() });
  assert.equal(out2.record.effectiveDecision, 'deny');
  assert.equal(out2.record.ruleId, 'AUTHORITY_ANALYST');
});

test('COMPAT-4: an absolute allow pattern lexically inside the project whose alias resolves outside is rejected, not silently converted to an external grant', t => {
  const root = tmpRoot(t);
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'gate-outside-'));
  t.after(() => fs.rmSync(outside, { recursive: true, force: true }));
  const aliasInsideProject = path.join(root, 'alias-link');
  fs.symlinkSync(outside, aliasInsideProject);
  assert.throws(() => core.createGate({
    policy: { agentId: 'a', identity: { role: 'r' }, dataAccess: { writeAllow: [`${aliasInsideProject}/**`] }, toolActions: {} }, root,
  }), /GATE_EXTERNAL_SCOPE_UNSUPPORTED|GATE_ROOT_INVALID/);
});

test('COMPAT-5: gate admission rejects an otherwise W1-valid oversized agentId rather than truncating it', t => {
  const root = tmpRoot(t);
  const longAgentId = 'a'.repeat(200);
  assert.throws(() => core.createGate({
    policy: { agentId: longAgentId, identity: { role: 'r' }, dataAccess: {}, toolActions: {} }, root,
  }), /GATE_POLICY_INVALID/);
});

test('COMPAT-6: an unresolved policy `extends` is rejected — the caller must resolve parents through W1 first', t => {
  const root = tmpRoot(t);
  assert.throws(() => core.createGate({
    policy: { extends: 'base', agentId: 'a', identity: { role: 'r' }, dataAccess: {}, toolActions: {} }, root,
  }), /GATE_POLICY_INVALID/);
});

// This external composition fixture checks the interface ordering only. It is
// not the W3 writer, durability proof, or an exactly-once execution guarantee.
test('COMPAT-ACK: pending/rejected receipt commitment never permits execution; committed allow executes once', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gate-ack-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const gate = core.createGate({ policy: { agentId: 'a', mode: 'enforce', identity: { role: 'r' }, dataAccess: { readAllow: ['**/*'], readDeny: ['secret.txt'] }, toolActions: {} }, root });
  const call = file => ({ decisionId: 'd', sessionId: 's', toolName: 'Read', toolInput: { file_path: file }, occurredAt: '2026-09-25T00:00:00.000Z' });
  let executions = 0;
  const compose = async (request, writer) => {
    const output = gate.evaluate(request);
    await writer.writeDecision(output.record);
    if (output.record.effectiveDecision === 'allow') executions += 1;
    return output;
  };
  let acknowledge;
  const pending = compose(call('ok.txt'), { writeDecision: record => {
    assert.ok(Object.isFrozen(record)); assert.equal(record.version, 1);
    return new Promise(resolve => { acknowledge = resolve; });
  } });
  await Promise.resolve(); assert.equal(executions, 0);
  acknowledge({ committed: true }); await pending; assert.equal(executions, 1);
  await assert.rejects(compose(call('ok.txt'), { writeDecision: async () => { throw new Error('commit-refused'); } }), /commit-refused/);
  assert.equal(executions, 1);
  let denies = 0;
  await compose(call('secret.txt'), { writeDecision: async record => { assert.equal(record.effectiveDecision, 'deny'); denies += 1; } });
  assert.equal(denies, 1); assert.equal(executions, 1);
});

function matrixPolicy(extra = {}) {
  return {agentId:'fixture-agent',mode:'enforce',identity:{role:'fixture-role'},dataAccess:{readAllow:['**'],writeAllow:['**']},
    toolActions:{allowed:['Task','mcp__fixture_*'],bash:{allow:['*']},api:{allow:['https://example.test/**']}},...extra};
}
function matrixGate(root,extra = {},options = {}) {return core.createGate({root,policy:matrixPolicy(extra),...options});}
function matrixCall(gate,toolName='Read',toolInput={file_path:'ok.txt'}) {
  return gate.evaluate({decisionId:'fixture-decision',sessionId:'fixture-session',toolName,toolInput,occurredAt:'2026-01-01T00:00:00.000Z'}).record;
}
function matrixTools() {
  return [['Read',{file_path:'ok.txt'}],['Write',{file_path:'ok.txt',content:'synthetic'}],
    ['Edit',{file_path:'ok.txt',old_string:'a',new_string:'b'}],['MultiEdit',{file_path:'ok.txt',edits:[{old_string:'a',new_string:'b'}]}],
    ['NotebookEdit',{notebook_path:'ok.txt',new_source:'synthetic'}],['Bash',{command:'echo hi'}],
    ['Glob',{path:'.',pattern:'*.txt'}],['Grep',{path:'.',pattern:'synthetic'}],
    ['WebFetch',{url:'https://example.test/resource'}],['WebSearch',{query:'synthetic'}],['Task',{}],['mcp__fixture_read',{}]];
}

test('COMPAT-M1: explicit identity admission and immutable persona/environment binding',t=>{
  const root=tmpRoot(t);
  for(const policy of [undefined,null,'policy.json',{},matrixPolicy({agentId:''}),matrixPolicy({agentId:'x'.repeat(129)})]) {
    const options=policy===undefined?{root}:{root,policy};
    assert.throws(()=>core.createGate(options),{code:'GATE_POLICY_INVALID'});
  }
  assert.throws(()=>matrixGate(root,{}, {agentId:'caller'}),{code:'GATE_CONFIG_INVALID'});
  for(const personas of [undefined,[],['fixture-agent']]) {
    const identity={role:'fixture-role'};
    if(personas!==undefined) identity.allowedPersonas=personas;
    const out=matrixCall(matrixGate(root,{identity}));
    assert.equal(out.effectiveDecision,'allow');assert.equal(out.agentId,'fixture-agent');
  }
  assert.equal(matrixCall(matrixGate(root,{identity:{role:'fixture-role',allowedPersonas:['other']}})).effectiveDecision,'deny');
  const policy=matrixPolicy({identity:{role:'fixture-role',allowedPersonas:['fixture-agent'],environmentScope:['test-zone']}});
  let calls=0;
  const g=core.createGate({root,policy,environment:'test-zone',layers:{riskReader:()=>{calls+=1;return null;}}});
  policy.agentId='changed';policy.identity.allowedPersonas.push('changed');policy.identity.environmentScope.push('other-zone');
  for(const addition of [{agentId:'caller'},{environment:'other-zone'},{root:'/elsewhere'}])
    assert.throws(()=>g.evaluate({decisionId:'d',sessionId:'s',toolName:'Read',toolInput:{file_path:'ok.txt'},occurredAt:'2026-01-01T00:00:00.000Z',...addition}),{code:'GATE_INPUT_INVALID'});
  assert.equal(calls,0);
  const out=matrixCall(g);assert.equal(out.agentId,'fixture-agent');assert.equal(out.effectiveDecision,'allow');
  assert.equal(matrixCall(matrixGate(root,{identity:{role:'fixture-role',environmentScope:['test-zone']}},{environment:'other-zone'})).effectiveDecision,'deny');
});

test('COMPAT-M2: every admitted authority has positive controls and exact denied tool effects',t=>{
  const root=tmpRoot(t);
  const commands=[['echo hi','plain'],['echo hi > ok.txt','write'],['curl https://example.test','egress'],['python script.py','interpreter'],['sudo true','privilege']];
  for(const authority of ['read-only','monitor-only','advisory-only','analyst','deploy-uat-only','standard']) {
    const g=matrixGate(root,{identity:{role:'fixture-role',authorityLevel:authority}});
    assert.equal(matrixCall(g).effectiveDecision,'allow',authority);
    for(const [name,input] of matrixTools().filter(([name])=>['Write','Edit','MultiEdit','NotebookEdit'].includes(name)))
      assert.equal(matrixCall(g,name,input).effectiveDecision,['read-only','monitor-only'].includes(authority)?'deny':'allow',`${authority}:${name}`);
    for(const [command,effect] of commands) {
      const denied=['read-only','advisory-only'].includes(authority) || (authority==='monitor-only'&&effect!=='plain') ||
        (authority==='analyst'&&['egress','interpreter','privilege'].includes(effect)) || (['standard','deploy-uat-only'].includes(authority)&&effect==='privilege');
      assert.equal(matrixCall(g,'Bash',{command}).effectiveDecision,denied?'deny':'allow',`${authority}:${effect}`);
    }
  }
  assert.throws(()=>matrixGate(root,{identity:{role:'fixture-role',authorityLevel:'unrecognized'}}),{code:'GATE_POLICY_INVALID'});
  const production=matrixGate(root,{identity:{role:'fixture-role',authorityLevel:'deploy-uat-only',environmentScope:['production']}},{environment:'production'});
  for(const [name,input] of matrixTools()) assert.equal(matrixCall(production,name,input).effectiveDecision,'deny',name);
});

test('COMPAT-M3: explicit tool denial covers every built-in and generic profile with stable rule pointers',t=>{
  const root=tmpRoot(t);
  for(const [name,input] of matrixTools()) {
    const allowed=matrixGate(root);
    assert.equal(matrixCall(allowed,name,input).effectiveDecision,'allow',name);
    const g=matrixGate(root,{toolActions:{allowed:['*'],denied:[name],bash:{allow:['*']},api:{allow:['https://example.test/**']}}});
    const out=matrixCall(g,name,input);
    assert.equal(out.effectiveDecision,'deny',name);assert.equal(out.policyPointer,'/toolActions/denied/0');
    assert.match(out.ruleId,/^R-/);
  }
  const wildcard=matrixGate(root,{toolActions:{allowed:['mcp__fixture_*'],denied:['mcp__fixture_*']}});
  assert.equal(matrixCall(wildcard,'mcp__fixture_read',{}).effectiveDecision,'deny');
  assert.equal(matrixCall(matrixGate(root),'mcp__fixture_read',{}).effectiveDecision,'allow');
  assert.equal(matrixCall(matrixGate(root),'mcp__unlisted_read',{}).effectiveDecision,'deny');
});

test('COMPAT-M4: unknown controls and all policy modes preserve immutable original/effective decisions',t=>{
  const root=tmpRoot(t),modes=['enforce','audit','shadow','dry-run','frozen'];
  for(const mode of modes) {
    const ordinary=matrixCall(matrixGate(root,{mode,dataAccess:{readAllow:['**'],readDeny:['blocked.txt']}}),'Read',{file_path:'blocked.txt'});
    assert.equal(ordinary.originalDecision,'deny');assert.equal(ordinary.mode,mode);
    assert.equal(ordinary.effectiveDecision,['enforce','frozen'].includes(mode)?'deny':'allow');
    assert.ok(Object.isFrozen(ordinary)&&Object.isFrozen(ordinary.reasonCodes));
    assert.ok(!JSON.stringify(ordinary).includes('blocked.txt'));
    const bash=matrixCall(matrixGate(root,{mode,toolActions:{bash:{allow:['*'],deny:['echo *']}}}),'Bash',{command:'echo blocked'});
    assert.equal(bash.originalDecision,'deny');assert.equal(bash.effectiveDecision,['enforce','frozen'].includes(mode)?'deny':'allow');
    for(const unknownTools of ['deny','audit']) {
      const out=matrixCall(matrixGate(root,{mode,unknownTools}),'unlisted',{});
      assert.equal(out.originalDecision,'deny');
      assert.equal(out.effectiveDecision,mode==='frozen'||(mode==='enforce'&&unknownTools==='deny')?'deny':'allow');
    }
    const hard=matrixGate(root,{mode},{layers:{riskReader:()=>undefined}});
    assert.equal(matrixCall(hard).effectiveDecision,'deny');
  }
  assert.throws(()=>matrixGate(root,{mode:'unexpected'}),{code:'GATE_POLICY_INVALID'});
});

test('COMPAT-M5: resolved inheritance preserves restrictive modes, denies and explicit-empty grants',t=>{
  const root=tmpRoot(t);
  for(const [parentMode,childMode] of [['enforce','audit'],['audit','enforce']]) {
    const parent=matrixPolicy({mode:parentMode,dataAccess:{readAllow:['**'],readDeny:['blocked.txt']}});
    const resolved=core.loadPolicy({extends:'fixture-parent',mode:childMode},{resolveParent:()=>parent});
    assert.equal(resolved.mode,'enforce');
    const out=matrixCall(core.createGate({root,policy:resolved}),'Read',{file_path:'blocked.txt'});
    assert.equal(out.effectiveDecision,'deny');assert.equal(out.mode,'enforce');
    assert.equal(out.policyPointer,'/dataAccess/readDeny/0');
    const narrowed=core.loadPolicy({extends:'fixture-parent',mode:'enforce',dataAccess:{readAllow:[]}},{resolveParent:()=>parent});
    assert.equal(matrixCall(core.createGate({root,policy:narrowed})).effectiveDecision,'deny');
  }
  assert.throws(()=>core.loadPolicy({extends:'fixture-parent',dataAccess:{readAllow:['outside/**']}},{resolveParent:()=>matrixPolicy()}),{code:'POLICY_INVALID'});
});

test('COMPAT-M6: unsupported policy, override and cached-allow controls reject without permissive fallback',t=>{
  const root=tmpRoot(t);
  for(const field of ['unreviewedRisk','modelOverride','failBehavior','transport','cloud'])
    assert.throws(()=>matrixGate(root,{...Object.fromEntries([[field,{allow:true}]])}),{code:'GATE_POLICY_INVALID'});
  assert.throws(()=>matrixGate(root,{contentGuardrails:{provider:'local',failBehavior:'open'}}),{code:'GATE_POLICY_INVALID'});
  assert.throws(()=>matrixGate(root,{}, {layers:{allowTool:()=>true}}),{code:'GATE_CONFIG_INVALID'});
  for(const layerName of ['rateLimiter','riskReader','tighteningReader','beaconReader']) {
    const g=matrixGate(root,{}, {layers:Object.fromEntries([[layerName,()=>({decision:'allow',ruleId:'fixture',reasonCode:'fixture'})]])});
    assert.equal(matrixCall(g).effectiveDecision,'deny');
  }
  const g=matrixGate(root);
  for(let i=0;i<4;i+=1) assert.equal(matrixCall(g,'unlisted',{attested:true,confidence:1,allowTool:true}).effectiveDecision,'deny');
});

test('COMPAT-M7: each subtractive provider reads fresh immutable facts and never locally clears external denial',t=>{
  const root=tmpRoot(t),names=['rateLimiter','riskReader','tighteningReader','beaconReader'];
  for(const name of names) {
    let deny=false,calls=0;const seen=[];
    const callback=fact=>{
      calls+=1;seen.push(fact);
      assert.ok(Object.isFrozen(fact)&&Object.isFrozen(fact.toolInput)&&Object.isFrozen(fact.observations));
      assert.ok(fact.observations.length>=1);assert.match(fact.inputDigest,/^[a-f0-9]{64}$/);
      if(fact.toolName!=='Bash') assert.ok(fact.observations.length>=2);
      return deny?{decision:'deny',ruleId:'fixture-provider',reasonCode:'FIXTURE_PROVIDER_DENY'}:null;
    };
    const options={layers:Object.fromEntries([[name,callback]])},g=matrixGate(root,{},options);
    assert.equal(matrixCall(g).effectiveDecision,'allow');
    deny=true;
    for(const [tool,input] of [['Read',{file_path:'ok.txt'}],['Write',{file_path:'ok.txt'}],['Bash',{command:'echo hi'}]]) {
      const out=matrixCall(g,tool,input);
      assert.equal(out.effectiveDecision,'deny');assert.equal(out.layer,name);assert.equal(out.ruleId,'fixture-provider');assert.equal(out.policyPointer,null);
    }
    assert.equal(matrixCall(matrixGate(root,{},options)).effectiveDecision,'deny');
    deny=false;assert.equal(matrixCall(g).effectiveDecision,'allow');
    assert.equal(calls,6);assert.notEqual(seen.at(0),seen.at(1));
  }
  assert.equal(matrixCall(matrixGate(root)).effectiveDecision,'allow');
});

test('COMPAT-M8: subtractive provider order and ordinary versus malformed results remain distinct in every mode',t=>{
  const root=tmpRoot(t),names=['rateLimiter','riskReader','tighteningReader','beaconReader'];
  for(let stop=0;stop<names.length;stop+=1) {
    const calls=[];
    const layers=Object.fromEntries(names.map((name,index)=>[name,()=>{calls.push(name);return index===stop?{decision:'deny',ruleId:'fixture-order',reasonCode:'FIXTURE_ORDER'}:null;}]));
    assert.equal(matrixCall(matrixGate(root,{}, {layers})).layer,names.at(stop));
    assert.deepEqual(calls,names.slice(0,stop+1));
  }
  for(const name of names) for(const mode of ['enforce','audit','shadow','dry-run','frozen']) {
    const layer=()=>({decision:'deny',ruleId:'fixture',reasonCode:'FIXTURE_DENY'});
    const out=matrixCall(matrixGate(root,{mode},{layers:Object.fromEntries([[name,layer]])}));
    assert.equal(out.originalDecision,'deny');assert.equal(out.effectiveDecision,['enforce','frozen'].includes(mode)?'deny':'allow');
    for(const callback of [()=>undefined,()=>Promise.resolve(null),()=>({}),()=>{throw new Error('private-marker');}]) {
      const hard=matrixCall(matrixGate(root,{mode},{layers:Object.fromEntries([[name,callback]])}));
      assert.equal(hard.effectiveDecision,'deny');assert.ok(!JSON.stringify(hard).includes('private-marker'));
      if(mode!=='frozen') assert.ok(hard.reasonCodes.includes('LAYER_UNAVAILABLE'));
    }
  }
});

test('COMPAT-M9: separate roots and policy/layer snapshots cannot authorize one another',t=>{
  const rootA=tmpRoot(t),rootB=tmpRoot(t),policy=matrixPolicy({dataAccess:{readAllow:['ok.txt']}});
  const first=core.createGate({root:rootA,policy});
  policy.dataAccess.readAllow.push('blocked.txt');policy.mode='audit';
  const second=matrixGate(rootB,{dataAccess:{readAllow:['blocked.txt']}});
  assert.equal(matrixCall(first).effectiveDecision,'allow');
  assert.equal(matrixCall(first,'Read',{file_path:'blocked.txt'}).effectiveDecision,'deny');
  assert.equal(matrixCall(second,'Read',{file_path:'blocked.txt'}).effectiveDecision,'allow');
  assert.equal(matrixCall(first,'Read',{file_path:path.join(rootB,'ok.txt')}).effectiveDecision,'deny');
  assert.equal(matrixCall(second).effectiveDecision,'deny');
});

test('COMPAT-M10: API rules and generic nested path constraints precede broader tool permission',t=>{
  const root=tmpRoot(t),g=matrixGate(root,{dataAccess:{readAllow:['**'],writeAllow:['**'],readDeny:['blocked.txt']},toolActions:{allowed:['*'],api:{allow:['https://example.test/**'],deny:['https://example.test/private*']}}});
  assert.equal(matrixCall(g,'WebFetch',{url:'https://example.test/public'}).effectiveDecision,'allow');
  const api=matrixCall(g,'WebFetch',{url:'https://example.test/private'});
  assert.equal(api.effectiveDecision,'deny');assert.equal(api.policyPointer,'/toolActions/api/deny/0');
  assert.equal(matrixCall(matrixGate(root,{toolActions:{allowed:['*']}}),'WebFetch',{url:'https://example.test/public'}).effectiveDecision,'deny');
  assert.equal(matrixCall(g,'mcp__fixture_read',{nested:{paths:['./blocked.txt']}}).effectiveDecision,'deny');
  assert.equal(matrixCall(g,'mcp__fixture_read',{nested:{paths:['./ok.txt']}}).effectiveDecision,'allow');
  const unknown=matrixGate(root,{unknownTools:'audit',dataAccess:{readDeny:['blocked.txt']},toolActions:{allowed:[]}});
  assert.equal(matrixCall(unknown,'unlisted',{nested:['./blocked.txt']}).effectiveDecision,'deny');
});

test('COMPAT-M11: searches need scope and cannot use filters to conceal denied subtrees',t=>{
  const root=tmpRoot(t);fs.mkdirSync(path.join(root,'data'));fs.mkdirSync(path.join(root,'safe'));
  const g=matrixGate(root,{dataAccess:{readAllow:['**'],readDeny:['data/blocked.txt']}});
  for(const tool of ['Glob','Grep']) {
    const input=tool==='Glob'?{pattern:'*.txt'}:{pattern:'synthetic',glob:'*.txt'};
    assert.equal(matrixCall(g,tool,{...input,path:'data'}).effectiveDecision,'deny');
    assert.equal(matrixCall(g,tool,input).effectiveDecision,'deny');
    assert.equal(matrixCall(g,tool,{...input,path:'safe'}).effectiveDecision,'allow');
    assert.equal(matrixCall(matrixGate(root,{dataAccess:{readAllow:[]}}),tool,{...input,path:'safe'}).effectiveDecision,'deny');
    const outside=tmpRoot(t);
    assert.equal(matrixCall(g,tool,{...input,path:outside}).effectiveDecision,'deny');
  }
});

test('COMPAT-M12: deterministic indirection denial needs no backend',t=>{
  const root=tmpRoot(t),g=matrixGate(root);
  // echo $(echo synthetic) is a read-only substitution now; eval of one is still indirection.
  const out=matrixCall(g,'Bash',{command:'eval "$(echo synthetic)"'});
  assert.equal(out.originalDecision,'deny');assert.equal(out.effectiveDecision,'deny');
  assert.equal(out.ruleId,'BASH_INDIRECTION');
  assert.equal(matrixCall(g,'Bash',{command:'echo synthetic'}).effectiveDecision,'allow');
});

test('COMPAT-M13: unsupported guardrail controls are rejected with the schema edition indication',t=>{
  const root=tmpRoot(t);
  const options=[{pii:{patterns:['synthetic-pattern']}},{severityThreshold:'low'},{injection:{severityThreshold:'low'}},{direction:'output'},{contentSafety:{direction:'output'}},
    {provider:'custom'},{provider:'remote'},{failBehavior:'open'},{outputValidation:{requireJson:true}}];
  for(const option of options) {
    const policy=matrixPolicy({contentGuardrails:{provider:'local',...option}});
    const validation=core.validatePolicy(policy);
    // injection, unsafe and pii are known family keys that take only a fixed action word, never an object or a pattern.
    assert.equal(validation.valid,false);assert.ok(validation.errors.some(error=>error.includes('unknown field in schema')||error.includes('unsupported value; expected')||error.includes('unsupported enum value')));
    assert.throws(()=>core.createGate({root,policy}),{code:'GATE_POLICY_INVALID'});
  }
});

require('./fixtures/equivalence-cases')(core, test);

test('COMPAT-M14: named script and notebook interpreters remain opaque after a permitted script write', t => {
  const root = tmpRoot(t);
  const policy = { subprocessPolicy: 'deny', dataAccess: { readAllow: ['**'], writeAllow: ['**'], readDeny: ['private/**'] } };
  const gate = matrixGate(root, policy);
  for (const command of ['Rscript analysis.R', 'jupyter nbconvert --execute notebook.ipynb', 'node script.js', 'python3 script.py']) {
    const record = matrixCall(gate, 'Bash', { command });
    assert.equal(record.effectiveDecision, 'deny', command);
    assert.equal(record.ruleId, 'SUBPROCESS_DENY', command);
  }
  const written = matrixCall(gate, 'Write', { file_path: 'script.py', content: 'print("synthetic")' });
  assert.equal(written.effectiveDecision, 'allow');
  const run = matrixCall(gate, 'Bash', { command: 'python3 script.py' });
  assert.equal(run.effectiveDecision, 'deny'); assert.equal(run.ruleId, 'SUBPROCESS_DENY');
  assert.equal(matrixCall(gate, 'Read', { file_path: 'private/data.txt' }).effectiveDecision, 'deny');
  assert.equal(matrixCall(gate, 'Write', { file_path: 'private/data.txt' }).effectiveDecision, 'deny');
  assert.equal(matrixCall(gate, 'Bash', { command: 'Rscript --version' }).effectiveDecision, 'allow');
  assert.equal(fs.existsSync(path.join(root, 'script.py')), false, 'these are ordered gate decisions, not shell or write execution');
});

test('COMPAT-M15: tab-separated command words and chained segments retain normalized rules', t => {
  const root = tmpRoot(t);
  const gate = matrixGate(root, { toolActions: { bash: { allow: ['echo *'], deny: ['rm *'] } } });
  for (const separator of [';', '&&', '||', '|', '&', '\n']) {
    assert.equal(matrixCall(gate, 'Bash', { command: `echo\tfirst\t${separator}\trm\tok.txt` }).effectiveDecision, 'deny');
    assert.equal(matrixCall(gate, 'Bash', { command: `echo\tfirst\t${separator}\tcat\tok.txt` }).effectiveDecision, 'deny');
    assert.equal(matrixCall(gate, 'Bash', { command: `echo\tfirst\t${separator}\techo\tsecond` }).effectiveDecision, 'allow');
  }
});

test('COMPAT-M16: command units, lexer tokens and segments have distinct exact hard boundaries', t => {
  // Over a bound enforce denies; audit records the refusal as a would-deny.
  const root = tmpRoot(t), gate = matrixGate(root, { mode: 'audit' }), enforce = matrixGate(root, { mode: 'enforce' });
  const cases = [
    ['UTF-16 units', 'echo ' + 'x'.repeat(65531), 'echo ' + 'x'.repeat(65532)],
    ['tokens', ['echo', ...Array(4095).fill('x')].join(' '), ['echo', ...Array(4096).fill('x')].join(' ')],
    ['segments', Array(128).fill('echo x').join(';'), Array(129).fill('echo x').join(';')],
  ];
  for (const [label, atLimit, overLimit] of cases) {
    const accepted = matrixCall(gate, 'Bash', { command: atLimit });
    assert.equal(accepted.originalDecision, 'allow', label); assert.equal(accepted.effectiveDecision, 'allow', label);
    const refused = matrixCall(gate, 'Bash', { command: overLimit });
    assert.equal(refused.ruleId, 'GATE_LIMIT_EXCEEDED', label);
    assert.equal(refused.originalDecision, 'deny', label); assert.equal(refused.effectiveDecision, 'allow', label);
    const enforced = matrixCall(enforce, 'Bash', { command: overLimit });
    assert.deepEqual([enforced.ruleId, enforced.originalDecision, enforced.effectiveDecision], ['GATE_LIMIT_EXCEEDED', 'deny', 'deny'], label);
  }
});

test('COMPAT-M17: invalid deny patterns reject gate admission while bounded patterns remain effective', t => {
  const root = tmpRoot(t);
  for (const pattern of ['x'.repeat(2049), '\ud800', '\0']) {
    for (const override of [{ dataAccess: { readDeny: [pattern] } }, { toolActions: { bash: { deny: [pattern] } } }]) {
      assert.equal(core.validatePolicy(matrixPolicy(override)).valid, false);
      // Ill-formed Unicode and NUL fail the closed JSON envelope before schema admission.
      assert.throws(() => matrixGate(root, override), { code: pattern.length > 2048 ? 'GATE_POLICY_INVALID' : 'GATE_CONFIG_INVALID' });
    }
  }
  const gate = matrixGate(root, { toolActions: { bash: { allow: ['*'], deny: ['*a'.repeat(100) + '*b*'] } } });
  assert.equal(matrixCall(gate, 'Bash', { command: 'echo ' + 'a'.repeat(100) + 'b' }).effectiveDecision, 'deny');
  assert.equal(matrixCall(gate, 'Bash', { command: 'echo ' + 'a'.repeat(100) + 'c' }).effectiveDecision, 'allow');
});

test('COMPAT-M18: listed generic tools cannot bypass identity and audit preserves the identity denial', t => {
  const root = tmpRoot(t);
  for (const mode of ['enforce', 'audit', 'shadow', 'dry-run', 'frozen']) {
    const gate = matrixGate(root, { mode, identity: { role: 'fixture-role', allowedPersonas: ['other'] } });
    const record = matrixCall(gate, 'Task', {});
    assert.equal(record.originalDecision, 'deny');
    assert.equal(record.effectiveDecision, ['enforce', 'frozen'].includes(mode) ? 'deny' : 'allow');
    assert.equal(record.policyPointer, mode === 'frozen' ? '/mode' : '/identity');
    assert.ok(Object.isFrozen(record));
  }
  assert.equal(matrixCall(matrixGate(root), 'Task', {}).effectiveDecision, 'allow');
});

test('COMPAT-M19: transparent cat and copy operands check actual alias targets with safe positives', t => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, 'safe')); fs.mkdirSync(path.join(root, 'private'));
  fs.writeFileSync(path.join(root, 'safe', 'ok.txt'), 'synthetic');
  fs.writeFileSync(path.join(root, 'private', 'record.txt'), 'synthetic');
  fs.symlinkSync('private/record.txt', path.join(root, 'denied-alias'));
  fs.symlinkSync('safe/ok.txt', path.join(root, 'safe-alias'));
  const gate = matrixGate(root, { dataAccess: { readAllow: ['**'], writeAllow: ['**'], readDeny: ['private/**'] } });
  for (const command of ['cat denied-alias', 'cp denied-alias safe/copy.txt']) {
    const record = matrixCall(gate, 'Bash', { command });
    assert.equal(record.effectiveDecision, 'deny'); assert.equal(record.policyPointer, '/dataAccess/readDeny/0');
  }
  for (const command of ['cat safe-alias', 'cp safe-alias safe/copy.txt'])
    assert.equal(matrixCall(gate, 'Bash', { command }).effectiveDecision, 'allow');
});

test('COMPAT-M20: every supplied subtractive provider precedes all built-in and generic tool permissions', t => {
  const root = tmpRoot(t);
  for (const name of ['rateLimiter', 'riskReader', 'tighteningReader', 'beaconReader']) {
    const gate = matrixGate(root, {}, { layers: Object.fromEntries([[name, () => ({ decision: 'deny', ruleId: 'fixture-all-tools', reasonCode: 'FIXTURE_PROVIDER' })]]) });
    const clear = matrixGate(root, {}, { layers: Object.fromEntries([[name, () => null]]) });
    for (const [toolName, toolInput] of matrixTools()) {
      const record = matrixCall(gate, toolName, toolInput);
      assert.equal(record.effectiveDecision, 'deny', `${name}:${toolName}`); assert.equal(record.layer, name);
      assert.equal(record.ruleId, 'fixture-all-tools');
      assert.equal(matrixCall(clear, toolName, toolInput).effectiveDecision, 'allow', `${name}:${toolName}`);
    }
  }
});
