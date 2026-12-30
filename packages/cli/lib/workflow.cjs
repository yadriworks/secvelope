// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const { explainRequirement } = require('./envelope/compiler.js');
const fs = require('node:fs');
const {setTimeout:delay} = require('node:timers/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const { receipts } = require('@yadriworks/secvelope-core');
const { planAgent, createWorkflowGate } = require('./server-sdk.cjs');
const { replay } = require('./workflow-simulation.cjs');
const state = require('./state.cjs');
const { privateMode } = require('./private-fs.cjs');

const HELP = [
  'secvelope workflow guide [--local-model NAME] [--project EMPTY_DIR]   (guided refund exercise)',
  'secvelope workflow run [--project DIR]   (one synthetic refund, requires kernel support)',
  'secvelope workflow draft [JOB] --local-model NAME [--template NAME | --policy SPEC.json] [--bundle agent.json | --out draft.json | --brief review.json] [--project DIR] [--json]',
  'secvelope workflow draft --template appointments|coding|voice|support|data-pipeline',
  'The optional local Ollama model receives your description and the catalogue. Use synthetic data.',
  'Use --brief with a local model to save the problem statement, state policies and dependencies for private review.',
  'Drafting never activates a workflow. Only reviewed catalogue actions can be saved for planning.',
  'secvelope workflow simulate --bundle agent.json   (synthetic grants, offline)',
  'secvelope init --bundle agent.json   (check project grants and stage for review)',
  'secvelope workflow plan --policy SPEC.json [--project DIR]',
  'secvelope workflow show|confirm|audit|simulate|enforce [--project DIR]',
  'secvelope workflow audit --policy TRACE.json [--project DIR]',
  'secvelope trust-view --workflow [--project DIR] [--json]',
  'Use a reviewed project policy. Audit and simulation run offline. Only integrated hosts enforce transitions.',
].join('\n');
const digest = data => crypto.createHash('sha256').update(JSON.stringify(data)).digest('hex');
function requireThat(ok, message) {
  if (!ok) throw Object.assign(new Error(message), { workflowMessage: message });
}
function checkFile(file, directory) {
  const st = fs.lstatSync(file);
  requireThat((directory ? st.isDirectory() : st.isFile() && st.nlink === 1) && privateMode(st,directory),
    'Use a private, owner-controlled workflow directory.');
}
async function open(project, initial = false) {
  const loaded = await state.loadState(project);
  const dir = path.join(loaded.stateDir,'workflows');
  if (initial && !fs.existsSync(dir)) fs.mkdirSync(dir,{mode:0o700});
  checkFile(dir,true);
  const file = path.join(dir,'state.sqlite');
  if (initial && !fs.existsSync(file)) fs.closeSync(fs.openSync(file,'wx',0o600));
  checkFile(file,false);
  for (const suffix of ['-journal','-wal','-shm']) {
    const other = file + suffix;
    if (fs.lstatSync(other,{throwIfNoEntry:false})) checkFile(other,false);
  }
  const storeDir = path.join(dir,'history');
  const streamId = 'workflow-' + digest(loaded.config.streamId).slice(0,24);
  if (initial && !fs.existsSync(storeDir)) {
    fs.mkdirSync(storeDir,{mode:0o700});
    const authority = await receipts.keys.enroll({root:storeDir,streamId});
    const writer = receipts.createWriter(authority);
    await writer.close();
  }
  checkFile(storeDir,true);
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(file);
  try {
    db.exec(`CREATE TABLE IF NOT EXISTS workflow_signed (id TEXT PRIMARY KEY);
      CREATE TABLE IF NOT EXISTS workflow_plan (
      version INTEGER PRIMARY KEY, digest TEXT UNIQUE, spec TEXT, stage TEXT, active INTEGER DEFAULT 0);
      CREATE UNIQUE INDEX IF NOT EXISTS workflow_live ON workflow_plan(active) WHERE active=1;`);
    return { loaded, db, storeDir, config:{streamId} };
  } catch (error) { db.close(); throw error; }
}
function generate(loaded, specification) {
  requireThat(!state.policyChanged(loaded) && loaded.policy.mode === 'enforce',
    'Review and accept the base policy in enforce mode first.');
  const plan = planAgent({specification, ceilings:{agent:loaded.policy, service:loaded.policy}});
  requireThat(plan.definition.functions.length <= 32, 'Use at most 32 functions per project workflow.');
  const hash = digest([1, loaded.config.enrollmentId, loaded.policyDigest, specification, plan]);
  return { plan, hash };
}
function current(ctx, live = false) {
  const row = ctx.db.prepare(live ? 'SELECT * FROM workflow_plan WHERE active=1' :
    'SELECT * FROM workflow_plan ORDER BY version DESC LIMIT 1').get();
  requireThat(row, live ? 'No active workflow. Do not dispatch a protected action.' : 'Create a workflow plan first.');
  const { plan, hash } = generate(ctx.loaded,JSON.parse(row.spec));
  requireThat(hash === row.digest, 'The policy changed. Regenerate the plan and review it again.');
  return { ...row, plan };
}
function summary(row) {
  return { version: row.version, digest: row.digest, stage:row.stage, active:!!row.active,
    machine:row.plan.machine, ceilings:'project', policies:row.plan.policies };
}
function describe(row) {
  const lines = ['Workflow ' + row.machine.id + '  v' + row.version + '  ' + row.stage, row.digest];
  for (const {state: name, actions} of row.machine.envelopes) {
    if (!actions.length) lines.push(name + '  (terminal)');
    for (const e of actions) lines.push(name + ' -> ' + e.to + '   ' + e.actor + '   ' + e.action +
      (e.requires ? '   requires ' + explainRequirement(e.requires) + ' within ' + e.requires.maxAgeMs + ' ms' : ''));
  }
  if (row.rows) for (const item of row.rows) lines.push([item.passed ? 'PASS' : 'FAIL',item.actor,item.action,item.decision,item.code].join('  '));
  return lines.join('\n');
}
async function record(ctx, row, rows, mode) {
  const authority = await receipts.keys.open({root:ctx.storeDir,streamId:ctx.config.streamId});
  const writer = receipts.createWriter(authority);
  try {
    for (const item of rows) {
      const ack = await writer.writeDecision({
        version:1, decisionId:item.id || crypto.randomUUID(), sessionId:'workflow-v' + row.version,
        agentId:'workflow', toolName:item.action, originalDecision:item.decision,
        effectiveDecision:mode === 'audit' ? 'allow' : item.decision, mode, layer:'policy',
        ruleId:item.code, policyPointer:null, policyRevision:'workflow-v'+row.version, policyDigest:row.digest,
        inputDigest:digest(item), occurredAt:new Date().toISOString(), reasonCodes:[item.code],
      });
      requireThat(ack.committed,'Could not persist a workflow receipt.');
    }
  } finally { await writer.close(); }
}
async function manage(project, operation, input, confirm) {
  if (operation === 'plan') generate(await state.loadState(project),input);
  const ctx = await open(project, operation === 'plan');
  const { db, loaded } = ctx;
  try {
    if (operation === 'plan') {
      const { hash } = generate(loaded,input);
      db.prepare("INSERT INTO workflow_plan (digest,spec,stage) VALUES (?,?,'draft') ON CONFLICT(digest) DO NOTHING")
        .run(hash,JSON.stringify(input));
      const row = current(ctx);
      requireThat(row.digest === hash, 'An older plan cannot replace a later review.');
      return summary(row);
    }
    const row = current(ctx);
    if (operation === 'show') return summary(row);
    const transitions = new Map([['confirm',['draft','reviewed']],['audit',['reviewed','audited']],
      ['simulate',['audited','tested']],['enforce',['tested','enforced']]]);
    const step = transitions.get(operation);
    requireThat(step && (step[0] === row.stage || (operation === 'audit' && row.stage === 'audited')),
      'Follow plan, confirm, audit, simulate and enforce in order.');
    if (operation === 'audit' && row.stage === 'audited') {
      const reset = db.prepare("UPDATE workflow_plan SET stage='reviewed' WHERE digest=? AND stage='audited'").run(row.digest);
      requireThat(reset.changes === 1,'The plan changed. Review the current version.');
      row.stage = 'reviewed';
    }
    let result = {};
    if (operation === 'confirm' || operation === 'enforce') {
      requireThat(typeof confirm === 'function' && await confirm(describe(summary(row))) === true,
        'A person must confirm this exact workflow version.');
    } else {
      result = replay(row.plan,loaded.project,operation === 'audit' ? input : undefined);
      if (operation === 'audit') await record(ctx,row,result.rows,'audit');
      if (!result.passed) return { ...summary(row), ...result };
    }
    const latest = await state.loadState(project);
    requireThat(generate(latest,JSON.parse(row.spec)).hash === row.digest, 'Base policy changed during review.');
    db.exec('BEGIN IMMEDIATE');
    try {
      if (operation === 'enforce') db.exec('UPDATE workflow_plan SET active=0 WHERE active=1');
      const changed = db.prepare(`UPDATE workflow_plan SET stage=?, active=? WHERE digest=? AND stage=?
        AND version=(SELECT MAX(version) FROM workflow_plan)`).run(step[1],operation === 'enforce' ? 1 : 0,row.digest,row.stage);
      requireThat(changed.changes === 1,'The plan changed. Review the current version.');
      db.exec('COMMIT');
    } catch (error) { db.exec('ROLLBACK'); throw error; }
    return { ...summary(current(ctx)), ...result };
  } finally { db.close(); }
}

// Host-only integration. start and observe must never be exposed to the agent.
// Every call reloads the active revision. External dispatch needs an allow
// response and a durable signed receipt, with the commit id for idempotency.
async function apply(project, operation, principal, input, expectedDigest) {
  const ctx = await open(project);
  try {
    const row = current(ctx,true);
    if (expectedDigest !== undefined && expectedDigest !== row.digest)
      return {decision:'deny',code:'POLICY_CHANGED'};
    // A database acknowledgement can outlive a restored receipt store.
    // Check both sides before each operation. The in-lock predicate below
    // also detects concurrent commits after this verification snapshot.
    const history = await verifyHistory(ctx);
    if (!history.verified || history.active?.digest !== row.digest)
      return { decision:'deny', code:'HISTORY_UNVERIFIED' };
    const active = ctx.db.prepare('SELECT digest FROM workflow_plan WHERE active=1');
    // Prevent the next step from using a local commit whose receipt did
    // not persist. The runtime rechecks this predicate under its write lock.
    const signedThrough = () => {
      // Only the current transition can be newer than the verified ledger.
      const previous = ctx.db.prepare(`SELECT count(*) AS total FROM envelope_commit
        WHERE NOT (request=? AND version=?)`).get(input?.request ?? null,input?.version ?? -1);
      const total = ctx.db.prepare('SELECT count(*) AS total FROM envelope_commit').get().total;
      return total === history.stats.allowed ||
        (operation === 'execute' && previous.total === history.stats.allowed && total === previous.total + 1);
    };
    const isCurrent = () => active.get()?.digest === row.digest && signedThrough() &&
      crypto.createHash('sha256').update(fs.readFileSync(path.join(ctx.loaded.stateDir,'policy.json')))
        .digest('hex') === ctx.loaded.policyDigest;
    const gate = createWorkflowGate({ db:ctx.db, tenantId:'version-'+row.version, root:ctx.loaded.project,
      definition:row.plan.definition, policies:row.plan.policies, isCurrent });
    // A project is one tenant. Re-activation cannot give an old subject,
    // request or provider event a clean identity in a different revision.
    ctx.db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS workflow_subject ON envelope_case(subject);
      CREATE UNIQUE INDEX IF NOT EXISTS workflow_request ON envelope_case(request);
      CREATE UNIQUE INDEX IF NOT EXISTS workflow_event ON envelope_event(event);`);
    if (operation === 'start') return gate.start(input);
    if (operation === 'observe') return gate.observe(principal,input);
    requireThat(operation === 'execute','Invalid workflow operation.');
    const result = gate.execute(principal,input);
    const action = row.plan.definition.functions.some(fn => fn.action === input?.action) ? input.action : 'unrecognised';
    try {
      await record(ctx,row,[{ ...result, action, binding:digest([principal,input]) }],'enforce');
      if (result.id) requireThat(ctx.db.prepare('INSERT INTO workflow_signed VALUES (?)').run(result.id).changes === 1,
        'Missing signed decision acknowledgement.');
    } catch {
      return { decision:'deny', code:'RECEIPT_UNAVAILABLE', reconcile:result.id || null };
    }
    if (!isCurrent()) return { decision:'deny', code:'POLICY_CHANGED', reconcile:result.id || null };
    if (result.id) {
      const final = await verifyHistory(ctx);
      if (!final.verified || final.active?.digest !== row.digest || !isCurrent())
        return { decision:'deny', code:'HISTORY_UNVERIFIED', reconcile:result.id };
    }
    return result;
  } finally { ctx.db.close(); }
}
async function verifyHistory(ctx,expectedCut) {
  const hold = { scope:'workflow', verified:false, review:'hold', active:null, executionVerified:false };
  try {
    const stats = {audit:0,wouldBlock:0,allowed:0,blocked:0};
    const signed = new Set();
    const check = await state.verifySegments(ctx,{expectedCut,visitDecision(record) {
      if (record.mode === 'audit') {
        stats.audit++;
        if (record.originalDecision !== 'allow') stats.wouldBlock++;
      } else if (record.effectiveDecision === 'allow') {
        stats.allowed++;
        signed.add(record.decisionId);
      }
      else stats.blocked++;
    }});
    if (!check.valid || !check.signaturesVerified || !check.chainVerified) return hold;
    const active = ctx.db.prepare('SELECT version,digest FROM workflow_plan WHERE active=1').get() || null;
    if (active) {
      try { current(ctx,true); } catch { return hold; }
    }
    let pendingReceipts = 0;
    if (ctx.db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='envelope_commit'").get()) {
      for (const item of ctx.db.prepare('SELECT c.id,s.id AS ack FROM envelope_commit c LEFT JOIN workflow_signed s ON c.id=s.id').iterate()) {
        if (!signed.delete(item.id) || !item.ack) pendingReceipts++;
      }
    }
    if (pendingReceipts || signed.size) return { ...hold, pendingReceipts };
    return { scope:'workflow', verified:true, executionVerified:false, active, review:'review',
      stats, pendingReceipts, cut:check.cut, coverageVerified:false };
  } catch { return hold; }
}
async function trust(project,expectedCut,observe) {
  const ctx = await open(project);
  try {
    ctx.db.exec('BEGIN');
    const report = await verifyHistory(ctx,expectedCut);
    if (observe && report.verified && report.active) {
      const sample = observe(ctx,report.active.digest);
      if (sample) report.sample = sample;
    }
    return report;
  }
  finally { ctx.db.close(); }
}
// Host-only synchronous delivery transaction. Share the workflow write lock
// and check the signed history before touching any local effect.
async function withActive(project, expectedDigest, visit) {
  const ctx = await open(project);
  const {db,loaded} = ctx;
  try {
    // A competing local reader of the signed history needs the event loop
    // to release its transaction. Only retry acquiring the lock, never an effect.
    db.exec('PRAGMA busy_timeout=0');
    for (let attempt=0; ; attempt++) {
      try { db.exec('BEGIN IMMEDIATE'); break; }
      catch (error) {
        if (error.errcode!==5 || attempt>=40) throw error;
        await delay(25);
      }
    }
    const row = current(ctx,true);
    requireThat(!expectedDigest || expectedDigest === row.digest,'Active workflow changed. Stop dispatch.');
    const history = await verifyHistory(ctx);
    requireThat(history.verified && history.active?.digest === row.digest,'Workflow history requires reconciliation.');
    return state.withPolicyLock(loaded,()=>{
      requireThat(crypto.createHash('sha256').update(fs.readFileSync(path.join(loaded.stateDir,'policy.json')))
        .digest('hex') === loaded.policyDigest,'Base policy changed. Stop dispatch.');
      const result = visit({db,loaded,digest:row.digest,spec:JSON.parse(row.spec),version:row.version});
      requireThat(!result?.then,'Delivery must finish within the local transaction.');
      db.exec('COMMIT');
      return result;
    });
  } finally { db.close(); }
}
module.exports = { HELP, manage, describe, apply, trust, withActive };
