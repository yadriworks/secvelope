// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const {accessFor,check,hash,decide,decode} = require('./catalogue.cjs');
const {withActive} = require('../workflow.cjs');

// Synthetic local effect only. No charge provider or customer identifiers.
// The case state belongs exclusively to the existing envelope runtime.
function tables(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS sample_refund (
    subject TEXT PRIMARY KEY, request TEXT UNIQUE, commit_id TEXT UNIQUE, cents INTEGER, recorded INTEGER);
    CREATE TABLE IF NOT EXISTS sample_delivery (
    request TEXT PRIMARY KEY, commit_id TEXT UNIQUE, cents INTEGER);
    CREATE TABLE IF NOT EXISTS sample_worker (
    request TEXT, phase TEXT, version INTEGER, report TEXT, PRIMARY KEY(request,phase));
    CREATE TABLE IF NOT EXISTS sample_trace (
    seq INTEGER PRIMARY KEY, request TEXT, revision TEXT, version INTEGER,
    phase TEXT, actor TEXT, action TEXT, outcome TEXT);`);
}
function contract(digest, amount) {
  const subject = 'case-17';
  const request = hash([digest,subject,'order-17','original-recipient','USD',amount]);
  return Object.freeze({digest,subject,request,amount});
}
// This journal and the synthetic credit share a transaction. A partial
// restore is a reconciliation problem, never a reason to retry an effect.
function reconcile(db, {subject,request,amount}) {
  const row = db.prepare('SELECT * FROM envelope_case WHERE subject=?').get(subject);
  if (!row) return 'not started';
  const credit = db.prepare('SELECT * FROM sample_refund WHERE subject=? OR request=?').get(subject,request);
  const journal = db.prepare('SELECT commit_id,cents FROM sample_delivery WHERE request=?').get(request);
  if (row.request!==request) return 'conflict';
  if (!credit && !journal) return row.state==='closed' ? 'missing' : 'pending';
  if (!credit || !journal) return 'missing';
  if (!['execute','closed'].includes(row.state) || credit.subject!==subject || credit.request!==request ||
      journal.commit_id!==credit.commit_id || journal.cents!==amount || credit.cents!==amount) return 'conflict';
  const proof = db.prepare(`SELECT c.id FROM envelope_commit c JOIN workflow_signed s ON s.id=c.id
    JOIN envelope_event e ON e.commit_id=c.id AND e.event=c.event
    WHERE c.id=? AND c.tenant=? AND c.workflow=? AND c.subject=? AND c.request=?
      AND c.prior='review' AND c.next='execute' AND c.actor=? AND e.spent=1
      AND e.source=? AND e.request=c.request AND e.action=c.action AND e.version=c.version`)
    .get(credit.commit_id,row.tenant,row.workflow,subject,request,row.service,row.source);
  return proof ? 'confirmed' : 'conflict';
}
function session(project, binding) {
  const {digest,request,subject,amount} = binding;
  const tx = fn => withActive(project,digest,ctx=>{
    check(contract(ctx.digest,amount).request===request && subject==='case-17','Request does not match the approved proposal.');
    const policy = decode(ctx.spec);
    check(decide(policy,amount)!=='deny','Refund outside approved policy.');
    tables(ctx.db);
    const row = ctx.db.prepare('SELECT * FROM envelope_case WHERE subject=?').get(subject);
    check(row?.request===request && row.tenant==='version-'+ctx.version && row.workflow===ctx.spec.id,
      'A different request or revision already owns this case.');
    return fn(ctx.db,row,policy);
  });
  function inspect() {
    return tx((db,row)=>({state:row.state,version:row.version,entered:row.entered,expires:row.expires}));
  }
  function record(row, actor, action, outcome) {
    return tx(db=>db.prepare('INSERT INTO sample_trace(request,revision,version,phase,actor,action,outcome) VALUES(?,?,?,?,?,?,?)')
      .run(request,digest,row.version,row.state,actor,action,outcome));
  }
  function reserve(phase) {
    return tx((db,row)=>{
      check(row.state===phase && row.expires>Date.now(),'Worker state changed.');
      const prev = db.prepare('SELECT report FROM sample_worker WHERE request=? AND phase=?').get(request,phase);
      if (prev) {
        check(prev.report,'An earlier worker has no exit evidence. Hold the case for reconciliation.');
        return JSON.parse(prev.report);
      }
      db.prepare('INSERT INTO sample_worker VALUES (?,?,?,NULL)').run(request,phase,row.version);
      return null;
    });
  }
  function finish(phase,report) {
    return tx((db,row)=>{
      const expected = accessFor(phase);
      check(row.state===phase && row.expires>Date.now() && report.phase===phase &&
        report.directory===expected.directory && report.order===expected.order,'Worker output does not match the case state.');
      check(db.prepare('UPDATE sample_worker SET report=? WHERE request=? AND phase=? AND version=? AND report IS NULL')
        .run(JSON.stringify(report),request,phase,row.version).changes===1,'Worker already retired.');
    });
  }
  function deliverOnce() {
    return tx((db,row,policy)=>{
      const status = reconcile(db,binding);
      if (status==='confirmed') {
        const previous = db.prepare('SELECT commit_id FROM sample_refund WHERE request=?').get(request);
        return {id:previous.commit_id,created:false};
      }
      check(status==='pending','Refund reconciliation required. Check Trust View before retrying.');
      check(row.state==='execute' && row.expires>Date.now(),'No current execution grant.');
      const kind = decide(policy,amount);
      const action = kind==='eligible-auto'?'mcp__support__automatic':'mcp__support__approve';
      const approval = db.prepare(`SELECT c.id,e.occurred FROM envelope_commit c
        JOIN workflow_signed s ON c.id=s.id
        JOIN envelope_event e ON e.event=c.event AND e.request=c.request AND e.version=c.version
        WHERE c.request=? AND c.subject=? AND c.version=? AND c.actor=? AND c.action=?
        AND c.prior='review' AND c.next='execute' AND e.kind=? AND e.spent=1 AND e.commit_id=c.id AND e.source=? AND e.action=c.action`)
        .get(request,subject,row.version-1,row.service,action,kind,row.source);
      const now = Date.now();
      check(approval && now>=approval.occurred && now-approval.occurred<=600000,
        'No fresh signed authorization for the exact refund.');
      for (const phase of ['investigate','assess']) {
        check(db.prepare('SELECT 1 FROM sample_worker WHERE request=? AND phase=? AND report IS NOT NULL')
          .get(request,phase),'Missing worker exit evidence.');
      }
      db.prepare('INSERT INTO sample_refund VALUES (?,?,?,?,?)').run(subject,request,approval.id,amount,now);
      db.prepare('INSERT INTO sample_delivery VALUES (?,?,?)').run(request,approval.id,amount);
      check(reconcile(db,binding)==='confirmed','Refund reconciliation required.');
      return {id:approval.id,created:true};
    });
  }
  async function deliver() { return (await deliverOnce()).id; }
  return {inspect,record,reserve,finish,deliver,deliverOnce};
}
function view(project,digest) {
  return withActive(project,digest,ctx=>observations(ctx,digest));
}
function observations({db,loaded},digest) {
  if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sample_trace'").get()) return null;
  const revision = db.prepare('SELECT spec FROM workflow_plan WHERE active=1 AND digest=?').get(digest);
  if (!revision || !JSON.parse(revision.spec).id.startsWith('refund-v1-')) return null;
  const binding = contract(digest,1200);
  const {request} = binding;
  const delivery = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sample_delivery'").get()
    ? reconcile(db,binding) : 'legacy evidence unavailable';
  return {workflow:digest,base:loaded.policyDigest,scope:'synthetic-local',request,delivery,
    decisions:db.prepare('SELECT * FROM sample_trace WHERE revision=? AND request=? ORDER BY seq').all(digest,request),
    workers:db.prepare('SELECT * FROM sample_worker WHERE request=? ORDER BY rowid').all(request)
      .map(r=>({...r,report:r.report?JSON.parse(r.report):null})),
    refunds:db.prepare('SELECT request,cents,commit_id FROM sample_refund WHERE request=?').all(request)};
}
module.exports = {session,contract,view,observations};
