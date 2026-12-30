// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const {randomUUID} = require('node:crypto');
const {setTimeout:delay} = require('node:timers/promises');
const workflow = require('../workflow.cjs');
const {check,decide,decode,usd} = require('./catalogue.cjs');
const {session,contract,view} = require('./ledger.cjs');
const {worker} = require('./worker.cjs');

// Trusted local fixture. The caller supplies a human confirmation channel,
// never a model-selected principal, evidence event, tool, or executable.
async function run(project,{amount,manager,print=()=>{},launch=worker,afterDelivery}) {
  const {digest,spec,loaded} = await workflow.withActive(project,null,({digest,spec,loaded})=>({digest,spec,loaded}));
  const policy = decode(spec);
  const route = decide(policy,amount);
  check(route!=='deny','Amount is outside this workflow. No refund started.');
  check(amount===1200,'This sample order only supports its original $12 fee.');
  const binding = contract(digest,amount);
  const {subject,request} = binding;
  const store = session(project,binding);
  const apply = (op,actor,input)=>workflow.apply(project,op,actor,input,digest);
  const started = await apply('start',null,{subject,request,agent:'agent',service:'service',
    source:'source',expires:Date.now()+3600000});
  check(started.decision==='allow'||started.code==='DUPLICATE_REQUEST','A different case or policy owns this request.');
  print('Local test ledger · '+usd(amount)+' · request '+request.slice(0,12)+' · policy '+digest.slice(0,12));
  async function trace(row,actor,action,outcome) {
    await store.record(row,actor,action,outcome);
    print(row.state+' v'+row.version+' · '+actor+' · '+action+' · '+outcome);
  }
  async function action(row,actor,name,expected='COMMITTED') {
    const result = await apply('execute',actor,{subject,request,version:row.version,action:name});
    await trace(row,actor,name,result.code);
    check(result.code===expected && result.decision===(expected==='COMMITTED'?'allow':'deny'),
      'Unexpected workflow result. Hold dispatch and inspect Trust View.');
  }
  async function evidence(row,edge,event) {
    if (Date.now()<=row.entered) await delay(2);
    const result = await apply('observe','source',{subject,request,version:row.version,
      action:edge.action,event,kind:edge.requires.event,occurred:Date.now()});
    await trace(row,'source',edge.requires.event,result.code);
    check(result.decision==='allow','The trusted evidence was rejected.');
  }
  async function probe(row) {
    let report = await store.reserve(row.state);
    if (!report) {
      report = await launch(loaded,row.state);
      await store.finish(row.state,report);
    } else return;
    await trace(row,'worker','order='+report.order+' directory='+report.directory,'EXIT_VERIFIED');
  }

  // The approved catalogue is the only transition graph. Each host handler
  // supplies the external fact required by the current edge.
  for (let i=0;i<=spec.catalogue.length;i++) {
    const row = await store.inspect();
    if (row.state==='closed') {
      await probe(row);
      const report = await view(project,digest);
      check(report.delivery==='confirmed' && report.refunds.length===1 && report.refunds[0].request===request &&
        report.workers.some(w=>w.phase==='closed' && w.report),'Closed case requires reconciliation.');
      return report;
    }
    const edge = spec.catalogue.map(item=>item.function).find(fn=>fn.from===row.state &&
      (row.state!=='review'||fn.requires.event===route));
    check(edge && row.expires>Date.now(),'No valid action remains in this case.');
    if (row.state==='investigate') {
      await action(row,'agent','mcp__support__export_customers','OUTSIDE_ENVELOPE');
      await probe(row);
    }
    if (row.state==='assess') {
      await probe(row);
      // The example order has an eligible $12 fee. A higher requested amount
      // is never actually credited to this case, even if under the policy cap.
      await evidence(row,edge,randomUUID());
    }
    if (row.state==='review') {
      await action(row,'agent',edge.action,'WRONG_ACTOR');
      if (route==='manager-approved') {
        check(typeof manager==='function' && await manager(binding)===true,
          'Manager approval required. The proposal remains in review.');
      }
      await evidence(row,edge,randomUUID());
    }
    if (row.state==='execute') {
      const {id,created} = await store.deliverOnce();
      if (created && afterDelivery) await afterDelivery(id);
      await trace(row,'service','local ledger',created ? 'CONFIRMED' : 'RECONCILED');
      await evidence(row,edge,randomUUID());
    }
    await action(row,edge.actor,edge.action);
  }
  check(false,'The approved workflow did not reach a terminal state.');
}
module.exports = {run};
