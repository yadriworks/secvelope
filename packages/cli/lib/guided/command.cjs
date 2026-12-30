// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const fs = require('node:fs');
const readline = require('node:readline');
const state = require('../state.cjs');
const workflow = require('../workflow.cjs');
const {dialogue} = require('./dialogue.cjs');
const {check,explain,usd} = require('./catalogue.cjs');
const {prepare} = require('./worker.cjs');
const {run} = require('./host.cjs');

function empty(project) {
  check(fs.lstatSync(project).isDirectory() && fs.readdirSync(project).length===0,
    'Select an empty, private directory with --project. Existing projects cannot be modified by this exercise.');
}

async function install(project,report,confirm) {
  empty(project);
  const description = explain(report);
  const spec = report.bundle.specification;
  const allowedTools = spec.catalogue.map(i=>i.function.action);
  const before = [description,'Create a fresh enforce-mode project with these workflow tools and three synthetic files.',
    'Directory '+JSON.stringify(project),'No existing policy will be updated.'].join('\n');
  if (!await confirm('workflow setup',before)) return;
  empty(project);
  await state.initialize(project,{mode:'enforce',allowedTools});
  prepare(project);
  const base = (await state.loadState(project)).policyDigest;
  const plan = await workflow.manage(project,'plan',spec);
  for (const step of ['confirm','audit','simulate','enforce']) {
    const result = await workflow.manage(project,step,undefined,async text=>{
      check(text.includes(plan.digest),'The plan changed. Stop and review the current draft.');
      return confirm('workflow '+step,[description,'Base policy SHA-256 '+base,text].join('\n'));
    });
    check(result.digest===plan.digest && result.passed!==false,'Workflow checks failed. Hold dispatch.');
    if (result.active) return result;
  }
  check(false,'This workflow is inactive.');
}

async function execute({project,sub,localModel},confirm) {
  if (sub==='guide') {
    empty(project);
    check(process.stdin.isTTY && process.stdout.isTTY,'Open an interactive terminal to review this example.');
    const reader = readline.createInterface({input:process.stdin,output:process.stdout,historySize:0});
    async function* turns() { for await (const line of reader) yield line; }
    const lines = turns();
    let report;
    try {
      report = await dialogue({model:localModel,print:console.log,input:async prompt=>{
        process.stdout.write(prompt);
        return (await lines.next()).value;
      }});
    } finally { reader.close(); }
    const active = await install(project,report,confirm);
    if (active) console.log('Active local workflow v'+active.version+' · '+active.digest+'\nNext, run secvelope workflow run in this directory.');
    return;
  }
  const report = await run(project,{amount:1200,print:console.log,manager:({request,amount,digest})=>
    confirm('workflow sample',[
      'Simulate the manager role for a single '+usd(amount)+' refund to the original recipient on order 17.',
      'No money moves. This role play does not authenticate an independent manager.',
      'Workflow '+digest,'Request '+request
    ].join('\n'))});
  console.log('Closed · '+report.refunds.length+' synthetic $12 refund · retry cannot pay twice · order access ended. No money moved.\nInspect with secvelope trust-view --workflow.');
}

function describe(sample) {
  const lines = ['Local refund exercise · unsigned observations, separate from signed decisions.'];
  for (const row of sample.decisions)
    lines.push([row.phase,'v'+row.version,row.actor,row.action,row.outcome].map(v=>JSON.stringify(v)).join(' '));
  for (const {phase,report} of sample.workers)
    lines.push(JSON.stringify(phase)+' · '+(report ? 'worker '+JSON.stringify(report.runId)+
      ' · '+JSON.stringify(report.backend)+' · order '+JSON.stringify(report.order)+
      ' · directory '+JSON.stringify(report.directory)+' · qualified '+(report.qualified===true) : 'exit unknown'));
  if (sample.delivery) lines.push('Delivery · '+JSON.stringify(sample.delivery) +
    (['confirmed','pending','not started'].includes(sample.delivery) ? '' : ' · pause and reconcile before retrying'));
  lines.push('Synthetic ledger entries '+sample.refunds.length+'. No real payments.');
  return lines.join('\n');
}
module.exports = {execute,install,describe};
