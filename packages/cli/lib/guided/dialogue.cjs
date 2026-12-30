// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const {requestLocal} = require('../workflow-model.cjs');
const {check,cents,usd,terms,review,explain,decide} = require('./catalogue.cjs');

// A model can identify a suitable catalogue. Amounts and authorization never
// come from the model, even when the objective includes suggested limits.
async function suggest(model,goal) {
  const answer = await requestLocal(model,goal,
    'Identify the business job. Choose refund only for a customer refund. Never invent permissions.',
    {type:'object',properties:{job:{type:'string',enum:['refund','other']}},
      required:['job'],additionalProperties:false});
  return answer?.job === 'refund';
}

function parseLimit(value,kind) {
  if (kind==='auto' && /^(every|all|always)$/i.test(value)) return 0;
  const pattern = kind==='auto' ? /^refunds above (\$?[\d.]+) require manager approval$/i :
    /^never refund more than (\$?[\d.]+)$/i;
  return cents(pattern.exec(value)?.[1] ?? value);
}

async function dialogue({input,print,model,propose=suggest}) {
  print('Protect an agent · local refund exercise · synthetic data only');
  print('No live integrations. Type /quit at any point. Your existing project stays unchanged.');
  print('Use fictional names only. Do not enter credentials or personal details.');
  if (model) print('Only the business objective goes to local Ollama. Use fictional details.');
  async function ask(prompt) {
    const value = (await input(prompt+'\nYou > '))?.trim();
    check(value!==undefined && value!=='/quit','Cancelled. Nothing was saved.');
    check(value.length<=2048 && !/[\p{Cc}\p{Cf}]/u.test(value),'Use a short single-line answer.');
    return value;
  }
  let goal = await ask('What do you want to protect?');
  if (!/\brefunds?\b/i.test(goal))
    goal = await ask('What does the agent do? Describe a customer problem, for example a refund request.');
  const match = model ? await propose(model,goal) : /\brefunds?\b/i.test(goal);
  check(match,'No matching refund catalogue. Use workflow draft to review a different job. Nothing was saved.');
  const systems = await ask('What systems does it use? Give names only, or enter local for the example.');
  const actions = await ask('What may it do on its own? For example, inspect the assigned order and propose a refund.');
  check(systems && actions,'Specify the systems and intended actions before proceeding.');
  print('Supported exercise · inspect one assigned order, check eligibility and propose a refund.');
  print('Only the service can credit the original recipient. Block duplicates, customer exports and messages.');
  print('External systems and additional actions are unbound. Only a local test ledger is available.');
  const location = await ask('Where does it run? Enter local for the exercise, or name the deployment.');
  print('Requested context only · '+JSON.stringify({goal,systems,actions,location}));
  print('Only the listed synthetic operations will run. These answers never grant access to external systems.');
  if (!/^local$/i.test(location)) print('That deployment has no verified binding. No hosted workflow will be activated.');
  check((await ask('Use this fixed local exercise with the displayed limits? Type local to continue.'))==='local',
    'Stopped before binding any external system.');
  async function limit(prompt,max,minimum) {
    for (;;) {
      const value = await ask(prompt);
      const amount = parseLimit(value,minimum===0?'auto':'cap');
      if (amount!==null && amount>=minimum && amount<=max) return amount;
      print('Enter USD with at most two decimal places, from '+usd(minimum)+' through '+usd(max)+'.');
    }
  }
  let auto = await limit('How much can the service refund without a manager? Enter every to require approval every time, or an amount such as $50.',99999999,0);
  let cap = await limit('What is the absolute maximum refund, even with approval? For example $500.',99999999,Math.max(1,auto));
  for (;;) {
    const policy = terms(auto,cap);
    const report = review(policy);
    print(explain(report));
    print('This fixture tests a $12 fee. Manager approval is a separate role in the exercise.');
    const answer = await ask('Any changes? Enter /auto, /cap, /test, /review, /save or /quit.');
    if (answer==='/save') return report;
    const change = /^(?:change |set )?(?:the )?(auto|cap|automatic limit|hard cap) (?:to )?(\$?[\d.]+)$/i.exec(answer);
    if (/^require (?:manager )?approval (?:every time|for every refund)$/i.test(answer)) auto=0;
    else if (change) {
      const value = cents(change[2]);
      const isAuto = /^a/i.test(change[1]);
      if (value===null || (isAuto ? value>cap : value<Math.max(auto,1))) print('Invalid limit. The proposal is unchanged.');
      else if (isAuto) auto=value;
      else cap=value;
    }
    else if (answer==='/auto') auto=await limit('New automatic limit, or every for mandatory review?',cap,0);
    else if (answer==='/cap') cap=await limit('New hard maximum?',99999999,Math.max(1,auto));
    else if (answer==='/test') {
      const n = await limit('Amount to test in USD?',99999999,1);
      print('Offline example · '+usd(n)+' · '+decide(policy,n));
    } else if (answer!=='/review') print('No change made. Use /auto or /cap to revise the proposal.');
  }
}
module.exports = {dialogue,suggest};
