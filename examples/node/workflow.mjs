// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
import fs from 'node:fs';
import {fileURLToPath} from 'node:url';
import sdk from '../../packages/cli/lib/server-sdk.cjs';
import simulation from '../../packages/cli/lib/workflow-simulation.cjs';

const jobs = new Map([
  ['appointments',['mcp__booking__request','mcp__booking__confirm']],
  ['voice',['mcp__voice__transfer','mcp__voice__connect']],
  ['coding',['mcp__coding__submit','mcp__coding__accept']],
  ['support',['mcp__support__submit','mcp__support__approve']],
  ['data-pipeline',['mcp__data-pipeline__validate','mcp__data-pipeline__publish']],
]);
const job = process.argv.at(2) || 'appointments';
if (!jobs.has(job)) throw new Error('Choose appointments, voice, coding, support or data-pipeline');
const read = name => JSON.parse(fs.readFileSync(new URL('../../'+name,import.meta.url),'utf8'));
const specification = read('policies/workflows/'+job+'.json');
// These named dummy tools exist only in this simulation. Nothing is installed.
const policy = read('packages/cli/lib/templates/owasp-baseline.json');
policy.toolActions.allowed.push(...jobs.get(job));
const plan = sdk.planAgent({specification,ceilings:{agent:policy,service:policy}});
const result = simulation.replay(plan,fileURLToPath(new URL('../../',import.meta.url)));
console.log('Offline simulation. No customer contact or external actions.');
console.log(specification.features.join('. ') + '.');
for (const edge of plan.machine.envelopes) {
  for (const step of edge.actions) console.log(edge.state, '->', step.to, 'by',step.actor);
}
let scenario;
for (const row of result.rows) {
  if (scenario !== row.scenario) {
    scenario = row.scenario;
    console.log('\nTest',scenario,'· fresh simulated case');
  }
  console.log(row.decision.toUpperCase(),row.actor,row.action,row.code);
}
console.log(result.passed ? 'PASS  The sample decisions matched the policy.' : 'FAIL  Review the unexpected decisions.');
if (!result.passed) process.exitCode = 1;
