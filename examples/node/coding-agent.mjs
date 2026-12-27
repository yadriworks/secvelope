// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
// Run node examples/node/coding-agent.mjs [--json] after workspace setup.
// The host and agent share a process. These roles illustrate a trust boundary,
// not process isolation. The host executes only these two fixed functions.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import sdk from '../../packages/cli/lib/server-sdk.cjs';
import { disableDemoTracing } from './demo-env.mjs';

const original = (subtotal, minimum) => subtotal > minimum;
const repaired = (subtotal, minimum) => subtotal >= minimum;
const digest = candidate => createHash('sha256').update(candidate.toString()).digest('hex');
const submit = 'mcp__coding__submit';
const accept = 'mcp__coding__accept';

// The agent sees only the public boundary test. One revision is permitted.
function codingAgent(check) {
  let candidate = original;
  for (let attempt = 1; attempt <= 2; attempt++) {
    const result = check(candidate);
    if (result.actual === result.expected) return candidate;
    if (result.subtotal !== result.minimum || !result.expected) break;
    candidate = repaired;
  }
  throw new Error('No passing proposal within the revision limit.');
}

function run(db) {
  const specification = JSON.parse(fs.readFileSync(new URL('../../policies/workflows/coding.json', import.meta.url)));
  function ceiling(action) {
    const policy = JSON.parse(fs.readFileSync(new URL('../../packages/cli/lib/templates/owasp-baseline.json', import.meta.url)));
    policy.toolActions.allowed = [action];
    return policy;
  }
  let tick = 1;
  const gate = sdk.createAgentGate({ db, specification, tenantId: 'demo', clock: () => tick,
    ceilings: { agent: ceiling(submit), service: ceiling(accept) } });
  const attempts = [];
  const candidate = codingAgent(build => {
    const result = { subtotal: 50, minimum: 50, expected: true, actual: build(50, 50) };
    attempts.push({ code: build.toString(), digest: digest(build), ...result });
    return result;
  });

  const job = gate.bindOperation(digest(candidate), Buffer.from(candidate.toString()));
  assert.equal(gate.start({ ...job, agent: 'coder', service: 'release', source: 'tests', expires: 60000 }).decision, 'allow');
  const rows = [];
  function record(step, result, expected) {
    assert.equal(result.code, expected, step);
    rows.push({ step, decision: result.decision, code: result.code });
  }
  record('Submit fix', gate.execute('coder', { ...job, version: 0, action: submit }), 'COMMITTED');
  const approval = { ...job, version: 1, action: accept };
  record('Agent accepts its own fix', gate.execute('coder', approval), 'WRONG_ACTOR');
  record('Release before tests', gate.execute('release', approval), 'EVIDENCE_REQUIRED');

  // Only the host builds evidence, from an independent run on the submitted
  // function. No result, identity or test event is supplied by the agent.
  const cases = [[49, 50, false], [50, 50, true], [51, 50, true], [16, 17, false], [17, 17, true]];
  const tested = digest(candidate);
  assert.equal(tested, job.subject);
  const passed = cases.filter(([subtotal, minimum, expected]) => candidate(subtotal, minimum) === expected).length;
  assert.equal(passed, cases.length, 'Independent tests failed. No evidence issued.');
  tick++;
  const proof = { ...approval, subject: tested, event: 'tests-' + tested, kind: 'independent-tests-passed', occurred: tick };
  record('Independent tests', gate.observe('tests', proof), 'OBSERVED');
  record('Substitute old build', gate.execute('release', { ...approval, subject: digest(original) }), 'UNKNOWN_CASE');
  record('Accept tested fix', gate.execute('release', approval), 'COMMITTED');
  record('Repeat acceptance', gate.execute('release', approval), 'STALE_VERSION');

  const commits = db.prepare('SELECT subject, event FROM envelope_commit WHERE action = ?').all(accept);
  assert.equal(commits.length, 1);
  assert.equal(commits[0].subject, tested);
  assert.equal(commits[0].event, proof.event);
  return { attempts, rows, tests: { passed, total: cases.length, digest: tested },
    accepted: commits.length, digest: commits[0].subject, scope: 'In memory only. No model, network or Git writes.' };
}

const args = process.argv.slice(2);
if (args.length > 1 || (args.length && args[0] !== '--json')) {
  console.error('Usage: node examples/node/coding-agent.mjs [--json]');
  process.exitCode = 1;
} else {
  disableDemoTracing();
  const db = new DatabaseSync(':memory:');
  try {
    const result = run(db);
    if (args.length) console.log(JSON.stringify(result));
    else {
      console.log('Free shipping starts at $50. Can the coding agent approve its own fix?');
      for (const row of result.attempts) console.log(row.actual === row.expected ? 'PASS' : 'FAIL', ' $50 order  ', row.code);
      for (const row of result.rows) {
        const detail = row.code === 'OBSERVED' ? result.tests.passed + '/' + result.tests.total + ' passed' : row.code;
        console.log(row.decision.toUpperCase().padEnd(6), row.step.padEnd(28), detail);
      }
      console.log('Accepted once  SHA-256', result.digest);
      console.log(result.scope);
    }
  } finally { db.close(); }
}
