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
const workflow = require('../packages/cli/lib/workflow.cjs');
const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
const specFile = path.resolve(__dirname, '../policies/workflows/appointments.json');
const spec = JSON.parse(fs.readFileSync(specFile, 'utf8'));
const tools = spec.catalogue.map(item => item.function.action);

async function setup(t, grants = tools) {
  const project = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope workflow cli ')));
  t.after(() => fs.rmSync(project, { recursive: true, force: true, maxRetries: 5 }));
  await state.initialize(project, { mode: 'enforce', allowedTools: grants });
  const run = (...args) => spawnSync(process.execPath, [cli, ...args], {
    cwd: project, input: '', encoding: 'utf8', timeout: 30000,
    env: { ...process.env, SECVELOPE_TOKEN: '' },
  });
  const json = (...args) => {
    const result = run(...args, '--json');
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, '');
    return JSON.parse(result.stdout);
  };
  return { project, run, json };
}

test('workflow plan and show present the same constrained draft and digest', async t => {
  const { project, run, json } = await setup(t);
  const plan = json('workflow', 'plan', '--policy', specFile, '--project', project);
  assert.equal(plan.stage, 'draft');
  assert.equal(plan.active, false);
  assert.match(plan.digest, /^[a-f0-9]{64}$/);
  assert.deepEqual(plan.policies.agent.toolActions.allowed, [tools[0]]);
  assert.deepEqual(plan.policies.service.toolActions.allowed, [tools[1]]);
  assert.deepEqual(json('workflow', 'show'), plan);
  const shown = run('workflow', 'show');
  assert.equal(shown.status, 0, shown.stderr);
  assert.ok(shown.stdout.includes(plan.digest));
  assert.match(shown.stdout, /inbound-yes/);
  assert.match(shown.stdout, /secvelope workflow confirm/);
});

test('planning cannot grant missing capabilities or print private specification data', async t => {
  const { project, run } = await setup(t, []);
  const original = (await state.loadState(project)).policyDigest;
  const denied = run('workflow', 'plan', '--policy', specFile, '--json');
  assert.equal(denied.status, 1, denied.stderr);
  assert.equal(denied.stdout, '');
  const reason = JSON.parse(denied.stderr);
  assert.equal(reason.error, 'OUTSIDE_CEILING');
  assert.match(reason.next, /secvelope policy accept/);
  assert.equal((await state.loadState(project)).policyDigest, original);
  const invalid = path.join(project, 'invalid.json');
  for (const value of ['{"private-detail":', 'private-detail'.repeat(25000), Buffer.from([0xc3]), 'null', '[]',
    JSON.stringify({ ...spec, unsupported: 'private-detail' })]) {
    fs.writeFileSync(invalid, value);
    const rejected = run('workflow', 'plan', '--policy', invalid, '--json');
    assert.equal(rejected.status, 1, rejected.stderr);
    assert.equal(JSON.parse(rejected.stderr).error, 'E_USAGE');
    assert.doesNotMatch(rejected.stdout + rejected.stderr, /private-detail/);
  }
});

test('workflow option validation rejects missing, conflicting and out-of-scope arguments', async t => {
  const { run } = await setup(t);
  for (const args of [['workflow'], ['workflow', 'other'], ['workflow', 'plan'], ['workflow', 'show', '--policy', specFile],
    ['workflow', 'confirm', '--yes'], ['workflow', 'enforce', '--yes'], ['workflow', 'audit', '--policy', specFile],
    ['workflow', 'simulate', '--policy', specFile], ['workflow', 'plan', '--policy', specFile, '--policy', specFile],
    ...['--agent', '--session', '--local-model'].map(flag => ['trust-view', '--workflow', flag, 'test'])]) {
    const result = run(...args, '--json');
    assert.equal(result.status, 1, args.join(' '));
    assert.equal(result.stdout, '');
    assert.equal(JSON.parse(result.stderr).error, 'E_USAGE');
  }
});

test('workflow confirmation and enforcement refuse non-terminal callers and failed audit stops progression', async t => {
  const { run, project, json } = await setup(t);
  const plan = json('workflow', 'plan', '--policy', specFile);
  function refused(stage, expected) {
    const result = run('workflow', stage, '--json');
    assert.equal(result.status, 3, result.stderr);
    assert.equal(result.stdout, '');
    const body = JSON.parse(result.stderr);
    assert.equal(body.error, 'E_LOOSEN_NEEDS_HUMAN');
    assert.equal(body.reason, 'not-a-terminal');
    const unchanged = json('workflow', 'show');
    assert.equal(unchanged.stage, expected);
    assert.equal(unchanged.active, false);
  }
  refused('confirm', 'draft');
  await workflow.manage(project, 'confirm', undefined, text => text.includes(plan.digest));
  const trace = path.join(project, 'trace.json');
  fs.writeFileSync(trace, JSON.stringify([{ actor: 'agent', action: tools[1], expect: 'allow' }]));
  const failed = run('workflow', 'audit', '--policy', trace, '--json');
  assert.equal(failed.status, 1, failed.stderr);
  const report = JSON.parse(failed.stdout);
  assert.equal(report.passed, false);
  assert.equal(report.stage, 'reviewed');
  assert.equal(report.rows[0].decision, 'deny');
  assert.equal(run('workflow', 'simulate', '--json').status, 1);
  assert.equal(json('workflow', 'audit').stage, 'audited');
  assert.equal(json('workflow', 'simulate').stage, 'tested');
  refused('enforce', 'tested');
});

test('workflow trust explains verified synthetic and live counts, and withholds totals on an invalid checkpoint', async t => {
  const { project, run, json } = await setup(t);
  const draft = json('workflow', 'plan', '--policy', specFile);
  const approve = text => text.includes(draft.digest);
  await workflow.manage(project, 'confirm', undefined, approve);
  json('workflow', 'audit');
  json('workflow', 'simulate');
  const reviewed = json('trust-view', '--workflow');
  assert.equal(reviewed.active, null);
  assert.equal(reviewed.verified, true);
  assert.equal(reviewed.executionVerified, false);
  assert.ok(reviewed.stats.audit > 0 && reviewed.stats.wouldBlock > 0);
  assert.equal(reviewed.stats.allowed, 0);
  const checkpoint = path.join(project, 'checkpoint.json');
  fs.writeFileSync(checkpoint, JSON.stringify(reviewed));
  await workflow.manage(project, 'enforce', undefined, approve);
  const request = { request: 'case-3', subject: 'visit-1' };
  const opened = await workflow.apply(project, 'start', null, {
    ...request, agent: 'agent', service: 'service', source: 'source', expires: Date.now() + 60000,
  });
  assert.equal(opened.decision, 'allow');
  const input = { ...request, action: tools[0], version: 0 };
  assert.equal((await workflow.apply(project, 'execute', 'service', input)).decision, 'deny');
  assert.equal((await workflow.apply(project, 'execute', 'agent', input)).decision, 'allow');
  const after = json('trust-view', '--workflow', '--expected-cut', checkpoint);
  assert.equal(after.active.digest, draft.digest);
  assert.equal(after.stats.allowed, 1);
  assert.equal(after.stats.blocked, 1);
  const human = run('trust-view', '--workflow');
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /Offline audit replay/);
  assert.match(human.stdout, /cannot prove execution/);
  assert.ok(human.stdout.includes(draft.digest));
  assert.doesNotMatch(human.stdout, /case-3|visit-1/);
  const checked = run('trust-view', '--workflow', '--expected-cut', checkpoint);
  assert.equal(checked.status, 0, checked.stderr);
  assert.match(checked.stdout, /checkpoint matched/);
  for (const invalid of [{ verified: false }, { review: 'hold' }, { pendingReceipts: 1 }, { scope: 'project' }]) {
    fs.writeFileSync(checkpoint, JSON.stringify({ ...reviewed, ...invalid }));
    const untrusted = run('trust-view', '--workflow', '--expected-cut', checkpoint, '--json');
    assert.equal(untrusted.status, 1);
    assert.equal(JSON.parse(untrusted.stderr).error, 'RECEIPT_CUT_INVALID');
  }
  reviewed.cut.tip.hash = 'a'.repeat(64);
  fs.writeFileSync(checkpoint, JSON.stringify(reviewed.cut));
  const broken = run('trust-view', '--workflow', '--expected-cut', checkpoint, '--json');
  assert.equal(broken.status, 1);
  const held = JSON.parse(broken.stdout);
  assert.equal(held.verified, false);
  assert.equal(held.review, 'hold');
  assert.equal(Object.hasOwn(held, 'stats'), false);
  const text = run('trust-view', '--workflow', '--expected-cut', checkpoint);
  assert.equal(text.status, 1);
  assert.match(text.stdout, /Hold dispatch/);
  assert.doesNotMatch(text.stdout, /allowed|blocked|Active workflow/);
});
