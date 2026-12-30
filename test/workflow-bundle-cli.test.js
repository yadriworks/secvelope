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
const spec = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../policies/workflows/appointments.json'), 'utf8'));
const tools = spec.catalogue.map(item => item.function.action);
const init = ['init', '--bundle', 'agent.json', '--no-hooks'];

function setup(t) {
  const home = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope bundle cli ')));
  const project = path.join(home, 'project');
  fs.mkdirSync(project);
  const dir = path.join(project, '.secvelope');
  const file = path.join(project, 'agent.json');
  const run = args => spawnSync(process.execPath, [cli, ...args, '--json'], {
    cwd: project, input: '', encoding: 'utf8', timeout: 60000,
    env: { ...process.env, HOME: home, USERPROFILE: home, SECVELOPE_TOKEN: '' },
  });
  function json(args, status = 0) {
    const result = run(args);
    assert.equal(result.status, status, result.stderr);
    assert.equal(result.stderr, '');
    return JSON.parse(result.stdout);
  }
  t.after(() => {
    try {
      if (fs.existsSync(path.join(dir, 'runtime.json'))) assert.equal(json(['stop']).stopped, true);
    } finally {
      fs.rmSync(home, { recursive: true, force: true, maxRetries: 5 });
    }
  });
  const result = json(['workflow', 'draft', '--template', 'appointments', '--bundle', 'agent.json']);
  assert.match(result.bundle.digest, /^[a-f0-9]{64}$/);
  const bundle = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.equal(bundle.digest, result.bundle.digest);
  assert.deepEqual(bundle.specification, spec);
  assert.equal(fs.existsSync(dir), false);
  return { project, dir, file, bundle, run, json };
}

test('workflow bundle simulation demonstrates actor and evidence checks without a project', t => {
  const { dir, file, json } = setup(t);
  const before = fs.readFileSync(file);
  const result = json(['workflow', 'simulate', '--bundle', 'agent.json']);
  assert.equal(result.passed, true);
  assert.equal(result.synthetic, true);
  assert.equal(result.active, false);
  assert.ok(Array.isArray(result.rows));
  for (const code of ['WRONG_ACTOR', 'EVIDENCE_REQUIRED']) {
    assert.ok(result.rows.some(row => row.code === code && row.decision === 'deny'), code);
  }
  assert.ok(result.rows.some(row => row.actor === 'service' && row.action === tools[1] && row.decision === 'allow'));
  assert.deepEqual(fs.readFileSync(file), before);
  assert.equal(fs.existsSync(dir), false);
});

test('init with an ungranted bundle creates only the base policy and reports blockers', async t => {
  const { project, dir, json } = setup(t);
  const { workflow } = json(init, 1);
  assert.equal(workflow.stage, 'blocked');
  assert.equal(workflow.ready, false);
  assert.equal(workflow.active, false);
  const loaded = await state.loadState(project);
  for (const tool of tools) assert.equal(loaded.policy.toolActions.allowed.includes(tool), false);
  assert.equal(fs.existsSync(path.join(dir, 'workflows')), false);
});

test('init stages an inactive first draft when the project already grants both actions', async t => {
  const { project, bundle, json } = setup(t);
  await state.initialize(project, { mode: 'enforce', allowedTools: tools });
  const before = await state.loadState(project);
  const { workflow } = json(init);
  assert.equal(workflow.stage, 'draft');
  assert.equal(workflow.ready, true);
  assert.equal(workflow.active, false);
  assert.equal(workflow.version, 1);
  assert.equal(workflow.digest, bundle.digest);
  const saved = json(['workflow', 'show']);
  assert.equal(saved.stage, 'draft');
  assert.equal(saved.active, false);
  assert.equal(saved.version, 1);
  assert.deepEqual(saved.machine, bundle.machine);
  assert.equal((await state.loadState(project)).policyDigest, before.policyDigest);
});

test('init rejects a changed evidence requirement before creating project state', t => {
  const { dir, file, bundle, run } = setup(t);
  bundle.specification.catalogue[1].function.requires = null;
  fs.writeFileSync(file, JSON.stringify(bundle));
  const rejected = run(init);
  assert.equal(rejected.status, 1, rejected.stderr);
  assert.equal(rejected.stdout, '');
  assert.equal(JSON.parse(rejected.stderr).error, 'WORKFLOW_BUNDLE_INVALID');
  assert.equal(fs.existsSync(dir), false);
});
