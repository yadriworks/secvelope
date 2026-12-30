// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
require('./policy/glob.test');
require('./policy/canonical-path.test');
require('./policy/schema.test');
require('./policy/inherit.test');
require('./policy/load.test');
require('./policy/package.test');
require('./policy/check-mcp-wildcard.test');

// `secvelope policy check` on an edited policy: valid syntax, but not accepted, and the gate denies
// every call until a person accepts it, so the check says so (walkthrough bug 6).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const cli = path.resolve(__dirname, '../packages/cli/bin/secvelope.cjs');
const HUMAN_PRESENT = path.join(__dirname, 'helpers', 'human-present.cjs');

test('policy check warns when the policy has unaccepted changes', t => {
  const project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-policy-check-')));
  const env = { ...process.env, SECVELOPE_TOKEN: '', NO_COLOR: '1' };
  const run = (args, { human = false, input = '' } = {}) => spawnSync(process.execPath, [...(human ? ['--require', HUMAN_PRESENT] : []), cli, ...args], { cwd: project, env, input, encoding: 'utf8', timeout: 30000 });
  t.after(() => { run(['stop', '--project', project, '--json']); fs.rmSync(project, { recursive: true, force: true }); });
  // A read of a project file: the default policy allows it on every platform, so the only deny
  // this test can see is POLICY_CHANGED (a shell command may hit SUBPROCESS_DENY on Linux).
  const call = JSON.stringify({ tool: 'read', path: 'README.md' });
  const WARNING = /policy differs from the accepted version, so the gate denies every call[^\n]*run secvelope policy accept in a terminal/;
  assert.equal(spawnSync('git', ['init', '-q'], { cwd: project }).status, 0);
  fs.writeFileSync(path.join(project, 'README.md'), '# demo\n');
  const init = run(['init', '--project', project, '--no-hooks', '--json']);
  assert.equal(init.status, 0, init.stderr);

  const clean = run(['policy', 'check', '--project', project]);
  assert.equal(clean.status, 0, clean.stderr);
  assert.doesNotMatch(`${clean.stdout}${clean.stderr}`, WARNING);
  const cleanJson = JSON.parse(run(['policy', 'check', '--project', project, '--json']).stdout);
  assert.equal(cleanJson.valid, true);
  assert.equal(cleanJson.accepted, true);
  assert.equal(cleanJson.warning, undefined);
  assert.equal(run(['check', '--project', project], { input: call }).status, 0);

  const policyFile = path.join(project, '.secvelope', 'policy.json');
  const policy = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
  policy.toolActions.bash.allow = [...(policy.toolActions.bash.allow || []), 'make test'];
  fs.writeFileSync(policyFile, `${JSON.stringify(policy, null, 2)}\n`);

  const edited = run(['policy', 'check', '--project', project]);
  assert.equal(edited.status, 0, edited.stderr);
  assert.match(`${edited.stdout}${edited.stderr}`, WARNING);
  const editedRun = run(['policy', 'check', '--project', project, '--json']);
  assert.equal(editedRun.status, 0, editedRun.stderr);
  const editedJson = JSON.parse(editedRun.stdout);
  assert.equal(editedJson.valid, true);
  assert.equal(editedJson.accepted, false);
  assert.match(editedJson.warning.next, /secvelope policy accept/);
  // Consistent with the gate: an unaccepted policy means the next gated call is denied.
  const gated = run(['check', '--project', project], { input: call });
  assert.equal(gated.status, 2);
  assert.match(gated.stdout + gated.stderr, /POLICY_CHANGED/);

  const accept = run(['policy', 'accept', '--project', project], { human: true });
  assert.equal(accept.status, 0, accept.stderr);
  const after = run(['policy', 'check', '--project', project]);
  assert.equal(after.status, 0, after.stderr);
  assert.doesNotMatch(`${after.stdout}${after.stderr}`, WARNING);
  assert.equal(JSON.parse(run(['policy', 'check', '--project', project, '--json']).stdout).accepted, true);
  assert.equal(run(['check', '--project', project], { input: call }).status, 0);
});
