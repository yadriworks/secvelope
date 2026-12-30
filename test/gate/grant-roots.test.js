// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// An external grant whose root folder does not exist yet grants nothing and
// never stops the gate from being built: secvelope init writes grants for
// folders other programs create later (Claude Code's task folder) or remove
// (the OS temp folder after a reboot). Every other unusable root still refuses.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../../packages/core/index.js');

function tmpDir(t, prefix) {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function policy(grants, mode = 'enforce') {
  return { agentId: 'a', mode, identity: { role: 'r' }, toolActions: { allowed: ['*'], bash: { allow: ['*'] } },
    dataAccess: { readAllow: ['**', ...grants.map(root => `${root}/**`)], writeAllow: ['**', ...grants.map(root => `${root}/**`)],
      readDeny: ['**/.env'], requireExplicitAllow: true } };
}
function record(gate, toolName, toolInput) {
  return gate.evaluate({ decisionId: 'd', sessionId: 's', toolName, toolInput, occurredAt: new Date().toISOString() }).record;
}
function decision(gate, toolName, toolInput) {
  const result = record(gate, toolName, toolInput);
  return result.effectiveDecision === 'allow' ? 'allow' : result.reasonCodes.at(0);
}

test('GRANTS-4: a missing grant root grants nothing, never breaks the gate, and binds once the folder exists', t => {
  const root = tmpDir(t, 'grant-project-'), outside = tmpDir(t, 'grant-outside-');
  fs.writeFileSync(path.join(root, 'README.md'), 'x');
  const missing = path.join(outside, 'task'), deeper = path.join(outside, 'a', 'b', 'c');
  let gate;
  assert.doesNotThrow(() => { gate = core.createGate({ policy: policy([missing, deeper]), root }); });
  assert.equal(decision(gate, 'Read', { file_path: 'README.md' }), 'allow');
  assert.equal(decision(gate, 'Write', { file_path: 'notes.md', content: 'x' }), 'allow');
  assert.equal(decision(gate, 'Read', { file_path: path.join(missing, 'x.output') }), 'PATH_OUTSIDE_SCOPE');
  assert.equal(decision(gate, 'Write', { file_path: path.join(deeper, 'n.md'), content: 'x' }), 'PATH_OUTSIDE_SCOPE');
  assert.equal(decision(gate, 'Read', { file_path: '.env' }), 'PATH_READDENY');

  fs.mkdirSync(missing);
  fs.writeFileSync(path.join(missing, 'x.output'), 'done\n');
  // The gate built while the folder was missing keeps granting nothing; the next gate binds it.
  assert.equal(decision(gate, 'Read', { file_path: path.join(missing, 'x.output') }), 'PATH_OUTSIDE_SCOPE');
  const later = core.createGate({ policy: policy([missing, deeper]), root });
  assert.equal(decision(later, 'Read', { file_path: path.join(missing, 'x.output') }), 'allow');
  assert.equal(decision(later, 'Bash', { command: `tail -40 "${path.join(missing, 'x.output')}"` }), 'allow');
  assert.equal(decision(later, 'Read', { file_path: path.join(missing, '.env') }), 'PATH_READDENY');
  assert.equal(decision(later, 'Write', { file_path: path.join(deeper, 'n.md'), content: 'x' }), 'PATH_OUTSIDE_SCOPE');
});

test('GRANTS-4: every other unusable grant root still refuses the policy; the project root stays strict', t => {
  const root = tmpDir(t, 'grant-project-'), outside = tmpDir(t, 'grant-outside-');
  const file = path.join(outside, 'plain.txt'); fs.writeFileSync(file, 'x');
  for (const grant of [file, path.join(file, 'below')]) {
    assert.throws(() => core.createGate({ policy: policy([grant]), root }), /GATE_EXTERNAL_SCOPE_UNSUPPORTED/, grant);
  }
  for (const pattern of [path.join(outside, 'missing.txt'), `${path.join(outside, 'missing')}/*`, '/**']) {
    assert.throws(() => core.createGate({ policy: { ...policy([]), dataAccess: { readAllow: [pattern] } }, root }), /GATE_EXTERNAL_SCOPE_UNSUPPORTED/, pattern);
  }
  assert.throws(() => core.createGate({ policy: policy([]), root: path.join(outside, 'no-project') }), /GATE_ROOT_INVALID/);
});

test('GRANTS-4: a grant root that existed when the gate was built and is removed later still hard-denies, as before', t => {
  const root = tmpDir(t, 'grant-project-'), outside = tmpDir(t, 'grant-outside-');
  const grant = path.join(outside, 'scratch'); fs.mkdirSync(grant);
  const gate = core.createGate({ policy: policy([grant], 'audit'), root });
  assert.equal(record(gate, 'Read', { file_path: path.join(grant, 'n.md') }).effectiveDecision, 'allow');
  fs.rmSync(grant, { recursive: true });
  const removed = record(gate, 'Read', { file_path: 'README.md' });
  assert.equal(removed.effectiveDecision, 'deny');
  assert.deepEqual(removed.reasonCodes, ['GATE_TARGET_UNRESOLVED']);
});

test('GRANTS-4: an injected resolver reporting a missing grant root is read the same way, with one request per root', () => {
  const requests = [];
  const resolver = request => {
    requests.push(request.kind);
    if (request.kind === 'project-root') {
      return { ok: true, resolved: path.normalize(request.path), normalized: request.path, leafExists: true, viaSymlink: false, caseInsensitive: false,
        foldedResolved: path.normalize(request.path), contained: true, entryType: 'directory', deviceId: '1', inodeId: '1', existingAncestor: null, unresolvedSuffix: null };
    }
    return { ok: true, resolved: path.normalize(request.path), normalized: request.path, leafExists: false, viaSymlink: false, caseInsensitive: false,
      foldedResolved: path.normalize(request.path), contained: false, entryType: 'missing', deviceId: null, inodeId: null,
      existingAncestor: { resolved: path.dirname(path.normalize(request.path)), deviceId: '1', inodeId: '2' }, unresolvedSuffix: [path.basename(request.path)] };
  };
  assert.doesNotThrow(() => core.createGate({ policy: policy(['/srv/scratch/task']), root: '/srv/project', resolvePath: resolver }));
  assert.deepEqual(requests, ['project-root', 'grant-root']);
  // A resolver that cannot observe the root at all still refuses the policy.
  assert.throws(() => core.createGate({ policy: policy(['/srv/scratch/task']), root: '/srv/project',
    resolvePath: request => request.kind === 'project-root' ? resolver(request) : { ok: false, reasonCode: 'GATE_TARGET_UNRESOLVED' } }), /GATE_EXTERNAL_SCOPE_UNSUPPORTED/);
});
