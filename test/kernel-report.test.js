// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { compileRules } = require('../packages/cli/lib/kernel.cjs');
const { policyDigest } = require('../packages/cli/lib/remote.cjs');
const { fixture, policy } = require('./kernel-fixtures.js');
const info = { uid: 1000, gid: 1000 };
test('REPORT-1: the confinement report is read, bounded and checked as today', t => {
  const { readReport } = require('../packages/cli/lib/kernel-report.cjs');
  const state = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-report-'));
  t.after(() => fs.rmSync(state, { recursive: true, force: true }));
  const report = path.join(state, 'report.json');
  assert.throws(() => readReport({ state, result: { exitCode: 1 }, info }),
    error => error.code === 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED' && JSON.stringify(error.detail) === JSON.stringify({ exitCode: 1 }));
  assert.throws(() => readReport({ state, result: { exitCode: null }, info }),
    error => error.code === 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED' && error.detail === undefined);
  const R = { restricted: true, abi: 3, uid: 1000, gid: 1000, qualified: false };
  // An oversized report is refused inside the read, so it ends as not established (pinned as today).
  fs.writeFileSync(report, JSON.stringify(R).padEnd(4097, ' '));
  assert.equal(fs.statSync(report).size, 4097);
  assert.throws(() => readReport({ state, result: { exitCode: 0 }, info }), { code: 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED' });
  fs.writeFileSync(report, 'not json');
  assert.throws(() => readReport({ state, result: { exitCode: 0 }, info }), { code: 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED' });
  fs.writeFileSync(report, JSON.stringify(R));
  assert.deepEqual(readReport({ state, result: { exitCode: 0 }, info }), R);
  const { qualified, ...unqualified } = R;
  assert.equal(qualified, false);
  for (const bad of [{ ...R, restricted: false }, { ...R, abi: 2 }, { ...R, uid: 1001 }, { ...R, gid: 1001 }, { ...R, qualified: true }, unqualified]) {
    fs.writeFileSync(report, JSON.stringify(bad));
    assert.throws(() => readReport({ state, result: { exitCode: 0 }, info }), { code: 'KERNEL_REPORT_INVALID' }, JSON.stringify(bad));
  }
});
test('REPORT-2: the probe result keeps its fields in order and refuses an old or missing ABI', () => {
  const { readProbe } = require('../packages/cli/lib/kernel-report.cjs');
  const probe = stdout => ({ result: { exitCode: 0, stdout }, info: { uid: 1000, gid: 1000, kernel: '6.8.0', architecture: 'x64' },
    built: { binarySha256: 'b'.repeat(64), sourceSha256: 'c'.repeat(64) }, runtimeImage: 'sha256:' + 'a'.repeat(64) });
  const out = readProbe(probe('{"abi":4,"restricted":false}\n'));
  assert.deepEqual(Object.keys(out), ['uid','gid','kernel','architecture','abi','restricted','backend','runtimeImage','binarySha256','sourceSha256']);
  assert.equal(out.backend, process.platform === 'darwin' ? 'colima-container-landlock' : 'linux-container-landlock');
  assert.throws(() => readProbe({ ...probe('{"abi":4}\n'), result: { exitCode: 1, stdout: '{"abi":4}\n' } }), { code: 'KERNEL_LANDLOCK_UNAVAILABLE' });
  for (const stdout of ['{"abi":2}\n', '{"abi":"3"}\n', '{}\n']) assert.throws(() => readProbe(probe(stdout)), { code: 'KERNEL_ABI3_REQUIRED' }, stdout);
});
test('REPORT-3: the run result keeps every kernel field, value and caveat in order', t => {
  const { runResult } = require('../packages/cli/lib/kernel-report.cjs');
  const root = fixture();
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const compiled = { ...compileRules(root, policy()), mounts: { writeDirectories: ['src'], writeFiles: ['package.json'], masks: [], privateMasks: ['.secvelope'], droppedMasks: 0 },
    listingRoots: [''], symlinks: 0, withheld: [], entriesExamined: 7 };
  const plan = 'x\t/usr\n';
  const input = { result: { exitCode: 0, signal: null, stdout: '', stderr: '' }, report: { restricted: true, abi: 4, uid: 1000, gid: 1000, qualified: false, rules: 3 },
    info: { uid: 1000, gid: 1000, kernel: '6.8.0', architecture: 'x64' },
    built: { state: '/srv/state', binarySha256: 'b'.repeat(64), sourceSha256: 'c'.repeat(64), compilerImage: 'sha256:' + 'd'.repeat(64) },
    compiled, plan, allowCreation: false };
  const out = runResult(input);
  assert.deepEqual(Object.keys(out), ['exitCode','signal','stdout','stderr','kernel']);
  assert.deepEqual(Object.keys(out.kernel), ['restricted','abi','uid','gid','qualified','rules','kernel','architecture','backend','runtimeImage','binarySha256','sourceSha256','compilerImage','policySha256','rulesetFingerprint','creation','entriesExamined','reportPath','network','capabilities','fdImportFilter','workspaceMounts','policyScope','resourceLimits','caveats']);
  assert.equal(out.kernel.policySha256, policyDigest(compiled.policy));
  assert.equal(out.kernel.rulesetFingerprint, crypto.createHash('sha256').update(plan).digest('hex'));
  assert.equal(out.kernel.reportPath, path.join('/srv/state', 'report.json'));
  assert.equal(out.kernel.network, 'container-none');
  assert.equal(out.kernel.capabilities, 'dropped');
  assert.equal(out.kernel.fdImportFilter, false);
  assert.deepEqual(out.kernel.workspaceMounts, { root: 'read-only', writeDirectories: 1, writeFiles: 1, readOnlyMasks: 0, privateStateMasks: 1, listingRoots: 1, symlinks: 0, withheldHardLinks: 0 });
  assert.deepEqual(out.kernel.resourceLimits, { pids: 128, memoryBytes: 536870912, cpus: 1 });
  assert.deepEqual(out.kernel.caveats, ['PRIVATE_QUIESCENT_WORKSPACE_REQUIRED','MAC_HOST_PROCESSES_OUTSIDE_GUEST_NOT_CONFINED','LOCAL_SOURCE_BUILD_NOT_RELEASE_PROVENANCE','EXISTING_LEAVES_ONLY_NO_FUTURE_CREATION']);
  assert.deepEqual(runResult({ ...input, allowCreation: true }).kernel.caveats, ['PRIVATE_QUIESCENT_WORKSPACE_REQUIRED','MAC_HOST_PROCESSES_OUTSIDE_GUEST_NOT_CONFINED','LOCAL_SOURCE_BUILD_NOT_RELEASE_PROVENANCE']);
});
