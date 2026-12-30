// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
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
const info = { uid: 1000, gid: 1000, architecture: 'x64' };
const PROFILE = 'f'.repeat(64);
const NEG = {
  3: { handledAccessFs: 32767, handledAccessNet: 0, scoped: 0, ioctlDevMediated: false, netMediated: false, scopeMediated: false, enforcementTier: 'degraded-abi3' },
  4: { handledAccessFs: 32767, handledAccessNet: 3, scoped: 0, ioctlDevMediated: false, netMediated: true, scopeMediated: false, enforcementTier: 'primary-abi4-5' },
  5: { handledAccessFs: 65535, handledAccessNet: 3, scoped: 0, ioctlDevMediated: true, netMediated: true, scopeMediated: false, enforcementTier: 'primary-abi4-5' },
  6: { handledAccessFs: 65535, handledAccessNet: 3, scoped: 3, ioctlDevMediated: true, netMediated: true, scopeMediated: true, enforcementTier: 'primary-abi6' },
};
const NEG_BY_ABI = new Map([[3, NEG[3]], [4, NEG[4]], [5, NEG[5]], [6, NEG[6]]]);
const NEG_KEYS =['handledAccessFs', 'handledAccessNet', 'scoped', 'ioctlDevMediated', 'netMediated', 'scopeMediated', 'enforcementTier'];
const built = { seccompProfileSha256: PROFILE };
const SECCOMP = { seccomp: 'strict-allowlist-v1', seccompArch: 'x86_64', seccompProfileSha256: PROFILE };
test('REPORT-1: the confinement report is read, bounded and checked as today', t => {
  const { readReport } = require('../packages/cli/lib/kernel-report.cjs');
  const state = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-report-'));
  t.after(() => fs.rmSync(state, { recursive: true, force: true }));
  const report = path.join(state, 'report.json');
  assert.throws(() => readReport({ state, result: { exitCode: 1 }, info, built }),
    error => error.code === 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED' && JSON.stringify(error.detail) === JSON.stringify({ exitCode: 1 }));
  assert.throws(() => readReport({ state, result: { exitCode: null }, info, built }),
    error => error.code === 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED' && error.detail === undefined);
  const R = { restricted: true, abi: 3, uid: 1000, gid: 1000, qualified: false, ...NEG[3], ...SECCOMP };
  // An oversized report is refused inside the read, so it ends as not established (pinned as today).
  fs.writeFileSync(report, JSON.stringify(R).padEnd(4097, ' '));
  assert.equal(fs.statSync(report).size, 4097);
  assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built }), { code: 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED' });
  fs.writeFileSync(report, 'not json');
  assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built }), { code: 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED' });
  fs.writeFileSync(report, JSON.stringify(R));
  assert.deepEqual(readReport({ state, result: { exitCode: 0 }, info, built }), R);
  const { qualified, ...unqualified } = R;
  assert.equal(qualified, false);
  const { abi, ...noAbi } = R;
  assert.equal(abi, 3);
  // The ABI must be a safe integer of at least 3; a missing, textual or fractional value is not coerced.
  for (const bad of [noAbi, { ...R, abi: 'bad' }, { ...R, abi: 3.5 }, { ...R, abi: '3' }, { ...R, abi: null }, { ...R, abi: 1e300 }]) {
    fs.writeFileSync(report, JSON.stringify(bad));
    assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built }), { code: 'KERNEL_REPORT_INVALID' }, JSON.stringify(bad));
  }
  for (const bad of [{ ...R, abi: 4, ...NEG[4], handledAccessNet: 0, netMediated: false }, { ...R, restricted: false }, { ...R, abi: 2 }, { ...R, uid: 1001 }, { ...R, gid: 1001 }, { ...R, qualified: true }, unqualified]) {
    fs.writeFileSync(report, JSON.stringify(bad));
    assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built }), { code: 'KERNEL_REPORT_INVALID' }, JSON.stringify(bad));
  }
});
test('REPORT-4 (AC-101-4): a report without the strict seccomp confirmation is refused with KERNEL_SECCOMP_REQUIRED', t => {
  const { readReport } = require('../packages/cli/lib/kernel-report.cjs');
  const state = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-report-'));
  t.after(() => fs.rmSync(state, { recursive: true, force: true }));
  const report = path.join(state, 'report.json');
  const R = { restricted: true, abi: 4, uid: 1000, gid: 1000, qualified: false, ...NEG[4], ...SECCOMP };
  const { seccomp,...noSeccomp } = R;
  const { seccompProfileSha256, ...noDigest } = R;
  const { seccompArch, ...noArch } = R;
  assert.deepEqual([seccomp, seccompProfileSha256, seccompArch], ['strict-allowlist-v1', PROFILE, 'x86_64']);
  const tampered = [noSeccomp, noDigest, noArch, { ...R, seccomp: 'unconfined' }, { ...R, seccomp: 'strict-allowlist-v2' }, { ...R, seccomp: true },
    { ...R, seccompProfileSha256: 'e'.repeat(64) }, { ...R, seccompProfileSha256: PROFILE.toUpperCase() }, { ...R, seccompArch: 'aarch64' }, { ...R, seccompArch: 'x32' }];
  for (const bad of tampered) {
    fs.writeFileSync(report, JSON.stringify(bad));
    assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built }), { code: 'KERNEL_SECCOMP_REQUIRED' }, JSON.stringify(bad));
  }
  // No trusted digest, or an architecture the filter does not cover, is never a pass.
  fs.writeFileSync(report, JSON.stringify(R));
  for (const [label, call] of [['no built', { state, result: { exitCode: 0 }, info }], ['no digest', { state, result: { exitCode: 0 }, info, built: {} }],
    ['short digest', { state, result: { exitCode: 0 }, info, built: { seccompProfileSha256: 'f'.repeat(63) } }],
    ['unknown architecture', { state, result: { exitCode: 0 }, info: { ...info, architecture: 'riscv64' }, built }],
    ['missing architecture', { state, result: { exitCode: 0 }, info: { uid: 1000, gid: 1000 }, built }]])
    assert.throws(() => readReport(call), { code: 'KERNEL_SECCOMP_REQUIRED' }, label);
  // Both names the runtime identity uses for each architecture map to the launcher's name.
  for (const [architecture, seccompArch] of [['x64', 'x86_64'], ['x86_64', 'x86_64'], ['arm64', 'aarch64'], ['aarch64', 'aarch64']]) {
    fs.writeFileSync(report, JSON.stringify({ ...R, seccompArch }));
    assert.equal(readReport({ state, result: { exitCode: 0 }, info: { ...info, architecture }, built }).seccompArch, seccompArch, architecture);
  }
  // A launcher that could not install the filter leaves no report; its own line names the cause.
  fs.rmSync(report);
  assert.throws(() => readReport({ state, result: { exitCode: 125, stderr: 'SECVELOPE_KERNEL_ERROR SECCOMP_INSTALL_FAILED errno=22\n' }, info, built }),
    error => error.code === 'KERNEL_SECCOMP_REQUIRED' && JSON.stringify(error.detail) === JSON.stringify({ exitCode: 125, launcherError: 'SECCOMP_INSTALL_FAILED' }));
  assert.throws(() => readReport({ state, result: { exitCode: 125, stderr: 'SECVELOPE_KERNEL_ERROR RESTRICT_SELF errno=1\n' }, info, built }), { code: 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED' });
  const { describeKernelError } = require('../packages/cli/lib/kernel-messages.cjs');
  assert.match(describeKernelError('KERNEL_SECCOMP_REQUIRED').message, /strict-allowlist-v1/);
});
test('REPORT-TTY: the reported tty boolean is bound to the requested mode', () => {
  const { readReport } = require('../packages/cli/lib/kernel-report.cjs');
  const R = { restricted: true, abi: 4, uid: 1000, gid: 1000, qualified: false, ...NEG[4], ...SECCOMP };
  const read = (report, tty) => readReport({ state: '/unused', result: { exitCode: 0 }, info, built, reportBytes: Buffer.from(JSON.stringify(report) + '\n'), tty });
  const invalid = { code: 'KERNEL_REPORT_INVALID' };
  // An unspecified or false request accepts only a non-terminal report.
  assert.equal(read({ ...R, tty: false }).tty, false);
  assert.equal(read({ ...R, tty: false }, false).tty, false);
  assert.throws(() => read({ ...R, tty: true }), invalid);
  assert.throws(() => read({ ...R, tty: true }, false), invalid);
  // A terminal request accepts only a terminal report.
  assert.equal(read({ ...R, tty: true }, true).tty, true);
  assert.throws(() => read({ ...R, tty: false }, true), invalid);
  // When the mode is named, the boolean must be present and a real boolean.
  assert.throws(() => read(R, false), invalid);
  assert.throws(() => read(R, true), invalid);
  for (const bad of ['false', 0, 1, null, 'true']) {
    assert.throws(() => read({ ...R, tty: bad }), invalid, String(bad));
    assert.throws(() => read({ ...R, tty: bad }, false), invalid, String(bad));
  }
  // A non-boolean request is never coerced.
  for (const bad of ['true', 1, 0, null]) assert.throws(() => read({ ...R, tty: false }, bad), invalid, String(bad));
  // Other validation is retained.
  assert.throws(() => read({ ...R, tty: false, qualified: true }, false), invalid);
});
test('REPORT-2: the probe result keeps its fields in order and refuses an old or missing ABI', () => {
  const { readProbe } = require('../packages/cli/lib/kernel-report.cjs');
  const probe = stdout => ({ result: { exitCode: 0, stdout }, info: { uid: 1000, gid: 1000, kernel: '6.8.0', architecture: 'x64' },
    built: { binarySha256: 'b'.repeat(64), sourceSha256: 'c'.repeat(64) }, runtimeImage: 'sha256:' + 'a'.repeat(64) });
  const line = (abi, extra) => JSON.stringify({ abi, restricted: false, ...NEG_BY_ABI.get(abi), ...extra }) + '\n';
  const out = readProbe(probe(line(4)));
  assert.deepEqual(Object.keys(out), ['uid','gid','kernel','architecture','abi','restricted',...NEG_KEYS,'backend','runtimeImage','binarySha256','sourceSha256','caveats']);
  assert.deepEqual(out.caveats, ['LANDLOCK_ABI_DEGRADED_BELOW_6']);
  assert.equal(out.enforcementTier, 'primary-abi4-5');
  assert.deepEqual(readProbe(probe(line(6))).caveats, []);
  assert.equal(readProbe(probe(line(6))).enforcementTier, 'primary-abi6');
  for (const abi of [3, 5]) assert.deepEqual(readProbe(probe(line(abi))).caveats, ['LANDLOCK_ABI_DEGRADED_BELOW_6']);
  // Missing, mistyped or ABI-inconsistent negotiation fields are never coerced.
  const base = { abi: 6, restricted: false, ...NEG[6] };
  const { handledAccessFs, ...noFs } = base;
  assert.equal(handledAccessFs, 65535);
  const badProbes = [noFs, { ...base, handledAccessFs: '65535' }, { ...base, handledAccessFs: 1.5 }, { ...base, handledAccessFs: -1 }, { ...base, handledAccessFs: 32767 },
    { ...base, handledAccessNet: 1 }, { ...base, handledAccessNet: null }, { ...base, scoped: 1 }, { ...base, scoped: true }, { ...base, enforcementTier: 'primary-abi4-5' },
    { ...base, enforcementTier: undefined }, { ...base, netMediated: 1 }, { ...base, scopeMediated: false }, { ...base, ioctlDevMediated: 'true' },
    { abi: 3, restricted: false, ...NEG[3], handledAccessNet: 3, netMediated: true }, { abi: 5, restricted: false, ...NEG[5], scoped: 3, scopeMediated: true },
    { abi: 4, restricted: false, ...NEG[4], handledAccessFs: 65535 }, { abi: 4 },
    // Consistent-looking but disabled TCP mediation is refused for ABI 4 and newer.
    { abi: 4, restricted: false, ...NEG[4], handledAccessNet: 0, netMediated: false }, { abi: 5, restricted: false, ...NEG[5], handledAccessNet: 0, netMediated: false },
    { abi: 6, restricted: false, ...NEG[6], handledAccessNet: 0, netMediated: false }, { ...base, handledAccessNet: 2 }, { ...base, handledAccessNet: 4 }];
  for (const bad of badProbes) assert.throws(() => readProbe(probe(JSON.stringify(bad) + '\n')), { code: 'KERNEL_REPORT_INVALID' }, JSON.stringify(bad));
  assert.equal(out.backend, process.platform === 'darwin' ? 'colima-container-landlock' : 'linux-container-landlock');
  for (const stdout of ['', 'not json\n', '{"abi":4\n']) assert.throws(() => readProbe(probe(stdout)), { code: 'KERNEL_REPORT_INVALID' }, stdout);
  assert.throws(() => readProbe({ ...probe('{"abi":4}\n'), result: { exitCode: 1, stdout: '{"abi":4}\n' } }), { code: 'KERNEL_LANDLOCK_UNAVAILABLE' });
  for (const stdout of ['{"abi":2}\n', '{"abi":"3"}\n', '{}\n', 'null\n']) assert.throws(() => readProbe(probe(stdout)), { code: 'KERNEL_ABI3_REQUIRED' }, stdout);
});
test('REPORT-2b (AC-102-1): a probe never claims qualification or restriction and cannot override the trusted identity', () => {
  const { readProbe } = require('../packages/cli/lib/kernel-report.cjs');
  const info2 = { uid: 1000, gid: 1000, kernel: '6.8.0', architecture: 'x64' };
  const probe = observed => ({ result: { exitCode: 0, stdout: JSON.stringify(observed) + '\n' }, info: info2,
    built: { binarySha256: 'b'.repeat(64), sourceSha256: 'c'.repeat(64) }, runtimeImage: 'sha256:' + 'a'.repeat(64) });
  const base = { abi: 4, ...NEG[4] };
  for (const extra of [{ qualified: true }, { restricted: true }, { qualified: 'false' }, { restricted: 0 }, { qualified: null }, { restricted: 'yes' },
    { uid: 0 }, { gid: 0 }, { kernel: '5.0.0' }, { architecture: 'arm64' }, { uid: '1000' }, { uid: null }])
    assert.throws(() => readProbe(probe({ ...base, ...extra })), { code: 'KERNEL_REPORT_INVALID' }, JSON.stringify(extra));
  // Absent flags, explicit false flags and identity values equal to the trusted ones remain valid.
  assert.equal(readProbe(probe(base)).abi, 4);
  assert.equal(readProbe(probe({ ...base, qualified: false, restricted: false })).restricted, false);
  assert.equal(readProbe(probe({ ...base, ...info2 })).uid, 1000);
});
test('REPORT-3: the run result keeps every kernel field, value and caveat in order', t => {
  const { runResult } = require('../packages/cli/lib/kernel-report.cjs');
  const root = fixture();
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const compiled = { ...compileRules(root, policy()), mounts: { writeDirectories: ['src'], writeFiles: ['package.json'], masks: [], privateMasks: ['.secvelope'], droppedMasks: 0 },
    listingRoots: [''], symlinks: 0, withheld: [], entriesExamined: 7 };
  const plan = 'x\t/usr\n';
  const input = { result: { exitCode: 0, signal: null, stdout: '', stderr: '' }, report: { restricted: true, abi: 4, uid: 1000, gid: 1000, qualified: false, rules: 3, ...NEG[4], ...SECCOMP },
    info: { uid: 1000, gid: 1000, kernel: '6.8.0', architecture: 'x64' },
    built: { state: '/srv/state', binarySha256: 'b'.repeat(64), sourceSha256: 'c'.repeat(64), compilerImage: 'sha256:' + 'd'.repeat(64), seccompProfileSha256: PROFILE },
    compiled, plan, allowCreation: false };
  const out = runResult(input);
  assert.deepEqual(Object.keys(out), ['exitCode','signal','stdout','stderr','kernel']);
  assert.deepEqual(Object.keys(out.kernel), ['restricted','abi','uid','gid','qualified','rules',...NEG_KEYS,'seccomp','seccompArch','seccompProfileSha256','kernel','architecture','backend','runtimeImage','binarySha256','sourceSha256','compilerImage','policySha256','rulesetFingerprint','creation','entriesExamined','reportChannel','reportPath','network','capabilities','fdImportFilter','workspaceMounts','policyScope','resourceLimits','caveats']);
  assert.equal(out.kernel.seccomp, 'strict-allowlist-v1');
  assert.equal(out.kernel.seccompArch, 'x86_64');
  assert.equal(out.kernel.seccompProfileSha256, PROFILE);
  assert.equal(out.kernel.policySha256, policyDigest(compiled.policy));
  assert.equal(out.kernel.rulesetFingerprint, crypto.createHash('sha256').update(plan).digest('hex'));
  // Legacy mode (no descriptor transport): the file channel and its unchanged path.
  assert.equal(out.kernel.reportChannel, 'file');
  assert.equal(out.kernel.reportPath, path.join('/srv/state', 'report.json'));
  // Descriptor transport: no on-disk report path exists, and the channel says so; field order is unchanged.
  const fdKernel = runResult({ ...input, built: { ...input.built, reportChannel: 'fd' } }).kernel;
  assert.deepEqual(Object.keys(fdKernel), Object.keys(out.kernel));
  assert.equal(fdKernel.reportChannel, 'fd');
  assert.equal(fdKernel.reportPath, null);
  assert.equal(out.kernel.network, 'container-none');
  assert.ok(!Object.hasOwn(out.kernel, 'egressPolicySha256'));
  const filtered = runResult({ ...input, egressPolicySha256: 'a'.repeat(64) }).kernel;
  assert.equal(filtered.network, 'filtered-proxy');
  assert.equal(filtered.egressPolicySha256, 'a'.repeat(64));
  assert.ok(filtered.caveats.includes('FILTERED_PROXY_EGRESS_ENABLED'));
  assert.equal(filtered.qualified, false);
  assert.throws(() => runResult({ ...input, egressPolicySha256: 'invalid' }), { code: 'KERNEL_REPORT_INVALID' });
  assert.equal(out.kernel.capabilities, 'dropped');
  assert.equal(out.kernel.fdImportFilter, false);
  assert.deepEqual(out.kernel.workspaceMounts, { root: 'read-only', writeDirectories: 1, writeFiles: 1, readOnlyMasks: 0, privateStateMasks: 1, listingRoots: 1, symlinks: 0, withheldHardLinks: 0 });
  assert.deepEqual(out.kernel.resourceLimits, { pids: 128, memoryBytes: 536870912, cpus: 1 });
  assert.deepEqual(out.kernel.caveats, ['PRIVATE_QUIESCENT_WORKSPACE_REQUIRED','MAC_HOST_PROCESSES_OUTSIDE_GUEST_NOT_CONFINED','LOCAL_SOURCE_BUILD_NOT_RELEASE_PROVENANCE','EXISTING_LEAVES_ONLY_NO_FUTURE_CREATION','LANDLOCK_ABI_DEGRADED_BELOW_6']);
  assert.deepEqual(runResult({ ...input, allowCreation: true }).kernel.caveats, ['PRIVATE_QUIESCENT_WORKSPACE_REQUIRED','MAC_HOST_PROCESSES_OUTSIDE_GUEST_NOT_CONFINED','LOCAL_SOURCE_BUILD_NOT_RELEASE_PROVENANCE','LANDLOCK_ABI_DEGRADED_BELOW_6']);
  const abi6 = runResult({ ...input, report: { ...input.report, abi: 6, ...NEG[6] }, allowCreation: true }).kernel;
  assert.equal(abi6.enforcementTier, 'primary-abi6');
  assert.equal(abi6.caveats.includes('LANDLOCK_ABI_DEGRADED_BELOW_6'), false);
  assert.equal(out.kernel.qualified, false);
});

test('missing proc isolation fails closed before the launcher can report', () => {
  const { readReport } = require('../packages/cli/lib/kernel-report.cjs');
  for (const stderr of ['SECVELOPE_KERNEL_ERROR PROC_ISOLATION\n','unknown or invalid runtime name: secvelope-runc']) {
    assert.throws(() => readReport({result:{exitCode:125,stderr},info,built:{reportChannel:'fd'}}),
      {code:'KERNEL_PROC_ISOLATION_REQUIRED'});
  }
});
