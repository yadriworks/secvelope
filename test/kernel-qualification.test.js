// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Defensive checks with local synthetic fixtures only: missing, incomplete, wrong-architecture, invalid and stale
// evidence never produces a qualified result, and nothing here can make qualified anything but false.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { readProbe, readReport } = require('../packages/cli/lib/kernel-report.cjs');
const info = { uid: 1000, gid: 1000, kernel: '6.8.0', architecture: 'x64' };
const PROFILE = 'f'.repeat(64);
const built = { seccompProfileSha256: PROFILE };
const NEG6 = { handledAccessFs: 65535, handledAccessNet: 3, scoped: 3, ioctlDevMediated: true, netMediated: true, scopeMediated: true, enforcementTier: 'primary-abi6' };
const GOOD = { restricted: true, abi: 6, uid: 1000, gid: 1000, qualified: false, ...NEG6, seccomp: 'strict-allowlist-v1', seccompArch: 'x86_64', seccompProfileSha256: PROFILE };
const NOT_QUALIFIED_CODES = new Set(['KERNEL_REPORT_INVALID', 'KERNEL_SECCOMP_REQUIRED', 'KERNEL_ENFORCEMENT_NOT_ESTABLISHED', 'KERNEL_ABI3_REQUIRED', 'KERNEL_LANDLOCK_UNAVAILABLE']);
const stateDir = t => {
  const state = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-qual-'));
  t.after(() => fs.rmSync(state, { recursive: true, force: true }));
  return state;
};
const refusedWith = code => error => error.code === code && NOT_QUALIFIED_CODES.has(error.code);
const probeCall = observed => ({ result: { exitCode: 0, stdout: JSON.stringify(observed) + '\n' }, info,
  built: { binarySha256: 'b'.repeat(64), sourceSha256: 'c'.repeat(64) }, runtimeImage: 'sha256:' + 'a'.repeat(64) });

test('QUAL-1: a complete synthetic report is accepted and still reports qualified:false', t => {
  const state = stateDir(t);
  fs.writeFileSync(path.join(state, 'report.json'), JSON.stringify(GOOD));
  const report = readReport({ state, result: { exitCode: 0 }, info, built });
  assert.equal(report.qualified, false);
  assert.equal(report.restricted, true);
  const probed = readProbe(probeCall({ abi: 6, restricted: false, ...NEG6 }));
  assert.equal(probed.restricted, false);
  assert.notEqual(probed.qualified, true);
});

test('QUAL-2: missing evidence is never a qualification', t => {
  const state = stateDir(t);
  // No report file at all, and no result.
  assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built }), refusedWith('KERNEL_ENFORCEMENT_NOT_ESTABLISHED'));
  assert.throws(() => readReport({ state, info, built }), refusedWith('KERNEL_ENFORCEMENT_NOT_ESTABLISHED'));
  // The descriptor channel never falls back to a file.
  fs.writeFileSync(path.join(state, 'report.json'), JSON.stringify(GOOD));
  assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built: { ...built, reportChannel: 'fd' } }), refusedWith('KERNEL_ENFORCEMENT_NOT_ESTABLISHED'));
  // An empty or whitespace-only pipe report is refused.
  for (const bytes of ['', '\n', '   \n'])
    assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built, reportBytes: Buffer.from(bytes) }), refusedWith('KERNEL_REPORT_INVALID'), JSON.stringify(bytes));
  // A probe with no output, or one that failed, proves nothing.
  assert.throws(() => readProbe({ ...probeCall({}), result: { exitCode: 1, stdout: '' } }), refusedWith('KERNEL_LANDLOCK_UNAVAILABLE'));
  assert.throws(() => readProbe({ ...probeCall({}), result: { exitCode: 0, stdout: '' } }), refusedWith('KERNEL_REPORT_INVALID'));
});

test('QUAL-3: incomplete reports are refused', t => {
  const state = stateDir(t);
  const file = path.join(state, 'report.json');
  const { restricted, ...noRestricted } = GOOD;
  const { uid, ...noUid } = GOOD;
  const { gid, ...noGid } = GOOD;
  const { qualified, ...noQualified } = GOOD;
  const { handledAccessFs, ...noFs } = GOOD;
  const { handledAccessNet, ...noNet } = GOOD;
  const { scoped, ...noScope } = GOOD;
  const { enforcementTier, ...noTier } = GOOD;
  assert.deepEqual([restricted, uid, gid, qualified, handledAccessFs, handledAccessNet, scoped, enforcementTier], [true, 1000, 1000, false, 65535, 3, 3, 'primary-abi6']);
  for (const bad of [noRestricted, noUid, noGid, noQualified, noFs, noNet, noScope, noTier, {}, { restricted: true }]) {
    fs.writeFileSync(file, JSON.stringify(bad));
    assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built }), refusedWith('KERNEL_REPORT_INVALID'), JSON.stringify(bad));
  }
  // Truncated or non-object content is not a report.
  for (const text of ['{"restricted":true,"abi":6', 'null', '[]', '"qualified"', '']) {
    fs.writeFileSync(file, text);
    assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built }), error => NOT_QUALIFIED_CODES.has(error.code), JSON.stringify(text));
  }
});

test('QUAL-4: a wrong or unknown architecture never passes', t => {
  const state = stateDir(t);
  fs.writeFileSync(path.join(state, 'report.json'), JSON.stringify(GOOD));
  const call = architecture => ({ state, result: { exitCode: 0 }, info: { ...info, architecture }, built });
  for (const architecture of ['arm64', 'aarch64', 'riscv64', 'x32', 'X64', '', undefined, null, 64])
    assert.throws(() => readReport(call(architecture)), refusedWith('KERNEL_SECCOMP_REQUIRED'), String(architecture));
  assert.equal(readReport(call('x64')).qualified, false);
  assert.equal(readReport(call('x86_64')).qualified, false);
  // A report that names the other architecture does not match an x64 runtime.
  fs.writeFileSync(path.join(state, 'report.json'), JSON.stringify({ ...GOOD, seccompArch: 'aarch64' }));
  assert.throws(() => readReport(call('x64')), refusedWith('KERNEL_SECCOMP_REQUIRED'));
  assert.equal(readReport(call('arm64')).qualified, false);
  // A probe may not restate the architecture differently from the trusted identity.
  for (const architecture of ['arm64', 'riscv64', 'x86_64'])
    assert.throws(() => readProbe(probeCall({ abi: 6, restricted: false, ...NEG6, architecture })), refusedWith('KERNEL_REPORT_INVALID'), architecture);
});

test('QUAL-5: invalid synthetic evidence cannot claim qualification or confinement', t => {
  const state = stateDir(t);
  const file = path.join(state, 'report.json');
  const invalid = [{ ...GOOD, qualified: true }, { ...GOOD, qualified: 'false' }, { ...GOOD, qualified: null }, { ...GOOD, qualified: 0 },
    { ...GOOD, restricted: false }, { ...GOOD, restricted: 'true' }, { ...GOOD, abi: '6' }, { ...GOOD, abi: 2 }, { ...GOOD, abi: 6.5 },
    { ...GOOD, uid: 0 }, { ...GOOD, gid: '1000' }, { ...GOOD, enforcementTier: 'qualified' }, { ...GOOD, handledAccessNet: 0, netMediated: false }];
  for (const bad of invalid) {
    fs.writeFileSync(file, JSON.stringify(bad));
    assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built }), refusedWith('KERNEL_REPORT_INVALID'), JSON.stringify(bad));
  }
  // Pipe reports with several lines, carriage returns or excess size are refused.
  for (const text of [JSON.stringify(GOOD) + '\n' + JSON.stringify(GOOD) + '\n', JSON.stringify(GOOD) + '\r\n', JSON.stringify(GOOD).padEnd(4097, ' ')])
    assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built, reportBytes: Buffer.from(text) }), refusedWith('KERNEL_REPORT_INVALID'));
  // A probe may never assert qualification, restriction or a different identity.
  for (const extra of [{ qualified: true }, { restricted: true }, { qualified: 'no' }, { uid: 0 }, { kernel: '5.0.0' }])
    assert.throws(() => readProbe(probeCall({ abi: 6, ...NEG6, ...extra })), refusedWith('KERNEL_REPORT_INVALID'), JSON.stringify(extra));
  for (const stdout of ['{"abi":2}\n', '{"abi":"6"}\n', 'null\n', '{}\n'])
    assert.throws(() => readProbe({ ...probeCall({}), result: { exitCode: 0, stdout } }), refusedWith('KERNEL_ABI3_REQUIRED'), stdout);
  // The seccomp confirmation must be exact.
  for (const bad of [{ ...GOOD, seccomp: 'unconfined' }, { ...GOOD, seccomp: 'strict-allowlist-v0' }, { ...GOOD, seccompProfileSha256: 'zz' }, { ...GOOD, seccompProfileSha256: undefined }]) {
    fs.writeFileSync(file, JSON.stringify(bad));
    assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built }), refusedWith('KERNEL_SECCOMP_REQUIRED'), JSON.stringify(bad));
  }
});

test('QUAL-6: stale evidence is refused', t => {
  const state = stateDir(t);
  const file = path.join(state, 'report.json');
  fs.writeFileSync(file, JSON.stringify(GOOD));
  // A report made for an earlier filter profile does not match the profile now in use.
  const staleProfile = 'e'.repeat(64);
  assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built: { seccompProfileSha256: staleProfile } }), refusedWith('KERNEL_SECCOMP_REQUIRED'));
  assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built: { seccompProfileSha256: PROFILE.toUpperCase() } }), refusedWith('KERNEL_SECCOMP_REQUIRED'));
  assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built: {} }), refusedWith('KERNEL_SECCOMP_REQUIRED'));
  // A report for another identity, or from a superseded filter version, is not accepted.
  for (const stale of [{ ...GOOD, uid: 1001 }, { ...GOOD, gid: 1001 }]) {
    fs.writeFileSync(file, JSON.stringify(stale));
    assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built }), refusedWith('KERNEL_REPORT_INVALID'), JSON.stringify(stale));
  }
  fs.writeFileSync(file, JSON.stringify({ ...GOOD, seccomp: 'strict-allowlist-v0' }));
  assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built }), refusedWith('KERNEL_SECCOMP_REQUIRED'));
  fs.writeFileSync(file, JSON.stringify({ ...GOOD, seccomp: 'strict-allowlist-v2' }));
  assert.throws(() => readReport({ state, result: { exitCode: 0 }, info, built }), refusedWith('KERNEL_SECCOMP_REQUIRED'));
  // An older kernel interface than the supported minimum, or a stale kernel string in a probe, is refused.
  assert.throws(() => readProbe(probeCall({ abi: 2 })), refusedWith('KERNEL_ABI3_REQUIRED'));
  assert.throws(() => readProbe(probeCall({ abi: 6, ...NEG6, kernel: '5.15.0' })), refusedWith('KERNEL_REPORT_INVALID'));
  // An older negotiation than the reported interface is inconsistent, not a pass.
  assert.throws(() => readProbe(probeCall({ abi: 6, restricted: false, ...NEG6, handledAccessFs: 32767, enforcementTier: 'degraded-abi3' })), refusedWith('KERNEL_REPORT_INVALID'));
});

test('QUAL-7: no accepted path ever yields qualified true', t => {
  const state = stateDir(t);
  fs.writeFileSync(path.join(state, 'report.json'), JSON.stringify(GOOD));
  const accepted = [readReport({ state, result: { exitCode: 0 }, info, built }),
    readReport({ state, result: { exitCode: 0 }, info, built, reportBytes: Buffer.from(JSON.stringify(GOOD) + '\n') }),
    readProbe(probeCall({ abi: 6, ...NEG6 })), readProbe(probeCall({ abi: 6, ...NEG6, qualified: false, restricted: false }))];
  for (const value of accepted) assert.notEqual(value.qualified, true);
});
