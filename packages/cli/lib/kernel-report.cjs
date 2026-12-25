// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// What the kernel reports back: the probe result, the launcher's confinement report and the run result.
const fs = require('node:fs');
const path = require('node:path');
const { refuse, sha, insistSuccess } = require('./kernel-common.cjs');
const { policyDigest } = require('./remote.cjs');
// Landlock access masks the launcher negotiates for each ABI (all bits below the ABI's highest right).
const FS_MASK_ABI3 = 0x7fff, FS_MASK_ABI5 = 0xffff, FS_IOCTL_DEV = 0x8000, NET_TCP_MASK = 3, SCOPE_MASK = 3;
const isMask = value => Number.isSafeInteger(value) && value >= 0 && value <= 0xffff;
// Strict, fail-closed check of the negotiated-mask fields; anything missing, mistyped or
// inconsistent with the reported ABI is refused with KERNEL_REPORT_INVALID.
function checkNegotiation(observed) {
  const abi = observed.abi;
  const { handledAccessFs: fsMask, handledAccessNet: netMask, scoped } = observed;
  if (!isMask(fsMask) || !isMask(netMask) || !isMask(scoped)) refuse('KERNEL_REPORT_INVALID');
  if (fsMask !== (abi >= 5 ? FS_MASK_ABI5 : FS_MASK_ABI3)) refuse('KERNEL_REPORT_INVALID');
  // Isolated mode always denies TCP bind/connect from ABI 4, so the exact mask is required there.
  if (netMask !== (abi >= 4 ? NET_TCP_MASK : 0)) refuse('KERNEL_REPORT_INVALID');
  if (abi >= 4 && observed.netMediated !== true) refuse('KERNEL_REPORT_INVALID');
  if (scoped !== (abi >= 6 ? SCOPE_MASK : 0)) refuse('KERNEL_REPORT_INVALID');
  const tier = abi >= 6 ? 'primary-abi6' : abi >= 4 ? 'primary-abi4-5' : 'degraded-abi3';
  if (observed.enforcementTier !== tier) refuse('KERNEL_REPORT_INVALID');
  if (observed.ioctlDevMediated !== ((fsMask & FS_IOCTL_DEV) !== 0) || observed.netMediated !== (netMask !== 0) || observed.scopeMediated !== (scoped !== 0))
    refuse('KERNEL_REPORT_INVALID');
}
const abiCaveats = abi => abi < 6 ? ['LANDLOCK_ABI_DEGRADED_BELOW_6'] : [];
function readProbe({ result, info, built, runtimeImage }) {
  const text = insistSuccess(result,'KERNEL_LANDLOCK_UNAVAILABLE');
  let observed;
  try { observed = JSON.parse(text); } catch (_) { refuse('KERNEL_REPORT_INVALID'); }
  if (!observed || typeof observed !== 'object' || !Number.isSafeInteger(observed.abi) || observed.abi < 3) refuse('KERNEL_ABI3_REQUIRED');
  // A capability query never qualifies or restricts anything, and cannot override the trusted identity.
  const fromProbe = new Map(Object.entries(observed));
  const fromInfo = new Map(Object.entries(info || {}));
  for (const flag of ['qualified','restricted']) if (Object.hasOwn(observed, flag) && fromProbe.get(flag) !== false) refuse('KERNEL_REPORT_INVALID');
  for (const key of ['uid','gid','kernel','architecture']) if (Object.hasOwn(observed, key) && (!info || !Object.hasOwn(info, key) || fromProbe.get(key) !== fromInfo.get(key))) refuse('KERNEL_REPORT_INVALID');
  checkNegotiation(observed);
  return {...info,...observed,backend:process.platform === 'darwin' ? 'colima-container-landlock' : 'linux-container-landlock',runtimeImage,binarySha256:built.binarySha256,sourceSha256:built.sourceSha256,caveats:abiCaveats(observed.abi)};
}
// The launcher's seccomp architecture name for each name the runtime identity reports
// (os.arch() on Linux, uname -m inside the Colima guest).
const SECCOMP_ARCH = new Map([['x64','x86_64'],['x86_64','x86_64'],['arm64','aarch64'],['aarch64','aarch64']]);
// The launcher line that says the system-call filter could not be installed (landlock.c fail()).
const SECCOMP_INSTALL_FAILED = /^SECVELOPE_KERNEL_ERROR SECCOMP_INSTALL_FAILED errno=\d+$/m;
function readReport({ state, result, info, built }) {
  let report;
  try {
    const bytes = fs.readFileSync(path.join(state,'report.json'));
    if (bytes.length > 4096) refuse('KERNEL_REPORT_INVALID');
    report = JSON.parse(bytes.toString());
  } catch (_) {
    const exit = Number.isInteger(result && result.exitCode) ? {exitCode: result.exitCode} : undefined;
    if (result && typeof result.stderr === 'string' && SECCOMP_INSTALL_FAILED.test(result.stderr)) refuse('KERNEL_SECCOMP_REQUIRED', {...exit, launcherError: 'SECCOMP_INSTALL_FAILED'});
    refuse('KERNEL_ENFORCEMENT_NOT_ESTABLISHED', exit);
  }
  if (!report || typeof report !== 'object' || report.restricted !== true || !Number.isSafeInteger(report.abi) || report.abi < 3 || report.uid !== info.uid || report.gid !== info.gid || report.qualified !== false)
    refuse('KERNEL_REPORT_INVALID');
  checkNegotiation(report);
  // No run counts as confined unless the launcher says it installed this exact filter, for this
  // architecture, built against the very profile bytes the container runtime was given.
  const expected = built && typeof built.seccompProfileSha256 === 'string' && /^[0-9a-f]{64}$/.test(built.seccompProfileSha256) ? built.seccompProfileSha256 : null;
  const arch = SECCOMP_ARCH.get(info && info.architecture);
  if (report.seccomp !== 'strict-allowlist-v1' || !expected || report.seccompProfileSha256 !== expected || !arch || report.seccompArch !== arch)
    refuse('KERNEL_SECCOMP_REQUIRED');
  return report;
}
function runResult({ result, report, info, runtimeImage, built, compiled, plan, allowCreation }) {
  const mounts = compiled.mounts, rootWritable = mounts.writeDirectories.includes('');
  return {...result,kernel:{...report,...info,backend:process.platform === 'darwin' ? 'colima-container-landlock' : 'linux-container-landlock',runtimeImage,
    binarySha256:built.binarySha256,sourceSha256:built.sourceSha256,compilerImage:built.compilerImage,
    policySha256:policyDigest(compiled.policy),rulesetFingerprint:sha(plan),creation:compiled.creation,
    entriesExamined:compiled.entriesExamined,reportPath:path.join(built.state,'report.json'),
    network:'container-none',capabilities:'dropped',fdImportFilter:false,
    seccomp:report.seccomp,seccompArch:report.seccompArch,seccompProfileSha256:built.seccompProfileSha256,
    workspaceMounts:{root:rootWritable ? 'read-write' : 'read-only',writeDirectories:mounts.writeDirectories.filter(Boolean).length,writeFiles:mounts.writeFiles.length,
      readOnlyMasks:mounts.masks.length,privateStateMasks:mounts.privateMasks.length,listingRoots:compiled.listingRoots.length,symlinks:compiled.symlinks,withheldHardLinks:compiled.withheld.length},
    policyScope:'dataAccess plus read-only identity and edit path restrictions; tool names, commands and content are separate tool-gate controls',
    resourceLimits:{pids:128,memoryBytes:536870912,cpus:1},
    caveats:['PRIVATE_QUIESCENT_WORKSPACE_REQUIRED','MAC_HOST_PROCESSES_OUTSIDE_GUEST_NOT_CONFINED',
      'LOCAL_SOURCE_BUILD_NOT_RELEASE_PROVENANCE',...(allowCreation?[]:['EXISTING_LEAVES_ONLY_NO_FUTURE_CREATION']),...abiCaveats(report.abi)]}};
}
module.exports = { readProbe, readReport, runResult };
