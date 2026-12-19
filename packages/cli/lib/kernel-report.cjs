// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// What the kernel reports back: the probe result, the launcher's confinement report and the run result.
const fs = require('node:fs');
const path = require('node:path');
const { refuse, sha, insistSuccess } = require('./kernel-common.cjs');
const { policyDigest } = require('./remote.cjs');
function readProbe({ result, info, built, runtimeImage }) {
  const observed = JSON.parse(insistSuccess(result,'KERNEL_LANDLOCK_UNAVAILABLE'));
  if (!Number.isInteger(observed.abi) || observed.abi < 3) refuse('KERNEL_ABI3_REQUIRED');
  return {...info,...observed,backend:process.platform === 'darwin' ? 'colima-container-landlock' : 'linux-container-landlock',runtimeImage,binarySha256:built.binarySha256,sourceSha256:built.sourceSha256};
}
function readReport({ state, result, info }) {
  let report;
  try {
    const bytes = fs.readFileSync(path.join(state,'report.json'));
    if (bytes.length > 4096) refuse('KERNEL_REPORT_INVALID');
    report = JSON.parse(bytes.toString());
  } catch (_) { refuse('KERNEL_ENFORCEMENT_NOT_ESTABLISHED', Number.isInteger(result && result.exitCode) ? {exitCode: result.exitCode} : undefined); }
  if (report.restricted !== true || report.abi < 3 || report.uid !== info.uid || report.gid !== info.gid || report.qualified !== false)
    refuse('KERNEL_REPORT_INVALID');
  return report;
}
function runResult({ result, report, info, runtimeImage, built, compiled, plan, allowCreation }) {
  const mounts = compiled.mounts, rootWritable = mounts.writeDirectories.includes('');
  return {...result,kernel:{...report,...info,backend:process.platform === 'darwin' ? 'colima-container-landlock' : 'linux-container-landlock',runtimeImage,
    binarySha256:built.binarySha256,sourceSha256:built.sourceSha256,compilerImage:built.compilerImage,
    policySha256:policyDigest(compiled.policy),rulesetFingerprint:sha(plan),creation:compiled.creation,
    entriesExamined:compiled.entriesExamined,reportPath:path.join(built.state,'report.json'),
    network:'container-none',capabilities:'dropped',fdImportFilter:false,
    workspaceMounts:{root:rootWritable ? 'read-write' : 'read-only',writeDirectories:mounts.writeDirectories.filter(Boolean).length,writeFiles:mounts.writeFiles.length,
      readOnlyMasks:mounts.masks.length,privateStateMasks:mounts.privateMasks.length,listingRoots:compiled.listingRoots.length,symlinks:compiled.symlinks,withheldHardLinks:compiled.withheld.length},
    policyScope:'dataAccess plus read-only identity and edit path restrictions; tool names, commands and content are separate tool-gate controls',
    resourceLimits:{pids:128,memoryBytes:536870912,cpus:1},
    caveats:['PRIVATE_QUIESCENT_WORKSPACE_REQUIRED','MAC_HOST_PROCESSES_OUTSIDE_GUEST_NOT_CONFINED',
      'LOCAL_SOURCE_BUILD_NOT_RELEASE_PROVENANCE',...(allowCreation?[]:['EXISTING_LEAVES_ONLY_NO_FUTURE_CREATION'])]}};
}
module.exports = { readProbe, readReport, runResult };
