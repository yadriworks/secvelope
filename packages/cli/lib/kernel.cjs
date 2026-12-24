// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Orchestration of the kernel tier. The parts live in flat modules: kernel-common (shared helpers),
// kernel-backend (container runtime and images), kernel-compile (policy to rules), kernel-mounts (mount
// plan), kernel-native (launcher build), kernel-launch (container argv) and kernel-report (probe, report
// and run result). This file keeps the exports and the order of every step.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { refuse, beneath } = require('./kernel-common.cjs');
const { IMAGES, stripBackendFatalLine, backendStderrRelay, execute, nerdctl, removeOwned, runtimeInfo, imageIdentity, setupBackend, pullImages } = require('./kernel-backend.cjs');
const { compileRules, literalSubtree } = require('./kernel-compile.cjs');
const { prepareNative, assertBinaryUnchanged, assertSeccompProfileUnchanged } = require('./kernel-native.cjs');
const { runtimeFor, planText, probeArgs, runArgs } = require('./kernel-launch.cjs');
const { readProbe, readReport, runResult } = require('./kernel-report.cjs');
function assertSharedRoot(root) {
  if (!['darwin','linux'].includes(process.platform)) refuse('KERNEL_PLATFORM_UNSUPPORTED');
  const canonical = fs.realpathSync(root);
  if ((process.platform === 'darwin' && !beneath(canonical,os.homedir())) || canonical === os.homedir() || canonical === '/' || canonical.includes(',')) refuse('KERNEL_SHARED_HOME_PROJECT_REQUIRED');
  const stats = fs.statSync(canonical);
  if (!stats.isDirectory() || stats.uid !== process.getuid()) refuse('KERNEL_PROJECT_OWNER_REQUIRED');
  return canonical;
}
async function probeKernel() {
  const info = await runtimeInfo();
  const built = await prepareNative(info);
  const runtimeImage = await imageIdentity(IMAGES.node);
  const name = 'secvelope-probe-' + crypto.randomBytes(8).toString('hex');
  assertSeccompProfileUnchanged(built);
  let result;
  try {
    result = await nerdctl(probeArgs({name,info,state:built.state,runtimeImage}));
  } finally { await removeOwned(name); }
  return readProbe({result,info,built,runtimeImage});
}
async function runKernel(options) {
  const {policy,command,args = [],timeoutMs = 30000,onStdout,onStderr,allowCreation = false} = options;
  const root = assertSharedRoot(options.root);
  if (!Array.isArray(args) || args.length > 256 || args.some(value => typeof value !== 'string' || value.includes('\0') || value.length > 65536) ||
      !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 300000) refuse('KERNEL_ARGUMENTS_INVALID');
  const selected = runtimeFor(command);
  const compiled = compileRules(root,policy,{allowCreation});
  const info = await runtimeInfo(), built = await prepareNative(info), runtimeImage = await imageIdentity(selected.at(0));
  const plan = planText(compiled.rules);
  fs.writeFileSync(path.join(built.state,'plan.txt'),plan,{mode:0o600});
  // The applied ruleset is known before the workload starts; publish it so a
  // caller can observe exactly what the kernel was asked to enforce. Landlock
  // itself never reports what it denies, so this is deliberately the plan,
  // not an audit trail.
  if (options.onPlan) options.onPlan({rules:compiled.rules,entriesExamined:compiled.entriesExamined,notApplied:compiled.hookOnly,
    creation:compiled.creation,writableFiles:compiled.writableFiles.length,creationRoots:compiled.creationRoots.length,
    mounts:1 + compiled.mounts.writeDirectories.filter(Boolean).length + compiled.mounts.writeFiles.length + compiled.mounts.masks.length + compiled.mounts.privateMasks.length});
  assertBinaryUnchanged(built);
  assertSeccompProfileUnchanged(built);
  const name = 'secvelope-run-' + crypto.randomBytes(8).toString('hex');
  let result;
  try {
    result = await nerdctl(runArgs({name,info,root,mounts:compiled.mounts,state:built.state,runtimeImage,selected,args}),{timeoutMs,onStdout,onStderr});
  } finally { await removeOwned(name); }
  const report = readReport({state:built.state,result,info,built});
  return runResult({result,report,info,runtimeImage,built,compiled,plan,allowCreation});
}
async function setupKernel() {
  await setupBackend();
  await pullImages();
  return probeKernel();
}
module.exports = { IMAGES,stripBackendFatalLine,backendStderrRelay,execute,runKernel,probeKernel,setupKernel,compileRules,literalSubtree,assertSharedRoot};
