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
const { refuse, beneath, insistSuccess } = require('./kernel-common.cjs');
const { IMAGES, stripBackendFatalLine, backendStderrRelay, execute, guest, nerdctl, removeOwned, runtimeInfo, imageIdentity, setupBackend, pullImages } = require('./kernel-backend.cjs');
const { compileRules, literalSubtree } = require('./kernel-compile.cjs');
const { prepareNative, assertBinaryUnchanged, assertSeccompProfileUnchanged } = require('./kernel-native.cjs');
const { runtimeFor, planText, probeArgs, runArgs, maskPlan, scratchRules, MASK_SENTINEL } = require('./kernel-launch.cjs');
const { readProbe, readReport, runResult } = require('./kernel-report.cjs');
function assertSharedRoot(root) {
  if (!['darwin','linux'].includes(process.platform)) refuse('KERNEL_PLATFORM_UNSUPPORTED');
  const canonical = fs.realpathSync(root);
  if ((process.platform === 'darwin' && !beneath(canonical,os.homedir())) || canonical === os.homedir() || canonical === '/' || canonical.includes(',')) refuse('KERNEL_SHARED_HOME_PROJECT_REQUIRED');
  const stats = fs.statSync(canonical);
  if (!stats.isDirectory() || stats.uid !== process.getuid()) refuse('KERNEL_PROJECT_OWNER_REQUIRED');
  return canonical;
}
// The empty, mode 0000 file bound over denied files. It is created once in the private state folder and
// re-checked on every run; anything other than an empty, unreadable regular file of ours is refused.
function ensureMaskSentinel(state) {
  const file = path.join(state,MASK_SENTINEL);
  if (!fs.existsSync(file)) { fs.writeFileSync(file,'',{mode:0o000,flag:'wx'}); fs.chmodSync(file,0o000); }
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.size !== 0 || (stat.mode & 0o7777) !== 0 || stat.uid !== process.getuid() || stat.nlink !== 1) refuse('KERNEL_MASK_INVALID');
}
// On macOS the shared folder (virtiofs) cannot be stat'ed at mode 0000 by the container runtime, so the same
// empty, mode 0000 file is created inside the Linux guest, in a private directory of its own. Fixed commands only;
// the one path used afterwards is validated against the exact shape mktemp returns.
const GUEST_MASK_DIR = /^\/var\/tmp\/secvelope-mask\.[A-Za-z0-9]{6,32}$/;
async function createGuestMask() {
  const dir = insistSuccess(await guest(['mktemp','-d','/var/tmp/secvelope-mask.XXXXXXXXXX'],{timeoutMs:15000}),'KERNEL_MASK_INVALID');
  if (!GUEST_MASK_DIR.test(dir)) refuse('KERNEL_MASK_INVALID');
  const file = dir + '/' + MASK_SENTINEL;
  const made = { dir, file, created: false };
  try {
    insistSuccess(await guest(['sh','-c','set -eu; umask 077; chmod 0700 "$1"; set -C; : > "$1/$2"; chmod 0000 "$1/$2"; stat -c "%s %a %h %F" "$1/$2"','sh',dir,MASK_SENTINEL],{timeoutMs:15000}),'KERNEL_MASK_INVALID');
    made.created = true;
    const seen = insistSuccess(await guest(['stat','-c','%s %a %h %F',file],{timeoutMs:15000}),'KERNEL_MASK_INVALID');
    if (seen !== '0 0 1 regular empty file') refuse('KERNEL_MASK_INVALID');
  } catch (error) { await removeGuestMask(made); throw error; }
  return made;
}
// Removes only the sentinel and directory this run created; never recursive.
async function removeGuestMask(made) {
  if (!made || !GUEST_MASK_DIR.test(made.dir) || made.file !== made.dir + '/' + MASK_SENTINEL) return;
  try { await guest(['rm','-f',made.file],{timeoutMs:15000}); } finally { await guest(['rmdir',made.dir],{timeoutMs:15000}); }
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
  const masks = maskPlan(compiled.mounts);
  const plan = planText([...compiled.rules,...scratchRules()]);
  fs.writeFileSync(path.join(built.state,'plan.txt'),plan,{mode:0o600});
  const guestMask = masks.files.length && process.platform === 'darwin';
  if (masks.files.length && !guestMask) ensureMaskSentinel(built.state);
  // The applied ruleset is known before the workload starts; publish it so a
  // caller can observe exactly what the kernel was asked to enforce. Landlock
  // itself never reports what it denies, so this is deliberately the plan,
  // not an audit trail.
  if (options.onPlan) options.onPlan({rules:compiled.rules,entriesExamined:compiled.entriesExamined,notApplied:compiled.hookOnly,
    creation:compiled.creation,writableFiles:compiled.writableFiles.length,creationRoots:compiled.creationRoots.length,
    mounts:1 + compiled.mounts.writeDirectories.filter(Boolean).length + compiled.mounts.writeFiles.length + compiled.mounts.masks.length + compiled.mounts.privateMasks.length + masks.files.length + masks.dirs.length});
  assertBinaryUnchanged(built);
  assertSeccompProfileUnchanged(built);
  const name = 'secvelope-run-' + crypto.randomBytes(8).toString('hex');
  let result, made = null;
  try {
    if (guestMask) made = await createGuestMask();
    result = await nerdctl(runArgs({name,info,root,mounts:compiled.mounts,state:built.state,runtimeImage,selected,args,maskSource:made ? made.file : undefined}),{timeoutMs,onStdout,onStderr});
  } finally {
    try { await removeOwned(name); } finally { await removeGuestMask(made); }
  }
  const report = readReport({state:built.state,result,info,built});
  return runResult({result,report,info,runtimeImage,built,compiled,plan,allowCreation});
}
async function setupKernel() {
  await setupBackend();
  await pullImages();
  return probeKernel();
}
module.exports = { IMAGES,stripBackendFatalLine,backendStderrRelay,execute,runKernel,probeKernel,setupKernel,compileRules,literalSubtree,assertSharedRoot};
