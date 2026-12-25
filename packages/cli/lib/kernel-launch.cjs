// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// What the run starts: the named runtimes, the rule plan, and the probe and run container argv.
const path = require('node:path');
const { refuse } = require('./kernel-common.cjs');
const { IMAGES } = require('./kernel-backend.cjs');
function runtimeFor(command) {
  const commands = new Map([['node',[IMAGES.node,'/usr/local/bin/node']],['npm',[IMAGES.node,'/usr/local/bin/node','/usr/local/lib/node_modules/npm/bin/npm-cli.js']],
    ['python3',[IMAGES.python,'/usr/local/bin/python3']],['sh',[IMAGES.node,'/bin/sh']]]);
  const selected = commands.get(command);
  if (!selected) refuse('KERNEL_NAMED_RUNTIME_REQUIRED');
  return selected;
}
function planText(rules) {
  const runtimeRules = ['x\t/usr','x\t/lib','x\t/bin','d\t/etc','d\t/proc','b\t/dev/null','r\t/dev/urandom'];
  const plan = [...runtimeRules,...rules].join('\n')+'\n';
  return plan;
}
// The container runtime's seccomp profile is the read-only copy prepareNative left in the private state folder
// (the same path inside the Colima guest, which shares the home folder). There is no unconfined form.
function seccompOption(state) {
  if (typeof state !== 'string' || !state.startsWith('/') || state.includes('\0')) refuse('KERNEL_SECCOMP_PROFILE_INVALID');
  return `seccomp=${path.posix.join(state,'seccomp-profile.json')}`;
}
function probeArgs({ name, info, state, runtimeImage }) {
  return ['run','--rm','--pull=never','--name',name,'--network','none','--cap-drop','ALL',
      '--security-opt','no-new-privileges','--security-opt',seccompOption(state),'--user',`${info.uid}:${info.gid}`,
      '--mount',`type=bind,src=${state},dst=/run/secvelope,ro=true`,runtimeImage,
      '/run/secvelope/landlock','--probe'];
}
const MASK_LIMIT = 64, MASK_SENTINEL = 'mask-empty';
const SCRATCH_TMP = '/tmp', SCRATCH_HOME = '/run/secvelope-home';
const within = (rel, prefix) => rel === prefix || rel.startsWith(prefix + '/');
function validMask(rel) {
  if (typeof rel !== 'string' || rel === '' || rel.length > 4096 || rel.startsWith('/') || rel.normalize('NFC') !== rel ||
      /[\x00-\x1f\x7f,:%\\\u2028\u2029\u202a-\u202e\u2066-\u2069]/.test(rel) || rel.split('/').some(part => part === '' || part === '.' || part === '..')) refuse('KERNEL_MASK_INVALID');
  return rel;
}
// Runtime fallback masks: an empty mode 0000 file from private state over each denied file, a mode 0000 tmpfs
// over each denied folder. Anything unsafe, ambiguous or past the limit is refused, never dropped.
function maskPlan(mounts) {
  if (mounts.maskManifest !== undefined && mounts.maskManifest !== null) refuse('KERNEL_USERNS_REQUIRED');
  const field = value => value === undefined ? [] : Array.isArray(value) ? value.map(validMask) : refuse('KERNEL_MASK_INVALID');
  const fileMasks = field(mounts.fileMasks), directoryMasks = field(mounts.directoryMasks);
  const taken = new Set([...(mounts.masks || []),...(mounts.privateMasks || []),...(mounts.writeFiles || [])]);
  const seen = new Set();
  for (const rel of [...fileMasks,...directoryMasks]) { if (seen.has(rel) || taken.has(rel)) refuse('KERNEL_MASK_INVALID'); seen.add(rel); }
  const granted = [...(mounts.writeDirectories || []).filter(Boolean),...(mounts.writeFiles || [])];
  if (directoryMasks.some(rel => granted.some(grant => within(grant,rel)))) refuse('KERNEL_MASK_INVALID');
  const dirs = directoryMasks.filter(rel => !directoryMasks.some(other => other !== rel && within(rel,other)));
  const files = fileMasks.filter(rel => !dirs.some(dir => within(rel,dir)));
  if (files.length + dirs.length > MASK_LIMIT) refuse('KERNEL_USERNS_REQUIRED', {masks: files.length + dirs.length});
  const depth = rel => rel.split('/').length;
  return { files: files.sort((a,b) => depth(a) - depth(b) || (a < b ? -1 : 1)), dirs: dirs.sort((a,b) => depth(a) - depth(b) || (a < b ? -1 : 1)) };
}
// maskSource is the empty mode 0000 file to bind. It defaults to the one in private state; on macOS the caller
// passes a file created inside the Linux guest, because the shared folder cannot be stat'ed at mode 0000.
function maskMountArgs(mounts, state, maskSource) {
  const { files, dirs } = maskPlan(mounts);
  const safe = value => typeof value === 'string' && value.startsWith('/') && !value.includes('\0') && !value.includes(',');
  if (files.length && (!safe(state) || (maskSource !== undefined && !safe(maskSource)))) refuse('KERNEL_MASK_INVALID');
  const source = maskSource === undefined ? (files.length ? path.posix.join(state,MASK_SENTINEL) : '') : maskSource;
  return [...files.flatMap(rel => ['--mount',`type=bind,src=${source},dst=/workspace/${rel},ro=true`]),
    ...dirs.flatMap(rel => ['--tmpfs',`/workspace/${rel}:ro,nosuid,nodev,noexec,mode=0000,size=4k`])];
}
// Scratch space is writable and creatable but never executable. The home tmpfs belongs to the run's user.
function scratchArgs(info) {
  return ['--tmpfs',`${SCRATCH_TMP}:rw,nosuid,nodev,noexec,size=128m,mode=1777`,
    '--tmpfs',`${SCRATCH_HOME}:rw,nosuid,nodev,noexec,size=64m,mode=0700,uid=${info.uid},gid=${info.gid}`,
    '--env',`HOME=${SCRATCH_HOME}`,'--env',`TMPDIR=${SCRATCH_TMP}`];
}
function scratchRules() {
  return [`b\t${SCRATCH_TMP}`,`c\t${SCRATCH_TMP}`,`b\t${SCRATCH_HOME}`,`c\t${SCRATCH_HOME}`];
}
function workspaceMountArgs(root, mounts, state, maskSource) {
  // The project root is one mount (read-write only when a write pattern names
  // it), plus one read-write mount per other write folder or literal write
  // file, read-only re-mounts of denied files inside writable folders, and an
  // empty unreadable folder over Secvelope's private state. Landlock decides
  // which files inside those mounts can be read or written.
  const rootWritable = mounts.writeDirectories.includes('');
  const bind = (relative, writable) => ['--mount',`type=bind,src=${relative ? path.posix.join(root,relative) : root},dst=/workspace${relative ? '/' + relative : ''}${writable ? '' : ',ro=true'}`];
  const layered = [...mounts.writeDirectories.filter(Boolean).map(relative => [relative,true]),...mounts.writeFiles.map(relative => [relative,true]),
    ...mounts.masks.map(relative => [relative,false])].sort((a,b) => a[0].split('/').length - b[0].split('/').length);
  const workspaceMounts = [...bind('',rootWritable),...layered.flatMap(([relative,writable]) => bind(relative,writable)),
    ...mounts.privateMasks.flatMap(relative => ['--tmpfs',`/workspace/${relative}:ro,mode=0000,size=4k`]),...maskMountArgs(mounts,state,maskSource)];
  return workspaceMounts;
}
function runArgs({ name, info, root, mounts, state, runtimeImage, selected, args, maskSource }) {
  return ['run','--rm','--pull=never','--name',name,'--network','none','--cap-drop','ALL',
      '--security-opt','no-new-privileges','--security-opt',seccompOption(state),'--user',`${info.uid}:${info.gid}`,
      '--read-only','--pids-limit','128','--memory','512m','--cpus','1','--workdir','/workspace',
      ...workspaceMountArgs(root, mounts, state, maskSource),...scratchArgs(info),
      '--mount',`type=bind,src=${state},dst=/run/secvelope`,runtimeImage,
      '/run/secvelope/landlock','--plan','/run/secvelope/plan.txt','--report','/run/secvelope/report.json','--',
      selected.at(1),...selected.slice(2),...args];
}
module.exports = { MASK_LIMIT, MASK_SENTINEL, maskPlan, scratchRules, runtimeFor, planText, seccompOption, probeArgs, workspaceMountArgs, runArgs };
