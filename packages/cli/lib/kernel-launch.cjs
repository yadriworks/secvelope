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
function workspaceMountArgs(root, mounts) {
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
    ...mounts.privateMasks.flatMap(relative => ['--tmpfs',`/workspace/${relative}:ro,mode=0000,size=4k`])];
  return workspaceMounts;
}
function runArgs({ name, info, root, mounts, state, runtimeImage, selected, args }) {
  return ['run','--rm','--pull=never','--name',name,'--network','none','--cap-drop','ALL',
      '--security-opt','no-new-privileges','--security-opt',seccompOption(state),'--user',`${info.uid}:${info.gid}`,
      '--read-only','--pids-limit','128','--memory','512m','--cpus','1','--workdir','/workspace',
      ...workspaceMountArgs(root, mounts),
      '--mount',`type=bind,src=${state},dst=/run/secvelope`,runtimeImage,
      '/run/secvelope/landlock','--plan','/run/secvelope/plan.txt','--report','/run/secvelope/report.json','--',
      selected.at(1),...selected.slice(2),...args];
}
module.exports = { runtimeFor, planText, seccompOption, probeArgs, workspaceMountArgs, runArgs };
