// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { IMAGES } = require('../packages/cli/lib/kernel.cjs');
const image = 'sha256:' + 'a'.repeat(64);
test('LAUNCH-1: the probe argv loads the strict seccomp profile from the state folder', () => {
  const { probeArgs } = require('../packages/cli/lib/kernel-launch.cjs');
  assert.deepEqual(probeArgs({ name: 'secvelope-probe-0123456789abcdef', info: { uid: 1000, gid: 1000 }, state: '/srv/state', runtimeImage: image }),
    ['run','--rm','--pull=never','--name','secvelope-probe-0123456789abcdef','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges','--security-opt','seccomp=/srv/state/seccomp-profile.json','--user','1000:1000','--mount','type=bind,src=/srv/state,dst=/run/secvelope,ro=true',image,'/run/secvelope/landlock','--probe']);
});
test('LAUNCH-2: the run argv loads the strict seccomp profile from the state folder', () => {
  const { runArgs } = require('../packages/cli/lib/kernel-launch.cjs');
  assert.deepEqual(runArgs({ name: 'secvelope-run-0123456789abcdef', info: { uid: 1000, gid: 1000 }, root: '/srv/p',
    mounts: { writeDirectories: ['src','lib/deep'], writeFiles: ['package.json'], masks: [], privateMasks: ['.secvelope'], droppedMasks: 0 },
    state: '/srv/state', runtimeImage: image, selected: [IMAGES.node,'/usr/local/bin/node'], args: ['-e','x'] }),
  ['run','--rm','--pull=never','--name','secvelope-run-0123456789abcdef','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges','--security-opt','seccomp=/srv/state/seccomp-profile.json','--user','1000:1000','--read-only','--pids-limit','128','--memory','512m','--cpus','1','--workdir','/workspace','--mount','type=bind,src=/srv/p,dst=/workspace,ro=true','--mount','type=bind,src=/srv/p/src,dst=/workspace/src','--mount','type=bind,src=/srv/p/package.json,dst=/workspace/package.json','--mount','type=bind,src=/srv/p/lib/deep,dst=/workspace/lib/deep','--tmpfs','/workspace/.secvelope:ro,mode=0000,size=4k','--mount','type=bind,src=/srv/state,dst=/run/secvelope',image,'/run/secvelope/landlock','--plan','/run/secvelope/plan.txt','--report','/run/secvelope/report.json','--','/usr/local/bin/node','-e','x']);
});
test('LAUNCH-3: a writable root mounts read-write and masks sort by depth', () => {
  const { workspaceMountArgs } = require('../packages/cli/lib/kernel-launch.cjs');
  assert.deepEqual(workspaceMountArgs('/srv/p', { writeDirectories: ['','a/b'], writeFiles: [], masks: ['x'], privateMasks: [], droppedMasks: 0 }),
    ['--mount','type=bind,src=/srv/p,dst=/workspace','--mount','type=bind,src=/srv/p/x,dst=/workspace/x,ro=true','--mount','type=bind,src=/srv/p/a/b,dst=/workspace/a/b']);
});
test('LAUNCH-4: only the four named runtimes start, each call with fresh arrays', () => {
  const { runtimeFor } = require('../packages/cli/lib/kernel-launch.cjs');
  assert.deepEqual(runtimeFor('node'), [IMAGES.node,'/usr/local/bin/node']);
  assert.deepEqual(runtimeFor('npm'), [IMAGES.node,'/usr/local/bin/node','/usr/local/lib/node_modules/npm/bin/npm-cli.js']);
  assert.deepEqual(runtimeFor('python3'), [IMAGES.python,'/usr/local/bin/python3']);
  assert.deepEqual(runtimeFor('sh'), [IMAGES.node,'/bin/sh']);
  assert.equal(runtimeFor('node').at(0), IMAGES.node);
  for (const command of ['python', 'NODE', '']) assert.throws(() => runtimeFor(command), { code: 'KERNEL_NAMED_RUNTIME_REQUIRED' }, command);
  assert.notEqual(runtimeFor('node'), runtimeFor('node'));
});
test('LAUNCH-5: the plan puts the runtime rules before the compiled rules', () => {
  const { planText } = require('../packages/cli/lib/kernel-launch.cjs');
  assert.equal(planText(['r\t/workspace/a']), 'x\t/usr\nx\t/lib\nx\t/bin\nd\t/etc\nd\t/proc\nb\t/dev/null\nr\t/dev/urandom\nr\t/workspace/a\n');
});
