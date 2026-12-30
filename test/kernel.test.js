// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {isBuiltin} = require('node:module');
const {execFileSync} = require('node:child_process');
// The kernel tests live in one file per kernel module; this file runs them all in this order.
require('./kernel-compile.test.js');
require('./kernel-mounts.test.js');
require('./kernel-backend.test.js');
require('./kernel-native.test.js');
require('./kernel-native-backend.test.js');
require('./kernel-launch.test.js');
require('./kernel-report.test.js');
require('./kernel-seccomp.test.js');
require('./kernel-launcher.test.js');
require('./kernel-abi.test.js');
require('./kernel-live.test.js');
require('./kernel-overmount.test.js');
require('./kernel-session.test.js');
require('./kernel-audit.test.js');
require('./kernel-qualification.test.js');
require('./kernel-hardening.test.js');
require('./stage-kernel-artifacts.test.js');
require('./kernel-egress-proxy.test.js');
require('./kernel-credentials.test.js');
require('./kernel-telemetry.test.js');
require('./kernel-wrap.test.js');
require('./kernel-redteam/scorecard.test.js');
require('./kernel-redteam/defensive-controls.test.js');
test('the kernel source spells bidirectional control characters as escapes',()=>{
  const lib = path.join(__dirname, '../packages/cli/lib');
  const source = fs.readdirSync(lib).filter(name => /^kernel(?:-[a-z]+)*\.cjs$/.test(name)).sort().map(name => fs.readFileSync(path.join(lib, name), 'utf8')).join('\n');
  assert.ok(!/[\u202a-\u202e\u2066-\u2069]/.test(source));
});
const KERNEL_FILE = /^kernel(?:-[a-z]+)*(?:-wsl2)?\.cjs$/;
const LEAF_TABLE = /^kernel-[a-z-]+-messages\.cjs$/;
test('SPLIT-1: kernel.cjs exports the same ten names, re-exported from the modules that hold them', () => {
  const kernel = require('../packages/cli/lib/kernel.cjs');
  const common = require('../packages/cli/lib/kernel-common.cjs');
  const backend = require('../packages/cli/lib/kernel-backend.cjs');
  const compile = require('../packages/cli/lib/kernel-compile.cjs');
  const mounts = require('../packages/cli/lib/kernel-mounts.cjs');
  const native = require('../packages/cli/lib/kernel-native.cjs');
  const launch = require('../packages/cli/lib/kernel-launch.cjs');
  const report = require('../packages/cli/lib/kernel-report.cjs');
  assert.deepEqual(Object.keys(kernel), ['IMAGES','stripBackendFatalLine','backendStderrRelay','execute','runKernel','probeKernel','setupKernel','compileRules','literalSubtree','assertSharedRoot']);
  assert.equal(kernel.IMAGES, backend.IMAGES);
  assert.equal(kernel.execute, backend.execute);
  assert.equal(kernel.backendStderrRelay, backend.backendStderrRelay);
  assert.equal(kernel.stripBackendFatalLine, backend.stripBackendFatalLine);
  assert.equal(kernel.compileRules, compile.compileRules);
  assert.equal(kernel.literalSubtree, compile.literalSubtree);
  for (const entry of [kernel.runKernel, kernel.probeKernel, kernel.setupKernel, kernel.assertSharedRoot]) assert.equal(typeof entry, 'function');
  const exported = [
    ['kernel-common.cjs', [['refuse', common.refuse], ['sha', common.sha], ['beneath', common.beneath], ['insistSuccess', common.insistSuccess], ['under', common.under], ['collapse', common.collapse], ['literalPrefix', common.literalPrefix]]],
    ['kernel-backend.cjs', [['IMAGES', backend.IMAGES], ['profile', backend.profile], ['namespace', backend.namespace], ['stripBackendFatalLine', backend.stripBackendFatalLine], ['backendStderrRelay', backend.backendStderrRelay], ['execute', backend.execute], ['guest', backend.guest], ['nerdctl', backend.nerdctl], ['removeOwned', backend.removeOwned], ['runtimeInfo', backend.runtimeInfo], ['imageIdentity', backend.imageIdentity], ['setupBackend', backend.setupBackend], ['pullImages', backend.pullImages]]],
    ['kernel-compile.cjs', [['compileRules', compile.compileRules], ['literalSubtree', compile.literalSubtree]]],
    ['kernel-mounts.cjs', [['planMounts', mounts.planMounts]]],
    ['kernel-native.cjs', [['prepareNative', native.prepareNative], ['compilerArgs', native.compilerArgs], ['assertBinaryUnchanged', native.assertBinaryUnchanged]]],
    ['kernel-launch.cjs', [['runtimeFor', launch.runtimeFor], ['planText', launch.planText], ['probeArgs', launch.probeArgs], ['workspaceMountArgs', launch.workspaceMountArgs], ['runArgs', launch.runArgs]]],
    ['kernel-report.cjs', [['readProbe', report.readProbe], ['readReport', report.readReport], ['runResult', report.runResult]]],
  ];
  for (const [file, names] of exported) for (const [name, value] of names) assert.notEqual(value, undefined, `${file} exports ${name}`);
});
test('SPLIT-2: the kernel modules form an acyclic graph with leaf helpers and data-only message tables', () => {
  const lib = path.join(__dirname, '../packages/cli/lib');
  const names = fs.readdirSync(lib).filter(name => KERNEL_FILE.test(name)).sort();
  for (const name of ['kernel.cjs','kernel-common.cjs','kernel-compile.cjs','kernel-mounts.cjs','kernel-backend.cjs','kernel-backend-native.cjs','kernel-backend-wsl2.cjs','kernel-native.cjs','kernel-launch.cjs','kernel-report.cjs','kernel-messages.cjs',
    'kernel-compile-messages.cjs','kernel-mounts-messages.cjs','kernel-backend-messages.cjs','kernel-native-messages.cjs','kernel-launch-messages.cjs','kernel-report-messages.cjs']) assert.ok(names.includes(name), name);
  const requires = new Map();
  for (const name of names) {
    const text = fs.readFileSync(path.join(lib, name), 'utf8');
    assert.ok(!text.includes('require("') && !text.includes('require(`'), `${name} spells every require with single quotes`);
    if (LEAF_TABLE.test(name)) assert.doesNotMatch(text, /\brequire\s*\(/, `${name} holds data only`);
    requires.set(name, Array.from(text.matchAll(/require\('([^']+)'\)/g), match => match.at(1)));
  }
  assert.deepEqual(requires.get('kernel-common.cjs').filter(spec => !isBuiltin(spec)), [], 'kernel-common.cjs requires builtins only');
  const shared = requires.get('kernel-messages.cjs');
  assert.deepEqual(shared.filter(spec => !isBuiltin(spec) && !/^\.\/kernel-[a-z-]+-messages\.cjs$/.test(spec)), [], 'kernel-messages.cjs loads no kernel runtime module');
  for (const name of names.filter(name => LEAF_TABLE.test(name))) assert.ok(shared.includes(`./${name}`), `kernel-messages.cjs merges ${name}`);
  for (const [name, specs] of requires) assert.ok(!specs.includes('./kernel.cjs'), `${name} requires kernel.cjs`);
  const state = new Map();
  const visit = (name, trail) => {
    if (state.get(name) === 'done') return;
    assert.notEqual(state.get(name), 'active', `require cycle: ${[...trail, name].join(' -> ')}`);
    state.set(name, 'active');
    for (const spec of requires.get(name)) if (spec.startsWith('./') && requires.has(spec.slice(2))) visit(spec.slice(2), [...trail, name]);
    state.set(name, 'done');
  };
  for (const name of names) visit(name, []);
});
test('SPLIT-3: loading the message modules never loads a kernel runtime module', () => {
  const lib = path.join(__dirname, '../packages/cli/lib');
  for (const name of ['kernel-messages.cjs', 'messages.cjs']) {
    const script = `require(${JSON.stringify(path.join(lib, name))}); process.stdout.write(JSON.stringify(Object.keys(require.cache)));`;
    const loaded = JSON.parse(execFileSync(process.execPath, ['-e', script], { encoding: 'utf8' })).map(file => path.basename(file));
    assert.ok(loaded.includes(name), name);
    assert.deepEqual(loaded.filter(base => KERNEL_FILE.test(base) && !base.endsWith('messages.cjs')), [], name);
  }
});
