// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
// Backend selection, the native Linux backend and the WSL2 delegation backend, checked with
// synthetic injected facts only: no host probe, no process spawn, no Docker, no WSL, no network.
// The production functions are exercised through injected dependencies:
//   kernel-backend-native.cjs  probeNative(facts)  -> frozen descriptor, or throws a coded refusal (synchronous)
//   kernel-backend-wsl2.cjs    validate(options)   -> async descriptor, or rejects with a coded refusal
//   kernel-backend.cjs         selectBackend(options, deps) -> async {descriptor, helper, fallback}, or rejects
// selectBackend receives the factories (nativeBackend, wslBackend), the platform and the container-runtime
// command runner (execute) as injected dependencies. Every one of them here is a local fake.
const test = require('node:test');
const assert = require('node:assert/strict');
const native = require('../packages/cli/lib/kernel-backend-native.cjs');
const wsl2 = require('../packages/cli/lib/kernel-backend-wsl2.cjs');
const backend = require('../packages/cli/lib/kernel-backend.cjs');
test('the backend modules export the functions these tests drive', () => {
  assert.equal(typeof native.probeNative, 'function');
  assert.equal(typeof native.nativeBackend, 'function');
  assert.equal(typeof wsl2.validate, 'function');
  assert.equal(typeof backend.selectBackend, 'function');
});
const codeOf = fn => { try { fn(); } catch (error) { return error.code; } return null; };
const refusedWith = code => error => error.code === code;
const refused = error => typeof error.code === 'string' && error.code.length > 0;
const linuxFacts = (over = {}) => ({platform: 'linux', uid: 1000, gid: 1000, abi: 4, userns: true, ...over});
// A native helper whose probe runs the production probeNative over the given synthetic facts.
const nativeFactory = (facts, calls = []) => options => {
  calls.push(options);
  return {backend: 'linux-native-landlock', run: async () => ({}),
    probe: async () => { const descriptor = native.probeNative(facts); return {available: true, abi: descriptor.landlockAbi}; }};
};
// A fake container-runtime command runner: records what it is asked and answers as configured.
const dockerRunner = (verified, calls = []) => async (program, args) => {
  calls.push({program, args});
  return verified ? {exitCode: 0, stdout: '24.0.7\n', stderr: ''} : {exitCode: 1, stdout: '', stderr: 'daemon not running'};
};
const linuxDeps = (facts, {docker = false, calls = [], dockerCalls = []} = {}) =>
  ({platform: 'linux', nativeBackend: nativeFactory(facts, calls), execute: dockerRunner(docker, dockerCalls)});
// ── Native Linux ────────────────────────────────────────────────────────────
test('native Linux: an unprivileged caller with user namespaces and ABI 3 or newer is described as linux-native-landlock, unqualified', () => {
  for (const abi of [3, 4, 5]) {
    const descriptor = native.probeNative(linuxFacts({abi}));
    assert.equal(descriptor.backend, 'linux-native-landlock');
    assert.equal(descriptor.qualification, false);
    assert.equal(descriptor.qualified, false);
    assert.equal(descriptor.docker, undefined, 'no Docker is involved');
  }
});
test('native Linux: a root caller is refused', () => {
  assert.ok(codeOf(() => native.probeNative(linuxFacts({uid: 0}))));
  assert.ok(codeOf(() => native.probeNative(linuxFacts({gid: 0}))));
  assert.ok(codeOf(() => native.probeNative(linuxFacts({capabilities: true}))));
});
test('native Linux: ABI below 3 is refused with no fallback to a weaker mode', () => {
  for (const abi of [0, 1, 2]) assert.ok(codeOf(() => native.probeNative(linuxFacts({abi}))), `abi ${abi}`);
});
test('native Linux: restricted user namespaces report KERNEL_USERNS_RESTRICTED', () => {
  assert.equal(codeOf(() => native.probeNative(linuxFacts({userns: false}))), 'KERNEL_USERNS_RESTRICTED');
});
// ── Selection ───────────────────────────────────────────────────────────────
test('selection: auto on Linux prefers native when it is available, even if Docker is verified', async () => {
  for (const docker of [false, true]) {
    const dockerCalls = [];
    const chosen = await backend.selectBackend({backend: 'auto'}, linuxDeps(linuxFacts(), {docker, dockerCalls}));
    assert.equal(chosen.descriptor.backend, 'linux-native-landlock');
    assert.equal(chosen.descriptor.qualified, false);
    assert.equal(chosen.fallback, null);
    assert.equal(typeof chosen.helper.run, 'function');
    assert.equal(dockerCalls.length, 0, 'the container runtime is not consulted when native works');
  }
});
test('selection: auto with restricted user namespaces and an unverified container runtime fails closed', async () => {
  const dockerCalls = [];
  await assert.rejects(backend.selectBackend({backend: 'auto'}, linuxDeps(linuxFacts({userns: false}), {docker: false, dockerCalls})), refusedWith('KERNEL_USERNS_RESTRICTED'));
  assert.equal(dockerCalls.length, 1, 'the runtime was asked once and did not verify');
  const throwing = {...linuxDeps(linuxFacts({userns: false})), execute: async () => { throw new Error('runtime unreachable'); }};
  await assert.rejects(backend.selectBackend({backend: 'auto'}, throwing), refusedWith('KERNEL_USERNS_RESTRICTED'));
});
test('selection: auto with restricted user namespaces and a verified container runtime reports an explicit fallback', async () => {
  const dockerCalls = [];
  const chosen = await backend.selectBackend({backend: 'auto'}, linuxDeps(linuxFacts({userns: false}), {docker: true, dockerCalls}));
  assert.equal(chosen.descriptor.backend, 'linux-container-landlock');
  assert.equal(chosen.descriptor.qualified, false);
  assert.equal(chosen.helper, null);
  assert.deepEqual({...chosen.fallback}, {from: 'linux-native-landlock', reason: 'KERNEL_USERNS_RESTRICTED'});
  assert.equal(dockerCalls.length, 1);
  assert.equal(dockerCalls.at(0).program, 'docker');
});
test('selection: only restricted user namespaces may fall back; other native failures refuse even with Docker verified', async () => {
  for (const facts of [linuxFacts({abi: 2}), linuxFacts({abi: 0}), linuxFacts({uid: 0})]) {
    const dockerCalls = [];
    await assert.rejects(backend.selectBackend({backend: 'auto'}, linuxDeps(facts, {docker: true, dockerCalls})), refused);
    assert.equal(dockerCalls.length, 0, 'no container runtime is consulted for a cause that may not fall back');
  }
});
test('selection: the container backend is used only when explicitly requested and the runtime is verified', async () => {
  const dockerCalls = [];
  const chosen = await backend.selectBackend({backend: 'container'}, linuxDeps(linuxFacts({userns: false}), {docker: true, dockerCalls}));
  assert.notEqual(chosen.descriptor.backend, 'linux-native-landlock');
  assert.equal(chosen.descriptor.qualified, false);
  assert.equal(chosen.helper, null);
  assert.equal(chosen.fallback, null, 'an explicit request is not a fallback');
  assert.equal(dockerCalls.length, 1, 'explicit container selection checks Docker');
  await assert.rejects(backend.selectBackend({backend: 'container'}, linuxDeps(linuxFacts(), {docker: false})), refused, 'no Docker: refused');
});
test('selection: native requested explicitly never falls back', async () => {
  const dockerCalls = [];
  await assert.rejects(backend.selectBackend({backend: 'native'}, linuxDeps(linuxFacts({userns: false}), {docker: true, dockerCalls})), refusedWith('KERNEL_USERNS_RESTRICTED'));
  assert.equal(dockerCalls.length, 0);
});
test('selection: an unknown backend name is refused', async () => {
  await assert.rejects(backend.selectBackend({backend: 'host'}, linuxDeps(linuxFacts())), refusedWith('KERNEL_BACKEND_INVALID'));
});
test('selection: a native factory that is missing or malformed is refused, never replaced by another backend', async () => {
  const malformed = {platform: 'linux', nativeBackend: () => ({backend: 'linux-native-landlock'}), execute: dockerRunner(true)};
  await assert.rejects(backend.selectBackend({backend: 'auto'}, malformed), refusedWith('KERNEL_BACKEND_UNAVAILABLE'));
  const wrongName = {platform: 'linux', nativeBackend: () => ({backend: 'other', probe: async () => ({available: true, abi: 4}), run: async () => ({})}), execute: dockerRunner(true)};
  await assert.rejects(backend.selectBackend({backend: 'auto'}, wrongName), refusedWith('KERNEL_BACKEND_UNAVAILABLE'));
});
test('selection: native is never offered on macOS or on Windows outside WSL2', async () => {
  await assert.rejects(backend.selectBackend({backend: 'native'}, {platform: 'darwin'}), refusedWith('KERNEL_BACKEND_UNSUPPORTED'));
  await assert.rejects(backend.selectBackend({backend: 'native'}, {platform: 'win32'}), refusedWith('KERNEL_BACKEND_UNSUPPORTED'));
  await assert.rejects(backend.selectBackend({backend: 'container'}, {platform: 'win32'}), refusedWith('KERNEL_BACKEND_UNSUPPORTED'));
});
// ── WSL2 delegation (fake outcomes) ─────────────────────────────────────────
const DIGEST = 'a'.repeat(64);
const WRONG_DIGEST = 'b'.repeat(64);
const LAUNCHER = '/opt/launcher/bin/launcher';
const PROJECT = 'C:\\work\\project';
// A mock wsl.exe: answers each fixed argument array from the given facts and records every call.
const mockWsl = (over = {}, calls = []) => {
  const facts = {present: true, kernel: '5.15.153.1-microsoft-standard-WSL2', abi: 4, digest: DIGEST, linuxRoot: '/mnt/c/work/project', ...over};
  return async (program, args) => {
    calls.push({program, args});
    if (!facts.present) return {exitCode: null, stdout: '', stderr: '', missing: true};
    const reply = stdout => ({exitCode: 0, stdout, stderr: ''});
    if (args.at(1) === 'uname') return reply(facts.kernel + '\n');
    if (args.at(2) === '--probe') return reply(JSON.stringify({abi: facts.abi}));
    if (args.at(1) === 'sha256sum') return reply(`${facts.digest}  ${LAUNCHER}\n`);
    if (args.at(1) === 'wslpath') return reply(facts.linuxRoot + '\n');
    return {exitCode: 1, stdout: '', stderr: 'unexpected'};
  };
};
const wslOptions = (over = {}, calls = []) => ({platform: 'win32', run: mockWsl(over, calls), expectedSha256: DIGEST, linuxBinary: LAUNCHER, projectRoot: PROJECT});
// A WSL helper whose probe is the production validate over the options the selector handed to the factory.
const wslFactory = (seen = []) => options => {
  seen.push(options);
  return {backend: 'wsl2-landlock', run: async () => ({}),
    probe: async () => { const descriptor = await wsl2.validate(options); return {available: true, abi: descriptor.abi}; }};
};
test('WSL2: a present WSL2 kernel with ABI 3 or newer, a matching digest and a translated path is described as such, unqualified', async () => {
  for (const abi of [3, 4, 5]) {
    const descriptor = await wsl2.validate(wslOptions({abi}));
    assert.equal(descriptor.backend, 'wsl2-landlock');
    assert.equal(descriptor.enforcementTier, 'delegated-vm-wsl2');
    assert.equal(descriptor.qualified, false);
    assert.equal(descriptor.abi, abi);
    assert.equal(descriptor.linuxProjectRoot, '/mnt/c/work/project');
  }
});
test('WSL2: a missing wsl.exe fails closed with KERNEL_WSL2_UNAVAILABLE', async () => {
  await assert.rejects(wsl2.validate(wslOptions({present: false})), refusedWith('KERNEL_WSL2_UNAVAILABLE'));
});
test('WSL2: a kernel that is not WSL2 fails closed with KERNEL_WSL2_UNAVAILABLE', async () => {
  await assert.rejects(wsl2.validate(wslOptions({kernel: '5.15.0-generic'})), refusedWith('KERNEL_WSL2_UNAVAILABLE'));
});
test('WSL2: Landlock ABI below 3 fails closed with KERNEL_ABI3_REQUIRED', async () => {
  for (const abi of [0, 1, 2]) await assert.rejects(wsl2.validate(wslOptions({abi})), refusedWith('KERNEL_ABI3_REQUIRED'), `abi ${abi}`);
});
test('WSL2: a launcher whose digest differs from the expected one fails closed', async () => {
  await assert.rejects(wsl2.validate(wslOptions({digest: WRONG_DIGEST})), refusedWith('KERNEL_WSL2_UNAVAILABLE'));
  await assert.rejects(wsl2.validate({...wslOptions(), expectedSha256: undefined}), refusedWith('KERNEL_WSL2_UNAVAILABLE'));
  await assert.rejects(wsl2.validate({...wslOptions(), expectedSha256: 'not-a-digest'}), refusedWith('KERNEL_WSL2_UNAVAILABLE'));
});
test('WSL2: outside Windows the validation is refused', async () => {
  await assert.rejects(wsl2.validate({...wslOptions(), platform: 'linux'}), refusedWith('KERNEL_PLATFORM_UNSUPPORTED'));
});
test('WSL2: selection on Windows hands the validate options to the factory, delegates, and is never the container backend', async () => {
  const seen = [], calls = [];
  const options = {backend: 'auto', ...wslOptions({}, calls)};
  const chosen = await backend.selectBackend(options, {platform: 'win32', wslBackend: wslFactory(seen)});
  assert.equal(chosen.descriptor.backend, 'wsl2-landlock');
  assert.equal(chosen.descriptor.enforcementTier, 'delegated-vm-wsl2');
  assert.equal(chosen.descriptor.qualified, false);
  assert.equal(chosen.fallback, null);
  assert.equal(seen.length, 1);
  const received = seen.at(0);
  assert.equal(received.run, options.run);
  assert.equal(received.expectedSha256, DIGEST);
  assert.equal(received.linuxBinary, LAUNCHER);
  assert.equal(received.projectRoot, PROJECT);
  assert.equal(received.platform, 'win32');
  assert.ok(calls.length > 0 && calls.every(call => call.program === 'wsl.exe'));
});
test('WSL2: selection constructs the helper without running anything, and a digest mismatch refuses before any result is returned', async () => {
  const calls = [];
  const options = {backend: 'auto', ...wslOptions({digest: WRONG_DIGEST}, calls)};
  const helper = wslFactory()(options);
  assert.equal(calls.length, 0, 'building the helper runs nothing');
  await assert.rejects(backend.selectBackend(options, {platform: 'win32', wslBackend: wslFactory()}), refusedWith('KERNEL_WSL2_UNAVAILABLE'));
  assert.ok(calls.some(call => call.args.at(1) === 'sha256sum'), 'the digest was checked');
  assert.ok(!calls.some(call => call.args.at(1) === 'wslpath'), 'nothing past the failed digest check was run');
  assert.equal(typeof helper.run, 'function');
});
test('WSL2: selection refuses when WSL2 is missing, not WSL2, or ABI is below 3', async () => {
  const cases = [[{present: false}, 'KERNEL_WSL2_UNAVAILABLE'], [{kernel: '5.15.0-generic'}, 'KERNEL_WSL2_UNAVAILABLE'], [{abi: 2}, 'KERNEL_ABI3_REQUIRED']];
  for (const [over, code] of cases)
    await assert.rejects(backend.selectBackend({backend: 'auto', ...wslOptions(over)}, {platform: 'win32', wslBackend: wslFactory()}), refusedWith(code));
});
test('WSL2: a missing or malformed factory is refused, never replaced by another backend', async () => {
  const options = {backend: 'auto', ...wslOptions()};
  await assert.rejects(backend.selectBackend(options, {platform: 'win32', wslBackend: () => ({backend: 'wsl2-landlock'})}), refusedWith('KERNEL_WSL2_UNAVAILABLE'));
  await assert.rejects(backend.selectBackend(options, {platform: 'win32', wslBackend: () => ({backend: 'other', probe: async () => ({available: true, abi: 4}), run: async () => ({})})}), refusedWith('KERNEL_WSL2_UNAVAILABLE'));
});
test('unsupported platforms are refused honestly and claim no confinement', async () => {
  for (const platform of ['freebsd', 'aix', 'sunos']) await assert.rejects(backend.selectBackend({backend: 'auto'}, {platform}), refusedWith('KERNEL_PLATFORM_UNSUPPORTED'), platform);
});

test('macOS container selection identifies delegated confinement and rejects dedicated requests', async () => {
  const deps = { platform: 'darwin' };
  for (const choice of ['auto', 'container']) {
    const selected = await backend.selectBackend({ backend: choice }, deps);
    assert.deepEqual(selected.descriptor, {
      kind: 'colima-container', backend: 'colima-container-landlock',
      enforcementTier: 'delegated-vm-macos', delegated: true, qualified: false,
    });
    assert.equal(selected.helper, null);
    assert.equal(selected.fallback, null);
  }
  await assert.rejects(backend.selectBackend({ backend: 'dedicated' }, deps), refusedWith('KERNEL_BACKEND_INVALID'));
});

test('backend metadata cannot override identity, delegation or qualification', () => {
  for (const kind of ['colima-container', 'wsl2', 'native', 'linux-container']) {
    const expected = backend.describeBackend(kind);
    const actual = backend.describeBackend(kind, {
      kind: 'other', backend: 'other', enforcementTier: 'other',
      delegated: !expected.delegated, qualified: true, hint: 'fixture',
    });
    assert.deepEqual(actual, { ...expected, hint: 'fixture' });
    assert.ok(Object.isFrozen(actual));
  }
  assert.throws(() => backend.describeBackend('unknown'), refusedWith('KERNEL_BACKEND_UNAVAILABLE'));
});

test('native masks include initialized project state and denied files', () => {
  const masks = native.checkMounts({privateMasks:['.secvelope'], fileMasks:['.env'], directoryMasks:['restricted']});
  assert.deepEqual(masks, {count:3, text:'f\t.env\nd\t.secvelope\nd\trestricted\n'});
  assert.throws(() => native.checkMounts({privateMasks:['../state']}), {code:'KERNEL_MASK_INVALID'});
  assert.throws(() => native.checkMounts({fileMasks:['.env\nother']}), {code:'KERNEL_MASK_INVALID'});
  assert.throws(() => native.checkMounts({droppedMasks:1}), {code:'KERNEL_MASK_INVALID'});
  assert.throws(() => native.checkMounts({masks:['unsupported']}), {code:'KERNEL_MASK_INVALID'});
  assert.throws(() => native.checkMounts({directoryMasks:['restricted'],writeFiles:['restricted/file']}), {code:'KERNEL_MASK_INVALID'});
});

test('native creation rules must be confined to project subdirectories', () => {
  assert.deepEqual(native.translateRules(['c\t/workspace/drafts'],'/project'),['c\t/project/drafts']);
  for (const name of ['', '/..', '/../outside', '/dir/../other'])
    assert.throws(() => native.translateRules(['c\t/workspace' + name],'/project'), {code:'KERNEL_PATH_INVALID'});
});
