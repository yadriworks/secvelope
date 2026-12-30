// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { describeKernelError, sharedHomeDetail, KERNEL_MESSAGE_CODES } = require('../packages/cli/lib/kernel-messages.cjs');
const { stripBackendFatalLine } = require('../packages/cli/lib/kernel.cjs');

test('every kernel refusal code in kernel.cjs has a human message and a next step', () => {
  const lib = path.join(__dirname, '../packages/cli/lib');
  const source = fs.readdirSync(lib).filter(name => /^kernel(?:-[a-z]+)*\.cjs$/.test(name)).sort().map(name => fs.readFileSync(path.join(lib, name), 'utf8')).join('\n');
  const used = new Set();
  for (const m of source.matchAll(/refuse\('(KERNEL_[A-Z0-9_]+)'/g)) used.add(m[1]);
  for (const m of source.matchAll(/insistSuccess\([^)]*?,\s*'(KERNEL_[A-Z0-9_]+)'/g)) used.add(m[1]);
  assert.ok(used.size >= 36, `expected the kernel to use its refusal codes, saw ${used.size}`);
  assert.ok(used.has('KERNEL_ABI3_REQUIRED'), 'codes with digits must be scanned too');
  const missing = [...used].filter(code => !describeKernelError(code));
  assert.deepEqual(missing, [], 'a refusal without a sentence for the person reading the terminal');
  for (const code of KERNEL_MESSAGE_CODES) {
    const d = describeKernelError(code);
    assert.ok(d.message.length > 20 && /[.!]$/.test(d.message), `${code}: message must be a sentence`);
    assert.ok(d.next.length > 10, `${code}: next step must be present`);
  }
});

test('the home-directory refusal tells a macOS user where the project must live', () => {
  const d = describeKernelError('KERNEL_SHARED_HOME_PROJECT_REQUIRED');
  assert.match(d.message, /home directory/);
  assert.match(d.next, /under your home directory/);
  assert.match(d.message, /macOS/);
  assert.match(d.message, /any platform/);
});

test('a creation conflict names the pattern and the subtree it reaches into', () => {
  const d = describeKernelError('KERNEL_CREATION_DENY_CONFLICT', { prefix: 'drafts', pattern: 'drafts/**', kind: 'write' });
  assert.match(d.message, /"drafts\/\*\*"/);
  assert.match(d.message, /covers the creation-granted subtree "drafts" outright/);
  const f = describeKernelError('KERNEL_CREATION_DENY_CONFLICT', { prefix: 'drafts', pattern: '**/.env', kind: 'read', file: 'drafts/.env' });
  assert.match(f.message, /existing file "drafts\/\.env"/);
  assert.match(f.next, /Move "drafts\/\.env" out of "drafts"/);
  const n = describeKernelError('KERNEL_CREATION_DENY_CONFLICT', { prefix: 'drafts', pattern: 'drafts/private/**', kind: 'write', nested: true });
  assert.match(n.message, /sits inside the creation-granted subtree "drafts"/);
  assert.match(n.next, /narrower subtree/);
  assert.equal(describeKernelError('NOT_A_KERNEL_CODE'), null);
});

test('the backend fatal line is dropped from relayed stderr and nothing else is', () => {
  const fatal = 'time="2026-09-26T15:18:43-04:00" level=fatal msg="exit status 1"\n';
  assert.equal(stripBackendFatalLine(fatal), '');
  assert.equal(stripBackendFatalLine(`Error: EACCES: permission denied, open '.env'\n${fatal}`), "Error: EACCES: permission denied, open '.env'\n");
  assert.equal(stripBackendFatalLine('time="x" level=fatal msg="exit status 7"\r\n'), '');
  assert.equal(stripBackendFatalLine('time="x" level=warn msg="something"\n'), 'time="x" level=warn msg="something"\n');
  assert.equal(stripBackendFatalLine('exit status 1\n'), 'exit status 1\n');
  assert.equal(stripBackendFatalLine('partial time="x" level=fatal msg="exit status 1"\n'), 'partial time="x" level=fatal msg="exit status 1"\n');
});

test('no kernel message or next step mentions a commercial edition or authority', () => {
  for (const code of KERNEL_MESSAGE_CODES) {
    const d = describeKernelError(code, {});
    assert.doesNotMatch(`${d.message} ${d.next}`, /commercial/i, code);
  }
});

test('the unsupported-control next step says what is true about the gate and the shared policy', () => {
  const d = describeKernelError('KERNEL_POLICY_CONTROL_UNSUPPORTED');
  assert.match(d.next, /cannot apply this control in the kernel/);
  assert.match(d.next, /gate enforces it for agent tool calls/);
  assert.match(d.next, /also removes it from the gate/);
  assert.match(d.next, /run this workload under the gate instead of secvelope run/);
  assert.doesNotMatch(d.next, /still enforces|policy used for secvelope run/);
});

test('refusals with detail name the real cause and a working next step', () => {
  const link = describeKernelError('KERNEL_SYMLINK_OUTSIDE_PROJECT', { link: 'src/up', target: '../../outside' });
  assert.match(link.message, /"src\/up" points to "\.\.\/\.\.\/outside"/);
  assert.match(link.message, /Links that stay inside the project are followed/);
  assert.match(link.next, /Make "src\/up" relative/);
  const venv = describeKernelError('KERNEL_SYMLINK_OUTSIDE_PROJECT', { link: '.venv/bin/python', target: '/opt/homebrew/bin/python3.12' });
  assert.match(venv.next, /create it inside secvelope run/);
  assert.equal(describeKernelError('KERNEL_SYMLINK_UNSUPPORTED'), null, 'in-project links are followed; no code refuses every link');
  const crossing = describeKernelError('KERNEL_MOUNT_CROSSING_UNSUPPORTED', { path: 'vendor' });
  assert.match(crossing.message, /"vendor"/);
  const socket = describeKernelError('KERNEL_TOPOLOGY_UNSUPPORTED', { path: 'run/app.sock' });
  assert.match(socket.message, /"run\/app\.sock" is not a regular file, directory or symbolic link/);
  const hardLink = describeKernelError('KERNEL_TOPOLOGY_UNSUPPORTED', { file: 'drafts/alias' });
  assert.match(hardLink.message, /"drafts\/alias" inside a creation-granted subtree has hard links/);
  assert.match(hardLink.next, /turn allowCreate off/);
  const runtime = describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: 'pytest' });
  assert.match(runtime.message, /"pytest" is not a runtime/);
  assert.doesNotMatch(runtime.next, /sh -c/);
  assert.doesNotMatch(runtime.next, /pytest \.\.\./);
  assert.match(runtime.next, /secvelope run -- python3 -m unittest/);
  assert.match(runtime.message, /node:22-alpine/);
  assert.match(runtime.message, /python:3\.12-alpine \(standard library only\)/);
  assert.match(runtime.message, /no network/);
  const jest = describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: 'jest' });
  assert.match(jest.next, /secvelope run -- npm test/);
  const grep = describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: 'grep' });
  assert.match(grep.next, /sh -c "grep \.\.\."/);
  const cargo = describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: 'cargo' });
  assert.doesNotMatch(cargo.next, /sh -c "cargo/);
  assert.match(cargo.next, /not available in the kernel tier/);
  const outside = describeKernelError('KERNEL_SHARED_HOME_PROJECT_REQUIRED', { reason: 'outside-home', project: '/srv/work/app', home: '/opt/dev' });
  assert.match(outside.message, /"\/srv\/work\/app" is outside your home directory \(\/opt\/dev\)/);
  assert.match(outside.next, /under your home directory/);
  const label = describeKernelError('KERNEL_ENFORCEMENT_NOT_ESTABLISHED', { exitCode: 1, runtimeError: 'time="x" level=fatal msg="label key and value length (5210 bytes) greater than maximum size (4096 bytes)"\n' });
  assert.match(label.message, /more writable mounts/);
  assert.match(label.message, /runtime exit 1/);
  assert.match(label.next, /allowCreate/);
  assert.doesNotMatch(label.next, /secvelope doctor/);
  const mount = describeKernelError('KERNEL_ENFORCEMENT_NOT_ESTABLISHED', { exitCode: 125, runtimeError: 'failed to mount /x: no such file or directory' });
  assert.match(mount.message, /could not set up the project's mounts \(runtime exit 125\)/);
  const vm = describeKernelError('KERNEL_VM_UNAVAILABLE');
  assert.match(vm.message, /not running/);
  assert.doesNotMatch(vm.next, /secvelope doctor/);
  if (process.platform === 'darwin') assert.match(vm.next, /colima start secvelope/);
  const saved = process.env.SECVELOPE_VM_PROFILE;
  process.env.SECVELOPE_VM_PROFILE = 'team-vm';
  try {
    const custom = describeKernelError('KERNEL_VM_UNAVAILABLE');
    if (process.platform === 'darwin') { assert.match(custom.message, /"team-vm"/); assert.match(custom.next, /colima start team-vm, or unset SECVELOPE_VM_PROFILE/); }
  } finally { if (saved === undefined) delete process.env.SECVELOPE_VM_PROFILE; else process.env.SECVELOPE_VM_PROFILE = saved; }
  for (const d of [link, runtime, outside, label, mount, vm]) assert.ok(/[.!)]$/.test(d.message.trim()) || d.message.includes('Runtime said'), d.message);
});

// Only node, npm, python3 and sh are started directly (kernel.cjs), so npx is
// only ever suggested inside sh -c, and never as "npx npx". A bare npx is an
// npx invocation (npx followed by a tool) anywhere outside sh -c "...".
function bareNpx(text) { return /\bnpx\s+(?!runs\b|works\b)[<@\w]/i.test(text.replace(/sh -c "npx [^"]*"/g, '')); }
test('a refused npx or node tool is pointed at sh -c "npx ...", never a bare npx', () => {
  const npx = describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: 'npx' });
  assert.match(npx.next, /secvelope run -- sh -c "npx /);
  assert.doesNotMatch(npx.next, /npx npx/);
  assert.equal(bareNpx(npx.next), false, npx.next);
  const withTool = describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: 'npx', tool: 'vitest' });
  assert.match(withTool.next, /secvelope run -- sh -c "npx vitest \.\.\."/);
  const unsafeTool = describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: 'npx', tool: 'x"; rm -rf /' });
  assert.match(unsafeTool.next, /sh -c "npx <tool> \.\.\."/);
  const npxPath = describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: '/usr/local/bin/npx' });
  assert.doesNotMatch(npxPath.next, /npx npx/);
  for (const tool of ['jest', 'vitest', 'mocha', 'tsc', 'eslint']) {
    const d = describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: tool });
    assert.equal(bareNpx(d.next), false, d.next);
    assert.match(d.next, new RegExp(`secvelope run -- sh -c "npx ${tool} \\.\\.\\."`));
    assert.match(d.next, /secvelope run -- npm test/);
  }
  // The earlier next step, and one a regression could bring back.
  assert.equal(bareNpx('Run it through npm (or npx jest if the project installs it).'), true);
  assert.equal(bareNpx('secvelope run -- npx jest'), true);
  const cargo = describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: 'cargo' });
  assert.match(cargo.next, /npx runs through sh -c/);
  assert.equal(bareNpx(cargo.next), false, cargo.next);
});

// python:3.12-alpine has python, pip and pip3, so those are never called
// missing; python points at python3 and pip at the missing network.
test('a refused python or pip names python3 and the network, never a missing tool', () => {
  const python = describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: 'python' });
  assert.match(python.next, /use python3/);
  assert.match(python.next, /secvelope run -- python3/);
  assert.doesNotMatch(python.next, /not in the kernel runtime images/);
  assert.doesNotMatch(python.next, /unittest/);
  for (const pip of ['pip', 'pip3']) {
    const d = describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: pip });
    assert.match(d.next, /needs the network/);
    assert.match(d.next, /kernel tier has none/);
    assert.doesNotMatch(d.next, /not in the kernel runtime images/);
    assert.doesNotMatch(d.next, /unittest/);
  }
  for (const runner of ['pytest', 'py.test', 'tox', 'nox']) {
    assert.match(describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: runner }).next, /python3 -m unittest/);
  }
  for (const tool of ['mypy', 'ruff', 'poetry']) {
    assert.doesNotMatch(describeKernelError('KERNEL_NAMED_RUNTIME_REQUIRED', { command: tool }).next, /unittest/);
  }
});

test('sharedHomeDetail names the one reason a project directory cannot be shared', () => {
  const same = value => value;
  assert.equal(sharedHomeDetail('/srv/app', { platform: 'darwin', home: '/opt/dev', realpath: same }).reason, 'outside-home');
  assert.equal(sharedHomeDetail('/srv/app', { platform: 'linux', home: '/opt/dev', realpath: same }).reason, 'other');
  assert.equal(sharedHomeDetail('/opt/dev', { platform: 'darwin', home: '/opt/dev', realpath: same }).reason, 'is-home');
  assert.equal(sharedHomeDetail('/opt/dev/a,b', { platform: 'darwin', home: '/opt/dev', realpath: same }).reason, 'comma');
  assert.equal(sharedHomeDetail('/opt/dev2/app', { platform: 'darwin', home: '/opt/dev', realpath: same }).reason, 'outside-home');
  assert.equal(sharedHomeDetail('/opt/dev/app', { platform: 'darwin', home: '/opt/dev', realpath: same }).reason, 'other');
});

test('MSG-1: each kernel module message table is a data-only Map of KERNEL_ codes to sentence pairs, and no code is in two tables', () => {
  const { execFileSync } = require('node:child_process');
  const lib = path.join(__dirname, '../packages/cli/lib');
  const leaves = fs.readdirSync(lib).filter(name => /^kernel-[a-z-]+-messages\.cjs$/.test(name)).sort();
  for (const name of ['compile', 'mounts', 'backend', 'native', 'launch', 'report']) assert.ok(leaves.includes(`kernel-${name}-messages.cjs`), name);
  const script = `const files = ${JSON.stringify(leaves.map(name => path.join(lib, name)))};
process.stdout.write(JSON.stringify(files.map(file => { const table = require(file).MESSAGES; return { isMap: table instanceof Map, entries: table instanceof Map ? Array.from(table) : null }; })));`;
  const loaded = JSON.parse(execFileSync(process.execPath, ['-e', script], { encoding: 'utf8' }));
  assert.equal(loaded.length, leaves.length);
  const seen = new Set();
  loaded.forEach(({ isMap, entries }, index) => {
    const name = leaves.at(index);
    assert.equal(isMap, true, `${name}: MESSAGES must be a Map`);
    for (const [code, entry] of entries) {
      assert.match(code, /^KERNEL_[A-Z0-9_]+$/, name);
      assert.ok(Array.isArray(entry) && entry.length === 2 && entry.every(text => typeof text === 'string'), `${name}: ${code} must map to [message, next]`);
      assert.ok(!seen.has(code), `${code} appears in two module tables`);
      seen.add(code);
    }
  });
});

test('MSG-2: merging module tables lets module entries win, keeps existing positions and leaves the base unchanged', () => {
  const { mergeMessages } = require('../packages/cli/lib/kernel-messages.cjs');
  const base = new Map([['KERNEL_A', ['A base message.', 'A base next.']], ['KERNEL_B', ['B base message.', 'B base next.']]]);
  const a = new Map([['KERNEL_B', ['B module message.', 'B module next.']], ['KERNEL_C', ['C module message.', 'C module next.']]]);
  const merged = mergeMessages(base, [a, new Map()]);
  assert.deepEqual(Array.from(merged), [['KERNEL_A', ['A base message.', 'A base next.']], ['KERNEL_B', ['B module message.', 'B module next.']], ['KERNEL_C', ['C module message.', 'C module next.']]]);
  assert.notEqual(merged, base);
  assert.deepEqual(Array.from(base), [['KERNEL_A', ['A base message.', 'A base next.']], ['KERNEL_B', ['B base message.', 'B base next.']]]);
});

test('missing image advice mentions the offline doc', () => {
  const doc = fs.readFileSync(path.join(__dirname, '../docs/kernel-offline.md'), 'utf8');
  const { IMAGES } = require('../packages/cli/lib/kernel-backend.cjs');
  for (const code of ['KERNEL_CACHED_IMAGE_REQUIRED', 'KERNEL_IMAGE_SETUP_FAILED']) {
    const d = describeKernelError(code);
    assert.match(d.next, /secvelope setup/, code);
    assert.match(d.next, /without registry access, follow docs\/kernel-offline\.md/, code);
  }
  const absent = describeKernelError('KERNEL_CACHED_IMAGE_REQUIRED', { image: IMAGES.python.tag, ref: IMAGES.python.ref, pinned: Object.values(IMAGES).map(image => image.ref) });
  assert.match(absent.message, /python:3\.12-alpine/);
  for (const image of Object.values(IMAGES)) {
    assert.ok(absent.next.includes(image.ref), `the advice lists ${image.tag}`);
    assert.ok(doc.includes(`| \`${image.tag}\` | \`${image.ref}\` |`), `docs/kernel-offline.md lists the ${image.tag} pin`);
  }
  // The doc keeps the digest pin: a mirror is the supported route, load drops the digest, and --from does not exist yet.
  assert.match(doc, /registry mirror/);
  assert.match(doc, /`docker load`[^]*has no `RepoDigests`[^]*KERNEL_IMAGE_ID_INVALID/);
  assert.match(doc, /`secvelope setup --from DIR`[^]*does not exist/);
  // A detail that is not a pinned reference falls back to the generic advice.
  assert.equal(describeKernelError('KERNEL_CACHED_IMAGE_REQUIRED', { image: 'node:22-alpine', ref: 'node:latest' }).message, 'The owned runtime image is not present.');
});
