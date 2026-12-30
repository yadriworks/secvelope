// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { describeKernelError } = require('../packages/cli/lib/kernel-messages.cjs');
test('NATIVE-1: the launcher build argv compiles the seccomp profile digest in, and refuses without one', () => {
  const { compilerArgs } = require('../packages/cli/lib/kernel-native.cjs');
  const base = { name: 'secvelope-build-0123456789abcdef', info: { uid: 1000, gid: 1000 }, state: '/srv/state', compilerImage: 'sha256:' + 'b'.repeat(64) };
  assert.deepEqual(compilerArgs({ ...base, seccompProfileSha256: 'e'.repeat(64) }),
    ['run','--rm','--pull=never','--name','secvelope-build-0123456789abcdef','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges','--user','1000:1000','--mount','type=bind,src=/srv/state,dst=/build','sha256:'+'b'.repeat(64),'cc','-static','-Os','-Wall','-Wextra','-Werror',`-DSECVELOPE_SECCOMP_PROFILE_SHA256="${'e'.repeat(64)}"`,'-o','/build/landlock','/build/landlock.c']);
  for (const seccompProfileSha256 of [undefined, '', 'E'.repeat(64), 'e'.repeat(63), 'e'.repeat(64) + '"', 'e'.repeat(63) + '\n'])
    assert.throws(() => compilerArgs({ ...base, seccompProfileSha256 }), { code: 'KERNEL_SECCOMP_PROFILE_INVALID' }, String(seccompProfileSha256));
});
test('NATIVE-2: a launcher binary that changed after its build is refused', t => {
  const { assertBinaryUnchanged } = require('../packages/cli/lib/kernel-native.cjs');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-native-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const binary = path.join(dir, 'landlock');
  fs.writeFileSync(binary, 'BUILT');
  const built = { binary, binarySha256: crypto.createHash('sha256').update(fs.readFileSync(binary)).digest('hex') };
  assert.equal(assertBinaryUnchanged(built), undefined);
  fs.writeFileSync(binary, 'CHANGED');
  assert.throws(() => assertBinaryUnchanged(built), { code: 'KERNEL_BINARY_CHANGED' });
});
test('NATIVE-4: the bridge builds in the same offline, unprivileged compiler run and has its own identity', () => {
  const native = require('../packages/cli/lib/kernel-native.cjs');
  const base = { name: 'secvelope-build-0123456789abcdef', info: { uid: 1000, gid: 1000 }, state: '/srv/state', compilerImage: 'sha256:' + 'b'.repeat(64) };
  assert.deepEqual(native.bridgeCompilerArgs(base),
    ['run','--rm','--pull=never','--name','secvelope-build-0123456789abcdef','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges','--user','1000:1000','--mount','type=bind,src=/srv/state,dst=/build','sha256:'+'b'.repeat(64),'cc','-static','-Os','-Wall','-Wextra','-Werror','-o','/build/uds-loopback-bridge','/build/uds-loopback-bridge.c']);
  assert.deepEqual(native.BRIDGE_SOURCES, ['uds-loopback-bridge.c']);
  const sources = new Map([['uds-loopback-bridge.c', Buffer.from('SYNTHETIC-BRIDGE')]]);
  const listing = crypto.createHash('sha256').update('SYNTHETIC-BRIDGE').digest('hex') + '  uds-loopback-bridge.c\n';
  assert.equal(native.bridgeSourceIdentity(sources), crypto.createHash('sha256').update(listing).digest('hex'));
});
test('NATIVE-5: a manifest without a bridge pin refuses egress; a malformed pin is a mismatch (synthetic manifests)', t => {
  const { readBridgeManifest } = require('../packages/cli/lib/kernel-native.cjs');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-bridge-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const write = manifest => fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify(manifest));
  const entry = { path: 'bin/uds-loopback-bridge-linux-x64', sha256: 'a'.repeat(64), size: 10 };
  write({ version: 1, binaries: {} });
  assert.throws(() => readBridgeManifest(dir, 'linux-x64'), { code: 'KERNEL_EGRESS_BRIDGE_UNAVAILABLE' });
  write({ version: 1, bridge: { sourceSha256: 'c'.repeat(64), binaries: {} } });
  assert.throws(() => readBridgeManifest(dir, 'linux-x64'), { code: 'KERNEL_EGRESS_BRIDGE_UNAVAILABLE' });
  write({ version: 1, bridge: { sourceSha256: 'not-hex', binaries: { 'linux-x64': entry } } });
  assert.throws(() => readBridgeManifest(dir, 'linux-x64'), { code: 'KERNEL_BINARY_MANIFEST_MISMATCH' });
  write({ version: 1, bridge: { sourceSha256: 'c'.repeat(64), binaries: { 'linux-x64': { ...entry, path: 'bin/landlock-linux-x64' } } } });
  assert.throws(() => readBridgeManifest(dir, 'linux-x64'), { code: 'KERNEL_BINARY_MANIFEST_MISMATCH' });
  write({ version: 1, bridge: { sourceSha256: 'c'.repeat(64), binaries: { 'linux-x64': entry } } });
  assert.deepEqual(readBridgeManifest(dir, 'linux-x64'), { sourceSha256: 'c'.repeat(64), entry });
});
test('NATIVE-6: a staged bridge that changed after staging is refused; a run without a bridge checks only the launcher', t => {
  const { assertBinaryUnchanged } = require('../packages/cli/lib/kernel-native.cjs');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secvelope-native-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const digest = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  const binary = path.join(dir, 'landlock'), bridgeBinary = path.join(dir, 'uds-loopback-bridge');
  fs.writeFileSync(binary, 'BUILT');
  fs.writeFileSync(bridgeBinary, 'BRIDGE');
  const built = { binary, binarySha256: digest(binary), bridge: { binary: bridgeBinary, binarySha256: digest(bridgeBinary), provenance: 'local-build' } };
  assert.equal(assertBinaryUnchanged(built), undefined);
  assert.equal(assertBinaryUnchanged({ binary, binarySha256: built.binarySha256 }), undefined);
  fs.writeFileSync(bridgeBinary, 'CHANGED');
  assert.throws(() => assertBinaryUnchanged(built), { code: 'KERNEL_BINARY_CHANGED' });
});
test('NATIVE-7: the bridge source keeps its fixed address and socket and has no route to a shell or another host', () => {
  const source = fs.readFileSync(path.join(__dirname, '../packages/cli/native/uds-loopback-bridge.c'), 'utf8');
  assert.match(source, /^\/\/ SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1\.0\n\/\/ SPDX-FileCopyrightText: /);
  assert.match(source, /#define BRIDGE_SOCKET_DIR "\/run\/secvelope-egress"/);
  assert.match(source, /#define BRIDGE_LISTEN_PREFIX "127\.0\.0\.1:"/);
  assert.match(source, /#define BRIDGE_LOOPBACK 0x7f000001u/);
  assert.match(source, /landlock_restrict_self/);
  assert.match(source, /PR_SET_NO_NEW_PRIVS/);
  assert.doesNotMatch(source, /\b(?:execv|execve|execl|execlp|execvp|system|popen|fork|vfork|getaddrinfo|gethostbyname)\s*\(/);
  assert.doesNotMatch(source, /INADDR_ANY/);
});
test('NATIVE-3: the build failure next step names where build-errors.txt is written', () => {
  const d = describeKernelError('KERNEL_NATIVE_BUILD_FAILED');
  assert.deepEqual(d, { message: 'The native kernel launcher failed to build inside the runtime.', next: 'The compiler output is in build-errors.txt inside the newest launch-* folder under ~/.secvelope/native; read it, then run secvelope setup again.' });
  assert.doesNotMatch(d.next, /See \.secvelope\//);
  assert.match(d.next, /build-errors\.txt/);
  assert.match(d.next, /~\/\.secvelope\/native/);
  assert.match(d.next, /secvelope setup/);
});
